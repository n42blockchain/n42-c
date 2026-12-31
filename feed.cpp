#include "feed.hpp"
#include "parallel.hpp"
#include "peer.hpp"
#include "trie.hpp"
#include "voting.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <boost/endian/conversion.hpp>
#include <charconv>
#include <cstdlib>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>

namespace n42 {
using boost::endian::load_little_u16, boost::endian::load_little_u32, boost::endian::store_little_u32;
static constexpr size_t head = 36, tail = 65, longest = 1 << 20;
static constexpr size_t most_frames = 3072, most_bytes = 192 << 20; // Four full blocks.

bool FrameInbox::full(size_t source, size_t more) const {
    size_t count = 0;
    for (size_t i = 0; i < routes.size(); ++i)
        if ((i == leader) == (source == leader)) {
            count += routes[i].order.size();
            more += routes[i].held;
        }
    return count >= most_frames || more > most_bytes;
}

bool FrameInbox::accept(size_t source, codec::Bytes part) {
    if (source >= routes.size() || part.size() > longest + 5 * frame_size) return false;
    auto rest = part;
    for (size_t i = 0; i < frame_size; ++i) {
        auto tx = codec::take(rest);
        if (!tx || tx->empty()) return false;
    }
    if (!rest.empty()) return false;
    const auto hash = codec::keccak(part);
    std::lock_guard guard(accepting);
    auto& [held, frames, order] = routes[source];
    if (frames.contains(hash)) return true;
    // Room for four full blocks: a reader two blocks late and the one sent ahead. A route keeps the order of its leader,
    // so refusing the newest frame keeps the block that is needed first.
    while (full(source, part.size())) {
        if (!newest_first || order.empty()) return true;
        held -= frames.extract(order.front()).mapped().size();
        order.pop_front();
    }
    order.push_back(hash);
    frames.try_emplace(hash, part.begin(), part.end());
    held += part.size();
    return true;
}

void FrameInbox::follow(size_t source) {
    if (source != leader && leader < routes.size()) routes[leader] = {}; // What a former leader sent ahead is never proposed.
    leader = source;
}

void FrameInbox::used(codec::Bytes hashes) {
    for (size_t i = 0; i < routes.size(); ++i) {
        auto& [held, frames, order] = routes[i];
        // A full room without any of these frames holds nothing of use.
        size_t drop = full(i, longest) ? order.size() : 0;
        for (auto rest = hashes; !rest.empty(); rest = rest.first(rest.size() - 32)) {
            codec::Hash hash;
            std::ranges::copy(rest.last(32), hash.begin());
            if (!frames.contains(hash)) continue;
            drop = std::ranges::find(order, hash) - order.begin() + 1;
            break;
        }
        for (; drop; --drop) {
            held -= frames.extract(order.front()).mapped().size();
            order.pop_front();
        }
    }
}

codec::Data FrameInbox::assemble(const codec::Hash& id, codec::Bytes header, codec::Bytes hashes,
                                 codec::Bytes rewards, std::vector<codec::Hash>& missing) const {
    using namespace codec;
    missing.clear();
    constexpr size_t limit = 64 << 20;
    if (hashes.empty() || hashes.size() % 32 || hashes.size() / 32 > limit / frame_size ||
        header.size() > limit || rewards.size() > limit - header.size()) return {};
    auto h = decode_header(header);
    if (!h || h->hash != id || h->tx_root != keccak(hashes) || h->rewards_root != keccak(rewards)) return {};
    size_t bytes = 0;
    std::vector<Bytes> parts;
    while (!hashes.empty()) {
        Hash hash;
        std::ranges::copy(hashes.first(32), hash.begin());
        hashes = hashes.subspan(32);
        auto route = std::ranges::find_if(routes, [&](const Route& r) { return r.frames.contains(hash); });
        if (route == routes.end()) {
            missing.push_back(hash);
            continue;
        }
        const auto& part = route->frames.at(hash);
        if (part.size() > limit - bytes) return {};
        bytes += part.size();
        parts.emplace_back(part);
    }
    if (!missing.empty()) return {};
    auto prefix = list_prefix(bytes);
    auto paid = list(rewards);
    const auto size = header.size() + prefix.size() + bytes + 1 + paid.size();
    auto block = list_prefix(size);
    if (block.size() + size > limit) return {};
    block.reserve(block.size() + size);
    append(block, header);
    append(block, prefix);
    for (auto part : parts) append(block, part);
    block.push_back(0xc0);
    append(block, paid);
    return block;
}

static bool receive_all(int fd, std::span<unsigned char> bytes) {
    while (!bytes.empty()) {
        const auto n = recv(fd, bytes.data(), bytes.size(), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes = bytes.subspan(n);
    }
    return true;
}

static std::chrono::milliseconds chosen_pace(uint64_t chain, bool prepare) {
    const auto* text = std::getenv("N42_FEED_PACE_MS");
    // Allow some jitter within the eight requests per second on a connection.
    if (!text) return std::chrono::milliseconds(prepare ? 135 : 150);
    const std::string_view digits(text);
    unsigned value{};
    const auto [end, error] = std::from_chars(digits.data(), digits.data() + digits.size(), value);
    const auto* pushed = std::getenv("N42_PUSH_HEADER");
    // Below 125 ms the voters' requests for one header a block would be refused, unless the header comes with the proposal.
    if (chain != 1220 || error != std::errc{} || end != digits.data() + digits.size() || !value || value > 1000 ||
        (value < 125 && !(pushed && std::string_view(pushed) == "1")))
        throw std::invalid_argument("N42_FEED_PACE_MS needs chain 1220 and 125 to 1000, or 1 to 1000 with N42_PUSH_HEADER=1");
    return std::chrono::milliseconds(value);
}

Feed::Feed(uint16_t port, uint64_t chain, uint64_t gas_limit, unsigned count, size_t room, bool prepare, bool relay)
    : chain(chain), gas_limit(gas_limit), room(room), prepare(prepare), relay(relay), spacing(chosen_pace(chain, prepare)) {
    const auto* enabled = std::getenv("N42_BATCH_FRAMES");
    batch_frames = relay && chain == 1220 && enabled && std::string_view(enabled) == "1";
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    socklen_t size = sizeof address;
    const int on = 1;
    listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) ||
        bind(listener, reinterpret_cast<sockaddr*>(&address), size) || listen(listener, 1) ||
        getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size)) {
        if (listener >= 0) close(listener);
        throw std::runtime_error("Cannot open the feed");
    }
    bound = ntohs(address.sin_port);
    for (unsigned i = 0; i < count; ++i) threads.emplace_back([this] { recover(); });
    threads.emplace_back([this] {
        for (;;) {
#ifdef __APPLE__
            // On macOS shutdown does not wake accept on a listening socket.
            pollfd ready{listener, POLLIN, 0};
            if (poll(&ready, 1, 100) <= 0) {
                std::lock_guard lock(mutex);
                if (closing) return;
                continue;
            }
#endif
            const int fd = accept(listener, nullptr, nullptr);
            {
                std::lock_guard lock(mutex);
                if (closing || fd < 0) {
                    if (fd >= 0) close(fd);
                    return;
                }
                peer = fd;
            }
            const int on = 1;
            setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
            while (read(fd)) {}
            std::unique_lock lock(mutex);
            // The sender can stop writing and still wait for answers.
            changed.wait(lock, [&] { return closing || answered >= frames.size(); });
            peer = -1;
            close(fd);
        }
    });
}

Feed::~Feed() {
    {
        std::lock_guard lock(mutex);
        closing = true;
        if (peer >= 0) shutdown(peer, SHUT_RDWR);
        shutdown(listener, SHUT_RDWR);
    }
    changed.notify_all();
    for (auto& one : threads) one.join();
    close(listener);
}

bool Feed::read(int fd) {
    std::array<unsigned char, 8> sizes;
    if (!receive_all(fd, sizes)) return false;
    auto frame = std::make_shared<Frame>();
    const auto length = load_little_u32(sizes.data());
    frame->count = load_little_u32(sizes.data() + 4);
    if (length < head + tail || length > longest || frame->count > length / 2) return false;
    frame->bytes.resize(length);
    if (!receive_all(fd, frame->bytes)) return false;
    std::unique_lock lock(mutex);
    changed.wait(lock, [&] { return closing || held < room; });
    if (closing) return false;
    held += frame->count;
    frames.push_back(std::move(frame));
    changed.notify_all();
    return true;
}

bool Feed::decode(Frame& frame) const {
    auto left = codec::Bytes(frame.bytes).subspan(head, frame.bytes.size() - head - tail);
    std::vector<Transaction> decoded;
    std::vector<codec::Bytes> kept;
    decoded.reserve(frame.count);
    kept.reserve(frame.count);
    for (uint32_t i = 0; i < frame.count; ++i) {
        if (left.size() < 2) return false;
        const size_t size = load_little_u16(left.data());
        if (left.size() < 2 + size) return false;
        const auto raw = left.subspan(2, size);
        left = left.subspan(2 + size);
        auto tx = decode_transaction(raw, chain, gas_limit);
        if (!tx) continue;
        decoded.push_back(std::move(*tx));
        kept.push_back(raw);
    }
    if (!left.empty()) return false;
    const auto senders = recover_senders(decoded);
    auto& group = frame.batch.senders.emplace_back();
    group.reserve(decoded.size());
    for (size_t i = 0; i < decoded.size(); ++i) {
        if (!senders[i]) continue;
        frame.size += kept[i].size() + 5; // With the longest prefix it can get in the block.
        frame.batch.raw.emplace_back(kept[i].begin(), kept[i].end());
        group.push_back({std::move(decoded[i]), *senders[i]});
    }
    if (prepare && frame.batch.raw.size() == frame_size) {
        auto& part = frame.batch.parts.emplace_back();
        part.reserve(frame.size);
        for (const auto& raw : frame.batch.raw) codec::append(part, codec::rlp(raw));
        codec::append(frame.batch.hashes, codec::keccak(part));
    }
    return true;
}

std::shared_ptr<const codec::Data> Feed::find_frame(codec::Bytes hash) {
    std::unique_lock lock(mutex, std::try_to_lock);
    if (lock) for (const auto& [id, part] : ready)
        if (std::ranges::equal(hash, id)) return part;
    return {};
}

std::shared_ptr<const codec::Data> Feed::next_frame(uint64_t& cursor) {
    std::unique_lock lock(mutex, std::try_to_lock);
    if (!lock) return {};
    // From the oldest frame on, a route that is too slow would get a few frames of each batch and none whole.
    if (cursor < oldest) cursor = oldest + (batches.empty() ? 0 : ready.size() - batches.back());
    if (cursor - oldest >= ready.size()) return {};
    return ready[cursor++ - oldest].second;
}

void Feed::recover() {
    std::unique_lock lock(mutex);
    for (;;) {
        changed.wait(lock, [&] { return closing || begun < frames.size(); });
        if (closing) return;
        auto frame = frames[begun++];
        lock.unlock();
        const bool whole = decode(*frame);
        frame->bytes = {};
        std::shared_ptr<const codec::Data> part;
        if (relay && !batch_frames && whole && !frame->batch.parts.empty() && frame->batch.parts.front().size() <= (1 << 20) - 128)
            part = std::make_shared<const codec::Data>(frame->batch.parts.front());
        lock.lock();
        if (!whole) {
            frame->batch = {};
            frame->size = 0;
        }
        if (part) {
            while (ready.size() >= 1024 || queued + part->size() > 64 << 20) {
                queued -= ready.front().second->size();
                ready.pop_front();
                ++oldest;
            }
            queued += part->size();
            codec::Hash hash;
            std::ranges::copy(frame->batch.hashes, hash.begin());
            ready.emplace_back(hash, std::move(part));
        }
        frame->ready = true;
        held -= frame->count - frame->batch.raw.size();
        for (; answered < frames.size() && frames[answered]->ready; ++answered) {
            std::array<unsigned char, 8> answer;
            const auto taken = static_cast<uint32_t>(frames[answered]->batch.raw.size());
            available += taken;
            store_little_u32(answer.data(), taken);
            store_little_u32(answer.data() + 4, frames[answered]->count - taken);
            if (peer >= 0 && send(peer, answer.data(), answer.size(), MSG_NOSIGNAL) != ssize_t(answer.size()))
                shutdown(peer, SHUT_RDWR);
        }
        changed.notify_all();
    }
}

void Feed::pace() {
    const auto start = round_timing() ? round_ns() : 0;
    std::this_thread::sleep_until(next);
    next = std::chrono::steady_clock::now() + spacing;
    if (start) node_log() << "RoundTiming pace wait_us=" << (round_ns() - start) / 1000 << '\n';
}

void Feed::hurry(bool on) {
    {
        std::lock_guard lock(mutex);
        hurried = on;
    }
    changed.notify_all();
}

Feed::Batch Feed::take(size_t count, size_t bytes, bool ahead, Batch* retired) {
    if (!ahead) pace();
    const auto start = round_timing() ? round_ns() : 0;
    Batch result;
    const auto limit = count;
    std::vector<std::shared_ptr<Frame>> taken; // Its memory is freed without the lock.
    size_t had, queue, working;
    {
        std::unique_lock lock(mutex);
        had = available;
        queue = frames.size() - begun;
        working = begun - answered;
        if (ahead) changed.wait_until(lock, next, [&] { return closing || hurried || available >= count; });
        while (answered) {
            auto& frame = *frames.front();
            if (frame.batch.raw.size() > count || frame.size > bytes) break;
            count -= frame.batch.raw.size();
            bytes -= frame.size;
            held -= frame.batch.raw.size();
            available -= frame.batch.raw.size();
            taken.push_back(std::move(frames.front()));
            frames.pop_front();
            --begun;
            --answered;
        }
    }
    changed.notify_all();
    if (start) node_log() << "RoundTiming take ahead=" << ahead << " had=" << had << " unrecovered_frames=" << queue << " open_frames=" << working
                          << " count=" << limit - count
                          << " wait_us=" << (round_ns() - start) / 1000 << '\n';
    // Send the batch that starts executing after the previous one, which is proposed now. A slow route still gets the
    // three batches before it. One that is later than that goes on with the newest.
    if (batch_frames && ahead && !taken.empty()) {
        decltype(ready) parts;
        for (const auto& frame : taken) {
            const auto& batch = frame->batch;
            if (batch.hashes.size() != batch.parts.size() * 32) break;
            for (size_t i = 0; i < batch.parts.size() && parts.size() < 1024; ++i) {
                if (batch.parts[i].size() > (1 << 20) - 128) continue;
                codec::Hash hash;
                std::copy_n(batch.hashes.begin() + i * 32, 32, hash.begin());
                parts.emplace_back(hash, std::make_shared<const codec::Data>(batch.parts[i]));
            }
        }
        std::lock_guard lock(mutex);
        batches.push_back(parts.size());
        for (const auto& [id, part] : parts) queued += part->size();
        std::ranges::move(parts, std::back_inserter(ready));
        while (batches.size() > 4 || (batches.size() > 1 && queued > most_bytes)) {
            for (; batches.front(); --batches.front(), ++oldest) {
                queued -= ready.front().second->size();
                ready.pop_front();
            }
            batches.pop_front();
        }
    }
    if (taken.size() == 1) return std::move(taken.front()->batch);
    {
        std::lock_guard lock(mutex);
        (retired ? *retired : result) = std::exchange(spare, {});
    }
    result.parts.clear();
    result.hashes.clear();
    result.raw.resize(limit - count);
    result.senders.clear();
    const bool ready = prepare && std::ranges::all_of(taken, [](const auto& frame) {
        return frame->batch.raw.empty() || !frame->batch.parts.empty();
    });
    std::vector<size_t> starts;
    size_t start_at = 0;
    for (auto& frame : taken) {
        starts.push_back(start_at);
        start_at += frame->batch.raw.size();
        std::ranges::move(frame->batch.senders, std::back_inserter(result.senders));
        if (!ready) continue;
        std::ranges::move(frame->batch.parts, std::back_inserter(result.parts));
        codec::append(result.hashes, frame->batch.hashes);
    }
    in_parallel(taken.size(), 8, threads.size(), [&](size_t from, size_t to) {
        for (size_t i = from; i < to; ++i) {
            std::ranges::move(taken[i]->batch.raw, result.raw.begin() + starts[i]);
            taken[i].reset();
        }
    });
    return result;
}

void Feed::reuse(Batch&& batch) {
    std::lock_guard lock(mutex);
    std::swap(spare, batch);
}

void Feed::give_back(Batch&& batch) {
    auto frame = std::make_shared<Frame>();
    frame->count = batch.raw.size();
    for (const auto& raw : batch.raw) frame->size += raw.size() + 5;
    frame->batch = std::move(batch);
    frame->ready = true;
    std::lock_guard lock(mutex);
    held += frame->count;
    available += frame->count;
    frames.push_front(std::move(frame));
    ++begun;
    ++answered;
}
}
