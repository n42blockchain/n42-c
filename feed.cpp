#include "feed.hpp"
#include "trie.hpp"
#include "voting.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <boost/endian/conversion.hpp>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdexcept>
#include <sys/socket.h>
#include <unistd.h>

namespace n42 {
using boost::endian::load_little_u16, boost::endian::load_little_u32, boost::endian::store_little_u32;
static constexpr size_t head = 36, tail = 65, longest = 1 << 20;

static bool receive_all(int fd, std::span<unsigned char> bytes) {
    while (!bytes.empty()) {
        const auto n = recv(fd, bytes.data(), bytes.size(), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes = bytes.subspan(n);
    }
    return true;
}

Feed::Feed(uint16_t port, uint64_t chain, uint64_t gas_limit, unsigned count, size_t room, bool prepare)
    : chain(chain), gas_limit(gas_limit), room(room), prepare(prepare) {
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
    for (uint32_t i = 0; i < frame.count; ++i) {
        if (left.size() < 2) return false;
        const size_t size = load_little_u16(left.data());
        if (left.size() < 2 + size) return false;
        const auto raw = left.subspan(2, size);
        left = left.subspan(2 + size);
        auto tx = decode_transaction(raw, chain, gas_limit);
        auto sender = tx ? recover_sender(*tx) : std::nullopt;
        if (!sender) continue;
        frame.size += raw.size() + 5; // With the longest prefix it can get in the block.
        frame.batch.raw.emplace_back(raw.begin(), raw.end());
        frame.batch.senders.push_back({std::move(*tx), *sender});
    }
    if (!left.empty()) return false;
    if (prepare && frame.batch.raw.size() == frame_size) {
        auto& part = frame.batch.parts.emplace_back();
        part.reserve(frame.size);
        for (const auto& raw : frame.batch.raw) codec::append(part, codec::rlp(raw));
        codec::append(frame.batch.hashes, codec::keccak(part));
    }
    return true;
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
        lock.lock();
        if (!whole) {
            frame->batch = {};
            frame->size = 0;
        }
        frame->ready = true;
        held -= frame->count - frame->batch.raw.size();
        for (; answered < frames.size() && frames[answered]->ready; ++answered) {
            std::array<unsigned char, 8> answer;
            const auto taken = static_cast<uint32_t>(frames[answered]->batch.raw.size());
            store_little_u32(answer.data(), taken);
            store_little_u32(answer.data() + 4, frames[answered]->count - taken);
            if (peer >= 0 && send(peer, answer.data(), answer.size(), MSG_NOSIGNAL) != ssize_t(answer.size()))
                shutdown(peer, SHUT_RDWR);
        }
        changed.notify_all();
    }
}

Feed::Batch Feed::take(size_t count, size_t bytes) {
    std::this_thread::sleep_until(next);
    next = std::chrono::steady_clock::now() + std::chrono::milliseconds(150);
    Batch result;
    const auto limit = count;
    std::vector<std::shared_ptr<Frame>> taken; // Its memory is freed without the lock.
    {
        std::lock_guard lock(mutex);
        while (answered) {
            auto& frame = *frames.front();
            if (frame.batch.raw.size() > count || frame.size > bytes) break;
            count -= frame.batch.raw.size();
            bytes -= frame.size;
            held -= frame.batch.raw.size();
            taken.push_back(std::move(frames.front()));
            frames.pop_front();
            --begun;
            --answered;
        }
    }
    changed.notify_all();
    if (taken.size() == 1) return std::move(taken.front()->batch);
    result.raw.reserve(limit - count);
    result.senders.reserve(limit - count);
    const bool ready = prepare && std::ranges::all_of(taken, [](const auto& frame) {
        return frame->batch.raw.empty() || !frame->batch.parts.empty();
    });
    for (auto& frame : taken) {
        if (ready) {
            std::ranges::move(frame->batch.parts, std::back_inserter(result.parts));
            codec::append(result.hashes, frame->batch.hashes);
        }
        std::ranges::move(frame->batch.raw, std::back_inserter(result.raw));
        std::ranges::move(frame->batch.senders, std::back_inserter(result.senders));
    }
    return result;
}

void Feed::give_back(Batch&& batch) {
    auto frame = std::make_shared<Frame>();
    frame->count = batch.raw.size();
    for (const auto& raw : batch.raw) frame->size += raw.size() + 5;
    frame->batch = std::move(batch);
    frame->ready = true;
    std::lock_guard lock(mutex);
    held += frame->count;
    frames.push_front(std::move(frame));
    ++begun;
    ++answered;
}
}
