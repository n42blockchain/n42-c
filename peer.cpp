#include "peer.hpp"
#include "feed.hpp"
#include "pool.hpp"
#include "voting.hpp"
#include <algorithm>
#include <atomic>
#include <bit>
#include <arpa/inet.h>
#include <boost/crc.hpp>
#include <boost/endian/conversion.hpp>
#include <boost/algorithm/hex.hpp>
#include <string>
#include <cerrno>
#include <climits>
#include <mutex>
#include <poll.h>
#include <semaphore>
#include <sstream>
#include <thread>
#include <sys/socket.h>

namespace n42 {
using namespace codec;

static std::atomic_size_t available{BlockSpace::limit};
static constexpr size_t reply_space = (64 + 65) << 20, receive_space = (129 + 64) << 20;

std::shared_ptr<BlockSpace> BlockSpace::take(size_t n) {
    auto left = available.load();
    while (left >= n)
        if (available.compare_exchange_weak(left, left - n)) return std::shared_ptr<BlockSpace>(new BlockSpace(n));
    return {};
}

void BlockSpace::shrink(size_t n) {
    if (n < bytes) {
        available += bytes - n;
        bytes = n;
    }
}

BlockSpace::~BlockSpace() { available += bytes; }

// Of a yamux frame with the bytes that belong to it, up to the largest window.
static size_t frame_size(Bytes header) {
    const auto n = uint32_t(header[8]) << 24 | header[9] << 16 | header[10] << 8 | header[11];
    return 12 + (!header[0] && !header[1] && n <= 256 << 10 ? n : 0);
}

static int milliseconds_to(std::chrono::steady_clock::time_point end) {
    auto left = std::chrono::ceil<std::chrono::milliseconds>(end - std::chrono::steady_clock::now()).count();
    return std::clamp<int64_t>(left, 0, INT_MAX);
}

bool PeerSocket::drop(std::string reason) {
    if (!disconnected) rule = std::move(reason);
    disconnected = true;
    return false;
}

std::string PeerSocket::drop_details() const {
    size_t waiting = unsent.size() + tx_out.size();
    for (const auto& slot : inbound)
        if (slot.progress != Clock::time_point{})
            waiting += slot.request.size() + (slot.outgoing ? slot.outgoing->size() : 0) - slot.sent;
    return std::string(" rule=") + rule + " waiting_bytes=" + std::to_string(waiting) +
           " deferred_evictions=" + std::to_string(deferred_evictions) +
           " since_write_ms=" + std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - last_write).count());
}

void BodyWrite::report(int fd) const {
    std::ostringstream line;
    line << "RoundTiming send fd=" << fd << " stream=" << stream << " request_us=" << request / 1000
         << " built_us=" << built / 1000 << " bytes=" << bytes << " lookup_us=" << lookup / 1000
         << " compare_us=" << compare / 1000 << " cache_copy_us=" << cache_copy / 1000
         << " first_us=" << first / 1000 << " last_us=" << last / 1000 << " send_us=" << send / 1000
         << " copy_us=" << copy / 1000 << " encrypt_us=" << encrypt / 1000 << " blocked_us=" << blocked / 1000;
    static std::mutex output;
    std::lock_guard lock(output);
    node_log() << line.str() + "\n";
}

bool PeerSocket::send_raw(Bytes bytes) {
    while (!bytes.empty() && unsent.empty()) {
        const auto start = writing ? round_ns() : 0;
        auto n = send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL | (gossip_out ? MSG_DONTWAIT : 0));
        if (writing) {
            const int error = errno;
            const auto end = round_ns();
            if (!writing->first) writing->first = start;
            writing->send += end - start;
            if (n > 0) writing->last = end;
            if (n < 0 && (error == EAGAIN || error == EWOULDBLOCK) && !writing->stalled) writing->stalled = end;
            errno = error;
        }
        if (n < 0 && errno == EINTR) continue;
        if (gossip_out && n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
        if (n <= 0) return drop("send");
        last_write = Clock::now();
        bytes = bytes.subspan(n);
    }
    // Preserve the exact wire order, including partially sent Noise records.
    if (unsent.size() + bytes.size() > 256 << 10) return drop("send-queue-full");
    if (!bytes.empty()) append(unsent, bytes);
    return true;
}

bool PeerSocket::drain() {
    Data bytes;
    bytes.swap(unsent);
    writing = queued_write;
    bool ok = send_raw(bytes);
    writing.reset();
    if (queued_write && unsent.empty()) {
        if (ok && queued_write->complete) queued_write->report(fd);
        queued_write.reset();
    }
    if (vote_wait != Clock::time_point{} && unsent.size() < bytes.size()) vote_wait = last_write;
    return ok;
}

// Whether next_frame can read a frame without waiting. It refuses a longer one by its header.
bool PeerSocket::frame_whole() const {
    const auto plain = Bytes(pending).subspan(offset);
    return plain.size() >= 12 && plain.size() >= frame_size(plain);
}

// Takes what has arrived of one frame, and waits for nothing.
bool PeerSocket::take_frame() {
    if (offset == pending.size()) {
        pending.clear();
        offset = 0;
    }
    while (!frame_whole()) {
        const auto have = pending.size() - offset;
        auto& into = encrypted ? record : pending;
        const auto old = into.size();
        const auto n = encrypted ? missing() : (have < 12 ? 12 : frame_size(Bytes(pending).subspan(offset))) - have;
        into.resize(old + n);
        const auto got = recv(fd, into.data() + old, n, MSG_DONTWAIT);
        const auto error = errno;
        into.resize(old + std::max<ssize_t>(got, 0));
        if (got < 0 && error == EINTR) continue;
        if (got < 0 && (error == EAGAIN || error == EWOULDBLOCK)) {
            if (frame_since == Clock::time_point{} && (have || !record.empty())) frame_since = Clock::now();
            return false;
        }
        if (got <= 0) return drop(got ? "recv" : "eof");
        if (encrypted && !missing()) {
            const auto packet = std::move(record);
            record.clear();
            if (!open_record(Bytes(packet).subspan(2))) return false;
        }
    }
    frame_since = {};
    return true;
}

bool PeerSocket::read_raw(std::span<unsigned char> bytes) {
    while (!bytes.empty()) {
        const auto start = reading ? round_ns() : 0;
        if (read_until != Clock::time_point::max()) {
            // The rest of a frame. Without it the record order is lost, so the connection goes.
            pollfd input{fd, POLLIN, 0};
            auto ready = poll(&input, 1, milliseconds_to(std::min(read_until, Clock::now() + frame_limit)));
            if (ready < 0 && errno == EINTR) continue;
            if (ready <= 0) return drop("recv");
        }
        auto n = recv(fd, bytes.data(), bytes.size(), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return drop(n ? "recv" : "eof");
        if (reading) {
            reading->last = round_ns();
            if (!reading->first) reading->first = reading->last;
            reading->wait += reading->last - start;
        }
        bytes = bytes.subspan(n);
    }
    return true;
}

namespace {
enum : unsigned char { data = 0, update = 1, ping = 2 };
enum : unsigned char { syn = 1, ack = 2, fin = 4, reset = 8 };

bool answer_status(PeerStream& reply, Bytes request, Bytes local);
Data read_push(Bytes request, const Hash& genesis);
Data answer_blocks(const PeerSocket::Lookup& lookup, Bytes request, const Hash& genesis, bool by_hash,
                   uint64_t& next, uint64_t& left, BodyWrite* timing);
Data answer_one(const PeerSocket::Lookup& lookup, const Hash& genesis, const Hash* hash, uint64_t& next, uint64_t& left, BodyWrite* timing);
void append_body(Data& request, const Hash& genesis, Bytes block);
Data answer_proof(PeerSocket& socket, Bytes request);
void put_length(Data& out, size_t n);

bool send_header(PeerSocket& socket, unsigned char kind, unsigned char flags, uint32_t id, uint32_t value) {
    if (id && !(id = socket.stream_id(id))) return false;
    uint32_t words[]{htonl((uint32_t(kind) << 16) | flags), htonl(id), htonl(value)};
    return socket.send_all({reinterpret_cast<const unsigned char*>(words), sizeof words});
}
}

bool PeerStream::write(Bytes bytes, bool finish) {
    // A fast peer may have closed after queuing its reply. Still read and verify it.
    if (!id) return socket.send_all(bytes) && (!finish || !shutdown(socket.fd, SHUT_WR) || errno == ENOTCONN);
    do {
        if (!credit && !bytes.empty() && !next_frame(true)) return false;
        auto part = bytes.first(std::min<size_t>({credit, bytes.size(), 256 << 10}));
        bytes = bytes.subspan(part.size());
        if (!send_header(socket, data, finish && bytes.empty() ? fin : 0, id, part.size()) ||
            !socket.send_all(part)) return false;
        credit -= part.size();
    } while (!bytes.empty());
    return true;
}

void PeerSocket::next_body(Inbound& slot, bool shared) {
    if (!slot.built && slot.range && decided && committed_height && slot.next_block <= committed_height().value_or(0))
        slot.built = std::make_shared<std::future<Data>>(std::async(std::launch::async,
            [read = decided, genesis = *gossip_genesis, number = slot.next_block] {
                Data body;
                try {
                    const auto block = read(number);
                    if (!block.empty() && block.size() <= 64 << 20) append_body(body, genesis, block);
                } catch (const std::exception& e) { // It costs the peer its answer, and never the voter its round.
                    node_log() << "Cannot read block " << number << " for a peer: " << e.what() << '\n';
                    body.clear();
                }
                return body;
            }));
    if (slot.built) {
        if (shared && slot.building()) return;
        slot.request = slot.built->get();
        slot.built.reset();
        if (!slot.request.empty()) {
            ++slot.next_block;
            --slot.left;
        }
    }
    if (slot.request.empty())
        slot.request = answer_one(slot.headers ? lookup_header : lookup, *gossip_genesis, nullptr, slot.next_block, slot.left, nullptr);
    slot.space->shrink(slot.request.capacity());
}

// Return to the shared reader at zero credit. Keep only one encoded body per request.
bool PeerSocket::flush_blocks(Inbound& slot, bool shared, size_t fragment) {
    const bool gossip = slot.id == gossip_out;
    while (slot.credit) {
        if (!gossip && slot.outgoing && !slot.sent && !send_header(*this, update, syn, slot.id, 0)) return false;
        if (slot.left && slot.request.empty()) {
            if (!reserve(slot, shared)) break;
            next_body(slot, shared);
            if (slot.request.empty()) break;
        }
        Bytes payload = slot.outgoing ? *slot.outgoing : slot.request;
        auto n = std::min<size_t>({slot.credit, payload.size() - slot.sent, shared ? fragment : 262144u});
        bool last = !slot.left && slot.sent + n == payload.size();
        writing = slot.timing;
        const bool sent = send_header(*this, data, last && !gossip ? fin : 0, slot.id, n) &&
                          send_all(payload.subspan(slot.sent, n));
        writing.reset();
        if (!sent) return false;
        if (slot.timing) {
            slot.timing->complete = last;
            if (!unsent.empty()) queued_write = slot.timing;
            else if (last) slot.timing->report(fd);
        }
        slot.credit -= n;
        if (gossip && vote_wait != Clock::time_point{}) vote_wait = Clock::now();
        if (last) {
            if (gossip && slot.outgoing && !slot.request.empty()) {
                slot.outgoing.reset();
                slot.space.reset();
                slot.sent = 0;
                slot.progress = Clock::now();
            } else {
                auto remaining = slot.credit;
                slot = {};
                if (gossip) slot.credit = remaining;
            }
            break;
        }
        slot.sent += n;
        if (slot.left && slot.sent == slot.request.size()) {
            Data{}.swap(slot.request);
            slot.sent = 0;
            slot.space.reset();
            if (slot.credit && shared) reserve(slot, true);
        }
        slot.progress = Clock::now();
        if (shared) break;
    }
    return true;
}

// A synchronous reader can grant its own stream. Shared readers grant in arrival order.
bool PeerSocket::reserve(Inbound& slot, bool shared) {
    if (slot.space) return true;
    if (!slot.waiting) slot.queued = Clock::now();
    slot.waiting = true;
    if (shared || std::ranges::any_of(std::span(inbound).first(4), [&](const auto& s) {
            return s.space && s.push == slot.push;
        })) return false;
    slot.space = BlockSpace::take(slot.push ? receive_space : reply_space);
    if (!slot.space) return false;
    slot.waiting = false;
    slot.granted = Clock::now();
    return true;
}

bool PeerSocket::schedule(std::span<const std::reference_wrapper<PeerSocket>> peers,
                          Clock::time_point now, Clock::time_point& wake) {
    using namespace std::chrono_literals;
    PeerSocket *reader = nullptr, *owner = nullptr;
    Inbound *next = nullptr, *oldest = nullptr, *blocking = nullptr;
    size_t reclaimable = 0;
    for (PeerSocket& peer : peers) {
        if (peer.disconnected) continue;
        if (peer.cached) reclaimable += peer.cached->size();
        for (bool push : {false, true}) {
            Inbound *held = nullptr, *pending = nullptr;
            for (auto& slot : std::span(peer.inbound).first(4)) {
                if (slot.push != push) continue;
                if (slot.space) held = &slot;
                if (slot.waiting && (!pending || slot.queued < pending->queued)) pending = &slot;
            }
            if (held && (!oldest || held->granted < oldest->granted)) {
                oldest = held;
                owner = &peer;
            }
            // A request behind its own active stream cannot hold up a different peer.
            if (pending && (!next || (!held && blocking) ||
                            (bool(held) == bool(blocking) && pending->queued < next->queued))) {
                reader = &peer;
                next = pending;
                blocking = held;
            }
        }
    }
    if (!next) return true;
    const auto need = next->push ? receive_space : reply_space;
    if (!blocking && available < need && available + reclaimable >= need) {
        for (PeerSocket& peer : peers) {
            if (available >= need) break;
            if (!peer.cached || peer.disconnected) continue;
            Data{}.swap(peer.pushed);
            peer.cached.reset();
        }
    }
    if (!blocking && (next->space = BlockSpace::take(need))) {
        next->granted = now;
        wake = now;
        if (next->left) reader->next_body(*next, true);
        else if (!reader->respond(next->id, next->push && !next->finished ? 0 : fin, {}, 0, true))
            return reader->drop("body-write");
        next->waiting = false;
        return true;
    }
    // Only contention limits the lease. Window updates and individual bytes do not renew it.
    if (blocking) { oldest = blocking; owner = reader; }
    if (oldest && now >= oldest->granted + 5s) {
        if (!send_header(*owner, update, reset, oldest->id, 0)) return owner->drop("body-reset");
        *oldest = {};
        wake = now;
    } else wake = std::min(wake, now + 20ms);
    return true;
}

static Data answer_frames(Feed& feed, Bytes hashes) {
    if (hashes.empty() || hashes.size() % 32) return {};
    Data reply;
    while (!hashes.empty()) {
        auto part = feed.find_frame(hashes.first(32));
        if (!part) return Data(4);
        auto at = reply.size();
        reply.resize(at + 4);
        boost::endian::store_little_u32(reply.data() + at, part->size());
        append(reply, *part);
        hashes = hashes.subspan(32);
    }
    return reply;
}

bool PeerSocket::respond(uint32_t stream, unsigned flags, Bytes bytes, uint32_t increase, bool shared) {
    auto slots = std::span(inbound).first(gossip_genesis ? 4 : 2);
    auto slot = std::ranges::find(slots, stream, &Inbound::id);
    if (stream == gossip_in && (flags & (reset | fin))) return drop("gossip-closed");
    if (flags & reset) {
        if (slot != slots.end()) *slot = {};
        return true;
    }
    if (flags & syn) {
        if (slot != slots.end()) return false;
        slot = std::ranges::find(slots, 0u, &Inbound::id);
        if (slot == slots.end()) return send_header(*this, update, reset, stream, 0);
        slot->id = stream;
        if (!send_header(*this, update, ack, stream, 0)) return false;
    }
    if (slot == slots.end()) return true;
    auto reject = [&] {
        *slot = {};
        return send_header(*this, update, reset, stream, 0);
    };
    if (increase > UINT32_MAX - slot->credit) return reject();
    slot->credit += increase;
    if (slot->progress != Clock::time_point{})
        return bytes.empty() && !flags ? shared || flush_blocks(*slot, false) : reject();
    constexpr std::string_view hello = "\x13/multistream/1.0.0\n";
    constexpr std::string_view identify = "\x0f/ipfs/id/1.0.0\n";
    constexpr std::string_view status = "\x19/rpc/status/1/ssz_snappy\n";
    constexpr std::string_view mesh = "\x0f/meshsub/1.2.0\n";
    constexpr std::string_view push = "\x1d/rpc/block_push/1/ssz_snappy\n";
    constexpr std::string_view headers = "\x14/rpc/test_headers/1\n";
    constexpr std::string_view frames = "\x13/rpc/feed_frames/1\n";
    constexpr std::string_view by_hash = "\x20/rpc/block_by_hash/1/ssz_snappy\n";
    constexpr std::string_view cert = "\x1c/rpc/view_cert/1/ssz_snappy\n";
    constexpr std::string_view range = "\x22/rpc/bodies_by_range/1/ssz_snappy\n";
    PeerStream reply(*this, stream);
    auto& matched = slot->matched;
    while (!bytes.empty()) {
        if (matched == hello.size()) slot->status = bytes.front() == status.front();
        if (gossip_genesis && matched == hello.size() && bytes.front() == push.front()) {
            if (header_vote || std::ranges::any_of(slots, &Inbound::push)) return reject();
            slot->push = true;
        }
        if (lookup && gossip_genesis && matched == hello.size()) {
            slot->headers = lookup_header && bytes.front() == headers.front();
            slot->frames = frame_feed && bytes.front() == frames.front();
            slot->cert = view_proof && bytes.front() == cert.front();
            slot->by_hash = !header_vote && bytes.front() == by_hash.front();
            slot->range = !header_vote && bytes.front() == range.front();
        }
        bool first = matched < hello.size();
        // Identify and meshsub share the length and leading slash.
        if (gossip_genesis && matched == hello.size() + 2 && bytes.front() == 'm') slot->mesh = true;
        auto line = first ? hello : slot->headers ? headers : slot->frames ? frames : slot->cert ? cert : slot->by_hash ? by_hash : slot->range ? range :
                    slot->push ? push : slot->status ? status : slot->mesh ? mesh : identify;
        auto pos = first ? matched : matched - hello.size();
        if (pos == line.size()) break;
        if (slot->mesh && pos == mesh.find('2') && bytes.front() == '3') slot->unsupported = true;
        else if (bytes.front() != line[pos]) return reject();
        bytes = bytes.subspan(1);
        ++matched;
        // Let a peer offering meshsub 1.3 retry 1.2 on this stream.
        if (pos + 1 == line.size() && slot->unsupported) {
            if (!reply.write(Data{3, 'n', 'a', '\n'})) return false;
            matched = hello.size();
            slot->mesh = slot->unsupported = false;
            continue;
        }
        if (pos + 1 == line.size() && !reply.write({reinterpret_cast<const unsigned char*>(line.data()), line.size()}))
            return false;
    }
    if (slot->by_hash || slot->range || slot->cert || slot->frames || slot->headers) {
        if (matched != hello.size() + (slot->headers ? headers : slot->frames ? frames : slot->cert ? cert : slot->by_hash ? by_hash : range).size()) return !(flags & fin) || reject();
        if (slot->request.size() + bytes.size() > 512) return reject();
        append(slot->request, bytes);
        if (!(flags & fin)) return true;
        auto now = Clock::now();
        if (now >= refill) {
            refill = now + std::chrono::seconds(1);
            requests = 8;
        }
        if (!slot->waiting) {
            if (!requests || (slot->cert && now < proof_refill)) return reject();
            --requests;
        }
        if (slot->by_hash && round_timing() && !slot->timing)
            slot->timing = std::make_shared<BodyWrite>(BodyWrite{stream, round_ns()});
        // One lookup and one framed reply. Each range body gets a fresh reservation.
        if (!slot->cert && !reserve(*slot, shared)) return true;
        if (slot->cert) proof_refill = now + std::chrono::seconds(1);
        auto response = slot->frames ? answer_frames(*frame_feed, slot->request) :
                        slot->cert ? answer_proof(*this, slot->request) :
                        answer_blocks(slot->headers ? lookup_header : lookup, slot->request, *gossip_genesis,
                                      slot->by_hash || (slot->headers && slot->request.size() == 32),
                                      slot->next_block, slot->left, slot->timing.get());
        if (slot->timing) {
            slot->timing->built = round_ns();
            slot->timing->bytes = response.size();
        }
        if (response.empty()) return reject();
        if (slot->space) slot->space->shrink(response.capacity());
        slot->credit -= matched;
        slot->request = std::move(response);
        slot->progress = now;
        return shared || flush_blocks(*slot, false);
    }
    if (matched != hello.size() + (slot->push ? push : slot->status ? status : identify).size())
        return !(flags & fin) || reject();
    if (slot->push) {
        // Same compressed budget as read_chunk, plus digest, optional code and framing.
        constexpr size_t wire_limit = (128 << 20) + 65536 + 19;
        auto needed = slot->request.size() + bytes.size();
        if (needed > wire_limit) return reject();
        if (needed > slot->request.capacity() && needed > wire_limit / 2) slot->request.reserve(wire_limit);
        append(slot->request, bytes);
        slot->finished = slot->finished || (flags & fin);
        if (!slot->space && (slot->finished || slot->request.size() >= 128 << 10)) {
            // Withhold new window credit until both the wire data and decoded block fit.
            if (!reserve(*slot, shared)) {
                slot->consumed += bytes.size();
                return slot->request.size() <= 256 << 10 || reject();
            }
        }
        if (slot->finished) {
            auto block = read_push(slot->request, *gossip_genesis);
            auto header = block_header(block);
            if (!header) return reject();
            pushed_hash = header->hash;
            pushed = std::move(block);
            Data{}.swap(slot->request);
            cached = std::move(slot->space);
            cached->shrink(pushed.capacity());
            *slot = {};
            return reply.write(Data{0}, true);
        }
    }
    if (slot->mesh) {
        if ((flags & fin) || (gossip_in && gossip_in != stream)) return drop("gossip-stream");
        gossip_in = stream;
        if (incoming.size() + bytes.size() > 2 << 20) return drop("gossip-buffer-full");
        append(incoming, bytes);
        if (!scan_controls()) return drop("gossip-control");
    }
    if (slot->mesh || slot->push) {
        slot->consumed += bytes.size();
        if (slot->consumed < 128 << 10) return true;
        auto count = slot->consumed;
        slot->consumed = 0;
        return send_header(*this, update, 0, stream, count);
    }
    if (slot->status) {
        if (slot->request.size() + bytes.size() > 1024) return reject();
        append(slot->request, bytes);
        if (!(flags & fin)) return true;
        if (committed_height && local_status.size() == 72) {
            auto tip = committed_height();
            if (!tip) return reject();
            boost::endian::store_little_u64(local_status.data() + 64, *tip);
        }
        bool ok = answer_status(reply, slot->request, local_status);
        *slot = {};
        return ok;
    }
    if (!bytes.empty()) return reject();
    *slot = {};
    Data info = identity_field;
    auto field = [&](unsigned char tag, std::string_view text) {
        info.push_back(tag);
        info.push_back(text.size());
        info.insert(info.end(), text.begin(), text.end());
    };
    field(26, "/ipfs/id/1.0.0");
    field(26, "/rpc/status/1/ssz_snappy");
    if (gossip_genesis) {
        field(26, "/meshsub/1.2.0");
        field(26, "/rpc/block_push/1/ssz_snappy");
        field(26, "/rpc/block_by_hash/1/ssz_snappy");
        field(26, "/rpc/bodies_by_range/1/ssz_snappy");
    }
    field(42, "/n42/1.0.0");
    field(50, "n42-c");
    Data message;
    put_length(message, info.size());
    append(message, info);
    return reply.write(message, true);
}

bool PeerStream::receive(std::span<unsigned char> bytes) {
    socket.read_until = deadline == PeerSocket::Clock::time_point::max() ? last : std::max(deadline, last);
    const bool ok = socket.receive(bytes);
    socket.read_until = PeerSocket::Clock::time_point::max();
    return ok;
}

bool PeerStream::next_frame(bool await_credit) {
    constexpr uint32_t window = 256 << 10;
    if (remaining || ended || failed) return !await_credit && !failed;
    failed = true;
    if (consumed >= window / 2) {
        if (!send_header(socket, update, 0, id, consumed)) return false;
        consumed = 0;
    }
    // Bound control traffic between data frames. Never treat transport EOF as FIN.
    unsigned inbound_frames = 0;
    for (int i = 0; i < 128; ++i) {
        // Yield between yamux frames while collecting gossip, keeping the same limits.
        if (!id && (i || inbound_frames)) {
            // A peer can serve many views without sending us a gossip publication.
            auto now = PeerSocket::Clock::now();
            if (now >= socket.frame_reset) {
                socket.frame_reset = now + std::chrono::seconds(1);
                socket.controls = socket.pushes = 0;
            }
            socket.pushes += inbound_frames;
            socket.controls += i;
            if (socket.pushes > 16384) return socket.drop("yamux-data-limit");
            if (socket.controls >= 128) return socket.drop("yamux-control-limit");
            return true;
        }
        // Between frames, a late answer costs only this stream. Gossip takes only frames that are here.
        if (id) {
            const bool open = deadline == PeerSocket::Clock::time_point::max();
            const bool buffered = socket.offset != socket.pending.size();
            pollfd input{socket.fd, POLLIN, 0};
            int ready;
            do {
                const auto now = PeerSocket::Clock::now();
                const auto end = open ? last : deadline;
                ready = now >= end ? 0 : buffered ? 1 :
                    poll(&input, 1, milliseconds_to(bounded ? end : std::min(end, now + PeerSocket::frame_limit)));
            } while (ready < 0 && errno == EINTR);
            if (ready <= 0) {
                if (open || PeerSocket::Clock::now() < deadline) return socket.drop("recv");
                abandon();
                return false;
            }
        }
        uint32_t words[3];
        if (!receive({reinterpret_cast<unsigned char*>(words), sizeof words})) return false;
        auto tag = ntohl(words[0]), stream = socket.stream_id(ntohl(words[1])), value = ntohl(words[2]);
        auto kind = tag >> 16, flags = tag & 0xffff;
        if (kind == ping && !stream && flags == syn) {
            if (!send_header(socket, ping, ack, 0, value)) return false;
            continue;
        }
        if (kind == 3 && !stream) return socket.drop("yamux-goaway code=" + std::to_string(value));
        if (kind > update || !stream || flags > 15)
            return socket.drop("yamux-header kind=" + std::to_string(kind) + " flags=" + std::to_string(flags) +
                               " stream=" + std::to_string(ntohl(words[1])));
        if (!(stream & 1)) {
            if (kind == data && value > window) return socket.drop("yamux-window");
            Data payload(kind == data ? value : 0);
            if (!receive(payload)) return false;
            if (!socket.respond(stream, flags, payload, kind == update ? value : 0, !id))
                return socket.drop("yamux-respond stream=" + std::to_string(ntohl(words[1])));
            // A relayed frame can be consumed immediately without growing incoming.
            const bool gossip = stream == socket.gossip_in && !payload.empty();
            if (!id && gossip) {
                socket.controls = socket.pushes = 0;
                return true;
            }
            // Interleaved gossip and block bodies share a data frame budget, separate from controls.
            if ((kind == update && value) || gossip ||
                (!payload.empty() && std::ranges::any_of(socket.inbound, [&](const auto& slot) {
                    return slot.id == stream && slot.push;
                }))) {
                if (++inbound_frames > 16384) return socket.drop("yamux-data-limit");
                --i;
            }
            continue;
        }
        if (stream == socket.gossip_out) {
            auto& available = socket.gossip_writer().credit;
            if (kind != update || flags || value > UINT32_MAX - available) return socket.drop("gossip-credit");
            available += value;
            if (value && socket.gossip_writer().id) {
                if (++inbound_frames > 16384) return socket.drop("yamux-data-limit");
                --i;
            }
            continue;
        }
        auto& push = socket.push_writer();
        if (stream == push.id) {
            if (flags & (reset | fin)) push = {};
            else if (kind == update) {
                if (value > UINT32_MAX - push.credit) return socket.drop("push-credit");
                push.credit += value;
                if (value) {
                    if (++inbound_frames > 16384) return socket.drop("yamux-data-limit");
                    --i;
                }
            }
        }
        if (!id || stream < id) {
            // The rest of an abandoned reply can arrive after we stop reading its stream.
            if (kind == data) {
                if (value > window) return socket.drop("late-window");
                Data late(value);
                if (!receive(late)) return false;
            }
            continue;
        }
        if (stream == id && flags == reset && (kind == update || !value)) refused = true;
        if (stream != id || (flags & (syn | reset))) return false;
        if (kind == update) {
            if (value > UINT32_MAX - credit) return false;
            credit += value;
            if (await_credit && credit && !(flags & fin)) { failed = false; return true; }
        } else {
            if (value > window - consumed) return false;
            remaining = value;
            consumed += value;
        }
        ended = flags & fin;
        if (remaining || ended) {
            if (await_credit) return false;
            failed = false;
            return true;
        }
    }
    return false;
}

bool PeerStream::read(std::span<unsigned char> bytes) {
    if (!id) return receive(bytes);
    while (!bytes.empty()) {
        if (!next_frame() || !remaining) return false;
        auto n = std::min<size_t>(remaining, bytes.size());
        if (!receive(bytes.first(n))) return false;
        remaining -= n;
        bytes = bytes.subspan(n);
    }
    return true;
}

static Data protocol_line(std::string_view name) {
    Data message{static_cast<unsigned char>(name.size() + 1)};
    message.insert(message.end(), name.begin(), name.end());
    message.push_back('\n');
    return message;
}

bool PeerStream::negotiate(std::string_view protocol) {
    if (id && !send_header(socket, update, syn, id, 0)) return false;
    for (auto line : {std::string_view("/multistream/1.0.0"), protocol}) {
        const auto message = protocol_line(line);
        unsigned char length;
        bool echo_only = !id && socket.responder;
        if ((!echo_only && !write(message)) || !read({&length, 1}) || length != message.front()) return false;
        Data echo(length);
        if (!read(echo) || !std::equal(echo.begin(), echo.end(), message.begin() + 1)) return false;
        if (echo_only && !write(message)) return false;
    }
    return true;
}

namespace {
#ifdef __x86_64__
__attribute__((target("sse4.2"))) uint32_t fast_crc(Bytes data) {
    uint64_t crc = 0xffffffff;
    for (; data.size() >= 8; data = data.subspan(8)) crc = __builtin_ia32_crc32di(crc, boost::endian::load_little_u64(data.data()));
    for (auto byte : data) crc = __builtin_ia32_crc32qi(crc, byte);
    return ~uint32_t(crc);
}
#endif

uint32_t checksum(Bytes data) {
#ifdef __x86_64__
    if (__builtin_cpu_supports("sse4.2")) return std::rotr(fast_crc(data), 15) + 0xa282ead8u;
#endif
    boost::crc_optimal<32, 0x1edc6f41, 0xffffffff, 0xffffffff, true, true> crc;
    crc.process_bytes(data.data(), data.size());
    return std::rotr(uint32_t(crc.checksum()), 15) + 0xa282ead8u;
}

constexpr unsigned char magic[] = {0xff, 6, 0, 0, 's', 'N', 'a', 'P', 'p', 'Y'};

// Short RPC requests fit in one Snappy block with one-byte lengths and offsets.
Data frame(Bytes data) {
    Data block{static_cast<unsigned char>(data.size())};
    size_t start = 0;
    auto literal = [&](size_t end) {
        if (end == start) return;
        auto length = end - start;
        if (length > 60) block.push_back(60 << 2);
        block.push_back(length > 60 ? length - 1 : (length - 1) << 2);
        append(block, data.subspan(start, length));
    };
    // Match the Snappy encoder's increasing search stride on incompressible input.
    size_t stride = 32;
    std::vector<bool> visited(data.size());
    for (size_t i = 1; i + 15 <= data.size();) {
        size_t distance = 1;
        visited[i] = true;
        auto key = data.subspan(i, 4);
        while (distance <= i) {
            if (visited[i - distance] && std::equal(key.begin(), key.end(), data.begin() + i - distance)) break;
            ++distance;
        }
        if (distance > i) {
            i += stride++ >> 5;
            continue;
        }
        literal(i);
        size_t length = 4;
        while (i + length < data.size() && data[i + length] == data[i + length - distance]) ++length;
        while (length) {
            size_t part = length > 64 && length < 68 ? 60 : std::min<size_t>(length, 64);
            if (part < 12) {
                block.push_back(1 + ((part - 4) << 2));
                block.push_back(distance);
            } else {
                block.push_back(2 + ((part - 1) << 2));
                block.push_back(distance);
                block.push_back(0);
            }
            length -= part;
            i += part;
        }
        start = i;
        stride = 32;
    }
    literal(data.size());
    Data out{static_cast<unsigned char>(data.size())};
    append(out, magic);
    bool raw = block.size() >= data.size();
    out.push_back(raw);
    auto payload = raw ? data : Bytes(block);
    out.insert(out.end(), {static_cast<unsigned char>(payload.size() + 4), 0, 0});
    auto sum = checksum(data);
    for (int i = 0; i < 4; ++i) out.push_back(sum >> (8 * i));
    append(out, payload);
    return out;
}

uint32_t little(Bytes bytes) {
    uint32_t value = 0;
    for (size_t i = 0; i < bytes.size(); ++i) value |= uint32_t(bytes[i]) << (8 * i);
    return value;
}

// Both RPC lengths and Snappy block lengths fit in four base-128 digits.
size_t read_length(auto next, size_t limit) {
    size_t size = 0;
    for (unsigned shift = 0; shift < 28; shift += 7) {
        unsigned char byte;
        if (!next(byte)) return 0;
        size |= size_t(byte & 127) << shift;
        if (size > limit) return 0;
        if (!(byte & 128)) return shift && !byte ? 0 : size;
    }
    return 0;
}

bool decompress(Bytes in, Data& out, size_t limit) {
    auto size = read_length([&](unsigned char& byte) {
        if (in.empty()) return false;
        byte = in.front();
        in = in.subspan(1);
        return true;
    }, limit);
    if (!size) return false;
    while (!in.empty()) {
        unsigned tag = in[0], kind = tag & 3;
        in = in.subspan(1);
        if (!kind) {
            size_t length = tag >> 2;
            if (length >= 60) {
                size_t width = length - 59;
                if (in.size() < width) return false;
                length = little(in.first(width));
                in = in.subspan(width);
            }
            if (length >= size - out.size() || length >= in.size()) return false;
            append(out, in.first(length + 1));
            in = in.subspan(length + 1);
        } else {
            size_t width = 1u << (kind - 1);
            if (in.size() < width) return false;
            size_t distance = little(in.first(width));
            in = in.subspan(width);
            if (kind == 1) distance += (tag & 0xe0) << 3;
            size_t length = kind == 1 ? 4 + ((tag >> 2) & 7) : 1 + (tag >> 2);
            if (!distance || distance > out.size() || length > size - out.size()) return false;
            while (length--) out.push_back(out[out.size() - distance]);
        }
    }
    return out.size() == size;
}

constexpr size_t status_size = 72;
constexpr unsigned char offsets[] = {8, 0, 0, 0, 40, 0, 0, 0};

Data read_chunk(auto& stream, size_t limit, int64_t* unpack = nullptr) {
    auto size = read_length([&](unsigned char& byte) { return stream.read({&byte, 1}); }, limit);
    unsigned char prefix[sizeof magic];
    if (!size || !stream.read(prefix) || !std::ranges::equal(magic, prefix)) return {};
    size_t budget = 65536 + 2 * size;
    Data ssz;
    if (size > 32 << 20) ssz.reserve(size);
    while (ssz.size() < size) {
        unsigned char header[8];
        if (!stream.read(header) || header[0] > 1) return {};
        auto length = little(Bytes(header).subspan(1, 3));
        auto remaining = std::min<size_t>(65536, size - ssz.size());
        if (length <= 4 || length > 4 + 32 + remaining * 7 / 6 || length + 4 > budget) return {};
        budget -= length + 4;
        Data body(length - 4), decoded;
        if (!stream.read(body)) return {};
        const auto start = unpack ? round_ns() : 0;
        if (header[0]) decoded = std::move(body);
        else if (!decompress(body, decoded, remaining)) return {};
        if (decoded.size() > remaining ||
            checksum(decoded) != little(Bytes(header).last(4))) return {};
        append(ssz, decoded);
        if (unpack) *unpack += round_ns() - start;
    }
    return ssz;
}

bool same_chain(Bytes remote, Bytes local) {
    // Both offsets, the entire genesis hash and zero high limbs of the height.
    return remote.size() == status_size && local.size() == status_size &&
           std::ranges::equal(remote.first(64), local.first(64));
}

struct Reader {
    Bytes remaining;
    bool read(std::span<unsigned char> out) {
        if (remaining.size() < out.size()) return false;
        std::ranges::copy(remaining.first(out.size()), out.begin());
        remaining = remaining.subspan(out.size());
        return true;
    }
};

Data read_push(Bytes request, const Hash& genesis) {
    // N42-rs sends the digest directly. n42-ra includes the block response code.
    auto digest = Bytes(genesis).first(4);
    for (size_t skip : {0, 1}) {
        if (request.size() < skip + 4 || (skip && request.front()) ||
            !std::ranges::equal(request.subspan(skip, 4), digest)) continue;
        Reader input{request.subspan(skip + 4)};
        auto block = read_chunk(input, 64 << 20);
        if (!block.empty() && input.remaining.empty()) return block;
    }
    return {};
}

void append_chunk(Data& request, Bytes block) {
    put_length(request, block.size());
    append(request, magic);
    while (!block.empty()) {
        auto part = block.first(std::min<size_t>(65536, block.size()));
        request.push_back(1);
        for (int i = 0; i < 3; ++i) request.push_back((part.size() + 4) >> (8 * i));
        auto sum = checksum(part);
        for (int i = 0; i < 4; ++i) request.push_back(sum >> (8 * i));
        append(request, part);
        block = block.subspan(part.size());
    }
}

void append_body(Data& request, const Hash& genesis, Bytes block) {
    request.push_back(0);
    append(request, Bytes(genesis).first(4));
    append_chunk(request, block);
}

Data answer_proof(PeerSocket& socket, Bytes request) {
    Reader input{request};
    auto query = read_chunk(input, 8);
    if (query.size() != 8 || !input.remaining.empty()) return {};
    auto proof = socket.view_proof(boost::endian::load_little_u64(query.data()));
    if (!proof.kind) return Data{3}; // RESOURCE_UNAVAILABLE
    if (proof.bytes.empty() || proof.bytes.size() > 1329 - 37) return {};
    Data answer(37), response{0};
    answer[0] = proof.kind;
    boost::endian::store_little_u32(answer.data() + 33, proof.bytes.size());
    append(answer, proof.bytes);
    append_chunk(response, answer);
    return response;
}

Data answer_blocks(const PeerSocket::Lookup& lookup, Bytes request, const Hash& genesis, bool by_hash,
                   uint64_t& next, uint64_t& left, BodyWrite* timing) {
    Hash hash{};
    uint64_t start = 0, count = 1;
    if (by_hash) {
        if (request.size() != hash.size()) return {};
        std::ranges::copy(request, hash.begin());
    } else {
        using namespace boost::endian;
        Reader input{request};
        auto raw = read_chunk(input, 52);
        if (raw.size() != 52 || !input.remaining.empty() || load_little_u32(raw.data()) != 20 ||
            load_little_u64(raw.data() + 12) != 1 || std::ranges::any_of(Bytes(raw).subspan(20, 24), [](auto b) { return b != 0; })) return {};
        count = load_little_u64(raw.data() + 4);
        start = load_little_u64(raw.data() + 44);
        if (!start || !count || count > 1024 || start > UINT64_MAX - (count - 1)) return {};
    }
    next = start;
    left = count;
    return answer_one(lookup, genesis, by_hash ? &hash : nullptr, next, left, timing);
}

Data answer_one(const PeerSocket::Lookup& lookup, const Hash& genesis, const Hash* hash, uint64_t& next, uint64_t& left, BodyWrite* timing) {
    const auto started = timing ? round_ns() : 0;
    auto block = lookup(next++, hash);
    if (timing) timing->lookup = round_ns() - started;
    --left;
    Data response;
    if (block.empty() || block.size() > 64 << 20) {
        left = 0;
        response.push_back(3);
        append(response, frame(Data{'m','i','s','s'}));
    } else if (block.size() < 1 << 20) {
        response.reserve(block.size() + 16384);
        append_body(response, genesis, block);
    } else {
        // All peers ask for a new block at about the same time.
        static thread_local std::pair<Data, Data> last;
        const auto digest = Bytes(genesis).first(4);
        const auto start = timing ? round_ns() : 0;
        const bool hit = last.first == block && std::ranges::equal(Bytes(last.second).subspan(1, 4), digest);
        if (timing) timing->compare = round_ns() - start;
        if (!hit) {
            last.second.clear();
            append_body(last.second, genesis, block);
            last.first = std::move(block);
        }
        const auto copy = timing ? round_ns() : 0;
        response = last.second;
        if (timing) timing->cache_copy = round_ns() - copy;
    }
    return response;
}

bool answer_status(PeerStream& reply, Bytes request, Bytes local) {
    Reader input{request};
    if (!same_chain(read_chunk(input, status_size), local) || !input.remaining.empty()) return false;
    Data response{0};
    append(response, frame(local));
    return reply.write(response, true);
}
}

// E16 uses raw Snappy with no RPC framing. One literal suffices for small messages.
static constexpr size_t consensus_limit = 5 + 8192;

static Data raw_snappy(Bytes bare) {
    Data packet;
    put_length(packet, bare.size());
    const auto last = bare.size() - 1;
    if (last < 60) packet.push_back(last << 2);
    else {
        const size_t width = (std::bit_width(last) + 7) / 8;
        packet.push_back((59 + width) << 2);
        for (size_t i = 0; i < width; ++i) packet.push_back(last >> (8 * i));
    }
    append(packet, bare);
    return packet;
}

static constexpr size_t batch_bytes = 256 << 10, batch_count = 256;
static constexpr size_t most_transactions = 1 << 20, packet_cost = 64; // Waiting from one peer, in bytes.

Data encode_tx_gossip(std::span<const Data> transactions) {
    if (transactions.empty() || transactions.size() > batch_count) return {};
    Data fields;
    for (const auto& tx : transactions) {
        if (tx.empty() || tx.size() > batch_bytes - fields.size()) return {};
        append(fields, rlp(tx));
        if (fields.size() >= batch_bytes) return {};
    }
    Data body{0x7e};
    append(body, list(fields));
    return body.size() <= batch_bytes ? raw_snappy(body) : Data{};
}

std::vector<Data> decode_tx_gossip(Bytes packet) {
    Data body;
    if (!decompress(packet, body, batch_bytes) || body.empty()) return {};
    std::vector<Data> txs;
    if (body.front() != 0x7e) {
        txs.push_back(std::move(body));
        return txs;
    }
    Bytes input = Bytes(body).subspan(1);
    auto fields = take(input, true);
    if (!fields || !input.empty()) return {};
    while (!fields->empty()) {
        auto tx = take(*fields);
        if (!tx || tx->empty() || txs.size() == batch_count) return {};
        txs.emplace_back(tx->begin(), tx->end());
    }
    return txs;
}

Data encode_consensus_gossip(Bytes bare) {
    if (bare.empty() || bare.size() > consensus_limit) return {};
    return raw_snappy(bare);
}

Data decode_consensus_gossip(Bytes packet) {
    Data bare;
    if (!decompress(packet, bare, consensus_limit)) return {};
    return bare;
}

namespace {
const std::string_view header_topic = "/n42/test_headers/1";
const std::string_view decisions = "/n42/h2/4/ssz_snappy";

void put_length(Data& out, size_t n) {
    while (n >= 128) {
        out.push_back(n | 128);
        n >>= 7;
    }
    out.push_back(n);
}

void put_field(Data& out, unsigned char tag, Bytes value) {
    out.push_back(tag);
    put_length(out, value.size());
    append(out, value);
}

bool take_field(Bytes& input, unsigned char& tag, Bytes& value) {
    if (input.empty()) return false;
    tag = input.front();
    input = input.subspan(1);
    if (input.empty() || tag < 10 || (tag & 7) != 2 || tag >= 128) return false;
    bool empty = !input.front();
    auto n = read_length([&](unsigned char& byte) {
        if (input.empty()) return false;
        byte = input.front();
        input = input.subspan(1);
        return true;
    }, input.size());
    if ((!n && !empty) || n > input.size()) return false;
    value = input.first(n);
    input = input.subspan(n);
    return true;
}

bool read_prune(Bytes input, Bytes& topic, uint64_t& seconds) {
    while (!input.empty()) {
        if (input.front() == 24) { // uint64 backoff in seconds.
            input = input.subspan(1);
            seconds = 0;
            for (unsigned i = 0; ; ++i) {
                if (input.empty() || (i == 9 && input.front() > 1)) return false;
                auto byte = input.front();
                input = input.subspan(1);
                seconds |= uint64_t(byte & 127) << (7 * i);
                if (!(byte & 128)) break;
            }
            continue;
        }
        unsigned char tag;
        Bytes value;
        if (!take_field(input, tag, value)) return false;
        if (tag == 18) continue; // Ignore peer exchange records.
        if (tag != 10 || value.empty() || !topic.empty()) return false;
        topic = value;
    }
    return !topic.empty();
}
}

// Apply controls before delivering any publication, including during block lookup.
bool PeerSocket::scan_controls() {
    while (scanned < incoming.size()) {
        auto pos = scanned;
        bool partial = false;
        auto n = read_length([&](unsigned char& byte) {
            if (pos == incoming.size()) {
                partial = true;
                return false;
            }
            byte = incoming[pos++];
            return true;
        }, 1 << 20);
        if (!n) return partial;
        if (pos + n > incoming.size()) break;
        Bytes rpc = Bytes(incoming).subspan(pos, n);
        // The relay sends one frame per RPC. Drain it into the bounded route cache even
        // while another stream owns the reader. Leave manifests and votes in wire order. During a catch-up a manifest
        // outlives its frames, and many of them would fill the link: hold the newest ones, as many as blocks have room.
        if (frame_inbox) {
            Bytes rest = rpc, message, packet, topic;
            unsigned char tag;
            if (take_field(rest, tag, message) && tag == 18 && rest.empty() &&
                take_field(message, tag, packet) && tag == 18 && !packet.empty() &&
                take_field(message, tag, topic) && tag == 34 && message.empty() && std::ranges::equal(topic, frame_topic) &&
                (packet.front() < 0xc0 ? frame_inbox->accept(route, packet) : frame_inbox->newest_first.load())) {
                if (packet.front() >= 0xc0 && packet.size() <= 65536) {
                    if (manifests.size() == 4) manifests.pop_front();
                    manifests.emplace_back(packet.begin(), packet.end());
                }
                incoming.erase(incoming.begin() + scanned, incoming.begin() + pos + n);
                continue;
            }
        }
        while (!rpc.empty()) {
            unsigned char tag;
            Bytes control;
            if (!take_field(rpc, tag, control)) return false;
            if (tag == 10) {
                Bytes topic;
                auto sub = control;
                bool joined = false;
                while (!sub.empty()) {
                    if (sub.front() == 8 && sub.size() >= 2) {
                        joined = sub[1] == 1;
                        sub = sub.subspan(2);
                    } else if (!take_field(sub, tag, topic) || tag != 18) break;
                }
                if (std::ranges::equal(topic, block_topic)) wants_blocks = joined;
                if (push_headers && std::ranges::equal(topic, header_topic)) wants_headers = joined;
                continue;
            }
            if (tag != 26) continue;
            while (!control.empty()) {
                Bytes prune, topic;
                if (!take_field(control, tag, prune)) return false;
                if (tag != 34) continue;
                uint64_t seconds = 0;
                if (!read_prune(prune, topic, seconds)) return false;
                unsigned index = std::ranges::equal(topic, decisions) ? 1 :
                                 transactions && std::ranges::equal(topic, tx_topic) ? 2 : 0;
                if (!index && !std::ranges::equal(topic, consensus_topic)) continue;
                // Match n42-ra's default and one-hour cap. A second PRUNE can extend the wait.
                auto wait = std::chrono::seconds(seconds ? std::min<uint64_t>(seconds, 3600) : 60);
                retry[index] = std::max(retry[index], Clock::now() + wait);
            }
        }
        scanned = pos + n;
    }
    return true;
}

PeerSocket::PeerSocket(int socket, const Hash& genesis) : fd(socket), gossip_genesis(genesis) {
    std::string name = "/n42/";
    boost::algorithm::hex_lower(genesis.begin(), genesis.begin() + 4, std::back_inserter(name));
    auto frames = name + "/feed_frames/1";
    frame_topic.assign(frames.begin(), frames.end());
    auto blocks = name + "/block/ssz_snappy";
    block_topic.assign(blocks.begin(), blocks.end());
    auto tx = name + "/transaction_v2/ssz_snappy";
    tx_topic.assign(tx.begin(), tx.end());
    name += "/hotstuff_consensus/ssz_snappy";
    consensus_topic.assign(name.begin(), name.end());
}

bool PeerSocket::send_gossip(Bytes rpc) {
    Data frame;
    put_length(frame, rpc.size());
    append(frame, rpc);
    auto& writer = gossip_writer();
    // Never splice another RPC into a partially written block publication.
    if (writer.sent || !writer.request.empty() || frame.size() > writer.credit) {
        if (writer.request.size() + frame.size() > 65536) return drop("gossip-queue-full");
        if (!writer.id) {
            writer.id = gossip_out;
            writer.progress = Clock::now();
        }
        append(writer.request, frame);
        return true;
    }
    if (!gossip_out) return false;
    writer.credit -= frame.size();
    return PeerStream(*this, gossip_out).write(frame);
}

bool PeerSocket::subscribe(uint32_t stream, bool enable_transactions, uint64_t chain) {
    if (!gossip_genesis || gossip_out || !(stream & 1)) return false;
    PeerStream opened(*this, stream);
    if (!opened.negotiate("/meshsub/1.2.0")) return false;
    // On macOS MSG_DONTWAIT alone can still wait for SO_SNDTIMEO on a short write.
    timeval limit{0, 20000};
    if (setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit)) return false;
    const auto* enabled = std::getenv("N42_PUSH_HEADER");
    push_headers = chain == 1220 && enabled && std::string_view(enabled) == "1";
    transactions = enable_transactions;
    gossip_out = stream;
    gossip_writer().credit = opened.credit; // With what the peer granted when it took the stream.
    return graft(true, Clock::now());
}

bool PeerSocket::graft(bool subscribe, Clock::time_point now) {
    Data rpc, control;
    if (subscribe && header_vote && push_headers) {
        Data sub{8, 1};
        put_field(sub, 18, Data(header_topic.begin(), header_topic.end()));
        put_field(rpc, 10, sub);
    }
    for (unsigned index = 0; index < (transactions ? 3u : 2u); ++index) {
        if (!subscribe && retry[index] == Clock::time_point{}) continue;
        auto topic = index == 1 ? Data(decisions.begin(), decisions.end()) : index == 2 ? tx_topic : consensus_topic;
        if (subscribe) {
            Data sub{8, 1};
            put_field(sub, 18, topic);
            put_field(rpc, 10, sub);
        }
        if (retry[index] > now) continue;
        Data graft;
        put_field(graft, 10, topic);
        put_field(control, 26, graft);
    }
    if (!control.empty()) put_field(rpc, 26, control);
    if (!send_gossip(rpc)) return false;
    for (auto& due : retry)
        if (due <= now) due = {};
    return true;
}

static Data publication(Bytes topic, Bytes packet) {
    Data message, rpc, frame;
    put_field(message, 18, packet);
    put_field(message, 34, topic);
    put_field(rpc, 18, message);
    put_length(frame, rpc.size());
    append(frame, rpc);
    return frame;
}

static constexpr size_t relay_step = 64, relay_rate = 4096; // At once from all peers, and from one in a second.

// Do not recover transaction signers in the gossip reader.
void PeerSocket::relay_transactions(std::span<const std::reference_wrapper<PeerSocket>> peers,
                                    const std::function<PoolResult(Bytes)>& add) {
    const auto now = Clock::now();
    const size_t waiting = std::ranges::count_if(peers, [](PeerSocket& p) { return p.has_transactions(); });
    for (PeerSocket& source : peers) {
        if (!source.has_transactions()) continue;
        if (now >= source.tx_reset) {
            source.tx_reset = now + std::chrono::seconds(1);
            source.attempts = source.refused = 0;
        }
        std::vector<Data> accepted;
        size_t bytes = 0;
        auto pass_on = [&] {
            const auto encoded = encode_tx_gossip(accepted);
            if (!encoded.empty()) {
                const auto frame = publication(source.tx_topic, encoded);
                for (PeerSocket& peer : peers)
                    if (&peer != &source) peer.queue_transactions(frame);
            }
            accepted.clear();
            bytes = 0;
        };
        for (size_t budget = std::max<size_t>(1, relay_step / waiting); budget && source.attempts < relay_rate; --budget) {
            if (source.tx_left.empty()) {
                if (source.tx_in.empty()) break;
                std::ranges::move(decode_tx_gossip(source.tx_in.front()), std::back_inserter(source.tx_left));
                source.tx_bytes -= source.tx_in.front().size() + packet_cost;
                source.tx_in.pop_front();
            }
            // An empty one stands for a packet that no honest peer sends.
            auto tx = source.tx_left.empty() ? Data{} : std::move(source.tx_left.front());
            if (!source.tx_left.empty()) source.tx_left.pop_front();
            ++source.attempts;
            const auto result = tx.empty() ? PoolResult::invalid : add(tx);
            if (result == PoolResult::added) {
                if (bytes + tx.size() > batch_bytes / 2) pass_on();
                bytes += tx.size();
                accepted.push_back(std::move(tx));
            }
            // Used nonces and low prices come from honest peers too.
            else if (result == PoolResult::invalid && ++source.refused == 16) break;
        }
        if (source.refused >= 16) {
            source.tx_in.clear();
            source.tx_left.clear();
            source.tx_bytes = 0;
        }
        pass_on();
    }
}

void PeerSocket::queue_transactions(Bytes frame) {
    if (transactions && !disconnected && retry[2] == Clock::time_point{} && tx_out.size() + frame.size() <= 320 << 10)
        append(tx_out, frame);
}

void PeerSocket::publish_transactions(std::span<const std::reference_wrapper<PeerSocket>> peers,
                                      std::span<const Data> batch) {
    auto packet = encode_tx_gossip(batch);
    if (packet.empty() || peers.empty()) return;
    auto frame = publication(peers.front().get().tx_topic, packet);
    for (PeerSocket& peer : peers) peer.queue_transactions(frame);
}

bool PeerSocket::publish_vote(Bytes packet, bool decision, Bytes proposal) {
    if (!can_publish(decision) || packet.empty() || packet.size() > 65536) return false;
    Data message, rpc;
    if (wants_headers && lookup_header && !proposal.empty()) {
        auto fields = take(proposal, true);
        auto header = fields ? take(*fields, true) : std::nullopt;
        if (header && header->size() <= 8192) {
            put_field(message, 18, list(*header));
            put_field(message, 34, Data(header_topic.begin(), header_topic.end()));
            put_field(rpc, 18, message);
            message.clear();
        }
    }
    put_field(message, 18, packet);
    if (decision) put_field(message, 34, Data(decisions.begin(), decisions.end()));
    else put_field(message, 34, consensus_topic);
    put_field(rpc, 18, message);
    if (!send_gossip(rpc)) return false;
    if (vote_wait == Clock::time_point{} && (!unsent.empty() || !gossip_writer().request.empty()))
        vote_wait = Clock::now();
    return true;
}

// Transactions use tx_in. Within each publication quota, prefer work still waiting for its first reader.
void PeerSocket::defer(Publication item) {
    const bool returned = item.put_back;
    auto handled = [](const Publication& p) {
        return p.inspected_timeout && !p.held_view && !p.replay_after && !p.lacks_body;
    };
    if (std::ranges::count(deferred, returned, &Publication::put_back) == 32) {
        auto oldest = deferred.end(), victim = deferred.end();
        for (auto it = deferred.begin(); it != deferred.end(); ++it) {
            if (it->put_back != returned) continue;
            if (returned || oldest == deferred.end()) oldest = it;
            if (handled(*it) && (returned || victim == deferred.end())) victim = it;
        }
        if (victim == deferred.end() && handled(item)) return;
        deferred.erase(victim == deferred.end() ? oldest : victim);
        if (!returned) ++deferred_evictions;
    }
    deferred.insert(returned ? deferred.begin() : deferred.end(), std::move(item));
}

std::optional<PeerSocket::Publication> PeerSocket::next_publication(const Hash& genesis,
    const std::function<bool(const Publication&)>& accept) {
    auto peer = std::ref(*this);
    return next_from({&peer, 1}, genesis, accept);
}

void PeerSocket::read_beside() {
    PeerStream gossip(*this);
    const auto end = Clock::now() + std::chrono::milliseconds(500);
    gossip.limit(end, end);
    if (!gossip.next_frame()) drop("yamux");
}

PeerSocket::ReadAhead::ReadAhead(PeerSocket* peer, std::mutex* answering) {
    if (!peer || peer->disconnected) return;
    if (answering) work = std::unique_lock(*answering);
    reading = std::async(std::launch::async, [this, peer] {
        try {
            // The gossip that comes along waits for its reader. Read no more than it can hold.
            while (!stop && !peer->disconnected && peer->incoming.size() <= 1 << 20) {
                pollfd input{peer->fd, POLLIN, 0};
                if (peer->offset == peer->pending.size() && poll(&input, 1, 1) <= 0) continue;
                peer->read_beside();
            }
        } catch (const std::exception&) { peer->drop("read-ahead"); }
    });
}

PeerSocket::ReadAhead::~ReadAhead() {
    stop = true;
    if (work) work.unlock();
    if (reading.valid()) reading.get();
}

std::optional<PeerSocket::Publication> PeerSocket::next_from(
    std::span<const std::reference_wrapper<PeerSocket>> peers, const Hash& genesis,
    const std::function<bool(const Publication&)>& accept) {
    if (peers.empty()) return {};
    bool parallel = peers.front().get().parallel_bodies && peers.size() > 1;
    std::vector<pollfd> sockets;
    int timeout = -1;
    for (PeerSocket& peer : peers) {
        if (!peer.gossip_out || peer.gossip_genesis != genesis) return {};
        if (parallel && std::ranges::find(sockets, peer.fd, &pollfd::fd) != sockets.end()) parallel = false;
        sockets.push_back({peer.fd, POLLIN, 0});
        // poll does not honor SO_RCVTIMEO. Use the shortest configured idle timeout.
        timeval limit{};
        socklen_t size = sizeof limit;
        if (getsockopt(peer.fd, SOL_SOCKET, SO_RCVTIMEO, &limit, &size)) return {};
        if (limit.tv_sec || limit.tv_usec) {
            auto ms = std::min<int64_t>(limit.tv_sec, INT_MAX) * 1000 + (limit.tv_usec + 999) / 1000;
            timeout = std::min<int64_t>(timeout < 0 ? INT_MAX : timeout, ms);
        }
    }
    auto& timer = peers.front().get();
    timer.expired = false;
    // A vote or a frame waits only while this loop runs, not while the caller executes a block.
    struct Pause {
        std::span<const std::reference_wrapper<PeerSocket>> peers;
        explicit Pause(std::span<const std::reference_wrapper<PeerSocket>> all) : peers(all) {
            for (PeerSocket& peer : peers)
                for (auto* since : {&peer.vote_wait, &peer.frame_since})
                    if (*since != Clock::time_point{}) *since += Clock::now() - std::max(*since, peer.paused);
        }
        ~Pause() { for (PeerSocket& peer : peers) peer.paused = Clock::now(); }
    } pause{peers};
    bool check_queue = true;
    // The caller drops only the failed route.
    auto fail = [](PeerSocket& peer, const char* reason) {
        peer.drop(reason);
        return std::nullopt;
    };
    // A worker borrows one socket until the next poll. Only already encoded replies
    // may leave the reader thread. In particular, range lookups stay serialized.
    struct Sender {
        std::binary_semaphore start{0}, done{0};
        PeerSocket* peer{};
        Inbound* slot{};
        std::exception_ptr error;
        std::jthread thread{[this] {
            for (;;) {
                start.acquire();
                if (!peer) return;
                try {
                    if (!peer->flush_blocks(*slot, true, 128 << 10)) peer->drop("body-write");
                } catch (...) { error = std::current_exception(); }
                done.release();
            }
        }};
        ~Sender() { peer = nullptr; start.release(); }
    };
    std::array<std::unique_ptr<Sender>, 6> senders;
    auto ready_slot = [](const Inbound& slot) { return slot.can_send(); };
    auto idle = Clock::now();
    auto relay_at = idle + std::chrono::milliseconds(100);
    for (;;) {
        auto now = Clock::now();
        if (now >= timer.deadline) {
            timer.expired = true;
            return {};
        }
        auto wake = Clock::time_point::max();
        if (timer.local_transactions) {
            if (now >= relay_at) {
                timer.local_transactions();
                relay_at = now + std::chrono::milliseconds(100);
            }
            wake = relay_at;
        }
        if (!schedule(peers, now, wake)) return {};
        bool active = false;
        for (size_t i = 0; i < peers.size(); ++i) {
            PeerSocket& peer = peers[i];
            if (peer.disconnected) {
                sockets[i].fd = -1;
                continue;
            }
            sockets[i].events = POLLIN;
            if (peer.pending_push && peer.lookup && available >= reply_space) {
                auto hash = *peer.pending_push;
                peer.pending_push.reset();
                auto body = peer.lookup(0, &hash);
                PeerSocket::queue_push(peers.subspan(i, 1), peer.pending_stream, genesis, body);
            }
            if (peer.pending_push) wake = std::min(wake, now + std::chrono::milliseconds(20));
            auto& writer = peer.gossip_writer();
            if (!writer.id && peer.frame_feed && writer.credit && peer.unsent.empty()) {
                const auto from = peer.frame_cursor;
                auto part = peer.frame_feed->next_frame(peer.frame_cursor);
                if (const auto skipped = peer.frame_cursor - from - bool(part); skipped && from) // A new route starts at the oldest.
                    node_log() << "Skipped " << skipped << " frames for a slow route fd=" << peer.fd << '\n';
                if (part) {
                    writer.id = peer.gossip_out;
                    writer.outgoing = std::make_shared<Data>(publication(peer.frame_topic, *part));
                    writer.progress = now;
                } else wake = std::min(wake, now + std::chrono::milliseconds(2));
            }
            if (!writer.id && !peer.tx_out.empty()) {
                if (peer.retry[2] == Clock::time_point{}) {
                    writer.id = peer.gossip_out;
                    writer.outgoing = std::make_shared<Data>(std::move(peer.tx_out));
                    writer.progress = now;
                }
                peer.tx_out.clear();
            }
            auto& push = peer.push_writer();
            if (push.id && !push.credit) {
                auto due = push.progress + std::chrono::seconds(5);
                if (now >= due) {
                    if (!send_header(peer, update, reset, push.id, 0)) return fail(peer, "push-reset");
                    push = {};
                } else wake = std::min(wake, due);
            }
            if (peer.vote_wait != Clock::time_point{}) {
                if (peer.unsent.empty() && writer.request.empty()) peer.vote_wait = {};
                else {
                    auto due = peer.vote_wait + std::chrono::seconds(5);
                    if (now >= due) {
                        peer.drop("vote-stalled");
                        sockets[i].fd = -1;
                        continue;
                    }
                    wake = std::min(wake, due);
                }
            }
            if (peer.frame_since != Clock::time_point{}) {
                auto due = peer.frame_since + PeerSocket::frame_limit;
                if (now >= due) {
                    peer.drop("frame-stalled");
                    sockets[i].fd = -1;
                    continue;
                }
                wake = std::min(wake, due);
            }
            if (!peer.unsent.empty() || std::ranges::any_of(peer.inbound, ready_slot)) sockets[i].events |= POLLOUT;
            if (std::ranges::any_of(peer.inbound, &Inbound::building)) wake = std::min(wake, now + std::chrono::milliseconds(2));
            active = true;
            for (auto due : peer.retry) {
                if (due == Clock::time_point{}) continue;
                if (due > now) wake = std::min(wake, due);
                else if (!peer.graft(false, now)) return fail(peer, "graft");
            }
        }
        if (!active) return {};
        if (check_queue) {
            check_queue = false;
            for (PeerSocket& peer : peers) {
                if (peer.disconnected) continue;
                auto& queue = peer.deferred;
                for (auto it = queue.begin(); it != queue.end(); ++it) {
                    if (accept && !accept(*it)) continue;
                    auto packet = std::move(*it);
                    queue.erase(it);
                    return packet;
                }
            }
        }
        bool buffered = false;
        for (PeerSocket& peer : peers) {
            if (peer.disconnected) continue;
            while (peer.cursor < peer.incoming.size()) {
                bool incomplete = false;
                auto packet = peer.read_publication(incomplete);
                if (incomplete) break;
                if (!packet) return fail(peer, "publication");
                if (!accept || accept(*packet)) return packet;
                peer.defer(std::move(*packet));
            }
            buffered |= peer.frame_whole();
        }
        auto limit = timeout < 0 ? Clock::time_point::max() : idle + std::chrono::milliseconds(timeout);
        if (timer.deadline != Clock::time_point::max()) limit = timer.deadline;
        wake = std::min(wake, limit);
        bool work = false;
        if (timer.background) for (PeerSocket& peer : peers) {
            if (peer.disconnected || !peer.has_transactions()) continue;
            if (peer.attempts < relay_rate || now >= peer.tx_reset) work = true;
            else wake = std::min(wake, peer.tx_reset);
        }
        int wait = -1;
        if (wake != Clock::time_point::max())
            wait = std::clamp<int64_t>(std::chrono::ceil<std::chrono::milliseconds>(wake - Clock::now()).count(), 0, INT_MAX);
        int ready = poll(sockets.data(), sockets.size(), buffered || work ? 0 : wait);
        if (ready < 0 && errno == EINTR) continue;
        if (ready < 0) return {};
        if (round_timing()) {
            const auto at = round_ns();
            for (size_t i = 0; i < peers.size(); ++i) {
                if (!(sockets[i].events & POLLOUT)) continue;
                auto& peer = peers[i].get();
                auto* timer = peer.queued_write.get();
                if (!timer) {
                    auto slot = std::ranges::find_if(peer.inbound, ready_slot);
                    if (slot != std::end(peer.inbound)) timer = slot->timing.get();
                }
                if (!timer) continue;
                if (sockets[i].revents & POLLOUT) {
                    if (timer->stalled) timer->blocked += at - timer->stalled;
                    timer->stalled = 0;
                } else if (!timer->stalled) timer->stalled = at;
            }
        }
        if (!ready && !buffered) {
            if (work) {
                if (!timer.background()) timer.background = {};
                continue;
            }
            if (wake == limit && timer.deadline == Clock::time_point::max()) return {};
            continue;
        }
        // A feed leader can return one half-window per ready voter between reads.
        const auto first_read = timer.next_read;
        for (size_t i = 0; i < peers.size(); ++i) {
            auto index = (first_read + i) % peers.size();
            PeerSocket& peer = peers[index];
            if (peer.disconnected || (!(sockets[index].revents & ~POLLOUT) && !peer.frame_whole())) continue;
            if (!peer.take_frame()) {
                if (peer.disconnected) return {};
                continue;
            }
            if (!PeerStream(peer).next_frame()) return fail(peer, "yamux");
            idle = Clock::now();
            timer.next_read = index + 1;
            if (!parallel) break;
        }
        size_t count = 0;
        const auto first_write = timer.next_write;
        for (size_t i = 0; i < peers.size(); ++i) {
            auto index = (first_write + i) % peers.size();
            PeerSocket& peer = peers[index];
            if (peer.disconnected || !(sockets[index].revents & POLLOUT)) continue;
            auto slot = std::ranges::find_if(peer.inbound, ready_slot);
            if (parallel && peer.unsent.empty() && slot != std::end(peer.inbound) && !slot->left &&
                (slot->by_hash || (peer.frame_feed && slot == &peer.gossip_writer() && slot->outgoing))) {
                auto& sender = senders[count];
                if (!sender) sender = std::make_unique<Sender>();
                sender->peer = &peer;
                sender->slot = slot;
                ++count;
            } else if (!peer.unsent.empty()) {
                peer.drain(); // It drops a route that fails.
            } else if (slot != std::end(peer.inbound) && !peer.flush_blocks(*slot, true)) {
                peer.drop("body-write");
            }
            idle = Clock::now();
            timer.next_write = index + 1;
            if (!parallel || count == senders.size()) break;
        }
        for (size_t i = 0; i < count; ++i) senders[i]->start.release();
        for (size_t i = 0; i < count; ++i) senders[i]->done.acquire();
        for (size_t i = 0; i < count; ++i)
            if (senders[i]->error) std::rethrow_exception(senders[i]->error);
    }
}

std::optional<PeerSocket::Publication> PeerSocket::read_publication(bool& incomplete) {
    // Only consume complete RPCs checked by scan_controls.
    while (fields < 5000) {
        if (cursor == rpc_end) {
            if (cursor == incoming.size() || cursor >= 1 << 16) {
                incoming.erase(incoming.begin(), incoming.begin() + cursor);
                scanned -= cursor;
                cursor = rpc_end = 0;
            }
            if (cursor == scanned) {
                incomplete = true;
                return {};
            }
            // scan_controls already checked this complete RPC.
            auto n = read_length([&](unsigned char& byte) {
                byte = incoming[cursor++];
                return true;
            }, 1 << 20);
            rpc_end = cursor + n;
        }
        ++fields;
        Bytes rest = Bytes(incoming).subspan(cursor, rpc_end - cursor), message;
        unsigned char tag;
        if (!take_field(rest, tag, message)) return {};
        cursor = rpc_end - rest.size();
        if (tag != 18) continue; // Subscription or control traffic.
        Bytes packet, topic;
        while (!message.empty()) {
            Bytes value;
            if (!take_field(message, tag, value) || value.empty()) return {};
            if (tag == 18 && packet.empty()) packet = value;
            else if (tag == 34 && topic.empty()) topic = value;
            else return {}; // No author, sequence number, signature or key.
        }
        if (header_vote && push_headers && std::ranges::equal(topic, header_topic)) {
            if (!packet.empty() && packet.size() <= 8192) {
                auto header = decode_header(packet);
                if (!header) continue;
                pushed_hash = header->hash;
                pushed = list(packet);
            }
            continue;
        }
        if (frame_inbox && !packet.empty() && std::ranges::equal(topic, frame_topic)) {
            fields = 0;
            // A frame starts with an RLP byte string. A manifest is an RLP list.
            if (packet.front() < 0xc0) frame_inbox->accept(route, packet);
            else if (packet.size() <= 65536) manifest.assign(packet.begin(), packet.end());
            continue;
        }
        if (transactions && std::ranges::equal(topic, tx_topic)) {
            fields = 0;
            const auto cost = packet.size() + packet_cost;
            if (cost <= most_transactions - tx_bytes && (refused < 16 || Clock::now() >= tx_reset)) {
                tx_in.emplace_back(packet.begin(), packet.end());
                tx_bytes += cost;
            }
            continue;
        }
        bool decision = std::ranges::equal(topic, decisions);
        if (!decision && !std::ranges::equal(topic, consensus_topic)) continue;
        if (packet.empty() || packet.size() > 65536) return {};
        fields = 0;
        return Publication{Data(packet.begin(), packet.end()), decision, *this};
    }
    return {};
}

bool PeerStream::identify() {
    if (!negotiate("/ipfs/id/1.0.0") || !write({}, true)) return false;
    auto size = read_length([&](unsigned char& byte) { return read({&byte, 1}); }, 8192);
    Data message(size);
    if (!size || !read(message) || !finished()) return false;

    // n42-ra sends one message with length-delimited fields, including a single PublicKey.
    Bytes rest(message);
    Bytes key;
    auto next = [&](unsigned char& byte) {
        if (rest.empty()) return false;
        byte = rest.front();
        rest = rest.subspan(1);
        return true;
    };
    while (!rest.empty()) {
        auto tag = read_length(next, 0xffff);
        if (tag < 10 || (tag & 7) != 2 || rest.empty()) return false;
        bool empty = rest.front() == 0;
        auto length = read_length(next, size);
        if ((!length && !empty) || length > rest.size()) return false;
        if (tag == 10) {
            if (!key.empty() || !length) return false;
            key = rest.first(length);
        }
        rest = rest.subspan(length);
    }
    return !key.empty() && (!socket.encrypted || std::ranges::equal(key, socket.remote_key));
}

std::optional<uint64_t> peer_status(PeerSocket& socket, const codec::Hash& genesis, uint64_t height, bool yamux) {
    if (yamux && !PeerStream(socket).negotiate("/yamux/1.0.0")) return {};
    auto& local = socket.local_status;
    local.assign(status_size, 0);
    std::copy(std::begin(offsets), std::end(offsets), local.begin());
    // SSZ reverses each 8-byte limb independently.
    for (size_t i = 0; i < genesis.size(); ++i) local[8 + i] = genesis[i ^ 7];
    for (size_t i = 0; i < 8; ++i) local[64 + i] = height >> (8 * i);
    return PeerStream(socket, yamux ? 1 : 0).status();
}

std::optional<uint64_t> PeerStream::status() {
    const auto& local = socket.local_status;
    if (local.size() != status_size || !negotiate("/rpc/status/1/ssz_snappy") || !write(frame(local), true)) return {};
    return read_status();
}

std::optional<uint64_t> PeerStream::read_status() {
    const auto& local = socket.local_status;
    unsigned char code;
    if (!read({&code, 1})) return {};
    if (code) {
        Data reason(remaining);
        remaining = 0;
        refused = receive(reason);
        return {};
    }
    auto remote = read_chunk(*this, status_size);
    if (id && !finished()) return {};
    if (!same_chain(remote, local)) return {};
    uint64_t head = 0;
    for (size_t i = 0; i < 8; ++i) head |= uint64_t(remote[64 + i]) << (8 * i);
    return head;
}

// Do not wait for the echoes, so that the answer takes one round trip.
bool PeerStream::ask(std::string_view protocol, Bytes request) {
    return (!id || send_header(socket, update, syn, id, 0)) && write(protocol_line("/multistream/1.0.0")) &&
           write(protocol_line(protocol)) && write(frame(request), true);
}

bool PeerStream::echoed(std::string_view protocol) {
    for (auto line : {std::string_view("/multistream/1.0.0"), protocol}) {
        const auto message = protocol_line(line);
        Data echo(message.size());
        if (!read(echo) || echo != message) return false;
    }
    return true;
}

bool PeerStream::ask_status() {
    return socket.local_status.size() == status_size && ask("/rpc/status/1/ssz_snappy", socket.local_status);
}

std::optional<uint64_t> PeerStream::status(std::chrono::steady_clock::time_point until, std::chrono::steady_clock::time_point last) {
    limit(until, last);
    return echoed("/rpc/status/1/ssz_snappy") ? read_status() : std::nullopt;
}

bool PeerStream::ask_view_proof(uint64_t view) {
    Data query(8);
    boost::endian::store_little_u64(query.data(), view);
    return ask("/rpc/view_cert/1/ssz_snappy", query);
}

ViewProof PeerStream::view_proof(std::chrono::steady_clock::time_point until, std::chrono::steady_clock::time_point last) {
    limit(until, last);
    if (!echoed("/rpc/view_cert/1/ssz_snappy")) return {};
    unsigned char code;
    if (!read({&code, 1})) return {};
    if (code) {
        Data reason(remaining);
        if (!reason.empty()) read(reason);
        return {};
    }
    auto answer = read_chunk(*this, 1329);
    if (!finished() || answer.size() <= 37 || answer[0] < 1 || answer[0] > 3 ||
        !std::ranges::all_of(Bytes(answer).subspan(1, 32), [](auto b) { return !b; })) return {};
    Bytes input = Bytes(answer).subspan(33), qc;
    if (!read_field(input, qc) || !input.empty()) return {};
    return {answer[0], Data(qc.begin(), qc.end())};
}

Data PeerStream::commit_proof() {
    auto proof = ask_view_proof(0) ? view_proof(PeerSocket::Clock::now() + PeerSocket::frame_limit) : ViewProof{};
    return proof.kind == 2 ? std::move(proof.bytes) : Data{};
}

void PeerSocket::publish_manifest(Bytes block, Bytes hashes) {
    if (!frame_feed || hashes.empty() || hashes.size() > 1024 * 32) return;
    auto fields = take(block, true);
    if (!fields || !block.empty()) return;
    auto header = take(*fields, true);
    if (!header || !take(*fields, true) || !take(*fields, true)) return;
    auto data = list(*header);
    append(data, rlp(hashes));
    append(data, *fields); // Rewards.
    auto frame = publication(frame_topic, list(data));
    auto& writer = gossip_writer();
    // Finish the current frame, then send the manifest before the proposal. Leave room for votes.
    if (writer.id && writer.request.size() + frame.size() <= 40 << 10) append(writer.request, frame);
    else if (!writer.id && unsent.empty() && writer.credit >= frame.size() && frame.size() <= 65536) {
        writer.credit -= frame.size();
        PeerStream(*this, gossip_out).write(frame);
    } else node_log() << "No room for a block's frame list fd=" << fd << ", the peer asks for the whole body\n";
}

bool PeerSocket::wait_and_serve(std::span<const std::reference_wrapper<PeerSocket>> others, int milliseconds) {
    const auto end = Clock::now() + std::chrono::milliseconds(milliseconds);
    for (;;) {
        const auto now = Clock::now();
        auto wake = end;
        std::vector<pollfd> sockets{{fd, POLLIN, 0}};
        std::vector<std::pair<PeerSocket*, Inbound*>> served{{this, nullptr}};
        for (PeerSocket& peer : others) {
            if (&peer == this || peer.disconnected || !peer.unsent.empty()) continue;
            // The gossip that comes along waits for the shared reader. Read no more than it can hold.
            if (peer.incoming.size() > 1 << 20 || !schedule(std::array{std::ref(peer)}, now, wake)) continue;
            const auto slots = std::span(peer.inbound).first(4);
            const auto slot = std::ranges::find_if(slots, [](const Inbound& s) { return s.range && s.can_send(); });
            if (std::ranges::any_of(slots, &Inbound::building)) wake = std::min(wake, now + std::chrono::milliseconds(2));
            if (peer.offset != peer.pending.size()) wake = now;
            sockets.push_back({peer.fd, short(POLLIN | (slot != slots.end() ? POLLOUT : 0)), 0});
            served.emplace_back(&peer, slot != slots.end() ? &*slot : nullptr);
        }
        const auto wait = std::chrono::ceil<std::chrono::milliseconds>(wake - now).count();
        const int ready = poll(sockets.data(), sockets.size(), std::max<int64_t>(0, wait));
        if (ready < 0 && errno != EINTR) return false;
        if (ready > 0 && sockets[0].revents) return true; // A vote waits for this one.
        if (Clock::now() >= end) return false;
        for (size_t i = 1; i < served.size(); ++i) {
            auto& [peer, slot] = served[i];
            if (ready > 0 && (sockets[i].revents & POLLOUT)) {
                if (!peer->flush_blocks(*slot, true)) peer->drop("body-write");
            } else if ((ready > 0 && sockets[i].revents) || peer->offset != peer->pending.size()) {
                peer->read_beside();
            }
        }
    }
}

Data PeerSocket::proposal_block(uint32_t stream, const Hash& hash, bool* refused, Clock::time_point until,
                                Clock::time_point last, bool repair, std::span<const std::reference_wrapper<PeerSocket>> others) {
    lookup_refused = lookup_silent = false;
    if (!gossip_genesis || !(stream & 1)) return {};
    if (!pushed.empty() && pushed_hash == hash) return pushed;
    for (auto& held : manifests) {
        Bytes input = held;
        auto fields = take(input, true);
        auto header = fields ? take(*fields, true) : std::nullopt;
        if (header && keccak(list(*header)) == hash) manifest = held;
    }
    if (frame_inbox && !manifest.empty()) {
        Bytes input = manifest;
        auto fields = take(input, true);
        if (fields && input.empty()) {
            auto header = take(*fields, true);
            auto hashes = take(*fields);
            auto paid = take(*fields, true);
            if (header && hashes && paid && fields->empty()) {
                std::vector<Hash> missing;
                auto assemble = [&] { return frame_inbox->assemble(hash, list(*header), *hashes, *paid, missing); };
                auto body = assemble();
                if (!body.empty() || !missing.empty()) frame_inbox->follow(route);
                size_t requested = 0;
                // A full room that holds none of them refuses them when they come.
                if (missing.size() * 32 == hashes->size()) frame_inbox->used(*hashes);
                // The rest can follow the proposal in order. Wait while the route sends frames of this block.
                if (!missing.empty()) {
                    const auto end = std::min(until, Clock::now() + std::chrono::milliseconds(500));
                    const auto last = missing.back();
                    for (auto seen = frame_inbox->newest(route); Clock::now() < end;) {
                        if (const auto now = frame_inbox->newest(route); now != seen) {
                            seen = now;
                            bool ours = false;
                            for (size_t i = 0; i < hashes->size() && !ours; i += 32) ours = std::ranges::equal(hashes->subspan(i, 32), now);
                            if (!ours || now == last) break;
                        }
                        if (offset == pending.size() && !wait_and_serve(others, 100)) break;
                        if (!PeerStream(*this).next_frame()) return {};
                    }
                    body = assemble();
                }
                // A single request fits the 512-byte inbound RPC limit. Leave larger gaps to the body RPC.
                if (repair && !missing.empty() && missing.size() <= 16 && stream <= UINT32_MAX - 2) {
                    PeerStream query(*this, stream);
                    stream += 2;
                    const auto end = std::min(until, Clock::now() + std::chrono::milliseconds(200));
                    query.limit(end, end);
                    Data request;
                    for (const auto& id : missing) append(request, id);
                    if (query.negotiate("/rpc/feed_frames/1") && query.write(request, true)) {
                        requested = missing.size();
                        for (size_t i = 0; i < requested; ++i) {
                            unsigned char length[4];
                            if (!query.read(length)) break;
                            const auto n = boost::endian::load_little_u32(length);
                            if (!n || n > 1 << 20) break;
                            Data part(n);
                            if (!query.read(part) || !frame_inbox->accept(route, part)) break;
                        }
                        if (query.finished()) body = assemble();
                    }
                }
                if (round_timing()) node_log() << "RoundTiming frames fd=" << fd << " bytes=" << body.size()
                                               << " requested=" << requested << " missing=" << missing.size() << '\n';
                // Only a frame list that belongs to this block gets here with a body or with missing frames.
                if (!body.empty() || !missing.empty()) frame_inbox->used(*hashes);
                if (!body.empty()) return body;
            }
        }
    }
    PeerStream request(*this, stream);
    // One member that is slow must leave time in the view for the block of another.
    if (until == Clock::time_point::max()) until = last = std::min(answers_until, Clock::now() + std::chrono::seconds(3));
    request.limit(until, last);
    auto body = request.block_by_hash(*gossip_genesis, hash);
    lookup_refused = request.refused;
    lookup_silent = request.silent;
    if (refused) *refused = request.refused;
    return body;
}

void PeerSocket::queue_push(std::span<const std::reference_wrapper<PeerSocket>> peers, uint32_t stream,
                            const Hash& genesis, Bytes block) {
    // Pipeline both multistream lines and the request. The receiver may reset this optional stream.
    constexpr std::string_view prefix = "\x13/multistream/1.0.0\n\x1d/rpc/block_push/1/ssz_snappy\n";
    if (block.empty() || block.size() > 64 << 20) return;
    std::shared_ptr<Data> request, publication;
    std::shared_ptr<BlockSpace> push_space, gossip_space;
    for (PeerSocket& peer : peers) {
        auto& writer = peer.gossip_writer();
        if (!peer.can_publish()) continue;
        peer.pending_push.reset();
        auto later = [&] {
            if (!peer.lookup) return;
            if (auto h = block_header(block)) {
                peer.pending_push = h->hash;
                peer.pending_stream = stream;
            }
        };
        if (peer.wants_blocks && !writer.id) {
            if (!gossip_space) gossip_space = BlockSpace::take(block.size() + 16384);
            if (!gossip_space) { later(); continue; }
            writer.space = gossip_space;
            if (!publication) publication = std::make_shared<Data>(n42::publication(peer.block_topic, raw_snappy(block)));
            writer.id = peer.gossip_out;
            writer.outgoing = publication;
            writer.progress = Clock::now();
        }
        auto& slot = peer.push_writer();
        if (stream <= peer.gossip_out || slot.id) continue;
        if (!request) {
            push_space = BlockSpace::take(block.size() + 16384);
            if (!push_space) { later(); continue; }
            request = std::make_shared<Data>(prefix.begin(), prefix.end());
            request->reserve(block.size() + 16384);
            append_body(*request, genesis, block);
        }
        slot.id = stream;
        slot.space = push_space;
        slot.outgoing = request;
        slot.progress = Clock::now();
    }
}

bool PeerStream::push_block(const Hash& genesis, Bytes block) {
    if (!(id & 1) || id <= socket.gossip_out || block.empty() || block.size() > 64 << 20 ||
        !negotiate("/rpc/block_push/1/ssz_snappy") || ended || remaining) return false;
    Data request;
    append_body(request, genesis, block);
    if (!write(request, true) || !next_frame()) return false;
    // n42-ra closes without data. A C++ receiver sends one zero byte.
    unsigned char code;
    return !remaining || (read({&code, 1}) && !code && finished());
}

Data PeerStream::block_by_hash(const Hash& genesis, const Hash& hash) {
    if (!negotiate(socket.header_vote ? "/rpc/test_headers/1" : "/rpc/block_by_hash/1/ssz_snappy") || !write(hash, true)) return {};
    const auto start = round_timing() ? round_ns() : 0;
    if (start) socket.reading.emplace();
    auto block = read_body(genesis);
    if (socket.reading) {
        const auto done = round_ns();
        const auto& r = *socket.reading;
        std::ostringstream line;
        line << (socket.header_vote ? "RoundTiming header fd=" : "RoundTiming fetch fd=") << socket.fd << " stream=" << id << " bytes=" << block.size()
             << " start_us=" << start / 1000 << " done_us=" << done / 1000
             << " first_us=" << r.first / 1000 << " last_us=" << r.last / 1000 << " wait_us=" << r.wait / 1000
             << " decrypt_us=" << r.decrypt / 1000 << " unpack_us=" << r.unpack / 1000;
        socket.reading.reset();
        node_log() << line.str() + "\n";
    }
    if (block.empty() || !finished()) return {};
    auto header = block_header(block);
    if (!header || header->hash != hash) return {};
    return block;
}

void PeerStream::abandon() {
    silent = refused = send_header(socket, update, reset, id, 0);
}

bool PeerStream::request_range(uint64_t start, uint64_t count, PeerSocket::Clock::time_point until) {
    limit(until, {});
    if (!start || !count || count > 1024 || !negotiate(socket.header_vote ? "/rpc/test_headers/1" : "/rpc/bodies_by_range/1/ssz_snappy")) return false;
    codec::Data request(52);
    request[0] = 20;
    for (size_t i = 0; i < 8; ++i) request[4 + i] = count >> (8 * i);
    request[12] = 1; // Step
    for (size_t i = 0; i < 8; ++i) request[44 + i] = start >> (8 * i);
    return write(frame(request), true);
}

codec::Data PeerStream::read_body(const codec::Hash& genesis) {
    unsigned char code, digest[4];
    if (!read({&code, 1})) return {};
    if (code) {
        // A reason follows the code. Leave the connection at the next frame.
        Data reason(remaining);
        remaining = 0;
        refused = receive(reason);
        return {};
    }
    if (!read(digest) || !std::equal(std::begin(digest), std::end(digest), genesis.begin())) return {};
    return read_chunk(*this, socket.header_vote ? 8192 : 64 << 20, socket.reading ? &socket.reading->unpack : nullptr);
}

bool PeerStream::finished() {
    if (id) return next_frame() && ended && !remaining;
    unsigned char extra;
    ssize_t n;
    do n = recv(socket.fd, &extra, 1, MSG_PEEK); while (n < 0 && errno == EINTR);
    return n == 0;
}
}
