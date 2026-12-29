#pragma once
#include "codec.hpp"
#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <deque>
#include <functional>
#include <future>
#include <memory>
#include <string>
#include <openssl/evp.h>

namespace n42 {
class Feed;
class FrameInbox;
enum class PoolResult;
struct ViewProof {
    uint8_t kind{}; // 1 PrepareQC, 2 CommitQC, 3 Timeout certificate.
    codec::Data bytes;
};
// E16 hotstuff_consensus payloads. Empty means invalid.
codec::Data encode_consensus_gossip(codec::Bytes bare);
codec::Data decode_consensus_gossip(codec::Bytes packet);

// transaction_v2 accepts a single EIP-2718 envelope or a marked RLP batch.
codec::Data encode_tx_gossip(std::span<const codec::Data> transactions);
std::vector<codec::Data> decode_tx_gossip(codec::Bytes packet);

// Share one disposable libp2p identity across a validator's connections.
class NoiseIdentity {
    std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)> key;
    friend class PeerSocket;
public:
    NoiseIdentity();
    explicit NoiseIdentity(const char* pem);
    codec::Hash public_key() const;
    std::string peer_id() const;
};

// One process runs one node. All owners of the same transfer share its reservation.
class BlockSpace {
    size_t bytes;
    explicit BlockSpace(size_t n) : bytes(n) {}
public:
    static constexpr size_t limit = 512 << 20;
    static std::shared_ptr<BlockSpace> take(size_t n);
    BlockSpace(const BlockSpace&) = delete;
    BlockSpace& operator=(const BlockSpace&) = delete;
    size_t size() const { return bytes; }
    void shrink(size_t n);
    ~BlockSpace();
};

inline bool round_timing() {
    static const bool enabled = [] {
        const auto* value = std::getenv("N42_ROUND_TIMING");
        return value && std::string_view(value) == "1";
    }();
    return enabled;
}

inline int64_t round_ns() {
    using namespace std::chrono;
    return duration_cast<nanoseconds>(steady_clock::now().time_since_epoch()).count();
}

struct BodyWrite {
    uint32_t stream;
    int64_t request, built{}, first{}, last{}, compare{}, encrypt{}, copy{}, send{}, blocked{}, stalled{};
    int64_t lookup{}, cache_copy{};
    size_t bytes{};
    bool complete{};
    void report(int fd) const;
};

// One borrowed connection. Keep transport counters and unread plaintext across streams.
class PeerSocket {
    int fd;
    bool encrypted{}, responder{};
    codec::Hash sending{}, receiving{};
    uint64_t sent{}, received{};
    codec::Data record, pending; // A record that has begun with its length, and the plaintext.
    size_t offset{};
    bool send_raw(codec::Bytes bytes);
    bool read_raw(std::span<unsigned char> bytes);
    bool send_packet(codec::Bytes bytes);
    codec::Data read_packet();
    size_t missing() const; // Bytes of the record, or of its length first.
    bool open_record(codec::Bytes packet);
    bool frame_whole() const;
    bool take_frame();
    codec::Data identity_field, remote_key;
    codec::Data local_status;
    std::optional<codec::Hash> gossip_genesis;
    codec::Data consensus_topic, block_topic, tx_topic, incoming, pushed;
    codec::Hash pushed_hash{};
    codec::Data frame_topic, manifest;
    std::deque<codec::Data> manifests; // Of the newest blocks, taken out during a catch-up.
    uint64_t frame_cursor{};
    std::shared_ptr<BlockSpace> cached;
    std::optional<codec::Hash> pending_push;
    uint32_t pending_stream{};
    size_t cursor{}, rpc_end{}, scanned{};
    using Clock = std::chrono::steady_clock;
    static constexpr std::chrono::seconds frame_limit{5}; // For the rest of a record or frame that has begun.
    Clock::time_point retry[3]{}; // Consensus, decisions, transactions. Zero means active.
    bool graft(bool subscribe, Clock::time_point now);
    bool scan_controls();
    Clock::time_point frame_reset{};
    unsigned controls{}, pushes{}, fields{};
    uint32_t gossip_in{}, gossip_out{};
    bool wants_blocks{}, transactions{}, push_headers{}, wants_headers{};
    std::deque<codec::Data> tx_in, tx_left; // Packets, and the transactions of the first one.
    codec::Data tx_out;
    void queue_transactions(codec::Bytes frame);
    Clock::time_point tx_reset{};
    size_t tx_bytes{}, attempts{}, refused{};
    codec::Data unsent;
    std::shared_ptr<BodyWrite> writing, queued_write;
    struct BodyRead {
        int64_t first{}, last{}, wait{}, decrypt{}, unpack{};
    };
    std::optional<BodyRead> reading;
    Clock::time_point last_write = Clock::now(), vote_wait{}, frame_since{}, paused{}, read_until = Clock::time_point::max();
    bool drain();
    // One frame, while a vote or other work waits. A peer that sends half a frame is dropped, and holds nothing up.
    void read_beside();
    std::string rule = "protocol";
    bool send_gossip(codec::Bytes rpc);
    struct Inbound {
        uint32_t id{};
        size_t matched{}, consumed{};
        bool status{}, mesh{}, push{}, by_hash{}, headers{}, frames{}, range{}, cert{}, unsupported{};
        codec::Data request;
        uint32_t credit{256 << 10};
        size_t sent{};
        uint64_t next_block{}, left{};
        Clock::time_point progress{};
        std::shared_ptr<const codec::Data> outgoing;
        std::shared_ptr<BlockSpace> space;
        bool waiting{}, finished{};
        std::shared_ptr<BodyWrite> timing{};
        std::shared_ptr<std::future<codec::Data>> built{}; // The next body of a range, encoded by a worker.
        Clock::time_point queued{}, granted{};
        bool building() const { return built && built->wait_for(std::chrono::seconds(0)) != std::future_status::ready; }
        // It has bytes, or can get some, and may send them.
        bool can_send() const { return progress != Clock::time_point{} && credit && !waiting && !building(); }
    } inbound[6]; // Four inbound streams, then block gossip and a local push.
    Inbound& gossip_writer() { return inbound[4]; }
    Inbound& push_writer() { return inbound[5]; }
    friend std::optional<uint64_t> peer_status(PeerSocket&, const codec::Hash&, uint64_t, bool);
    Clock::time_point refill{}, proof_refill{};
    unsigned requests{};
    bool respond(uint32_t stream, unsigned flags, codec::Bytes bytes, uint32_t increase, bool shared);
    void next_body(Inbound& slot, bool shared);
    // Waits for this socket. Meanwhile the others get the ranges that they asked for.
    bool wait_and_serve(std::span<const std::reference_wrapper<PeerSocket>> others, int milliseconds);
    bool flush_blocks(Inbound& slot, bool shared, size_t fragment = 16384);
    bool reserve(Inbound& slot, bool shared);
    static bool schedule(std::span<const std::reference_wrapper<PeerSocket>> peers,
                         Clock::time_point now, Clock::time_point& wake);
    friend struct TransferTest;
    friend class PeerStream;
public:
    // The first socket owns the absolute deadline for a serialized group read.
    Clock::time_point deadline = Clock::time_point::max();
    bool expired{}, disconnected{}, parallel_bodies{};
    uint64_t deferred_evictions{};
    Clock::time_point answers_until = Clock::time_point::max(); // The end of the view, for answers without an earlier one.
    size_t next_read{}, next_write{}; // On the first socket: whose turn it is, kept across group reads.
    int descriptor() const { return fd; }
    bool drop(std::string reason);
    std::string drop_details() const;
    using Lookup = std::function<codec::Data(uint64_t, const codec::Hash*)>;
    Lookup lookup, lookup_header;
    // A decided block. Runs on a worker, so it must not take the lock of the directory: a vote that finds it taken fails.
    std::function<codec::Data(uint64_t)> decided;
    bool header_vote{};
    std::function<ViewProof(uint64_t)> view_proof;
    std::function<std::optional<uint64_t>()> committed_height;
    explicit PeerSocket(int socket) : fd(socket) {}
    PeerSocket(int socket, const codec::Hash& genesis);
    bool subscribe(uint32_t stream, bool enable_transactions = false, uint64_t chain = 0);
    // Runs while no message waits and a peer has transactions left, until it returns false. Set on the first socket.
    std::function<bool()> background;
    std::function<void()> local_transactions;
    bool has_transactions() const { return !tx_in.empty() || !tx_left.empty(); }
    // Encode once for all subscribed peers with room in their queues.
    static void publish_transactions(std::span<const std::reference_wrapper<PeerSocket>> peers,
                                     std::span<const codec::Data> batch);
    // Takes some of the transactions of each peer. The others wait.
    static void relay_transactions(std::span<const std::reference_wrapper<PeerSocket>> peers,
                                   const std::function<PoolResult(codec::Bytes)>& add);
    struct Publication {
        codec::Data packet;
        bool decisions;
        std::reference_wrapper<PeerSocket> source;
        bool inspected_timeout{};
        uint64_t replay_after{};
        uint64_t held_view{};
        bool held_for_collection{};
        uint64_t lacks_body{}; // The view whose vote collection has no body for it. Only a reader that can fetch takes it.
        bool put_back{};
        bool retain_timeout() {
            inspected_timeout = true;
            return retain();
        }
        bool retain() {
            put_back = true;
            source.get().defer(*this);
            return true;
        }
    };
private:
    std::vector<Publication> deferred;
    void defer(Publication item);
    std::optional<Publication> read_publication(bool& incomplete);
public:
    std::optional<Publication> next_publication(const codec::Hash& genesis,
        const std::function<bool(const Publication&)>& accept = {});
    static std::optional<Publication> next_from(std::span<const std::reference_wrapper<PeerSocket>> peers,
        const codec::Hash& genesis, const std::function<bool(const Publication&)>& accept);
    // Reads this link beside the work of its owner, mostly the frames of the next block. Nobody else may use the link until
    // the end of this object. Requests of the peer are answered after the work, if that holds the lock.
    class ReadAhead {
        std::unique_lock<std::mutex> work;
        std::atomic_bool stop{};
        std::future<void> reading;
    public:
        explicit ReadAhead(PeerSocket* peer, std::mutex* answering = nullptr);
        ~ReadAhead();
    };
    // With repair, reserve the next odd stream as well for full-body fallback.
    // Past `until` it resets the stream and sets refused. The connection stays, unless a frame that has begun does not
    // end by `last`.
    codec::Data proposal_block(uint32_t stream, const codec::Hash& hash, bool* refused = nullptr,
                               Clock::time_point until = Clock::time_point::max(), Clock::time_point last = {}, bool repair = false,
                               std::span<const std::reference_wrapper<PeerSocket>> others = {});
    bool lookup_refused{}, lookup_silent{}; // The last proposal_block brought no answer, or a refusal. Only no answer in time.
    size_t route{};
    std::shared_ptr<Feed> frame_feed;
    std::shared_ptr<FrameInbox> frame_inbox;
    void publish_manifest(codec::Bytes block, codec::Bytes hashes);
    bool subscribed_to(const codec::Hash& genesis) const {
        return gossip_out && gossip_genesis == genesis;
    }
    bool can_publish(bool decision = false) const {
        return !disconnected && gossip_out && retry[decision] == Clock::time_point{};
    }
    bool publish_vote(codec::Bytes packet, bool decision = false, codec::Bytes proposal = {});
    static void queue_push(std::span<const std::reference_wrapper<PeerSocket>> peers, uint32_t stream,
                           const codec::Hash& genesis, codec::Bytes block);
    PeerSocket(const PeerSocket&) = delete;
    PeerSocket& operator=(const PeerSocket&) = delete;
    bool noise(codec::Bytes identity, const NoiseIdentity& sender = NoiseIdentity{}, bool accept = false);
    bool noise(std::span<const codec::Bytes> pins, const NoiseIdentity& sender, bool accept);
    codec::Bytes remote_pin() const { return encrypted ? codec::Bytes(remote_key).subspan(4) : codec::Bytes{}; }
    // Keep local streams odd internally. A yamux responder uses even IDs on the wire.
    uint32_t stream_id(uint32_t id) const {
        if (!responder || !id) return id;
        return (id & 1) ? id + 1 : id - 1;
    }
    bool send_all(codec::Bytes bytes);
    bool receive(std::span<unsigned char> bytes);
};

// The caller sets deadlines and closes the socket.
std::optional<uint64_t> peer_status(PeerSocket& socket, const codec::Hash& genesis, uint64_t height, bool yamux = false);

// One synchronous RPC at a time. Stream zero uses the supplied socket directly.
class PeerStream {
    PeerSocket& socket;
    uint32_t id;
    uint32_t remaining{}, consumed{}, credit{256 << 10};
    bool ended{}, failed{}, refused{}, silent{};
    // Each stream has one end for its whole answer. No frame is awaited past `deadline`, and the connection stays.
    std::chrono::steady_clock::time_point deadline;
    friend class PeerSocket;
    std::chrono::steady_clock::time_point last; // A frame that has begun ends by the later one of both.
    bool bounded{}; // By the caller, which may also wait longer than usual for the next frame.
    void limit(std::chrono::steady_clock::time_point until, std::chrono::steady_clock::time_point grace) {
        if (until == std::chrono::steady_clock::time_point::max()) return;
        deadline = until;
        last = grace;
        bounded = true;
    }
    bool receive(std::span<unsigned char> bytes);
    bool next_frame(bool await_credit = false);
    bool ask(std::string_view protocol, codec::Bytes request);
    bool echoed(std::string_view protocol);
    std::optional<uint64_t> read_status();
public:
    PeerStream(PeerSocket& connection, uint32_t stream = 0)
        : socket(connection), id(stream), deadline(connection.answers_until),
          last(std::min(deadline, std::chrono::steady_clock::now() + std::chrono::seconds(30))) {}
    // The peer answered with a code or reset the stream, or the deadline passed. The connection can go on.
    bool was_refused() const { return refused; }
    bool was_silent() const { return silent; } // Only the deadline.
    bool negotiate(std::string_view protocol);
    bool write(codec::Bytes bytes, bool finish = false);
    bool read(std::span<unsigned char> bytes);
    bool finished();
    std::optional<uint64_t> status();
    // Ask several peers first and read the answers later, each on its own stream.
    bool ask_status();
    // Past `until` the peer was silent. A frame that has begun may still end by `last`, else the connection goes.
    std::optional<uint64_t> status(std::chrono::steady_clock::time_point until, std::chrono::steady_clock::time_point last = {});
    bool ask_view_proof(uint64_t view);
    ViewProof view_proof(std::chrono::steady_clock::time_point until = std::chrono::steady_clock::time_point::max(),
                         std::chrono::steady_clock::time_point last = {});
    codec::Data commit_proof();
    bool identify();
    bool push_block(const codec::Hash& genesis, codec::Bytes block);
    codec::Data block_by_hash(const codec::Hash& genesis, const codec::Hash& hash);
    // After `until` no frame is awaited. The stream is reset, and the connection stays.
    bool request_range(uint64_t start, uint64_t count, std::chrono::steady_clock::time_point until = std::chrono::steady_clock::time_point::max());
    void abandon();
    codec::Data read_body(const codec::Hash& genesis);
};
}
