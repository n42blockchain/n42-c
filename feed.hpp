#pragma once
#include "transaction.hpp"
#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <thread>

namespace n42 {
// The route only selects a quota. Only the proposed header commits to the ordered hashes.
// A reconstructed block still goes through normal verification and durable vote reservation.
class FrameInbox {
    struct Route {
        size_t held{};
        std::map<codec::Hash, codec::Data> frames;
        std::deque<codec::Hash> order;
    };
    std::vector<Route> routes;
    std::mutex accepting; // A catch-up reads several links at once. Everything else happens between such reads.
    size_t leader{}; // The route of the last proposal. It has a room of its own, and all others share a second one.
    bool full(size_t source, size_t more) const;
public:
    explicit FrameInbox(size_t count) : routes(count) {}
    bool accept(size_t source, codec::Bytes part);
    // This route proposes the block that is built now.
    void follow(size_t source);
    size_t proposer() const { return leader; }
    // During a catch-up the newest frames are the ones that are needed after it. The oldest go.
    std::atomic_bool newest_first{};
    // The block with these frames has its body. Drops them and all that came before them.
    void used(codec::Bytes hashes);
    // The hash of the last new frame of a route.
    codec::Hash newest(size_t source) const {
        return source < routes.size() && !routes[source].order.empty() ? routes[source].order.back() : codec::Hash{};
    }
    codec::Data assemble(const codec::Hash& id, codec::Bytes header, codec::Bytes hashes,
                         codec::Bytes rewards, std::vector<codec::Hash>& missing) const;
};

// Takes transactions in bulk from one local program, for load tests. They keep the order in which they came and never
// enter the pool. A frame is its length and its number of transactions (u32 each), a head of 36 bytes that isn't used,
// the transactions, each after its length (u16), and 65 bytes that aren't used either. Each frame is answered in its
// turn with the number of transactions taken and refused (u32 each), once it has room and every sender is recovered.
// All numbers are little endian.
class Feed {
public:
    struct Batch {
        std::vector<codec::Data> raw;
        std::vector<std::vector<Signed>> senders;
        // Available only for complete groups of 500. Rebuild from raw after any refusal.
        std::vector<codec::Data> parts;
        codec::Data hashes;
    };
    // Listens on 127.0.0.1. It reads on while it holds fewer than `room` transactions.
    Feed(uint16_t port, uint64_t chain, uint64_t gas_limit, unsigned threads, size_t room, bool prepare = false, bool relay = false);
    std::shared_ptr<const codec::Data> find_frame(codec::Bytes hash);
    std::shared_ptr<const codec::Data> next_frame(uint64_t& cursor);
    ~Feed();
    uint16_t port() const { return bound; }
    // Whole frames, the oldest first, up to that many transactions and encoded bytes.
    // A speculative batch can start early. Call pace() before using it for a proposal.
    Batch take(size_t count, size_t bytes, bool ahead = false, Batch* retired = nullptr);
    bool sends_batch() const { return batch_frames; }
    void pace();
    // While on, a speculative batch takes what there is. A decision must not wait for more transactions to come.
    void hurry(bool on);
    // The block that got a batch did not become the parent of the next one.
    void give_back(Batch&& batch);
    // Nobody needs this one any more. The next batch takes over its memory.
    void reuse(Batch&& batch);

private:
    struct Frame {
        codec::Data bytes;
        uint32_t count{};
        Batch batch{};
        size_t size{};
        bool ready{};
    };
    bool read(int fd);
    void recover();
    bool decode(Frame& frame) const;

    uint64_t chain, gas_limit;
    size_t room;
    bool prepare, relay, batch_frames;
    std::chrono::milliseconds spacing; // Between two proposals.
    uint64_t oldest{};
    size_t queued{}; // Bytes in `ready`.
    std::deque<size_t> batches; // The number of frames in `ready` of each batch.
    Batch spare;
    std::deque<std::pair<codec::Hash, std::shared_ptr<const codec::Data>>> ready;
    std::chrono::steady_clock::time_point next{}; // Earliest next proposal.
    int listener{-1}, peer{-1};
    uint16_t bound{};
    bool closing{}, hurried{};
    size_t available{}; // Transactions in answered frames.
    size_t held{}, begun{}, answered{}; // The last two are places in `frames`.
    std::mutex mutex;
    std::condition_variable changed;
    std::deque<std::shared_ptr<Frame>> frames;
    std::vector<std::thread> threads;
};
}
