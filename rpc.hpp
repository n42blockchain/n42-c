#pragma once
#include "accounts.hpp"
#include "execution.hpp"
#include "pool.hpp"
#include <boost/json/object.hpp>
#include <boost/json/value.hpp>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <set>

namespace n42 {
struct RpcBlock {
    Header header;
    size_t size; // Of the encoded block.
    std::vector<codec::Data> transactions;
    std::vector<Reward> rewards;
    std::vector<Receipt> receipts;
    std::optional<Undo> undo{}; // Of the accounts. Without it, no state before this block is available.
    // Header and withdrawals as shown, where they are not Profile 1's.
    std::optional<boost::json::object> shown{};
    BlockRules rules{}; // For calls in its context. With a revision, they have the terms of Ethereum's clients.
    std::vector<codec::Hash> roots{}; // After each transaction, where receipts have them instead of the outcome.
};

struct RpcLimits {
    size_t blocks = 4096; // Kept for queries, the newest ones.
    size_t states = 128;  // Before the newest one, at most as many as blocks.
    size_t memory = size_t(2) << 30; // About, of the kept blocks with their undo data. The oldest ones leave first.
    size_t batch = 100;   // Calls in one request.
    size_t filters = 256; // The one asked longest ago makes room.
    size_t subscriptions = 32; // Of one session.
    size_t pooled = 1000, pooled_bytes = 4 << 20; // Listed from the pool at once, and their encoded size.
    size_t logs = 10'000, answer = 16 << 20;
    size_t searched = 1'000'000; // Blocks, receipts and logs that the searches of one request look at.
    // Gas of one execution, and of all executions in one request together.
    uint64_t gas = 30'000'000, request_gas = 240'000'000;
};

// Shared by the node, which changes the accounts or the pool, and by queries. A change goes before all waiting
// queries, so it waits for one of them at most. The voter never waits. When it has come in vain too often, queries wait
// until it has been in once, but not for ever, since the chain may stand still.
class StateLock {
    std::mutex mutex;
    std::condition_variable freed;
    unsigned changes{}, missed{}; // Changes that wait, and tries in vain since the last good one.
    bool held{};

public:
    std::chrono::milliseconds patience{10'000}; // Of a query with a voter that came in vain.
    void lock() {
        std::unique_lock guard(mutex);
        ++changes;
        freed.wait(guard, [&] { return !held; });
        --changes;
        held = true;
    }
    void lock_query() {
        std::unique_lock guard(mutex);
        auto open = [&] { return !held && !changes; };
        if (!freed.wait_for(guard, patience, [&] { return open() && missed < 16; })) {
            missed = 0;
            freed.wait(guard, open);
        }
        held = true;
    }
    bool try_lock() {
        std::lock_guard guard(mutex);
        if (held) return ++missed, false;
        missed = 0;
        return held = true;
    }
    void unlock() {
        std::lock_guard guard(mutex);
        held = false;
        freed.notify_all();
    }
};

// Lets changes and other queries in for a while.
struct Pause {
    StateLock* lock;
    explicit Pause(StateLock* l) : lock(l) { if (lock) lock->unlock(); }
    ~Pause() { if (lock) lock->lock_query(); }
    Pause(const Pause&) = delete;
};

class RpcSession;
struct Touched;
class Tracer;
struct CallOutcome;

// JSON-RPC over final blocks. The accounts are those after the newest block. The caller supplies the transport.
class Rpc {
public:
    // The accounts outlive this object. Without a pool, transactions are refused.
    Rpc(uint64_t chain, const Accounts& accounts, Pool* pool = {}, RpcLimits limits = {})
        : chain(chain), accounts(accounts), pool(pool), limits(limits) {}

    // Start with genesis or a trusted final block, then add each final block once the accounts include it.
    bool add(RpcBlock block);
    void clear(); // Any block may come next. Under the lock, and not while ready.
    std::string answer(std::string_view request, RpcSession* session = {});

    // Held for each call of a request, but while the EVM runs a call or a trace only for each read of the state. With
    // it, several threads may call `answer`. Hold it to change the accounts and to call `add`.
    StateLock* lock{};
    StateLock* pool_lock{}; // Held for single operations of the pool, always after the one above.
    std::atomic<bool> ready{true};
    std::atomic<uint64_t> newest{}; // The height of the last block added, to read without the lock.
    std::atomic<uint64_t> decided{}; // The node's own height, which the blocks here may still have to reach.
    uint64_t falcon_from = UINT64_MAX; // The first block that may have Falcon transactions.
    uint64_t amsterdam_from = 0; // The time of the first Amsterdam block of Profile 1. The slots tell which rules the next one has.
    uint64_t genesis_time = 0, interval = 0;
    // Heights of these names, or none yet. Without them every block is final.
    struct Named { std::optional<uint64_t> safe, finalized; };
    std::optional<Named> named;
    // Answers debug_getRaw*, eth_baseFee and other methods of the client that this class does not know, given the block
    // that the first parameter names, if any. Without it they are unknown.
    std::function<std::optional<boost::json::value>(std::string_view method, const boost::json::array& params, const RpcBlock* block)> more;
    // Called with each transaction that the pool took from a caller, under the lock of the pool.
    std::function<void(codec::Bytes)> publish;

private:
    friend class RpcSession;
    struct View;
    struct Query { // An empty place matches anything.
        std::set<Address> addresses;
        std::vector<std::set<codec::Hash>> topics;
        bool matches(const Log& log) const;
    };
    struct Filter {
        Query query;
        uint64_t next, last; // Blocks still to search.
        uint64_t asked;
    };
    struct Budget { // Left for one request.
        uint64_t gas;
        size_t searched;
        void look(size_t cost = 1);
    };
    struct Place { uint64_t number; size_t index; };

    uint64_t chain;
    const Accounts& accounts;
    Pool* pool;
    RpcLimits limits;
    std::deque<RpcBlock> blocks;
    size_t memory{}; // About, of all blocks.
    std::map<codec::Hash, uint64_t> numbers;
    std::map<codec::Hash, Place> places;
    std::map<std::string, Filter, std::less<>> filters; // By id.
    uint64_t asked{};

    boost::json::value answer_one(const boost::json::value& request, Budget& left, RpcSession* session);
    boost::json::value call(std::string_view method, const boost::json::array& params, Budget& left, RpcSession* session);
    std::optional<uint64_t> height_of(const boost::json::value* block) const;
    const RpcBlock* find(const boost::json::value* block) const;
    // The header of a block and the accounts after it, which are in `past` unless it is the newest one.
    std::pair<const Header&, const Accounts&> state(std::optional<uint64_t> height, Accounts& past) const;
    std::vector<const Undo*> undone(uint64_t height) const;
    // The calls in one transaction of a block, or in all of them.
    boost::json::value trace(uint64_t height, std::optional<size_t> only, const boost::json::value* options, Budget& left);
    static Query query(const boost::json::object& filter);
    // The last block may be above the newest one.
    boost::json::value logs(const Query& query, uint64_t first, uint64_t last, Budget& left) const;
    boost::json::value new_filter(const boost::json::object& wanted);
    boost::json::value fees(const boost::json::array& params, Budget& left) const;
    CallOutcome execute(const boost::json::object& call, const boost::json::value* block, uint64_t gas, Budget& left, Touched* list = {});
    boost::json::value trace_call(const boost::json::array& params, Budget& left);
    boost::json::value access_list(const boost::json::object& call, const boost::json::value* block, Budget& left);
    uint64_t estimate(const boost::json::object& call, const boost::json::value* block, Budget& left);
};

// One connection that can subscribe. Not for several threads at once. The Rpc outlives it.
class RpcSession {
    friend class Rpc;
    struct Subscription {
        std::optional<Rpc::Query> logs; // Or new heads.
        uint64_t block; // The next one to tell of, and the logs of it that were told.
        size_t told{};
    };
    Rpc& rpc;
    std::map<std::string, Subscription, std::less<>> all; // By id.

public:
    explicit RpcSession(Rpc& rpc) : rpc(rpc) {}
    std::string answer(std::string_view request) { return rpc.answer(request, this); }
    // Some of the messages about blocks added since, or none when all were given. Ask again until then.
    // Throws std::exception when a block to tell of is no longer kept.
    std::vector<std::string> news();
};

// Decode a block without checking it against its header.
std::optional<RpcBlock> rpc_block(codec::Bytes encoded);
}
