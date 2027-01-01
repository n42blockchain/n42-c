#pragma once
#include "blobs.hpp"
#include "eth_block.hpp"
#include "rpc.hpp"
#include <boost/json.hpp>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace n42 {
// The Engine API for Amsterdam payloads: JSON-RPC text in, JSON-RPC text out. It keeps every known block in memory.
class EthEngine {
public:
    struct Forkchoice {
        codec::Hash head, safe, finalized; // Zero when not given yet.
    };
    // EIP-2124: a checksum of genesis and the forks so far, and the time of the next one or zero.
    struct Forks {
        std::array<unsigned char, 4> hash;
        uint64_t next;
    };
    struct Network {
        uint64_t chain;
        codec::Hash genesis;
        Forks fork;
        uint64_t height;
        codec::Hash head;
    };
    struct Payload { // From the consensus client, without a known parent.
        codec::Hash hash, parent;
        codec::Data block;
    };
    struct Pooled {
        codec::Hash hash;
        unsigned char type;
        uint64_t size; // As peers get it.
        bool matches(unsigned char kind, uint64_t bytes) const {
            return type == kind && (size > bytes ? size - bytes : bytes - size) <= 8; // Envelope accounting varies.
        }
    };

private:
    struct Block {
        EthHeader header;
        std::shared_ptr<const Accounts> state; // Null when it is not kept.
        Undo changes; // From the state of the parent to this one.
        RpcBlock body;
        codec::Data raw, access{};
    };
    std::deque<codec::Hash> with_access;
    StateLock mutex;
    std::map<codec::Hash, Block> blocks;
    std::map<codec::Hash, codec::Hash> refused; // With the newest valid ancestor.
    Forkchoice chosen;
    std::optional<Forkchoice> missing; // The last one that the consensus client asked for, when its head is unknown.
    std::optional<Payload> waiting; // The newest one.
    const codec::Hash origin;
    uint64_t chain;
    EthSchedule blobs;
    const EthHistory history;
    Pool pool;
    struct Queries { // Over the chain of the head, with its accounts.
        Accounts accounts;
        Rpc rpc;
        Queries(uint64_t chain, Pool* pool) : rpc(chain, accounts, pool, RpcLimits{.answer = 64 << 20, .gas = 50'000'000}) {}
    };
    std::map<codec::Hash, BlobSidecar> sidecars; // Of the blob transactions in the pool.
    std::deque<Pooled> sent; // The newest transactions that the pool took.
    uint64_t sent_before{};  // Those that left the list.
    std::shared_ptr<Queries> queries;
    codec::Hash shown{};        // The last block in it.
    std::deque<codec::Hash> kept; // The blocks with a state besides genesis, oldest first.
    struct Job {
        std::string id;
        codec::Hash parent;
        EthHeader values;
        boost::json::array withdrawals;
        evmc_revision revision{};
        boost::json::object payload{}; // Built when first asked for.
    };
    std::deque<Job> jobs; // The newest first.

    boost::json::object new_payload(const boost::json::array& params, int version);
    boost::json::object update_forkchoice(const boost::json::array& params, int version);
    std::string start_payload(const boost::json::object& attributes, int version);
    boost::json::object get_payload(const boost::json::array& params, int version);
    // Without a version, that of the fork.
    Job job(const codec::Hash& parent, const boost::json::object& attributes, std::optional<int> version) const;
    std::pair<boost::json::object, codec::Data> build(const Job& job, const std::vector<codec::Data>* given);
    boost::json::value build_given(const boost::json::array& params, bool commit);
    std::optional<boost::json::value> more(std::string_view method, const boost::json::array& params, const RpcBlock* named);
    // Blocks of calls after a known one, on copies of its accounts. Runs without the lock, which the caller holds.
    boost::json::array simulate(const boost::json::array& params, EthHeader parent);
    boost::json::array get_bodies(const boost::json::array& params, std::string_view method);
    boost::json::value get_blobs(const boost::json::array& params, int version);
    codec::Hash add_transaction(codec::Data raw, std::span<const Pooled> asked = {}); // A blob transaction comes with its blobs. Throws EngineError.
    // Runs a block after a known parent and keeps it.
    boost::json::object add_block(const EthHeader& parent, const codec::Hash& hash, codec::Bytes raw);
    // Of a known block. Made again from the changes when it is not kept.
    std::shared_ptr<const Accounts> state_of(const codec::Hash& hash);
    std::shared_ptr<const Accounts> keep(const codec::Hash& hash, std::shared_ptr<const Accounts> state);
    void forget_final();
    bool move_head(const Forkchoice& next); // To a known block. False when the finalized block is ahead of it.
    void show_head();
    codec::Hash ancestor(codec::Hash parent, uint64_t number) const; // Zero when it is unknown.
    const Block* on_chain(uint64_t number) const;
    std::set<uint64_t> fork_times() const;
    std::vector<Forks> forks(uint64_t until) const; // From genesis on, to the one that a block of that time is in.
    boost::json::value fork_config(std::optional<uint64_t> since) const;
    // Whether the first block is the second one or an ancestor of it.
    bool leads_to(const codec::Hash& ancestor, codec::Hash hash) const;

public:
    EthEngine(Accounts accounts, const EthHeader& genesis, uint64_t chain, EthSchedule blobs, codec::Bytes raw = {}, EthHistory history = {});
    // Without the Engine API on a public port.
    std::string answer(std::string_view request, bool trusted = true);
    // Takes an encoded block without a consensus client. The highest one becomes the head, unless `lead` is false.
    // Returns why it is refused, or nothing.
    std::string import(codec::Bytes raw, bool lead = true);
    // Answers net_peerCount and admin_addPeer. Set before the first request.
    std::function<boost::json::value(std::string_view method, const boost::json::array& params)> peers;
    // Without it, blob transactions are refused.
    std::function<bool(const BlobSidecar& sidecar, std::span<const codec::Hash> hashes)> check_blobs;
    bool open_admin{}; // Whether anybody may use admin_addPeer and the methods testing_*, for test networks.

    // For other clients. A list may end before the wanted amount.
    Network network();
    bool same_forks(const Forks& other); // Whether a peer with these can be on this network.
    std::vector<codec::Data> headers(const codec::Hash& from, uint64_t amount, uint64_t skip, bool backward);
    std::vector<codec::Data> headers(uint64_t from, uint64_t amount, uint64_t skip, bool backward);
    codec::Data access_list(const codec::Hash& hash);
    std::optional<codec::Data> peer_receipts(const codec::Hash& hash, uint64_t first = 0, size_t limit = SIZE_MAX, bool* more = nullptr);
    std::optional<codec::Data> body(const codec::Hash& hash); // The lists after the header, as one list.
    // What the pool still has of the transactions after the first `seen`, which becomes the number of all so far.
    std::vector<Pooled> pooled(uint64_t& seen);
    std::optional<codec::Data> pooled(const codec::Hash& hash); // With its blobs.
    bool offer(codec::Bytes transaction, std::span<const Pooled> asked = {}); // False for wrong blobs or announcements.
    bool knows(const codec::Hash& hash);
    std::optional<EthHeader> header(codec::Bytes raw) const { return history.read(raw); } // With the fields of its fork.
    std::optional<codec::Hash> wanted();
    std::optional<Payload> payload(const codec::Hash& hash);
    // As the last applied update left it.
    Forkchoice forkchoice();
    // The block of that height on the chain of the head.
    std::optional<EthHeader> canonical(uint64_t number);
    std::shared_ptr<const Accounts> state(const codec::Hash& hash);
};
}
