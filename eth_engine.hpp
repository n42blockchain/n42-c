#pragma once
#include "eth_block.hpp"
#include "rpc.hpp"
#include <boost/json.hpp>
#include <deque>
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

private:
    struct Block {
        EthHeader header;
        std::shared_ptr<const Accounts> state; // Null when it is not kept.
        Undo changes; // From the state of the parent to this one.
        RpcBlock body;
    };
    std::mutex mutex;
    std::map<codec::Hash, Block> blocks;
    std::map<codec::Hash, codec::Hash> refused; // With the newest valid ancestor.
    Forkchoice chosen;
    uint64_t chain;
    EthSchedule blobs;
    Pool pool;
    Accounts current;           // Those of the head, for the queries.
    std::optional<Rpc> queries; // Over the chain of the head.
    codec::Hash shown{};        // The last block in it.
    std::deque<codec::Hash> kept; // The blocks with a state besides genesis, oldest first.
    struct Job {
        std::string id;
        codec::Hash parent;
        EthHeader values;
        boost::json::array withdrawals;
        boost::json::object payload{}; // Built when first asked for.
    };
    std::deque<Job> jobs; // The newest first.

    boost::json::object new_payload(const boost::json::array& params);
    boost::json::object update_forkchoice(const boost::json::array& params, bool amsterdam);
    std::string start_payload(const boost::json::object& attributes);
    boost::json::object get_payload(const boost::json::array& params);
    boost::json::value send_transaction(const boost::json::array& params);
    // Runs a block after a known parent and keeps it. The hashes are those of its blobs, when the caller names them.
    boost::json::object add_block(const EthHeader& parent, const codec::Hash& hash, codec::Bytes raw,
                                  const std::vector<codec::Hash>* blob_hashes);
    // Of a known block. Made again from the changes when it is not kept.
    std::shared_ptr<const Accounts> state_of(const codec::Hash& hash);
    std::shared_ptr<const Accounts> keep(const codec::Hash& hash, std::shared_ptr<const Accounts> state);
    void forget_final();
    void show_head();
    // Whether the first block is the second one or an ancestor of it.
    bool leads_to(const codec::Hash& ancestor, codec::Hash hash) const;

public:
    EthEngine(Accounts accounts, const EthHeader& genesis, uint64_t chain, EthSchedule blobs);
    // Without the Engine API on a public port.
    std::string answer(std::string_view request, bool trusted = true);
    // Takes an encoded block without a consensus client. The highest one becomes the head. Returns why it is refused, or nothing.
    std::string import(codec::Bytes raw);
    // As the last applied update left it.
    Forkchoice forkchoice();
    // The block of that height on the chain of the head.
    std::optional<EthHeader> canonical(uint64_t number);
    std::shared_ptr<const Accounts> state(const codec::Hash& hash);
};
}
