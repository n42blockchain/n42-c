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
// The Engine API for Amsterdam payloads: JSON-RPC text in, JSON-RPC text out. Every known block keeps its state in memory.
class EthEngine {
public:
    struct Forkchoice {
        codec::Hash head, safe, finalized; // Zero when not given yet.
    };

private:
    struct Block {
        EthHeader header;
        std::shared_ptr<const Accounts> state;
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
    void forget_final();
    void show_head();
    // Whether the first block is the second one or an ancestor of it.
    bool leads_to(const codec::Hash& ancestor, codec::Hash hash) const;

public:
    EthEngine(Accounts accounts, const EthHeader& genesis, uint64_t chain, EthSchedule blobs);
    // Without the Engine API on a public port.
    std::string answer(std::string_view request, bool trusted = true);
    // As the last applied update left it.
    Forkchoice forkchoice();
    // The block of that height on the chain of the head.
    std::optional<EthHeader> canonical(uint64_t number);
    std::shared_ptr<const Accounts> state(const codec::Hash& hash);
};
}
