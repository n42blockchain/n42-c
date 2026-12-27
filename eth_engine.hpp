#pragma once
#include "eth_block.hpp"
#include <boost/json.hpp>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace n42 {
// The Engine API for Amsterdam payloads: JSON-RPC text in, JSON-RPC text out. Every known block keeps its state in memory.
class EthEngine {
    struct Block {
        EthHeader header;
        std::shared_ptr<const Accounts> state;
    };
    std::mutex mutex;
    std::map<codec::Hash, Block> blocks;
    std::map<codec::Hash, codec::Hash> refused; // With the newest valid ancestor.
    codec::Hash head, safe{}, finalized{};
    uint64_t chain;
    EthSchedule blobs;

    boost::json::object new_payload(const boost::json::array& params);
    boost::json::object update_forkchoice(const boost::json::array& params);
    // Whether the first block is the second one or an ancestor of it.
    bool leads_to(const codec::Hash& ancestor, codec::Hash hash) const;

public:
    EthEngine(Accounts accounts, const EthHeader& genesis, uint64_t chain, EthSchedule blobs);
    std::string answer(std::string_view request);
    // The block that the last applied forkchoice made the head.
    EthHeader head_block();
};
}
