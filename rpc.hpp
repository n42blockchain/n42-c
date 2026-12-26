#pragma once
#include "accounts.hpp"
#include "execution.hpp"
#include "pool.hpp"
#include <boost/json/value.hpp>
#include <deque>

namespace n42 {
struct RpcBlock {
    Header header;
    size_t size; // Of the encoded block.
    std::vector<codec::Data> transactions;
    std::vector<Reward> rewards;
    std::vector<Receipt> receipts;
};

struct RpcLimits {
    size_t blocks = 4096; // Kept for queries, the newest ones.
    size_t batch = 100;   // Calls in one request.
    size_t logs = 10'000, answer = 16 << 20;
    // Gas of one execution, and of all executions in one request together.
    uint64_t gas = 30'000'000, request_gas = 240'000'000;
};

// JSON-RPC over final blocks. The state is the one after the newest block. The caller serializes all calls with
// changes to the accounts and the pool, and supplies the transport.
class Rpc {
public:
    // The accounts outlive this object. Without a pool, transactions are refused.
    Rpc(uint64_t chain, const Accounts& accounts, Pool* pool = {}, RpcLimits limits = {})
        : chain(chain), accounts(accounts), pool(pool), limits(limits) {}

    // Start with genesis or a trusted final block, then add each final block once the accounts include it.
    bool add(RpcBlock block);
    std::string answer(std::string_view request);

    // Called with each transaction that the pool took from a caller.
    std::function<void(codec::Bytes)> publish;

private:
    struct Execution;
    struct Place { uint64_t number; size_t index; };

    uint64_t chain;
    const Accounts& accounts;
    Pool* pool;
    RpcLimits limits;
    std::deque<RpcBlock> blocks;
    std::map<codec::Hash, uint64_t> numbers;
    std::map<codec::Hash, Place> places;
    uint64_t gas_left{}; // Of the current request.

    boost::json::value answer_one(const boost::json::value& request);
    boost::json::value call(std::string_view method, const boost::json::array& params);
    std::optional<uint64_t> height_of(const boost::json::value* block) const;
    const RpcBlock* find(const boost::json::value* block) const;
    const Account& account(const boost::json::array& params, size_t block) const;
    boost::json::value logs(const boost::json::value& filter) const;
    Execution execute(const boost::json::object& call, const Header& head, uint64_t gas);
    uint64_t estimate(const boost::json::object& call, const Header& head);
};

// Decode a block without checking it against its header.
std::optional<RpcBlock> rpc_block(codec::Bytes encoded);
}
