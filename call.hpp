#pragma once
#include "rpc.hpp"
#include "world.hpp"
#include <boost/json.hpp>
#include <test/state/transaction.hpp>

// Calls of JSON-RPC on any state, without a signature.
namespace n42 {
struct RpcError {
    int code;
    std::string message;
    std::optional<boost::json::value> data{};
};

// Precompiles that a caller wants elsewhere, or replaced by code.
struct Moved {
    std::map<Address, Address> at; // From where.
    std::set<Address> off;
};

// The state that a call runs on.
struct CallView : WorldView {
    using WorldView::WorldView;
    std::optional<Address> caller; // Counts as an account without code.
    const Moved* moved{};
    bool delegations = true; // Whether code can name other code, as from Prague on.
    // evmone would follow it in any fork. Without the mark the code still ends at its first byte.
    evmc::bytes without_mark(evmc::bytes code) const {
        if (!delegations && code.size() == 23 && code[0] == 0xef && code[1] == 1 && !code[2]) code[1] = 0;
        return code;
    }
    virtual void check() const {} // Throws when some of the answers were wrong.
    std::optional<Account> get_account(const evmc::address& address) const noexcept override;
    evmc::bytes get_account_code(const evmc::address& address) const noexcept override;
};

struct CallTerms {
    uint64_t gas;       // At most, unless the call wants less.
    bool simulated{};   // For eth_simulateV1, with its error codes and a transaction to show.
    bool validated{};   // The nonce and the fee have to be right as well.
    Touched* list{};
    Tracer* tracer{};
};
struct CallOutcome {
    bool success{}, reverted{}, no_gas{};
    uint64_t used{}, most{}; // Gas, and gas before refunds.
    codec::Data output{};
    evmone::state::Transaction sent{};
    evmone::state::TransactionReceipt receipt{};
};
// The gas that may be used is taken from `left`. Without a revision in the rules, the terms are those of N42's own chain.
CallOutcome run_call(const boost::json::object& call, const Header& head, const BlockRules& rules, CallView& view, uint64_t chain,
                     uint64_t& left, const CallTerms& terms);
// Encoded with a signature of zeros.
codec::Data encode_unsigned(const evmone::state::Transaction& tx);
// Changes accounts as `stateOverrides` says. Precompiles can only move where the caller wants to know of it.
void override_state(Accounts& accounts, const boost::json::object& wanted, int revision, Moved* moved = {});

boost::json::object log_json(const RpcBlock& block, const codec::Hash& tx, size_t index, size_t log_index, const Log& log);
// Without signatures, the senders are given.
boost::json::object block_json(const RpcBlock& block, uint64_t chain, bool full, const std::vector<Address>* senders = {});
}
