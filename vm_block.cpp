#include "vm_block.hpp"
#include "contract.hpp"
#include "journal.hpp"
#include "system_calls.hpp"
#include <algorithm>
#include <boost/json.hpp>

namespace n42 {
ReplayVM::ReplayVM(const boost::json::object& genesis, bool record)
  : chain_id(genesis.at("config").at("chainId").to_number<uint64_t>()),
    accounts(read_accounts(genesis.at("alloc").as_object()).value()) {
    auto initial = changes({}, accounts);
    state.apply(initial);
    if (record) journal = encode_batch(initial);
}

bool ReplayVM::apply(const Header& h, const Header* child, std::span<const codec::Data> raw,
                     std::span<const Reward> paid) {
    auto result = execute_block(accounts, state, h, chain_id, raw, paid, child, journal ? &*journal : nullptr);
    if (!result || result->receipts.size() != raw.size()) return false;
    if (child) {
        ++checked_blocks;
        checked_txs += raw.size();
    } else tip_txs = raw.size();
    return true;
}

std::optional<BlockResult> execute_block(Accounts& accounts, StateTree& state, const Header& h,
    uint64_t chain, std::span<const codec::Data> raw, std::span<const Reward> rewards,
    const Header* child, codec::Data* journal) {
    auto staged = accounts;
    if (!run_system_calls(staged, h, chain)) return {};
    BlockResult result;
    result.receipts.reserve(raw.size());
    TransferGas gas;
    for (const auto& bytes : raw) {
        auto receipt = execute_transfer(staged, gas, h, chain, bytes);
        if (!receipt) receipt = execute_contract(staged, gas, h, chain, bytes);
        if (!receipt) return {};
        result.receipts.push_back(std::move(*receipt));
    }
    if (!run_system_calls(staged, h, chain, &result.requests)) return {};
    for (const auto& reward : rewards) credit(staged[reward.address], reward.wei);
    result.used = std::max(gas.regular, gas.state);
    if (child && (child->used != result.used || child->requests_hash != result.requests ||
                  child->receipts_root != receipts_root(result.receipts) ||
                  child->bloom != logs_bloom(result.receipts))) return {};
    auto writes = changes(accounts, staged);
    if (child) {
        auto undo = state.apply_reversible(writes);
        if (child->state_root != state.root()) {
            if (!state.rollback(std::move(undo))) throw std::logic_error("state rollback failed");
            return {};
        }
        if (journal) codec::append(*journal, encode_batch(writes));
    } else state.apply(writes);
    accounts.swap(staged);
    return result;
}
}
