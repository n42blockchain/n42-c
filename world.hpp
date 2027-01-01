#pragma once
#include "accounts.hpp"
#include "execution.hpp"
#include "transfer.hpp"
#include <test/state/bal.hpp>
#include <test/state/block.hpp>
#include <test/state/state_diff.hpp>
#include <test/state/state_view.hpp>
#include <test/state/transaction.hpp>

namespace n42 {
inline intx::uint256 word(const Fee& value) {
    intx::uint256 out{};
    export_bits(value, &out[0], 64, false);
    return out;
}

struct WorldView : evmone::state::StateView, evmone::state::BlockHashes {
    const Accounts& world;
    const Header& header;
    bool empties;
    WorldView(const Accounts& accounts, const Header& h, bool empty_accounts = false) : world(accounts), header(h), empties(empty_accounts) {}

    std::optional<Account> get_account(const evmc::address& addr) const noexcept override {
        auto it = world.find(std::bit_cast<Address>(addr));
        if (it == world.end() || (!empties && it->second.empty())) return {};
        const auto& a = it->second;
        // Slots are only asked of an account without nonce and code.
        return Account{a.nonce, word(a.balance), std::bit_cast<evmc::bytes32>(a.code.hash()), !a.nonce && a.code.empty() && !a.storage.empty()};
    }

    evmc::bytes get_account_code(const evmc::address& addr) const noexcept override {
        auto it = world.find(std::bit_cast<Address>(addr));
        if (it == world.end()) return {};
        return {it->second.code.begin(), it->second.code.end()};
    }

    evmc::bytes32 get_storage(const evmc::address& addr, const evmc::bytes32& key) const noexcept override {
        auto it = world.find(std::bit_cast<Address>(addr));
        if (it == world.end()) return {};
        return std::bit_cast<evmc::bytes32>(it->second.storage.get(std::bit_cast<codec::Hash>(key)));
    }

    evmc::bytes32 get_block_hash(int64_t number) const noexcept override {
        if (number < 0 || uint64_t(number) >= header.number || header.number - number > 256) return {};
        if (uint64_t(number) == header.number - 1) return std::bit_cast<evmc::bytes32>(header.parent);
        using namespace evmc::literals;
        return get_storage(0x0000f90827f1c53a10cb7a02335b175320002935_address, evmc::bytes32{uint64_t(number % 8191)});
    }
};

inline evmc_revision revision_of(const BlockRules& rules) {
    return rules.revision ? static_cast<evmc_revision>(*rules.revision) : rules.osaka ? EVMC_OSAKA : EVMC_AMSTERDAM;
}

inline evmone::state::BlockInfo block_info(const Header& h, uint64_t chain, const BlockRules& rules = {}) {
    evmone::state::BlockInfo block{};
    block.number = h.number;
    block.slot_number = rules.slot.value_or(h.number);
    block.prev_randao = std::bit_cast<evmc::bytes32>(rules.prev_randao);
    block.timestamp = h.time;
    block.gas_limit = h.limit;
    block.coinbase = std::bit_cast<evmc::address>(h.maker);
    block.chain_id = chain;
    block.base_fee = uint64_t(h.fee);
    block.difficulty = rules.difficulty;
    // The same opcode before the merge.
    if (rules.difficulty) block.prev_randao = intx::be::store<evmc::bytes32>(intx::uint256{uint64_t(rules.difficulty)});
    block.blob_base_fee = word(rules.blob_fee);
    block.parent_hash = std::bit_cast<evmc::bytes32>(h.parent);
    block.parent_beacon_block_root = std::bit_cast<evmc::bytes32>(h.evidence_root);
    return block;
}

// The access list of a block so far (EIP-7928).
struct BlockAccess {
    const WorldView& before; // The state at the start of the block.
    evmone::state::BalBuilder builder;
    uint32_t index; // Zero for the first system calls, then the transaction from one, then the end of the block.
    void record(const evmone::state::StateDiff& diff) { builder.record_diff(index, diff, before); }
};

// Takes the outcome of a transaction into the accounts and the gas of its block.
Receipt settle(Accounts& accounts, TransferGas& gas, const evmone::state::TransactionReceipt& result, uint64_t blob_gas, const BlockRules& rules);

inline void apply_diff(Accounts& accounts, const evmone::state::StateDiff& diff, bool empty_accounts = false) {
    for (const auto& change : diff.modified_accounts) {
        auto& a = accounts[std::bit_cast<Address>(change.addr)];
        a.nonce = change.nonce;
        import_bits(a.balance, &change.balance[0], &change.balance[0] + 4, 64, false);
        if (change.code) a.code = codec::Data(change.code->begin(), change.code->end());
        for (const auto& [key, value] : change.modified_storage) {
            auto slot = std::bit_cast<codec::Hash>(key);
            if (value == evmc::bytes32{}) a.storage.erase(slot);
            else a.storage[slot] = std::bit_cast<codec::Hash>(value);
        }
    }
    for (const auto& addr : diff.deleted_accounts) {
        if (empty_accounts) {
            accounts.erase(std::bit_cast<Address>(addr));
            continue;
        }
        auto it = accounts.find(std::bit_cast<Address>(addr));
        if (it != accounts.end()) it->second = {};
    }
}
}
