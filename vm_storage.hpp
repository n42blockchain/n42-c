#pragma once
#include "accounts.hpp"
#include <evmc/mocked_host.hpp>
#include <bit>

namespace n42 {
// Single-account host for isolated EVMC fixture calls.
struct StorageHost : evmc::MockedHost {
    evmc::address recipient;

    StorageHost(const Header& h, uint64_t chain, const Address& addr, const Account& account)
      : recipient(std::bit_cast<evmc::address>(addr)) {
        block_hash = std::bit_cast<evmc::bytes32>(h.parent);
        tx_context.blob_base_fee = evmc::bytes32{1};
        tx_context.block_number = h.number;
        tx_context.block_slot_number = h.number;
        tx_context.block_timestamp = h.time;
        tx_context.block_gas_limit = h.limit;
        tx_context.block_coinbase = std::bit_cast<evmc::address>(h.maker);
        tx_context.chain_id = evmc::bytes32{chain};
        if (h.fee) export_bits(h.fee, tx_context.block_base_fee.bytes + 31 -
                               boost::multiprecision::msb(h.fee) / 8, 8);
        load(recipient, account);
    }

    void load(const evmc::address& addr, const Account& account) {
        auto& target = accounts[addr];
        for (const auto& [key, value] : account.storage)
            target.storage.emplace(std::bit_cast<evmc::bytes32>(key), std::bit_cast<evmc::bytes32>(value));
    }

    void save(Account& account) const { save(account, recipient); }

    void save(Account& account, const evmc::address& addr) const {
        for (const auto& [slot, value] : accounts.at(addr).storage) {
            auto key = std::bit_cast<codec::Hash>(slot);
            if (evmc::is_zero(value.current)) account.storage.erase(key);
            else account.storage[key] = std::bit_cast<codec::Hash>(value.current);
        }
    }
};
}
