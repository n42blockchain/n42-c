#pragma once
#include "contract.hpp"
#include "vm_storage.hpp"
#include <evmone/evmone.h>
#include <state/precompiles.hpp>
#include <set>

namespace n42 {
// Offline fixture host. All balances, logs and writes stay local until execution succeeds.
struct NestedHost : StorageHost {
    using StorageHost::StorageHost;
    evmc::VM vm{evmc_create_evmone()};
    Accounts world;
    std::set<Address> warm, created, destroyed;
    std::vector<Log> logs;
    bool unsupported{};

    bool account_exists(const evmc::address& a) const noexcept override {
        auto it = world.find(std::bit_cast<Address>(a));
        return it != world.end() && !it->second.empty();
    }

    evmc::bytes32 get_code_hash(const evmc::address& a) const noexcept override {
        if (!account_exists(a)) return {};
        return std::bit_cast<evmc::bytes32>(codec::keccak(world.at(std::bit_cast<Address>(a)).code));
    }

    size_t copy_code(const evmc::address& a, size_t offset, uint8_t* dst, size_t len) const noexcept override {
        auto it = world.find(std::bit_cast<Address>(a));
        if (it == world.end() || offset >= it->second.code.size()) return 0;
        auto count = std::min(len, it->second.code.size() - offset);
        std::copy_n(it->second.code.data() + offset, count, dst);
        return count;
    }

    uint64_t get_nonce(const evmc::address& a) const noexcept override {
        auto it = world.find(std::bit_cast<Address>(a));
        return it == world.end() ? 0 : it->second.nonce;
    }

    evmc::uint256be get_balance(const evmc::address& a) const noexcept override {
        evmc::uint256be out{};
        auto it = world.find(std::bit_cast<Address>(a));
        if (it != world.end() && it->second.balance) {
            const auto& value = it->second.balance;
            export_bits(value, out.bytes + 31 - boost::multiprecision::msb(value) / 8, 8);
        }
        return out;
    }

    evmc_access_status access_account(const evmc::address& a) noexcept override {
        auto addr = std::bit_cast<Address>(a);
        return precompile(addr) || !warm.insert(addr).second ? EVMC_ACCESS_WARM : EVMC_ACCESS_COLD;
    }

    void emit_log(const evmc::address& addr, const uint8_t* data, size_t size,
                  const evmc::bytes32 topics[], size_t count) noexcept override {
        Log log{std::bit_cast<Address>(addr), {}, {}};
        if (size) log.data.assign(data, data + size);
        for (size_t i = 0; i < count; ++i) log.topics.push_back(std::bit_cast<codec::Hash>(topics[i]));
        logs.push_back(std::move(log));
    }

    void move_value(const Address& from, const Address& to, Fee value) {
        if (!value || from == to) return;
        world[from].balance -= value;
        credit(world[to], value);
        logs.push_back(transfer_log(from, to, value));
    }

    bool selfdestruct(const evmc::address& addr, const evmc::address& heir) noexcept override {
        auto from = std::bit_cast<Address>(addr);
        move_value(from, std::bit_cast<Address>(heir), world[from].balance);
        return created.contains(from) && destroyed.insert(from).second;
    }

    size_t get_code_size(const evmc::address& addr) const noexcept override {
        auto it = world.find(std::bit_cast<Address>(addr));
        return it == world.end() ? 0 : it->second.code.size();
    }

    evmc::bytes32 get_block_hash(int64_t number) const noexcept override {
        if (number < 0 || number >= tx_context.block_number || tx_context.block_number - number > 256) return {};
        if (number == tx_context.block_number - 1) return block_hash;
        // EIP-2935 records each parent before user transactions run.
        static constexpr Address history{
            0x00,0x00,0xf9,0x08,0x27,0xf1,0xc5,0x3a,0x10,0xcb,0x7a,0x02,0x33,0x5b,0x17,0x53,0x20,0x00,0x29,0x35};
        auto it = world.find(history);
        if (it == world.end()) return {};
        auto key = std::bit_cast<codec::Hash>(evmc::bytes32{uint64_t(number % 8191)});
        auto slot = it->second.storage.find(key);
        return slot == it->second.storage.end() ? evmc::bytes32{} : std::bit_cast<evmc::bytes32>(slot->second);
    }

    evmc::Result fail() {
        unsupported = true;
        return evmc::Result{EVMC_FAILURE};
    }

    evmc::Result call(const evmc_message& msg) noexcept override try {
        if (msg.depth > 8 || msg.state_gas) return fail();
        // STATICCALL and DELEGATECALL to an ordinary address with no code.
        if (msg.kind == EVMC_DELEGATECALL || (msg.flags & EVMC_STATIC)) {
            auto addr = std::bit_cast<Address>(msg.code_address);
            if (precompile(addr) || (world.contains(addr) && !world.at(addr).code.empty())) return fail();
            return evmc::Result{EVMC_SUCCESS, msg.gas};
        }
        if (msg.flags & ~EVMC_DELEGATED) return fail();
        const auto from = std::bit_cast<Address>(msg.sender);
        const auto to = std::bit_cast<Address>(msg.recipient);
        Fee value;
        import_bits(value, msg.value.bytes, msg.value.bytes + 32);
        const bool create = msg.kind == EVMC_CREATE || msg.kind == EVMC_CREATE2;
        if (create) {
            if (world.contains(to)) return fail();
            ++world[from].nonce;
        } else if (msg.kind != EVMC_CALL) return fail();
        // No child code can revert this transfer. A zero-value call creates no account.
        else if (!msg.flags && std::bit_cast<Address>(msg.code_address) == to && !precompile(to)) {
            auto it = world.find(to);
            if (it == world.end() || it->second.code.empty()) {
                move_value(from, to, value);
                return evmc::Result{EVMC_SUCCESS, msg.gas};
            }
        }
        // A reverted child keeps its caller's nonce increment and destination warmth.
        auto previous = world;
        auto saved_storage = accounts;
        auto accessed = warm, fresh = created, dead = destroyed;
        const auto log_count = logs.size();
        if (create) {
            world[to].nonce = 1;
            created.insert(to);
        }
        move_value(from, to, value);
        auto frame = msg;
        if (create) {
            frame.input_data = nullptr;
            frame.input_size = 0;
        }
        codec::Data code;
        if (!create) code = world[std::bit_cast<Address>(msg.code_address)].code;
        else if (msg.input_size) code.assign(msg.input_data, msg.input_data + msg.input_size);
        if (!accounts.contains(msg.recipient)) load(msg.recipient, world[to]);
        auto result = run(frame, code);
        if (result.status_code != EVMC_SUCCESS) {
            accounts = std::move(saved_storage);
            world = std::move(previous);
            warm = std::move(accessed);
            created = std::move(fresh);
            destroyed = std::move(dead);
            logs.resize(log_count);
        } else save(world[to], msg.recipient);
        return result;
    } catch (const std::exception&) {
        return fail();
    }

    evmc::Result run(const evmc_message& msg, codec::Bytes code) {
        const auto to = std::bit_cast<Address>(msg.recipient);
        if (msg.kind != EVMC_CREATE && msg.kind != EVMC_CREATE2 && !(msg.flags & EVMC_DELEGATED) &&
            evmone::state::is_precompile(EVMC_AMSTERDAM, msg.code_address))
            return evmone::state::call_precompile(EVMC_AMSTERDAM, msg);
        auto result = vm.execute(*this, EVMC_AMSTERDAM, msg, code.data(), code.size());
        if (result.status_code < 0) return fail();
        if (result.status_code != EVMC_SUCCESS) return result;
        if (msg.kind == EVMC_CALL) return result;
        if (result.output_size > 65536 || (result.output_size && result.output_data[0] == 0xef)) return fail();
        const int64_t deposit = result.output_size * 1530;
        const int64_t cost = deposit + 6 * ((result.output_size + 31) / 32);
        if (result.gas_left < cost) return evmc::Result{EVMC_OUT_OF_GAS};
        result.gas_left -= cost;
        result.state_gas.spilled += deposit;
        if (result.output_size) world[to].code.assign(result.output_data, result.output_data + result.output_size);
        return evmc::Result{EVMC_SUCCESS, result.gas_left, result.gas_refund, result.state_gas};
    }
};
}
