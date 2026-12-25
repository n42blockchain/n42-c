#include "contract.hpp"
#include "gas.hpp"
#include "delegation.hpp"
#include "vm_storage.hpp"
#include <evmone/evmone.h>
#include <algorithm>

namespace n42 {
using namespace codec;

// Only straight-line storage programs. No branches into unchecked code or host calls.
static bool single_frame(Bytes code) {
    for (size_t pc = 0; pc < code.size(); ++pc) {
        auto op = code[pc];
        if (op == 0 || op == 0xf3) return true; // STOP, RETURN
        if (op >= 0x5f && op <= 0x7f) pc += op - 0x5f; // PUSH0..PUSH32
        else if (op != 0x01 && op != 0x33 && op != 0x35 && op != 0x39 && op != 0x52 &&
                 op != 0x54 && op != 0x55 && (op < 0xa0 || op > 0xa4)) return false;
    }
    return true;
}

std::optional<Receipt> execute_contract(Accounts& accounts, TransferGas& gas, const Header& h, uint64_t chain, Bytes raw) {
    auto tx = decode_transaction(raw, chain, h.limit);
    if (!tx || tx->value || !tx->access.empty() ||
        tx->gas > (1 << 24) || std::max(gas.regular, gas.state) > h.limit - tx->gas) return {};
    auto sender = recover_sender(*tx);
    if (!sender || !accounts.contains(*sender)) return {};
    auto& payer = accounts.at(*sender);
    auto cost = check_gas(*tx, *sender, h.fee);
    if (!cost || payer.nonce != tx->nonce || !payer.code.empty() ||
        tx->fee * tx->gas > payer.balance) return {};

    Address addr;
    Delegation call{};
    const bool create = !tx->to;
    if (create) {
        auto fields = rlp(*sender);
        append(fields, rlp(tx->nonce));
        const auto hash = keccak(list(fields));
        std::copy_n(hash.end() - addr.size(), addr.size(), addr.begin());
        if (accounts.contains(addr)) return {};
        call.target.nonce = 1;
        call.code_address = addr;
        call.state = 120 * 1530;
    } else {
        addr = *tx->to;
        auto prepared = prepare_delegation(accounts, *tx, chain);
        if (!prepared || addr == *sender || precompile(addr) || precompile(prepared->code_address) ||
            !accounts.contains(prepared->code_address) || accounts.at(prepared->code_address).code.empty()) return {};
        call = std::move(*prepared);
    }
    const auto& code = create ? tx->data : accounts.at(call.code_address).code;
    if (!single_frame(code) || (addr != call.code_address && call.code_address == h.maker)) return {};
    StorageHost host(h, chain, addr, call.target);
    evmc_message msg{};
    msg.kind = create ? EVMC_CREATE : EVMC_CALL;
    msg.recipient = host.recipient;
    msg.code_address = std::bit_cast<evmc::address>(call.code_address);
    msg.sender = std::bit_cast<evmc::address>(*sender);
    if (!create) {
        msg.input_data = tx->data.data();
        msg.input_size = tx->data.size();
    }
    // Below the regular cap, all state gas spills into the regular budget.
    uint64_t state = call.state;
    const auto upfront = cost->intrinsic + call.regular + state;
    if (tx->gas < upfront) return {};
    msg.gas = tx->gas - upfront;
    evmc::VM vm{evmc_create_evmone()};
    if (!vm || !vm.is_abi_compatible()) return {};
    auto result = vm.execute(host, EVMC_AMSTERDAM, msg, code.data(), code.size());
    if (result.status_code != EVMC_SUCCESS) return {};
    state += result.state_gas.spilled;
    uint64_t used = tx->gas - result.gas_left;
    if (create) {
        if (result.output_size > 65536 || (result.output_size && result.output_data[0] == 0xef)) return {};
        const auto deposit = result.output_size * 1530;
        state += deposit;
        used += deposit + 6 * ((result.output_size + 31) / 32);
        if (used > tx->gas) return {};
        if (result.output_size) call.target.code.assign(result.output_data, result.output_data + result.output_size);
    }
    auto refund = std::min<uint64_t>(used / 5, std::max<int64_t>(result.gas_refund, 0));
    auto paid = std::max(cost->floor, used - refund);
    if (gas.paid > UINT64_MAX - paid) return {};
    Receipt receipt{true, gas.paid + paid, {}};
    for (const auto& entry : host.recorded_logs) {
        Log log{std::bit_cast<Address>(entry.creator), {}, Data(entry.data.begin(), entry.data.end())};
        for (const auto& topic : entry.topics) log.topics.push_back(std::bit_cast<Hash>(topic));
        receipt.logs.push_back(std::move(log));
    }
    host.save(call.target);
    accounts.insert_or_assign(addr, std::move(call.target));
    for (auto& [key, account] : call.others) accounts.insert_or_assign(key, std::move(account));
    ++payer.nonce;
    payer.balance -= cost->price * paid;
    if (cost->tip) credit(accounts[h.maker], cost->tip * paid);
    gas.paid += paid;
    gas.state += state;
    gas.regular += std::max(cost->floor, used - state);
    return receipt;
}
}
