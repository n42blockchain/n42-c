#include "contract.hpp"
#include "gas.hpp"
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
        else if (op != 0x35 && op != 0x39 && op != 0x54 && op != 0x55) return false;
    }
    return true;
}

bool execute_contract(Accounts& accounts, TransferGas& gas, const Header& h, uint64_t chain, Bytes raw) {
    auto tx = decode_transaction(raw, chain, h.limit);
    if (!tx || tx->value || !tx->access.empty() || !tx->authorizations.empty() ||
        tx->gas > (1 << 24) || std::max(gas.regular, gas.state) > h.limit - tx->gas) return false;
    auto sender = recover_sender(*tx);
    if (!sender || !accounts.contains(*sender)) return false;
    auto& payer = accounts.at(*sender);
    auto cost = check_gas(*tx, *sender, h.fee);
    if (!cost || payer.nonce != tx->nonce || !payer.code.empty() ||
        tx->fee * tx->gas > payer.balance) return false;

    Address addr;
    Account created;
    const bool create = !tx->to;
    if (create) {
        auto fields = rlp(*sender);
        append(fields, rlp(tx->nonce));
        const auto hash = keccak(list(fields));
        std::copy_n(hash.end() - addr.size(), addr.size(), addr.begin());
        if (accounts.contains(addr)) return false;
        created.nonce = 1;
    } else {
        addr = *tx->to;
        if (precompile(addr) || !accounts.contains(addr) || accounts.at(addr).code.empty()) return false;
    }
    auto& target = create ? created : accounts.at(addr);
    const auto& code = create ? tx->data : target.code;
    if (!single_frame(code)) return false;
    StorageHost host(h, chain, addr, target);
    evmc_message msg{};
    msg.kind = create ? EVMC_CREATE : EVMC_CALL;
    msg.recipient = msg.code_address = host.recipient;
    msg.sender = std::bit_cast<evmc::address>(*sender);
    if (!create) {
        msg.input_data = tx->data.data();
        msg.input_size = tx->data.size();
    }
    // Below the regular cap, all state gas spills into the regular budget.
    uint64_t state = create ? 120 * 1530 : 0;
    if (tx->gas < cost->intrinsic + state) return false;
    msg.gas = tx->gas - cost->intrinsic - state;
    evmc::VM vm{evmc_create_evmone()};
    if (!vm || !vm.is_abi_compatible()) return false;
    auto result = vm.execute(host, EVMC_AMSTERDAM, msg, code.data(), code.size());
    if (result.status_code != EVMC_SUCCESS) return false;
    state += result.state_gas.spilled;
    uint64_t used = tx->gas - result.gas_left;
    if (create) {
        if (result.output_size > 65536 || (result.output_size && result.output_data[0] == 0xef)) return false;
        const auto deposit = result.output_size * 1530;
        state += deposit;
        used += deposit + 6 * ((result.output_size + 31) / 32);
        if (used > tx->gas) return false;
        if (result.output_size) created.code.assign(result.output_data, result.output_data + result.output_size);
    }
    auto refund = std::min<uint64_t>(used / 5, std::max<int64_t>(result.gas_refund, 0));
    auto paid = std::max(cost->floor, used - refund);
    if (gas.paid > UINT64_MAX - paid) return false;
    host.save(target);
    if (create) accounts.emplace(addr, std::move(created));
    ++payer.nonce;
    payer.balance -= cost->price * paid;
    if (cost->tip) credit(accounts[h.maker], cost->tip * paid);
    gas.paid += paid;
    gas.state += state;
    gas.regular += std::max(cost->floor, used - state);
    return true;
}
}
