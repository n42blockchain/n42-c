#include "contract.hpp"
#include "gas.hpp"
#include "delegation.hpp"
#include "nested.hpp"
#include <algorithm>

namespace n42 {
using namespace codec;

std::optional<Receipt> execute_contract(Accounts& accounts, TransferGas& gas, const Header& h, uint64_t chain, Bytes raw) {
    auto tx = decode_transaction(raw, chain, h.limit);
    if (!tx || tx->gas > (1 << 24) || std::max(gas.regular, gas.state) > h.limit - tx->gas) return {};
    auto sender = recover_sender(*tx);
    if (!sender || !accounts.contains(*sender)) return {};
    const auto& payer = accounts.at(*sender);
    auto cost = check_gas(*tx, *sender, h.fee);
    if (!cost || payer.nonce != tx->nonce || !payer.code.empty() ||
        payer.balance < tx->value || tx->fee * tx->gas > payer.balance - tx->value) return {};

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
        auto prepared = prepare_delegation(accounts, *tx, chain, *sender);
        if (!prepared || addr == *sender) return {};
        if (precompile(addr)) {
            if (!tx->authorizations.empty()) return {};
            if (tx->value && prepared->target.empty()) prepared->state = 120 * 1530;
        } else if (!accounts.contains(prepared->code_address) || accounts.at(prepared->code_address).code.empty() ||
                   (addr != prepared->code_address && prepared->code_address == h.maker)) return {};
        call = std::move(*prepared);
    }

    NestedHost host(h, chain, addr, call.target);
    if (!host.vm || !host.vm.is_abi_compatible()) return {};
    host.world = accounts;
    host.world.insert_or_assign(addr, std::move(call.target));
    for (auto& [key, account] : call.others) host.world.insert_or_assign(key, std::move(account));
    host.warm = {*sender, addr, h.maker, call.code_address};
    for (const auto& [address, slots] : tx->access) {
        host.warm.insert(address);
        if (slots.empty()) continue;
        const auto account = std::bit_cast<evmc::address>(address);
        // Load original values before warming slots in the EVMC cache.
        if (!host.accounts.contains(account) && host.world.contains(address))
            host.load(account, host.world.at(address));
        for (const auto& key : slots) host.access_storage(account, std::bit_cast<evmc::bytes32>(key));
    }
    if (create) host.created.insert(addr);
    host.world.at(*sender).balance -= cost->price * tx->gas;
    host.move_value(*sender, addr, tx->value);
    evmc_message msg{};
    msg.kind = create ? EVMC_CREATE : EVMC_CALL;
    msg.recipient = host.recipient;
    msg.code_address = std::bit_cast<evmc::address>(call.code_address);
    msg.sender = std::bit_cast<evmc::address>(*sender);
    host.tx_context.tx_origin = msg.sender;
    if (cost->price) export_bits(cost->price, host.tx_context.tx_gas_price.bytes + 31 -
                                 boost::multiprecision::msb(cost->price) / 8, 8);
    if (tx->value) export_bits(tx->value, msg.value.bytes + 31 - boost::multiprecision::msb(tx->value) / 8, 8);
    if (!create) {
        msg.input_data = tx->data.data();
        msg.input_size = tx->data.size();
    }
    // Below the regular cap, all state gas spills into the regular budget.
    uint64_t state = call.state;
    const auto upfront = cost->intrinsic + call.regular + state;
    if (tx->gas < upfront) return {};
    msg.gas = tx->gas - upfront;
    // A reverted child may replace the host's account map during this frame.
    const auto code = create ? tx->data : host.world.at(call.code_address).code;
    auto result = host.run(msg, code);
    if (host.unsupported) return {};
    const bool success = result.status_code == EVMC_SUCCESS;
    if (!success && !tx->authorizations.empty()) return {};
    if (!success && create) state = 0;
    state += result.state_gas.spilled;
    uint64_t used = tx->gas - result.gas_left;
    auto refund = std::min<uint64_t>(used / 5, std::max<int64_t>(result.gas_refund, 0));
    auto paid = std::max(cost->floor, used - refund);
    if (gas.paid > UINT64_MAX - paid) return {};
    Receipt receipt{success, gas.paid + paid, {}};
    if (success) {
        host.save(host.world.at(addr));
        for (const auto& key : host.destroyed) {
            auto& account = host.world.at(key);
            account = Account{0, account.balance, {}, {}};
        }
        accounts = std::move(host.world);
        receipt.logs = std::move(host.logs);
    }
    ++accounts.at(*sender).nonce;
    if (success) credit(accounts.at(*sender), cost->price * (tx->gas - paid));
    else accounts.at(*sender).balance -= cost->price * paid;
    if (cost->tip) credit(accounts[h.maker], cost->tip * paid);
    gas.paid += paid;
    gas.state += state;
    gas.regular += std::max(cost->floor, used - state);
    return receipt;
}
}
