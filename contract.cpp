#include "contract.hpp"
#include "transaction.hpp"
#include "vm.hpp"
#include "world.hpp"
#include <test/state/requests.hpp>
#include <test/state/state.hpp>

namespace n42 {
namespace vmstate = evmone::state;

TransactionRules transaction_rules(int revision) {
    return {revision < EVMC_BERLIN ? 0 : revision < EVMC_LONDON ? 1 : revision < EVMC_CANCUN ? 2 : revision < EVMC_PRAGUE ? 3 : 4,
            revision >= EVMC_SPURIOUS_DRAGON, revision >= EVMC_HOMESTEAD, revision >= EVMC_AMSTERDAM};
}

static vmstate::Transaction evm_input(const Transaction& tx, const Address& sender, uint64_t chain) {
    vmstate::Transaction input{};
    input.type = tx.type == 5 ? vmstate::Transaction::Type::eip1559 : static_cast<vmstate::Transaction::Type>(tx.type);
    input.sender = std::bit_cast<evmc::address>(sender);
    if (tx.to) input.to = std::bit_cast<evmc::address>(*tx.to);
    input.chain_id = chain;
    input.nonce = tx.nonce;
    input.gas_limit = tx.gas;
    input.max_gas_price = word(tx.fee);
    input.max_priority_gas_price = word(tx.tip);
    input.value = word(tx.value);
    input.data.assign(tx.data.begin(), tx.data.end());
    for (const auto& [addr, keys] : tx.access) {
        auto& slots = input.access_list.emplace_back().second;
        input.access_list.back().first = std::bit_cast<evmc::address>(addr);
        for (const auto& key : keys) slots.push_back(std::bit_cast<evmc::bytes32>(key));
    }
    for (const auto& a : tx.authorizations)
        input.authorization_list.push_back({word(a.chain), std::bit_cast<evmc::address>(a.address),
                                            a.nonce, a.parity, word(a.r), word(a.s)});

    input.max_blob_gas_price = word(tx.blob_fee);
    for (const auto& hash : tx.blobs) input.blob_hashes.push_back(std::bit_cast<evmc::bytes32>(hash));
    return input;
}

bool fits_fork(const Transaction& tx, const Address& sender, int revision) {
    Accounts rich;
    rich[sender].nonce = tx.nonce;
    rich[sender].balance = ~Fee{};
    const Header h{};
    const WorldView view(rich, h);
    vmstate::BlockInfo block{};
    block.blob_base_fee = 0;
    const auto check = vmstate::validate_transaction(view, block, evm_input(tx, sender, block.chain_id), static_cast<evmc_revision>(revision),
                                                     INT64_MAX, INT64_MAX, INT64_MAX);
    return std::holds_alternative<vmstate::TransactionProperties>(check);
}

// The library has one name for both costs of a transaction and one for both limits of its blobs.
static std::string refusal_of(std::error_code error, const WorldView& view, vmstate::BlockInfo block, vmstate::Transaction tx,
                              evmc_revision revision, uint64_t blob_gas_left) {
    if (error == vmstate::make_error_code(vmstate::BLOB_GAS_LIMIT_EXCEEDED) && tx.blob_gas_used() > blob_gas_left)
        return "TransactionException.TYPE_3_TX_MAX_BLOB_GAS_ALLOWANCE_EXCEEDED";
    if (error == vmstate::make_error_code(vmstate::INTRINSIC_GAS_TOO_LOW)) {
        // With gas enough for both it tells what it takes before the floor. Osaka only adds a limit to the costs of Prague.
        if (revision == EVMC_OSAKA) revision = EVMC_PRAGUE;
        const bool split = revision >= EVMC_AMSTERDAM;
        const auto given = split ? std::min<int64_t>(tx.gas_limit, vmstate::MAX_TX_GAS_LIMIT) : tx.gas_limit;
        tx.gas_limit = split ? vmstate::MAX_TX_GAS_LIMIT : int64_t{1} << 40;
        tx.max_gas_price = tx.max_priority_gas_price = block.base_fee = 0;
        const auto check = vmstate::validate_transaction(view, block, tx, revision, INT64_MAX, INT64_MAX, INT64_MAX);
        if (const auto* props = std::get_if<vmstate::TransactionProperties>(&check); props && tx.gas_limit - props->execution_gas_limit <= given)
            return "TransactionException.INTRINSIC_GAS_BELOW_FLOOR_GAS_COST";
    }
    return error.message();
}

std::optional<Receipt> execute_contract(Accounts& accounts, TransferGas& gas, const Header& h, uint64_t chain, codec::Bytes raw,
                                        std::string* reason, evmc_vm* tracer, const BlockRules& rules) {
    std::string_view refusal;
    const auto revision = revision_of(rules);
    auto kinds = rules.revision ? transaction_rules(revision) : TransactionRules{};
    if (rules.falcon) kinds.newest = 5;
    auto tx = decode_transaction(raw, chain, h.limit, rules.blob_limit || rules.revision, &refusal, kinds);
    if (!tx && reason) *reason = refusal;
    if (!tx || h.fee > UINT64_MAX || std::max(gas.regular, gas.state) > h.limit ||
        gas.blob > rules.blob_limit) return {};
    auto sender = recover_sender(*tx, kinds);
    if (!sender) {
        if (reason) *reason = "TransactionException.INVALID_SIGNATURE_VRS";
        return {};
    }

    const auto input = evm_input(*tx, *sender, chain);
    WorldView view(accounts, h, rules.empty_accounts);
    auto block = block_info(h, chain, rules);
    auto check = vmstate::validate_transaction(view, block, input, revision,
                                              h.limit - gas.regular, h.limit - gas.state, rules.blob_limit - gas.blob);
    auto props = std::get_if<vmstate::TransactionProperties>(&check);
    if (!props) {
        if (reason) *reason = refusal_of(std::get<std::error_code>(check), view, block, input, revision, rules.blob_limit - gas.blob);
        return {};
    }
    evmc::VM vm{tracer ? tracer : create_vm()};
    if (!vm || !vm.is_abi_compatible()) return {};
    auto result = vmstate::transition(view, block, rules.hashes ? *rules.hashes : view, input, revision, vm, *props);
    if (result.status < 0 || gas.paid > UINT64_MAX - result.gas_used) return {};
    // It would make the block invalid.
    auto named = vmstate::TransactionReceipt{};
    if (rules.deposits) {
        named.logs = result.logs;
        for (auto& log : named.logs) {
            const bool same = log.addr == std::bit_cast<evmc::address>(*rules.deposits);
            log.addr = same ? vmstate::DEPOSIT_CONTRACT_ADDRESS : evmc::address{};
        }
    }
    if (!vmstate::collect_deposit_requests({rules.deposits ? &named : &result, 1})) {
        if (reason) *reason = "malformed deposit event";
        return {};
    }
    return settle(accounts, gas, result, input.blob_gas_used(), rules);
}

Receipt settle(Accounts& accounts, TransferGas& gas, const vmstate::TransactionReceipt& result, uint64_t blob_gas, const BlockRules& rules) {
    apply_diff(accounts, result.state_diff, rules.empty_accounts);
    if (rules.access) rules.access->record(result.state_diff);
    gas.paid += result.gas_used;
    gas.regular += result.block_gas_used - result.state_gas_used;
    gas.state += result.state_gas_used;
    gas.blob += blob_gas;
    Receipt receipt{result.status == EVMC_SUCCESS, gas.paid, {}};
    for (const auto& log : result.logs) {
        auto& entry = receipt.logs.emplace_back();
        entry.address = std::bit_cast<Address>(log.addr);
        entry.data.assign(log.data.begin(), log.data.end());
        for (const auto& topic : log.topics) entry.topics.push_back(std::bit_cast<codec::Hash>(topic));
    }
    return receipt;
}
}
