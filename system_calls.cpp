#include "system_calls.hpp"
#include "world.hpp"
#include <evmone/constants.hpp>
#include <evmone/evmone.h>
#include <test/state/host.hpp>
#include <test/state/system_contracts.hpp>
#include <bit>

namespace n42 {
// System calls have zero GASPRICE even when the block has a nonzero BASEFEE.
struct SystemHost : evmone::state::Host {
    using Host::Host;
    evmc_tx_context context{};
    evmc_tx_context get_tx_context() const noexcept override { return context; }
};

bool run_system_calls(Accounts& accounts, const Header& h, uint64_t chain,
                      codec::Hash* requests_hash, std::span<const Receipt> receipts, const BlockRules& rules, bool* missing) {
    using namespace evmone::state;
    evmc::VM vm{evmc_create_evmone()};
    if (!vm || !vm.is_abi_compatible()) return false;
    const auto block = block_info(h, chain, rules);
    const auto revision = revision_of(rules);
    const WorldView world{accounts, h, rules.empty_accounts};
    evmone::state::Transaction tx{};
    tx.sender = SYSTEM_ADDRESS;
    std::vector<Requests> requests;
    // An access list takes the net change of all calls at the start or the end of the block.
    std::optional<State> shared;
    if (rules.access) shared.emplace(world);
    auto finish = [&](State& state) {
        const auto diff = state.build_diff(revision);
        apply_diff(accounts, diff, rules.empty_accounts);
        if (rules.access) rules.access->record(diff);
        return true;
    };
    auto call = [&](evmc::address address, codec::Bytes data, Requests::Type kind = {}) {
        std::optional<State> own;
        auto& state = shared ? *shared : own.emplace(world);
        const auto start = state.checkpoint();
        const auto code = state.get_code(address);
        if (code.empty()) {
            if (missing) *missing = requests_hash;
            return !requests_hash;
        }
        SystemHost host{revision, vm, state, block, world, tx};
        host.context.tx_origin = SYSTEM_ADDRESS;
        host.context.block_coinbase = block.coinbase;
        host.context.block_number = h.number;
        host.context.block_slot_number = *block.slot_number;
        host.context.block_prev_randao = block.prev_randao;
        host.context.block_timestamp = h.time;
        host.context.block_gas_limit = h.limit;
        host.context.chain_id = evmc::bytes32{chain};
        host.context.block_base_fee = intx::be::store<evmc::bytes32>(word(h.fee));
        host.context.blob_base_fee = intx::be::store<evmc::bytes32>(*block.blob_base_fee);
        evmc_message msg{};
        msg.sender = SYSTEM_ADDRESS;
        msg.recipient = msg.code_address = address;
        msg.gas = 30'000'000;
        msg.state_gas = 16 * evmone::STORAGE_SET_STATE_GAS;
        msg.input_data = data.data();
        msg.input_size = data.size();
        auto result = vm.execute(host, revision, msg, code.data(), code.size());
        if (result.status_code != EVMC_SUCCESS) {
            state.rollback(start);
            return !requests_hash && result.status_code > 0;
        }
        if (requests_hash && result.output_size)
            requests.emplace_back(kind, evmc::bytes_view{result.output_data, result.output_size});
        return shared || finish(state);
    };
    // Profile 1 ignores failed history writes and requests only deposits, withdrawals and consolidations.
    if (!requests_hash)
        return call(BEACON_ROOTS_ADDRESS, h.evidence_root) && (revision < EVMC_PRAGUE || call(HISTORY_STORAGE_ADDRESS, h.parent)) &&
            (!shared || finish(*shared));
    TransactionReceipt events;
    const auto deposits_from = rules.deposits ? std::bit_cast<evmc::address>(*rules.deposits) : DEPOSIT_CONTRACT_ADDRESS;
    for (const auto& receipt : receipts)
        for (const auto& log : receipt.logs) {
            if (std::bit_cast<evmc::address>(log.address) != deposits_from) continue;
            auto& event = events.logs.emplace_back(DEPOSIT_CONTRACT_ADDRESS, evmc::bytes(log.data.begin(), log.data.end()));
            for (const auto& topic : log.topics) event.topics.push_back(std::bit_cast<evmc::bytes32>(topic));
        }
    auto deposits = collect_deposit_requests({&events, 1});
    if (!deposits) return false;
    requests.push_back(std::move(*deposits));
    if (!call(WITHDRAWAL_REQUEST_ADDRESS, {}, Requests::Type::withdrawal) ||
        !call(CONSOLIDATION_REQUEST_ADDRESS, {}, Requests::Type::consolidation)) return false;
    if (rules.builder_requests &&
        (!call(BUILDER_DEPOSIT_CONTRACT_ADDRESS, {}, Requests::Type::builder_deposit) ||
         !call(BUILDER_EXIT_CONTRACT_ADDRESS, {}, Requests::Type::builder_exit))) return false;
    if (shared) finish(*shared);
    if (rules.requests)
        for (const auto& request : requests)
            if (request.raw_data.size() > 1) rules.requests->emplace_back(request.raw_data.begin(), request.raw_data.end());
    *requests_hash = std::bit_cast<codec::Hash>(calculate_requests_hash(requests));
    return true;
}
}
