#include "eth_block.hpp"
#include "contract.hpp"
#include "profile1.hpp"
#include "system_calls.hpp"
#include "trie.hpp"
#include "world.hpp"
#include <algorithm>
#include <test/state/state.hpp>

namespace n42 {
using namespace codec;
namespace state = evmone::state;

static Data integer(Bytes value) {
    while (!value.empty() && !value.front()) value = value.subspan(1);
    return rlp(value);
}

Hash eth_state_root(const Accounts& accounts) {
    std::vector<std::pair<Hash, Data>> entries;
    for (const auto& [address, account] : accounts) {
        if (account.empty()) continue;
        std::vector<std::pair<Hash, Data>> slots;
        for (const auto& [slot, value] : account.storage)
            if (value != Hash{}) slots.emplace_back(keccak(slot), integer(value));
        auto fields = rlp(account.nonce);
        append(fields, integer(std::bit_cast<Hash>(intx::be::store<evmc::bytes32>(word(account.balance)))));
        append(fields, rlp(hashed_root(std::move(slots))));
        append(fields, rlp(account.code.hash()));
        entries.emplace_back(keccak(address), list(fields));
    }
    return hashed_root(std::move(entries));
}

static Hash eth_receipts_root(std::span<const Receipt> receipts, std::span<const Data> transactions) {
    std::vector<Data> items;
    for (size_t i = 0; i < receipts.size(); ++i) {
        Data logs;
        for (const auto& log : receipts[i].logs) {
            Data topics;
            for (const auto& topic : log.topics) append(topics, rlp(topic));
            auto entry = rlp(log.address);
            append(entry, list(topics));
            append(entry, rlp(log.data));
            append(logs, list(entry));
        }
        auto fields = rlp(receipts[i].success);
        append(fields, rlp(receipts[i].cumulative_gas));
        append(fields, rlp(logs_bloom(receipts.subspan(i, 1))));
        append(fields, list(logs));
        auto& item = items.emplace_back();
        if (transactions[i].front() < 0xc0) item.push_back(transactions[i].front());
        append(item, list(fields));
    }
    return transaction_root(items);
}

// Legacy transactions are lists in a block, typed ones are strings.
static bool read_transactions(Bytes input, std::vector<Data>& out) {
    while (!input.empty()) {
        auto item = input;
        if (input.front() >= 0xc0) {
            if (!take(input, true)) return false;
            item = item.first(item.size() - input.size());
        } else {
            auto typed = take(input);
            if (!typed || typed->empty() || typed->front() >= 0xc0) return false;
            item = *typed;
        }
        out.emplace_back(item.begin(), item.end());
    }
    return true;
}

static bool read_withdrawals(Bytes input, std::vector<Data>& items, std::vector<state::Withdrawal>& out) {
    while (!input.empty()) {
        auto item = input;
        auto fields = take(input, true);
        if (!fields) return false;
        item = item.first(item.size() - input.size());
        items.emplace_back(item.begin(), item.end());
        auto& w = out.emplace_back();
        auto number = [&](uint64_t& value) {
            auto bytes = take(*fields);
            if (!bytes || bytes->size() > 8 || (!bytes->empty() && !bytes->front())) return false;
            for (auto byte : *bytes) value = (value << 8) | byte;
            return true;
        };
        if (!number(w.index) || !number(w.validator_index)) return false;
        auto address = take(*fields);
        if (!address || address->size() != 20 || !number(w.amount_in_gwei) || !fields->empty()) return false;
        std::ranges::copy(*address, w.recipient.bytes);
    }
    return true;
}

std::optional<EthHeader> import_eth_block(Accounts& accounts, const EthHeader& parent, uint64_t chain,
                                          const EthSchedule& schedule, Bytes raw, std::string& reason) {
    auto fail = [&](std::string_view why) -> std::optional<EthHeader> {
        reason = why;
        return {};
    };
    if (raw.size() > 8 << 20) return fail("block size"); // EIP-7934.
    auto input = raw;
    auto block = take(input, true);
    if (!block || !input.empty()) return fail("block encoding");
    auto head = *block;
    if (!take(*block, true)) return fail("block encoding");
    head = head.first(head.size() - block->size());
    auto txs = take(*block, true), ommers = take(*block, true), withdrawals = take(*block, true);
    if (!txs || !ommers || !withdrawals || !block->empty()) return fail("block encoding");
    const auto h = read_eth_header(head, EthFork::Amsterdam);
    if (!h || !ommers->empty()) return fail("header encoding");
    if (!eth_header_follows(parent, *h)) return fail(h->used > h->limit ? "gas used" : "header");
    if (next_fee(parent.fee, parent.used, parent.limit) != h->fee || h->fee > UINT64_MAX) return fail("base fee");

    auto blobs = schedule.front();
    for (const auto& entry : schedule) if (entry.since <= h->time) blobs = entry;
    const state::BlobParams limits{blobs.target, blobs.max, blobs.fraction};
    if (h->excess_blobs != state::calc_excess_blob_gas(EVMC_AMSTERDAM, limits, parent.blobs_used, parent.excess_blobs,
            uint64_t(parent.fee), state::compute_blob_gas_price(limits, parent.excess_blobs)))
        return fail("excess blob gas");

    std::vector<Data> transactions, items;
    std::vector<state::Withdrawal> paid;
    if (!read_transactions(*txs, transactions)) return fail("transaction encoding");
    if (!read_withdrawals(*withdrawals, items, paid)) return fail("withdrawal encoding");
    if (transaction_root(transactions) != h->tx_root) return fail("transactions root");
    if (transaction_root(items) != h->withdrawals_root) return fail("withdrawals root");

    Header env{};
    env.number = h->number;
    env.limit = h->limit;
    env.time = h->time;
    env.maker = h->maker;
    env.parent = h->parent;
    env.evidence_root = h->beacon_root;
    env.fee = h->fee;
    const WorldView before(accounts, env);
    BlockAccess access{before, {}, 0};
    BlockRules rules{h->slot, h->prev_randao, true, state::max_blob_gas_per_block(limits), {}, &access};
    const auto blob_fee = state::compute_blob_gas_price(limits, h->excess_blobs);
    import_bits(rules.blob_fee, &blob_fee[0], &blob_fee[0] + 4, 64, false);

    auto staged = accounts;
    if (!run_system_calls(staged, env, chain, nullptr, {}, rules)) return fail("system call");
    TransferGas gas;
    std::vector<Receipt> receipts;
    for (const auto& transaction : transactions) {
        ++access.index;
        std::string why;
        auto receipt = execute_contract(staged, gas, env, chain, transaction, &why, nullptr, rules);
        if (!receipt) return fail(why == "malformed deposit event" ? "deposit event" : why.empty() ? "transaction" : why);
        receipts.push_back(std::move(*receipt));
    }
    ++access.index;
    const auto credits = state::finalize(WorldView(staged, env), EVMC_AMSTERDAM, {}, {}, {}, paid);
    apply_diff(staged, credits);
    access.record(credits);
    Hash requests{};
    if (!run_system_calls(staged, env, chain, &requests, receipts, rules)) return fail("system call");

    if (gas.blob != h->blobs_used) return fail("blob gas used");
    if (std::max(gas.regular, gas.state) != h->used) return fail("gas used");
    if (requests != h->requests_hash) return fail("requests hash");
    const auto list = access.builder.build();
    if (list.exceeds_gas_limit(h->limit)) return fail("access list size");
    if (std::bit_cast<Hash>(list.hash()) != h->access_hash) return fail("access list hash");
    if (!std::ranges::equal(logs_bloom(receipts), h->bloom)) return fail("logs bloom");
    if (eth_receipts_root(receipts, transactions) != h->receipts_root) return fail("receipts root");
    if (eth_state_root(staged) != h->state_root) return fail("state root");
    accounts = std::move(staged);
    return h;
}
}
