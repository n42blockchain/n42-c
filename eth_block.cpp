#include "eth_block.hpp"
#include "contract.hpp"
#include "profile1.hpp"
#include "system_calls.hpp"
#include "trie.hpp"
#include "world.hpp"
#include "transaction.hpp"
#include <algorithm>
#include <stdexcept>
#include <test/state/ethash_difficulty.hpp>
#include <test/state/state.hpp>

namespace n42 {
using namespace codec;
namespace state = evmone::state;

static Data integer(Bytes value) {
    while (!value.empty() && !value.front()) value = value.subspan(1);
    return rlp(value);
}

static std::vector<std::pair<Hash, Data>> storage_leaves(const Account& account) {
    std::vector<std::pair<Hash, Data>> slots;
    account.storage.each([&](const Hash& slot, const Hash& value) { slots.emplace_back(keccak(slot), integer(value)); });
    return slots;
}

static std::vector<std::pair<Hash, Data>> state_leaves(const Accounts& accounts, bool empty_accounts) {
    std::vector<std::pair<Hash, Data>> entries;
    for (const auto& [address, account] : accounts) {
        if (!empty_accounts && account.empty()) continue;
        auto fields = rlp(account.nonce);
        append(fields, integer(std::bit_cast<Hash>(intx::be::store<evmc::bytes32>(word(account.balance)))));
        append(fields, rlp(hashed_root(storage_leaves(account))));
        append(fields, rlp(account.code.hash()));
        entries.emplace_back(keccak(address), list(fields));
    }
    return entries;
}

Hash eth_state_root(const Accounts& accounts, bool empty_accounts) { return hashed_root(state_leaves(accounts, empty_accounts)); }

EthProof eth_proof(const Accounts& accounts, const Address& address, std::span<const Hash> slots, bool empty_accounts) {
    EthProof out;
    const auto name = keccak(address);
    out.account = std::move(hashed_proofs(state_leaves(accounts, empty_accounts), {&name, 1}).front());
    const auto it = accounts.find(address);
    const auto leaves = it == accounts.end() ? std::vector<std::pair<Hash, Data>>{} : storage_leaves(it->second);
    if (it != accounts.end()) out.storage_root = hashed_root(leaves);
    std::vector<Hash> keys;
    for (const auto& slot : slots) keys.push_back(keccak(slot));
    out.slots = hashed_proofs(leaves, keys);
    return out;
}

static Data receipt_logs(const Receipt& receipt) {
    Data logs;
    for (const auto& log : receipt.logs) {
        Data topics;
        for (const auto& topic : log.topics) append(topics, rlp(topic));
        auto entry = rlp(log.address);
        append(entry, list(topics));
        append(entry, rlp(log.data));
        append(logs, list(entry));
    }
    return list(logs);
}

Data eth_peer_receipt(const Receipt& receipt, Bytes transaction, const Hash* root) {
    auto fields = rlp(transaction.front() < 0xc0 ? transaction.front() : 0);
    append(fields, root ? rlp(*root) : rlp(receipt.success));
    append(fields, rlp(receipt.cumulative_gas));
    append(fields, receipt_logs(receipt));
    return list(fields);
}

Data eth_receipt(const Receipt& receipt, Bytes transaction, const Hash* root) {
    auto fields = root ? rlp(*root) : rlp(receipt.success);
    append(fields, rlp(receipt.cumulative_gas));
    append(fields, rlp(logs_bloom({&receipt, 1})));
    append(fields, receipt_logs(receipt));
    Data out;
    if (transaction.front() < 0xc0) out.push_back(transaction.front());
    append(out, list(fields));
    return out;
}

static Hash eth_receipts_root(std::span<const Receipt> receipts, std::span<const Data> transactions, std::span<const Hash> roots = {}) {
    std::vector<Data> items;
    for (size_t i = 0; i < receipts.size(); ++i) items.push_back(eth_receipt(receipts[i], transactions[i], roots.empty() ? nullptr : &roots[i]));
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

static const EthBlobs& blobs_at(const EthSchedule& schedule, uint64_t time) {
    const auto* blobs = &schedule.front();
    for (const auto& entry : schedule) if (entry.since <= time) blobs = &entry;
    return *blobs;
}

static uint64_t excess_blobs(const state::BlobParams& limits, const EthHeader& parent, evmc_revision revision = EVMC_AMSTERDAM) {
    return state::calc_excess_blob_gas(revision, limits, parent.blobs_used, parent.excess_blobs,
        uint64_t(parent.fee), state::compute_blob_gas_price(limits, parent.excess_blobs));
}

static Fee blob_price(const state::BlobParams& limits, uint64_t excess) {
    const auto price = state::compute_blob_gas_price(limits, excess);
    Fee out;
    import_bits(out, &price[0], &price[0] + 4, 64, false);
    return out;
}

evmc_revision EthHistory::at(uint64_t number, uint64_t time) const {
    if (numbers.empty()) return EVMC_AMSTERDAM;
    auto out = EVMC_FRONTIER;
    for (const auto& [start, revision] : numbers) if (start <= number) out = revision;
    for (const auto& [start, revision] : times) if (start <= time) out = revision;
    return out;
}

const EthRules& eth_rules(evmc_revision revision) {
    constexpr size_t any = SIZE_MAX, limit = 8 << 20; // EIP-7934.
    static constexpr EthRules all[] = {
        {EVMC_FRONTIER, EthFork::Frontier, 5, false, any},
        {EVMC_HOMESTEAD, EthFork::Frontier, 5, false, any},
        {EVMC_TANGERINE_WHISTLE, EthFork::Frontier, 5, false, any},
        {EVMC_SPURIOUS_DRAGON, EthFork::Frontier, 5, false, any},
        {EVMC_BYZANTIUM, EthFork::Frontier, 3, true, any},
        {EVMC_PETERSBURG, EthFork::Frontier, 2, true, any},
        {EVMC_ISTANBUL, EthFork::Frontier, 2, true, any},
        {EVMC_BERLIN, EthFork::Frontier, 2, true, any},
        {EVMC_LONDON, EthFork::London, 2, true, any},
        {EVMC_PARIS, EthFork::London, 0, true, any},
        {EVMC_SHANGHAI, EthFork::Shanghai, 0, true, any},
        {EVMC_CANCUN, EthFork::Cancun, 0, true, any},
        {EVMC_PRAGUE, EthFork::Prague, 0, true, any},
        {EVMC_OSAKA, EthFork::Prague, 0, true, limit},
        {EVMC_AMSTERDAM, EthFork::Amsterdam, 0, true, limit},
    };
    return *std::ranges::find(all, revision, &EthRules::revision);
}

std::optional<EthHeader> EthHistory::read(Bytes raw) const {
    auto input = raw;
    auto fields = take(input, true);
    int count = 0;
    while (fields && !fields->empty()) {
        if (!take(*fields)) return {};
        ++count;
    }
    const auto h = read_eth_header(raw, static_cast<EthFork>(count));
    return h && eth_rules(at(h->number, h->time)).layout == static_cast<EthFork>(count) ? h : std::nullopt;
}

Fee eth_blob_fee(const EthSchedule& schedule, const EthHeader& h) {
    const auto& blobs = blobs_at(schedule, h.time);
    return blob_price({blobs.target, blobs.max, blobs.fraction}, h.excess_blobs);
}

Fee eth_next_blob_fee(const EthSchedule& schedule, const EthHeader& parent, uint64_t time, evmc_revision revision) {
    const auto& blobs = blobs_at(schedule, time);
    const state::BlobParams limits{blobs.target, blobs.max, blobs.fraction};
    return blob_price(limits, excess_blobs(limits, parent, revision));
}

namespace {
struct Refusal {
    std::string reason;
};

// What a block does to a copy of the accounts. Building leaves out the transactions that cannot run.
struct Executed {
    Accounts staged;
    TransferGas gas;
    std::vector<Receipt> receipts;
    std::vector<Data> requests;
    Hash requests_hash{};
    std::vector<Hash> roots; // After each transaction, before Byzantium.
    state::BlockAccessList list;

    uint64_t gas_used() const { return std::max(gas.regular, gas.state); }

    // Takes the block values from the header, not its results.
    Executed(const Accounts& accounts, const EthHeader& h, uint64_t chain, const state::BlobParams& limits,
             std::vector<Data>& transactions, std::span<const state::Withdrawal> paid, bool building,
             const EthRules& fork, const EthPast* past, std::span<const state::Ommer> ommers = {},
             const std::function<std::optional<Receipt>(Accounts&, TransferGas&, const Header&, const BlockRules&)>& calls = {}) : staged(accounts) {
        Header env{};
        env.number = h.number;
        env.limit = h.limit;
        env.time = h.time;
        env.maker = h.maker;
        env.parent = h.parent;
        env.evidence_root = h.beacon_root;
        env.fee = h.fee;
        const auto* hashes = past ? &past->hashes : nullptr;
        const bool empties = past; // Those from before EIP-161 stay until they are touched.
        const WorldView before(accounts, env, empties);
        BlockAccess access{before, {}, 0};
        BlockRules rules{h.slot, h.prev_randao, true, state::max_blob_gas_per_block(limits), {}, &requests, &access};
        rules.blob_fee = blob_price(limits, h.excess_blobs);
        rules.hashes = hashes;
        if (past) rules.deposits = past->forks.deposits;
        rules.empty_accounts = empties;
        if (fork.layout < EthFork::Amsterdam) {
            rules.revision = fork.revision;
            rules.difficulty = static_cast<int64_t>(h.difficulty);
            rules.builder_requests = false;
            rules.access = nullptr;
        }

        if (fork.layout >= EthFork::Cancun && !run_system_calls(staged, env, chain, nullptr, {}, rules)) throw Refusal("system call");
        auto took = [&](Receipt receipt) {
            receipts.push_back(std::move(receipt));
            if (!fork.outcome) roots.push_back(eth_state_root(staged, empties));
            access.index = receipts.size() + 1;
        };
        access.index = 1;
        if (calls) while (auto receipt = calls(staged, gas, env, rules)) took(std::move(*receipt));
        else for (auto it = transactions.begin(); it != transactions.end();) {
            std::string why;
            auto receipt = execute_contract(staged, gas, env, chain, *it, &why, nullptr, rules);
            if (!receipt && building) {
                it = transactions.erase(it);
                continue;
            }
            if (!receipt) throw Refusal(why == "malformed deposit event" ? "deposit event" : why.empty() ? "transaction encoding" : why);
            took(std::move(*receipt));
            ++it;
        }
        std::optional<uint64_t> reward;
        if (fork.ether) reward = fork.ether * uint64_t(1'000'000'000'000'000'000);
        const auto credits = state::finalize(WorldView(staged, env, empties), fork.revision, std::bit_cast<evmc::address>(h.maker), reward, ommers, paid);
        apply_diff(staged, credits, empties);
        if (fork.layout < EthFork::Prague) return;
        access.record(credits);
        bool missing = false;
        if (!run_system_calls(staged, env, chain, &requests_hash, receipts, rules, &missing)) throw Refusal(missing ? "no system contract" : "system call");
        list = access.builder.build();
    }

    // Tells the header what came out.
    void seal(EthHeader& h, const std::vector<Data>& transactions, const std::vector<Data>& withdrawals, const EthRules& fork, bool empties) const {
        h.used = gas_used();
        h.blobs_used = gas.blob;
        h.requests_hash = requests_hash;
        h.bloom = logs_bloom(receipts);
        h.receipts_root = eth_receipts_root(receipts, transactions, roots);
        h.state_root = eth_state_root(staged, empties);
        h.tx_root = transaction_root(transactions);
        h.ommers = keccak(codec::list({}));
        if (fork.layout >= EthFork::Shanghai) h.withdrawals_root = transaction_root(withdrawals);
        if (fork.layout >= EthFork::Amsterdam) h.access_hash = std::bit_cast<Hash>(list.hash());
        h.hash = keccak(write_eth_header(h, fork.layout));
    }
};
}

std::optional<EthHeader> import_eth_block(Accounts& accounts, const EthHeader& parent, uint64_t chain,
                                          const EthSchedule& schedule, Bytes raw, std::string& reason,
                                          EthBody* body, const EthPast* past) {
    auto fail = [&](std::string_view why) -> std::optional<EthHeader> {
        reason = why;
        return {};
    };
    auto input = raw;
    auto block = take(input, true);
    if (!block || !input.empty()) return fail("block encoding");
    auto head = *block;
    if (!take(*block, true)) return fail("block encoding");
    head = head.first(head.size() - block->size());
    const auto h = past ? past->forks.read(head) : read_eth_header(head, EthFork::Amsterdam);
    if (!h) return fail("header encoding");
    const auto& fork = eth_rules(past ? past->forks.at(h->number, h->time) : EVMC_AMSTERDAM);
    if (raw.size() > fork.largest) return fail("block size");
    auto txs = take(*block, true), ommers = take(*block, true);
    auto withdrawals = fork.layout < EthFork::Shanghai ? Bytes{} : take(*block, true);
    if (!txs || !ommers || !withdrawals || !block->empty()) return fail("block encoding");
    auto before = parent;
    if (fork.layout >= EthFork::London && !parent.fee) before.limit *= 2; // The first block with a base fee.
    std::vector<state::Ommer> uncles;
    if (fork.ether) {
        static const auto none = keccak(list({}));
        if (h->ommers != keccak(list(*ommers)) || int64_t(h->difficulty) != state::calculate_difficulty(int64_t(parent.difficulty),
                parent.ommers != none, int64_t(parent.time), int64_t(h->time), int64_t(h->number), fork.revision)) return fail("difficulty or ommers");
        while (!ommers->empty()) {
            auto one = *ommers;
            if (!take(*ommers, true)) return fail("block encoding");
            const auto ommer = past->forks.read(one.first(one.size() - ommers->size()));
            if (!ommer || uncles.size() == 2 || ommer->number >= h->number || h->number - ommer->number > 6) return fail("difficulty or ommers");
            uncles.push_back({std::bit_cast<evmc::address>(ommer->maker), uint32_t(h->number - ommer->number)});
        }
    } else if (!ommers->empty() || h->difficulty) return fail("header encoding");
    if (!eth_header_follows(before, *h)) {
        auto other = *h;
        other.limit = before.limit;
        other.used = 0;
        return fail(h->used > h->limit ? "gas used" : eth_header_follows(before, other) ? "gas limit" : "header");
    }
    const auto fee = fork.layout < EthFork::London ? Fee(0) : !parent.fee ? Fee(1'000'000'000) : next_fee(parent.fee, parent.used, parent.limit);
    if (fee != h->fee || h->fee > UINT64_MAX) return fail("base fee");

    const auto& blobs = blobs_at(schedule, h->time);
    const state::BlobParams limits{blobs.target, blobs.max, blobs.fraction};
    if (fork.layout >= EthFork::Cancun && h->excess_blobs != excess_blobs(limits, parent, fork.revision)) return fail("excess blob gas");

    std::vector<Data> transactions, items;
    std::vector<state::Withdrawal> paid;
    if (!read_transactions(*txs, transactions)) return fail("transaction encoding");
    if (!read_withdrawals(*withdrawals, items, paid)) return fail("withdrawal encoding");
    if (transaction_root(transactions) != h->tx_root) return fail("transactions root");
    if (fork.layout >= EthFork::Shanghai && transaction_root(items) != h->withdrawals_root) return fail("withdrawals root");

    std::optional<Executed> run;
    try { run.emplace(accounts, *h, chain, limits, transactions, paid, false, fork, past, uncles); }
    catch (const Refusal& e) { return fail(e.reason); }
    if (run->gas.blob != h->blobs_used) return fail("blob gas used");
    if (run->gas_used() != h->used) return fail("gas used");
    if (run->requests_hash != h->requests_hash) return fail("requests hash");
    if (fork.layout >= EthFork::Amsterdam && run->list.exceeds_gas_limit(h->limit)) return fail("access list size");
    Data access;
    if (fork.layout >= EthFork::Amsterdam) {
        const auto encoded = run->list.rlp_encode();
        access.assign(encoded.begin(), encoded.end());
        if (keccak(access) != h->access_hash) return fail("access list hash");
    }
    if (!std::ranges::equal(logs_bloom(run->receipts), h->bloom)) return fail("logs bloom");
    if (eth_receipts_root(run->receipts, transactions, run->roots) != h->receipts_root) return fail("receipts root");
    if (eth_state_root(run->staged, past) != h->state_root) return fail("state root");
    accounts = std::move(run->staged);
    if (body) *body = {std::move(transactions), std::move(items), std::move(run->receipts), std::move(access), std::move(run->roots)};
    return h;
}

bool eth_body_matches(const EthHeader& h, Bytes lists) {
    const bool paid_out = h.withdrawals_root != Hash{}; // None before Shanghai.
    const auto txs = take(lists, true), ommers = take(lists, true), withdrawals = paid_out ? take(lists, true) : Bytes{};
    std::vector<Data> transactions, items;
    std::vector<state::Withdrawal> paid;
    return txs && ommers && ommers->empty() && withdrawals && lists.empty() && read_transactions(*txs, transactions) &&
           read_withdrawals(*withdrawals, items, paid) && transaction_root(transactions) == h.tx_root &&
           (!paid_out || transaction_root(items) == h.withdrawals_root);
}

SenderState eth_sender(const Accounts& accounts, const Address& address) {
    const auto it = accounts.find(address);
    if (it == accounts.end()) return {};
    const auto& [nonce, balance, code, storage] = it->second;
    // EIP-7702: an account with a delegation still sends.
    const bool delegated = code.size() == 23 && code.bytes()[0] == 0xef && code.bytes()[1] == 1 && !code.bytes()[2];
    return {nonce, balance, !code.empty() && !delegated};
}

EthPayload build_eth_block(const Accounts& accounts, const EthHeader& parent, uint64_t chain, const EthSchedule& schedule,
                           EthHeader h, Bytes withdrawals, const Pool& pool, const EthPast* past, const std::vector<Data>* given) {
    h.parent = parent.hash;
    h.number = parent.number + 1;
    // Toward the wanted limit, as far as one block may go.
    const auto step = parent.limit / 1024 - 1;
    h.limit = std::clamp(h.limit, std::max<uint64_t>(5000, parent.limit - step), std::min<uint64_t>(INT64_MAX, parent.limit + step));
    const auto fee = next_fee(parent.fee, parent.used, parent.limit);
    if (!fee || *fee > UINT64_MAX) throw std::runtime_error("base fee");
    h.fee = *fee;
    const auto& blobs = blobs_at(schedule, h.time);
    const state::BlobParams limits{blobs.target, blobs.max, blobs.fraction};
    const auto& fork = eth_rules(past ? past->forks.at(h.number, h.time) : EVMC_AMSTERDAM);
    if (fork.layout >= EthFork::Cancun) h.excess_blobs = excess_blobs(limits, parent, fork.revision);
    std::vector<Data> items;
    std::vector<state::Withdrawal> paid;
    if (!read_withdrawals(withdrawals, items, paid)) throw std::runtime_error("withdrawal encoding");

    // EIP-7934 allows 8 MiB. The rest of the block has more than enough room in one.
    auto transactions = given ? *given : pool.pick([&](const Address& a) { return eth_sender(accounts, a); }, h.number, h.fee, h.limit, 7 << 20,
                                                       fork.layout >= EthFork::Cancun ? blobs.max : 0, blob_price(limits, h.excess_blobs));
    std::optional<Executed> run;
    try { run.emplace(accounts, h, chain, limits, transactions, paid, !given, fork, past); }
    catch (const Refusal& e) { throw std::runtime_error(e.reason); }
    if (fork.layout >= EthFork::Amsterdam && run->list.exceeds_gas_limit(h.limit)) throw std::runtime_error("access list size");
    run->seal(h, transactions, items, fork, past);
    const auto list = run->list.rlp_encode();
    Fee value = 0;
    uint64_t before = 0;
    for (size_t i = 0; i < transactions.size(); ++i) {
        const auto tx = decode_transaction(transactions[i], chain, h.limit, true, nullptr, transaction_rules(fork.revision));
        const auto after = run->receipts[i].cumulative_gas;
        value += std::min(tx->tip, Fee(tx->fee - h.fee)) * (after - before);
        before = after;
    }
    return {h, std::move(transactions), {list.begin(), list.end()}, std::move(run->requests), value};
}

void simulate_eth_block(Accounts& accounts, const EthHeader& parent, uint64_t chain, const EthSchedule& schedule, EthHeader& h,
                        EthBody& body, const EthPast* past, const EthCalls& calls) {
    const auto& blobs = blobs_at(schedule, h.time);
    const state::BlobParams limits{blobs.target, blobs.max, blobs.fraction};
    const auto& fork = eth_rules(past ? past->forks.at(h.number, h.time) : EVMC_AMSTERDAM);
    if (fork.layout >= EthFork::Cancun) h.excess_blobs = excess_blobs(limits, parent, fork.revision);
    Data encoded;
    for (const auto& item : body.withdrawals) append(encoded, item);
    std::vector<Data> items;
    std::vector<state::Withdrawal> paid;
    if (!read_withdrawals(encoded, items, paid)) throw std::runtime_error("withdrawal encoding");
    try {
        Executed run(accounts, h, chain, limits, body.transactions, paid, false, fork, past, {},
                     [&](Accounts& staged, TransferGas& gas, const Header& env, const BlockRules& rules) { return calls(staged, gas, env, rules, body); });
        run.seal(h, body.transactions, items, fork, past);
        body.receipts = std::move(run.receipts);
        body.roots = std::move(run.roots);
        accounts = std::move(run.staged);
    } catch (const Refusal& e) { throw std::runtime_error(e.reason); }
}
}
