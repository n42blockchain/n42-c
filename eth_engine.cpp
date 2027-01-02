#include "eth_engine.hpp"
#include "call.hpp"
#include "trace.hpp"
#include "contract.hpp"
#include "transaction.hpp"
#include "trie.hpp"
#include <algorithm>
#include <array>
#include <ranges>
#include <set>
#include <stdexcept>
#include <boost/crc.hpp>
#include <test/state/requests.hpp>
#include <test/state/state_view.hpp>
#include <test/state/system_contracts.hpp>

namespace n42 {
using namespace codec;
namespace json = boost::json;

struct EngineError {
    int code;
    std::string text;
};
static constexpr auto& hex = hex_text;
[[noreturn]] static void invalid(std::string_view text) { throw EngineError{-32602, std::string(text)}; }

static const json::value& member(const json::object& from, std::string_view name) {
    const auto* value = from.if_contains(name);
    if (!value || value->is_null()) invalid("missing field");
    return *value;
}

static Data bytes(const json::value& value) {
    if (!value.is_string()) invalid("expected bytes");
    try {
        return unhex(value.get_string());
    } catch (const std::invalid_argument&) {
        invalid("expected bytes");
    }
}

template<size_t N = 32>
static std::array<unsigned char, N> fixed(const json::value& value) {
    const auto data = bytes(value);
    if (data.size() != N) invalid("wrong length");
    std::array<unsigned char, N> out;
    std::ranges::copy(data, out.begin());
    return out;
}

// A QUANTITY as its canonical big-endian bytes.
static Data quantity(const json::value& value, size_t width = 8) {
    if (!value.is_string()) invalid("expected a quantity");
    std::string text(value.get_string());
    if (text.size() < 3 || !text.starts_with("0x") || (text[2] == '0' && text.size() > 3)) invalid("expected a quantity");
    if (text == "0x0") return {};
    if (text.size() % 2) text.insert(2, 1, '0');
    auto data = bytes(json::value(text));
    if (data.size() > width) invalid("quantity too large");
    return data;
}

static uint64_t number(const json::value& value) {
    uint64_t out = 0;
    for (auto byte : quantity(value)) out = (out << 8) | byte;
    return out;
}

static std::string text(const Fee& value) { return "0x" + value.str(0, std::ios::hex); }

// The encoded items.
static std::vector<Data> encode_withdrawals(const json::value& paid) {
    if (!paid.is_array()) invalid("expected an array");
    std::vector<Data> out;
    for (const auto& item : paid.get_array()) {
        if (!item.is_object()) invalid("expected a withdrawal");
        const auto& w = item.get_object();
        auto fields = rlp(quantity(member(w, "index")));
        append(fields, rlp(quantity(member(w, "validatorIndex"))));
        append(fields, rlp(fixed<20>(member(w, "address"))));
        append(fields, rlp(quantity(member(w, "amount"))));
        out.push_back(list(fields));
    }
    return out;
}

// A payload has the fields of its fork and no later ones.
static bool has(const json::object& from, std::string_view name) {
    const auto* value = from.if_contains(name);
    return value && !value->is_null();
}

static void check_fields(const json::object& p, EthFork layout) {
    for (const auto& [name, since] : {std::pair{"withdrawals", EthFork::Shanghai}, {"blobGasUsed", EthFork::Cancun}, {"excessBlobGas", EthFork::Cancun},
                                      {"blockAccessList", EthFork::Amsterdam}, {"slotNumber", EthFork::Amsterdam}})
        if (has(p, name) != (layout >= since)) invalid("missing field or one of another fork");
}

static Data encode_header(const json::object& p, EthFork layout, const Hash& tx_root, const Hash& withdrawals_root, const Hash& beacon_root,
                          const Hash& requests_hash) {
    Data fields;
    auto field = [&](const auto& value) { append(fields, rlp(value)); };
    field(fixed(member(p, "parentHash")));
    field(keccak(list({})));
    field(fixed<20>(member(p, "feeRecipient")));
    field(fixed(member(p, "stateRoot")));
    field(tx_root);
    field(fixed(member(p, "receiptsRoot")));
    field(fixed<256>(member(p, "logsBloom")));
    field(Data{});
    field(quantity(member(p, "blockNumber")));
    field(quantity(member(p, "gasLimit")));
    field(quantity(member(p, "gasUsed")));
    field(quantity(member(p, "timestamp")));
    field(bytes(member(p, "extraData")));
    field(fixed(member(p, "prevRandao")));
    field(Data(8));
    field(quantity(member(p, "baseFeePerGas"), 32));
    if (layout >= EthFork::Shanghai) field(withdrawals_root);
    if (layout >= EthFork::Cancun) {
        field(quantity(member(p, "blobGasUsed")));
        field(quantity(member(p, "excessBlobGas")));
        field(beacon_root);
    }
    if (layout >= EthFork::Prague) field(requests_hash);
    if (layout >= EthFork::Amsterdam) {
        field(keccak(bytes(member(p, "blockAccessList"))));
        field(quantity(member(p, "slotNumber")));
    }
    return list(fields);
}

// The form of EIP-7928 alone, with each account once and in order. Whether it is the list of the block, its hash tells.
static std::string_view access_list_fault(Bytes in) {
    Bytes last;
    bool ordered = true;
    auto each = [](Bytes& from, const auto& item) {
        auto items = take(from, true);
        while (items && !items->empty()) if (!item(*items)) return false;
        return items.has_value();
    };
    auto number = [](Bytes& from, size_t width = 32) {
        const auto one = take(from);
        return one && one->size() <= width && (one->empty() || one->front());
    };
    auto change = [&](size_t width) { // Its place in the block, and the new value. Code has no width.
        return [&number, width](Bytes& from) {
            auto pair = take(from, true);
            return pair && number(*pair, 4) && (width ? number(*pair, width) : take(*pair).has_value()) && pair->empty();
        };
    };
    auto slot = [&](Bytes& from) {
        auto one = take(from, true);
        return one && number(*one) && each(*one, change(32)) && one->empty();
    };
    const bool formed = each(in, [&](Bytes& from) {
        auto one = take(from, true);
        const auto address = one ? take(*one) : std::nullopt;
        if (!address || address->size() != 20) return false;
        if (!last.empty() && !std::ranges::lexicographical_compare(last, *address)) ordered = false;
        last = *address;
        return each(*one, slot) && each(*one, [&](Bytes& key) { return number(key); }) && each(*one, change(32)) && each(*one, change(8)) &&
               each(*one, change(0)) && one->empty();
    }) && in.empty();
    return !formed ? "access list form" : !ordered ? "access list order" : "";
}

static json::object status(std::string_view name, const Hash* valid = nullptr, std::string_view error = {}) {
    json::object out{{"status", name}, {"latestValidHash", nullptr}, {"validationError", nullptr}};
    if (valid) out["latestValidHash"] = hex(*valid);
    if (!error.empty()) out["validationError"] = error;
    return out;
}

static RpcBlock query_block(const EthHeader& h, size_t size, EthBody body, Undo undo, evmc_revision revision, Fee blob_fee = 0) {
    json::array withdrawals;
    for (Bytes item : body.withdrawals) {
        auto fields = *take(item, true);
        auto next = [&] {
            Fee out = 0;
            const auto digits = *take(fields);
            for (auto byte : digits) out = (out << 8) | byte;
            return text(out);
        };
        const auto index = next(), validator = next(), address = hex(*take(fields)), amount = next();
        withdrawals.push_back({{"index", index}, {"validatorIndex", validator}, {"address", address}, {"amount", amount}});
    }
    Header values{};
    values.hash = h.hash;
    values.parent = h.parent;
    values.number = h.number;
    values.limit = h.limit;
    values.used = h.used;
    values.time = h.time;
    values.fee = h.fee;
    values.maker = h.maker;
    values.evidence_root = h.beacon_root;
    BlockRules rules{.slot = h.slot, .prev_randao = h.prev_randao, .blob_limit = INT64_MAX, .blob_fee = blob_fee};
    rules.revision = revision;
    rules.empty_accounts = revision < EVMC_SPURIOUS_DRAGON;
    if (revision < EVMC_PARIS) rules.difficulty = static_cast<int64_t>(h.difficulty);
    json::object shown{
        {"number", text(h.number)}, {"hash", hex(h.hash)}, {"parentHash", hex(h.parent)}, {"nonce", hex(h.nonce)},
        {"mixHash", hex(h.prev_randao)}, {"sha3Uncles", hex(keccak(list({})))}, {"logsBloom", hex(h.bloom)},
        {"transactionsRoot", hex(h.tx_root)}, {"stateRoot", hex(h.state_root)}, {"receiptsRoot", hex(h.receipts_root)},
        {"miner", hex(h.maker)}, {"difficulty", text(h.difficulty)}, {"extraData", hex(h.extra)}, {"gasLimit", text(h.limit)},
        {"gasUsed", text(h.used)}, {"timestamp", text(h.time)}, {"baseFeePerGas", text(h.fee)},
        {"withdrawalsRoot", hex(h.withdrawals_root)}, {"blobGasUsed", text(h.blobs_used)}, {"excessBlobGas", text(h.excess_blobs)},
        {"parentBeaconBlockRoot", hex(h.beacon_root)}, {"requestsHash", hex(h.requests_hash)},
        {"blockAccessListHash", hex(h.access_hash)}, {"slotNumber", text(h.slot)}, {"withdrawals", std::move(withdrawals)}};
    return {values, size, std::move(body.transactions), {}, std::move(body.receipts), std::move(undo), std::move(shown), rules, std::move(body.roots)};
}

// Before Amsterdam a header lacks fields.
static void drop_later_fields(json::object& shown, const EthHeader& h, EthFork layout) {
    if (layout < EthFork::Shanghai) {
        shown["sha3Uncles"] = hex(h.ommers);
        shown.erase("withdrawalsRoot");
        shown.erase("withdrawals");
    }
    if (layout < EthFork::London) shown.erase("baseFeePerGas");
    if (layout < EthFork::Cancun) for (auto name : {"blobGasUsed", "excessBlobGas", "parentBeaconBlockRoot"}) shown.erase(name);
    if (layout < EthFork::Prague) shown.erase("requestsHash");
    if (layout < EthFork::Amsterdam) for (auto name : {"blockAccessListHash", "slotNumber"}) shown.erase(name);
}

static Data joined(Bytes a, const Data& b) {
    Data out(a.begin(), a.end());
    append(out, b);
    return out;
}

EthEngine::EthEngine(Accounts accounts, const EthHeader& genesis, uint64_t id, EthSchedule schedule, Bytes raw, EthHistory forks)
  : chosen{genesis.hash, {}, {}}, origin(genesis.hash), chain(id), blobs(std::move(schedule)), history(std::move(forks)), pool(id, ethereum_pool) {
    blocks.emplace(genesis.hash, Block{genesis, std::make_shared<const Accounts>(std::move(accounts)), {}, query_block(genesis, list(joined(raw, Data(genesis.withdrawals_root == Hash{} ? 2 : 3, 0xc0))).size(), {}, {}, history.at(genesis.number, genesis.time)),
        list(joined(raw, Data(genesis.withdrawals_root == Hash{} ? 2 : 3, 0xc0)))});
    drop_later_fields(*blocks.at(origin).body.shown, genesis, eth_rules(history.at(genesis.number, genesis.time)).layout);
    show_head();
}

EthEngine::Forkchoice EthEngine::forkchoice() {
    std::lock_guard lock(mutex);
    return chosen;
}

std::optional<EthHeader> EthEngine::canonical(uint64_t number) {
    std::lock_guard lock(mutex);
    const auto* block = on_chain(number);
    return block ? std::optional(block->header) : std::nullopt;
}

Hash EthEngine::ancestor(Hash parent, uint64_t number) const {
    for (auto it = blocks.find(parent); it != blocks.end() && it->second.header.number >= number; it = blocks.find(it->second.header.parent))
        if (it->second.header.number == number) return it->first;
    return {};
}

// For the opcode that asks for hashes of the last 256 blocks.
struct Ancestors : evmone::state::BlockHashes {
    std::function<Hash(uint64_t)> find;
    explicit Ancestors(std::function<Hash(uint64_t)> f) : find(std::move(f)) {}
    evmc::bytes32 get_block_hash(int64_t number) const noexcept override { return std::bit_cast<evmc::bytes32>(find(uint64_t(number))); }
};

const EthEngine::Block* EthEngine::on_chain(uint64_t number) const {
    for (auto it = blocks.find(chosen.head); it != blocks.end() && it->second.header.number >= number;
         it = blocks.find(it->second.header.parent))
        if (it->second.header.number == number) return &it->second;
    return nullptr;
}

// After genesis, in order. The forks by number are over at genesis on a network that has peers.
std::set<uint64_t> EthEngine::fork_times() const {
    std::set<uint64_t> times;
    for (const auto& entry : blobs) times.insert(entry.since);
    for (const auto& entry : history.times) times.insert(entry.first);
    std::erase_if(times, [&](auto time) { return time <= blocks.at(origin).header.time; });
    return times;
}

std::vector<EthEngine::Forks> EthEngine::forks(uint64_t until) const {
    std::vector<Forks> out;
    boost::crc_32_type sum;
    sum.process_bytes(origin.data(), origin.size());
    auto add = [&](uint64_t next) {
        const uint32_t value = sum.checksum();
        out.push_back({{uint8_t(value >> 24), uint8_t(value >> 16), uint8_t(value >> 8), uint8_t(value)}, next});
    };
    auto pass = [&](uint64_t point) { for (int shift = 56; shift >= 0; shift -= 8) sum.process_byte(uint8_t(point >> shift)); };
    for (const auto number : history.points) {
        if (number <= blocks.at(origin).header.number) continue;
        add(number);
        pass(number);
    }
    for (const auto time : fork_times()) {
        if (time > until) {
            add(time);
            return out;
        }
        add(time);
        pass(time);
    }
    add(0);
    return out;
}

EthEngine::Network EthEngine::network() {
    std::lock_guard lock(mutex);
    return {chain, origin, forks(blocks.at(chosen.head).header.time).back(), blocks.at(chosen.head).header.number, chosen.head};
}

bool EthEngine::same_forks(const Forks& other) {
    std::lock_guard lock(mutex);
    const auto head = blocks.at(chosen.head).header.time;
    const auto all = forks(UINT64_MAX);
    const auto now = forks(head).size() - 1;
    for (size_t i = 0; i < all.size(); ++i) {
        if (all[i].hash != other.hash) continue;
        if (i == now) return !other.next || head < other.next;
        return i > now || other.next == all[i].next; // It is ahead, or behind and knows what follows.
    }
    return false;
}

// The header is the first item of the block.
static std::pair<Data, Data> parts(Bytes raw) {
    auto fields = *take(raw, true);
    const auto whole = fields;
    take(fields, true);
    const auto header = whole.first(whole.size() - fields.size());
    return {{header.begin(), header.end()}, list(fields)};
}

std::vector<Data> EthEngine::headers(uint64_t from, uint64_t amount, uint64_t skip, bool backward) {
    codec::Hash start;
    {
        std::lock_guard lock(mutex);
        const auto* block = on_chain(from);
        if (!block) return {};
        start = block->header.hash;
    }
    return headers(start, amount, skip, backward);
}

std::vector<Data> EthEngine::headers(const Hash& from, uint64_t amount, uint64_t skip, bool backward) {
    std::lock_guard lock(mutex);
    std::vector<Data> out;
    const auto start = blocks.find(from);
    if (start == blocks.end() || !amount) return out;
    const auto first = start->second.header.number;
    amount = std::min<uint64_t>(amount, 1024) - 1;
    skip = std::min<uint64_t>(skip, UINT32_MAX) + 1;
    if (!backward && on_chain(first) != &start->second) return {parts(start->second.raw).first};
    for (auto it = backward ? start : blocks.find(chosen.head); it != blocks.end(); it = blocks.find(it->second.header.parent)) {
        const auto number = it->second.header.number, distance = backward ? first - number : number - first;
        if (backward && distance / skip > amount) break;
        if (distance % skip == 0 && distance / skip <= amount) out.push_back(parts(it->second.raw).first);
        if (!backward && it == start) break;
    }
    if (!backward) std::ranges::reverse(out);
    return out;
}

Data EthEngine::access_list(const Hash& hash) {
    std::lock_guard lock(mutex);
    const auto it = blocks.find(hash);
    return it == blocks.end() || it->second.access.empty() ? Data{0x80} : it->second.access;
}

std::optional<Data> EthEngine::peer_receipts(const Hash& hash, uint64_t first, size_t limit, bool* more) {
    std::lock_guard lock(mutex);
    const auto it = blocks.find(hash);
    if (it == blocks.end()) return {};
    const auto& b = it->second.body;
    Data items;
    for (size_t i = first; i < b.receipts.size(); ++i) {
        auto receipt = eth_peer_receipt(b.receipts[i], b.transactions[i], b.roots.empty() ? nullptr : &b.roots[i]);
        if (more && !items.empty() && items.size() + receipt.size() > limit) {
            *more = true;
            break;
        }
        append(items, receipt);
    }
    return list(items);
}

std::optional<Data> EthEngine::body(const Hash& hash) {
    std::lock_guard lock(mutex);
    const auto it = blocks.find(hash);
    return it == blocks.end() ? std::nullopt : std::optional(parts(it->second.raw).second);
}

std::vector<EthEngine::Pooled> EthEngine::pooled(uint64_t& seen) {
    std::lock_guard lock(mutex);
    std::vector<Pooled> out;
    for (size_t i = std::max(seen, sent_before) - sent_before; i < sent.size(); ++i)
        if (pool.find(sent[i].hash)) out.push_back(sent[i]);
    seen = sent_before + sent.size();
    return out;
}

std::optional<Data> EthEngine::pooled(const Hash& hash) {
    std::lock_guard lock(mutex);
    const auto* raw = pool.find(hash);
    if (!raw || raw->front() != 3) return raw ? std::optional(*raw) : std::nullopt;
    const auto held = sidecars.find(hash);
    if (held == sidecars.end()) return {};
    const auto& sidecar = held->second;
    Data fields(raw->begin() + 1, raw->end());
    if (sidecar.cells) append(fields, rlp(uint64_t(1)));
    for (const auto* all : {&sidecar.blobs, &sidecar.commitments, &sidecar.proofs}) {
        Data items;
        for (const auto& one : *all) append(items, rlp(one));
        append(fields, list(items));
    }
    Data out{3};
    append(out, list(fields));
    return out;
}

bool EthEngine::knows(const Hash& hash) {
    std::lock_guard lock(mutex);
    return blocks.contains(hash);
}

std::optional<Hash> EthEngine::wanted() {
    std::lock_guard lock(mutex);
    if (missing && (blocks.contains(missing->head) || refused.contains(missing->head))) missing.reset();
    return missing ? std::optional(missing->head) : std::nullopt;
}

std::optional<EthEngine::Payload> EthEngine::payload(const Hash& hash) {
    std::lock_guard lock(mutex);
    return waiting && waiting->hash == hash ? waiting : std::nullopt;
}

std::shared_ptr<const Accounts> EthEngine::state(const Hash& hash) {
    std::lock_guard lock(mutex);
    return blocks.contains(hash) ? state_of(hash) : nullptr;
}

std::shared_ptr<const Accounts> EthEngine::state_of(const Hash& hash) {
    std::vector<const Undo*> later;
    const auto* block = &blocks.at(hash);
    for (; !block->state; block = &blocks.at(block->header.parent)) later.push_back(&block->changes);
    if (later.empty()) return block->state;
    std::ranges::reverse(later);
    auto changed = block->state->before(later);
    for (const auto* changes : later) for (const auto& entry : *changes) changed.find(entry.first);
    auto out = std::make_shared<Accounts>(*block->state);
    changed.commit_to(*out);
    std::map<Address, bool> none;
    for (const auto* changes : later) for (const auto& [address, now] : *changes) none[address] = now.none;
    for (const auto& [address, gone] : none) if (gone) out->erase(address);
    return keep(hash, std::move(out));
}

std::shared_ptr<const Accounts> EthEngine::keep(const Hash& hash, std::shared_ptr<const Accounts> state) {
    if (kept.size() == 16) {
        blocks.at(kept.front()).state.reset();
        kept.pop_front();
    }
    kept.push_back(hash);
    return blocks.at(hash).state = std::move(state);
}

bool EthEngine::leads_to(const Hash& ancestor, Hash hash) const {
    const auto start = blocks.find(ancestor);
    if (start == blocks.end()) return false;
    for (auto it = blocks.find(hash); it != blocks.end(); it = blocks.find(it->second.header.parent)) {
        if (it->first == ancestor) return true;
        if (it->second.header.number <= start->second.header.number) return false;
    }
    return false;
}

// The first version of the calls that takes payloads of the fork. Before the merge there is none.
static int version_of(evmc_revision revision) {
    return revision < EVMC_PARIS ? 0 : revision < EVMC_SHANGHAI ? 1 : revision < EVMC_CANCUN ? 2 : revision < EVMC_PRAGUE ? 3 : revision < EVMC_AMSTERDAM ? 4 : 5;
}

json::object EthEngine::new_payload(const json::array& params, int version) {
    if (params.size() != (version < 3 ? 1 : version < 4 ? 3 : 4) || !params[0].is_object() || (version > 2 && !params[1].is_array()) ||
        (version > 3 && !params[3].is_array())) invalid("expected a payload, blob hashes, a beacon root and requests");
    const auto& p = params[0].get_object();
    const auto revision = history.at(number(member(p, "blockNumber")), number(member(p, "timestamp")));
    const int wanted = version_of(revision);
    // The second version takes the payloads of the first one too.
    const auto layout = version == 2 && wanted == 1 ? EthFork::London : std::array{EthFork::London, EthFork::Shanghai, EthFork::Cancun, EthFork::Prague, EthFork::Amsterdam}[version - 1];
    check_fields(p, layout);
    if (version != wanted && !(version == 2 && wanted == 1)) throw EngineError{-38005, "Unsupported fork"};

    std::vector<evmone::state::Requests> requests;
    int last = -1;
    if (version > 3) for (const auto& item : params[3].get_array()) {
        const auto request = bytes(item);
        // EIP-7685: strictly ascending types, and nothing for an empty one.
        if (request.size() < 2 || request.front() <= last) invalid("invalid execution requests");
        last = request.front();
        requests.emplace_back(evmone::state::Requests::Type(request.front()), evmc::bytes_view{request.data() + 1, request.size() - 1});
    }

    const auto& listed = member(p, "transactions");
    if (!listed.is_array()) invalid("expected an array");
    std::vector<Data> transactions;
    for (const auto& item : listed.get_array()) transactions.push_back(bytes(item));
    const auto withdrawals = layout < EthFork::Shanghai ? std::vector<Data>{} : encode_withdrawals(member(p, "withdrawals"));
    const auto parent = fixed(member(p, "parentHash"));
    auto block = encode_header(p, layout, transaction_root(transactions), transaction_root(withdrawals), version > 2 ? fixed(params[2]) : Hash{},
                               std::bit_cast<Hash>(evmone::state::calculate_requests_hash(requests)));
    const auto hash = fixed(member(p, "blockHash"));
    std::vector<Hash> hashes;
    if (version > 2) for (const auto& item : params[1].get_array()) hashes.push_back(fixed(item));

    if (keccak(block) != hash) return status("INVALID", nullptr, "block hash");
    if (layout >= EthFork::Amsterdam)
        if (const auto fault = access_list_fault(bytes(member(p, "blockAccessList"))); !fault.empty()) return status("INVALID", nullptr, fault);
    std::vector<Hash> carried;
    bool readable = true;
    for (const auto& raw : transactions) {
        if (raw.empty() || raw.front() != 3) continue;
        if (const auto tx = decode_transaction(raw, chain, UINT64_MAX, true, nullptr, transaction_rules(revision)))
            carried.insert(carried.end(), tx->blobs.begin(), tx->blobs.end());
        else readable = false; // Running the block tells what is wrong with it.
    }
    // They are not part of the block, so this says nothing about it.
    if (readable && carried != hashes) return status("INVALID", nullptr, "blob hashes");
    Data body;
    for (const auto& raw : transactions) append(body, !raw.empty() && raw.front() >= 0xc0 ? raw : rlp(raw));

    std::lock_guard lock(mutex);
    if (blocks.contains(hash)) return status("VALID", &hash);
    if (const auto it = refused.find(parent); it != refused.end()) {
        const auto valid = it->second;
        refused.emplace(hash, valid);
        return status("INVALID", &valid, "invalid ancestor");
    }
    append(block, list(body));
    append(block, list({}));
    Data paid_items;
    for (const auto& item : withdrawals) append(paid_items, item);
    if (layout >= EthFork::Shanghai) append(block, list(paid_items));
    block = list(block);
    const auto before = blocks.find(parent);
    if (before == blocks.end()) {
        waiting = {hash, parent, std::move(block)};
        return status("SYNCING");
    }
    auto answer = add_block(before->second.header, hash, block);
    // One that can't be decoded, other than one that breaks a rule, says nothing about the parent.
    if (answer.at("status") == "INVALID" && std::ranges::any_of(transactions, [&](const Data& raw) {
            std::string_view rule;
            return !decode_transaction(raw, chain, UINT64_MAX, true, &rule, transaction_rules(revision)) && rule.empty();
        })) answer["latestValidHash"] = nullptr;
    return answer;
}

json::object EthEngine::add_block(const EthHeader& parent, const Hash& hash, Bytes raw) {
    const auto before = state_of(parent.hash);
    auto state = std::make_shared<Accounts>(*before);
    std::string reason;
    EthBody body;
    const Ancestors hashes([&](uint64_t number) { return ancestor(parent.hash, number); });
    const EthPast past{history, hashes};
    const auto header = import_eth_block(*state, parent, chain, blobs, raw, reason, &body, history.numbers.empty() ? nullptr : &past);
    if (!header) {
        refused.emplace(hash, parent.hash);
        return status("INVALID", &parent.hash, reason);
    }
    const auto revision = history.at(header->number, header->time);
    auto access = std::move(body.access_list);
    auto stored = query_block(*header, raw.size(), std::move(body), undo(*before, *state, !history.numbers.empty()), revision,
                              eth_blob_fee(blobs, *header));
    drop_later_fields(*stored.shown, *header, eth_rules(revision).layout);
    if (revision < EVMC_PARIS) {
        auto rest = raw;
        rest = *take(rest, true);
        take(rest, true), take(rest, true);
        auto ommers = *take(rest, true);
        auto& uncles = (*stored.shown)["uncles"].emplace_array();
        while (!ommers.empty()) {
            const auto one = ommers;
            take(ommers, true);
            uncles.push_back(json::string(hex(keccak(one.first(one.size() - ommers.size())))));
        }
    }
    stored.rules.deposits = history.deposits;
    blocks.emplace(hash, Block{*header, nullptr, undo(*state, *before, !history.numbers.empty()), std::move(stored), Data(raw.begin(), raw.end()), std::move(access)});
    if (!blocks.at(hash).access.empty()) {
        with_access.push_back(hash);
        if (with_access.size() > 1024) {
            blocks.at(with_access.front()).access = Data{};
            with_access.pop_front();
        }
    }
    keep(hash, std::move(state));
    refused.erase(hash); // A file may have had its header with another body.
    return status("VALID", &hash);
}

std::string EthEngine::import(Bytes raw, bool lead) {
    auto input = raw;
    auto fields = take(input, true);
    auto head = fields ? *fields : Bytes{};
    if (!fields || !take(*fields, true)) return "block encoding";
    head = head.first(head.size() - fields->size());
    const auto header = history.read(head);
    if (!header) return "header encoding";
    std::lock_guard lock(mutex);
    if (blocks.contains(header->hash)) return {};
    if (const auto it = refused.find(header->parent); it != refused.end()) {
        const auto valid = it->second;
        refused.emplace(header->hash, valid);
        return "invalid ancestor";
    }
    const auto parent = blocks.find(header->parent);
    if (parent == blocks.end()) return "unknown parent";
    const auto result = add_block(parent->second.header, header->hash, raw);
    if (result.at("status") != "VALID") return std::string(result.at("validationError").get_string());
    if (lead && header->number > blocks.at(chosen.head).header.number) {
        chosen.head = header->hash;
        show_head();
    }
    if (!lead && missing && missing->head == header->hash) {
        try { move_head(*std::exchange(missing, {})); }
        catch (const EngineError&) {} // The consensus client hears of it when it asks again.
    }
    return {};
}

bool EthEngine::move_head(const Forkchoice& next) {
    // The head never goes back behind the finalized block.
    if (next.head != chosen.finalized && leads_to(next.head, chosen.finalized)) return false;
    for (const auto& hash : {next.safe, next.finalized})
        if (hash != Hash{} && !leads_to(hash, next.head)) throw EngineError{-38002, "Invalid forkchoice state"};
    const bool finalized = next.finalized != chosen.finalized;
    chosen = next;
    if (finalized) forget_final();
    show_head();
    return true;
}

json::object EthEngine::update_forkchoice(const json::array& params, int version) {
    // The third one of the fourth version names columns of blobs, which this node does not keep.
    if (params.empty() || params.size() > (version == 4 ? 3 : 2) || !params[0].is_object()) invalid("expected a forkchoice state");
    const auto& wanted = params[0].get_object();
    const auto next = fixed(member(wanted, "headBlockHash")), next_safe = fixed(member(wanted, "safeBlockHash")),
        next_finalized = fixed(member(wanted, "finalizedBlockHash"));
    auto result = [](json::object payload) {
        return json::object{{"payloadStatus", std::move(payload)}, {"payloadId", nullptr}};
    };
    std::lock_guard lock(mutex);
    if (const auto it = refused.find(next); it != refused.end())
        return result(status("INVALID", &it->second, "invalid block"));
    if (!blocks.contains(next)) {
        missing = {next, next_safe, next_finalized};
        return result(status("SYNCING"));
    }
    missing.reset();
    if (!move_head({next, next_safe, next_finalized})) return result(status("VALID", &next));
    auto out = result(status("VALID", &next));
    if (params.size() > 1 && !params[1].is_null()) {
        // The head stays moved when the attributes are refused.
        if (!params[1].is_object()) invalid("expected payload attributes");
        out["payloadId"] = start_payload(params[1].get_object(), version);
    }
    return out;
}

// Adds what follows the shown blocks. After a reorg it starts again.
void EthEngine::show_head() {
    std::vector<const RpcBlock*> chain_of_head;
    for (auto it = blocks.find(chosen.head); it != blocks.end() && (!queries || it->first != shown); it = blocks.find(it->second.header.parent))
        chain_of_head.push_back(&it->second.body);
    if (!chain_of_head.empty()) {
        if (chain_of_head.back()->header.parent != shown) queries.reset(); // A call may still run on the old ones.
        if (!queries) {
            queries = std::make_shared<Queries>(chain, &pool);
            queries->rpc.lock = &mutex;
            queries->rpc.more = [this](std::string_view method, const json::array& params, const RpcBlock* block) { 
                try { return more(method, params, block); }
                catch (const EngineError& e) { throw RpcError{e.code, e.text}; }
                catch (const std::runtime_error& e) { throw RpcError{-32603, e.what()}; }
            };
        }
        queries->accounts = *state_of(chosen.head);
        for (const auto* block : chain_of_head | std::views::reverse) queries->rpc.add(*block);
        shown = chosen.head;
    }
    auto height = [&](const Hash& hash) {
        const auto it = blocks.find(hash);
        return it == blocks.end() ? std::nullopt : std::optional(it->second.header.number);
    };
    queries->rpc.named = {height(chosen.safe), height(chosen.finalized)};
}

// Drops the transactions that cannot run any more on the finalized state.
void EthEngine::forget_final() {
    if (!blocks.contains(chosen.finalized)) return;
    const auto state = state_of(chosen.finalized);
    std::map<Address, SenderState> senders;
    for (const auto& entry : pool.list(SIZE_MAX, SIZE_MAX)) senders.try_emplace(entry.sender, eth_sender(*state, entry.sender));
    const std::vector<std::pair<Address, SenderState>> changes(senders.begin(), senders.end());
    pool.advance(changes);
    std::erase_if(sidecars, [&](const auto& item) { return !pool.find(item.first); });
}

EthEngine::Job EthEngine::job(const Hash& parent, const json::object& attributes, std::optional<int> given) const {
    const auto& head = blocks.at(parent).header;
    Job job{{}, parent, {}, {}};
    auto& h = job.values;
    int wanted, version;
    try {
        h.time = number(member(attributes, "timestamp"));
        h.prev_randao = fixed(member(attributes, "prevRandao"));
        h.maker = fixed<20>(member(attributes, "suggestedFeeRecipient"));
        // The third version has those of all forks from Cancun to Osaka.
        job.revision = history.at(head.number + 1, h.time);
        wanted = std::min(version_of(job.revision), 3) + (job.revision >= EVMC_AMSTERDAM);
        version = given.value_or(wanted);
        const int fields = version == 2 && wanted == 1 ? 1 : version;
        for (const auto& [name, since] : {std::pair{"withdrawals", 2}, {"parentBeaconBlockRoot", 3}, {"slotNumber", 4}, {"targetGasLimit", 4}})
            if (has(attributes, name) != (fields >= since)) invalid("missing field or one of another fork");
        h.limit = fields >= 4 ? number(attributes.at("targetGasLimit")) : head.limit;
        if (fields >= 4) h.slot = number(attributes.at("slotNumber"));
        if (fields >= 3) h.beacon_root = fixed(attributes.at("parentBeaconBlockRoot"));
        if (fields >= 2) encode_withdrawals(attributes.at("withdrawals"));
        if (fields >= 2) job.withdrawals = attributes.at("withdrawals").get_array();
        if (h.time <= head.time) invalid("timestamp");
    } catch (const EngineError&) {
        throw EngineError{-38003, "Invalid payload attributes"};
    }
    if (version != wanted && !(version == 2 && wanted == 1)) throw EngineError{-38005, "Unsupported fork"};
    return job;
}

std::string EthEngine::start_payload(const json::object& attributes, int version) {
    auto next = job(chosen.head, attributes, version);
    Data name(chosen.head.begin(), chosen.head.end());
    const auto written = json::serialize(attributes);
    name.insert(name.end(), written.begin(), written.end());
    next.id = hex(Bytes(keccak(name)).first(8));
    jobs.push_front(std::move(next));
    if (jobs.size() > 16) jobs.pop_back();
    return jobs.front().id;
}

json::object EthEngine::get_payload(const json::array& params, int version) {
    if (params.size() != 1) invalid("expected a payload id");
    const auto id = hex(fixed<8>(params[0]));
    std::lock_guard lock(mutex);
    const auto job = std::ranges::find(jobs, id, &Job::id);
    if (job == jobs.end()) throw EngineError{-38001, "Unknown payload"};
    const int wanted = version_of(job->revision) + (job->revision >= EVMC_OSAKA);
    if (version != wanted && !(version == 2 && wanted == 1)) throw EngineError{-38005, "Unsupported fork"};
    if (job->payload.empty()) job->payload = build(*job, nullptr).first;
    return version == 1 ? job->payload.at("executionPayload").get_object() : job->payload;
}

// The answer to a call for the payload, and the block.
static Data encode_block(const EthHeader& h, EthFork layout, const std::vector<Data>& transactions, const Data& withdrawals) {
    auto block = write_eth_header(h, layout);
    Data body;
    for (const auto& raw : transactions) append(body, raw.front() >= 0xc0 ? raw : rlp(raw));
    append(block, list(body));
    append(block, list({}));
    if (layout >= EthFork::Shanghai) append(block, list(withdrawals));
    return list(block);
}

std::pair<json::object, Data> EthEngine::build(const Job& job, const std::vector<Data>* given) {
    const auto layout = eth_rules(job.revision).layout;
    const auto withdrawals = encode_withdrawals(job.withdrawals);
    Data paid;
    for (const auto& item : withdrawals) append(paid, item);
    const auto& parent = blocks.at(job.parent);
    const Ancestors hashes([&](uint64_t number) { return ancestor(job.parent, number); });
    const EthPast past{history, hashes};
    // Proofs of the other kind are of no use to the consensus client.
    if (!given) std::erase_if(sidecars, [&](const auto& item) { return item.second.cells != (job.revision >= EVMC_OSAKA) && pool.erase(item.first); });
    const auto built = build_eth_block(*state_of(job.parent), parent.header, chain, blobs, job.values, paid, pool, history.numbers.empty() ? nullptr : &past, given);
    const auto& h = built.header;
    json::array transactions, requests;
    for (const auto& raw : built.transactions) transactions.push_back(json::string(hex(raw)));
    for (const auto& request : built.requests) requests.push_back(json::string(hex(request)));
    json::object payload{
        {"parentHash", hex(h.parent)}, {"feeRecipient", hex(h.maker)}, {"stateRoot", hex(h.state_root)},
        {"receiptsRoot", hex(h.receipts_root)}, {"logsBloom", hex(h.bloom)}, {"prevRandao", hex(h.prev_randao)},
        {"blockNumber", text(h.number)}, {"gasLimit", text(h.limit)}, {"gasUsed", text(h.used)}, {"timestamp", text(h.time)},
        {"extraData", hex(job.values.extra)}, {"baseFeePerGas", text(h.fee)}, {"transactions", std::move(transactions)}};
    if (layout >= EthFork::Shanghai) payload["withdrawals"] = job.withdrawals;
    if (layout >= EthFork::Cancun) {
        payload["blobGasUsed"] = text(h.blobs_used);
        payload["excessBlobGas"] = text(h.excess_blobs);
    }
    if (layout >= EthFork::Amsterdam) {
        payload["blockAccessList"] = hex(built.access_list);
        payload["slotNumber"] = text(h.slot);
    }
    payload["blockHash"] = hex(h.hash);
    auto block = encode_block(h, layout, built.transactions, paid);
    json::object out{{"executionPayload", std::move(payload)}, {"blockValue", text(built.value)}};
    if (layout >= EthFork::Cancun) {
        json::array commitments, proofs, all;
        auto add = [](json::array& to, const std::vector<Data>& from) { for (const auto& item : from) to.push_back(json::string(hex(item))); };
        for (const auto& raw : built.transactions) {
            const auto sidecar = raw.front() == 3 ? sidecars.find(keccak(raw)) : sidecars.end();
            if (sidecar == sidecars.end()) continue;
            add(commitments, sidecar->second.commitments);
            add(proofs, sidecar->second.proofs);
            add(all, sidecar->second.blobs);
        }
        out["blobsBundle"] = {{"commitments", std::move(commitments)}, {"proofs", std::move(proofs)}, {"blobs", std::move(all)}};
        out["shouldOverrideBuilder"] = false;
    }
    if (layout >= EthFork::Prague) out["executionRequests"] = std::move(requests);
    return {std::move(out), std::move(block)};
}

// Builds a block of exactly these transactions, and takes it as the head when asked to.
json::value EthEngine::build_given(const json::array& params, bool commit) {
    const size_t first = commit ? 0 : 1;
    if (params.size() < first + 2 || params.size() > first + 3 || !params[first].is_object()) invalid("expected payload attributes and transactions");
    std::lock_guard lock(mutex);
    const auto parent = commit ? chosen.head : fixed(params[0]);
    if (!blocks.contains(parent)) throw EngineError{-32000, "unknown parent"};
    auto next = job(parent, params[first].get_object(), {});
    if (params.size() == first + 3 && !params[first + 2].is_null()) next.values.extra = bytes(params[first + 2]);
    if (next.values.extra.size() > 32) invalid("extra data too long");
    std::vector<Data> given;
    const auto& listed = params[first + 1];
    if (!listed.is_null() && !listed.is_array()) invalid("expected transactions");
    if (listed.is_array()) for (const auto& item : listed.get_array()) {
        given.push_back(bytes(item));
        if (given.back().empty()) invalid("empty transaction");
    }
    std::pair<json::object, Data> built;
    try {
        built = build(next, listed.is_null() ? nullptr : &given);
    } catch (const std::runtime_error& e) {
        throw EngineError{-32000, e.what()};
    }
    if (!commit) return std::move(built.first);
    const auto hash = fixed(built.first.at("executionPayload").at("blockHash"));
    if (!blocks.contains(hash) && add_block(blocks.at(parent).header, hash, built.second).at("status") != "VALID") throw EngineError{-32000, "invalid block"};
    chosen.head = hash;
    show_head();
    return json::string(hex(hash));
}

// EIP-7910: what a fork activates.
json::value EthEngine::fork_config(std::optional<uint64_t> since) const {
    if (!since) return nullptr;
    const auto revision = history.at(blocks.at(chosen.head).header.number, *since);
    const auto* blob = &blobs.front();
    for (const auto& entry : blobs) if (entry.since <= *since) blob = &entry;
    json::object precompiles, contracts;
    static constexpr std::tuple<std::string_view, unsigned, evmc_revision> all[] = {
        {"ECREC", 1, EVMC_FRONTIER}, {"SHA256", 2, EVMC_FRONTIER}, {"RIPEMD160", 3, EVMC_FRONTIER}, {"ID", 4, EVMC_FRONTIER},
        {"MODEXP", 5, EVMC_BYZANTIUM}, {"BN254_ADD", 6, EVMC_BYZANTIUM}, {"BN254_MUL", 7, EVMC_BYZANTIUM}, {"BN254_PAIRING", 8, EVMC_BYZANTIUM},
        {"BLAKE2F", 9, EVMC_ISTANBUL}, {"KZG_POINT_EVALUATION", 10, EVMC_CANCUN}, {"BLS12_G1ADD", 11, EVMC_PRAGUE}, {"BLS12_G1MSM", 12, EVMC_PRAGUE},
        {"BLS12_G2ADD", 13, EVMC_PRAGUE}, {"BLS12_G2MSM", 14, EVMC_PRAGUE}, {"BLS12_PAIRING_CHECK", 15, EVMC_PRAGUE},
        {"BLS12_MAP_FP_TO_G1", 16, EVMC_PRAGUE}, {"BLS12_MAP_FP2_TO_G2", 17, EVMC_PRAGUE}, {"P256VERIFY", 256, EVMC_OSAKA}};
    for (const auto& [name, number, from] : all) {
        Address address{};
        address[18] = number >> 8, address[19] = uint8_t(number);
        if (revision >= from) precompiles[name] = hex(address);
    }
    namespace system = evmone::state;
    auto add = [&](std::string_view name, evmc_revision from, const evmc::address& address) {
        if (revision >= from) contracts[name] = hex(std::bit_cast<Address>(address));
    };
    add("BEACON_ROOTS_ADDRESS", EVMC_CANCUN, system::BEACON_ROOTS_ADDRESS);
    add("BUILDER_DEPOSIT_CONTRACT_ADDRESS", EVMC_AMSTERDAM, system::BUILDER_DEPOSIT_CONTRACT_ADDRESS);
    add("BUILDER_EXIT_CONTRACT_ADDRESS", EVMC_AMSTERDAM, system::BUILDER_EXIT_CONTRACT_ADDRESS);
    add("CONSOLIDATION_REQUEST_PREDEPLOY_ADDRESS", EVMC_PRAGUE, system::CONSOLIDATION_REQUEST_ADDRESS);
    add("DEPOSIT_CONTRACT_ADDRESS", EVMC_PRAGUE, history.deposits ? std::bit_cast<evmc::address>(*history.deposits) : system::DEPOSIT_CONTRACT_ADDRESS);
    add("HISTORY_STORAGE_ADDRESS", EVMC_PRAGUE, system::HISTORY_STORAGE_ADDRESS);
    add("WITHDRAWAL_REQUEST_PREDEPLOY_ADDRESS", EVMC_PRAGUE, system::WITHDRAWAL_REQUEST_ADDRESS);
    json::object out{{"activationTime", *since}, {"chainId", text(chain)}, {"forkId", hex(forks(*since).back().hash)},
                     {"precompiles", std::move(precompiles)}, {"systemContracts", std::move(contracts)}, {"blobSchedule", nullptr}};
    if (revision >= EVMC_CANCUN) out["blobSchedule"] = {{"target", blob->target}, {"max", blob->max}, {"baseFeeUpdateFraction", blob->fraction}};
    return out;
}

// What the shared queries do not know. The caller holds the lock.
std::optional<json::value> EthEngine::more(std::string_view method, const json::array& params, const RpcBlock* named) {
    const auto& head = blocks.at(chosen.head).header;
    if (named) {
        if (method.starts_with("eth_getHeaderBy")) {
            auto out = *named->shown;
            out.erase("withdrawals");
            out.erase("uncles");
            return out;
        }
        if (method.starts_with("eth_getUncleCountBy")) {
            const auto* uncles = named->shown->if_contains("uncles");
            return json::string(text(uncles ? uncles->get_array().size() : 0));
        }
        if (method == "eth_simulateV1") return simulate(params, blocks.at(named->header.hash).header);
        const auto& raw = blocks.at(named->header.hash).raw;
        if (method == "eth_getProof") {
            const auto state = state_of(named->header.hash);
            const auto address = fixed<20>(params[0]);
            std::vector<Hash> keys;
            for (const auto& key : params[1].get_array()) keys.push_back(fixed(key));
            const Pause pause(&mutex); // It hashes the whole state.
            const auto proof = eth_proof(*state, address, keys, !history.numbers.empty());
            const auto it = state->find(address);
            const auto account = it == state->end() ? Account{} : it->second;
            auto nodes = [](const std::vector<Data>& all) {
                json::array out;
                for (const auto& node : all) out.push_back(json::string(hex(node)));
                return out;
            };
            json::array slots;
            for (size_t i = 0; i < keys.size(); ++i) {
                const auto& held = account.storage.get(keys[i]);
                Fee value;
                import_bits(value, held.begin(), held.end());
                slots.push_back({{"key", hex(keys[i])}, {"value", text(value)}, {"proof", nodes(proof.slots[i])}});
            }
            return json::object{{"address", hex(address)}, {"accountProof", nodes(proof.account)}, {"balance", text(account.balance)},
                {"codeHash", hex(it == state->end() ? Hash{} : account.code.hash())}, {"nonce", text(account.nonce)},
                {"storageHash", hex(proof.storage_root)}, {"storageProof", std::move(slots)}};
        }
        if (method == "debug_getRawBlock") return json::string(hex(raw));
        if (method == "debug_getRawHeader") return json::string(hex(parts(raw).first));
        if (method != "debug_getRawReceipts") return {};
        json::array out;
        for (size_t i = 0; i < named->receipts.size(); ++i)
            out.push_back(json::string(hex(eth_receipt(named->receipts[i], named->transactions[i], named->roots.empty() ? nullptr : &named->roots[i]))));
        return out;
    }
    if (method == "eth_baseFee" || method == "eth_blobBaseFee") {
        const auto revision = history.at(head.number + 1, head.time + 1);
        if (method == "eth_blobBaseFee") return revision < EVMC_CANCUN ? json::value() : json::value(text(eth_next_blob_fee(blobs, head, head.time + 1, revision)));
        const auto fee = head.fee ? next_fee(head.fee, head.used, head.limit) : std::nullopt;
        return fee ? json::value(text(*fee)) : json::value();
    }
    if (method == "net_listening") return true;
    if (method == "net_peerCount") return "0x0"; // Without devp2p. With it, that answers.
    if (method == "eth_config") {
        uint64_t current = blocks.at(origin).header.time;
        std::optional<uint64_t> next, last;
        for (const auto time : fork_times()) {
            if (time <= head.time) current = time;
            else if (last = time; !next) next = time;
        }
        return json::object{{"current", fork_config(current)}, {"next", fork_config(next)}, {"last", fork_config(last)}};
    }
    if (method == "eth_capabilities") {
        const RpcLimits limits;
        auto since = [&](uint64_t kept) { return json::object{{"disabled", false}, {"oldestBlock", text(head.number > kept ? head.number - kept : 0)}}; };
        json::object out{{"head", {{"number", text(head.number)}, {"hash", hex(head.hash)}}}, {"state", since(limits.states)}};
        for (auto name : {"tx", "logs", "receipts", "blocks", "stateproofs"}) out[name] = since(limits.blocks - 1);
        return out;
    }
    return {};
}

namespace {
struct SimulatedView : CallView {
    using CallView::CallView;
    const evmone::state::BlockHashes* hashes{};
    evmc::bytes32 get_block_hash(int64_t number) const noexcept override { return hashes->get_block_hash(number); }
};

// As a transaction leaves what it touched.
void drop_empty(Accounts& accounts, const Address& address, evmc_revision revision) {
    const auto it = accounts.find(address);
    if (revision >= EVMC_SPURIOUS_DRAGON && it != accounts.end() && it->second.empty()) accounts.erase(address);
}
}

json::array EthEngine::simulate(const json::array& params, EthHeader parent) {
    constexpr uint64_t most_blocks = 256, spacing = 12;
    constexpr size_t most_output = 16 << 20;
    const auto* request = params.empty() ? nullptr : params[0].if_object();
    if (!request) invalid("expected an object");
    auto flag = [&](std::string_view name) {
        const auto* value = request->if_contains(name);
        if (value && !value->is_null() && !value->is_bool()) invalid("expected true or false");
        return value && value->is_bool() && value->get_bool();
    };
    const bool validated = flag("validation"), full = flag("returnFullTransactions"), transfers = flag("traceTransfers");
    const auto* wanted = request->if_contains("blockStateCalls");
    if (!wanted || !wanted->is_array() || wanted->get_array().empty()) invalid("empty input");
    static const json::object none;
    static const json::array no_calls;
    auto part = [](const json::object& from, std::string_view name) -> const json::object& {
        const auto* value = from.if_contains(name);
        if (!value || value->is_null()) return none;
        if (!value->is_object()) invalid("expected an object");
        return value->get_object();
    };

    const auto state = state_of(parent.hash);
    std::map<uint64_t, Hash> known; // By number.
    for (auto it = blocks.find(parent.hash); it != blocks.end() && known.size() < 256; it = blocks.find(it->second.header.parent))
        known.emplace(it->second.header.number, it->first);
    const Pause pause(&mutex);
    auto accounts = *state;
    const Ancestors hashes([&](uint64_t number) { const auto it = known.find(number); return it == known.end() ? Hash{} : it->second; });
    const EthPast every{history, hashes};
    const auto* past = history.numbers.empty() ? nullptr : &every;

    // In order, with empty blocks where numbers are left out.
    std::vector<std::pair<EthHeader, const json::object*>> all;
    auto before = parent;
    auto add = [&](const json::object* given) {
        EthHeader h;
        h.number = before.number + 1;
        h.time = before.time + spacing;
        h.slot = before.slot + 1;
        h.limit = before.limit;
        h.maker = before.maker;
        const auto& changes = given ? part(*given, "blockOverrides") : none;
        for (const auto& [name, value] : changes) {
            if (value.is_null() || name == "number" || name == "blobBaseFee" || name == "withdrawals" || name == "baseFeePerGas") continue;
            if (name == "time") h.time = number(value);
            else if (name == "gasLimit") h.limit = number(value);
            else if (name == "feeRecipient") h.maker = fixed<20>(value);
            else if (name == "prevRandao") h.prev_randao = fixed(value);
            else if (name == "beaconRoot") h.beacon_root = fixed(value);
            else invalid("unknown or refused field " + std::string(name) + " in a block override");
        }
        if (h.time <= before.time) throw RpcError{-38021, "block timestamps must be in order"};
        if (h.time > INT64_MAX || h.limit > INT64_MAX) invalid("block override too large");
        before = h;
        all.emplace_back(std::move(h), given);
    };
    for (const auto& entry : wanted->get_array()) {
        if (!entry.is_object()) invalid("expected an object");
        const auto& changes = part(entry.get_object(), "blockOverrides");
        if (has(changes, "number")) {
            const auto at = number(changes.at("number"));
            if (at <= before.number) throw RpcError{-38020, "block numbers must be in order"};
            if (at - parent.number > most_blocks) throw RpcError{-38026, "too many blocks"};
            while (before.number + 1 < at) add(nullptr);
        }
        if (before.number - parent.number == most_blocks) throw RpcError{-38026, "too many blocks"};
        add(&entry.get_object());
    }

    json::array out;
    uint64_t left = RpcLimits{.gas = 50'000'000}.gas;
    size_t output = 0;
    for (auto& [h, given] : all) {
        const auto revision = history.at(h.number, h.time);
        const auto layout = eth_rules(revision).layout;
        const auto& changes = given ? part(*given, "blockOverrides") : none;
        if (transfers && revision < EVMC_AMSTERDAM) invalid("traceTransfers is only supported from Amsterdam on");
        h.parent = parent.hash;
        if (revision < EVMC_PARIS) h.difficulty = parent.difficulty;
        if (layout >= EthFork::London) {
            if (has(changes, "baseFeePerGas")) h.fee = number(changes.at("baseFeePerGas"));
            else if (validated) {
                const auto fee = eth_rules(history.at(parent.number, parent.time)).layout < EthFork::London ? Fee(1'000'000'000) : next_fee(parent.fee, parent.used, parent.limit);
                if (!fee || *fee > UINT64_MAX) throw std::runtime_error("base fee");
                h.fee = *fee;
            }
        }
        Moved moved;
        const auto& overrides = given ? part(*given, "stateOverrides") : none;
        override_state(accounts, overrides, revision, &moved);
        for (const auto& [name, ignored] : overrides) drop_empty(accounts, fixed<20>(json::value(name)), revision);

        EthBody body;
        if (layout >= EthFork::Shanghai && has(changes, "withdrawals")) body.withdrawals = encode_withdrawals(changes.at("withdrawals"));
        const auto* listed = given ? given->if_contains("calls") : nullptr;
        if (listed && !listed->is_null() && !listed->is_array()) invalid("expected an array");
        const auto& calls = listed && listed->is_array() ? listed->get_array() : no_calls;
        std::vector<Address> senders;
        std::vector<CallOutcome> outcomes;
        simulate_eth_block(accounts, parent, chain, blobs, h, body, past, [&](Accounts& staged, TransferGas& gas, const Header& env, const BlockRules& shared, EthBody& into) -> std::optional<Receipt> {
            if (outcomes.size() == calls.size()) return {};
            const auto* call = calls[outcomes.size()].if_object();
            if (!call) invalid("expected an object");
            auto rules = shared;
            rules.revision = revision;
            if (has(changes, "blobBaseFee")) rules.blob_fee = number(changes.at("blobBaseFee"));
            rules.blob_limit -= gas.blob;
            const auto room = env.limit - std::max(gas.regular, gas.state);
            if (has(*call, "gas") && number(call->at("gas")) > room) throw RpcError{-38015, "block gas limit reached"};
            SimulatedView view(staged, env, rules.empty_accounts);
            view.hashes = &hashes;
            if (!moved.off.empty()) view.moved = &moved;
            auto done = run_call(*call, env, rules, view, chain, left, {.gas = std::min(left, room), .simulated = true, .validated = validated});
            output += done.output.size();
            for (const auto& log : done.receipt.logs) output += log.data.size();
            if (output > most_output) throw RpcError{-32000, "the answer is too large"};
            into.transactions.push_back(encode_unsigned(done.sent));
            senders.push_back(std::bit_cast<Address>(done.sent.sender));
            auto receipt = settle(staged, gas, done.receipt, done.sent.blob_gas_used(), rules);
            for (const auto& [to, from] : moved.at) drop_empty(staged, to, revision);
            for (const auto& address : moved.off) drop_empty(staged, address, revision);
            outcomes.push_back(std::move(done));
            return receipt;
        });

        Data paid;
        for (const auto& item : body.withdrawals) append(paid, item);
        const auto size = encode_block(h, layout, body.transactions, paid).size();
        const auto block = query_block(h, size, std::move(body), {}, revision);
        auto shown = block_json(block, chain, full, &senders);
        drop_later_fields(shown, h, layout);
        json::array results;
        size_t index = 0;
        for (size_t i = 0; i < outcomes.size(); ++i) {
            const auto& done = outcomes[i];
            json::array logs;
            for (const auto& log : block.receipts[i].logs) logs.push_back(log_json(block, keccak(block.transactions[i]), i, index++, log));
            json::object result{{"returnData", hex(done.reverted ? Data{} : done.output)}, {"logs", std::move(logs)}, {"gasUsed", text(done.used)},
                                {"maxUsedGas", text(done.most)}, {"status", done.success ? "0x1" : "0x0"}};
            if (!done.success) {
                std::string why = describe(done.receipt.status);
                if (const auto reason = done.reverted ? revert_reason(done.output) : ""; !reason.empty()) why += ": " + reason;
                auto& error = result["error"].emplace_object();
                error = {{"message", why}, {"code", done.reverted ? 3 : -32015}};
                if (done.reverted) error["data"] = hex(done.output);
            }
            results.push_back(std::move(result));
        }
        shown["calls"] = std::move(results);
        out.push_back(std::move(shown));
        known.emplace(h.number, h.hash);
        parent = h;
    }
    return out;
}

// Takes apart what clients send of a blob transaction, and leaves the transaction as it is in a block.
static std::optional<BlobSidecar> split_blobs(Data& raw) {
    auto input = Bytes(raw).subspan(1);
    auto fields = take(input, true);
    if (!fields || !input.empty()) return {};
    auto item = *fields;
    if (!take(*fields, true)) return {};
    item = item.first(item.size() - fields->size());
    BlobSidecar out;
    if (!fields->empty() && fields->front() < 0xc0) {
        const auto version = take(*fields);
        if (!version || version->size() != 1 || version->front() != 1) return {};
        out.cells = true;
    }
    for (auto* list : {&out.blobs, &out.commitments, &out.proofs}) {
        auto items = take(*fields, true);
        while (items && !items->empty()) {
            const auto one = take(*items);
            if (!one) return {};
            list->emplace_back(one->begin(), one->end());
        }
        if (!items) return {};
    }
    if (!fields->empty()) return {};
    Data inner{3};
    append(inner, item);
    raw = std::move(inner);
    return out;
}

json::array EthEngine::get_bodies(const json::array& params, std::string_view method) {
    constexpr uint64_t most = 1024;
    auto check_count = [](uint64_t count) { if (count > most) throw EngineError{-38004, "Too large request"}; };
    std::lock_guard lock(mutex);
    std::vector<const Block*> found;
    if (method.starts_with("engine_getPayloadBodiesByRange")) {
        if (params.size() != 2) invalid("expected a block number and a count");
        const auto first = number(params[0]), count = number(params[1]), head = blocks.at(chosen.head).header.number;
        if (!first || !count) invalid("expected positive numbers");
        check_count(count);
        if (first <= head) found.resize(std::min(count, head - first + 1));
        for (const auto* one = found.empty() ? nullptr : on_chain(first + found.size() - 1); one && one->header.number >= first;) {
            found[one->header.number - first] = one;
            const auto parent = blocks.find(one->header.parent);
            one = parent == blocks.end() ? nullptr : &parent->second;
        }
    } else {
        if (params.size() != 1 || !params[0].is_array()) invalid("expected block hashes");
        check_count(params[0].get_array().size());
        for (const auto& hash : params[0].get_array()) {
            const auto it = blocks.find(fixed(hash));
            found.push_back(it == blocks.end() ? nullptr : &it->second);
        }
    }
    json::array out;
    for (const auto* block : found) {
        if (!block) { out.push_back(nullptr); continue; }
        json::array transactions;
        for (const auto& raw : block->body.transactions) transactions.push_back(json::string(hex(raw)));
        const auto* paid = block->body.shown->if_contains("withdrawals");
        json::object one{{"transactions", std::move(transactions)}, {"withdrawals", paid ? *paid : nullptr}};
        if (method.ends_with("V2")) one["blockAccessList"] = nullptr; // Not kept.
        out.push_back(std::move(one));
    }
    return out;
}

json::value EthEngine::get_blobs(const json::array& params, int version) {
    constexpr size_t most = 128;
    if (params.size() != 1 || !params[0].is_array()) invalid("expected blob hashes");
    if (params[0].get_array().size() > most) throw EngineError{-38004, "Too large request"};
    std::lock_guard lock(mutex);
    const auto& head = blocks.at(chosen.head).header;
    if (version == 1 && history.at(head.number, head.time) >= EVMC_OSAKA) throw EngineError{-38005, "Unsupported fork"};
    std::map<Hash, std::pair<const BlobSidecar*, size_t>> held;
    for (const auto& [name, sidecar] : sidecars) {
        if (sidecar.cells != (version > 1)) continue;
        const auto tx = decode_transaction(*pool.find(name), chain, INT64_MAX, true);
        for (size_t i = 0; i < tx->blobs.size(); ++i) held.emplace(tx->blobs[i], std::pair{&sidecar, i});
    }
    json::array out;
    for (const auto& wanted : params[0].get_array()) {
        const auto it = held.find(fixed(wanted));
        if (it == held.end()) {
            if (version == 2) return nullptr;
            out.push_back(nullptr);
            continue;
        }
        const auto [sidecar, i] = it->second;
        json::object one{{"blob", hex(sidecar->blobs[i])}};
        if (version == 1) one["proof"] = hex(sidecar->proofs[i]);
        else {
            const auto each = sidecar->proofs.size() / sidecar->blobs.size();
            auto& proofs = one["proofs"].emplace_array();
            for (size_t j = 0; j < each; ++j) proofs.push_back(json::string(hex(sidecar->proofs[i * each + j])));
        }
        out.push_back(std::move(one));
    }
    return out;
}

static constexpr const char* wrong_announcement = "wrong transaction announcement";
static constexpr const char* wrong_blobs = "missing or invalid blobs";

Hash EthEngine::add_transaction(Data raw, std::span<const Pooled> asked) {
    constexpr size_t most_blobs = 6, most_sidecars = 1024; // Of one transaction (EIP-7594), and less than 1 GiB of them.
    const auto size = raw.size();
    std::optional<BlobSidecar> sidecar;
    const auto type = !raw.empty() && raw.front() < 0xc0 ? raw.front() : uint8_t(0);
    const auto matches = [&](const Pooled& one) { return one.matches(type, size); };
    if (!asked.empty() && std::ranges::none_of(asked, matches)) throw EngineError{-32000, wrong_announcement};
    const bool with_blobs = type == 3;
    if (with_blobs) sidecar = split_blobs(raw);
    const auto hash = keccak(raw);
    if (!asked.empty()) {
        const auto it = std::ranges::find(asked, hash, &Pooled::hash);
        if (it == asked.end() || !matches(*it)) throw EngineError{-32000, wrong_announcement};
    }
    const auto tx = decode_transaction(raw, chain, INT64_MAX, true);
    const auto sender = tx ? recover_sender(*tx) : std::nullopt;
    if (with_blobs) {
        if (!sidecar || !tx || tx->blobs.size() > most_blobs || !check_blobs || !check_blobs(*sidecar, tx->blobs)) throw EngineError{-32000, wrong_blobs};
    }
    std::lock_guard lock(mutex);
    const auto& head = blocks.at(chosen.head).header;
    const auto next = history.at(head.number + 1, head.time + 1);
    if (sender && !fits_fork(*tx, *sender, next)) throw EngineError{-32000, pool_reasons[static_cast<size_t>(PoolResult::invalid)]};
    if (sidecar) {
        if (next < EVMC_CANCUN || sidecar->cells != (next >= EVMC_OSAKA)) throw EngineError{-32000, "blobs or proofs of another fork"};
        if (sidecars.size() == most_sidecars) throw EngineError{-32000, pool_reasons[static_cast<size_t>(PoolResult::full)]};
    }
    const auto fee = next_fee(head.fee, head.used, head.limit);
    if (!fee) throw EngineError{-32603, "base fee"};
    const auto result = pool.add(raw, [&](const Address& a) { return eth_sender(queries->accounts, a); }, *fee);
    if (result != PoolResult::added) throw EngineError{-32000, pool_reasons[static_cast<size_t>(result)]};
    if (sidecar) sidecars.emplace(hash, std::move(*sidecar));
    std::erase_if(sidecars, [&](const auto& item) { return !pool.find(item.first); }); // One may have made room.
    sent.push_back({hash, type, size});
    if (sent.size() > 4096) sent.pop_front(), ++sent_before;
    return hash;
}

bool EthEngine::offer(Bytes transaction, std::span<const Pooled> asked) {
    if (asked.empty() && !transaction.empty() && transaction.front() != 3 && pooled(keccak(transaction))) return true; // Several peers send the same.
    try { add_transaction({transaction.begin(), transaction.end()}, asked); }
    catch (const EngineError& e) { return e.text != wrong_blobs && e.text != wrong_announcement; }
    return true;
}

std::string EthEngine::answer(std::string_view request, bool trusted) {
    json::object out{{"jsonrpc", "2.0"}, {"id", nullptr}};
    auto fail = [&](int code, std::string_view text) { out["error"] = json::object{{"code", code}, {"message", text}}; };
    boost::system::error_code bad;
    const auto parsed = json::parse(request, bad);
    auto query = [&](std::string_view text) {
        const auto now = [&] { std::lock_guard lock(mutex); return queries; }();
        return now->rpc.answer(text); // Without the lock while code runs.
    };
    if (const auto* batch = bad ? nullptr : parsed.if_array(); batch && !batch->empty() && batch->size() <= 100) {
        // The answers may have any order. All queries together share the limits of one request.
        std::string all;
        json::array rest;
        for (const auto& one : *batch) {
            const auto* name = one.is_object() ? one.get_object().if_contains("method") : nullptr;
            const std::string_view method = name && name->is_string() ? std::string_view(name->get_string()) : "";
            if (method == "eth_sendRawTransaction" || method == "net_peerCount" || method.starts_with("engine_") ||
                method.starts_with("admin_") || method.starts_with("testing_")) all += ',' + answer(json::serialize(one), trusted);
            else rest.push_back(one);
        }
        if (!rest.empty()) {
            const auto answers = query(json::serialize(rest));
            all += ',' + (answers.front() == '[' ? answers.substr(1, answers.size() - 2) : answers);
        }
        all.front() = '[';
        return all + ']';
    }
    if (bad) fail(-32700, "Parse error");
    else if (!parsed.is_object() || !parsed.get_object().contains("method") ||
             !parsed.get_object().at("method").is_string()) fail(-32600, "Invalid Request");
    else try {
        const auto& call = parsed.get_object();
        if (const auto* id = call.if_contains("id")) out["id"] = *id;
        const std::string_view method = call.at("method").get_string();
        static const json::array none;
        const auto* given = call.if_contains("params");
        if (given && !given->is_array()) invalid("expected an array of parameters");
        const auto& params = given ? given->get_array() : none;
        static constexpr std::string_view calls[] = {
            "engine_newPayloadV1", "engine_newPayloadV2", "engine_newPayloadV3", "engine_newPayloadV4", "engine_newPayloadV5",
            "engine_forkchoiceUpdatedV1", "engine_forkchoiceUpdatedV2", "engine_forkchoiceUpdatedV3", "engine_forkchoiceUpdatedV4",
            "engine_getPayloadV1", "engine_getPayloadV2", "engine_getPayloadV3", "engine_getPayloadV4", "engine_getPayloadV5", "engine_getPayloadV6",
            "engine_getPayloadBodiesByHashV1", "engine_getPayloadBodiesByHashV2", "engine_getPayloadBodiesByRangeV1", "engine_getPayloadBodiesByRangeV2",
            "engine_getBlobsV1", "engine_getBlobsV2", "engine_getBlobsV3"};
        if (peers && (method == "net_peerCount" || (method == "admin_addPeer" && (trusted || open_admin)))) out["result"] = peers(method, params);
        else if (!trusted && method.starts_with("engine_")) fail(-32601, "Method not found");
        else if (const int version = method.empty() ? 0 : method.back() - '0'; std::ranges::count(calls, method)) {
            if (method.starts_with("engine_newPayload")) out["result"] = new_payload(params, version);
            else if (method.starts_with("engine_forkchoice")) out["result"] = update_forkchoice(params, version);
            else if (method.starts_with("engine_getPayloadBodies")) out["result"] = get_bodies(params, method);
            else if (method.starts_with("engine_getBlobs")) out["result"] = get_blobs(params, version);
            else out["result"] = get_payload(params, version);
        } else if (method == "engine_exchangeCapabilities") out["result"] = json::array(std::begin(calls), std::end(calls));
        else if (open_admin && (method == "testing_buildBlockV1" || method == "testing_commitBlockV1"))
            out["result"] = build_given(params, method == "testing_commitBlockV1");
        else if (method == "eth_sendRawTransaction") {
            if (params.size() != 1) invalid("expected a transaction");
            out["result"] = hex(add_transaction(bytes(params[0])));
        }
        else if (!method.starts_with("engine_") && !method.starts_with("admin_") && !method.starts_with("testing_") &&
                 method != "eth_subscribe" && method != "eth_unsubscribe") {
            return query(request);
        } else fail(-32601, "Method not found");
    } catch (const EngineError& e) {
        fail(e.code, e.text);
    } catch (const std::runtime_error& e) {
        fail(-32603, e.what()); // From building a payload.
    }
    return json::serialize(out);
}
}
