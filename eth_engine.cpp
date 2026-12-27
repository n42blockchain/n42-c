#include "eth_engine.hpp"
#include "transaction.hpp"
#include "trie.hpp"
#include <algorithm>
#include <boost/algorithm/hex.hpp>
#include <test/state/requests.hpp>

namespace n42 {
using namespace codec;
namespace json = boost::json;

struct EngineError {
    int code;
    std::string_view text;
};
[[noreturn]] static void invalid(std::string_view text) { throw EngineError{-32602, text}; }

static std::string hex(Bytes bytes) {
    std::string out = "0x";
    boost::algorithm::hex_lower(bytes.begin(), bytes.end(), std::back_inserter(out));
    return out;
}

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

static json::object status(std::string_view name, const Hash* valid = nullptr, std::string_view error = {}) {
    json::object out{{"status", name}, {"latestValidHash", nullptr}, {"validationError", nullptr}};
    if (valid) out["latestValidHash"] = hex(*valid);
    if (!error.empty()) out["validationError"] = error;
    return out;
}

EthEngine::EthEngine(Accounts accounts, const EthHeader& genesis, uint64_t id, EthSchedule schedule)
  : chosen{genesis.hash, {}, {}}, chain(id), blobs(std::move(schedule)) {
    blocks.emplace(genesis.hash, Block{genesis, std::make_shared<const Accounts>(std::move(accounts))});
}

EthEngine::Forkchoice EthEngine::forkchoice() {
    std::lock_guard lock(mutex);
    return chosen;
}

std::optional<EthHeader> EthEngine::canonical(uint64_t number) {
    std::lock_guard lock(mutex);
    for (auto it = blocks.find(chosen.head); it != blocks.end() && it->second.header.number >= number;
         it = blocks.find(it->second.header.parent))
        if (it->second.header.number == number) return it->second.header;
    return {};
}

std::shared_ptr<const Accounts> EthEngine::state(const Hash& hash) {
    std::lock_guard lock(mutex);
    const auto it = blocks.find(hash);
    return it == blocks.end() ? nullptr : it->second.state;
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

json::object EthEngine::new_payload(const json::array& params) {
    if (params.size() != 4 || !params[0].is_object() || !params[1].is_array() || !params[3].is_array())
        invalid("expected a payload, blob hashes, a beacon root and requests");
    const auto& p = params[0].get_object();

    std::vector<evmone::state::Requests> requests;
    int last = -1;
    for (const auto& item : params[3].get_array()) {
        const auto request = bytes(item);
        // EIP-7685: strictly ascending types, and nothing for an empty one.
        if (request.size() < 2 || request.front() <= last) invalid("invalid execution requests");
        last = request.front();
        requests.emplace_back(evmone::state::Requests::Type(request.front()), evmc::bytes_view{request.data() + 1, request.size() - 1});
    }

    const auto& listed = member(p, "transactions");
    const auto& paid = member(p, "withdrawals");
    if (!listed.is_array() || !paid.is_array()) invalid("expected an array");
    std::vector<Data> transactions, withdrawals;
    for (const auto& item : listed.get_array()) transactions.push_back(bytes(item));
    for (const auto& item : paid.get_array()) {
        if (!item.is_object()) invalid("expected a withdrawal");
        const auto& w = item.get_object();
        auto fields = rlp(quantity(member(w, "index")));
        append(fields, rlp(quantity(member(w, "validatorIndex"))));
        append(fields, rlp(fixed<20>(member(w, "address"))));
        append(fields, rlp(quantity(member(w, "amount"))));
        withdrawals.push_back(list(fields));
    }

    Data fields;
    auto field = [&](const auto& value) { append(fields, rlp(value)); };
    const auto parent = fixed(member(p, "parentHash"));
    field(parent);
    field(keccak(list({})));
    field(fixed<20>(member(p, "feeRecipient")));
    field(fixed(member(p, "stateRoot")));
    field(transaction_root(transactions));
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
    field(transaction_root(withdrawals));
    field(quantity(member(p, "blobGasUsed")));
    field(quantity(member(p, "excessBlobGas")));
    field(fixed(params[2]));
    field(std::bit_cast<Hash>(evmone::state::calculate_requests_hash(requests)));
    field(keccak(bytes(member(p, "blockAccessList"))));
    field(quantity(member(p, "slotNumber")));
    const auto hash = fixed(member(p, "blockHash"));
    std::vector<Hash> hashes;
    for (const auto& item : params[1].get_array()) hashes.push_back(fixed(item));

    auto block = list(fields);
    if (keccak(block) != hash) return status("INVALID", nullptr, "block hash");
    std::vector<Hash> carried;
    Data body;
    for (const auto& raw : transactions) {
        append(body, !raw.empty() && raw.front() >= 0xc0 ? raw : rlp(raw));
        if (raw.empty() || raw.front() != 3) continue;
        if (const auto tx = decode_transaction(raw, chain, UINT64_MAX, true))
            carried.insert(carried.end(), tx->blobs.begin(), tx->blobs.end());
    }

    std::lock_guard lock(mutex);
    if (blocks.contains(hash)) return status("VALID", &hash);
    if (const auto it = refused.find(parent); it != refused.end()) {
        const auto valid = it->second;
        refused.emplace(hash, valid);
        return status("INVALID", &valid, "invalid ancestor");
    }
    const auto before = blocks.find(parent);
    if (before == blocks.end()) return status("SYNCING");

    append(block, list(body));
    append(block, list({}));
    Data paid_items;
    for (const auto& item : withdrawals) append(paid_items, item);
    append(block, list(paid_items));
    auto state = std::make_shared<Accounts>(*before->second.state);
    std::string reason;
    const auto header = import_eth_block(*state, before->second.header, chain, blobs, list(block), reason);
    // The hashes are not part of the block. The same payload may come again with the right ones.
    if (header && carried != hashes) return status("INVALID", nullptr, "blob hashes");
    if (!header) {
        refused.emplace(hash, parent);
        return status("INVALID", &parent, reason);
    }
    blocks.emplace(hash, Block{*header, std::move(state)});
    return status("VALID", &hash);
}

json::object EthEngine::update_forkchoice(const json::array& params) {
    if (params.empty() || params.size() > 2 || !params[0].is_object()) invalid("expected a forkchoice state");
    const auto& wanted = params[0].get_object();
    const auto next = fixed(member(wanted, "headBlockHash")), next_safe = fixed(member(wanted, "safeBlockHash")),
        next_finalized = fixed(member(wanted, "finalizedBlockHash"));
    auto result = [](json::object payload) {
        return json::object{{"payloadStatus", std::move(payload)}, {"payloadId", nullptr}};
    };
    std::lock_guard lock(mutex);
    if (const auto it = refused.find(next); it != refused.end())
        return result(status("INVALID", &it->second, "invalid block"));
    if (!blocks.contains(next)) return result(status("SYNCING"));
    // The head never goes back behind the finalized block.
    if (next != chosen.finalized && leads_to(next, chosen.finalized)) return result(status("VALID", &next));
    for (const auto& hash : {next_safe, next_finalized})
        if (hash != Hash{} && !leads_to(hash, next)) throw EngineError{-38002, "Invalid forkchoice state"};
    chosen = {next, next_safe, next_finalized};
    if (params.size() == 2 && !params[1].is_null()) throw EngineError{-38003, "payload building is not supported"};
    return result(status("VALID", &next));
}

std::string EthEngine::answer(std::string_view request) {
    json::object out{{"jsonrpc", "2.0"}, {"id", nullptr}};
    auto fail = [&](int code, std::string_view text) { out["error"] = json::object{{"code", code}, {"message", text}}; };
    boost::system::error_code bad;
    const auto parsed = json::parse(request, bad);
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
        if (method == "engine_newPayloadV5") out["result"] = new_payload(params);
        else if (method == "engine_forkchoiceUpdatedV4") out["result"] = update_forkchoice(params);
        else if (method == "engine_exchangeCapabilities")
            out["result"] = json::array{"engine_newPayloadV5", "engine_forkchoiceUpdatedV4"};
        else fail(-32601, "Method not found");
    } catch (const EngineError& e) {
        fail(e.code, e.text);
    }
    return json::serialize(out);
}
}
