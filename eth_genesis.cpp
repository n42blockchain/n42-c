#include "eth_genesis.hpp"
#include "trie.hpp"
#include <algorithm>
#include <boost/algorithm/string/case_conv.hpp>
#include <boost/json.hpp>
#include <openssl/sha.h>
#include <stdexcept>

namespace n42 {
using namespace codec;
namespace json = boost::json;

[[noreturn]] static void refuse(std::string_view text) { throw std::invalid_argument(std::string(text)); }

// Hex of at most that many bytes, filled up on the left. Such files also write numbers with leading zeros.
template<size_t N>
static std::array<unsigned char, N> padded(const json::value& value) {
    std::string text = value.is_string() ? std::string(value.get_string()) : "";
    if (!text.starts_with("0x")) refuse("expected hexadecimal digits");
    if (text.size() % 2) text.insert(2, 1, '0');
    const auto bytes = unhex(text);
    if (bytes.size() > N) refuse("value too long");
    std::array<unsigned char, N> out{};
    std::ranges::copy(bytes, out.end() - bytes.size());
    return out;
}

static Fee number(const json::value& value) {
    if (value.is_uint64()) return value.get_uint64();
    if (value.is_int64() && value.get_int64() >= 0) return value.get_int64();
    Fee out = 0;
    for (auto byte : padded<32>(value)) out = (out << 8) | byte;
    return out;
}

static uint64_t small(const json::value& value) {
    const auto out = number(value);
    if (out > UINT64_MAX) refuse("number too large");
    return static_cast<uint64_t>(out);
}

EthGenesis read_eth_genesis(const json::object& genesis) try {
    const auto& config = genesis.at("config").as_object();
    for (auto name : {"n42Profile", "hotstuff", "consensus"})
        if (config.contains(name)) refuse("this is the genesis of an N42 chain");
    auto of = [&](std::string_view name) -> const json::value* { return genesis.if_contains(name); };
    EthGenesis out{small(config.at("chainId")), {}, {}, {}, {}};
    auto& h = out.header;
    if (of("timestamp")) h.time = small(*of("timestamp"));
    const auto* start = config.if_contains("amsterdamTime");
    if (!start || small(*start) > h.time) refuse("only networks that start at Amsterdam are supported");

    // Each entry of the schedule holds from the time of the fork with its name.
    std::map<std::string, uint64_t> times;
    for (const auto& [key, value] : config)
        if (key.ends_with("Time")) times[boost::to_lower_copy(std::string(key.substr(0, key.size() - 4)))] = small(value);
    for (const auto& [key, value] : config.at("blobSchedule").as_object()) {
        const auto time = times.find(boost::to_lower_copy(std::string(key)));
        if (time == times.end()) continue;
        const auto& entry = value.as_object();
        const auto target = small(entry.at("target")), max = small(entry.at("max")), fraction = small(entry.at("baseFeeUpdateFraction"));
        if (max > UINT16_MAX || target > max || !fraction || fraction > UINT32_MAX) refuse("blob schedule");
        out.blobs.push_back({uint16_t(target), uint16_t(max), uint32_t(fraction), time->second});
    }
    std::ranges::stable_sort(out.blobs, {}, &EthBlobs::since);
    if (out.blobs.empty() || out.blobs.front().since > h.time) refuse("no blob schedule at genesis");

    for (const auto& [name, item] : genesis.at("alloc").as_object()) {
        const auto address = padded<20>(json::value(name.starts_with("0x") ? std::string(name) : "0x" + std::string(name)));
        auto& account = out.accounts[address];
        const auto& fields = item.as_object();
        if (const auto* nonce = fields.if_contains("nonce")) account.nonce = small(*nonce);
        if (const auto* balance = fields.if_contains("balance")) account.balance = number(*balance);
        if (const auto* code = fields.if_contains("code")) account.code = unhex(code->as_string());
        if (const auto* storage = fields.if_contains("storage"))
            for (const auto& [slot, value] : storage->as_object())
                if (const auto held = padded<32>(value); held != Hash{}) account.storage[padded<32>(json::value(slot))] = held;
    }

    if (of("difficulty") && number(*of("difficulty"))) refuse("only proof of stake is supported");
    Hash no_requests;
    if (!SHA256(nullptr, 0, no_requests.data())) refuse("SHA256 unavailable");
    auto word = [&](std::string_view name, const Hash& otherwise = {}) { return of(name) ? padded<32>(*of(name)) : otherwise; };
    auto amount = [&](std::string_view name, uint64_t otherwise = 0) { return of(name) ? small(*of(name)) : otherwise; };
    const auto empty = transaction_root({});
    Data fields;
    auto field = [&](const auto& value) { append(fields, rlp(value)); };
    field(word("parentHash"));
    field(keccak(list({})));
    field(of("coinbase") ? padded<20>(*of("coinbase")) : Address{});
    field(eth_state_root(out.accounts));
    field(empty);
    field(empty);
    field(Data(256));
    field(Data{});
    field(amount("number"));
    field(small(genesis.at("gasLimit")));
    field(amount("gasUsed"));
    field(h.time);
    field(of("extraData") ? unhex(of("extraData")->as_string()) : Data{});
    field(word("mixHash"));
    field(of("nonce") ? padded<8>(*of("nonce")) : std::array<unsigned char, 8>{});
    field(amount("baseFeePerGas", 1'000'000'000));
    field(empty);
    field(amount("blobGasUsed"));
    field(amount("excessBlobGas"));
    field(word("parentBeaconBlockRoot"));
    field(no_requests);
    field(word("blockAccessListHash", keccak(list({}))));
    field(amount("slotNumber"));
    out.raw = list(fields);
    const auto header = read_eth_header(out.raw, EthFork::Amsterdam);
    if (!header) refuse("genesis header");
    h = *header;
    return out;
} catch (const boost::system::system_error&) {
    refuse("missing or misplaced field");
} catch (const std::out_of_range&) {
    refuse("missing field");
}
}
