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
    // go-ethereum takes decimal text too.
    if (value.is_string() && !value.get_string().empty() && !value.get_string().starts_with("0x")) {
        for (char digit : value.get_string()) {
            const unsigned add = static_cast<unsigned char>(digit) - '0';
            if (add > 9) refuse("expected a number");
            if (out > (std::numeric_limits<Fee>::max() - add) / 10) refuse("number too large");
            out = out * 10 + add;
        }
        return out;
    }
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
    auto of = [&](std::string_view name) {
        const auto* value = genesis.if_contains(name);
        return value && !value->is_null() ? value : nullptr;
    };
    EthGenesis out{small(config.at("chainId")), {}, {}, {}, {}, {}};
    auto& h = out.header;
    if (of("timestamp")) h.time = small(*of("timestamp"));
    const auto* start = config.if_contains("amsterdamTime");
    if (!start || small(*start) > h.time) {
        bool ended = false; // The network may not have the last ones.
        auto add = [&](auto& to, std::string_view name, evmc_revision revision) {
            const auto* at = config.if_contains(name);
            if (!at) {
                ended = true;
                return;
            }
            if (ended || (!to.empty() && small(*at) < to.back().first)) refuse("each fork is needed, in order");
            to.emplace_back(small(*at), revision);
        };
        auto& numbers = out.history.numbers;
        auto& times_of = out.history.times;
        numbers.emplace_back(0, EVMC_FRONTIER);
        add(numbers, "homesteadBlock", EVMC_HOMESTEAD);
        add(numbers, "eip150Block", EVMC_TANGERINE_WHISTLE);
        add(numbers, "eip158Block", EVMC_SPURIOUS_DRAGON);
        add(numbers, "byzantiumBlock", EVMC_BYZANTIUM);
        // The EVM has no revision for Constantinople itself, whose gas metering of storage (EIP-1283) Petersburg took back.
        // A block that depends on it is refused for its results.
        add(numbers, "constantinopleBlock", EVMC_PETERSBURG);
        add(numbers, "petersburgBlock", EVMC_PETERSBURG);
        add(numbers, "istanbulBlock", EVMC_ISTANBUL);
        add(numbers, "berlinBlock", EVMC_BERLIN);
        add(numbers, "londonBlock", EVMC_LONDON);
        // Without that block, a terminal difficulty of 0 says that the network has had proof of stake from its start.
        const auto* terminal = config.if_contains("terminalTotalDifficulty");
        const bool merged = !config.contains("mergeNetsplitBlock") && terminal && number(*terminal) == 0;
        add(numbers, merged ? "terminalTotalDifficulty" : "mergeNetsplitBlock", EVMC_PARIS);
        add(times_of, "shanghaiTime", EVMC_SHANGHAI);
        add(times_of, "cancunTime", EVMC_CANCUN);
        add(times_of, "pragueTime", EVMC_PRAGUE);
        add(times_of, "osakaTime", EVMC_OSAKA);
        add(times_of, "amsterdamTime", EVMC_AMSTERDAM);
    }

    for (const auto& [name, at] : config) if (name.ends_with("Block") && !at.is_null()) out.history.points.insert(small(at));
    if (const auto* contract = config.if_contains("depositContractAddress")) out.history.deposits = padded<20>(*contract);

    // Each entry of the schedule holds from the time of the fork with its name.
    std::map<std::string, uint64_t> times;
    for (const auto& [key, value] : config)
        if (key.ends_with("Time")) times[boost::to_lower_copy(std::string(key.substr(0, key.size() - 4)))] = small(value);
    std::map<std::string, json::value> schedule;
    if (const auto* named = config.if_contains("blobSchedule"))
        for (const auto& [key, value] : named->as_object()) schedule[boost::to_lower_copy(std::string(key))] = value;
    // In the order of the forks, so that of those at the same time the newest one holds.
    for (const auto* name : {"cancun", "prague", "osaka", "bpo1", "bpo2", "amsterdam", "bpo3", "bpo4", "bpo5"}) {
        const auto time = times.find(name);
        const auto named = schedule.find(name);
        if (time == times.end() || named == schedule.end()) continue;
        const auto& value = named->second;
        const auto& entry = value.as_object();
        const auto target = small(entry.at("target")), max = small(entry.at("max")), fraction = small(entry.at("baseFeeUpdateFraction"));
        if (max > UINT16_MAX || target > max || !fraction || fraction > UINT32_MAX) refuse("blob schedule");
        out.blobs.push_back({uint16_t(target), uint16_t(max), uint32_t(fraction), time->second});
    }
    std::ranges::stable_sort(out.blobs, {}, &EthBlobs::since);
    const auto cancun = times.find("cancun");
    const auto first = out.history.numbers.empty() ? h.time : cancun == times.end() ? UINT64_MAX : cancun->second;
    if (first == UINT64_MAX && out.blobs.empty()) out.blobs = {{0, 0, 1}}; // No blobs.
    else if (first == UINT64_MAX || out.blobs.empty() || out.blobs.front().since > first) refuse("no blob schedule for the first fork with blobs");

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

    auto amount = [&](std::string_view name, uint64_t otherwise = 0) { return of(name) ? small(*of(name)) : otherwise; };
    const auto layout = eth_rules(out.history.at(amount("number"), h.time)).layout;
    Hash no_requests;
    if (!SHA256(nullptr, 0, no_requests.data())) refuse("SHA256 unavailable");
    auto word = [&](std::string_view name, const Hash& otherwise = {}) { return of(name) ? padded<32>(*of(name)) : otherwise; };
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
    field(amount("difficulty"));
    field(amount("number"));
    field(small(genesis.at("gasLimit")));
    field(amount("gasUsed"));
    field(h.time);
    field(of("extraData") && *of("extraData") != "" ? unhex(of("extraData")->as_string()) : Data{});
    field(word("mixHash"));
    field(of("nonce") ? padded<8>(*of("nonce")) : std::array<unsigned char, 8>{});
    if (layout >= EthFork::London) field(amount("baseFeePerGas", 1'000'000'000));
    if (layout >= EthFork::Shanghai) field(empty);
    if (layout >= EthFork::Cancun) {
        field(amount("blobGasUsed"));
        field(amount("excessBlobGas"));
        field(word("parentBeaconBlockRoot"));
    }
    if (layout >= EthFork::Prague) field(no_requests);
    if (layout >= EthFork::Amsterdam) {
        field(word("blockAccessListHash", keccak(list({}))));
        field(amount("slotNumber"));
    }
    out.raw = list(fields);
    const auto header = read_eth_header(out.raw, layout, true);
    if (!header) refuse("genesis header");
    h = *header;
    return out;
} catch (const boost::system::system_error&) {
    refuse("missing or misplaced field");
} catch (const std::out_of_range&) {
    refuse("missing field");
}
}
