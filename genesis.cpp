#include "seal.hpp"
#include "genesis.hpp"
#include <boost/json.hpp>
#include <boost/multiprecision/cpp_int.hpp>
#include <algorithm>
#include <set>

namespace n42 {
using boost::json::object;

static uint64_t number(const object& obj, const char* key) {
    const auto& value = obj.at(key);
    if ((!value.is_int64() && !value.is_uint64()) || value.to_number<uint64_t>() >= (1ULL << 53))
        throw std::invalid_argument(key);
    return value.to_number<uint64_t>();
}

std::optional<codec::Hash> config_digest(const object& c) try {
    codec::Data data{'N','4','2','P','1','C','F','G',1};
    auto integer = [&](uint64_t n, int width = 8) {
        for (int i = width - 1; i >= 0; --i) data.push_back(n >> (8 * i));
    };
    auto bytes = [&](const object& obj, const char* key, size_t size) {
        const auto& text = obj.at(key).as_string();
        if (text.size() != 2 + 2 * size) throw std::invalid_argument(key);
        auto raw = codec::unhex({text.data(), text.size()});
        if (size == 48 && !valid_bls_key(raw)) throw std::invalid_argument(key);
        if (size == 20 && std::ranges::all_of(raw, [](auto b){ return b == 0; }))
            throw std::invalid_argument(key);
        data.insert(data.end(), raw.begin(), raw.end());
        return raw;
    };

    const bool falcon = c.contains("pqTxBlock");
    if (falcon) data.back() = 2;
    if (c.size() != 24u + falcon || !number(c, "chainId") || number(c, "n42Profile") != 1 ||
        !c.at("terminalTotalDifficultyPassed").as_bool() ||
        c.at("consensus") != "hotstuff" || c.at("stateScheme") != "qmdb") return {};
    integer(number(c, "chainId"));
    integer(1, 1);
    for (auto key : {"homesteadBlock", "eip150Block", "eip155Block", "eip158Block",
                     "byzantiumBlock", "constantinopleBlock", "petersburgBlock", "istanbulBlock",
                     "berlinBlock", "londonBlock", "mergeNetsplitBlock", "terminalTotalDifficulty"})
        if (number(c, key)) return {};
    data.insert(data.end(), 11 * 8 + 32, 0);
    integer(1, 1);
    const auto forks = fork_times(c);
    if (forks.osaka > forks.amsterdam) return {};
    for (auto key : {"shanghaiTime", "cancunTime", "pragueTime", "osakaTime"}) {
        if (number(c, key) != forks.osaka) return {};
        integer(forks.osaka);
    }
    integer(forks.amsterdam);

    const auto& schedule = c.at("blobSchedule").as_object();
    if (schedule.size() != 3) return {};
    for (auto fork : {"cancun", "prague", "osaka"}) {
        const auto& blob = schedule.at(fork).as_object();
        if (blob.size() != 3) return {};
        for (auto key : {"target", "max", "baseFeeUpdateFraction"}) integer(number(blob, key));
    }
    for (auto key : {"consensus", "stateScheme"}) {
        const auto& s = c.at(key).as_string();
        integer(s.size(), 1);
        data.insert(data.end(), s.begin(), s.end());
    }

    const auto& h = c.at("hotstuff").as_object();
    const auto& members = h.at("validators").as_array();
    if (h.size() != 12 || members.size() < 4 || members.size() > 4096) return {};
    integer(members.size(), 2);
    std::set<codec::Data> seen;
    for (const auto& item : members) {
        const auto& member = item.as_object();
        if (member.size() != 2 || !seen.insert(bytes(member, "address", 20)).second ||
            !seen.insert(bytes(member, "blsKey", 48)).second) return {};
    }
    for (auto key : {"leaderTenure", "baseTimeoutMs", "maxTimeoutMs", "blockIntervalMs",
                     "epochLength", "deferredExecutionDepth", "gasLimit", "maxBlockBytes"}) {
        auto n = number(h, key);
        if (!n) return {};
        integer(n);
    }
    if (number(h, "maxTimeoutMs") < number(h, "baseTimeoutMs") || number(h, "gasLimit") < 5000 ||
        number(h, "deferredExecutionDepth") != 1 || number(h, "maxBlockBytes") != 64 << 20) return {};
    const auto& pool = h.at("committeePool").as_object();
    const auto size = number(pool, "committeeSize"), total = number(pool, "poolSize");
    if (pool.size() != 4 || !size || size > UINT16_MAX || size > total ||
        number(pool, "rampBlocks") > UINT64_MAX / total) return {};
    bytes(pool, "seedHex", 32);
    for (auto key : {"poolSize", "committeeSize", "rampBlocks"}) integer(number(pool, key));

    const auto& text = h.at("devBlockReward").as_string();
    if (text.empty() || text.size() > 29 || (text.size() > 1 && text.front() == '0')) return {};
    boost::multiprecision::uint128_t reward = 0;
    for (char ch : text) {
        if (ch < '0' || ch > '9') return {};
        reward = reward * 10 + (ch - '0');
    }
    if (reward % 1000000000 || reward / 1000000000 > UINT64_MAX) return {};
    data.insert(data.end(), 16, 0);
    integer(static_cast<uint64_t>(reward >> 64));
    integer(static_cast<uint64_t>(reward));
    bytes(h, "devFaucetAddress", 20);
    if (falcon) integer(number(c, "pqTxBlock"));
    return codec::keccak(data);
} catch (const boost::system::system_error&) {
    return {};
} catch (const std::invalid_argument&) {
    return {};
} catch (const std::out_of_range&) {
    return {};
}

ForkTimes fork_times(const object& c) {
    return {number(c, "osakaTime"), number(c, "amsterdamTime")};
}

uint64_t falcon_from(const object& c) {
    const auto* height = c.if_contains("pqTxBlock");
    return height ? height->to_number<uint64_t>() : UINT64_MAX;
}
}
