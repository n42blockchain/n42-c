#include "block_zero.hpp"
#include "allocation.hpp"
#include "genesis.hpp"
#include <algorithm>
#include <openssl/sha.h>

namespace n42 {
std::optional<codec::Data> block_zero(const boost::json::object& g) try {
    using namespace codec;
    const auto& config = g.at("config").as_object();
    auto digest = config_digest(config);
    auto bytes = [&](const char* key) {
        const auto& s = g.at(key).as_string();
        return unhex({s.data(), s.size()});
    };
    if (g.size() != 10 || !digest || !std::ranges::equal(bytes("extraData"), *digest) ||
        quantity(g.at("nonce")) || quantity(g.at("difficulty")) ||
        bytes("mixHash") != Data(32) || bytes("coinbase") != Data(20)) return {};
    const auto time = quantity(g.at("timestamp"));
    const auto limit = quantity(g.at("gasLimit"));
    if (time > UINT64_MAX || limit != quantity(config.at("hotstuff").at("gasLimit"))) return {};
    auto fee = quantity(g.at("baseFeePerGas"));
    Data fee_bytes;
    if (fee) export_bits(fee, std::back_inserter(fee_bytes), 8);
    auto root = allocation_root(g.at("alloc").as_object());
    if (!root) return {};

    const auto empty_trie = keccak(rlp(0));
    Hash no_requests;
    if (!SHA256(nullptr, 0, no_requests.data())) return {};
    const Hash zero{};
    Data fields;
    auto field = [&](const auto& value) { append(fields, rlp(value)); };
    field(zero); field(zero); field(Data(20));
    field(*root); field(empty_trie); field(empty_trie); field(Data(256));
    field(0); field(0); field(static_cast<uint64_t>(limit)); field(0);
    field(static_cast<uint64_t>(time)); field(*digest);
    field(zero); field(Data(8)); field(fee_bytes); field(empty_trie);
    field(0); field(0); field(zero); field(no_requests);
    field(0); field(0); field(zero);
    return list(fields);
} catch (const boost::system::system_error&) {
    return {};
} catch (const std::invalid_argument&) {
    return {};
} catch (const std::out_of_range&) {
    return {};
}
}
