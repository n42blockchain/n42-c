#include "falcon_data_test.hpp"
#include "falcon.hpp"
#include "transaction.hpp"
#include <boost/json.hpp>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace n42;
using namespace n42::codec;

// Of a type that is off unless asked for.
static bool falcon(const char* vectors) {
    constexpr uint64_t chain = 7742, limit = 30'000'000;
    const TransactionRules on{.newest = 5};
    const auto key = unhex(falcon_public), signature = unhex(falcon_signed[0]);
    auto signer = [&](Bytes raw) -> std::optional<Address> {
        const auto tx = decode_transaction(raw, chain, limit, false, nullptr, on);
        return tx ? recover_sender(*tx) : std::nullopt;
    };
    for (uint64_t nonce : {0, 1}) {
        const auto raw = falcon_transaction(nonce);
        const auto sender = signer(raw);
        if (!sender || !std::ranges::equal(*sender, unhex(falcon_sender)) || decode_transaction(raw, chain, limit) ||
            decode_transaction(raw, chain + 1, limit, false, nullptr, on)) return false;
        for (size_t n = 0; n < raw.size(); ++n)
            if (decode_transaction(Bytes(raw).first(n), chain, limit, false, nullptr, on)) return false;
    }
    if (signer(falcon_transaction(key, signature, 1)) || signer(falcon_transaction(key, signature, 0, 1))) return false;
    // After a hit, a change to any of the three inputs still needs verification.
    auto checked = decode_transaction(falcon_transaction(0), chain, limit, false, nullptr, on).value();
    if (!recover_sender(checked)) return false;
    for (auto* part : {&checked.signing_hash.back(), &checked.falcon.front(), &checked.falcon.back()}) {
        *part ^= 1;
        if (recover_sender(checked)) return false;
        *part ^= 1;
    }
    // Two digests sharing a slot replace one another. The full digest decides a hit.
    static FalconChecks cache;
    Hash first{}, other{};
    other.back() = 1;
    if (cache.contains(first)) return false;
    cache.remember(first);
    if (!cache.contains(first) || cache.contains(other)) return false;
    cache.remember(other);
    if (cache.contains(first) || !cache.contains(other)) return false;
    // The shared verdicts on what a key and a signature may look like.
    std::ifstream file(vectors);
    size_t good = 0, bad = 0;
    const auto shared = boost::json::parse(file);
    for (const auto& one : shared.at("cases").as_array()) {
        auto field = [&](const char* name) { return unhex("0x" + std::string(one.at(name).as_string())); };
        const bool valid = one.at("valid").as_bool();
        if (verify_falcon(field("publicKey"), field("signature"), field("message")) != valid) return std::cerr << one.at("name") << '\n', false;
        ++(valid ? good : bad);
        const auto k = field("publicKey"), s = field("signature");
        if ((k.size() != falcon_key || s.size() != falcon_signature) && decode_transaction(falcon_transaction(k, s, 0), chain, limit, false, nullptr, on)) return false;
    }
    return good == 5 && bad == 34;
}

int main(int argc, char** argv) {
    if (argc != 4) return 1;
    std::ifstream blocks(argv[1]), validity(argv[2]);
    if (!falcon(argv[3])) return std::cerr << "falcon\n", 1;
    constexpr uint64_t chain = 1144, limit = 480'000'000;
    // Legacy v=27 omits the EIP-155 suffix. v=37 binds the same fields to chain 1.
    for (bool protected_tx : {false, true}) {
        auto tx = decode_transaction(unhex(protected_tx ? "0xcb8001825208808080250101"
                                                       : "0xcb80018252088080801b0101"), 1, limit);
        auto message = unhex(protected_tx ? "0xcb8001825208808080018080" : "0xc88001825208808080");
        if (!tx || tx->chain.has_value() != protected_tx || tx->signing_hash != keccak(message)) return 1;
    }
    size_t transactions = 0, valid = 0, invalid = 0;
    for (std::string line; std::getline(blocks, line);) {
        std::istringstream row(line);
        std::string name, root, hex;
        row >> name >> root;
        while (row >> hex) {
            auto bytes = unhex("0x" + hex);
            auto tx = decode_transaction(bytes, chain, limit);
            if (!tx || tx->type != 2 || tx->nonce != transactions++) return 1;
            if (decode_transaction(bytes, chain + 1, limit)) return 1;
            for (size_t n = 0; n < bytes.size(); ++n)
                if (decode_transaction(Bytes(bytes).first(n), chain, limit)) return 1;
            bytes.push_back(0);
            if (decode_transaction(bytes, chain, limit)) return 1;
        }
    }
    for (std::string name, result, hex; validity >> name >> result >> hex;) {
        auto bytes = unhex("0x" + hex);
        auto tx = decode_transaction(bytes, chain, limit);
        if (tx.has_value() != (result == "valid")) {
            std::cerr << name << '\n';
            return 1;
        }
        if (tx) {
            auto sender = recover_sender(*tx);
            if (!sender || !std::ranges::equal(*sender, unhex("0xbbe8de86315808f7d16c5ae2650a17bbb22355f7"))) return 1;
            auto bad = *tx;
            bad.s = std::numeric_limits<Fee>::max();
            if (recover_sender(bad)) return 1;
            bad.s = 0;
            if (recover_sender(bad)) return 1;
            ++valid;
            if (tx->type == 4 && tx->authorizations.size() != 1) return 1;
            if (decode_transaction(bytes, chain + 1, limit)) return 1;
        } else ++invalid;
    }
    std::cout << transactions << " transactions, " << valid << " accepted, " << invalid << " refused\n";
    return transactions != 6 || valid != 6 || invalid != 11;
}
