#pragma once
#include "codec.hpp"
#include "header.hpp"

namespace n42 {
struct Authorization {
    Fee chain;
    Address address;
    uint64_t nonce;
    uint8_t parity;
    Fee r, s;
};

struct Transaction {
    codec::Hash signing_hash;
    uint8_t type, parity;
    std::optional<uint64_t> chain;
    uint64_t nonce, gas;
    Fee tip, fee, value, r, s;
    std::optional<Address> to;
    codec::Data data;
    std::vector<std::pair<Address, std::vector<codec::Hash>>> access;
    std::vector<Authorization> authorizations;
};

std::optional<Address> recover_authority(const Authorization& a);
std::optional<Address> recover_sender(const Transaction& tx);
struct Signed {
    Transaction tx;
    Address sender;
};
// Decode and recover on up to that many threads, in order. Empty for each invalid one.
std::vector<std::optional<Signed>> recover_all(std::span<const codec::Data> raw, uint64_t chain,
                                               uint64_t block_limit, unsigned threads);

// Decode the signed envelope and check C1-C6 shape and limits. Signatures are not verified.
std::optional<Transaction> decode_transaction(codec::Bytes raw, uint64_t chain, uint64_t block_limit);
}
