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
    Fee blob_fee;
    std::vector<codec::Hash> blobs; // Versioned hashes.
};

std::optional<Address> recover_authority(const Authorization& a);
std::optional<Address> recover_sender(const Transaction& tx);

// Decode the signed envelope and check C1-C6 shape and limits. Signatures are not verified.
// Blob transactions are refused unless allowed. A refusal gives its name in the Ethereum execution specs, if it has one.
std::optional<Transaction> decode_transaction(codec::Bytes raw, uint64_t chain, uint64_t block_limit, bool blobs = false,
                                              std::string_view* reason = nullptr);
}
