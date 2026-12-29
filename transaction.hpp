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
    codec::Data falcon; // Public key and signature of type 5.
};

std::optional<Address> recover_authority(const Authorization& a);
// What older Ethereum forks change. The defaults are Amsterdam's.
struct TransactionRules {
    int newest = 4;      // Type. 5 is not Ethereum's but signed with Falcon-512.
    bool chain = true;   // A legacy signature may name its chain (EIP-155).
    bool low_s = true;   // EIP-2.
    bool limits = true;  // Amsterdam's on gas and init code. The EVM checks those of the others.
};
std::optional<Address> recover_sender(const Transaction& tx, const TransactionRules& rules = {});
// The same for many, eight at a time where the processor can. libsecp256k1 does all that this leaves.
std::vector<std::optional<Address>> recover_senders(std::span<const Transaction> all);
struct Signed {
    Transaction tx;
    Address sender;
};
// Decode and recover on up to that many threads, in order. Empty for each invalid one.
std::vector<std::optional<Signed>> recover_all(std::span<const codec::Data> raw, uint64_t chain, uint64_t block_limit,
                                               unsigned threads, const TransactionRules& rules = {});

// Decode the signed envelope and check C1-C6 shape and limits. Signatures are not verified.
// Blob transactions are refused unless allowed. A refusal gives its name in the Ethereum execution specs, if it has one.
std::optional<Transaction> decode_transaction(codec::Bytes raw, uint64_t chain, uint64_t block_limit, bool blobs = false,
                                              std::string_view* reason = nullptr, const TransactionRules& rules = {},
                                              bool without_signature = false);
}
