#pragma once
#include "codec.hpp"
#include "header.hpp"

namespace n42 {
codec::Hash seal_hash(const std::array<std::span<const unsigned char>, 24>& fields);
bool valid_bls_key(std::span<const unsigned char> key);
bool verify_bls_signature(codec::Bytes key, codec::Bytes message, codec::Bytes signature);
bool verify_seal(const Header& h, std::span<const unsigned char> proposer_key);
// Requires a decoded header and trusted committee keys in genesis order.
bool verify_commit_qc(const Header& h, std::span<const codec::Data> keys, uint64_t chain_id,
                      const codec::Hash& genesis_hash);

// B4 only applies this wall clock bound on live paths.
constexpr bool live_time_ok(uint64_t timestamp, uint64_t now_seconds) {
    return timestamp <= now_seconds || timestamp - now_seconds <= 2;
}
}
