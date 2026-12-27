#pragma once
#include "codec.hpp"
#include "header.hpp"

namespace n42 {
codec::Hash seal_hash(const std::array<std::span<const unsigned char>, 24>& fields);
bool valid_bls_key(std::span<const unsigned char> key);
bool verify_bls_signature(codec::Bytes key, codec::Bytes message, codec::Bytes signature);
bool verify_seal(const Header& h, std::span<const unsigned char> proposer_key);
enum class VotePhase { proposal = 1, prepare = 2, commit = 3, timeout = 4, new_view = 5 };
codec::Data vote_message(VotePhase phase, uint64_t chain_id, const codec::Hash& genesis_hash,
                         uint64_t view, const codec::Hash& block);
// For the log: kind, view and block hash of a message of that function, or the hash of a seal.
std::string describe_signature(codec::Bytes message);
// Supply trusted keys in genesis order.
struct VerifiedTimeout {
    uint64_t view;
    codec::Data high_qc; // Empty for Start.
    std::optional<Certificate> high;
    VotePhase phase; // Only meaningful with a HighQC.
};
std::optional<VerifiedTimeout> verify_timeout(codec::Bytes tc, std::span<const codec::Data> keys,
    uint64_t chain_id, const codec::Hash& genesis_hash);
std::optional<Certificate> verify_qc(codec::Bytes qc, std::span<const codec::Data> keys,
    uint64_t chain_id, const codec::Hash& genesis_hash, VotePhase phase);
// Requires a decoded header and trusted committee keys in genesis order.
bool verify_commit_qc(const Header& h, std::span<const codec::Data> keys, uint64_t chain_id,
                      const codec::Hash& genesis_hash);

// B4 only applies this wall clock bound on live paths.
constexpr bool live_time_ok(uint64_t timestamp, uint64_t now_seconds) {
    return timestamp <= now_seconds || timestamp - now_seconds <= 2;
}
}
