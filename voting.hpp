#pragma once
#include "header.hpp"
#include "codec.hpp"
#include <filesystem>

namespace n42 {
struct RoundOne {
    std::filesystem::path directory;
    uint64_t chain_id;
    codec::Hash genesis;
    codec::Data voter_key;

    // Provision once for a new signer. Never initialize during recovery.
    bool initialize(VoteWatermarks marks) const;

    // Caller supplies a fully checked block, authenticated justify, current lock,
    // verified ancestry and the trusted leader key. Sign only the returned bytes.
    std::optional<codec::Data> reserve(const Header& h, uint64_t current, uint64_t view,
        const Certificate& justify, const Certificate& lock, std::span<const Header> ancestors,
        std::span<const Address> validators, uint64_t tenure, codec::Bytes leader_key,
        codec::Bytes proposal_signature, uint64_t now) const;
};
}
