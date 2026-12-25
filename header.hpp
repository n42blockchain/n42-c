#pragma once
#include "profile1.hpp"
#include <array>
#include <span>
#include <vector>

namespace n42 {
using Address = std::array<unsigned char, 20>;
struct Certificate {
    uint64_t view;
    std::array<unsigned char, 32> block;
    uint16_t members;
};

struct Header {
    std::array<unsigned char, 32> seal_hash{};
    std::array<unsigned char, 32> hash, parent, state_root, rewards_root, tx_root, receipts_root, evidence_root, requests_hash;
    std::array<unsigned char, 256> bloom;
    Address maker;
    std::vector<unsigned char> extra;
    uint64_t view;
    std::optional<Certificate> qc;
    uint64_t number, limit, used, time;
    Fee fee;
};

std::optional<Header> decode_header(std::span<const unsigned char> encoded);
// Supply already linked ancestors, oldest first. Does not verify signatures.
bool check_committee(const Header& h, std::span<const Address> validators, uint64_t tenure,
                     std::span<const Header> ancestors);
bool links(const Header& child, const Header& parent, uint64_t genesis_time, uint64_t interval_ms);
}
