#pragma once
#include "profile1.hpp"
#include <array>
#include <functional>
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
    std::array<unsigned char, 32> hash, parent, state_root, rewards_root, tx_root, receipts_root, evidence_root, requests_hash, mobile_registry_root;
    std::array<unsigned char, 256> bloom;
    Address maker;
    std::vector<unsigned char> extra;
    uint64_t view;
    std::optional<Certificate> qc;
    uint64_t number, limit, used, time;
    Fee fee;
};

struct CommitteePool {
    std::array<unsigned char, 32> seed;
    uint64_t pool_size, committee_size, ramp_blocks;
};

// B5 is a deterministic commitment from a public seed, not a quorum certificate.
std::optional<std::array<unsigned char, 32>> evidence_root(const Header& parent, const CommitteePool& pool);
bool check_evidence(const Header& child, const Header& parent, const CommitteePool& pool);
constexpr unsigned quorum_size(unsigned n) { return n - (n - 1) / 3; }
std::optional<uint16_t> quorum_members(std::span<const unsigned char> joined);
std::optional<Certificate> decode_qc(std::span<const unsigned char> encoded);
std::optional<Header> decode_header(std::span<const unsigned char> encoded);
// Whether a certificate names an ancestor from before the ones at hand.
using OlderAncestor = std::function<bool(const Certificate&)>;
// Supply already linked ancestors, oldest first. Does not verify signatures.
bool check_committee(const Header& h, std::span<const Address> validators, uint64_t tenure,
                     std::span<const Header> ancestors, const OlderAncestor& older = {});
// AM38 proposal binding only. The verified proposal justify is distinct from h.qc.
bool proposal_header_ok(const Header& h, uint64_t proposal_view, const Certificate& justify,
                        std::span<const Address> validators, uint64_t tenure);
// AM44 item 3: recheck an already verified Round-1 proposal against the current lock.
// Supply verified ancestors oldest first, ending at the parent when known.
bool deferred_lock_ok(const Header& h, const Certificate& justify, const Certificate& lock,
                      std::span<const Header> ancestors);
bool links(const Header& child, const Header& parent, uint64_t genesis_time, uint64_t interval_ms);
// A17: milliseconds of the first genesis boundary that is not past and beyond the parent.
std::optional<uint64_t> next_slot(uint64_t genesis, uint64_t parent, uint64_t interval);
}
