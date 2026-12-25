#pragma once
#include "transaction.hpp"
#include <map>
#include <set>

namespace n42 {
struct SenderState {
    uint64_t nonce;
    Fee balance;
    bool has_code;

    // Reserve the next nonce and worst-case cost, leaving state unchanged on failure.
    bool reserve(const Transaction& tx);
};

class InclusionState {
    std::map<Address, SenderState> senders;
    std::set<Address> authorities;

public:
    // Only accepted entries consume sender funds or exclude conflicting authorities.
    bool reserve(const Transaction& tx, const Address& sender, SenderState parent);
};

// AM19 pre-vote rule only. Certified imports follow execution rules instead.
bool check_inclusion(std::span<const codec::Data> raw,
                     const std::map<Address, SenderState>& parent, uint64_t chain,
                     Fee base_fee, uint64_t gas_limit);
}
