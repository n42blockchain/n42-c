#pragma once
#include "gas.hpp"
#include "inclusion.hpp"

namespace n42 {
// AM19 pre-vote rule only. Certified imports follow execution rules instead.
inline bool check_inclusion(std::span<const codec::Data> raw,
                            const std::map<Address, SenderState>& parent, uint64_t chain,
                            Fee base_fee, uint64_t gas_limit) {
    InclusionState selected;
    uint64_t remaining = gas_limit;
    for (const auto& bytes : raw) {
        const auto tx = decode_transaction(bytes, chain, gas_limit);
        if (!tx || !tx->chain || tx->gas > remaining) return false;
        remaining -= tx->gas;
        auto sender = recover_sender(*tx);
        if (!sender || !check_gas(*tx, *sender, base_fee)) return false;
        auto it = parent.find(*sender);
        if (!selected.reserve(*tx, *sender, it == parent.end() ? SenderState{} : it->second)) return false;
    }
    return true;
}
}
