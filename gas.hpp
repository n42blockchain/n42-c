#pragma once
#include "transaction.hpp"

namespace n42 {
inline constexpr uint64_t minimum_tx_gas = 12'000;
// A block takes one Falcon transaction for each so much of its gas limit, which bounds the bytes of keys and signatures.
inline constexpr uint64_t falcon_share = 80'000;
struct Gas {
    uint64_t intrinsic, floor;
    Fee price, tip;
};

// For a decoded transaction and its recovered sender, before state-dependent charging. Osaka's rules hold in blocks
// before Amsterdam.
std::optional<Gas> check_gas(const Transaction& tx, const Address& sender, Fee base_fee, bool osaka = false);
}
