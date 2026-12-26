#pragma once
#include "transaction.hpp"

namespace n42 {
inline constexpr uint64_t minimum_tx_gas = 12'000;
struct Gas {
    uint64_t intrinsic, floor;
    Fee price, tip;
};

// For a decoded transaction and its recovered sender, before state-dependent charging.
std::optional<Gas> check_gas(const Transaction& tx, const Address& sender, Fee base_fee);
}
