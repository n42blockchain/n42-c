#pragma once
#include "transfer.hpp"

namespace n42 {
// Called only for precompile addresses. Both supported calls return no bytes.
inline int64_t precompile_cost(const Address& to, size_t input_size) {
    if (input_size) return 0;
    if (to.back() == 1) return 3000; // ECRECOVER
    if (to.back() == 5) return 500;  // MODEXP
    return 0;
}

// Offline bounded replay only. Reject unsupported operations before committing state.
std::optional<Receipt> execute_contract(Accounts& accounts, TransferGas& gas, const Header& h, uint64_t chain, codec::Bytes raw);
}
