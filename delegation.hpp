#pragma once
#include "accounts.hpp"
#include "transaction.hpp"

namespace n42 {
struct Delegation {
    Address code_address;
    Account target;
    uint64_t regular{}, state{};
    Accounts others;
};

// Recorded calls only: delegate must differ from the block maker.
std::optional<Delegation> prepare_delegation(const Accounts& accounts, const Transaction& tx,
                                              uint64_t chain, const Address& sender);
}
