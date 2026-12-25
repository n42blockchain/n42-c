#pragma once
#include "accounts.hpp"

namespace n42 {
// Post-transaction calls return the EIP-7685 hash of withdrawals and consolidations.
// Omit the output for pre-transaction calls.
bool run_system_calls(Accounts& accounts, const Header& h, uint64_t chain,
                      codec::Hash* requests_hash = nullptr);
}
