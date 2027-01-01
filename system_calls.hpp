#pragma once
#include "accounts.hpp"
#include "execution.hpp"

namespace n42 {
// Post-transaction calls return the EIP-7685 hash of the deposits in the block's receipts, withdrawals and
// consolidations. They fail where a contract has no code, which `missing` tells, and at a deposit event with a wrong layout. Omit the output for pre-transaction calls.
bool run_system_calls(Accounts& accounts, const Header& h, uint64_t chain,
                      codec::Hash* requests_hash = nullptr, std::span<const Receipt> receipts = {},
                      const BlockRules& rules = {}, bool* missing = nullptr);
}
