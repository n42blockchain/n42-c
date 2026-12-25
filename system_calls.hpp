#pragma once
#include "accounts.hpp"

namespace n42 {
// Offline replay of the standard Profile 1 contracts with empty request queues.
bool run_system_calls(Accounts& accounts, const Header& h, uint64_t chain,
                      const codec::Hash& evidence, bool before_transactions);
}
