#pragma once
#include "transfer.hpp"
#include <evmc/evmc.h>

namespace n42 {
struct TransactionRules;
TransactionRules transaction_rules(int revision); // Of an evmc_revision.
// A tracer runs the code in place of a new VM and stays with the caller.
std::optional<Receipt> execute_contract(Accounts& accounts, TransferGas& gas, const Header& h, uint64_t chain, codec::Bytes raw,
                                        std::string* reason = nullptr, evmc_vm* tracer = nullptr, const BlockRules& rules = {});
}
