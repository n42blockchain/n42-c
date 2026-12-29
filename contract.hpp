#pragma once
#include "transfer.hpp"
#include <evmc/evmc.h>

namespace n42 {
struct TransactionRules;
struct Transaction;
struct Signed;
TransactionRules transaction_rules(int revision); // Of an evmc_revision.
// Whether a block of that evmc_revision may have the transaction, whatever the sender's account, the fees and the gas left.
bool fits_fork(const Transaction& tx, const Address& sender, int revision);
// A tracer runs the code in place of a new VM and stays with the caller.
std::optional<Receipt> execute_contract(Accounts& accounts, TransferGas& gas, const Header& h, uint64_t chain, codec::Bytes raw,
                                        std::string* reason = nullptr, evmc_vm* tracer = nullptr, const BlockRules& rules = {});
// The same with the sender recovered before.
std::optional<Receipt> execute_contract(Accounts& accounts, TransferGas& gas, const Header& h, uint64_t chain, const Signed& known,
                                        std::string* reason = nullptr, evmc_vm* tracer = nullptr, const BlockRules& rules = {});
}
