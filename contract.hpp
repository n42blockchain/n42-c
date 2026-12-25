#pragma once
#include "transfer.hpp"

namespace n42 {
// Offline single-frame replay only. Reject unsupported operations before committing state.
std::optional<Receipt> execute_contract(Accounts& accounts, TransferGas& gas, const Header& h, uint64_t chain, codec::Bytes raw);
}
