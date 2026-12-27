#pragma once
#include "accounts.hpp"
#include "execution.hpp"

namespace n42 {
bool precompile(const Address& to);
Log transfer_log(const Address& from, const Address& to, const Fee& value);
void credit(Account& account, Fee amount);
struct TransferGas {
    uint64_t paid{}, regular{}, state{}, blob{};
};

// Unsupported or invalid transactions leave both accounts and gas untouched.
std::optional<Receipt> execute_transfer(Accounts& accounts, TransferGas& gas, const Header& h,
                                        uint64_t chain, codec::Bytes raw);
}
