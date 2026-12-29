#pragma once
#include "accounts.hpp"
#include "execution.hpp"
#include "transaction.hpp"

namespace n42 {
bool precompile(const Address& to);
Log transfer_log(const Address& from, const Address& to, const Fee& value);
void credit(Account& account, Fee amount);
struct TransferGas {
    uint64_t paid{}, regular{}, state{}, blob{};
};

// With `osaka` the costs are those before Amsterdam, and there is no transfer log. Unsupported or invalid transactions leave both accounts and gas untouched.
std::optional<Receipt> execute_transfer(Accounts& accounts, TransferGas& gas, const Header& h,
                                        uint64_t chain, codec::Bytes raw, bool osaka = false);
// The same with the sender recovered before.
// The places of the sender and the recipient, from Accounts::load, save the lookups. Null means unknown.
std::optional<Receipt> execute_transfer(Accounts& accounts, TransferGas& gas, const Header& h, const Signed& known,
                                        Account* source = nullptr, Account* target = nullptr, bool osaka = false);
// Try a whole block of independent payments. False leaves the caller ready for serial execution.
bool execute_transfers(Accounts& accounts, TransferGas& gas, const Header& h, std::span<const Signed> txs,
                       std::span<Account* const> places, unsigned threads, std::vector<Receipt>& receipts, bool osaka = false);
}
