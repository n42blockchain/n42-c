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
// Keep decoded transactions in their feed frames. Only the index spans frames.
class SignedView {
    std::span<const Signed> flat;
    std::vector<const Signed*> index;
public:
    SignedView() = default;
    SignedView(std::span<const Signed> txs) : flat(txs) {}
    SignedView(const std::vector<Signed>& txs) : flat(txs) {}
    SignedView(const std::vector<std::vector<Signed>>& frames) {
        if (frames.size() == 1) { flat = frames.front(); return; }
        size_t count = 0;
        for (const auto& frame : frames) count += frame.size();
        index.reserve(count);
        for (const auto& frame : frames) for (const auto& tx : frame) index.push_back(&tx);
    }
    size_t size() const { return flat.size() + index.size(); }
    bool empty() const { return !size(); }
    const Signed& operator[](size_t i) const { return index.empty() ? flat[i] : *index[i]; }
};

// Try a whole block of independent payments. False leaves the caller ready for serial execution.
bool execute_transfers(Accounts& accounts, TransferGas& gas, const Header& h, const SignedView& txs,
                       std::span<Account* const> places, unsigned threads, std::vector<Receipt>& receipts, bool osaka = false);
}
