#include "delegation.hpp"
#include "transfer.hpp"
#include <algorithm>
#include <set>

namespace n42 {
static bool delegated(const codec::Data& code) {
    return code.size() == 23 && code[0] == 0xef && code[1] == 1 && code[2] == 0;
}

std::optional<Delegation> prepare_delegation(const Accounts& accounts, const Transaction& tx,
                                              uint64_t chain) {
    if (!tx.to) return {};
    const auto& to = *tx.to;
    Delegation result{};
    result.code_address = to;
    auto& target = result.target;
    if (auto it = accounts.find(to); it != accounts.end()) target = it->second;
    if (tx.authorizations.empty() && !delegated(target.code)) return result;

    auto sender = recover_sender(tx);
    if (!sender || *sender == to) return {};
    std::set<Address> written, paid;
    if (tx.value) written.insert(to);
    for (const auto& auth : tx.authorizations) {
        if ((auth.chain && auth.chain != chain) || auth.nonce == UINT64_MAX) continue;
        auto signer = recover_authority(auth);
        if (!signer) continue;
        if (*signer == *sender) return {};
        // A later authorization sees the nonce and code from earlier entries.
        const auto original = accounts.find(*signer);
        if (*signer != to && !result.others.contains(*signer)) {
            if (original == accounts.end() && auth.nonce != 0) continue;
            if (original != accounts.end()) result.others.emplace(*signer, original->second);
        }
        auto& account = *signer == to ? target : result.others[*signer];
        if (auth.nonce != account.nonce || (!account.code.empty() && !delegated(account.code))) continue;
        if (account.empty()) result.state += 120 * 1530;
        if (written.insert(*signer).second) result.regular += 9'000;
        if (auth.address == Address{}) account.code.clear();
        else {
            if ((original == accounts.end() || original->second.code.empty()) && paid.insert(*signer).second)
                result.state += 23 * 1530;
            account.code = {0xef, 1, 0};
            codec::append(account.code, auth.address);
        }
        ++account.nonce;
    }
    if (delegated(target.code)) {
        auto& delegate = result.code_address;
        std::copy_n(target.code.begin() + 3, delegate.size(), delegate.begin());
        if (delegate == to || result.others.contains(delegate)) return {};
        bool warm = delegate == *sender || precompile(delegate) ||
            std::ranges::any_of(tx.access, [&](const auto& entry) { return entry.first == delegate; });
        result.regular += warm ? 100 : 3'000;
    }
    return result;
}
}
