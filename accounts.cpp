#include "accounts.hpp"
#include <algorithm>

namespace n42 {
using namespace codec;

static Data encode(const Account& a) {
    Data account{0};
    if (a.nonce) account[0] |= 1;
    for (auto nonce = a.nonce; nonce; nonce >>= 7)
        account.push_back((nonce & 127) | (nonce > 127 ? 128 : 0));
    if (a.balance) {
        account[0] |= 2;
        account.push_back(1 + boost::multiprecision::msb(a.balance) / 8);
        export_bits(a.balance, std::back_inserter(account), 8);
    }
    if (!a.code.empty()) {
        account[0] |= 8;
        append(account, keccak(a.code));
    }
    return account;
}

static Hash slot_key(const Address& address, const Hash& slot) {
    std::array<unsigned char, 52> key;
    std::ranges::copy(address, key.begin());
    std::ranges::copy(slot, key.begin() + address.size());
    return StateTree::key(key);
}

StateTree::Batch changes(const Accounts& before, const Accounts& after) {
    StateTree::Batch batch;
    const Account empty;
    auto diff = [&](const Address& address, const Account& old, const Account& now) {
        const auto start = batch.size();
        for (const auto& [key, value] : old.storage) {
            auto it = now.storage.find(key);
            if (value != Hash{} && (it == now.storage.end() || it->second == Hash{}))
                batch.emplace(slot_key(address, key), std::nullopt);
        }
        for (const auto& [key, value] : now.storage) {
            auto it = old.storage.find(key);
            if (value != Hash{} && (it == old.storage.end() || it->second != value))
                batch.emplace(slot_key(address, key), Data(value.begin(), value.end()));
        }
        // V3 rewrites the account leaf even when only a slot changed.
        if (batch.size() == start && old.balance == now.balance &&
            old.nonce == now.nonce && old.code == now.code) return;
        if (now.empty()) batch.emplace(StateTree::key(address), std::nullopt);
        else batch.emplace(StateTree::key(address), encode(now));
    };
    for (const auto& [address, account] : after) {
        auto it = before.find(address);
        diff(address, it == before.end() ? empty : it->second, account.empty() ? empty : account);
    }
    for (const auto& [address, account] : before)
        if (!after.contains(address)) diff(address, account, empty);
    return batch;
}
}
