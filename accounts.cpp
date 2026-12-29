#include "accounts.hpp"
#include <algorithm>
#include <boost/algorithm/hex.hpp>

namespace n42 {
using namespace codec;

boost::json::object write_accounts(const Accounts& accounts) {
    auto hex = [](Bytes bytes) {
        std::string text = "0x";
        boost::algorithm::hex_lower(bytes.begin(), bytes.end(), std::back_inserter(text));
        return text;
    };
    boost::json::object alloc;
    for (const auto& [address, a] : accounts) {
        if (a.empty()) continue;
        auto& account = alloc[hex(address)].emplace_object();
        if (a.nonce) account["nonce"] = "0x" + Fee(a.nonce).str(0, std::ios_base::hex);
        if (a.balance) account["balance"] = "0x" + a.balance.str(0, std::ios_base::hex);
        if (!a.code.empty()) account["code"] = hex(a.code);
        boost::json::object storage;
        for (const auto& [key, value] : a.storage)
            if (value != Hash{}) storage[hex(key)] = hex(value);
        if (!storage.empty()) account["storage"] = std::move(storage);
    }
    return alloc;
}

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
        append(account, a.code.hash());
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
        // Walk the two ordered slot maps once.
        auto prior = old.storage.begin();
        auto current = now.storage.begin();
        while (prior != old.storage.end() || current != now.storage.end()) {
            const auto& key = current == now.storage.end() ? prior->first :
                prior == old.storage.end() ? current->first : std::min(prior->first, current->first);
            const auto from = prior != old.storage.end() && prior->first == key ? (prior++)->second : Hash{};
            const auto to = current != now.storage.end() && current->first == key ? (current++)->second : Hash{};
            if (from == to) continue;
            if (to == Hash{}) batch.emplace(slot_key(address, key), std::nullopt);
            else batch.emplace(slot_key(address, key), Data(to.begin(), to.end()));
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

StateTree::Total leaves(const Accounts& accounts) {
    StateTree::Total total;
    for (const auto& entry : accounts)
        for (const auto& [key, value] : changes({}, Accounts{entry})) if (value) total.add(StateTree::leaf(key, *value));
    return total;
}

Undo undo(const Accounts& before, const Accounts& after, bool empties) {
    Undo out;
    const Account empty;
    auto diff = [&](const Address& address, const Account& old, const Account& now) {
        std::map<Hash, Hash> slots;
        for (const auto& [slot, value] : old.storage) {
            const auto it = now.storage.find(slot);
            if (it == now.storage.end() || it->second != value) slots.emplace(slot, value);
        }
        for (const auto& [slot, value] : now.storage)
            if (!old.storage.contains(slot)) slots.emplace(slot, Hash{});
        if (!slots.empty() || old.nonce != now.nonce || old.balance != now.balance || old.code != now.code)
            out.emplace(address, AccountUndo{old.nonce, old.balance, old.code, std::move(slots)});
    };
    for (const auto& [address, account] : after) {
        const auto it = before.find(address);
        diff(address, it == before.end() ? empty : it->second, account);
    }
    if (!after.is_fork()) for (const auto& [address, account] : before) {
        if (after.contains(address)) continue;
        diff(address, account, empty);
        if (empties) out.try_emplace(address);
    }
    if (empties) for (const auto& [address, account] : after)
        if (!before.contains(address)) out[address].none = true;
    return out;
}
}
