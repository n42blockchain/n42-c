#include "accounts.hpp"
#include <algorithm>

namespace n42 {
using namespace codec;

boost::json::object write_accounts(const Accounts& accounts) {
    boost::json::object alloc;
    for (const auto& [address, a] : accounts) {
        if (a.empty()) continue;
        auto& account = alloc[hex_text(address)].emplace_object();
        if (a.nonce) account["nonce"] = "0x" + Fee(a.nonce).str(0, std::ios_base::hex);
        if (a.balance) account["balance"] = "0x" + a.balance.str(0, std::ios_base::hex);
        if (!a.code.empty()) account["code"] = hex_text(a.code);
        boost::json::object storage;
        a.storage.each([&](const Hash& key, const Hash& value) { storage[hex_text(key)] = hex_text(value); });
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

static const Account none;

// Visits each slot that differs, with its old and its new value.
// Only valid if `now` is a fork of `old` or of what `old` is a fork of. Of another fork it would miss slots in silence.
static void changed_slots(const Slots& old, const Slots& now, const auto& visit) {
    auto one = [&](const Hash& slot, const Hash& to) { if (const auto& from = old.get(slot); from != to) visit(slot, from, to); };
    if (const auto* written = now.written(); written && &old != &none.storage) {
        for (const auto& [slot, to] : *written) one(slot, to);
        return;
    }
    now.each(one);
    old.each([&](const Hash& slot, const Hash& from) { if (!now.contains(slot)) visit(slot, from, Hash{}); });
}

StateTree::Batch changes(const Accounts& before, const Accounts& after) {
    StateTree::Batch batch;
    auto diff = [&](const Address& address, const Account& old, const Account& now) {
        const auto start = batch.size();
        changed_slots(old.storage, now.storage, [&](const Hash& slot, const Hash&, const Hash& to) {
            batch.emplace(slot_key(address, slot), to == Hash{} ? std::nullopt : std::optional(Data(to.begin(), to.end())));
        });
        // V3 rewrites the account leaf even when only a slot changed.
        if (batch.size() == start && old.balance == now.balance &&
            old.nonce == now.nonce && old.code == now.code) return;
        if (now.empty()) batch.emplace(StateTree::key(address), std::nullopt);
        else batch.emplace(StateTree::key(address), encode(now));
    };
    for (const auto& [address, account] : after) {
        auto it = before.find(address);
        diff(address, it == before.end() ? none : it->second, account.empty() ? none : account);
    }
    for (const auto& [address, account] : before)
        if (!after.contains(address)) diff(address, account, none);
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
    auto diff = [&](const Address& address, const Account& old, const Account& now) {
        std::map<Hash, Hash> slots;
        changed_slots(old.storage, now.storage, [&](const Hash& slot, const Hash& from, const Hash&) { slots.emplace(slot, from); });
        if (!slots.empty() || old.nonce != now.nonce || old.balance != now.balance || old.code != now.code)
            out.emplace(address, AccountUndo{old.nonce, old.balance, old.code, std::move(slots)});
    };
    for (const auto& [address, account] : after) {
        const auto it = before.find(address);
        diff(address, it == before.end() ? none : it->second, account);
    }
    if (!after.is_fork()) for (const auto& [address, account] : before) {
        if (after.contains(address)) continue;
        diff(address, account, none);
        if (empties) out.try_emplace(address);
    }
    if (empties) for (const auto& [address, account] : after)
        if (!before.contains(address)) out[address].none = true;
    return out;
}
}
