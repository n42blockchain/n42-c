#include "accounts.hpp"
#include "parallel.hpp"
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

std::vector<Account*> Accounts::load(const std::vector<Address>& keys, unsigned threads) {
    if (!base || !can_share()) return {};
    struct Place { size_t index; };
    std::array<std::vector<Place>, 256> shards;
    for (size_t i = 0; i < keys.size(); ++i) shards[keys[i].front()].push_back({i});
    // Repeated addresses share the same place in transaction order.
    std::vector<Account*> found(keys.size());
    in_parallel(shards.size(), 1, threads, [&](size_t i, size_t) {
        auto& shard = shards[i];
        std::ranges::sort(shard, {}, [&](const Place& p) -> const Address& { return keys[p.index]; });
        auto& part = entries.part(i);
        auto hint = part.begin();
        const Address* last = nullptr;
        Account* current = nullptr;
        for (const auto& p : shard) {
            const auto& key = keys[p.index];
            if (!last || *last != key) {
                current = nullptr;
                if (const auto* old = peek(key)) {
                    hint = part.emplace_hint(hint, key, *old);
                    current = &hint->second;
                    ++hint;
                }
                last = &key;
            }
            found[p.index] = current;
        }
    });
    return found;
}

void Accounts::commit_to(Accounts& target, unsigned threads) {
    std::vector<const Layer*> line;
    for (auto* layer = below.get(); layer && !layer->committed; layer = layer->below.get()) line.push_back(layer);
    in_parallel(256, 1, threads, [&](size_t i, size_t) {
        auto& to = target.entries.part(i);
        for (const auto* layer : line | std::views::reverse) {
            auto hint = to.begin();
            for (const auto& [key, value] : layer->entries.part(i)) {
                if (hint != to.end() && hint->first == key) (hint++)->second = value;
                else hint = std::next(to.insert_or_assign(hint, key, value));
            }
        }
        for (auto& [key, value] : entries.part(i)) to.insert_or_assign(key, std::move(value));
    });
    if (base != &target.entries || line.empty()) return;
    line.front()->committed = true;
    line.front()->below.reset();
}

StateTree::Leaves ordered_changes(const Accounts& before, const Accounts& after, unsigned threads) {
    using Leaves = StateTree::Leaves;
    const Account empty;
    auto diff = [](Leaves::value_type& batch, const Address& address, const Account& old, const Account& now) {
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
            if (to == Hash{}) batch.emplace_back(slot_key(address, key), std::nullopt);
            else batch.emplace_back(slot_key(address, key), Data(to.begin(), to.end()));
        }
        // V3 rewrites the account leaf even when only a slot changed.
        if (batch.size() == start && old.balance == now.balance &&
            old.nonce == now.nonce && old.code == now.code) return;
        if (now.empty()) batch.emplace_back(StateTree::key(address), std::nullopt);
        else batch.emplace_back(StateTree::key(address), encode(now));
    };
    // Each thread takes whole parts of the addresses, so a lookup that loads an account changes no other's part.
    std::array<Leaves::value_type, 256> found;
    std::vector<std::array<size_t, 256>> counts(256);
    const auto workers = before.can_share() ? threads : 1;
    in_parallel(256, 1, workers, [&](size_t i, size_t) {
        for (const auto& [address, account] : after.touched(before, i)) {
            const auto* old = before.peek(*address);
            diff(found[i], *address, old ? *old : empty, account->empty() ? empty : *account);
        }
        for (const auto& [address, account] : before.part(i))
            if (!after.contains(address)) diff(found[i], address, account, empty);
        for (const auto& leaf : found[i]) ++counts[i][leaf.first.front()];
    });
    Leaves all;
    in_parallel(256, 1, threads, [&](size_t to, size_t) {
        size_t sum = 0;
        for (auto& count : counts) sum += std::exchange(count[to], sum);
        all[to].resize(sum);
    });
    in_parallel(256, 1, threads, [&](size_t i, size_t) {
        for (auto& leaf : found[i]) all[leaf.first.front()][counts[i][leaf.first.front()]++] = std::move(leaf);
        Leaves::value_type().swap(found[i]);
    });
    in_parallel(256, 1, threads, [&](size_t i, size_t) { std::ranges::sort(all[i], {}, &Leaves::value_type::value_type::first); });
    return all;
}

StateTree::Batch changes(const Accounts& before, const Accounts& after, unsigned threads) {
    auto all = ordered_changes(before, after, threads);
    StateTree::Batch batch;
    for (auto& part : all) for (auto& leaf : part) batch.emplace_hint(batch.end(), std::move(leaf));
    return batch;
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
    for (const auto& [address, account] : after.touched(before)) {
        const auto it = before.find(*address);
        diff(*address, it == before.end() ? empty : it->second, *account);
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
