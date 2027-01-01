#pragma once
#include "header.hpp"
#include "state.hpp"
#include <boost/json/object.hpp>
#include <algorithm>
#include <functional>
#include <memory>

namespace n42 {
// Contract code with its hash, taken once. It only changes as a whole, and copies share it.
class Code {
    struct Kept {
        codec::Data bytes;
        codec::Hash hash;
    };
    std::shared_ptr<const Kept> kept; // Null when empty.

public:
    Code() = default;
    Code(codec::Data code) {
        if (code.empty()) return;
        const auto hash = codec::keccak(code);
        kept = std::make_shared<const Kept>(Kept{std::move(code), hash});
    }
    Code(std::initializer_list<unsigned char> code) : Code(codec::Data(code)) {}
    const codec::Hash& hash() const {
        static const auto none = codec::keccak({});
        return kept ? kept->hash : none;
    }
    const codec::Data& bytes() const {
        static const codec::Data none;
        return kept ? kept->bytes : none;
    }
    bool empty() const { return !kept; }
    size_t size() const { return bytes().size(); }
    auto data() const { return bytes().data(); }
    auto begin() const { return bytes().begin(); }
    auto end() const { return bytes().end(); }
    bool operator==(const Code& other) const { return hash() == other.hash(); }
};

// The slots of a contract. Zero means absent. Those of a fork hold only what it wrote, zeros too, and read the others in
// the confirmed account below. So a copy and a commit cost what was written, whatever the contract holds.
class Slots {
    using Map = std::map<codec::Hash, codec::Hash>;
    Map own;
    const Map* below{}; // It must live only while slots are read that this fork didn't write.

public:
    Slots fork() const {
        if (below) return *this;
        Slots result;
        result.below = &own;
        return result;
    }
    const codec::Hash& get(const codec::Hash& slot) const {
        static const codec::Hash none{};
        for (const auto* map : {&own, below})
            if (map) if (const auto it = map->find(slot); it != map->end()) return it->second;
        return none;
    }
    codec::Hash& operator[](const codec::Hash& slot) {
        const auto [it, added] = own.try_emplace(slot);
        if (added && below) if (const auto old = below->find(slot); old != below->end()) it->second = old->second;
        return it->second;
    }
    void erase(const codec::Hash& slot) {
        if (below) own[slot] = {};
        else own.erase(slot);
    }
    void clear() { *this = {}; }
    bool contains(const codec::Hash& slot) const { return get(slot) != codec::Hash{}; }
    // Only what was written in a fork, null when it stands for all slots.
    const Map* written() const { return below ? &own : nullptr; }
    // All slots in order.
    void each(const auto& visit) const {
        static const Map none;
        const auto& rest = below ? *below : none;
        for (auto it = own.begin(), old = rest.begin(); it != own.end() || old != rest.end();) {
            const bool mine = old == rest.end() || (it != own.end() && it->first <= old->first);
            if (mine && old != rest.end() && it->first == old->first) ++old;
            const auto& [slot, value] = *(mine ? it++ : old++);
            if (value != codec::Hash{}) visit(slot, value);
        }
    }
    size_t size() const {
        size_t count = 0;
        each([&](const auto&, const auto&) { ++count; });
        return count;
    }
    bool empty() const {
        auto any = [](const Map& map) { return std::ranges::any_of(map, [](const auto& slot) { return slot.second != codec::Hash{}; }); };
        return !any(own) && (!below || (own.empty() ? !any(*below) : !size()));
    }
    // Reads nothing below, which may be gone or belong to another thread.
    void commit_to(Slots& target) && {
        if (!below) target = std::move(*this);
        else for (const auto& [slot, value] : own) {
            if (value == codec::Hash{}) target.erase(slot);
            else target.own.insert_or_assign(slot, value);
        }
    }
};

struct Account {
    uint64_t nonce{};
    Fee balance{};
    Code code;
    Slots storage;

    bool empty() const { return !nonce && !balance && code.empty(); }
    Account fork() const { return {nonce, balance, code, storage.fork()}; }
};

// What an account was before a block changed it, with the old values of the changed slots. Zero means absent.
struct AccountUndo {
    uint64_t nonce{};
    Fee balance{};
    Code code;
    std::map<codec::Hash, codec::Hash> storage;
    bool none{}; // There was no account at all. Only told on request.
};
using Undo = std::map<Address, AccountUndo>;

// A voter fork borrows the confirmed map. Lookups materialize only the
// accounts used by execution, so copying a fork copies just its working set.
class Accounts {
    using Map = std::map<Address, Account>;
    mutable Map entries;
    const Map* base{};
    std::function<std::optional<Account>(const Address&)> source;
    std::vector<const Undo*> undone;

    auto lookup(const Address& key) const {
        auto it = entries.find(key);
        if (it == entries.end() && base) {
            auto saved = base->find(key);
            if (saved != base->end()) it = entries.emplace(key, saved->second.fork()).first;
            for (const auto* block : undone) {
                const auto old = block->find(key);
                if (old == block->end()) continue;
                it = entries.try_emplace(key).first;
                auto& account = it->second;
                account.nonce = old->second.nonce;
                account.balance = old->second.balance;
                account.code = old->second.code;
                for (const auto& [slot, value] : old->second.storage) {
                    if (value == codec::Hash{}) account.storage.erase(slot);
                    else account.storage[slot] = value;
                }
            }
        } else if (it == entries.end() && source) {
            if (auto account = source(key)) it = entries.emplace(key, std::move(*account)).first;
        }
        return it;
    }

public:
    Accounts() = default;
    Accounts(std::initializer_list<Map::value_type> values) : entries(values) {}
    // A fork of accounts that the function gives when they are first asked for.
    explicit Accounts(std::function<std::optional<Account>(const Address&)> get) : source(std::move(get)) {}
    Accounts fork() const & {
        Accounts result;
        result.base = &entries;
        return result;
    }
    // A fork of the state before the given blocks, newest first, which must outlive it.
    Accounts before(std::vector<const Undo*> blocks) const & {
        auto result = fork();
        result.undone = std::move(blocks);
        return result;
    }
    bool is_fork() const { return base || source; }
    void commit_to(Accounts& target) {
        for (auto& [key, value] : entries) {
            const auto [it, added] = target.entries.try_emplace(key);
            auto& now = it->second;
            if (!added) std::move(value.storage).commit_to(now.storage);
            else now.storage = std::move(value.storage);
            now.nonce = value.nonce;
            now.balance = value.balance;
            now.code = std::move(value.code);
        }
    }
    auto find(const Address& key) { return lookup(key); }
    Map::const_iterator find(const Address& key) const { return lookup(key); }
    bool contains(const Address& key) const { return lookup(key) != entries.end(); }
    Account& operator[](const Address& key) { lookup(key); return entries[key]; }
    Account& at(const Address& key) { lookup(key); return entries.at(key); }
    const Account& at(const Address& key) const { lookup(key); return entries.at(key); }
    auto begin() { return entries.begin(); }
    auto end() { return entries.end(); }
    auto begin() const { return entries.cbegin(); }
    auto end() const { return entries.cend(); }
    void erase(const Address& key) { entries.erase(key); } // Not for a fork.
    void drop_empty() { std::erase_if(entries, [](const auto& item) { return item.second.empty(); }); }
    auto size() const { return entries.size(); }
    auto try_emplace(const Address& key) { return entries.try_emplace(key); }
    void emplace(const Address& key, const Account& value) { entries.emplace(key, value); }
    void insert_or_assign(const Address& key, Account&& value) { entries.insert_or_assign(key, std::move(value)); }
};
std::optional<Accounts> read_accounts(const boost::json::object& alloc);
boost::json::object write_accounts(const Accounts& accounts);
StateTree::Batch changes(const Accounts& before, const Accounts& after);
StateTree::Total leaves(const Accounts& accounts);
// When `after` is a fork, only the accounts it has loaded are compared, and `before` may be what it is a fork of.
// With `empties`, an empty account is something other than none.
Undo undo(const Accounts& before, const Accounts& after, bool empties = false);
}
