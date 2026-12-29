#pragma once
#include "header.hpp"
#include "state.hpp"
#include <boost/json/object.hpp>
#include <algorithm>
#include <functional>
#include <iterator>
#include <memory>
#include <ranges>
#include <utility>
#include <vector>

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

struct Account {
    uint64_t nonce{};
    Fee balance{};
    Code code;
    std::map<codec::Hash, codec::Hash> storage;

    bool empty() const { return !nonce && !balance && code.empty(); }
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
public:
    using Map = SplitMap<Address, Account>;
private:
    using Layer = n42::Layer<Map>; // Also what the block only loaded.
    mutable Map entries;
    std::shared_ptr<const Layer> below;
    std::shared_ptr<const Layer> taken; // Of a base: the last layer that it took over, until cut().
    const Map* base{};
    std::function<std::optional<Account>(const Address&)> source;
    std::vector<const Undo*> undone;

    const Account* saved(const Address& key) const {
        if (const auto* found = Layer::find(below.get(), key)) return &found->second;
        // The place outlasts the lock: a merge changes only what the layers above have, and it erases nothing.
        std::shared_lock guard(base->gate(key.front()));
        const auto it = base->find(key);
        return it == base->end() ? nullptr : &it->second;
    }

    auto lookup(const Address& key) const {
        auto it = entries.find(key);
        if (it == entries.end() && base) {
            if (const auto* old = saved(key)) it = entries.emplace(key, *old).first;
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
    // Without history or a source, peek() changes nothing, and several threads may call it.
    bool can_share() const { return !source && undone.empty(); }
    // Like find(), but it does not copy a confirmed account into the fork. Null when absent.
    const Account* peek(const Address& key) const {
        if (!can_share()) {
            const auto it = lookup(key);
            return it == entries.end() ? nullptr : &it->second;
        }
        if (const auto it = entries.find(key); it != entries.end()) return &it->second;
        return base ? saved(key) : nullptr;
    }
    // Ends the block of a fork. Copies then share its accounts and hold only what they load themselves.
    void freeze() {
        if (base && undone.empty() && !entries.empty())
            below = std::make_shared<const Layer>(Layer{std::exchange(entries, {}), std::move(below)});
    }
    // Load a shareable fork and return places in input order, null for missing accounts.
    // Empty for other views. A place lasts until its entry is erased.
    std::vector<Account*> load(const std::vector<Address>& keys, unsigned threads);
    // What this fork loaded in one part of the addresses, in their order, without what `before` shares with it or the base has.
    std::vector<std::pair<const Address*, const Account*>> touched(const Accounts& before, size_t part) const {
        std::vector<std::pair<const Address*, const Account*>> all, older, both;
        auto less = [](const auto& a, const auto& b) { return *a.first < *b.first; };
        all.reserve(entries.part(part).size());
        for (const auto& [key, value] : entries.part(part)) all.emplace_back(&key, &value);
        for (auto* layer = below.get(); layer && layer != before.below.get() && !layer->committed; layer = layer->below.get()) {
            older.clear();
            for (const auto& [key, value] : layer->entries.part(part)) older.emplace_back(&key, &value);
            both.clear();
            std::ranges::set_union(all, older, std::back_inserter(both), less); // Of two it takes the newer one.
            all.swap(both);
        }
        return all;
    }
    std::vector<std::pair<const Address*, const Account*>> touched(const Accounts& before) const {
        std::vector<std::pair<const Address*, const Account*>> all;
        for (size_t i = 0; i < 256; ++i) std::ranges::copy(touched(before, i), std::back_inserter(all));
        return all;
    }
    // Keep only the immutable entries, never the borrowed base or mutable links between layers.
    std::shared_ptr<const Map> history_changes(const Accounts& before) const {
        if (entries.empty() && below && !below->committed && below != before.below &&
            (!below->below || below->below->committed || below->below == before.below))
            return {below, &below->entries};
        auto copy = std::make_shared<Map>();
        for (const auto& [address, account] : touched(before)) copy->emplace(*address, *account);
        return copy;
    }
    // Nothing may read the target or a fork of it meanwhile. With `beside`, forks that cover this one may, and until
    // they end the target must not be cut().
    void commit_to(Accounts& target, unsigned threads = 1, bool beside = false);
    bool covers(const Accounts& older) const { return older.entries.empty() && Layer::covers(below.get(), older.below.get()); }
    // Gives up the layers that the base has too. Nothing may read a fork meanwhile.
    std::shared_ptr<const void> cut() {
        auto last = std::exchange(taken, {});
        return last ? last->commit() : nullptr;
    }
    auto find(const Address& key) { return lookup(key); }
    Map::const_iterator find(const Address& key) const { return lookup(key); }
    bool contains(const Address& key) const { return lookup(key) != entries.end(); }
    Account& operator[](const Address& key) {
        const auto it = lookup(key);
        return it == entries.end() ? entries[key] : it->second;
    }
    Account& at(const Address& key) { lookup(key); return entries.at(key); }
    const Account& at(const Address& key) const { lookup(key); return entries.at(key); }
    auto begin() { return entries.begin(); }
    auto end() { return entries.end(); }
    auto begin() const { return entries.cbegin(); }
    auto end() const { return entries.cend(); }
    void erase(const Address& key) { entries.erase(key); } // Not for a fork.
    void drop_empty() { entries.erase_if([](const auto& item) { return item.second.empty(); }); }
    const Map::Part& part(size_t index) const { return entries.part(index); }
    auto size() const { return entries.size(); }
    auto try_emplace(const Address& key) { return entries.try_emplace(key); }
    void emplace(const Address& key, const Account& value) { entries.emplace(key, value); }
    void insert_or_assign(const Address& key, Account&& value) { entries.insert_or_assign(key, std::move(value)); }
};
std::optional<Accounts> read_accounts(const boost::json::object& alloc);
boost::json::object write_accounts(const Accounts& accounts);
StateTree::Leaves ordered_changes(const Accounts& before, const Accounts& after, unsigned threads);
StateTree::Batch changes(const Accounts& before, const Accounts& after, unsigned threads = 1);
// When `after` is a fork, only the accounts it has loaded are compared, and `before` may be what it is a fork of.
// With `empties`, an empty account is something other than none.
Undo undo(const Accounts& before, const Accounts& after, bool empties = false);
}
