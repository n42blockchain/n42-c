#pragma once
#include "header.hpp"
#include "state.hpp"
#include <boost/json/object.hpp>
#include <algorithm>
#include <array>
#include <atomic>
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
// the accounts below, two levels at most. So a copy and a commit cost what was written, whatever the contract holds.
class Slots {
    using Map = std::map<codec::Hash, codec::Hash>;
    Map own;
    const Slots* below{}; // It must live only while slots are read that this fork didn't write.

    // All slots in order, until one is enough. Tells whether it was.
    bool walk(const auto& enough) const {
        std::array<std::pair<Map::const_iterator, Map::const_iterator>, 3> levels; // The newest first.
        size_t count = 0;
        for (const auto* one = this; one; one = one->below) levels.at(count++) = {one->own.begin(), one->own.end()};
        for (;;) {
            const Map::value_type* next = nullptr;
            for (size_t i = 0; i < count; ++i)
                if (const auto& [at, end] = levels[i]; at != end && (!next || at->first < next->first)) next = &*at;
            if (!next) return false;
            for (size_t i = 0; i < count; ++i)
                if (auto& [at, end] = levels[i]; at != end && at->first == next->first) ++at;
            if (next->second != codec::Hash{} && enough(next->first, next->second)) return true;
        }
    }

public:
    Slots fork() const {
        Slots result;
        result.below = this;
        return result;
    }
    const codec::Hash& get(const codec::Hash& slot) const {
        static const codec::Hash none{};
        for (const auto* one = this; one; one = one->below)
            if (const auto it = one->own.find(slot); it != one->own.end()) return it->second;
        return none;
    }
    codec::Hash& operator[](const codec::Hash& slot) {
        const auto [it, added] = own.try_emplace(slot);
        if (added && below) it->second = below->get(slot);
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
    void each(const auto& visit) const { walk([&](const auto& slot, const auto& value) { visit(slot, value); return false; }); }
    size_t size() const {
        size_t count = 0;
        each([&](const auto&, const auto&) { ++count; });
        return count;
    }
    bool empty() const { return !walk([](const auto&, const auto&) { return true; }); }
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
    const Accounts* base{};
    std::function<std::optional<Account>(const Address&)> source;
    std::vector<const Undo*> undone;

    static void commit(Map::value_type& entry, Map& target) {
        auto& [key, value] = entry;
        const auto [it, added] = target.try_emplace(key);
        auto& now = it->second;
        if (!added) std::move(value.storage).commit_to(now.storage);
        else now.storage = std::move(value.storage);
        now.nonce = value.nonce;
        now.balance = value.balance;
        now.code = std::move(value.code);
    }

    auto lookup(const Address& key) const {
        auto it = entries.find(key);
        if (it == entries.end() && base) {
            if (const auto* saved = base->peek(key)) it = entries.emplace(key, saved->fork()).first;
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
    // Loads nothing, and knows nothing of `before` or of a function.
    const Account* peek(const Address& key) const {
        const auto it = entries.find(key);
        return it != entries.end() ? &it->second : base ? base->peek(key) : nullptr;
    }
    Accounts() = default;
    Accounts(std::initializer_list<Map::value_type> values) : entries(values) {}
    // A fork of accounts that the function gives when they are first asked for.
    explicit Accounts(std::function<std::optional<Account>(const Address&)> get) : source(std::move(get)) {}
    Accounts fork() const & {
        Accounts result;
        result.base = this;
        return result;
    }
    // A fork of the state before the given blocks, newest first, which must outlive it.
    Accounts before(std::vector<const Undo*> blocks) const & {
        auto result = fork();
        result.undone = std::move(blocks);
        return result;
    }
    bool is_fork() const { return base || source; }
    // What the block wrote in a fork of other accounts with the same state, as a fork of these.
    Accounts adopt(Accounts&& block) const {
        auto result = fork();
        for (auto& [key, value] : block.entries) {
            auto& now = result[key];
            std::move(value.storage).commit_to(now.storage);
            now.nonce = value.nonce;
            now.balance = value.balance;
            now.code = std::move(value.code);
        }
        return result;
    }
    // Takes over one entry of another fork of the same accounts, if it has one.
    void take(Accounts& other, const Address& key) { if (auto one = other.entries.extract(key)) entries.insert(std::move(one)); }
    void commit_to(Accounts& target) {
        for (auto& entry : entries) commit(entry, target.entries);
    }
    // As many as that leave this fork for the accounts below. What it reads stays the same.
    void move_to(Accounts& target, size_t count) {
        for (; count && !entries.empty(); --count) {
            commit(*entries.begin(), target.entries);
            entries.erase(entries.begin());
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

// The confirmed accounts. While someone else reads the saved ones, such as a save, they stay as they are, and what the
// blocks change gathers in a fork above them. Each commit ends all forks. Only the end of a reader may come from another
// thread, all calls come from one. An index may keep a fork of its own over the saved ones. They then change only while
// it has every change that the newer accounts have, and nobody reads through it.
class ConfirmedAccounts {
    struct Saved : Accounts {
        std::atomic<size_t> readers{};
        explicit Saved(Accounts all) : Accounts(std::move(all)) {}
    };
    std::shared_ptr<Saved> saved;
    Accounts newer;
    std::weak_ptr<const Accounts> index; // Its hold of the saved ones.

    bool alone() const {
        // The count of owners orders nothing between threads. That of the readers does: what they read was before.
        return !saved->readers.load(std::memory_order_acquire) && saved.use_count() == 1 + !index.expired();
    }

public:
    explicit ConfirmedAccounts(Accounts all = {}) : saved(std::make_shared<Saved>(std::move(all))), newer(saved->fork()) {}
    Accounts fork() const { return newer.size() ? newer.fork() : saved->fork(); }
    // A commit also moves some of the newer accounts down, not all at once. Not if an index says no.
    void commit(Accounts& block, size_t some = 4096, bool allowed = true) {
        const bool still = allowed && alone();
        if (still && !newer.size()) return block.commit_to(*saved);
        block.commit_to(newer);
        if (still) newer.move_to(*saved, std::max(some, 2 * block.size()));
    }
    void settle(size_t some = 4096) { if (alone()) newer.move_to(*saved, some); }
    // For an index, which starts with the newer accounts and keeps `below` as long as its fork.
    using Below = std::shared_ptr<const Accounts>;
    Below below() {
        const Below hold(saved.get(), [own = saved](const Accounts*) mutable { own.reset(); }); // `index` would keep it.
        index = hold;
        return hold;
    }
    const Accounts& above() const { return newer; }
    // Nothing waits, and the index is at this state, or one block ahead and that block changed the accounts of `last`. It
    // needs no more than those above the saved ones. Gives back its old fork, which may take long to free.
    Accounts shrink(Below& hold, Accounts& all, const std::vector<Address>* last = nullptr) {
        if (last && hold.get() != saved.get()) return {}; // A fork of other accounts.
        auto old = std::exchange(all, saved->fork());
        if (last) for (const auto& key : *last) all.take(old, key);
        if (hold.get() != saved.get()) hold = below();
        return old;
    }
    size_t waiting() const { return newer.size(); }
    // To read beside the commits. Null while the saved ones aren't the newest.
    std::shared_ptr<const Accounts> lend() const {
        if (newer.size()) return {};
        saved->readers.fetch_add(1, std::memory_order_relaxed);
        return {saved.get(), [own = saved](const Accounts*) { own->readers.fetch_sub(1, std::memory_order_release); }};
    }
    Accounts copy() const {
        Accounts all = *saved;
        Accounts(newer).commit_to(all);
        return all;
    }
};
std::optional<Accounts> read_accounts(const boost::json::object& alloc);
boost::json::object write_accounts(const Accounts& accounts);
StateTree::Batch changes(const Accounts& before, const Accounts& after);
StateTree::Total leaves(const Accounts& accounts);
// When `after` is a fork, only the accounts it has loaded are compared, and `before` may be what it is a fork of.
// With `empties`, an empty account is something other than none.
Undo undo(const Accounts& before, const Accounts& after, bool empties = false);
}
