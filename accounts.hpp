#pragma once
#include "header.hpp"
#include "state.hpp"
#include <boost/json/object.hpp>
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
            if (saved != base->end()) it = entries.insert(*saved).first;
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
        if (!base) return nullptr;
        const auto saved = base->find(key);
        return saved == base->end() ? nullptr : &saved->second;
    }
    void commit_to(Accounts& target) {
        for (auto& [key, value] : entries) target.entries.insert_or_assign(key, std::move(value));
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
    void drop_empty() { std::erase_if(entries, [](const auto& item) { return item.second.empty(); }); }
    auto size() const { return entries.size(); }
    auto try_emplace(const Address& key) { return entries.try_emplace(key); }
    void emplace(const Address& key, const Account& value) { entries.emplace(key, value); }
    void insert_or_assign(const Address& key, Account&& value) { entries.insert_or_assign(key, std::move(value)); }
};
std::optional<Accounts> read_accounts(const boost::json::object& alloc);
boost::json::object write_accounts(const Accounts& accounts);
StateTree::Batch changes(const Accounts& before, const Accounts& after, unsigned threads = 1);
// When `after` is a fork, only the accounts it has loaded are compared, and `before` may be what it is a fork of.
Undo undo(const Accounts& before, const Accounts& after);
}
