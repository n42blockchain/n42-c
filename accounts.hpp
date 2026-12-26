#pragma once
#include "header.hpp"
#include "state.hpp"
#include <boost/json/object.hpp>

namespace n42 {
struct Account {
    uint64_t nonce{};
    Fee balance{};
    codec::Data code;
    std::map<codec::Hash, codec::Hash> storage;

    bool empty() const { return !nonce && !balance && code.empty(); }
};

// A voter fork borrows the confirmed map. Lookups materialize only the
// accounts used by execution, so copying a fork copies just its working set.
class Accounts {
    using Map = std::map<Address, Account>;
    mutable Map entries;
    const Map* base{};

    auto lookup(const Address& key) const {
        auto it = entries.find(key);
        if (it == entries.end() && base) {
            auto saved = base->find(key);
            if (saved != base->end()) it = entries.insert(*saved).first;
        }
        return it;
    }

public:
    Accounts() = default;
    Accounts(std::initializer_list<Map::value_type> values) : entries(values) {}
    Accounts fork() const & {
        Accounts result;
        result.base = &entries;
        return result;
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
StateTree::Batch changes(const Accounts& before, const Accounts& after);
}
