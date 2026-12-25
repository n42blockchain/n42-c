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

using Accounts = std::map<Address, Account>;
std::optional<Accounts> read_accounts(const boost::json::object& alloc);
boost::json::object write_accounts(const Accounts& accounts);
StateTree::Batch changes(const Accounts& before, const Accounts& after);
}
