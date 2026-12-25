#include "allocation.hpp"
#include "accounts.hpp"
#include <algorithm>

namespace n42 {
using namespace codec;
namespace json = boost::json;

Fee quantity(const json::value& value) {
    if (value.is_uint64() || (value.is_int64() && value.as_int64() >= 0)) {
        auto n = value.to_number<uint64_t>();
        if (n < (1ULL << 53)) return n;
    }
    if (!value.is_string()) throw std::invalid_argument("expected integer");
    std::string_view digits(value.as_string());
    const bool hex = digits.starts_with("0x");
    if (hex) digits.remove_prefix(2);
    if (digits.empty() || (digits.size() > 1 && digits.front() == '0') ||
        digits.size() > (hex ? 64 : 78)) throw std::invalid_argument("invalid quantity");
    boost::multiprecision::uint512_t n = 0;
    for (char c : digits) {
        const int d = c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 :
                      c >= 'A' && c <= 'F' ? c - 'A' + 10 : 16;
        if (d >= (hex ? 16 : 10)) throw std::invalid_argument("invalid digit");
        n = n * (hex ? 16 : 10) + d;
    }
    if (n >> 256) throw std::invalid_argument("quantity overflow");
    return Fee(n);
}

static Hash word(std::string_view s) {
    if (!s.starts_with("0x") || s.size() < 3 || s.size() > 66)
        throw std::invalid_argument("invalid storage word");
    Hash result;
    std::ranges::copy(unhex("0x" + std::string(66 - s.size(), '0') + std::string(s.substr(2))), result.begin());
    return result;
}

std::optional<Accounts> read_accounts(const json::object& alloc) try {
    Accounts accounts;
    for (const auto& [name, item] : alloc) {
        auto bytes = unhex(name.starts_with("0x") ? std::string(name) : "0x" + std::string(name));
        Address address;
        if (bytes.size() != address.size()) return {};
        std::ranges::copy(bytes, address.begin());
        auto [it, inserted] = accounts.try_emplace(address);
        if (!inserted) return {};
        auto& account = it->second;
        const auto& a = item.as_object();
        for (const auto& field : a)
            if (field.key() != "balance" && field.key() != "nonce" &&
                field.key() != "code" && field.key() != "storage") return {};
        auto nonce = a.contains("nonce") ? quantity(a.at("nonce")) : Fee(0);
        if (nonce > UINT64_MAX) return {};
        account.nonce = static_cast<uint64_t>(nonce);
        if (a.contains("balance")) account.balance = quantity(a.at("balance"));
        if (a.contains("code")) account.code = unhex(a.at("code").as_string());
        if (!a.contains("storage")) continue;
        for (const auto& [slot, v] : a.at("storage").as_object()) {
            auto val = word(v.as_string());
            if (account.empty() || val == Hash{} || !account.storage.emplace(word(slot), val).second) return {};
        }
    }
    std::erase_if(accounts, [](const auto& item) { return item.second.empty(); });
    return accounts;
} catch (const boost::system::system_error&) {
    return {};
} catch (const std::invalid_argument&) {
    return {};
}

std::optional<StateTree> allocation_state(const json::object& alloc) {
    auto accounts = read_accounts(alloc);
    if (!accounts) return {};
    StateTree state;
    state.apply(changes({}, *accounts));
    return state;
}

std::optional<Hash> allocation_root(const json::object& alloc) {
    auto state = allocation_state(alloc);
    if (!state) return {};
    return state->root();
}
}
