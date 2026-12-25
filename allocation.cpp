#include "allocation.hpp"
#include <set>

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

static Data word(std::string_view s) {
    if (!s.starts_with("0x") || s.size() < 3 || s.size() > 66)
        throw std::invalid_argument("invalid storage word");
    return unhex("0x" + std::string(66 - s.size(), '0') + std::string(s.substr(2)));
}

std::optional<StateTree> allocation_state(const json::object& alloc) try {
    StateTree::Batch batch;
    std::set<Data> addresses;
    auto put = [&](const Data& name, const Data& value) {
        return batch.emplace(StateTree::key(name), value).second;
    };
    for (const auto& [name, item] : alloc) {
        auto address = unhex(name.starts_with("0x") ? std::string(name) : "0x" + std::string(name));
        if (address.size() != 20 || !addresses.insert(address).second) return {};
        const auto& a = item.as_object();
        for (const auto& field : a)
            if (field.key() != "balance" && field.key() != "nonce" &&
                field.key() != "code" && field.key() != "storage") return {};
        auto nonce = a.contains("nonce") ? quantity(a.at("nonce")) : Fee(0);
        if (nonce > UINT64_MAX) return {};
        Data account{0};
        if (nonce) account[0] |= 1;
        while (nonce) {
            auto low = static_cast<unsigned char>(nonce & 127);
            nonce >>= 7;
            account.push_back(low | (nonce ? 128 : 0));
        }
        auto balance = a.contains("balance") ? quantity(a.at("balance")) : Fee(0);
        if (balance) {
            account[0] |= 2;
            account.push_back(1 + boost::multiprecision::msb(balance) / 8);
            export_bits(balance, std::back_inserter(account), 8);
        }
        if (a.contains("code")) {
            auto code = unhex(a.at("code").as_string());
            if (!code.empty()) {
                account[0] |= 8;
                append(account, keccak(code));
            }
        }
        if (account[0] && !put(address, account)) return {};
        if (!a.contains("storage")) continue;
        for (const auto& [slot, v] : a.at("storage").as_object()) {
            auto key = address;
            append(key, word(slot));
            auto val = word(v.as_string());
            if (!account[0] || val == Data(32) || !put(key, val)) return {};
        }
    }
    StateTree state;
    state.apply(batch);
    return state;
} catch (const boost::system::system_error&) {
    return {};
} catch (const std::invalid_argument&) {
    return {};
}

std::optional<Hash> allocation_root(const json::object& alloc) {
    auto state = allocation_state(alloc);
    if (!state) return {};
    return state->root();
}
}
