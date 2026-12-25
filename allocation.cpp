#include "allocation.hpp"
#include <bit>
#include <blake3.h>
#include <map>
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

static Hash digest(std::span<const unsigned char> bytes) {
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, bytes.data(), bytes.size());
    Hash result;
    blake3_hasher_finalize(&h, result.data(), result.size());
    return result;
}

static Hash pair_hash(const Hash& left, const Hash& right) {
    std::array<unsigned char, 64> bytes;
    std::ranges::copy(left, bytes.begin());
    std::ranges::copy(right, bytes.begin() + 32);
    return digest(bytes);
}

static Hash reduce(std::span<Hash> nodes) {
    for (size_t n = nodes.size(); n > 1; n /= 2)
        for (size_t i = 0; i < n; i += 2) nodes[i / 2] = pair_hash(nodes[i], nodes[i + 1]);
    return nodes.front();
}

// Genesis inserts each key once, sorted by its BLAKE3 digest.
static Hash state_root(const std::map<Hash, Hash>& leaves) {
    std::vector<Hash> roots;
    auto it = leaves.begin();
    while (it != leaves.end()) {
        std::array<Hash, 2048> twig{};
        std::array<unsigned char, 257> live{3};
        for (size_t i = 0; i < twig.size() && it != leaves.end(); ++i, ++it) {
            twig[i] = it->second;
            live[1 + i / 8] |= 1 << (i % 8);
        }
        roots.push_back(pair_hash(reduce(twig), digest(live)));
    }
    roots.resize(std::bit_ceil(roots.size()));
    return reduce(roots);
}

static Data word(std::string_view s) {
    if (!s.starts_with("0x") || s.size() < 3 || s.size() > 66)
        throw std::invalid_argument("invalid storage word");
    return unhex("0x" + std::string(66 - s.size(), '0') + std::string(s.substr(2)));
}

std::optional<Hash> allocation_root(const json::object& alloc) try {
    std::map<Hash, Hash> leaves;
    std::set<Data> addresses;
    auto put = [&](const Data& name, const Data& value) {
        auto key = digest(name);
        Data bytes{1};
        append(bytes, key);
        append(bytes, value);
        return leaves.emplace(key, digest(bytes)).second;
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
    return state_root(leaves);
} catch (const boost::system::system_error&) {
    return {};
} catch (const std::invalid_argument&) {
    return {};
}
}
