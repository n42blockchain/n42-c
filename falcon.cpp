#include "falcon.hpp"
#include <algorithm>
#include <memory>
#include <openssl/evp.h>
#include <stdexcept>

namespace n42 {
using namespace codec;
namespace {
constexpr size_t n = 512;
constexpr int32_t q = 12289;
constexpr int64_t bound = 34'034'726; // Of the squared norm of both halves.
constexpr size_t nonce = 40;

// Most significant bit first, zeros after the end.
struct Bits {
    Bytes from;
    size_t at{};
    int32_t take(unsigned count) {
        int32_t out = 0;
        for (; count; --count, ++at) out = out << 1 | (at < from.size() * 8 ? from[at / 8] >> (7 - at % 8) & 1 : 0);
        return out;
    }
};

std::array<int32_t, n> hash_to_point(Bytes salt, Bytes message) {
    Data input(salt.begin(), salt.end()), stream;
    append(input, message);
    std::array<int32_t, n> point;
    // About one pair of bytes in sixteen is refused, so the first length does nearly always.
    for (size_t size = 1344;; size *= 2) {
        stream.resize(size);
        const std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> hash(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        if (!hash || !EVP_DigestInit_ex(hash.get(), EVP_shake256(), nullptr) || !EVP_DigestUpdate(hash.get(), input.data(), input.size()) ||
            !EVP_DigestFinalXOF(hash.get(), stream.data(), stream.size())) throw std::runtime_error("SHAKE256 failed");
        size_t found = 0;
        for (size_t i = 0; i < size && found < n; i += 2)
            if (const auto word = stream[i] << 8 | stream[i + 1]; word < 5 * q) point[found++] = word % q;
        if (found == n) return point;
    }
}
}

bool verify_falcon(Bytes key, Bytes signature, Bytes message) {
    if (key.size() != falcon_key || key[0] != 0x09 || signature.size() != falcon_signature || signature[0] != 0x39) return false;
    std::array<int32_t, n> h, s;
    Bits bits{key.subspan(1)};
    for (auto& one : h)
        if ((one = bits.take(14)) >= q) return false;

    // A sign, seven low bits, and the rest as zeros before a one.
    bits = {signature.subspan(1 + nonce)};
    int64_t norm = 0;
    for (auto& one : s) {
        const bool negative = bits.take(1);
        one = bits.take(7);
        while (!bits.take(1))
            if ((one += 128) > 2047) return false;
        if (negative && !one) return false;
        if (negative) one = -one;
        norm += one * one;
    }
    while (bits.at < bits.from.size() * 8)
        if (bits.take(1)) return false;
    if (norm > bound) return false;

    // The product modulo x^512 + 1. Within the bound its coefficients stay below 2^31 (Cauchy-Schwarz).
    std::array<int32_t, 2 * n> product{};
    for (size_t i = 0; i < n; ++i)
        for (size_t j = 0; j < n; ++j) product[i + j] += s[i] * h[j];
    const auto point = hash_to_point(signature.subspan(1, nonce), message);
    for (size_t i = 0; i < n; ++i) {
        int64_t rest = (int64_t(point[i]) - product[i] + product[i + n]) % q;
        if (rest > q / 2) rest -= q;
        if (rest < -q / 2) rest += q;
        norm += rest * rest;
    }
    return norm <= bound;
}
}
