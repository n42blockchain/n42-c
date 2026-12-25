#include "codec.hpp"
#include <algorithm>
#include <boost/algorithm/hex.hpp>
#include <openssl/evp.h>
#include <stdexcept>

namespace n42::codec {
using Bytes = std::span<const unsigned char>;

Hash keccak(Bytes bytes) {
    Hash hash;
    if (!EVP_Q_digest(nullptr, "KECCAK-256", nullptr, bytes.data(), bytes.size(), hash.data(), nullptr))
        throw std::runtime_error("KECCAK-256 unavailable");
    return hash;
}

Data unhex(std::string_view text) {
    if (!text.starts_with("0x") || text.size() % 2)
        throw std::invalid_argument("expected 0x-prefixed bytes");
    Data bytes((text.size() - 2) / 2);
    try {
        boost::algorithm::unhex(text.begin() + 2, text.end(), bytes.begin());
    } catch (const boost::algorithm::hex_decode_error&) {
        throw std::invalid_argument("invalid hex digit");
    }
    return bytes;
}

void append(Data& out, Bytes bytes) {
    out.insert(out.end(), bytes.begin(), bytes.end());
}

static Data encode(Bytes bytes, unsigned tag) {
    Data out;
    out.reserve(bytes.size() + 9);
    if (bytes.size() <= 55) out.push_back(tag + bytes.size());
    else {
        auto n = bytes.size();
        out.push_back(0);
        while (n) {
            out.push_back(n & 255);
            n >>= 8;
        }
        std::reverse(out.begin() + 1, out.end());
        out[0] = tag + 55 + out.size() - 1;
    }
    append(out, bytes);
    return out;
}

Data list(Bytes payload) { return encode(payload, 0xc0); }

Data rlp(Bytes bytes) {
    if (bytes.size() == 1 && bytes.front() < 128) return {bytes.front()};
    return encode(bytes, 0x80);
}

Data rlp(uint64_t value) {
    unsigned char bytes[8];
    size_t start = sizeof bytes;
    while (value) {
        bytes[--start] = value & 255;
        value >>= 8;
    }
    return rlp(Bytes(bytes).subspan(start));
}
}
