#include "codec.hpp"
#include <algorithm>
#include <boost/algorithm/hex.hpp>
#include <boost/endian/conversion.hpp>
#include <openssl/evp.h>
#include <stdexcept>

namespace n42::codec {
bool read_field(Bytes& input, Bytes& field) {
    if (input.size() < 4) return false;
    auto length = boost::endian::load_little_u32(input.data());
    if (length > input.size() - 4) return false;
    field = input.subspan(4, length);
    input = input.subspan(size_t{4} + length);
    return true;
}

std::optional<Bytes> take(Bytes& in, bool list) {
    if (in.empty()) return {};
    const unsigned tag = in.front();
    if ((tag >= 0xc0) != list) return {};
    size_t offset = 0, size = 1;
    if (tag >= 0x80) {
        offset = 1;
        size = tag - (list ? 0xc0 : 0x80);
        if (size > 55) {
            const size_t width = size - 55;
            if (width > 4 || in.size() <= width || !in[1]) return {};
            size = 0;
            for (size_t i = 1; i <= width; ++i) size = size * 256 + in[i];
            if (size <= 55) return {};
            offset += width;
        }
    }
    if (size > in.size() - offset || (tag == 0x81 && in[1] < 128)) return {};
    auto value = in.subspan(offset, size);
    in = in.subspan(offset + size);
    return value;
}

Hash keccak(Bytes bytes) {
    Hash hash;
    if (!EVP_Q_digest(nullptr, "KECCAK-256", nullptr, bytes.data(), bytes.size(), hash.data(), nullptr))
        throw std::runtime_error("KECCAK-256 unavailable");
    return hash;
}

std::string hex_text(Bytes bytes) {
    std::string out = "0x";
    boost::algorithm::hex_lower(bytes.begin(), bytes.end(), std::back_inserter(out));
    return out;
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
    out.resize(1);
    if (bytes.size() <= 55) out[0] = tag + bytes.size();
    else {
        auto n = bytes.size();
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
