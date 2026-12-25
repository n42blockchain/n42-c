#include "header.hpp"
#include <algorithm>
#include <openssl/evp.h>

namespace n42 {
using Bytes = std::span<const unsigned char>;

// A Profile 1 header and each of its strings fit in two RLP length bytes.
static std::optional<Bytes> take(Bytes& in, bool list = false) {
    if (in.empty()) return {};
    const unsigned tag = in.front();
    if ((tag >= 0xc0) != list) return {};
    size_t offset = 0, size = 1;
    if (tag >= 0x80) {
        offset = 1;
        size = tag - (list ? 0xc0 : 0x80);
        if (size > 55) {
            const size_t width = size - 55;
            if (width > 2 || in.size() <= width || !in[1]) return {};
            size = in[1];
            if (width == 2) size = size * 256 + in[2];
            if (size <= 55) return {};
            offset += width;
        }
    }
    if (offset + size > in.size() || (tag == 0x81 && in[1] < 128)) return {};
    auto value = in.subspan(offset, size);
    in = in.subspan(offset + size);
    return value;
}

static uint64_t number(Bytes value) {
    uint64_t n = 0;
    for (auto b : value) n = (n << 8) | b;
    return n;
}

std::optional<Header> decode_header(Bytes encoded) {
    auto input = encoded;
    auto payload = take(input, true);
    if (!payload || !input.empty()) return {};
    // Negative widths mark unsigned integers. Field 12 is variable-length extra data.
    constexpr int widths[] = {32,32,20,32,32,32,256,0,-8,-8,-8,-8,
                              4096,32,8,-32,32,0,0,32,32,0,-8,32};
    std::array<Bytes, 24> fields;
    for (size_t i = 0; i < fields.size(); ++i) {
        auto field = take(*payload);
        if (!field) return {};
        const int width = widths[i];
        if (width < 0) {
            if (field->size() > size_t(-width) || (!field->empty() && !field->front())) return {};
        } else if (i == 12 ? field->size() > 4096 : field->size() != size_t(width)) return {};
        if ((i == 1 || i == 13 || i == 14) && std::ranges::any_of(*field, [](auto b){ return b != 0; }))
            return {};
        fields[i] = *field;
    }
    if (!payload->empty() || number(fields[8]) != number(fields[22])) return {};
    Header h{};
    std::ranges::copy(fields[0], h.parent.begin());
    h.number = number(fields[8]);
    h.limit = number(fields[9]);
    h.used = number(fields[10]);
    h.time = number(fields[11]);
    for (auto b : fields[15]) h.fee = (h.fee << 8) | b;
    if (!EVP_Q_digest(nullptr, "KECCAK-256", nullptr, encoded.data(), encoded.size(),
                      h.hash.data(), nullptr)) return {};
    return h;
}

bool links(const Header& child, const Header& parent, uint64_t genesis_time, uint64_t interval_ms) {
    if (!interval_ms || child.parent != parent.hash || parent.number == UINT64_MAX ||
        child.number != parent.number + 1 || child.limit != parent.limit ||
        child.used > parent.limit || child.time < parent.time || child.time < genesis_time)
        return false;
    if (interval_ms % 1000 == 0) {
        const auto step = interval_ms / 1000;
        if (child.time - parent.time < step || (child.time - genesis_time) % step) return false;
    }
    return next_fee(parent.fee, parent.used, parent.limit) == child.fee;
}
}
