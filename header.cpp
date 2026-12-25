#include "header.hpp"
#include <algorithm>
#include <bit>
#include <boost/endian/conversion.hpp>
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

static bool parse_extra(Header& h) {
    using namespace boost::endian;
    // N42H | view | optional commit QC | 96-byte seal
    Bytes extra = h.extra;
    if (extra.size() < 108 || !std::equal(extra.begin(), extra.begin() + 4, "N42H")) return false;
    h.view = load_little_u64(extra.data() + 4);
    if (!h.view || h.view == UINT64_MAX) return false;
    const auto qc = extra.subspan(12, extra.size() - 108);
    if (qc.empty()) return true;

    // QC fields after the view are length-prefixed: block, signature, signer bitmap.
    if (qc.size() < 151 || load_little_u32(qc.data() + 8) != 32 ||
        load_little_u32(qc.data() + 44) != 96 || load_little_u32(qc.data() + 144) != qc.size() - 148)
        return false;
    auto& cert = h.qc.emplace();
    cert.view = load_little_u64(qc.data());
    if (!cert.view || cert.view >= h.view) return false;
    std::copy_n(qc.begin() + 12, 32, cert.block.begin());
    const unsigned n = cert.members = load_little_u16(qc.data() + 148);
    auto bits = qc.subspan(150);
    if (!n || n > 4096 || bits.size() != (n + 7) / 8 || (n % 8 && bits.back() >> (n % 8)))
        return false;
    unsigned votes = 0;
    for (auto b : bits) votes += std::popcount(b);
    return votes >= n - (n - 1) / 3;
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
    std::ranges::copy(fields[2], h.maker.begin());
    std::ranges::copy(fields[3], h.state_root.begin());
    std::ranges::copy(fields[16], h.rewards_root.begin());
    h.number = number(fields[8]);
    h.extra.assign(fields[12].begin(), fields[12].end());
    if (h.number && !parse_extra(h)) return {};
    h.limit = number(fields[9]);
    h.used = number(fields[10]);
    h.time = number(fields[11]);
    for (auto b : fields[15]) h.fee = (h.fee << 8) | b;
    if (!EVP_Q_digest(nullptr, "KECCAK-256", nullptr, encoded.data(), encoded.size(),
                      h.hash.data(), nullptr)) return {};
    return h;
}

bool check_committee(const Header& h, std::span<const Address> validators, uint64_t tenure,
                     std::span<const Header> ancestors) {
    const auto proposer = leader(validators.size(), tenure, h.view);
    if (!tenure || !proposer || h.maker != validators[*proposer]) return false;
    if (!h.qc) return true;
    if (h.qc->members != validators.size() || ancestors.empty() || ancestors.back().hash != h.parent)
        return false;
    return std::ranges::any_of(ancestors.rbegin(), ancestors.rend(),
                               [&](const Header& a) { return a.hash == h.qc->block; });
}

bool links(const Header& child, const Header& parent, uint64_t genesis_time, uint64_t interval_ms) {
    if (!interval_ms || child.parent != parent.hash || parent.number == UINT64_MAX ||
        child.view <= parent.view || child.number != parent.number + 1 || child.limit != parent.limit ||
        child.used > parent.limit || child.time < parent.time || child.time < genesis_time)
        return false;
    if (interval_ms % 1000 == 0) {
        const auto step = interval_ms / 1000;
        if (child.time - parent.time < step || (child.time - genesis_time) % step) return false;
    }
    return next_fee(parent.fee, parent.used, parent.limit) == child.fee;
}
}
