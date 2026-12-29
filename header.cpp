#include "void_views.hpp"
#include "header.hpp"
#include <algorithm>
#include <bit>
#include <chrono>
#include <blake3.h>
#include <blst.h>
#include <openssl/sha.h>
#include <map>
#include <boost/endian/conversion.hpp>
#include "seal.hpp"

namespace n42 {
using Bytes = std::span<const unsigned char>;

using codec::take;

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

    h.qc = decode_qc(qc);
    return h.qc && h.qc->view < h.view;
}

// Both QC and TC carry a length-prefixed BLS signature and signer bitmap.
std::optional<uint16_t> quorum_members(Bytes joined) {
    using namespace boost::endian;
    if (joined.size() < 107 || load_little_u32(joined.data()) != 96 ||
        load_little_u32(joined.data() + 100) != joined.size() - 104) return {};
    const unsigned n = load_little_u16(joined.data() + 104);
    auto bits = joined.subspan(106);
    if (!n || n > 4096 || bits.size() != (n + 7) / 8 || (n % 8 && bits.back() >> (n % 8)))
        return {};
    unsigned votes = 0;
    for (auto b : bits) votes += std::popcount(b);
    if (votes < quorum_size(n)) return {};
    return n;
}

std::optional<Certificate> decode_qc(Bytes qc) {
    using namespace boost::endian;
    if (qc.size() < 44 || load_little_u32(qc.data() + 8) != 32) return {};
    auto members = quorum_members(qc.subspan(44));
    if (!members) return {};
    Certificate cert;
    cert.members = *members;
    cert.view = load_little_u64(qc.data());
    if (!cert.view || cert.view == UINT64_MAX) return {};
    std::copy_n(qc.begin() + 12, 32, cert.block.begin());
    return cert;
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
    std::ranges::copy(fields[4], h.tx_root.begin());
    std::ranges::copy(fields[5], h.receipts_root.begin());
    std::ranges::copy(fields[6], h.bloom.begin());
    std::ranges::copy(fields[19], h.evidence_root.begin());
    std::ranges::copy(fields[20], h.requests_hash.begin());
    std::ranges::copy(fields[23], h.mobile_registry_root.begin());
    std::ranges::copy(fields[16], h.rewards_root.begin());
    h.number = number(fields[8]);
    h.extra.assign(fields[12].begin(), fields[12].end());
    if (h.number && !parse_extra(h)) return {};
    if (h.number) h.seal_hash = seal_hash(fields);
    h.limit = number(fields[9]);
    h.used = number(fields[10]);
    h.time = number(fields[11]);
    for (auto b : fields[15]) h.fee = (h.fee << 8) | b;
    h.hash = codec::keccak(encoded);
    if (void_views && !void_views->accepts(h)) return {};
    return h;
}

bool check_committee(const Header& h, std::span<const Address> validators, uint64_t tenure,
                     std::span<const Header> ancestors, const OlderAncestor& older) {
    const auto proposer = leader(validators.size(), tenure, h.view);
    if (!tenure || !proposer || h.maker != validators[*proposer]) return false;
    if (!h.qc) return true;
    if (h.qc->members != validators.size() || ancestors.empty() || ancestors.back().hash != h.parent)
        return false;
    return std::ranges::any_of(ancestors.rbegin(), ancestors.rend(),
                               [&](const Header& a) { return a.hash == h.qc->block; }) || (older && older(*h.qc));
}

bool check_evidence(const Header& child, const Header& parent, const CommitteePool& pool) {
    return evidence_root(parent, pool) == child.evidence_root;
}

std::optional<codec::Hash> evidence_root(const Header& parent, const CommitteePool& pool) {
    using namespace boost::endian;
    if (!parent.number) return codec::Hash{};
    const auto size = pool.committee_size;
    if (!size || size > UINT16_MAX || size > pool.pool_size ||
        pool.ramp_blocks > UINT64_MAX / pool.pool_size) return {};
    const auto active = parent.number >= pool.ramp_blocks ? pool.pool_size :
        size + (pool.pool_size - size) * parent.number / pool.ramp_blocks;

    // Partial Fisher-Yates shuffle. Only the selected public simulation keys are needed.
    std::array<unsigned char, 40> message, draw, input;
    store_little_u64(message.data(), parent.number);
    std::ranges::copy(parent.hash, message.begin() + 8);
    if (!SHA256(message.data(), message.size(), draw.data())) return {};
    std::ranges::copy(pool.seed, input.begin());
    std::map<uint64_t, uint64_t> moved;
    auto slot = [&](uint64_t i) { auto it = moved.find(i); return it == moved.end() ? i : it->second; };
    blst_fr sum{};
    for (uint64_t i = 0; i < size; ++i) {
        codec::Hash hash;
        store_little_u64(draw.data() + 32, i);
        if (!SHA256(draw.data(), draw.size(), hash.data())) return {};
        auto j = i + load_little_u64(hash.data()) % (active - i);
        store_big_u64(input.data() + 32, slot(j));
        moved[j] = slot(i);
        if (!SHA256(input.data(), input.size(), hash.data())) return {};
        blst_scalar key;
        blst_keygen(&key, hash.data(), hash.size(), nullptr, 0);
        blst_fr term;
        blst_fr_from_scalar(&term, &key);
        blst_fr_add(&sum, &sum, &term);
    }

    static constexpr unsigned char dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    blst_scalar key;
    blst_scalar_from_fr(&key, &sum);
    if (!blst_sk_check(&key)) return {};
    blst_p2 point, signature;
    blst_hash_to_g2(&point, message.data(), message.size(), dst, sizeof(dst) - 1, nullptr, 0);
    blst_sign_pk_in_g1(&signature, &point, &key);

    // Both attestations use the same aggregate signature, count and all-member bitmap.
    codec::Data signed_by(98 + (size + 7) / 8, 0xff);
    blst_p2_compress(signed_by.data(), &signature);
    store_little_u16(signed_by.data() + 96, size);
    if (size % 8) signed_by.back() = (1u << (size % 8)) - 1;
    codec::Data evidence(message.begin(), message.end());
    codec::append(evidence, signed_by);
    evidence.push_back(1);
    codec::append(evidence, parent.receipts_root);
    codec::append(evidence, signed_by);
    evidence.resize(evidence.size() + 8); // Zero mobile timestamp.
    blake3_hasher hasher;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, evidence.data(), evidence.size());
    codec::Hash root;
    blake3_hasher_finalize(&hasher, root.data(), root.size());
    return root;
}

bool proposal_header_ok(const Header& h, uint64_t proposal_view, const Certificate& justify,
                        std::span<const Address> validators, uint64_t tenure) {
    if (!tenure || proposal_view == UINT64_MAX || h.parent != justify.block ||
        justify.view >= h.view || h.view > proposal_view) return false;
    const auto proposer = leader(validators.size(), tenure, proposal_view);
    return proposer && h.maker == validators[*proposer] &&
           proposer == leader(validators.size(), tenure, h.view);
}

bool deferred_lock_ok(const Header& h, const Certificate& justify, const Certificate& lock,
                      std::span<const Header> ancestors) {
    if (h.parent != justify.block) return false;
    if (justify.view >= lock.view || h.hash == lock.block) return true;
    auto hash = h.parent;
    while (hash != lock.block) {
        if (ancestors.empty() || ancestors.back().hash != hash) return false;
        hash = ancestors.back().parent;
        ancestors = ancestors.first(ancestors.size() - 1);
    }
    return true;
}

bool links(const Header& child, const Header& parent, uint64_t genesis_time, uint64_t interval_ms) {
    if (!interval_ms || child.parent != parent.hash || parent.number == UINT64_MAX ||
        child.view <= parent.view || child.number != parent.number + 1 || child.limit != parent.limit ||
        child.used > parent.limit || child.time < parent.time || child.time < genesis_time)
        return false;
    // A10/AM25: block 1 carries genesis results. B5 has no parent committee evidence yet.
    if (!parent.number && (child.state_root != parent.state_root || child.used != parent.used ||
        child.receipts_root != parent.receipts_root || child.bloom != parent.bloom ||
        child.requests_hash != parent.requests_hash || child.evidence_root != codec::Hash{})) return false;
    if (interval_ms % 1000 == 0) {
        const auto step = interval_ms / 1000;
        if (child.time - parent.time < step || (child.time - genesis_time) % step) return false;
    }
    return next_fee(parent.fee, parent.used, parent.limit) == child.fee;
}

std::optional<uint64_t> next_slot(uint64_t genesis, uint64_t parent, uint64_t interval) {
    using namespace std::chrono;
    const uint64_t limit = floor<milliseconds>(system_clock::time_point::max()).time_since_epoch().count();
    if (!interval || parent < genesis || parent > limit / 1000) return {};
    const auto entry = ceil<milliseconds>(system_clock::now().time_since_epoch()).count();
    if (entry < 0) return {};
    const auto start = genesis * 1000;
    auto slots = [interval](uint64_t ms) { return ms / interval + (ms % interval != 0); };
    const auto elapsed = std::max<uint64_t>(entry, start) - start;
    const auto slot = std::max(slots(parent * 1000 - start) + 1, slots(elapsed));
    if (slot > (limit - start) / interval) return {};
    return start + slot * interval;
}
}
