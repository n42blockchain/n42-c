#include "eth_header.hpp"
#include "profile1.hpp"
#include <algorithm>

namespace n42 {
using EthFields = std::array<codec::Bytes, 23>;

static bool parse(codec::Bytes raw, EthFork fork, EthFields* out = nullptr, bool genesis = false) {
    // Positive widths are fixed bytes, negatives are canonical unsigned integers.
    // Zero marks the variable-length extraData field.
    constexpr int widths[] = {32,32,20,32,32,32,256,-32,-8,-8,-8,-8,0,32,8,-32,32,-8,-8,32,32,32,-8};
    const auto count = static_cast<size_t>(fork);
    if (count != 15 && count != 16 && count != 17 && count != 20 && count != 21 && count != 23) return {};
    auto input = raw;
    auto fields = codec::take(input, true);
    if (!fields || !input.empty()) return {};
    for (size_t i = 0; i < count; ++i) {
        auto field = codec::take(*fields);
        if (!field) return {};
        const auto width = widths[i];
        if (width < 0) {
            if (field->size() > size_t(-width) || (!field->empty() && !field->front())) return {};
        } else if (width ? field->size() != size_t(width) : field->size() > (genesis ? SIZE_MAX : 32)) return {};
        // Only Shanghai and later layouts unambiguously imply proof of stake.
        if (fork >= EthFork::Shanghai) {
            static const auto empty_ommers = codec::keccak(codec::list({}));
            if (i == 1 && !std::ranges::equal(*field, empty_ommers)) return {};
            if (i == 7 && !genesis && !field->empty()) return {};
            if (i == 14 && !genesis && std::ranges::any_of(*field, [](auto b) { return b != 0; })) return {};
        }
        if (out) (*out)[i] = *field;
    }
    return fields->empty();
}

std::optional<codec::Hash> eth_header_hash(codec::Bytes raw, EthFork fork) {
    if (!parse(raw, fork)) return {};
    return codec::keccak(raw);
}

codec::Data write_eth_header(const EthHeader& h, EthFork fork) {
    codec::Data out;
    auto field = [&](const auto& value) { codec::append(out, codec::rlp(value)); };
    for (const auto* hash : {&h.parent, &h.ommers}) field(*hash);
    field(h.maker);
    for (const auto* hash : {&h.state_root, &h.tx_root, &h.receipts_root}) field(*hash);
    field(h.bloom);
    for (auto value : {h.difficulty, h.number, h.limit, h.used, h.time}) field(value);
    field(h.extra);
    field(h.prev_randao);
    field(h.nonce);
    if (fork >= EthFork::London) {
        codec::Data fee;
        if (h.fee) export_bits(h.fee, std::back_inserter(fee), 8);
        field(fee);
    }
    if (fork >= EthFork::Shanghai) field(h.withdrawals_root);
    if (fork >= EthFork::Cancun) {
        for (auto value : {h.blobs_used, h.excess_blobs}) field(value);
        field(h.beacon_root);
    }
    if (fork >= EthFork::Prague) field(h.requests_hash);
    if (fork >= EthFork::Amsterdam) {
        field(h.access_hash);
        field(h.slot);
    }
    return codec::list(out);
}

std::optional<EthHeader> read_eth_header(codec::Bytes raw, EthFork fork, bool genesis) {
    EthFields fields{};
    if (!parse(raw, fork, &fields, genesis)) return {};
    EthHeader h;
    h.hash = codec::keccak(raw);
    auto copy = [&](size_t i, auto& out) { std::ranges::copy(fields[i], out.begin()); };
    auto number = [&](size_t i, auto& out) { for (auto byte : fields[i]) out = (out << 8) | byte; };
    copy(0, h.parent);
    copy(1, h.ommers);
    copy(2, h.maker);
    copy(3, h.state_root);
    copy(4, h.tx_root);
    copy(5, h.receipts_root);
    copy(6, h.bloom);
    if (fields[7].size() > sizeof h.difficulty) return {};
    number(7, h.difficulty);
    number(8, h.number);
    number(9, h.limit);
    number(10, h.used);
    number(11, h.time);
    h.extra.assign(fields[12].begin(), fields[12].end());
    copy(13, h.prev_randao);
    copy(14, h.nonce);
    number(15, h.fee);
    copy(16, h.withdrawals_root);
    number(17, h.blobs_used);
    number(18, h.excess_blobs);
    copy(19, h.beacon_root);
    copy(20, h.requests_hash);
    copy(21, h.access_hash);
    number(22, h.slot);
    return h;
}

bool eth_header_follows(const EthHeader& p, const EthHeader& c) {
    const auto delta = c.limit > p.limit ? c.limit - p.limit : p.limit - c.limit;
    return p.number != UINT64_MAX && c.number == p.number + 1 && c.time > p.time &&
           p.limit >= 5000 && p.limit <= INT64_MAX && c.limit >= 5000 && c.limit <= INT64_MAX &&
           delta < p.limit / 1024 && c.used <= c.limit && c.parent == p.hash;
}

bool eth_header_link(codec::Bytes parent, codec::Bytes child, EthFork fork) {
    if (fork < EthFork::Shanghai) return false;
    const auto p = read_eth_header(parent, fork), c = read_eth_header(child, fork);
    return p && c && eth_header_follows(*p, *c) && next_fee(p->fee, p->used, p->limit) == c->fee;
}
}
