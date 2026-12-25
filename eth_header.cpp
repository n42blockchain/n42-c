#include "eth_header.hpp"
#include "profile1.hpp"
#include <algorithm>

namespace n42 {
struct EthFields {
    codec::Bytes parent;
    uint64_t number{}, limit{}, used{}, time{};
    Fee fee{};
};

static bool parse(codec::Bytes raw, EthFork fork, EthFields* out = nullptr) {
    // Positive widths are fixed bytes, negatives are canonical unsigned integers.
    // Zero marks the variable-length extraData field.
    constexpr int widths[] = {32,32,20,32,32,32,256,-32,-8,-8,-8,-8,0,32,8,-32,32,-8,-8,32,32};
    const auto count = static_cast<size_t>(fork);
    if (count != 15 && count != 16 && count != 17 && count != 20 && count != 21) return {};
    auto input = raw;
    auto fields = codec::take(input, true);
    if (!fields || !input.empty()) return {};
    for (size_t i = 0; i < count; ++i) {
        auto field = codec::take(*fields);
        if (!field) return {};
        const auto width = widths[i];
        if (width < 0) {
            if (field->size() > size_t(-width) || (!field->empty() && !field->front())) return {};
        } else if (width ? field->size() != size_t(width) : field->size() > 32) return {};
        // Only Shanghai and later layouts unambiguously imply proof of stake.
        if (fork >= EthFork::Shanghai) {
            static const auto empty_ommers = codec::keccak(codec::list({}));
            if (i == 1 && !std::ranges::equal(*field, empty_ommers)) return {};
            if (i == 7 && !field->empty()) return {};
            if (i == 14 && std::ranges::any_of(*field, [](auto b) { return b != 0; })) return {};
        }
        if (!out) continue;
        if (i == 0) out->parent = *field;
        if (i >= 8 && i <= 11) {
            uint64_t* numbers[] = {&out->number, &out->limit, &out->used, &out->time};
            auto& n = *numbers[i - 8];
            for (auto byte : *field) n = (n << 8) | byte;
        }
        if (i == 15) for (auto byte : *field) out->fee = (out->fee << 8) | byte;
    }
    return fields->empty();
}

std::optional<codec::Hash> eth_header_hash(codec::Bytes raw, EthFork fork) {
    if (!parse(raw, fork)) return {};
    return codec::keccak(raw);
}

bool eth_header_link(codec::Bytes parent, codec::Bytes child, EthFork fork) {
    EthFields p, c;
    if (fork < EthFork::Shanghai || !parse(parent, fork, &p) || !parse(child, fork, &c)) return false;
    const auto delta = c.limit > p.limit ? c.limit - p.limit : p.limit - c.limit;
    return p.number != UINT64_MAX && c.number == p.number + 1 && c.time > p.time &&
           p.limit >= 5000 && p.limit <= INT64_MAX && c.limit >= 5000 && c.limit <= INT64_MAX &&
           delta < p.limit / 1024 && c.used <= c.limit &&
           next_fee(p.fee, p.used, p.limit) == c.fee && std::ranges::equal(c.parent, codec::keccak(parent));
}
}
