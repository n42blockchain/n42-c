#include "eth_header.hpp"

namespace n42 {
std::optional<codec::Hash> eth_header_hash(codec::Bytes raw, EthFork fork) {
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
    }
    if (!fields->empty()) return {};
    return codec::keccak(raw);
}
}
