#include "trie.hpp"
#include <algorithm>

namespace n42 {
using namespace codec;
struct Entry {
    Data path;
    Bytes value;
};

static Data node(std::span<const Entry> entries, size_t depth) {
    auto child = [](auto group, size_t start) {
        auto encoded = node(group, start);
        return encoded.size() < 32 ? encoded : rlp(keccak(encoded));
    };
    const auto& path = entries.front().path;
    const bool leaf = entries.size() == 1;
    size_t end = depth;
    // RLP indices are prefix-free. The first and last bound the common path.
    while (end < path.size() && path[end] == entries.back().path[end]) ++end;
    Data payload;
    if (leaf || end != depth) {
        Data compact{static_cast<unsigned char>(leaf ? 0x20 : 0)};
        if ((end - depth) % 2) compact.front() |= 0x10 | path[depth++];
        for (; depth < end; depth += 2) compact.push_back(path[depth] * 16 + path[depth + 1]);
        append(payload, rlp(compact));
        append(payload, leaf ? rlp(entries.front().value) : child(entries, end));
    } else {
        for (unsigned digit = 0; digit < 16; ++digit) {
            size_t n = 0;
            while (n < entries.size() && entries[n].path[depth] == digit) ++n;
            if (n) append(payload, child(entries.first(n), depth + 1));
            else payload.push_back(0x80);
            entries = entries.subspan(n);
        }
        payload.push_back(0x80);
    }
    return list(payload);
}

Hash transaction_root(std::span<const Data> transactions) {
    if (transactions.empty()) return keccak(rlp(0));
    std::vector<Entry> entries;
    entries.reserve(transactions.size());
    // Lexicographic RLP order is 1..127, 0, 128 and up.
    const auto zero = std::min<size_t>(127, transactions.size() - 1);
    for (size_t i = 0; i < transactions.size(); ++i) {
        const auto index = i < zero ? i + 1 : i == zero ? 0 : i;
        auto& entry = entries.emplace_back(Data{}, transactions[index]);
        for (auto byte : rlp(index)) {
            entry.path.push_back(byte >> 4);
            entry.path.push_back(byte & 15);
        }
    }
    return keccak(node(entries, 0));
}

Hash hashed_root(std::vector<std::pair<Hash, Data>> values) {
    if (values.empty()) return keccak(rlp(0));
    std::ranges::sort(values);
    std::vector<Entry> entries;
    entries.reserve(values.size());
    for (const auto& [key, value] : values) {
        auto& entry = entries.emplace_back(Data{}, value);
        for (auto byte : key) {
            entry.path.push_back(byte >> 4);
            entry.path.push_back(byte & 15);
        }
    }
    return keccak(node(entries, 0));
}
}
