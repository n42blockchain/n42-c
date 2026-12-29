#include "parallel.hpp"
#include "trie.hpp"
#include <algorithm>
#include <array>
#include <map>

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
    const auto total = entries.size();
    const bool leaf = total == 1;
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
        std::array<std::span<const Entry>, 16> groups;
        std::array<Data, 16> children;
        for (unsigned digit = 0; digit < 16; ++digit) {
            size_t n = 0;
            while (n < entries.size() && entries[n].path[depth] == digit) ++n;
            groups[digit] = entries.first(n);
            entries = entries.subspan(n);
        }
        // The branches of a large node side by side.
        in_parallel(16, 1, total < 8192 ? 1 : 16, [&](size_t i, size_t) {
            children[i] = groups[i].empty() ? Data{0x80} : child(groups[i], depth + 1);
        });
        for (const auto& one : children) append(payload, one);
        payload.push_back(0x80);
    }
    return list(payload);
}

static Hash join_frames(size_t count, unsigned threads, const auto& digest) {
    if (!count) return transaction_root({});
    Data hashes(count * 32);
    in_parallel(count, 1, threads, [&](size_t i, size_t) {
        std::ranges::copy(digest(i), hashes.begin() + i * 32);
    });
    return keccak(hashes);
}

Hash encoded_frame_root(std::span<const Bytes> parts, unsigned threads) {
    return join_frames(parts.size(), threads, [&](size_t i) { return keccak(parts[i]); });
}

Hash frame_root(std::span<const Data> transactions, unsigned threads) {
    const auto count = (transactions.size() + frame_size - 1) / frame_size;
    return join_frames(count, threads, [&](size_t i) {
        Data encoded;
        auto rest = transactions.subspan(i * frame_size);
        for (const auto& tx : rest.first(std::min(rest.size(), frame_size))) append(encoded, rlp(tx));
        return keccak(encoded);
    });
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

static Data nibbles(const Hash& key) {
    Data out;
    for (auto byte : key) {
        out.push_back(byte >> 4);
        out.push_back(byte & 15);
    }
    return out;
}

static std::vector<Entry> hashed_entries(std::vector<std::pair<Hash, Data>>& values) {
    std::ranges::sort(values);
    std::vector<Entry> entries;
    entries.reserve(values.size());
    for (const auto& [key, value] : values) entries.emplace_back(nibbles(key), value);
    return entries;
}

Hash hashed_root(std::vector<std::pair<Hash, Data>> values) {
    return values.empty() ? keccak(rlp(0)) : keccak(node(hashed_entries(values), 0));
}

std::vector<std::vector<Data>> hashed_proofs(std::vector<std::pair<Hash, Data>> values, std::span<const Hash> keys) {
    const auto entries = hashed_entries(values);
    std::map<std::pair<const Entry*, size_t>, Data> made; // By first entry and depth. The paths share the upper nodes.
    std::vector<std::vector<Data>> out;
    for (const auto& key : keys) {
        auto& proof = out.emplace_back();
        const auto path = nibbles(key);
        std::span<const Entry> group = entries;
        for (size_t depth = 0; !group.empty();) {
            auto& encoded = made[{group.data(), depth}];
            if (encoded.empty()) encoded = node(group, depth);
            if (!depth || encoded.size() >= 32) proof.push_back(encoded); // A smaller one is inside its parent.
            const auto &first = group.front().path, &last = group.back().path;
            auto end = depth;
            while (end < path.size() && first[end] == last[end]) ++end;
            if (group.size() == 1 || !std::equal(first.begin() + depth, first.begin() + end, path.begin() + depth)) break;
            if (end == depth) {
                const auto same = std::ranges::equal_range(group, path[depth], {}, [&](const Entry& e) { return e.path[depth]; });
                group = {same.begin(), same.end()};
                ++end;
            }
            depth = end;
        }
    }
    return out;
}
}
