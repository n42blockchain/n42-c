#include "state.hpp"
#include <algorithm>
#include <bit>
#include <blake3.h>

namespace n42 {
using namespace codec;

static Hash digest(std::span<const unsigned char> bytes) {
    blake3_hasher h;
    blake3_hasher_init(&h);
    blake3_hasher_update(&h, bytes.data(), bytes.size());
    Hash result;
    blake3_hasher_finalize(&h, result.data(), result.size());
    return result;
}

static Hash pair_hash(const Hash& left, const Hash& right) {
    std::array<unsigned char, 64> bytes;
    std::ranges::copy(left, bytes.begin());
    std::ranges::copy(right, bytes.begin() + 32);
    return digest(bytes);
}

static Hash reduce(std::span<Hash> nodes) {
    for (size_t n = nodes.size(); n > 1; n /= 2)
        for (size_t i = 0; i < n; i += 2) nodes[i / 2] = pair_hash(nodes[i], nodes[i + 1]);
    return nodes.front();
}

Hash StateTree::key(std::span<const unsigned char> name) {
    Hash result;
    if (name.size() != result.size()) return digest(name);
    std::ranges::copy(name, result.begin());
    return result;
}

void StateTree::apply(const Batch& batch) {
    for (const auto& [key, value] : batch) {
        if (auto old = active.find(key); old != active.end()) {
            const size_t i = old->second % capacity;
            twigs[old->second / capacity].bitmap[1 + i / 8] &= ~(1 << (i % 8));
            active.erase(old);
        }
        if (!value) continue;
        if (pending.empty()) twigs.emplace_back();
        const size_t i = pending.size();
        twigs.back().bitmap[1 + i / 8] |= 1 << (i % 8);
        active.emplace(key, next++);
        Data leaf{1};
        append(leaf, key);
        append(leaf, *value);
        pending.push_back(digest(leaf));
        // Filled twigs never change their leaves, only their live bits.
        if (pending.size() == capacity) {
            twigs.back().leaves_root = reduce(pending);
            pending.clear();
        }
    }
}

Hash StateTree::root() const {
    if (twigs.empty()) return {};
    std::vector<Hash> roots(std::bit_ceil(twigs.size()));
    for (size_t i = 0; i < twigs.size(); ++i) {
        auto leaves = twigs[i].leaves_root;
        if (i + 1 == twigs.size() && !pending.empty()) {
            auto partial = pending;
            partial.resize(capacity);
            leaves = reduce(partial);
        }
        roots[i] = pair_hash(leaves, digest(twigs[i].bitmap));
    }
    return reduce(roots);
}
}
