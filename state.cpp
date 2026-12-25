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

static Hash reduce(std::span<Hash> nodes, std::span<const Hash> empty = {}) {
    size_t n = nodes.size();
    for (size_t level = 0; n > 1 || level < empty.size(); ++level) {
        for (size_t i = 0; i + 1 < n; i += 2) nodes[i / 2] = pair_hash(nodes[i], nodes[i + 1]);
        if (n % 2) nodes[n / 2] = pair_hash(nodes[n - 1], empty[level]);
        n = (n + 1) / 2;
    }
    return nodes.front();
}

Hash StateTree::key(std::span<const unsigned char> name) {
    Hash result;
    if (name.size() != result.size()) return digest(name);
    std::ranges::copy(name, result.begin());
    return result;
}

void StateTree::apply(const Batch& batch) {
    version.reset();
    write(batch, nullptr);
}

StateTree::Undo StateTree::apply_reversible(const Batch& batch) {
    Undo undo;
    undo.before = version;
    undo.after = version = std::make_shared<Version>();
    undo.slots = next;
    undo.previous.reserve(batch.size());
    write(batch, &undo);
    return undo;
}

void StateTree::clear_bit(size_t slot) {
    const size_t i = slot % capacity;
    twigs[slot / capacity].bitmap[1 + i / 8] &= ~(1 << (i % 8));
}

void StateTree::write(const Batch& batch, Undo* undo) {
    for (const auto& [key, value] : batch) {
        auto old = active.find(key);
        if (undo) undo->previous.emplace_back(key, old == active.end() ? undo->slots : old->second);
        if (old != active.end()) {
            clear_bit(old->second);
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
            // Reduction overwrites the pre-existing prefix only when its twig fills.
            if (undo && next - capacity < undo->slots)
                undo->tail.assign(pending.begin(), pending.begin() + undo->slots % capacity);
            twigs.back().leaves_root = reduce(pending);
            pending.clear();
        }
    }
}

bool StateTree::rollback(Undo&& undo) {
    if (!version || version != undo.after) return false;
    for (const auto& [key, slot] : undo.previous) {
        if (auto it = active.find(key); it != active.end()) {
            clear_bit(it->second);
            active.erase(it);
        }
        if (slot == undo.slots) continue; // Absent before the batch.
        active.emplace(key, slot);
        const size_t i = slot % capacity;
        twigs[slot / capacity].bitmap[1 + i / 8] |= 1 << (i % 8);
    }
    next = undo.slots;
    twigs.resize((next + capacity - 1) / capacity);
    if (!undo.tail.empty()) pending = std::move(undo.tail);
    else pending.resize(next % capacity);
    version = std::move(undo.before);
    undo = {};
    return true;
}

Hash StateTree::root() const {
    if (twigs.empty()) return {};
    std::vector<Hash> roots(std::bit_ceil(twigs.size()));
    for (size_t i = 0; i < twigs.size(); ++i) {
        auto leaves = twigs[i].leaves_root;
        if (i + 1 == twigs.size() && !pending.empty()) {
            // Only the rightmost unpaired node needs an empty sibling at each height.
            static const auto empty = [] {
                std::array<Hash, std::countr_zero(capacity)> hashes{};
                for (size_t j = 1; j < hashes.size(); ++j)
                    hashes[j] = pair_hash(hashes[j - 1], hashes[j - 1]);
                return hashes;
            }();
            auto partial = pending;
            leaves = reduce(partial, empty);
        }
        roots[i] = pair_hash(leaves, digest(twigs[i].bitmap));
    }
    return reduce(roots);
}
}
