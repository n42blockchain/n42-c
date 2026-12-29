#include "state.hpp"
#include "parallel.hpp"
#include <algorithm>
#include <atomic>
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

Hash StateTree::key(std::span<const unsigned char> name) {
    Hash result;
    if (name.size() != result.size()) return digest(name);
    std::ranges::copy(name, result.begin());
    return result;
}

void StateTree::apply_ordered(const Leaves& batch, unsigned threads) {
    version.reset();
    write(batch, nullptr, threads);
}

void StateTree::apply(const Batch& batch, unsigned threads) {
    version.reset();
    write(batch, nullptr, threads);
}

StateTree::Undo StateTree::apply_reversible(const Batch& batch) {
    Undo undo;
    undo.before = version;
    undo.after = version = std::make_shared<Version>();
    undo.slots = next;
    undo.frontier = frontier;
    undo.previous.reserve(batch.size());
    write(batch, &undo, 1);
    return undo;
}

void StateTree::invalidate(size_t index) {
    auto clear = [](Cached& node) { return std::atomic_ref(node.valid).exchange(false, std::memory_order_relaxed); };
    if (!clear(twigs[index].leaf)) return;
    for (size_t width = 2; width <= twigs.size(); width *= 2) {
        const auto start = index & ~(width - 1);
        if (start + width > twigs.size() || !clear(twigs[start + width / 2].interval)) break;
    }
}

void StateTree::clear_bit(size_t slot) {
    invalidate(slot / capacity);
    const size_t i = slot % capacity;
    // Keys of several threads can share a byte.
    std::atomic_ref(twigs[slot / capacity].bitmap[1 + i / 8]).fetch_and(static_cast<unsigned char>(~(1 << (i % 8))));
}

static Hash leaf_hash(const Hash& key, Bytes value) {
    Data leaf{1};
    append(leaf, key);
    append(leaf, value);
    return digest(leaf);
}

void StateTree::push(Node node) {
    if (proof) proof->push_back(node);
    size_t i = next % capacity;
    if (!i) twigs.emplace_back();
    next += size_t{1} << node.level;
    const auto level = node.level + std::countr_one(i >> node.level);
    for (int j = node.level; j < level; ++j) node.hash = pair_hash(frontier[j], node.hash);
    if (next % capacity == 0) twigs.back().leaves_root = node.hash;
    else frontier[level] = node.hash;
}

StateTree StateTree::fork() const & {
    StateTree result(proof.has_value());
    result.twigs = twigs;
    result.frontier = frontier;
    result.next = result.proven = next;
    result.kept = kept;
    result.base = this;
    return result;
}

void StateTree::freeze() {
    version.reset();
    if (base && !active.empty())
        below = std::make_shared<const Layer<Slots>>(Layer<Slots>{std::exchange(active, {}), std::move(below)});
}

// A branch goes on from states that are committed one after another. A fork adds only leaves, one for each slot.
void StateTree::drop_committed(const StateTree& target) {
    // Apple libc++ cannot load through atomic_ref<const size_t>.
    const auto count = std::atomic_ref(const_cast<size_t&>(target.next)).load(); // The target may be taking over an older fork.
    if (!proof || count <= proven) return;
    proof->drop_front(count - proven);
    proven = count;
}

void StateTree::commit_to(StateTree& target, unsigned threads, bool beside) {
    drop_committed(target);
    target.twigs = std::move(twigs);
    target.frontier = frontier;
    std::atomic_ref(target.next).store(next);
    target.kept = kept;
    target.version.reset();
    const auto line = Layer<Slots>::line(below.get());
    in_parallel(256, 1, threads, [&](size_t i, size_t) {
        auto& to = target.active.part(i);
        std::lock_guard guard(target.active.gate(i));
        auto merge = [&](const Slots& from) {
            auto hint = to.begin();
            for (const auto& [key, slot] : from.part(i)) {
                if (hint != to.end() && hint->first == key && slot != SIZE_MAX) (hint++)->second = slot;
                else if (slot != SIZE_MAX) hint = std::next(to.insert_or_assign(hint, key, slot));
                else if (auto old = to.find(key); old != to.end()) hint = to.erase(old);
            }
        };
        for (const auto* layer : line) merge(layer->entries);
        merge(active);
    });
    if (base == &target && !line.empty()) target.taken_over = std::move(below);
    if (!beside) target.cut();
    if (proof) target.proof->append(*proof);
}

// Whole twigs do not depend on each other. Only the open one goes through the frontier.
void StateTree::push_live(std::span<const Hash> leaves, unsigned threads) {
    auto one = [&] {
        const size_t i = next % capacity;
        push({0, leaves.front()});
        twigs.back().bitmap[1 + i / 8] |= 1 << (i % 8);
        leaves = leaves.subspan(1);
    };
    if (!leaves.empty() && next % capacity) invalidate(next / capacity);
    while (!leaves.empty() && next % capacity) one();
    const auto whole = leaves.size() / capacity, first = twigs.size();
    twigs.resize(first + whole);
    in_parallel(whole, 1, threads, [&](size_t from, size_t to) {
        for (size_t n = from; n < to; ++n) {
            std::vector<Hash> level(leaves.begin() + n * capacity, leaves.begin() + (n + 1) * capacity);
            for (size_t size = capacity / 2; size; size /= 2)
                for (size_t i = 0; i < size; ++i) level[i] = pair_hash(level[2 * i], level[2 * i + 1]);
            auto& twig = twigs[first + n];
            twig.leaves_root = level.front();
            std::fill(twig.bitmap.begin() + 1, twig.bitmap.end(), 255);
        }
    });
    if (proof) for (const auto& leaf : leaves.first(whole * capacity)) proof->push_back({0, leaf});
    next += whole * capacity;
    leaves = leaves.subspan(whole * capacity);
    while (!leaves.empty()) one();
}

void StateTree::write(const auto& batch, Undo* undo, unsigned threads) {
    kept.set({});
    if (base) drop_committed(*base);
    struct Change {
        const Hash* key;
        const std::optional<Data>* value;
        size_t slot = SIZE_MAX;
        Hash leaf{};
    };
    std::array<std::vector<Change>, 256> parts;
    std::array<size_t, 257> places{}; // Of the first new leaf of each part.
    constexpr bool split = std::is_same_v<std::remove_cvref_t<decltype(batch)>, Leaves>;
    if constexpr (!split) for (const auto& [key, value] : batch) parts[key.front()].push_back({&key, &value});
    in_parallel(256, 1, threads, [&](size_t i, size_t) {
        if constexpr (split) {
            parts[i].reserve(batch[i].size());
            for (const auto& [key, value] : batch[i]) parts[i].push_back({&key, &value});
        }
        const auto& known = active.part(i);
        for (auto& [key, value, slot, leaf] : parts[i]) {
            if (auto old = known.find(*key); old != known.end()) slot = old->second;
            else if (const auto* found = Layer<Slots>::find(below.get(), *key)) slot = found->second;
            else if (base) {
                std::shared_lock guard(base->active.gate(i));
                if (auto saved = base->active.find(*key); saved != base->active.end()) slot = saved->second;
            }
            if (!*value) continue;
            leaf = leaf_hash(*key, **value);
            ++places[i + 1];
        }
    });
    for (size_t i = 0; i < 256; ++i) places[i + 1] += places[i];
    if (undo) for (const auto& part : parts) for (const auto& change : part) undo->previous.emplace_back(*change.key, change.slot);
    std::vector<Hash> leaves(places.back());
    in_parallel(256, 1, threads, [&](size_t i, size_t) {
        auto place = places[i];
        auto& part = active.part(i);
        auto hint = part.begin(); // The changes are in the order of the keys.
        for (const auto& [key, value, slot, leaf] : parts[i]) {
            if (slot != SIZE_MAX) clear_bit(slot);
            if (*value || base) {
                // Without a value it shadows a deletion until commit.
                hint = std::next(part.insert_or_assign(hint, *key, *value ? next + place : SIZE_MAX));
                if (*value) leaves[place++] = leaf;
            } else if (auto old = part.find(*key); old != part.end()) hint = part.erase(old);
        }
    });
    push_live(leaves, threads);
}

bool StateTree::rollback(Undo&& undo) {
    if (!version || version != undo.after) return false;
    kept.set({});
    for (const auto& [key, slot] : undo.previous) {
        if (auto it = active.find(key); it != active.end()) {
            if (it->second != SIZE_MAX) clear_bit(it->second);
            active.erase(key);
        }
        if (slot == SIZE_MAX) {
            if (base) active[key] = SIZE_MAX;
            continue;
        }
        active.emplace(key, slot);
        invalidate(slot / capacity);
        const size_t i = slot % capacity;
        twigs[slot / capacity].bitmap[1 + i / 8] |= 1 << (i % 8);
    }
    if (proof) proof->drop_back(next - undo.slots);
    lent.reset();
    next = undo.slots;
    twigs.resize((next + capacity - 1) / capacity);
    frontier = undo.frontier;
    version = std::move(undo.before);
    undo = {};
    return true;
}

// Replace aligned, inactive sibling subtrees with their parent. Active leaves
// carry a key instead of a hash so restore must derive them from the accounts.
StateTree StateTree::lend() {
    lent = std::make_shared<const size_t>(proof.value().size());
    auto copy = *this;
    copy.taken = lent;
    return copy;
}

bool StateTree::shorten(StateTree&& copy) {
    if (!lent || lent != copy.taken) return false;
    // What came meanwhile stays behind it. A slot that was dead then stays dead.
    proof->drop_front(*lent);
    copy.proof->append(*proof);
    std::swap(proof, copy.proof);
    lent.reset();
    version.reset(); // An undo from before counts its slots on the longer list.
    return true;
}

Data StateTree::snapshot() {
    version.reset();
    lent.reset();
    std::vector<Node> nodes;
    std::map<size_t, Hash> keys;
    for (const auto& [key, slot] : active) keys.emplace(slot, key);
    Data out;
    size_t slot = 0, barrier = 0;
    proof.value().each([&](Node node) {
        slot += size_t{1} << node.level;
        auto key = keys.find(slot - 1);
        if (key != keys.end()) {
            barrier = nodes.size() + 1;
            out.push_back(255);
            append(out, key->second);
        } else {
            while (nodes.size() > barrier && node.level < frontier.size() &&
                   nodes.back().level == node.level && slot % (size_t{2} << node.level) == 0) {
                node.hash = pair_hash(nodes.back().hash, node.hash);
                nodes.pop_back();
                ++node.level;
                out.resize(out.size() - 33);
            }
            out.push_back(node.level);
            append(out, node.hash);
        }
        nodes.push_back(node);
    });
    proof = PieceList(std::move(nodes));
    return out;
}

std::optional<StateTree> StateTree::restore(Bytes bytes, const Batch& live) {
    StateTree tree(true);
    while (!bytes.empty()) {
        if (bytes.size() < 33) return {};
        auto level = bytes.front();
        Hash value;
        std::ranges::copy(bytes.subspan(1, 32), value.begin());
        bytes = bytes.subspan(33);
        if (level == 255) {
            auto entry = live.find(value);
            const auto i = tree.next % capacity;
            if (entry == live.end() || !entry->second || !tree.active.emplace(value, tree.next).second) return {};
            tree.push({0, leaf_hash(value, *entry->second)});
            tree.twigs.back().bitmap[1 + i / 8] |= 1 << (i % 8);
        } else {
            if (level > tree.frontier.size() || tree.next % (size_t{1} << level)) return {};
            tree.push({level, value});
        }
    }
    if (tree.live() != live.size()) return {};
    return tree;
}

Hash StateTree::root(unsigned threads) const {
    if (twigs.empty()) return {};
    if (const auto known = kept.get()) return *known;
    std::lock_guard lock(twigs.mutex);
    static const auto padding = [] {
        std::array<Hash, sizeof(size_t) * 8> hashes{};
        for (size_t i = 1; i < hashes.size(); ++i) hashes[i] = pair_hash(hashes[i - 1], hashes[i - 1]);
        return hashes;
    }();
    auto leaf = [&](size_t i) {
        auto leaves = twigs[i].leaves_root;
        if (i + 1 == twigs.size() && next % capacity) {
            // Only the rightmost unpaired node needs an empty sibling at each height.
            const auto count = next % capacity;
            leaves = {};
            for (size_t j = 0; j < frontier.size(); ++j)
                leaves = (count >> j) & 1 ? pair_hash(frontier[j], leaves) : pair_hash(leaves, padding[j]);
        }
        return pair_hash(leaves, digest(twigs[i].bitmap));
    };
    // Only complete intervals are cached. The padded right edge changes as the tree grows.
    constexpr size_t chunk = 256;
    std::vector<size_t> jobs;
    auto reduce = [&](auto& self, size_t i, size_t width, bool collect) -> Hash {
        if (i >= twigs.size()) return padding[std::countr_zero(width)];
        auto* node = width == 1 ? &twigs[i].leaf :
            i + width <= twigs.size() ? &twigs[i + width / 2].interval : nullptr;
        if (node && node->valid) return node->hash;
        if (collect && width == chunk) {
            if (node) jobs.push_back(i);
            return {};
        }
        Hash hash;
        if (width == 1) hash = leaf(i);
        else {
            auto left = self(self, i, width / 2, collect);
            auto right = self(self, i + width / 2, width / 2, collect);
            if (collect) return {};
            hash = pair_hash(left, right);
        }
        if (node) *node = {hash, true};
        return hash;
    };
    const auto width = std::bit_ceil(twigs.size());
    if (threads > 1 && width > chunk) {
        reduce(reduce, 0, width, true);
        in_parallel(jobs.size(), 1, threads, [&](size_t i, size_t) { reduce(reduce, jobs[i], chunk, false); });
    }
    auto hash = reduce(reduce, 0, width, false);
    kept.set(hash);
    return hash;
}
}
