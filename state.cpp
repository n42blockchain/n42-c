#include "state.hpp"
#include <algorithm>
#include <bit>
#include <blake3.h>
#include <boost/endian/conversion.hpp>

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

void StateTree::apply(const Batch& batch) {
    version.reset();
    write(batch, nullptr);
}

StateTree::Undo StateTree::apply_reversible(const Batch& batch) {
    Undo undo;
    undo.before = version;
    undo.after = version = std::make_shared<Version>();
    undo.slots = next;
    undo.frontier = frontier;
    undo.previous.reserve(batch.size());
    write(batch, &undo);
    return undo;
}

void StateTree::clear_bit(size_t slot) {
    const size_t i = slot % capacity;
    twigs[slot / capacity].bitmap[1 + i / 8] &= ~(1 << (i % 8));
}

Hash StateTree::leaf(const Hash& key, Bytes value) {
    Data bytes{1};
    append(bytes, key);
    append(bytes, value);
    return digest(bytes);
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
    result.next = next;
    result.base = this;
    return result;
}

void StateTree::commit_to(StateTree& target) {
    target.twigs = std::move(twigs);
    target.frontier = frontier;
    target.next = next;
    target.version.reset();
    for (const auto& [key, slot] : active) {
        if (slot == SIZE_MAX) target.active.erase(key);
        else target.active.insert_or_assign(key, slot);
    }
    if (proof) target.proof->append(*proof);
    if (!target.since) return;
    for (const auto& [key, slot] : active)
        if (slot != SIZE_MAX) target.since->push_back({slot, key});
    if (target.since->size() > target.active.size()) target.since.reset(); // A whole copy is shorter.
}

void StateTree::write(const Batch& batch, Undo* undo) {
    since.reset();
    for (const auto& [key, value] : batch) {
        auto old = active.find(key);
        if (old == active.end() && base) {
            auto saved = base->active.find(key);
            if (saved != base->active.end()) old = active.insert(*saved).first;
        }
        auto slot = old == active.end() ? SIZE_MAX : old->second;
        if (undo) undo->previous.emplace_back(key, slot);
        if (slot != SIZE_MAX) clear_bit(slot);
        if (!value) {
            if (base) active[key] = SIZE_MAX; // Shadow a deletion until commit.
            else active.erase(key);
            continue;
        }
        const size_t i = next % capacity;
        active.insert_or_assign(key, next);
        push({0, leaf(key, *value)});
        twigs.back().bitmap[1 + i / 8] |= 1 << (i % 8);
    }
}

bool StateTree::rollback(Undo&& undo) {
    if (!version || version != undo.after) return false;
    for (const auto& [key, slot] : undo.previous) {
        if (auto it = active.find(key); it != active.end()) {
            if (it->second != SIZE_MAX) clear_bit(it->second);
            active.erase(it);
        }
        if (slot == SIZE_MAX) {
            if (base) active[key] = SIZE_MAX;
            continue;
        }
        active.emplace(key, slot);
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
StateTree StateTree::lend(StateTree* last) {
    lent = std::make_shared<const size_t>(proof.value().size());
    StateTree copy;
    copy.proof = proof;
    copy.twigs = twigs;
    copy.frontier = frontier;
    copy.next = next;
    if (last && since) {
        copy.leaves = std::move(last->leaves);
        copy.since = std::move(since);
    } else copy.leaves = live_leaves();
    since.emplace();
    copy.taken = lent;
    return copy;
}

StateTree::Leaves StateTree::live_leaves() const {
    Leaves result;
    result.reserve(active.size());
    for (const auto& [key, slot] : active) result.emplace_back(slot, key);
    return result;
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

void StateTree::Total::add(const Hash& leaf) {
    ++count;
    for (size_t i = 0; i < sum.size(); ++i) sum[i] += boost::endian::load_little_u64(leaf.data() + 8 * i);
}

Data StateTree::snapshot() {
    Data all;
    snapshot([&](Bytes piece) { append(all, piece); return true; });
    return all;
}

bool StateTree::snapshot(const std::function<bool(Bytes)>& write, size_t size) {
    version.reset();
    lent.reset();
    std::vector<Node> nodes;
    if (!taken) leaves = live_leaves();
    else if (since) {
        std::erase_if(leaves, [&](const auto& leaf) { return !alive(leaf.first); });
        since->each([&](const auto& leaf) { if (alive(leaf.first)) leaves.push_back(leaf); });
        since.reset();
    }
    std::ranges::sort(leaves);
    auto key = leaves.begin();
    Total total;
    Data out;
    bool ok = true;
    nodes.reserve(proof.value().size());
    size_t slot = 0, barrier = 0;
    proof->each([&](Node node) {
        slot += size_t{1} << node.level;
        if (key != leaves.end() && key->first == slot - 1) {
            total.add(node.hash);
            barrier = nodes.size() + 1;
            out.push_back(255);
            append(out, key++->second);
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
        // The nodes since the last key can still be joined.
        if (const auto open = (nodes.size() - barrier) * 33; out.size() - open >= size) {
            ok = ok && write(Bytes(out).first(out.size() - open));
            out.erase(out.begin(), out.end() - open);
        }
    });
    ok = ok && write(out);
    // The nodes and the bits of the keys must give the root again.
    StateTree again;
    key = leaves.begin();
    for (const auto& node : nodes) {
        again.push(node);
        if (key == leaves.end() || key->first != again.next - 1) continue;
        const auto i = key++->first % capacity;
        again.twigs.back().bitmap[1 + i / 8] |= 1 << (i % 8);
    }
    written.reset();
    if (key == leaves.end() && again.next == next && again.root() == root()) written = total;
    if (!taken) leaves = {};
    proof = PieceList(std::move(nodes));
    return ok;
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
            tree.push({0, leaf(value, *entry->second)});
            tree.twigs.back().bitmap[1 + i / 8] |= 1 << (i % 8);
        } else {
            if (level > tree.frontier.size() || tree.next % (size_t{1} << level)) return {};
            tree.push({level, value});
        }
    }
    if (tree.live() != live.size()) return {};
    return tree;
}

Hash StateTree::root() const {
    if (twigs.empty()) return {};
    std::vector<Hash> roots(std::bit_ceil(twigs.size()));
    for (size_t i = 0; i < twigs.size(); ++i) {
        auto leaves = twigs[i].leaves_root;
        if (i + 1 == twigs.size() && next % capacity) {
            // Only the rightmost unpaired node needs an empty sibling at each height.
            static const auto empty = [] {
                Frontier hashes{};
                for (size_t j = 1; j < hashes.size(); ++j)
                    hashes[j] = pair_hash(hashes[j - 1], hashes[j - 1]);
                return hashes;
            }();
            const auto count = next % capacity;
            leaves = {};
            for (size_t j = 0; j < frontier.size(); ++j)
                leaves = (count >> j) & 1 ? pair_hash(frontier[j], leaves) : pair_hash(leaves, empty[j]);
        }
        roots[i] = pair_hash(leaves, digest(twigs[i].bitmap));
    }
    for (size_t n = roots.size(); n > 1; n /= 2)
        for (size_t i = 0; i < n; i += 2) roots[i / 2] = pair_hash(roots[i], roots[i + 1]);
    return roots.front();
}
}
