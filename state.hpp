#pragma once
#include "codec.hpp"
#include "piece_list.hpp"
#include "split_map.hpp"
#include <bit>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <span>
#include <vector>

namespace n42 {
class StateTree {
    static constexpr size_t capacity = 2048;
    struct Cached {
        codec::Hash hash{};
        bool valid{};
    };
    struct Twig {
        // A complete interval of 2^k twigs (k > 0) owns its unique midpoint.
        mutable Cached leaf, interval;
        codec::Hash leaves_root{};
        std::array<unsigned char, 1 + capacity / 8> bitmap{3};
    };
    struct Twigs : std::vector<Twig> {
        mutable std::mutex mutex; // Copying a fork can coincide with filling its hashes.
        Twigs() = default;
        Twigs(const Twigs& other) { std::lock_guard lock(other.mutex); vector::operator=(other); }
        Twigs(Twigs&& other) noexcept : vector(std::move(other)) {}
        Twigs& operator=(Twigs other) { swap(other); return *this; }
    } twigs;
    // Each set bit in next % capacity names one completed subtree of the open twig.
    using Frontier = std::array<codec::Hash, std::countr_zero(capacity)>;
    Frontier frontier{};
    using Slots = SplitMap<codec::Hash, size_t>;
    Slots active;
    std::shared_ptr<const Layer<Slots>> below; // Of a fork.
    std::shared_ptr<const Layer<Slots>> taken_over; // Of a base: the last layer that it took over, until cut().
    const StateTree* base{};
    size_t next = 0, proven = 0; // The nodes of a fork begin at this slot, those before are in its base.
    // Validators retain the hashes needed to prove live slots in a compact snapshot.
    struct Node { unsigned char level; codec::Hash hash; };
    std::optional<PieceList<Node>> proof;
    // The root of the twigs, the frontier and `next` as they are. Whatever changes one of them drops it, and whatever takes
    // over all three takes it along. Several threads may ask one tree for its root.
    class KeptRoot {
        mutable std::mutex mutex;
        std::optional<codec::Hash> hash;
    public:
        KeptRoot() = default;
        KeptRoot(const KeptRoot& other) : hash(other.get()) {}
        KeptRoot& operator=(const KeptRoot& other) { set(other.get()); return *this; }
        std::optional<codec::Hash> get() const { std::lock_guard lock(mutex); return hash; }
        void set(std::optional<codec::Hash> now) { std::lock_guard lock(mutex); hash = now; }
    };
    mutable KeptRoot kept;
    struct Version {};
    std::shared_ptr<Version> version;
    // How many of the first nodes a copy took to shorten them. The copy holds the same object in `taken`.
    std::shared_ptr<const size_t> lent, taken;

public:
    // A block supplies its final value per key. nullopt deletes that key.
    // The same in 256 parts by the first byte of the key, each in the order of the keys.
    using Leaves = std::array<std::vector<std::pair<codec::Hash, std::optional<codec::Data>>>, 256>;
    using Batch = std::map<codec::Hash, std::optional<codec::Data>>;
    StateTree() = default;
    explicit StateTree(bool track) { if (track) proof.emplace(); }
    StateTree fork() const &;
    // Ends the block of a fork. Copies then share its slots and hold only what they change themselves.
    void freeze();
    // As for the accounts.
    void commit_to(StateTree& target, unsigned threads = 1, bool beside = false);
    bool covers(const StateTree& older) const { return older.active.empty() && Layer<Slots>::covers(below.get(), older.below.get()); }
    std::shared_ptr<const void> cut() {
        auto last = std::exchange(taken_over, {});
        return last ? last->commit() : nullptr;
    }
    codec::Data snapshot();
    // A copy whose snapshot() may run on another thread. shorten() then takes over the list that it left.
    StateTree lend();
    // False when this tree no longer begins with what the copy took. It then keeps its own list.
    bool shorten(StateTree&& copy);
    static std::optional<StateTree> restore(codec::Bytes bytes, const Batch& live);
    class Undo {
        friend class StateTree;
        std::shared_ptr<Version> before, after;
        size_t slots = 0;
        std::vector<std::pair<codec::Hash, size_t>> previous;
        Frontier frontier;
    };
    static codec::Hash key(std::span<const unsigned char> name);
    // The result does not depend on the number of threads.
    // As for apply, with distinct keys.
    void apply_ordered(const Leaves& batch, unsigned threads);
    void apply(const Batch& batch, unsigned threads = 1);
    // Only the latest reversible batch can be rolled back. An ordinary apply commits the history.
    [[nodiscard]] Undo apply_reversible(const Batch& batch);
    bool rollback(Undo&& undo);
    codec::Hash root(unsigned threads = 1) const;
    size_t slots() const { return next; }
    size_t live() const { return active.size(); }

private:
    void write(const auto& batch, Undo* undo, unsigned threads);
    void drop_committed(const StateTree& target);
    void push_live(std::span<const codec::Hash> leaves, unsigned threads);
    void push(Node node);
    void invalidate(size_t index);
    void clear_bit(size_t slot);
};
}
