#pragma once
#include "codec.hpp"
#include "piece_list.hpp"
#include <bit>
#include <functional>
#include <map>
#include <memory>
#include <optional>

namespace n42 {
class StateTree {
    static constexpr size_t capacity = 2048;
    struct Twig {
        codec::Hash leaves_root{};
        std::array<unsigned char, 1 + capacity / 8> bitmap{3};
    };
    std::vector<Twig> twigs;
    // Each set bit in next % capacity names one completed subtree of the open twig.
    using Frontier = std::array<codec::Hash, std::countr_zero(capacity)>;
    Frontier frontier{};
    std::map<codec::Hash, size_t> active;
    const StateTree* base{};
    size_t next = 0;
    // Validators retain the hashes needed to prove live slots in a compact snapshot.
    struct Node { unsigned char level; codec::Hash hash; };
    std::optional<PieceList<Node>> proof;
    struct Version {};
    std::shared_ptr<Version> version;
    // How many of the first nodes a copy took to shorten them. The copy holds the same object in `taken`.
    std::shared_ptr<const size_t> lent, taken;
    // The live keys by slot, all that a copy needs of `active`.
    using Leaves = std::vector<std::pair<size_t, codec::Hash>>;
    Leaves leaves;
    // The leaves that came by commit_to() since the last lend(). Any other change ends it.
    std::optional<PieceList<Leaves::value_type>> since;

public:
    // A block supplies its final value per key. nullopt deletes that key.
    using Batch = std::map<codec::Hash, std::optional<codec::Data>>;
    StateTree() = default;
    explicit StateTree(bool track) { if (track) proof.emplace(); }
    StateTree fork() const &;
    void commit_to(StateTree& target);
    codec::Data snapshot();
    // The same in pieces of about `size` bytes. What is written counts only once saved() has agreed. False if `write` was.
    bool snapshot(const std::function<bool(codec::Bytes)>& write, size_t size = 1 << 20);
    // A copy only for one snapshot(), which may run on another thread. shorten() then takes over the list that it left.
    // With `last`, the copy before, after its snapshot() and shorten(), only what has changed since is handed over.
    StateTree lend(StateTree* last = nullptr);
    bool follows() const { return since.has_value(); }
    // The live leaves of a state, counted and added up in any order.
    struct Total {
        size_t count = 0;
        std::array<uint64_t, 4> sum{};
        void add(const codec::Hash& leaf);
        bool operator==(const Total&) const = default;
    };
    static codec::Hash leaf(const codec::Hash& key, codec::Bytes value);
    // Whether the last snapshot() has this tree's root and just these leaves.
    bool saved(const Total& leaves) const { return written == leaves; }
    // False when this tree no longer begins with what the copy took. It then keeps its own list.
    bool shorten(StateTree&& copy);
    // The list alone, for the one who frees it.
    auto take_hashes() { return std::exchange(proof, {}); }
    static std::optional<StateTree> restore(codec::Bytes bytes, const Batch& live);
    class Undo {
        friend class StateTree;
        std::shared_ptr<Version> before, after;
        size_t slots = 0;
        std::vector<std::pair<codec::Hash, size_t>> previous;
        Frontier frontier;
    };
    static codec::Hash key(std::span<const unsigned char> name);
    void apply(const Batch& batch);
    // Only the latest reversible batch can be rolled back. An ordinary apply commits the history.
    [[nodiscard]] Undo apply_reversible(const Batch& batch);
    bool rollback(Undo&& undo);
    codec::Hash root() const;
    size_t slots() const { return next; }
    size_t live() const { return active.size(); }
    // The hashes kept for snapshot(). They grow with each write until one is made, so a tree without snapshots drops them.
    size_t hashes() const { return proof ? proof->size() : 0; }
    void drop_hashes() { proof.reset(); }

private:
    std::optional<Total> written;
    bool alive(size_t slot) const { return twigs[slot / capacity].bitmap[1 + slot % capacity / 8] >> (slot % 8) & 1; }
    void write(const Batch& batch, Undo* undo);
    void push(Node node);
    Leaves live_leaves() const;
    void clear_bit(size_t slot);
};
}
