#pragma once
#include "codec.hpp"
#include <bit>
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
    size_t next = 0;
    struct Version {};
    std::shared_ptr<Version> version;

public:
    // A block supplies its final value per key. nullopt deletes that key.
    using Batch = std::map<codec::Hash, std::optional<codec::Data>>;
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

private:
    void write(const Batch& batch, Undo* undo);
    void clear_bit(size_t slot);
};
}
