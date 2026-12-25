#pragma once
#include "codec.hpp"
#include <map>
#include <optional>

namespace n42 {
class StateTree {
    static constexpr size_t capacity = 2048;
    struct Twig {
        codec::Hash leaves_root{};
        std::array<unsigned char, 1 + capacity / 8> bitmap{3};
    };
    std::vector<Twig> twigs;
    std::vector<codec::Hash> pending;
    std::map<codec::Hash, size_t> active;
    size_t next = 0;

public:
    // A block supplies its final value per key. nullopt deletes that key.
    using Batch = std::map<codec::Hash, std::optional<codec::Data>>;
    static codec::Hash key(std::span<const unsigned char> name);
    void apply(const Batch& batch);
    codec::Hash root() const;
    size_t slots() const { return next; }
    size_t live() const { return active.size(); }
};
}
