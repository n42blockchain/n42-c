#pragma once
#include <array>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <shared_mutex>
#include <stdexcept>
#include <utility>
#include <vector>

namespace n42 {
// A std::map in 256 parts by the first byte of the key, so iteration keeps the order of the keys.
// Several threads may change it when each works on parts of its own.
template<class Key, class Value>
class SplitMap {
public:
    using Part = std::map<Key, Value>;
    using value_type = typename Part::value_type;
private:
    using Parts = std::array<Part, 256>;
    Parts parts;
    // Shared by all maps of this type, as one in each would make forks too large for the stack of a thread.
    inline static std::array<std::shared_mutex, 256> gates;

    template<bool constant>
    class Iterator {
        friend class SplitMap;
        template<bool> friend class Iterator;
        using Owner = std::conditional_t<constant, const Parts, Parts>;
        using Place = std::conditional_t<constant, typename Part::const_iterator, typename Part::iterator>;
        Owner* owner{};
        size_t at = 256; // The end is past the last part and has no place.
        Place place{};
        Iterator(Owner* parts, size_t index, Place inner) : owner(parts), at(index), place(inner) { skip(); }
        void skip() {
            while (at < 256 && place == (*owner)[at].end())
                if (++at < 256) place = (*owner)[at].begin();
                else place = {};
        }
    public:
        using iterator_category = std::forward_iterator_tag;
        using value_type = typename Part::value_type;
        using difference_type = std::ptrdiff_t;
        using reference = std::conditional_t<constant, const value_type&, value_type&>;
        using pointer = std::conditional_t<constant, const value_type*, value_type*>;
        Iterator() = default;
        operator Iterator<true>() const requires(!constant) {
            Iterator<true> out;
            out.owner = owner;
            out.at = at;
            out.place = place;
            return out;
        }
        reference operator*() const { return *place; }
        pointer operator->() const { return &*place; }
        Iterator& operator++() {
            ++place;
            skip();
            return *this;
        }
        Iterator operator++(int) {
            auto old = *this;
            ++*this;
            return old;
        }
        bool operator==(const Iterator& other) const { return at == other.at && (at == 256 || place == other.place); }
    };
    auto placed(const Key& key, auto inner) { return iterator(&parts, key.front(), inner); }
public:
    using iterator = Iterator<false>;
    using const_iterator = Iterator<true>;

    SplitMap() = default;
    SplitMap(std::initializer_list<value_type> values) { for (const auto& value : values) emplace(value.first, value.second); }

    Part& part(size_t index) { return parts[index]; }
    const Part& part(size_t index) const { return parts[index]; }
    // For a base that takes over a layer while a fork above that layer is read.
    static std::shared_mutex& gate(size_t index) { return gates[index]; }
    iterator begin() { return {&parts, 0, parts.front().begin()}; }
    iterator end() { return {}; }
    const_iterator begin() const { return {&parts, 0, parts.front().begin()}; }
    const_iterator end() const { return {}; }
    const_iterator cbegin() const { return begin(); }
    const_iterator cend() const { return {}; }
    bool empty() const { return begin() == end(); }
    size_t size() const {
        size_t sum = 0;
        for (const auto& part : parts) sum += part.size();
        return sum;
    }
    iterator find(const Key& key) {
        auto& part = parts[key.front()];
        const auto inner = part.find(key);
        return inner == part.end() ? end() : placed(key, inner);
    }
    const_iterator find(const Key& key) const {
        const auto& part = parts[key.front()];
        const auto inner = part.find(key);
        return inner == part.end() ? end() : const_iterator(&parts, key.front(), inner);
    }
    bool contains(const Key& key) const { return parts[key.front()].contains(key); }
    Value& operator[](const Key& key) { return parts[key.front()][key]; }
    Value& at(const Key& key) { return parts[key.front()].at(key); }
    const Value& at(const Key& key) const { return parts[key.front()].at(key); }
    template<class... Args> std::pair<iterator, bool> try_emplace(const Key& key, Args&&... args) {
        const auto [inner, fresh] = parts[key.front()].try_emplace(key, std::forward<Args>(args)...);
        return {placed(key, inner), fresh};
    }
    template<class Other> std::pair<iterator, bool> emplace(const Key& key, Other&& value) {
        return try_emplace(key, std::forward<Other>(value));
    }
    template<class Other> std::pair<iterator, bool> insert_or_assign(const Key& key, Other&& value) {
        const auto [inner, fresh] = parts[key.front()].insert_or_assign(key, std::forward<Other>(value));
        return {placed(key, inner), fresh};
    }
    size_t erase(const Key& key) { return parts[key.front()].erase(key); }
    void erase_if(const auto& gone) { for (auto& part : parts) std::erase_if(part, gone); }
};

// What one undecided block changed. The forks after it read through it and never change it.
template<class Map>
struct Layer {
    Map entries;
    mutable std::shared_ptr<const Layer> below;
    mutable bool committed = false; // The base has it too.

    // Null when no layer has the key.
    static const typename Map::Part::value_type* find(const Layer* layer, const auto& key) {
        for (; layer; layer = layer->below.get()) {
            const auto& part = layer->entries.part(key.front());
            if (const auto it = part.find(key); it != part.end()) return &*it;
        }
        return nullptr;
    }
    // Those that the base lacks, the oldest first.
    static std::vector<const Layer*> line(const Layer* layer) {
        std::vector<const Layer*> all;
        for (; layer && !layer->committed; layer = layer->below.get()) all.insert(all.begin(), layer);
        return all;
    }
    // Returns the layers below. The last owner frees them, entry by entry.
    std::shared_ptr<const Layer> commit() const {
        committed = true;
        return std::move(below);
    }
    // Whether a fork above `top` finds all that `layer` and those below it have before it asks the base.
    static bool covers(const Layer* top, const Layer* layer) {
        while (top && top != layer) top = top->below.get();
        return top == layer;
    }
};
}
