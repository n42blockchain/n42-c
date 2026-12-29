#pragma once
#include <algorithm>
#include <cstddef>
#include <memory>
#include <utility>
#include <vector>

namespace n42 {
// A long list in pieces. Copies share them, so a copy costs nothing for the entries. No list writes where another one
// reads: each appends only behind what it has given away, and otherwise begins a new piece. So one thread may read or
// drop a copy while another changes the first list.
template <class T>
class PieceList {
    static constexpr size_t most = 2048;
    struct Piece {
        std::shared_ptr<T[]> items;
        size_t from, to;
    };
    std::vector<Piece> pieces;
    size_t count = 0;
    size_t room = 0; // Size of the last piece if this list alone may fill it, else zero.

public:
    PieceList() = default;
    explicit PieceList(std::vector<T>&& all) : count(all.size()) {
        if (!count) return;
        auto whole = std::make_shared<std::vector<T>>(std::move(all));
        pieces.push_back({std::shared_ptr<T[]>(whole, whole->data()), 0, count});
    }
    PieceList(const PieceList& other) : pieces(other.pieces), count(other.count) {}
    PieceList(PieceList&& other) noexcept
        : pieces(std::exchange(other.pieces, {})), count(std::exchange(other.count, 0)), room(std::exchange(other.room, 0)) {}
    PieceList& operator=(PieceList other) noexcept {
        std::swap(pieces, other.pieces);
        std::swap(count, other.count);
        std::swap(room, other.room);
        return *this;
    }

    size_t size() const { return count; }

    void push_back(const T& item) {
        if (pieces.empty() || pieces.back().to >= room) {
            const auto size = std::clamp<size_t>(count, 16, most);
            pieces.push_back({std::shared_ptr<T[]>(new T[size]), 0, 0});
            room = size;
        }
        auto& last = pieces.back();
        last.items[last.to++] = item;
        ++count;
    }

    // Shares the pieces of the other list. A short one is copied, or many of them would leave many small pieces.
    void append(const PieceList& other) {
        if (other.count < most / 4) return other.each([&](const T& item) { push_back(item); });
        pieces.insert(pieces.end(), other.pieces.begin(), other.pieces.end());
        count += other.count;
        room = 0;
    }

    void drop_front(size_t n) {
        n = std::min(n, count);
        count -= n;
        auto at = pieces.begin();
        for (; n && n >= at->to - at->from; ++at) n -= at->to - at->from;
        if (n) at->from += n;
        pieces.erase(pieces.begin(), at);
    }

    void drop_back(size_t n) {
        n = std::min(n, count);
        count -= n;
        for (; n && n >= pieces.back().to - pieces.back().from; pieces.pop_back()) n -= pieces.back().to - pieces.back().from;
        if (n) pieces.back().to -= n;
        room = 0; // A copy may still read the end.
    }

    void each(const auto& visit) const {
        for (const auto& piece : pieces)
            for (size_t i = piece.from; i < piece.to; ++i) visit(piece.items[i]);
    }
};
}
