#pragma once
#include "profile1.hpp"
#include <array>
#include <span>

namespace n42 {
struct Header {
    std::array<unsigned char, 32> hash, parent;
    uint64_t number, limit, used, time;
    Fee fee;
};

std::optional<Header> decode_header(std::span<const unsigned char> encoded);
bool links(const Header& child, const Header& parent, uint64_t genesis_time, uint64_t interval_ms);
}
