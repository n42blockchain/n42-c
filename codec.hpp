#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <string_view>
#include <vector>

namespace n42::codec {
using Data = std::vector<unsigned char>;
using Hash = std::array<unsigned char, 32>;
Hash keccak(std::span<const unsigned char> bytes);
Data unhex(std::string_view text);
void append(Data& out, std::span<const unsigned char> bytes);
Data rlp(std::span<const unsigned char> bytes);
Data rlp(uint64_t value);
Data list(std::span<const unsigned char> payload);
}
