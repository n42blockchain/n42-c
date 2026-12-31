#pragma once
#include <array>
#include <cstdint>
#include <span>
#include <optional>
#include <string_view>
#include <vector>

namespace n42::codec {
using Bytes = std::span<const unsigned char>;
std::optional<Bytes> take(Bytes& in, bool list = false);
bool read_field(Bytes& input, Bytes& field);
using Data = std::vector<unsigned char>;
using Hash = std::array<unsigned char, 32>;
Hash keccak(std::span<const unsigned char> bytes);
Data unhex(std::string_view text);
std::string hex_text(Bytes bytes); // With 0x.
void append(Data& out, std::span<const unsigned char> bytes);
Data rlp(std::span<const unsigned char> bytes);
Data rlp(uint64_t value);
Data list(std::span<const unsigned char> payload);
}
