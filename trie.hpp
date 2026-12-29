#pragma once
#include "codec.hpp"

namespace n42 {
codec::Hash transaction_root(std::span<const codec::Data> transactions);
inline constexpr size_t frame_size = 500;
codec::Hash encoded_frame_root(std::span<const codec::Bytes> parts, unsigned threads);
codec::Hash frame_root(std::span<const codec::Data> transactions, unsigned threads);
// For distinct hashed keys in any order.
codec::Hash hashed_root(std::vector<std::pair<codec::Hash, codec::Data>> values);
// For each key the nodes from the root to its value, or to where the way to it ends.
std::vector<std::vector<codec::Data>> hashed_proofs(std::vector<std::pair<codec::Hash, codec::Data>> values, std::span<const codec::Hash> keys);
}
