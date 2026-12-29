#pragma once
#include "codec.hpp"

namespace n42 {
codec::Hash transaction_root(std::span<const codec::Data> transactions);
inline constexpr size_t frame_size = 500;
codec::Hash encoded_frame_root(std::span<const codec::Bytes> parts, unsigned threads);
codec::Hash frame_root(std::span<const codec::Data> transactions, unsigned threads);
}
