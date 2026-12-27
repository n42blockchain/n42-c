#pragma once
#include "codec.hpp"

namespace n42 {
codec::Hash transaction_root(std::span<const codec::Data> transactions);
// For distinct hashed keys in any order.
codec::Hash hashed_root(std::vector<std::pair<codec::Hash, codec::Data>> values);
}
