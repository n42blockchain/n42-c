#pragma once
#include "codec.hpp"

namespace n42 {
codec::Hash transaction_root(std::span<const codec::Data> transactions);
}
