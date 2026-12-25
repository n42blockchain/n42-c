#pragma once
#include "state.hpp"

namespace n42 {
// Concatenate one RLP list per batch, starting with the genesis allocation.
codec::Data encode_batch(const StateTree::Batch& batch);
std::optional<StateTree> restore_tree(codec::Bytes journal, std::span<const codec::Hash> roots);
}
