#pragma once
#include "accounts.hpp"

namespace n42 {
// Concatenate one RLP list per batch, starting with the genesis allocation.
codec::Data encode_batch(const StateTree::Batch& batch);
// If supplied, the decoded account snapshot must reproduce every live key and value.
std::optional<StateTree> restore_tree(codec::Bytes journal, std::span<const codec::Hash> roots,
                                      const Accounts* snapshot = nullptr);
}
