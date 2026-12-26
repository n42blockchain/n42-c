#pragma once
#include "accounts.hpp"
#include <iosfwd>

namespace n42 {
// Concatenate one RLP list per batch, starting with the genesis allocation.
codec::Data encode_batch(const StateTree::Batch& batch);
std::optional<StateTree> read_tree(std::istream& file, uint64_t& height, const Accounts& accounts);
// If supplied, the decoded account snapshot must reproduce every live key and value.
std::optional<StateTree> restore_tree(codec::Bytes journal, std::span<const codec::Hash> roots,
                                      const Accounts* snapshot = nullptr);
}
