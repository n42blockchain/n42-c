#pragma once
#include "transfer.hpp"

namespace n42 {
struct BlockResult {
    std::vector<Receipt> receipts;
    uint64_t used{};
    codec::Hash requests{};
};

// In offline replay, the next header commits this block's execution results.
std::optional<BlockResult> execute_block(Accounts& accounts, StateTree& state, const Header& h,
    uint64_t chain, std::span<const codec::Data> raw, std::span<const Reward> rewards,
    const Header* child = nullptr);
}
