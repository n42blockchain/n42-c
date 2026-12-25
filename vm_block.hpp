#pragma once
#include "transfer.hpp"

namespace n42 {
struct ReplayVM {
    explicit ReplayVM(const boost::json::object& genesis, bool record = false);
    bool apply(const Header& h, const Header* child, std::span<const codec::Data> raw,
               std::span<const Reward> paid);

    uint64_t chain_id;
    Accounts accounts;
    StateTree state;
    std::optional<codec::Data> journal;
    size_t checked_blocks{}, checked_txs{}, tip_txs{};
};

struct BlockResult {
    std::vector<Receipt> receipts;
    uint64_t used{};
    codec::Hash requests{};
};

// In offline replay, the next header commits this block's execution results.
std::optional<BlockResult> execute_block(Accounts& accounts, StateTree& state, const Header& h,
    uint64_t chain, std::span<const codec::Data> raw, std::span<const Reward> rewards,
    const Header* child = nullptr, codec::Data* journal = nullptr);
}
