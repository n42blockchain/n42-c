#pragma once
#include <boost/multiprecision/cpp_int.hpp>
#include <cstdint>
#include <optional>

namespace n42 {
using Fee = boost::multiprecision::uint256_t;
struct ViewTiming {
    uint64_t members, base, maximum, interval, genesis;
    uint64_t wait_ms(uint64_t timeouts, uint64_t parent, uint64_t now_ms) const;
};

struct Epoch {
    uint64_t index;
    bool boundary;
    bool operator==(const Epoch&) const = default;
};

// AM48 5a/5a': vote order only. A signer must persist the new marks before signing.
struct VoteWatermarks {
    uint64_t voted{}, committed{}, timed_out{}, floor{};
    bool may_vote(uint64_t current, uint64_t view) const;
    bool may_commit(uint64_t current, uint64_t view) const;
    VoteWatermarks merge(const VoteWatermarks& other) const;
    bool operator==(const VoteWatermarks&) const = default;
};

std::optional<uint64_t> leader(uint64_t members, uint64_t tenure, uint64_t view);
std::optional<Epoch> epoch(uint64_t length, uint64_t view);
std::optional<uint64_t> after_timeout(uint64_t tenure, uint64_t length, uint64_t view);
std::optional<Fee> next_fee(Fee parent_fee, uint64_t parent_used, uint64_t parent_limit);
}
