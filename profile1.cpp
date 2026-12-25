#include "profile1.hpp"
#include <algorithm>
#include <limits>

namespace n42 {
bool VoteWatermarks::may_vote(uint64_t current, uint64_t view) const {
    return view > voted && may_commit(current, view);
}

bool VoteWatermarks::may_commit(uint64_t current, uint64_t view) const {
    return view == current && view != UINT64_MAX && view >= voted &&
           view > committed && view > timed_out && view > floor;
}

VoteWatermarks VoteWatermarks::merge(const VoteWatermarks& other) const {
    return {std::max(voted, other.voted), std::max(committed, other.committed),
            std::max(timed_out, other.timed_out), std::max(floor, other.floor)};
}

std::optional<uint64_t> leader(uint64_t members, uint64_t tenure, uint64_t view) {
    if (!members) return std::nullopt;
    return view / std::max<uint64_t>(1, tenure) % members;
}

std::optional<Epoch> epoch(uint64_t length, uint64_t view) {
    if (!length) return std::nullopt;
    return Epoch{view ? (view - 1) / length : 0, view > 1 && (view - 1) % length == 0};
}

std::optional<uint64_t> after_timeout(uint64_t tenure, uint64_t length, uint64_t view) {
    if (view == UINT64_MAX) return std::nullopt;
    // V7 also tests zero tenure (single view) and disabled epoch boundaries.
    uint64_t skip = tenure ? tenure - view % tenure : 1;
    if (skip > UINT64_MAX - view) return view + 1;
    if (view && length) skip = std::min(skip, length - (view - 1) % length);
    return view + skip;
}

// B14 uses the gas recorded in the parent header, including deferred execution.
std::optional<Fee> next_fee(Fee fee, uint64_t used, uint64_t limit) {
    const auto target = limit / 2;
    if (!target || used > limit) return std::nullopt;
    if (used == target) return fee;
    const auto distance = used > target ? used - target : target - used;
    using boost::multiprecision::uint512_t;
    Fee delta = Fee(uint512_t(fee) * distance / target / 8);
    if (used < target) return fee - delta;
    if (!delta) delta = 1;
    if (fee > std::numeric_limits<Fee>::max() - delta) return std::nullopt;
    return fee + delta;
}
}
