#include "gas.hpp"
#include <algorithm>

namespace n42 {
std::optional<Gas> check_gas(const Transaction& tx, const Address& sender, Fee base_fee, bool osaka) {
    if (tx.fee < base_fee || tx.tip > tx.fee) return {};
    const Fee tip = std::min(tx.tip, Fee(tx.fee - base_fee));

    if (osaka) {
        if (tx.gas > 1 << 24 || (!tx.to && tx.data.size() > 49'152)) return {};
        uint64_t tokens = 0, slots = 0;
        for (auto byte : tx.data) tokens += byte ? 4 : 1;
        for (const auto& entry : tx.access) slots += entry.second.size();
        uint64_t intrinsic = 21'000 + 4 * tokens + 2'400 * tx.access.size() + 1'900 * slots + 25'000 * tx.authorizations.size();
        if (!tx.to) intrinsic += 32'000 + 2 * ((tx.data.size() + 31) / 32);
        const uint64_t floor = 21'000 + 10 * tokens;
        if (std::max(intrinsic, floor) > tx.gas) return {};
        return Gas{intrinsic, floor, base_fee + tip, tip};
    }

    // Amsterdam charges account access and value only when sending to another account.
    uint64_t base = minimum_tx_gas;
    if (!tx.to) base += 12'000;
    else if (*tx.to != sender) base += tx.value ? 9'000 : 3'000;

    const uint64_t accounts = tx.access.size();
    uint64_t slots = 0;
    for (const auto& entry : tx.access) slots += entry.second.size();
    const auto listed = 64 * (20 * accounts + 32 * slots);
    const auto floor = base + listed + 64 * tx.data.size();
    const auto available = std::min<uint64_t>(tx.gas, 1 << 24);
    if (floor > available) return {};

    uint64_t intrinsic = base + listed + 2'900 * accounts + 2'000 * slots +
                         7'816 * tx.authorizations.size();
    if (!tx.to) intrinsic += 2 * ((tx.data.size() + 31) / 32);
    for (auto byte : tx.data) intrinsic += byte ? 16 : 4;
    if (intrinsic > available) return {};
    return Gas{intrinsic, floor, base_fee + tip, tip};
}
}
