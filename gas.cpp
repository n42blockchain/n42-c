#include "gas.hpp"
#include <algorithm>

namespace n42 {
std::optional<Gas> check_gas(const Transaction& tx, const Address& sender, Fee base_fee) {
    if (tx.fee < base_fee || tx.tip > tx.fee) return {};
    const Fee tip = std::min(tx.tip, Fee(tx.fee - base_fee));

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
