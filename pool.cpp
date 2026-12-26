#include "pool.hpp"
#include "gas.hpp"
#include <algorithm>

namespace n42 {
using namespace codec;

namespace {
// Take the most a transaction can cost. A 256-bit value plus gas could overflow a single sum.
bool spend(Fee& left, const Transaction& tx) {
    const Fee gas = tx.fee * tx.gas;
    if (left < tx.value || left - tx.value < gas) return false;
    left -= tx.value + gas;
    return true;
}

bool raised(const Fee& old, const Fee& now) { return now > old && now * 10 >= old * 11; }

// Short lists can take several times the memory of their encoding.
size_t memory(const Transaction& tx, Bytes raw) {
    size_t size = 1024 + raw.size() + tx.data.size() + tx.authorizations.size() * sizeof(Authorization);
    for (const auto& entry : tx.access) size += sizeof(entry) + entry.second.size() * sizeof(Hash);
    return size;
}
}

PoolResult Pool::add(Bytes raw, const State& state, const Fee& base_fee) {
    using enum PoolResult;
    if (raw.size() > limits.longest) return too_long;
    // Gossip repeats most transactions. Recovering a signer costs far more than this hash.
    const auto hash = keccak(raw);
    if (places.contains(hash)) return known;
    auto tx = decode_transaction(raw, chain, limits.gas);
    if (!tx) return invalid;
    if (!tx->chain) return no_chain; // AM19 refuses a block that has one.
    if (tx->gas > limits.gas_one) return too_much_gas;
    if (tx->authorizations.size() > limits.authorizations) return too_many_authorizations;
    const auto sender = recover_sender(*tx);
    if (!sender || !check_gas(*tx, *sender, 0)) return invalid;
    const auto account = state(*sender);
    if (account.has_code) return has_code;
    if (tx->nonce < account.nonce) return used_nonce;
    const auto ahead = tx->nonce - account.nonce;
    if (ahead >= limits.ahead) return too_far_ahead;
    if (tx->tip < limits.least_tip || tx->fee < base_fee * limits.least_fee / 100) return too_cheap;

    // The balance must cover the sender's whole queue. Lower nonces already ran in blocks that are not final.
    Fee left = account.balance;
    if (!spend(left, *tx)) return balance;
    uint64_t before = 0;
    const auto own = senders.find(*sender);
    const auto known_nonce = own == senders.end() ? account.nonce : own->second.nonce;
    if (own != senders.end()) {
        const auto& entries = own->second.entries;
        if (auto old = entries.find(tx->nonce); old != entries.end() &&
            (!raised(old->second.tx.tip, tx->tip) || !raised(old->second.tx.fee, tx->fee))) return not_raised;
        for (auto it = entries.lower_bound(account.nonce); it != entries.end(); ++it) {
            if (it->first != tx->nonce && !spend(left, it->second.tx)) return balance;
            before += it->first < tx->nonce;
        }
    }
    for (const auto& one : tx->authorizations)
        if (recover_authority(one) == sender) return own_authorization;

    const Place place{*sender, tx->nonce};
    const auto size = memory(*tx, raw);
    std::vector<Removed> gone;
    if (auto old = remove(place)) gone.push_back(std::move(*old));
    insert({std::move(*tx), Data(raw.begin(), raw.end()), hash, place, size, next_age}, account.nonce);
    // An entry behind a gap may never run, whatever it offers.
    const bool gaps = before < ahead && (behind.count > limits.count / 2 || behind.bytes > limits.bytes / 2);
    const auto result = gaps ? gap : make_room(place, base_fee, gone);
    if (result != added) {
        remove(place);
        for (auto& [entry, nonce] : gone) insert(std::move(entry), nonce);
        if (auto it = senders.find(*sender); it != senders.end()) count_gaps(it->second, known_nonce);
        return result;
    }
    --next_age;
    return added;
}

// Drop only the highest nonce of a sender, so eviction never creates a gap.
PoolResult Pool::make_room(const Place& added, const Fee& base_fee, std::vector<Removed>& gone) {
    auto drop_last = [&](const Address& sender) {
        const Place last{sender, senders.at(sender).entries.rbegin()->first};
        if (last == added) return false;
        gone.push_back(std::move(*remove(last)));
        return true;
    };
    while (too_many(added.first))
        if (!drop_last(added.first)) return PoolResult::sender_full;
    while (places.size() > limits.count || total.bytes > limits.bytes)
        if (!drop_last(pays_least(base_fee))) return PoolResult::full;
    return PoolResult::added;
}

bool Pool::too_many(const Address& sender) const {
    const auto& queue = senders.at(sender);
    Use use;
    for (auto it = queue.entries.lower_bound(queue.nonce); it != queue.entries.end(); ++it) {
        ++use.count;
        use.bytes += it->second.bytes;
    }
    return use.count > limits.count_each || use.bytes > limits.bytes_each ||
           queue.entries.size() > limits.count_each_in_all || queue.bytes > limits.bytes_each_in_all;
}

// A transaction pays the lower of its tip and its fee above the base fee, so the least payer
// heads one of the two orders at any base fee.
Address Pool::pays_least(const Fee& base_fee) const {
    const auto& [tip, tip_age, by_tip_place] = *by_tip.begin();
    const auto& [fee, fee_age, by_fee_place] = *by_fee.begin();
    const Fee same = tip + base_fee;
    return (fee < same || (fee == same && fee_age < tip_age) ? by_fee_place : by_tip_place).first;
}

void Pool::insert(Entry entry, uint64_t nonce) {
    const auto place = entry.place;
    by_tip.emplace(entry.tx.tip, entry.age, place);
    by_fee.emplace(entry.tx.fee, entry.age, place);
    places.emplace(entry.hash, place);
    total.bytes += entry.bytes;
    auto& queue = senders[place.first];
    queue.bytes += entry.bytes;
    queue.entries.emplace(place.second, std::move(entry));
    count_gaps(queue, nonce);
}

std::optional<Pool::Removed> Pool::remove(Place place) {
    const auto own = senders.find(place.first);
    if (own == senders.end()) return {};
    auto& queue = own->second;
    auto node = queue.entries.extract(place.second);
    if (node.empty()) return {};
    auto& entry = node.mapped();
    const auto nonce = queue.nonce;
    queue.bytes -= entry.bytes;
    total.bytes -= entry.bytes;
    count_gaps(queue, nonce);
    if (queue.entries.empty()) senders.erase(own);
    by_tip.erase({entry.tx.tip, entry.age, place});
    by_fee.erase({entry.tx.fee, entry.age, place});
    places.erase(entry.hash);
    return Removed{std::move(entry), nonce};
}

void Pool::count_gaps(Queue& queue, uint64_t nonce) {
    queue.nonce = nonce;
    behind.count -= queue.behind.count;
    behind.bytes -= queue.behind.bytes;
    queue.behind = {};
    auto next = nonce;
    for (auto it = queue.entries.lower_bound(nonce); it != queue.entries.end(); ++it) {
        if (it->first == next) ++next;
        else {
            ++queue.behind.count;
            queue.behind.bytes += it->second.bytes;
        }
    }
    behind.count += queue.behind.count;
    behind.bytes += queue.behind.bytes;
}

std::vector<Data> Pool::pick(const State& state, const Fee& base_fee, uint64_t gas, size_t bytes) const {
    struct Next { const Entry* entry; uint64_t gas_left; };
    std::map<Address, SenderState> accounts;
    std::map<std::pair<Fee, Hash>, Next> order; // The complement puts the highest tip first.
    auto offer = [&](const Queue& queue, uint64_t nonce, uint64_t gas_left) {
        const auto it = queue.entries.find(nonce);
        if (it == queue.entries.end() || it->second.tx.fee < base_fee || it->second.tx.gas > gas_left) return;
        const auto& tx = it->second.tx;
        const Fee tip = std::min(tx.tip, Fee(tx.fee - base_fee));
        order.emplace(std::pair{~tip, it->second.hash}, Next{&it->second, gas_left - tx.gas});
    };
    for (const auto& [sender, queue] : senders) {
        const auto& account = accounts[sender] = state(sender);
        if (!account.has_code) offer(queue, account.nonce, limits.gas_one);
    }
    // The voters' rule: worst-case cost from the state before the block, and no authority that also sends.
    InclusionState selected;
    std::vector<Data> chosen;
    while (!order.empty()) {
        const auto [entry, gas_left] = order.extract(order.begin()).mapped();
        const auto size = entry->raw.size() + 9; // Longest RLP prefix.
        const auto& [sender, nonce] = entry->place;
        if (entry->tx.gas > gas || size > bytes || !selected.reserve(entry->tx, sender, accounts.at(sender))) continue;
        gas -= entry->tx.gas;
        bytes -= size;
        chosen.push_back(entry->raw);
        offer(senders.at(sender), nonce + 1, gas_left);
    }
    return chosen;
}

void Pool::advance(Changes changed) {
    for (const auto& [sender, account] : changed) {
        const auto own = senders.find(sender);
        if (own == senders.end()) continue;
        Fee left = account.balance;
        bool covered = !account.has_code;
        std::vector<Place> gone;
        for (const auto& [nonce, entry] : own->second.entries) {
            if (nonce >= account.nonce) covered = covered && spend(left, entry.tx);
            if (nonce < account.nonce || !covered) gone.emplace_back(sender, nonce);
        }
        // The state given to add can be ahead of the last final block.
        const auto nonce = std::max(own->second.nonce, account.nonce);
        for (const auto& place : gone) remove(place);
        if (auto it = senders.find(sender); it != senders.end()) count_gaps(it->second, nonce);
    }
}

bool Pool::erase(const Hash& hash) {
    const auto it = places.find(hash);
    return it != places.end() && remove(it->second);
}

const Data* Pool::find(const Hash& hash) const {
    const auto it = places.find(hash);
    return it == places.end() ? nullptr : &senders.at(it->second.first).entries.at(it->second.second).raw;
}

std::optional<uint64_t> Pool::next_nonce(const Address& sender) const {
    const auto own = senders.find(sender);
    if (own == senders.end()) return {};
    auto next = own->second.nonce;
    while (own->second.entries.contains(next)) ++next;
    return next;
}
}
