#include "pool.hpp"
#include "gas.hpp"
#include <algorithm>

namespace n42 {
using namespace codec;

namespace {
// Take the most a transaction can cost. A 256-bit value plus gas could overflow a single sum.
bool spend(Fee& left, const Transaction& tx) {
    const Fee gas = tx.fee * tx.gas + tx.blob_fee * (tx.blobs.size() * 131072);
    if (left < tx.value || left - tx.value < gas) return false;
    left -= tx.value + gas;
    return true;
}

bool raised(const Fee& old, const Fee& now) { return now > old && now * 10 >= old * 11; }

// Short lists can take several times the memory of their encoding.
size_t memory(const Transaction& tx, Bytes raw) {
    size_t size = 1024 + raw.size() + tx.data.size() + tx.falcon.size() + tx.authorizations.size() * (sizeof(Authorization) + sizeof(Address));
    for (const auto& entry : tx.access) size += sizeof(entry) + entry.second.size() * sizeof(Hash);
    return size;
}
}

PoolResult Pool::add(Bytes raw, const State& state, const Fee& base_fee, uint64_t number, uint64_t time) {
    using enum PoolResult;
    if (raw.size() > limits.longest) return too_long;
    // Gossip repeats most transactions. Recovering a signer costs far more than this hash.
    const auto hash = keccak(raw);
    if (places.contains(hash)) return known;
    auto tx = decode_transaction(raw, chain, limits.gas, limits.blobs, nullptr, {.newest = number >= limits.falcon_from ? 5 : 4});
    if (!tx) return invalid;
    if (tx->blob_fee >> 128 != 0) return balance; // Nobody has as much, and the cost would wrap around.
    if (!tx->chain) return no_chain; // AM19 refuses a block that has one.
    if (tx->gas > limits.gas_one) return too_much_gas;
    if (tx->authorizations.size() > limits.authorizations) return too_many_authorizations;
    const auto sender = recover_sender(*tx);
    if (!sender || (limits.amsterdam && !check_gas(*tx, *sender, 0, time < limits.amsterdam_from))) return invalid;
    const auto account = state(*sender);
    if (account.has_code) return has_code;
    if (tx->nonce < account.nonce) return used_nonce;
    const auto ahead = tx->nonce - account.nonce;
    if (ahead >= std::max(limits.ahead, limits.contiguous)) return too_far_ahead;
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
        const auto& queue = own->second;
        if (queue.reserved && known_nonce == account.nonce && !queue.behind.count && ahead == queue.active.count) {
            if (left < *queue.reserved) return balance;
            left -= *queue.reserved;
            before = ahead;
        } else for (auto it = entries.lower_bound(account.nonce); it != entries.end(); ++it) {
            if (it->first != tx->nonce && !spend(left, it->second.tx)) return balance;
            before += it->first < tx->nonce;
        }
    }
    if (ahead >= limits.ahead && before < ahead) return too_far_ahead;
    std::vector<Address> authorities;
    for (const auto& one : tx->authorizations) {
        const auto signer = recover_authority(one);
        if (signer == sender) return own_authorization;
        if (signer) authorities.push_back(*signer);
    }

    const Place place{*sender, tx->nonce};
    const auto size = memory(*tx, raw);
    std::vector<Removed> gone;
    if (auto old = remove(place)) gone.push_back(std::move(*old));
    insert({std::move(*tx), Data(raw.begin(), raw.end()), hash, place, size, next_age, std::move(authorities)}, account.nonce);
    senders.at(*sender).reserved = account.balance - left;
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
    while (places.size() > limits.count || total.bytes > limits.bytes) {
        if (limits.contiguous && senders.at(added.first).active.count > limits.ahead) return PoolResult::full;
        if (!drop_last(pays_least(base_fee))) return PoolResult::full;
    }
    return PoolResult::added;
}

bool Pool::too_many(const Address& sender) const {
    const auto& queue = senders.at(sender);
    const auto use = queue.active;
    return use.count > limits.count_each || use.bytes > limits.bytes_each ||
           queue.entries.size() > limits.count_each_in_all || queue.bytes > limits.bytes_each_in_all;
}

// A transaction pays the lower of its tip and its fee above the base fee, so the least payer
// heads one of the two orders at any base fee.
Address Pool::pays_least(const Fee& base_fee) const {
    const auto& [tip, tip_age, by_tip_place] = by_tip.begin()->first;
    const auto& [fee, fee_age, by_fee_place] = *by_fee.begin();
    const Fee same = tip + base_fee;
    return (fee < same || (fee == same && fee_age < tip_age) ? by_fee_place : by_tip_place).first;
}

void Pool::insert(Entry entry, uint64_t nonce) {
    const auto place = entry.place;
    const Rank rank{entry.tx.tip, entry.age, place};
    by_fee.emplace(entry.tx.fee, entry.age, place);
    places.emplace(entry.hash, place);
    total.bytes += entry.bytes;
    carriers += !entry.tx.authorizations.empty();
    auto& queue = senders[place.first];
    queue.bytes += entry.bytes;
    by_tip.emplace(rank, &queue.entries.emplace(place.second, std::move(entry)).first->second);
    if (queue.nonce == nonce && !queue.behind.count && place.second - nonce == queue.active.count) {
        ++queue.active.count;
        queue.active.bytes += queue.entries.at(place.second).bytes;
    } else count_gaps(queue, nonce);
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
    carriers -= !entry.tx.authorizations.empty();
    count_gaps(queue, nonce);
    if (queue.entries.empty()) senders.erase(own);
    by_tip.erase({entry.tx.tip, entry.age, place});
    by_fee.erase({entry.tx.fee, entry.age, place});
    places.erase(entry.hash);
    return Removed{std::move(entry), nonce};
}

void Pool::count_gaps(Queue& queue, uint64_t nonce) {
    queue.reserved.reset();
    queue.active = {};
    queue.nonce = nonce;
    behind.count -= queue.behind.count;
    behind.bytes -= queue.behind.bytes;
    queue.behind = {};
    auto next = nonce;
    for (auto it = queue.entries.lower_bound(nonce); it != queue.entries.end(); ++it) {
        ++queue.active.count;
        queue.active.bytes += it->second.bytes;
        if (it->first == next) ++next;
        else {
            ++queue.behind.count;
            queue.behind.bytes += it->second.bytes;
        }
    }
    behind.count += queue.behind.count;
    behind.bytes += queue.behind.bytes;
}

void Pool::Names::add(const Entry& entry) {
    senders.insert(entry.place.first);
    authorities.insert(entry.authorities.begin(), entry.authorities.end());
}

bool Pool::Names::sends(const Entry& entry) const {
    return std::ranges::any_of(entry.authorities, [&](const Address& a) { return senders.contains(a); });
}

// Anyone can carry an authorization again, so tips alone could shut out its signer forever. As in n42-ra, the
// senders that carry no other sender go first in every third block, then those nobody carries, then the earliest.
Pool::Names Pool::go_first(const std::vector<const Entry*>& chosen, uint64_t number) {
    Names all, first;
    for (const auto* entry : chosen) all.add(*entry);
    std::vector<std::tuple<bool, uint64_t, const Entry*>> sorted;
    for (const auto* entry : chosen)
        sorted.emplace_back(number % 3 == 0 ? all.sends(*entry) : number % 3 == 1 ? all.carries(*entry) : true,
                            ~entry->age, entry);
    std::ranges::sort(sorted);
    for (const auto& [later, came, entry] : sorted)
        if (!first.excludes(*entry)) first.add(*entry);
    return first;
}

std::vector<Data> Pool::pick(const State& state, uint64_t number, const Fee& base_fee, uint64_t gas,
                             size_t bytes, uint64_t blobs, const Fee& blob_fee) const {
    struct Turn { SenderState account; uint64_t gas_left; };
    std::map<Address, SenderState> accounts;
    auto select = [&](Names first, bool trial, uint64_t gas, size_t bytes, uint64_t blobs) {
        std::map<Address, Turn> turns;
        std::map<std::pair<Fee, uint64_t>, const Entry*> order; // Paid tip and age. The best is last.
        std::vector<const Entry*> chosen, aside;
        Names taken;
        uint64_t falcons = gas / falcon_share;
        // What has no room now has none later.
        auto has_room = [&](const Entry& entry) {
            return entry.tx.gas <= gas && entry.raw.size() + 9 <= bytes && entry.tx.blobs.size() <= blobs && (entry.tx.type != 5 || falcons); // Longest RLP prefix.
        };
        auto offer = [&](const Entry& entry) {
            if (entry.tx.fee >= base_fee && (entry.tx.blobs.empty() || entry.tx.blob_fee >= blob_fee) && has_room(entry))
                order.emplace(std::pair{std::min(entry.tx.tip, Fee(entry.tx.fee - base_fee)), entry.age}, &entry);
        };
        auto offer_next = [&](const Address& sender, uint64_t nonce) {
            const auto& entries = senders.at(sender).entries;
            if (auto it = entries.find(nonce); it != entries.end()) offer(it->second);
        };
        auto unseen = by_tip.rbegin();
        while (gas >= minimum_tx_gas) {
            // The tip bounds what an entry pays, so the rest of the index can wait while the best pays more.
            while (unseen != by_tip.rend() &&
                   (order.empty() || std::tie(std::get<0>(unseen->first), std::get<1>(unseen->first)) >
                                         std::tie(order.rbegin()->first.first, order.rbegin()->first.second)))
                offer(*unseen++->second);
            if (order.empty()) {
                if (aside.empty()) break;
                first = {};
                for (const auto* entry : aside) offer(*entry);
                aside.clear();
                continue;
            }
            const auto& entry = *order.extract(std::prev(order.end())).mapped();
            const auto& sender = entry.place.first;
            if (!has_room(entry)) continue;
            auto turn = turns.find(sender);
            if (turn == turns.end()) {
                auto known = accounts.find(sender);
                if (known == accounts.end()) known = accounts.emplace(sender, state(sender)).first;
                turns.emplace(sender, Turn{known->second, limits.gas_one});
                offer_next(sender, known->second.nonce);
                continue;
            }
            auto& [account, gas_left] = turn->second;
            if (first.excludes(entry)) {
                aside.push_back(&entry);
                continue;
            }
            // AM19 counts the worst-case cost from the state before the block. A later nonce is offered again in turn.
            if (entry.tx.gas > gas_left || (!trial && taken.excludes(entry)) || !account.reserve(entry.tx)) continue;
            gas -= entry.tx.gas;
            gas_left -= entry.tx.gas;
            bytes -= entry.raw.size() + 9;
            blobs -= entry.tx.blobs.size();
            falcons -= entry.tx.type == 5;
            if (carriers) taken.add(entry);
            chosen.push_back(&entry);
            offer_next(sender, account.nonce);
        }
        return chosen;
    };
    // Only entries that would all be chosen by their tips can keep each other out.
    auto chosen = select({}, carriers, gas, bytes, blobs);
    if (carriers) chosen = select(go_first(chosen, number), false, gas, bytes, blobs);
    std::vector<Data> raw;
    for (const auto* entry : chosen) raw.push_back(entry->raw);
    return raw;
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

std::vector<Pool::Listed> Pool::list(size_t count, size_t bytes) const {
    std::vector<Listed> out;
    for (auto it = by_tip.rbegin(); it != by_tip.rend() && out.size() < count && it->second->raw.size() <= bytes; ++it) {
        const auto& entry = *it->second;
        const auto& [sender, nonce] = entry.place;
        bytes -= entry.raw.size();
        out.push_back({&entry.raw, sender, nonce, nonce < next_nonce(sender)});
    }
    return out;
}
}
