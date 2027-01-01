#pragma once
#include "inclusion.hpp"
#include <functional>

namespace n42 {
// Defaults follow n42-ra's pool.
struct PoolLimits {
    uint64_t gas; // Gas limit of the chain's blocks.
    uint64_t gas_one = 1 << 25; // Declared gas of one transaction, and of one sender in a block.
    size_t longest = 540'000, authorizations = 128;
    bool blobs = false; // Whether blob transactions are taken, without the blobs.
    bool amsterdam = true; // Whether to check the least gas as Amsterdam has it. The caller checks that of another fork.
    uint64_t ahead = 64; // Distinct nonces from the account's next one.
    uint64_t contiguous = 0; // A longer window only for a gapless run.
    // Bytes approximate memory use, which exceeds the encoded size.
    size_t count = 65'536, bytes = 256 << 20;
    // One sender from the account's next nonce, then including blocks that are not final.
    size_t count_each = 64, bytes_each = 4 << 20;
    size_t count_each_in_all = 256, bytes_each_in_all = 16 << 20;
    uint64_t least_tip = 1'000'000;
    unsigned least_fee = 50; // Percent of the base fee.
    uint64_t amsterdam_from = 0; // Blocks before this time have Osaka's least gas.
    uint64_t falcon_from = UINT64_MAX; // The first block that may have Falcon transactions.
};

inline constexpr PoolLimits ethereum_pool{.gas = INT64_MAX, .blobs = true, .amsterdam = false,
                                          .contiguous = 2048, .count_each = 2048, .count_each_in_all = 2048, .least_tip = 0};

enum class PoolResult {
    added, too_long, known, invalid, no_chain, has_code, used_nonce, too_far_ahead, too_cheap, too_much_gas,
    too_many_authorizations, own_authorization, balance, not_raised, gap, sender_full, full
};
inline constexpr const char* pool_reasons[] = {
    "", "transaction too long", "already known", "invalid transaction", "transaction names no chain",
    "sender has code", "nonce too low", "nonce too high", "transaction underpriced", "gas limit too high",
    "too many authorizations", "authorization by the sender", "insufficient funds for gas * price + value",
    "replacement transaction underpriced", "too many transactions behind nonce gaps",
    "too many transactions from this sender", "transaction pool is full"};

// Pending transactions without IO, clock or threads. The caller supplies the state and base fee.
class Pool {
public:
    using State = std::function<SenderState(const Address&)>;
    using Changes = std::span<const std::pair<Address, SenderState>>;

    Pool(uint64_t chain, PoolLimits limits) : chain(chain), limits(limits) {}

    // State after the last block, final or not, and the next block's base fee, number and time. A refusal changes nothing.
    PoolResult add(codec::Bytes raw, const State& state, const Fee& base_fee, uint64_t number = 0,
                   uint64_t time = UINT64_MAX);

    // Best tips first within the block's declared gas and bytes, then earlier arrivals. The state precedes the block
    // on any branch. The block number rotates who goes first when an authority also sends.
    std::vector<codec::Data> pick(const State& state, uint64_t number, const Fee& base_fee, uint64_t gas,
                                  size_t bytes, uint64_t blobs = 0, const Fee& blob_fee = 0) const;

    // Call only for final blocks, with the accounts they changed. Entries of replaced blocks are still here.
    void advance(Changes changed);
    bool erase(const codec::Hash& hash);

    const codec::Data* find(const codec::Hash& hash) const;
    // The nonce after the sender's gapless run. Empty when nothing of the sender waits.
    std::optional<uint64_t> next_nonce(const Address& sender) const;
    struct Listed {
        const codec::Data* raw;
        Address sender;
        uint64_t nonce;
        bool ready; // Not behind a nonce gap.
    };
    // Best tips first, up to a count and to their encoded bytes together.
    std::vector<Listed> list(size_t count, size_t bytes) const;
    size_t behind_gaps() const { return behind.count; }
    size_t size() const { return places.size(); }
    size_t bytes() const { return total.bytes; }

private:
    using Place = std::pair<Address, uint64_t>;
    using Rank = std::tuple<Fee, uint64_t, Place>; // Price, age, place. Later arrivals have a lower age.
    struct Use { size_t count{}, bytes{}; };
    struct Entry {
        Transaction tx;
        codec::Data raw;
        codec::Hash hash;
        Place place;
        size_t bytes;
        uint64_t age;
        std::vector<Address> authorities;
    };
    // Senders and authorities of chosen entries. AM19 forbids an address in both.
    struct Names {
        std::set<Address> senders, authorities;
        void add(const Entry& entry);
        bool sends(const Entry& entry) const; // An authority of the entry sends.
        bool carries(const Entry& entry) const { return authorities.contains(entry.place.first); }
        bool excludes(const Entry& entry) const { return sends(entry) || carries(entry); }
    };
    struct Queue {
        std::map<uint64_t, Entry> entries;
        uint64_t nonce{};
        size_t bytes{};
        Use behind, active;
        std::optional<Fee> reserved;
    };
    using Removed = std::pair<Entry, uint64_t>; // The entry and its sender's known account nonce.

    uint64_t chain;
    PoolLimits limits;
    std::map<Address, Queue> senders;
    std::map<codec::Hash, Place> places;
    std::map<Rank, const Entry*> by_tip;
    std::set<Rank> by_fee;
    Use total, behind; // Behind a nonce gap.
    uint64_t next_age = UINT64_MAX;
    size_t carriers = 0; // Entries with authorizations.

    static Names go_first(const std::vector<const Entry*>& chosen, uint64_t number);
    void insert(Entry entry, uint64_t nonce);
    std::optional<Removed> remove(Place place);
    void count_gaps(Queue& queue, uint64_t nonce);
    bool too_many(const Address& sender) const;
    Address pays_least(const Fee& base_fee) const;
    PoolResult make_room(const Place& added, const Fee& base_fee, std::vector<Removed>& gone);
};
}
