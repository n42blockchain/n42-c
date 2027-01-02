#pragma once
#include "epoch.hpp"
#include <memory>

namespace n42::cl {
// Both presets assign one column per custody group.
constexpr size_t custody_group_count = 128;
std::set<size_t> custody_groups(Hash little_endian_node_id, size_t count);

bool matches_envelope(const Schema&, const Hash& id, const Value& block, const Value& envelope);
Verdict verify_columns(const Schema&, const Hash& id, std::span<const Value> columns,
                       const Value* bid, const std::set<size_t>& samples);

struct Choice {
    enum Status { empty, full, pending };
    struct Node {
        Hash id;
        Status status = pending;
        auto operator<=>(const Node&) const = default;
    };
    struct Checkpoint {
        uint64_t epoch;
        Hash id;
        auto operator<=>(const Checkpoint&) const = default;
    };
    struct Entry {
        Value state;
        Node parent;
        uint64_t slot, proposer, pulled;
        bool ptc_timely, verified{};
        std::vector<int> presence, availability;
        bool late{};
        bool notify(const Value& data, const Value& ptc, const Value& voters, bool aggregate);
    };

    const Schema& types;
    size_t slots = types.at("ProposerLookahead").limit / 2;
    bool gloas = types.at("BeaconState").progressive;
    // The rules from the Gloas epoch on, when a Fulu network has one. Each block keeps to those of its slot.
    std::shared_ptr<const Schema> later = next_rules(types);
    uint64_t fork_slot = gloas ? 0 : later ? types.network.gloas_epoch * slots : UINT64_MAX;
    bool modern(uint64_t slot) const { return gloas || (later && slot >= fork_slot); }
    const Schema& rules(uint64_t slot) const { return gloas || !modern(slot) ? types : *later; }
    const Schema& rules_of(const Value& state) const { return rules(get(state.children[2])); }
    uint64_t duration = slots == 8 ? 6 : 12;
    uint64_t genesis, time, disable_slashings;
    Hash anchor, boost{};
    Checkpoint justified, finalized, best_justified, best_finalized;
    std::map<Hash, Entry> blocks;
    std::map<Checkpoint, Value> advanced;
    Votes votes;
    std::map<std::pair<uint64_t, Hash>, Value> preferences;
    std::set<std::pair<uint64_t, uint64_t>> proposer_slots;
    // Of the payload of each block, absent while validation is pending. From Gloas on a block without its payload
    // stays good, and only what was built on the payload falls with it.
    std::map<Hash, bool> payload_validity;
    std::set<std::pair<uint64_t, uint64_t>> attester_epochs, aggregator_epochs;
    std::map<std::pair<Hash, Data>, std::vector<Data>> aggregates;
    Verdict attestation_gossip(const Value&, uint64_t time_ms, uint64_t disparity, std::optional<uint64_t> subnet);
    std::map<uint64_t, size_t> blob_schedule = types.network.blobs;
    size_t max_blobs(uint64_t at) const;
    std::set<size_t> samples;
    std::map<Hash, Value> column_headers;
    std::set<std::tuple<uint64_t, uint64_t, uint64_t>> fulu_columns;
    std::set<std::pair<Hash, uint64_t>> gloas_columns;
    Verdict column_gossip(const Value&, uint64_t time_ms, uint64_t skew, uint64_t subnet_or_column,
                          const Value* group);
    Verdict block_gossip(const Value&, uint64_t time_ms, uint64_t disparity);
    std::map<Hash, uint64_t> blocks_without_state;
    std::map<Hash, uint64_t> payload_gas_limits;
    std::map<Hash, Value> builder_exits;
    struct Bids {
        uint64_t best{};
        std::map<uint64_t, uint64_t> counts;
    };
    std::map<std::tuple<uint64_t, Hash, Hash>, Bids> bids;
    Verdict bid_gossip(const Value&, uint64_t time_ms, uint64_t disparity, uint64_t due_ms);
    std::set<std::pair<uint64_t, uint64_t>> payload_voters;
    std::set<std::pair<Hash, uint64_t>> seen_envelopes;
    Verdict envelope_gossip(const Value&);
    Verdict payload_gossip(const Value&, uint64_t time_ms, uint64_t disparity, uint64_t fork_epoch);
    Verdict preference(const Value&, uint64_t time_ms, uint64_t disparity, uint64_t fork_epoch, ForkVersion version);

    Choice(const Schema&, Value state, const Value& block, uint64_t disable_slashings);
    uint64_t slot() const { return (time - genesis) / duration; }
    std::array<unsigned char, 4> fork_digest(uint64_t epoch) const;
    const Schema& response_types(std::array<unsigned char, 4> digest) const;
    Data local_status(uint64_t now);
    bool compatible(Bytes local, Bytes remote) const;
    void tick(uint64_t seconds);
    void prune(); // Lets go of all that the finalized block has decided.
    // Neither block nor envelope distinguishes pending from invalid. Live importers must
    // use verify_columns: keep and retry on ignore, drop the peer on reject.
    bool block(const Value&, const Engine&, std::span<const Value> columns = {});
    enum class PayloadStatus { syncing, valid, invalid };
    bool sync_block(const Value&, PayloadStatus, std::optional<Hash> latest_valid, std::span<const Value> columns = {});
    // What the execution client says of the payload of a block that is here.
    void judge(const Hash& id, PayloadStatus, std::optional<Hash> latest_valid);
    bool envelope(const Value&, const Engine&, std::span<const Value> columns = {});
    bool attestation(const Value&);
    bool slashing(const Value&);
    bool payload_vote(const Value&);
    Node head(std::map<Node, uint64_t>* leaves = nullptr);

    bool advance(Value& state, uint64_t slot) const; // Over the fork too.
    Hash payload_block(Node) const; // The last block on the branch whose payload belongs to it.
    Hash payload_hash(Node) const; // The execution block hash of that payload.
    bool invalid(Node) const; // Stands on a payload that the execution client refused.

private:
    static std::shared_ptr<const Schema> next_rules(const Schema&);
    Value& signer(uint64_t slot);
    void mark_valid(Hash);
    void invalidate(const Hash& id, const Hash& parent, std::optional<Hash> latest_valid);
    bool valid_vote(const Value&) const;
    Value& checkpoint(Checkpoint);
    Node ancestor(Node, uint64_t) const;
    void update(Checkpoint, Checkpoint);
};

using MessageId = std::array<unsigned char, 20>;
MessageId gossip_id(std::string_view topic, Bytes data, bool valid_snappy);
struct Gossip {
    Choice& store;
    std::array<unsigned char, 4> digest;
    OperationGossip operations;
    std::vector<std::string> topics;
    std::set<MessageId> seen;
    std::function<void(std::string_view name, Value)> accepted; // Gets the valid blocks, envelopes, votes and attester slashings.
    std::function<void(std::string_view name, Value)> early; // Gets ignored blocks and envelopes, which may only lack what is under them.
    Gossip(Choice&, std::array<unsigned char, 4> digest);
    Verdict check(std::string_view topic, Bytes packet, uint64_t time_ms);
};
}
