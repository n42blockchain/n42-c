#pragma once
#include "ssz.hpp"
#include <functional>
#include <set>
#include <tuple>

namespace n42::cl {
struct Votes;
uint64_t get(const Value&, size_t i = 0);
bool active(const std::vector<Value>&, uint64_t);
bool verify_vote(const Schema&, Value&, const Value&, std::vector<size_t>&, std::optional<uint64_t> subnet = {},
                 const Value* signed_proof = nullptr);
bool verify_payload_vote(const Schema&, Value&, const Value&);
uint64_t equivocating_balance(const Schema&, Value&, const Value&, const Votes&);
// Mutate a working state only. Discard it on rejection or exception.
bool process_epoch_step(const Schema&, Value&, std::string_view);
enum class Verdict { valid, ignore, reject };
bool current_slot(uint64_t slot, uint64_t genesis_ms, uint64_t time_ms, uint64_t slot_ms, uint64_t disparity);
using ForkVersion = std::array<unsigned char, 4>;
struct SyncGossip {
    std::optional<ForkVersion> next_version;
    uint64_t next_epoch{};
    std::set<std::tuple<bool, uint64_t, uint64_t, uint64_t>> seen;
    std::map<std::tuple<uint64_t, Data, uint64_t>, std::vector<Data>> contributions;
    Verdict check(const Schema&, Value&, const Value&, bool aggregate, uint64_t subnet,
                  uint64_t time_ms, uint64_t slot_ms, uint64_t disparity);
};
struct OperationGossip {
    enum Kind { proposer, attester, exiting, address };
    std::set<uint64_t> seen[4];
    Verdict check(const Schema&, Value&, const Value&, Kind, uint64_t time_ms, uint64_t slot_ms,
                  uint64_t disparity, uint64_t disable_slashings);
};
bool process_voluntary_exit(const Schema&, Value&, const Value&);
bool process_withdrawal_request(const Schema&, Value&, const Value&);
bool process_consolidation_request(const Schema&, Value&, const Value&);
bool process_builder_deposit_request(const Schema&, Value&, const Value&);
bool process_builder_exit_request(const Schema&, Value&, const Value&);
bool process_withdrawals(const Schema&, Value&, const Value&);
bool process_proposer_slashing(const Schema&, Value&, const Value&);
bool process_attester_slashing(const Schema&, Value&, const Value&, Votes&, bool apply = true);
using Engine = std::function<bool(const Value&)>;
bool process_execution_payload(const Schema&, Value&, const Value&, const Engine&, std::optional<size_t> limit = {});
bool process_sync_aggregate(const Schema&, Value&, const Value&);
bool process_payload_attestation(const Schema&, Value&, const Value&);
size_t blob_limit(bool minimal, uint64_t epoch);
Verdict validate_builder_bid(const Schema&, Value&, const Value&, uint64_t count, const Value* exits);
bool process_execution_payload_bid(const Schema&, Value&, const Value&, std::optional<size_t> limit = {});
bool process_parent_execution_payload(const Schema&, Value&, const Value&);
bool process_attestation(const Schema&, Value&, const Value&, uint64_t, Votes*);
std::array<Value, 4> reward_deltas(const Schema&, Value&);
bool advance_slots(const Schema&, Value&, uint64_t);
struct Votes {
    struct Message { uint64_t slot; Hash root; bool payload; };
    std::map<size_t, Message> latest;
    std::set<size_t> equivocating;
    void record(size_t id, Message vote, size_t period);
    void accept(const Votes& block, size_t period);
};
bool verify_block_signature(const Schema&, Value&, const Value&, bool header = false);
bool apply_block(const Schema&, Value&, const Value&, const Engine&, Votes&, bool upgraded = false,
                 const std::function<bool(const Value&)>& count_vote = {}, std::optional<size_t> limit = {});
bool execution_hash_matches(const Schema&, const Value&);
bool verify_envelope(const Schema&, Value&, const Value&, const Engine&);
void upgrade(const Schema&, Value&);
}
