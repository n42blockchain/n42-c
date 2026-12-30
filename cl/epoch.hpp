#pragma once
#include "ssz.hpp"
#include <functional>
#include <set>

namespace n42::cl {
struct Votes;
uint64_t get(const Value&, size_t i = 0);
bool active(const std::vector<Value>&, uint64_t);
bool verify_vote(const Schema&, Value&, const Value&, std::vector<size_t>&);
bool verify_payload_vote(const Schema&, Value&, const Value&);
uint64_t equivocating_balance(const Schema&, Value&, const Value&, const Votes&);
// Mutate a working state only. Discard it on rejection or exception.
bool process_epoch_step(const Schema&, Value&, std::string_view);
enum class Verdict { valid, ignore, reject };
Verdict validate_exit(const Schema&, Value&, const Value&);
bool process_voluntary_exit(const Schema&, Value&, const Value&);
bool process_withdrawal_request(const Schema&, Value&, const Value&);
bool process_consolidation_request(const Schema&, Value&, const Value&);
bool process_builder_deposit_request(const Schema&, Value&, const Value&);
bool process_builder_exit_request(const Schema&, Value&, const Value&);
bool process_withdrawals(const Schema&, Value&, const Value&);
bool process_proposer_slashing(const Schema&, Value&, const Value&);
bool process_attester_slashing(const Schema&, Value&, const Value&, Votes&, bool apply = true);
using Engine = std::function<bool(const Value&)>;
bool process_execution_payload(const Schema&, Value&, const Value&, const Engine&);
bool process_sync_aggregate(const Schema&, Value&, const Value&);
bool process_payload_attestation(const Schema&, Value&, const Value&);
bool process_execution_payload_bid(const Schema&, Value&, const Value&);
bool process_parent_execution_payload(const Schema&, Value&, const Value&);
bool process_attestation(const Schema&, Value&, const Value&, uint64_t, Votes&);
std::array<Value, 4> reward_deltas(const Schema&, Value&);
bool advance_slots(const Schema&, Value&, uint64_t);
struct Votes {
    struct Message { uint64_t slot; Hash root; bool payload; };
    std::map<size_t, Message> latest;
    std::set<size_t> equivocating;
    void record(size_t id, Message vote, size_t period);
    void accept(const Votes& block, size_t period);
};
bool apply_block(const Schema&, Value&, const Value&, const Engine&, Votes&, bool upgraded = false);
bool verify_envelope(const Schema&, Value&, const Value&, const Engine&);
void upgrade(const Schema&, Value&);
}
