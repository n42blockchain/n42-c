#pragma once
#include "ssz.hpp"
#include <functional>

namespace n42::cl {
bool process_epoch_step(const Schema&, Value&, std::string_view);
bool process_voluntary_exit(const Schema&, Value&, const Value&);
bool process_withdrawal_request(const Schema&, Value&, const Value&);
bool process_consolidation_request(const Schema&, Value&, const Value&);
bool process_builder_deposit_request(const Schema&, Value&, const Value&);
bool process_builder_exit_request(const Schema&, Value&, const Value&);
bool process_withdrawals(const Schema&, Value&, const Value&);
bool process_proposer_slashing(const Schema&, Value&, const Value&);
bool process_attester_slashing(const Schema&, Value&, const Value&);
using Engine = std::function<bool(const Value& body)>;
bool process_execution_payload(const Schema&, Value&, const Value&, const Engine&);
bool process_sync_aggregate(const Schema&, Value&, const Value&);
bool process_payload_attestation(const Schema&, Value&, const Value&);
bool process_execution_payload_bid(const Schema&, Value&, const Value&);
bool process_parent_execution_payload(const Schema&, Value&, const Value&);
bool process_attestation(const Schema&, Value&, const Value&, uint64_t);
std::array<Value, 4> reward_deltas(const Schema&, Value&);
}
