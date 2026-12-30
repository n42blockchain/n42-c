#pragma once
#include "ssz.hpp"

namespace n42::cl {
bool process_deposit_request(const Schema&, Value&, Value);
uint64_t proposer_index(const Schema&, Value&);
bool process_block_header(const Schema&, Value&, const Value&);
bool process_address_change(const Schema&, Value&, const Value&, std::array<unsigned char, 4>);
}
