#pragma once
#include "ssz.hpp"

namespace n42::cl {
bool process_epoch_step(const Schema&, Value&, std::string_view);
bool process_voluntary_exit(const Schema&, Value&, const Value&);
bool process_withdrawal_request(const Schema&, Value&, const Value&);
}
