#pragma once
#include "ssz.hpp"

namespace n42::cl {
bool process_epoch_step(const Schema&, Value&, std::string_view);
}
