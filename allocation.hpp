#pragma once
#include "state.hpp"
#include "profile1.hpp"
#include <boost/json.hpp>

namespace n42 {
Fee quantity(const boost::json::value& value);
std::optional<StateTree> allocation_state(const boost::json::object& alloc);
std::optional<codec::Hash> allocation_root(const boost::json::object& alloc);
}
