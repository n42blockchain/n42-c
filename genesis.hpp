#pragma once
#include "codec.hpp"
#include <boost/json/object.hpp>
#include <optional>

namespace n42 {
// AM39 preimage from parsed config. Raw duplicate keys and BLS points need separate checks.
std::optional<codec::Hash> config_digest(const boost::json::object& config);
}
