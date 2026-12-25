#pragma once
#include "codec.hpp"
#include <boost/json/object.hpp>
#include <optional>

namespace n42 {
// AM39 preimage from parsed config. Use parse_genesis_json first to reject duplicate keys.
std::optional<codec::Hash> config_digest(const boost::json::object& config);
}
