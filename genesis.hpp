#pragma once
#include "codec.hpp"
#include <boost/json/object.hpp>
#include <optional>

namespace n42 {
// AM39 preimage from parsed config. Use parse_genesis_json first to reject duplicate keys.
std::optional<codec::Hash> config_digest(const boost::json::object& config);
// The first block that may have Falcon transactions, of a config with a digest. Without the key none may.
uint64_t falcon_from(const boost::json::object& config);
}
