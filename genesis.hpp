#pragma once
#include "codec.hpp"
#include <boost/json/object.hpp>
#include <optional>

namespace n42 {
// AM39 preimage from parsed config. Use parse_genesis_json first to reject duplicate keys.
std::optional<codec::Hash> config_digest(const boost::json::object& config);
// The next two are for a config with a digest.
// Blocks follow Osaka from the first time on and Amsterdam from the second. Those before the first aren't supported.
struct ForkTimes { uint64_t osaka{}, amsterdam{}; };
ForkTimes fork_times(const boost::json::object& config);
// The first block that may have Falcon transactions. Without the key none may.
uint64_t falcon_from(const boost::json::object& config);
}
