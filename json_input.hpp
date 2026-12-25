#pragma once
#include <boost/json/object.hpp>
#include <optional>
#include <string_view>

namespace n42 {
std::optional<boost::json::object> parse_genesis_json(std::string_view text);
}
