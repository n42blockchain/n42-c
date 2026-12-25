#pragma once
#include "codec.hpp"
#include <boost/json/object.hpp>
#include <optional>

namespace n42 {
// Encode the AM39-bound genesis header from a parsed, duplicate-free document.
std::optional<codec::Data> block_zero(const boost::json::object& genesis);
}
