#include "json_input.hpp"
#include <boost/json.hpp>

namespace n42 {
static size_t keys(const boost::json::value& value) {
    size_t count = 0;
    if (auto object = value.if_object()) {
        for (const auto& member : *object) count += 1 + keys(member.value());
    } else if (auto array = value.if_array()) {
        for (const auto& item : *array) count += keys(item);
    }
    return count;
}

std::optional<boost::json::object> parse_genesis_json(std::string_view text) {
    boost::system::error_code ec;
    auto value = boost::json::parse(text, ec);
    if (ec || !value.is_object()) return {};

    // In valid JSON each unquoted colon marks one key. Boost merges duplicate
    // decoded keys, so any loss of members also catches escaped duplicates.
    bool quoted = false;
    size_t count = 0;
    for (size_t i = 0; i < text.size(); ++i) {
        if (quoted && text[i] == '\\') ++i;
        else if (text[i] == '"') quoted = !quoted;
        else if (!quoted && text[i] == ':') ++count;
    }
    if (count != keys(value)) return {};
    return std::move(value.as_object());
}
}
