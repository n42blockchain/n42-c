#include "json_input.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>

using n42::parse_genesis_json;

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    for (auto name : {"plain.json", "refused/bound-duplicate_key.json",
                      "refused/bound-duplicate_alloc_key.json"}) {
        std::ifstream file(std::filesystem::path(argv[1]) / name);
        if (!file) return 1;
        std::string text(std::istreambuf_iterator<char>(file), {});
        if (parse_genesis_json(text).has_value() != (name == std::string_view("plain.json"))) {
            std::cerr << name << '\n';
            return 1;
        }
    }
    for (auto text : {R"({"k":1,"\u006b":2})", R"({"a":[{"k":0,"k":0}]})",
                      R"({"a":{"\uD83D\uDE00":{},"😀":[]}})", R"({"x":{"lost":1},"x":0})",
                      "[]", "{}{}", R"({"a":1,})", R"({"x":"\uD800"})"})
        if (parse_genesis_json(text)) return 1;

    auto valid = parse_genesis_json(R"({"a:b":"\\\":","b":[{"k":1},{"k":2}],"c":"\\"})");
    return !valid || valid->at("b").as_array().size() != 2;
}
