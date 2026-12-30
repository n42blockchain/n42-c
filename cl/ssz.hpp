#pragma once
#include "../codec.hpp"
#include <map>
#include <string>

namespace n42::cl {
using namespace codec;
enum Kind { scalar, boolean, vector, list_type, bits, bitlist, container };
struct Type {
    Kind kind;
    size_t limit;
    std::vector<const Type*> fields;
    bool progressive{};
    size_t fixed{}; // Zero marks a variable-size type.
};
using Schema = std::map<std::string, Type>;
struct Value {
    Data bytes; // Basic values and packed sequences. Bitlists include the delimiter.
    std::vector<Value> children;
};
size_t bit_length(Bytes);
Schema schema(bool minimal, bool gloas);
Value decode(const Type&, Bytes);
Data encode(const Type&, const Value&);
Hash pair(const Hash&, const Hash&);
Hash root(const Type&, const Value&);
}
