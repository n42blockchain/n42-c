#pragma once
#include "../codec.hpp"
#include <array>
#include <istream>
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
using ForkVersion = std::array<unsigned char, 4>;
// What networks of the same preset set by themselves. The defaults are those of the presets.
struct Network {
    ForkVersion genesis, capella{3}, fulu{6}, gloas{7};
    uint64_t gloas_epoch; // UINT64_MAX when it isn't known.
    std::map<uint64_t, size_t> blobs; // The limit of each block, by the first epoch.
};
struct Schema : std::map<std::string, Type> { Network network; };
struct Value {
    Data bytes; // Basic values and packed sequences. Bitlists include the delimiter.
    std::vector<Value> children;
};
size_t bit_length(Bytes);
Schema schema(bool minimal, bool gloas);
Network read_network(std::istream& config, Network defaults);
Value decode(const Type&, Bytes);
Data encode(const Type&, const Value&);
Hash pair(const Hash&, const Hash&);
Hash root(const Type&, const Value&);
}
