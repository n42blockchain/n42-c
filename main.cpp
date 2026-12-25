#include "block_zero.hpp"
#include "header.hpp"
#include "json_input.hpp"
#include <boost/algorithm/hex.hpp>
#include <fstream>
#include <iostream>
#include <iterator>

static std::string hex(std::span<const unsigned char> bytes) {
    std::string out = "0x";
    boost::algorithm::hex_lower(bytes.begin(), bytes.end(), std::back_inserter(out));
    return out;
}

int main(int argc, char** argv) try {
    if (argc != 3 || std::string_view(argv[1]) != "genesis") {
        std::cerr << "Usage: n42-c genesis FILE\n";
        return 2;
    }
    std::ifstream file(argv[2], std::ios::binary);
    if (!file) {
        std::cerr << "Cannot open genesis file\n";
        return 1;
    }
    const std::string text(std::istreambuf_iterator<char>{file}, {});
    auto genesis = n42::parse_genesis_json(text);
    auto bytes = genesis ? n42::block_zero(*genesis) : std::nullopt;
    auto header = bytes ? n42::decode_header(*bytes) : std::nullopt;
    if (!header) {
        std::cerr << "Invalid Profile 1 genesis\n";
        return 1;
    }
    std::cout << "{\"genesisHash\":\"" << hex(header->hash)
              << "\",\"stateRoot\":\"" << hex(header->state_root)
              << "\",\"configDigest\":\"" << hex(header->extra) << "\"}\n";
    return std::cout ? 0 : 1;
} catch (const std::exception&) {
    std::cerr << "Cannot process genesis file\n";
    return 1;
}
