#include "beacon.hpp"
#include <algorithm>
#include <iostream>

using namespace n42;

int main() {
    // Roots from github.com/ferranbt/fastssz v1.0.0 spectests.BeaconBlockHeader.HashTreeRoot.
    BeaconBlockHeader header{};
    auto matches = [&](std::string_view hex) {
        auto wire = encode_beacon_header(header);
        return decode_beacon_header(wire) == header &&
               std::ranges::equal(hash_tree_root(header), codec::unhex(hex));
    };
    if (!matches("0xc78009fdf07fc56a11f122370658a353aaa542ed63e44c4bc15ff4cd105ab33c")) return 1;
    header.slot = UINT64_MAX;
    header.proposer_index = 0x12345678aabbccdd;
    if (!matches("0x905acafa13930b9521da016c3782afaeb3ac5b5da4c182515fbcc49287fe94f4")) return 1;
    // N42-rs alloy-rpc-types-beacon/src/header.rs SSZ round-trip case.
    header.slot = 12345;
    header.proposer_index = 678;
    header.parent_root.fill(0x11);
    header.state_root.fill(0x22);
    header.body_root.fill(0x33);
    if (!matches("0x0239b592de3a9fc7ab229ce2c1c1240dfbd3c8a7d21813806d71d08d37be6627")) return 1;
    // Exact wire bytes from the same Go fixture's MarshalSSZ.
    auto expected = codec::unhex("0x3930000000000000a602000000000000"
                                 "1111111111111111111111111111111111111111111111111111111111111111"
                                 "2222222222222222222222222222222222222222222222222222222222222222"
                                 "3333333333333333333333333333333333333333333333333333333333333333");
    if (!std::ranges::equal(encode_beacon_header(header), expected) ||
        decode_beacon_header(expected) != header) return 1;
    for (size_t n = 0; n < expected.size(); ++n)
        if (decode_beacon_header(codec::Bytes(expected).first(n))) return 1;
    expected.push_back(0);
    if (decode_beacon_header(expected)) return 1;
    std::cout << "3 BeaconBlockHeader SSZ roots and wire round trips\n";
}
