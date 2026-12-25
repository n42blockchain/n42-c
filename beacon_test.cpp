#include "beacon.hpp"
#include <algorithm>
#include <iostream>

using namespace n42;

int main() {
    // Roots from github.com/ferranbt/fastssz v1.0.0 spectests.BeaconBlockHeader.HashTreeRoot.
    BeaconBlockHeader header{};
    auto matches = [&](std::string_view hex) {
        return std::ranges::equal(hash_tree_root(header), codec::unhex(hex));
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
    std::cout << "3 BeaconBlockHeader SSZ roots\n";
}
