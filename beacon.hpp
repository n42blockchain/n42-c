#pragma once
#include "codec.hpp"

namespace n42 {
struct BeaconBlockHeader {
    uint64_t slot, proposer_index;
    codec::Hash parent_root, state_root, body_root;
    bool operator==(const BeaconBlockHeader&) const = default;
};

using BeaconHeaderBytes = std::array<unsigned char, 112>;
BeaconHeaderBytes encode_beacon_header(const BeaconBlockHeader& header);
std::optional<BeaconBlockHeader> decode_beacon_header(codec::Bytes bytes);
codec::Hash hash_tree_root(const BeaconBlockHeader& header);
}
