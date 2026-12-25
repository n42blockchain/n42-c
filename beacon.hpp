#pragma once
#include "codec.hpp"

namespace n42 {
struct BeaconBlockHeader {
    uint64_t slot, proposer_index;
    codec::Hash parent_root, state_root, body_root;
};

codec::Hash hash_tree_root(const BeaconBlockHeader& header);
}
