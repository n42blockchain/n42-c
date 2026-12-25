#pragma once
#include "codec.hpp"

namespace n42 {
struct BeaconBlockHeader {
    uint64_t slot, proposer_index;
    codec::Hash parent_root, state_root, body_root;
    bool operator==(const BeaconBlockHeader&) const = default;
};

struct SignedBeaconBlockHeader {
    BeaconBlockHeader message;
    std::array<unsigned char, 96> signature;
};

using SignedBeaconHeaderBytes = std::array<unsigned char, 208>;
SignedBeaconHeaderBytes encode_signed_beacon_header(const SignedBeaconBlockHeader& header);
std::optional<SignedBeaconBlockHeader> decode_signed_beacon_header(codec::Bytes bytes);

using BeaconHeaderBytes = std::array<unsigned char, 112>;
BeaconHeaderBytes encode_beacon_header(const BeaconBlockHeader& header);
std::optional<BeaconBlockHeader> decode_beacon_header(codec::Bytes bytes);
codec::Hash hash_tree_root(const BeaconBlockHeader& header);
codec::Hash proposer_domain(std::array<unsigned char, 4> fork_version, const codec::Hash& genesis_validators_root);
codec::Hash signing_root(const BeaconBlockHeader& header, const codec::Hash& domain);
// The caller selects the expected proposer key and fork domain from beacon state.
bool verify_beacon_proposer(const BeaconBlockHeader& header, const codec::Hash& domain,
                            codec::Bytes public_key, codec::Bytes signature);
}
