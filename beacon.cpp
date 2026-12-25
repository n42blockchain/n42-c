#include "beacon.hpp"
#include <algorithm>
#include <boost/endian/conversion.hpp>
#include <openssl/sha.h>
#include <stdexcept>

namespace n42 {
BeaconHeaderBytes encode_beacon_header(const BeaconBlockHeader& header) {
    BeaconHeaderBytes bytes;
    boost::endian::store_little_u64(bytes.data(), header.slot);
    boost::endian::store_little_u64(bytes.data() + 8, header.proposer_index);
    std::ranges::copy(header.parent_root, bytes.begin() + 16);
    std::ranges::copy(header.state_root, bytes.begin() + 48);
    std::ranges::copy(header.body_root, bytes.begin() + 80);
    return bytes;
}

std::optional<BeaconBlockHeader> decode_beacon_header(codec::Bytes bytes) {
    if (bytes.size() != BeaconHeaderBytes{}.size()) return {};
    BeaconBlockHeader h;
    h.slot = boost::endian::load_little_u64(bytes.data());
    h.proposer_index = boost::endian::load_little_u64(bytes.data() + 8);
    std::copy_n(bytes.begin() + 16, 32, h.parent_root.begin());
    std::copy_n(bytes.begin() + 48, 32, h.state_root.begin());
    std::copy_n(bytes.begin() + 80, 32, h.body_root.begin());
    return h;
}

codec::Hash hash_tree_root(const BeaconBlockHeader& header) {
    // SSZ containers pad five field roots to eight chunks with no length mix-in.
    std::array<unsigned char, 8 * 32> tree{};
    boost::endian::store_little_u64(tree.data(), header.slot);
    boost::endian::store_little_u64(tree.data() + 32, header.proposer_index);
    std::ranges::copy(header.parent_root, tree.begin() + 64);
    std::ranges::copy(header.state_root, tree.begin() + 96);
    std::ranges::copy(header.body_root, tree.begin() + 128);

    codec::Hash root;
    for (size_t width = tree.size(); width > 32; width /= 2) {
        for (size_t i = 0; i < width; i += 64) {
            if (!SHA256(tree.data() + i, 64, root.data())) throw std::runtime_error("SHA256 unavailable");
            std::ranges::copy(root, tree.begin() + i / 2);
        }
    }
    return root;
}
}
