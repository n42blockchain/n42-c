#include "beacon.hpp"
#include <algorithm>
#include <boost/endian/conversion.hpp>
#include <openssl/sha.h>
#include <stdexcept>

namespace n42 {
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
