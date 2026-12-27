#pragma once
#include "codec.hpp"

namespace n42 {
// What a blob transaction has with it until it is in a block.
struct BlobSidecar {
    bool cells{}; // A proof for each cell (EIP-7594), as from Osaka on, not one for each blob (EIP-4844).
    std::vector<codec::Data> blobs, commitments, proofs;
};
// Whether all of it belongs together and to the versioned hashes of the transaction.
bool check_blobs(const BlobSidecar& sidecar, std::span<const codec::Hash> hashes);
}
