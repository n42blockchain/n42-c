#include "blobs.hpp"
#include <ckzg.h>
#include <algorithm>
#include <cstdio>
#include <numeric>
#include <openssl/sha.h>
#include <stdexcept>

namespace n42 {
static const KZGSettings& settings() {
    static const KZGSettings loaded = [] {
        // The outcome of Ethereum's ceremony, as c-kzg-4844 has it.
        static char text[] =
#include "trusted_setup.inc"
            ;
        KZGSettings out{};
        auto* file = fmemopen(text, sizeof text - 1, "r");
        const bool good = file && load_trusted_setup_file(&out, file, 0) == C_KZG_OK;
        if (file) std::fclose(file);
        if (!good) throw std::runtime_error("KZG setup");
        return out;
    }();
    return loaded;
}

bool check_blobs(const BlobSidecar& sidecar, std::span<const codec::Hash> hashes) {
    const auto& [with_cells, blobs, commitments, proofs] = sidecar;
    const size_t each = with_cells ? CELLS_PER_EXT_BLOB : 1;
    auto all = [](const auto& items, size_t size) { return std::ranges::all_of(items, [&](const auto& item) { return item.size() == size; }); };
    if (blobs.empty() || blobs.size() != hashes.size() || commitments.size() != blobs.size() || proofs.size() != blobs.size() * each ||
        !all(blobs, BYTES_PER_BLOB) || !all(commitments, BYTES_PER_COMMITMENT) || !all(proofs, BYTES_PER_PROOF)) return false;
    for (size_t i = 0; i < blobs.size(); ++i) {
        codec::Hash hash;
        SHA256(commitments[i].data(), commitments[i].size(), hash.data());
        hash[0] = 1;
        if (hash != hashes[i]) return false;
    }
    for (size_t i = 0; i < blobs.size(); ++i) {
        const auto* blob = reinterpret_cast<const Blob*>(blobs[i].data());
        Bytes48 commitment;
        std::ranges::copy(commitments[i], commitment.bytes);
        std::vector<Bytes48> proof(each);
        for (size_t j = 0; j < each; ++j) std::ranges::copy(proofs[i * each + j], proof[j].bytes);
        bool good = false;
        if (with_cells) {
            std::vector<Cell> cells(each);
            std::vector<uint64_t> indices(each);
            std::iota(indices.begin(), indices.end(), 0);
            if (compute_cells_and_kzg_proofs(cells.data(), nullptr, blob, &settings()) != C_KZG_OK ||
                verify_cell_kzg_proof_batch(&good, std::vector(each, commitment).data(), indices.data(), cells.data(), proof.data(), each, &settings()) != C_KZG_OK) return false;
        } else if (verify_blob_kzg_proof(&good, blob, &commitment, proof.data(), &settings()) != C_KZG_OK) return false;
        if (!good) return false;
    }
    return true;
}
}
