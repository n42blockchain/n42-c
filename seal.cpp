#include "seal.hpp"
#include <algorithm>
#include <blst.h>
#include <boost/endian/conversion.hpp>

namespace n42 {
using Bytes = std::span<const unsigned char>;

codec::Hash seal_hash(const std::array<Bytes, 24>& fields) {
    codec::Data payload;
    for (size_t i = 0; i < fields.size(); ++i) {
        auto bytes = fields[i];
        if (i == 12 && bytes.size() > 96) bytes = bytes.first(bytes.size() - 96);
        codec::append(payload, codec::rlp(bytes));
    }
    return codec::keccak(codec::list(payload));
}

static bool public_key(Bytes bytes, blst_p1_affine& pk) {
    return bytes.size() == 48 && blst_p1_uncompress(&pk, bytes.data()) == BLST_SUCCESS &&
           !blst_p1_affine_is_inf(&pk) && blst_p1_affine_in_g1(&pk);
}

bool valid_bls_key(Bytes key) {
    blst_p1_affine pk;
    return public_key(key, pk);
}

static bool verify(const blst_p1_affine& pk, Bytes message, Bytes signature) {
    static constexpr unsigned char dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    blst_p2_affine sig;
    return signature.size() == 96 && blst_p2_uncompress(&sig, signature.data()) == BLST_SUCCESS &&
           !blst_p2_affine_is_inf(&sig) &&
           blst_core_verify_pk_in_g1(&pk, &sig, true, message.data(), message.size(),
                                     dst, sizeof(dst) - 1) == BLST_SUCCESS;
}

bool verify_bls_signature(Bytes key, Bytes message, Bytes signature) {
    blst_p1_affine pk;
    return public_key(key, pk) && verify(pk, message, signature);
}

bool verify_seal(const Header& h, Bytes proposer_key) {
    return h.number && h.extra.size() >= 108 &&
           verify_bls_signature(proposer_key, h.seal_hash, Bytes(h.extra).last(96));
}

bool verify_commit_qc(const Header& h, std::span<const codec::Data> keys, uint64_t chain_id,
                      const codec::Hash& genesis_hash) {
    if (!h.qc || h.qc->members != keys.size() || h.extra.size() != 258 + (keys.size() + 7) / 8)
        return false;
    auto cert = verify_qc(Bytes(h.extra).subspan(12, h.extra.size() - 108), keys,
                          chain_id, genesis_hash, VotePhase::commit);
    return cert && cert->view == h.qc->view && cert->block == h.qc->block;
}

codec::Data vote_message(VotePhase phase, uint64_t chain_id, const codec::Hash& genesis_hash,
                         uint64_t view, const codec::Hash& block) {
    codec::Data message{'N','4','2','H','2','V','4',static_cast<unsigned char>(phase)};
    message.resize(phase == VotePhase::timeout ? 56 : phase == VotePhase::prepare ? 88 : 120);
    boost::endian::store_little_u64(message.data() + 8, chain_id);
    std::ranges::copy(genesis_hash, message.begin() + 16);
    boost::endian::store_little_u64(message.data() + 48, view);
    if (phase != VotePhase::timeout) std::ranges::copy(block, message.begin() + 56);
    return message;
}

std::optional<Certificate> verify_qc(Bytes qc, std::span<const codec::Data> keys,
    uint64_t chain_id, const codec::Hash& genesis_hash, VotePhase phase) {
    auto cert = decode_qc(qc);
    if (!cert || cert->members != keys.size() ||
        (phase != VotePhase::prepare && phase != VotePhase::commit)) return {};
    blst_p1 aggregate{};
    for (size_t i = 0; i < keys.size(); ++i) {
        if (!(qc[150 + i / 8] & (1u << (i % 8)))) continue;
        blst_p1_affine pk;
        if (!public_key(keys[i], pk)) return {};
        blst_p1_add_or_double_affine(&aggregate, &aggregate, &pk);
    }
    blst_p1_affine joined;
    blst_p1_to_affine(&joined, &aggregate);
    auto message = vote_message(phase, chain_id, genesis_hash, cert->view, cert->block);
    if (!verify(joined, message, qc.subspan(48, 96))) return {};
    return cert;
}
}
