#include "void_views.hpp"
#include "seal.hpp"
#include <algorithm>
#include <map>
#include <set>
#include <blst.h>
#include <boost/algorithm/hex.hpp>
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
    if (bytes.size() != 48) return false;
    static thread_local std::map<std::array<unsigned char, 48>, blst_p1_affine> keys;
    std::array<unsigned char, 48> encoded;
    std::ranges::copy(bytes, encoded.begin());
    if (auto it = keys.find(encoded); it != keys.end()) {
        pk = it->second;
        return true;
    }
    if (blst_p1_uncompress(&pk, bytes.data()) != BLST_SUCCESS ||
        blst_p1_affine_is_inf(&pk) || !blst_p1_affine_in_g1(&pk)) return false;
    if (keys.size() == 256) keys.clear();
    keys.emplace(encoded, pk);
    return true;
}

bool valid_bls_key(Bytes key) {
    blst_p1_affine pk;
    return public_key(key, pk);
}

static bool verify(const blst_p1_affine& pk, Bytes message, Bytes signature) {
    static constexpr unsigned char dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
    if (signature.size() != 96) return false;
    // Replays repeat the same checks. Keep only exact positive results in this process.
    static thread_local std::set<codec::Data> verified;
    codec::Data entry;
    if (message.size() <= 120) {
        entry.resize(48);
        blst_p1_affine_compress(entry.data(), &pk);
        codec::append(entry, message);
        codec::append(entry, signature);
        if (verified.contains(entry)) return true;
    }
    blst_p2_affine sig;
    if (blst_p2_uncompress(&sig, signature.data()) != BLST_SUCCESS || blst_p2_affine_is_inf(&sig) ||
        blst_core_verify_pk_in_g1(&pk, &sig, true, message.data(), message.size(),
                                  dst, sizeof(dst) - 1) != BLST_SUCCESS) return false;
    if (verified.size() == 4096) verified.clear();
    if (!entry.empty()) verified.insert(std::move(entry));
    return true;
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
    const bool no_block = phase == VotePhase::timeout || phase == VotePhase::new_view;
    message.resize(no_block ? 56 : phase == VotePhase::prepare ? 88 : 120);
    boost::endian::store_little_u64(message.data() + 8, chain_id);
    std::ranges::copy(genesis_hash, message.begin() + 16);
    boost::endian::store_little_u64(message.data() + 48, view);
    if (!no_block) std::ranges::copy(block, message.begin() + 56);
    return message;
}

std::string describe_signature(codec::Bytes message) {
    auto hash = [](codec::Bytes bytes) {
        std::string text = "0x";
        boost::algorithm::hex_lower(bytes.begin(), bytes.end(), std::back_inserter(text));
        return text;
    };
    if (message.size() == 32) return "kind=seal hash=" + hash(message);
    static constexpr std::array kinds{"proposal", "vote", "commit_vote", "timeout", "new_view"};
    if (message.size() < 56 || message[7] < 1 || message[7] > kinds.size()) return "kind=unknown";
    const auto view = boost::endian::load_little_u64(message.data() + 48);
    return std::string("kind=") + kinds[message[7] - 1] + " view=" + std::to_string(view) +
        " block=" + (message.size() < 88 ? "none" : hash(message.subspan(56, 32)));
}

static bool verify_joined(Bytes joined_bytes, std::span<const codec::Data> keys, Bytes message) {
    blst_p1 aggregate{};
    for (size_t i = 0; i < keys.size(); ++i) {
        if (!(joined_bytes[106 + i / 8] & (1u << (i % 8)))) continue;
        blst_p1_affine pk;
        if (!public_key(keys[i], pk)) return {};
        blst_p1_add_or_double_affine(&aggregate, &aggregate, &pk);
    }
    blst_p1_affine joined;
    blst_p1_to_affine(&joined, &aggregate);
    return verify(joined, message, joined_bytes.subspan(4, 96));
}

std::optional<VerifiedTimeout> verify_timeout(Bytes tc, std::span<const codec::Data> keys,
    uint64_t chain_id, const codec::Hash& genesis_hash) {
    using namespace boost::endian;
    const size_t end = 114 + (keys.size() + 7) / 8;
    if (tc.size() < end + 4 || load_little_u32(tc.data() + end) != tc.size() - end - 4) return {};
    auto high = tc.subspan(end + 4);
    std::optional<Certificate> cert;
    auto phase = VotePhase::prepare;
    if (high.size() == 52) {
        codec::Data start(52);
        start[8] = 32;
        if (!std::ranges::equal(high, start)) return {};
        high = {};
    } else {
        // The timeout signature covers only the view within this chain.
        cert = verify_qc(high, keys, chain_id, genesis_hash, phase);
        if (!cert) {
            phase = VotePhase::commit;
            cert = verify_qc(high, keys, chain_id, genesis_hash, phase);
        }
        if (!cert) return {};
    }
    auto view = load_little_u64(tc.data());
    auto joined = tc.subspan(8, end - 8);
    if (!view || view == UINT64_MAX || quorum_members(joined) != keys.size()) return {};
    auto message = vote_message(VotePhase::timeout, chain_id, genesis_hash, view, {});
    if (!verify_joined(joined, keys, message)) return {};
    return VerifiedTimeout{view, {high.begin(), high.end()}, cert, phase};
}

std::optional<Certificate> verify_qc(Bytes qc, std::span<const codec::Data> keys,
    uint64_t chain_id, const codec::Hash& genesis_hash, VotePhase phase) {
    auto cert = decode_qc(qc);
    if (void_views && cert && void_views->contains(cert->view)) return {};
    if (!cert || cert->members != keys.size() ||
        (phase != VotePhase::prepare && phase != VotePhase::commit)) return {};
    auto message = vote_message(phase, chain_id, genesis_hash, cert->view, cert->block);
    if (!verify_joined(qc.subspan(44), keys, message)) return {};
    if (void_views && phase == VotePhase::commit && !void_views->accepts(*cert)) return {};
    return cert;
}
}
