#include "beacon.hpp"
#include "seal.hpp"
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

SignedBeaconHeaderBytes encode_signed_beacon_header(const SignedBeaconBlockHeader& header) {
    SignedBeaconHeaderBytes bytes;
    auto message = encode_beacon_header(header.message);
    std::ranges::copy(message, bytes.begin());
    std::ranges::copy(header.signature, bytes.begin() + message.size());
    return bytes;
}

std::optional<SignedBeaconBlockHeader> decode_signed_beacon_header(codec::Bytes bytes) {
    if (bytes.size() != SignedBeaconHeaderBytes{}.size()) return {};
    constexpr auto size = BeaconHeaderBytes{}.size();
    auto message = decode_beacon_header(bytes.first(size));
    if (!message) return {};
    SignedBeaconBlockHeader header{*message, {}};
    std::ranges::copy(bytes.subspan(size), header.signature.begin());
    return header;
}

static codec::Hash hash_pair(const unsigned char* chunks) {
    codec::Hash root;
    if (!SHA256(chunks, 64, root.data())) throw std::runtime_error("SHA256 unavailable");
    return root;
}

static codec::Hash merkleize(std::span<unsigned char> tree) {
    codec::Hash root;
    for (size_t width = tree.size(); width > 32; width /= 2) {
        for (size_t i = 0; i < width; i += 64) {
            root = hash_pair(tree.data() + i);
            std::ranges::copy(root, tree.begin() + i / 2);
        }
    }
    return root;
}

std::optional<codec::Hash> beacon_withdrawals_root(std::span<const BeaconWithdrawal> withdrawals) {
    if (withdrawals.size() > 16) return {};
    std::array<unsigned char, 16 * 32> tree{};
    for (size_t i = 0; i < withdrawals.size(); ++i) {
        const auto& w = withdrawals[i];
        std::array<unsigned char, 4 * 32> fields{};
        boost::endian::store_little_u64(fields.data(), w.index);
        boost::endian::store_little_u64(fields.data() + 32, w.validator_index);
        std::ranges::copy(w.address, fields.begin() + 64);
        boost::endian::store_little_u64(fields.data() + 96, w.amount_gwei);
        std::ranges::copy(merkleize(fields), tree.begin() + 32 * i);
    }
    std::array<unsigned char, 64> mixed{};
    std::ranges::copy(merkleize(tree), mixed.begin());
    boost::endian::store_little_u64(mixed.data() + 32, withdrawals.size());
    return hash_pair(mixed.data());
}

codec::Hash hash_tree_root(const BeaconBlockHeader& header) {
    // SSZ containers pad five field roots to eight chunks with no length mix-in.
    std::array<unsigned char, 8 * 32> tree{};
    boost::endian::store_little_u64(tree.data(), header.slot);
    boost::endian::store_little_u64(tree.data() + 32, header.proposer_index);
    std::ranges::copy(header.parent_root, tree.begin() + 64);
    std::ranges::copy(header.state_root, tree.begin() + 96);
    std::ranges::copy(header.body_root, tree.begin() + 128);
    return merkleize(tree);
}

codec::Hash proposer_domain(std::array<unsigned char, 4> fork_version, const codec::Hash& genesis_validators_root) {
    std::array<unsigned char, 64> fork_data{};
    std::ranges::copy(fork_version, fork_data.begin());
    std::ranges::copy(genesis_validators_root, fork_data.begin() + 32);
    codec::Hash domain{}; // DOMAIN_BEACON_PROPOSER is four zero bytes.
    std::copy_n(hash_pair(fork_data.data()).begin(), 28, domain.begin() + 4);
    return domain;
}

codec::Hash signing_root(const BeaconBlockHeader& header, const codec::Hash& domain) {
    std::array<unsigned char, 64> data;
    std::ranges::copy(hash_tree_root(header), data.begin());
    std::ranges::copy(domain, data.begin() + 32);
    return hash_pair(data.data());
}

bool verify_beacon_proposer(const BeaconBlockHeader& header, const codec::Hash& domain,
                            codec::Bytes public_key, codec::Bytes signature) {
    return boost::endian::load_little_u32(domain.data()) == 0 &&
           verify_bls_signature(public_key, signing_root(header, domain), signature);
}
}
