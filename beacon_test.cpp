#include "beacon.hpp"
#include <algorithm>
#include <boost/json.hpp>
#include <fstream>
#include <iostream>

using namespace n42;

// N42-gov5 ListSSZ[*Withdrawal].HashSSZ and fastssz agree at the Ethereum limit of 16.
static bool withdrawals_match(std::span<const BeaconWithdrawal> items, std::string_view hex) {
    auto root = beacon_withdrawals_root(items);
    return root && std::ranges::equal(*root, codec::unhex(hex));
}

int main(int argc, char** argv) {
    if (argc == 2) {
        std::ifstream file(argv[1]);
        const auto block = boost::json::parse(file);
        const auto& payload = block.at("message").at("body").at("execution_payload");
        std::vector<BeaconWithdrawal> items;
        for (auto& entry : payload.at("withdrawals").as_array()) {
            auto& w = items.emplace_back();
            w.index = std::stoull(entry.at("index").as_string().c_str());
            w.validator_index = std::stoull(entry.at("validator_index").as_string().c_str());
            auto address = codec::unhex(entry.at("address").as_string());
            if (address.size() != w.address.size()) return 1;
            std::ranges::copy(address, w.address.begin());
            w.amount_gwei = std::stoull(entry.at("amount").as_string().c_str());
        }
        return !withdrawals_match(items, "0xf9287a3d37bc6eb486c524fece883d94647467181c30658b2986b18cad215ce1");
    }
    std::array<BeaconWithdrawal, 17> withdrawals{};
    if (!withdrawals_match({}, "0x792930bbd5baac43bcc798ee49aa8185ef76bb3b44ba62b91d86ae569e4bb535") ||
        !withdrawals_match(std::span(withdrawals).first(1),
                           "0xd51a185d30953f7287c1470e73a64b642ab3e3368e54660cad6fc4f43d8d0eb2")) return 1;
    for (size_t i = 0; i < withdrawals.size(); ++i) {
        withdrawals[i] = {i, i + 1000, {}, 32'000'000'000 + i};
        withdrawals[i].address.back() = static_cast<unsigned char>(i);
    }
    if (beacon_withdrawals_root(withdrawals) ||
        !withdrawals_match(std::span(withdrawals).first(16),
                           "0x0011deab4ef283b9e55e994f404ccfe221b84399d00037c9fb0d1855744199d1")) return 1;

    // Roots from github.com/ferranbt/fastssz v1.0.0 spectests.BeaconBlockHeader.HashTreeRoot.
    BeaconBlockHeader header{};
    auto matches = [&](std::string_view hex) {
        auto wire = encode_beacon_header(header);
        return decode_beacon_header(wire) == header &&
               std::ranges::equal(hash_tree_root(header), codec::unhex(hex));
    };
    if (!matches("0xc78009fdf07fc56a11f122370658a353aaa542ed63e44c4bc15ff4cd105ab33c")) return 1;
    header.slot = UINT64_MAX;
    header.proposer_index = 0x12345678aabbccdd;
    if (!matches("0x905acafa13930b9521da016c3782afaeb3ac5b5da4c182515fbcc49287fe94f4")) return 1;
    // N42-rs alloy-rpc-types-beacon/src/header.rs SSZ round-trip case.
    header.slot = 12345;
    header.proposer_index = 678;
    header.parent_root.fill(0x11);
    header.state_root.fill(0x22);
    header.body_root.fill(0x33);
    if (!matches("0x0239b592de3a9fc7ab229ce2c1c1240dfbd3c8a7d21813806d71d08d37be6627")) return 1;
    // Exact wire bytes from the same Go fixture's MarshalSSZ.
    auto expected = codec::unhex("0x3930000000000000a602000000000000"
                                 "1111111111111111111111111111111111111111111111111111111111111111"
                                 "2222222222222222222222222222222222222222222222222222222222222222"
                                 "3333333333333333333333333333333333333333333333333333333333333333");
    if (!std::ranges::equal(encode_beacon_header(header), expected) ||
        decode_beacon_header(expected) != header) return 1;
    for (size_t n = 0; n < expected.size(); ++n)
        if (decode_beacon_header(codec::Bytes(expected).first(n))) return 1;
    expected.push_back(0);
    if (decode_beacon_header(expected)) return 1;
    expected.pop_back();
    // N42-gov5 internal/cl/fork ComputeDomain and ComputeSigningRoot, cross-checked with fastssz.
    codec::Hash genesis{};
    auto check = [&](std::array<unsigned char, 4> version, std::string_view domain, std::string_view root) {
        auto actual = proposer_domain(version, genesis);
        return std::ranges::equal(actual, codec::unhex(domain)) &&
               std::ranges::equal(signing_root(header, actual), codec::unhex(root));
    };
    if (!check({}, "0x00000000f5a5fd42d16a20302798ef6ed309979b43003d2320d9f0e8ea9831a9",
                   "0x1d55ef6f3f0e4d88a601a7b11334f5780847e993a6cca8b702f167c4da448521")) return 1;
    auto mainnet = codec::unhex("0x4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95");
    std::ranges::copy(mainnet, genesis.begin());
    if (!check({3}, "0x00000000bba4da96354c9f25476cf1bc69bf583a7f9e0af049305b62de676640",
                    "0x3558fda75b29380bed3b9da3f2e90f154efd487cadfea58c9317ec36735c2a86")) return 1;
    if (!check({1, 2, 3, 4}, "0x00000000b0ce706cabdbc9fc7b8d86df66063add6205320535bfe2f1655342a7",
                             "0x09eec7f1d069836ecd3fe2f285b88f09eb0461daee949722475f8142a1511feb")) return 1;
    // Go blst v0.3.17, KeyGen(32 bytes of 0x42), signing the {3} fixture above.
    auto key = codec::unhex("0x95e8938e0974808cacb1926f1cf87561b1b98e76a7a74291"
                            "285b4f7d84092ffae92609a21a56394d6aa19be7195c7a65");
    auto sig = codec::unhex("0xad637de7bace3fe5b75400055dfbb0b431b62e9e5401435224f989ba0d21b096"
                            "ae9547f73fe562248d34ca50dcbc1f9c0706d9aa14a31fcf21c276360b9e22ef"
                            "59dd060c07304c8b8bde3f957dfb4f56bcf1b6907231ef8e02e835a40f5deabd");
    auto domain = proposer_domain({3}, genesis);
    // fastssz SignedBeaconBlockHeader.MarshalSSZ emits the two fixed fields without offsets.
    codec::append(expected, sig);
    auto signed_header = decode_signed_beacon_header(expected);
    if (expected.size() != 208 || !signed_header || signed_header->message != header ||
        !std::ranges::equal(signed_header->signature, sig) ||
        !std::ranges::equal(encode_signed_beacon_header(*signed_header), expected) ||
        !verify_beacon_proposer(signed_header->message, domain, key, signed_header->signature)) return 1;
    for (size_t n = 0; n < expected.size(); ++n)
        if (decode_signed_beacon_header(codec::Bytes(expected).first(n))) return 1;
    expected.push_back(0);
    if (decode_signed_beacon_header(expected)) return 1;
    if (verify_beacon_proposer(header, proposer_domain({4}, genesis), key, sig) ||
        verify_beacon_proposer(header, domain, codec::Bytes(key).first(47), sig) ||
        verify_beacon_proposer(header, domain, key, codec::Bytes(sig).first(95))) return 1;
    sig[0] ^= 0x20; // Opposite point, still a valid encoding.
    if (verify_beacon_proposer(header, domain, key, sig)) return 1;
    sig[0] ^= 0x20;
    ++header.slot;
    if (verify_beacon_proposer(header, domain, key, sig)) return 1;
    std::cout << "3 BeaconBlockHeader SSZ round trips and signing roots, signed SSZ header verified\n";
}
