#include "eth_header.hpp"
#include <algorithm>
#include <boost/json.hpp>
#include <boost/endian/conversion.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace n42;
using namespace n42::codec;

static bool check(const std::filesystem::path& path, EthFork fork, std::string_view expected) {
    std::ifstream in(path);
    auto g = boost::json::parse(in);
    auto text = [&](const char* key) { return std::string(g.at(key).as_string()); };
    auto num = [&](const char* key) { return std::stoull(text(key), nullptr, 0); };
    Data fields;
    auto field = [&](const auto& value) { append(fields, rlp(value)); };
    const auto trie = keccak(rlp(0));
    field(unhex(text("parentHash"))); field(keccak(list({}))); field(unhex(text("coinbase")));
    field(unhex(text("stateRoot"))); field(trie); field(trie); field(Data(256));
    field(num("difficulty"));
    const auto height = fields.size();
    field(num("number")); field(num("gasLimit"));
    field(num("gasUsed")); field(num("timestamp"));
    field(text("extraData").empty() ? Data{} : unhex(text("extraData")));
    field(unhex(text("mixHash")));
    Data nonce(8);
    boost::endian::store_big_u64(nonce.data(), num("nonce"));
    field(nonce);
    if (fork != EthFork::Frontier) field(1'000'000'000);

    auto raw = list(fields);
    auto hash = eth_header_hash(raw, fork);
    if (!hash || !std::ranges::equal(*hash, unhex(expected))) return false;
    raw.push_back(0);
    if (eth_header_hash(raw, fork)) return false;
    fields[height] = 0; // A zero integer requires the empty RLP string.
    if (eth_header_hash(list(fields), fork)) return false;
    fields[height] = 0x80;
    field(Hash{});
    if (eth_header_hash(list(fields), fork)) return false;
    if (fork == EthFork::Frontier) return true;
    // Synthetic fork extensions check field boundaries only.
    if (!eth_header_hash(list(fields), EthFork::Shanghai)) return false;
    field(0); field(0);
    if (eth_header_hash(list(fields), EthFork::Cancun)) return false;
    field(Hash{});
    if (!eth_header_hash(list(fields), EthFork::Cancun)) return false;
    field(Hash{});
    return eth_header_hash(list(fields), EthFork::Prague).has_value();
}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    const std::filesystem::path dir(argv[1]);
    // Mainnet and Sepolia match N42-gov5/params/eth_chain_config.go.
    if (!check(dir / "mainnet.json", EthFork::Frontier,
               "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3")) return 1;
    if (!check(dir / "sepolia.json", EthFork::London,
               "0x25a5cc106eea7138acab33231d7160d69cb777ee0c2c553fcddf5138993e6dd9")) return 2;
    // Holesky matches go-ethereum v1.15.11 params/config.go, not gov5's constant.
    if (!check(dir / "holesky.json", EthFork::London,
               "0xb5f7f912443c940f21fd611f12828d75b534364ed9e95ca4e307729a4661bde4")) return 3;
    std::cout << "Ethereum Mainnet, Sepolia and Holesky genesis hashes verified\n";
}
