#include "block_zero.hpp"
#include <boost/algorithm/hex.hpp>
#include <boost/json.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>

static boost::json::object read(const std::filesystem::path& path) {
    std::ifstream file(path);
    return boost::json::parse(file).as_object();
}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    const std::filesystem::path dir(argv[1]);
    for (std::string chain : {"contracts", "requests"}) {
        auto genesis = read(dir / "recorded" / (chain + "-genesis.json"));
        auto encoded = n42::block_zero(genesis);
        if (!encoded) return 1;
        std::string actual, tag, hash, parent;
        boost::algorithm::hex_lower(n42::codec::keccak(*encoded), std::back_inserter(actual));
        std::ifstream blocks(dir / "recorded" / (chain + ".txt"));
        if (!(blocks >> tag >> hash >> parent) || tag != "block" || parent != actual) {
            std::cerr << chain << " genesis hash: " << actual << '\n';
            return 1;
        }
    }
    auto valid = read(dir / "genesis/accepted/genesis-mxa1-am39.json");
    if (!n42::block_zero(valid)) return 1;
    for (auto name : {"nonce", "difficulty", "gasLimit", "coinbase", "mixHash", "extraData", "unknown"}) {
        auto wrong = valid;
        wrong[name] = "0x1";
        if (n42::block_zero(wrong)) return 1;
    }
    for (auto name : {"bound-empty_extra_data", "bound-epoch_length_changed", "bound-extra_data_31_bytes",
                      "bound-extra_data_33_bytes", "bound-other_config_digest"}) {
        if (n42::block_zero(read(dir / "genesis/refused" / (std::string(name) + ".json")))) return 1;
    }
    std::cout << "2 recorded genesis hashes, 1 accepted, 12 rejected\n";
}
