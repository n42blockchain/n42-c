#include "block_zero.hpp"
#include "json_input.hpp"
#include <algorithm>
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
    auto zero = n42::block_zero(valid);
    if (!zero || !std::ranges::equal(n42::codec::keccak(*zero), n42::codec::unhex(
        "0xc9fbc5b65a59f60c2f814fd6c2fda63bdef50db70149a9658f2da863bbe3ab01"))) return 1;
    for (auto name : {"nonce", "difficulty", "gasLimit", "coinbase", "mixHash", "extraData", "unknown"}) {
        auto wrong = valid;
        wrong[name] = "0x1";
        if (n42::block_zero(wrong)) return 1;
    }
    unsigned refused = 0;
    for (const auto& entry : std::filesystem::directory_iterator(dir / "genesis/refused")) {
        if (entry.path().extension() != ".json") continue;
        std::ifstream file(entry.path());
        if (!file) return 1;
        std::string text(std::istreambuf_iterator<char>{file}, {});
        auto g = n42::parse_genesis_json(text);
        if (g && n42::block_zero(*g)) {
            std::cerr << "Accepted " << entry.path() << '\n';
            return 1;
        }
        ++refused;
    }
    std::cout << "2 recorded genesis hashes, " << refused << " invalid files rejected\n";
    return refused < 51;
}
