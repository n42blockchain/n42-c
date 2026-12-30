#include "choice.hpp"
#include "transport.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <openssl/rand.h>

using namespace n42::cl;

int main(int argc, char** argv) try {
    bool follow = argc > 1 && std::string_view(argv[argc - 1]) == "--follow";
    if (follow) --argc;
    if (argc < (follow ? 7 : 6) || argc > 8) throw std::invalid_argument(
        "usage: cl_follower minimal|mainnet fulu|gloas 0xBLOCK_ROOT state.ssz block.ssz [MULTIADDR [0xNODE_ID] [--follow]]\n"
        "The default random node ID is for sampling only. Advertised custody is fixed at 4 groups. No columns are served.");
    std::string_view preset = argv[1], fork = argv[2];
    if (preset != "minimal" && preset != "mainnet") throw std::invalid_argument("unknown preset");
    if (fork != "fulu" && fork != "gloas") throw std::invalid_argument("unknown fork");
    auto trusted = unhex(argv[3]);
    auto types = schema(preset == "minimal", fork == "gloas");
    auto load = [&](const char* type, const char* path) {
        std::ifstream in(path, std::ios::binary);
        if (!in) throw std::runtime_error(path);
        return decode(types.at(type), Data(std::istreambuf_iterator<char>(in), {}));
    };
    auto block = load("BeaconBlock", argv[5]);
    auto state = load("BeaconState", argv[4]);
    if (get(state.children[2]) != get(block.children[0])) throw std::invalid_argument("checkpoint slot");
    Choice store(types, std::move(state), block, preset == "minimal" ? UINT64_MAX : 501248);
    if (!std::ranges::equal(store.anchor, trusted)) throw std::invalid_argument("checkpoint block root");
    std::cout << "checkpoint slot=" << store.slot() << " root=" << argv[3] << '\n';
    if (argc >= 7) {
        Hash node{};
        if (argc == 8) {
            auto bytes = unhex(argv[7]);
            if (bytes.size() != node.size()) throw std::invalid_argument("node ID");
            std::reverse_copy(bytes.begin(), bytes.end(), node.begin());
        } else if (RAND_bytes(node.data(), node.size()) != 1) throw std::runtime_error("temporary node ID");
        store.samples = custody_groups(node, 8);
        dial(argv[6], store, follow);
    }
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
