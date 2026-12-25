#include "allocation.hpp"
#include "state.hpp"
#include <boost/algorithm/hex.hpp>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace n42;
using namespace n42::codec;

static std::string hex(const Hash& h) {
    std::string result;
    boost::algorithm::hex_lower(h, std::back_inserter(result));
    return result;
}

static Data little(uint64_t n) {
    Data bytes(8);
    for (auto& b : bytes) { b = n & 255; n >>= 8; }
    return bytes;
}

static Hash key(uint64_t n) {
    Hash h{};
    std::ranges::copy(little(n), h.begin());
    return h;
}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::string dir(argv[1]);
    std::ifstream tree_cases(dir + "/profile-tree.txt");
    std::string first, updated, removed;
    size_t slots, live;
    if (!(tree_cases >> first >> updated >> removed >> slots >> live)) return 1;
    StateTree tree;
    if (StateTree::key(key(7)) != key(7)) return 1;
    if (tree.root() != Hash{}) return 1;
    for (size_t i = 0; i < 2050; ++i) tree.apply({{key(i), little(i)}});
    if (hex(tree.root()) != first) return 1;
    for (auto i : {7, 2048}) tree.apply({{key(i), little(1000000 + i)}});
    if (hex(tree.root()) != updated) return 1;
    for (auto i : {9, 2049, 9}) tree.apply({{key(i), std::nullopt}});
    if (hex(tree.root()) != removed || tree.slots() != slots || tree.live() != live) return 1;

    std::ifstream genesis(dir + "/genesis/state.json"), cases(dir + "/profile-state.txt");
    auto state = allocation_state(boost::json::parse(genesis).at("alloc").as_object());
    if (!state) return 1;
    StateTree::Batch batch;
    std::string expected;
    int roots = 0;
    auto check = [&] {
        state->apply(batch);
        batch.clear();
        ++roots;
        return hex(state->root()) == expected;
    };
    for (std::string line; std::getline(cases, line);) {
        std::istringstream row(line);
        std::string kind, hash, value, address, slot;
        if (!(row >> kind >> hash)) return 1;
        if (kind == "block" || kind == "genesis") {
            if (!expected.empty() && !check()) return 1;
            expected = hash;
            continue;
        }
        if (!(row >> value >> address)) return 1;
        if (kind == "slot" && !(row >> slot)) return 1;
        const auto k = StateTree::key(unhex("0x" + address + slot));
        if (hex(k) != hash) return 1;
        batch[k] = value == "-" ? std::nullopt : std::optional(unhex("0x" + value));
    }
    if (!check() || roots != 8) return 1;
    std::cout << "8 state roots and 3 cross-twig roots match gov5\n";
}
