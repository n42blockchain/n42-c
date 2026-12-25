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

static bool reversible_batches() {
    StateTree tree;
    StateTree::Batch start, crossing, last;
    for (size_t i = 0; i < 2047; ++i) start[key(i)] = little(i);
    for (size_t i = 2047; i < 4100; ++i) crossing[key(i)] = little(i);
    crossing[key(3)] = little(5);
    crossing[key(4)] = std::nullopt;
    last[key(4)] = little(6);
    last[key(7)] = std::nullopt;
    last[key(4099)] = little(10);

    auto a = tree.apply_reversible(start);
    const auto first = tree.root();
    auto b = tree.apply_reversible(crossing);
    const auto second = tree.root();
    auto c = tree.apply_reversible(last);
    const auto final = tree.root();
    if (tree.rollback(std::move(b)) || tree.root() != final) return false;
    if (!tree.rollback(std::move(c)) || tree.root() != second || tree.live() != 4099) return false;
    if (!tree.rollback(std::move(b)) || tree.root() != first || tree.slots() != 2047) return false;
    auto removed = tree.apply_reversible({{key(5), std::nullopt}, {key(4000), std::nullopt}});
    if (tree.live() != 2046 || !tree.rollback(std::move(removed)) || tree.root() != first) return false;
    if (!tree.rollback(std::move(a)) || tree.live() || tree.slots() || tree.root() != Hash{}) return false;
    tree.apply(start);
    auto full = tree.apply_reversible({{key(2047), little(2047)}});
    if (tree.slots() != 2048 || !tree.rollback(std::move(full)) || tree.root() != first) return false;
    auto stale = tree.apply_reversible(crossing);
    tree.apply(last);
    return !tree.rollback(std::move(stale)) && tree.root() == final;
}

int main(int argc, char** argv) {
    if (argc != 2 || !reversible_batches()) return 1;
    std::string dir(argv[1]);
    std::ifstream tree_cases(dir + "/profile-tree.txt");
    std::string first, updated, removed;
    size_t slots, live;
    if (!(tree_cases >> first >> updated >> removed >> slots >> live)) return 1;
    StateTree tree;
    if (StateTree::key(key(7)) != key(7)) return 1;
    if (tree.root() != Hash{}) return 1;
    // Snapshots from the full zero-padded reduction before and across a twig boundary.
    Data sequence;
    auto fill = [&](size_t count) {
        for (size_t i = tree.slots(); i < count; ++i) {
            tree.apply({{key(i), little(i)}});
            append(sequence, tree.root());
        }
        return hex(tree.root());
    };
    if (fill(13) != "1aa3e1e9c2ee973ed4c0f755148d48dac97aea9448b28d34867a7a87ccf2d50e" ||
        fill(2047) != "2742219b44b3ab0262d119093cd2ccf04bf8f4341bc98b8a5b7e0357b2fe6a3f" ||
        fill(2048) != "a1da96c136ab4ae5f772167d3a2ac2bf72d4a629f4fe22311f3f06f8de078178" ||
        fill(2049) != "34ff8213cc77e7494114de2c41bbf3d570d82d50713d5b516292607555e0b601" ||
        fill(2050) != first) return 1;
    if (hex(keccak(sequence)) != "7f70da779d66e9d2a1032a102ef1842ed690622954e983f61569caad742556fc") return 1;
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
