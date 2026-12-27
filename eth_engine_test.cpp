#include "eth_node_test.hpp"
#include <iostream>

int main() try {
    const auto made = small_node();
    auto& node = *made;

    std::vector<json::value> hashes{root_of(small_genesis())};
    std::vector<std::weak_ptr<const Accounts>> states;
    Address paid;
    paid.fill(0xbb);
    for (unsigned i = 1; i <= 100; ++i) {
        hashes.push_back(extend(node, hashes.back(), i, "0x1"));
        states.push_back(node.state(hash_of(hashes.back())));
    }
    // Old states go, and come again when they are asked for.
    check(std::ranges::count_if(states, &std::weak_ptr<const Accounts>::expired) > 50, "every state is kept");
    for (unsigned i : {1u, 40u, 100u}) check(node.state(hash_of(hashes[i]))->at(paid).balance == Fee(i) * 1'000'000'000, "state");
    // A branch from an old block, and back.
    const auto side = extend(node, hashes[30], 200, "0x64");
    check(node.state(hash_of(side))->at(paid).balance == Fee(130) * 1'000'000'000, "branch");
    check(choose(node, hashes[100]).at("payloadStatus").at("status") == "VALID", "back");
    check(call(node, "eth_getBalance", {"0x" + std::string(40, 'b'), "latest"}) == "0x174876e800", "balance");
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
