#include "eth_discovery.hpp"
#include <iostream>

using namespace n42::discovery;
#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (false)

int main() {
    Table rates;
    for (int i = 0; i < 4; ++i) CHECK(rates.permit(1, i % 2, 0));
    CHECK(!rates.permit(1, false, 0) && !rates.permit(1, true, 0));
    for (unsigned i = 2; i < 32; ++i) CHECK(rates.permit(i, false, 0));
    CHECK(!rates.permit(32, false, 0));
    for (unsigned i = 2; i < 32; ++i) CHECK(rates.permit(i, true, 0));
    CHECK(!rates.permit(32, true, 0) && rates.permit(1, true, 1));

    Table peers;
    const Endpoint one{1, 2, {3}};
    CHECK(peers.challenge(one, 4, {5}, 0));
    CHECK(peers.neighbors(one, {}, 0).empty());
    CHECK(!peers.known(one, 0) && !peers.prove(one, {6}, 0));
    CHECK(!peers.prove({2, 2, {3}}, {5}, 0) && !peers.prove({1, 3, {3}}, {5}, 0));
    CHECK(!peers.prove({1, 2, {4}}, {5}, 0) && peers.prove(one, {5}, 0));
    CHECK(!peers.prove(one, {5}, 1) && peers.known(one, 43199) && !peers.known(one, 43200));
    CHECK(peers.neighbors(one, {}, 43200).empty());
    for (unsigned i = 1; i <= 64; ++i) CHECK(peers.challenge({i, 2, {}}, 4, {5}, 43200));
    CHECK(!peers.challenge(one, 4, {5}, 43200));
    CHECK(!peers.prove({1, 2, {}}, {5}, 43220));
    for (unsigned i = 1; i <= 257; ++i) {
        const Endpoint peer{i, 2, {static_cast<unsigned char>(i), static_cast<unsigned char>(i >> 8)}};
        CHECK(peers.challenge(peer, 4, {5}, 43220));
        CHECK(peers.prove(peer, {5}, 43220) == (i <= 256));
    }
    const auto answer = peers.neighbors({1, 2, {1}}, {}, 43220);
    CHECK(answer.size() > 1000 && answer.size() + 128 <= 1280);
}
