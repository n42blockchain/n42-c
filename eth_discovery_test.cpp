#include "eth_discv5.hpp"
#include <iostream>

using namespace n42::discovery;
#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (false)

int main() {
    Table rates;
    for (int i = 0; i < 40; ++i) CHECK(rates.permit(1, i % 2, 0));
    CHECK(!rates.permit(1, false, 0) && !rates.permit(1, true, 0));
    for (unsigned i = 2; i < 302; ++i) CHECK(rates.permit(i, false, 0));
    CHECK(!rates.permit(302, false, 9));
    for (unsigned i = 2; i < 302; ++i) CHECK(rates.permit(i, true, 9));
    CHECK(!rates.permit(302, true, 9) && rates.permit(1, true, 10));

    Table peers;
    const Endpoint one{1, 2, {3}};
    CHECK(peers.challenge(one, 4, {5}, 0));
    CHECK(peers.neighbors(one, {}, 0).empty());
    CHECK(!peers.known(one, 0) && !peers.prove(one, {6}, 0));
    CHECK(!peers.prove({2, 2, {3}}, {5}, 0) && !peers.prove({1, 3, {3}}, {5}, 0));
    CHECK(!peers.prove({1, 2, {4}}, {5}, 0) && peers.prove(one, {5}, 0));
    CHECK(!peers.prove(one, {5}, 1) && peers.known(one, 43199) && !peers.known(one, 43200));
    CHECK(peers.neighbors(one, {}, 43200).empty());
    for (unsigned i = 1; i <= 640; ++i) CHECK(peers.challenge({i, 2, {}}, 4, {5}, 43200));
    CHECK(!peers.challenge(one, 4, {5}, 43200));
    CHECK(!peers.prove({1, 2, {}}, {5}, 43220));
    for (unsigned i = 1; i <= 257; ++i) {
        const Endpoint peer{i, 2, {static_cast<unsigned char>(i), static_cast<unsigned char>(i >> 8)}};
        const auto now = 43220 + (i != 1);
        CHECK(peers.challenge(peer, 4, {5}, now));
        CHECK(peers.prove(peer, {5}, now));
    }
    CHECK(!peers.known({1, 2, {1}}, 43221) && peers.known({257, 2, {1, 1}}, 43221));
    const auto answer = peers.neighbors({2, 2, {2}}, {}, 43221);
    Table shared;
    const Endpoint other{2, 1, {1}};
    CHECK(shared.challenge(other, 4, {5}, 0) && shared.prove(other, {5}, 0));
    for (uint16_t port = 1; port <= 17; ++port) {
        const Endpoint peer{1, port, {static_cast<unsigned char>(port)}};
        CHECK(shared.challenge(peer, 4, {5}, port));
        CHECK(shared.prove(peer, {5}, port));
    }
    CHECK(!shared.known({1, 1, {1}}, 17) && shared.known({1, 17, {17}}, 17) && shared.known(other, 17));
    CHECK(answer.size() > 1000 && answer.size() + 128 <= 1280);

    using namespace n42::codec;
    Table table;
    const Hash secret{};
    const Data record{0xc0};
    V5 five(secp256k1_context_static, secret, {}, record, table);
    // Masked discv5 message header with zero IV, nonce, sender and recipient public key.
    Data packet(16);
    append(packet, unhex("0xbc0aa308ccf790be71a22a54ae3ec9eab87790c4318c0fb476b2c02f37c047150934632cfc73dbccb9dc2e32f46744be857b02b86a0520"));
    packet.resize(86);
    CHECK(five.receive(packet, 1, 1, 0).empty());
    packet.resize(91);
    // The v4 reply allowance and v5 challenges use the same address budget.
    for (int i = 0; i < 39; ++i) CHECK(table.permit(9, false, 0));
    CHECK(five.receive(packet, 9, 1, 0).size() == 1);
    CHECK(!table.permit(9, false, 0) && five.receive(packet, 9, 1, 0).empty());
    const auto challenge = five.receive(packet, 1, 1, 0);
    CHECK(challenge.size() == 1 && challenge.front().size() == 63);
    CHECK(five.receive(packet, 1, 1, 1) == challenge);
    // A handshake consumes its challenge. Only a new exchange can use the endpoint again.
    Data handshake(16);
    append(handshake, unhex("0xbc0aa308ccf790be73a22a54ae3ec9eab87790c4318cabb476b2c02f37c047150934632cfc73dbccb9dc2e32f46744be857b02b86a0520"));
    handshake.resize(187);
    CHECK(five.receive(handshake, 1, 1, 1).empty());
    CHECK(five.receive(handshake, 1, 1, 1).empty());
    const auto fresh = five.receive(packet, 1, 1, 1);
    CHECK(fresh.size() == 1 && fresh != challenge);
    for (unsigned ip = 1; ip <= 4; ++ip) {
        for (uint16_t port = 1; port <= 16; ++port) CHECK(five.receive(packet, ip, port, 1).size() == 1);
        CHECK(five.receive(packet, ip, 17, 1).size() == 1);
    }
    CHECK(five.receive(packet, 1, 1, 1) != fresh);
    const auto next = five.receive(packet, 5, 1, 1);
    CHECK(next.size() == 1 && five.receive(packet, 5, 1, 3) != next);
    std::map<Source, unsigned> sessions;
    for (unsigned i = 1; i <= 65; ++i) {
        const Source from{i, 1, {}};
        make_room(sessions, from, 64, [](const auto& p) { return p.second; });
        sessions[from] = i;
    }
    CHECK(sessions.size() == 64 && sessions.begin()->first.ip == 2);
    std::array<bool, 257> wanted{};
    wanted.fill(true);
    table.remember(one, record, 0);
    CHECK(!table.known(one, 1) && table.records({}, wanted, 1) == record);
    CHECK(table.records({}, wanted, 600).empty());
}
