#include "choice.hpp"
#include "../peer.hpp"
#include <algorithm>
#include <boost/asio/ip/tcp.hpp>
#include <charconv>
#include <fstream>
#include <iostream>

using namespace n42::cl;

static void dial(std::string_view addr) {
    using namespace boost::asio;
    auto take = [&](std::string_view prefix) {
        if (!addr.starts_with(prefix)) throw std::invalid_argument("expected /ip4/IP/tcp/PORT/p2p/ID");
        addr.remove_prefix(prefix.size());
        auto part = addr.substr(0, addr.find('/'));
        addr.remove_prefix(part.size());
        return part;
    };
    auto host = ip::make_address_v4(take("/ip4/"));
    auto text = take("/tcp/");
    uint16_t port{};
    auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), port);
    if (ec != std::errc{} || end != text.data() + text.size() || !port) throw std::invalid_argument("port");
    auto pin = n42::NoiseIdentity::peer_key(take("/p2p/"));
    if (pin.empty() || !addr.empty()) throw std::invalid_argument("peer ID");
    io_context io;
    ip::tcp::socket socket(io);
    socket.connect({host, port});
    int fd = socket.native_handle();
    timeval timeout{5, 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout)) throw std::runtime_error("timeout setup");
    n42::PeerSocket peer(fd);
    peer.eth_consensus = true;
    if (!peer.noise(pin)) throw std::runtime_error("Noise handshake failed");
    if (!n42::PeerStream(peer).negotiate("/yamux/1.0.0")) throw std::runtime_error("yamux negotiation failed");
    constexpr std::string_view status = "/eth2/beacon_chain/req/status/2/ssz_snappy";
    if (!n42::PeerStream(peer, 1).identify(status)) throw std::runtime_error("peer identification failed");
    if (!n42::PeerStream(peer, 3).negotiate(status)) throw std::runtime_error("status negotiation failed");
    std::cout << "negotiated " << status << '\n';
}

int main(int argc, char** argv) try {
    if (argc != 6 && argc != 7) throw std::invalid_argument(
        "usage: cl_follower minimal|mainnet fulu|gloas 0xBLOCK_ROOT state.ssz block.ssz [MULTIADDR]");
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
    if (argc == 7) dial(argv[6]);
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
