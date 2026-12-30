#include "transport.hpp"
#include "../peer.hpp"
#include <boost/asio/ip/tcp.hpp>
#include <charconv>
#include <iostream>
#include <openssl/bn.h>

using namespace n42::codec;

constexpr std::string_view alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

static Data peer_key(std::string_view id) {
    // Inline identity multihashes have exactly one leading zero.
    if ((id.size() != 52 && id.size() != 53) || !id.starts_with('1') || id[1] == '1') return {};
    std::unique_ptr<BIGNUM, decltype(&BN_free)> value(BN_new(), BN_free);
    if (!value) throw std::bad_alloc();
    for (char c : id.substr(1)) {
        auto digit = alphabet.find(c);
        if (digit == alphabet.npos) return {};
        if (!BN_mul_word(value.get(), 58) || !BN_add_word(value.get(), digit)) throw std::bad_alloc();
    }
    int n = BN_num_bytes(value.get());
    if (n != 37 && n != 38) return {};
    Data bytes(n);
    BN_bn2bin(value.get(), bytes.data());
    const Data header = n == 37 ? Data{36, 8, 1, 18, 32} : Data{37, 8, 2, 18, 33};
    if (!std::equal(header.begin(), header.end(), bytes.begin())) return {};
    return {bytes.begin() + 5, bytes.end()};
}

void n42::cl::dial(std::string_view addr) {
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
    auto pin = peer_key(take("/p2p/"));
    if (pin.empty() || !addr.empty()) throw std::invalid_argument("peer ID");
    io_context io;
    ip::tcp::socket socket(io);
    socket.connect({host, port});
    int fd = socket.native_handle();
    timeval timeout{5, 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout)) throw std::runtime_error("timeout setup");
    n42::PeerSocket peer(fd);
    if (!peer.noise(pin)) throw std::runtime_error("Noise handshake failed");
    if (!n42::PeerStream(peer).negotiate("/yamux/1.0.0")) throw std::runtime_error("yamux negotiation failed");
    std::cout << "Noise authenticated, yamux negotiated\n";
}
