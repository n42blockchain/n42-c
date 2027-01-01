#pragma once
#include "codec.hpp"
#include <atomic>
#include <map>
#include <netinet/in.h>
#include <secp256k1.h>

namespace n42::discovery {
using Key = std::array<unsigned char, 64>;
struct Endpoint {
    uint32_t ip;
    uint16_t port;
    Key id;
    auto operator<=>(const Endpoint&) const = default;
};

class Table {
    struct Challenge { codec::Hash token; uint64_t until; uint16_t tcp; };
    struct Node { uint64_t until; uint16_t tcp; };
    std::map<Endpoint, Challenge> pending;
    std::map<Endpoint, Node> nodes;
    std::map<uint32_t, unsigned> sent;
    unsigned replies{}, probes{};
    uint64_t window{};

public:
    bool permit(uint32_t ip, bool challenge, uint64_t now);
    bool challenge(const Endpoint& from, uint16_t tcp, const codec::Hash& token, uint64_t now);
    bool prove(const Endpoint& from, const codec::Hash& token, uint64_t now);
    bool known(const Endpoint& from, uint64_t now) const;
    codec::Data neighbors(const Endpoint& from, const Key& target, uint64_t now) const;
};

void serve(int fd, sockaddr_in local, uint16_t tcp, const secp256k1_context* curve, const codec::Hash& key, const Key& id,
           const std::atomic<bool>& stopping);
}
