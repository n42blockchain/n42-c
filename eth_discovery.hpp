#pragma once
#include "codec.hpp"
#include <algorithm>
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

// Endpoints and sessions both sort by IP first. Rotate a full address before displacing anyone else.
template<class Map, class Expiry>
void make_room(Map& entries, const typename Map::key_type& from, size_t limit, Expiry expiry) {
    if (entries.contains(from)) return;
    const auto first = entries.lower_bound({from.ip, 0, {}});
    auto last = first;
    while (last != entries.end() && last->first.ip == from.ip) ++last;
    if (std::distance(first, last) == 16) entries.erase(std::ranges::min_element(first, last, {}, expiry));
    else if (entries.size() == limit) entries.erase(std::ranges::min_element(entries, {}, expiry));
}

class Table {
    struct Challenge { codec::Hash token; uint64_t until; uint16_t tcp; };
    struct Node {
        uint64_t until{}, v5_until{};
        uint16_t tcp{};
        codec::Data record;
        uint64_t expiry() const { return std::max(until, v5_until); }
    };
    Node& slot(const Endpoint& from, uint64_t now);
    std::map<Endpoint, Challenge> pending;
    std::map<Endpoint, Node> nodes;
    std::map<uint32_t, unsigned> sent;
    unsigned replies{}, probes{};
    uint64_t window{};

public:
    void remember(const Endpoint& from, codec::Data record, uint64_t now);
    codec::Data records(const codec::Hash& local, const std::array<bool, 257>& distances, uint64_t now) const;
    bool permit(uint32_t ip, bool challenge, uint64_t now);
    bool challenge(const Endpoint& from, uint16_t tcp, const codec::Hash& token, uint64_t now);
    bool prove(const Endpoint& from, const codec::Hash& token, uint64_t now);
    bool known(const Endpoint& from, uint64_t now) const;
    codec::Data neighbors(const Endpoint& from, const Key& target, uint64_t now) const;
};

void serve(int fd, sockaddr_in local, uint16_t tcp, const secp256k1_context* curve, const codec::Hash& key, const Key& id,
           bool v4, bool v5, const std::atomic<bool>& stopping);
}
