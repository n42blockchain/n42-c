#pragma once
#include "eth_discovery.hpp"

namespace n42::discovery {
struct Source {
    uint32_t ip;
    uint16_t port;
    codec::Hash id;
    auto operator<=>(const Source&) const = default;
};

class V5 {
    struct Challenge { codec::Data header; uint64_t until; };
    struct Session {
        codec::Hash keys;
        uint64_t until;
        Key identity;
        codec::Data record;
        std::array<unsigned char, 8> ping;
    };
    std::map<Source, Challenge> pending;
    std::map<Source, Session> sessions;
    const secp256k1_context* curve;
    const codec::Hash& secret;
    const codec::Data& record;
    codec::Hash id;
    Table& table;
public:
    V5(const secp256k1_context* curve, const codec::Hash& secret, const Key& key, const codec::Data& record, Table& table)
        : curve(curve), secret(secret), record(record), id(codec::keccak(key)), table(table) {}
    std::vector<codec::Data> receive(codec::Bytes packet, uint32_t ip, uint16_t port, uint64_t now);
};
}
