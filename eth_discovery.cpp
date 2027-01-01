#include "eth_discv5.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <bit>
#include <chrono>
#include <ctime>
#include <openssl/rand.h>
#include <poll.h>
#include <secp256k1_recovery.h>
#include <stdexcept>

namespace n42::discovery {
using namespace codec;

bool Table::permit(uint32_t ip, bool challenge, uint64_t now) {
    if (window != now / 10) {
        window = now / 10;
        sent.clear();
        replies = probes = 0;
    }
    if (auto it = sent.find(ip); it != sent.end() && it->second >= 40) return false;
    auto& used = challenge ? probes : replies;
    if (used >= 320) return false;
    ++sent[ip];
    ++used;
    return true;
}

bool Table::known(const Endpoint& from, uint64_t now) const {
    auto it = nodes.find(from);
    return it != nodes.end() && now < it->second.until;
}

bool Table::challenge(const Endpoint& from, uint16_t tcp, const Hash& token, uint64_t now) {
    std::erase_if(pending, [&](const auto& p) { return p.second.until <= now; });
    return pending.size() < 640 && pending.emplace(from, Challenge{token, now + 20, tcp}).second;
}

bool Table::prove(const Endpoint& from, const Hash& token, uint64_t now) {
    auto it = pending.find(from);
    if (it == pending.end() || it->second.until <= now || it->second.token != token) return false;
    const auto tcp = it->second.tcp;
    pending.erase(it);
    auto& peer = slot(from, now);
    peer.until = now + 12 * 3600;
    peer.tcp = tcp;
    return true;
}

Table::Node& Table::slot(const Endpoint& from, uint64_t now) {
    std::erase_if(nodes, [&](const auto& p) { return p.second.expiry() <= now; });
    make_room(nodes, from, 256, [](const auto& p) { return p.second.expiry(); });
    return nodes[from];
}

void Table::remember(const Endpoint& from, Data record, uint64_t now) {
    auto& peer = slot(from, now);
    peer.v5_until = now + 600;
    peer.record = std::move(record);
}

Data Table::records(const Hash& local, const std::array<bool, 257>& distances, uint64_t now) const {
    Data out;
    for (const auto& [peer, node] : nodes) {
        if (node.v5_until <= now) continue;
        const auto id = keccak(peer.id);
        const auto [a, b] = std::ranges::mismatch(id, local);
        if (a == id.end()) continue;
        const auto d = 8 * (id.end() - a - 1) + std::bit_width(unsigned(*a ^ *b));
        if (distances[d] && out.size() + node.record.size() <= 850) append(out, node.record);
    }
    return out;
}

namespace {
Data fields(std::initializer_list<Data> items) {
    Data out;
    for (const auto& item : items) append(out, item);
    return out;
}

Data ip_bytes(uint32_t ip) {
    return rlp(Bytes(reinterpret_cast<const unsigned char*>(&ip), 4));
}
}

Data Table::neighbors(const Endpoint& from, const Key& target, uint64_t now) const {
    if (!known(from, now)) return {};
    const auto goal = keccak(target);
    std::map<Hash, const Endpoint*> nearest;
    for (const auto& [peer, node] : nodes) {
        if (node.until <= now || peer.id == from.id) continue;
        auto distance = keccak(peer.id);
        for (size_t i = 0; i < distance.size(); ++i) distance[i] ^= goal[i];
        nearest.emplace(distance, &peer);
    }
    Data out;
    for (const auto& [_, peer] : nearest) {
        const auto item = list(fields({ip_bytes(peer->ip), rlp(peer->port), rlp(nodes.at(*peer).tcp), rlp(peer->id)}));
        if (out.size() + item.size() > 1150) break; // Leave room for the envelope and expiration.
        append(out, item);
    }
    return list(out);
}

namespace {
struct Invalid {};

Bytes read(Bytes& in, bool is_list = false) {
    const auto item = take(in, is_list);
    if (!item) throw Invalid{};
    return *item;
}

uint64_t number(Bytes& in) {
    const auto item = read(in);
    if (item.size() > 8 || (!item.empty() && !item.front())) throw Invalid{};
    uint64_t n = 0;
    for (auto b : item) n = (n << 8) | b;
    return n;
}

template<size_t N>
std::array<unsigned char, N> fixed(Bytes bytes) {
    if (bytes.size() != N) throw Invalid{};
    std::array<unsigned char, N> out;
    std::ranges::copy(bytes, out.begin());
    return out;
}

uint16_t endpoint(Bytes& in) {
    auto address = read(in, true);
    const auto ip = read(address);
    if ((ip.size() != 4 && ip.size() != 16) || number(address) > 65535) throw Invalid{};
    const auto tcp = number(address);
    if (tcp > 65535 || !address.empty()) throw Invalid{};
    return tcp;
}

struct Server {
    int fd;
    const secp256k1_context* curve;
    const Hash& key;
    Table table;
    Data local, record;

    Data sign(const Hash& hash) const {
        secp256k1_ecdsa_recoverable_signature sig;
        int parity;
        Data out(65);
        if (!secp256k1_ecdsa_sign_recoverable(curve, &sig, hash.data(), key.data(), nullptr, nullptr) ||
            !secp256k1_ecdsa_recoverable_signature_serialize_compact(curve, out.data(), &parity, &sig)) throw Invalid{};
        out[64] = parity;
        return out;
    }

    void identify(sockaddr_in address, uint16_t tcp, const Key& id) {
        const auto ip = ip_bytes(address.sin_addr.s_addr), port = rlp(ntohs(address.sin_port));
        local = list(fields({ip, port, rlp(tcp)}));
        Data compressed{static_cast<unsigned char>(2 + (id.back() & 1))};
        append(compressed, Bytes(id).first(32));
        auto text = [](std::string_view s) { return rlp(Bytes(reinterpret_cast<const unsigned char*>(s.data()), s.size())); };
        auto info = fields({rlp(1), text("id"), text("v4")});
        if (address.sin_addr.s_addr) append(info, fields({text("ip"), ip}));
        append(info, fields({text("secp256k1"), rlp(compressed)}));
        if (tcp) append(info, fields({text("tcp"), rlp(tcp)}));
        append(info, fields({text("udp"), port}));
        const auto signature = sign(keccak(list(info)));
        record = list(fields({rlp(Bytes(signature).first(64)), info}));
    }

    void receive(Bytes packet, sockaddr_in source) {
        if (packet.size() < 99 || packet.size() > 1280 || packet[96] >= 4) return;
        const auto kind = packet[97];
        if (kind != 1 && kind != 2 && kind != 3 && kind != 5) return;
        const auto token = keccak(packet.subspan(32));
        if (token != fixed<32>(packet.first(32))) return;
        auto body = packet.subspan(98);
        auto in = read(body, true);
        uint16_t tcp = 0;
        Hash echoed{};
        Key target{};
        if (kind == 1) {
            number(in);
            tcp = endpoint(in);
            endpoint(in);
        } else if (kind == 2) {
            endpoint(in);
            echoed = fixed<32>(read(in));
        } else if (kind == 3) target = fixed<64>(read(in));
        const auto wall = uint64_t(std::time(nullptr));
        const auto expiration = number(in);
        if (expiration > INT64_MAX || expiration <= wall) return; // Unix seconds are signed.

        secp256k1_ecdsa_recoverable_signature sig;
        secp256k1_pubkey point;
        unsigned char pub[65];
        size_t size = sizeof pub;
        if (!secp256k1_ecdsa_recoverable_signature_parse_compact(curve, &sig, packet.data() + 32, packet[96]) ||
            !secp256k1_ecdsa_recover(curve, &point, &sig, keccak(packet.subspan(97)).data()) ||
            !secp256k1_ec_pubkey_serialize(curve, pub, &size, &point, SECP256K1_EC_UNCOMPRESSED)) return;
        const Endpoint from{source.sin_addr.s_addr, ntohs(source.sin_port), fixed<64>(Bytes(pub + 1, 64))};
        using namespace std::chrono;
        const auto now = duration_cast<seconds>(steady_clock::now().time_since_epoch()).count();
        if (kind == 2) {
            table.prove(from, echoed, now);
            return;
        }
        const bool known = table.known(from, now);
        if ((!known && kind != 1) || !table.permit(from.ip, false, now)) return;
        const auto expires = rlp(wall + 20);
        auto reply = [&](unsigned char code, const Data& payload) {
            const auto data = fields({Data{code}, list(payload)});
            const auto signed_data = fields({sign(keccak(data)), data});
            const auto hash = keccak(signed_data);
            if (code == 1 && !table.challenge(from, tcp, hash, now)) return;
            Data out(hash.begin(), hash.end());
            append(out, signed_data);
            if (out.size() <= 1280) sendto(fd, out.data(), out.size(), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&source), sizeof source);
        };
        if (kind == 1) {
            const auto remote = list(fields({ip_bytes(from.ip), rlp(from.port), rlp(0)}));
            reply(2, fields({remote, rlp(token), expires, rlp(1)}));
            if (!known && table.permit(from.ip, true, now)) {
                std::array<unsigned char, 16> nonce;
                if (RAND_bytes(nonce.data(), nonce.size()) == 1)
                    reply(1, fields({rlp(4), local, remote, expires, rlp(1), rlp(nonce)}));
            }
        } else if (kind == 3) reply(4, fields({table.neighbors(from, target, now), expires}));
        else reply(6, fields({rlp(token), record}));
    }
};
}

void serve(int fd, sockaddr_in local, uint16_t tcp, const secp256k1_context* curve, const Hash& key, const Key& id,
           bool v4, bool v5, const std::atomic<bool>& stopping) {
    Server server{fd, curve, key, {}, {}, {}};
    server.identify(local, tcp, id);
    V5 five(curve, key, id, server.record, server.table);
    pollfd socket{fd, POLLIN, 0};
    while (!stopping) {
        if (poll(&socket, 1, 200) <= 0) continue;
        unsigned char buffer[1281];
        sockaddr_in source{};
        socklen_t size = sizeof source;
        const auto n = recvfrom(fd, buffer, sizeof buffer, MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&source), &size);
        if (n <= 0) continue;
        const Bytes packet(buffer, n);
        if (v5) {
            using namespace std::chrono;
            const auto now = duration_cast<seconds>(steady_clock::now().time_since_epoch()).count();
            const auto replies = five.receive(packet, source.sin_addr.s_addr, ntohs(source.sin_port), now);
            for (const auto& out : replies)
                if (out.size() <= 1280) sendto(fd, out.data(), out.size(), MSG_DONTWAIT, reinterpret_cast<sockaddr*>(&source), size);
            if (!replies.empty()) continue;
        }
        if (v4) try { server.receive(packet, source); } catch (Invalid&) {}
    }
}
}
