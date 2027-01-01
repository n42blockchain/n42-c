#include "eth_discv5.hpp"
#include <algorithm>
#include <memory>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/sha.h>
#include <secp256k1_ecdh.h>

namespace n42::discovery {
using namespace codec;

namespace {
constexpr unsigned char protocol[]{'d', 'i', 's', 'c', 'v', '5', 0, 1};
using Context = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

bool mask(Data& header, const Hash& id) {
    Context ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n;
    auto data = header.data() + 16;
    return ctx && EVP_EncryptInit_ex(ctx.get(), EVP_aes_128_ctr(), nullptr, id.data(), header.data()) &&
           EVP_EncryptUpdate(ctx.get(), data, &n, data, header.size() - 16) && size_t(n) == header.size() - 16;
}
struct Invalid {};

void check(bool ok) {
    if (!ok) throw Invalid{};
}

Bytes item(Bytes& in, bool list = false) {
    const auto out = take(in, list);
    check(out.has_value());
    return *out;
}

Bytes text(std::string_view s) { return {reinterpret_cast<const unsigned char*>(s.data()), s.size()}; }

Hash handshake(const secp256k1_context* curve, const Hash& secret, const Hash& local, const Source& remote,
               Bytes challenge, Bytes auth, Key& identity_key, Data& advertised) {
    check(auth.size() > 131 && auth[32] == 64 && auth[33] == 33);
    const auto proof = auth.subspan(34, 64), ephemeral = auth.subspan(98, 33);
    auto encoded = auth.subspan(131);
    check(encoded.size() <= 300);
    auto record = item(encoded, true);
    check(encoded.empty());
    const auto signature = item(record);
    const auto digest = keccak(list(record));
    const auto seq = item(record);
    check(seq.size() <= 8 && (seq.empty() || seq.front()));
    Bytes previous, pub, ip, udp;
    bool v4 = false;
    while (!record.empty()) {
        const auto name = item(record);
        check(std::ranges::lexicographical_compare(previous, name));
        previous = name;
        if (std::ranges::equal(name, text("id"))) v4 = std::ranges::equal(item(record), text("v4"));
        else if (std::ranges::equal(name, text("secp256k1"))) pub = item(record);
        else if (std::ranges::equal(name, text("ip"))) ip = item(record);
        else if (std::ranges::equal(name, text("udp"))) udp = item(record);
        else if (!take(record)) item(record, true);
    }
    secp256k1_pubkey identity, point;
    unsigned char full[65];
    size_t length = sizeof full;
    check(v4 && pub.size() == 33 && secp256k1_ec_pubkey_parse(curve, &identity, pub.data(), pub.size()) &&
          secp256k1_ec_pubkey_serialize(curve, full, &length, &identity, SECP256K1_EC_UNCOMPRESSED) &&
          keccak(Bytes(full + 1, 64)) == remote.id);
    std::copy_n(full + 1, 64, identity_key.begin());
    if (std::ranges::equal(ip, Bytes(reinterpret_cast<const unsigned char*>(&remote.ip), 4)) && rlp(udp) == rlp(remote.port))
        advertised.assign(auth.begin() + 131, auth.end());
    auto verify = [&](Bytes bytes, const Hash& hash) {
        secp256k1_ecdsa_signature sig;
        check(bytes.size() == 64 && secp256k1_ecdsa_signature_parse_compact(curve, &sig, bytes.data()) &&
              secp256k1_ecdsa_verify(curve, &sig, hash.data(), &identity));
    };
    verify(signature, digest);
    Data input;
    append(input, text("discovery v5 identity proof"));
    append(input, challenge);
    append(input, ephemeral);
    append(input, local);
    Hash hash;
    SHA256(input.data(), input.size(), hash.data());
    verify(proof, hash);

    auto compressed = [](unsigned char* out, const unsigned char* x, const unsigned char* y, void*) {
        out[0] = 2 | (y[31] & 1);
        std::copy_n(x, 32, out + 1);
        return 1;
    };
    unsigned char shared[33];
    check(secp256k1_ec_pubkey_parse(curve, &point, ephemeral.data(), ephemeral.size()) &&
          secp256k1_ecdh(curve, shared, &point, secret.data(), compressed, nullptr));
    Data info;
    append(info, text("discovery v5 key agreement"));
    append(info, remote.id);
    append(info, local);
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    Hash keys;
    length = keys.size();
    const bool ok = ctx && EVP_PKEY_derive_init(ctx.get()) > 0 && EVP_PKEY_CTX_set_hkdf_md(ctx.get(), EVP_sha256()) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_salt(ctx.get(), challenge.data(), challenge.size()) > 0 &&
        EVP_PKEY_CTX_set1_hkdf_key(ctx.get(), shared, sizeof shared) > 0 &&
        EVP_PKEY_CTX_add1_hkdf_info(ctx.get(), info.data(), info.size()) > 0 &&
        EVP_PKEY_derive(ctx.get(), keys.data(), &length) > 0 && length == keys.size();
    OPENSSL_cleanse(shared, sizeof shared);
    check(ok);
    return keys;
}

// The initiator writes with the first half. The responder writes with the second.
Data message(const Hash& keys, Bytes header, Bytes data, bool send) {
    Context ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n, tail;
    check(ctx && EVP_CipherInit_ex(ctx.get(), EVP_aes_128_gcm(), nullptr, keys.data() + (send ? 16 : 0), header.data() + 25, send) &&
          EVP_CipherUpdate(ctx.get(), nullptr, &n, header.data(), header.size()));
    if (!send) {
        check(data.size() >= 16 && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, const_cast<unsigned char*>(data.last(16).data())));
        data = data.first(data.size() - 16);
    }
    Data out(data.size() + 16);
    check(EVP_CipherUpdate(ctx.get(), out.data(), &n, data.data(), data.size()) && size_t(n) == data.size());
    if (!EVP_CipherFinal_ex(ctx.get(), out.data() + n, &tail)) return {};
    if (send) check(EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, out.data() + n));
    else out.resize(n);
    return out;
}

Data answer(Bytes plain, const Source& from, const Data& record, const Hash& id, const Table& table, uint64_t now) {
    if (plain.empty()) return {};
    const auto kind = plain.front();
    plain = plain.subspan(1);
    auto in = item(plain, true);
    const auto request = item(in);
    if (!plain.empty() || request.size() > 8) return {};
    auto out = rlp(request);
    if (kind == 1) {
        const auto seq = item(in);
        check(seq.size() <= 8 && (seq.empty() || seq.front()));
        append(out, rlp(1));
        append(out, rlp(Bytes(reinterpret_cast<const unsigned char*>(&from.ip), 4)));
        append(out, rlp(from.port));
    } else if (kind == 3) {
        auto distances = item(in, true);
        std::array<bool, 257> wanted{};
        while (!distances.empty()) {
            const auto n = item(distances);
            if (n.empty()) wanted[0] = true;
            else if (n.size() == 1 && n.front()) wanted[n.front()] = true;
            else if (n.size() == 2 && n[0] == 1 && !n[1]) wanted[256] = true;
            else throw Invalid{};
        }
        append(out, rlp(1));
        Data nodes;
        if (wanted[0]) append(nodes, record);
        append(nodes, table.records(id, wanted, now));
        append(out, list(nodes));
    } else if (kind == 5) {
        item(in);
        item(in);
        append(out, rlp(0));
    } else return {};
    check(in.empty());
    Data result{static_cast<unsigned char>(kind + 1)};
    append(result, list(out));
    return result;
}
}

std::vector<Data> V5::receive(Bytes packet, uint32_t ip, uint16_t port, uint64_t now) try {
    if (packet.size() < 87 || packet.size() > 1280) return {};
    Data head(packet.begin(), packet.begin() + 71);
    if (!mask(head, id) || !std::ranges::equal(Bytes(head).subspan(16, 8), protocol)) return {};
    const size_t auth = (head[37] << 8) | head[38];
    const bool first = head[24] == 2;
    if (first ? auth <= 131 || auth + 55 > packet.size() : head[24] != 0 || auth != 32) return {};
    Source from{ip, port, {}};
    std::copy_n(head.begin() + 39, 32, from.id.begin());
    std::erase_if(sessions, [&](const auto& p) { return p.second.until <= now; });
    auto session = sessions.find(from);
    Data plain;
    if (first) {
        auto it = pending.find(from);
        if (it == pending.end() || it->second.until <= now) return {};
        head.assign(packet.begin(), packet.begin() + 39 + auth);
        check(mask(head, id));
        Session next{};
        next.until = now + 600;
        next.keys = handshake(curve, secret, id, from, it->second.header, Bytes(head).subspan(39), next.identity, next.record);
        plain = message(next.keys, head, packet.subspan(head.size()), false);
        if (plain.empty()) return {};
        pending.erase(it);
        make_room(sessions, from, 64, [](const auto& p) { return p.second.until; });
        session = sessions.insert_or_assign(from, std::move(next)).first;
    } else if (session != sessions.end()) {
        plain = message(session->second.keys, head, packet.subspan(head.size()), false);
    }
    if (!plain.empty()) {
        auto& peer = session->second;
        if (plain.front() == 2 && !first && !peer.record.empty()) {
            auto payload = Bytes(plain).subspan(1);
            auto pong = item(payload, true);
            check(std::ranges::equal(item(pong), peer.ping));
            check(item(pong).size() <= 8);
            const auto address = item(pong);
            check((address.size() == 4 || address.size() == 16) && item(pong).size() <= 2 && pong.empty() && payload.empty());
            table.remember({ip, port, peer.identity}, std::move(peer.record), now);
            return {};
        }
        const auto response = answer(plain, from, record, id, table, now);
        if (response.empty() || !table.permit(ip, false, now)) return {};
        auto seal = [&](Bytes data) {
            head.resize(71);
            std::ranges::copy(protocol, head.begin() + 16);
            check(RAND_bytes(head.data(), 16) == 1 && RAND_bytes(head.data() + 25, 12) == 1);
            head[24] = head[37] = 0;
            head[38] = 32;
            std::copy(id.begin(), id.end(), head.begin() + 39);
            const auto sealed = message(peer.keys, head, data, true);
            check(mask(head, from.id));
            append(head, sealed);
            return head;
        };
        std::vector<Data> out{seal(response)};
        // Confirm only the authenticated endpoint itself before sharing its record.
        if (first && plain.front() == 1 && !peer.record.empty() && table.permit(ip, true, now)) {
            check(RAND_bytes(peer.ping.data(), peer.ping.size()) == 1);
            auto ping = rlp(peer.ping);
            append(ping, rlp(1));
            Data request{1};
            append(request, list(ping));
            out.push_back(seal(request));
        } else if (first) peer.record.clear();
        return out;
    }
    if (!table.permit(ip, true, now)) return {};
    std::erase_if(pending, [&](const auto& p) { return p.second.until <= now; });
    auto found = pending.find(from);
    if (found == pending.end()) {
        if (pending.size() >= 64) return {};
        unsigned count = 0;
        for (auto it = pending.lower_bound({ip, 0, {}}); it != pending.end() && it->first.ip == ip; ++it)
            if (++count == 16) return {};
        // WHOAREYOU echoes the request nonce. Sequence zero asks for the full signed record.
        head.resize(63);
        if (RAND_bytes(head.data(), 16) != 1 || RAND_bytes(head.data() + 39, 16) != 1) return {};
        head[24] = 1;
        head[38] = 24;
        std::fill(head.begin() + 55, head.end(), 0);
        found = pending.emplace(from, Challenge{std::move(head), now + 2}).first;
    }
    auto out = found->second.header;
    if (!mask(out, from.id)) return {};
    return {std::move(out)};
} catch (Invalid&) { return {}; }
}
