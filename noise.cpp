#include "peer.hpp"
#include <algorithm>
#include <memory>
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>
#include <openssl/pem.h>
#include <secp256k1.h>
#include <stdexcept>

namespace n42 {
namespace {
using namespace codec;

void require(bool ok) {
    if (!ok) throw std::runtime_error("Noise transport failed");
}

using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Context = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

Hash public_key(const Key& key) {
    Hash out;
    size_t n = out.size();
    require(key && EVP_PKEY_get_raw_public_key(key.get(), out.data(), &n) == 1 && n == out.size());
    return out;
}

Hash agree(const Key& key, Bytes peer) {
    Key remote(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, peer.data(), peer.size()), EVP_PKEY_free);
    std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)> ctx(EVP_PKEY_CTX_new(key.get(), nullptr), EVP_PKEY_CTX_free);
    Hash secret;
    size_t n = secret.size();
    require(remote && ctx && EVP_PKEY_derive_init(ctx.get()) == 1 &&
            EVP_PKEY_derive_set_peer(ctx.get(), remote.get()) == 1 &&
            EVP_PKEY_derive(ctx.get(), secret.data(), &n) == 1 && n == secret.size());
    return secret;
}

Hash digest(Bytes data) {
    Hash out;
    require(SHA256(data.data(), data.size(), out.data()));
    return out;
}

// Noise revision 34, HKDF with two outputs. The first replaces the chaining key.
Hash derive(Hash& chain, Bytes input) {
    auto mac = [](const Hash& key, Bytes bytes) {
        Hash out;
        require(HMAC(EVP_sha256(), key.data(), key.size(), bytes.data(), bytes.size(), out.data(), nullptr));
        return out;
    };
    auto prk = mac(chain, input);
    chain = mac(prk, Data{1});
    Data second(chain.begin(), chain.end());
    second.push_back(2);
    return mac(prk, second);
}

Data crypt(bool encrypt, const Hash& key, uint64_t counter, Bytes aad, Bytes input) {
    require(counter != UINT64_MAX && (encrypt || input.size() >= 16));
    unsigned char nonce[12]{};
    for (int i = 0; i < 8; ++i) nonce[4 + i] = counter >> (8 * i);
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    auto c = ctx.get();
    require(c && EVP_CipherInit_ex(c, EVP_chacha20_poly1305(), nullptr, key.data(), nonce, encrypt) == 1);
    if (!encrypt) {
        auto tag = input.last(16);
        input = input.first(input.size() - 16);
        require(EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_SET_TAG, 16, const_cast<unsigned char*>(tag.data())) == 1);
    }
    Data out(input.size() + 16);
    int n, tail;
    if (!aad.empty()) require(EVP_CipherUpdate(c, nullptr, &n, aad.data(), aad.size()) == 1);
    require(EVP_CipherUpdate(c, out.data(), &n, input.data(), input.size()) == 1 &&
            EVP_CipherFinal_ex(c, out.data() + n, &tail) == 1 && n + tail == int(input.size()));
    if (encrypt) require(EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_AEAD_GET_TAG, 16, out.data() + n + tail) == 1);
    else out.resize(input.size());
    return out;
}

Data proof(Bytes key) {
    constexpr std::string_view domain = "noise-libp2p-static-key:";
    Data message(domain.begin(), domain.end());
    append(message, key);
    return message;
}

// Keep key and signature canonical. Accept only a single yamux offer.
bool authenticated(Bytes pin, Bytes remote, Bytes payload) {
    bool ed = pin.size() == 32;
    Data prefix{10, static_cast<unsigned char>(4 + pin.size()), 8, static_cast<unsigned char>(ed ? 1 : 2),
                18, static_cast<unsigned char>(pin.size())};
    append(prefix, pin);
    prefix.push_back(18);
    if (payload.size() <= prefix.size() || !std::equal(prefix.begin(), prefix.end(), payload.begin())) return false;
    auto size = payload[prefix.size()];
    auto rest = payload.subspan(prefix.size() + 1);
    if (!size || size >= 128 || size > rest.size()) return false;
    auto signature = rest.first(size);
    // NoiseHandshakePayload.extensions (4), NoiseExtensions.stream_muxers (2).
    // We send no early selection, so yamux still needs multistream negotiation.
    constexpr std::string_view offer = "\x22\x0e\x12\x0c/yamux/1.0.0";
    auto extra = rest.subspan(size);
    if (!extra.empty() && !std::ranges::equal(extra, offer)) return false;
    auto message = proof(remote);
    if (ed) {
        Key key(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, pin.data(), pin.size()), EVP_PKEY_free);
        Context ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        return key && ctx && EVP_DigestVerifyInit(ctx.get(), nullptr, nullptr, nullptr, key.get()) == 1 &&
               EVP_DigestVerify(ctx.get(), signature.data(), signature.size(), message.data(), message.size()) == 1;
    }
    auto ctx = secp256k1_context_static;
    secp256k1_pubkey key;
    secp256k1_ecdsa_signature sig;
    return secp256k1_ec_pubkey_parse(ctx, &key, pin.data(), pin.size()) &&
           secp256k1_ecdsa_signature_parse_der(ctx, &sig, signature.data(), signature.size()) &&
           secp256k1_ecdsa_verify(ctx, &sig, digest(message).data(), &key);
}

Data identity_bytes(unsigned char tag, const Key& identity) {
    Data bytes{tag, 36, 8, 1, 18, 32};
    append(bytes, public_key(identity));
    return bytes;
}

Data introduction(Bytes local, Data& identity_field, const Key& identity) {
    auto payload = identity_bytes(10, identity);
    identity_field = payload; // Identify uses the same protobuf public key field.
    payload.insert(payload.end(), {18, 64});
    auto message = proof(local);
    Context ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    size_t n = 64;
    auto pos = payload.size();
    payload.resize(pos + n);
    require(ctx && EVP_DigestSignInit(ctx.get(), nullptr, nullptr, nullptr, identity.get()) == 1 &&
            EVP_DigestSign(ctx.get(), payload.data() + pos, &n, message.data(), message.size()) == 1 && n == 64);
    return payload;
}
}

NoiseIdentity::NoiseIdentity()
    : key(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), EVP_PKEY_free) {
    require(bool(key));
}

NoiseIdentity::NoiseIdentity(const char* pem) : key(nullptr, EVP_PKEY_free) {
    std::unique_ptr<BIO, decltype(&BIO_free)> in(BIO_new_file(pem, "r"), BIO_free);
    require(bool(in));
    key.reset(PEM_read_bio_PrivateKey(in.get(), nullptr, [](char*, int, int, void*) { return 0; }, nullptr));
    require(key && EVP_PKEY_is_a(key.get(), "ED25519"));
}

Hash NoiseIdentity::public_key() const {
    return n42::public_key(key);
}

constexpr std::string_view alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

Data NoiseIdentity::peer_key(std::string_view id) {
    // Inline identity multihashes have exactly one leading zero.
    if ((id.size() != 52 && id.size() != 53) || !id.starts_with('1') || id[1] == '1') return {};
    std::unique_ptr<BIGNUM, decltype(&BN_free)> value(BN_new(), BN_free);
    require(bool(value));
    for (char c : id.substr(1)) {
        auto digit = alphabet.find(c);
        if (digit == alphabet.npos) return {};
        require(BN_mul_word(value.get(), 58) && BN_add_word(value.get(), digit));
    }
    int n = BN_num_bytes(value.get());
    if (n != 37 && n != 38) return {};
    Data bytes(n);
    BN_bn2bin(value.get(), bytes.data());
    const Data header = n == 37 ? Data{36, 8, 1, 18, 32} : Data{37, 8, 2, 18, 33};
    if (!std::equal(header.begin(), header.end(), bytes.begin())) return {};
    return {bytes.begin() + 5, bytes.end()};
}

std::string NoiseIdentity::peer_id() const {
    // The identity multihash wraps the same Ed25519 message as Noise.
    auto bytes = identity_bytes(0, key);
    std::unique_ptr<BIGNUM, decltype(&BN_free)> value(BN_bin2bn(bytes.data(), bytes.size(), nullptr), BN_free);
    require(bool(value));
    std::string digits;
    while (!BN_is_zero(value.get())) {
        auto digit = BN_div_word(value.get(), 58);
        require(digit < alphabet.size());
        digits += alphabet[digit];
    }
    digits += '1'; // The single leading zero byte.
    return {digits.rbegin(), digits.rend()};
}

bool PeerSocket::send_packet(Bytes bytes) {
    if (bytes.size() > 65535) return false;
    Data packet;
    packet.reserve(2 + bytes.size());
    packet.push_back(bytes.size() >> 8);
    packet.push_back(bytes.size());
    append(packet, bytes);
    return send_raw(packet);
}

size_t PeerSocket::missing() const {
    return (record.size() < 2 ? 2 : 2 + record[0] * 256 + record[1]) - record.size();
}

Data PeerSocket::read_packet() {
    auto more = [&](size_t n) {
        const auto old = record.size();
        record.resize(old + n);
        return read_raw(std::span(record).subspan(old));
    };
    // A record that has begun has one deadline for all of it.
    if (record.empty() && !more(1)) return {};
    const auto until = read_until;
    read_until = std::min(until, Clock::now() + frame_limit);
    bool ok = true;
    while (ok && missing()) ok = more(missing());
    read_until = until;
    Data packet;
    if (ok) packet.assign(record.begin() + 2, record.end());
    record.clear();
    return packet;
}

bool PeerSocket::open_record(Bytes packet) {
    try {
        auto plain = crypt(false, receiving, received++, {}, packet);
        if (plain.empty()) return drop("record");
        if (offset == pending.size()) pending = std::move(plain);
        else {
            pending.erase(pending.begin(), pending.begin() + offset);
            append(pending, plain);
        }
        offset = 0;
        return true;
    } catch (const std::runtime_error&) {
        return drop("record");
    }
}

bool PeerSocket::noise(Bytes identity, const NoiseIdentity& sender, bool accept) {
    return noise(std::span(&identity, 1), sender, accept);
}

bool PeerSocket::noise(std::span<const Bytes> pins, const NoiseIdentity& sender, bool accept) {
    responder = accept;
    if (encrypted || pins.empty() || std::ranges::any_of(pins, [](Bytes p) { return p.size() != 32 && p.size() != 33; }) ||
        !PeerStream(*this).negotiate("/noise")) return false;
    constexpr std::string_view name = "Noise_XX_25519_ChaChaPoly_SHA256";
    Hash chain;
    static_assert(name.size() == chain.size());
    std::copy(name.begin(), name.end(), chain.begin());
    auto transcript = chain;
    auto mix = [&](Bytes bytes) {
        Data data(transcript.begin(), transcript.end());
        append(data, bytes);
        transcript = digest(data);
    };
    mix({}); // Empty prologue.
    Key ephemeral(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"), EVP_PKEY_free);
    auto e = public_key(ephemeral);
    Key local(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"), EVP_PKEY_free);
    auto pub = public_key(local);
    auto packet = responder ? read_packet() : Data(e.begin(), e.end());
    if (packet.size() != 32) return false;
    mix(packet);
    mix({}); // Empty first payload.
    if (!responder) {
        if (!send_packet(packet)) return false;
        packet = read_packet();
        if (packet.size() < 96) return false;
    }
    auto peer_e = Bytes(packet).first(32);
    mix(responder ? Bytes(e) : peer_e);
    auto key = derive(chain, agree(ephemeral, peer_e));

    // XX message two sends the responder's static key and identity. Message
    // three sends the initiator's. The second payload advances the nonce.
    auto send_identity = [&](Data out, uint64_t nonce) {
        auto sealed = crypt(true, key, nonce, transcript, pub);
        append(out, sealed);
        mix(sealed);
        key = derive(chain, agree(local, peer_e));
        auto payload = crypt(true, key, 0, transcript, introduction(pub, identity_field, sender.key));
        append(out, payload);
        mix(payload);
        return send_packet(out);
    };
    if (responder && !send_identity(Data(e.begin(), e.end()), 0)) return false;
    auto last = responder ? read_packet() : Data{};
    auto reply = responder ? Bytes(last) : Bytes(packet).subspan(32);
    if (reply.size() < 64) return false;
    auto sealed = reply.first(48);
    auto remote = crypt(false, key, responder ? 1 : 0, transcript, sealed);
    mix(sealed);
    key = derive(chain, agree(ephemeral, remote));
    auto payload = crypt(false, key, 0, transcript, reply.subspan(48));
    if (!std::ranges::any_of(pins, [&](Bytes pin) { return authenticated(pin, remote, payload); })) return false;
    remote_key.assign(payload.begin() + 2, payload.begin() + 2 + payload[1]);
    mix(reply.subspan(48));
    if (!responder && !send_identity({}, 1)) return false;
    receiving = derive(chain, {});
    sending = chain;
    if (responder) std::swap(receiving, sending);
    encrypted = true;
    return true;
}

bool PeerSocket::send_all(Bytes bytes) {
    if (!encrypted) return send_raw(bytes);
    while (!bytes.empty()) {
        auto part = bytes.first(std::min<size_t>(65519, bytes.size()));
        if (!send_packet(crypt(true, sending, sent++, {}, part))) return false;
        bytes = bytes.subspan(part.size());
    }
    return true;
}

bool PeerSocket::receive(std::span<unsigned char> bytes) {
    frame_since = {}; // This reads the rest, with a deadline of its own.
    while (!bytes.empty()) {
        if (offset == pending.size()) {
            if (!encrypted) return read_raw(bytes);
            auto packet = read_packet();
            if (packet.empty() || !open_record(packet)) return false;
        }
        auto n = std::min(bytes.size(), pending.size() - offset);
        std::copy_n(pending.data() + offset, n, bytes.data());
        offset += n;
        bytes = bytes.subspan(n);
    }
    return true;
}
}
