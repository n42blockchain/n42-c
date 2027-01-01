#include "eth_discovery.hpp"
#include "eth_peer.hpp"
#include "peer.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <boost/algorithm/hex.hpp>
#include <charconv>
#include <chrono>
#include <fcntl.h>
#include <list>
#include <netinet/tcp.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <openssl/sha.h>
#include <poll.h>
#include <secp256k1_ecdh.h>
#include <secp256k1_recovery.h>
#include <stdexcept>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

namespace n42 {
namespace {
using namespace codec;
using namespace std::chrono_literals;
using Clock = std::chrono::steady_clock;
using PublicKey = std::array<unsigned char, 64>;

int peer_socket(int listener = -1) {
#ifdef __APPLE__
    const int fd = listener < 0 ? socket(AF_INET, SOCK_STREAM, 0) : accept(listener, nullptr, nullptr);
    if (fd < 0) return -1;
    // Accepted sockets inherit O_NONBLOCK on macOS. Only listeners and outbound dials need it.
    if (fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 && fcntl(fd, F_SETFL, listener < 0 ? O_NONBLOCK : 0) == 0) return fd;
    close(fd);
    return -1;
#else
    return listener < 0 ? socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0)
                        : accept4(listener, nullptr, nullptr, SOCK_CLOEXEC);
#endif
}

constexpr size_t most_peers = 16, most_strangers = 12, most_message = 10 << 20, most_hello = 2048, most_answer = 2 << 20;
constexpr uint64_t most_items = 1024;
// Message numbers. Those of eth follow the 16 of the base protocol.
enum : uint64_t { hello, disconnect, ping, pong, status = 16, transactions = 18, get_headers = 19, headers, get_bodies, bodies,
                  announced = 24, get_pooled = 25, pooled, get_receipts = 31, receipts, block_range, get_access };

void require(bool ok, const char* what = "devp2p") {
    if (!ok) throw std::runtime_error(what);
}

Bytes need(Bytes& from, bool list = false) {
    const auto out = take(from, list);
    require(out.has_value(), "message encoding");
    return *out;
}

// With its prefix.
Bytes next_item(Bytes& from) {
    const auto before = from;
    if (!take(from, true)) need(from);
    return before.first(before.size() - from.size());
}

uint64_t number(Bytes& from) {
    const auto digits = need(from);
    require(digits.size() <= 8 && (digits.empty() || digits.front()), "message encoding");
    uint64_t out = 0;
    for (auto byte : digits) out = (out << 8) | byte;
    return out;
}

template<size_t N = 32>
std::array<unsigned char, N> fixed(Bytes& from) {
    const auto bytes = need(from);
    require(bytes.size() == N, "message encoding");
    std::array<unsigned char, N> out;
    std::ranges::copy(bytes, out.begin());
    return out;
}

Hash operator^(Hash a, const Hash& b) {
    for (size_t i = 0; i < a.size(); ++i) a[i] ^= b[i];
    return a;
}

Data join(Bytes a, Bytes b) {
    Data out(a.begin(), a.end());
    append(out, b);
    return out;
}

template<size_t N = 32>
std::array<unsigned char, N> random() {
    std::array<unsigned char, N> out;
    require(RAND_bytes(out.data(), N) == 1);
    return out;
}

const secp256k1_context* curve() {
    static const auto* ctx = [] {
        auto* made = secp256k1_context_create(SECP256K1_CONTEXT_NONE);
        require(secp256k1_context_randomize(made, random().data()));
        return made;
    }();
    return ctx;
}

struct Secret {
    Hash key;
    PublicKey shown;
    Secret() {
        do key = random(); while (!secp256k1_ec_seckey_verify(curve(), key.data()));
        secp256k1_pubkey point;
        unsigned char out[65];
        size_t size = sizeof out;
        require(secp256k1_ec_pubkey_create(curve(), &point, key.data()) &&
                secp256k1_ec_pubkey_serialize(curve(), out, &size, &point, SECP256K1_EC_UNCOMPRESSED));
        std::copy(out + 1, out + 65, shown.begin());
    }
    // The first coordinate of the shared point.
    Hash agree(const PublicKey& other) const {
        const auto encoded = join(Data{4}, other);
        secp256k1_pubkey point;
        Hash out;
        auto plain = [](unsigned char* to, const unsigned char* x, const unsigned char*, void*) { return std::copy(x, x + 32, to), 1; };
        require(secp256k1_ec_pubkey_parse(curve(), &point, encoded.data(), encoded.size()) &&
                secp256k1_ecdh(curve(), out.data(), &point, key.data(), plain, nullptr), "peer key");
        return out;
    }
};

struct Cipher {
    std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)> ctx{EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free};
    Cipher() = default;
    // CTR both encrypts and decrypts. ECB takes whole blocks.
    Cipher(const EVP_CIPHER* kind, const unsigned char* key, const unsigned char* iv) {
        require(ctx && EVP_EncryptInit_ex(ctx.get(), kind, nullptr, key, iv) == 1 && EVP_CIPHER_CTX_set_padding(ctx.get(), 0) == 1);
    }
    Data operator()(Bytes in) {
        Data out(in.size() + 16);
        int size = 0;
        require(EVP_EncryptUpdate(ctx.get(), out.data(), &size, in.data(), int(in.size())) == 1 && size == int(in.size()));
        out.resize(in.size());
        return out;
    }
};

// ECIES as RLPx uses it. The size of the message in front is authenticated as well.
Data seal(const PublicKey& to, Bytes plain, Bytes size) {
    const Secret once;
    const auto shared = once.agree(to);
    auto input = join(Data{0, 0, 0, 1}, shared);
    Hash keys, mac_key, tag;
    const auto iv = random<16>();
    require(SHA256(input.data(), input.size(), keys.data()) && SHA256(keys.data() + 16, 16, mac_key.data()));
    auto body = join(iv, Cipher(EVP_aes_128_ctr(), keys.data(), iv.data())(plain));
    const auto signed_part = join(body, size);
    require(HMAC(EVP_sha256(), mac_key.data(), 32, signed_part.data(), signed_part.size(), tag.data(), nullptr));
    return join(join(join(Data{4}, once.shown), body), tag);
}

Data open(const Secret& own, Bytes sealed, Bytes size) {
    require(sealed.size() > 1 + 64 + 16 + 32 && sealed[0] == 4, "handshake");
    PublicKey from;
    std::ranges::copy(sealed.subspan(1, 64), from.begin());
    const auto shared = own.agree(from);
    auto input = join(Data{0, 0, 0, 1}, shared);
    Hash keys, mac_key, tag;
    require(SHA256(input.data(), input.size(), keys.data()) && SHA256(keys.data() + 16, 16, mac_key.data()));
    const auto body = sealed.subspan(65, sealed.size() - 65 - 32);
    const auto signed_part = join(body, size);
    require(HMAC(EVP_sha256(), mac_key.data(), 32, signed_part.data(), signed_part.size(), tag.data(), nullptr) &&
            !CRYPTO_memcmp(tag.data(), sealed.last(32).data(), 32), "handshake");
    return Cipher(EVP_aes_128_ctr(), keys.data(), body.data())(body.subspan(16));
}

// The running hash of one direction, which authenticates each header and each body in order.
struct Mac {
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> ctx{EVP_MD_CTX_new(), EVP_MD_CTX_free};
    Cipher block;
    Mac() = default;
    Mac(const Hash& key, Bytes start) : block(EVP_aes_256_ecb(), key.data(), nullptr) {
        static EVP_MD* const kind = EVP_MD_fetch(nullptr, "KECCAK-256", nullptr);
        require(ctx && kind && EVP_DigestInit_ex(ctx.get(), kind, nullptr) == 1);
        add(start);
    }
    void add(Bytes bytes) { require(EVP_DigestUpdate(ctx.get(), bytes.data(), bytes.size()) == 1); }
    Data tag() const {
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> copy(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        Data out(32);
        require(copy && EVP_MD_CTX_copy_ex(copy.get(), ctx.get()) == 1 && EVP_DigestFinal_ex(copy.get(), out.data(), nullptr) == 1);
        out.resize(16);
        return out;
    }
    Data mix(Bytes other) {
        auto seed = block(tag());
        for (size_t i = 0; i < 16; ++i) seed[i] ^= other[i];
        add(seed);
        return tag();
    }
    Data body(Bytes sealed) {
        add(sealed);
        return mix(tag());
    }
};

// Raw Snappy, written as one literal.
Data pack(Bytes plain) {
    Data out;
    size_t size = plain.size();
    for (; size > 127; size >>= 7) out.push_back(size | 128);
    out.push_back(size);
    if (plain.empty()) return out;
    out.push_back(62 << 2); // The length follows in three bytes.
    for (int i = 0; i < 3; ++i) out.push_back((plain.size() - 1) >> (8 * i));
    append(out, plain);
    return out;
}

Data unpack(Bytes in) {
    Data out;
    require((in.size() == 1 && !in[0]) || decompress(in, out, most_message), "compression"); // A message may be empty.
    return out;
}

struct Socket {
    int fd;
    explicit Socket(int f) : fd(f) {}
    Socket(const Socket&) = delete;
    ~Socket() { close(fd); }
    bool wait(short events, Clock::time_point until) const {
        const auto left = std::chrono::ceil<std::chrono::milliseconds>(until - Clock::now()).count();
        pollfd one{fd, events, 0};
        return poll(&one, 1, int(std::max<int64_t>(left, 0))) > 0;
    }
    Data read(size_t size, Clock::time_point until) const {
        Data out(size);
        for (size_t at = 0; at < size;) {
            const auto got = recv(fd, out.data() + at, size - at, MSG_DONTWAIT);
            if (got > 0) at += got;
            else require(got && (errno == EAGAIN || errno == EINTR) && wait(POLLIN, until), "connection");
        }
        return out;
    }
    void write(Bytes bytes, Clock::time_point until) const {
        while (!bytes.empty()) {
            const auto sent = send(fd, bytes.data(), bytes.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
            if (sent > 0) bytes = bytes.subspan(sent);
            else require((errno == EAGAIN || errno == EINTR) && wait(POLLOUT, until), "connection");
        }
    }
};
}

Data eth_receipt_reply(EthEngine& node, Bytes hashes, size_t limit, std::optional<uint64_t> first) {
    Data items;
    bool more = false;
    for (size_t i = 0; !hashes.empty() && i < most_items && items.size() < limit; ++i) {
        auto block = node.peer_receipts(fixed(hashes), i ? 0 : first.value_or(0), limit - items.size(), first ? &more : nullptr);
        if (!block) break;
        append(items, *block);
        if (more) break;
    }
    Data out;
    if (first) append(out, rlp(uint64_t(more)));
    append(out, list(items));
    return out;
}

struct EthPeers::State {
    struct Peer {
        Socket socket;
        uint64_t version{};
        std::optional<PublicKey> wanted; // Whom this node dialed.
        std::optional<sockaddr_in> to;
        PublicKey id{};
        std::atomic<bool> ready{}, ended{};
        std::thread thread{};
        Cipher sending{}, receiving{};
        Mac sent{}, received{};
        bool packed = false;
        uint64_t asked = 0;
        Clock::time_point heard{};
        std::vector<EthEngine::Pooled> offered; // Transactions that it announced.
        explicit Peer(int fd) : socket(fd) {}
    };
    EthEngine& node;
    const Secret secret;
    std::unique_ptr<Socket> listener, udp;
    std::string address;
    uint16_t port{}, discovery_port{};
    std::atomic<bool> stopping{};
    mutable std::mutex mutex;
    std::list<Peer> peers;
    std::mutex fetching; // One peer fetches at a time.
    std::thread accepting, discovering;

    explicit State(EthEngine& engine) : node(engine) {}
    ~State() {
        stopping = true;
        if (discovering.joinable()) discovering.join();
        if (accepting.joinable()) accepting.join();
        // Nothing adds a peer any more, and their threads may still take the lock.
        for (auto& peer : peers) shutdown(peer.socket.fd, SHUT_RDWR);
        for (auto& peer : peers) peer.thread.join();
    }

    bool start(int fd, std::optional<PublicKey> wanted = {}, std::optional<sockaddr_in> to = {}) {
        std::lock_guard lock(mutex);
        std::erase_if(peers, [](Peer& peer) { return peer.ended && (peer.thread.join(), true); });
        if (peers.size() >= (wanted ? most_peers : most_strangers)) return close(fd), false;
        const int on = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &on, sizeof on);
        auto& peer = peers.emplace_back(fd);
        peer.wanted = wanted;
        peer.to = to;
        peer.thread = std::thread([this, &peer] {
            try { serve(peer); }
            catch (const std::exception&) {} // The connection ends with whatever is wrong with it.
            peer.ready = false;
            shutdown(peer.socket.fd, SHUT_RDWR);
            peer.ended = true;
        });
        return true;
    }

    // EIP-8 packets: a size, then the sealed list with its padding.
    Data write_packet(const Peer& peer, const PublicKey& to, Bytes fields, Clock::time_point until) const {
        auto plain = list(fields);
        append(plain, random<128>());
        const size_t size = plain.size() + 1 + 64 + 16 + 32;
        const Data prefix{static_cast<unsigned char>(size >> 8), static_cast<unsigned char>(size)};
        auto packet = join(prefix, seal(to, plain, prefix));
        peer.socket.write(packet, until);
        return packet;
    }
    std::pair<Data, Data> read_packet(const Peer& peer, Clock::time_point until) const {
        const auto prefix = peer.socket.read(2, until);
        const size_t size = prefix[0] * 256 + prefix[1];
        require(size <= most_hello, "handshake");
        const auto sealed = peer.socket.read(size, until);
        return {join(prefix, sealed), open(secret, sealed, prefix)};
    }

    void shake(Peer& peer, Clock::time_point until) {
        const Secret once;
        const auto nonce = random();
        Hash other_nonce;
        PublicKey other_once;
        Data auth, ack;
        if (peer.wanted) {
            peer.id = *peer.wanted;
            secp256k1_ecdsa_recoverable_signature made;
            std::array<unsigned char, 65> signature;
            int parity = 0;
            const auto proof = secret.agree(peer.id) ^ nonce;
            require(secp256k1_ecdsa_sign_recoverable(curve(), &made, proof.data(), once.key.data(), nullptr, nullptr) &&
                    secp256k1_ecdsa_recoverable_signature_serialize_compact(curve(), signature.data(), &parity, &made));
            signature[64] = parity;
            auto fields = rlp(signature);
            append(fields, rlp(secret.shown));
            append(fields, rlp(nonce));
            append(fields, rlp(uint64_t(4)));
            auth = write_packet(peer, peer.id, fields, until);
            Data plain;
            std::tie(ack, plain) = read_packet(peer, until);
            Bytes in = plain;
            auto answer = need(in, true);
            other_once = fixed<64>(answer);
            other_nonce = fixed(answer);
        } else {
            Data plain;
            std::tie(auth, plain) = read_packet(peer, until);
            Bytes in = plain;
            auto offer = need(in, true);
            const auto signature = fixed<65>(offer);
            peer.id = fixed<64>(offer);
            other_nonce = fixed(offer);
            const auto proof = secret.agree(peer.id) ^ other_nonce;
            secp256k1_ecdsa_recoverable_signature given;
            secp256k1_pubkey point;
            unsigned char out[65];
            size_t size = sizeof out;
            require(signature[64] < 4 &&
                    secp256k1_ecdsa_recoverable_signature_parse_compact(curve(), &given, signature.data(), signature[64]) &&
                    secp256k1_ecdsa_recover(curve(), &point, &given, proof.data()) &&
                    secp256k1_ec_pubkey_serialize(curve(), out, &size, &point, SECP256K1_EC_UNCOMPRESSED), "handshake");
            std::copy(out + 1, out + 65, other_once.begin());
            auto fields = rlp(once.shown);
            append(fields, rlp(nonce));
            append(fields, rlp(uint64_t(4)));
            ack = write_packet(peer, peer.id, fields, until);
        }
        const auto agreed = once.agree(other_once);
        const auto nonces = peer.wanted ? join(other_nonce, nonce) : join(nonce, other_nonce); // That of the listener first.
        const auto shared = keccak(join(agreed, keccak(nonces)));
        const auto key = keccak(join(agreed, shared)), mac = keccak(join(agreed, key));
        const unsigned char zero[16]{};
        peer.sending = Cipher(EVP_aes_256_ctr(), key.data(), zero);
        peer.receiving = Cipher(EVP_aes_256_ctr(), key.data(), zero);
        peer.sent = Mac(mac, join(mac ^ other_nonce, peer.wanted ? auth : ack));
        peer.received = Mac(mac, join(mac ^ nonce, peer.wanted ? ack : auth));
    }

    static void write(Peer& peer, uint64_t code, Bytes payload) {
        auto frame = rlp(code);
        append(frame, peer.packed ? pack(payload) : Data(payload.begin(), payload.end()));
        const auto size = frame.size();
        frame.resize((size + 15) / 16 * 16);
        Data head(16);
        for (int i = 0; i < 3; ++i) head[i] = size >> (16 - 8 * i);
        head[3] = 0xc2, head[4] = head[5] = 0x80;
        auto out = peer.sending(head);
        append(out, peer.sent.mix(out));
        const auto sealed = peer.sending(frame);
        append(out, sealed);
        append(out, peer.sent.body(sealed));
        if (code == disconnect) send(peer.socket.fd, out.data(), out.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
        else peer.socket.write(out, Clock::now() + 30s);
    }

    static std::pair<uint64_t, Data> read(Peer& peer, Clock::time_point until) {
        const auto head = peer.socket.read(32, until);
        const auto first = Bytes(head).first(16);
        const auto tag = peer.received.mix(first);
        require(!CRYPTO_memcmp(tag.data(), head.data() + 16, 16), "authentication");
        const auto shown = peer.receiving(first);
        const size_t size = shown[0] << 16 | shown[1] << 8 | shown[2];
        // Incompressible data grows a little when it is packed.
        require(size && size <= (peer.packed ? most_message + most_message / 6 : most_hello), "message size");
        const auto sealed = peer.socket.read((size + 15) / 16 * 16 + 16, Clock::now() + 30s);
        const auto body = Bytes(sealed).first(sealed.size() - 16);
        require(!CRYPTO_memcmp(peer.received.body(body).data(), sealed.data() + body.size(), 16), "authentication");
        const auto plain = peer.receiving(body);
        auto in = Bytes(plain).first(size);
        const auto code = number(in);
        peer.heard = Clock::now();
        return {code, peer.packed ? unpack(in) : Data(in.begin(), in.end())};
    }

    Data own_status(uint64_t version) const {
        const auto now = node.network();
        auto fork = rlp(now.fork.hash);
        append(fork, rlp(now.fork.next));
        auto out = rlp(version);
        append(out, rlp(now.chain));
        append(out, rlp(now.genesis));
        append(out, list(fork));
        append(out, rlp(uint64_t(0)));
        append(out, rlp(now.height));
        append(out, rlp(now.head));
        return list(out);
    }

    void greet(Peer& peer, Clock::time_point until) {
        Data protocols;
        for (uint64_t version : {69, 70, 71}) {
            auto protocol = rlp(Data{'e', 't', 'h'});
            append(protocol, rlp(version));
            append(protocols, list(protocol));
        }
        auto fields = rlp(uint64_t(5));
        append(fields, rlp(Data{'n', '4', '2', '-', 'c'}));
        append(fields, list(protocols));
        append(fields, rlp(uint64_t(0)));
        append(fields, rlp(secret.shown));
        write(peer, hello, list(fields));
        const auto [code, message] = read(peer, until);
        require(code == hello, "hello");
        Bytes in = message;
        auto theirs = need(in, true);
        require(number(theirs) >= 5, "hello");
        need(theirs);
        auto offers = need(theirs, true);
        while (!offers.empty()) {
            auto one = need(offers, true);
            const auto name = need(one);
            const auto version = number(one);
            if (std::ranges::equal(name, std::string_view("eth")) && version >= 69 && version <= 71)
                peer.version = std::max(peer.version, version);
        }
        require(peer.version, "no common protocol");
        number(theirs);
        require(fixed<64>(theirs) == peer.id, "hello");
        peer.packed = true;
        write(peer, status, own_status(peer.version));
        for (;;) {
            const auto [kind, text] = read(peer, until);
            if (kind == ping) write(peer, pong, list({}));
            if (kind < status) {
                require(kind != disconnect, "disconnected");
                continue;
            }
            require(kind == status, "status");
            Bytes rest = text;
            auto values = need(rest, true);
            const auto now = node.network();
            require(number(values) == peer.version && number(values) == now.chain && fixed(values) == now.genesis, "another network");
            auto fork = need(values, true);
            const auto hash = fixed<4>(fork);
            require(node.same_forks({hash, number(fork)}), "other forks");
            return;
        }
    }

    static void refuse(Peer& peer) {
        write(peer, disconnect, list(Data{0x10})); // Subprotocol error.
        throw std::runtime_error("protocol violation");
    }

    void take_transaction(Peer& peer, Bytes item, std::span<const EthEngine::Pooled> asked = {}) {
        const auto typed = take(item, false);
        if (!node.offer(typed ? *typed : item, asked)) refuse(peer);
    }

    // Asks for announced transactions that the pool lacks.
    void collect(Peer& peer) {
        Data hashes;
        std::erase_if(peer.offered, [&](const auto& one) { return node.pooled(one.hash).has_value(); });
        size_t left = most_answer, count = 0;
        for (const auto& one : peer.offered) {
            if (count == 256 || one.size > left) break;
            ++count;
            append(hashes, rlp(one.hash));
            left -= one.size;
        }
        if (!hashes.empty()) {
            const auto reply = ask(peer, get_pooled, list(hashes));
            const auto asked = std::span(peer.offered).first(count);
            // A complete reply is in request order. Check announcements before verifying any blob proofs.
            if (reply.size() == count) for (size_t i = 0; i < count; ++i) {
                Bytes item = reply[i];
                const auto typed = take(item, false);
                if (!asked[i].matches(typed && !typed->empty() ? typed->front() : 0, typed ? typed->size() : item.size())) refuse(peer);
            }
            for (const auto& item : reply) take_transaction(peer, item, asked);
        }
        peer.offered.erase(peer.offered.begin(), peer.offered.begin() + count);
    }

    // Answers a request, or drops what this node does not use.
    void answer(Peer& peer, uint64_t code, Bytes message) {
        if (code == ping) return write(peer, pong, list({}));
        require(code != disconnect, "disconnected");
        if (code == block_range) {
            auto fields = need(message, true);
            const auto first = number(fields);
            if (first > number(fields) || fixed(fields) == Hash{} || !fields.empty() || !message.empty()) refuse(peer);
            return;
        }
        if (code == announced) {
            auto fields = need(message, true);
            auto types = need(fields);
            auto sizes = need(fields, true);
            auto hashes = need(fields, true);
            while (!hashes.empty()) {
                if (types.empty() || sizes.empty()) refuse(peer);
                const auto size = number(sizes);
                const auto hash = fixed(hashes);
                if (peer.offered.size() < 4096 && size <= most_answer) peer.offered.push_back({hash, types.front(), size});
                types = types.subspan(1);
            }
            if (!types.empty() || !sizes.empty() || !fields.empty() || !message.empty()) refuse(peer);
            return;
        }
        if (code == transactions) {
            auto items = need(message, true);
            while (!items.empty()) take_transaction(peer, next_item(items));
            return;
        }
        if (code != get_headers && code != get_bodies && code != get_pooled && code != get_receipts && !(code == get_access && peer.version >= 71)) return;
        auto fields = need(message, true);
        auto out = rlp(number(fields));
        std::vector<Data> found;
        if (code == get_headers) {
            auto query = need(fields, true);
            auto origin = need(query);
            const auto amount = number(query), skip = number(query), backward = number(query);
            if (origin.size() == 32) {
                Hash hash;
                std::ranges::copy(origin, hash.begin());
                found = node.headers(hash, amount, skip, backward);
            } else {
                auto digits = rlp(origin);
                Bytes in = digits;
                found = node.headers(number(in), amount, skip, backward);
            }
        } else if (code == get_receipts) {
            std::optional<uint64_t> first;
            if (peer.version >= 70) first = number(fields);
            append(out, eth_receipt_reply(node, need(fields, true), most_answer, first));
            return write(peer, receipts, list(out));
        } else {
            auto hashes = need(fields, true);
            size_t size = 0;
            for (uint64_t i = 0; !hashes.empty() && i < most_items && size < most_answer; ++i) {
                const auto hash = fixed(hashes);
                auto one = code == get_access ? node.access_list(hash) : code == get_bodies ? node.body(hash) : node.pooled(hash);
                if (!one) continue;
                size += one->size();
                found.push_back(code != get_pooled || one->front() >= 0xc0 ? std::move(*one) : rlp(*one));
            }
        }
        Data items;
        for (const auto& item : found) append(items, item);
        append(out, list(items));
        write(peer, code + 1, list(out));
    }

    // The items of the answer to one request. Requests of the peer are answered in between.
    std::vector<Data> ask(Peer& peer, uint64_t code, Bytes query) {
        auto fields = rlp(++peer.asked);
        append(fields, query);
        write(peer, code, list(fields));
        const auto until = Clock::now() + 15s;
        for (;;) {
            require(!stopping && Clock::now() < until, "no answer");
            const auto [kind, message] = read(peer, until);
            if (kind != code + 1) {
                answer(peer, kind, message);
                continue;
            }
            Bytes in = message;
            auto answered = need(in, true);
            if (number(answered) != peer.asked) continue;
            auto items = need(answered, true);
            std::vector<Data> out;
            while (!items.empty()) {
                const auto item = next_item(items);
                out.emplace_back(item.begin(), item.end());
            }
            return out;
        }
    }

    // Headers from the wanted block back to a known one, each named by the one after it. Then the bodies, oldest first.
    // False when the peer has no such block.
    bool fetch(Peer& peer, const Hash& wanted) {
        std::vector<std::pair<EthHeader, Data>> missing;
        const auto last = node.payload(wanted); // From the consensus client. The peer may lack it.
        for (auto next = last ? last->parent : wanted; !node.knows(next);) {
            auto query = rlp(next);
            append(query, rlp(most_items));
            append(query, rlp(uint64_t(0)));
            append(query, rlp(uint64_t(1)));
            const auto got = ask(peer, get_headers, list(query));
            if (got.empty()) return false;
            for (const auto& raw : got) {
                const auto header = node.header(raw);
                require(header && header->hash == next && header->number &&
                        (missing.empty() || header->number == missing.back().first.number - 1), "headers");
                next = header->parent;
                missing.emplace_back(*header, raw);
                if (node.knows(next)) break;
            }
        }
        while (!missing.empty()) {
            Data hashes;
            const size_t count = std::min<size_t>(missing.size(), 64);
            for (size_t i = 1; i <= count; ++i) append(hashes, rlp(missing[missing.size() - i].first.hash));
            const auto got = ask(peer, get_bodies, list(hashes));
            if (got.empty()) return false;
            require(got.size() <= count, "bodies");
            for (const auto& body : got) {
                const auto& [header, raw] = missing.back();
                Bytes in = body;
                const auto lists = need(in, true);
                // A body that is not the header's says nothing about the block.
                require(eth_body_matches(header, lists), "bodies");
                node.import(list(join(raw, lists)), false);
                missing.pop_back();
            }
        }
        if (last) node.import(last->block, false);
        return true;
    }

    // Names a new transaction in the pool, which the peer may ask for.
    static void announce(Peer& peer, const EthEngine::Pooled& one) {
        auto fields = rlp(Data{one.type});
        append(fields, list(rlp(one.size)));
        append(fields, list(rlp(one.hash)));
        write(peer, announced, list(fields));
    }

    void serve(Peer& peer) {
        const auto until = Clock::now() + 10s;
        if (peer.to && connect(peer.socket.fd, reinterpret_cast<const sockaddr*>(&*peer.to), sizeof *peer.to)) {
            int wrong = 0;
            socklen_t size = sizeof wrong;
            require(errno == EINPROGRESS && peer.socket.wait(POLLOUT, until) &&
                    !getsockopt(peer.socket.fd, SOL_SOCKET, SO_ERROR, &wrong, &size) && !wrong, "connection");
        }
        shake(peer, until);
        require(peer.id != secret.shown, "itself");
        greet(peer, until);
        {
            std::lock_guard lock(mutex);
            require(std::ranges::none_of(peers, [&](const Peer& other) { return other.ready && other.id == peer.id; }), "connected twice");
            peer.ready = true;
        }
        bool pinged = false;
        std::optional<Hash> lacks; // The peer did not have it.
        Clock::time_point again{};
        uint64_t told = 0;
        while (!stopping) {
            if (peer.socket.wait(POLLIN, Clock::now() + (peer.offered.empty() ? 200ms : 0ms))) {
                const auto [code, message] = read(peer, Clock::now() + 30s);
                answer(peer, code, message);
                pinged = false;
            }
            const auto now = Clock::now();
            require(now - peer.heard < 60s, "silent");
            if (now - peer.heard > 30s && !pinged) write(peer, ping, list({})), pinged = true;
            for (const auto& one : node.pooled(told)) announce(peer, one);
            collect(peer);
            const auto wanted = node.wanted();
            if (!wanted || (wanted == lacks && now < again)) continue;
            const std::unique_lock turn(fetching, std::try_to_lock);
            if (!turn || fetch(peer, *wanted)) continue;
            lacks = wanted;
            again = now + 2s;
        }
    }
};

EthPeers::EthPeers(EthEngine& node, const std::string& address, std::optional<uint16_t> port,
                   std::optional<uint16_t> discv4, std::optional<uint16_t> discv5) : state(std::make_unique<State>(node)) {
    sockaddr_in at{};
    at.sin_family = AF_INET;
    require(inet_pton(AF_INET, address.c_str(), &at.sin_addr) == 1, "devp2p needs an IPv4 address");
    state->address = address;
    socklen_t size = sizeof at;
    if (port) {
        at.sin_port = htons(*port);
        const int fd = peer_socket(), on = 1;
        require(fd >= 0, "socket");
        state->listener = std::make_unique<Socket>(fd);
        require(!setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof on) && !bind(fd, reinterpret_cast<sockaddr*>(&at), size) &&
                !listen(fd, 16) && !getsockname(fd, reinterpret_cast<sockaddr*>(&at), &size), "cannot listen for devp2p");
        state->port = ntohs(at.sin_port);
        state->accepting = std::thread([s = state.get()] {
            while (!s->stopping) {
                if (!s->listener->wait(POLLIN, Clock::now() + 200ms)) continue;
                const int one = peer_socket(s->listener->fd);
                if (one >= 0) s->start(one);
                else std::this_thread::sleep_for(100ms); // Without a free file descriptor.
            }
        });
    }
    if (discv4 || discv5) {
        require(!discv4 || !discv5 || discv4 == discv5, "discovery versions share a UDP port");
        at.sin_port = htons(discv4 ? *discv4 : *discv5);
        state->udp = std::make_unique<Socket>(socket(AF_INET, SOCK_DGRAM, 0));
        const auto udp = state->udp->fd;
        require(udp >= 0 && !fcntl(udp, F_SETFD, FD_CLOEXEC) && !bind(udp, reinterpret_cast<sockaddr*>(&at), size) &&
                !getsockname(udp, reinterpret_cast<sockaddr*>(&at), &size), "cannot bind discovery");
        state->discovery_port = ntohs(at.sin_port);
        state->discovering = std::thread([s = state.get(), at, udp, discv4, discv5] {
            discovery::serve(udp, at, s->port, curve(), s->secret.key, s->secret.shown, bool(discv4), bool(discv5), s->stopping);
        });
    }
}

EthPeers::~EthPeers() = default;

std::string EthPeers::enode() const {
    std::string key;
    boost::algorithm::hex_lower(state->secret.shown, std::back_inserter(key));
    auto url = "enode://" + key + "@" + state->address + ":" + std::to_string(state->port);
    if (state->udp && state->discovery_port != state->port) url += "?discport=" + std::to_string(state->discovery_port);
    return url;
}

bool EthPeers::add(std::string_view enode) {
    if (!state->listener) return false;
    constexpr std::string_view scheme = "enode://";
    if (!enode.starts_with(scheme) || enode.size() < scheme.size() + 129 || enode[scheme.size() + 128] != '@') return false;
    PublicKey id;
    Data key;
    try { key = unhex("0x" + std::string(enode.substr(scheme.size(), 128))); }
    catch (const std::invalid_argument&) { return false; }
    std::ranges::copy(key, id.begin());
    auto place = enode.substr(scheme.size() + 129);
    place = place.substr(0, place.find('?')); // The port for discovery.
    const auto colon = place.rfind(':');
    if (colon == place.npos) return false;
    sockaddr_in to{};
    to.sin_family = AF_INET;
    uint16_t port = 0;
    const auto digits = place.substr(colon + 1);
    const auto [end, wrong] = std::from_chars(digits.data(), digits.data() + digits.size(), port);
    if (wrong != std::errc{} || end != digits.data() + digits.size() || !port ||
        inet_pton(AF_INET, std::string(place.substr(0, colon)).c_str(), &to.sin_addr) != 1) return false;
    to.sin_port = htons(port);
    const int fd = peer_socket();
    return fd >= 0 && state->start(fd, id, to);
}

size_t EthPeers::count() const {
    std::lock_guard lock(state->mutex);
    return std::ranges::count_if(state->peers, [](const State::Peer& peer) { return peer.ready.load(); });
}
}
