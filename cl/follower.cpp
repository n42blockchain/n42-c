#include "choice.hpp"
#include "../peer.hpp"
#include <algorithm>
#include <boost/asio/ip/tcp.hpp>
#include <boost/endian/conversion.hpp>
#include <charconv>
#include <ctime>
#include <fstream>
#include <iostream>

using namespace n42::cl;

using namespace boost::endian;

static void dial(std::string_view addr, const Choice& store) {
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
    constexpr std::string_view status = "/eth2/beacon_chain/req/status/2/ssz_snappy";
    constexpr std::string_view ping = "/eth2/beacon_chain/req/ping/1/ssz_snappy";
    constexpr std::string_view metadata = "/eth2/beacon_chain/req/metadata/3/ssz_snappy";
    constexpr std::string_view goodbye = "/eth2/beacon_chain/req/goodbye/1/ssz_snappy";
    auto local = store.anchor_status(std::time(nullptr));
    auto check = [&](Bytes msg) {
        if (!store.compatible(local, msg)) throw std::runtime_error("incompatible peer status");
    };
    const n42::PeerSocket::Rpc rpcs[]{
        {status, 92, [&](Bytes msg) { check(msg); return local; }},
        {ping, 8, [](Bytes) { return Data(8); }},
        {metadata, 0, [](Bytes) { Data meta(25); meta[17] = 4; return meta; }},
        {goodbye, 8, [](Bytes) { return Data{}; }},
    };
    peer.consensus = rpcs;
    if (!peer.noise(pin)) throw std::runtime_error("Noise handshake failed");
    if (!n42::PeerStream(peer).negotiate("/yamux/1.0.0")) throw std::runtime_error("yamux negotiation failed");
    if (!n42::PeerStream(peer, 1).identify(status)) throw std::runtime_error("peer identification failed");
    auto remote = n42::PeerStream(peer, 3).request(status, local, 92);
    check(remote);
    std::cout << "remote head=" << load_little_u64(remote.data() + 76)
              << " finalized=" << load_little_u64(remote.data() + 36) << '\n';
    auto pong = n42::PeerStream(peer, 5).request(ping, Data(8), 8);
    auto meta = n42::PeerStream(peer, 7).request(metadata, {}, 25);
    auto custody = load_little_u64(meta.data() + 17);
    if (custody < 4 || custody > custody_group_count || (meta[16] & 0xf0)) throw std::runtime_error("invalid metadata");
    std::cout << "pong=" << load_little_u64(pong.data()) << " custody=" << custody << '\n';
    auto at = store.blocks.at(store.anchor).slot;
    auto head = load_little_u64(remote.data() + 76);
    if (head < at) throw std::runtime_error("peer behind checkpoint");
    auto start = head == at ? at : std::max(at + 1, load_little_u64(remote.data() + 84));
    auto count = std::min<uint64_t>(128, head - start + 1);
    Data range(24);
    store_little_u64(range.data(), start);
    store_little_u64(range.data() + 8, count);
    range[16] = 1;
    n42::PeerStream blocks(peer, 9);
    blocks.request("/eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy", range, 0);
    auto id = store.anchor;
    std::array<unsigned char, 4> context;
    size_t received = 0;
    while (!blocks.finished()) {
        if (++received > count) throw std::runtime_error("extra block");
        auto signed_block = decode(store.types.at("SignedBeaconBlock"), blocks.context_chunk(context));
        const auto& block = signed_block.children[0];
        auto slot = get(block.children[0]);
        if (slot < start || slot - start >= count || context != store.fork_digest(slot / store.slots) ||
            (head > store.slot() && (slot <= at || !std::ranges::equal(block.children[2].bytes, id))))
            throw std::runtime_error("inconsistent block range");
        at = slot;
        id = root(store.types.at("BeaconBlock"), block);
    }
    if (!received || (start == store.slot() && id != store.anchor) ||
        (head == at && !std::ranges::equal(Bytes(remote).subspan(44, 32), id)))
        throw std::runtime_error("missing or conflicting block");
    uint32_t stream = 11;
    auto fetch = [&](std::string_view protocol, Bytes body) {
        n42::PeerStream rpc(peer, stream);
        stream += 2;
        rpc.request(protocol, body, 0);
        auto chunk = rpc.context_chunk(context);
        if (!rpc.finished() || (!chunk.empty() && context != store.fork_digest(at / store.slots)))
            throw std::runtime_error("extra response or wrong fork context");
        return chunk;
    };
    auto by_root = fetch("/eth2/beacon_chain/req/beacon_blocks_by_root/2/ssz_snappy", id);
    auto signed_block = decode(store.types.at("SignedBeaconBlock"), by_root);
    if (root(store.types.at("BeaconBlock"), signed_block.children[0]) != id)
        throw std::runtime_error("wrong block root");
    std::cout << "blocks verified by range and root count=" << received << " last=" << at << '\n';
    const auto& block = signed_block.children[0].children;
    const auto& body = block[4].children;
    range.resize(16);
    store_little_u64(range.data(), at);
    store_little_u64(range.data() + 8, 1);
    auto bid = store.gloas ? &body[10].children[0] : nullptr;
    if (bid) {
        unsigned envelopes = 0;
        auto check_envelope = [&](const Data& bytes) {
            if (bytes.empty()) return;
            auto envelope = decode(store.types.at("SignedExecutionPayloadEnvelope"), bytes);
            if (!matches_envelope(store.types, id, signed_block.children[0], envelope))
                throw std::runtime_error("unrelated payload envelope");
            ++envelopes;
        };
        check_envelope(fetch("/eth2/beacon_chain/req/execution_payload_envelopes_by_range/1/ssz_snappy", range));
        check_envelope(fetch("/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy", id));
        std::cout << "envelope responses=" << envelopes << '\n';
    }
    // Request column zero of one block. The variable list starts after the fixed fields.
    range.resize(28);
    range[16] = 20;
    Data identifier(48);
    identifier[0] = 4;
    std::ranges::copy(id, identifier.begin() + 4);
    identifier[36] = 36;
    unsigned columns = 0;
    auto check_column = [&](const Data& bytes) {
        if (bytes.empty()) return;
        auto column = decode(store.types.at("DataColumnSidecar"), bytes);
        if (get(column.children[0]) || !verify_column(store.types, id, column, bid))
            throw std::runtime_error("invalid column response");
        ++columns;
    };
    check_column(fetch("/eth2/beacon_chain/req/data_column_sidecars_by_range/1/ssz_snappy", range));
    check_column(fetch("/eth2/beacon_chain/req/data_column_sidecars_by_root/1/ssz_snappy", identifier));
    std::cout << "column responses=" << columns << '\n';
    n42::PeerStream(peer, stream).request(goodbye, Data{1,0,0,0,0,0,0,0}, 0);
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
    if (argc == 7) dial(argv[6], store);
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
