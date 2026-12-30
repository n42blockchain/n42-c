#include "choice.hpp"
#include "../peer.hpp"
#include <algorithm>
#include <boost/asio/ip/tcp.hpp>
#include <boost/endian/conversion.hpp>
#include <charconv>
#include <ctime>
#include <fstream>
#include <iostream>
#include <openssl/rand.h>

using namespace n42::cl;

using namespace boost::endian;

static void fetch_data(n42::PeerSocket& peer, uint32_t& stream, const Choice& store, uint64_t at, const Hash& id) {
    std::array<unsigned char, 4> context;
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
    const auto& block = signed_block.children[0].children;
    const auto& body = block[4].children;
    Data range(16);
    store_little_u64(range.data(), at);
    store_little_u64(range.data() + 8, 1);
    auto bid = store.gloas ? &body[10].children[0] : nullptr;
    unsigned envelopes = 0;
    if (bid) {
        auto check_envelope = [&](const Data& bytes) {
            if (bytes.empty()) return;
            auto envelope = decode(store.types.at("SignedExecutionPayloadEnvelope"), bytes);
            if (!matches_envelope(store.types, id, signed_block.children[0], envelope))
                throw std::runtime_error("unrelated payload envelope");
            ++envelopes;
        };
        check_envelope(fetch("/eth2/beacon_chain/req/execution_payload_envelopes_by_range/1/ssz_snappy", range));
        check_envelope(fetch("/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy", id));
        if (!envelopes) std::cout << "payload pending slot=" << at << '\n';
    }
    if ((bid ? bid->children[10] : body[11]).children.empty()) return;
    auto missing = store.samples;
    std::vector<Value> columns;
    for (bool by_root : {false, true}) {
        if (missing.empty()) break;
        // SSZ offsets for a single variable-length identifier or a one-slot range.
        Data query = by_root ? Data(40) : range;
        if (by_root) {
            query[0] = 4;
            std::ranges::copy(id, query.begin() + 4);
            query[36] = 36;
        } else query.insert(query.end(), {20, 0, 0, 0});
        for (auto index : missing) {
            query.push_back(index);
            query.resize(query.size() + 7);
        }
        n42::PeerStream rpc(peer, stream);
        stream += 2;
        rpc.request(by_root ? "/eth2/beacon_chain/req/data_column_sidecars_by_root/1/ssz_snappy" :
                              "/eth2/beacon_chain/req/data_column_sidecars_by_range/1/ssz_snappy", query, 0);
        while (!rpc.finished()) {
            auto bytes = rpc.context_chunk(context);
            if (bytes.empty()) break;
            auto column = decode(store.types.at("DataColumnSidecar"), bytes);
            if (context != store.fork_digest(at / store.slots) || !missing.erase(get(column.children[0])))
                throw std::runtime_error("unexpected column");
            columns.push_back(std::move(column));
        }
    }
    auto verdict = verify_columns(store.types, id, columns, bid, store.samples);
    if (verdict == Verdict::reject) throw std::runtime_error("invalid column response");
    std::cout << "slot=" << at << " samples=" << columns.size()
              << (verdict == Verdict::ignore ? " pending" : " verified") << '\n';
}

static void dial(std::string_view addr, Choice& store) {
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
    std::array<unsigned char, 4> digest;
    std::copy_n(local.begin(), digest.size(), digest.begin());
    Gossip gossip(store, digest);
    peer.on_consensus_gossip = [&](std::string_view topic, Bytes packet) {
        using namespace std::chrono;
        auto now = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
        if (gossip.check(topic, packet, now) == Verdict::valid) std::cout << "accepted " << topic << '\n';
    };
    if (!peer.subscribe(5, false, gossip.topics)) throw std::runtime_error("meshsub negotiation failed");
    std::cout << "subscribed topics=" << gossip.topics.size() << '\n';
    auto pong = n42::PeerStream(peer, 7).request(ping, Data(8), 8);
    auto meta = n42::PeerStream(peer, 9).request(metadata, {}, 25);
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
    n42::PeerStream blocks(peer, 11);
    blocks.request("/eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy", range, 0);
    auto id = store.anchor;
    std::array<unsigned char, 4> context;
    size_t received = 0;
    std::map<uint64_t, Hash> targets;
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
        if (store.gloas || !block.children[4].children[11].children.empty()) targets[at] = id;
    }
    if (!received || (start == store.slot() && id != store.anchor) ||
        (head == at && !std::ranges::equal(Bytes(remote).subspan(44, 32), id)))
        throw std::runtime_error("missing or conflicting block");
    uint32_t stream = 13;
    targets[at] = id;
    for (auto& [slot, block_root] : targets) fetch_data(peer, stream, store, slot, block_root);
    std::cout << "blocks checked by range count=" << received << " last=" << at << '\n';
    n42::PeerStream(peer, stream).request(goodbye, Data{1,0,0,0,0,0,0,0}, 0);
}

int main(int argc, char** argv) try {
    if (argc < 6 || argc > 8) throw std::invalid_argument(
        "usage: cl_follower minimal|mainnet fulu|gloas 0xBLOCK_ROOT state.ssz block.ssz [MULTIADDR [0xNODE_ID]]");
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
    if (argc >= 7) {
        Hash node{};
        if (argc == 8) {
            auto bytes = unhex(argv[7]);
            if (bytes.size() != node.size()) throw std::invalid_argument("node ID");
            std::reverse_copy(bytes.begin(), bytes.end(), node.begin());
        } else if (RAND_bytes(node.data(), node.size()) != 1) throw std::runtime_error("temporary node ID");
        store.samples = custody_groups(node, 8);
        dial(argv[6], store);
    }
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
