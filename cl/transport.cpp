#include "transport.hpp"
#include <boost/endian/conversion.hpp>
#include <csignal>
#include <ctime>
#include <boost/asio/ip/tcp.hpp>
#include <charconv>
#include <iostream>
#include <ranges>
#include <thread>
#include <openssl/bn.h>

using namespace n42::codec;
using namespace boost::endian;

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

static void put_length(Data& out, size_t n) {
    while (n >= 128) {
        out.push_back(128 | (n & 127));
        n >>= 7;
    }
    out.push_back(n);
}

static Data subscriptions(const std::vector<std::string>& topics, bool subscribe) {
    auto field = [](Data& out, unsigned char tag, Bytes value) {
        out.push_back(tag);
        put_length(out, value.size());
        append(out, value);
    };
    Data rpc, control;
    for (auto& name : topics) {
        Bytes topic{reinterpret_cast<const unsigned char*>(name.data()), name.size()};
        Data sub{8, subscribe}, join;
        field(sub, 18, topic);
        field(rpc, 10, sub);
        field(join, 10, topic);
        field(control, subscribe ? 26 : 34, join);
    }
    field(rpc, 26, control);
    Data result;
    put_length(result, rpc.size());
    append(result, rpc);
    return result;
}

static size_t length(Bytes& bytes) {
    size_t value = 0;
    for (unsigned shift = 0; shift < 28; shift += 7) {
        if (bytes.empty()) return SIZE_MAX;
        auto b = bytes.front();
        bytes = bytes.subspan(1);
        value |= size_t(b & 127) << shift;
        if (b < 128) return value;
    }
    throw std::runtime_error("invalid meshsub length");
}

static Bytes field(Bytes& bytes, size_t& tag) {
    tag = length(bytes);
    auto size = length(bytes);
    if (tag < 10 || (tag & 7) != 2 || size > bytes.size()) throw std::runtime_error("invalid meshsub field");
    auto value = bytes.first(size);
    bytes = bytes.subspan(size);
    return value;
}

static void publications(n42::cl::Gossip& gossip, Data& data) {
    using namespace std::chrono;
    Bytes rest(data);
    while (!rest.empty()) {
        auto next = rest;
        auto size = length(next);
        if (size == SIZE_MAX) break;
        if (size > 12 << 20) throw std::runtime_error("oversized meshsub RPC");
        if (size > next.size()) break;
        auto rpc = next.first(size);
        rest = next.subspan(size);
        while (!rpc.empty()) {
            size_t tag;
            auto msg = field(rpc, tag);
            if (tag != 18) continue;
            Bytes packet;
            std::string_view topic;
            while (!msg.empty()) {
                auto value = field(msg, tag);
                if (tag == 18) packet = value;
                if (tag == 34) topic = {reinterpret_cast<const char*>(value.data()), value.size()};
            }
            auto now = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
            if (!packet.empty() && gossip.check(topic, packet, now) == n42::cl::Verdict::valid)
                std::cout << "accepted " << topic << '\n';
        }
    }
    data.erase(data.begin(), data.end() - rest.size());
}

static volatile std::sig_atomic_t stopping;
static void stop(int) { stopping = 1; }

struct Peer { boost::asio::ip::tcp::endpoint at; Data pin; };

static Peer parse(std::string_view addr) {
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
    return {{host, port}, pin};
}

void n42::cl::follow(std::string_view peers, Choice& store, const Execution& engine) {
    std::vector<std::string> list;
    for (auto part : std::views::split(peers, ',')) parse(list.emplace_back(part.begin(), part.end()));
    Live live(store, engine);
    for (size_t i = 0;; ++i) {
        // Nothing that a peer does ends the program.
        try { dial(list[i % list.size()], store, true, &live); }
        catch (const std::exception& e) { std::cout << "peer lost: " << e.what() << std::endl; }
        live.columns = {};
        for (int wait = 0; wait < 6; ++wait) {
            if (stopping) return;
            try { live.step(std::time(nullptr)); }
            catch (const std::exception& e) { std::cout << e.what() << std::endl; }
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
        }
    }
}

void n42::cl::dial(std::string_view addr, Choice& store, bool follow, Live* live) {
    using namespace boost::asio;
    const auto [at_address, pin] = parse(addr);
    io_context io;
    ip::tcp::socket socket(io);
    socket.open(ip::tcp::v4());
    int fd = socket.native_handle();
    timeval timeout{5, 0};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout) ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout)) throw std::runtime_error("timeout setup");
    socket.connect(at_address); // Within the same timeout.
    n42::PeerSocket peer(fd);
    constexpr std::string_view status = "/eth2/beacon_chain/req/status/2/ssz_snappy";
    constexpr std::string_view ping = "/eth2/beacon_chain/req/ping/1/ssz_snappy";
    constexpr std::string_view metadata = "/eth2/beacon_chain/req/metadata/3/ssz_snappy";
    constexpr std::string_view goodbye = "/eth2/beacon_chain/req/goodbye/1/ssz_snappy";
    std::array<unsigned char, 4> digest;
    std::copy_n(store.local_status(std::time(nullptr)).begin(), digest.size(), digest.begin());
    Gossip gossip(store, digest);
    std::optional<PeerStream> sub;
    auto send_topics = [&](const auto& topics, bool subscribe) {
        if (!sub->write(subscriptions(topics, subscribe))) throw std::runtime_error("meshsub update failed");
    };
    auto local_status = [&] {
        auto local = store.local_status(std::time(nullptr));
        if (sub) refresh_topics(gossip, local, send_topics);
        return local;
    };
    auto check = [&](Bytes local, Bytes msg) {
        if (!store.compatible(local, msg)) throw std::runtime_error("incompatible peer status");
    };
    struct Rpc {
        std::string_view name;
        size_t size;
        std::function<Data(Bytes)> answer;
    };
    NoiseIdentity identity;
    constexpr std::string_view identify = "/ipfs/id/1.0.0", mesh = "/meshsub/1.2.0";
    const Rpc rpcs[]{
        {identify, 0, {}}, {mesh, 0, {}},
        {status, 92, [&](Bytes msg) { auto local = local_status(); check(local, msg); return local; }},
        {ping, 8, [](Bytes) { return Data(8); }},
        {metadata, 0, [](Bytes) { Data meta(25); meta[17] = 4; return meta; }},
        {goodbye, 8, [](Bytes) { return Data{}; }},
    };
    struct Input {
        bool hello{};
        const Rpc* rpc{};
        Data data;
    };
    std::map<uint32_t, Input> inputs;
    auto inbound = [&](uint32_t id, unsigned flags, Bytes bytes, uint32_t) {
        auto control = [&](unsigned flag, uint32_t credit = 0) {
            uint32_t words[]{htonl(0x10000 | flag), htonl(id), htonl(credit)};
            return peer.send_all({reinterpret_cast<const unsigned char*>(words), sizeof words});
        };
        if (flags & 8) { inputs.erase(id); return true; }
        if (flags & 1) {
            if (inputs.size() >= 8 || !inputs.try_emplace(id).second) return control(8);
            if (!control(2)) return false;
        }
        auto it = inputs.find(id);
        if (it == inputs.end()) return true;
        auto& [hello, rpc, data] = it->second;
        PeerStream reply(peer, id);
        if ((!rpc || rpc->name != mesh) && data.size() + bytes.size() > 65536) return false;
        data.insert(data.end(), bytes.begin(), bytes.end());
        while (!rpc && !data.empty()) {
            size_t n = data.front();
            if (n < 2 || n >= 128) return false;
            if (data.size() <= n) break;
            if (data[n] != '\n') return false;
            std::string_view name(reinterpret_cast<const char*>(data.data() + 1), n - 1);
            if (!hello) {
                if (name != "/multistream/1.0.0") return false;
                hello = true;
            } else {
                rpc = std::ranges::find(rpcs, name, &Rpc::name);
                if (rpc == std::end(rpcs)) {
                    rpc = nullptr;
                    if (!reply.write(Data{3, 'n', 'a', '\n'})) return false;
                    data.erase(data.begin(), data.begin() + n + 1);
                    continue;
                }
            }
            if (!reply.write(Bytes(data).first(n + 1))) return false;
            data.erase(data.begin(), data.begin() + n + 1);
        }
        if (rpc && rpc->name == mesh) {
            publications(gossip, data);
            if (flags & 4) inputs.erase(it);
            return bytes.empty() || control(0, bytes.size());
        }

        if (rpc && rpc->name == identify && data.empty()) {
            inputs.erase(it);
            auto key = identity.public_key();
            Data info{10, 36, 8, 1, 18, 32};
            info.insert(info.end(), key.begin(), key.end());
            for (auto& entry : rpcs) {
                info.push_back(26);
                info.push_back(entry.name.size());
                info.insert(info.end(), entry.name.begin(), entry.name.end());
            }
            Data message;
            put_length(message, info.size());
            append(message, info);
            return reply.write(message, true);
        }
        if (!(flags & 4)) return true;
        if (!rpc || !rpc->answer) { inputs.erase(it); return true; }
        if (!rpc->size && !data.empty()) return false;
        auto body = rpc->size ? PeerStream::rpc_chunk(data, rpc->size) : Data{};
        if (body.size() != rpc->size) return false;
        auto answer = rpc->answer(body);
        inputs.erase(it);
        if (answer.empty()) return false;
        auto response = PeerStream::rpc_frame(answer);
        response.insert(response.begin(), 0);
        return reply.write(response, true);
    };
    auto stream = [&](uint32_t id) {
        PeerStream result(peer, id);
        result.on_inbound = inbound;
        return result;
    };
    uint32_t next = 3;
    auto open = [&](std::string_view protocol, Bytes body) {
        auto rpc = stream(next);
        next += 2;
        if (!rpc.negotiate(protocol) || !rpc.write(body.empty() ? Data{} : PeerStream::rpc_frame(body), true))
            throw std::runtime_error("request failed: " + std::string(protocol));
        return rpc;
    };
    auto request = [&](std::string_view protocol, Bytes body, size_t size) {
        auto rpc = open(protocol, body);
        unsigned char code;
        if (!rpc.read({&code, 1}) || code) throw std::runtime_error("request refused: " + std::string(protocol));
        auto result = rpc.rpc_chunk(size);
        if (result.size() != size || !rpc.finished()) throw std::runtime_error("bad response: " + std::string(protocol));
        return result;
    };
    if (!peer.noise(pin, identity)) throw std::runtime_error("Noise handshake failed");
    if (!n42::PeerStream(peer).negotiate("/yamux/1.0.0")) throw std::runtime_error("yamux negotiation failed");
    if (!stream(1).identify()) throw std::runtime_error("peer identification failed");
    auto exchange_status = [&] {
        auto local = local_status();
        auto remote = request(status, local, 92);
        check(local, remote);
        return remote;
    };
    auto remote = exchange_status();
    std::cout << "remote head=" << load_little_u64(remote.data() + 76)
              << " finalized=" << load_little_u64(remote.data() + 36) << '\n';
    auto writer = stream(next);
    next += 2;
    if (!writer.negotiate(mesh)) throw std::runtime_error("meshsub negotiation failed");
    sub.emplace(std::move(writer));
    send_topics(gossip.topics, true);
    std::cout << "subscribed topics=" << gossip.topics.size() << '\n';
    auto pong = request(ping, Data(8), 8);
    auto meta = request(metadata, {}, 25);
    auto custody = load_little_u64(meta.data() + 17);
    if (custody < 4 || custody > custody_group_count || (meta[16] & 0xf0)) throw std::runtime_error("invalid metadata");
    std::cout << "pong=" << load_little_u64(pong.data()) << " custody=" << custody << '\n';
    std::array<unsigned char, 4> context;
    auto chunk = [&](PeerStream& rpc) {
        if (rpc.finished()) return Data{};
        unsigned char code;
        if (!rpc.read({&code, 1})) throw std::runtime_error("missing response code");
        if (code == 3) { // ResourceUnavailable
            rpc.rpc_chunk(256);
            if (rpc.finished()) return Data{};
        }
        if (code || !rpc.read(context)) throw std::runtime_error("invalid response code or context");
        auto data = rpc.rpc_chunk(10 << 20);
        if (data.empty()) throw std::runtime_error("invalid SSZ-Snappy chunk");
        return data;
    };
    auto at = store.blocks.at(store.anchor).slot;
    auto id = store.anchor;
    std::map<uint64_t, Target> targets;
    uint64_t round = 0;
    auto start = at;
    auto fetch_range = [&](uint64_t head) {
        if (head > at) start = std::max({start, at + 1, load_little_u64(remote.data() + 84)});
        auto count = std::min<uint64_t>(128 - targets.size(), head - start + 1);
        Data range(24);
        store_little_u64(range.data(), start);
        store_little_u64(range.data() + 8, count);
        range[16] = 1;
        auto blocks = open("/eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy", range);
        // Only a clean empty range below the head can be skipped. Retry unavailable data.
        if (follow && blocks.finished()) {
            if (count <= head - start) start += count;
            return;
        }
        size_t received = 0;
        while (!blocks.finished()) {
            auto bytes = chunk(blocks);
            if (bytes.empty()) break;
            if (++received > count) throw std::runtime_error("extra block");
            const auto& types = store.response_types(context);
            auto signed_block = decode(types.at("SignedBeaconBlock"), bytes);
            const auto& block = signed_block.children[0];
            auto slot = get(block.children[0]);
            if (slot < start || slot - start >= count || context != store.fork_digest(slot / store.slots) ||
                (head > store.slot() && (slot <= at || !std::ranges::equal(block.children[2].bytes, id))))
                throw std::runtime_error("inconsistent block range");
            at = slot;
            id = root(types.at("BeaconBlock"), block);
            if (types.at("BeaconState").progressive || !block.children[4].children[11].children.empty()) targets[at] = {id, round};
        }
        if (!received && follow) return;
        if (!received || (start == store.slot() && id != store.anchor) ||
            (head == at && !std::ranges::equal(Bytes(remote).subspan(44, 32), id)))
            throw std::runtime_error("missing or conflicting block");
        targets[at] = {id, round};
        start = at + 1;
        std::cout << "blocks checked by range count=" << received << " last=" << at << '\n';
    };
    auto fetch_columns = [&](uint64_t at, const Hash& id) {
        Data range(16);
        store_little_u64(range.data(), at);
        store_little_u64(range.data() + 8, 1);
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
            auto rpc = open(by_root ? "/eth2/beacon_chain/req/data_column_sidecars_by_root/1/ssz_snappy" :
                                  "/eth2/beacon_chain/req/data_column_sidecars_by_range/1/ssz_snappy", query);
            while (!rpc.finished()) {
                auto bytes = chunk(rpc);
                if (bytes.empty()) break;
                auto column = decode(store.response_types(context).at("DataColumnSidecar"), bytes);
                if (context != store.fork_digest(at / store.slots) || !missing.erase(get(column.children[0])))
                    throw std::runtime_error("unexpected column");
                columns.push_back(std::move(column));
            }
        }
        return columns;
    };
    auto fetch_data = [&](uint64_t at, const Hash& id) {
        if (stopping) return false;
        auto fetch = [&](std::string_view protocol, Bytes body) {
            auto rpc = open(protocol, body);
            auto result = chunk(rpc);
            if (!rpc.finished() || (!result.empty() && context != store.fork_digest(at / store.slots)))
                throw std::runtime_error("extra response or wrong fork context");
            return result;
        };
        auto by_root = fetch("/eth2/beacon_chain/req/beacon_blocks_by_root/2/ssz_snappy", id);
        if (by_root.empty()) {
            if (follow) return false;
            throw std::runtime_error("missing block by root");
        }
        const auto& types = store.response_types(context);
        auto signed_block = decode(types.at("SignedBeaconBlock"), by_root);
        if (root(types.at("BeaconBlock"), signed_block.children[0]) != id)
            throw std::runtime_error("wrong block root");
        const auto& block = signed_block.children[0].children;
        const auto& body = block[4].children;
        Data range(16);
        store_little_u64(range.data(), at);
        store_little_u64(range.data() + 8, 1);
        auto bid = types.at("BeaconState").progressive ? &body[10].children[0] : nullptr;
        unsigned envelopes = 0;
        if (bid) {
            auto check_envelope = [&](const Data& bytes) {
                if (bytes.empty()) return;
                auto envelope = decode(types.at("SignedExecutionPayloadEnvelope"), bytes);
                if (!matches_envelope(types, id, signed_block.children[0], envelope))
                    throw std::runtime_error("unrelated payload envelope");
                ++envelopes;
            };
            check_envelope(fetch("/eth2/beacon_chain/req/execution_payload_envelopes_by_range/1/ssz_snappy", range));
            check_envelope(fetch("/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy", id));
            if (!envelopes) std::cout << "payload pending slot=" << at << '\n';
        }
        if ((bid ? bid->children[10] : body[11]).children.empty()) return !bid || envelopes != 0;
        auto columns = fetch_columns(at, id);
        auto verdict = verify_columns(types, id, columns, bid, store.samples);
        if (verdict == Verdict::reject) throw std::runtime_error("invalid column response");
        std::cout << "slot=" << at << " samples=" << columns.size()
                  << (verdict == Verdict::ignore ? " pending" : " verified") << '\n';
        return verdict == Verdict::valid && (!bid || envelopes);
    };
    if (follow) {
        std::signal(SIGINT, stop);
        std::signal(SIGTERM, stop);
    }
    if (live) {
        using namespace std::chrono;
        live->columns = fetch_columns;
        gossip.accepted = [&](std::string_view name, Value value) {
            if (name == "beacon_block") live->add(std::move(value));
            else if (name == "execution_payload") live->add_envelope(std::move(value));
            else if (name == "payload_attestation_message") store.payload_vote(value);
            else if (name == "attester_slashing") store.slashing(value);
            else live->vote(std::move(value.children[0].children[1]));
        };
        gossip.early = [&](std::string_view name, Value value) {
            name == "beacon_block" ? live->add_early(std::move(value)) : live->add_envelope(std::move(value));
        };
        auto fetch = [&](std::string_view protocol, Bytes query) {
            auto blocks = open(protocol, query);
            size_t received = 0;
            while (!blocks.finished()) {
                auto bytes = chunk(blocks);
                if (bytes.empty()) break;
                if (++received > 64) throw std::runtime_error("extra block");
                auto block = decode(store.response_types(context).at("SignedBeaconBlock"), bytes);
                if (context != store.fork_digest(get(block.children[0].children[0]) / store.slots))
                    throw std::runtime_error("wrong fork context");
                live->add(std::move(block));
            }
            return received;
        };
        constexpr std::string_view by_root = "/eth2/beacon_chain/req/beacon_blocks_by_root/2/ssz_snappy";
        auto now = [] { return uint64_t(std::time(nullptr)); };
        live->step(now());
        uint64_t last = at; // The last slot that was asked for by range.
        auto poll = steady_clock::now() + seconds(store.duration);
        while (!stopping) {
            Hash id;
            std::ranges::copy(Bytes(remote).subspan(44, 32), id.begin());
            const auto head = load_little_u64(remote.data() + 76);
            if (const auto missing = live->missing()) {
                if (!fetch(by_root, *missing)) throw std::runtime_error("missing block by root");
            } else if (const auto missing = live->missing_envelope()) {
                auto rpc = open("/eth2/beacon_chain/req/execution_payload_envelopes_by_root/1/ssz_snappy", *missing);
                const auto bytes = chunk(rpc);
                if (!rpc.finished() || (bytes.empty() && live->needed(*missing))) throw std::runtime_error("missing payload envelope");
                if (!bytes.empty()) {
                    auto envelope = decode(store.response_types(context).at("SignedExecutionPayloadEnvelope"), bytes);
                    if (!std::ranges::equal(envelope.children[0].children[3].bytes, *missing)) throw std::runtime_error("unrelated payload envelope");
                    live->add_envelope(std::move(envelope));
                }
            } else if (!live->knows(id) && head > last + store.slots) {
                Data range(24);
                store_little_u64(range.data(), last + 1);
                store_little_u64(range.data() + 8, std::min<uint64_t>(64, head - last));
                range[16] = 1;
                fetch("/eth2/beacon_chain/req/beacon_blocks_by_range/2/ssz_snappy", range);
                last += std::min<uint64_t>(64, head - last);
                live->step(now());
                continue;
            } else if (!live->knows(id)) fetch(by_root, id);
            live->step(now());
            last = std::max(last, store.blocks.at(live->head).slot);
            wait_peer(peer, next, inbound, steady_clock::now() + milliseconds(500));
            if (!stopping && steady_clock::now() >= poll) {
                remote = exchange_status();
                poll = steady_clock::now() + seconds(store.duration);
            }
        }
        gossip.accepted = gossip.early = {};
        open(goodbye, Data{1,0,0,0,0,0,0,0});
        return;
    }
    while (!stopping) {
        auto head = load_little_u64(remote.data() + 76);
        if (head < at || (head == at && !std::ranges::equal(Bytes(remote).subspan(44, 32), id)))
            throw std::runtime_error("peer head behind or conflicting with downloaded chain");
        if (auto expired = expire_targets(targets, round))
            std::cout << "expired pending targets=" << expired << '\n';
        if (start <= head && targets.size() < 128) fetch_range(head);
        if (targets.size() == 128) std::cout << "pending target limit reached (128)\n";
        retry_targets(targets, round++, fetch_data);
        if (!follow || stopping) break;
        std::cout << "downloaded slot=" << at << " pending=" << targets.size() << std::endl;
        using namespace std::chrono;
        auto now = system_clock::now();
        auto epoch_seconds = store.slots * store.duration;
        auto elapsed = std::max<uint64_t>(store.genesis, system_clock::to_time_t(now)) - store.genesis;
        auto next_epoch = elapsed / epoch_seconds + 1;
        auto wake = now + seconds(store.duration);
        if (store.fork_digest(next_epoch) != gossip.digest)
            wake = std::min(wake, system_clock::from_time_t(store.genesis + next_epoch * epoch_seconds));
        auto until = steady_clock::now() + (wake - now);
        // Each wait must end before the transport's five-second frame timeout.
        while (!stopping && steady_clock::now() < until)
            wait_peer(peer, next, inbound, std::min(until, steady_clock::now() + seconds(4)));
        if (stopping) break;
        remote = exchange_status();
    }
    open(goodbye, Data{1,0,0,0,0,0,0,0});
}
