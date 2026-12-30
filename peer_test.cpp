#include "peer.hpp"
#include <algorithm>
#include <atomic>
#include <fstream>
#include <future>
#include <poll.h>
#include <iostream>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace n42::codec;

static bool exchange(const Hash& genesis, uint64_t height, const Data& request,
                     const Data& answer, std::optional<uint64_t> expected) {
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) return false;
    timeval timeout{2, 0};
    for (int socket : fd) setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
    Data negotiation;
    for (std::string_view line : {"/multistream/1.0.0\n", "/rpc/status/1/ssz_snappy\n"}) {
        negotiation.push_back(line.size());
        negotiation.insert(negotiation.end(), line.begin(), line.end());
    }
    auto peer = std::async(std::launch::async, [&] {
        auto expect = [&](Bytes bytes) {
            Data received(bytes.size());
            return recv(fd[1], received.data(), received.size(), MSG_WAITALL) == ssize_t(bytes.size()) &&
                   std::equal(bytes.begin(), bytes.end(), received.begin());
        };
        auto send_bytes = [&](Bytes bytes) {
            return send(fd[1], bytes.data(), bytes.size(), MSG_NOSIGNAL) == ssize_t(bytes.size());
        };
        Bytes lines = negotiation;
        while (!lines.empty()) {
            auto line = lines.first(lines.front() + 1);
            if (!expect(line) || !send_bytes(line)) return false;
            lines = lines.subspan(line.size());
        }
        if (!expect(request)) return false;
        pollfd end{fd[1], POLLIN, 0};
        unsigned char extra;
        if (poll(&end, 1, 2000) != 1 || recv(fd[1], &extra, 1, MSG_DONTWAIT) != 0) return false;
        return send_bytes(answer) && shutdown(fd[1], SHUT_WR) == 0;
    });
    n42::PeerSocket socket(fd[0]);
    auto result = n42::peer_status(socket, genesis, height);
    bool ok = peer.get(); // Let the peer finish its write shutdown before closing.
    close(fd[0]);
    close(fd[1]);
    return ok && result == expected;
}

static bool early_reply() {
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) return false;
    n42::PeerSocket socket(fd[0]);
    n42::PeerStream stream(socket);
    unsigned char byte;
    bool ok = stream.write(Data{1}) && recv(fd[1], &byte, 1, 0) == 1 && byte == 1 &&
              send(fd[1], "x", 1, MSG_NOSIGNAL) == 1;
    close(fd[1]); // The reply is queued before the client finishes its write.
    ok = ok && stream.write({}, true) && stream.read({&byte, 1}) && byte == 'x' && stream.finished();
    close(fd[0]);
    return ok;
}

static bool inbound(bool wrong_pin, bool shared) {
    int fd[2];
    if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) return false;
    n42::NoiseIdentity caller, receiver;
    auto pin = caller.public_key();
    if (wrong_pin) pin.front() ^= 1;
    Hash genesis{42};
    auto connect = [&](int side) {
        timeval timeout{2, 0};
        setsockopt(fd[side], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
        n42::PeerSocket peer(fd[side], genesis);
        auto other = receiver.public_key();
        const Bytes pins[]{other, pin};
        bool ready = !side ? peer.noise(other, caller) :
                     shared ? peer.noise(pins, receiver, true) : peer.noise(pin, receiver, true);
        if (wrong_pin && side) return !ready;
        return ready && std::ranges::equal(peer.remote_pin(), side ? pin : other) &&
               n42::peer_status(peer, genesis, 8 + side, true) == uint64_t(9 - side) &&
               n42::PeerStream(peer, 3).identify("/rpc/status/1/ssz_snappy") &&
               !n42::PeerStream(peer, 5).identify("/eth2/beacon_chain/req/status/2/ssz_snappy") &&
               peer.subscribe(7);
    };
    auto accepted = std::async(std::launch::async, [&] {
        bool ok = connect(1);
        if (wrong_pin) shutdown(fd[1], SHUT_RDWR);
        return ok;
    });
    bool ok = connect(0);
    bool remote = accepted.get();
    close(fd[0]);
    close(fd[1]);
    return remote && ok != wrong_pin;
}

// A record that fails its check ends only its own connection.
static bool bad_record() {
    int fd[2][2];
    n42::NoiseIdentity caller, receiver;
    Hash genesis{42};
    std::unique_ptr<n42::PeerSocket> ends[2][2];
    for (int link : {0, 1}) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd[link])) return false;
        auto connect = [&](int side) {
            timeval timeout{2, 0};
            setsockopt(fd[link][side], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout);
            auto& peer = ends[link][side] = std::make_unique<n42::PeerSocket>(fd[link][side], genesis);
            return peer->noise(side ? caller.public_key() : receiver.public_key(), side ? receiver : caller, side) &&
                   n42::peer_status(*peer, genesis, 1, true) == 1u && peer->subscribe(5);
        };
        auto accepted = std::async(std::launch::async, connect, 1);
        const bool ok = connect(0);
        if (!accepted.get() || !ok) return false;
    }
    const std::reference_wrapper<n42::PeerSocket> peers[]{*ends[0][0], *ends[1][0]};
    auto turn = [&] {
        peers[0].get().deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(200);
        return n42::PeerSocket::next_from(peers, genesis, {});
    };
    while (turn()) {}
    Data wrong(22, 7), cut{0, 3, 1, 2, 3}; // Their lengths are 20 and 3 bytes.
    wrong[0] = 0;
    wrong[1] = 20;
    bool ok = !peers[0].get().disconnected && !peers[1].get().disconnected &&
              send(fd[0][1], wrong.data(), wrong.size(), 0) == ssize_t(wrong.size());
    turn();
    ok = ok && peers[0].get().disconnected && !peers[1].get().disconnected;
    ok = ok && send(fd[1][1], cut.data(), cut.size(), 0) == ssize_t(cut.size());
    turn();
    ok = ok && peers[1].get().disconnected;
    for (auto& link : fd) for (int end : link) close(end);
    return ok;
}

// An answer cut into records of one byte ends in time. Each record alone would come early enough.
static bool slow_records() {
    using namespace std::chrono;
    std::vector<std::future<bool>> all;
    for (int kind : {0, 1, 2}) all.push_back(std::async(std::launch::async, [kind] {
        int fd[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) return false;
        n42::NoiseIdentity caller, receiver;
        Hash genesis{42};
        n42::PeerSocket peer(fd[0], genesis), other(fd[1], genesis);
        auto connect = [&](n42::PeerSocket& end, bool side) {
            return end.noise(side ? caller.public_key() : receiver.public_key(), side ? receiver : caller, side) &&
                   n42::peer_status(end, genesis, 1, true) == 1u && end.subscribe(5);
        };
        auto accepted = std::async(std::launch::async, [&] { return connect(other, true); });
        if (!connect(peer, false) || !accepted.get()) return false;
        std::atomic_bool stop{};
        auto writing = std::async(std::launch::async, [&] {
            const Data header{0, 0, 0, 0, 0, 0, 0, 7, 0, 0, 0, 200};
            Data body(200);
            std::ranges::copy(std::string_view("\x13/multistream/1.0.0\n"), body.begin());
            other.send_all(header);
            for (size_t i = 0; i < body.size() && !stop; ++i) {
                if (!other.send_all(Bytes(body).subspan(i, 1))) break;
                std::this_thread::sleep_for(milliseconds(300));
            }
        });
        const auto begin = steady_clock::now();
        bool nothing;
        if (kind == 0) nothing = !n42::PeerStream(peer, 7).request_range(1, 2, begin + seconds(2));
        else if (kind == 1) nothing = n42::PeerStream(peer, 7).commit_proof().empty();
        else {
            peer.answers_until = begin + seconds(2); // The view ends then.
            nothing = peer.proposal_block(7, Hash{}).empty();
        }
        const auto took = steady_clock::now() - begin;
        stop = true;
        writing.wait();
        for (int end : fd) close(end);
        return nothing && peer.disconnected && took < (kind == 1 ? seconds(6) : seconds(3));
    }));
    bool ok = true;
    for (auto& one : all) ok &= one.get();
    return ok;
}

static bool transactions() {
    using namespace n42;
    std::vector<Data> batch{{2, 0xc0}, {0xc1, 1}};
    Data packet{8, 28, 0x7e, 0xc6, 0x82, 2, 0xc0, 0x82, 0xc1, 1};
    if (encode_tx_gossip(batch) != packet || decode_tx_gossip(packet) != batch ||
        decode_tx_gossip(Data{2, 4, 2, 0xc0}) != std::vector<Data>{{2, 0xc0}}) return false;
    for (Data invalid : {Data{}, Data{2, 4, 0x7e, 0xc0}, Data{3, 8, 0x7e, 0xc1, 0xc0},
                         Data{4, 12, 0x7e, 0xc1, 1, 2}, Data{3, 8, 0x7e, 0xc1}})
        if (!decode_tx_gossip(invalid).empty()) return false;
    batch.assign(256, Data{2});
    if (decode_tx_gossip(encode_tx_gossip(batch)) != batch) return false;
    batch.push_back({2});
    if (!encode_tx_gossip(batch).empty()) return false;
    batch.assign(1, Data((256 << 10) - 9, 42));
    if (decode_tx_gossip(encode_tx_gossip(batch)) != batch) return false;
    batch[0].push_back(0);
    return encode_tx_gossip(batch).empty();
}

int main(int argc, char** argv) {
    n42::NoiseIdentity local;
    auto id = local.peer_id();
    if (!std::ranges::equal(local.peer_key(id), local.public_key()) ||
        !local.peer_key("1" + id).empty() || !local.peer_key(id.replace(5, 1, "0")).empty()) return 1;
    Data message(5 + 8192, 1);
    if (n42::decode_consensus_gossip(n42::encode_consensus_gossip(message)) != message) return 1;
    message.push_back(1);
    if (!n42::encode_consensus_gossip(message).empty()) return 1;
    if (!transactions() || !early_reply() || !bad_record() || !slow_records()) return 1;
    for (bool shared : {false, true}) if (!inbound(false, shared) || !inbound(true, shared)) return 1;
    if (argc != 2) return 1;
    std::ifstream input(argv[1]);
    std::string line, hash, ssz, request, answer;
    std::getline(input, line);
    uint64_t height;
    int count = 0;
    Data other_chain, at_zero;
    while (input >> hash >> height >> ssz >> request >> answer) {
        Hash genesis;
        auto bytes = unhex("0x" + hash);
        if (bytes.size() != genesis.size()) return 1;
        std::copy(bytes.begin(), bytes.end(), genesis.begin());
        auto query = unhex("0x" + request), reply = unhex("0x" + answer);
        if (!exchange(genesis, height, query, reply, height)) {
            std::cerr << "Status mismatch at row " << count + 1 << '\n';
            return 1;
        }
        if (count == 0) other_chain = reply;
        if (count == 1) at_zero = query;
        if (count == 2 && (!exchange(genesis, 0, at_zero, reply, 1) ||
                           !exchange(genesis, 0, at_zero, other_chain, {}))) return 1;
        auto raw = unhex("0x" + ssz);
        if (raw.size() != 72 || reply.size() < 20) return 1;
        Data uncompressed(reply.begin(), reply.begin() + 20);
        uncompressed[12] = 1;
        uncompressed[13] = 76;
        append(uncompressed, raw);
        if (!exchange(genesis, height, query, uncompressed, height)) return 1;
        if (!exchange(genesis, height, query, {3}, {})) return 1;
        auto damaged = reply;
        damaged.at(16) ^= 1;
        if (!exchange(genesis, height, query, damaged, {})) return 1;
        reply.pop_back();
        if (!exchange(genesis, height, query, reply, {})) return 1;
        ++count;
    }
    std::cout << count << " status exchanges\n";
    return count != 5;
}
