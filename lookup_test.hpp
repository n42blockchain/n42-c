// The proposer sends the offer but withholds the body. A relay already has it.
{
    auto node = wire;
    node.directory = dir / "relay-body";
    CHECK(fs::create_directory(node.directory) && node.initialize({}));
    int slow[2], fast[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, slow) && !socketpair(AF_UNIX, SOCK_STREAM, 0, fast));
    PeerSocket first(slow[0], genesis), leader(slow[1]), second(fast[0], genesis), relay(fast[1]);
    CHECK(!connect_peer(first, leader, slow[1]) && !connect_peer(second, relay, fast[1]));
    CHECK(!setsockopt(slow[0], SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline));
    CHECK(!setsockopt(fast[0], SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline));
    std::array routes{std::ref(first), std::ref(second)};
    CHECK(leader.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(offer)))));
    auto protocol = line("/rpc/block_by_hash/1/ssz_snappy");
    CHECK(leader.send_all(frame(3, 2, hello)) && leader.send_all(frame(3, 0, protocol)));
    Data answer{0};
    append(answer, Bytes(genesis).first(4));
    chunk(answer, block);
    // The relay is 100 ms away in each direction, for both handshakes and the request.
    CHECK(!setsockopt(fast[1], SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline));
    auto serving = std::async(std::launch::async, [&] {
        auto exchange = [&](Data request, Data reply) {
            Data got(request.size());
            if (!relay.receive(got) || got != request) return false;
            std::this_thread::sleep_for(std::chrono::milliseconds(200));
            return relay.send_all(reply);
        };
        auto open = frame(3, 1, {}, 1);
        append(open, frame(3, 0, hello));
        return exchange(open, frame(3, 2, hello)) && exchange(frame(3, 0, protocol), frame(3, 0, protocol)) &&
               exchange(frame(3, 4, h.hash), frame(3, 4, answer));
    });
    auto start_time = std::chrono::steady_clock::now();
    first.deadline = start_time + std::chrono::seconds(3);
    auto result = ProfileVoter(node, g).vote_peers(routes, 3, view, h.time, sign);
    CHECK(result && !result->vote.empty() && serving.get());
    CHECK(std::chrono::steady_clock::now() - start_time < std::chrono::seconds(2));
    CHECK(received(slow[1], frame(3, 1, {}, 1)) && received(slow[1], frame(3, 0, hello)) &&
          received(slow[1], frame(3, 0, protocol)) && received(slow[1], frame(3, 4, h.hash)));
    CHECK(!first.disconnected && !second.disconnected);
    CHECK(received(slow[1], frame(3, 8, {}, 1)));
    CHECK(received(slow[1], frame(1, 0, publication(topic, result->vote))));
    CHECK(received(fast[1], frame(1, 0, publication(topic, result->vote))));
    for (int fd : {slow[0], slow[1], fast[0], fast[1]}) close(fd);
}
