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
// No relay has the body. A proposer that is slow is asked a second time, until the round ends. One that refuses is not.
for (int fault : {0, 1, 2, 3}) { // The body takes 1.5 seconds, a refusal, a body that never ends, and one with a wrong byte.
    auto node = wire;
    node.directory = dir / ("slow-body-" + std::to_string(fault));
    CHECK(fs::create_directory(node.directory) && node.initialize({}));
    int slow[2], fast[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, slow) && !socketpair(AF_UNIX, SOCK_STREAM, 0, fast));
    PeerSocket first(slow[0], genesis), leader(slow[1]), second(fast[0], genesis), relay(fast[1]);
    CHECK(!connect_peer(first, leader, slow[1]) && !connect_peer(second, relay, fast[1]));
    for (int fd : {slow[0], slow[1], fast[0]}) CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline));
    std::array routes{std::ref(first), std::ref(second)};
    const auto protocol = line("/rpc/block_by_hash/1/ssz_snappy");
    const Data no{1, 0, 0};
    Data answer{0};
    append(answer, Bytes(genesis).first(4));
    chunk(answer, block);
    auto offered = [&] { return leader.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(offer)))); };
    auto accept = [&](unsigned char stream) { return leader.send_all(frame(stream, 2, hello)) && leader.send_all(frame(stream, 0, protocol)); };
    auto arrives = [&](Bytes expected) {
        Data got(expected.size());
        return recv(slow[1], got.data(), got.size(), MSG_WAITALL) == ssize_t(got.size()) && std::ranges::equal(got, expected);
    };
    auto asked = [&](unsigned char stream) {
        return arrives(frame(stream, 1, {}, 1)) && arrives(frame(stream, 0, hello)) &&
               arrives(frame(stream, 0, protocol)) && arrives(frame(stream, 4, h.hash));
    };
    auto wrong = block;
    wrong.back() ^= 1;
    CHECK(block_header(wrong) && block_header(wrong)->hash == h.hash);
    CHECK(offered() && accept(3));
    CHECK(relay.send_all(frame(3, 2, hello)) && relay.send_all(frame(3, 0, protocol)) && relay.send_all(frame(3, 4, no)));
    CHECK(leader.send_all(frame(3, fault == 1 ? 4 : 0, fault == 1 ? no : Data(answer.begin(), answer.begin() + 9))));
    auto serving = std::async(std::launch::async, [&] {
        if (fault == 1) return true;
        if (!asked(3) || !arrives(frame(3, 8, {}, 1)) || !accept(5) || !asked(5)) return false;
        if (!leader.send_all(frame(5, 0, Data(answer.begin(), answer.begin() + 9)))) return false;
        if (fault == 2) return true;
        // The end of the first answer comes in the middle of the second one.
        std::this_thread::sleep_for(std::chrono::milliseconds(1500));
        Data end(answer.begin() + 9, answer.end());
        if (!leader.send_all(frame(3, 4, end))) return false;
        if (fault == 3) {
            Data other{0};
            append(other, Bytes(genesis).first(4));
            chunk(other, wrong);
            end.assign(other.begin() + 9, other.end());
        }
        return leader.send_all(frame(5, 4, end));
    });
    const auto start_time = std::chrono::steady_clock::now();
    first.deadline = start_time + std::chrono::milliseconds(fault == 2 ? 2000 : 4000);
    auto result = ProfileVoter(node, g).vote_peers(routes, 3, view, h.time, sign);
    const auto took = std::chrono::steady_clock::now() - start_time;
    CHECK(serving.get() && (result && !result->vote.empty()) == !fault && first.disconnected == (fault == 3) && !second.disconnected);
    if (!fault) CHECK(took > std::chrono::milliseconds(2400) && took < std::chrono::milliseconds(3500));
    if (fault == 1) {
        int unread = -1;
        CHECK(took < std::chrono::milliseconds(900) && asked(3) && !ioctl(slow[1], FIONREAD, &unread) && !unread);
    }
    if (fault == 2) { // The round ended in time, and the next one has the body.
        CHECK(took > std::chrono::milliseconds(1900) && took < std::chrono::milliseconds(2300) && arrives(frame(5, 8, {}, 1)));
        CHECK(offered() && accept(9) && leader.send_all(frame(9, 4, answer)));
        first.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        result = ProfileVoter(node, g).vote_peers(routes, 9, view, h.time, sign);
        CHECK(result && !result->vote.empty());
    }
    for (int fd : {slow[0], slow[1], fast[0], fast[1]}) close(fd);
}
