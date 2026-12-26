// Close the first connection at signing. Each subsequent phase gets a fresh failing route.
{
    auto node = wire;
    node.directory = dir / "publish";
    CHECK(fs::create_directory(node.directory) && node.initialize({}));
    ProfileVoter member(node, g);
    Data vote;
    for (std::string phase : {"vote", "prepared", "commit", "decide", "timeout", "proposal", "push"}) {
        int bad[2], good[2];
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, bad) && !socketpair(AF_UNIX, SOCK_STREAM, 0, good));
        PeerSocket first(bad[0], genesis), lost(bad[1]), second(good[0], genesis), live(good[1]);
        CHECK(!connect_peer(first, lost, bad[1]) && !connect_peer(second, live, good[1]));
        std::array routes{std::ref(first), std::ref(second)};
        first.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
        auto send = [&](Bytes data) { return live.send_all(frame(2, 0, publication(topic, data))); };
        auto got = [&](Bytes data) { return received(good[1], frame(1, 0, publication(topic, data))); };
        if (phase == "vote") {
            Data answer{0};
            append(answer, Bytes(genesis).first(4));
            chunk(answer, block);
            CHECK(send(encode_consensus_gossip(offer)) && live.send_all(frame(3, 2, hello)) &&
                  live.send_all(frame(3, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) && live.send_all(frame(3, 4, answer)));
            auto result = member.vote_peers(routes, 3, view, h.time, [&](Bytes bytes) {
                close(bad[1]);
                bad[1] = -1;
                return sign(bytes);
            });
            CHECK(result && !result->vote.empty());
            vote = result->vote;
            CHECK(received(good[1], frame(3, 1, {}, 1)) && received(good[1], frame(3, 0, hello)) &&
                  received(good[1], frame(3, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) &&
                  received(good[1], frame(3, 4, h.hash)) && got(vote));
        } else if (phase == "prepared" || phase == "decide") {
            CHECK(!shutdown(bad[0], SHUT_WR));
            bool preparing = phase == "prepared";
            for (unsigned i : {0, 1}) {
                secret = secrets[i];
                auto share = packet(preparing ? 2 : 3, h.hash, {}, sign(preparing ? *prepare : *commit));
                share[49] = i;
                CHECK(send(encode_consensus_gossip(share)));
            }
            secret = secrets[2];
            auto result = member.collect_peers(routes, vote, block);
            CHECK(result && got(*result) && decode_consensus_gossip(*result) == (preparing ? prepared : decide));
        } else if (phase == "commit") {
            CHECK(!shutdown(bad[0], SHUT_WR));
            auto result = member.commit_peers(routes, encode_consensus_gossip(prepared), block, view, sign);
            CHECK(result && got(result->vote));
            vote = result->vote;
        } else if (phase == "timeout") {
            CHECK(!shutdown(bad[0], SHUT_WR));
            CHECK(send(left_timeout) && send(initial_timeout));
            CHECK(member.timeout_peers(routes, 3, 2, sign));
            CHECK(got(own_timeout));
        } else {
            auto lead = a;
            lead.directory = dir / ("fanout-" + phase);
            CHECK(fs::create_directory(lead.directory) && lead.initialize({}));
            CHECK(!shutdown(bad[0], SHUT_WR));
            if (phase == "push") {
                CHECK(live.send_all(frame(3, 2, hello)) && live.send_all(frame(3, 0, line("/rpc/block_push/1/ssz_snappy"))) &&
                      live.send_all(frame(3, 4, Data{0})));
            }
            secret = secrets[0];
            auto result = ProfileVoter(lead, g).propose_peers(routes, block, view, {}, h.time, sign, phase == "push" ? 3 : 0);
            CHECK(result);
            if (phase == "push") {
                Data request{0};
                append(request, Bytes(genesis).first(4));
                chunk(request, block);
                CHECK(received(good[1], frame(3, 1, {}, 1)) && received(good[1], frame(3, 0, hello)) &&
                      received(good[1], frame(3, 0, line("/rpc/block_push/1/ssz_snappy"))) &&
                      received(good[1], frame(3, 4, request)));
            }
            CHECK(got(encode_consensus_gossip(offer)) && got(result->vote));
            secret = secrets[2];
        }
        CHECK(first.disconnected && !second.disconnected);
        for (int fd : {bad[0], bad[1], good[0], good[1]}) if (fd >= 0) close(fd);
    }
}
