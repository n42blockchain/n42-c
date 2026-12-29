// Which proposals get a vote, and which votes make a certificate.
{
    auto node = wire;
    node.directory = dir / "vote-rules";
    CHECK(fs::create_directory(node.directory) && node.initialize({}));
    ProfileVoter member(node, g);
    const Bytes proof = justify.empty() ? Bytes(start) : Bytes(justify);
    const auto wanted = vote_message(VotePhase::proposal, vm.chain_id, genesis, view, h.hash);
    auto offered = [&](const Data& message) {
        secret = secrets[2];
        const auto got = member.handle_gossip(encode_consensus_gossip(message), lookup, view, h.time, sign);
        return got ? got->vote : Data{};
    };
    // Another member's valid signature, under the leader's number and under its own.
    secret = secrets[1];
    auto foreign = packet(1, h.hash, proof, sign(wanted));
    CHECK(offered(foreign).empty());
    foreign[13 + 36 + 4 + proof.size()] = 1;
    CHECK(offered(foreign).empty());
    const auto own = offered(offer);
    CHECK(!own.empty());

    int link[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
    PeerSocket near(link[0], genesis), far(link[1]);
    CHECK(!connect_peer(near, far, link[1]));
    std::array route{std::ref(near)};
    auto vote = [&](unsigned char index, const Hash& hash) {
        secret = secrets[index];
        auto share = packet(2, hash, {}, sign(vote_message(VotePhase::prepare, vm.chain_id, genesis, view, hash)));
        share[49] = index;
        return share;
    };
    auto send = [&](const Data& share) { return far.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(share)))); };
    auto collect = [&](std::chrono::milliseconds wait) {
        near.expired = false;
        near.deadline = std::chrono::steady_clock::now() + wait;
        return member.collect_peers(route, own, block);
    };
    // Two votes for this block and one for another one are no certificate. The third for this block makes it.
    const auto first = vote(0, h.hash), rival = vote(3, other.hash), missing = vote(1, h.hash);
    const std::array few{own, encode_consensus_gossip(first), encode_consensus_gossip(rival)}, all{own, few[1], encode_consensus_gossip(missing)};
    CHECK(!member.collect_gossip(few) && member.collect_gossip(all));
    CHECK(send(first) && send(rival) && !collect(std::chrono::milliseconds(300)) && near.expired && !near.disconnected);
    CHECK(send(first) && send(rival) && send(missing));
    const auto made = collect(std::chrono::seconds(5));
    CHECK(made && decode_consensus_gossip(*made) == prepared && !near.disconnected);
    close(link[0]);
    close(link[1]);
    secret = secrets[2];
}
