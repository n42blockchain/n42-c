// Several peers bring the same Proposal and Prepared. Only the first that can be worked through is executed.
{
    auto former = secret;
    auto count = [](const std::string& log, std::string_view what) {
        size_t n = 0;
        for (auto at = log.find(what); at != std::string::npos; at = log.find(what, at + 1)) ++n;
        return n;
    };
    auto logged = [](auto&& call) {
        std::ostringstream log;
        auto previous = std::cerr.rdbuf(log.rdbuf());
        auto result = call();
        std::cerr.rdbuf(previous);
        return std::pair{std::move(result), log.str()};
    };
    auto open = [&](const char* name) {
        RoundOne seat{dir / name, vm.chain_id, genesis, wire.voter_key};
        if (!fs::create_directory(seat.directory) || !seat.initialize({})) std::abort();
        return seat;
    };
    unsigned signatures = 0;
    auto signer = [&](Bytes bytes) { ++signatures; return sign(bytes); };
    auto give = [&](const ProfileVoter& voter, Bytes message, Bytes body, uint64_t at = 1) {
        return logged([&] {
            return voter.handle_consensus(message, {}, at, other.time, signer,
                [&](const Hash& hash) { return hash == h.hash && at == 2 ? block : Data(body.begin(), body.end()); });
        });
    };
    constexpr std::string_view ran = "Proposal executed", failed = "Execution failed";
    {
        secret = secrets[2];
        auto seat = open("copies");
        auto away = dir / "copies-away";
        ProfileVoter voter(seat, g);
        // A copy without a body or with a damaged one decides nothing for the next.
        auto damaged = block;
        damaged.back() ^= 1;
        CHECK(!give(voter, offer, {}).first && !give(voter, offer, damaged).first && !signatures);
        auto [vote, log] = give(voter, offer, block);
        CHECK(vote && !vote->vote.empty() && signatures == 1 && count(log, ran) == 1);
        // Another proposal of this view and a forged one still go the whole way and are refused.
        auto forged = offer;
        forged[53 + start.size()] ^= 1;
        CHECK(!give(voter, forged, block).first);
        auto [rival, rival_log] = give(voter, rival_offer, conflict);
        CHECK(!rival && count(rival_log, ran) == 1);
        // Without its journal the voter can answer only a copy that it doesn't work through again.
        auto copy = [&](Bytes message) {
            fs::rename(seat.directory, away);
            auto [again, log] = give(voter, message, {});
            fs::rename(away, seat.directory);
            return again && again->view == 1 && again->vote.empty() && !count(log, ran);
        };
        CHECK(copy(offer) && signatures == 1);
        CHECK(give(voter, prepared, block).first.value().vote.size() && signatures == 2);
        CHECK(copy(prepared) && copy(offer) && signatures == 2);
        forged = prepared;
        forged.back() ^= 1;
        CHECK(!give(voter, forged, block).first);
        // The next process asks the journal.
        auto [later, later_log] = give(ProfileVoter(seat, g), offer, block);
        CHECK(later && later->vote.empty() && signatures == 2 && count(later_log, ran) == 1);
    }
    {
        // A peer alters one part of the body under the good header. None of it reaches the execution.
        secret = secrets[2];
        Bytes bytes = block;
        auto fields = take(bytes, true).value();
        auto header = list(take(fields, true).value()), transactions = list(take(fields, true).value());
        CHECK(take(fields, true).value().empty());
        auto rewards = list(take(fields, true).value());
        CHECK(fields.empty() && !txs.empty() && !paid.empty());
        const Data none{0xc0};
        auto body = [&](Bytes txs, Bytes verifiers, Bytes rewards, Bytes more = {}) {
            auto out = header;
            for (auto part : {txs, verifiers, rewards, more}) append(out, part);
            return list(out);
        };
        Data twice;
        for (int i = 0; i < 2; ++i) for (const auto& tx : txs) append(twice, rlp(tx));
        auto changed = transactions, less = rewards, trailing = block;
        changed.back() ^= 1;
        less.back() ^= 1;
        trailing.push_back(0);
        CHECK(body(transactions, none, rewards) == block);
        ProfileVoter voter(open("copies-altered"), g);
        signatures = 0;
        for (const auto& altered : {body(none, none, rewards), body(changed, none, rewards), body(list(twice), none, rewards),
                                    body(transactions, list(none), rewards), body(transactions, none, none),
                                    body(transactions, none, less), body(transactions, none, rewards, none), trailing}) {
            auto [answer, log] = give(voter, offer, altered);
            CHECK(!answer && !count(log, failed) && !count(log, ran));
        }
        CHECK(give(voter, offer, block).first.value().vote.size() && signatures == 1);
    }
    {
        // The proposer's own block does not execute.
        secret = secrets[0];
        txs.push_back(txs.front());
        auto [bad, body] = build(8, false);
        txs.pop_back();
        auto bad_offer = packet(1, bad.hash, start,
            sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, 1, bad.hash)));
        secret = secrets[2];
        ProfileVoter voter(open("copies-failed"), g);
        auto [first, first_log] = give(voter, bad_offer, body);
        auto [second, second_log] = give(voter, bad_offer, body);
        CHECK(!first && count(first_log, failed) == 1 && !second && !count(second_log, failed));
        CHECK(give(voter, offer, block).first.value().vote.size());
    }
    // A good child of block 1, and one that names wrong receipts for it.
    secret = secrets[0];
    RoundOne maker{dir / "copies-leader", vm.chain_id, genesis, a.voter_key};
    CHECK(fs::create_directory(maker.directory) && maker.initialize({}));
    ProfileVoter leader(maker, g);
    CHECK(leader.enter_commit(1, decision, block) == 2);
    auto child = leader.build_empty_block(2, decision, other.time, sign).value();
    Bytes bytes = child;
    auto body = take(bytes, true).value();
    auto header = take(body, true).value();
    std::array<Bytes, 24> fields;
    for (auto& f : fields) f = take(header).value();
    Data receipts_field(fields[5].begin(), fields[5].end()), extra(fields[12].begin(), fields[12].end());
    receipts_field[0] ^= 1;
    fields[5] = receipts_field;
    std::ranges::copy(sign(seal_hash(fields)), extra.end() - 96);
    fields[12] = extra;
    Data encoded;
    for (auto f : fields) append(encoded, rlp(f));
    auto wrong = list(encoded);
    append(wrong, body);
    wrong = list(wrong);
    auto child_offer = [&](Bytes raw) {
        auto hash = block_header(raw)->hash;
        return packet(1, hash, qc, sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, 2, hash)), {}, 2);
    };
    auto good_offer = child_offer(child), wrong_offer = child_offer(wrong);
    secret = secrets[2];
    {
        // The parent comes first, the child only with the next copy.
        ProfileVoter voter(open("copies-late-parent"), g);
        CHECK(!give(voter, good_offer, {}, 2).first);
        signatures = 0;
        CHECK(give(voter, good_offer, child, 2).first.value().vote.size() && signatures == 1);
    }
    {
        // A refused child costs one execution, and no peer that relays it loses its route.
        ProfileVoter voter(open("copies-child"), g);
        CHECK(voter.enter_commit(1, decision, block) == 2);
        int one[2], two[2];
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, one) && !socketpair(AF_UNIX, SOCK_STREAM, 0, two));
        PeerSocket first(one[0], genesis), near(one[1]), second(two[0], genesis), far(two[1]);
        CHECK(!connect_peer(first, near, one[1]) && !connect_peer(second, far, two[1]));
        std::array routes{std::ref(first), std::ref(second)};
        Data answer{0};
        append(answer, Bytes(genesis).first(4));
        chunk(answer, wrong);
        signatures = 0;
        size_t executions = 0;
        auto gossip = publication(topic, encode_consensus_gossip(wrong_offer));
        for (auto [relay, id] : {std::pair{&near, 7}, std::pair{&far, 9}}) {
            CHECK(relay->send_all(frame(2, 0, gossip)) && relay->send_all(frame(id, 2, hello)) &&
                  relay->send_all(frame(id, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) &&
                  relay->send_all(frame(id, 4, answer)));
            auto [result, log] = logged([&] { return voter.vote_peers(routes, id, 2, other.time, signer); });
            CHECK(result && result->view == 2 && result->vote.empty() && !signatures);
            executions += count(log, failed);
        }
        CHECK(executions == 1 && !first.disconnected && !second.disconnected);
        for (int fd : {one[0], one[1], two[0], two[1]}) close(fd);
    }
    secret = former;
}
