// A carried result is a claim by the child, never a fault of the finalized parent.
{
    auto chain = g;
    auto& cfg = chain.at("config").as_object();
    cfg["chainId"] = 7742;
    cfg.at("hotstuff").as_object()["leaderTenure"] = 1;
    chain["extraData"] = hex(config_digest(cfg).value());
    auto zero = decode_header(block_zero(chain).value()).value();
    auto proof = [&](VotePhase phase, const Header& header) {
        auto cert = quorum(vote_message(phase, 7742, zero.hash, header.view, header.hash), header.hash);
        cert[0] = header.view;
        return cert;
    };
    auto proposal_for = [&](const Header& header) {
        secret = secrets[header.view % 4];
        return sign(vote_message(VotePhase::proposal, 7742, zero.hash, header.view, header.hash));
    };
    // Each successive view has a different leader.
    std::array<Data, 7> bodies, commits;
    for (unsigned i = 1; i <= 6; ++i) {
        RoundOne signer{dir / ("maker-" + std::to_string(i)), 7742, zero.hash,
                        unhex(members[i % 4].at("blsKey").as_string())};
        CHECK(fs::create_directory(signer.directory) && signer.initialize({}));
        ProfileVoter leader(signer, chain);
        for (unsigned n = 1; n < std::min(i, 3u); ++n)
            CHECK(leader.enter_commit(n, commits[n], bodies[n]));
        secret = secrets[i % 4];
        bodies[i] = leader.build_empty_block(i, commits[std::min(i - 1, 2u)], zero.time + 8 * i, sign).value();
        if (i <= 2) commits[i] = proof(VotePhase::commit, block_header(bodies[i]).value());
    }
    auto corrupt = [&](unsigned at, unsigned field) {
        Bytes bytes = bodies[at];
        auto body = take(bytes, true).value();
        auto header = take(body, true).value();
        std::array<Bytes, 24> fields;
        for (auto& f : fields) f = take(header).value();
        Data changed(fields[field].begin(), fields[field].end());
        if (changed.empty()) changed.push_back(1); // Empty block gas used is zero.
        else changed.front() ^= 1;
        fields[field] = changed;
        Data extra(fields[12].begin(), fields[12].end());
        secret = secrets[at % 4];
        std::ranges::copy(sign(seal_hash(fields)), extra.end() - 96);
        fields[12] = extra;
        Data encoded;
        for (auto f : fields) append(encoded, rlp(f));
        auto out = list(encoded);
        append(out, body);
        return list(out);
    };
    auto scenario = [&](unsigned field, bool crash, unsigned count, bool claimed) -> int {
        RoundOne seat{dir / ("child-" + std::to_string(field) + (crash ? "-kill" : claimed ? "-qc" :
                      count > 1 ? "-three" : "")), 7742, zero.hash, a.voter_key};
        CHECK(fs::create_directory(seat.directory) && seat.initialize({}));
        // Finish the first save so it cannot defer the second one until recovery.
        CHECK(ProfileVoter(seat, chain).enter_commit(1, commits[1], bodies[1]));
        ProfileVoter member(seat, chain);
        auto tip = block_header(bodies[2]).value();
        CHECK(member.reserve(bodies[2], 2, 2, commits[1], proposal_for(tip), tip.time));
        CHECK(member.reserve_commit(2, proof(VotePhase::prepare, tip), bodies[2]));
        CHECK(member.enter_commit(2, commits[2], bodies[2]));
        member = ProfileVoter(seat, chain); // The end of the first one waits for its save.
        CHECK(member.recover());
        auto snapshot = [&] {
            std::map<fs::path, std::string> files;
            for (const auto& entry : fs::recursive_directory_iterator(seat.directory)) {
                if (!entry.is_regular_file()) continue;
                std::ifstream in(entry.path(), std::ios::binary);
                files[entry.path()] = std::string(std::istreambuf_iterator<char>(in), {});
            }
            return files;
        };
        auto before = snapshot();
        auto reject = [&]() -> int {
            for (unsigned at = 3; at < 3 + count; ++at) {
                auto bad_body = corrupt(at, field);
                auto child = block_header(bad_body).value();
                CHECK(verify_seal(child, unhex(members[at % 4].at("blsKey").as_string())));
                std::ostringstream log;
                auto previous = std::cerr.rdbuf(log.rdbuf());
                auto vote = member.reserve(bad_body, at, at, commits[2], proposal_for(child), child.time);
                std::cerr.rdbuf(previous);
                CHECK(!vote && log.str().find("height=3 hash=" + hex(child.hash)) != std::string::npos);
                if (claimed) {
                    auto certificate = proof(VotePhase::prepare, child);
                    CHECK(!member.adopt_prepare(at, certificate, bad_body));
                    CHECK(!member.reserve_commit(at, certificate, bad_body));
                }
                CHECK(snapshot() == before);
            }
            return 0;
        };
        if (crash) {
            auto pid = fork();
            CHECK(pid >= 0);
            if (!pid) {
                if (reject()) _exit(1);
                kill(getpid(), SIGKILL);
                _exit(2);
            }
            int status;
            CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
            CHECK(snapshot() == before);
            member = ProfileVoter(seat, chain);
        } else CHECK(!reject());
        auto at = 3 + count;
        auto good = block_header(bodies[at]).value();
        CHECK(member.reserve(bodies[at], at, at, commits[2], proposal_for(good), good.time) ==
              vote_message(VotePhase::prepare, 7742, zero.hash, at, good.hash));
        CHECK(member.reserve_commit(at, proof(VotePhase::prepare, good), bodies[at]) ==
              vote_message(VotePhase::commit, 7742, zero.hash, at, good.hash));
        CHECK(member.recover().value().block == tip.hash);
        return 0;
    };
    for (unsigned field : {5, 3, 10, 6, 20})
        for (bool crash : {false, true}) CHECK(!scenario(field, crash, 1, false));
    CHECK(!scenario(5, false, 3, false));
    CHECK(!scenario(5, false, 1, true));
    secret = secrets[2];
}
