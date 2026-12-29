// Review 10, 14b. Only the last block receives a CommitQC.
{
    auto chain = g;
    auto& cfg = chain.at("config").as_object();
    cfg["chainId"] = 7742;
    chain["extraData"] = hex(config_digest(cfg).value());
    auto zero = decode_header(block_zero(chain).value()).value();
    for (unsigned length : {2, 4}) {
        std::array<RoundOne, 4> seats;
        for (unsigned i = 0; i < seats.size(); ++i) {
            auto path = dir / ("branch-" + std::to_string(length) + "-" + std::to_string(i));
            seats[i] = {path, 7742, zero.hash, unhex(members[i].at("blsKey").as_string())};
            CHECK(fs::create_directory(path) && seats[i].initialize({}));
        }
        auto open = [&](unsigned i) { return ProfileVoter(seats[i], chain); };
        Data high, previous;
        Data range = hello;
        append(range, line("/rpc/bodies_by_range/1/ssz_snappy"));
        auto add = [&](Data& reply, Bytes block) {
            reply.push_back(0);
            append(reply, Bytes(zero.hash).first(4));
            chunk(reply, block);
        };
        Hash pin{};
        auto tip = zero;
        for (unsigned i = 0; i < length; ++i) {
            unsigned char at = i ? i * 10 : 1;
            auto now = tip.time + 8;
            secret = secrets[i];
            PeerSocket idle(-1);
            bool leads = false;
            auto probe = [&](uint64_t, bool leading) {
                leads = leading;
                return std::optional<ProfileVoter::Tick>{};
            };
            CHECK(open(i).run_views(std::array{std::ref(idle)}, at, probe, sign) == at && leads);
            auto next = open(i).build_empty_block(at, high, now, sign);
            CHECK(next);
            auto child = block_header(*next).value();
            CHECK(child.parent == tip.hash && child.number == i + 1 && !child.qc);
            auto message = [&](VotePhase phase, const Hash& hash) {
                return vote_message(phase, 7742, zero.hash, at, hash);
            };
            auto signature = sign(message(VotePhase::proposal, child.hash));
            auto proof = [&](VotePhase phase) {
                auto cert = quorum(message(phase, child.hash), child.hash);
                cert[0] = at;
                return cert;
            };
            auto prepared = proof(VotePhase::prepare);
            if (i == 1 && length == 2) {
                // The fourth member learns both the certified parent and child by hash.
                auto offer = packet(1, child.hash, high, signature, {}, at);
                bool parent_seen = false, child_seen = false;
                auto lookup = [&](const Hash& id) {
                    if (id == tip.hash) { parent_seen = true; return previous; }
                    if (id == child.hash) { child_seen = true; return *next; }
                    return Data{};
                };
                secret = secrets[3];
                auto vote = open(3).handle_consensus(offer, {}, at, now, sign, lookup);
                CHECK(vote && !vote->vote.empty() && parent_seen && child_seen);
                CHECK(open(3).reserve_commit(at, prepared, *next) == message(VotePhase::commit, child.hash));
                CHECK(open(3).enter_commit(at, proof(VotePhase::commit), *next));
                CHECK(open(3).recover().value().block == child.hash);
            }
            for (unsigned j = 0; j < seats.size(); ++j) {
                if (length == 2 && j == 3) continue;
                auto voter = open(j);
                auto both = [&] {
                    return voter.reserve(*next, at, at, high, signature, now) == message(VotePhase::prepare, child.hash) &&
                           voter.reserve_commit(at, prepared, *next) == message(VotePhase::commit, child.hash);
                };
                if (!i && j == 2 && length == 2) {
                    auto pid = fork();
                    CHECK(pid >= 0);
                    if (!pid) {
                        if (both()) raise(SIGKILL);
                        _exit(1);
                    }
                    int status{};
                    CHECK(waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
                } else CHECK(both());
                CHECK(open(j).recover().value().block == zero.hash && !fs::exists(seats[j].directory / "decision-1"));
                if (i + 1 == length) {
                    CHECK(open(j).enter_commit(at, proof(VotePhase::commit), *next));
                    CHECK(fs::exists(seats[j].directory / "decision-1") && open(j).recover().value().block == child.hash);
                    continue;
                }
                auto timed = open(j).reserve_timeout(at);
                CHECK(timed && timed->high_qc == prepared && !timed->high_qc_finalized);
                Data tc(8);
                tc[0] = at;
                append(tc, Bytes(quorum(timed->message, {})).subspan(44));
                append(tc, Data{151, 0, 0, 0});
                append(tc, prepared);
                CHECK(open(j).enter_timeout(at, tc, *next) == (i + 1) * 10);
            }
            if (!i && length == 2) {
                secret = secrets[1];
                auto propose = [&](const Hash& id) { return sign(vote_message(VotePhase::proposal, 7742, zero.hash, 10, id)); };
                // A valid rival on genesis is stale. A new proposal for the locked header is safe.
                RoundOne rival{dir / "branch-rival", 7742, zero.hash, seats[1].voter_key};
                CHECK(fs::create_directory(rival.directory) && rival.initialize({}));
                auto other = ProfileVoter(rival, chain).build_empty_block(10, {}, now + 8, sign).value();
                CHECK(!open(0).reserve(other, 10, 10, {}, propose(block_header(other)->hash), now + 8));
                CHECK(ProfileVoter(rival, chain).adopt_prepare(10, prepared, *next));
                CHECK(!ProfileVoter(rival, chain).reserve(*next, 10, 10, {}, propose(child.hash), now));
                secret = secrets[0]; // Its maker leads again after one rotation.
                auto again = sign(vote_message(VotePhase::proposal, 7742, zero.hash, 40, child.hash));
                CHECK(ProfileVoter(rival, chain).reserve(*next, 40, 40, {}, again, now) ==
                      vote_message(VotePhase::prepare, 7742, zero.hash, 40, child.hash));
            }
            if (i == 1) pin = child.hash;
            add(range, *next);
            if (i == 3) {
                // Block 4 has no QC. Block 5 certifies 4, and with it the prefix through 3.
                auto commit = proof(VotePhase::commit);
                secret = secrets[0];
                auto witness = open(0).build_empty_block(40, commit, now + 8, sign);
                CHECK(witness);
                Data extra = hello;
                append(extra, line("/rpc/bodies_by_range/1/ssz_snappy"));
                add(extra, *witness);
                for (unsigned head : {4, 5}) {
                    int sockets[2][2], inputs[2];
                    for (int n : {0, 1}) {
                        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sockets[n]));
                        inputs[n] = sockets[n][0];
                        const auto& reply = n ? extra : range;
                        CHECK(send(sockets[n][1], reply.data(), reply.size(), 0) == ssize_t(reply.size()));
                        CHECK(!shutdown(sockets[n][1], SHUT_WR));
                    }
                    auto result = verify_range(chain, inputs, 4, pin, [](auto&&...) { return true; }, nullptr, head, nullptr, 2);
                    for (auto& pair : sockets) for (int fd : pair) close(fd);
                    CHECK(result.has_value() == (head == 5));
                }
            }
            tip = child;
            high = prepared;
            previous = *next;
        }
    }
    secret = secrets[proposer];
}
