// Seven members. Only seats 5 and 6 learn the first branch before the other five certify its rival.
{
    auto chain = g;
    auto& config = chain.at("config").as_object();
    config["chainId"] = 7742;
    config.at("hotstuff").as_object()["baseTimeoutMs"] = 300;
    auto& validators = config.at("hotstuff").at("validators").as_array();
    std::array<blst_scalar, 7> keys;
    std::ranges::copy(secrets, keys.begin());
    for (unsigned i = 4; i < keys.size(); ++i) {
        Hash seed{42, static_cast<unsigned char>(i)};
        blst_keygen(&keys[i], seed.data(), seed.size(), nullptr, 0);
        blst_sk_to_pk_in_g1(&pk, &keys[i]);
        Data pub(48);
        blst_p1_compress(pub.data(), &pk);
        validators.emplace_back(boost::json::object{{"address", hex(Address{42, static_cast<unsigned char>(i)})},
                                                     {"blsKey", hex(pub)}});
    }
    chain["extraData"] = hex(config_digest(config).value());
    auto zero = decode_header(block_zero(chain).value()).value();
    auto seat = [&](unsigned i, std::string name) {
        return RoundOne{dir / ("replace-" + name), 7742, zero.hash, unhex(validators[i].at("blsKey").as_string())};
    };
    auto cert = [&](VotePhase phase, unsigned char at, const Hash& hash) {
        auto msg = vote_message(phase, 7742, zero.hash, at, hash);
        auto qc = quorum(msg, hash, keys);
        qc[0] = at;
        return qc;
    };
    auto timeout = [&](unsigned char at, Bytes proof) {
        Data tc(8);
        tc[0] = at;
        append(tc, Bytes(cert(VotePhase::timeout, at, {})).subspan(44));
        append(tc, Data{static_cast<unsigned char>(proof.size()), 0, 0, 0});
        append(tc, proof);
        return tc;
    };
    auto new_view = [&](unsigned char next, Bytes tc) {
        unsigned char index = next / 10;
        Data notice(17);
        notice[0] = 6;
        notice[5] = next;
        notice[13] = tc.size() & 255;
        notice[14] = tc.size() >> 8;
        append(notice, tc);
        append(notice, Data{index, 0, 0, 0, 96, 0, 0, 0});
        secret = keys[index];
        append(notice, sign(vote_message(VotePhase::new_view, 7742, zero.hash, next, {})));
        notice[1] = (notice.size() - 5) & 255;
        notice[2] = (notice.size() - 5) >> 8;
        return encode_consensus_gossip(notice);
    };
    auto build = [&](unsigned at, unsigned slot, Bytes parent, Bytes proof) {
        auto member = seat(at / 10, "leader-" + std::to_string(at));
        if (!fs::create_directory(member.directory) || !member.initialize({})) return Data{};
        ProfileVoter v(member, chain);
        if (!proof.empty() && !v.adopt_prepare(at, proof, parent)) return Data{};
        secret = keys[at / 10];
        return v.build_empty_block(at, proof, zero.time + 8 * slot, sign).value();
    };
    auto first = build(1, 1, {}, {});
    auto first_hash = block_header(first)->hash;
    auto low = cert(VotePhase::prepare, 1, first_hash);
    auto old = build(10, 2, first, low);
    auto old_qc = cert(VotePhase::prepare, 10, block_header(old)->hash);
    auto rival = build(20, 3, {}, {});
    auto hash = block_header(rival)->hash;
    auto high = cert(VotePhase::prepare, 20, hash);
    auto child = build(30, 4, rival, high);
    auto id = block_header(child)->hash;
    auto prepared = cert(VotePhase::prepare, 30, id);
    auto final = cert(VotePhase::commit, 30, id);
    secret = keys[3];
    auto sig = sign(vote_message(VotePhase::proposal, 7742, zero.hash, 30, id));
    auto offer = packet(1, id, high, sig, {}, 30);
    {
        // Each kind of message can carry a genuine certificate for a block whose parent is missing here. The voter keeps
        // every peer that brings one, also when the peer refuses the block, and asks for a catch-up.
        Hash next_id{9};
        secret = keys[3];
        auto grandchild = packet(1, next_id, prepared, sign(vote_message(VotePhase::proposal, 7742, zero.hash, 31, next_id)), {}, 31);
        auto timeout_share = [&](unsigned char view, const Data& proof) {
            secret = keys[3];
            Data share(17);
            share[0] = 5;
            share[5] = view;
            share[13] = proof.size() & 255;
            share[14] = proof.size() >> 8;
            append(share, proof);
            append(share, Data{3, 0, 0, 0, 96, 0, 0, 0});
            append(share, sign(vote_message(VotePhase::timeout, 7742, zero.hash, view, {})));
            append(share, Data(4));
            share[1] = (share.size() - 5) & 255;
            share[2] = (share.size() - 5) >> 8;
            return share;
        };
        auto late_share = timeout_share(31, prepared);
        // The answer to a member behind: the last Timeout with the TC of its own view.
        auto answer_share = late_share;
        const auto own_tc = timeout(31, prepared);
        answer_share.resize(answer_share.size() - 4);
        append(answer_share, Data{static_cast<unsigned char>(own_tc.size()), static_cast<unsigned char>(own_tc.size() >> 8), 0, 0});
        append(answer_share, own_tc);
        answer_share[1] = (answer_share.size() - 5) & 255;
        answer_share[2] = (answer_share.size() - 5) >> 8;
        auto forged = packet(4, id, prepared, {}, {}, 30);
        forged.back() ^= 1; // The certificate's bitmap.
        const std::vector<Data> all{encode_consensus_gossip(grandchild), encode_consensus_gossip(late_share),
            encode_consensus_gossip(packet(4, id, prepared, {}, {}, 30)), encode_consensus_gossip(packet(7, id, final, {}, {}, 30)),
            new_view(40, timeout(31, prepared)), encode_consensus_gossip(answer_share),
            encode_consensus_gossip(forged)};
        const auto name = "/n42/" + hex(Bytes(zero.hash).first(4)).substr(2) + "/hotstuff_consensus/ssz_snappy";
        const Data topic(name.begin(), name.end()), hello = line("/multistream/1.0.0"), mesh = line("/meshsub/1.2.0");
        Data join{8, 1};
        append(join, field(18, topic));
        auto subscribe = [&](PeerSocket& client, PeerSocket& remote, int fd) {
            // The fixture queues over 32 publications before the client reads.
            int space = 65536;
            CHECK(!setsockopt(fd, SOL_SOCKET, SO_SNDBUF, &space, sizeof space));
            for (const auto& part : {frame(2, 1, hello), frame(2, 0, mesh), frame(2, 0, field(0, field(10, join))),
                                     frame(1, 2, hello), frame(1, 0, mesh)}) CHECK(remote.send_all(part));
            CHECK(client.subscribe(1));
            return 0;
        };
        {
            // After a cut, one peer brings Prepared or a Timeout for a block, then another a later certificate for a different one.
            struct Later { const char* name; Data message; const Data &block, &qc; uint64_t next; bool share{}; };
            const auto old_id = block_header(old)->hash;
            for (const auto& [name, later, body, high_qc, next, share] : {
                     Later{"prepared", encode_consensus_gossip(packet(4, old_id, old_qc, {}, {}, 10)), old, old_qc, 11},
                     Later{"new-view", new_view(20, timeout(10, old_qc)), old, old_qc, 20},
                     Later{"proposal", encode_consensus_gossip(offer), rival, high, 21},
                     Later{"timeout", encode_consensus_gossip(timeout_share(11, old_qc)), old, old_qc, 11, true}}) {
                auto member = seat(2, std::string("after-prepared-") + name);
                CHECK(fs::create_directory(member.directory) && member.initialize({}));
                ProfileVoter voter(member, chain);
                int links[2][2];
                for (auto& link : links) CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                PeerSocket a(links[0][0], zero.hash), b(links[1][0], zero.hash);
                auto send = [&](PeerSocket& client, int fd, const Data& message, const Data& block) {
                    PeerSocket remote(fd);
                    CHECK(!subscribe(client, remote, fd));
                    Data response{0};
                    append(response, Bytes(zero.hash).first(4));
                    chunk(response, block);
                    CHECK(remote.send_all(frame(2, 0, publication(topic, message))) && remote.send_all(frame(7, 2, hello)) &&
                          remote.send_all(frame(7, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) && remote.send_all(frame(7, 4, response)));
                    return 0;
                };
                CHECK(!send(a, links[0][1], encode_consensus_gossip(share ? timeout_share(2, low) : packet(4, first_hash, low, {}, {}, 1)), first));
                CHECK(!send(b, links[1][1], later, body));
                std::array routes{std::ref(a), std::ref(b)};
                a.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                secret = keys[2];
                auto jump = voter.timeout_peers(routes, 7, share ? 5 : 1, sign);
                CHECK(!a.disconnected && !b.disconnected);
                CHECK(jump && jump->view == next);
                CHECK(voter.reserve_timeout(next).value().high_qc == high_qc);
                for (auto& link : links) {
                    close(link[0]);
                    close(link[1]);
                }
            }
        }
        {
            // While votes are collected, a peer brings a certificate for a block that is missing here. The message waits
            // for vote_peers, which can fetch the block. It costs no route, no vote and no busy loop, however often it comes.
            auto signed_vote = [&](unsigned char index, VotePhase phase, unsigned char at, const Hash& name, Bytes proof) {
                Data bare(13);
                bare[0] = phase == VotePhase::timeout ? 5 : 2;
                bare[5] = at;
                append(bare, Data{static_cast<unsigned char>(proof.size()), 0, 0, 0});
                append(bare, proof);
                append(bare, Data{index, 0, 0, 0, 96, 0, 0, 0});
                secret = keys[index];
                append(bare, sign(vote_message(phase, 7742, zero.hash, at, name)));
                append(bare, Data(4));
                bare[1] = (bare.size() - 5) & 255;
                bare[2] = (bare.size() - 5) >> 8;
                return encode_consensus_gossip(bare);
            };
            struct Other { const char* name; Data message; uint64_t next; };
            for (const auto& [name, message, next] : {Other{"timeout", signed_vote(3, VotePhase::timeout, 21, {}, old_qc), 20},
                                                      Other{"new-view", new_view(30, timeout(20, old_qc)), 30}})
                for (int copies : {1, 40}) {
                    auto member = seat(2, std::string("collect-") + name + std::to_string(copies));
                    CHECK(fs::create_directory(member.directory) && member.initialize({}));
                    ProfileVoter voter(member, chain);
                    CHECK(voter.adopt_prepare(20, low, first)); // The parent of the missing block.
                    int link[2];
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                    PeerSocket a(link[0], zero.hash), remote(link[1]);
                    CHECK(!subscribe(a, remote, link[1]));
                    for (int i = 0; i < copies; ++i) CHECK(remote.send_all(frame(2, 0, publication(topic, message))));
                    std::array routes{std::ref(a)};
                    const auto own = signed_vote(2, VotePhase::prepare, 20, hash, hash);
                    auto collect = [&](std::chrono::milliseconds wait) {
                        a.deadline = std::chrono::steady_clock::now() + wait;
                        return voter.collect_peers(routes, own, rival);
                    };
                    const auto used = std::clock();
                    CHECK(!collect(std::chrono::seconds(2)) && a.expired && !a.disconnected);
                    CHECK(std::clock() - used < CLOCKS_PER_SEC);
                    size_t waiting = 0;
                    a.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(100);
                    CHECK(!a.next_publication(zero.hash, [&](const auto&) { ++waiting; return false; }) && waiting >= 1 && waiting <= 64);
                    if (copies > 1) {
                        for (unsigned char i : {3, 4, 5, 6})
                            CHECK(remote.send_all(frame(2, 0, publication(topic, signed_vote(i, VotePhase::prepare, 20, hash, hash)))));
                        const auto got = collect(std::chrono::seconds(5));
                        CHECK(got && !a.disconnected);
                        const auto formed = decode_consensus_gossip(*got), sample = packet(4, hash, high, {}, {}, 20);
                        CHECK(std::ranges::equal(Bytes(formed).first(49), Bytes(sample).first(49)));
                    }
                    Data response{0};
                    append(response, Bytes(zero.hash).first(4));
                    chunk(response, old);
                    CHECK(remote.send_all(frame(7, 2, hello)) && remote.send_all(frame(7, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) &&
                          remote.send_all(frame(7, 4, response)));
                    a.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                    const auto after = voter.vote_peers(routes, 7, 20, zero.time + 24, {});
                    CHECK(after && after->view == next && !a.disconnected && voter.reserve_timeout(next).value().high_qc == old_qc);
                    close(link[0]);
                    close(link[1]);
                }
        }
        {
            // After a restart with a child locked, certificates for its ancestors arrive late. Prepared changes nothing,
            // Decide publishes its block and leaves the lock.
            const auto old_id = block_header(old)->hash;
            auto maker = seat(1, "late-maker");
            CHECK(fs::create_directory(maker.directory) && maker.initialize({}));
            CHECK(ProfileVoter(maker, chain).adopt_prepare(1, low, first) && ProfileVoter(maker, chain).adopt_prepare(10, old_qc, old));
            secret = keys[1];
            const auto tip = ProfileVoter(maker, chain).build_empty_block(12, old_qc, zero.time + 24, sign).value();
            const auto tip_id = block_header(tip)->hash;
            const auto tip_qc = cert(VotePhase::prepare, 12, tip_id);
            const auto again = cert(VotePhase::prepare, 14, tip_id);
            auto forged = low;
            forged[50] ^= 1;
            const auto other = build(7, 1, {}, {}); // A sibling of the first block.
            const auto other_id = block_header(other)->hash;
            struct Late { const char* name; unsigned char kind, view; const Hash& block; Data qc; uint64_t height; bool dropped, conflict; };
            for (const auto& [name, kind, view, block, qc, height, dropped, conflict] : {
                     Late{"prepared", 4, 1, first_hash, low, 0, false, false},
                     Late{"unknown", 4, 9, hash, cert(VotePhase::prepare, 9, hash), 0, false, false},
                     Late{"forged", 4, 1, first_hash, forged, 0, true, false},
                     Late{"decide-1", 7, 1, first_hash, cert(VotePhase::commit, 1, first_hash), 1, false, false},
                     Late{"decide-2", 7, 10, old_id, cert(VotePhase::commit, 10, old_id), 2, false, false},
                     Late{"decide-3", 7, 12, tip_id, cert(VotePhase::commit, 12, tip_id), 3, false, false},
                     Late{"decide-late", 7, 13, old_id, cert(VotePhase::commit, 13, old_id), 2, false, false},
                     Late{"decide-blocked", 7, 11, first_hash, cert(VotePhase::commit, 11, first_hash), 0, false, false},
                     Late{"decide-rival", 7, 11, other_id, cert(VotePhase::commit, 11, other_id), 0, false, true},
                     Late{"decide-rival-forged", 7, 11, other_id, cert(VotePhase::prepare, 11, other_id), 0, true, false},
                     Late{"decide-forged", 7, 1, first_hash, low, 0, true, false}}) {
                auto member = seat(2, std::string("late-") + name);
                CHECK(fs::create_directory(member.directory) && member.initialize({}));
                CHECK(ProfileVoter(member, chain).adopt_prepare(1, low, first));
                CHECK(ProfileVoter(member, chain).adopt_prepare(10, old_qc, old));
                CHECK(ProfileVoter(member, chain).adopt_prepare(12, tip_qc, tip));
                CHECK(ProfileVoter(member, chain).adopt_prepare(14, again, tip));
                int link[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                PeerSocket client(link[0], zero.hash), remote(link[1]);
                CHECK(!subscribe(client, remote, link[1]));
                Data response{0};
                append(response, Bytes(zero.hash).first(4));
                chunk(response, other);
                std::ostringstream log;
                auto receive = [&](uint32_t stream, uint64_t current) -> std::optional<ProfileVoter::ConsensusResult> {
                    if (!remote.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(packet(kind, block, qc, {}, {}, view)))))) return {};
                    if (block == other_id && (!remote.send_all(frame(stream, 2, hello)) ||
                        !remote.send_all(frame(stream, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) || !remote.send_all(frame(stream, 4, response)))) return {};
                    client.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
                    secret = keys[2];
                    log.str({});
                    auto previous = std::cerr.rdbuf(log.rdbuf());
                    auto got = ProfileVoter(member, chain).vote_peer(client, stream, current, zero.time + 32, sign);
                    std::cerr.rdbuf(previous);
                    return got;
                };
                const auto line_of = "CONFLICTING DECIDE view=11 height=1 block=" + hex(other_id) + " ours=" + hex(first_hash) + '\n';
                auto result = receive(7, 15);
                CHECK((log.str().find(line_of) != std::string::npos) == conflict && (log.str().find("CONFLICTING") != std::string::npos) == conflict);
                CHECK(client.disconnected == dropped && result.has_value() == !dropped);
                CHECK(!result || (result->view == 15 && result->vote.empty() && result->finalized == (height ? view : 0)));
                ProfileVoter restarted(member, chain);
                CHECK(member.height() == height && restarted.recover().value().block == (height ? block : zero.hash));
                CHECK(restarted.reserve_timeout(15).value().high_qc == again);
                CHECK(restarted.enter_commit(15, cert(VotePhase::commit, 15, tip_id), tip) == (height == 3 ? std::nullopt : std::optional<uint64_t>(16)));
                CHECK(height == 3 || (member.height() == 3 && ProfileVoter(member, chain).recover().value().block == tip_id));
                if (conflict) {
                    // The same against a published block.
                    result = receive(9, 16);
                    CHECK(result && !client.disconnected && (log.str().find(line_of) != std::string::npos) && member.height() == 3);
                }
                close(link[0]);
                close(link[1]);
            }
            const auto late = cert(VotePhase::commit, 1, first_hash);
            const auto committed = cert(VotePhase::commit, 12, tip_id);
            secret = keys[1];
            const auto proposal = sign(vote_message(VotePhase::proposal, 7742, zero.hash, 12, tip_id));
            auto publish = [&](const RoundOne& member, bool range, std::vector<Data> blocks = {}, Data decision = {}, bool cut = false) {
                ProfileVoter voter(member, chain);
                if (cut) voter.range_limit = 1;
                if (blocks.empty()) blocks = {first, old, tip};
                if (decision.empty()) decision = committed;
                if (!range) return voter.enter_commit(15, late, first) == 15;
                int link[2];
                if (socketpair(AF_UNIX, SOCK_STREAM, 0, link)) return false;
                PeerSocket client(link[0], zero.hash), remote(link[1]);
                Data bodies, answer{0}, proof(37);
                for (Bytes block : blocks) {
                    bodies.push_back(0);
                    append(bodies, Bytes(zero.hash).first(4));
                    chunk(bodies, block);
                }
                proof[0] = 2;
                proof[33] = decision.size();
                append(proof, decision);
                chunk(answer, proof);
                auto reply = [&](unsigned char stream, std::string_view method, Bytes data) {
                    return remote.send_all(frame(stream, 2, hello)) && remote.send_all(frame(stream, 0, line(method))) &&
                           remote.send_all(frame(stream, 4, data));
                };
                uint32_t stream = 5;
                bool ok = reply(7, "/rpc/bodies_by_range/1/ssz_snappy", bodies) &&
                          reply(9, "/rpc/view_cert/1/ssz_snappy", answer) && voter.catch_up(client, stream, 3);
                if (client.disconnected) ok = cut; // A cut keeps the connection.
                close(link[0]);
                close(link[1]);
                return ok;
            };
            {
                // An answer that is too large is cut after two blocks. The second one certifies the first, which stays.
                auto maker = seat(1, "cut-maker"), member = seat(2, "cut");
                CHECK(fs::create_directory(maker.directory) && maker.initialize({}));
                CHECK(ProfileVoter(maker, chain).enter_commit(10, late, first) == 10);
                secret = keys[1];
                const auto child = ProfileVoter(maker, chain).build_empty_block(10, late, zero.time + 16, sign);
                CHECK(child);
                const auto child_id = block_header(*child)->hash;
                const auto decided = cert(VotePhase::commit, 10, child_id);
                CHECK(ProfileVoter(maker, chain).enter_commit(12, decided, *child) == 12);
                secret = keys[1];
                const auto last = ProfileVoter(maker, chain).build_empty_block(12, decided, zero.time + 24, sign);
                CHECK(last);
                const auto last_id = block_header(*last)->hash;
                const auto proof = cert(VotePhase::commit, 12, last_id);
                CHECK(fs::create_directory(member.directory) && member.initialize({}));
                // Killed between the first answer and the second one.
                const auto pid = fork();
                if (pid == 0) {
                    if (!publish(member, true, {first, *child, *last}, proof, true)) raise(SIGKILL);
                    _exit(1);
                }
                int status{};
                CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFSIGNALED(status));
                CHECK(member.height() == 1 && ProfileVoter(member, chain).recover().value().block == first_hash);
                CHECK(publish(member, true, {*child, *last}, proof) && member.height() == 3);
                CHECK(ProfileVoter(member, chain).recover().value().block == last_id);
            }
            // Late Decide writes 2, 1, 2, 1 and round1. Range writes 1, 2, 3 and round1.
            unsigned trial = 0;
            for (bool range : {false, true}) {
                const unsigned writes = range ? 4 : 5;
                for (unsigned at = 1; at <= writes; ++at) {
                    for (auto fault : {JournalFault::full, JournalFault::file_sync, JournalFault::renamed,
                                       JournalFault::dir_sync, JournalFault::synced}) {
                        auto member = seat(2, "journal-" + std::to_string(++trial));
                        CHECK(fs::create_directory(member.directory) && member.initialize({}));
                        auto open = [&] { return ProfileVoter(member, chain); };
                        CHECK(open().adopt_prepare(1, low, first) && open().adopt_prepare(10, old_qc, old));
                        CHECK(open().reserve(tip, 12, 12, old_qc, proposal, zero.time + 24));
                        CHECK(open().reserve_commit(12, tip_qc, tip));
                        const auto pid = fork();
                        if (pid == 0) {
                            journal_write = at;
                            journal_fault = fault;
                            if (!publish(member, range) && !journal_write && fault != JournalFault::renamed &&
                                fault != JournalFault::synced) raise(SIGKILL);
                            _exit(1);
                        }
                        int status{};
                        CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
                        const bool visible = at == writes && fault != JournalFault::full && fault != JournalFault::file_sync;
                        const auto height = range ? 3 : 1;
                        const auto& head = range ? tip_id : first_hash;
                        const auto wanted = visible ? height : 0;
                        const auto found = member.height();
                        if (found != wanted) {
                            std::cerr << "range=" << range << " at=" << at << " fault=" << static_cast<int>(fault)
                                      << " wanted=" << wanted << " found=" << (found ? std::to_string(*found) : "none") << '\n';
                            return 1;
                        }
                        CHECK(open().recover().value().block == (visible ? head : zero.hash));
                        CHECK(!open().reserve(tip, 12, 12, old_qc, proposal, zero.time + 24));
                        CHECK(!open().reserve_commit(12, tip_qc, tip));
                        CHECK(open().reserve_timeout(15).value().high_qc == (visible && range ? committed : tip_qc));
                        CHECK(visible || publish(member, range));
                        CHECK(member.height() == height && open().recover().value().block == head);
                    }
                }
            }
        }
        {
            // Six links stay open while a member at view 10 waits for the TC leading to view 40.
            auto member = seat(6, "behind");
            CHECK(fs::create_directory(member.directory) && member.initialize({}));
            ProfileVoter voter(member, chain);
            CHECK(voter.enter_timeout(1, timeout(1, start)) == 10);
            auto block = build(40, 5, {}, {});
            auto head = block_header(block).value().hash;
            auto proposal = encode_consensus_gossip(packet(1, head, start,
                sign(vote_message(VotePhase::proposal, 7742, zero.hash, 40, head)), {}, 40));
            auto tc = timeout(31, start);
            auto notice = new_view(40, tc);
            std::vector<Data> traffic{encode_consensus_gossip(offer), all[2]};
            secret = keys[2];
            for (unsigned char at = 10; at <= 40; ++at)
                traffic.push_back(encode_consensus_gossip(packet(2, head, {},
                    sign(vote_message(VotePhase::prepare, 7742, zero.hash, at, head)), {}, at)));
            traffic.push_back(proposal);
            traffic.push_back(notice);
            Data response{0};
            append(response, Bytes(zero.hash).first(4));
            chunk(response, block);
            int links[6][2];
            std::list<PeerSocket> clients;
            std::vector<std::reference_wrapper<PeerSocket>> routes;
            for (auto& link : links) {
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                auto& client = clients.emplace_back(link[0], zero.hash);
                routes.emplace_back(client);
                PeerSocket remote(link[1]);
                CHECK(!subscribe(client, remote, link[1]));
                for (const auto& msg : traffic) CHECK(remote.send_all(frame(2, 0, publication(topic, msg))));
                CHECK(client.next_publication(zero.hash, [&](const auto& p) { return p.packet == notice; }));
                CHECK(remote.send_all(frame(7, 2, hello)) && remote.send_all(frame(7, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) &&
                      remote.send_all(frame(7, 4, response)));
            }
            CHECK(voter.enter_timeout(10, tc) == 40);
            secret = keys[6];
            auto result = voter.vote_peers(routes, 7, 40, zero.time + 40, sign);
            CHECK(result && result->view == 40 && !result->vote.empty());
            for (auto& client : clients) CHECK(!client.disconnected && client.deferred_evictions == 2);
            for (auto& link : links) {
                close(link[0]);
                close(link[1]);
            }
        }
        for (size_t i = 0; i < all.size(); ++i) {
          // Refusals only for the kinds that carry no vote of ours.
          for (bool refuse : {false, true}) {
            if (refuse && i != 1 && i != 3 && i != 4) continue;
            const bool genuine = i + 1 < all.size();
            auto member = seat(2, "gap-" + std::to_string(i) + (refuse ? "-refused" : ""));
            CHECK(fs::create_directory(member.directory) && member.initialize({}));
            ProfileVoter voter(member, chain);
            for (int bearer = 0; bearer < 3; ++bearer) {
                int link[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                PeerSocket client(link[0], zero.hash), remote(link[1]);
                CHECK(!subscribe(client, remote, link[1]));
                Data response{0};
                append(response, Bytes(zero.hash).first(4));
                chunk(response, child);
                if (refuse) response = {3};
                // A full queue of early votes leaves room for a message that is put back.
                if (i == 1) for (unsigned char ahead = 0; ahead < 32; ++ahead) {
                    Data early(157);
                    early[0] = 2;
                    early[1] = 152;
                    early[5] = 100 + ahead;
                    early[13] = 32;
                    early[53] = 96;
                    CHECK(remote.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(early)))));
                }
                CHECK(remote.send_all(frame(2, 0, publication(topic, all[i]))) && remote.send_all(frame(7, 2, hello)) &&
                      remote.send_all(frame(7, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) && remote.send_all(frame(7, 4, response)));
                secret = keys[2];
                unsigned signatures = 0;
                auto result = voter.vote_peer(client, 7, 1, zero.time + 32, [&](Bytes bytes) { ++signatures; return sign(bytes); });
                if ((result && (!bearer || !genuine)) || signatures || client.disconnected == genuine || voter.behind() != genuine) {
                    std::cerr << "Gap case " << i << ' ' << refuse << ' ' << bearer << " result " << bool(result)
                              << " dropped " << client.disconnected << client.drop_details() << '\n';
                    return 1;
                }
                close(link[0]);
                close(link[1]);
            }
            if (i != 1) continue;
            // Two sources say that they are ahead and refuse. Another one sends a wrong block and pays. The last delivers.
            int links[4][2];
            std::vector<std::unique_ptr<PeerSocket>> sides, remotes;
            for (auto& pair : links) {
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
                sides.push_back(std::make_unique<PeerSocket>(pair[0], zero.hash));
                remotes.push_back(std::make_unique<PeerSocket>(pair[1]));
            }
            auto list = [&](std::initializer_list<Bytes> blocks) {
                Data bodies;
                for (auto block : blocks) {
                    bodies.push_back(0);
                    append(bodies, Bytes(zero.hash).first(4));
                    chunk(bodies, block);
                }
                return bodies;
            };
            Data answer{0}, proof(37);
            proof[0] = 2;
            proof[33] = final.size();
            append(proof, final);
            chunk(answer, proof);
            const auto range = line("/rpc/bodies_by_range/1/ssz_snappy");
            const std::array replies{frame(7, 4, Data{2}), frame(9, 8, {}, 1), frame(11, 4, list({rival, rival})),
                                     frame(13, 4, list({rival, child}))};
            for (unsigned char at = 0; at < 4; ++at)
                CHECK(remotes[at]->send_all(frame(7 + 2 * at, 2, hello)) && remotes[at]->send_all(frame(7 + 2 * at, 0, range)) &&
                      remotes[at]->send_all(replies[at]));
            auto& serving = *remotes[3];
            CHECK(serving.send_all(frame(15, 2, hello)) && serving.send_all(frame(15, 0, line("/rpc/view_cert/1/ssz_snappy"))) &&
                  serving.send_all(frame(15, 4, answer)));
            std::vector<ProfileVoter::Source> sources{{sides[3].get(), 2}, {sides[0].get(), 9}, {sides[1].get(), 8}, {sides[2].get(), 7}};
            uint32_t stream = 5;
            CHECK(voter.catch_up(sources, stream) && stream == 15);
            for (int at = 0; at < 4; ++at) CHECK(sides[at]->disconnected == (at == 2));
            CHECK(sides[2]->drop_details().find("rule=catch-up") != std::string::npos && voter.recover()->block == id);
            // The next TC names the PrepareQC of the tip, of which this voter has only the CommitQC.
            auto jump = voter.handle_gossip(all[4], [](const Hash&) { return Data{}; }, 31, zero.time + 32, {});
            CHECK(jump && jump->view == 40);
            for (auto& pair : links) for (int fd : pair) close(fd);
          }
        }
        // This voter holds the PrepareQC and missed the Decide. A TC of those who got it names the CommitQC.
        for (bool notice : {true, false}) for (bool serves : {true, false}) {
            const auto decided = timeout(31, final);
            Data share(17);
            share[0] = 5;
            share[5] = 40;
            share[13] = final.size();
            append(share, final);
            append(share, Data{3, 0, 0, 0, 96, 0, 0, 0});
            secret = keys[3];
            append(share, sign(vote_message(VotePhase::timeout, 7742, zero.hash, 40, {})));
            append(share, Data{static_cast<unsigned char>(decided.size()), static_cast<unsigned char>(decided.size() >> 8), 0, 0});
            append(share, decided);
            share[1] = (share.size() - 5) & 255;
            share[2] = (share.size() - 5) >> 8;
            auto member = seat(2, "undecided-" + std::to_string(2 * notice + serves));
            CHECK(fs::create_directory(member.directory) && member.initialize({}));
            ProfileVoter voter(member, chain);
            CHECK(voter.adopt_prepare(20, high, rival) && voter.adopt_prepare(30, prepared, child));
            auto jump = voter.handle_gossip(notice ? new_view(40, decided) : encode_consensus_gossip(share),
                [&](const Hash&) { return serves ? child : Data{}; }, 31, zero.time + 32, {});
            if (!jump || jump->view != 40 || !jump->vote.empty()) {
                std::cerr << "Undecided tip " << notice << ' ' << serves << " refused\n";
                return 1;
            }
            // Only a Decide publishes the block, and the lock stays.
            CHECK(voter.recover()->block == zero.hash && voter.reserve_timeout(40)->high_qc == prepared);
        }
        // After the CommitVote a Timeout of the same view brings the QC that is our lock. Its sender did nothing wrong.
        for (bool other : {false, true}) {
            Data share(17);
            share[0] = 5;
            share[5] = 30;
            share[13] = prepared.size();
            append(share, prepared);
            append(share, Data{3, 0, 0, 0, 96, 0, 0, 0});
            secret = keys[3];
            append(share, sign(vote_message(VotePhase::timeout, 7742, zero.hash, 30, {})));
            append(share, Data(4));
            share[1] = (share.size() - 5) & 255;
            share[2] = (share.size() - 5) >> 8;
            auto member = seat(2, "same-lock-" + std::to_string(other));
            CHECK(fs::create_directory(member.directory) && member.initialize({}));
            ProfileVoter voter(member, chain);
            CHECK(voter.adopt_prepare(20, high, rival) && voter.adopt_prepare(30, prepared, child));
            auto kept = voter.handle_gossip(encode_consensus_gossip(share),
                [&](const Hash&) { return other ? rival : child; }, 30, zero.time + 32, {});
            if (other ? kept.has_value() : !kept || kept->view != 30 || !kept->vote.empty()) {
                std::cerr << "Timeout with our lock, body of another block " << other << '\n';
                return 1;
            }
            CHECK(voter.recover()->block == zero.hash && voter.reserve_timeout(30)->high_qc == prepared);
        }
        // No source is ahead, so the catch-up brings nothing. More such certificates come, and the voter still votes.
        auto member = seat(2, "gap-vote");
        CHECK(fs::create_directory(member.directory) && member.initialize({}));
        ProfileVoter voter(member, chain);
        int link[2];
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
        PeerSocket client(link[0], zero.hash), remote(link[1]);
        for (const auto& part : {frame(2, 1, hello), frame(2, 0, mesh), frame(2, 0, field(0, field(10, join))),
                                 frame(1, 2, hello), frame(1, 0, mesh)}) CHECK(remote.send_all(part));
        CHECK(client.subscribe(1));
        secret = keys[0];
        auto opening = encode_consensus_gossip(packet(1, first_hash, start,
            sign(vote_message(VotePhase::proposal, 7742, zero.hash, 1, first_hash)), {}, 1));
        for (unsigned char id = 7; id <= 13; id += 2) {
            Data response{0};
            append(response, Bytes(zero.hash).first(4));
            chunk(response, id == 13 ? first : child);
            CHECK(remote.send_all(frame(2, 0, publication(topic, id == 13 ? opening : all[1]))) && remote.send_all(frame(id, 2, hello)) &&
                  remote.send_all(frame(id, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) && remote.send_all(frame(id, 4, response)));
        }
        secret = keys[2];
        unsigned signatures = 0;
        uint32_t lookup = 5;
        auto peer = std::ref(client);
        auto next = [&](uint64_t view, bool) -> std::optional<ProfileVoter::Tick> {
            if (view != 1 || signatures) return {};
            return ProfileVoter::Tick{zero.time + 8, {}, lookup += 2};
        };
        auto count = [&](Bytes bytes) { ++signatures; return sign(bytes); };
        CHECK(!voter.run_views({&peer, 1}, 0, next, count) && voter.behind() && !signatures);
        std::vector<ProfileVoter::Source> level{{&client, 0}};
        uint32_t unused = 13;
        CHECK(voter.catch_up(level, unused) && unused == 13);
        CHECK(voter.run_views({&peer, 1}, 0, next, count) == 1 && !voter.behind());
        CHECK(signatures == 1 && lookup == 13 && !client.disconnected);
        close(link[0]);
        close(link[1]);
        {
            // A dropped link ends the wait for Timeouts, so that the heights of the others are asked. Only once a view.
            auto member = seat(2, "flapping");
            CHECK(fs::create_directory(member.directory) && member.initialize({}));
            ProfileVoter voter(member, chain);
            secret = keys[2];
            ProfileVoter::ViewClock clock;
            for (bool again : {false, true}) {
                int links[2][2];
                std::vector<std::unique_ptr<PeerSocket>> open;
                for (auto& link : links) {
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                    PeerSocket remote(link[1]);
                    for (const auto& part : {frame(2, 1, hello), frame(2, 0, mesh), frame(2, 0, field(0, field(10, join))),
                                             frame(1, 2, hello), frame(1, 0, mesh)}) CHECK(remote.send_all(part));
                    CHECK(open.emplace_back(std::make_unique<PeerSocket>(link[0], zero.hash))->subscribe(1));
                }
                close(links[1][1]);
                std::array peers{std::ref(*open[0]), std::ref(*open[1])};
                unsigned ticks = 0;
                auto next = [&](uint64_t, bool) -> std::optional<ProfileVoter::Tick> {
                    if (ticks++) return {};
                    return ProfileVoter::Tick{zero.time + 8, {}, 7, true};
                };
                // The second time it waits for the whole timer, and wants to go on after it.
                const auto stopped = voter.run_views(peers, 0, next, sign, true, &clock);
                CHECK(stopped == (again ? std::optional<uint64_t>(1) : std::nullopt) && ticks == 1u + again);
                CHECK(open[1]->disconnected && !open[0]->disconnected && clock.view == 1);
                CHECK(again || clock.deadline <= std::chrono::steady_clock::now());
                close(links[0][0]);
                close(links[0][1]);
                close(links[1][0]);
            }
        }
    }
    for (unsigned mode = 0; mode < 9; ++mode) {
        auto member = seat(5 + mode % 2, std::to_string(mode));
        CHECK(fs::create_directory(member.directory) && member.initialize({}));
        auto open = [&] { return ProfileVoter(member, chain); };
        CHECK(open().adopt_prepare(1, low, first));
        if (mode >= 3) CHECK(open().adopt_prepare(10, old_qc, old));
        secret = keys[5 + mode % 2];
        auto lookup = [&](const Hash& value) { return value == hash ? rival : value == id ? child : Data{}; };
        auto crash = [&](const char* file, auto write) {
            auto pid = fork();
            if (pid == 0) {
                if (!setenv("N42_TEST_KILL_AFTER_RENAME", file, 1)) write();
                _exit(1);
            }
            int status{};
            return pid > 0 && waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL;
        };
        if (mode == 3) {
            CHECK(open().enter_commit(20, cert(VotePhase::commit, 20, hash), rival) == 21);
            CHECK(open().recover().value().block == hash);
            CHECK(!open().enter_commit(21, cert(VotePhase::commit, 21, first_hash), first));
            continue;
        }
        if (mode == 1) {
            auto notice = new_view(30, timeout(20, high));
            auto jump = open().handle_gossip(notice, lookup, 20, zero.time + 24, {});
            CHECK(jump && jump->view == 30);
        } else if (mode == 4) {
            CHECK(crash("round1", [&] { return open().adopt_prepare(20, high, rival); }));
        } else if (mode != 2) {
            auto learned = open().handle_consensus(packet(4, hash, high, {}, {}, 20), rival, 20, zero.time + 24, sign);
            CHECK(learned && learned->vote.empty());
        }
        CHECK(open().recover().value().block == zero.hash);
        secret = keys[5 + mode % 2];
        auto vote = open().handle_consensus(offer, {}, 30, zero.time + 32, sign, lookup);
        CHECK(vote && !vote->vote.empty());
        CHECK(!open().reserve(child, 30, 30, high, sig, zero.time + 32));
        for (auto view : {19, 20}) CHECK(!open().adopt_prepare(30, cert(VotePhase::prepare, view, first_hash), first));
        if (mode == 5) CHECK(crash("prepare-1", [&] { return open().reserve_commit(30, prepared, child); }));
        CHECK(open().reserve_commit(30, prepared, child) == vote_message(VotePhase::commit, 7742, zero.hash, 30, id));
        CHECK(!open().reserve_commit(30, prepared, child));
        if (mode >= 6) {
            auto file = mode == 6 ? "decision-1" : mode == 7 ? "decision-2" : "round1";
            CHECK(crash(file, [&] { return open().enter_commit(30, final, child); }));
            if (mode == 8) {
                CHECK(open().recover().value().block == id);
                continue;
            }
        }
        CHECK(open().recover().value().block == zero.hash);
        CHECK(open().enter_commit(30, final, child) == 31);
        CHECK(open().recover().value().block == id);
    }
    auto second = build(19, 2, first, low);
    for (bool gossip : {false, true}) {
        auto member = seat(6, gossip ? "lower-gossip" : "lower");
        CHECK(fs::create_directory(member.directory) && member.initialize({}));
        auto open = [&] { return ProfileVoter(member, chain); };
        auto lock = cert(VotePhase::prepare, 19, block_header(second)->hash);
        CHECK(open().adopt_prepare(1, low, first));
        CHECK(open().adopt_prepare(19, lock, second));
        auto tc = timeout(19, low);
        auto pid = fork();
        if (pid == 0) {
            if (gossip) {
                auto jump = open().handle_gossip(new_view(20, tc), {}, 19, zero.time + 24, {});
                if (!jump || jump->view != 20) _exit(1);
            } else if (open().enter_timeout(19, tc) != 20) _exit(1);
            raise(SIGKILL);
            _exit(1);
        }
        int status{};
        CHECK(pid > 0 && waitpid(pid, &status, 0) == pid && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
        CHECK(open().reserve_timeout(20).value().high_qc == lock);
        if (gossip) continue;
        auto other = build(21, 3, first, low);
        auto other_hash = block_header(other)->hash;
        CHECK(open().adopt_prepare(21, cert(VotePhase::prepare, 21, other_hash), other));
        CHECK(open().enter_commit(21, cert(VotePhase::commit, 21, other_hash), other) == 22);
        CHECK(open().recover().value().block == other_hash);
    }
    // Only seat 4 receives the delayed PrepareQC. Seats 5 and 6 then leave.
    auto live = [&](unsigned i) { return ProfileVoter(seat(i, "live-" + std::to_string(i)), chain); };
    secret = keys[0];
    auto proposal = sign(vote_message(VotePhase::proposal, 7742, zero.hash, 1, first_hash));
    for (unsigned i = 0; i < 7; ++i) {
        auto member = seat(i, "live-" + std::to_string(i));
        CHECK(fs::create_directory(member.directory) && member.initialize({}));
        CHECK(live(i).reserve(first, 1, 1, {}, proposal, zero.time + 8) ==
              vote_message(VotePhase::prepare, 7742, zero.hash, 1, first_hash));
        CHECK(live(i).reserve_timeout(1).value().high_qc.empty());
    }
    CHECK(live(4).adopt_prepare(1, low, first));
    Data start(52);
    start[8] = 32;
    auto empty_tc = timeout(1, start);
    for (unsigned i = 0; i < 5; ++i) {
        CHECK(live(i).enter_timeout(1, empty_tc) == 10);
        auto share = live(i).reserve_timeout(10).value();
        CHECK(share.high_qc == (i == 4 ? low : Data{}));
    }
    auto tc = timeout(10, low);
    // Seats 5 and 6 are down. Seat 3 gets a delayed NewView. The next leader misses it entirely.
    auto relay = live(0);
    CHECK(relay.enter_timeout(10, tc, first) == 20);
    for (unsigned i : {1, 4}) CHECK(live(i).enter_timeout(10, tc, first) == 20);
    auto delayed = live(3).handle_gossip(new_view(20, tc), [&](const Hash&) { return first; }, 10, zero.time + 16, {});
    CHECK(delayed && delayed->view == 20 && delayed->vote.empty());
    {
        // The peer is far away: each byte takes 150 ms.
        int link[2], near[2], far[2];
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, near) && !socketpair(AF_UNIX, SOCK_STREAM, 0, far));
        link[0] = near[0], link[1] = far[0];
        auto carry = [](int from, int to) {
            using Clock = std::chrono::steady_clock;
            std::deque<std::pair<Clock::time_point, Data>> held;
            for (bool open = true; open || !held.empty();) {
                pollfd in{open ? from : -1, POLLIN, 0};
                poll(&in, 1, 1);
                if (in.revents) {
                    Data bytes(65536);
                    const auto size = recv(from, bytes.data(), bytes.size(), 0);
                    open = size > 0;
                    bytes.resize(open ? size : 0);
                    if (open) held.emplace_back(Clock::now() + std::chrono::milliseconds(150), std::move(bytes));
                }
                for (; !held.empty() && held.front().first <= Clock::now(); held.pop_front())
                    if (send(to, held.front().second.data(), held.front().second.size(), MSG_NOSIGNAL) < 0) open = false;
            }
        };
        std::jthread out(carry, near[1], far[1]), back(carry, far[1], near[1]);
        PeerSocket client(link[0], zero.hash), server(link[1], zero.hash);
        relay.serve(server);
        timeval limit{3, 0};
        for (auto fd : link) CHECK(!setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit));
        NoiseIdentity caller, receiver;
        auto serving = std::async(std::launch::async, [&] {
            unsigned char marker;
            return server.noise(caller.public_key(), receiver, true) &&
                   PeerStream(server, 1).read({&marker, 1}) && marker == 1;
        });
        CHECK(client.noise(receiver.public_key(), caller) && client.subscribe(1));
        std::array routes{std::ref(client)};
        bool asked = false;
        auto tick = [&](uint64_t at, bool) -> std::optional<ProfileVoter::Tick> {
            if (at != 10 || asked) return {};
            asked = true;
            return ProfileVoter::Tick{zero.time + 16, {}, 3, true};
        };
        secret = keys[2];
        auto recovered = live(2).run_views(routes, 10, tick, sign, true);
        CHECK(PeerStream(client, 2).write(Data{1}, true) && serving.get());
        for (int fd : {near[0], far[0]}) shutdown(fd, SHUT_RDWR);
        out.join();
        back.join();
        for (int fd : {near[0], near[1], far[0], far[1]}) close(fd);
        CHECK(recovered == 20);
    }
    auto proof = low;
    for (unsigned at : {20, 21}) {
        secret = keys[2];
        auto now = zero.time + (at - 18) * 8;
        auto body = live(2).build_empty_block(at, proof, now, sign).value();
        auto value = block_header(body)->hash;
        auto signature = sign(vote_message(VotePhase::proposal, 7742, zero.hash, at, value));
        for (unsigned i = 0; i < 5; ++i)
            CHECK(live(i).reserve(body, at, at, proof, signature, now) ==
                  vote_message(VotePhase::prepare, 7742, zero.hash, at, value));
        auto qc = cert(VotePhase::prepare, at, value);
        for (unsigned i = 0; i < 5; ++i)
            CHECK(live(i).reserve_commit(at, qc, body) == vote_message(VotePhase::commit, 7742, zero.hash, at, value));
        proof = cert(VotePhase::commit, at, value);
        for (unsigned i = 0; i < 5; ++i) {
            CHECK(live(i).enter_commit(at, proof, body) == at + 1);
            CHECK(live(i).recover().value().block == value);
        }
    }
    secret = secrets[proposer];
}
