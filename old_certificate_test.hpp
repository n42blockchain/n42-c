// B1. The CommitQC in a header names an ancestor, not always the parent, also one below the checkpoint.
{
    auto chain = g;
    auto& cfg = chain.at("config").as_object();
    cfg["chainId"] = 7742;
    cfg.at("hotstuff").as_object()["leaderTenure"] = 100'000;
    chain["extraData"] = hex(config_digest(cfg).value());
    const auto zero = decode_header(block_zero(chain).value()).value();
    constexpr unsigned length = 330, saved = 322; // The checkpoint of the seat is at the second.
    // A leader can propose its block again (AM38). These were first proposed one view after their parent, which was then
    // certified again in the next view, and themselves in the view after that.
    auto late = [](unsigned number) { return number == 101 || number == 102 || number == saved; };
    auto view_of = [&](unsigned number) { return 2 * uint64_t(number) - late(number); };
    const auto maker_index = leader(4, 100'000, 2).value();
    auto certify = [&](uint64_t at, const Hash& hash) {
        auto cert = quorum(vote_message(VotePhase::commit, 7742, zero.hash, at, hash), hash);
        boost::endian::store_little_u64(cert.data(), at);
        return cert;
    };
    RoundOne maker{dir / "old-maker", 7742, zero.hash, unhex(members[maker_index].at("blsKey").as_string())};
    RoundOne seat{dir / "old-seat", 7742, zero.hash, unhex(members[(maker_index + 1) % 4].at("blsKey").as_string())};
    std::vector<Data> commits{{}}, blocks{{}};
    std::vector<Hash> hashes{zero.hash};
    Data candidate;
    {
        for (const auto* one : {&maker, &seat}) CHECK(fs::create_directory(one->directory) && one->initialize({}));
        ProfileVoter leads(maker, chain), follows(seat, chain);
        // The saves of blocks 1 and 2 end with their voter, so the later ones have fixed heights.
        auto enters = [&](unsigned i, const Data& block) {
            if (i == 3) follows = ProfileVoter(seat, chain);
            return (i < 3 ? ProfileVoter(seat, chain) : follows).enter_commit(view_of(i) - 1, commits.back(), block);
        };
        // The views are even, so that a block can be certified in the odd view after its own.
        for (unsigned i = 1; i <= length + 1; ++i) {
            secret = secrets[maker_index];
            auto block = leads.build_empty_block(view_of(i), commits.back(), zero.time + 8 * i, sign);
            CHECK(block);
            if (i > length) {
                candidate = *block;
                break;
            }
            hashes.push_back(block_header(*block)->hash);
            commits.push_back(certify(view_of(i), hashes.back()));
            blocks.push_back(*block);
            CHECK(leads.enter_commit(view_of(i) - 1, commits.back(), *block) && enters(i, *block));
        }
    }
    uint64_t start{};
    bool compact{};
    CHECK(read_validator_state(seat.directory / "confirmed.chk", start, compact) && start == saved);
    // The same block with another certificate in its header.
    auto with = [&](const Data& cert, const Data* other = nullptr) {
        Bytes bytes = other ? *other : candidate;
        auto body = take(bytes, true).value();
        auto header = take(body, true).value();
        std::array<Bytes, 24> fields;
        for (auto& f : fields) f = take(header).value();
        Data extra(fields[12].begin(), fields[12].begin() + 12);
        append(extra, cert);
        extra.resize(extra.size() + 96);
        fields[12] = extra;
        secret = secrets[maker_index];
        std::ranges::copy(sign(seal_hash(fields)), extra.end() - 96);
        Data encoded;
        for (auto f : fields) append(encoded, rlp(f));
        auto out = list(encoded);
        append(out, body);
        return list(out);
    };
    unsigned copies = 0;
    auto takes = [&](const Data& cert, unsigned kept_from = 1) -> std::optional<bool> {
        const auto block = with(cert);
        const auto h = block_header(block);
        if (!h) return {};
        // One member votes, and another gets the block from a peer.
        bool results[2];
        for (bool catching_up : {false, true}) {
            auto one = seat;
            one.directory = dir / ("old-copy-" + std::to_string(copies++));
            fs::create_directory(one.directory);
            for (auto name : {"round1", "confirmed.chk"}) fs::copy_file(seat.directory / name, one.directory / name);
            for (unsigned i = kept_from; i <= length; ++i) { // They never change.
                const auto name = "decision-" + std::to_string(i);
                fs::create_hard_link(seat.directory / name, one.directory / name);
            }
            ProfileVoter voter(one, chain);
            if (!catching_up) {
                const auto proposal = vote_message(VotePhase::proposal, 7742, zero.hash, h->view, h->hash);
                results[0] = voter.reserve(block, h->view, h->view, commits.back(), sign(proposal), h->time).has_value();
            } else {
                int link[2];
                if (socketpair(AF_UNIX, SOCK_STREAM, 0, link)) return {};
                PeerSocket peer(link[0], zero.hash), remote(link[1]);
                auto reply = [&](unsigned char id, std::string_view method, Bytes data) {
                    return remote.send_all(frame(id, 2, hello)) && remote.send_all(frame(id, 0, line(method))) &&
                           remote.send_all(frame(id, 4, data));
                };
                const auto proof = certify(h->view, h->hash);
                Data body{0}, answer{0}, message(37);
                append(body, Bytes(zero.hash).first(4));
                chunk(body, block);
                message[0] = 2;
                message[33] = proof.size();
                append(message, proof);
                chunk(answer, message);
                uint32_t id = 5;
                if (!reply(7, "/rpc/bodies_by_range/1/ssz_snappy", body) || !reply(9, "/rpc/view_cert/1/ssz_snappy", answer)) return {};
                results[1] = voter.catch_up(peer, id, length + 1) && voter.recover().value().block == h->hash;
                for (int fd : link) close(fd);
            }
            fs::remove_all(one.directory);
        }
        if (results[0] != results[1]) return {};
        return results[0];
    };
    for (unsigned below : {0, 1, 2, 21, 300}) {
        const auto at = length - below;
        if (takes(commits[at]) != true) return std::cerr << "certificate " << below << " below the parent\n", 1;
        CHECK(takes(certify(2 * at + 1, hashes[at])) == true);
        auto other = hashes[at];
        other[0] ^= 1;
        CHECK(takes(certify(2 * at, other)) == false); // Another branch.
        auto unsigned_one = commits[at];
        std::ranges::copy(commits[at - 1].begin() + 48, commits[at - 1].begin() + 144, unsigned_one.begin() + 48);
        CHECK(takes(unsigned_one) == false);
    }
    CHECK(takes(certify(1, hashes[1])) == false); // Older than the first block.
    // In views 200, 201 and 203 come block 100, and the first proposals of 101 and 102. Block 100 is certified again in 204.
    for (const auto& [number, view] : {std::pair{saved - 1, 2 * saved}, {saved - 1, 2 * saved - 1}, {100u, 204u}, {100u, 203u}, {101u, 204u}})
        if (takes(certify(view, hashes[number])) != true) return std::cerr << "block " << number << " certified again in view " << view << '\n', 1;
    // A member that started from a later state keeps no blocks from before it.
    CHECK(takes(commits[30], 100) == true && takes(commits[100], 100) == true);
    auto unsigned_one = commits[30];
    std::ranges::copy(commits[29].begin() + 48, commits[29].begin() + 144, unsigned_one.begin() + 48);
    CHECK(takes(unsigned_one, 100) == false);
    // The block after the void views may name no certificate at all. A member whose saved state lies above it still starts.
    {
        auto one = seat;
        one.directory = dir / "bare-child";
        fs::copy(seat.directory, one.directory);
        const auto child = with({});
        const auto h = block_header(child);
        CHECK(h && !h->qc && h->number == length + 1);
        CHECK(ProfileVoter(one, chain).enter_commit(h->view - 1, certify(h->view, h->hash), child));
        CHECK(fs::remove(one.directory / "confirmed.chk") && ProfileVoter(one, chain).recover());
        CHECK(read_validator_state(one.directory / "confirmed.chk", start, compact) && start == length + 1);
        CHECK(fs::remove(one.directory / "decision-1")); // It started from a later state and has no way around.
        const auto starts = [&](uint64_t after) {
            void_views = VoidViews{length, hashes[length], after, h->view - 1};
            const auto tip = ProfileVoter(one, chain).recover();
            const bool ok = tip && tip->block == h->hash && void_views->certified;
            void_views.reset();
            return ok;
        };
        CHECK(starts(view_of(length)) && !starts(view_of(length) - 1));
        const auto anchor = one.directory / ("decision-" + std::to_string(length));
        // The anchor's own certificate is damaged, or missing as well.
        const auto stands = [&](const Data& own) {
            auto content = rlp({});
            append(content, rlp(own));
            append(content, blocks[length]);
            append(content, keccak(content));
            std::ofstream(anchor, std::ios::binary).write(reinterpret_cast<const char*>(content.data()), content.size());
            return starts(view_of(length));
        };
        auto damaged = commits[length];
        std::ranges::copy(commits[length - 1].begin() + 48, commits[length - 1].begin() + 144, damaged.begin() + 48);
        std::ostringstream said;
        const auto screen = std::cerr.rdbuf(said.rdbuf());
        const bool ok = stands(commits[length]) && !stands(damaged) && !stands({});
        std::cerr.rdbuf(screen);
        CHECK(ok && said.str().find("Can't recover from block " + std::to_string(length)) != std::string::npos);
    }
    // The last blocks of a range may name an older ancestor or none. The last parent that is certified ends the step.
    {
        auto damaged = commits[1];
        std::ranges::copy(commits[2].begin() + 48, commits[2].begin() + 144, damaged.begin() + 48);
        struct Case { Data second, third; uint64_t height; };
        const Case cases[]{{commits[1], commits[2], 2}, {commits[1], commits[1], 1}, {commits[1], {}, 1},
                           {{}, {}, 0}, {damaged, {}, 0}, {commits[1], damaged, 1}};
        for (const auto& [second, third, height] : cases) {
            auto one = seat;
            one.directory = dir / "range-end";
            fs::remove_all(one.directory);
            CHECK(fs::create_directory(one.directory) && one.initialize({}));
            int link[2];
            CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
            PeerSocket peer(link[0], zero.hash), remote(link[1]);
            Data bodies, answer{0}, message(37);
            for (const auto& block : {blocks[1], with(second, &blocks[2]), with(third, &blocks[3])}) {
                bodies.push_back(0);
                append(bodies, Bytes(zero.hash).first(4));
                chunk(bodies, block);
            }
            message[0] = 2; // The peer is at another block by now.
            message[33] = commits[4].size();
            append(message, commits[4]);
            chunk(answer, message);
            for (const auto& [id, method, data] : {std::tuple{7, "/rpc/bodies_by_range/1/ssz_snappy", bodies}, {9, "/rpc/view_cert/1/ssz_snappy", answer}})
                CHECK(remote.send_all(frame(id, 2, hello)) && remote.send_all(frame(id, 0, line(method))) && remote.send_all(frame(id, 4, data)));
            uint32_t id = 5;
            CHECK(!ProfileVoter(one, chain).catch_up(peer, id, 3) && !peer.disconnected);
            if (one.height() != height) return std::cerr << "a range ends at " << *one.height() << ", not " << height << '\n', 1;
        }
    }
#include "state_save_test.hpp"
    secret = secrets[2];
}
