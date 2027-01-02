// A running voter executes a block once for its vote, its commit vote and its decision, and never takes one result for another.
{
    auto chain = g;
    auto& cfg = chain.at("config").as_object();
    cfg["chainId"] = 7742;
    cfg["pqTxBlock"] = 1;
    cfg.at("hotstuff").as_object()["gasLimit"] = 150'000;
    cfg.at("hotstuff").as_object()["leaderTenure"] = 1000;
    chain["gasLimit"] = "0x249f0";
    chain.at("alloc").as_object()["0x2222222222222222222222222222222222222222"] = {{"balance", "0x1"}};
    chain.at("alloc").as_object()[falcon_sender] = {{"balance", "0xde0b6b3a7640000"}};
    chain["extraData"] = hex(config_digest(cfg).value());
    const auto zero = decode_header(block_zero(chain).value()).value();
    // Both have the key of the leader. The second is opened again for each step, so it remembers no execution.
    std::array<RoundOne, 2> seats;
    for (unsigned i = 0; i < seats.size(); ++i) {
        seats[i] = {dir / ("once-" + std::to_string(i)), 7742, zero.hash, unhex(members[0].at("blsKey").as_string())};
        CHECK(fs::create_directory(seats[i].directory) && seats[i].initialize({}));
    }
    ProfileVoter voter(seats[0], chain);
    auto& server = voter.enable_rpc({}, [] {});
    auto fresh = [&] { return ProfileVoter(seats[1], chain); };
    const std::array payments{falcon_transaction(0), falcon_transaction(1)};
    const std::span<const Data> none, first(payments.data(), 1), second(payments.data() + 1, 1);
    secret = secrets[0];
    Data high;
    unsigned char at = 1;
    auto now = [&] { return zero.time + 8 * at; };
    auto cert = [&](VotePhase phase, const Hash& id) {
        auto out = quorum(vote_message(phase, 7742, zero.hash, at, id), id);
        out[0] = at;
        return out;
    };
    auto build = [&](std::span<const Data> with) {
        auto body = voter.build_block(at, high, now(), with, sign, ProfileVoter::Batch::exact);
        // The header names the state before it.
        return body == fresh().build_block(at, high, now(), with, sign, ProfileVoter::Batch::exact) ? body.value() : throw std::runtime_error("another state");
    };
    auto reserve = [&](const ProfileVoter& node, const Data& body) {
        return node.reserve(body, at, at, high, sign(vote_message(VotePhase::proposal, 7742, zero.hash, at, block_header(body)->hash)), now()).has_value();
    };
    auto decide = [&](const Data& body) {
        const auto qc = cert(VotePhase::commit, block_header(body)->hash);
        const bool both = voter.enter_commit(at, qc, body) == at + 1u && fresh().enter_commit(at, qc, body) == at + 1u;
        high = qc;
        ++at;
        return both;
    };
    for (auto with : {none, first, none, second, none}) {
        const auto body = build(with);
        const auto before = voter.executions();
        CHECK(reserve(voter, body) && reserve(fresh(), body));
        const auto prepare = cert(VotePhase::prepare, block_header(body)->hash);
        if (!with.empty()) {
            // Other bytes under the hash of an executed block: one bit of the signature.
            auto altered = body;
            const auto end = std::ranges::search(altered, with[0]).end();
            CHECK(end != altered.end());
            end[-1] ^= 1;
            CHECK(block_header(altered)->hash == block_header(body)->hash && !voter.reserve_commit(at, prepare, altered) &&
                  !voter.enter_commit(at, cert(VotePhase::commit, block_header(body)->hash), altered));
        }
        CHECK(voter.reserve_commit(at, prepare, body) && fresh().reserve_commit(at, prepare, body));
        CHECK(decide(body));
        CHECK(at <= 3 || voter.executions() == before + 1);
        if (!with.empty()) {
            const auto receipt = query(server, "eth_getTransactionReceipt", "[\"" + hex(keccak(with[0])) + "\"]");
            CHECK(receipt.at("status") == "0x1" && receipt.at("blockHash").as_string() == hex(block_header(body)->hash));
        }
    }
    {
        // The parent is answered from memory. A child that names other results of it is refused all the same.
        const auto good = build(none);
        const auto before = voter.executions();
        for (auto [index, reason] : {std::pair{3, "state root"}, {5, "receipts root"}, {6, "logs bloom"}, {10, "gas used"}, {20, "requests hash"}}) {
            Bytes bytes = good;
            auto body = take(bytes, true).value();
            auto header = take(body, true).value();
            std::array<Bytes, 24> fields;
            for (auto& f : fields) f = take(header).value();
            Data wrong(fields[index].begin(), fields[index].end()), extra(fields[12].begin(), fields[12].end());
            if (wrong.empty()) wrong = {1};
            else wrong[0] ^= 1;
            fields[index] = wrong;
            std::ranges::copy(sign(seal_hash(fields)), extra.end() - 96);
            fields[12] = extra;
            Data encoded;
            for (auto f : fields) append(encoded, rlp(f));
            auto bad = list(encoded);
            append(bad, body);
            std::ostringstream log;
            auto previous = std::cerr.rdbuf(log.rdbuf());
            const bool voted = reserve(voter, list(bad));
            std::cerr.rdbuf(previous);
            CHECK(!voted && log.str().find(std::string("reason=") + reason + " mismatch") != std::string::npos);
        }
        CHECK(voter.executions() == before);
    }
    {
        // It votes for one block, and the others decide its rival on the same parent. The state is that of the rival.
        const auto rival = build(none);
        ++at;
        const auto voted = build(none);
        CHECK(block_header(voted)->parent == block_header(rival)->parent && voted != rival && reserve(voter, voted));
        const auto before = voter.executions();
        CHECK(decide(rival));
        CHECK(voter.executions() == before + 1);
        // What the voted block left behind is for a parent that is gone.
        CHECK(!reserve(voter, voted));
        const auto next = build(none);
        CHECK(reserve(voter, next));
        CHECK(decide(next));
        CHECK(build(none) == ProfileVoter(seats[0], chain).build_empty_block(at, high, now(), sign));
    }
    auto grow = [&] {
        const auto body = voter.build_empty_block(at, high, now(), sign).value();
        high = cert(VotePhase::commit, block_header(body)->hash);
        const auto next = voter.enter_commit(at, high, body);
        return next == ++at;
    };
    auto receipts = [&](uint64_t height) { return seats[0].directory / ("receipts-" + std::to_string(height)); };
    auto until = [](auto done) {
        for (int wait = 0; wait < 1000 && !done(); ++wait) std::this_thread::sleep_for(std::chrono::milliseconds(10));
        return done();
    };
    {
        // Saving receipts fails, and then the log of it throws. The voter and later receipts go on.
        struct Broken : std::streambuf {
            std::streambuf* before = std::cerr.rdbuf(this);
            std::atomic<bool> ready{}, used{};
            ~Broken() {
                ready = true;
                std::cerr.exceptions(std::ios::goodbit);
                std::cerr.rdbuf(before); // Clears the state too.
            }
            int overflow(int c) override { return before->sputc(char(c)); }
            std::streamsize xsputn(const char* text, std::streamsize size) override {
                if (used || std::string_view(text, size).find("Cannot save the receipts") == std::string_view::npos) return before->sputn(text, size);
                while (!ready) std::this_thread::sleep_for(std::chrono::milliseconds(1)); // The voter logs too.
                used = true;
                throw std::bad_alloc();
            }
        };
        const auto height = seats[0].height().value();
        CHECK(fs::create_directory(receipts(height + 1)));
        {
            Broken log;
            std::cerr.exceptions(std::ios::badbit);
            CHECK(grow());
            log.ready = true;
            CHECK(until([&] { return log.used.load(); }));
            std::this_thread::sleep_for(std::chrono::milliseconds(50));
        }
        CHECK(grow() && until([&] { return fs::is_regular_file(receipts(height + 2)); }));
    }
    {
        // A disk that hangs. The newest receipts wait for it, up to a bound, and are written when it is back.
        const auto height = seats[0].height().value();
        CHECK(!mkfifo(receipts(height + 1).c_str(), 0600));
        std::ostringstream log;
        auto* before = std::cerr.rdbuf(log.rdbuf());
        bool grown = grow();
        std::this_thread::sleep_for(std::chrono::milliseconds(100)); // The writer has taken the first.
        for (int i = 0; i < 66; ++i) grown = grow() && grown;
        grown = until([&] { return server.newest == height + 67; }) && grown;
        std::cerr.rdbuf(before);
        const int reader = open(receipts(height + 1).c_str(), O_RDONLY | O_NONBLOCK);
        const bool back = until([&] { return fs::exists(receipts(height + 67)); });
        close(reader);
        CHECK(grown && back && log.str().find("Dropped the unsaved receipts of height " + std::to_string(height + 3)) != std::string::npos);
        for (int i = 2; i <= 67; ++i) CHECK(fs::exists(receipts(height + i)) == (i > 3));
    }
    {
        // A reader that holds the state for long delays no vote. The index is behind then, says so everywhere, and catches up.
        const auto height = seats[0].height().value();
        CHECK(until([&] { return server.newest == height; }));
        std::atomic<bool> held{}, done{};
        std::jthread reader([&] {
            server.lock->lock_query();
            held = true;
            for (int i = 0; i < 3000 && !done; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(10));
            held = false;
            server.lock->unlock();
        });
        CHECK(until([&] { return held.load(); }));
        bool grown = true;
        Hash tip;
        for (int i = 0; i < 20; ++i) { // More than wait for the index, which executes the others itself.
            const auto body = voter.build_block(at, high, now(), {}, sign, ProfileVoter::Batch::contract_pool).value();
            grown = reserve(voter, body) && voter.reserve_commit(at, cert(VotePhase::prepare, block_header(body)->hash), body) && grown;
            high = cert(VotePhase::commit, tip = block_header(body)->hash);
            grown = voter.enter_commit(at, high, body) == at + 1u && grown;
            ++at;
        }
        CHECK(grown && held && server.newest == height && server.decided == height + 20);
        done = true;
        CHECK(until([&] { return server.newest == height + 20; }));
        const auto last = query(server, "eth_getBlockByNumber", R"(["latest",false])");
        CHECK(last.at("number") == query(server, "eth_blockNumber", "[]") && last.at("hash").as_string() == hex(tip));
    }
    {
        // It ends while the index still has decisions to take. The next one takes them from the files.
        const auto height = seats[0].height().value();
        bool grown = true;
        {
            ProfileVoter brief(seats[0], chain);
            brief.enable_rpc({}, [] {});
            for (int i = 0; i < 20; ++i) {
                const auto body = brief.build_empty_block(at, high, now(), sign).value();
                high = cert(VotePhase::commit, block_header(body)->hash);
                grown = brief.enter_commit(at, high, body) == at + 1u && grown;
                ++at;
            }
        }
        ProfileVoter restart(seats[0], chain);
        auto& restored = restart.enable_rpc({}, [] {});
        CHECK(grown && until([&] { return restored.ready.load(); }) && restored.newest == height + 20);
    }
    {
        // The index shares the voter's accounts. Once it is level it keeps what its last block changed, after a start and later.
        ProfileVoter restart(seats[0], chain);
        auto& restored = restart.enable_rpc({}, [] {});
        CHECK(until([&] { return restored.ready.load(); }) && restart.index_accounts() < 8);
        bool grown = true;
        for (int i = 0; i < 100; ++i) {
            const auto body = restart.build_empty_block(at, high, now(), sign).value();
            high = cert(VotePhase::commit, block_header(body)->hash);
            grown = restart.enter_commit(at, high, body) == at + 1u && grown;
            ++at;
            grown = until([&] { return restored.newest == seats[0].height().value(); }) && restart.index_accounts() < 8 && grown;
        }
        CHECK(grown);
    }
}
