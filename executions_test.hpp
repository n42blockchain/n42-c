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
    auto& server = voter.enable_rpc({});
    auto fresh = [&] { return ProfileVoter(seats[1], chain); };
    const std::array payments{falcon_transaction(0), falcon_transaction(1)};
    const std::span<const Data> none, first(payments.data(), 1), second(payments.data() + 1, 1);
    secret = secrets[0];
    Data high;
    unsigned at = 1;
    auto now = [&] { return zero.time + 8 * at; };
    auto cert = [&](VotePhase phase, const Hash& id) {
        auto out = quorum(vote_message(phase, 7742, zero.hash, at, id), id);
        out[0] = at, out[1] = at >> 8;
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
    Hash tip;
    auto grow = [&] {
        const auto body = voter.build_empty_block(at, high, now(), sign).value();
        high = cert(VotePhase::commit, tip = block_header(body)->hash);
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
    // Votes in time, and its state saved, whatever the index does: no decision may take long.
    auto saved = [&] { uint64_t height = 0; return read_validator_state(seats[0].directory / "confirmed.chk", height) ? height : 0; };
    auto quick = [&](int count) {
        bool grown = true;
        for (int i = 0; i < count; ++i) {
            const auto start = std::chrono::steady_clock::now();
            grown = grow() && std::chrono::steady_clock::now() - start < std::chrono::seconds(5) && grown;
        }
        return grown;
    };
    auto same = [&](Rpc& one) {
        return query(one, "eth_getBlockByNumber", R"(["latest",false])").at("hash").as_string() == hex(tip);
    };
    {
        // The whole time the index has a block to answer with, or says that it isn't ready.
        std::atomic<bool> empty{};
        std::jthread asks([&](std::stop_token stop) {
            while (!stop.stop_requested()) {
                if (server.answer(R"({"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]})").find("no final block") != std::string::npos) empty = true;
                std::this_thread::sleep_for(std::chrono::microseconds(100));
            }
        });
        // Held up for long by a query, the index gives up its state and begins anew with that of the voter. Its worker has
        // a block in hand all the time. The voter can't cut it off there, doesn't wait, and tries again at each decision.
        const auto height = seats[0].height().value();
        CHECK(until([&] { return server.newest == height; }));
        server.lock->lock_query();
        const bool grown = quick(70);
        const auto stood = saved();
        server.lock->unlock();
        CHECK(grown && stood <= height && until([&] { return !server.ready; }) && quick(3));
        CHECK(until([&] { return server.ready && server.newest == height + 73; }) && voter.index_accounts() < 8);
        asks.request_stop(), asks.join();
        CHECK(!empty && quick(40) && until([&] { return server.newest == height + 113 && saved() > height + 70; }) && same(server));
        std::ostringstream old; // It hasn't the blocks before that, and says so.
        old << "0x" << std::hex << height + 1;
        for (const auto& ask : {R"("eth_getBlockByNumber","params":[")" + old.str() + R"(",false])", R"("eth_getLogs","params":[{"fromBlock":")" + old.str() + R"("}])"})
            CHECK(ask_rpc(server, R"({"jsonrpc":"2.0","id":1,"method":)" + ask + "}").find("pruned history unavailable") != std::string::npos);
    }
    {
        // The index hangs for good in a file. The voter takes its accounts back, and saves. Killed then, it starts well.
        const auto height = seats[0].height().value();
        CHECK(until([&] { return server.newest == height; }));
        const auto decision = seats[0].directory / ("decision-" + std::to_string(height + 3)), aside = dir / "aside";
        bool grown = quick(1);
        CHECK(until([&] { return server.newest == height + 1; }));
        server.lock->lock_query();
        grown = quick(4) && grown;
        fs::rename(decision, aside);
        CHECK(!mkfifo(decision.c_str(), 0600));
        server.lock->unlock();
        grown = quick(70) && grown;
        CHECK(!server.ready && server.newest < height + 3);
        unsigned starts = 0, saves = 0;
        for (int i = 0; i < 80; ++i) {
            const auto was = fs::last_write_time(seats[0].directory / "confirmed.chk");
            grown = quick(1) && grown;
            if (i % 16 && was == fs::last_write_time(seats[0].directory / "confirmed.chk")) continue;
            ++saves;
            auto killed = seats[0];
            killed.directory = dir / ("killed-" + std::to_string(i));
            CHECK(fs::create_directory(killed.directory));
            for (const auto& entry : fs::directory_iterator(seats[0].directory)) {
                std::error_code gone; // A file that was renamed since.
                fs::copy_file(entry.path() == decision ? aside : entry.path(), killed.directory / entry.path().filename(), gone);
            }
            ProfileVoter again(killed, chain);
            auto& index = again.enable_rpc({});
            starts += until([&] { return index.ready && index.newest == height + 76 + i; }) && same(index);
        }
        CHECK(grown && !server.ready && server.newest < height + 3 && starts == saves && saves > 4);
        CHECK(seats[0].height().value() - saved() < 64 && voter.waiting_accounts() < 8);
        // The file answers after all, and the index begins anew.
        const auto hanging = dir / "hanging";
        fs::rename(decision, hanging);
        fs::rename(aside, decision);
        const int writer = open(hanging.c_str(), O_WRONLY | O_NONBLOCK);
        CHECK(writer >= 0 && !close(writer));
        for (int i = 0; i < 100 && !server.ready; ++i) { // It gets the accounts with a decision.
            grown = quick(1) && grown;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        CHECK(grown && until([&] { return server.newest == seats[0].height().value(); }) && same(server));
    }
    {
        // The index fails while a query runs. No decision waits for the query, and later ones are saved as before.
        const auto height = seats[0].height().value();
        CHECK(until([&] { return server.newest == height; }));
        server.lock->lock_query();
        bool grown = quick(1);
        const auto next = seats[0].directory / ("decision-" + std::to_string(height + 2)), aside = dir / "aside";
        grown = quick(2) && grown;
        fs::rename(next, aside);
        std::ofstream(next) << "damaged";
        server.lock->unlock();
        CHECK(until([&] { return server.newest == height + 1 || !server.ready; }));
        server.lock->lock_query();
        grown = quick(20) && grown;
        server.lock->unlock();
        grown = quick(1) && grown;
        CHECK(grown && until([&] { return !server.ready; }) && quick(40) && until([&] { return saved() > height + 20; }));
        CHECK(voter.waiting_accounts() < 8 && ask_rpc(server, R"({"jsonrpc":"2.0","id":1,"method":"eth_blockNumber","params":[]})").find("not ready") != std::string::npos);
        fs::remove(next);
        fs::rename(aside, next);
    }
    {
        // It ends while the index still has decisions to take. The next one takes them from the files.
        const auto height = seats[0].height().value();
        bool grown = true;
        {
            ProfileVoter brief(seats[0], chain);
            brief.enable_rpc({});
            for (int i = 0; i < 20; ++i) {
                const auto body = brief.build_empty_block(at, high, now(), sign).value();
                high = cert(VotePhase::commit, block_header(body)->hash);
                grown = brief.enter_commit(at, high, body) == at + 1u && grown;
                ++at;
            }
        }
        ProfileVoter restart(seats[0], chain);
        auto& restored = restart.enable_rpc({});
        CHECK(grown && until([&] { return restored.ready.load(); }) && restored.newest == height + 20);
    }
    {
        // The index shares the voter's accounts. Once it is level it keeps what its last block changed, after a start and later.
        ProfileVoter restart(seats[0], chain);
        auto& restored = restart.enable_rpc({});
        CHECK(until([&] { return restored.ready.load(); }) && restart.index_accounts() < 8);
        bool grown = true;
        for (int i = 0; i < 20; ++i) {
            const auto body = restart.build_empty_block(at, high, now(), sign).value();
            high = cert(VotePhase::commit, block_header(body)->hash);
            grown = restart.enter_commit(at, high, body) == at + 1u && grown;
            ++at;
            grown = until([&] { return restored.newest == seats[0].height().value(); }) && restart.index_accounts() < 8 && grown;
        }
        CHECK(grown);
    }
}
