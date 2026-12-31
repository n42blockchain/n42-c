// Amsterdam from a time on (AM51). Blocks before it follow Osaka.
{
    auto account = [](unsigned char last) { Address a{}; a[0] = 0x42; a[19] = last; return a; };
    const auto fresh = account(1), known = account(2), burner = account(3), slotted = account(4), same = account(5), telling = account(6);
    Address system;
    system.fill(0xff);
    system.back() = 0xfe;
    auto later = chain;
    auto& settings = later.at("config").as_object();
    const uint64_t begin = std::time(nullptr) / 8 * 8, at = begin + 80'000; // The pool of the node goes by the real time.
    settings["amsterdamTime"] = at;
    settings.at("hotstuff").as_object()["gasLimit"] = 60'000'000;
    later["gasLimit"] = "0x3938700";
    later["timestamp"] = begin;
    later["extraData"] = hex(config_digest(settings).value());
    auto& alloc = later.at("alloc").as_object();
    alloc[hex(known)] = {{"balance", "0x1"}};
    alloc[hex(burner)] = {{"balance", "0x0"}, {"nonce", "0x1"}, {"code", "0x620bbfd05b60019003806004570000"}}; // 20 million gas.
    alloc[hex(slotted)] = {{"balance", "0x0"}, {"nonce", "0x1"}, {"code", "0x4b5f5500"}}; // Stores SLOTNUM.
    alloc[hex(same)] = {{"balance", "0x0"}, {"nonce", "0x1"}, {"code", "0x600760015500"}, // Stores what is there.
        {"storage", {{"0x0000000000000000000000000000000000000000000000000000000000000001", "0x0000000000000000000000000000000000000000000000000000000000000007"}}}};
    alloc[hex(telling)] = {{"balance", "0x0"}, {"nonce", "0x1"}, {"code", "0x4b5f5260205ff3"}}; // Returns SLOTNUM.
    const auto zero = decode_header(block_zero(later).value()).value();
    CHECK(zero.time == begin);

    // One transaction in a block at a time.
    struct Outcome { bool taken; Receipt receipt; uint64_t used; Accounts accounts; };
    const auto before = read_accounts(alloc).value();
    auto run = [&](uint64_t time, const Data& raw, const ForkTimes& forks) {
        ReplayVM vm(later);
        Header h = zero;
        h.number = 9;
        h.time = time;
        h.fee = 1;
        auto done = execute_block(vm.accounts, vm.state, h, 7742, forks, std::span(&raw, 1), {});
        return Outcome{done.has_value(), done ? done->receipts[0] : Receipt{}, done ? done->used : 0, std::move(vm.accounts)};
    };
    auto unchanged = [&](const Accounts& after, const Address& one) {
        Accounts x, y;
        if (before.contains(one)) x[one] = before.at(one);
        if (after.contains(one)) y[one] = after.at(one);
        return changes(x, y).empty();
    };
    const Data full(1000, 1), code(49'152), long_code(49'153);
    struct Case { std::string_view name; Data raw; int osaka, amsterdam; uint64_t used_osaka, used_amsterdam; }; // Refused, failed or successful.
    const std::vector<Case> cases{
        {"transfer to a new account", transfer(fresh, 0, 21'000, 0, 1), 1, 0, 21'000, 21'000},
        {"high limit, little use", transfer(known, 0, 16'777'217, 0, 1), -1, 1, 0, 21'000},
        {"highest limit", transfer(known, 0, 16'777'216, 0, 1), 1, 1, 21'000, 21'000},
        {"above 2^24 used", transfer(burner, 0, 29'000'000, 0, 0), -1, 0, 0, 1 << 24},
        {"above the block", transfer(known, 0, 60'000'001, 0, 1), -1, -1, 0, 0},
        {"below the intrinsic gas", transfer(known, 0, 20'999, 0, 0), -1, 1, 0, 15'000},
        {"below the intrinsic gas of the input", transfer(known, 0, 36'999, 0, 0, full), -1, -1, 0, 0},
        {"below the floor", transfer(known, 0, 60'999, 0, 0, full), -1, -1, 0, 0},
        {"at the floor", transfer(known, 0, 61'000, 0, 0, full), 1, -1, 61'000, 0},
        {"above the floor", transfer(known, 0, 100'000, 0, 0, full), 1, 1, 61'000, 79'000},
        {"authorizations", transfer(known, 0, 87'000, 0, 0, full, 2), 1, 0, 87'000, 0},
        {"too little for authorizations", transfer(known, 0, 86'999, 0, 0, full, 2), -1, 0, 0, 0},
        {"longest init code", transfer({}, 0, 4'000'000, 0, 0, code), 1, 1, 0, 0},
        {"longer init code", transfer({}, 0, 4'000'000, 0, 0, long_code), -1, 1, 0, 0},
        {"slot number", transfer(slotted, 0, 300'000, 0, 0), 0, 1, 300'000, 0},
        {"unchanged slot", transfer(same, 0, 100'000, 0, 0), 1, 1, 0, 0}};
    for (const auto& one : cases) {
        const auto tx = decode_transaction(one.raw, 7742, zero.limit);
        for (uint64_t time : {at - 8, at - 1, at, at + 8}) {
            const bool osaka = time < at;
            const auto got = run(time, one.raw, {0, at});
            const int result = got.taken ? got.receipt.success : -1, wanted = osaka ? one.osaka : one.amsterdam;
            const auto used = osaka ? one.used_osaka : one.used_amsterdam;
            if (result != wanted || (used && got.receipt.cumulative_gas != used))
                return std::cerr << one.name << " at " << int64_t(time - at) << ": " << result << " with " << got.receipt.cumulative_gas << '\n', 1;
            // The check before a vote refuses the same.
            CHECK((tx && check_gas(*tx, sender, 1, osaka)) == got.taken);
            if (!got.taken) continue;
            // Zero is the form that was there before, and a time that has passed gives the same.
            if (!osaka) CHECK(changes(run(time, one.raw, {}).accounts, got.accounts).empty());
            CHECK(got.receipt.logs.size() == (!osaka && result == 1 && (one.name == "high limit, little use" || one.name == "highest limit")));
            CHECK(unchanged(got.accounts, system) && unchanged(got.accounts, same));
            if (osaka) CHECK(got.used == got.receipt.cumulative_gas);
            if (one.name == "slot number") CHECK(got.accounts.at(slotted).storage.size() == !osaka);
        }
    }
    // The least gas before that time is what evmone wants.
    unsigned taken = 0;
    for (int i = 0; i < 400; ++i) {
        Data input(rng() % 600);
        for (auto& byte : input) byte = rng() % 3 ? rng() : 0;
        const bool create = i % 4 == 0;
        const unsigned slots = create ? 0 : rng() % 4;
        auto tx = decode_transaction(transfer(create ? std::nullopt : std::optional(known), 0, 1'000'000, slots, 0, input), 7742, zero.limit).value();
        const auto need = check_gas(tx, sender, 1, true).value();
        const auto least = std::max(need.intrinsic, need.floor);
        for (auto gas : {least - 1, least, least + rng() % 3}) {
            tx.gas = gas;
            const bool fits = check_gas(tx, sender, 1, true).has_value();
            CHECK(fits == fits_fork(tx, sender, EVMC_OSAKA) && fits == (gas >= least));
            taken += fits;
        }
    }
    CHECK(taken == 800);

    // Osaka too can begin at a time. No block before that one is executed, built or voted for.
    {
        const uint64_t osaka = begin + 800;
        auto dated = later;
        auto& times = dated.at("config").as_object();
        for (auto key : {"shanghaiTime", "cancunTime", "pragueTime", "osakaTime"}) times[key] = osaka;
        dated["extraData"] = hex(config_digest(times).value());
        const auto start = decode_header(block_zero(dated).value()).value();
        CHECK(start.hash != zero.hash && start.time < osaka);
        std::array<RoundOne, 2> pair;
        for (unsigned i = 0; i < 2; ++i) {
            pair[i] = {dir / ("osaka-" + std::to_string(i)), 7742, start.hash, unhex(members[i].at("blsKey").as_string())};
            CHECK(fs::create_directory(pair[i].directory) && pair[i].initialize({}));
        }
        const ProfileVoter lead(pair[0], dated), other(pair[1], dated);
        secret = secrets[0];
        std::ostringstream log;
        const auto previous = std::cerr.rdbuf(log.rdbuf());
        const bool early = lead.build_empty_block(1, {}, osaka - 8, sign).has_value();
        const auto body = lead.build_empty_block(1, {}, osaka, sign);
        // The same block with an earlier time.
        auto vote = [&](uint64_t time) {
            Bytes bytes = *body;
            auto rest = take(bytes, true).value();
            auto header = take(rest, true).value();
            std::array<Bytes, 24> fields;
            for (auto& f : fields) f = take(header).value();
            const auto number = rlp(time);
            fields[11] = Bytes(number).subspan(1);
            Data extra(fields[12].begin(), fields[12].end());
            std::ranges::copy(sign(seal_hash(fields)), extra.end() - 96);
            fields[12] = extra;
            Data encoded;
            for (auto f : fields) append(encoded, rlp(f));
            auto out = list(encoded);
            append(out, rest);
            const auto block = list(out);
            const auto hash = block_header(block)->hash;
            return other.reserve(block, 1, 1, {}, sign(vote_message(VotePhase::proposal, 7742, start.hash, 1, hash)), time).has_value();
        };
        const bool refused = body && !vote(osaka - 8), taken = body && vote(osaka);
        const bool executed = run(osaka - 1, transfer(known, 0, 100'000, 0, 0), {osaka, at}).taken;
        std::cerr.rdbuf(previous);
        CHECK(!early && refused && taken && !executed);
        for (auto text : {"Refused to build a block at height 1, its time is before osakaTime", "Refused block at height 1, its time is before osakaTime", "reason=its time is before osakaTime"})
            CHECK(log.str().find(text) != std::string::npos);
    }

    // Its gas does not pay for the new account, so no code and no value moves.
    const auto unpaid = transfer(fresh, 2, 21'000, 0, 1);

    // A node from the last slot before that time to the one after it.
    std::array<RoundOne, 2> seats;
    for (unsigned i = 0; i < seats.size(); ++i) {
        seats[i] = {dir / ("amsterdam-" + std::to_string(i)), 7742, zero.hash, unhex(members[i].at("blsKey").as_string())};
        CHECK(fs::create_directory(seats[i].directory) && seats[i].initialize({}));
    }
    PoolLimits terms{.gas = zero.limit, .least_tip = 1};
    terms.amsterdam_from = at;
    Pool pending(7742, terms);
    // The pool goes by the time of the next block.
    auto rich = [](const Address&) { return SenderState{0, Fee{1} << 100, false}; };
    for (uint64_t time : {at - 1, at}) {
        Pool one(7742, terms);
        CHECK((one.add(transfer(known, 0, 70'000, 0, 0, full), rich, 0, 1, time) == PoolResult::added) == (time < at));
        CHECK((one.add(transfer(known, 0, 20'000, 0, 0), rich, 0, 1, time) == PoolResult::added) == (time >= at));
    }
    auto asked = [](Rpc& server, std::string_view method, const std::string& params) {
        return boost::json::parse(ask_rpc(server, R"({"jsonrpc":"2.0","id":1,"method":")" + std::string(method) + R"(","params":)" + params + "}")).as_object();
    };
    // The rules of a query go by the block that it names. The state of a block is known from `first` on.
    auto rules = [&](Rpc& server, unsigned first) {
        auto ask = [&](std::string_view method, const std::string& params) { return asked(server, method, params); };
        const auto payment = "{\"from\":\"" + hex(sender) + "\",\"to\":\"" + hex(fresh) + "\",\"value\":\"0x1\"}", call = "{\"to\":\"" + hex(telling) + "\"}";
        const auto burn = "{\"from\":\"" + hex(sender) + "\",\"to\":\"" + hex(burner) + "\"}";
        for (unsigned i = 1; i <= 3; ++i) {
            const auto name = ",\"0x" + std::to_string(i) + "\"]";
            if (i < first) {
                for (const auto& [method, what] : {std::pair{"eth_estimateGas", payment}, {"eth_call", call}})
                    CHECK(ask(method, "[" + what + name).at("error").at("code") == 4444);
                continue;
            }
            const auto estimate = std::stoull(std::string(ask("eth_estimateGas", "[" + payment + name).at("result").as_string()), nullptr, 16);
            CHECK(i == 1 ? estimate == 21'000 : estimate > 183'600);
            CHECK(!ask("eth_estimateGas", "[" + burn + name).contains("result")); // It needs more than 2^24.
            const auto told = ask("eth_call", "[" + call + name);
            CHECK(told.contains("result") == (i > 1) && (i == 1 || told.at("result").as_string().back() == char('0' + i)));
        }
        return 0;
    };
    // What every kept block tells, with or without its state.
    auto history = [&](Rpc& server) {
        boost::json::array out;
        for (std::string at : {"\"0x1\"", "\"0x2\"", "\"0x3\""}) {
            out.push_back(asked(server, "eth_getBlockReceipts", "[" + at + "]"));
            out.push_back(asked(server, "eth_getBlockByNumber", "[" + at + ",true]"));
            out.push_back(asked(server, "eth_getLogs", "[{\"fromBlock\":" + at + ",\"toBlock\":" + at + "}]"));
        }
        return out;
    };
    boost::json::array kept;
    Data high;
    {
        ProfileVoter lead(seats[0], later, &pending), other(seats[1], later);
        auto& server = lead.enable_rpc({}, [] {});
        auto ask = [&](std::string_view method, const std::string& params) {
            return boost::json::parse(ask_rpc(server, R"({"jsonrpc":"2.0","id":1,"method":")" + std::string(method) + R"(","params":)" + params + "}")).as_object();
        };
        auto send = [&](const Data& raw) { return ask("eth_sendRawTransaction", "[\"" + hex(raw) + "\"]"); };
        using Batch = ProfileVoter::Batch;
        CHECK(send(transfer(known, 0, 20'000, 0, 0)).at("error").at("message") == "intrinsic gas too low");
        const std::vector<Data> sent{transfer(telling, 0, 100'000, 0, 0), transfer(known, 1, 100'000, 0, 1), transfer(known, 2, 70'000, 0, 0, full)};
        for (unsigned i = 1; i <= 3; ++i) {
            const auto time = at - 16 + 8 * i;
            secret = secrets[0];
            auto proposal = [&](const Data& body) { return sign(vote_message(VotePhase::proposal, 7742, zero.hash, i, block_header(body)->hash)); };
            if (i == 1) {
                // A block before that time leaves out what only Amsterdam takes, but the pool keeps it.
                const auto early = transfer(known, 0, 20'000, 0, 0);
                CHECK(pending.add(early, rich, 0, 1, at) == PoolResult::added);
                CHECK(lead.build_block(i, high, time, {}, sign, Batch::contract_pool) == lead.build_block(i, high, time, {}, sign, Batch::exact));
                CHECK(pending.size() == 1 && pending.erase(keccak(early)));
                // The last one of these runs before that time only, and stays in the pool as long as that is possible.
                CHECK(send(sent[0]).contains("result") && send(sent[1]).contains("result") && send(sent[2]).contains("result"));
                CHECK(lead.build_block(i, high, time, {}, sign, Batch::contract_pool) == lead.build_block(i, high, time, sent, sign, Batch::exact));
                CHECK(pending.size() == 3);
                CHECK(!other.reserve(lead.build_block(i, high, at, std::span(sent).first(2), sign, Batch::exact).value_or(Data{}), i, i, high, {}, time));
            }
            const auto rest = std::span(sent).subspan(i == 1 ? 0 : 1);
            const auto chosen = i == 3 ? std::span(&unpaid, 1) : rest.first(1);
            // At that time the builder leaves it out and drops it.
            const auto body = i == 2 ? lead.build_block(i, high, time, {}, sign, Batch::contract_pool) : lead.build_block(i, high, time, chosen, sign, Batch::exact);
            CHECK(body && *body == lead.build_block(i, high, time, chosen, sign, Batch::exact) && pending.size() == (i == 1 ? 3 : i == 2 ? 1 : 0));
            if (i == 2) CHECK(!lead.build_block(i, high, time, rest, sign, Batch::exact) && pending.find(keccak(sent[1])) && !pending.find(keccak(sent[2])));
            const auto id = block_header(*body)->hash;
            CHECK(other.reserve(*body, i, i, high, proposal(*body), time) == vote_message(VotePhase::prepare, 7742, zero.hash, i, id));
            high = quorum(vote_message(VotePhase::commit, 7742, zero.hash, i, id), id);
            high[0] = i;
            CHECK(lead.enter_commit(i, high, *body) && other.enter_commit(i, high, *body));
        }
        CHECK(!rules(server, 1));
        kept = history(server);
    }
    // The vote of a block goes by its own time. Only Amsterdam takes this transaction.
    for (uint64_t time : {at - 8, at}) {
        const std::vector<Data> one{transfer(known, 0, 20'000, 0, 0)};
        const auto name = "amsterdam-first-" + std::to_string(at - time);
        std::array<RoundOne, 2> pair{seats};
        for (auto& seat : pair) {
            seat.directory = dir / (name + (&seat == &pair[0] ? "-a" : "-b"));
            CHECK(fs::create_directory(seat.directory) && seat.initialize({}));
        }
        secret = secrets[0];
        const auto body = ProfileVoter(pair[0], later).build_block(1, {}, time, one, sign, ProfileVoter::Batch::exact);
        CHECK(body.has_value() == (time == at));
        if (body) CHECK(ProfileVoter(pair[1], later).reserve(*body, 1, 1, {}, sign(vote_message(VotePhase::proposal, 7742, zero.hash, 1, block_header(*body)->hash)), time));
    }
    {
        // A block full of the cheapest bytes, and one of others. Votes and later fetches take both.
        Data zeros(1'670'000), others(415'000); // At the floor of the most gas that one transaction can have.
        for (auto& byte : others) byte = rng();
        for (const auto& input : {zeros, others}) {
            RoundOne own{dir / ("amsterdam-large-" + std::to_string(input.size())), 7742, zero.hash, unhex(members[0].at("blsKey").as_string())};
            CHECK(fs::create_directory(own.directory) && own.initialize({}));
            const ProfileVoter lead(own, later);
            std::vector<Data> one;
            for (unsigned nonce : {0, 1, 2}) one.push_back(transfer(known, nonce, 1 << 24, 0, 0, input));
            secret = secrets[0];
            const auto body = lead.build_block(1, {}, at - 8, one, sign, ProfileVoter::Batch::exact);
            CHECK(body && !lead.build_block(1, {}, at, one, sign, ProfileVoter::Batch::exact));
            const auto id = block_header(*body)->hash;
            for (bool fetched : {false, true}) {
                auto seat = seats[1];
                seat.directory = dir / ("amsterdam-large-" + std::to_string(input.size()) + (fetched ? "-fetched" : "-voted"));
                CHECK(fs::create_directory(seat.directory) && seat.initialize({}));
                const ProfileVoter voter(seat, later);
                if (!fetched) {
                    CHECK(voter.reserve(*body, 1, 1, {}, sign(vote_message(VotePhase::proposal, 7742, zero.hash, 1, id)), at - 8));
                    continue;
                }
                int link[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                PeerSocket peer(link[0], zero.hash), remote(link[1], zero.hash);
                auto proof = quorum(vote_message(VotePhase::commit, 7742, zero.hash, 1, id), id);
                proof[0] = 1;
                const ProfileVoter server(own, later);
                CHECK(server.enter_commit(1, proof, *body));
                server.serve(remote);
                const NoiseIdentity left, right;
                std::thread serving([&] {
                    if (remote.noise(left.public_key(), right, true) && remote.subscribe(1))
                        PeerSocket::next_from(std::array{std::ref(remote)}, zero.hash, {});
                });
                uint32_t stream = 5;
                const bool caught = peer.noise(right.public_key(), left) && voter.catch_up(peer, stream, 1);
                shutdown(link[0], SHUT_RDWR);
                serving.join();
                for (int fd : link) close(fd);
                CHECK(caught && voter.recover().value().block == id);
            }
        }
    }
    secret = secrets[0];
    const auto next = transfer(known, 3, 100'000, 0, 1);
    const auto body = ProfileVoter(seats[0], later).build_block(4, high, at + 16, std::span(&next, 1), sign, ProfileVoter::Batch::exact);
    CHECK(body);
    auto last = quorum(vote_message(VotePhase::commit, 7742, zero.hash, 4, block_header(*body)->hash), block_header(*body)->hash);
    last[0] = 4;
    for (auto& seat : seats) {
        // After a restart the first node has the blocks and receipts as before, and the states from before its last block on. The
        // other one never served queries, so its history begins with that block.
        const bool served = &seat == &seats[0];
        ProfileVoter again(seat, later);
        auto& server = again.enable_rpc({}, [] {});
        for (int i = 0; i < 5000 && !server.ready; ++i) usleep(1000);
        CHECK(server.ready && !rules(server, served ? 2 : 3));
        const auto now = history(server);
        for (size_t i = 0; i < now.size(); ++i) {
            if (served || i >= 6) CHECK(now[i] == kept[i] && now[i].at("result").is_structured());
            else CHECK(now[i].at("error").at("code") == 4444);
        }
        auto ask = [&](std::string_view method, const std::string& params) { return asked(server, method, params); };
        auto traced = [&](const Data& raw) {
            return ask("debug_traceTransaction", "[\"" + hex(keccak(raw)) + "\",{\"tracer\":\"callTracer\"}]");
        };
        const boost::json::value failed{{"type", "CALL"}, {"from", hex(sender)}, {"to", hex(fresh)}, {"value", "0x1"}, {"gas", "0x5208"},
                                        {"gasUsed", "0x5208"}, {"input", "0x"}, {"error", "execution failed"}};
        if (served) CHECK(traced(unpaid).at("result") == failed);
        else CHECK(traced(unpaid).at("error").at("code") == 4444);
        if (served) CHECK(traced(transfer(known, 1, 100'000, 0, 1)).at("error").at("code") == 4444);
        // Each block after the start is whole again.
        CHECK(again.enter_commit(4, last, *body) && ask("eth_blockNumber", "[]").at("result") == "0x4" && !rules(server, served ? 2 : 3));
        CHECK(traced(next).at("result").at("gasUsed") == ask("eth_getTransactionReceipt", "[\"" + hex(keccak(next)) + "\"]").at("result").at("gasUsed"));
    }
}
