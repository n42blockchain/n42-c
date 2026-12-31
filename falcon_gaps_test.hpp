// A Falcon transaction that the pool holds for block 2 stays out of another block 1.
{
    auto chain = g;
    auto& cfg = chain.at("config").as_object();
    cfg["chainId"] = 7742;
    cfg["pqTxBlock"] = 2;
    cfg.at("hotstuff").as_object()["leaderTenure"] = 1000;
    chain.at("alloc").as_object()[falcon_sender] = {{"balance", "0xde0b6b3a7640000"}};
    chain["extraData"] = hex(config_digest(cfg).value());
    const auto zero = decode_header(block_zero(chain).value()).value();
    std::array<RoundOne, 2> seats;
    for (unsigned i = 0; i < seats.size(); ++i) {
        seats[i] = {dir / ("falcon-gap-" + std::to_string(i)), 7742, zero.hash, unhex(members[0].at("blsKey").as_string())};
        CHECK(fs::create_directory(seats[i].directory) && seats[i].initialize({}));
    }
    Pool pending(7742, {.gas = zero.limit, .falcon_from = 2});
    ProfileVoter lead(seats[0], chain, &pending);
    auto& server = lead.enable_rpc({}, [] {});
    using Batch = ProfileVoter::Batch;
    secret = secrets[0];
    const auto body = lead.build_block(1, {}, zero.time + 8, {}, sign, Batch::contract_pool).value();
    const auto id = block_header(body)->hash;
    const auto proposal = sign(vote_message(VotePhase::proposal, 7742, zero.hash, 1, id));
    CHECK(lead.reserve(body, 1, 1, {}, proposal, zero.time + 8));
    auto high = quorum(vote_message(VotePhase::commit, 7742, zero.hash, 1, id), id);
    high[0] = 1;
    CHECK(lead.enter_commit(1, high, body));
    const std::array payment{falcon_transaction(0)};
    CHECK(boost::json::parse(ask_rpc(server, R"({"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":[")" + hex(payment[0]) + "\"]}")).as_object().contains("result"));
    // The same member once more on genesis, with the same pool.
    ProfileVoter again(seats[1], chain, &pending);
    CHECK(again.build_block(1, {}, zero.time + 8, {}, sign, Batch::contract_pool) == body && pending.size() == 1);
    CHECK(lead.build_block(2, high, zero.time + 16, {}, sign, Batch::contract_pool) == lead.build_block(2, high, zero.time + 16, payment, sign, Batch::exact));
    CHECK(pending.size() == 1);
    // Readers that ask without a pause use the pool and the index while the voter goes on with both.
    {
        std::atomic<bool> done{};
        std::atomic<size_t> wrong{}, asked{};
        std::vector<std::jthread> readers;
        for (int i = 0; i < 8; ++i) readers.emplace_back([&, i] {
            uint64_t seen = 0;
            const std::string sender = std::string("[\"") + falcon_sender + "\",\"";
            while (!done) {
                auto call = [&](std::string_view method, const std::string& params) {
                    ++asked;
                    return boost::json::parse(server.answer(R"({"jsonrpc":"2.0","id":1,"method":")" + std::string(method) + R"(","params":)" + params + "}")).as_object();
                };
                if (i == 0) call("eth_sendRawTransaction", "[\"" + hex(falcon_transaction(1)) + "\"]");
                if (i == 1) call("txpool_content", "[]");
                // The number and the state of an index that is behind belong together.
                const auto one = call("eth_getBlockByNumber", R"(["latest",false])").at("result").as_object();
                const std::string number(one.at("number").as_string());
                const auto now = std::stoull(number, nullptr, 16);
                wrong += now < seen || !call("eth_getBalance", sender + number + "\"]").contains("result");
                wrong += !call("eth_getTransactionCount", sender + "pending\"]").contains("result");
                seen = now;
            }
        });
        bool grown = true;
        for (unsigned char at = 2; at < 62; ++at) {
            const auto next = lead.build_block(at, high, zero.time + 8 * at, {}, sign, Batch::contract_pool).value();
            const auto hash = block_header(next)->hash;
            grown = lead.reserve(next, at, at, high, sign(vote_message(VotePhase::proposal, 7742, zero.hash, at, hash)), zero.time + 8 * at) && grown;
            high = quorum(vote_message(VotePhase::commit, 7742, zero.hash, at, hash), hash);
            high[0] = at;
            grown = lead.enter_commit(at, high, next) == at + 1u && grown;
        }
        done = true;
        readers.clear();
        CHECK(grown && !wrong && asked > 100 && !pending.size());
    }
}
