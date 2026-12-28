// A Falcon transaction that the pool holds for block 2 stays out of another block 1.
{
    auto chain = g;
    auto& cfg = chain.at("config").as_object();
    cfg["chainId"] = 7742;
    cfg["pqTxBlock"] = 2;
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
    CHECK(boost::json::parse(server.answer(R"({"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":[")" + hex(payment[0]) + "\"]}")).as_object().contains("result"));
    // The same member once more on genesis, with the same pool.
    ProfileVoter again(seats[1], chain, &pending);
    CHECK(again.build_block(1, {}, zero.time + 8, {}, sign, Batch::contract_pool) == body && pending.size() == 1);
    CHECK(lead.build_block(2, high, zero.time + 16, {}, sign, Batch::contract_pool) == lead.build_block(2, high, zero.time + 16, payment, sign, Batch::exact));
    CHECK(pending.size() == 1);
}
