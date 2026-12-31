// Check the signature stage apart from nonce execution, including every worker's rejection.
{
    auto chain = g;
    auto& cfg = chain.at("config").as_object();
    cfg["chainId"] = 7742;
    cfg["pqTxBlock"] = 1;
    cfg.at("hotstuff").as_object()["gasLimit"] = 30'000'000;
    chain["gasLimit"] = "0x1c9c380";
    chain["extraData"] = hex(config_digest(cfg).value());
    const auto zero = decode_header(block_zero(chain).value()).value();
    RoundOne seat{dir / "falcon-batch", 7742, zero.hash, unhex(members[0].at("blsKey").as_string())};
    CHECK(fs::create_directory(seat.directory) && seat.initialize({}));
    secret = secrets[0];
    const auto empty = ProfileVoter(seat, chain).build_empty_block(1, {}, zero.time + 8, sign).value();
    std::vector<Data> batch(375, falcon_transaction(0));
    batch[17] = falcon_transaction(1);
    enum class Fault { none, root, verifiers, trailing };
    auto accepts = [&](Fault fault = Fault::none) {
        Bytes bytes = empty;
        auto body = take(bytes, true).value();
        auto header = take(body, true).value();
        if (!take(body, true)) return false;
        std::array<Bytes, 24> fields;
        for (auto& f : fields) f = take(header).value();
        auto root = transaction_root(batch);
        if (fault == Fault::root) root[0] ^= 1;
        fields[4] = root;
        Data extra(fields[12].begin(), fields[12].end());
        std::ranges::copy(sign(seal_hash(fields)), extra.end() - 96);
        fields[12] = extra;
        Data encoded, txs;
        for (auto f : fields) append(encoded, rlp(f));
        for (auto& tx : batch) append(txs, rlp(tx));
        auto out = list(encoded);
        append(out, list(txs));
        if (fault == Fault::verifiers) {
            if (!take(body, true)) return false;
            append(out, list(rlp(1)));
        }
        append(out, body);
        if (fault == Fault::trailing) out.push_back(0xc0);
        std::array blocks{list(out)};
        return verify_local_chain(chain, zero, blocks, block_header(blocks[0])->hash,
            [&](const Header&, const Header*, std::span<const Data> raw, auto) { return std::ranges::equal(raw, batch); });
    };
    CHECK(accepts());
    CHECK(!accepts(Fault::root));
    CHECK(!accepts(Fault::verifiers));
    CHECK(!accepts(Fault::trailing));
    for (auto i : {0, 1, 2, 3, 4, 5, 6, 7, 187, 374}) {
        batch[i].back() ^= 1;
        CHECK(!accepts());
        batch[i].back() ^= 1;
    }
    std::ranges::reverse(batch);
    CHECK(accepts());
    // The same for the ordinary signatures. Any r that is the x of a point has a sender: 1 is one, 5 is not.
    auto payment = [&](uint64_t nonce, unsigned r) {
        Data fields;
        for (uint64_t n : {uint64_t(7742), nonce, uint64_t(1), uint64_t(2'000'000'000), uint64_t(21'000)}) append(fields, rlp(n));
        append(fields, rlp(Address{42}));
        for (uint64_t n : {1, 0}) append(fields, rlp(n)); // The value, and no input.
        append(fields, list(Bytes{}));
        for (uint64_t n : {0u, r, 1u}) append(fields, rlp(n));
        Data raw{2};
        append(raw, list(fields));
        return raw;
    };
    batch.clear();
    for (unsigned i = 0; i < 20; ++i) batch.push_back(payment(i, 1));
    CHECK(accepts());
    for (unsigned i = 0; i < 20; ++i) {
        batch[i] = payment(i, 5);
        CHECK(!accepts());
        batch[i] = payment(i, 1);
    }
}
// Falcon transactions from block 2 on, through RPC, pool, proposal, vote, decision and restart.
{
    auto chain = g;
    auto& cfg = chain.at("config").as_object();
    cfg["chainId"] = 7742;
    cfg["pqTxBlock"] = 2;
    cfg.at("hotstuff").as_object()["gasLimit"] = 150'000; // Room for one of them in a block.
    chain["gasLimit"] = "0x249f0";
    chain.at("alloc").as_object()["0x2222222222222222222222222222222222222222"] = {{"balance", "0x1"}};
    chain.at("alloc").as_object()[falcon_sender] = {{"balance", "0xde0b6b3a7640000"}};
    chain["extraData"] = hex(config_digest(cfg).value());
    auto zero = decode_header(block_zero(chain).value()).value();
    std::array<RoundOne, 2> seats;
    for (unsigned i = 0; i < seats.size(); ++i) {
        seats[i] = {dir / ("falcon-" + std::to_string(i)), 7742, zero.hash, unhex(members[i].at("blsKey").as_string())};
        CHECK(fs::create_directory(seats[i].directory) && seats[i].initialize({}));
    }
    Pool pending(7742, {.gas = zero.limit, .falcon_from = 2});
    ProfileVoter lead(seats[0], chain, &pending);
    auto& server = lead.enable_rpc({}, [] {});
    const std::array payments{falcon_transaction(0), falcon_transaction(1)};
    auto enabled = [&] { return query(server, "n42_getPQCapabilities", "[]").at("enabled").as_bool(); };
    auto send = [&](Bytes raw) {
        return boost::json::parse(ask_rpc(server, R"({"jsonrpc":"2.0","id":1,"method":"eth_sendRawTransaction","params":[")" + hex(raw) + "\"]}"));
    };
    using Batch = ProfileVoter::Batch;
    Data high;
    Hash tip;
    for (unsigned char at : {1, 2}) {
        const auto now = zero.time + 8 * at;
        secret = secrets[0];
        auto proposal = [&](const Data& body) { return sign(vote_message(VotePhase::proposal, 7742, zero.hash, at, block_header(body)->hash)); };
        CHECK(enabled() == (at == 2));
        CHECK(send(payments[0]).as_object().contains("result") == (at == 2) && pending.size() == at - 1u);
        if (at == 2) {
            const auto name = hex(keccak(payments[0]));
            CHECK(query(server, "eth_getTransactionByHash", "[\"" + name + "\"]").at("blockHash").is_null() && send(payments[0]).as_object().contains("error"));
            CHECK(query(server, "eth_getTransactionCount", "[\"" + std::string(falcon_sender) + "\",\"pending\"]") == "0x1");
        }
        CHECK(query(server, "eth_getBalance", "[\"" + std::string(falcon_sender) + "\",\"pending\"]") == "0xde0b6b3a7640000");
        CHECK(query(server, "eth_estimateGas", "[{\"from\":\"" + std::string(falcon_sender) + "\",\"to\":\"" + hex(faucet) + "\",\"value\":\"0x1\"}]") == "0x5208");
        auto broken = payments[1];
        broken.back() ^= 1;
        CHECK(send(broken).at("error").at("message") == "invalid signature" && pending.size() == at - 1u);
        auto body = lead.build_block(at, high, now, {}, sign, Batch::contract_pool).value();
        auto both = lead.build_block(at, high, now, payments, sign, Batch::exact).value();
        auto forced = lead.build_block(at, high, now, std::span(payments).first(1), sign, Batch::exact).value();
        CHECK((body == forced) == (at == 2) && lead.build_block(at, high, now, payments, sign, Batch::transfer_pool).has_value());
        CHECK((lead.build_block(at, high, now, payments, sign, Batch::contract_pool) == forced) == (at == 2));
        ProfileVoter other(seats[1], chain);
        CHECK(!other.reserve(both, at, at, high, proposal(both), now));
        if (at == 1) CHECK(!other.reserve(forced, at, at, high, proposal(forced), now));
        const auto id = block_header(body)->hash;
        CHECK(other.reserve(body, at, at, high, proposal(body), now) == vote_message(VotePhase::prepare, 7742, zero.hash, at, id));
        high = quorum(vote_message(VotePhase::commit, 7742, zero.hash, at, id), id);
        high[0] = at;
        tip = id;
        CHECK(lead.enter_commit(at, high, body) && other.enter_commit(at, high, body));
    }
    const auto name = hex(keccak(payments[0]));
    const auto receipt = query(server, "eth_getTransactionReceipt", "[\"" + name + "\"]");
    CHECK(receipt.at("type") == "0x5" && receipt.at("status") == "0x1" && receipt.at("from") == falcon_sender && receipt.at("blockNumber") == "0x2");
    const auto shown = query(server, "eth_getTransactionByHash", "[\"" + name + "\"]").as_object();
    CHECK(shown.at("type") == "0x5" && shown.at("hash").as_string() == name && shown.at("pubkey") == falcon_public && shown.at("signature") == falcon_signed[0] &&
          shown.at("from") == falcon_sender && shown.at("chainId") == "0x1e3e" && !shown.contains("yParity"));
    CHECK(query(server, "eth_getBalance", "[\"0x2222222222222222222222222222222222222222\",\"latest\"]") == "0x6" && !pending.size());
    CHECK(query(server, "eth_getTransactionCount", "[\"" + std::string(falcon_sender) + "\",\"latest\"]") == "0x1");
    CHECK(query(server, "debug_traceTransaction", "[\"" + name + "\",{\"tracer\":\"callTracer\"}]").at("value") == "0x5");
    CHECK(send(payments[1]).as_object().contains("result"));
    // Ethereum has no such type, in any fork.
    for (auto revision : {std::optional<int>{}, std::optional<int>{EVMC_OSAKA}}) {
        auto accounts = read_accounts(chain.at("alloc").as_object()).value();
        TransferGas gas;
        auto env = zero;
        env.fee = 1;
        BlockRules rules{.blob_limit = 1 << 17, .revision = revision};
        CHECK(!execute_contract(accounts, gas, env, 7742, payments[0], nullptr, nullptr, rules));
        rules.falcon = true;
        CHECK(execute_contract(accounts, gas, env, 7742, payments[0], nullptr, nullptr, rules));
    }
    for (auto& seat : seats) CHECK(ProfileVoter(seat, chain).recover().value().block == tip);
}
