// Sign disposable type-2 transfers on a separate chain.
{
    auto ctx = std::unique_ptr<secp256k1_context, decltype(&secp256k1_context_destroy)>(
        secp256k1_context_create(SECP256K1_CONTEXT_NONE), secp256k1_context_destroy);
    auto key = keccak(Data{'n','4','2','-','7','7','4','2'});
    auto transfer = [&](Address to, uint64_t nonce, uint64_t gas, unsigned slots, unsigned value) {
        Data fields;
        for (uint64_t n : std::array<uint64_t, 5>{7742, nonce, 1, 2'000'000'000, gas}) append(fields, rlp(n));
        append(fields, rlp(to));
        append(fields, rlp(value));
        append(fields, rlp(0));
        Data access;
        if (slots) {
            Data keys;
            for (unsigned i = 0; i < slots; ++i) {
                Hash slot{};
                slot[30] = i >> 8;
                slot[31] = i;
                append(keys, rlp(slot));
            }
            auto entry = rlp(to);
            append(entry, list(keys));
            access = list(entry);
        }
        append(fields, list(access));
        Data raw{2};
        append(raw, list(fields));
        secp256k1_ecdsa_recoverable_signature sig;
        if (!secp256k1_ecdsa_sign_recoverable(ctx.get(), &sig, keccak(raw).data(), key.data(), nullptr, nullptr))
            return Data{};
        unsigned char compact[64];
        int parity;
        secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx.get(), compact, &parity, &sig);
        append(fields, rlp(parity));
        for (Bytes n : {Bytes(compact, 32), Bytes(compact + 32, 32)}) {
            while (n.front() == 0) n = n.subspan(1);
            append(fields, rlp(n));
        }
        raw.resize(1);
        append(raw, list(fields));
        return raw;
    };
    Address to{42};
    Header header{};
    header.limit = 30'000'000;
    header.fee = 1;
    auto sender = recover_sender(decode_transaction(transfer(to, 0, 21'000, 0, 1), 7742, header.limit).value()).value();
    std::mt19937 rng(7742);
    for (int i = 0; i <= 512; ++i) {
        auto slots = i ? (i <= 32 ? 4100 + rng() % 32 : rng() % 64) : 4120;
        auto limit = 25'180 + slots * 4048 + rng() % 300'000;
        if (!i) limit = 16'877'216;
        auto raw = transfer(to, 0, limit, slots, i ? rng() % 3 : 1);
        Accounts fast;
        fast[sender].balance = 1'000'000'000'000'000'000;
        if (i && rng() % 2) fast[to].balance = 1;
        auto reference = fast;
        TransferGas x, y;
        auto a = execute_transfer(fast, x, header, 7742, raw);
        auto b = execute_contract(reference, y, header, 7742, raw);
        CHECK(a && b && a->success == b->success && x.paid == y.paid && x.regular == y.regular && x.state == y.state);
        CHECK(i || (!a->success && x.paid == 16'777'216));
        for (auto address : {sender, to, header.maker})
            CHECK(fast[address].balance == reference[address].balance && fast[address].nonce == reference[address].nonce);
    }

    auto chain = g;
    auto& cfg = chain.at("config").as_object();
    cfg["chainId"] = 7742;
    cfg.at("hotstuff").as_object()["gasLimit"] = header.limit;
    chain["gasLimit"] = "0x1c9c380";
    chain["extraData"] = hex(config_digest(cfg).value());
    chain.at("alloc").as_object()[hex(sender)] = {{"balance", "0x33b2e3c9fd0803ce8000000"}};
    auto zero = decode_header(block_zero(chain).value()).value();
    RoundOne seat{dir / "self-transfers", 7742, zero.hash, a.voter_key};
    CHECK(fs::create_directory(seat.directory) && seat.initialize({}));
    ProfileVoter builder(seat, chain);
    std::vector<Data> batch;
    for (unsigned n = 0; n < 1429; ++n) batch.push_back(transfer(sender, n, 12'000, 0, 0));
    auto exact = builder.build_block(1, {}, zero.time + 8, batch, sign);
    CHECK(exact);
    CHECK(builder.build_block(1, {}, zero.time + 8, batch, sign, ProfileVoter::Batch::transfer_pool) == exact);
    auto id = block_header(*exact)->hash;
    auto signature = sign(vote_message(VotePhase::proposal, 7742, zero.hash, 1, id));
    CHECK(builder.reserve(*exact, 1, 1, {}, signature, zero.time + 8));

    // A prepared transfer affects selection but remains available until the decision.
    seat.directory = dir / "pool-leader";
    CHECK(fs::create_directory(seat.directory) && seat.initialize({}));
    PoolLimits limits{header.limit};
    limits.least_tip = 1;
    Pool mempool(7742, limits);
    ProfileVoter leader(seat, chain, &mempool);
    auto state = [](const Address&) { return SenderState{0, Fee{1} << 100, false}; };
    auto first = std::span(batch).first(1);
    CHECK(mempool.add(first.front(), state, 0) == PoolResult::added);
    auto proposed = leader.build_block(1, {}, zero.time + 8, {}, sign, ProfileVoter::Batch::contract_pool);
    CHECK(proposed && proposed == leader.build_block(1, {}, zero.time + 8, first, sign));
    auto hash = block_header(*proposed)->hash;
    auto reserved = leader.reserve(*proposed, 1, 1, {},
        sign(vote_message(VotePhase::proposal, 7742, zero.hash, 1, hash)), zero.time + 8);
    CHECK(reserved);
    auto proof = quorum(*reserved, hash);
    auto vote = leader.reserve_commit(1, proof, *proposed);
    CHECK(vote && mempool.size() == 1);
    CHECK(mempool.add(batch[1], state, 0) == PoolResult::added);
    auto child = leader.build_block(2, proof, zero.time + 16, {}, sign, ProfileVoter::Batch::contract_pool);
    CHECK(child && child == leader.build_block(2, proof, zero.time + 16, std::span(batch).subspan(1, 1), sign));
    // A later decision at the same height can replace the prepared parent.
    auto fork = seat;
    fork.directory = dir / "pool-replaced";
    fs::copy(seat.directory, fork.directory, fs::copy_options::recursive);
    auto retained = mempool;
    ProfileVoter replaced(fork, chain, &retained);
    auto other = seat;
    other.directory = dir / "pool-other";
    CHECK(fs::create_directory(other.directory) && other.initialize({}));
    auto alternative = ProfileVoter(other, chain).build_empty_block(2, {}, zero.time + 16, sign);
    CHECK(alternative);
    auto alt_hash = block_header(*alternative)->hash;
    auto cert = quorum(vote_message(VotePhase::commit, 7742, zero.hash, 2, alt_hash), alt_hash);
    cert[0] = 2;
    CHECK(replaced.enter_commit(2, cert, *alternative) && retained.size() == 2);
    auto retry = replaced.build_block(3, cert, zero.time + 24, {}, sign, ProfileVoter::Batch::contract_pool);
    CHECK(retry && retry == replaced.build_block(3, cert, zero.time + 24, std::span(batch).first(2), sign));
    CHECK(mempool.size() == 2 && leader.decide(quorum(*vote, hash)));
    CHECK(mempool.size() == 1 && mempool.find(keccak(batch[1])));
}
