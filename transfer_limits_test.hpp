// Sign disposable type-2 transfers on a separate chain.
{
    auto ctx = std::unique_ptr<secp256k1_context, decltype(&secp256k1_context_destroy)>(
        secp256k1_context_create(SECP256K1_CONTEXT_NONE), secp256k1_context_destroy);
    auto key = keccak(Data{'n','4','2','-','7','7','4','2'});
    auto transfer = [&](std::optional<Address> to, uint64_t nonce, uint64_t gas, unsigned slots, unsigned value, Bytes input = {}, unsigned authorizations = 0) {
        Data fields;
        for (uint64_t n : std::array<uint64_t, 5>{7742, nonce, 1, 2'000'000'000, gas}) append(fields, rlp(n));
        append(fields, to ? rlp(*to) : rlp(Bytes{}));
        append(fields, rlp(value));
        append(fields, rlp(input));
        Data access;
        if (slots) {
            Data keys;
            for (unsigned i = 0; i < slots; ++i) {
                Hash slot{};
                slot[30] = i >> 8;
                slot[31] = i;
                append(keys, rlp(slot));
            }
            auto entry = rlp(*to);
            append(entry, list(keys));
            access = list(entry);
        }
        append(fields, list(access));
        const unsigned char type = authorizations ? 4 : 2;
        if (authorizations) { // Of nobody, but they cost gas.
            Data one, all;
            append(one, rlp(7742));
            append(one, rlp(to.value()));
            for (int n : {0, 0, 1, 1}) append(one, rlp(n));
            while (authorizations--) append(all, list(one));
            append(fields, list(all));
        }
        Data raw{type};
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
    {
        // Each block pays the sender. An index that is behind must not judge its transaction by the balance of an older block.
        auto paying = g;
        auto& cfg = paying.at("config").as_object();
        cfg["chainId"] = 7742;
        auto& rules = cfg.at("hotstuff").as_object();
        rules["leaderTenure"] = 1000;
        rules["devFaucetAddress"] = hex(sender);
        rules["devBlockReward"] = "80000000000000";
        paying["extraData"] = hex(config_digest(cfg).value());
        const auto zero = decode_header(block_zero(paying).value()).value();
        RoundOne seat{dir / "paid", 7742, zero.hash, unhex(members[0].at("blsKey").as_string())};
        CHECK(fs::create_directory(seat.directory) && seat.initialize({}));
        Pool pool(7742, {.gas = zero.limit, .least_tip = 0});
        ProfileVoter lead(seat, paying, &pool);
        auto& index = lead.enable_rpc({}, [] {});
        secret = secrets[0];
        Data high;
        bool grown = true;
        index.lock->lock_query();
        for (unsigned char at = 1; at <= 10; ++at) {
            const auto body = lead.build_empty_block(at, high, zero.time + 8 * at, sign).value();
            const auto id = block_header(body)->hash;
            high = quorum(vote_message(VotePhase::commit, 7742, zero.hash, at, id), id);
            high[0] = at;
            grown = lead.enter_commit(at, high, body) == at + 1u && grown;
        }
        // It costs 200,000 gwei at most, more than the first two blocks pay. A peer sends it now.
        index.pool_lock->lock();
        const auto added = pool.add(transfer(to, 0, 100'000, 0, 1), [](const Address&) { return SenderState{0, 400'000'000'000'000, false}; }, 0, 11, zero.time + 88);
        index.pool_lock->unlock();
        index.lock->unlock();
        for (int i = 0; i < 5000 && index.newest < 10; ++i) usleep(1000);
        std::lock_guard caught_up(*index.lock); // Its last step is done as well.
        CHECK(grown && added == PoolResult::added && index.newest == 10 && pool.size() == 1);
    }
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
    {
        // A transaction with a malformed deposit event would make the block invalid. The leader builds with the others.
        auto with_contract = chain;
        with_contract.at("alloc").as_object()["0x00000000219ab540356cbb839cbe05303d7705fa"] = {{"balance", "0x0"}, {"nonce", "0x1"},
            {"code", "0x7f649bbc62d0e31342afea4e5cd82d4049e7e1ee912fc0889aa790803be39038c55f5fa1"}};
        auto start = decode_header(block_zero(with_contract).value()).value();
        RoundOne own{dir / "pool-deposit", 7742, start.hash, a.voter_key};
        CHECK(fs::create_directory(own.directory) && own.initialize({}));
        Pool waiting(7742, limits);
        ProfileVoter builder(own, with_contract, &waiting);
        Address deposit;
        std::ranges::copy(unhex("0x00000000219ab540356cbb839cbe05303d7705fa"), deposit.begin());
        const std::vector<Data> all{batch[0], transfer(deposit, 1, 100'000, 0, 0), batch[2]};
        for (const auto& raw : all) CHECK(waiting.add(raw, state, 0) == PoolResult::added);
        CHECK(!builder.build_block(1, {}, start.time + 8, all, sign));
        for (int again = 0; again < 2; ++again) {
            auto block = builder.build_block(1, {}, start.time + 8, {}, sign, ProfileVoter::Batch::contract_pool);
            CHECK(block && block == builder.build_block(1, {}, start.time + 8, std::span(all).first(1), sign));
            // The next one of the sender waits for its nonce.
            CHECK(waiting.size() == 2 && !waiting.find(keccak(all[1])));
        }
    }
    // An Amsterdam block with 2 MB of calldata needs more than the 30M test gas limit.
    cfg.at("hotstuff").as_object()["gasLimit"] = 480000000;
    chain["gasLimit"] = "0x1c9c3800";
    chain["extraData"] = hex(config_digest(cfg).value());
    zero = decode_header(block_zero(chain).value()).value();
    RoundOne maker_node{dir / "wide-maker", 7742, zero.hash, a.voter_key};
    CHECK(fs::create_directory(maker_node.directory) && maker_node.initialize({}));
    std::vector<Data> wide;
    for (unsigned i = 0; i < 8; ++i) wide.push_back(transfer(sender, i, 16'500'000, 0, 0, Data(250000)));
    auto body = ProfileVoter(maker_node, chain).build_block(1, {}, zero.time + 8, wide, sign);
    CHECK(body && body->size() > 2'000'000);
    auto wide_hash = block_header(*body)->hash;
    auto offer_sig = sign(vote_message(VotePhase::proposal, 7742, zero.hash, 1, wide_hash));
    auto message = encode_consensus_gossip(packet(1, wide_hash, start, offer_sig));
    auto channel = "/n42/" + hex(Bytes(zero.hash).first(4)).substr(2) + "/hotstuff_consensus/ssz_snappy";
    Data wide_topic(channel.begin(), channel.end());
    int slow[2], fast[2];
    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, slow) && !socketpair(AF_UNIX, SOCK_STREAM, 0, fast));
    PeerSocket source(slow[0], zero.hash), remote(slow[1]), sink(fast[0], zero.hash), reader(fast[1]);
    auto join = [&](PeerSocket& client, PeerSocket& peer, int fd) {
        unsigned char scratch[2048];
        return peer.send_all(frame(1, 2, hello)) && peer.send_all(frame(1, 0, mesh)) &&
               client.subscribe(1) && recv(fd, scratch, sizeof scratch, MSG_DONTWAIT) > 0;
    };
    CHECK(join(source, remote, slow[1]) && join(sink, reader, fast[1]));
    std::array routes{std::ref(source), std::ref(sink)};
    CHECK(remote.send_all(frame(2, 1, hello)) && remote.send_all(frame(2, 0, mesh)) &&
          remote.send_all(frame(2, 0, publication(wide_topic, message))));
    Data answer{0};
    append(answer, Bytes(zero.hash).first(4));
    chunk(answer, *body);
    CHECK(!setsockopt(slow[1], SOL_SOCKET, SO_SNDTIMEO, &deadline, sizeof deadline));
    auto stream = std::async(std::launch::async, [&] {
        using namespace std::chrono;
        if (!remote.send_all(frame(3, 2, hello)) ||
            !remote.send_all(frame(3, 0, line("/rpc/block_by_hash/1/ssz_snappy")))) return false;
        auto begin = steady_clock::now();
        for (size_t pos = 0; pos < answer.size();) {
            auto n = std::min<size_t>(32768, answer.size() - pos);
            // 50 Mbit/s, including the last frame.
            std::this_thread::sleep_until(begin + microseconds((pos + n) * 8 / 50));
            if (!remote.send_all(frame(3, pos + n == answer.size() ? 4 : 0, Bytes(answer).subspan(pos, n)))) return false;
            pos += n;
        }
        return true;
    });
    RoundOne member{dir / "wide-vote", 7742, zero.hash, wire.voter_key};
    CHECK(fs::create_directory(member.directory) && member.initialize({}));
    source.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
    secret = secrets[2];
    auto sent = ProfileVoter(member, chain).vote_peers(routes, 3, 1, zero.time + 8, sign);
    secret = secrets[0];
    CHECK(sent && !sent->vote.empty() && stream.get() && !source.disconnected && !sink.disconnected);
    CHECK(received(fast[1], frame(1, 0, publication(wide_topic, sent->vote))));
    for (int fd : {slow[0], slow[1], fast[0], fast[1]}) close(fd);

    // Only one copy arrives. Its slot is three seconds ahead of the local clock.
    // Check the same clock at four consecutive second boundaries, without a grace period.
    for (int i = 0; i < 4; ++i) {
        using namespace std::chrono;
        auto boundary = floor<seconds>(system_clock::now()) + seconds(1);
        std::this_thread::sleep_until(boundary);
        CHECK(wall_seconds() >= uint64_t(boundary.time_since_epoch().count()));
    }
    chain["timestamp"] = wall_seconds() - 5;
    zero = decode_header(block_zero(chain).value()).value();
    RoundOne clock_leader{dir / "clock-maker", 7742, zero.hash, a.voter_key};
    CHECK(fs::create_directory(clock_leader.directory) && clock_leader.initialize({}));
    auto ahead = ProfileVoter(clock_leader, chain).build_empty_block(1, {}, zero.time + 8, sign);
    CHECK(ahead);
    auto ahead_hash = block_header(*ahead)->hash;
    auto sig = sign(vote_message(VotePhase::proposal, 7742, zero.hash, 1, ahead_hash));
    auto gossip = encode_consensus_gossip(packet(1, ahead_hash, start, sig));
    channel = "/n42/" + hex(Bytes(zero.hash).first(4)).substr(2) + "/hotstuff_consensus/ssz_snappy";
    Data clock_topic(channel.begin(), channel.end());
    for (bool expire : {true, false}) {
        RoundOne clock_node{dir / (expire ? "clock-expire" : "clock-vote"), 7742, zero.hash, wire.voter_key};
        CHECK(fs::create_directory(clock_node.directory) && clock_node.initialize({}));
        int fds[2];
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fds));
        PeerSocket client(fds[0], zero.hash), sender_peer(fds[1]);
        CHECK(join(client, sender_peer, fds[1]));
        Data reply{0};
        append(reply, Bytes(zero.hash).first(4));
        chunk(reply, *ahead);
        CHECK(sender_peer.send_all(frame(2, 1, hello)) && sender_peer.send_all(frame(2, 0, mesh)) &&
              sender_peer.send_all(frame(2, 0, publication(clock_topic, gossip))) &&
              sender_peer.send_all(frame(3, 2, hello)) &&
              sender_peer.send_all(frame(3, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) &&
              sender_peer.send_all(frame(3, 4, reply)));
        std::array route{std::ref(client)};
        client.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(expire ? 50 : 3000);
        secret = secrets[2];
        auto result = ProfileVoter(clock_node, chain).vote_peers(route, 3, 1, {}, sign);
        secret = secrets[0];
        CHECK(!client.disconnected);
        if (expire) CHECK(client.expired && (!result || result->vote.empty()));
        else CHECK(result && !result->vote.empty() && wall_seconds() >= zero.time + 6);
        close(fds[0]);
        close(fds[1]);
    }
#include "amsterdam_time_test.hpp"
}
