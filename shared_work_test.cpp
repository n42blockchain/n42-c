// A voter that shares executions and bodies must act like one that does neither.
#include "block_zero.hpp"
#include "checkpoint.hpp"
#include "feed.hpp"
#include "peer.hpp"
#include "parallel.hpp"
#include <future>
#include "trie.hpp"
#include "genesis.hpp"
#include "rpc.hpp"
#include "recording.hpp"
#include "history.hpp"
#include "seal.hpp"
#include "transaction.hpp"
#include "vm_block.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <barrier>
#include <blst.h>
#include <boost/algorithm/hex.hpp>
#include <boost/json.hpp>
#include <csignal>
#include <fstream>
#include <iostream>
#include <map>
#include <random>
#include <secp256k1_recovery.h>
#include <sys/ioctl.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace n42;
using namespace n42::codec;
namespace fs = std::filesystem;
#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (0)

static std::string hex(Bytes bytes) {
    std::string text = "0x";
    boost::algorithm::hex_lower(bytes.begin(), bytes.end(), std::back_inserter(text));
    return text;
}

static size_t bodies(const fs::path& dir) {
    return std::ranges::count_if(fs::directory_iterator(dir), [](const auto& entry) {
        const auto name = entry.path().filename().string();
        return name.starts_with("body-") && (name.size() == 69 || name.size() == 72);
    });
}

int main(int, char** argv) {
    {
        ExecutionTeam team(4);
        std::barrier meet(4);
        std::atomic<unsigned> started{};
        const auto caller = std::this_thread::get_id();
        for (int step = 0; step < 4; ++step) {
            bool caught = false;
            try {
                in_parallel(4, 1, 4, [&](size_t, size_t) {
                    static thread_local const auto id = ++started;
                    const auto here = std::this_thread::get_id();
                    meet.arrive_and_wait();
                    if (id > 4) throw std::logic_error("worker replaced");
                    if (step == 1 && here != caller) throw std::runtime_error("worker");
                    if (step == 3 && here == caller) throw std::runtime_error("caller");
                    in_parallel(8, 1, 4, [&](size_t, size_t) {
                        if (std::this_thread::get_id() != here) throw std::logic_error("nested worker");
                    });
                });
            } catch (const std::runtime_error&) { caught = true; }
            CHECK(caught == (step == 1 || step == 3) && started == 4);
        }
    }
    CHECK(!ExecutionTeam::current);
    std::ifstream input(argv[1]);
    auto genesis = boost::json::parse(input).as_object();
    constexpr uint64_t chain = 1220;
    // Disposable keys of a chain that exists only here.
    std::array<blst_scalar, 4> signers;
    boost::json::array members;
    Data own;
    std::vector<Data> keys;
    for (unsigned char i = 0; i < 4; ++i) {
        Hash seed{77, i};
        blst_p1 point;
        Data key(48);
        blst_keygen(&signers[i], seed.data(), seed.size(), nullptr, 0);
        blst_sk_to_pk_in_g1(&point, &signers[i]);
        blst_p1_compress(key.data(), &point);
        members.push_back(boost::json::object{{"address", hex(Address{42, i})}, {"blsKey", hex(key)}});
        keys.push_back(key);
        if (!i) own = key;
    }
    auto sign_by = [&](Bytes message, int count, int first = 0) {
        static constexpr unsigned char dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        blst_p2 hash, sum{};
        blst_hash_to_g2(&hash, message.data(), message.size(), dst, sizeof dst - 1, nullptr, 0);
        for (int i = 0; i < count; ++i) {
            blst_p2 one;
            blst_sign_pk_in_g1(&one, &hash, &signers[first + i]);
            blst_p2_add_or_double(&sum, &sum, &one);
        }
        Data out(96);
        blst_p2_compress(out.data(), &sum);
        return out;
    };
    auto sign = [&](Bytes message) { return sign_by(message, 1); };

    auto ctx = std::unique_ptr<secp256k1_context, decltype(&secp256k1_context_destroy)>(
        secp256k1_context_create(SECP256K1_CONTEXT_NONE), secp256k1_context_destroy);
    constexpr size_t senders = 40;
    // A type-2 transaction. Without a target it creates a contract.
    auto transaction = [&](unsigned char from, uint64_t nonce, std::optional<Address> to, uint64_t gas, Bytes data = {}) {
        Data fields;
        for (uint64_t n : std::array<uint64_t, 5>{chain, nonce, 1, 2'000'000'000, gas}) append(fields, rlp(n));
        if (to) append(fields, rlp(*to));
        else append(fields, rlp(Data{}));
        append(fields, rlp(uint64_t(to ? 1 : 0)));
        append(fields, rlp(data));
        append(fields, list(Data{}));
        Data raw{2};
        append(raw, list(fields));
        const auto key = keccak(Data{9, from});
        secp256k1_ecdsa_recoverable_signature sig;
        unsigned char compact[64];
        int parity = 0;
        (void)secp256k1_ecdsa_sign_recoverable(ctx.get(), &sig, keccak(raw).data(), key.data(), nullptr, nullptr);
        secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx.get(), compact, &parity, &sig);
        append(fields, rlp(uint64_t(parity)));
        for (Bytes n : {Bytes(compact, 32), Bytes(compact + 32, 32)}) {
            while (!n.front()) n = n.subspan(1);
            append(fields, rlp(n));
        }
        raw.resize(1);
        append(raw, list(fields));
        return raw;
    };

    auto& config = genesis.at("config").as_object();
    config["chainId"] = chain;
    config.at("hotstuff").as_object()["validators"] = members;
    config.at("hotstuff").as_object()["leaderTenure"] = 100;
    genesis["extraData"] = hex(config_digest(config).value());
    for (unsigned char i = 0; i < senders; ++i) {
        auto tx = decode_transaction(transaction(i, 0, Address{8}, 21'000), chain, 30'000'000);
        genesis.at("alloc").as_object()[hex(recover_sender(*tx).value())] = {{"balance", "0xde0b6b3a7640000"}};
    }
    const auto zero = decode_header(block_zero(genesis).value()).value();

    char name[] = "/tmp/n42-shared-XXXXXX";
    const fs::path root = mkdtemp(name);
    RoundOne plain_seat{root / "plain", chain, zero.hash, own}, shared_seat{root / "shared", chain, zero.hash, own},
        trusting_seat{root / "trusting", chain, zero.hash, own};
    RoundOne header_seat{root / "headers", chain, zero.hash, own};
    for (auto* seat : {&plain_seat, &shared_seat, &trusting_seat, &header_seat}) {
        fs::create_directory(seat->directory);
        CHECK(seat->initialize({}));
    }
    ProfileVoter plain(plain_seat, genesis), shared(shared_seat, genesis);
    shared.share_executions(4);
    ProfileVoter trusting(trusting_seat, genesis); // Votes on what the leader executed.
    trusting.vote_unexecuted(4);
    ProfileVoter headers(header_seat, genesis);
    headers.vote_header(4);
    auto only_header = [](Bytes block) {
        auto fields = take(block, true).value();
        return n42::codec::list(n42::codec::list(take(fields, true).value()));
    };
    CHECK(!plain.execution_count().blocks);

    // Bad shares cost the sending route. Later good shares still form the same certificate.
    {
        auto vote = [&](unsigned char i, Hash hash, VotePhase phase = VotePhase::prepare) {
            Data bare(157);
            bare[0] = phase == VotePhase::prepare ? 2 : 3;
            bare[1] = 152;
            bare[5] = 1;
            bare[13] = 32;
            std::ranges::copy(hash, bare.begin() + 17);
            bare[49] = i;
            bare[53] = 96;
            auto sig = sign_by(vote_message(phase, chain, zero.hash, 1, hash), 1, i);
            std::ranges::copy(sig, bare.begin() + 57);
            return encode_consensus_gossip(bare);
        };
        std::array good{vote(0, zero.hash), vote(1, zero.hash), vote(2, zero.hash)};
        CHECK(!unsetenv("N42_FAST_QC"));
        auto expected = plain.collect_gossip(good);
        CHECK(expected && !setenv("N42_FAST_QC", "1", 1));
        for (unsigned bad = 0; bad <= 3; ++bad) { // Last case sends both bad shares on x.
            int a[2], b[2];
            CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, a) && !socketpair(AF_UNIX, SOCK_STREAM, 0, b));
            PeerSocket x(a[0], zero.hash), y(a[1], zero.hash), u(b[0], zero.hash), v(b[1], zero.hash);
            std::array routes{std::ref(x), std::ref(y), std::ref(u), std::ref(v)};
            for (auto i : {0, 2}) {
                NoiseIdentity caller, receiver;
                auto sub = std::async(std::launch::async, [&] { return routes[i].get().noise(caller.public_key(), receiver, true) && routes[i].get().subscribe(1); });
                CHECK(routes[i + 1].get().noise(receiver.public_key(), caller) && routes[i + 1].get().subscribe(1) && sub.get());
            }
            x.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
            for (unsigned i = 0; i < std::min(bad, 2u); ++i) {
                auto wrong = decode_consensus_gossip(good[0]);
                wrong[49] = bad == 1 ? 3 : i + 1;
                PeerSocket::Publication{encode_consensus_gossip(wrong), false, routes[bad == 3 ? 0 : i]}.retain();
            }
            if (bad == 1) PeerSocket::Publication{good[1], false, u}.retain(); // Repeat after removing signer 3.
            PeerSocket::Publication{good[1], false, u}.retain();
            PeerSocket::Publication{vote(3, Hash{1}), false, u}.retain();
            PeerSocket::Publication{good[2], false, v}.retain();
            CHECK(plain.collect_peers(routes, good[0]) == expected);
            CHECK(x.disconnected == (bad > 0) && y.disconnected == (bad == 2) && !u.disconnected && !v.disconnected);
            for (int fd : {a[0], a[1], b[0], b[1]}) close(fd);
        }
        CHECK(!unsetenv("N42_FAST_QC"));
        for (auto phase : {VotePhase::prepare, VotePhase::commit}) {
            for (unsigned char i = 0; i < 3; ++i) good[i] = vote(i, zero.hash, phase);
            auto honest = plain.collect_gossip(good);
            CHECK(honest);
            // Exchange the signer labels. Neither share matches its label, but the sum is unchanged.
            for (int i : {1, 2}) {
                auto bare = decode_consensus_gossip(good[i]);
                bare[49] = 3 - i;
                good[i] = encode_consensus_gossip(bare);
            }
            CHECK(!plain.collect_gossip(good));
            CHECK(!setenv("N42_FAST_QC", "1", 1));
            CHECK(plain.collect_gossip(good) == honest);
            CHECK(!unsetenv("N42_FAST_QC"));
        }
    }
    auto certificate = [&](VotePhase phase, const Hash& block, uint64_t view) {
        Data qc(151);
        qc[0] = view;
        qc[8] = 32;
        std::ranges::copy(block, qc.begin() + 12);
        qc[44] = 96;
        std::ranges::copy(sign_by(vote_message(phase, chain, zero.hash, view, block), 3), qc.begin() + 48);
        qc[144] = 3;
        qc[148] = 4;
        qc[150] = 7;
        return qc;
    };
    auto proposal = [&](const Data& block, uint64_t view) {
        return sign(vote_message(VotePhase::proposal, chain, zero.hash, view, block_header(block)->hash));
    };
    Data proof, last;
    uint64_t now = zero.time, view = 1;
    auto transfers = [&](uint64_t nonce, unsigned char target) {
        std::vector<Data> list;
        for (unsigned char i = 0; i < senders; ++i)
            list.push_back(transaction(i, nonce, Address{target, i}, 300'000));
        return list;
    };
    {
        std::vector<Data> txs;
        for (unsigned i = 0; i < 1001; ++i) txs.push_back(rlp(i));
        for (size_t n : {0, 127, 128, 129, 255, 256, 257, 499, 500, 501, 1000, 1001}) {
            Data hashes;
            std::vector<Data> parts;
            for (size_t i = 0; i < n;) {
                Data part;
                const auto end = std::min(i + 500, n);
                while (i < end) append(part, rlp(txs[i++]));
                append(hashes, keccak(part));
                parts.push_back(std::move(part));
            }
            std::vector<Bytes> spans(parts.begin(), parts.end());
            const auto expected = n ? keccak(hashes) : transaction_root({});
            CHECK(frame_root(std::span(txs).first(n), 4) == expected);
            CHECK(encoded_frame_root(spans, 4) == expected);
            if (spans.size() > 1) {
                std::swap(spans[0], spans[1]);
                CHECK(encoded_frame_root(spans, 4) != expected);
            }
        }
        RoundOne seat{root / "frames", chain, zero.hash, own};
        fs::create_directory(seat.directory);
        CHECK(seat.initialize({}));
        ProfileVoter leader(seat, genesis);
        leader.share_executions(4, true);
        auto list = transfers(0, 60);
        auto block = leader.build_block(view, proof, now + 8, list, sign);
        CHECK(block && block_header(*block)->tx_root == frame_root(list, 1));
        const auto sig = proposal(*block, view);
        CHECK(!plain.reserve(*block, view, view, proof, sig, now + 8));
        ProfileVoter reader(seat, genesis);
        reader.share_executions(2, true);
        CHECK(reader.reserve(*block, view, view, proof, sig, now + 8));
    }
    // One round of both voters. Each result must be the same.
    auto round = [&](std::vector<Data> list) -> bool {
        now += 8;
        auto a = plain.build_block(view, proof, now, list, sign);
        auto b = shared.build_block(view, proof, now, list, sign);
        if (!a || a != b) return false;
        const auto hash = block_header(*a)->hash;
        const auto signature = proposal(*a, view);
        auto x = plain.reserve(*a, view, view, proof, signature, now);
        auto y = shared.reserve(*a, view, view, proof, signature, now);
        if (!x || x != y || x != trusting.reserve(*a, view, view, proof, signature, now)) return false;
        auto packet = only_header(*a);
        if (headers.reserve(*a, view, view, proof, signature, now) ||
            headers.reserve(packet, view, view, proof, sign(Data(88)), now) ||
            headers.reserve(packet, view, view, proof, signature, now) != x) return false;
        const auto prepare = certificate(VotePhase::prepare, hash, view), commit = certificate(VotePhase::commit, hash, view);
        RoundOne::ReplayCheck checked;
        checked.pin(shared_seat);
        if (!checked.current()) return false;
        x = plain.reserve_commit(view, prepare, *a);
        y = shared.reserve_commit(view, prepare, *a);
        if (!x || x != y || x != trusting.reserve_commit(view, prepare, *a)) return false;
        if (checked.current()) return false; // New lock.
        checked.pin(shared_seat);
        if (!checked.current()) return false;
        checked.view = view;
        checked.hash = hash;
        checked.body = std::make_shared<const Data>(*a);
        checked.prepare = prepare;
        auto seat = shared_seat;
        seat.import_block = [&](Bytes raw) { return block_header(raw)->hash; };
        checked.prepare.back() ^= 1;
        if (seat.decide(commit, keys, &checked) || !checked.prepare.empty()) return false;
        checked.prepare = prepare;
        auto invalid = commit;
        invalid.back() ^= 1;
        if (seat.decide(invalid, keys, &checked) || checked.prepare.empty()) return false;
        if (headers.reserve_commit(view, prepare, packet) != x ||
            headers.enter_commit(view, commit, packet) != view + 1) return false;
        if (trusting.enter_commit(view, commit, *a) != view + 1) return false;
        if (plain.enter_commit(view, commit, *a) != view + 1 || shared.enter_commit(view, commit, *a) != view + 1) return false;
        if (checked.current()) return false; // New tip.
        const auto height = block_header(*a)->number;
        checked.pin_tip(shared_seat, height);
        if (!checked.current()) return false;
        const auto decision = shared_seat.directory / ("decision-" + std::to_string(height));
        auto size = fs::file_size(decision);
        std::ofstream(decision, std::ios::app).put('x');
        if (checked.current()) return false;
        fs::resize_file(decision, size);
        proof = commit;
        last = *a;
        ++view;
        return true;
    };
    CHECK(round({}));
    CHECK(round(transfers(0, 60)));
    // Contracts take the other way through the VM: init code that stores a word and returns nothing.
    auto mixed = transfers(1, 61);
    // Before and after it: one new account paid twice, a sender that pays itself, and one that pays a later sender.
    auto account = [&](unsigned char i) {
        return recover_sender(*decode_transaction(transaction(i, 0, Address{8}, 21'000), chain, 30'000'000)).value();
    };
    for (unsigned char i : {1, 21}) {
        mixed[i] = transaction(i, 1, Address{90, i}, 300'000);
        mixed[i + 1] = transaction(i + 1, 1, Address{90, i}, 300'000);
        mixed[i + 2] = transaction(i + 2, 1, account(i + 2), 300'000);
        mixed[i + 3] = transaction(i + 3, 1, account(i + 5), 300'000);
    }
    mixed.insert(mixed.begin() + 20, transaction(0, 2, {}, 500'000, Data{0x60, 0x07, 0x5f, 0x55}));
    CHECK(round(mixed));
    // Build, both votes and the decision ran each block once. Only the first one runs again on the state that the
    // first decision leaves.
    CHECK(shared.execution_count().blocks == 4);
    CHECK(shared.execution_count().reused >= 9);

    // What a voter without execution has checked for its Vote serves its CommitVote and the decision. In every case the
    // answers and all files are those of a voter that checks each time.
    {
        auto list = transfers(2, 62);
        list.erase(list.begin()); // The first sender has used this nonce.
        const auto block = plain.build_block(view, proof, now + 8, list, sign).value(),
                   rival = plain.build_block(view, proof, now + 8, {}, sign).value();
        const auto hash = block_header(block)->hash;
        auto forged = block;
        forged[forged.size() - 60] ^= 1;
        CHECK(rival != block && forged != block && block_header(forged)->hash == hash);
        auto bare = [&](unsigned char kind, const Hash& id, Bytes qc, uint64_t at, Bytes signature = {}) {
            Data out(13);
            auto field = [&](Bytes bytes) {
                for (int i = 0; i < 4; ++i) out.push_back(bytes.size() >> (8 * i));
                append(out, bytes);
            };
            out[0] = kind;
            out[5] = at;
            field(id);
            field(qc);
            if (kind == 1) {
                append(out, Data(4)); // The leader's index.
                field(signature);
                field({});
                field(Hash{});
            }
            out[1] = out.size() - 5;
            out[2] = (out.size() - 5) >> 8;
            return out;
        };
        using Seat = std::unique_ptr<ProfileVoter>;
        struct Step { std::function<std::string(Seat&)> run; bool reused{}; };
        const RoundOne* node = nullptr;
        auto fresh = [&] {
            auto voter = std::make_unique<ProfileVoter>(*node, genesis);
            voter->vote_unexecuted(2);
            return voter;
        };
        // Without a body the voter asks for it, or takes the one that it got for the proposal.
        auto deliver = [&](Data message, const Data& body, bool reused = false) {
            return Step{[&, message, body](Seat& voter) {
                const auto result = voter->handle_consensus(message, body, view, now + 8, sign, [&](const Hash& id) { return id == hash ? block : rival; });
                return result ? std::to_string(result->view) + ' ' + hex(result->vote) : "refused";
            }, reused};
        };
        auto propose = [&](const Data& body) { return deliver(bare(1, block_header(body)->hash, proof, view, proposal(body, view)), body); };
        const auto prepare = certificate(VotePhase::prepare, hash, view), commit = certificate(VotePhase::commit, hash, view);
        auto prepared = [&](bool reused, const Data& body) { return deliver(bare(4, hash, prepare, view), body, reused); };
        auto decide = [&](bool reused, const Data& body) { return deliver(bare(7, hash, commit, view), body, reused); };
        auto damaged = commit;
        damaged.back() ^= 1;
        const Step timeout{[&](Seat& voter) { return hex(voter->reserve_timeout(view).value().message); }},
            restart{[&](Seat& voter) { voter = fresh(); return std::string("again"); }},
            outside{[&](Seat&) { return hex(fresh()->reserve_timeout(view).value().message); }};
        auto failing = [&](Step step) {
            return Step{[step](Seat& voter) {
                setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1);
                auto text = step.run(voter);
                unsetenv("N42_TEST_FAIL_DIR_SYNC");
                return text;
            }, step.reused};
        };
        const auto first = propose(block);
        const std::vector<std::vector<Step>> cases{
            {first, prepared(true, block), decide(true, block)},
            {deliver(bare(1, hash, proof, view, proposal(block, view)), {}),
             deliver(bare(1, block_header(rival)->hash, proof, view, proposal(rival, view)), {}), prepared(false, {}), decide(false, {})},
            {deliver(bare(1, hash, proof, view, proposal(block, view)), {}), prepared(true, {}), decide(true, {})},
            {deliver(bare(1, hash, proof, view, proposal(block, view)), {}), restart, prepared(false, {}), decide(false, {})},
            {first, prepared(false, forged), prepared(false, block), decide(false, forged), decide(false, block)},
            {first, prepared(true, block), decide(false, forged), decide(false, block)},
            {first, propose(rival), prepared(false, block), decide(false, block)},
            {first, first, prepared(false, block), decide(false, block)},
            {first, timeout, prepared(false, block), decide(false, block)},
            {first, prepared(true, block), timeout, decide(false, block)},
            {first, outside, prepared(false, block), decide(false, block)}, // Its record changes behind its back.
            {first, prepared(true, block), outside, decide(false, block)},
            {first, decide(false, block), prepared(false, block)}, // The view ends before its CommitVote.
            {first, restart, prepared(false, block), decide(false, block)},
            {first, prepared(true, block), restart, decide(false, block)},
            {first, prepared(true, block), deliver(bare(7, hash, damaged, view), block), decide(true, block)},
            {first, failing(prepared(true, block)), prepared(false, block), decide(false, block)},
            {first, prepared(true, block), failing(decide(true, block)), decide(false, block)}};
        auto files = [](const fs::path& dir) {
            std::map<std::string, std::string> all;
            for (const auto& entry : fs::directory_iterator(dir)) {
                std::ifstream in(entry.path(), std::ios::binary);
                all[entry.path().filename().string()] = std::string(std::istreambuf_iterator<char>(in), {});
            }
            return all;
        };
        // A leader proposes the block again in a later view, with its own copy of it and then with that of the caller.
        {
            const RoundOne seat{root / "again", chain, zero.hash, own};
            fs::copy(trusting_seat.directory, seat.directory);
            ProfileVoter leader(seat, genesis);
            leader.share_executions(2);
            int ends[2];
            CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, ends));
            PeerSocket link(ends[0], zero.hash), member(ends[1], zero.hash);
            NoiseIdentity caller, receiver;
            auto joined = std::async(std::launch::async, [&] { return link.noise(caller.public_key(), receiver, true) && link.subscribe(1); });
            CHECK(member.noise(receiver.public_key(), caller) && member.subscribe(1) && joined.get());
            for (uint64_t at : {view, view + 1}) {
                auto copy = std::make_unique<Data>(block);
                CHECK(leader.propose_peers(std::array{std::ref(link)}, *copy, at, proof, now + 8, sign));
                copy.reset();
                CHECK(leader.reserve_commit(at, certificate(VotePhase::prepare, hash, at), block));
            }
            for (int end : ends) close(end);
        }
        for (size_t n = 0; n < cases.size(); ++n) {
            std::array<std::vector<std::string>, 2> answers;
            std::array<std::vector<std::map<std::string, std::string>>, 2> disks;
            std::array<std::vector<size_t>, 2> lookups; // A full check looks its block up again.
            for (bool keeps : {false, true}) {
                const RoundOne seat{root / ("round-" + std::to_string(n) + (keeps ? "-kept" : "-full")), chain, zero.hash, own};
                fs::copy(trusting_seat.directory, seat.directory);
                node = &seat;
                if (keeps) CHECK(!setenv("N42_REUSE_REPLAY", "1", 1));
                auto voter = fresh();
                for (const auto& step : cases[n]) {
                    const auto before = voter->execution_count().borrowed;
                    answers[keeps].push_back(step.run(voter));
                    disks[keeps].push_back(files(seat.directory));
                    const auto after = voter->execution_count().borrowed;
                    lookups[keeps].push_back(after < before ? 0 : after - before); // A restart begins at zero.
                }
                CHECK(!unsetenv("N42_REUSE_REPLAY"));
            }
            for (size_t i = 0; i < cases[n].size(); ++i) {
                const bool reused = cases[n][i].reused;
                if (answers[0][i] == answers[1][i] && disks[0][i] == disks[1][i] && lookups[1][i] == (reused ? 0 : lookups[0][i]) &&
                    (!reused || lookups[0][i])) continue;
                std::cerr << "Case " << n << " step " << i + 1 << ' ' << answers[0][i].substr(0, 40) << " | " << answers[1][i].substr(0, 40)
                          << (disks[0][i] == disks[1][i] ? "" : ", files differ") << ", lookups " << lookups[0][i] << ' ' << lookups[1][i] << '\n';
                CHECK(false);
            }
        }
    }

    // Another branch at the same height: its state must not be that of the block that it replaces.
    now += 8;
    std::vector<Data> only{transaction(1, 2, Address{70}, 300'000)};
    auto lost = shared.build_block(view, proof, now, only, sign);
    CHECK(lost && lost == plain.build_block(view, proof, now, only, sign));
    CHECK(shared.reserve(*lost, view, view, proof, proposal(*lost, view), now) ==
          plain.reserve(*lost, view, view, proof, proposal(*lost, view), now));
    CHECK(shared.execution_count().borrowed > 0);
    // Neither a short span nor another complete transaction list can borrow the checked execution.
    const auto proof_lost = certificate(VotePhase::prepare, block_header(*lost)->hash, view);
    CHECK(!shared.reserve_commit(view, proof_lost, Bytes(*lost).first(lost->size() - 1)));
    auto encoded = Bytes(*lost);
    auto fields = take(encoded, true).value();
    auto other_body = n42::codec::list(take(fields, true).value());
    CHECK(take(fields, true));
    append(other_body, n42::codec::list(rlp(transaction(1, 2, Address{71}, 300'000))));
    append(other_body, fields);
    other_body = n42::codec::list(other_body);
    CHECK(block_header(other_body)->hash == block_header(*lost)->hash);
    CHECK(!shared.reserve_commit(view, proof_lost, other_body));
    // The same header with another body, after the true one ran.
    auto forged = *lost;
    forged[forged.size() - 60] ^= 1;
    CHECK(block_header(forged)->hash == block_header(*lost)->hash);
    {
        RoundOne::ReplayCheck checked;
        checked.pin(shared_seat);
        const auto child = fork();
        if (!child) _exit(checked.current() ? 1 : 0);
        int status{};
        CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFEXITED(status) && !WEXITSTATUS(status));
        checked.view = view;
        checked.body = std::make_shared<const Data>(*lost);
        checked.hash = block_header(*lost)->hash;
        CHECK(checked.matches(view, checked.hash, Data(*lost)));
        CHECK(!checked.matches(view, checked.hash, forged));
        CHECK(!checked.matches(view, {}, *lost));
        CHECK(!checked.matches(view + 1, checked.hash, *lost));
        const auto record = shared_seat.directory / "round1";
        fs::copy_file(record, root / "replacement");
        fs::rename(root / "replacement", record);
        CHECK(!checked.current()); // Even a rewrite of the same record invalidates it.
        RoundOne failed{root / "failed-round", chain, zero.hash, own};
        fs::create_directory(failed.directory);
        CHECK(failed.initialize({}));
        checked.pin(failed);
        CHECK(checked.current() && ProfileVoter(failed, genesis).reserve_timeout(1));
        CHECK(!checked.current());
    }
    CHECK(!shared.reserve_commit(view, certificate(VotePhase::prepare, block_header(*lost)->hash, view), forged));
    CHECK(!plain.reserve_commit(view, certificate(VotePhase::prepare, block_header(*lost)->hash, view), forged));
    ++view;
    auto after_lost = transfers(2, 62);
    after_lost.erase(after_lost.begin()); // The first sender has used this nonce.
    CHECK(round(after_lost));
    CHECK(round({transaction(0, 3, Address{71}, 300'000)}));

    // Wrong results in a header are refused by both.
    {
        auto child = shared.build_block(view, proof, now + 8, {}, sign);
        CHECK(child);
        auto header = block_header(*child).value();
        auto at = std::ranges::search(*child, header.state_root).begin();
        CHECK(at != child->end());
        *at ^= 1;
        const auto changed = proposal(*child, view);
        CHECK(!shared.reserve(*child, view, view, proof, changed, now + 8));
        CHECK(!plain.reserve(*child, view, view, proof, changed, now + 8));
    }

    // Without execution everything else of a block still counts. Each changed block gets a good seal and signature.
    {
        now += 8;
        const auto good = plain.build_block(view, proof, now, transfers(3, 64), sign);
        CHECK(!good); // The first sender is one nonce ahead.
        auto list = transfers(3, 64);
        list.erase(list.begin());
        const auto block = plain.build_block(view, proof, now, list, sign).value();
        const auto header = block_header(block).value();
        auto seal = [&](Data changed) {
            const auto h = block_header(changed).value();
            auto at = std::ranges::search(changed, Bytes(h.extra).last(96)).begin();
            std::ranges::copy(sign(h.seal_hash), at);
            return changed;
        };
        CHECK(seal(block) == block);
        auto votes = [&](const ProfileVoter& voter, const Data& changed) {
            return voter.reserve(changed, view, view, proof, proposal(changed, view), now).has_value();
        };
        auto change = [&](Bytes field, size_t byte) {
            auto changed = block;
            auto at = std::ranges::search(changed, field).begin();
            at[byte] ^= 1;
            return changed;
        };
        const auto fields = [&] {
            Bytes rest = block, outer = take(rest, true).value(), inner = take(outer, true).value();
            std::vector<Bytes> list;
            while (!inner.empty()) {
                const auto begin = inner.data();
                (void)take(inner, inner.front() >= 0xc0).value();
                list.emplace_back(begin, inner.data());
            }
            return list;
        }();
        // Parent, maker, transactions root, number, gas limit, time, justifying certificate, base fee.
        for (auto [field, byte] : {std::pair{0, 5}, {2, 5}, {4, 5}, {8, 0}, {9, 3}, {11, 4}, {12, 80}, {15, 1}}) {
            auto changed = block;
            changed[fields[field].data() - block.data() + byte] ^= 1;
            if (field == 8) changed[fields[22].data() - block.data()] ^= 1; // The slot repeats the number.
            CHECK(!votes(trusting, seal(changed)));
            if (field != 4) CHECK(!votes(headers, only_header(seal(changed))));
        }
        CHECK(!votes(trusting, change(Bytes(header.extra).last(96), 50))); // The seal.
        auto forged = block;
        forged[forged.size() - 60] ^= 1;
        CHECK(!votes(trusting, forged)); // The body.
        CHECK(!trusting.reserve(block, view, view, certificate(VotePhase::commit, header.hash, view - 1),
                                proposal(block, view), now));
        CHECK(!trusting.reserve(block, view, view, proof, sign(Data(88)), now));
        // It neither builds nor proposes, and a wrong result is what it can't see.
        CHECK(!trusting.build_block(view, proof, now, {}, sign));
        CHECK(!headers.build_block(view, proof, now, {}, sign));
        CHECK(!votes(headers, only_header(change(Bytes(header.extra).last(96), 50))));
        CHECK(!bodies(header_seat.directory) && !ProfileVoter(header_seat, genesis).recover());
        ProfileVoter reopened(header_seat, genesis);
        reopened.vote_header(1);
        CHECK(reopened.recover()->block == block_header(last)->hash);
        const auto wrong = seal(change(header.state_root, 0));
        CHECK(!votes(plain, wrong) && !votes(shared, wrong));
        CHECK(votes(trusting, wrong) && !votes(trusting, block));
        CHECK(!trusting.execution_count().blocks && !fs::exists(trusting_seat.directory / "confirmed.chk"));
        // It goes on after a restart. Without the switch the same directory is executed from the genesis.
        ProfileVoter again(trusting_seat, genesis);
        again.vote_unexecuted(1);
        CHECK(again.recover()->block == block_header(last)->hash && !votes(again, block));
        CHECK(ProfileVoter(trusting_seat, genesis).recover()->block == block_header(last)->hash);
        // Its catch-up makes the checks of its votes: no senders, but the transactions root. A seat that executes wants the senders.
        auto unsigned_list = list;
        std::fill_n(unsigned_list.back().end() - 65, 32, 0xff); // No signature has this value.
        auto unsigned_block = block;
        std::ranges::copy(unsigned_list.back(), std::ranges::search(unsigned_block, list.back()).begin());
        const auto rootless = seal(unsigned_block);
        std::ranges::copy(transaction_root(unsigned_list), unsigned_block.begin() + (fields[4].data() - block.data()) + 1);
        unsigned_block = seal(unsigned_block);
        unsigned trial = 0;
        for (const auto& [head, trusted, taken] : {std::tuple{block, true, true}, {block, false, true}, {unsigned_block, true, true},
                                                   {unsigned_block, false, false}, {rootless, true, false}}) {
            RoundOne seat{root / ("late-" + std::to_string(++trial)), chain, zero.hash, own};
            CHECK(fs::create_directory(seat.directory) && seat.initialize({}));
            ProfileVoter late(seat, genesis);
            if (trusted) late.vote_unexecuted(2);
            int fd[2];
            CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
            PeerSocket source(fd[0], zero.hash), target(fd[1], zero.hash);
            NoiseIdentity caller, receiver;
            plain.serve(source);
            const auto id = block_header(head)->hash;
            const auto number = block_header(head)->number;
            source.lookup = [&, lookup = source.lookup](uint64_t n, const Hash* hash) { return n == number ? head : lookup(n, hash); };
            source.view_proof = [&](uint64_t) { return ViewProof{2, certificate(VotePhase::commit, id, view)}; };
            std::thread serving([&] {
                std::array one{std::ref(source)};
                if (source.noise(caller.public_key(), receiver, true) && source.subscribe(1)) PeerSocket::next_from(one, zero.hash, {});
            });
            uint32_t stream = 5;
            const bool caught = target.noise(receiver.public_key(), caller) && late.catch_up(target, stream, number);
            shutdown(fd[1], SHUT_RDWR);
            serving.join();
            for (int s : fd) close(s);
            CHECK(caught == taken && seat.height() == (taken ? number : 0));
        }
        // It asks several peers at once. What one of them refuses comes from another, and a wrong block costs only time.
        for (int fault : {0, 1, 2, 3}) { // Nothing, a refusal, another block, and a proposer that is read and not asked.
            RoundOne seat{root / ("several-" + std::to_string(fault)), chain, zero.hash, own};
            CHECK(fs::create_directory(seat.directory) && seat.initialize({}));
            ProfileVoter late(seat, genesis);
            late.vote_unexecuted(2);
            if (fault < 2) late.range_limit = 1; // The peers wait until blocks are saved.
            const auto number = block_header(block)->number;
            CHECK(number >= 4);
            std::atomic<unsigned> asked{}, faults{};
            const unsigned able = fault == 3 ? 2 : 3;
            auto frames = fault == 3 ? std::make_shared<FrameInbox>(3) : nullptr;
            std::vector<std::unique_ptr<PeerSocket>> sources, targets;
            std::vector<std::thread> serving;
            std::array<NoiseIdentity, 3> callers;
            NoiseIdentity receiver;
            std::vector<ProfileVoter::Source> heights;
            std::vector<int> open;
            bool linked = true;
            for (size_t i = 0; i < 3; ++i) {
                int fd[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
                timeval timeout{3, 0};
                for (int s : fd) {
                    CHECK(!setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
                    CHECK(!setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout));
                    open.push_back(s);
                }
                auto& source = *sources.emplace_back(std::make_unique<PeerSocket>(fd[0], zero.hash));
                auto& target = *targets.emplace_back(std::make_unique<PeerSocket>(fd[1], zero.hash));
                target.route = i;
                target.frame_inbox = frames;
                plain.serve(source);
                source.committed_height = {}; // Everything comes by lookup.
                source.view_proof = [&](uint64_t) { return ViewProof{2, certificate(VotePhase::commit, block_header(block)->hash, view)}; };
                source.lookup = [&, i, lookup = source.lookup](uint64_t n, const Hash* hash) {
                    // Nobody answers before all have been asked.
                    ++asked;
                    for (int wait = 0; wait < 200 && asked < able; ++wait) std::this_thread::sleep_for(std::chrono::milliseconds(10));
                    if (!hash && i == (fault == 3 ? 0 : 1) && fault) {
                        ++faults;
                        return fault == 1 ? Data{} : lookup(n == 1 ? 2 : 1, hash);
                    }
                    return n == number ? block : lookup(n, hash);
                };
                serving.emplace_back([&, i] {
                    std::array one{std::ref(source)};
                    if (!source.noise(receiver.public_key(), callers[i], true) || !source.subscribe(1)) return;
                    for (int n = 0; n < 20 && fault == 3 && !i; ++n) source.publish_vote(Data(1000, n + 1));
                    PeerSocket::next_from(one, zero.hash, {});
                });
                linked &= target.noise(callers[i].public_key(), receiver);
                heights.push_back({&target, number});
            }
            uint32_t stream = 5;
            const auto start = std::chrono::steady_clock::now();
            // The last block comes with the proof of the head, once the heights have been asked again.
            const bool caught = linked && late.catch_up(heights, stream) && late.catch_up(heights, stream);
            const auto took = std::chrono::steady_clock::now() - start;
            int unread = -1;
            CHECK(fault != 3 || (!ioctl(open[1], FIONREAD, &unread) && !unread && !frames->newest_first));
            for (int s : open) shutdown(s, SHUT_RDWR);
            for (auto& t : serving) t.join();
            for (int s : open) close(s);
            CHECK(caught && seat.height() == number && took < std::chrono::milliseconds(1500));
            CHECK(bool(faults) == (fault == 1 || fault == 2));
        }
        now -= 8;
    }

    // The bytes of the five decided blocks stand once. The lost one was never locked.
    // A returning header voter asks for headers only, including the range that it missed.
    {
        RoundOne seat{root / "headers-late", chain, zero.hash, own};
        fs::create_directory(seat.directory);
        CHECK(seat.initialize({}));
        ProfileVoter late(seat, genesis);
        late.vote_header(1);
        int fd[2];
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
        timeval timeout{3, 0};
        for (int s : fd) {
            CHECK(!setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
            CHECK(!setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout));
        }
        NoiseIdentity caller, receiver;
        PeerSocket source(fd[0], zero.hash), target(fd[1], zero.hash);
        plain.serve(source);
        late.serve(target);
        CHECK(!setenv("N42_PUSH_HEADER", "1", 1));
        auto lookup = source.lookup_header;
        unsigned requests = 0;
        source.lookup_header = [&](uint64_t n, const Hash* hash) {
            if (hash) ++requests;
            return lookup(n, hash);
        };
        auto changed = only_header(last);
        changed.back() ^= 1;
        unsigned bodies_requested = 0;
        source.lookup = [&](uint64_t, const Hash*) { ++bodies_requested; return Data{}; };
        auto serving = std::async(std::launch::async, [&] {
            if (!source.noise(caller.public_key(), receiver, true) || !source.subscribe(1, false, chain)) return false;
            if (!source.next_publication(zero.hash)) return false;
            const Data unreadable{0xc1, 0xc0};
            for (Bytes block : {Bytes{}, Bytes(*lost), Bytes(changed), Bytes(last), Bytes(unreadable)})
                if (!source.publish_vote(Data{1}, false, block)) return false;
            return source.next_publication(zero.hash).has_value();
        });
        CHECK(target.noise(receiver.public_key(), caller) && target.subscribe(1, false, chain));
        CHECK(target.publish_vote(Data{1}));
        // Missing, stale and changed headers require lookup. An unreadable push leaves the exact header in place.
        for (unsigned i = 0; i < 5; ++i) {
            CHECK(target.next_publication(zero.hash));
            CHECK(target.proposal_block(3 + 2 * i, block_header(last)->hash) == only_header(last));
        }
        uint32_t stream = 11;
        CHECK(late.catch_up(target, stream, block_header(last)->number));
        CHECK(target.publish_vote(Data{1}) && serving.get() && !bodies_requested && requests == 3);
        CHECK(!unsetenv("N42_PUSH_HEADER"));
        ProfileVoter restarted(seat, genesis);
        restarted.vote_header(1);
        CHECK(!bodies(seat.directory) && restarted.recover()->block == block_header(last)->hash);
        for (int s : fd) close(s);
    }
    CHECK(bodies(shared_seat.directory) == 5 && !bodies(plain_seat.directory));
    CHECK(fs::file_size(shared_seat.directory / "decision-2") < 1000 && fs::file_size(shared_seat.directory / "round1") < 1000);

    // Both forms are read with and without the switch, and a restart goes on.
    CHECK(ProfileVoter(shared_seat, genesis).recover()->block == block_header(last)->hash);
    {
        fs::copy(plain_seat.directory, root / "old");
        ProfileVoter voter(RoundOne{root / "old", chain, zero.hash, own}, genesis);
        voter.share_executions(2);
        CHECK(voter.recover()->block == block_header(last)->hash);
        now += 8;
        auto block = voter.build_block(view, proof, now, transfers(3, 63), sign);
        CHECK(!block); // The first sender is one nonce ahead.
        block = voter.build_block(view, proof, now, {}, sign);
        CHECK(block && voter.reserve(*block, view, view, proof, proposal(*block, view), now));
        now -= 8;
    }

    // Read a multi-piece lock without the writer's cache, including a legacy whole-body name.
    {
        const auto dir = root / "pieces";
        RoundOne seat{dir, chain, zero.hash, own};
        CHECK(fs::create_directory(dir) && seat.initialize({}));
        ProfileVoter node(seat, genesis);
        node.share_executions(4);
        constexpr size_t piece = 1 << 20;
        std::vector<Data> batch;
        for (unsigned i = 0; i < 1200; ++i)
            batch.push_back(transaction(i % senders, i / senders, Address{8}, 200000, Data(1700)));
        auto raw = node.build_block(1, {}, zero.time + 8, batch, sign);
        CHECK(raw && raw->size() > 2 * piece && raw->size() < 3 * piece);
        CHECK(node.reserve(*raw, 1, 1, {}, proposal(*raw, 1), zero.time + 8));
        CHECK(node.reserve_commit(1, certificate(VotePhase::prepare, block_header(*raw)->hash, 1), *raw));
        Data hashes;
        for (auto part : {Bytes(*raw).first(piece), Bytes(*raw).subspan(piece, piece), Bytes(*raw).subspan(2 * piece)})
            append(hashes, keccak(part));
        const auto file = dir / ("body-p1-" + hex(keccak(hashes)).substr(2));
        CHECK(fs::exists(file) && seat.height());
        auto write_file = [](const fs::path& path, const Data& bytes) {
            return save_headers(path, {reinterpret_cast<const char*>(bytes.data()), bytes.size()}) == PublishResult::synced;
        };
        for (size_t pos : {size_t{0}, piece, raw->size() - 1}) {
            (*raw)[pos] ^= 1;
            CHECK(write_file(file, *raw) && !seat.height());
            (*raw)[pos] ^= 1;
        }
        CHECK(write_file(file, *raw));
        fs::resize_file(file, 2 * piece);
        CHECK(!seat.height());
        const auto old = keccak(*raw);
        CHECK(write_file(dir / ("body-" + hex(old).substr(2)), *raw));
        std::ifstream input(dir / "round1", std::ios::binary);
        Data record(std::istreambuf_iterator<char>(input), {});
        CHECK(record.size() > 65 && record.front() == 1);
        record.resize(record.size() - 32);
        record.front() = 0;
        std::ranges::copy(old, record.begin() + 1);
        append(record, keccak(record));
        CHECK(write_file(dir / "round1", record) && seat.height());
    }
    // A crash around the two writes of a commit vote.
    now += 8;
    auto block = plain.build_block(view, proof, now, {}, sign).value();
    const auto hash = block_header(block)->hash;
    CHECK(shared.reserve(block, view, view, proof, proposal(block, view), now));
    const auto prepare = certificate(VotePhase::prepare, hash, view);
    const auto body = "body-" + hex(keccak(block)).substr(2);
    CHECK(!fs::exists(shared_seat.directory / body));
    // A failed early sync cannot populate the cache or authorize a commit vote.
    {
        const auto dir = root / "early";
        fs::copy(shared_seat.directory, dir);
        RoundOne seat{dir, chain, zero.hash, own};
        seat.bodies = std::make_shared<RoundOne::Bodies>();
        ProfileVoter voter(seat, genesis);
        voter.share_executions(1);
        setenv("N42_TEST_FAIL_DIR_SYNC", body.c_str(), 1);
        CHECK(!seat.sync_body(block) && !voter.reserve_commit(view, prepare, block));
        unsetenv("N42_TEST_FAIL_DIR_SYNC");
        CHECK(seat.sync_body(block) && fs::file_size(dir / body) == block.size());
        const Bytes cached = *seat.bodies->synced.back().second;
        const auto prefix = cached.first(cached.size() - 1);
        const auto partial = "body-" + hex(keccak(prefix)).substr(2);
        setenv("N42_TEST_FAIL_DIR_SYNC", partial.c_str(), 1);
        CHECK(seat.sync_body(cached) && !seat.sync_body(prefix)); // Same pointer, different length.
        setenv("N42_TEST_FAIL_DIR_SYNC", body.c_str(), 1);
        // Saving a vote for a synced body must not wait for another body's file sync.
        const auto other = "body-" + hex(keccak(*lost)).substr(2);
        const auto hold = dir / (other + ".hold");
        std::ofstream(hold).close();
        CHECK(!setenv("N42_TEST_HOLD_WRITE", other.c_str(), 1));
        auto write = [&] { return seat.sync_body(*lost); };
        auto first = std::async(std::launch::async, write);
        auto writing = [&] {
            return std::ranges::any_of(fs::directory_iterator(dir), [&](const auto& entry) {
                return entry.path() != hold && entry.path().filename().string().starts_with(other + ".");
            });
        };
        for (int i = 0; i < 2000 && !writing(); ++i) usleep(1000);
        const bool held = writing();
        auto second = std::async(std::launch::async, write);
        auto vote = std::async(std::launch::async, [&] { return voter.reserve_commit(view, prepare, block); });
        const auto ready = vote.wait_for(std::chrono::seconds(2));
        fs::remove(hold);
        CHECK(first.get() && second.get() && vote.get());
        unsetenv("N42_TEST_HOLD_WRITE");
        CHECK(held && ready == std::future_status::ready);
        CHECK(std::ranges::count(seat.bodies->synced, keccak(*lost), &std::pair<Hash, std::shared_ptr<const Data>>::first) == 1);
        unsetenv("N42_TEST_FAIL_DIR_SYNC");
        CHECK(ProfileVoter(seat, genesis).recover());
    }
    // The decision and tip are durable. Kill before the parent history can be queued.
    {
        const auto dir = root / "history-crash";
        fs::copy(shared_seat.directory, dir);
        RoundOne seat{dir, chain, zero.hash, own};
        const auto commit = certificate(VotePhase::commit, hash, view);
        const auto child = fork();
        if (!child) {
            ProfileVoter voter(seat, genesis);
            voter.share_executions(2);
            voter.keep_history(std::make_shared<History>(root / "cut-history"));
            if (!voter.reserve_commit(view, prepare, block)) _exit(1);
            journal_fault = JournalFault::synced;
            journal_write = 2;
            voter.enter_commit(view, commit, block);
            _exit(2);
        }
        int status{};
        CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFSIGNALED(status) && WTERMSIG(status) == SIGKILL);
        CHECK(seat.height() == block_header(block)->number && fs::file_size(root / "cut-history") == 0);
        ProfileVoter restart(seat, genesis);
        restart.share_executions(2);
        restart.keep_history(std::make_shared<History>(root / "rebuilt"));
        const auto tip = restart.recover();
        CHECK(tip && tip->block == hash);
        restart.keep_history({});
        const auto first = History::before(root / "rebuilt", account(1), 1);
        const auto second = History::before(root / "rebuilt", account(1), 3);
        CHECK(first && first->nonce == 0 && second && second->nonce == 1);
    }
    // Interrupt replacement of the height-one snapshot, then replay to the same certified tip.
    for (bool renamed : {false, true}) {
        const auto dir = root / (renamed ? "saved" : "saving");
        fs::copy(shared_seat.directory, dir);
        RoundOne seat{dir, chain, zero.hash, own};
        const auto path = dir / "confirmed.chk";
        ReplayVM initial(genesis, false, true);
        CHECK(save_validator_state(path, 1, initial.accounts, initial.state));
        const auto child = fork();
        if (!child) {
            rlimit small{300, 300};
            if (renamed) setenv("N42_TEST_KILL_AFTER_RENAME", "confirmed.chk", 1);
            else setrlimit(RLIMIT_FSIZE, &small);
            ProfileVoter(seat, genesis).recover();
            _exit(1);
        }
        int status{};
        CHECK(child > 0 && waitpid(child, &status, 0) == child && WIFSIGNALED(status));
        CHECK(WTERMSIG(status) == (renamed ? SIGKILL : SIGXFSZ));
        const auto tip = block_header(last).value();
        auto matches = [&](uint64_t height, const Hash& expected) {
            uint64_t saved{};
            bool compact{};
            auto state = read_validator_state(path, saved, compact);
            return state && compact && saved == height && state->tree.root() == expected;
        };
        CHECK(renamed ? matches(tip.number, tip.state_root) : matches(1, initial.state.root()));
        CHECK(ProfileVoter(seat, genesis).recover().value().block == tip.hash);
        CHECK(seat.height() == tip.number && matches(tip.number, tip.state_root));
    }
    for (bool after_body : {false, true}) {
        const auto dir = root / (after_body ? "between" : "before");
        fs::copy(shared_seat.directory, dir);
        RoundOne seat{dir, chain, zero.hash, own};
        const auto child = fork();
        if (!child) {
            rlimit none{};
            setrlimit(RLIMIT_CORE, &none);
            rlimit small{300, 300}; // Too small for a body, so the first write kills the process.
            if (after_body) setenv("N42_TEST_KILL_AFTER_RENAME", body.c_str(), 1);
            else setrlimit(RLIMIT_FSIZE, &small);
            ProfileVoter voter(seat, genesis);
            voter.share_executions(1);
            _exit(voter.reserve_commit(view, prepare, block) ? 1 : 2);
        }
        int status = 0;
        CHECK(waitpid(child, &status, 0) == child && WIFSIGNALED(status));
        CHECK(WTERMSIG(status) == (after_body ? SIGKILL : SIGXFSZ));
        CHECK(fs::exists(dir / body) == after_body);
        CHECK(fs::file_size(dir / "round1") == fs::file_size(shared_seat.directory / "round1"));
        // Nothing went out, so the vote is still free, and a damaged leftover isn't trusted.
        if (after_body) fs::resize_file(dir / body, 10);
        ProfileVoter voter(seat, genesis);
        voter.share_executions(1);
        CHECK(voter.recover()->block == block_header(last)->hash);
        CHECK(voter.reserve_commit(view, prepare, block));
        CHECK(fs::file_size(dir / body) == block.size());
        CHECK(ProfileVoter(seat, genesis).recover());
        // A record without its body, or with another one, refuses the start.
        auto wrong = block;
        wrong.back() ^= 1;
        std::ofstream(dir / body, std::ios::binary).write(reinterpret_cast<const char*>(wrong.data()), wrong.size());
        CHECK(!ProfileVoter(seat, genesis).recover());
        fs::remove(dir / body);
        ProfileVoter without(seat, genesis);
        without.share_executions(1);
        CHECK(!without.recover() && !without.reserve_timeout(view) && !seat.height());
    }

    // Blocks from the feed, and the history of their accounts.
    {
        fs::copy(plain_seat.directory, root / "fed");
        ProfileVoter voter(RoundOne{root / "fed", chain, zero.hash, own}, genesis);
        bool refused = false;
        try { voter.load_from(std::make_shared<Feed>(0, chain, zero.limit, 1, 1), 1); } catch (const std::invalid_argument&) { refused = true; }
        CHECK(refused);
        voter.share_executions(2);
        // Header voters ask for one header a block, and a connection takes eight requests a second.
        auto paced = [&](const char* pace, uint64_t on, bool pushed = false) -> bool {
            CHECK(!setenv("N42_FEED_PACE_MS", pace, 1) && (!pushed || !setenv("N42_PUSH_HEADER", "1", 1)));
            bool taken = false;
            try {
                Feed feed(0, on, zero.limit, 1, 1, true);
                feed.pace();
                const auto start = std::chrono::steady_clock::now();
                feed.pace();
                taken = std::chrono::steady_clock::now() - start >= std::chrono::milliseconds(std::stoi(pace) - 1);
            } catch (const std::invalid_argument&) {}
            CHECK(!unsetenv("N42_FEED_PACE_MS") && !unsetenv("N42_PUSH_HEADER"));
            return taken;
        };
        CHECK(paced("125", chain) && paced("250", chain) && paced("110", chain, true));
        CHECK(!paced("124", chain) && !paced("125", chain + 1) && !paced("0", chain, true) && !paced("12x", chain, true) &&
              !paced("", chain) && !paced("-1", chain, true) && !paced("5000", chain));
        CHECK(!setenv("N42_BATCH_FRAMES", "1", 1));
        auto door = std::make_shared<Feed>(0, chain, zero.limit, 2, 41, true, true);
        CHECK(!unsetenv("N42_BATCH_FRAMES"));
        voter.load_from(door, 41);
        voter.keep_history(std::make_shared<History>(root / "history"));
        {
            // Peers may ask for 8 bodies a second. Faster blocks would leave them without one.
            Feed pace(0, chain, zero.limit, 1, 1);
            const auto start = std::chrono::steady_clock::now();
            for (int i = 0; i < 3; ++i) CHECK(pace.take(1, 1000).raw.empty());
            const auto spent = std::chrono::steady_clock::now() - start;
            CHECK(spent >= std::chrono::milliseconds(300) && spent < std::chrono::seconds(2));
            // An early batch waits for more until the next proposal is due, but not once a decision needs its state.
            auto early = [&] {
                auto least = std::chrono::steady_clock::duration::max();
                for (int i = 0; i < 5; ++i) {
                    pace.pace();
                    const auto start = std::chrono::steady_clock::now();
                    if (!pace.take(1, 1000, true).raw.empty()) return std::chrono::steady_clock::duration::max();
                    least = std::min(least, std::chrono::steady_clock::now() - start);
                }
                return least;
            };
            CHECK(early() >= std::chrono::milliseconds(100));
            pace.hurry(true);
            CHECK(early() < std::chrono::milliseconds(70));
            pace.hurry(false);
            CHECK(early() >= std::chrono::milliseconds(100));
        }
        CHECK(voter.recover()); // Else the first decision only gives the state to compare the next one with.
        const int fd = socket(AF_INET, SOCK_STREAM, 0);
        sockaddr_in address{};
        address.sin_family = AF_INET;
        address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        address.sin_port = htons(door->port());
        const timeval limit{5, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
        CHECK(!connect(fd, reinterpret_cast<sockaddr*>(&address), sizeof address));
        auto give = [&](const std::vector<Data>& list) {
            Data frame(8 + 36);
            for (const auto& raw : list) {
                frame.push_back(raw.size() & 255);
                frame.push_back(raw.size() >> 8);
                append(frame, raw);
            }
            frame.resize(frame.size() + 65);
            const auto length = frame.size() - 8;
            for (int i = 0; i < 4; ++i) frame[i] = length >> (8 * i);
            frame[4] = list.size();
            frame[5] = list.size() >> 8;
            return write(fd, frame.data(), frame.size()) == ssize_t(frame.size());
        };
        auto answers = [&](uint16_t taken, unsigned char refused) {
            std::array<unsigned char, 8> bytes;
            return recv(fd, bytes.data(), bytes.size(), MSG_WAITALL) == 8 &&
                bytes == std::array<unsigned char, 8>{uint8_t(taken), uint8_t(taken >> 8), 0, 0, refused};
        };
        {
            // Two existing recipients, disjoint from all payers, exercise both transfer passes.
            constexpr auto payers = senders - 2;
            const auto first = account(payers), second = account(payers + 1);
            std::vector<Data> full;
            for (size_t i = 0; i < 500; ++i)
                full.push_back(transaction(i % payers, i / payers, first, 21'000));
            std::mt19937 rng(652);
            for (size_t count : {0, 1, 40}) {
                for (size_t i = 0; i < count;) {
                    const size_t n = std::min<size_t>(1 + rng() % 9, count - i);
                    CHECK(give({full.begin() + i, full.begin() + i + n}) && answers(n, 0));
                    i += n;
                }
                CHECK(give({}) && answers(0, 0));
                auto group = door->take(40, 1 << 20);
                auto raw = std::span(full).first(count);
                CHECK(std::ranges::equal(raw, group.raw) && frame_root(raw, 1) == frame_root(group.raw, 2));
                ReplayVM a(genesis), b(genesis);
                auto h = zero;
                ++h.number;
                h.time += 8;
                auto flat = execute_block(a.accounts, a.state, h, chain, a.forks, raw, {});
                auto framed = execute_block(b.accounts, b.state, h, chain, b.forks, group.raw, {}, nullptr, nullptr, nullptr, group.senders, nullptr, 2);
                CHECK(flat && framed && std::ranges::equal(flat->receipts, framed->receipts, [](const Receipt& x, const Receipt& y) {
                    return x.success == y.success && x.cumulative_gas == y.cumulative_gas &&
                        std::ranges::equal(x.logs, y.logs, [](const Log& a, const Log& b) {
                            return a.address == b.address && a.topics == b.topics && a.data == b.data;
                        });
                }));
            }
            CHECK(give(full) && answers(500, 0));
            auto batch = door->take(500, 1 << 20);
            CHECK(batch.raw == full && batch.parts.size() == 1 && keccak(batch.hashes) == frame_root(full, 1));
            std::vector<Data> more;
            for (size_t i = 500; i < 1000; ++i)
                more.push_back(transaction(i % payers, i / payers, second, 21'000));
            CHECK(give(more) && answers(500, 0));
            full.insert(full.end(), more.begin(), more.end());
            uint64_t cursor{};
            CHECK(!door->next_frame(cursor));
            door->give_back(std::move(batch));
            const auto start = std::chrono::steady_clock::now();
            door->pace();
            Feed::Batch old{std::vector<Data>(1500, Data(200, 7)), {std::vector<Signed>(1500)}, {Data(9)}, Data(5)};
            door->reuse(std::move(old)); // Nothing of a former batch may show in the next one.
            auto recovered = door->take(1000, 1 << 20, true);
            for (const auto& part : recovered.parts) {
                auto sent = door->next_frame(cursor);
                CHECK(sent && *sent == part);
            }
            CHECK(!door->next_frame(cursor));
            // A slow route still gets the rest of the batches before the newest, but only three of them.
            uint64_t behind = cursor - 1, stopped = 0;
            auto next_frame = [&](uint64_t& at) { // The feed's own threads can hold its lock for a moment.
                auto sent = door->next_frame(at);
                for (int i = 0; !sent && i < 1000; ++i) {
                    std::this_thread::sleep_for(std::chrono::milliseconds(1));
                    sent = door->next_frame(at);
                }
                return sent;
            };
            door->give_back(std::move(recovered));
            recovered = door->take(1000, 1 << 20, true);
            CHECK(recovered.parts.size() == 2);
            for (size_t i : {1, 0, 1}) {
                auto sent = next_frame(behind);
                CHECK(sent && *sent == recovered.parts[i]);
            }
            CHECK(!door->next_frame(behind));
            // A route that is two blocks late still gets every frame of them.
            for (int i = 0; i < 2; ++i) {
                door->give_back(std::move(recovered));
                recovered = door->take(1000, 1 << 20, true);
            }
            for (uint64_t late = 0, was = 0; late < 8; was = late) CHECK(next_frame(late) && late == was + 1);
            door->give_back(std::move(recovered));
            recovered = door->take(1000, 1 << 20, true);
            // A route that is later than that goes on with the newest batch, which it can still get whole.
            for (size_t i : {0, 1}) {
                auto sent = next_frame(stopped);
                CHECK(sent && *sent == recovered.parts[i] && stopped == cursor + 7 + i);
            }
            const SignedView indexed(recovered.senders);
            CHECK(recovered.raw == full && indexed.size() == 1000);
            for (size_t i = 0; i < 1000; ++i) CHECK(indexed[i].tx.nonce == i / payers && indexed[i].sender == account(i % payers));
            door->pace();
            CHECK(std::chrono::steady_clock::now() - start >= std::chrono::milliseconds(135));
            CHECK(recovered.parts.size() == 2 && recovered.hashes.size() == 64);
            // Osaka can open a recipient with 21,000 gas. The next two frames must run in parallel.
            auto osaka = genesis;
            osaka.at("config").as_object()["amsterdamTime"] = 4102444800ULL;
            CHECK(osaka.at("alloc").as_object().erase(hex(first)));
            ReplayVM vm(osaka);
            auto h = zero;
            ++h.number;
            h.time += 8;
            const auto open = transaction(payers + 1, 0, first, 21'000);
            auto warm = execute_block(vm.accounts, vm.state, h, chain, vm.forks, std::span(&open, 1), {});
            CHECK(warm && warm->receipts.size() == 1 && warm->receipts.front().success);
            ++h.number;
            h.time += 8;
            auto accounts = vm.accounts.fork();
            auto payments = execute_block(accounts, vm.state, h, chain, vm.forks, recovered.raw, {}, nullptr, nullptr, nullptr, indexed, nullptr, 2);
            CHECK(payments && payments->receipts.size() == full.size() && std::ranges::all_of(payments->receipts, &Receipt::success));
            CHECK(payments->parallel_transfers);
            const auto parts = recovered.parts;
            auto hashes = recovered.hashes;
            door->give_back(std::move(recovered));
            RoundOne seat{root / "prepared", chain, zero.hash, own};
            fs::create_directory(seat.directory);
            CHECK(seat.initialize({}));
            ProfileVoter leader(seat, genesis);
            leader.share_executions(2, true);
            RoundOne other{root / "serial", chain, zero.hash, own};
            fs::create_directory(other.directory);
            CHECK(other.initialize({}));
            ProfileVoter serial(other, genesis);
            serial.share_executions(1, true);
            auto expected = serial.build_block(1, {}, zero.time + 8, full, sign);
            CHECK(!setenv("N42_SHARE_SEALED", "1", 1));
            leader.load_from(door, 1000);
            CHECK(!unsetenv("N42_SHARE_SEALED"));
            CHECK(!leader.lead_peers({}, 1, zero.time + 8, {}, sign, 2));
            CHECK(leader.execution_count().shared_seals == 1);
            CHECK(expected && expected == leader.build_block(1, {}, zero.time + 8, {}, sign, ProfileVoter::Batch::contract_pool));
            // The body-only voter checks the frame hashes without handing transactions to execution.
            SharedWork work{2, [](Bytes) { return false; }, {}, true};
            auto check = [&](const Data& block) {
                return verify_local_chain(genesis, zero, std::span(&block, 1), block_header(*expected)->hash,
                    [](const Header&, const Header*, auto raw, auto paid) { return raw.empty() && !paid.empty(); },
                    nullptr, {}, &work, 2);
            };
            CHECK(check(*expected));
            // A missing or corrupt frame cannot change the proposed block.
            auto fields = Bytes(*expected);
            fields = take(fields, true).value();
            const auto header = n42::codec::list(take(fields, true).value());
            auto raw = take(fields, true).value();
            CHECK(take(fields, true)->empty());
            const auto paid = take(fields, true).value();
            const auto id = block_header(*expected)->hash;
            const auto& first_part = parts[0];
            const auto& second_part = parts[1];
            // Send the recovered frames over an encrypted route before naming them.
            {
                using namespace std::chrono_literals;
                int fd[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
                timeval timeout{3, 0};
                for (int s : fd) {
                    CHECK(!setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
                    CHECK(!setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout));
                }
                NoiseIdentity caller, receiver;
                PeerSocket source(fd[0], zero.hash), target(fd[1], zero.hash);
                source.frame_feed = door;
                unsigned lookups = 0;
                source.lookup = [&](uint64_t, const Hash* hash) {
                    ++lookups;
                    return hash && *hash == id ? *expected : Data{};
                };
                target.frame_inbox = std::make_shared<FrameInbox>(1);
                auto listening = std::async(std::launch::async, [&] {
                    if (!target.noise(caller.public_key(), receiver, true) || !target.subscribe(1)) return false;
                    target.deadline = std::chrono::steady_clock::now() + 3s;
                    auto vote = target.next_publication(zero.hash);
                    if (!vote || vote->packet != Data{1} || target.proposal_block(3, id) != *expected) return false;
                    target.frame_inbox = std::make_shared<FrameInbox>(1);
                    if (!target.frame_inbox->accept(0, first_part) ||
                        target.proposal_block(5, id, nullptr, target.deadline, {}, true) != *expected) return false;
                    if (!target.publish_vote(Data{2}) || !target.next_publication(zero.hash)) return false;
                    target.frame_inbox = std::make_shared<FrameInbox>(1); // Without the frames that were still on their way.
                    return target.proposal_block(9, id, nullptr, target.deadline, {}, true) == *expected &&
                           target.publish_vote(Data{4});
                });
                CHECK(source.noise(receiver.public_key(), caller) && source.subscribe(1));
                // The proposal overtakes the frames. The voter waits for them instead of asking for the whole block.
                source.publish_manifest(*expected, hashes);
                CHECK(source.publish_vote(Data{1}));
                source.deadline = std::chrono::steady_clock::now() + 3s;
                auto ack = source.next_publication(zero.hash);
                CHECK(ack && ack->packet == Data{2} && lookups == 0);
                // No retained frames at the proposer. Repair must fall back to the full block.
                source.frame_feed = std::make_shared<Feed>(0, chain, zero.limit, 1, 1);
                CHECK(source.publish_vote(Data{3}));
                ack = source.next_publication(zero.hash);
                CHECK(ack && ack->packet == Data{4} && listening.get() && lookups == 1);
                for (int s : fd) close(s);
            }
            // A voter that waits for the frames of a block goes on serving a range to another peer. A decided block that is
            // damaged ends the range of that peer, and the voter gets its block all the same.
            for (int damage : {0, 1, 2}) {
                using namespace std::chrono_literals;
                int near[2], far[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, near) && !socketpair(AF_UNIX, SOCK_STREAM, 0, far));
                timeval timeout{3, 0};
                for (int s : {near[0], near[1], far[0], far[1]}) {
                    CHECK(!setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
                    CHECK(!setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout));
                }
                PeerSocket leading(near[0], zero.hash), voter(near[1], zero.hash), serving(far[0], zero.hash), late(far[1], zero.hash);
                NoiseIdentity keys[4];
                voter.frame_inbox = std::make_shared<FrameInbox>(2);
                Data old(frame_size, 1); // Its room is still full of older frames.
                for (size_t i = 0; i < 3072; ++i) {
                    old[0] = i % 64 + 1;
                    old[1] = i / 64 + 1;
                    CHECK(voter.frame_inbox->accept(0, old));
                }
                serving.route = 1;
                Data body(300'000, 7);
                std::atomic<int> decided{};
                serving.committed_height = [] { return 3; };
                serving.lookup = [&](uint64_t n, const Hash*) { return damage && n == 2 ? Data{} : body; };
                serving.decided = [&](uint64_t n) { // The last one comes by lookup.
                    ++decided;
                    if (damage == 2) throw std::runtime_error("damaged");
                    return n < 3 && !damage ? body : Data{};
                };
                std::atomic_bool caught{}, before{};
                auto leader = std::async(std::launch::async, [&] {
                    if (!leading.noise(keys[1].public_key(), keys[0]) || !leading.subscribe(1)) return false;
                    leading.frame_feed = door;
                    leading.publish_manifest(*expected, hashes);
                    if (!leading.publish_vote(Data{1})) return false;
                    // Other messages keep the voter waiting for the frames, until the range has arrived.
                    for (int i = 0; i < 40 && !caught; ++i) {
                        std::this_thread::sleep_for(10ms);
                        if (!leading.publish_vote(Data{2})) return false;
                    }
                    before = caught.load();
                    leading.deadline = std::chrono::steady_clock::now() + 3s;
                    return leading.next_publication(zero.hash).has_value();
                });
                auto reader = std::async(std::launch::async, [&] {
                    if (!late.noise(keys[2].public_key(), keys[3]) || !late.subscribe(1)) return false;
                    PeerStream range(late, 5);
                    if (!range.request_range(1, 3)) return false;
                    bool good = range.read_body(zero.hash) == body;
                    if (damage) good = good && range.read_body(zero.hash).empty() && range.was_refused();
                    else for (int i = 0; i < 2; ++i) good = good && range.read_body(zero.hash) == body;
                    caught = true;
                    return good;
                });
                CHECK(voter.noise(keys[0].public_key(), keys[1], true) && voter.subscribe(1));
                CHECK(serving.noise(keys[3].public_key(), keys[2], true) && serving.subscribe(1));
                std::array both{std::ref(voter), std::ref(serving)};
                voter.deadline = std::chrono::steady_clock::now() + 3s;
                CHECK(PeerSocket::next_from(both, zero.hash, {}));
                CHECK(voter.proposal_block(3, id, nullptr, voter.deadline, {}, false, both) == *expected);
                CHECK(voter.publish_vote(Data{3}));
                CHECK(before && !serving.disconnected);
                CHECK(decided == (damage ? 1 : 2)); // The first one is looked up with the request.
                shutdown(far[0], SHUT_RDWR);
                CHECK(leader.get() && reader.get());
                for (int s : {near[0], near[1], far[0], far[1]}) close(s);
            }
            {
                // The link is read while its owner works. A request that comes meanwhile is answered after the work.
                using namespace std::chrono_literals;
                int link[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                timeval timeout{3, 0};
                for (int s : link) CHECK(!setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
                PeerSocket sender(link[0], zero.hash), worker(link[1], zero.hash);
                NoiseIdentity keys[2];
                std::mutex answering;
                std::atomic_bool working{true}, early{};
                worker.lookup = [](uint64_t, const Hash*) { return Data{}; };
                worker.view_proof = [&](uint64_t) {
                    std::lock_guard guard(answering);
                    early = working.load();
                    return ViewProof{2, certificate(VotePhase::commit, id, 7)};
                };
                // The frame lists of a long catch-up are more than the link may hold. All votes among them stay.
                sender.frame_feed = std::make_shared<Feed>(0, chain, zero.limit, 1, 1);
                worker.frame_inbox = std::make_shared<FrameInbox>(1);
                worker.frame_inbox->newest_first = true;
                CHECK(worker.frame_inbox->accept(0, first_part) && worker.frame_inbox->accept(0, second_part));
                std::promise<void> sent;
                auto other = std::async(std::launch::async, [&] {
                    if (!sender.noise(keys[1].public_key(), keys[0]) || !sender.subscribe(1)) return false;
                    bool good = true;
                    for (int i = 0; i < 80; ++i) {
                        if (i == 78) sender.publish_manifest(*expected, hashes);
                        else sender.publish_manifest(list(Data{0xc0, 0xc0, 0xc0, 0xc0}), Data(1024 * 32));
                        if (i % 4 == 0) good = good && sender.publish_vote(Data(1000, i + 1));
                        const PeerSocket::ReadAhead credit(&sender);
                        std::this_thread::sleep_for(3ms);
                    }
                    sent.set_value();
                    return good && !PeerStream(sender, 3).commit_proof().empty();
                });
                CHECK(worker.noise(keys[0].public_key(), keys[1], true) && worker.subscribe(1));
                {
                    const PeerSocket::ReadAhead ahead(&worker, &answering);
                    sent.get_future().wait();
                    std::this_thread::sleep_for(200ms);
                    int unread = -1;
                    CHECK(!ioctl(link[1], FIONREAD, &unread) && !unread);
                    working = false;
                }
                std::array one{std::ref(worker)};
                unsigned votes = 0;
                worker.deadline = std::chrono::steady_clock::now() + 1s;
                while (PeerSocket::next_from(one, zero.hash, {})) ++votes;
                CHECK(votes == 20 && !early && other.get());
                CHECK(worker.proposal_block(3, id) == *expected); // Nobody answers a request for it.
                // A peer that sends half a frame is dropped before the socket's own three seconds are over.
                CHECK(!worker.disconnected && send(link[0], "\1", 2, 0) == 2);
                const auto start = std::chrono::steady_clock::now();
                {
                    const PeerSocket::ReadAhead ahead(&worker, &answering);
                    std::this_thread::sleep_for(50ms);
                }
                CHECK(worker.disconnected && std::chrono::steady_clock::now() - start < 1500ms);
                for (int s : link) close(s);
            }
            {
                // The file of a decided block with one wrong byte is no block, and no exception either.
                RoundOne damaged{root / "damaged", chain, zero.hash, own};
                fs::copy(plain_seat.directory, damaged.directory, fs::copy_options::recursive);
                ProfileVoter keeper(damaged, genesis);
                PeerSocket link(-1, zero.hash);
                keeper.serve(link);
                CHECK(!link.decided(2).empty());
                std::fstream file(damaged.directory / "decision-2", std::ios::in | std::ios::out | std::ios::binary);
                file.seekg(40);
                const char wrong = file.get() ^ 1;
                file.seekp(40);
                file.put(wrong);
                file.close();
                CHECK(link.decided(2).empty());
                fs::resize_file(damaged.directory / "decision-3", 10);
                fs::remove(damaged.directory / "decision-4");
                CHECK(link.decided(3).empty() && link.decided(4).empty() && !link.decided(1).empty());
            }
            FrameInbox inbox{2};
            std::vector<Hash> missing;
            auto assemble = [&] { return inbox.assemble(id, header, hashes, paid, missing); };
            CHECK(!inbox.accept(2, first_part) && !inbox.accept(0, raw));
            CHECK(inbox.accept(0, first_part) && inbox.accept(0, first_part));
            CHECK(assemble().empty() && missing == std::vector<Hash>{keccak(second_part)});
            auto wrong = second_part;
            wrong.back() ^= 1;
            CHECK(inbox.accept(1, wrong));
            CHECK(assemble().empty() && missing == std::vector<Hash>{keccak(second_part)});
            CHECK(!inbox.accept(1, Bytes(second_part).first(second_part.size() - 1)));
            // The leader changes while a frame from the old route is still in flight.
            CHECK(inbox.accept(1, second_part));
            auto rebuilt = assemble();
            CHECK(missing.empty() && rebuilt == *expected && check(rebuilt));
            std::rotate(hashes.begin(), hashes.begin() + 32, hashes.end());
            CHECK(assemble().empty() && missing.empty());
            std::rotate(hashes.begin(), hashes.begin() + 32, hashes.end());
            CHECK(inbox.assemble(Hash{}, header, hashes, paid, missing).empty());
            CHECK(inbox.assemble(id, header, hashes, {}, missing).empty());
            // A full room refuses new frames and keeps the older ones.
            Data filler(frame_size, 1);
            auto fill = [&](size_t i) {
                filler[0] = i % 64 + 1;
                filler[1] = i / 64 + 1;
                return inbox.accept(0, filler);
            };
            for (size_t i = 0; i < 3072; ++i) CHECK(fill(i));
            CHECK(inbox.newest(0) != keccak(filler) && assemble() == *expected);
            inbox.used(hashes); // Only the fillers are left.
            CHECK(assemble().empty() && missing.size() == 2 && fill(3072) && inbox.newest(0) == keccak(filler));
            CHECK(inbox.accept(0, first_part) && inbox.newest(0) == keccak(filler)); // Full again.
            inbox.used(hashes); // None of these frames is in the full room, so it is emptied.
            CHECK(inbox.newest(0) == Hash{});
            // The bytes can fill the room before the count does.
            Data large;
            const auto item = rlp(Data(2094, 1));
            for (size_t i = 0; i < frame_size; ++i) append(large, item);
            for (size_t i = 0; i < 192; ++i) {
                large.back() = i % 64;
                large[large.size() - 2] = i / 64;
                CHECK(inbox.accept(0, large));
            }
            CHECK(inbox.accept(0, first_part) && inbox.newest(0) != keccak(first_part));
            CHECK(inbox.accept(1, first_part) && inbox.accept(1, second_part) && assemble() == *expected);
            // Other routes share one room and cannot take that of the leader. A new leader gets it with its first block.
            FrameInbox shared{4};
            for (size_t i = 0; i < 2 * 192; ++i) {
                large.back() = i % 64;
                large[large.size() - 2] = i / 64;
                CHECK(shared.accept(i < 100 ? 1 : 2, large));
            }
            CHECK(shared.accept(3, first_part) && shared.newest(3) == Hash{});
            CHECK(shared.accept(0, first_part) && shared.accept(0, second_part));
            CHECK(shared.assemble(id, header, hashes, paid, missing) == *expected);
            shared.follow(3);
            shared.used(hashes);
            CHECK(shared.newest(0) == Hash{} && shared.newest(1) == Hash{});
            CHECK(shared.accept(3, first_part) && shared.newest(3) == keccak(first_part));
            // Full blocks have 652 frames, and the leader sends the frames of one more ahead. A reader that is held back
            // by one or two blocks builds each block from frames, and so does one that comes back to the head.
            struct Sent { Hash id; Data header, hashes; std::vector<Data> frames; };
            std::vector<Sent> sent;
            for (size_t n = 0; n < 9; ++n) {
                auto& block = sent.emplace_back();
                for (size_t i = 0; i < 652; ++i) {
                    Data part(frame_size, 1);
                    part[0] = n + 1;
                    part[1] = i % 64 + 1;
                    part[2] = i / 64 + 1;
                    append(block.hashes, keccak(part));
                    block.frames.push_back(std::move(part));
                }
                block.header = header;
                auto root = std::ranges::search(block.header, block_header(*expected)->tx_root);
                CHECK(!root.empty());
                std::ranges::copy(keccak(block.hashes), root.begin());
                block.id = decode_header(block.header).value().hash;
            }
            // Rubbish fills the shared room when the leader changes. The first block of the new one needs its whole body,
            // and the second is built from frames.
            {
                FrameInbox room{4};
                for (size_t i = 0; i < 192; ++i) {
                    large.back() = i % 64;
                    large[large.size() - 2] = i / 64;
                    CHECK(room.accept(1, large));
                }
                for (auto part : sent[8].frames) { // The small ones take the rest.
                    part[3] = 2;
                    CHECK(room.accept(1, part));
                }
                auto build = [&](const Sent& block) { return room.assemble(block.id, block.header, block.hashes, paid, missing); };
                for (const auto& part : sent[0].frames) CHECK(room.accept(3, part));
                CHECK(build(sent[0]).empty() && missing.size() == 652);
                room.follow(3);
                room.used(sent[0].hashes);
                for (const auto& part : sent[1].frames) CHECK(room.accept(3, part));
                CHECK(!build(sent[1]).empty());
            }
            // Nothing is taken out during a catch-up. The newest four blocks are held after it.
            {
                FrameInbox room{1};
                room.newest_first = true;
                for (const auto& block : sent)
                    for (const auto& part : block.frames) CHECK(room.accept(0, part));
                for (size_t n = 0; n < sent.size(); ++n)
                    CHECK(room.assemble(sent[n].id, sent[n].header, sent[n].hashes, paid, missing).empty() == (n < 5));
            }
            for (size_t late : {1, 2}) {
                FrameInbox room{1};
                size_t head = 0;
                for (size_t n = 0; n < sent.size(); ++n) {
                    // The last three blocks find the reader in time again.
                    const auto to = std::min(sent.size(), std::max(head, n + (n < 6 ? late : 0) + 2));
                    for (; head < to; ++head)
                        for (const auto& part : sent[head].frames) CHECK(room.accept(0, part));
                    CHECK(!room.assemble(sent[n].id, sent[n].header, sent[n].hashes, paid, missing).empty() && missing.empty());
                    room.used(sent[n].hashes);
                }
                CHECK(room.newest(0) == Hash{});
            }

            auto changed = *expected;
            auto match = std::ranges::search(changed, full.back());
            CHECK(!match.empty());
            match.back() ^= 1;
            CHECK(!check(changed));
            // The child carries the roots, gas and bloom of the payment block.
            const auto prepare = certificate(VotePhase::prepare, id, 1);
            const auto commit = certificate(VotePhase::commit, id, 1);
            CHECK(!setenv("N42_EARLY_BODY", "1", 1));
            for (bool fail : {false, true}) {
                RoundOne node{root / (fail ? "write-failed" : "body-refused"), chain, zero.hash, own};
                CHECK(fs::create_directory(node.directory) && node.initialize({}));
                ProfileVoter voter(node, genesis);
                voter.vote_unexecuted(2, true);
                const auto file = node.directory / ("body-" + hex(keccak(*expected)).substr(2));
                if (fail) {
                    CHECK(fs::create_directory(file));
                    CHECK(voter.reserve(*expected, 1, 1, {}, proposal(*expected, 1), zero.time + 8));
                    CHECK(!voter.reserve_commit(1, prepare, *expected));
                    CHECK(fs::remove(file) && !voter.reserve_commit(1, prepare, *expected));
                } else {
                    CHECK(!voter.reserve(changed, 1, 1, {}, proposal(changed, 1), zero.time + 8));
                    CHECK(voter.reserve(*expected, 2, 2, {}, proposal(*expected, 2), zero.time + 8));
                    for (int i = 0; i < 2000 && !fs::exists(file); ++i) usleep(1000);
                    CHECK(fs::exists(file) && voter.reserve_commit(2, certificate(VotePhase::prepare, id, 2), *expected));
                }
            }
            CHECK(!unsetenv("N42_EARLY_BODY"));
            auto bad_seal = *expected;
            auto sealed = block_header(bad_seal).value();
            auto sig = std::ranges::search(bad_seal, Bytes(sealed.extra).last(96));
            CHECK(!sig.empty());
            sig.back() ^= 1;
            CHECK(block_header(bad_seal)->seal_hash == sealed.seal_hash);
            CHECK(!leader.reserve_commit(1, prepare, bad_seal));
            for (auto* node : {&serial, &leader}) {
                CHECK(node->reserve(*expected, 1, 1, {}, proposal(*expected, 1), zero.time + 8));
                CHECK(node->reserve_commit(1, prepare, *expected));
                CHECK(node->enter_commit(1, commit, *expected) == 2);
            }
            auto child = serial.build_block(2, commit, zero.time + 16, {}, sign);
            CHECK(child && block_header(*child)->used == 21'000 * full.size());
            CHECK(child == leader.build_block(2, commit, zero.time + 16, {}, sign));
            // The gas field shrinks on block 3. Only block 4 can use the previous prefix length.
            std::array<Feed::Batch, 3> batches;
            std::array<std::vector<Data>, 3> lists;
            for (size_t n = 0; n < lists.size(); ++n) {
                for (size_t i = 1000 + n * 500; i < 1500 + n * 500; ++i)
                    lists[n].push_back(transaction(i % payers, i / payers, first, 21'000));
                CHECK(give(lists[n]) && answers(500, 0));
                batches[n] = door->take(500, 1 << 20);
            }
            for (auto& batch : std::views::reverse(batches)) door->give_back(std::move(batch));
            leader.load_from(door, 500);
            CHECK(!setenv("N42_PREPACK", "1", 1));
            auto qc = commit;
            auto slot = *next_slot(zero.time, zero.time + 8, 8000) / 1000 + 80;
            for (uint64_t v = 2; v <= 4; ++v, slot += 8) {
                auto block = leader.build_block(v, qc, slot, {}, sign, ProfileVoter::Batch::contract_pool);
                CHECK(block && block == serial.build_block(v, qc, slot, lists[v - 2], sign));
                CHECK(leader.execution_count().prepacked == (v == 4));
                auto hash = block_header(*block)->hash;
                auto next = certificate(VotePhase::commit, hash, v);
                for (auto* node : {&serial, &leader}) CHECK(node->enter_commit(v, next, *block) == v + 1);
                qc = next;
            }
            CHECK(!unsetenv("N42_PREPACK"));
        }
        auto list = transfers(3, 64);
        list[0] = transaction(0, 4, Address{64}, 300'000);
        auto with_junk = list;
        with_junk.insert(with_junk.begin() + 7, Data{1, 2, 3});
        // The second of these has a gap in the nonces, which only the execution can see. One more frame waits for room.
        const std::vector<Data> next{transaction(2, 4, Address{65}, 300'000), transaction(1, 9, Address{65}, 300'000)};
        CHECK(give(with_junk) && answers(40, 1) && give(next) && answers(2, 0));
        CHECK(give({transaction(3, 4, Address{66}, 300'000)}));
        auto feed_block = [&] { return voter.build_block(view, proof, now, {}, sign, ProfileVoter::Batch::contract_pool); };
        // An invalid push stream stops the round before proposal. The sealed body is already durable on return.
        CHECK(!voter.lead_peers({}, view, now, {}, sign, 2));
        const auto lost = feed_block();
        CHECK(lost && fs::exists(root / "fed" / ("body-" + hex(keccak(*lost)).substr(2))));
        CHECK(lost && lost == plain.build_block(view, proof, now, list, sign, ProfileVoter::Batch::exact));
        CHECK(answers(1, 0));
        // That block found no votes, so the next one on its parent has the same transactions.
        now += 8;
        ++view;
        auto decide = [&](const Data& block) {
            const auto id = block_header(block)->hash;
            const auto commit = certificate(VotePhase::commit, id, view);
            for (const auto* one : {&voter, &plain})
                if (!one->reserve(block, view, view, proof, proposal(block, view), now) ||
                    !one->reserve_commit(view, certificate(VotePhase::prepare, id, view), block) ||
                    one->enter_commit(view, commit, block) != view + 1) return false;
            proof = commit;
            now += 8;
            ++view;
            return true;
        };
        auto again = feed_block();
        CHECK(again && again == plain.build_block(view, proof, now, list, sign, ProfileVoter::Batch::exact) && decide(*again));
        auto rest = feed_block();
        CHECK(rest && rpc_block(*rest)->transactions == std::vector<Data>({next[0], transaction(3, 4, Address{66}, 300'000)}));
        CHECK(decide(*rest));
        auto empty = feed_block(); // The decision on a child completes the history of its parent.
        CHECK(empty && rpc_block(*empty)->transactions.empty() && decide(*empty));
        // With the time of the next block known in advance, its batch is executed while the votes come in.
        now = std::max<int64_t>(now, zero.time + (time(nullptr) - int64_t(zero.time)) / 8 * 8 + 80);
        std::array<std::vector<Data>, 3> lists;
        for (unsigned char n = 0; n < 3; ++n)
            for (unsigned char i = 10; i < senders; ++i) lists[n].push_back(transaction(i, 4 + n, Address{67, n, i}, 300'000));
        const auto all = static_cast<unsigned char>(lists[0].size());
        const auto same = [&](const std::optional<Data>& block, const std::vector<Data>& list) {
            return block && block == plain.build_block(view, proof, now, list, sign, ProfileVoter::Batch::exact);
        };
        CHECK(give(lists[0]) && answers(all, 0) && give(lists[1]) && answers(all, 0) && give(lists[2]));
        const auto first = feed_block();
        CHECK(same(first, lists[0]) && answers(all, 0) && !voter.execution_count().ahead && decide(*first));
        CHECK(same(feed_block(), lists[1]) && voter.execution_count().ahead == 1);
        // A block without votes gives back its batch and the one executed after it, in their order.
        now += 8;
        ++view;
        const auto second = feed_block();
        CHECK(same(second, lists[1]) && voter.execution_count().ahead == 1 && decide(*second));
        std::vector<Data> fourth;
        for (unsigned char i = 10; i < senders; ++i) fourth.push_back(transaction(i, 7, Address{68}, 300'000));
        CHECK(give(fourth) && answers(all, 0));
        const auto third = feed_block();
        CHECK(same(third, lists[2]) && voter.execution_count().ahead == 2 && decide(*third));
        // Another leader extends the decided third block. Only the fourth batch is still pending.
        auto other = plain.build_block(view, proof, now, {}, sign, ProfileVoter::Batch::exact);
        CHECK(other && decide(*other));
        std::vector<Data> fifth;
        for (unsigned char i = 10; i < senders; ++i) fifth.push_back(transaction(i, 8, Address{69}, 300'000));
        CHECK(give(fifth) && answers(all, 0) && same(feed_block(), fourth));
        // The batch after it runs, but another block and the child of that one are decided. Both batches come again.
        for (unsigned i = 0; i < 2; ++i) {
            now += 8 * !i;
            view += !i;
            other = plain.build_block(view, proof, now, {}, sign, ProfileVoter::Batch::exact);
            CHECK(other && decide(*other));
        }
        for (const auto* list : {&fourth, &fifth}) {
            const auto block = feed_block();
            CHECK(same(block, *list) && decide(*block));
        }
        close(fd);
        door.reset();
        voter.keep_history({}); // Writes what is left.
        std::ifstream rebuilt(root / "rebuilt", std::ios::binary), live(root / "history", std::ios::binary);
        CHECK(fs::file_size(root / "rebuilt") <= fs::file_size(root / "history"));
        CHECK(rebuilt && live && std::equal(std::istreambuf_iterator<char>(rebuilt), {}, std::istreambuf_iterator<char>(live)));
        const auto from = block_header(*again)->number;
        const auto sender = recover_sender(*decode_transaction(list[2], chain, zero.limit)).value();
        const auto was = [&](const Address& address, uint64_t height) { return History::before(root / "history", address, height); };
        CHECK(was(sender, from)->nonce == 3 && was(sender, from + 1)->nonce == 4 && !was(sender, from + 2));
        CHECK(was(sender, from)->balance > was(sender, from + 1)->balance);
        CHECK(was(Address{64, 2}, from) == History::Entry{} && !was(Address{64, 2}, from + 1));
        CHECK(was(sender, 1)->nonce == 0);
        refused = false;
        try { History twice(root / "history"); } catch (const std::runtime_error&) { refused = true; }
        CHECK(refused);
    }

    // Never on a chain with real seats.
    for (uint64_t id : {94, 1144, 1210, 742026}) {
        auto other = genesis;
        auto& settings = other.at("config").as_object();
        settings["chainId"] = id;
        other["extraData"] = hex(config_digest(settings).value());
        const auto start = keccak(block_zero(other).value());
        ProfileVoter voter(RoundOne{root / "none", id, start, own}, other);
        bool refused = false;
        try { voter.share_executions(4); } catch (const std::invalid_argument&) { refused = true; }
        CHECK(refused);
    }
    // Votes without execution are for one chain only, and a chain that took over an older history has no voter at all.
    for (uint64_t id : {94, 1144, 1210, 1300, 7742}) {
        auto other = genesis;
        auto& settings = other.at("config").as_object();
        settings["chainId"] = id;
        other["extraData"] = hex(config_digest(settings).value());
        ProfileVoter voter(RoundOne{root / "none", id, keccak(block_zero(other).value()), own}, other);
        bool refused = false;
        try { voter.vote_header(4); } catch (const std::invalid_argument&) { refused = true; }
        CHECK(refused);
        refused = false;
        try { voter.vote_unexecuted(4); } catch (const std::invalid_argument&) { refused = true; }
        CHECK(refused);
    }
    for (auto key : {"beijingBlock", "cancunTime"}) {
        auto other = genesis;
        other.at("config").as_object()[key] = 5000;
        CHECK(!config_digest(other.at("config").as_object()));
        bool refused = false;
        try { ProfileVoter(RoundOne{root / "none", chain, zero.hash, own}, other); } catch (const std::exception&) { refused = true; }
        CHECK(refused);
    }
    fs::remove_all(root);
    std::cout << "Shared executions and bodies match separate ones over branches, restarts and crashes\n";
}
