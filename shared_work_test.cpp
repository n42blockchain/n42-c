// A voter that shares executions and bodies must act like one that does neither.
#include "block_zero.hpp"
#include "genesis.hpp"
#include "seal.hpp"
#include "transaction.hpp"
#include "vm_block.hpp"
#include <algorithm>
#include <blst.h>
#include <boost/algorithm/hex.hpp>
#include <boost/json.hpp>
#include <csignal>
#include <fstream>
#include <iostream>
#include <secp256k1_recovery.h>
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
        return name.starts_with("body-") && name.size() == 69;
    });
}

int main(int, char** argv) {
    std::ifstream input(argv[1]);
    auto genesis = boost::json::parse(input).as_object();
    constexpr uint64_t chain = 7742;
    // Disposable keys of a chain that exists only here.
    std::array<blst_scalar, 4> signers;
    boost::json::array members;
    Data own;
    for (unsigned char i = 0; i < 4; ++i) {
        Hash seed{77, i};
        blst_p1 point;
        Data key(48);
        blst_keygen(&signers[i], seed.data(), seed.size(), nullptr, 0);
        blst_sk_to_pk_in_g1(&point, &signers[i]);
        blst_p1_compress(key.data(), &point);
        members.push_back(boost::json::object{{"address", hex(Address{42, i})}, {"blsKey", hex(key)}});
        if (!i) own = key;
    }
    auto sign_by = [&](Bytes message, int count) {
        static constexpr unsigned char dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        blst_p2 hash, sum{};
        blst_hash_to_g2(&hash, message.data(), message.size(), dst, sizeof dst - 1, nullptr, 0);
        for (int i = 0; i < count; ++i) {
            blst_p2 one;
            blst_sign_pk_in_g1(&one, &hash, &signers[i]);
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
    RoundOne plain_seat{root / "plain", chain, zero.hash, own}, shared_seat{root / "shared", chain, zero.hash, own};
    for (auto* seat : {&plain_seat, &shared_seat}) {
        fs::create_directory(seat->directory);
        CHECK(seat->initialize({}));
    }
    ProfileVoter plain(plain_seat, genesis), shared(shared_seat, genesis);
    shared.share_executions(4);
    CHECK(!plain.execution_count().blocks);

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
        if (!x || x != y) return false;
        const auto prepare = certificate(VotePhase::prepare, hash, view), commit = certificate(VotePhase::commit, hash, view);
        x = plain.reserve_commit(view, prepare, *a);
        y = shared.reserve_commit(view, prepare, *a);
        if (!x || x != y) return false;
        if (plain.enter_commit(view, commit, *a) != view + 1 || shared.enter_commit(view, commit, *a) != view + 1) return false;
        proof = commit;
        last = *a;
        ++view;
        return true;
    };
    CHECK(round({}));
    CHECK(round(transfers(0, 60)));
    // Contracts take the other way through the VM: init code that stores a word and returns nothing.
    auto mixed = transfers(1, 61);
    mixed.push_back(transaction(0, 2, {}, 500'000, Data{0x60, 0x07, 0x5f, 0x55}));
    CHECK(round(mixed));
    // Build, both votes and the decision ran each block once. Only the first one runs again on the state that the
    // first decision leaves.
    CHECK(shared.execution_count().blocks == 4);
    CHECK(shared.execution_count().reused >= 9);

    // Another branch at the same height: its state must not be that of the block that it replaces.
    now += 8;
    std::vector<Data> only{transaction(1, 2, Address{70}, 300'000)};
    auto lost = shared.build_block(view, proof, now, only, sign);
    CHECK(lost && lost == plain.build_block(view, proof, now, only, sign));
    CHECK(shared.reserve(*lost, view, view, proof, proposal(*lost, view), now) ==
          plain.reserve(*lost, view, view, proof, proposal(*lost, view), now));
    // The same header with another body, after the true one ran.
    auto forged = *lost;
    forged[forged.size() - 60] ^= 1;
    CHECK(block_header(forged)->hash == block_header(*lost)->hash);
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

    // The bytes of the five decided blocks stand once. The lost one was never locked.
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

    // A crash around the two writes of a commit vote.
    now += 8;
    auto block = plain.build_block(view, proof, now, {}, sign).value();
    const auto hash = block_header(block)->hash;
    CHECK(shared.reserve(block, view, view, proof, proposal(block, view), now));
    const auto prepare = certificate(VotePhase::prepare, hash, view);
    const auto body = "body-" + hex(keccak(block)).substr(2);
    CHECK(!fs::exists(shared_seat.directory / body));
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
    fs::remove_all(root);
    std::cout << "Shared executions and bodies match separate ones over branches, restarts and crashes\n";
}
