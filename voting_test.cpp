#include "voting.hpp"
#include "seal.hpp"
#include "trie.hpp"
#include "execution.hpp"
#ifdef N42_WITH_VM
#include "vm_block.hpp"
#endif
#include <blst.h>
#include <algorithm>
#include <csignal>
#include <fstream>
#include <iostream>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace n42;
using namespace n42::codec;
namespace fs = std::filesystem;
#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (0)

int main() {
    auto dir = fs::temp_directory_path() / ("n42-vote-" + std::to_string(getpid()));
    CHECK(fs::create_directory(dir));
    Hash seed{17};
    blst_scalar secret;
    blst_keygen(&secret, seed.data(), seed.size(), nullptr, 0);
    blst_p1 pk;
    blst_sk_to_pk_in_g1(&pk, &secret);
    Data key(48);
    blst_p1_compress(key.data(), &pk);
    auto sign = [&](Bytes msg) {
        static constexpr unsigned char dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        blst_p2 point, sig;
        blst_hash_to_g2(&point, msg.data(), msg.size(), dst, sizeof(dst)-1, nullptr, 0);
        blst_sign_pk_in_g1(&sig, &point, &secret);
        Data bytes(96);
        blst_p2_compress(bytes.data(), &sig);
        return bytes;
    };

    RoundOne voter{dir, 7742, Hash{9}, key};
    std::array<Address, 1> validators{Address{1}};
    Header parent{};
    parent.hash = voter.genesis;
    parent.limit = 20000000;
    parent.fee = 100;
    Certificate justify{0, parent.hash, 1}, lock = justify;
    Hash state_root{}, requests{};
    auto proposal = [&](unsigned time, const Header* previous = nullptr, Bytes certificate = {}) {
        std::array<Data, 24> fields;
        for (auto i : {0, 1, 3, 4, 5, 13, 16, 19, 20, 23}) fields[i].resize(32);
        fields[0][0] = 9;
        std::ranges::copy(transaction_root({}), fields[4].begin());
        std::ranges::copy(rewards_root({}), fields[16].begin());
        fields[2].resize(20);
        fields[2][0] = 1;
        fields[6].resize(256);
        fields[8] = fields[22] = {1};
        fields[9] = {1, 0x31, 0x2d, 0};
        fields[11] = {static_cast<unsigned char>(time)};
        fields[12] = {'N','4','2','H',1};
        fields[12].resize(108);
        fields[14].resize(8);
        fields[15] = {88};
        if (previous) {
            std::ranges::copy(previous->hash, fields[0].begin());
            std::ranges::copy(state_root, fields[3].begin());
            std::ranges::copy(receipts_root({}), fields[5].begin());
            std::ranges::copy(requests, fields[20].begin());
            fields[8] = fields[22] = {2};
            fields[12][4] = 8;
            fields[12].insert(fields[12].begin() + 12, certificate.begin(), certificate.end());
            fields[15] = {77};
        }
        std::array<Bytes, 24> spans;
        std::copy(fields.begin(), fields.end(), spans.begin());
        auto seal = sign(seal_hash(spans));
        std::copy(seal.begin(), seal.end(), fields[12].end() - 96);
        Data payload;
        for (auto& field : fields) append(payload, rlp(field));
        return list(payload);
    };
    auto encoded = proposal(1);
    auto first = decode_header(encoded).value(), conflict = decode_header(proposal(2)).value();
    CHECK(links(first, parent, 0, 1000) && links(conflict, parent, 0, 1000));
    CHECK(first.hash != conflict.hash);
    auto vote = [&](unsigned view, const Header& h, bool bad_signature = false) {
        Data msg(120);
        std::copy_n("N42H2V4", 7, msg.begin());
        msg[7] = 1;
        msg[8] = 0x3e;
        msg[9] = 0x1e;
        msg[16] = 9;
        msg[48] = view;
        std::copy(h.hash.begin(), h.hash.end(), msg.begin() + 56);
        auto signature = sign(msg);
        if (bad_signature) signature[0] ^= 1;
        return voter.reserve(h, view, view, justify, lock, {}, validators, 1, key, signature, 10);
    };
    CHECK(!vote(1, first));
    CHECK(voter.initialize({.floor = 1}));
    CHECK(!vote(1, first));
    CHECK(!vote(2, first, true));
    lock = {1, Hash{8}, 1};
    CHECK(!vote(2, first));
    lock = {3, first.hash, 1};
    CHECK(!vote(2, first));
    lock = justify;
    auto child = fork();
    CHECK(child >= 0);
    if (!child) {
        auto msg = vote(2, first);
        Data expected(88);
        std::copy_n("N42H2V4", 7, expected.begin());
        expected[7] = expected[48] = 2;
        expected[8] = 0x3e;
        expected[9] = 0x1e;
        expected[16] = 9;
        std::copy(first.hash.begin(), first.hash.end(), expected.begin() + 56);
        if (!msg || *msg != expected || !verify_bls_signature(key, expected, sign(*msg))) _exit(1);
        _exit(0);
    }
    int status;
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(!voter.initialize({}));
    CHECK(!vote(2, first) && !vote(2, conflict));
    voter.genesis[1] ^= 1;
    CHECK(!vote(3, conflict));
    voter.genesis[1] ^= 1;
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        signal(SIGXFSZ, SIG_IGN);
        rlimit limit{16, 16};
        if (setrlimit(RLIMIT_FSIZE, &limit)) _exit(2);
        _exit(vote(3, conflict) ? 1 : 0);
    }
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(!vote(2, conflict) && vote(3, conflict));
    CHECK(setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1) == 0);
    CHECK(!vote(4, first));
    CHECK(unsetenv("N42_TEST_FAIL_DIR_SYNC") == 0);
    CHECK(!vote(4, conflict) && vote(5, first));
    // A one-member throwaway chain forms a PrepareQC from the reserved vote.
    auto prepared = vote(6, first);
    CHECK(prepared);
    Data qc(151);
    qc[0] = 6;
    qc[8] = 32;
    std::ranges::copy(first.hash, qc.begin() + 12);
    qc[44] = 96;
    std::ranges::copy(sign(*prepared), qc.begin() + 48);
    qc[144] = 3;
    qc[148] = qc[150] = 1;
    auto payload = encoded;
    append(payload, Data{0xc0, 0xc0, 0xc0});
    auto block = list(payload);
    std::array<Data, 1> keys{key};
    auto commit = [&] { return voter.reserve_commit(6, qc, block, keys); };
    CHECK(!commit());
    unsigned imports = 0;
    Data second_block;
    Header second{};
    std::vector<Hash> history;
    voter.import_block = [&, block](Bytes raw) -> std::optional<Hash> {
        bool next = !second_block.empty() && std::ranges::equal(raw, second_block);
        if (next && (!links(second, first, 0, 1000) || !verify_seal(second, key) ||
            !verify_commit_qc(second, keys, voter.chain_id, voter.genesis) ||
            second.qc->block != first.hash || second.tx_root != transaction_root({}) ||
            !check_rewards(second, {}, {}))) return {};
        if ((!next && !std::ranges::equal(raw, block)) || !links(first, parent, 0, 1000) ||
            first.tx_root != transaction_root({}) || !check_rewards(first, {}, {})) return {};
#ifdef N42_WITH_VM
        Accounts accounts;
        for (auto hex : {"0x000f3df6d732807ef1319fb7b8bb8522d0beac02", "0x0000f90827f1c53a10cb7a02335b175320002935",
                         "0x00000961ef480eb55e80d19ad83579a64c007002", "0x0000bbddc7ce488642fb579f8b00f3a590007251"}) {
            Address address;
            std::ranges::copy(unhex(hex), address.begin());
            accounts[address].code = {0};
        }
        StateTree state;
        state.apply(changes({}, accounts));
        auto result = execute_block(accounts, state, first, voter.chain_id, {}, {}, next ? &second : nullptr);
        if (!result) return {};
        state_root = state.root();
        requests = result->requests;
        if (next && !execute_block(accounts, state, second, voter.chain_id, {}, {})) return {};
#endif
        ++imports;
        history.push_back(next ? second.hash : first.hash);
        return history.back();
    };
    qc[150] = 0;
    CHECK(!commit());
    qc[150] = 1;
    qc[48] ^= 1;
    CHECK(!commit());
    qc[48] ^= 1;
    block.back() ^= 1;
    CHECK(!commit());
    block.back() ^= 1;
    CHECK(!voter.reserve_commit(7, qc, block, keys));
    child = fork();
    CHECK(child >= 0);
    if (!child) {
        auto message = commit();
        auto expected = *prepared;
        expected[7] = 3;
        expected.resize(120);
        if (!message || *message != expected) _exit(1);
        auto decide = qc;
        std::ranges::copy(sign(*message), decide.begin() + 48);
        if (!voter.verify_decide(decide, keys) || voter.verify_decide(qc, keys)) _exit(2);
        _exit(0);
    }
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    auto commit_message = *prepared;
    commit_message[7] = 3;
    commit_message.resize(120);
    auto decide = qc;
    std::ranges::copy(sign(commit_message), decide.begin() + 48);
    CHECK(voter.verify_decide(decide, keys));
    std::ranges::copy(conflict.hash, commit_message.begin() + 56);
    std::ranges::copy(conflict.hash, decide.begin() + 12);
    std::ranges::copy(sign(commit_message), decide.begin() + 48);
    CHECK(!voter.verify_decide(decide, keys) && !voter.decide(decide, keys));
    auto importer = voter.import_block;
    voter.import_block = {};
    CHECK(!vote(7, first));
    voter.import_block = importer;
    imports = 0;
    CHECK(!commit() && !vote(7, conflict));
    CHECK(imports && vote(7, first) && !vote(8, conflict));
    CHECK(setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1) == 0);
    qc[0] = (*prepared)[48] = 7;
    std::ranges::copy(sign(*prepared), qc.begin() + 48);
    CHECK(!voter.reserve_commit(7, qc, block, keys));
    CHECK(unsetenv("N42_TEST_FAIL_DIR_SYNC") == 0);
    CHECK(!voter.reserve_commit(7, qc, block, keys));
    commit_message = *prepared;
    commit_message[7] = 3;
    commit_message.resize(120);
    decide = qc;
    std::ranges::copy(sign(commit_message), decide.begin() + 48);
    CHECK(voter.verify_decide(decide, keys));
    CHECK(voter.recover(keys).value().view == 0);
    CHECK(setenv("N42_TEST_FAIL_DIR_SYNC", "decision-1", 1) == 0);
    CHECK(!voter.decide(decide, keys));
    CHECK(unsetenv("N42_TEST_FAIL_DIR_SYNC") == 0);
    CHECK(voter.recover(keys).value().view == 0);
    CHECK(voter.decide(decide, keys) && voter.decide(decide, keys));
    CHECK(voter.recover(keys).value().block == first.hash);
    justify = {7, conflict.hash, 1};
    CHECK(!vote(8, decode_header(proposal(3, &conflict)).value()));
    justify = *decode_qc(decide);
    auto make_second = [&] {
        auto bytes = proposal(3, &first, decide);
        second = decode_header(bytes).value();
        append(bytes, Data{0xc0, 0xc0, 0xc0});
        second_block = list(bytes);
    };
#ifdef N42_WITH_VM
    state_root[0] ^= 1;
    make_second();
    CHECK(!voter.import_block(second_block));
    state_root[0] ^= 1;
#endif
    make_second();
    CHECK(voter.import_block(second_block) == second.hash);
    prepared = vote(8, second);
    CHECK(prepared && !vote(8, conflict));
    qc[0] = 8;
    std::ranges::copy(second.hash, qc.begin() + 12);
    std::ranges::copy(sign(*prepared), qc.begin() + 48);
    auto message = voter.reserve_commit(8, qc, second_block, keys);
    CHECK(message && voter.recover(keys).value().block == first.hash);
    decide = qc;
    std::ranges::copy(sign(*message), decide.begin() + 48);
    child = fork();
    CHECK(child >= 0);
    if (!child) _exit(voter.decide(decide, keys) ? 0 : 1);
    CHECK(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    history.clear();
    auto tip = voter.recover(keys);
    CHECK(tip && tip->view == 8 && tip->block == second.hash);
    CHECK((history == std::vector<Hash>{first.hash, second.hash}));
    fs::remove(dir / "decision-1");
    CHECK(!voter.recover(keys));
    std::fstream file(dir / "round1", std::ios::in | std::ios::out | std::ios::binary);
    file.seekp(80);
    file.put(42);
    file.close();
    CHECK(file && !voter.recover(keys));
    fs::remove_all(dir);
    std::cout << "Verified Round-1, durable CommitVote, Decide, restart, conflicts and storage failures\n";
}
