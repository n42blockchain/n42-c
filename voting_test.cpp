#include "voting.hpp"
#include "void_views.hpp"
#include "seal.hpp"
#include "trie.hpp"
#include "execution.hpp"
#ifdef N42_WITH_VM
#include "vm_block.hpp"
#include "contract.hpp"
#include <secp256k1_recovery.h>
#include <random>
#include <atomic>
#include <deque>
#include <future>
#include <list>
#include <thread>
#include "recording.hpp"
#include "transaction.hpp"
#include "checkpoint.hpp"
#include "peer.hpp"
#include "pool.hpp"
#include "falcon_data_test.hpp"
#include "rpc.hpp"
#include "peer_test_chunk.hpp"
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <poll.h>
#include <chrono>
#include <ctime>
#include "gas.hpp"
#include "genesis.hpp"
#include "block_zero.hpp"
#include <boost/algorithm/hex.hpp>
#include <boost/endian/conversion.hpp>
#include <boost/json.hpp>
#endif
#include <blst.h>
#include <algorithm>
#include <csignal>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <sstream>
#include <sys/file.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace n42;
using namespace n42::codec;
namespace fs = std::filesystem;
#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (0)

#ifdef N42_WITH_VM
// The index follows the decisions on a thread of its own. Asks when it has reached them.
static std::string ask_rpc(Rpc& server, std::string_view request) {
    for (int i = 0; i < 5000 && server.ready && server.newest < server.decided; ++i)
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    return server.answer(request);
}
#endif

static size_t bytes_read() {
    std::ifstream in("/proc/self/io");
    std::string name;
    size_t count = 0;
    in >> name >> count;
    return count;
}

// A peer asks for blocks by their hash or number.
static bool test_recent(const fs::path& dir) {
    fs::create_directory(dir);
    RoundOne voter{dir, 1337, Hash{9}, Data(48, 7)};
    auto save = [&](const std::string& name, Data bytes) {
        append(bytes, keccak(bytes));
        std::ofstream(dir / name, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    };
    auto little = [](Data& out, uint64_t n) { for (int i = 0; i < 8; ++i) out.push_back(n >> (8 * i)); };
    auto certificate = [&](uint64_t view, const Hash& hash) {
        Data qc;
        little(qc, view);
        append(qc, Data{32, 0, 0, 0});
        append(qc, hash);
        append(qc, Data{96, 0, 0, 0});
        qc.resize(qc.size() + 96);
        append(qc, Data{3, 0, 0, 0, 1, 0, 1});
        return qc;
    };
    constexpr size_t large = 1 << 20;
    std::vector<Data> blocks(1);
    std::vector<Hash> hashes(1, voter.genesis);
    for (uint64_t n = 1; n <= 42; ++n) { // 40 are published, two more are saved.
        constexpr int widths[] = {32, 32, 20, 32, 32, 32, 256, 0, 0, 0, 0, 0, 0, 32, 8, 0, 32, 0, 0, 32, 32, 0, 0, 32};
        Data fields, extra{'N', '4', '2', 'H'};
        little(extra, n);
        if (n > 1) append(extra, certificate(n - 1, hashes.back()));
        extra.resize(extra.size() + 96);
        for (int i = 0; i < 24; ++i)
            append(fields, !i ? rlp(hashes.back()) : i == 8 || i == 22 ? rlp(n) : i == 12 ? rlp(extra) : rlp(Data(widths[i])));
        const auto header = list(fields);
        auto block = header;
        append(block, list(rlp(Data(large, n))));
        append(block, Data{0xc0, 0xc0});
        hashes.push_back(keccak(header));
        blocks.push_back(list(block));
        if (!block_header(blocks.back())) return false;
    }
    auto record = [&](uint64_t lock) {
        Data out{'N', '4', '2', 'R', '1', 1}, head;
        little(out, voter.chain_id);
        append(out, voter.genesis);
        append(out, voter.voter_key);
        for (uint64_t view : {42, 0, 0, 42}) little(out, view);
        append(out, Hash{});
        append(out, rlp(certificate(lock, hashes[lock])));
        little(head, 40);
        append(head, hashes[40]);
        append(out, rlp(head));
        append(out, blocks[lock]);
        return out;
    };
    auto decision = [&](uint64_t n) {
        auto out = rlp(certificate(n, hashes[n]));
        append(out, rlp(certificate(n, hashes[n])));
        append(out, blocks[n]);
        return out;
    };
    for (uint64_t n = 1; n <= 40; ++n) save("decision-" + std::to_string(n), decision(n));
    save("round1", record(42));
    save("prepare-41", record(41));
    auto by_hash = [&](const Hash& hash, Bytes proposal = {}) { return voter.recent(0, &hash, proposal); };
    for (uint64_t n : {40, 39, 9, 41, 42}) // The newest, up to 31 before it, and both that are saved only.
        if (by_hash(hashes[n]) != blocks[n]) return false;
    if (!by_hash(hashes[8]).empty() || voter.recent(8, nullptr, {}) != blocks[8] || !voter.recent(41, nullptr, {}).empty()) return false;
    if (by_hash(hashes[8], blocks[8]) != blocks[8] || voter.recent(41, nullptr, blocks[41]) != blocks[41]) return false; // At hand.
    auto from = bytes_read();
    if (!by_hash(Hash{1}).empty() || bytes_read() - from > large) return false;
    from = bytes_read();
    if (by_hash(hashes[9]) != blocks[9] || bytes_read() - from > 2 * large) return false;
    // What goes out is checked whole. A file that is cut or begins wrongly ends the search.
    auto harm = [&](uint64_t n, auto change) {
        const auto path = dir / ("decision-" + std::to_string(n));
        auto bytes = decision(n);
        append(bytes, keccak(bytes));
        change(bytes);
        std::ofstream(path, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    };
    harm(20, [](Data& b) { b[b.size() / 2] ^= 1; });
    if (!by_hash(hashes[20]).empty() || by_hash(hashes[19]) != blocks[19]) return false;
    harm(20, [](Data& b) { b.resize(b.size() - 1); });
    if (!by_hash(hashes[19]).empty() || by_hash(hashes[21]) != blocks[21]) return false;
    harm(20, [](Data& b) { b[400] ^= 1; });
    if (!by_hash(hashes[20]).empty()) return false;
    harm(20, [](Data& b) { b[3] ^= 1; });
    if (!by_hash(hashes[20]).empty()) return false;
    save("decision-20", decision(20));
    fs::remove(dir / "prepare-41");
    if (!by_hash(hashes[41]).empty() || by_hash(hashes[42]) != blocks[42]) return false;
    fs::remove(dir / "decision-30"); // Such as below the block that a member started from.
    return by_hash(hashes[31]) == blocks[31] && by_hash(hashes[29]).empty();
}

int main(int argc, char** argv) {
#ifdef N42_WITH_VM
    {
        auto raw = unhex(
            "0x01f8f0820478808477359400830186a094000000000000000000000000000000000000c0de8080f887f794000000000000"
            "000000000000000000000000c0dee1a00000000000000000000000000000000000000000000000000000000000000000d694"
            "000000000000000000000000000000000000dedec0f794000000000000000000000000000000000000ddaae1a00000000000"
            "00000000000000000000000000000000000000000000000000000001a058815e11b182cade12e2d1342e4ce376d471c44457"
            "c6e1587cbe166eeec04e44a04d9031e33b77910cd9172fdcaa74c008bccf0d23436b79890eb3909bd1f49477");
        Header h{};
        h.limit = 480000000;
        h.fee = 2'000'000'000;
        auto tx = decode_transaction(raw, 1144, h.limit);
        CHECK(tx && tx->to && tx->access.size() == 3);
        auto sender = recover_sender(*tx);
        CHECK(sender);
        Accounts accounts;
        accounts[*sender].balance = 1'000'000'000'000'000;
        accounts[tx->access[1].first].balance = 7;
        accounts[*tx->to].storage[Hash{}].back() = 7;
        // Require SLOAD(0) == BALANCE(0xdede), both warm. The third address stays absent.
        accounts[*tx->to].code = unhex("0x5f5461dede3114600b57fe5b00");
        auto failed = accounts;
        failed[*tx->to].code = unhex("0x60015f55fe"); // Write, then INVALID.
        TransferGas spent;
        auto reverted = execute_contract(failed, spent, h, 1144, raw);
        CHECK(reverted && !reverted->success && reverted->logs.empty() && spent.paid == tx->gas);
        CHECK(failed.at(*sender).nonce == 1 && failed.at(*tx->to).storage.get(Hash{}).back() == 7);
        TransferGas gas;
        auto receipt = execute_contract(accounts, gas, h, 1144, raw);
        CHECK(receipt && receipt->success && receipt->cumulative_gas == 35'858);
        CHECK(accounts.size() == 3 && !accounts.contains(tx->access[2].first));
    }
#endif
    auto dir = fs::temp_directory_path() / ("n42-vote-" + std::to_string(getpid()));
    CHECK(fs::create_directory(dir));
    CHECK(test_recent(dir / "recent") && fs::remove_all(dir / "recent"));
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

#ifdef N42_WITH_VM
    if (argc == 2 || argc == 3) {
        std::ifstream file(argv[1]);
        auto g = boost::json::parse(file).as_object();
        auto& config = g.at("config").as_object();
        auto& hs = config.at("hotstuff").as_object();
        hs["leaderTenure"] = 10;
        Address faucet;
        std::ranges::copy(unhex(hs.at("devFaucetAddress").as_string()), faucet.begin());
        auto hex = [](Bytes bytes) {
            std::string text = "0x";
            boost::algorithm::hex_lower(bytes.begin(), bytes.end(), std::back_inserter(text));
            return text;
        };
        std::array<blst_scalar, 4> secrets;
        auto& members = hs.at("validators").as_array();
        CHECK(members.size() == secrets.size());
        for (unsigned i = 0; i < secrets.size(); ++i) {
            seed[0] = 17 + i;
            blst_keygen(&secrets[i], seed.data(), seed.size(), nullptr, 0);
            blst_sk_to_pk_in_g1(&pk, &secrets[i]);
            Data pub(48);
            blst_p1_compress(pub.data(), &pk);
            members[i].as_object()["blsKey"] = hex(pub);
        }
        auto fixtures = fs::path(argv[1]).parent_path().parent_path();
        std::ifstream vectors(fixtures / "execute-blocks.txt");
        std::string line, tag, raw;
        while (std::getline(vectors, line) && line != "genesis logs") {}
        std::array<Data, 5> transactions;
        for (auto& tx : transactions) {
            CHECK(std::getline(vectors, line) && vectors >> tag >> raw && tag == "raw");
            tx = unhex("0x" + raw);
            std::getline(vectors, line);
        }
        while (std::getline(vectors, line) && line != "genesis edges") {}
        CHECK(std::getline(vectors, line) && line.starts_with("block 1-precompile-recipients "));
        for (int i = 0; i < 2; ++i) CHECK(std::getline(vectors, line));
        CHECK(vectors >> tag >> raw && tag == "raw");
        auto recover_call = unhex("0x" + raw);
        // Match the balance after the fixture's first nested call to ECRECOVER.
        g.at("alloc").as_object()["0x0000000000000000000000000000000000000001"] = {{"balance", "0x3"}};
        std::ifstream logs(fixtures / "genesis/logs.json");
        constexpr auto contract = "0x000000000000000000000000000000000000c002";
        g.at("alloc").as_object()[contract] = boost::json::parse(logs).at("alloc").at(contract);
        g.at("alloc").as_object()["0xbbe8de86315808f7d16c5ae2650a17bbb22355f7"] =
            {{"balance", "0x33b2e3c9fd0803ce8000000"}};
        std::ifstream contracts(fixtures / "recorded/contracts.txt");
        std::ifstream original(fixtures / "recorded/contracts-genesis.json");
        auto head = unhex("0xc97b14849f0dca9b63ac411531ca65ce66d620a233c766dfd5ce1d67b516499a");
        std::vector<Data> deployment;
        auto collect = [&](const Header&, const Header*, std::span<const Data> batch, auto) {
            for (const auto& tx : batch)
                if (deployment.size() < 9) deployment.push_back(tx);
            return true;
        };
        CHECK(verify_recording(boost::json::parse(original).as_object(), contracts, head, collect));
        CHECK(deployment.size() == 9);
        // Keep the deployment and its sender's next five calls, excluding funding transfers.
        deployment.erase(deployment.begin() + 5);
        deployment.erase(deployment.begin(), deployment.begin() + 2);
        auto authorization = deployment.back();
        deployment.pop_back();
        auto delegated = decode_transaction(authorization, 1144, 480000000);
        CHECK(delegated && delegated->type == 4 && delegated->to);
        g.at("alloc").as_object()[hex(recover_sender(*delegated).value())] =
            {{"balance", "0x33b2e3c9fd0803ce8000000"}};
        g["extraData"] = hex(config_digest(config).value());
        auto parent = decode_header(block_zero(g).value()).value();
        auto genesis = parent.hash;
        ReplayVM vm(g);
        RoundOne local{dir, vm.chain_id, genesis, key};
        CHECK(local.initialize({}));
        auto voter = [&] { return ProfileVoter(local, g); };
        RoundOne late{dir / "late", vm.chain_id, genesis, unhex(members[3].at("blsKey").as_string())};
        CHECK(fs::create_directory(late.directory) && late.initialize({}));
        auto follower = [&] { return ProfileVoter(late, g); };
        RoundOne wire{dir / "wire", vm.chain_id, genesis, unhex(members[2].at("blsKey").as_string())};
        CHECK(fs::create_directory(wire.directory) && wire.initialize({}));
        RoundOne a{dir / "a", vm.chain_id, genesis, unhex(members[0].at("blsKey").as_string())};
        RoundOne b{dir / "b", vm.chain_id, genesis, unhex(members[1].at("blsKey").as_string())};
        CHECK(fs::create_directory(a.directory) && a.initialize({}));
        CHECK(fs::create_directory(b.directory) && b.initialize({}));
        Pool rpc_pool(vm.chain_id, {parent.limit});
        ProfileVoter indexed(a, g, &rpc_pool);
        auto& rpc = indexed.enable_rpc({}, [] {});
        ProfileVoter faulty(a, g);
        unsigned stops = 0;
        auto& ahead = faulty.enable_rpc({}, [&] { ++stops; });
        ProfileVoter misled(a, g);
        auto& checking = misled.enable_rpc({}, [] {});
        auto query = [](Rpc& server, std::string method, std::string params) {
            return boost::json::parse(ask_rpc(server, R"({"jsonrpc":"2.0","id":1,"method":")" + method +
                R"(","params":)" + params + "}")).at("result");
        };
        auto balance = [&](Rpc& server, std::string height) {
            return query(server, "eth_getBalance", "[\"" + hex(faucet) + "\",\"" + height + "\"]");
        };
        auto ready = [](Rpc& server) {
            for (int i = 0; i < 5000 && !server.ready; ++i)
                std::this_thread::sleep_for(std::chrono::milliseconds(1));
            return server.ready.load();
        };
        auto initial_balance = balance(rpc, "latest");
        CHECK(query(rpc, "eth_sendRawTransaction", "[\"" + hex(transactions[0]) + "\"]") == boost::json::value(hex(keccak(transactions[0]))));
        CHECK(rpc_pool.size() == 1);
        Data tc, network_tc, old_vote, old_decision, timeout0, timeout2;
        std::vector<Hash> roots;
        auto confirmed = wire.directory / "confirmed.chk";
        auto snapshot_ok = [&](const fs::path& file, bool current = true) {
            uint64_t height{};
            auto saved = read_validator_state(file, height);
            return saved && height && height <= roots.size() &&
                saved->tree.root() == roots[height - 1] &&
                (!current || height != roots.size() || write_accounts(saved->accounts) == write_accounts(vm.accounts));
        };
        Hash requests = parent.requests_hash;
        Hash receipts = parent.receipts_root;
        auto bloom = parent.bloom;
        uint64_t used = 0;
        Hash evidence{};
        Data justify, prior_qc, first_block, first_offer;
        for (unsigned char view : {1, 2, 3, 9, 10, 11, 13, 14, 15, 17, 18, 19}) {
            auto proposer = view / 10;
            secret = secrets[proposer];
            auto maker = unhex(members[proposer].at("address").as_string());
            Address recipient;
            std::ranges::copy(maker, recipient.begin());
            constexpr uint64_t amount = 1'000'000'000'000'000'000ULL;
            std::array rewards{Reward{recipient, amount}, Reward{faucet, amount}};
            Data paid;
            for (auto& reward : rewards) {
                auto entry = rlp(reward.address);
                append(entry, rlp(amount));
                append(paid, list(entry));
            }
            std::vector<Data> txs;
            if (view == 1) txs = {transactions[0]};
            if (view == 2) txs = {transactions[1], recover_call};
            if (view == 10) txs = {transactions[3], transactions[4]};
            if (view == 11) txs = deployment;
            if (view == 13) txs = {authorization};
            auto build = [&](unsigned delay, bool wrong_root) {
                std::array<Data, 24> fields;
                for (auto i : {0, 1, 3, 4, 5, 13, 16, 19, 20, 23}) fields[i].resize(32);
                std::ranges::copy(parent.hash, fields[0].begin());
                fields[2] = maker;
                std::ranges::copy(vm.state.root(), fields[3].begin());
                if (wrong_root) fields[3][0] ^= 1;
                std::ranges::copy(transaction_root(txs), fields[4].begin());
                std::ranges::copy(receipts, fields[5].begin());
                fields[6].assign(bloom.begin(), bloom.end());
                if (used) export_bits(Fee(used), std::back_inserter(fields[10]), 8);
                fields[8] = fields[22] = {static_cast<unsigned char>(parent.number + 1)};
                export_bits(Fee(parent.limit), std::back_inserter(fields[9]), 8);
                export_bits(Fee(parent.time + delay), std::back_inserter(fields[11]), 8);
                fields[12] = {'N','4','2','H',view};
                fields[12].resize(12);
                append(fields[12], justify);
                fields[12].resize(fields[12].size() + 96);
                fields[14].resize(8);
                export_bits(*next_fee(parent.fee, parent.used, parent.limit), std::back_inserter(fields[15]), 8);
                std::ranges::copy(rewards_root(rewards), fields[16].begin());
                std::ranges::copy(evidence, fields[19].begin());
                std::ranges::copy(requests, fields[20].begin());
                std::array<Bytes, 24> spans;
                std::copy(fields.begin(), fields.end(), spans.begin());
                std::ranges::copy(sign(seal_hash(spans)), fields[12].end() - 96);
                Data payload;
                for (auto& field : fields) append(payload, rlp(field));
                auto header = list(payload);
                auto h = decode_header(header).value();
                Data encoded;
                for (const auto& tx : txs) append(encoded, rlp(tx));
                append(header, list(encoded));
                header.push_back(0xc0);
                append(header, list(paid));
                return std::pair{h, list(header)};
            };
            auto [h, block] = build(8, false);
            if (view == 1) {
                // Transport only. Pad the transaction list without changing the requested header.
                Bytes raw = block;
                auto fields = take(raw, true).value();
                auto header = list(take(fields, true).value());
                append(header, list(rlp(Data(1 << 20, 42))));
                append(header, Data{0xc0, 0xc0});
                auto large = list(header);
                int fd[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, fd));
                timeval limit{5, 0};
                for (int s : fd) {
                    CHECK(!setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit));
                    CHECK(!setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit));
                }
                NoiseIdentity caller, receiver;
                PeerSocket client(fd[0], genesis), server(fd[1], genesis);
                std::atomic_uint served{};
                server.lookup = [&](uint64_t number, const Hash* hash) {
                    if (!hash) ++served;
                    return (hash ? *hash == h.hash : number == 1 || number == 2) ? large : Data{};
                };
                auto serving = std::async(std::launch::async, [&] {
                    unsigned char marker;
                    return server.noise(caller.public_key(), receiver, true) &&
                           PeerStream(server, 1).read({&marker, 1}) && marker == 1 &&
                           server.proposal_block(9, h.hash) == large;
                });
                CHECK(client.noise(receiver.public_key(), caller));
                CHECK(PeerStream(client, 3).block_by_hash(genesis, h.hash) == large);
                PeerStream range(client, 5);
                CHECK(range.request_range(1, 2));
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
                CHECK(served <= 1);
                CHECK(range.read_body(genesis) == large && range.read_body(genesis) == large && range.finished());
                CHECK(served == 2);
                CHECK(PeerStream(client, 7).push_block(genesis, large));
                CHECK(PeerStream(client, 2).write(Data{1}, true) && serving.get());
                close(fd[0]);
                close(fd[1]);
            }
            auto reserve = [&](const Header& candidate, Bytes raw) {
                auto signature = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, view, candidate.hash));
                return voter().reserve(raw, view, view, justify, signature, parent.time + 16);
            };
            auto [bad, invalid] = build(8, true);
            CHECK(!reserve(bad, invalid));
            block.back() ^= 1;
            CHECK(!reserve(h, block));
            block.back() ^= 1;
            if (view == 2) {
                justify[48] ^= 1;
                CHECK(!reserve(h, block));
                justify[48] ^= 1;
            }
            if (view == 3) {
                auto invalid_tc = tc;
                invalid_tc[12] ^= 1;
                CHECK(!voter().enter_timeout(view, invalid_tc));
                invalid_tc = tc;
                invalid_tc.back() ^= 1;
                CHECK(!voter().enter_timeout(view, invalid_tc));
                CHECK(!voter().enter_timeout(10, tc));
                CHECK(setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1) == 0);
                CHECK(!voter().enter_timeout(view, tc));
                CHECK(unsetenv("N42_TEST_FAIL_DIR_SYNC") == 0);
                CHECK(voter().enter_timeout(view, tc) == 10);
                CHECK(!follower().enter_timeout(10, tc));
                CHECK(!reserve(h, block));
                continue;
            }
            if (view == 9) {
                auto old = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, view, h.hash));
                CHECK(!ProfileVoter(wire, g).reserve(block, view, view, justify, old, h.time));
                auto signature = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, view, h.hash));
                CHECK(!follower().reserve(block, view, view, justify, signature, h.time));
                CHECK(!reserve(h, block));
                continue;
            }
            ProfileVoter builder(proposer ? b : a, g);
            if (view == 1) {
                CHECK(!ProfileVoter(b, g).build_empty_block(view, justify, h.time, sign));
                CHECK(!builder.build_empty_block(view, justify, parent.time, sign));
                secret = secrets[1];
                CHECK(!builder.build_empty_block(view, justify, h.time, sign));
                secret = secrets[0];
            }
            if (view == 2) {
                CHECK(!builder.build_empty_block(view, {}, h.time, sign));
                CHECK(!builder.build_empty_block(view, prior_qc, h.time, sign));
            }
            if (view <= 2) {
                unsigned seals = 0;
                auto count = [&](Bytes msg) { ++seals; return sign(msg); };
                txs.push_back(txs.front());
                CHECK(!builder.build_block(view, justify, h.time, txs, count));
                auto [duplicate, body] = build(8, false);
                CHECK(!reserve(duplicate, body));
                txs.pop_back();
                txs.front().back() ^= 1;
                CHECK(!builder.build_block(view, justify, h.time, txs, count));
                txs.front().back() ^= 1;
                CHECK(!seals);
            }
            CHECK(builder.build_block(view, justify, h.time, txs, sign) == block);
            // A nonce gap waits for the next pass.
            std::vector<Data> pending{Data{0xff}, transactions[1], transactions[0], transactions[0],
                                      transactions[3], transactions[4], recover_call, transactions[2]};
            if (view >= 11) {
                pending.push_back(authorization);
                pending.insert(pending.end(), deployment.begin(), deployment.end());
            }
            using Batch = ProfileVoter::Batch;
            if (view == 2) {
                txs.back() = transactions[2];
                CHECK(builder.build_block(view, justify, h.time, pending, sign, Batch::transfer_pool) == build(8, false).second);
                txs.back() = recover_call;
            }
            if (view == 10 || view == 13) {
                auto empty = builder.build_empty_block(view, justify, h.time, sign);
                CHECK(empty && builder.build_block(view, justify, h.time, pending, sign, Batch::transfer_pool) == empty);
            }
            auto built = builder.build_block(view, justify, h.time, pending, sign, Batch::contract_pool);
            CHECK(built && *built == block);
            block = std::move(*built);
            auto prepare = reserve(h, block);
            CHECK(prepare);
            auto [other, conflict] = build(16, false);
            CHECK(!reserve(other, conflict));
            auto quorum = [&](Bytes message, const Hash& hash, std::span<const blst_scalar> voters = {}) {
                if (voters.empty()) voters = secrets;
                unsigned count = quorum_size(voters.size());
                blst_p2 aggregate{};
                for (unsigned i = 0; i < count; ++i) {
                    secret = voters[i];
                    blst_p2_affine sig;
                    auto bytes = sign(message);
                    blst_p2_uncompress(&sig, bytes.data());
                    blst_p2_add_or_double_affine(&aggregate, &aggregate, &sig);
                }
                secret = secrets[proposer];
                Data qc(151);
                qc[0] = view;
                qc[8] = 32;
                std::ranges::copy(hash, qc.begin() + 12);
                qc[44] = 96;
                blst_p2_compress(qc.data() + 48, &aggregate);
                qc[144] = 3;
                qc[148] = voters.size();
                qc[150] = (1u << count) - 1;
                return qc;
            };
            auto qc = quorum(*prepare, h.hash);
            if (view == 10) {
                // A stale TC must leave the matching CommitVote available after restart.
                auto stale_tc = tc;
                std::ranges::copy(qc, stale_tc.end() - qc.size());
                CHECK(voter().enter_timeout(view, stale_tc, block) == view);
                CHECK(voter().recover().value().block == parent.hash);
            }
            auto commit = voter().reserve_commit(view, qc, block);
            CHECK(commit && voter().recover().value().block == parent.hash);
            if (view == 1) CHECK(!voter().build_empty_block(2, {}, other.time, sign));
            auto decision = quorum(*commit, h.hash);
            auto proposal = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, view, h.hash));
            // Bare E16 messages. The block travels separately.
            auto packet = [&](unsigned char kind, const Hash& hash, Bytes certificate, Bytes signature = {},
                              Bytes attachment = {}, unsigned char at = 0) {
                if (!at) at = view;
                Data out{kind, 0, 0, 0, 0, at};
                out.resize(13);
                auto field = [&](Bytes bytes) {
                    append(out, Data{static_cast<unsigned char>(bytes.size()), 0, 0, 0});
                    append(out, bytes);
                };
                field(hash);
                if (kind == 1 || kind == 4 || kind == 7) field(certificate);
                if (!signature.empty()) {
                    append(out, Data{static_cast<unsigned char>(kind == 1 ? at / 10 : 2), 0, 0, 0});
                    field(signature);
                    field(attachment);
                    if (kind == 1) field(Hash{});
                }
                out[1] = out.size() - 5;
                out[2] = (out.size() - 5) >> 8;
                return out;
            };
            Data start(52);
            start[8] = 32;
            auto offer = packet(1, h.hash, justify.empty() ? start : justify, proposal);
            auto prepared = packet(4, h.hash, qc);
            auto decide = packet(7, h.hash, decision);
            Data published;
            auto rival_offer = packet(1, other.hash, justify.empty() ? start : justify,
                sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, view, other.hash)));
            secret = secrets[2];
            unsigned calls = 0;
            auto lookup = [&](const Hash& hash) { return hash == h.hash ? block : Data{}; };
            auto gossip = [&](Bytes message, Bytes body, const Hash& expected) {
                return ProfileVoter(wire, g).handle_gossip(message, [&](const Hash& hash) {
                    return hash == expected ? Data(body.begin(), body.end()) : Data{};
                }, view, other.time, [&](Bytes bytes) { ++calls; return sign(bytes); });
            };
            auto receive = [&](Bytes message, Bytes body) {
                return gossip(encode_consensus_gossip(message), body, h.hash);
            };
            CHECK(!gossip(offer, block, h.hash));
            CHECK(!gossip(Data{0x86, 0x40}, block, h.hash));
            CHECK(!receive(offer, {}));
            auto malformed = offer;
            malformed.pop_back();
            CHECK(!receive(malformed, block));
            malformed = offer;
            malformed[53 + (justify.empty() ? start.size() : justify.size())] ^= 1;
            CHECK(!receive(malformed, block));
            CHECK(!receive(offer, conflict));
            CHECK(!receive(prepared, conflict));
            CHECK(!calls);
            // A direct GossipSub peer opens its own stream during our negotiation.
            int pair[2];
            CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
            timeval deadline{2, 0};
            CHECK(!setsockopt(pair[0], SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline));
            PeerSocket client_peer(pair[0], genesis), script(pair[1]);
            auto frame = [](unsigned char id, unsigned char flags, Bytes body, unsigned char kind = 0) {
                Data out{0, kind, 0, flags, 0, 0, 0, id, 0, 0,
                    static_cast<unsigned char>(body.size() >> 8), static_cast<unsigned char>(body.size())};
                append(out, body);
                return out;
            };
            auto line = [](std::string_view protocol) {
                Data out{static_cast<unsigned char>(protocol.size() + 1)};
                out.insert(out.end(), protocol.begin(), protocol.end());
                out.push_back(10);
                return out;
            };
            auto field = [](unsigned char tag, Bytes body) {
                Data out;
                if (tag) out.push_back(tag);
                auto n = body.size();
                for (; n >= 128; n >>= 7) out.push_back(n | 128);
                out.push_back(n);
                append(out, body);
                return out;
            };
            auto name = "/n42/" + hex(Bytes(genesis).first(4)).substr(2) + "/hotstuff_consensus/ssz_snappy";
            Data topic(name.begin(), name.end());
            std::string e17 = "/n42/h2/4/ssz_snappy";
            Data decisions(e17.begin(), e17.end()), subscriptions, grafts;
            for (auto& t : {topic, decisions}) {
                Data sub{8, 1};
                append(sub, field(18, t));
                append(subscriptions, field(10, sub));
                append(grafts, field(26, field(10, t)));
            }
            auto subscription_rpc = field(0, subscriptions);
            append(subscriptions, field(26, grafts));
            auto join_rpc = field(0, subscriptions);
            auto tx_name = "/n42/" + hex(Bytes(genesis).first(4)).substr(2) + "/transaction_v2/ssz_snappy";
            Data tx_topic(tx_name.begin(), tx_name.end()), tx_sub{8, 1};
            append(tx_sub, field(18, tx_topic));
            Data with_tx = subscriptions;
            with_tx.resize(with_tx.size() - field(26, grafts).size());
            append(with_tx, field(10, tx_sub));
            append(grafts, field(26, field(10, tx_topic)));
            append(with_tx, field(26, grafts));
            auto publication = [&](Bytes t, Bytes payload, Bytes prune = {}) {
                auto msg = field(18, payload);
                append(msg, field(34, t));
                auto rpc = field(18, msg);
                if (!prune.empty()) {
                    auto control = field(10, prune);
                    append(control, Data{24, 60}); // Backoff in seconds.
                    append(rpc, field(26, field(34, control)));
                }
                return field(0, rpc);
            };
            auto received = [](int fd, Bytes expected) {
                Data got(expected.size());
                return recv(fd, got.data(), got.size(), MSG_DONTWAIT) == ssize_t(got.size()) &&
                       std::ranges::equal(got, expected);
            };
            auto hello = line("/multistream/1.0.0"), mesh = line("/meshsub/1.2.0");
            auto tc_reply = [&](PeerSocket& route, Data tc) {
                Data encoded(37), answer{0};
                encoded[0] = 3;
                encoded[33] = tc.size();
                encoded[34] = tc.size() >> 8;
                append(encoded, tc);
                chunk(answer, encoded);
                return route.send_all(frame(7, 2, hello)) &&
                       route.send_all(frame(7, 0, line("/rpc/view_cert/1/ssz_snappy"))) &&
                       route.send_all(frame(7, 4, answer));
            };
            auto range_reply = [&](PeerSocket& remote, unsigned char id, Bytes body, Bytes proof, unsigned char kind = 2) {
                Data bodies{0}, answer{0}, cert(37);
                append(bodies, Bytes(genesis).first(4));
                chunk(bodies, body);
                cert[0] = kind;
                cert[33] = proof.size();
                cert[34] = proof.size() >> 8;
                append(cert, proof);
                chunk(answer, cert);
                auto reply = [&](unsigned char id, std::string_view method, Bytes data) {
                    return remote.send_all(frame(id, 2, hello)) && remote.send_all(frame(id, 0, line(method))) &&
                           remote.send_all(frame(id, 4, data));
                };
                return reply(id, "/rpc/bodies_by_range/1/ssz_snappy", bodies) &&
                       reply(id + 2, "/rpc/view_cert/1/ssz_snappy", answer);
            };
            if (view == 1) {
#include "bad_child_test.hpp"
#include "old_certificate_test.hpp"
#include "branch_test.hpp"
#include "falcon_blocks_test.hpp"
#include "executions_test.hpp"
#include "falcon_gaps_test.hpp"
#include "replace_branch_test.hpp"
#include "transfer_limits_test.hpp"
                RoundOne isolated{dir / "execution", vm.chain_id, genesis, a.voter_key};
                CHECK(fs::create_directory(isolated.directory) && isolated.initialize({}));
                txs.push_back(txs.front());
                secret = secrets[0];
                auto [bad_tip, duplicate] = build(8, false);
                txs.pop_back();
                auto bad_proof = quorum(vote_message(VotePhase::commit, vm.chain_id, genesis, 1, bad_tip.hash), bad_tip.hash);
                int pair[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
                PeerSocket client(pair[0], genesis), server(pair[1]);
                CHECK(range_reply(server, 7, duplicate, bad_proof));
                uint32_t stream = 5;
                CHECK(!ProfileVoter(isolated, g).catch_up(client, stream, 1));
                CHECK(ProfileVoter(isolated, g).recover().value().block == genesis);
                close(pair[0]);
                close(pair[1]);

                // Simulate a decision already persisted by a prior release.
                std::vector<Data> committee;
                for (const auto& member : members) committee.push_back(unhex(member.at("blsKey").as_string()));
                isolated.import_block = [&](Bytes) { return bad_tip.hash; };
                CHECK(isolated.enter_commit(1, bad_proof, duplicate, committee));
                auto snapshot = [&] {
                    std::map<fs::path, std::string> files;
                    for (auto& entry : fs::recursive_directory_iterator(isolated.directory)) {
                        if (!entry.is_regular_file()) continue;
                        std::ifstream in(entry.path(), std::ios::binary);
                        files[entry.path()] = std::string(std::istreambuf_iterator<char>(in), {});
                    }
                    return files;
                };
                auto before = snapshot();
                std::ostringstream error;
                auto previous = std::cerr.rdbuf(error.rdbuf());
                auto recovered = ProfileVoter(isolated, g).recover();
                std::cerr.rdbuf(previous);
                CHECK(!recovered && snapshot() == before);
                CHECK(error.str().find("height=1 hash=" + hex(bad_tip.hash) + " tx=1 reason=TransactionException.NONCE_MISMATCH_TOO_LOW") != std::string::npos);
                secret = secrets[2];
                // Only the first relay can supply the proposal body.
                RoundOne relay{dir / "relay", vm.chain_id, genesis, wire.voter_key};
                CHECK(fs::create_directory(relay.directory) && relay.initialize({}));
                ProfileVoter receiver(relay, g);
                unsigned reads = 0;
                auto deliver = [&](Bytes packet) {
                    return receiver.handle_gossip(encode_consensus_gossip(packet), [&](const Hash& id) {
                        return ++reads == 1 && id == h.hash ? block : Data{};
                    }, view, h.time, sign);
                };
                auto vote = deliver(offer);
                CHECK(vote && !vote->vote.empty());
                auto repeat = deliver(offer);
                CHECK(repeat && repeat->vote.empty() && reads == 1);
                auto commit_vote = deliver(prepared);
                CHECK(commit_vote && !commit_vote->vote.empty() && reads == 1);

                RoundOne behind{dir / "catch-up", vm.chain_id, genesis, a.voter_key};
                CHECK(fs::create_directory(behind.directory) && behind.initialize({}));
                auto restart = [&] { return ProfileVoter(behind, g); };
                CHECK(restart().reserve(block, 1, 1, {}, proposal, h.time));
                CHECK(restart().reserve_commit(1, qc, block));
                CHECK(restart().recover().value().block == genesis);
                secret = secrets[0];
                auto replacement = builder.build_empty_block(2, {}, other.time, sign).value();
                auto hash = block_header(replacement)->hash;
                CHECK(hash != h.hash);
                auto proof = quorum(vote_message(VotePhase::commit, vm.chain_id, genesis, 2, hash), hash);
                proof[0] = 2;
                int link[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                PeerSocket peer(link[0], genesis), remote(link[1]);
                CHECK(range_reply(remote, 7, replacement, proof));
                uint32_t id = 5;
                CHECK(restart().catch_up(peer, id, 1));
                // The proof is right each time, only the answer with the body isn't.
                enum { right, wrong_chain, damaged_chunk, extra_byte, cut_body, no_end, wrong_reward };
                for (int fault : {right, wrong_chain, damaged_chunk, extra_byte, cut_body, no_end, wrong_reward}) {
                    RoundOne reader{dir / ("range-" + std::to_string(fault)), vm.chain_id, genesis, {}};
                    CHECK(fs::create_directory(reader.directory) && reader.initialize({}));
                    auto body = replacement;
                    if (fault == wrong_reward) body.back() ^= 1;
                    Data bodies{0}, answer{0}, cert(37);
                    append(bodies, Bytes(genesis).first(4));
                    const auto at = bodies.size();
                    chunk(bodies, body);
                    if (fault == wrong_chain) bodies[1] ^= 1;
                    // After the length of two bytes and the ten of the stream's name come kind and size, then the checksum.
                    if (fault == damaged_chunk) bodies[at + 2 + 10 + 4] ^= 1;
                    if (fault == extra_byte) bodies.push_back(0);
                    if (fault == cut_body) bodies.pop_back();
                    cert[0] = 2;
                    cert[33] = proof.size();
                    cert[34] = proof.size() >> 8;
                    append(cert, proof);
                    chunk(answer, cert);
                    int ends[2];
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, ends));
                    PeerSocket client(ends[0], genesis), server(ends[1]);
                    CHECK(server.send_all(frame(7, 2, hello)) && server.send_all(frame(7, 0, line("/rpc/bodies_by_range/1/ssz_snappy"))));
                    CHECK(server.send_all(frame(7, fault == no_end ? 0 : 4, bodies)));
                    if (fault == no_end) CHECK(server.send_all(frame(7, 8, {}, 1)));
                    CHECK(server.send_all(frame(9, 2, hello)) && server.send_all(frame(9, 0, line("/rpc/view_cert/1/ssz_snappy"))) &&
                          server.send_all(frame(9, 4, answer)));
                    uint32_t next = 5;
                    CHECK(ProfileVoter(reader, g).catch_up(client, next, 1) == (fault == right));
                    CHECK(ProfileVoter(reader, g).recover().value().block == (fault == right ? hash : genesis));
                    for (int end : ends) close(end);
                }
                // The highest peer refuses the range. The next one has a certified block.
                RoundOne joining{dir / "fallback", vm.chain_id, genesis, {}};
                CHECK(fs::create_directory(joining.directory) && joining.initialize({}));
                int unavailable[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, unavailable));
                PeerSocket high(unavailable[0], genesis), refused(unavailable[1]);
                CHECK(refused.send_all(frame(11, 2, hello)));
                CHECK(refused.send_all(frame(11, 0, line("/rpc/bodies_by_range/1/ssz_snappy"))));
                CHECK(refused.send_all(frame(11, 4, Data{1})));
                CHECK(range_reply(remote, 13, replacement, proof));
                ProfileVoter::Source sources[]{{&peer, 1}, {&high, 2}};
                CHECK(ProfileVoter(joining, g).catch_up(sources, id));
                CHECK(id == 15 && ProfileVoter(joining, g).recover().value().block == hash);
                close(unavailable[0]);
                close(unavailable[1]);
                // A live peer can request a missed block on a separate inbound stream.
                unsigned char drain[4096];
                while (recv(link[1], drain, sizeof drain, MSG_DONTWAIT) > 0) {}
                ProfileVoter service(joining, g);
                CHECK(!service.reserve_timeout(2));
                auto wrong_role = joining;
                wrong_role.voter_key = a.voter_key;
                CHECK(!ProfileVoter(wrong_role, g).recover());
                service.serve(peer);
                auto request = [&](unsigned char stream, std::string_view method, Bytes query, Bytes expected) {
                    auto protocol = line(method);
                    if (!remote.send_all(frame(stream, 1, hello)) || !remote.send_all(frame(stream, 0, protocol)) ||
                        !remote.send_all(frame(stream, 4, query)) || !remote.send_all(frame(17, 4, Data{1}))) return false;
                    unsigned char marker;
                    return PeerStream(peer, 17).read({&marker, 1}) && marker == 1 &&
                        received(link[1], frame(stream, 2, {}, 1)) && received(link[1], frame(stream, 0, hello)) &&
                        received(link[1], frame(stream, 0, protocol)) && received(link[1], frame(stream, 4, expected));
                };
                Data body{0};
                append(body, Bytes(genesis).first(4));
                chunk(body, replacement);
                CHECK(request(4, "/rpc/block_by_hash/1/ssz_snappy", hash, body));
                Data range(52), encoded_range;
                range[0] = 20;
                range[4] = range[12] = range[44] = 1;
                chunk(encoded_range, range);
                CHECK(request(6, "/rpc/bodies_by_range/1/ssz_snappy", encoded_range, body));
                CHECK(service.recover().value().block == hash);
                CHECK(peer.lookup(0, &h.hash).empty() && peer.lookup(2, nullptr).empty());
                Data query, answer{0}, cert(37);
                Data ask(8);
                ask[0] = 1; // A peer stuck above genesis still needs the newest proof.
                chunk(query, ask);
                cert[0] = 2;
                cert[33] = proof.size();
                append(cert, proof);
                chunk(answer, cert);
                CHECK(request(8, "/rpc/view_cert/1/ssz_snappy", query, answer));
                for (unsigned char stream = 10; stream <= 18; stream += 2)
                    CHECK(request(stream, "/rpc/block_by_hash/1/ssz_snappy", hash, body));
                auto protocol = line("/rpc/block_by_hash/1/ssz_snappy");
                CHECK(remote.send_all(frame(20, 1, hello)) && remote.send_all(frame(20, 0, protocol)) &&
                      remote.send_all(frame(20, 4, hash)) && remote.send_all(frame(19, 4, Data{1})));
                unsigned char marker;
                CHECK(PeerStream(peer, 19).read({&marker, 1}) && marker == 1);
                CHECK(received(link[1], frame(20, 2, {}, 1)) && received(link[1], frame(20, 0, hello)) &&
                      received(link[1], frame(20, 0, protocol)) && received(link[1], frame(20, 8, {}, 1)));
                close(link[0]);
                close(link[1]);
                CHECK(restart().recover().value().block == hash);
                CHECK(!restart().reserve(block, 1, 1, {}, proposal, h.time));
                auto child = restart().build_empty_block(3, proof, other.time + 8, sign).value();
                auto child_hash = block_header(child)->hash;
                auto sig = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, 3, child_hash));
                CHECK(restart().reserve(child, 3, 3, proof, sig, other.time + 8) ==
                      vote_message(VotePhase::prepare, vm.chain_id, genesis, 3, child_hash));
                secret = secrets[2];
            }
            if (view == 10) {
                // Start with only the checkpoint, round state and last decision from height 2.
                auto joining = local;
                joining.directory = dir / "suffix";
                CHECK(fs::create_directory(joining.directory));
                for (auto name : {"round1", "decision-2", "confirmed.chk"})
                    CHECK(fs::copy_file(dir / name, joining.directory / name));
                CHECK(fs::copy_file(dir / "confirmed.chk", joining.directory / "older"));
                int pair[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
                PeerSocket peer(pair[0], genesis), source(pair[1]);
                CHECK(range_reply(source, 7, block, decision));
                uint32_t id = 5;
                CHECK(ProfileVoter(joining, g).catch_up(peer, id, h.number));
                close(pair[0]);
                close(pair[1]);
                auto resumed = ProfileVoter(joining, g);
                CHECK(resumed.recover().value().block == h.hash);
                auto snapshot = joining.directory / "confirmed.chk";
                CHECK(fs::file_size(snapshot) == fs::file_size(joining.directory / "older"));
                fs::remove(snapshot);
                CHECK(resumed.recover().value().block == h.hash);
                fs::rename(joining.directory / "older", snapshot);
                auto recovered = ProfileVoter(joining, g).recover();
                CHECK(recovered && recovered->block == h.hash);
                // The peers have left the view of the last decision and can't go on without this member. They then
                // answer with a PrepareQC of the next block, or with a TC, and not with the CommitQC.
                secret = secrets[0]; // It leads view 40.
                auto child = ProfileVoter(joining, g).build_empty_block(40, decision, h.time + 8, sign).value();
                const auto child_hash = block_header(child)->hash;
                auto prepared = quorum(vote_message(VotePhase::prepare, vm.chain_id, genesis, 40, child_hash), child_hash);
                prepared[0] = 40;
                auto timeout = [&](const Data& high) {
                    auto joined = quorum(vote_message(VotePhase::timeout, vm.chain_id, genesis, 40, {}), {});
                    Data tc(8);
                    tc[0] = 40;
                    append(tc, Bytes(joined).subspan(44));
                    tc.resize(tc.size() + 4);
                    tc[tc.size() - 4] = high.size();
                    append(tc, high);
                    return tc;
                };
                // The next block may lawfully name no CommitQC.
                Data bare;
                {
                    Bytes whole_child = child;
                    auto rest = take(whole_child, true).value();
                    auto header = take(rest, true).value();
                    Data fields;
                    for (int at = 0; !header.empty(); ++at) {
                        const auto whole = header;
                        const bool nested = header.front() >= 0xc0;
                        auto item = take(header, nested).value();
                        if (at == 12) {
                            Data extra(item.begin(), item.begin() + 12);
                            append(extra, item.last(96));
                            append(fields, rlp(extra));
                        } else append(fields, whole.first(whole.size() - header.size()));
                    }
                    auto plain = list(fields);
                    append(plain, rest);
                    bare = list(plain);
                }
                const auto silent = block_header(bare);
                CHECK(silent && !silent->qc && silent->parent == h.hash);
                auto silent_qc = quorum(vote_message(VotePhase::prepare, vm.chain_id, genesis, 40, silent->hash), silent->hash);
                silent_qc[0] = 40;
                struct Answer { unsigned char kind; Data proof, next; };
                const Answer own{3, timeout(qc), {}}, above{1, prepared, child}, none{1, silent_qc, bare};
                unsigned missed = 0, number = 0;
                // Whether the member then has the block. If not, it has to join the views with what it has.
                for (const auto& [answers, has] : {std::pair{std::vector{above}, true}, {{Answer{3, timeout(prepared), child}}, true},
                         {{Answer{3, timeout(decision), {}}}, true}, {{own}, false}, {{own, above}, true}, {{none}, false}}) {
                    auto behind = local;
                    behind.directory = dir / ("behind-" + std::to_string(number));
                    CHECK(fs::create_directory(behind.directory));
                    for (auto name : {"round1", "decision-2", "confirmed.chk"})
                        CHECK(fs::copy_file(name == std::string_view("confirmed.chk") ? joining.directory / name : dir / name,
                                            behind.directory / name));
                    std::vector<int> ends;
                    {
                        std::deque<PeerSocket> clients;
                        std::vector<ProfileVoter::Source> sources;
                        unsigned char at = 5;
                        for (const auto& answer : answers) {
                            int pair[2];
                            CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
                            ends.insert(ends.end(), {pair[0], pair[1]});
                            sources.push_back({&clients.emplace_back(pair[0], genesis), h.number});
                            PeerSocket server(pair[1]);
                            CHECK(range_reply(server, at += 2, block, answer.proof, answer.kind));
                            at += 2;
                            if (answer.next.empty()) continue;
                            Data body{0};
                            append(body, Bytes(genesis).first(4));
                            chunk(body, answer.next);
                            at += 2;
                            CHECK(server.send_all(frame(at, 2, hello)) &&
                                  server.send_all(frame(at, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) &&
                                  server.send_all(frame(at, 4, body)));
                        }
                        id = 5;
                        const bool caught = ProfileVoter(behind, g).catch_up(sources, id);
                        auto tip = ProfileVoter(behind, g).recover();
                        std::cerr << "one block behind, case " << number++ << " caught up=" << caught
                                  << " height=" << behind.height().value_or(0) << " of " << h.number << '\n';
                        if (!caught || !tip || (tip->block == h.hash) != has) ++missed;
                    }
                    for (int end : ends) close(end);
                }
                CHECK(!missed);
                secret = secrets[proposer];
                fs::resize_file(joining.directory / "confirmed.chk", 1);
                CHECK(!ProfileVoter(joining, g).recover());
            }
            auto connect_peer = [&](PeerSocket& client, PeerSocket& remote, int fd, bool tx = false) {
                CHECK(remote.send_all(frame(2, 1, hello)));
                if (view == 1) {
                    auto newer = line("/meshsub/1.3.0");
                    CHECK(remote.send_all(frame(2, 0, Bytes(newer).first(13))));
                    CHECK(remote.send_all(frame(2, 0, Bytes(newer).subspan(13))));
                }
                CHECK(remote.send_all(frame(2, 0, mesh)));
                CHECK(remote.send_all(frame(2, 0, subscription_rpc)));
                CHECK(remote.send_all(frame(1, 2, hello)) && remote.send_all(frame(1, 0, mesh)));
                CHECK(client.subscribe(1, tx));
                CHECK(received(fd, frame(1, 1, {}, 1)) && received(fd, frame(1, 0, hello)) && received(fd, frame(2, 2, {}, 1)));
                CHECK(received(fd, frame(2, 0, hello)));
                if (view == 1) CHECK(received(fd, frame(2, 0, line("na"))));
                CHECK(received(fd, frame(2, 0, mesh)) && received(fd, frame(1, 0, mesh)));
                // Only forward mesh traffic after both topic grafts.
                CHECK(received(fd, frame(1, 0, tx ? field(0, with_tx) : join_rpc)));
                return 0;
            };
            if (view == 1) {
#include "copies_test.hpp"
            }
            if (view == 1) {
                int a[2], b[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, a) && !socketpair(AF_UNIX, SOCK_STREAM, 0, b));
                PeerSocket source(a[0], genesis), sender(a[1]), sink(b[0], genesis), reader(b[1]);
                CHECK(!connect_peer(source, sender, a[1], true) && !connect_peer(sink, reader, b[1], true));
                std::array routes{std::ref(source), std::ref(sink)};
                std::vector<Data> batch(256, Data{2});
                batch.front() = {1};
                auto repeated = frame(2, 0, publication(tx_topic, encode_tx_gossip(batch)));
                auto vote = encode_consensus_gossip(packet(2, h.hash, {}, sign(*prepare)));
                CHECK(sender.send_all(repeated) && sender.send_all(repeated));
                CHECK(sender.send_all(frame(2, 0, publication(topic, vote))));
                source.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(1);
                auto result = PeerSocket::next_from(routes, genesis, {});
                CHECK(result && result->packet == vote);
                unsigned calls = 0;
                PeerSocket::relay_transactions(routes, [&](Bytes raw) {
                    ++calls;
                    return raw.front() == 1 ? PoolResult::added : PoolResult::invalid;
                });
                CHECK(calls == 17);
                sink.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(60);
                CHECK(!sink.next_publication(genesis) && sink.expired);
                batch.resize(1);
                CHECK(received(b[1], frame(1, 0, publication(tx_topic, encode_tx_gossip(batch)))));
                unsigned char extra;
                CHECK(recv(a[1], &extra, 1, MSG_DONTWAIT) < 0 && recv(b[1], &extra, 1, MSG_DONTWAIT) < 0);
                // Refusals that an honest peer can cause take nothing else away. More than a second's share waits.
                std::vector<Data> many(5000);
                for (size_t i = 0; i < many.size(); ++i) many[i] = Data(110, i), many[i][0] = 3 + i % 2, many[i][1] = i >> 8;
                auto offer = [&](size_t from, size_t to) {
                    for (size_t i = from; i < to; i += 250)
                        reader.send_all(frame(2, 0, publication(tx_topic, encode_tx_gossip(std::span(many).subspan(i, 250)))));
                };
                std::vector<Data> taken;
                source.background = [&] {
                    PeerSocket::relay_transactions(routes, [&](Bytes raw) {
                        taken.emplace_back(raw.begin(), raw.end());
                        return raw.front() == 3 ? PoolResult::used_nonce : PoolResult::added;
                    });
                    if (taken.size() >= many.size()) source.deadline = {};
                    return true;
                };
                // Queue the first 1,000 transactions and the vote before starting the reader.
                int space = 256 << 10;
                CHECK(!setsockopt(b[1], SOL_SOCKET, SO_SNDBUF, &space, sizeof space));
                offer(0, 1000);
                CHECK(reader.send_all(frame(2, 0, publication(topic, vote))));
                source.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                result = PeerSocket::next_from(routes, genesis, {});
                CHECK(result && result->packet == vote && taken.empty()); // The vote goes first.
                std::thread writer(offer, 1000, many.size());
                result = PeerSocket::next_from(routes, genesis, {});
                writer.join();
                CHECK(!result && source.expired && taken == many);
                source.background = {};
                for (int fd : {a[0], a[1], b[0], b[1]}) close(fd);
            }
            if (view == 1) {
                for (bool goaway : {false, true}) {
                    int link[2];
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                    PeerSocket client(link[0], genesis), remote(link[1]);
                    CHECK(!connect_peer(client, remote, link[1]));
                    auto header = goaway ? frame(0, 0, {}, 3) : frame(7, 16, {}, 1);
                    if (goaway) header.back() = 2;
                    CHECK(remote.send_all(header) && !client.next_publication(genesis));
                    CHECK(client.drop_details().find(goaway ? "rule=yamux-goaway code=2" :
                          "rule=yamux-header kind=1 flags=16 stream=7") != std::string::npos);
                    close(link[0]);
                    close(link[1]);
                }
                // A quiet route may carry controls for several views between publications.
                using namespace std::chrono;
                int link[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                PeerSocket client(link[0], genesis), remote(link[1]);
                CHECK(!connect_peer(client, remote, link[1]));
                Data controls;
                for (int i = 0; i < 64; ++i) append(controls, frame(1, 0, {}, 1));
                CHECK(remote.send_all(controls));
                client.deadline = steady_clock::now() + milliseconds(1100);
                CHECK(!client.next_publication(genesis) && client.expired);
                auto vote = encode_consensus_gossip(packet(2, h.hash, {}, sign(*prepare)));
                CHECK(remote.send_all(controls) && remote.send_all(frame(2, 0, publication(topic, vote))));
                client.deadline = steady_clock::now() + seconds(2);
                auto got = client.next_publication(genesis);
                CHECK(got && got->packet == vote && !client.disconnected);
                CHECK(remote.send_all(controls) && remote.send_all(controls));
                CHECK(!client.next_publication(genesis) && client.disconnected);
                CHECK(client.drop_details().find("rule=yamux-control-limit") != std::string::npos);
                close(link[0]);
                close(link[1]);
            }
            if (view == 1) {
                // A subscribed peer receives the body once on the block topic, after the vote.
                int link[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                PeerSocket publisher(link[0], genesis), subscriber(link[1]);
                CHECK(!connect_peer(publisher, subscriber, link[1]));
                auto path = "/n42/" + hex(Bytes(genesis).first(4)).substr(2) + "/block/ssz_snappy";
                Data blocks(path.begin(), path.end()), sub{8, 1};
                append(sub, field(18, blocks));
                CHECK(subscriber.send_all(frame(2, 0, field(0, field(10, sub)))));
                auto drain = [&] {
                    publisher.deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(60);
                    return !publisher.next_publication(genesis) && publisher.expired;
                };
                CHECK(drain());
                std::array routes{std::ref(publisher)};
                auto vote = encode_consensus_gossip(packet(2, h.hash, {}, sign(*prepare)));
                CHECK(publisher.publish_vote(vote));
                PeerSocket::queue_push(routes, 3, genesis, block);
                CHECK(drain() && received(link[1], frame(1, 0, publication(topic, vote))));
                CHECK(received(link[1], frame(1, 0, publication(blocks, encode_consensus_gossip(block)))));
                CHECK(received(link[1], frame(3, 1, {}, 1)));
                Data header(12);
                CHECK(subscriber.receive(header));
                Data pushed((header[10] << 8) | header[11]);
                CHECK(subscriber.receive(pushed));

                // Cross the initial yamux window. Inject a vote after the first fragment.
                Data large(1 << 20, 42), literal{128, 128, 64, 248, 255, 255, 15};
                append(literal, large);
                auto expected = publication(blocks, literal);
                auto next_vote = publication(topic, vote);
                append(expected, next_vote);
                PeerSocket::queue_push(routes, 0, genesis, large);
                timeval limit{3, 0};
                CHECK(!setsockopt(link[1], SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit));
                auto reading = std::async(std::launch::async, [&] {
                    Data got;
                    while (got.size() < expected.size()) {
                        if (!subscriber.receive(header)) return false;
                        Data part((header[10] << 8) | header[11]);
                        if (part.empty() || header[3] || header[7] != 1 || !subscriber.receive(part)) return false;
                        if (got.empty() && !subscriber.send_all(frame(2, 0, next_vote))) return false;
                        append(got, part);
                        header[1] = 1;
                        if (!subscriber.send_all(header)) return false;
                    }
                    return got == expected && subscriber.send_all(frame(2, 0, next_vote));
                });
                publisher.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
                CHECK(publisher.next_publication(genesis) && publisher.publish_vote(vote));
                CHECK(publisher.next_publication(genesis) && reading.get());
                CHECK(subscriber.send_all(frame(2, 4, {})));
                CHECK(!publisher.next_publication(genesis) && publisher.disconnected);
                CHECK(publisher.drop_details().find("rule=gossip-closed") != std::string::npos);
                close(link[0]);
                close(link[1]);
            }
            if (view == 1) {
                // Never replenish the optional push window. The next block must still get a new stream.
                using namespace std::chrono;
                int link[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                PeerSocket publisher(link[0], genesis), subscriber(link[1]);
                CHECK(!connect_peer(publisher, subscriber, link[1]));
                std::array routes{std::ref(publisher)};
                PeerSocket::queue_push(routes, 3, genesis, Data(1 << 20, 42));
                timeval limit{8, 0};
                CHECK(!setsockopt(link[1], SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit));
                auto reading = std::async(std::launch::async, [&] {
                    Data control(12);
                    if (!subscriber.receive(control) || control != frame(3, 1, {}, 1)) return false;
                    for (int i = 0; i < 16; ++i) {
                        Data header(12), body(16384);
                        if (!subscriber.receive(header) || header[7] != 3 || header[10] != 64 || !subscriber.receive(body)) return false;
                    }
                    return subscriber.receive(control) && control == frame(3, 8, {}, 1) &&
                           subscriber.receive(control) && control == frame(5, 1, {}, 1);
                });
                publisher.deadline = steady_clock::now() + seconds(6);
                CHECK(!publisher.next_publication(genesis) && publisher.expired && !publisher.disconnected);
                PeerSocket::queue_push(routes, 5, genesis, block);
                publisher.deadline = steady_clock::now() + milliseconds(100);
                CHECK(!publisher.next_publication(genesis) && publisher.expired && reading.get());
                close(link[0]);
                close(link[1]);
            }
            if (view == 1) for (int pause : {1, 3, 10}) {
                // A full send buffer on one body reply must not delay another socket's vote.
                int stalled[2], ready[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, stalled));
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, ready));
                PeerSocket slow(stalled[0], genesis), reader(stalled[1]);
                PeerSocket live(ready[0], genesis), writer(ready[1]);
                int capacity = 8192;
                timeval timeout{2, 0};
                CHECK(!setsockopt(stalled[0], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof capacity));
                CHECK(!setsockopt(stalled[0], SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof timeout));
                CHECK(!connect_peer(slow, reader, stalled[1]) && !connect_peer(live, writer, ready[1]));
                slow.lookup = [](uint64_t, const Hash*) { return Data(1 << 20, 42); };
                CHECK(reader.send_all(frame(4, 1, hello)));
                CHECK(reader.send_all(frame(4, 0, line("/rpc/block_by_hash/1/ssz_snappy"))));
                CHECK(reader.send_all(frame(4, 4, h.hash)));
                std::array group{std::ref(slow), std::ref(live)};
                using namespace std::chrono;
                auto start = steady_clock::now();
                slow.deadline = start + seconds(1);
                auto vote = encode_consensus_gossip(packet(2, h.hash, {}, sign(*prepare)));
                auto sent = std::async(std::launch::async, [&] {
                    std::this_thread::sleep_for(milliseconds(50));
                    return writer.send_all(frame(2, 0, publication(topic, vote)));
                });
                auto result = PeerSocket::next_from(group, genesis, {});
                CHECK(sent.get() && result && result->packet == vote && !live.disconnected);
                CHECK(steady_clock::now() - start < milliseconds(500));
                // While the reader executes a block, keep the route and resume the partial frame before the vote.
                slow.deadline = start + seconds(pause);
                CHECK(!slow.next_publication(genesis) && slow.expired && !slow.disconnected);
                CHECK(slow.publish_vote(vote));
                CHECK(!setsockopt(stalled[1], SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof timeout));
                auto resume = std::async(std::launch::async, [&] {
                    Data header(12);
                    while (reader.receive(header)) {
                        if (header[1]) continue;
                        Data body((header[10] << 8) | header[11]);
                        if (!reader.receive(body)) return false;
                        if (header[7] == 1) return body == publication(topic, vote) && reader.send_all(frame(2, 0, body));
                    }
                    return false;
                });
                slow.deadline = steady_clock::now() + seconds(2);
                auto echo = slow.next_publication(genesis);
                CHECK(resume.get() && echo && echo->packet == vote && !slow.disconnected);
                if (pause == 10) {
                    // This time even the vote cannot drain.
                    CHECK(slow.publish_vote(Data(65500, 1)));
                    slow.deadline = steady_clock::now() + seconds(7);
                    CHECK(!slow.next_publication(genesis) && slow.disconnected && !slow.expired);
                    CHECK(slow.drop_details().find("rule=vote-stalled") != std::string::npos);
                }
                for (int fd : {stalled[0], stalled[1], ready[0], ready[1]}) close(fd);
            }
            CHECK(!connect_peer(client_peer, script, pair[1]));
            client_peer.deadline = std::chrono::steady_clock::now();
            CHECK(!client_peer.next_publication(genesis) && client_peer.expired);
            client_peer.deadline = std::chrono::steady_clock::time_point::max();
            auto expect = [&](Bytes expected) { return received(pair[1], expected); };
            int other_pair[2];
            CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, other_pair));
            CHECK(!setsockopt(other_pair[0], SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline));
            PeerSocket other_peer(other_pair[0], genesis), other_script(other_pair[1]);
            const bool split = view == 10 || view == 14;
            if (split) CHECK(!connect_peer(other_peer, other_script, other_pair[1]));
            if (view <= 2) {
                // Drive consecutive leader rounds without echoing our own Prepared.
                auto leader = a;
                leader.directory = dir / "leader";
                if (view == 1) CHECK(fs::create_directory(leader.directory) && leader.initialize({}));
                int sockets[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sockets));
                CHECK(!setsockopt(sockets[0], SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline));
                PeerSocket client(sockets[0], genesis), remote(sockets[1]);
                CHECK(!connect_peer(client, remote, sockets[1]));
                std::array routes{std::ref(client)};
                auto send = [&](Bytes bare) {
                    return remote.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(bare))));
                };
                if (view == 1) {
                    // Restart the scheduled leader after either durable voting phase.
                    for (bool committed : {false, true}) {
                        auto node = leader;
                        node.directory = dir / (committed ? "restart-commit" : "restart-vote");
                        CHECK(fs::create_directory(node.directory) && node.initialize({}));
                        secret = secrets[0];
                        auto proposal = ProfileVoter(node, g).lead_peers(routes, view, h.time, pending, sign, 0);
                        CHECK(proposal && proposal->block == block);
                        if (committed) {
                            CHECK(ProfileVoter(node, g).commit_peers(routes, encode_consensus_gossip(prepared), block, view, sign));
                        }
                        CHECK(send(prepared));
                        if (!committed) {
                            Data response{0};
                            append(response, Bytes(genesis).first(4));
                            chunk(response, block);
                            CHECK(remote.send_all(frame(3, 2, hello)));
                            CHECK(remote.send_all(frame(3, 0, line("/rpc/block_by_hash/1/ssz_snappy"))));
                            CHECK(remote.send_all(frame(3, 4, response)));
                        }
                        CHECK(!ProfileVoter(node, g).handle_consensus(rival_offer, conflict, view, other.time, sign));
                        CHECK(send(decide));
                        unsigned signatures = 0, events = 0;
                        auto next = [&](uint64_t current, bool leading) -> std::optional<ProfileVoter::Tick> {
                            if (current != view || leading || ++events > 2) return {};
                            return ProfileVoter::Tick{h.time, {}, 2 * events + 1};
                        };
                        auto stopped = ProfileVoter(node, g).run_views(routes, 0, next,
                            [&](Bytes bytes) {
                                ++signatures;
                                return std::ranges::equal(bytes, *commit) ? sign(bytes) : Data{};
                            });
                        CHECK(stopped == 2 && events == 2 && signatures == (committed ? 0 : 1));
                        CHECK(ProfileVoter(node, g).recover().value().block == h.hash);
                    }
                    // Two live leader ticks on one connection, with no caller pacing.
                    auto live = leader;
                    live.directory = dir / "live-leader";
                    CHECK(fs::create_directory(live.directory) && live.initialize({}));
                    using namespace std::chrono;
                    auto grid = sys_seconds{seconds(parent.time)};
                    // Another member's connection ends while the leader waits for its second slot.
                    int gone[2];
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, gone));
                    PeerSocket lost(gone[0], genesis), lost_end(gone[1]);
                    CHECK(!connect_peer(lost, lost_end, gone[1]));
                    std::vector<std::reference_wrapper<PeerSocket>> links(routes.begin(), routes.end());
                    links.push_back(std::ref(lost));
                    unsigned signatures = 0, entered = 0, asked = 0;
                    Hash last{};
                    auto next = [&](uint64_t current, bool leading) -> std::optional<ProfileVoter::Tick> {
                        if (!leading || current > 2) return {};
                        if (current == 2 && !entered++) {
                            if (!remote.send_all(frame(0, 1, {}, 2)) || shutdown(gone[1], SHUT_RDWR)) return {};
                            grid += ceil<duration<int64_t, std::ratio<8>>>(system_clock::now() - grid);
                        } else if (current == 1) grid += ceil<duration<int64_t, std::ratio<8>>>(system_clock::now() - grid);
                        // New connections come without end, also while the votes are collected.
                        client.interrupted = {};
                        if (current == 2 && ProfileVoter(live, g).can_reenter(2)) client.interrupted = [&] {
                            std::this_thread::sleep_for(milliseconds(50));
                            return ++asked;
                        };
                        return ProfileVoter::Tick{std::nullopt, {}, uint32_t(2 * current + 1)};
                    };
                    const auto timed_sign = [&](Bytes bytes) {
                        if (system_clock::now() < grid) return Data{};
                        if (signatures == 4) {
                            Data queued(65536);
                            auto n = recv(sockets[1], queued.data(), queued.size(), MSG_DONTWAIT | MSG_PEEK);
                            if (n <= 0 || std::ranges::search(Bytes(queued).first(n), frame(0, 2, {}, 2)).empty())
                                return Data{};
                        }
                        ++signatures;
                        if (bytes.size() == 32 || bytes[7] == 1) return sign(bytes);
                        std::ranges::copy(bytes.subspan(56, 32), last.begin());
                        for (auto sender : {1, 2}) {
                            secret = secrets[sender];
                            auto vote = packet(bytes[7], last, {}, sign(bytes), {}, bytes[48]);
                            vote[49] = sender;
                            if (!send(vote)) return Data{};
                        }
                        secret = secrets[0];
                        return sign(bytes);
                    };
                    std::optional<uint64_t> stopped;
                    // As the node does it: without the lost connection, and again in the same view.
                    while (!(stopped = ProfileVoter(live, g).run_views(links, 0, next, timed_sign)) && signatures == 4)
                        std::erase_if(links, [](PeerSocket& peer) { return peer.disconnected; });
                    client.interrupted = {};
                    std::cerr << entered << " times in the view of one slot\n";
                    CHECK(entered > 2 && asked > 2 && ProfileVoter(live, g).can_reenter(3) && !ProfileVoter(live, g).can_reenter(4));
                    CHECK(system_clock::now() < grid + seconds(4)); // It led in that slot, not in the one after it.
                    std::cerr << "a connection ends before the slot, views led up to " << stopped.value_or(0) << '\n';
                    close(gone[0]);
                    close(gone[1]);
                    CHECK(stopped == 3 && signatures == 8 && lost.disconnected);
                    CHECK(ProfileVoter(live, g).recover().value().block == last);
                    CHECK(!ProfileVoter(live, g).handle_consensus(rival_offer, conflict, view, other.time, sign));
                    for (auto kind : {2, 3}) {
                        for (auto sender : {1, 2}) {
                            secret = secrets[sender];
                            auto vote = packet(kind, h.hash, {}, sign(kind == 2 ? *prepare : *commit));
                            vote[49] = sender;
                            CHECK(send(vote));
                        }
                    }
                } else {
                    // Reopen in view 2 with the parent locked but still awaiting Decide.
                    auto node = leader;
                    node.directory = dir / "restart-locked-parent";
                    CHECK(fs::create_directory(node.directory) && node.initialize({}));
                    secret = secrets[0];
                    auto reopen = [&] { return ProfileVoter(node, g); };
                    CHECK(reopen().handle_consensus(first_offer, first_block, 1, parent.time, sign));
                    CHECK(reopen().reserve_commit(1, prior_qc, first_block));
                    auto late = packet(4, parent.hash, prior_qc);
                    late[5] = 1;
                    CHECK(send(late));
                    CHECK(remote.send_all(frame(2, 0, publication(decisions, old_decision))));
                    CHECK(send(decide));
                    auto prepared = reopen().vote_peers(routes, 3, view, h.time, sign);
                    CHECK(prepared && prepared->vote.empty() && reopen().recover().value().block == genesis);
                    auto published = reopen().vote_peers(routes, 5, view, h.time, sign);
                    CHECK(published && published->finalized == 1 && reopen().recover().value().block == parent.hash);
                    unsigned events = 0, signatures = 0;
                    auto next = [&](uint64_t current, bool leading) -> std::optional<ProfileVoter::Tick> {
                        if (current != view || !leading || ++events != 1) return {};
                        return ProfileVoter::Tick{h.time, pending, 0};
                    };
                    auto stopped = reopen().run_views(routes, view, next,
                        [&](Bytes bytes) { ++signatures; return sign(bytes); });
                    CHECK(stopped == 3 && events == 1 && signatures == 3);
                    CHECK(reopen().recover().value().block == h.hash);
                    CHECK(!reopen().handle_consensus(rival_offer, conflict, view, other.time, sign));
                    CHECK(send(decide));
                }
                secret = secrets[0];
                unsigned signatures = 0;
                auto result = ProfileVoter(leader, g).lead_round(routes, view, h.time, pending,
                    [&](Bytes bytes) { ++signatures; return sign(bytes); }, 0);
                CHECK(result && decode_consensus_gossip(*result) == decide);
                CHECK(signatures == (view == 1 ? 4 : 3));
                CHECK(ProfileVoter(leader, g).recover().value().block == h.hash);
                CHECK(!ProfileVoter(leader, g).handle_consensus(rival_offer, conflict, view, other.time, sign));
                secret = secrets[2];
                close(sockets[0]);
                close(sockets[1]);
            }
            int idle_pair[2];
            CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, idle_pair));
            PeerSocket idle_peer(idle_pair[0], genesis), idle_script(idle_pair[1]);
            if (view == 1) {
                first_block = block;
                first_offer = offer;
            }
            if (view == 2) {
                // The child arrives once, before the parent Decide.
                CHECK(!setsockopt(idle_pair[0], SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline));
                CHECK(!connect_peer(idle_peer, idle_script, idle_pair[1]));
                unsigned id = 3;
                std::array routes{std::ref(idle_peer)};
                auto reply = [&](unsigned id, Bytes body) {
                    Data response{0};
                    append(response, Bytes(genesis).first(4));
                    chunk(response, body);
                    return idle_script.send_all(frame(id, 2, hello)) &&
                        idle_script.send_all(frame(id, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) &&
                        idle_script.send_all(frame(id, 4, response));
                };
                // A Decide can overtake Vote or Timeout collection after restart.
                for (std::string name : {"collect-decide", "collect-e17", "timeout-decide", "timeout-e17",
                                         "locked-decide", "locked-e17"}) {
                    bool collecting = name.starts_with("collect-");
                    bool wrapped = name.ends_with("-e17");
                    bool locked = collecting || name.starts_with("locked-");
                    auto receiver = wire;
                    receiver.directory = dir / name;
                    CHECK(fs::create_directory(receiver.directory) && receiver.initialize({}));
                    auto reopen = [&] { return ProfileVoter(receiver, g); };
                    auto first = reopen().handle_consensus(first_offer, first_block, 1, parent.time, sign);
                    CHECK(first && !first->vote.empty());
                    if (collecting) CHECK(reopen().adopt_prepare(1, prior_qc, first_block));
                    else if (locked) CHECK(reopen().reserve_commit(1, prior_qc, first_block));
                    auto local_vote = encode_consensus_gossip(first->vote);
                    if (!wrapped) {
                        auto wrong = packet(7, parent.hash, prior_qc);
                        wrong[5] = 1;
                        CHECK(idle_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(wrong)))));
                        if (!locked) CHECK(reply(id, first_block));
                        if (collecting) CHECK(!reopen().collect_peer(idle_peer, local_vote));
                        else CHECK(!reopen().timeout_peers(routes, id, 1, sign));
                        idle_peer.disconnected = false;
                        CHECK(reopen().recover().value().block == genesis);
                        id += 2;
                    }
                    auto proof = packet(7, parent.hash, justify);
                    proof[5] = 1;
                    auto payload = wrapped ? old_decision : encode_consensus_gossip(proof);
                    CHECK(idle_script.send_all(frame(2, 0, publication(wrapped ? decisions : topic, payload))));
                    // The peer no longer serves the block once locked.
                    if (!locked) CHECK(reply(id, first_block));
                    if (collecting) {
                        auto result = reopen().collect_peer(idle_peer, local_vote);
                        CHECK(result && decode_consensus_gossip(*result) == proof);
                        CHECK(received(idle_pair[1], frame(1, 0, publication(topic, *result))));
                        CHECK(received(idle_pair[1], frame(1, 0, publication(decisions, old_decision))));
                    } else {
                        unsigned signatures = 0;
                        auto next = reopen().timeout_peers(routes, id, 1, [&](Bytes bytes) {
                            ++signatures;
                            return sign(bytes);
                        });
                        CHECK(next && next->view == 2 && next->tc.empty() && signatures == 1);
                    }
                    CHECK(reopen().recover().value().block == parent.hash);
                    CHECK(!reopen().reserve_commit(1, prior_qc, first_block));
                    auto rooted = offer;
                    std::ranges::copy(h.tx_root, rooted.end() - 32);
                    rooted.back() ^= 1;
                    CHECK(!reopen().handle_consensus(rooted, block, view, h.time, sign));
                    rooted.back() ^= 1;
                    auto vote = reopen().handle_consensus(rooted, block, view, h.time, sign);
                    CHECK(vote && !vote->vote.empty());
                    CHECK(!reopen().handle_consensus(rival_offer, conflict, view, other.time, sign));
                    auto second = reopen().handle_consensus(prepared, block, view, h.time, sign);
                    CHECK(second && !second->vote.empty());
                    CHECK(reopen().handle_consensus(decide, block, view, h.time, {}));
                    CHECK(reopen().recover().value().block == h.hash);
                    id += 2;
                }
                for (std::string name : {"late-prepared", "late-prepared-commit", "prepared-first", "early-child",
                                         "held-child", "timeout-child", "collector-child", "pending-child", "delivered-child",
                                         "closed-collector", "closed-collector-voted",
                                         "attached-delivered", "attached-timeout", "attached-decide", "pending-timeout",
                                         "fresh-timeout-child", "fresh-timeout-commit"}) {
                    auto current = name.starts_with("late-prepared") ? 2u : 1u;
                    bool early_prepare = current == 2 || name == "prepared-first";
                    bool held = !early_prepare && name != "early-child";
                    bool attached = name.starts_with("attached-");
                    bool delivered = name == "delivered-child" || name == "attached-delivered";
                    bool closed = name.starts_with("closed-collector");
                    bool voted = name == "closed-collector-voted";
                    bool pending = name.starts_with("pending-") || delivered || name == "attached-decide";
                    bool collecting = closed || name == "collector-child";
                    bool timed_out = name.ends_with("-timeout") || name == "timeout-child" || name == "collector-child";
                    auto receiver = wire;
                    receiver.directory = dir / name;
                    CHECK(fs::create_directory(receiver.directory) && receiver.initialize({}));
                    auto reopen = [&] { return ProfileVoter(receiver, g); };
                    if (early_prepare) {
                        auto proof = packet(4, parent.hash, prior_qc);
                        proof[5] = 1;
                        unsigned signed_votes = 0;
                        for (bool repeat : {false, true}) {
                            CHECK(idle_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(proof)))));
                            if (!repeat) CHECK(reply(id, first_block));
                            auto adopted = reopen().vote_peer(idle_peer, id, current, h.time,
                                [&](Bytes bytes) { ++signed_votes; return sign(bytes); });
                            CHECK(adopted && adopted->view == current && adopted->vote.empty() && !signed_votes);
                        }
                        CHECK(reopen().recover().value().block == genesis);
                        CHECK(!reopen().handle_consensus(first_offer, first_block, 1, parent.time, sign));
                        CHECK(!reopen().reserve_commit(1, prior_qc, first_block));
                        id += 2;
                    }
                    if (held && (!collecting || voted)) CHECK(reopen().handle_consensus(first_offer, first_block, 1, parent.time, sign));
                    auto active = reopen();
                    if (pending) {
                        auto proof = packet(4, parent.hash, prior_qc);
                        proof[5] = 1;
                        auto outgoing = active.handle_consensus(proof, first_block, 1, h.time, sign);
                        CHECK(outgoing && !outgoing->vote.empty());
                        active.pending_commit_view = 1;
                    }
                    if (collecting) active.collecting_commit_view = 1;
                    auto child = (held && name != "fresh-timeout-commit") || (early_prepare && name != "late-prepared-commit")
                        ? packet(1, h.hash, prior_qc, proposal) : offer;
                    if (attached) child = packet(1, h.hash, start, proposal, prior_qc);
                    if (current == 2) {
                        CHECK(!reopen().adopt_prepare(current, prior_qc, first_block));
                        CHECK(!reopen().handle_consensus(child, conflict, current, h.time, {}));
                    }
                    CHECK(idle_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(child)))));
                    if (!early_prepare && !pending) CHECK(reply(id, first_block));
                    bool fresh = name.starts_with("fresh-timeout");
                    if (!fresh) {
                        auto learned = active.vote_peers(routes, id, current, h.time, {});
                        CHECK(learned && learned->view == (held ? 1 : 2) && learned->vote.empty());
                        CHECK(learned->held_for_commit == held && learned->replay_after == (attached ? 0 : 1));
                        CHECK(reopen().recover().value().block == genesis);
                        if (timed_out) {
                            id += 2;
                            if (!pending) CHECK(reply(id, first_block));
                        }
                    }
                    if (timed_out || fresh) {
                        auto jump = active.timeout_peers(routes, id, 1, sign);
                        CHECK(jump && jump->view == 2 && jump->tc.empty());
                        CHECK(reopen().recover().value().block == genesis);
                        auto retry = reopen().reserve_timeout(1);
                        CHECK(retry && retry->high_qc == (name == "fresh-timeout-commit" ? justify : prior_qc));
                        CHECK(!reopen().reserve_commit(1, prior_qc, first_block));
                    }
                    if (closed) {
                        active.collecting_commit_view = 0;
                        CHECK(reply(id + 2, first_block));
                        auto jump = active.vote_peers(routes, id + 2, 1, h.time, {});
                        CHECK(jump && jump->view == (voted ? 1 : 2) && jump->vote.empty() && jump->replay_after == 1);
                        CHECK(reopen().recover().value().block == genesis);
                        id += 2;
                    }
                    if (voted || name == "held-child") {
                        auto proof = packet(4, parent.hash, prior_qc);
                        proof[5] = 1;
                        auto commit_vote = reopen().handle_consensus(proof, first_block, 1, h.time, sign);
                        CHECK(commit_vote && !commit_vote->vote.empty());
                    }
                    if (voted || delivered || name == "held-child") {
                        active.pending_commit_view = 0;
                        auto jump = active.vote_peers(routes, id + 2, 1, h.time, {});
                        CHECK(jump && jump->view == 2 && jump->vote.empty());
                        CHECK(!jump->held_for_commit && jump->replay_after == (attached ? 0 : 1));
                        CHECK(reopen().recover().value().block == genesis);
                    }
                    auto parent_decide = packet(7, parent.hash, justify);
                    parent_decide[5] = 1;
                    // The peer no longer serves the locked parent. Keep pending delivery state if needed.
                    auto payload = early_prepare ? old_decision : encode_consensus_gossip(parent_decide);
                    CHECK(idle_script.send_all(frame(2, 0, publication(early_prepare ? decisions : topic, payload))));
                    bool waiting = pending && !delivered && !timed_out;
                    auto finalized = waiting ? active.vote_peers(routes, id + 2, 1, h.time, {})
                                             : reopen().vote_peers(routes, id + 2, 2, h.time, {});
                    CHECK(finalized && finalized->view == 2 && finalized->vote.empty());
                    auto tip = reopen().recover().value();
                    CHECK(tip.block == parent.hash);
                    // The attachment proves the parent but Start cannot justify the child.
                    if (attached) CHECK(idle_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(offer)))));
                    CHECK(reply(id + 4, block));
                    auto replayed = reopen().vote_peer(idle_peer, id + 4, 2, h.time, sign, tip.view);
                    CHECK(replayed && !replayed->vote.empty());
                    CHECK(!reopen().handle_consensus(rival_offer, conflict, view, other.time, sign));
                    CHECK(reopen().handle_consensus(prepared, block, view, h.time, sign));
                    CHECK(reopen().handle_consensus(decide, block, view, h.time, {}));
                    CHECK(reopen().recover().value().block == h.hash);
                    // Drain lookup requests and votes before reusing this scripted socket.
                    unsigned char sent[4096];
                    while (recv(idle_pair[1], sent, sizeof sent, MSG_DONTWAIT) > 0) {}
                    id += 6;
                }
                // One publication, two lookup streams, no parent Decide.
                auto receiver = wire;
                receiver.directory = dir / "fetch-branch";
                CHECK(fs::create_directory(receiver.directory) && receiver.initialize({}));
                auto reopen = [&] { return ProfileVoter(receiver, g); };
                auto child = packet(1, h.hash, prior_qc, proposal);
                CHECK(idle_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(child)))));
                CHECK(reply(id, first_block));
                auto learned = reopen().vote_peer(idle_peer, id, view, h.time, sign);
                CHECK(learned && learned->vote.empty() && reopen().recover().value().block == genesis);
                CHECK(reply(id + 2, block));
                auto voted = reopen().vote_peer(idle_peer, id + 2, view, h.time, sign);
                CHECK(voted && !voted->vote.empty());
                CHECK(reopen().handle_consensus(prepared, block, view, h.time, sign));
                CHECK(reopen().handle_consensus(decide, block, view, h.time, {}));
                CHECK(reopen().recover().value().block == h.hash);
                unsigned char sent[4096];
                while (recv(idle_pair[1], sent, sizeof sent, MSG_DONTWAIT) > 0) {}
            }
            if (view == 14) CHECK(!connect_peer(idle_peer, idle_script, idle_pair[1]));
            // An early Timeout must survive the proposal, both vote batches and Decide.
            Data left_timeout, right_timeout, initial_timeout, own_timeout, notice, prepare_timeout;
            if (view == 1 || view == 2 || view == 19) {
                const auto stalled = static_cast<unsigned char>(view + 1);
                auto message = vote_message(VotePhase::timeout, vm.chain_id, genesis, stalled, {});
                auto timeout = [&](unsigned char sender, const Data& high) {
                    secret = secrets[sender];
                    Data bare{5, 0, 0, 0, 0, stalled};
                    bare.resize(13);
                    append(bare, Data{static_cast<unsigned char>(high.size()), 0, 0, 0});
                    append(bare, high);
                    append(bare, Data{sender, 0, 0, 0, 96, 0, 0, 0});
                    append(bare, sign(message));
                    bare.resize(bare.size() + 4);
                    if (view == 19 && sender == 1) {
                        bare[bare.size() - 4] = network_tc.size();
                        bare[bare.size() - 3] = network_tc.size() >> 8;
                        append(bare, network_tc);
                    }
                    bare[1] = bare.size() - 5;
                    bare[2] = (bare.size() - 5) >> 8;
                    return encode_consensus_gossip(bare);
                };
                if (view == 19) CHECK(!network_tc.empty());
                left_timeout = timeout(0, start);
                if (view == 1) {
                    initial_timeout = timeout(1, start);
                    prepare_timeout = timeout(1, qc);
                }
                right_timeout = timeout(1, view == 2 ? qc : decision);
                own_timeout = view == 19 ? timeout(3, decision) : timeout(2, qc);
                secret = secrets[2];
                if (view != 1) CHECK(script.send_all(frame(2, 0, publication(topic, left_timeout))));
            }
            if (view == 1) {
#include "vote_rules_test.hpp"
#include "publish_test.hpp"
#include "lookup_test.hpp"
            }
            const bool pushing = view == 1 || view == 10 || view == 17;
            unsigned char first_stream = pushing ? 5 : 3, stream = first_stream;
            Data leader_body;
            Data leader_rpc;
            auto exchange = [&](Bytes t, Bytes payload, bool rival = false) {
                auto rpc = leader_rpc.empty() ? publication(t, payload) : std::move(leader_rpc);
                leader_rpc.clear();
                auto by_hash = line("/rpc/block_by_hash/1/ssz_snappy");
                Data answer{0};
                append(answer, Bytes(genesis).first(4));
                chunk(answer, rival ? conflict : block);
                auto id = stream;
                stream += 2;
                auto push = line("/rpc/block_push/1/ssz_snappy");
                bool pushed = id == first_stream && view != 18;
                bool rejected = view == 10 || view == 11 || view == 13;
                bool hit = view == 14 ? rival : view != 18 && !rejected && !rival;
                // Directory sync or signing failed after the CommitVote record was replaced.
                if ((view == 11 || view == 13) && std::ranges::equal(t, decisions)) hit = true;
                if (pushed) {
                    Data request;
                    if (view == 2) request.push_back(0); // n42-ra block response prefix
                    append(request, Bytes(genesis).first(4));
                    chunk(request, view == 14 ? conflict : block);
                    if (!leader_body.empty()) request = std::move(leader_body);
                    if (view == 10) request[1] ^= 1; // Corrupt the digest after the response code.
                    if (view == 11) request.back() ^= 1;
                    if (view == 13) request.push_back(0);
                    Data frames = frame(4, 1, hello);
                    append(frames, frame(4, 0, push));
                    size_t split = view == 1 ? 130 : 2;
                    for (size_t i = 0; i < split; ++i)
                        append(frames, frame(4, 0, Bytes(request).subspan(i, 1)));
                    append(frames, frame(4, 4, Bytes(request).subspan(split)));
                    if (!script.send_all(frames)) std::abort();
                }
                // Receive Prepared and fetch its block on the pruned connection.
                bool pruned_source = view == 10 && !rival && id != first_stream && std::ranges::equal(t, topic);
                auto& source = pruned_source ? other_script : script;
                if (view == 2 && id == first_stream) {
                    int space = 65536;
                    if (setsockopt(pair[1], SOL_SOCKET, SO_SNDBUF, &space, sizeof space)) std::abort();
                    Data backlog;
                    for (int i = 0; i < 33; ++i) append(backlog, publication(topic, old_vote));
                    append(backlog, publication(decisions, old_decision));
                    append(backlog, rpc);
                    rpc = std::move(backlog);
                }
                if (!payload.empty() && (!source.send_all(frame(2, 0, Bytes(rpc).first(1))) ||
                    !source.send_all(frame(2, 0, Bytes(rpc).subspan(1))))) std::abort();
                if (!hit && (!source.send_all(frame(id, 2, hello)) || !source.send_all(frame(id, 0, by_hash)))) std::abort();
                // Queue a conflicting proposal, interleaved with the lookup on a miss.
                if (id == first_stream && view != 15 && view != 17 &&
                    !source.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(rival_offer)))))
                    std::abort();
                if (!hit && !source.send_all(frame(id, 4, answer))) std::abort();
                auto signer = [&](Bytes bytes) { ++calls; return sign(bytes); };
                auto voter = ProfileVoter(wire, g);
                // Reuse the connections after a rejection.
                client_peer.disconnected = other_peer.disconnected = false;
                // The proposal and queued conflict arrive on the second connection.
                std::array routes{std::ref(other_peer), std::ref(client_peer)};
                auto result = view == 2 ? voter.vote_peers(std::span(routes).last(1), id, view, other.time, signer, 1)
                            : split ? voter.vote_peers(routes, id, view, other.time, signer)
                                    : voter.vote_peer(client_peer, id, view, other.time, signer);
                if (pushed && (!expect(frame(4, 2, {}, 1)) || !expect(frame(4, 0, hello)) ||
                    !expect(frame(4, 0, push)) || !expect(rejected ? frame(4, 8, {}, 1) : frame(4, 4, Data{0}))))
                    std::abort();
                auto lookup_reply = [&](Bytes bytes) {
                    return received(pruned_source ? other_pair[1] : pair[1], bytes);
                };
                if (!hit && (!lookup_reply(frame(id, 1, {}, 1)) || !lookup_reply(frame(id, 0, hello)) ||
                    !lookup_reply(frame(id, 0, by_hash)) || !lookup_reply(frame(id, 4, rival ? other.hash : h.hash))))
                    std::abort();
                if (result && !result->vote.empty() && !expect(frame(1, 0, publication(topic, result->vote))))
                    std::abort();
                if (split && result && !result->vote.empty() && (view != 10 || id == first_stream) &&
                    !received(other_pair[1], frame(1, 0, publication(topic, result->vote)))) {
                    std::cerr << "Missing vote on the second route in view " << unsigned(view) << '\n';
                    std::abort();
                }
                unsigned char extra;
                if (recv(pair[1], &extra, 1, MSG_DONTWAIT) >= 0 ||
                    (split && recv(other_pair[1], &extra, 1, MSG_DONTWAIT) >= 0)) std::abort();
                return result;
            };
            std::optional<ProfileVoter::ConsensusResult> own;
            if (pushing || view == 15) {
                secret = secrets[proposer];
                auto& scheduled = proposer ? b : a;
                std::array routes{std::ref(client_peer), std::ref(other_peer)};
                auto selected = std::span(routes).first(split ? 2 : 1);
                unsigned signed_count = 0;
                auto propose = [&](RoundOne& member, Bytes body) {
                    return ProfileVoter(member, g).propose_peers(selected, body, view, justify, other.time,
                        [&](Bytes bytes) { ++signed_count; return sign(bytes); }, 3);
                };
                CHECK(!propose(wire, block) && !propose(scheduled, invalid) && !signed_count);
                if (view == 15) CHECK(!setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1));
                auto push = line("/rpc/block_push/1/ssz_snappy");
                auto accept = [&](PeerSocket& remote, Data ack) {
                    return remote.send_all(frame(3, 2, hello)) && remote.send_all(frame(3, 0, push)) &&
                           remote.send_all(frame(3, 4, ack));
                };
                if (pushing) {
                    if (view == 1) {
                        // Gossip data can precede the push response on a busy connection.
                        Data pending;
                        for (auto& byte : join_rpc) append(pending, frame(2, 0, Bytes(&byte, 1)));
                        CHECK(join_rpc.size() > 128 && script.send_all(pending));
                    }
                    CHECK(accept(script, view == 17 ? Data{1} : Data{}));
                    if (split) CHECK(accept(other_script, Data{0}));
                }
                auto lead = [&](RoundOne& member, uint64_t now) {
                    return ProfileVoter(member, g).lead_peers(selected, view, now, pending,
                        [&](Bytes bytes) { ++signed_count; return sign(bytes); }, 3);
                };
                CHECK(!lead(proposer ? a : b, h.time) && !signed_count);
                CHECK(!lead(scheduled, h.time - 1) && !signed_count);
                ProfileVoter active_leader(scheduled, g);
                auto proposal = active_leader.lead_peers(selected, view, h.time + 3, pending,
                    [&](Bytes bytes) { ++signed_count; return sign(bytes); }, 3);
                if (proposal) {
                    CHECK(proposal->block == block);
                    PeerSocket missed(-1, genesis);
                    active_leader.serve(missed);
                    CHECK(missed.lookup(0, &h.hash) == block && missed.lookup(h.number, nullptr) == block);
                    own = std::move(proposal->round);
                }
                if (pushing) {
                    Data request{0};
                    append(request, Bytes(genesis).first(4));
                    chunk(request, block);
                    auto check_push = [&](int fd) {
                        if (!received(fd, frame(3, 1, {}, 1)) || !received(fd, frame(3, 0, hello)) ||
                            !received(fd, frame(3, 0, push))) return false;
                        auto expected = frame(3, 4, request);
                        Data sent(expected.size());
                        if (recv(fd, sent.data(), sent.size(), MSG_DONTWAIT) != ssize_t(sent.size()) ||
                            sent != expected) return false;
                        if (view != 17) leader_body.assign(sent.begin() + 12, sent.end());
                        return true;
                    };
                    CHECK(check_push(pair[1]));
                    if (split) CHECK(check_push(other_pair[1]));
                }
                if (view == 15) {
                    CHECK(!unsetenv("N42_TEST_FAIL_DIR_SYNC"));
                    CHECK(!own && signed_count == 1);
                } else if (view == 17) {
                    unsigned char extra;
                    CHECK(!own && signed_count == 3 && recv(pair[1], &extra, 1, MSG_DONTWAIT) < 0);
                    CHECK(client_peer.disconnected);
                    client_peer.disconnected = false;
                    CHECK(ProfileVoter(scheduled, g).recover().value().block == parent.hash);
                    CHECK(!propose(scheduled, conflict) && signed_count == 3);
                } else {
                    CHECK(own && own->view == view && signed_count == 3);
                    auto expected = frame(1, 0, publication(topic, encode_consensus_gossip(offer)));
                    // Forward the actual publication on the scripted inbound stream.
                    Data sent(expected.size());
                    CHECK(recv(pair[1], sent.data(), sent.size(), MSG_DONTWAIT) == ssize_t(sent.size()));
                    CHECK(sent == expected && expect(frame(1, 0, publication(topic, own->vote))));
                    leader_rpc.assign(sent.begin() + 12, sent.end());
                    if (split) {
                        CHECK(received(other_pair[1], expected));
                        CHECK(received(other_pair[1], frame(1, 0, publication(topic, own->vote))));
                    }
                    CHECK(ProfileVoter(scheduled, g).recover().value().block == parent.hash);
                    CHECK(!propose(scheduled, conflict) && signed_count == 3);
                }
                secret = secrets[2];
            }
            if (view == 15) {
                CHECK(setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1) == 0);
                CHECK(!exchange(topic, encode_consensus_gossip(offer)));
                CHECK(unsetenv("N42_TEST_FAIL_DIR_SYNC") == 0);
                CHECK(!calls);
            } else if (view != 17) {
                // Encode the final zero hint with a Snappy copy from the preceding zero byte.
                auto length = offer.size() - 32;
                Data compressed{static_cast<unsigned char>(128 | (offer.size() & 127)),
                    static_cast<unsigned char>(offer.size() >> 7), static_cast<unsigned char>(length > 256 ? 244 : 240),
                    static_cast<unsigned char>(length - 1)};
                if (length > 256) compressed.push_back((length - 1) >> 8);
                append(compressed, Bytes(offer).first(length));
                append(compressed, Data{126, 1, 0});
                CHECK(!gossip(Bytes(compressed).first(compressed.size() - 1), block, h.hash));
                // Script a one-shot peer and verify the entire request, including write shutdown.
                bool fetched = false;
                auto fetch = [&](Data reply) {
                    int sockets[2];
                    if (socketpair(AF_UNIX, SOCK_STREAM, 0, sockets)) std::abort();
                    PeerSocket client(sockets[0]), server(sockets[1]);
                    Data expected;
                    for (std::string_view line : {"/multistream/1.0.0\n", "/rpc/block_by_hash/1/ssz_snappy\n"}) {
                        expected.push_back(line.size());
                        expected.insert(expected.end(), line.begin(), line.end());
                    }
                    if (!server.send_all(expected) || !server.send_all(reply) || shutdown(sockets[1], SHUT_WR))
                        std::abort();
                    auto result = ProfileVoter(wire, g).handle_gossip(compressed, [&](const Hash& hash) {
                        auto body = PeerStream(client).block_by_hash(genesis, hash);
                        fetched = !body.empty();
                        return body;
                    }, view, other.time, [&](Bytes bytes) { ++calls; return sign(bytes); });
                    append(expected, h.hash);
                    Data request(expected.size());
                    unsigned char extra;
                    if (recv(sockets[1], request.data(), request.size(), MSG_DONTWAIT) != ssize_t(request.size()) ||
                        request != expected || recv(sockets[1], &extra, 1, MSG_DONTWAIT) != 0)
                        std::abort();
                    close(sockets[0]);
                    close(sockets[1]);
                    return result;
                };
                Data response{0};
                append(response, Bytes(genesis).first(4));
                auto wrong = response;
                chunk(wrong, conflict);
                CHECK(!fetch(wrong) && !fetched);
                CHECK(!fetch({3}) && !fetched);
                chunk(response, block);
                auto trailing = response;
                trailing.push_back(0);
                CHECK(!fetch(trailing) && !fetched);
                wrong = response;
                wrong[1] ^= 1;
                CHECK(!fetch(wrong) && !fetched);
                wrong = response;
                wrong.pop_back();
                CHECK(!fetch(wrong) && !fetched);
                CHECK(!calls);
                auto first = exchange(topic, compressed);
                CHECK(first && first->view == view && decode_consensus_gossip(first->vote) == packet(2, h.hash, {}, sign(*prepare)));
                std::optional<ProfileVoter::ConsensusResult> early;
                auto collect = [&](Bytes request, const Data& reply) {
                    client_peer.disconnected = other_peer.disconnected = false;
                    secret = secrets[0];
                    auto left = own && !proposer ? own : early ? early : ProfileVoter(a, g).handle_gossip(encode_consensus_gossip(request), lookup, view, h.time, sign);
                    secret = secrets[1];
                    auto right = own && proposer ? own : ProfileVoter(b, g).handle_gossip(encode_consensus_gossip(request), lookup, view, h.time, sign);
                    secret = secrets[2];
                    own.reset();
                    if (!left || !right) return Data{};
                    auto leader = voter();
                    std::array votes{reply, left->vote, right->vote};
                    if (leader.collect_gossip(std::span(votes).first(2))) return Data{};
                    auto invalid = votes;
                    invalid[2] = reply;
                    if (leader.collect_gossip(invalid)) return Data{};
                    for (auto offset : {0, 1, 5, 17, 49, 53, 57, 153}) {
                        invalid = votes;
                        auto changed = decode_consensus_gossip(votes[2]);
                        changed[offset] ^= offset == 49 ? 4 : 1;
                        invalid[2] = encode_consensus_gossip(changed);
                        if (leader.collect_gossip(invalid)) return Data{};
                    }
                    auto expected = leader.collect_gossip(votes, &published);
                    if (!expected) return Data{};
                    auto send = [&](Bytes channel, Bytes vote) {
                        return script.send_all(frame(2, 0, publication(channel, vote)));
                    };
                    auto collector = ProfileVoter(wire, g);
                    auto collect_again = [&](Bytes vote) {
                        client_peer.disconnected = false; // Reuse the connection after each rejection.
                        return collector.collect_peer(client_peer, vote);
                    };
                    if (view == 10 && request.front() == 1) {
                        // One member's connection ends while the leader collects. The votes of the others still count.
                        int gone[2], stays[2];
                        if (socketpair(AF_UNIX, SOCK_STREAM, 0, gone) || socketpair(AF_UNIX, SOCK_STREAM, 0, stays)) return Data{};
                        PeerSocket lost(gone[0], genesis), lost_end(gone[1]), kept(stays[0], genesis), kept_end(stays[1]);
                        if (connect_peer(lost, lost_end, gone[1]) || connect_peer(kept, kept_end, stays[1])) return Data{};
                        std::thread end([&] {
                            shutdown(gone[1], SHUT_RDWR);
                            std::this_thread::sleep_for(std::chrono::milliseconds(200));
                            kept_end.send_all(frame(2, 0, publication(topic, left->vote)));
                            kept_end.send_all(frame(2, 0, publication(topic, right->vote)));
                        });
                        std::array links{std::ref(lost), std::ref(kept)};
                        lost.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(3);
                        auto formed = collector.collect_peers(links, reply);
                        end.join();
                        for (int fd : {gone[0], gone[1], stays[0], stays[1]}) close(fd);
                        std::cerr << "a connection ends while votes are collected, certificate=" << (formed == expected)
                                  << " others kept=" << !kept.disconnected << '\n';
                        if (formed != expected || !lost.disconnected || kept.disconnected) return Data{};
                    }
                    if (view == 10 && request.front() == 1) {
                        // Of two different votes of one signer the false one costs its route, whichever comes first.
                        auto fake = decode_consensus_gossip(left->vote);
                        std::ranges::copy(Bytes(decode_consensus_gossip(right->vote)).subspan(57, 96), fake.begin() + 57);
                        for (bool fake_first : {true, false}) {
                            int honest[2], lying[2];
                            if (socketpair(AF_UNIX, SOCK_STREAM, 0, honest) || socketpair(AF_UNIX, SOCK_STREAM, 0, lying)) return Data{};
                            PeerSocket good(honest[0], genesis), good_end(honest[1]), bad(lying[0], genesis), bad_end(lying[1]);
                            if (connect_peer(good, good_end, honest[1]) || connect_peer(bad, bad_end, lying[1]) ||
                                !good_end.send_all(frame(2, 0, publication(topic, left->vote))) ||
                                !bad_end.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(fake))))) return Data{};
                            std::thread last([&] {
                                std::this_thread::sleep_for(std::chrono::milliseconds(300));
                                good_end.send_all(frame(2, 0, publication(topic, right->vote)));
                            });
                            std::array routes{std::ref(fake_first ? bad : good), std::ref(fake_first ? good : bad)};
                            good.deadline = bad.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                            auto result = collector.collect_peers(routes, reply);
                            last.join();
                            const bool kept = result == expected && !good.disconnected && bad.disconnected;
                            for (int fd : {honest[0], honest[1], lying[0], lying[1]}) close(fd);
                            if (!kept) {
                                std::cerr << "false vote first=" << fake_first << " certificate=" << bool(result)
                                          << " good dropped=" << good.disconnected << " bad dropped=" << bad.disconnected << '\n';
                                return Data{};
                            }
                        }
                    }
                    if (view == 1) {
                        unsigned char extra;
                        auto bad = decode_consensus_gossip(right->vote);
                        bad[57] ^= 1;
                        if (collect_again(left->vote) ||
                            !send(decisions, left->vote) || collect_again(reply) ||
                            !send(topic, left->vote) || !send(topic, encode_consensus_gossip(bad)) ||
                            collect_again(reply) ||
                            recv(pair[1], &extra, 1, MSG_DONTWAIT) >= 0) return Data{};
                    }
                    if (view == 2 && request.front() == 1) {
                        // A CommitQC for the same block cannot substitute for a PrepareQC.
                        unsigned char extra;
                        if (!send(topic, encode_consensus_gossip(packet(4, h.hash, decision))) ||
                            collect_again(reply) ||
                            recv(pair[1], &extra, 1, MSG_DONTWAIT) >= 0) return Data{};
                    }
                    if ((view == 1 || view == 2) && request.front() == 4) {
                        if (view == 1) {
                            if (!send(topic, left->vote) || !send(topic, right->vote)) return Data{};
                        } else {
                            auto bad = decode_consensus_gossip(published);
                            bad[83 + 53 + 48] ^= 1; // Damage the CommitQC signature inside E17.
                            if (!send(decisions, encode_consensus_gossip(bad)) ||
                                collect_again(reply) || !send(decisions, published)) return Data{};
                        }
                        if (setenv("N42_TEST_FAIL_DIR_SYNC", view == 1 ? "decision-1" : "decision-2", 1)) return Data{};
                        auto failed = collect_again(reply);
                        unsigned char extra;
                        if (unsetenv("N42_TEST_FAIL_DIR_SYNC") || failed ||
                            recv(pair[1], &extra, 1, MSG_DONTWAIT) >= 0 ||
                            ProfileVoter(wire, g).recover().value().block != parent.hash) return Data{};
                    }
                    // Keep all three remote routes in view 14, even though only two votes are needed.
                    std::array routes{std::ref(client_peer), std::ref(other_peer), std::ref(idle_peer)};
                    auto peers = std::span(routes).first(view == 14 ? 3 : 2);
                    const auto plain = right->vote;
                    if (view == 10 || view == 11) {
                        // n42-ra also relays the last TC in subsequent views.
                        auto attached = decode_consensus_gossip(right->vote);
                        attached[153] = network_tc.size();
                        attached[154] = network_tc.size() >> 8;
                        append(attached, network_tc);
                        attached[1] = attached.size() - 5;
                        attached[2] = (attached.size() - 5) >> 8;
                        right->vote = encode_consensus_gossip(attached);
                        attached.back() ^= 1;
                        if (!send(topic, left->vote) || !send(topic, encode_consensus_gossip(attached)) ||
                            collect_again(reply)) return Data{};
                    }
                    // Reuse the scripted connection after the rejected certificates and shares.
                    client_peer.disconnected = false;
                    // A signer may repeat its vote with a TC attached, before the next signer. It counts once.
                    if (view == 11 && (!send(topic, plain) || !send(topic, right->vote))) return Data{};
                    // The same vote may arrive on both routes before the next signer.
                    if (view == 10 && !other_script.send_all(frame(2, 0, publication(topic, left->vote))))
                        return Data{};
                    if (view == 1 && request.front() == 1) old_vote = left->vote;
                    if (view == 2 && request.front() == 1) {
                        // Delayed copies must not fill the 32-message queue before current votes.
                        for (int i = 0; i < 33; ++i)
                            if (!send(i % 2 ? decisions : topic, i % 2 ? old_decision : old_vote)) return Data{};
                    }
                    if (view == 14) {
                        // The first peer stalls partway through a subscription RPC.
                        if (!script.send_all(frame(2, 0, Bytes(subscription_rpc).first(1))) ||
                            !other_script.send_all(frame(2, 0, publication(topic, left->vote)))) return Data{};
                    } else if (view == 10 && request.front() == 4) {
                        if (!script.send_all(frame(2, 0, publication(topic, left->vote, decisions)))) return Data{};
                    } else if (!early && !send(topic, left->vote)) return Data{};
                    if (view == 2 && request.front() == 1) {
                        secret = secrets[0];
                        early = ProfileVoter(a, g).handle_gossip(encode_consensus_gossip(prepared), lookup, view, h.time, sign);
                        secret = secrets[2];
                        if (!early || !send(topic, early->vote)) return Data{};
                    }
                    pid_t responder = 0;
                    if (view == 2 && request.front() == 1) {
                        // The peer sent its CommitVote and Prepared instead of the last Vote.
                        if (!send(topic, *expected)) return Data{};
                    } else if ((view == 2 || view == 18) && request.front() == 4) {
                        // A peer finalized first. The last CommitVote never arrives.
                        if (view == 2 ? !send(decisions, published) : !send(topic, *expected)) return Data{};
                    } else if (view == 14 && request.front() == 1) {
                        // Withhold the last vote until the collector repairs the idle route.
                        auto prune = field(10, topic);
                        append(prune, Data{24, 1});
                        auto start = std::chrono::steady_clock::now();
                        if (!other_script.send_all(frame(2, 0, field(0, field(26, field(34, prune))))) ||
                            setsockopt(other_pair[1], SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline)) return Data{};
                        responder = fork();
                        if (responder < 0) return Data{};
                        if (!responder) {
                            auto graft = frame(1, 0, field(0, field(26, field(26, field(10, topic)))));
                            Data got(graft.size());
                            _exit(other_script.receive(got) && got == graft &&
                                std::chrono::steady_clock::now() - start >= std::chrono::seconds(1) &&
                                other_script.send_all(frame(2, 0, publication(topic, right->vote))) ? 0 : 1);
                        }
                    } else if (split) {
                        Bytes prune = view == 10 && request.front() == 1 ? Bytes(topic) : Bytes{};
                        if (!other_script.send_all(frame(2, 0, publication(topic, right->vote, prune)))) return Data{};
                    } else if (!send(topic, right->vote)) return Data{};
                    auto result = view == 2 ? collector.collect_peers(std::span(peers).first(1), reply, {}, 1)
                                : split ? collector.collect_peers(peers, reply) : collect_again(reply);
                    int status;
                    if (responder && (waitpid(responder, &status, 0) != responder ||
                        !WIFEXITED(status) || WEXITSTATUS(status))) return Data{};
                    if (view == 14 && !script.send_all(frame(2, 0, Bytes(subscription_rpc).subspan(1)))) return Data{};
                    auto certificate = [&](int fd) {
                        if ((view != 10 || fd == pair[1]) &&
                            !received(fd, frame(1, 0, publication(topic, *result)))) return false;
                        if (!published.empty() && (view != 10 || fd == other_pair[1]) &&
                            !received(fd, frame(1, 0, publication(decisions, published)))) return false;
                        unsigned char extra;
                        return recv(fd, &extra, 1, MSG_DONTWAIT) < 0;
                    };
                    if (!result || result != expected || !certificate(pair[1]) ||
                        (split && !certificate(other_pair[1])) || (view == 14 && !certificate(idle_pair[1]))) return Data{};
                    return decode_consensus_gossip(*result);
                };
                auto collected = collect(offer, first->vote);
                CHECK(collected == prepared && published.empty());
                // A prepared child cannot confirm its parent's execution.
                if (roots.empty()) CHECK(!fs::exists(confirmed));
                else CHECK(snapshot_ok(confirmed, false));
                std::ostringstream refusal;
                auto previous = std::cerr.rdbuf(refusal.rdbuf());
                auto refused = exchange({}, {}, true);
                std::cerr.rdbuf(previous);
                CHECK(!refused);
                CHECK(refusal.str().find("No Vote view=" + std::to_string(view) + " reason=") != std::string::npos);
                prepared = std::move(collected);
                auto repeated_offer = receive(offer, block);
                CHECK(repeated_offer && repeated_offer->view == view && repeated_offer->vote.empty() && calls == 1);
                std::array commit_routes{std::ref(client_peer), std::ref(other_peer), std::ref(idle_peer)};
                auto commit_local = [&](Bytes body) {
                    client_peer.disconnected = false;
                    return ProfileVoter(wire, g).commit_peers(std::span(commit_routes).first(view == 14 ? 3 : 1),
                        encode_consensus_gossip(prepared), body, view, [&](Bytes bytes) { ++calls; return sign(bytes); });
                };
                if (view == 11) {
                    CHECK(setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1) == 0);
                    refusal.str({});
                    previous = std::cerr.rdbuf(refusal.rdbuf());
                    auto failed = commit_local(block);
                    std::cerr.rdbuf(previous);
                    CHECK(!failed && refusal.str().find("No CommitVote view=11 reason=") != std::string::npos);
                    CHECK(refusal.str().find("Cannot sync round1") != std::string::npos);
                    CHECK(refusal.str().find("Z Cannot sync round1") == 26);
                    unsigned char extra;
                    CHECK(calls == 1 && recv(pair[1], &extra, 1, MSG_DONTWAIT) < 0);
                    CHECK(unsetenv("N42_TEST_FAIL_DIR_SYNC") == 0);
                } else if (view == 13) {
                    secret = secrets[0];
                    CHECK(!receive(prepared, block));
                    secret = secrets[2];
                } else {
                    if (view == 10) {
                        CHECK(other_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(prepared)))));
                        CHECK(!ProfileVoter(wire, g).vote_peer(other_peer, first_stream, view, h.time,
                            [&](Bytes bytes) { ++calls; return sign(bytes); }));
                        unsigned char extra;
                        CHECK(calls == 1 && recv(other_pair[1], &extra, 1, MSG_DONTWAIT) < 0);
                        // An unusable message or frame costs only the route that delivered it.
                        int bad_pair[2];
                        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, bad_pair));
                        CHECK(!setsockopt(bad_pair[0], SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline));
                        PeerSocket bad_peer(bad_pair[0], genesis), bad_script(bad_pair[1]);
                        CHECK(!connect_peer(bad_peer, bad_script, bad_pair[1]));
                        std::array mixed{std::ref(client_peer), std::ref(bad_peer)};
                        client_peer.disconnected = false;
                        auto forged = prepared;
                        forged[90] ^= 1;
                        CHECK(bad_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(forged)))));
                        CHECK(!ProfileVoter(wire, g).collect_peers(mixed, first->vote, block));
                        CHECK(bad_peer.disconnected && !client_peer.disconnected);
                        bad_peer.disconnected = false;
                        auto timed = wire;
                        timed.directory = dir / "bad-timeout";
                        CHECK(fs::create_directory(timed.directory) && timed.initialize({}));
                        Data malformed{5, 8, 0, 0, 0, view};
                        malformed.resize(13);
                        CHECK(bad_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(malformed)))));
                        std::array timeout_routes{std::ref(other_peer), std::ref(bad_peer)};
                        other_peer.disconnected = false;
                        CHECK(!ProfileVoter(timed, g).timeout_peers(timeout_routes, first_stream, view, sign));
                        CHECK(bad_peer.disconnected && !other_peer.disconnected);
                        forged = prepared;
                        forged[17] ^= 1;
                        for (auto& bytes : {frame(2, 0, publication(topic, encode_consensus_gossip(forged))), frame(0, 0, {}, 9)}) {
                            client_peer.disconnected = bad_peer.disconnected = false;
                            CHECK(bad_script.send_all(bytes));
                            CHECK(!ProfileVoter(wire, g).vote_peers(mixed, first_stream, view, h.time, sign));
                            CHECK(bad_peer.disconnected && !client_peer.disconnected);
                        }
                        close(bad_pair[0]);
                        close(bad_pair[1]);
                    }
                    // The collector already has Prepared and the body. No peer echoes either.
                    const bool local = view == 1 || view == 2 || view == 14;
                    if (local) CHECK(!commit_local(conflict) && calls == 1);
                    {
                        // A false certificate starts neither a fetch nor a replay. A true one waits for its body.
                        ProfileVoter node(wire, g);
                        unsigned asked = 0;
                        auto none = [&](const Hash&) { return ++asked, Data{}; };
                        auto untrue = prepared;
                        untrue[53 + 48] ^= 1;
                        CHECK(!node.handle_consensus(untrue, {}, view, h.time, sign, none) && !asked);
                        CHECK(!node.handle_consensus(untrue, block, view, h.time, sign) && !node.executions());
                        CHECK(!node.handle_consensus(prepared, {}, view, h.time, sign, none) && asked == 1);
                    }
                    auto second = local ? commit_local(block) : exchange(topic, encode_consensus_gossip(prepared));
                    CHECK(second && decode_consensus_gossip(second->vote) == packet(3, h.hash, {}, sign(*commit)));
                    if (local) {
                        auto sent = frame(1, 0, publication(topic, second->vote));
                        CHECK(expect(sent));
                        if (view == 14) CHECK(received(other_pair[1], sent) && received(idle_pair[1], sent));
                        CHECK(!commit_local(block) && calls == 2);
                    }
                    collected = collect(prepared, second->vote);
                    CHECK(collected == decide && !published.empty());
                    // Restart before receiving either copy of our own Decide.
                    CHECK(ProfileVoter(wire, g).recover().value().block == h.hash);
                    decide = std::move(collected);
                }
                auto repeated = receive(prepared, block);
                if (view == 11 || view == 13) {
                    // The reservation survived a directory sync or signer failure.
                    CHECK(repeated && repeated->view == view && repeated->vote.empty() && !repeated->finalized);
                    CHECK(!ProfileVoter(wire, g).handle_consensus(prepared, conflict, view, h.time, sign));
                    auto invalid = prepared;
                    invalid.back() ^= 1;
                    CHECK(!receive(invalid, block));
                } else {
                    CHECK(!repeated); // Already finalized.
                }
                CHECK(calls == (view == 11 ? 1 : 2));
            }
            const auto expected_tip = published.empty() ? parent.hash : h.hash;
            malformed = decide;
            malformed[5] ^= 1;
            CHECK(!receive(malformed, block));
            malformed = decide;
            malformed[17] ^= 1;
            CHECK(!receive(malformed, block));
            CHECK(ProfileVoter(wire, g).recover().value().block == expected_tip);
            // A conflicting RPC index entry cannot undo or interrupt durable decisions.
            if (view == 1) CHECK(ahead.add({h, 0, {}, {}, {}}));
            CHECK(indexed.handle_gossip(encode_consensus_gossip(decide), lookup, view, h.time, {}));
            CHECK(faulty.recover().value().block == h.hash);
            for (int i = 0; view == 1 && i < 5000 && ahead.ready; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
            CHECK(stops == (view > 1)); // The next decision stops it.
            if (view == 2) {
                // The index executes both blocks itself. The second header is changed after the voter has checked it.
                const auto file = a.directory / "decision-2";
                std::ifstream in(file, std::ios::binary);
                const Data whole{std::istreambuf_iterator<char>(in), {}};
                Data wrong(whole.begin(), whole.end() - 32);
                std::ranges::search(wrong, h.state_root).begin()[2 * 33] ^= 1; // The receipts root.
                append(wrong, keccak(wrong));
                auto write = [&](const Data& bytes) {
                    std::ofstream(file, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
                };
                {
                    std::lock_guard guard(*checking.lock); // The index stays at the first block meanwhile.
                    CHECK(misled.recover().value().block == h.hash);
                    write(wrong);
                }
                for (int i = 0; i < 5000 && checking.ready && checking.newest < 2; ++i) std::this_thread::sleep_for(std::chrono::milliseconds(1));
                CHECK(!checking.ready && checking.newest == 1);
                write(whole);
            }
            CHECK(query(rpc, "eth_getBlockByNumber", R"(["latest",false])").at("hash") == boost::json::value(hex(h.hash)));
            CHECK(!rpc_pool.size() && balance(rpc, "0x0") == initial_balance);
            if (view == 2) {
                ProfileVoter restart(a, g);
                auto& restored = restart.enable_rpc({}, [] {});
                CHECK(ready(restored));
                auto request = "[\"" + hex(keccak(transactions[0])) + "\"]";
                CHECK(query(restored, "eth_getTransactionReceipt", request).at("blockNumber") == "0x1");
                CHECK(balance(restored, "0x1") == balance(rpc, "0x1") && balance(rpc, "0x1") != initial_balance);
            }
            if (h.number == 5) {
                // A restart reads the receipts of the kept blocks. One that doesn't match ends the history above it.
                const auto file = a.directory / "receipts-4", kept = a.directory / "kept-4";
                fs::copy_file(file, kept);
                for (bool lost : {false, true}) {
                    if (lost) std::ofstream(file) << "invalid";
                    ProfileVoter restart(a, g);
                    auto& restored = restart.enable_rpc({2, 1}, [] {});
                    CHECK(ready(restored));
                    CHECK(query(restored, "eth_blockNumber", "[]") == "0x5");
                    CHECK(balance(restored, "latest") == balance(rpc, "latest"));
                    for (std::string method : {"eth_getBlockByNumber", "eth_getBlockReceipts", "eth_getLogs"})
                        for (std::string height : {"0x3", "0x4"}) {
                            const auto params = method == "eth_getLogs" ? "[{\"fromBlock\":\"" + height + "\"}]" :
                                "[\"" + height + (method == "eth_getBlockByNumber" ? "\",false]" : "\"]");
                            const auto answer = boost::json::parse(ask_rpc(restored, 
                                R"({"jsonrpc":"2.0","id":1,"method":")" + method + R"(","params":)" + params + "}")).as_object();
                            if (height == "0x4" && !lost) CHECK(answer.at("result") == query(rpc, method, params));
                            else CHECK(answer.at("error").at("code") == 4444);
                        }
                }
                // Two blocks are kept, and so are their files.
                for (int n = 1; n <= 5; ++n) CHECK(fs::exists(a.directory / ("receipts-" + std::to_string(n))) == (n > 3));
                fs::rename(kept, file);
                // The folder of an earlier version: two saves of the index and no receipts.
                auto old = a;
                old.directory = dir / "a-before-receipts";
                fs::copy(a.directory, old.directory);
                for (int n = 1; n <= 5; ++n) fs::remove(old.directory / ("receipts-" + std::to_string(n)));
                for (auto name : {"rpc-0.chk", "rpc-1.chk"}) fs::copy_file(old.directory / "confirmed.chk", old.directory / name);
                CHECK(fs::create_directory(old.directory / "receipts-5")); // A write that fails stops nothing.
                for (int start = 0; start < 2; ++start) {
                    ProfileVoter upgraded(old, g);
                    auto& restored = upgraded.enable_rpc({}, [] {});
                    CHECK(ready(restored) && query(restored, "eth_blockNumber", "[]") == "0x5");
                    CHECK(query(restored, "eth_getBlockReceipts", "[\"0x5\"]") == query(rpc, "eth_getBlockReceipts", "[\"0x5\"]"));
                    CHECK(boost::json::parse(ask_rpc(restored, R"({"id":1,"method":"eth_getBlockByNumber","params":["0x4",false]})")).at("error").at("code") == 4444);
                    CHECK(!fs::exists(old.directory / "rpc-0.chk") && !fs::exists(old.directory / "rpc-1.chk"));
                }
            }
            if (h.number == 9) {
                // The state is the voter's. Nothing is executed before the last block.
                auto third = a.directory / "decision-3";
                auto backup = a.directory / "saved-third";
                ProfileVoter restart(a, g);
                CHECK(restart.recover());
                fs::rename(third, backup);
                auto& restored = restart.enable_rpc({6, 1}, [] {});
                CHECK(ready(restored));
                CHECK(query(restored, "eth_blockNumber", "[]") == "0x9");
                CHECK(balance(restored, "latest") == balance(rpc, "latest"));
                for (char height = '4'; height <= '9'; ++height) {
                    const auto number = "[\"0x" + std::string(1, height) + "\"]";
                    CHECK(query(restored, "eth_getBlockReceipts", number) == query(rpc, "eth_getBlockReceipts", number));
                }
                fs::rename(backup, third);
            }
            CHECK(ProfileVoter(b, g).handle_gossip(encode_consensus_gossip(decide), lookup, view, h.time, {}));
            // E17 repeats the bare decision inside a chain-bound v4 envelope.
            Data envelope{'N','4','2','H','2','V','4'};
            for (unsigned i = 0; i < 8; ++i) envelope.push_back(vm.chain_id >> (8 * i));
            append(envelope, genesis);
            append(envelope, Hash{});
            for (unsigned i = 0; i < 4; ++i) envelope.push_back(decide.size() >> (8 * i));
            append(envelope, decide);
            if (published.empty()) published = encode_consensus_gossip(envelope);
            CHECK(decode_consensus_gossip(published) == envelope);
            if (view == 1) old_decision = published;
            CHECK(!receive(envelope, block));
            unsigned lookups = 0;
            auto deliver = [&](Bytes compressed, Bytes body) {
                return ProfileVoter(wire, g).handle_gossip(compressed, [&](const Hash& hash) {
                    ++lookups;
                    return hash == h.hash ? Data(body.begin(), body.end()) : Data{};
                }, view, h.time, {}, ProfileVoter::Topic::decisions);
            };
            CHECK(!deliver(encode_consensus_gossip(decide), block));
            for (auto offset : {0, 7, 15, 47, 79, 83, 84}) {
                malformed = envelope;
                malformed[offset] ^= offset == 83 ? 3 : 1; // Prepared cannot use the Decide topic.
                CHECK(!deliver(encode_consensus_gossip(malformed), block));
            }
            CHECK(!lookups);
            CHECK(!deliver(published, {}));
            CHECK(!deliver(published, conflict));
            malformed = envelope;
            malformed[83 + 53 + 48] ^= 1;
            CHECK(lookups == 2 && !deliver(encode_consensus_gossip(malformed), block) && lookups == 2);
            CHECK(ProfileVoter(wire, g).recover().value().block == expected_tip);
            auto final = exchange(decisions, published);
            CHECK(final && final->view == view + 1 && final->vote.empty());
            roots.push_back(h.state_root);
            CHECK(snapshot_ok(confirmed));
            CHECK(receive(decide, block));
            CHECK(ProfileVoter(a, g).handle_gossip(published, lookup, view + 1, h.time, {},
                ProfileVoter::Topic::decisions));
            CHECK(ProfileVoter(wire, g).recover().value().block == h.hash);
            auto announce = [&](unsigned char sender, unsigned char target, Bytes proof) {
                secret = secrets[sender];
                auto domain = vote_message(VotePhase::timeout, vm.chain_id, genesis, target, {});
                domain[7] = 5;
                Data bare{6, 0, 0, 0, 0, target};
                bare.resize(13);
                append(bare, Data{14, 1, 0, 0}); // 270-byte TC.
                append(bare, proof);
                append(bare, Data{sender, 0, 0, 0, 96, 0, 0, 0});
                append(bare, sign(domain));
                bare[1] = bare.size() - 5;
                bare[2] = (bare.size() - 5) >> 8;
                return bare;
            };
            if (view == 2) {
                timeout0 = left_timeout;
                timeout2 = own_timeout;
            }
            if (argc == 3 && view <= 2) {
                // Restart the actual CLI with fresh transport and the same seat.
                auto node = b;
                node.directory = dir / "run";
                auto config_path = dir / "genesis.json";
                auto key_path = dir / "test.bls";
                if (view == 1) {
                    CHECK(fs::create_directory(node.directory));
                    CHECK(std::ofstream(config_path) << boost::json::serialize(g));
                    Hash bytes;
                    blst_bendian_from_scalar(bytes.data(), &secrets[1]);
                    CHECK(std::ofstream(key_path, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), bytes.size()));
                    fs::permissions(key_path, fs::perms::owner_all);
                    auto child = fork();
                    CHECK(child >= 0);
                    if (!child) {
                        execl(argv[2], argv[2], "run", config_path.c_str(), node.directory.c_str(),
                              key_path.c_str(), "2", "yamux:999", "--new", nullptr);
                        _exit(127);
                    }
                    int code;
                    CHECK(waitpid(child, &code, 0) == child && WIFEXITED(code) && WEXITSTATUS(code) == 1);
                    CHECK(!fs::exists(node.directory / "round1"));
                    fs::permissions(key_path, fs::perms::owner_read | fs::perms::owner_write);
                    {
                        // Both routes must start before the first unresponsive handshake times out.
                        int listener = socket(AF_INET, SOCK_STREAM, 0);
                        sockaddr_in addr{};
                        addr.sin_family = AF_INET;
                        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
                        socklen_t size = sizeof addr;
                        CHECK(!bind(listener, reinterpret_cast<sockaddr*>(&addr), size) && !listen(listener, 2));
                        CHECK(!getsockname(listener, reinterpret_cast<sockaddr*>(&addr), &size));
                        auto route = "tcp:" + std::to_string(ntohs(addr.sin_port));
                        auto stalled = dir / "stalled";
                        CHECK(fs::create_directory(stalled));
                        auto child = fork();
                        CHECK(child >= 0);
                        if (!child) {
                            close(listener);
                            auto pin = "noise:" + hex(genesis);
                            auto second = "noise:" + hex(h.hash);
                            execl(argv[2], argv[2], "run", config_path.c_str(), stalled.c_str(),
                                  key_path.c_str(), "forever", route.c_str(), pin.c_str(),
                                  route.c_str(), second.c_str(), "--new", nullptr);
                            _exit(127);
                        }
                        pollfd waiting{listener, POLLIN, 0};
                        int first = poll(&waiting, 1, 2000) == 1 ? accept(listener, nullptr, nullptr) : -1;
                        bool parallel = first >= 0 && poll(&waiting, 1, 2000) == 1;
                        kill(child, SIGTERM);
                        CHECK(waitpid(child, nullptr, 0) == child);
                        close(first);
                        close(listener);
                        CHECK(parallel);
                    }
#ifdef __APPLE__
                    std::cerr << "Skipping the hung-link check on macOS: a closed receive window can outlast the TCP timeout.\n";
#else
#include "hung_link_test.hpp"
#endif
                }
                if (view == 2) {
                    // The same key as text. Beside a process that holds the directory nothing starts.
                    Hash bytes;
                    blst_bendian_from_scalar(bytes.data(), &secrets[1]);
                    CHECK(std::ofstream(key_path) << hex(bytes) << '\n');
                    for (const auto& [file, said] : {std::pair{node.directory / "running", "Another process runs in this directory"},
                                                     std::pair{key_path, "Another process uses this key file"}}) {
                        const int held = open(file.c_str(), O_RDONLY | O_CLOEXEC);
                        CHECK(held >= 0 && !flock(held, LOCK_EX | LOCK_NB));
                        const auto child = fork();
                        CHECK(child >= 0);
                        if (!child) {
                            dup2(open((dir / "second.log").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600), 2);
                            execl(argv[2], argv[2], "run", config_path.c_str(), node.directory.c_str(), key_path.c_str(), "3", "yamux:999", nullptr);
                            _exit(127);
                        }
                        int code;
                        CHECK(waitpid(child, &code, 0) == child && WIFEXITED(code) && WEXITSTATUS(code) == 1);
                        std::ifstream log(dir / "second.log");
                        CHECK(std::string(std::istreambuf_iterator<char>(log), {}).find(said) != std::string::npos);
                        close(held);
                    }
                }
                int route[2];
                CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, route));
                PeerSocket remote(route[1]);
                CHECK(remote.send_all(hello) && remote.send_all(line("/yamux/1.0.0")));
                auto stream = [&](unsigned id, std::string_view protocol, Bytes reply) {
                    return remote.send_all(frame(id, 2, hello)) && remote.send_all(frame(id, 0, line(protocol))) &&
                           (reply.empty() || remote.send_all(frame(id, 4, reply)));
                };
                Data status{8, 0, 0, 0, 40}, response{0};
                status.resize(72);
                for (unsigned i = 0; i < 32; ++i) status[8 + i] = genesis[i ^ 7];
                chunk(response, status);
                CHECK(stream(1, "/rpc/status/1/ssz_snappy", response));
                CHECK(stream(3, "/ipfs/id/1.0.0", Data{3, 10, 1, 1}));
                CHECK(stream(5, "/meshsub/1.2.0", {}));
                CHECK(remote.send_all(frame(2, 1, hello)) && remote.send_all(frame(2, 0, mesh)));
                CHECK(remote.send_all(frame(2, 0, subscription_rpc)));
                response = {0};
                append(response, Bytes(genesis).first(4));
                chunk(response, block);
                // Relays without the body answer with a code and a reason, or reset the lookup stream.
                // A later copy still has a body.
                Data miss{3};
                chunk(miss, Data{'m', 'i', 's', 's'});
                auto relay = [&] { return remote.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(offer)))); };
                CHECK(relay() && stream(7, "/rpc/block_by_hash/1/ssz_snappy", miss));
                CHECK(relay() && stream(11, "/rpc/block_by_hash/1/ssz_snappy", {}));
                CHECK(remote.send_all(frame(11, 0, Data{3})) && remote.send_all(frame(11, 4, Bytes(miss).subspan(1))));
                CHECK(relay() && remote.send_all(frame(15, 2, hello)) && remote.send_all(frame(15, 8, {}, 1)));
                for (auto msg : {&offer, &prepared, &decide}) {
                    CHECK(remote.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(*msg)))));
                    if (msg == &offer) CHECK(stream(19, "/rpc/block_by_hash/1/ssz_snappy", response));
                }
                auto pid = fork();
                CHECK(pid >= 0);
                if (!pid) {
                    close(route[1]);
                    dup2(open((dir / "run.log").c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0600), 2);
                    execl(argv[2], argv[2], "run", config_path.c_str(), node.directory.c_str(),
                          key_path.c_str(), std::to_string(view + 1).c_str(),
                          ("yamux:" + std::to_string(route[0])).c_str(), view == 1 ? "--new" : nullptr, nullptr);
                    _exit(127);
                }
                close(route[0]);
                int result;
                CHECK(waitpid(pid, &result, 0) == pid && WIFEXITED(result) && !WEXITSTATUS(result));
                // Snappy's checksum covers the entire first status, including the durable height.
                status[64] = view - 1;
                Data encoded;
                chunk(encoded, status);
                unsigned char traffic[4096];
                auto count = recv(route[1], traffic, sizeof traffic, 0);
                CHECK(count > 0 && !std::ranges::search(Bytes(traffic, count), Bytes(encoded).subspan(15, 4)).empty());
                std::ifstream file(dir / "run.log");
                std::vector<std::string> signed_lines;
                for (std::string text; std::getline(file, text);)
                    if (const auto at = text.find("own signature "); at != text.npos) signed_lines.push_back(text.substr(at));
                const auto at = " view=" + std::to_string(view) + " block=" + hex(h.hash);
                CHECK(signed_lines == std::vector({"own signature kind=vote" + at, "own signature kind=commit_vote" + at}));
                close(route[1]);
                CHECK(ProfileVoter(node, g).recover().value().block == h.hash);
                CHECK(!ProfileVoter(node, g).handle_consensus(rival_offer, conflict, view, other.time, sign));
            }
            if (view == 1) for (int slow : {0, 1, 2}) {
                // Relays that are inside a frame when their second ends. 0: it ends soon and the link stays. 1: two whose
                // frames never end share one half second. 2: the deadline of the view comes first.
                using namespace std::chrono;
                auto node = b;
                node.directory = dir / ("slow-relay-" + std::to_string(slow));
                CHECK(fs::create_directory(node.directory) && node.initialize({}));
                int links[3][2];
                std::vector<std::unique_ptr<PeerSocket>> clients, remotes;
                std::vector<std::reference_wrapper<PeerSocket>> routes;
                for (auto& link : links) {
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                    clients.push_back(std::make_unique<PeerSocket>(link[0], genesis));
                    remotes.push_back(std::make_unique<PeerSocket>(link[1]));
                    CHECK(!connect_peer(*clients.back(), *remotes.back(), link[1]));
                    routes.emplace_back(*clients.back());
                }
                Data response{0};
                append(response, Bytes(genesis).first(4));
                chunk(response, block);
                auto answer = [&](PeerSocket& remote) {
                    return remote.send_all(frame(7, 2, hello)) && remote.send_all(frame(7, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) &&
                           remote.send_all(frame(7, 4, response));
                };
                const auto part = frame(7, 2, hello);
                CHECK(remotes[0]->send_all(frame(2, 0, publication(topic, encode_consensus_gossip(offer)))));
                CHECK(remotes[0]->send_all(Bytes(part).first(15)));
                CHECK(slow == 1 ? remotes[1]->send_all(Bytes(part).first(15)) : answer(*remotes[1]));
                CHECK(answer(*remotes[2]));
                const auto start = steady_clock::now();
                auto rest = std::async(std::launch::async, [&] {
                    if (slow) return true;
                    std::this_thread::sleep_until(start + milliseconds(1200));
                    return remotes[0]->send_all(Bytes(part).subspan(15));
                });
                if (slow == 2) clients[0]->deadline = start + milliseconds(1200);
                auto previous = secret;
                secret = secrets[1];
                auto result = ProfileVoter(node, g).vote_peers(routes, 7, view, h.time, sign);
                secret = previous;
                const auto took = duration_cast<milliseconds>(steady_clock::now() - start).count();
                CHECK(rest.get() && clients[0]->disconnected == (slow > 0) && clients[1]->disconnected == (slow == 1));
                CHECK(!clients[2]->disconnected && (slow == 2 || (result && !result->vote.empty())));
                const std::pair<int, int> limits[]{{1200, 1450}, {2450, 2800}, {1150, 1400}};
                CHECK(took >= limits[slow].first && took < limits[slow].second);
                for (auto& link : links) for (int fd : link) close(fd);
            }
            if (view == 10) {
                auto behind = wire;
                behind.directory = dir / "behind";
                ProfileVoter voter(behind, g);
                auto previous = secret;
                secret = secrets[2];
                for (int i = 0; i < 6; ++i) {
                    int link[2];
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                    PeerSocket client(link[0], genesis), remote(link[1]);
                    CHECK(!connect_peer(client, remote, link[1]));
                    CHECK(remote.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(offer)))));
                    CHECK(tc_reply(remote, i == 5 ? network_tc : Data{}));
                    unsigned calls = 0;
                    auto count = [&](Bytes bytes) { ++calls; return sign(bytes); };
                    auto result = voter.vote_peer(client, 7, 3, h.time, count, 2);
                    CHECK(result && result->view == (i == 5 ? 10u : 3u) && !client.disconnected && !calls);
                    if (i == 5) {
                        Data response{0};
                        append(response, Bytes(genesis).first(4));
                        chunk(response, block);
                        CHECK(remote.send_all(frame(11, 2, hello)) && remote.send_all(frame(11, 0, line("/rpc/block_by_hash/1/ssz_snappy"))));
                        CHECK(remote.send_all(frame(11, 4, response)));
                        // One that gave up on this view signs nothing for its late proposal and keeps the route.
                        auto late = wire;
                        late.directory = dir / "timed-out";
                        fs::copy(behind.directory, late.directory, fs::copy_options::recursive);
                        ProfileVoter timed_out(late, g);
                        CHECK(timed_out.reserve_timeout(10));
                        int other[2];
                        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, other));
                        PeerSocket bearer(other[0], genesis), sender(other[1]);
                        CHECK(!connect_peer(bearer, sender, other[1]));
                        CHECK(sender.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(offer)))));
                        CHECK(sender.send_all(frame(7, 2, hello)) && sender.send_all(frame(7, 0, line("/rpc/block_by_hash/1/ssz_snappy"))));
                        CHECK(sender.send_all(frame(7, 4, response)));
                        auto refused = timed_out.vote_peer(bearer, 7, 10, h.time, count, 2);
                        CHECK(refused && refused->view == 10 && refused->vote.empty() && !calls && !bearer.disconnected);
                        close(other[0]);
                        close(other[1]);
                        auto voted = voter.vote_peer(client, 11, 10, h.time, count, 2);
                        CHECK(voted && !voted->vote.empty() && calls == 1 && !client.disconnected);
                    }
                    close(link[0]);
                    close(link[1]);
                }
                secret = previous;
            }
            enum class Rotation { notice, timeout, saved };
            for (auto mode : {Rotation::notice, Rotation::timeout, Rotation::saved}) {
                if (view > 2 && view != 10) break;
                // Reopen seat 1 at view 3 and rotate via NewView or local timeout.
                bool expire = mode == Rotation::timeout;
                bool saved = mode == Rotation::saved && view == 10;
                auto node = b;
                node.directory = dir / (expire ? "timeout-rotation" : mode == Rotation::saved ? "saved-rotation" : "rotation");
                if (view == 1) CHECK(fs::create_directory(node.directory) && node.initialize({}));
                if (saved) CHECK(ProfileVoter(node, g).enter_timeout(3, network_tc) == 10);
                auto run = [&] {
                    int sockets[2];
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sockets));
                    CHECK(!setsockopt(sockets[0], SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline));
                    PeerSocket client(sockets[0], genesis), remote(sockets[1]);
                    CHECK(!connect_peer(client, remote, sockets[1]));
                    auto send = [&](Bytes bare) {
                        return remote.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(bare))));
                    };
                    if (view == 10 && expire) {
                        for (auto& packet : {timeout0, timeout2})
                            CHECK(remote.send_all(frame(2, 0, publication(topic, packet))));
                    } else if (view == 10 && !saved) {
                        CHECK(send(announce(1, 10, network_tc)));
                    } else {
                        Data response{0};
                        append(response, Bytes(genesis).first(4));
                        chunk(response, block);
                        auto reply = [&](unsigned id) {
                            return remote.send_all(frame(id, 2, hello)) &&
                                remote.send_all(frame(id, 0, line("/rpc/block_by_hash/1/ssz_snappy"))) &&
                                remote.send_all(frame(id, 4, response));
                        };
                        if (saved) {
                            // The old view 3 shares carry Start or the finalized view 2 QC.
                            int space = 65536;
                            CHECK(!setsockopt(sockets[1], SOL_SOCKET, SO_SNDBUF, &space, sizeof space));
                            Data backlog;
                            for (int i = 0; i < 33; ++i)
                                append(backlog, publication(topic, i % 2 ? timeout0 : timeout2));
                            CHECK(remote.send_all(frame(2, 0, backlog)));
                            CHECK(send(decide) && reply(3));
                        } else CHECK(send(offer) && reply(3) && send(offer) && send(prepared));
                    }
                    if (!saved) CHECK(send(decide));
                    secret = secrets[1];
                    std::array routes{std::ref(client)};
                    unsigned signatures = 0, events = 0;
                    auto next = [&](uint64_t current, bool leading) -> std::optional<ProfileVoter::Tick> {
                        if (current > view || (!events && current != (view == 10 && !saved ? 3 : view))) return {};
                        if (++events > 4 || leading != (current == 10 && !saved)) return {};
                        if (view == 1) return ProfileVoter::Tick{std::nullopt, {}, 2 * events + 1};
                        return ProfileVoter::Tick{h.time, pending, leading ? 0u : 2 * events + 1, expire && current == 3};
                    };
                    // The same proposal is too early at the start of a three-second wait.
                    if (view == 1) CHECK(!ProfileVoter(node, g).handle_consensus(offer, block, view, h.time - 3, sign));
                    auto stopped = ProfileVoter(node, g).run_views(routes, 0, next,
                        [&](Bytes bytes) { ++signatures; return sign(bytes); });
                    CHECK(stopped == view + 1 && events == (saved ? 1 : view == 10 ? 2 : 4));
                    CHECK(signatures == (saved ? 0 : view == 10 ? (expire ? 5 : 3) : 2));
                    return 0;
                };
                auto pid = fork();
                CHECK(pid >= 0);
                if (!pid) _exit(run());
                int status;
                CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && !WEXITSTATUS(status));
                CHECK(ProfileVoter(node, g).recover().value().block == h.hash);
                CHECK(!ProfileVoter(node, g).handle_consensus(rival_offer, conflict, view, other.time, sign));
                secret = secrets[2];
            }
            if (view == 1) {
                // A separate voter starts at genesis and learns block 1 from a Timeout.
                RoundOne lagging = late;
                lagging.directory = dir / "lagging";
                CHECK(fs::create_directory(lagging.directory) && lagging.initialize({}));
                // Sender 1 retries with a newer HighQC. Only sender 0 can complete the TC.
                CHECK(script.send_all(frame(2, 0, publication(topic, initial_timeout))));
                CHECK(script.send_all(frame(2, 0, publication(topic, right_timeout))));
                Data answer{0};
                append(answer, Bytes(genesis).first(4));
                chunk(answer, block);
                auto by_hash = line("/rpc/block_by_hash/1/ssz_snappy");
                std::array routes{std::ref(client_peer)};
                secret = secrets[3];
                // One remote Timeout raises the lock even if the last signature fails.
                CHECK(!connect_peer(other_peer, other_script, other_pair[1]));
                std::array partial{std::ref(other_peer)};
                auto bad = decode_consensus_gossip(left_timeout);
                bad[bad.size() - 5] ^= 1;
                for (bool commit : {false, true}) {
                    RoundOne interrupted = late;
                    interrupted.directory = dir / (commit ? "partial-commit" : "partial-prepare");
                    CHECK(fs::create_directory(interrupted.directory) && interrupted.initialize({}));
                    if (commit) CHECK(other_script.send_all(frame(2, 0, publication(topic, initial_timeout))));
                    auto packet = commit ? right_timeout : prepare_timeout;
                    unsigned char id = commit ? 5 : 3;
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, packet))));
                    CHECK(other_script.send_all(frame(id, 2, hello)));
                    CHECK(other_script.send_all(frame(id, 0, by_hash)));
                    CHECK(other_script.send_all(frame(id, 4, answer)));
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(bad)))));
                    CHECK(!ProfileVoter(interrupted, g).timeout_peers(partial, id, 2, sign));
                    other_peer.disconnected = false;
                    auto tip = ProfileVoter(interrupted, g).recover();
                    CHECK(tip && tip->block == genesis);
                    auto retry = ProfileVoter(interrupted, g).reserve_timeout(2);
                    CHECK(retry && retry->high_qc == (commit ? decision : qc));
                    CHECK(!ProfileVoter(interrupted, g).enter_commit(2, decision, conflict));
                    CHECK(ProfileVoter(interrupted, g).enter_commit(2, decision, block) == 2);
                    CHECK(ProfileVoter(interrupted, g).recover().value().block == h.hash);
                }
                // A higher Timeout carries QC(1), but its signature belongs to TC(2).
                for (std::string_view mode : {"higher-prepare", "higher-commit", "higher-delivered",
                                              "higher-closed", "higher-closed-voted", "higher-pending",
                                              "higher-restarted", "higher-restarted-timeout"}) {
                    bool commit = mode == "higher-commit";
                    bool collecting = mode.starts_with("higher-closed");
                    bool voted = mode != "higher-closed";
                    RoundOne receiver = late;
                    receiver.directory = dir / mode;
                    CHECK(fs::create_directory(receiver.directory) && receiver.initialize({}));
                    auto reopen = [&] { return ProfileVoter(receiver, g); };
                    secret = secrets[proposer];
                    auto sig = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, 1, h.hash));
                    if (voted) CHECK(reopen().reserve(block, 1, 1, {}, sig, h.time));
                    secret = secrets[3];
                    unsigned char id = commit ? 65 : 61;
                    if (mode == "higher-delivered") id = 111;
                    if (mode == "higher-pending") id = 131;
                    bool restarted = mode.starts_with("higher-restarted");
                    bool during_timeout = mode == "higher-restarted-timeout";
                    if (restarted) {
                        id = during_timeout ? 143 : 137;
                        CHECK(!reopen().handle_consensus(rival_offer, conflict, 1, other.time, sign));
                        auto vote = reopen().handle_consensus(prepared, block, 1, h.time, sign);
                        CHECK(vote && !vote->vote.empty());
                    }
                    if (collecting) id = voted ? 123 : 117;
                    auto& carrier = commit ? right_timeout : prepare_timeout;
                    auto forged = decode_consensus_gossip(carrier);
                    forged[commit ? 17 + 48 : forged.size() - 108] ^= 1; // Damage the QC or change the sender.
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(forged)))));
                    CHECK(!reopen().vote_peer(other_peer, id, 1, h.time, {}));
                    other_peer.disconnected = false;
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, carrier))));
                    auto supply = [&](unsigned char stream_id) {
                        return other_script.send_all(frame(stream_id, 2, hello)) &&
                            other_script.send_all(frame(stream_id, 0, by_hash)) &&
                            other_script.send_all(frame(stream_id, 4, answer));
                    };
                    // After restart the sender no longer serves the durable CommitVote body.
                    if (!restarted) CHECK(supply(id));
                    unsigned signatures = 0;
                    auto count_sign = [&](Bytes bytes) { ++signatures; return sign(bytes); };
                    auto active = reopen();
                    if (collecting) active.collecting_commit_view = 1;
                    std::optional<ProfileVoter::ConsensusResult> result;
                    if (!during_timeout) result = active.vote_peer(other_peer, id, 1, h.time, count_sign);
                    CHECK(!signatures);
                    if (collecting) {
                        CHECK(!result && reopen().recover().value().block == genesis);
                        other_peer.disconnected = false;
                        CHECK(supply(id + 2));
                        auto jump = reopen().vote_peer(other_peer, id + 2, 1, h.time, count_sign);
                        CHECK(!signatures);
                        if (voted) CHECK(!jump);
                        else CHECK(jump && jump->view == 2 && jump->vote.empty());
                        id += 2;
                    }
                    if (mode == "higher-delivered" || mode == "higher-pending" || (collecting && voted)) {
                        CHECK(!result && reopen().recover().value().block == genesis);
                        other_peer.disconnected = false;
                        CHECK(other_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(prepared)))));
                        CHECK(supply(id + 2));
                        auto vote = reopen().vote_peer(other_peer, id + 2, 1, h.time, count_sign);
                        CHECK(vote && !vote->vote.empty() && signatures == 1);
                        auto pending = reopen();
                        pending.pending_commit_view = 1;
                        CHECK(other_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(forged)))));
                        CHECK(!pending.vote_peer(other_peer, id + 4, 1, h.time, count_sign));
                        other_peer.disconnected = false;
                        if (mode == "higher-pending") {
                            auto jump = pending.timeout_peers(partial, id + 4, 1, count_sign);
                            CHECK(jump && jump->view == 2 && jump->tc.empty() && signatures == 2);
                        } else {
                            auto jump = reopen().vote_peer(other_peer, id + 4, 1, h.time, count_sign);
                            CHECK(jump && jump->view == 2 && jump->vote.empty() && signatures == 1);
                        }
                    } else if (during_timeout) {
                        auto jump = active.timeout_peers(partial, id, 1, count_sign);
                        CHECK(jump && jump->view == 2 && jump->tc.empty() && signatures == 1);
                    } else if (commit || restarted) {
                        CHECK(result && result->view == 2 && result->vote.empty());
                    } else if (!collecting) {
                        CHECK(!result && reopen().recover().value().block == genesis);
                        other_peer.disconnected = false;
                        CHECK(supply(id + 2));
                        auto jump = reopen().timeout_peers(partial, id + 2, 1, count_sign);
                        CHECK(jump && jump->view == 2 && jump->tc.empty() && signatures == 1);
                    }
                    CHECK(reopen().recover().value().block == genesis);
                    CHECK(!reopen().reserve_commit(1, qc, block));
                    CHECK(!reopen().enter_commit(2, decision, conflict));
                    CHECK(reopen().reserve_timeout(2).value().high_qc == (commit ? decision : qc));
                    // Connections that come again and again must not throw away the shares that have been collected.
                    partial.front().get().interrupted = [] { return true; };
                    // Nor may a connection that ends.
                    int gone[2];
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, gone));
                    PeerSocket lost(gone[0], genesis), lost_end(gone[1]);
                    CHECK(!connect_peer(lost, lost_end, gone[1]));
                    std::vector<std::reference_wrapper<PeerSocket>> links{std::ref(lost)};
                    links.insert(links.end(), partial.begin(), partial.end());
                    lost.interrupted = std::exchange(partial.front().get().interrupted, {});
                    lost.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                    auto last = std::async(std::launch::async, [&] {
                        std::this_thread::sleep_for(std::chrono::milliseconds(200));
                        shutdown(gone[1], SHUT_RDWR);
                        std::this_thread::sleep_for(std::chrono::milliseconds(200));
                        return other_script.send_all(frame(2, 0, publication(topic, left_timeout)));
                    });
                    auto rotation = reopen().timeout_peers(links, id + 4, 2, sign);
                    CHECK(last.get());
                    close(gone[0]);
                    close(gone[1]);
                    std::cerr << "a connection ends while Timeouts are collected, TC=" << bool(rotation) << '\n';
                    CHECK(lost.interrupted && lost.disconnected);
                    CHECK(rotation && rotation->view == 10 && rotation->tc.size() > 114 && rotation->tc[114] == 0x0b);
                    CHECK(reopen().enter_commit(10, decision, block) == 10);
                    CHECK(reopen().recover().value().block == h.hash);
                }
                // A late Timeout can raise the lock but cannot contribute to the current TC.
                auto retime = [&](Bytes packet, unsigned char at, unsigned char sender) {
                    auto bare = decode_consensus_gossip(packet);
                    bare[5] = at;
                    secret = secrets[sender];
                    auto signature = sign(vote_message(VotePhase::timeout, vm.chain_id, genesis, at, {}));
                    std::ranges::copy(signature, bare.end() - 100);
                    secret = secrets[3];
                    return encode_consensus_gossip(bare);
                };
                {
                    // The third share needed at view 1 is evicted while waiting for a later message.
                    auto node = late;
                    node.directory = dir / "retry-evicted-timeout";
                    CHECK(fs::create_directory(node.directory) && node.initialize({}));
                    int pair[2];
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
                    int space = 65536;
                    CHECK(!setsockopt(pair[1], SOL_SOCKET, SO_SNDBUF, &space, sizeof space));
                    PeerSocket client(pair[0], genesis), remote(pair[1]);
                    CHECK(!connect_peer(client, remote, pair[1]));
                    auto needed = retime(left_timeout, 1, 0);
                    auto repeated = retime(initial_timeout, 1, 1);
                    Data backlog = publication(topic, needed);
                    for (int i = 0; i < 32; ++i) append(backlog, publication(topic, repeated));
                    append(backlog, publication(topic, left_timeout));
                    append(backlog, publication(topic, initial_timeout));
                    CHECK(remote.send_all(frame(2, 0, backlog)));
                    CHECK(client.next_publication(genesis, [&](const auto& p) { return p.packet == left_timeout; }));
                    auto next = client.next_publication(genesis, [&](const auto& p) { return p.packet != repeated; });
                    CHECK(next && next->packet == initial_timeout && client.deferred_evictions == 1);
                    // Sender 1 alone cannot complete the TC. Sender 0 repeats on the same connection.
                    CHECK(remote.send_all(frame(2, 0, publication(topic, needed))));
                    std::array peers{std::ref(client)};
                    client.deadline = std::chrono::steady_clock::now() + std::chrono::seconds(5);
                    auto jump = ProfileVoter(node, g).timeout_peers(peers, 3, 1, sign);
                    CHECK(jump && jump->view == 10 && !jump->tc.empty() && !client.disconnected);
                    close(pair[0]);
                    close(pair[1]);
                }
                // A member names a block and then sends it byte by byte. The timeout vote still leaves when the view ends,
                // and in a longer view the vote for the block of another member.
                for (bool longer : {false, true}) {
                    using namespace std::chrono;
                    auto node = late;
                    node.directory = dir / (longer ? "slow-body-longer" : "slow-body");
                    CHECK(fs::create_directory(node.directory) && node.initialize({}));
                    int pairs[2][2];
                    for (auto& pair : pairs) CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
                    PeerSocket slow(pairs[0][0], genesis), slow_remote(pairs[0][1]), quiet(pairs[1][0], genesis), quiet_remote(pairs[1][1]);
                    CHECK(!connect_peer(slow, slow_remote, pairs[0][1]) && !connect_peer(quiet, quiet_remote, pairs[1][1]));
                    std::atomic_bool stop{};
                    std::jthread writing([&] {
                        slow_remote.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(prepared))));
                        slow_remote.send_all(frame(61, 2, hello));
                        const auto body = frame(61, 0, by_hash);
                        for (size_t i = 0; i < body.size() && !stop; ++i) {
                            if (longer && i == 2) {
                                quiet_remote.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(offer))));
                                quiet_remote.send_all(frame(63, 2, hello));
                                quiet_remote.send_all(frame(63, 0, by_hash));
                                quiet_remote.send_all(frame(63, 4, answer));
                            }
                            if (!slow_remote.send_all(Bytes(body).subspan(i, 1))) break;
                            std::this_thread::sleep_for(500ms);
                        }
                    });
                    const auto begin = steady_clock::now();
                    ProfileVoter::ViewClock clock{1, 0, 0, begin + (longer ? 10s : 2s)};
                    steady_clock::duration took{};
                    bool voted = false;
                    uint32_t stream = 59;
                    auto timed_sign = [&](Bytes message) {
                        took = steady_clock::now() - begin;
                        voted = std::ranges::equal(message, vote_message(VotePhase::prepare, vm.chain_id, genesis, 1, h.hash));
                        for (auto& pair : pairs) shutdown(pair[1], SHUT_RDWR); // Nothing more is awaited.
                        return sign(message);
                    };
                    auto tick = [&](uint64_t at, bool) -> std::optional<ProfileVoter::Tick> {
                        if (at != 1 || took.count()) return {};
                        return ProfileVoter::Tick{std::nullopt, {}, stream += 2};
                    };
                    for (int turn = 0; turn < 3 && !took.count(); ++turn) {
                        std::vector<std::reference_wrapper<PeerSocket>> peers;
                        for (PeerSocket* peer : {&quiet, &slow}) if (!peer->disconnected) peers.push_back(*peer);
                        ProfileVoter(node, g).run_views(peers, 0, tick, timed_sign, true, &clock);
                    }
                    stop = true;
                    writing.join();
                    for (auto& pair : pairs) for (int end : pair) close(end);
                    CHECK(voted == longer && took >= (longer ? 2900ms : 1900ms) && took < (longer ? 4500ms : 3000ms));
                }
                // Keep the same live session as an extra route leaves and rejoins.
                RoundOne changing = late;
                changing.directory = dir / "changing";
                CHECK(fs::create_directory(changing.directory) && changing.initialize({}));
                ProfileVoter::ViewClock clock;
                CHECK(!connect_peer(idle_peer, idle_script, idle_pair[1]));
                std::array links{std::ref(other_peer), std::ref(idle_peer)};
                for (unsigned round = 0; round < 5; ++round) {
                    unsigned char sent[4096];
                    while (recv(other_pair[1], sent, sizeof sent, MSG_DONTWAIT) > 0) {}
                    unsigned char at = round ? round * 10 : 1;
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, retime(left_timeout, at, 0)))));
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, retime(initial_timeout, at, 1)))));
                    auto tick = [&](uint64_t v, bool) -> std::optional<ProfileVoter::Tick> {
                        if (v != at) return {};
                        return ProfileVoter::Tick{h.time, {}, 53, true};
                    };
                    auto active = std::span(links).first(1 + round % 2);
                    CHECK(ProfileVoter(changing, g).run_views(active, 0, tick, sign, true, &clock) == (round + 1) * 10);
                    CHECK(clock.timeouts == round + 1);
                }
                // A timeout newer than the last certificate must survive restart.
                CHECK(ProfileVoter(changing, g).reserve_timeout(51));
                CHECK(ProfileVoter(changing, g).run_views(links, 0,
                    [](uint64_t, bool) { return std::optional<ProfileVoter::Tick>{}; }, sign) == 51);
                RoundOne behind = late;
                behind.directory = dir / "late-timeout";
                CHECK(fs::create_directory(behind.directory) && behind.initialize({}));
                CHECK(other_script.send_all(frame(2, 0, publication(topic, retime(prepare_timeout, 1, 1)))));
                CHECK(other_script.send_all(frame(55, 2, hello)));
                CHECK(other_script.send_all(frame(55, 0, by_hash)));
                CHECK(other_script.send_all(frame(55, 4, answer)));
                CHECK(other_script.send_all(frame(2, 0, publication(topic, left_timeout))));
                CHECK(other_script.send_all(frame(2, 0, publication(topic, right_timeout))));
                auto rotation = ProfileVoter(behind, g).timeout_peers(partial, 55, 2, sign);
                CHECK(rotation && rotation->view == 10 && !rotation->tc.empty());
                CHECK(ProfileVoter(behind, g).reserve_timeout(10).value().high_qc == qc);
                // AM48 §1.3: a stale NewView can raise the lock without entering a view.
                RoundOne stale = late;
                stale.directory = dir / "stale-new-view";
                CHECK(fs::create_directory(stale.directory) && stale.initialize({}));
                auto reopen_stale = [&] { return ProfileVoter(stale, g); };
                auto proof = rotation->tc;
                std::ranges::copy(decision, proof.end() - decision.size());
                auto old_notice = encode_consensus_gossip(announce(1, 10, proof));
                secret = secrets[3];
                CHECK(other_script.send_all(frame(2, 0, publication(topic, old_notice))));
                CHECK(other_script.send_all(frame(61, 2, hello)));
                CHECK(other_script.send_all(frame(61, 0, by_hash)));
                CHECK(other_script.send_all(frame(61, 4, answer)));
                auto learned = reopen_stale().vote_peer(other_peer, 61, 11, h.time, {});
                CHECK(learned && learned->view == 11 && learned->vote.empty());
                CHECK(reopen_stale().recover().value().block == genesis);
                CHECK(reopen_stale().reserve_timeout(11).value().high_qc == decision);
                CHECK(!reopen_stale().enter_timeout(11, proof, block));
                auto rival = quorum(vote_message(VotePhase::commit, vm.chain_id, genesis, view, other.hash), other.hash);
                CHECK(!reopen_stale().enter_commit(11, rival, conflict));
                secret = secrets[3];
                CHECK(reopen_stale().enter_commit(11, decision, block) == 11);
                CHECK(reopen_stale().recover().value().block == h.hash);
                // A peer already formed TC(2). No individual Timeout shares follow.
                RoundOne joining = late;
                joining.directory = dir / "new-view-during-timeout";
                CHECK(fs::create_directory(joining.directory) && joining.initialize({}));
                auto restart = [&] { return ProfileVoter(joining, g); };
                auto peer_notice = encode_consensus_gossip(announce(1, 10, rotation->tc));
                // Restart after CommitVote. The NewView sender no longer serves the locked block.
                secret = secrets[3];
                auto first_vote = restart().handle_consensus(offer, block, 1, h.time, sign);
                CHECK(first_vote && !first_vote->vote.empty());
                CHECK(!restart().handle_consensus(rival_offer, conflict, 1, other.time, sign));
                auto commit_vote = restart().handle_consensus(prepared, block, 1, h.time, sign);
                CHECK(commit_vote && !commit_vote->vote.empty());
                CHECK(restart().recover().value().block == genesis);
                auto conflicting_tc = rotation->tc;
                std::ranges::copy(rival, conflicting_tc.end() - rival.size());
                auto conflicting_notice = encode_consensus_gossip(announce(1, 10, conflicting_tc));
                secret = secrets[3];
                CHECK(other_script.send_all(frame(2, 0, publication(topic, conflicting_notice))));
                CHECK(!restart().vote_peer(other_peer, 67, 2, h.time, {}));
                other_peer.disconnected = false;
                CHECK(other_script.send_all(frame(2, 0, publication(topic, peer_notice))));
                unsigned signed_count = 0;
                auto joined = restart().timeout_peers(partial, 69, 2, [&](Bytes bytes) {
                    ++signed_count;
                    return sign(bytes);
                });
                CHECK(joined && joined->view == 10 && joined->tc == rotation->tc && signed_count == 1);
                CHECK(restart().recover().value().block == genesis);
                CHECK(!restart().enter_commit(9, decision, block));
                CHECK(!restart().enter_commit(10, rival, conflict));
                CHECK(restart().reserve_timeout(10).value().high_qc == qc);
                CHECK(restart().handle_consensus(decide, block, 10, h.time, {}));
                CHECK(restart().recover().value().block == h.hash);
                auto future = [&](VotePhase phase, const Hash& hash, unsigned char at = 3) {
                    auto proof = quorum(vote_message(phase, vm.chain_id, genesis, at, hash), hash);
                    proof[0] = at;
                    return proof;
                };
                // AM48 §§1.2–1.3: Proposal, Prepared or NewView raises the lock. Only a future HighQC advances us before quorum.
                auto final12 = future(VotePhase::commit, h.hash, 12);
                auto rival12 = future(VotePhase::commit, other.hash, 12);
                struct LockDelivery { unsigned char current, stream; bool prepared; unsigned char proposal = 0, timeout = 0; bool prior_lock = false; };
                for (auto [current, stream, prepared, carrier, timeout, prior_lock] : {
                        LockDelivery{10, 85, false}, LockDelivery{11, 87, false},
                        LockDelivery{12, 89, false}, LockDelivery{13, 91, false},
                        LockDelivery{12, 95, true}, LockDelivery{13, 97, true},
                        LockDelivery{12, 105, false, 12}, LockDelivery{13, 107, false, 12},
                        LockDelivery{14, 111, false, 14}, LockDelivery{15, 113, false, 16},
                        LockDelivery{16, 117, false, 17}, LockDelivery{17, 119, false, 0, 20},
                        LockDelivery{18, 123, false, 0, 20}, LockDelivery{19, 125, false, 0, 20},
                        LockDelivery{19, 129, false, 0, 19}, LockDelivery{19, 133, false, 0, 18},
                        LockDelivery{12, 137, false, 0, 12},
                        LockDelivery{17, 141, false, 0, 20, true}, LockDelivery{19, 145, false, 0, 20, true},
                        LockDelivery{12, 149, false, 0, 12, true}}) {
                    // Drain outgoing requests and timeouts from the preceding case.
                    unsigned char sent[4096];
                    while (recv(other_pair[1], sent, sizeof sent, MSG_DONTWAIT) > 0) {}
                    RoundOne waiting = late;
                    const bool future_timeout = timeout > current;
                    auto prefix = timeout ? "timeout-share-" : carrier ? "timeout-proposal-" :
                        prepared ? "timeout-prepared-" : "timeout-new-view-";
                    waiting.directory = dir / (prefix + std::to_string(current) + "-" + std::to_string(timeout) +
                        (prior_lock ? "-locked" : ""));
                    CHECK(fs::create_directory(waiting.directory) && waiting.initialize({}));
                    auto reopen = [&] { return ProfileVoter(waiting, g); };
                    auto high = prepared || current % 2 == 0 ? future(VotePhase::prepare, h.hash, 12) : final12;
                    auto carried = rotation->tc;
                    std::ranges::copy(high, carried.end() - high.size());
                    auto message = prepared ? packet(4, h.hash, high) : announce(1, 10, carried);
                    if (prepared) message[5] = 12;
                    if (carrier) {
                        secret = secrets[1];
                        auto sig = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, carrier, other.hash));
                        message = current == 12 || current == 16
                            ? packet(1, other.hash, qc, sig, high, carrier)
                            : packet(1, other.hash, high, sig, {}, carrier);
                        secret = secrets[3];
                    }
                    auto notice = encode_consensus_gossip(message);
                    if (timeout) {
                        // A late share from seat 2 must stay out of the current TC (seats 0, 1, 3).
                        auto share = decode_consensus_gossip(timeout < current
                            ? retime(own_timeout, timeout, 2) : retime(right_timeout, timeout, 1));
                        std::ranges::copy(high, share.begin() + 17);
                        notice = encode_consensus_gossip(share);
                    }
                    // NewView and Timeout can carry a view 12 QC for the block locked before restart.
                    bool locked = current < 12 || prior_lock;
                    if (locked) {
                        secret = secrets[3];
                        CHECK(reopen().handle_consensus(offer, block, 1, h.time, sign));
                        CHECK(!reopen().handle_consensus(rival_offer, conflict, 1, other.time, sign));
                        CHECK(reopen().handle_consensus(packet(4, h.hash, qc), block, 1, h.time, sign));
                    }
                    unsigned char id = stream;
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, notice))));
                    if (!locked) {
                        CHECK(other_script.send_all(frame(id, 2, hello)));
                        CHECK(other_script.send_all(frame(id, 0, by_hash)));
                        CHECK(other_script.send_all(frame(id, 4, answer)));
                    }
                    if (timeout && (current == 19 || !future_timeout)) {
                        // Learn the QC on the voting path, before reserving a local Timeout.
                        unsigned calls = 0;
                        auto learned = reopen().vote_peers(partial, id, current, h.time, [&](Bytes bytes) {
                            ++calls;
                            return sign(bytes);
                        });
                        CHECK(learned && learned->view == current && learned->vote.empty() && !calls);
                        CHECK(reopen().recover().value().block == genesis);
                        CHECK(!reopen().enter_commit(current, rival12, conflict));
                        CHECK(reopen().reserve_timeout(current).value().high_qc == high);
                        id += 2;
                    }
                    if (current == 13 || current == 15 || current == 17) {
                        // The QC and one remote share cannot complete the TC.
                        auto valid = retime(right_timeout, current, 1);
                        CHECK(other_script.send_all(frame(2, 0, publication(topic, valid))));
                        auto invalid = decode_consensus_gossip(retime(left_timeout, current, 0));
                        invalid[invalid.size() - 5] ^= 1;
                        CHECK(other_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(invalid)))));
                        CHECK(!reopen().timeout_peers(partial, id, current, sign));
                        other_peer.disconnected = false;
                        CHECK(reopen().recover().value().block == genesis);
                        CHECK(reopen().reserve_timeout(current).value().high_qc == high);
                        id += 2;
                    }
                    if (current >= 12) {
                        CHECK(other_script.send_all(frame(2, 0, publication(topic, retime(left_timeout, current, 0)))));
                        if (timeout != current)
                            CHECK(other_script.send_all(frame(2, 0, publication(topic, retime(right_timeout, current, 1)))));
                    }
                    secret = secrets[3];
                    unsigned signatures = 0;
                    auto next = reopen().timeout_peers(partial, id, current, [&](Bytes bytes) {
                        ++signatures;
                        return sign(bytes);
                    });
                    unsigned target = current < 12 ? 13 : 20;
                    CHECK(next && next->view == target && signatures == 1);
                    if (current < 12) CHECK(next->tc == carried);
                    else {
                        CHECK(!reopen().enter_commit(target - 1, final12, block));
                        CHECK(next->tc.size() == carried.size() && next->tc.front() == current);
                        if (timeout) CHECK(next->tc[114] == 0x0b);
                        CHECK(std::ranges::equal(Bytes(next->tc).last(high.size()), high));
                    }
                    CHECK(reopen().recover().value().block == genesis);
                    CHECK(!reopen().reserve_timeout(11));
                    CHECK(!reopen().enter_commit(target, rival12, conflict));
                    CHECK(reopen().reserve_timeout(target).value().high_qc == high);
                    if (future_timeout) {
                        // The retained Timeout(20) completes TC(20) without retransmission.
                        auto share = retime(left_timeout, 20, 0);
                        CHECK(other_script.send_all(frame(2, 0, publication(topic, share))));
                        auto rotated = reopen().timeout_peers(partial, id + 2, 20, sign);
                        CHECK(rotated && rotated->view == 30 && rotated->tc.size() > 114 && rotated->tc[114] == 0x0b);
                        target = rotated->view;
                    }
                    auto final = packet(7, h.hash, final12);
                    final[5] = 12;
                    CHECK(reopen().handle_consensus(final, block, target, h.time, {}));
                    CHECK(reopen().recover().value().block == h.hash);
                }
                // A future QC alone advances the view, without a TC or a decision.
                auto final_qc = future(VotePhase::commit, h.hash);
                auto rival_qc = future(VotePhase::commit, other.hash);
                // A NewView for 10 carries QC(12). The interrupted leader follows in 13.
                for (bool committing : {false, true}) {
                    auto node = a;
                    node.directory = dir / (committing ? "rotate-commit" : "rotate-prepare");
                    CHECK(fs::create_directory(node.directory) && node.initialize({}));
                    int sockets[2];
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, sockets));
                    CHECK(!setsockopt(sockets[0], SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof deadline));
                    PeerSocket client(sockets[0], genesis), remote(sockets[1]);
                    CHECK(!connect_peer(client, remote, sockets[1]));
                    auto send = [&](Bytes bare) {
                        return remote.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(bare))));
                    };
                    if (committing) CHECK(send(prepared));
                    auto carried = rotation->tc;
                    std::ranges::copy(final12, carried.end() - final12.size());
                    CHECK(send(announce(1, 10, carried)));
                    CHECK(send(packet(7, h.hash, final12, {}, {}, 12)));
                    secret = secrets[0];
                    unsigned events = 0, signatures = 0;
                    auto next = [&](uint64_t current, bool leading) -> std::optional<ProfileVoter::Tick> {
                        if (++events == 1 && leading && current == 1) return ProfileVoter::Tick{h.time, pending, 0};
                        if (events == 2 && !leading && current == 13 &&
                            ProfileVoter(node, g).recover().value().block == genesis)
                            return ProfileVoter::Tick{h.time, {}, 3};
                        return {};
                    };
                    std::array routes{std::ref(client)};
                    auto stopped = ProfileVoter(node, g).run_views(routes, 1, next,
                        [&](Bytes bytes) { ++signatures; return sign(bytes); });
                    CHECK(stopped == 13 && events == 3 && signatures == (committing ? 4 : 3));
                    CHECK(ProfileVoter(node, g).recover().value().block == h.hash);
                    CHECK(!ProfileVoter(node, g).enter_commit(13, rival12, conflict));
                    close(sockets[0]);
                    close(sockets[1]);
                }
                // A future QC can interrupt either round through any of these carriers.
                enum class CollectionCarrier { NewView, Timeout, Proposal };
                for (auto carrier : {CollectionCarrier::NewView, CollectionCarrier::Timeout, CollectionCarrier::Proposal})
                for (auto [committing, fail_sync] : {std::pair{false, false}, {true, false}, {true, true}}) {
                    bool timeout = carrier == CollectionCarrier::Timeout;
                    bool proposing = carrier == CollectionCarrier::Proposal;
                    unsigned char sent[4096];
                    while (recv(other_pair[1], sent, sizeof sent, MSG_DONTWAIT) > 0) {}
                    auto receiver = late;
                    receiver.directory = dir / (std::string(proposing ? "proposal-" : timeout ? "timeout-" : "new-view-") +
                        (fail_sync ? "sync-failure" : committing ? "during-commit" : "during-vote"));
                    CHECK(fs::create_directory(receiver.directory) && receiver.initialize({}));
                    auto reopen = [&] { return ProfileVoter(receiver, g); };
                    secret = secrets[3];
                    auto vote = reopen().handle_consensus(offer, block, 1, h.time, sign);
                    CHECK(vote && !vote->vote.empty());
                    CHECK(!reopen().handle_consensus(rival_offer, conflict, 1, other.time, sign));
                    if (committing) {
                        vote = reopen().handle_consensus(prepared, block, 1, h.time, sign);
                        CHECK(vote && !vote->vote.empty());
                    }
                    auto high = committing ? final12 : future(VotePhase::prepare, h.hash, 12);
                    Data notice;
                    if (proposing) {
                        secret = secrets[1];
                        unsigned at = committing ? 13 : 12;
                        auto sig = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, at, other.hash));
                        notice = encode_consensus_gossip(packet(1, other.hash, committing ? high : start,
                                                                sig, committing ? Data{} : high, at));
                        secret = secrets[3];
                    } else if (timeout) {
                        auto share = decode_consensus_gossip(committing ? right_timeout : retime(right_timeout, 13, 1));
                        std::ranges::copy(high, share.begin() + 17);
                        notice = encode_consensus_gossip(share);
                    } else {
                        auto carried = rotation->tc;
                        std::ranges::copy(high, carried.end() - high.size());
                        notice = encode_consensus_gossip(announce(1, 10, carried));
                    }
                    auto collect = [&]() {
                        return reopen().collect_peer(other_peer, encode_consensus_gossip(vote->vote),
                                                     committing ? Bytes{} : Bytes(block));
                    };
                    auto forged = decode_consensus_gossip(notice);
                    if (proposing) forged[61 + (committing ? high.size() : start.size())] ^= 1;
                    else forged[forged.size() - (timeout ? 5 : 1)] ^= 1;
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(forged)))));
                    CHECK(!collect());
                    other_peer.disconnected = false;
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, notice))));
                    if (fail_sync) CHECK(!setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1));
                    auto result = collect();
                    if (fail_sync) {
                        CHECK(!unsetenv("N42_TEST_FAIL_DIR_SYNC"));
                        CHECK(!result);
                        other_peer.disconnected = false;
                    } else CHECK(result == notice);
                    CHECK(recv(other_pair[1], sent, sizeof sent, MSG_DONTWAIT) < 0);
                    CHECK(reopen().recover().value().block == genesis);
                    CHECK(!reopen().reserve_timeout(11));
                    CHECK(!reopen().enter_commit(13, rival12, conflict));
                    CHECK(reopen().reserve_timeout(13).value().high_qc == high);
                    unsigned target = 13;
                    if (timeout && !committing) {
                        // The original Timeout(13) still counts without a second publication.
                        auto share = retime(left_timeout, 13, 0);
                        CHECK(other_script.send_all(frame(2, 0, publication(topic, share))));
                        auto rotated = reopen().timeout_peers(partial, 151, 13, sign);
                        CHECK(rotated && rotated->view == 20 && rotated->tc.size() > 114 && rotated->tc[114] == 0x0b);
                        target = rotated->view;
                    }
                    CHECK(reopen().enter_commit(target, final12, block) == target);
                    CHECK(reopen().recover().value().block == h.hash);
                    if (proposing && committing && !fail_sync) {
                        auto child = other_peer.next_publication(genesis);
                        CHECK(child && child->packet == notice && child->replay_after == 12);
                    }
                }
                // A Timeout or Proposal raises the lock between two Votes without ending collection.
                for (bool proposing : {false, true})
                for (unsigned char at : {1, 2, 3}) {
                    auto receiver = late;
                    receiver.directory = dir / ((proposing ? "proposal-lock-" : "in-place-collection-") + std::to_string(at));
                    CHECK(fs::create_directory(receiver.directory) && receiver.initialize({}));
                    auto reopen = [&] { return ProfileVoter(receiver, g); };
                    secret = secrets[0];
                    auto sig = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, 2, h.hash));
                    secret = secrets[3];
                    auto vote = reopen().handle_consensus(packet(1, h.hash, start, sig, {}, 2), block, 2, h.time, sign);
                    CHECK(vote && !vote->vote.empty());
                    bool attached = proposing && at == 1;
                    auto high = (attached || (!proposing && at == 2)) ? future(VotePhase::prepare, h.hash, 2) : decision;
                    Data notice;
                    if (proposing) {
                        secret = secrets[0];
                        auto proof_sig = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, at, other.hash));
                        notice = encode_consensus_gossip(packet(1, other.hash, attached ? start : high,
                                                                proof_sig, attached ? high : Data{}, at));
                    } else {
                        auto share = decode_consensus_gossip(retime(right_timeout, at, 1));
                        std::ranges::copy(high, share.begin() + 17);
                        notice = encode_consensus_gossip(share);
                    }
                    auto send_vote = [&](unsigned char sender) {
                        secret = secrets[sender];
                        auto signature = sign(vote_message(VotePhase::prepare, vm.chain_id, genesis, 2, h.hash));
                        auto remote = packet(2, h.hash, {}, signature, {}, 2);
                        remote[49] = sender;
                        return other_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(remote))));
                    };
                    CHECK(send_vote(0));
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, notice))));
                    CHECK(send_vote(1));
                    auto result = reopen().collect_peer(other_peer, encode_consensus_gossip(vote->vote), block);
                    CHECK(result && decode_consensus_gossip(*result).at(0) == 4);
                    CHECK(received(other_pair[1], frame(1, 0, publication(topic, *result))));
                    CHECK(reopen().recover().value().block == genesis);
                    CHECK(!reopen().enter_commit(2, rival, conflict));
                    CHECK(reopen().reserve_timeout(2).value().high_qc == high);
                    if (at == 2 || (!proposing && at == 3)) {
                        auto saved = other_peer.next_publication(genesis);
                        CHECK(saved && saved->packet == notice);
                        CHECK(proposing ? saved->replay_after == 1 : saved->inspected_timeout);
                    }
                    CHECK(reopen().enter_commit(2, future(VotePhase::commit, h.hash, 2), block) == 3);
                    CHECK(reopen().recover().value().block == h.hash);
                }
                // A higher Proposal or Timeout with CommitQC(1) can interrupt either collector.
                for (bool timeout : {false, true})
                for (bool committing : {false, true}) {
                    auto receiver = late;
                    receiver.directory = dir / (std::string(timeout ? "timeout2-" : "child-") +
                        (committing ? "during-commit" : "during-vote"));
                    CHECK(fs::create_directory(receiver.directory) && receiver.initialize({}));
                    auto reopen = [&] { return ProfileVoter(receiver, g); };
                    secret = secrets[3];
                    auto vote = reopen().handle_consensus(offer, block, 1, h.time, sign);
                    CHECK(vote && !vote->vote.empty());
                    CHECK(!reopen().handle_consensus(rival_offer, conflict, 1, other.time, sign));
                    if (committing) {
                        vote = reopen().handle_consensus(prepared, block, 1, h.time, sign);
                        CHECK(vote && !vote->vote.empty());
                    }
                    secret = secrets[0];
                    auto sig = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, 2, other.hash));
                    auto pending = timeout ? own_timeout : encode_consensus_gossip(packet(1, other.hash, qc, sig, {}, 2));
                    auto notice = timeout ? right_timeout : encode_consensus_gossip(packet(1, other.hash, decision, sig, {}, 2));
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, pending))));
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, notice))));
                    auto result = reopen().collect_peer(other_peer, encode_consensus_gossip(vote->vote),
                                                        committing ? Bytes{} : Bytes(block));
                    CHECK(result == notice);
                    CHECK(reopen().recover().value().block == genesis);
                    CHECK(!reopen().reserve_commit(1, qc, block));
                    CHECK(!reopen().enter_commit(2, rival, conflict));
                    CHECK(reopen().handle_consensus(decide, block, 2, h.time, {}));
                    CHECK(reopen().recover().value().block == h.hash);
                    auto saved = other_peer.next_publication(genesis);
                    CHECK(saved && saved->packet == notice);
                    CHECK(timeout ? saved->inspected_timeout : saved->replay_after == 1);
                    auto deferred = other_peer.next_publication(genesis);
                    CHECK(deferred && deferred->packet == pending);
                }
                // A future Prepared advances either collector without deciding the block.
                for (auto [committing, fail_sync] : {std::pair{false, false}, {true, false}, {true, true}}) {
                    unsigned char sent[4096];
                    while (recv(other_pair[1], sent, sizeof sent, MSG_DONTWAIT) > 0) {}
                    auto receiver = late;
                    receiver.directory = dir / (fail_sync ? "prepared-sync-failure" :
                        committing ? "prepared-during-commit" : "prepared-during-vote");
                    CHECK(fs::create_directory(receiver.directory) && receiver.initialize({}));
                    auto reopen = [&] { return ProfileVoter(receiver, g); };
                    secret = secrets[3];
                    auto vote = reopen().handle_consensus(offer, block, 1, h.time, sign);
                    CHECK(vote && !vote->vote.empty());
                    CHECK(!reopen().handle_consensus(rival_offer, conflict, 1, other.time, sign));
                    if (committing) {
                        vote = reopen().handle_consensus(prepared, block, 1, h.time, sign);
                        CHECK(vote && !vote->vote.empty());
                    }
                    auto high = future(VotePhase::prepare, h.hash);
                    auto proof = packet(4, h.hash, high);
                    proof[5] = 3;
                    auto payload = encode_consensus_gossip(proof);
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, payload))));
                    if (fail_sync) CHECK(!setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1));
                    auto result = reopen().collect_peer(other_peer, encode_consensus_gossip(vote->vote),
                                                        committing ? Bytes{} : Bytes(block));
                    if (fail_sync) {
                        CHECK(!unsetenv("N42_TEST_FAIL_DIR_SYNC"));
                        CHECK(!result && recv(other_pair[1], sent, sizeof sent, MSG_DONTWAIT) < 0);
                        other_peer.disconnected = false;
                    } else {
                        CHECK(result && decode_consensus_gossip(*result) == proof);
                        CHECK(received(other_pair[1], frame(1, 0, publication(topic, *result))));
                    }
                    // The injected directory sync failure leaves the replacement visible.
                    CHECK(reopen().recover().value().block == genesis);
                    CHECK(!reopen().reserve_timeout(2));
                    CHECK(!reopen().enter_commit(4, rival_qc, conflict));
                    CHECK(reopen().reserve_timeout(4).value().high_qc == high);
                    CHECK(reopen().decide(final_qc));
                    CHECK(reopen().recover().value().block == h.hash);
                }
                // A later Decide overtakes either collection round after restart.
                for (bool committing : {false, true}) {
                    unsigned char sent[4096];
                    while (recv(other_pair[1], sent, sizeof sent, MSG_DONTWAIT) > 0) {}
                    auto receiver = late;
                    receiver.directory = dir / (committing ? "future-commit-collection" : "future-vote-collection");
                    CHECK(fs::create_directory(receiver.directory) && receiver.initialize({}));
                    auto reopen = [&] { return ProfileVoter(receiver, g); };
                    secret = secrets[3];
                    auto local_vote = reopen().handle_consensus(offer, block, 1, h.time, sign);
                    CHECK(local_vote && !local_vote->vote.empty());
                    CHECK(!reopen().handle_consensus(rival_offer, conflict, 1, other.time, sign));
                    if (committing) {
                        local_vote = reopen().handle_consensus(prepared, block, 1, h.time, sign);
                        CHECK(local_vote && !local_vote->vote.empty());
                    } else CHECK(reopen().adopt_prepare(1, qc, block));
                    auto proof = packet(7, h.hash, final_qc);
                    proof[5] = 3;
                    auto wrapped = envelope;
                    std::ranges::copy(proof, wrapped.end() - proof.size());
                    auto payload = encode_consensus_gossip(committing ? wrapped : proof);
                    CHECK(other_script.send_all(frame(2, 0, publication(committing ? decisions : topic, payload))));
                    auto result = reopen().collect_peer(other_peer, encode_consensus_gossip(local_vote->vote));
                    CHECK(result && decode_consensus_gossip(*result) == proof);
                    CHECK(received(other_pair[1], frame(1, 0, publication(topic, *result))));
                    CHECK(received(other_pair[1], frame(1, 0, publication(decisions, encode_consensus_gossip(wrapped)))));
                    auto tip = reopen().recover();
                    CHECK(tip && tip->view == 3 && tip->block == h.hash);
                    CHECK(!reopen().enter_commit(4, rival_qc, conflict));
                    CHECK(!reopen().reserve_timeout(2));
                    CHECK(reopen().reserve_timeout(4).value().high_qc == final_qc);
                }
                // A late Decide finishes Timeout(5) in place. Future proofs advance Timeout(2) to view 4.
                struct Delivery {
                    const char* name;
                    unsigned char id;
                    bool wrapped, prepare;
                    Bytes justify = {};
                    unsigned char carrier = 0, current = 2;
                    bool prior_lock = false, direct = false;
                };
                for (auto [name, id, wrapped, prepare, justify, carrier, current, prior_lock, direct] : {
                        Delivery{"locked-direct-e17", 115, true, false, {}, 0, 2, true, true},
                        Delivery{"locked-future-decide", 117, false, false, {}, 0, 2, true},
                        Delivery{"late-decide", 101, false, false, {}, 0, 5},
                        Delivery{"late-e17", 103, true, false, {}, 0, 5},
                        Delivery{"future-decide", 71, false, false},
                        Delivery{"future-e17", 73, true, false},
                        Delivery{"future-prepared", 75, false, true},
                        Delivery{"locked-future-prepared", 105, false, true, {}, 0, 2, true},
                        Delivery{"locked-future-attached", 109, false, true, qc, 4, 2, true},
                        Delivery{"future-attached-start", 77, false, true, start, 4},
                        Delivery{"future-attached-old", 79, false, true, qc, 4},
                        Delivery{"current-future-justify", 81, false, true, {}, 2},
                        Delivery{"late-future-attached", 83, false, true, start, 1}}) {
                    RoundOne early = late;
                    early.directory = dir / name;
                    CHECK(fs::create_directory(early.directory) && early.initialize({}));
                    auto reopen = [&] { return ProfileVoter(early, g); };
                    const bool late_decision = current > 3;
                    auto lock = late_decision && wrapped ? future(VotePhase::prepare, h.hash) : Data{};
                    if (prior_lock) lock = qc;
                    if (!lock.empty()) CHECK(reopen().adopt_prepare(current, lock, block));
                    auto high = prepare ? future(VotePhase::prepare, h.hash) : final_qc;
                    auto proof = packet(prepare ? 4 : 7, h.hash, high);
                    proof[5] = 3;
                    if (carrier) {
                        secret = secrets[proposer];
                        auto sig = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, carrier, other.hash));
                        proof = justify.empty() ? packet(1, other.hash, high, sig)
                                                : packet(1, other.hash, justify, sig, high);
                        proof[5] = carrier;
                    }
                    auto payload = wrapped ? envelope : proof;
                    if (wrapped) std::ranges::copy(proof, payload.end() - proof.size());
                    CHECK(other_script.send_all(frame(2, 0, publication(wrapped ? decisions : topic,
                        encode_consensus_gossip(payload)))));
                    if (lock.empty()) {
                        CHECK(other_script.send_all(frame(id, 2, hello)));
                        CHECK(other_script.send_all(frame(id, 0, by_hash)));
                        CHECK(other_script.send_all(frame(id, 4, answer)));
                    }
                    secret = secrets[3];
                    unsigned signatures = 0;
                    auto signer = [&](Bytes bytes) {
                        ++signatures;
                        return sign(bytes);
                    };
                    const unsigned target = late_decision ? current : 4;
                    if (direct) {
                        auto next = reopen().vote_peer(other_peer, id, current, h.time, signer);
                        CHECK(next && next->view == target && next->vote.empty() && signatures == 0);
                    } else {
                        auto next = reopen().timeout_peers(partial, id, current, signer);
                        CHECK(next && next->view == target && next->tc.empty() && signatures == 1);
                    }
                    // Drain outgoing timeouts and lookup requests between scripted rounds.
                    unsigned char sent[4096];
                    while (recv(other_pair[1], sent, sizeof sent, MSG_DONTWAIT) > 0) {}
                    CHECK(reopen().recover().value().block == (prepare ? genesis : h.hash));
                    CHECK(!reopen().reserve_timeout(late_decision ? current - 1 : current));
                    CHECK(!reopen().enter_commit(target, rival_qc, conflict));
                    CHECK(reopen().reserve_timeout(target).value().high_qc ==
                        (late_decision && wrapped ? lock : high));
                    if (prepare) {
                        auto final = packet(7, h.hash, final_qc);
                        final[5] = 3;
                        CHECK(reopen().handle_consensus(final, block, 4, h.time, {}));
                        CHECK(reopen().recover().value().block == h.hash);
                    }
                }
                for (bool delayed_qc : {false, true}) for (bool commit : {false, true}) {
                    RoundOne early = late;
                    early.directory = dir / (std::string(delayed_qc ? "late-" : "") +
                        (commit ? "future-commit" : "future-prepare"));
                    CHECK(fs::create_directory(early.directory) && early.initialize({}));
                    auto high = commit ? final_qc : future(VotePhase::prepare, h.hash);
                    auto bare = decode_consensus_gossip(right_timeout);
                    std::ranges::copy(high, bare.begin() + 17);
                    unsigned char id = delayed_qc ? (commit ? 59 : 57) : (commit ? 9 : 7);
                    auto gossip = encode_consensus_gossip(bare);
                    if (!delayed_qc && !commit)
                        CHECK(other_script.send_all(frame(2, 0, publication(topic, initial_timeout))));
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, delayed_qc ? retime(gossip, 1, 1) : gossip))));
                    CHECK(other_script.send_all(frame(id, 2, hello)));
                    CHECK(other_script.send_all(frame(id, 0, by_hash)));
                    CHECK(other_script.send_all(frame(id, 4, answer)));
                    secret = secrets[3];
                    unsigned signatures = 0;
                    auto next = ProfileVoter(early, g).timeout_peers(partial, id, 2, [&](Bytes bytes) {
                        ++signatures;
                        return sign(bytes);
                    });
                    CHECK(next && next->view == 4 && next->tc.empty() && signatures == 1);
                    CHECK(ProfileVoter(early, g).recover().value().block == genesis);
                    CHECK(!ProfileVoter(early, g).enter_commit(4, rival_qc, conflict));
                    CHECK(ProfileVoter(early, g).reserve_timeout(4).value().high_qc == high);
                    CHECK(ProfileVoter(early, g).enter_commit(4, final_qc, block) == 4);
                    CHECK(ProfileVoter(early, g).recover().value().block == h.hash);
                }
                // AM36/AM48: the certified block differs from the proposed block.
                for (bool attached : {false, true}) for (unsigned current : {1, 2, 3, 4}) {
                    RoundOne refused = late;
                    refused.directory = dir / ((attached ? "attached-" : "refused-") + std::to_string(current));
                    CHECK(fs::create_directory(refused.directory) && refused.initialize({}));
                    auto high = current == 1 ? qc : future(VotePhase::prepare, h.hash);
                    if (!attached && current == 2) high = final_qc;
                    secret = secrets[proposer];
                    auto offer = packet(1, other.hash, attached ? start : high,
                        sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, view, other.hash)),
                        attached ? Bytes(high) : Bytes{});
                    auto damaged = offer;
                    damaged[(attached ? offer.size() - 36 - high.size() : 53) + 48] ^= 1; // QC signature.
                    CHECK(!ProfileVoter(refused, g).handle_consensus(damaged, block, current, h.time, {}));
                    damaged = offer;
                    damaged[53 + (attached ? start.size() : high.size()) + 8] ^= 1; // Proposal signature.
                    CHECK(!ProfileVoter(refused, g).handle_consensus(damaged, block, current, h.time, {}));
                    CHECK(!ProfileVoter(refused, g).handle_consensus(offer, conflict, current, h.time, {}));
                    unsigned char id = (attached ? 17 : 9) + current * 2;
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(offer)))));
                    CHECK(other_script.send_all(frame(id, 2, hello)));
                    CHECK(other_script.send_all(frame(id, 0, by_hash)));
                    CHECK(other_script.send_all(frame(id, 4, answer)));
                    unsigned signatures = 0;
                    auto result = ProfileVoter(refused, g).vote_peer(other_peer, id, current, h.time,
                        [&](Bytes bytes) { ++signatures; return sign(bytes); });
                    CHECK(result && result->view == (current == 2 ? 4 : current) && result->vote.empty());
                    CHECK(!signatures && ProfileVoter(refused, g).recover().value().block == genesis);
                    auto equal = current == 1 ? quorum(vote_message(VotePhase::commit, vm.chain_id, genesis, 1, other.hash),
                                                      other.hash) : rival_qc;
                    CHECK(!ProfileVoter(refused, g).enter_commit(4, equal, conflict));
                    CHECK(ProfileVoter(refused, g).reserve_timeout(result->view).value().high_qc == high);
                    CHECK(ProfileVoter(refused, g).enter_commit(4, current == 1 ? decision : final_qc, block) == 4);
                    CHECK(ProfileVoter(refused, g).recover().value().block == h.hash);
                }
                // A view 4 proposal can reveal a view 3 parent QC before, during or after its round.
                enum LocalVote { no_vote, awaiting_commit, commit_signed, voted_other };
                struct Carrier { unsigned current; bool commit, locked; unsigned char id; LocalVote vote = no_vote; };
                for (auto [current, commit, locked, id, vote] : {
                    Carrier{4, false, false, 63}, Carrier{4, true, false, 65},
                    Carrier{5, false, false, 31}, Carrier{5, true, false, 33},
                    Carrier{2, false, true, 111}, Carrier{2, true, true, 113},
                    Carrier{2, false, false, 35}, Carrier{2, true, false, 37},
                    Carrier{3, true, true, 39}, Carrier{3, true, false, 41},
                    Carrier{3, false, false, 43, awaiting_commit}, Carrier{3, false, true, 45, awaiting_commit},
                    Carrier{3, false, false, 47}, Carrier{3, false, true, 49},
                    Carrier{3, false, true, 51, commit_signed}, Carrier{3, false, false, 53, voted_other}}) {
                    RoundOne receiver = late;
                    receiver.directory = dir / ("parent-" + std::to_string(id));
                    CHECK(fs::create_directory(receiver.directory) && receiver.initialize({}));
                    auto reopen = [&] { return ProfileVoter(receiver, g); };
                    auto high = commit ? final_qc : future(VotePhase::prepare, h.hash);
                    secret = secrets[proposer];
                    auto offer = packet(1, other.hash, high,
                        sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, 4, other.hash)), commit ? Bytes(qc) : Bytes{});
                    offer[5] = 4;
                    auto forged = offer;
                    forged[53 + high.size() + 8] ^= 1;
                    CHECK(!reopen().handle_consensus(forged, block, current, h.time, {}));
                    CHECK(!reopen().handle_consensus(offer, conflict, current, h.time, {}));
                    if (current == 2 && locked) CHECK(reopen().adopt_prepare(current, qc, block));
                    if (current == 3) {
                        if (vote != no_vote) {
                            const auto& chosen = vote == voted_other ? other : h;
                            auto sig = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, current, chosen.hash));
                            CHECK(reopen().reserve(vote == voted_other ? conflict : block, current, current, {}, sig, chosen.time));
                        }
                        if (locked && vote != commit_signed) {
                            high = future(VotePhase::prepare, h.hash);
                            CHECK(reopen().adopt_prepare(current, high, block));
                        }
                        if (vote == commit_signed || vote == awaiting_commit) {
                            auto held = reopen().handle_consensus(offer, block, current, h.time, {});
                            CHECK(held && held->view == current && held->vote.empty() && held->replay_after == current);
                            CHECK(!reopen().handle_consensus(offer, conflict, current, h.time, {}));
                        }
                        if (vote == commit_signed) {
                            auto proof = packet(4, h.hash, high);
                            proof[5] = current;
                            secret = secrets[3];
                            auto reply = reopen().handle_consensus(proof, block, current, h.time, sign);
                            CHECK(reply && !reply->vote.empty());
                            CHECK(!reopen().reserve_commit(current, high, block));
                        }
                        if (vote == awaiting_commit) {
                            CHECK(reopen().reserve_timeout(current).value().high_qc == (locked ? high : Data{}));
                            CHECK(!reopen().enter_prepare(current, high, block));
                        }
                        CHECK(!setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1));
                        CHECK(!reopen().handle_consensus(offer, block, current, h.time, {}));
                        CHECK(!unsetenv("N42_TEST_FAIL_DIR_SYNC"));
                        CHECK(reopen().recover().value().block == genesis);
                    }
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(offer)))));
                    // The failed directory sync above left the new lock visible on retry.
                    if (current != 3 && !locked) {
                        CHECK(other_script.send_all(frame(id, 2, hello)));
                        CHECK(other_script.send_all(frame(id, 0, by_hash)));
                        CHECK(other_script.send_all(frame(id, 4, answer)));
                    }
                    unsigned signatures = 0;
                    auto result = reopen().vote_peer(other_peer, id, current, h.time,
                        [&](Bytes bytes) { ++signatures; return sign(bytes); });
                    unsigned target = std::max(current, 4u);
                    CHECK(result && result->view == target && result->vote.empty() && !signatures);
                    if (current == 4 || result->replay_after) {
                        auto saved = other_peer.next_publication(genesis);
                        CHECK(saved && saved->packet == encode_consensus_gossip(offer));
                    }
                    CHECK(reopen().recover().value().block == genesis);
                    if (current == 3) CHECK(!reopen().reserve_commit(current, high, block));
                    CHECK(!reopen().enter_commit(target, rival_qc, conflict));
                    CHECK(reopen().reserve_timeout(target).value().high_qc == high);
                    auto final = packet(7, h.hash, final_qc);
                    final[5] = 3;
                    CHECK(reopen().handle_consensus(final, block, target, h.time, {}));
                    CHECK(reopen().recover().value().block == h.hash);
                }
                // AM48 §1.2: Prepared can raise a lock without a local Round-1 vote.
                for (unsigned current : {1, 2, 3, 4}) {
                    RoundOne receiver = late;
                    receiver.directory = dir / ("prepared-" + std::to_string(current));
                    CHECK(fs::create_directory(receiver.directory) && receiver.initialize({}));
                    auto high = future(VotePhase::prepare, h.hash);
                    auto proof = packet(4, h.hash, high);
                    proof[5] = 3;
                    auto reopen = [&] { return ProfileVoter(receiver, g); };
                    bool locked = current == 1 || current == 3;
                    if (locked) CHECK(reopen().adopt_prepare(current, qc, block));
                    auto wrong = packet(4, h.hash, final_qc);
                    wrong[5] = 3;
                    CHECK(!reopen().handle_consensus(wrong, block, current, h.time, {}));
                    CHECK(!reopen().handle_consensus(proof, conflict, current, h.time, {}));
                    auto gossip = encode_consensus_gossip(proof);
                    if (current != 3) CHECK(!reopen().commit_peers(partial, gossip, block, current, sign));
                    unsigned char id = current == 3 ? 119 : current == 1 ? 107 : 25 + current;
                    CHECK(other_script.send_all(frame(2, 0, publication(topic, gossip))));
                    if (!locked) {
                        CHECK(other_script.send_all(frame(id, 2, hello)));
                        CHECK(other_script.send_all(frame(id, 0, by_hash)));
                        CHECK(other_script.send_all(frame(id, 4, answer)));
                    }
                    unsigned signatures = 0;
                    auto result = reopen().vote_peer(other_peer, id, current, h.time,
                        [&](Bytes bytes) { ++signatures; return sign(bytes); });
                    unsigned target = current == 3 ? 3 : 4;
                    CHECK(result && result->view == target && result->vote.empty() && !signatures);
                    CHECK(reopen().recover().value().block == genesis);
                    CHECK(!reopen().enter_commit(target, rival_qc, conflict));
                    CHECK(reopen().reserve_timeout(target).value().high_qc == high);
                    auto final = packet(7, h.hash, final_qc);
                    final[5] = 3;
                    CHECK(reopen().handle_consensus(final, block, target, h.time, {}));
                    CHECK(reopen().recover().value().block == h.hash);
                }
                secret = secrets[3];
                CHECK(script.send_all(frame(2, 0, publication(topic, left_timeout))));
                auto next = ProfileVoter(lagging, g).timeout_peers(routes, stream, 2, sign);
                CHECK(next && next->view == 10);
                CHECK(ProfileVoter(lagging, g).recover().value().block == genesis);
                CHECK(!ProfileVoter(lagging, g).enter_commit(9, decision, block));
                CHECK(ProfileVoter(lagging, g).reserve_timeout(10).value().high_qc == decision);
                CHECK(ProfileVoter(lagging, g).enter_commit(10, decision, block) == 10);
                CHECK(ProfileVoter(lagging, g).recover().value().block == h.hash);
            }
            if (view == 2) {
                // The third view stalls after Decide. The next leader starts at view 10.
                std::array routes{std::ref(client_peer)};
                auto missed = wire;
                missed.directory = dir / "missed-tc";
                fs::copy(wire.directory, missed.directory, fs::copy_options::recursive);
                ProfileVoter sender_voter(wire, g);
                auto run = [&] {
                    return sender_voter.timeout_peers(routes, stream, 3,
                        [&](Bytes bytes) { ++calls; return sign(bytes); });
                };
                auto before = calls;
                CHECK(!setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1));
                CHECK(!run() && calls == before);
                CHECK(!unsetenv("N42_TEST_FAIL_DIR_SYNC"));
                auto bad = decode_consensus_gossip(right_timeout);
                bad[17 + 48] ^= 1; // HighQC is outside the timeout signature.
                auto forged = decode_consensus_gossip(right_timeout);
                forged[forged.size() - 5] ^= 1;
                for (auto& last : {encode_consensus_gossip(bad), encode_consensus_gossip(forged), right_timeout}) {
                    CHECK(script.send_all(frame(2, 0, publication(topic, left_timeout))));
                    // The same timeout can arrive twice before the last distinct voter.
                    if (last == right_timeout) CHECK(script.send_all(frame(2, 0, publication(topic, left_timeout))));
                    CHECK(script.send_all(frame(2, 0, publication(topic, last))));
                    auto next = run();
                    CHECK(expect(frame(1, 0, publication(topic, own_timeout))));
                    if (last != right_timeout) { CHECK(!next); client_peer.disconnected = false; }
                    else {
                        CHECK(next && next->view == 10);
                        network_tc = next->tc;
                    }
                }
                // The TC announcement was lost. Ask a non-leader after timing out locally.
                {
                    int link[2];
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, link));
                    PeerSocket client(link[0], genesis), server(link[1], genesis);
                    sender_voter.serve(server);
                    auto proof = server.view_proof(3);
                    CHECK(proof.kind == 3 && proof.bytes == network_tc && !server.view_proof(10).kind);
                    fs::copy(missed.directory, dir / "behind", fs::copy_options::recursive);
                    ProfileVoter stuck(missed, g);
                    CHECK(stuck.reserve_timeout(3));
                    auto relayed = missed;
                    relayed.directory = dir / "relayed-tc";
                    fs::copy(missed.directory, relayed.directory, fs::copy_options::recursive);
                    int silent[2], invalid[2];
                    CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, silent) && !socketpair(AF_UNIX, SOCK_STREAM, 0, invalid));
                    PeerSocket slow(silent[0], genesis), wrong(invalid[0], genesis), bad_server(invalid[1], genesis);
                    auto damaged = proof.bytes;
                    damaged[12] ^= 1;
                    // Silent peers share one second.
                    int mute[4][2];
                    std::list<PeerSocket> silents;
                    std::vector<std::reference_wrapper<PeerSocket>> ask{slow};
                    for (auto& pair : mute) {
                        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
                        ask.push_back(silents.emplace_back(pair[0], genesis));
                    }
                    ask.insert(ask.end(), {std::ref(wrong), std::ref(client)});
                    CHECK(tc_reply(bad_server, damaged) && tc_reply(server, proof.bytes));
                    const auto begun = std::chrono::steady_clock::now();
                    CHECK(stuck.recover_view(ask, 7, 3) == 10 && !slow.disconnected);
                    CHECK(std::chrono::steady_clock::now() - begun < std::chrono::milliseconds(1500));
                    auto stop = [](uint64_t, bool) { return std::optional<ProfileVoter::Tick>{}; };
                    CHECK(ProfileVoter(missed, g).run_views(ask, 0, stop, sign) == 10);
                    for (int fd : {silent[0], silent[1], invalid[0], invalid[1]}) close(fd);
                    for (auto& pair : mute) for (int fd : pair) close(fd);
                    // The same TC can arrive on a later Timeout with only a Start QC.
                    auto carrier = decode_consensus_gossip(left_timeout);
                    carrier[5] = 10;
                    secret = secrets[0];
                    auto signature = sign(vote_message(VotePhase::timeout, vm.chain_id, genesis, 10, {}));
                    secret = secrets[3];
                    std::ranges::copy(signature, carrier.end() - 100);
                    carrier[carrier.size() - 4] = network_tc.size();
                    carrier[carrier.size() - 3] = network_tc.size() >> 8;
                    append(carrier, network_tc);
                    carrier[1] = carrier.size() - 5;
                    carrier[2] = (carrier.size() - 5) >> 8;
                    auto advanced = ProfileVoter(relayed, g).handle_gossip(encode_consensus_gossip(carrier), lookup, 3, h.time, {});
                    CHECK(advanced && advanced->view == 10 && advanced->vote.empty());
                    close(link[0]);
                    close(link[1]);
                }
                CHECK(calls == before + 3);

                // Seat 1 leads view 10. Fail the entry sync after signing Timeout.
                secret = secrets[1];
                auto lead = [&](bool fail) {
                    return ProfileVoter(b, g).timeout_peers(routes, stream, 3, [&](Bytes bytes) {
                        ++calls;
                        if (fail) setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1);
                        return sign(bytes);
                    });
                };
                for (bool fail : {true, false}) {
                    CHECK(script.send_all(frame(2, 0, publication(topic, left_timeout))));
                    CHECK(script.send_all(frame(2, 0, publication(topic, own_timeout))));
                    auto next = lead(fail);
                    CHECK(!unsetenv("N42_TEST_FAIL_DIR_SYNC"));
                    CHECK(expect(frame(1, 0, publication(topic, right_timeout))));
                    if (fail) CHECK(!next && calls == before + 4);
                    else CHECK(next && next->view == 10 && next->tc == network_tc);
                }
                auto announcement = announce(1, 10, network_tc);
                notice = encode_consensus_gossip(announcement);
                CHECK(expect(frame(1, 0, publication(topic, notice))));
                CHECK(calls == before + 6);
                auto damaged_tc = announcement, damaged_sig = announcement;
                damaged_tc[17 + 12] ^= 1;
                damaged_sig.back() ^= 1;
                for (auto& bad_notice : {announce(0, 10, network_tc), announce(1, 11, network_tc), damaged_tc, damaged_sig})
                    CHECK(!ProfileVoter(a, g).handle_gossip(encode_consensus_gossip(bad_notice), lookup, 3, h.time, {}));
                CHECK(script.send_all(frame(2, 0, publication(topic, notice))));
                auto entered = ProfileVoter(a, g).vote_peer(client_peer, stream, 3, h.time, {});
                CHECK(entered && entered->view == 10 && entered->vote.empty());
                for (auto& late : {right_timeout, notice}) {
                    auto ignored = ProfileVoter(a, g).handle_gossip(late, [](const Hash&) { return Data{}; }, 10, h.time, {});
                    CHECK(ignored && ignored->view == 10 && ignored->vote.empty());
                }
            }
            close(other_pair[0]);
            close(other_pair[1]);
            close(idle_pair[0]);
            close(idle_pair[1]);
            secret = secrets[proposer];
            if (view == 11) {
                // A stale TC can still relay a future PrepareQC.
                std::ranges::copy(qc, tc.end() - qc.size());
                CHECK(setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1) == 0);
                CHECK(!follower().enter_timeout(10, tc, block));
                CHECK(unsetenv("N42_TEST_FAIL_DIR_SYNC") == 0);
                CHECK(follower().enter_timeout(10, tc, block) == 12);
            } else if (view == 13) {
                auto damaged = qc;
                damaged[48] ^= 1;
                CHECK(!follower().enter_prepare(12, damaged, block));
                CHECK(!follower().enter_prepare(12, decision, block));
                CHECK(!follower().enter_prepare(12, qc, {}));
                CHECK(!follower().enter_prepare(12, qc, conflict));
                CHECK(!follower().enter_prepare(13, qc, block));
                CHECK(!follower().decide(decision));
                CHECK(setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1) == 0);
                CHECK(!follower().enter_prepare(12, qc, block));
                CHECK(unsetenv("N42_TEST_FAIL_DIR_SYNC") == 0);
                CHECK(follower().recover().value().block == parent.hash);
                CHECK(follower().enter_prepare(12, qc, block) == 14);
                CHECK(!follower().enter_prepare(14, qc, block));
                CHECK(!follower().reserve(block, view, view, justify, proposal, h.time));
                CHECK(!follower().reserve_commit(view, qc, block));
            } else if (view == 15 || view == 17) {
                Data vote;
                if (view == 15) {
                    secret = secrets[3];
                    // The parent's PrepareQC is already covered by the published decision.
                    auto child = packet(1, h.hash, justify, proposal, prior_qc);
                    auto first = follower().handle_gossip(encode_consensus_gossip(child), lookup, view, h.time, sign);
                    secret = secrets[proposer];
                    CHECK(first && !first->vote.empty());
                    vote = first->vote;
                    CHECK(script.send_all(frame(2, 0, publication(decisions, published))));
                    CHECK(!follower().collect_peer(client_peer, vote, conflict));
                    client_peer.disconnected = false;
                    CHECK(follower().recover().value().block == parent.hash);
                }
                auto current = view == 15 ? 15 : 16;
                CHECK(!follower().decide(decision));
                auto damaged = decision;
                damaged[48] ^= 1;
                CHECK(!follower().enter_commit(current, damaged, block));
                CHECK(!follower().enter_commit(current, qc, block));
                CHECK(!follower().enter_commit(current, decision, conflict));
                CHECK(!follower().enter_commit(current, decision, {}));
                auto wrong = quorum(vote_message(VotePhase::commit, vm.chain_id, genesis, view, bad.hash), bad.hash);
                CHECK(!follower().enter_commit(current, wrong, invalid));
                if (view == 17) {
                    // A stale NewView carries a future CommitQC, independently of Decide.
                    std::ranges::copy(wrong, tc.end() - wrong.size());
                    CHECK(!follower().enter_timeout(current, tc, invalid));
                    std::ranges::copy(decision, tc.end() - decision.size());
                    auto rotation = encode_consensus_gossip(announce(1, 10, tc));
                    CHECK(!follower().handle_gossip(rotation, {}, current, h.time, {}));
                    CHECK(!follower().handle_gossip(rotation, [&](const Hash&) { return conflict; }, current, h.time, {}));
                    CHECK(setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1) == 0);
                    CHECK(!follower().handle_gossip(rotation, lookup, current, h.time, {}));
                    CHECK(unsetenv("N42_TEST_FAIL_DIR_SYNC") == 0);
                    auto entered = follower().handle_gossip(rotation, lookup, current, h.time, {});
                    CHECK(entered && entered->view == 18 && entered->vote.empty());
                    CHECK(follower().recover().value().block == parent.hash);
                    CHECK(!fs::exists(late.directory / "decision-8"));
                    CHECK(!follower().decide(decision));
                    CHECK(!follower().reserve_commit(view, qc, block));
                    auto competing = quorum(vote_message(VotePhase::commit, vm.chain_id, genesis, view, other.hash), other.hash);
                    CHECK(!follower().enter_commit(18, competing, conflict));
                    current = 18;
                }
                CHECK(setenv("N42_TEST_FAIL_DIR_SYNC", view == 15 ? "decision-7" : "round1", 1) == 0);
                if (view == 15) {
                    CHECK(script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(decide)))));
                    CHECK(!follower().collect_peer(client_peer, vote, block));
                    client_peer.disconnected = false;
                    unsigned char extra;
                    CHECK(recv(pair[1], &extra, 1, MSG_DONTWAIT) < 0);
                } else CHECK(!follower().enter_commit(current, decision, block));
                CHECK(unsetenv("N42_TEST_FAIL_DIR_SYNC") == 0);
                CHECK(follower().recover().value().block == (view == 15 ? parent.hash : h.hash));
                if (view == 15) {
                    // Decide overtakes Prepared and the remaining Votes.
                    CHECK(script.send_all(frame(2, 0, publication(decisions, published))));
                    auto result = follower().collect_peer(client_peer, vote, block);
                    CHECK(result && decode_consensus_gossip(*result) == decide);
                    CHECK(expect(frame(1, 0, publication(topic, *result))));
                    CHECK(expect(frame(1, 0, publication(decisions, published))));
                    CHECK(follower().recover().value().block == h.hash);
                } else CHECK(follower().enter_commit(current, decision, block) == view + 1);
                CHECK(follower().recover().value().view == view);
                CHECK(!follower().reserve_commit(view, qc, block));
                auto rival = quorum(vote_message(VotePhase::commit, vm.chain_id, genesis, view, other.hash), other.hash);
                CHECK(!follower().enter_commit(current, rival, conflict));
                if (view == 15) {
                    CHECK(follower().reserve_timeout(16).value().high_qc == decision);
                    CHECK(follower().enter_commit(16, decision, block) == 16);
                }
            } else if (view == 19) {
                // Decide arrived without Prepared. The restarted voter must still rotate.
                auto invalid = decode_consensus_gossip(right_timeout);
                invalid.back() ^= 1;
                bool fetched = false;
                CHECK(!follower().handle_gossip(encode_consensus_gossip(invalid), [&](const Hash&) {
                    fetched = true;
                    return block;
                }, 20, h.time, {}));
                CHECK(!fetched);
                for (auto name : {"prepare-lock", "commit-lock", "prepare-share", "commit-share"})
                    fs::copy(late.directory, dir / name, fs::copy_options::recursive);
                CHECK(follower().enter_commit(view, decision, block) == 20);
                CHECK(script.send_all(frame(2, 0, publication(topic, right_timeout))));
                std::array routes{std::ref(client_peer)};
                secret = secrets[3];
                auto next = follower().timeout_peers(routes, stream, 20, sign);
                CHECK(next && next->view == 30);
                CHECK(expect(frame(1, 0, publication(topic, own_timeout))));
                CHECK(follower().recover().value().block == h.hash);
                CHECK(!follower().enter_commit(29, decision, block));
                CHECK(follower().reserve_timeout(30).value().high_qc == decision);
                // Different quorums certify the same block. A TC advances the view without replacing either lock.
                auto others = secrets;
                std::swap(others[2], others[3]);
                for (auto phase : {VotePhase::prepare, VotePhase::commit}) {
                    auto copy = late;
                    copy.directory = dir / (phase == VotePhase::prepare ? "prepare-lock" : "commit-lock");
                    const auto& locked = phase == VotePhase::prepare ? qc : decision;
                    auto prior = tc;
                    std::ranges::copy(locked, prior.end() - locked.size());
                    CHECK(ProfileVoter(copy, g).enter_timeout(18, prior, block) == 20);
                    auto carried = next->tc;
                    auto different = quorum(vote_message(phase, vm.chain_id, genesis, view, other.hash), other.hash);
                    std::ranges::copy(different, carried.end() - different.size());
                    CHECK(!ProfileVoter(copy, g).enter_timeout(20, carried, conflict));
                    auto equivalent = quorum(vote_message(phase, vm.chain_id, genesis, view, h.hash), h.hash, others);
                    equivalent.back() = 0x0b; // Signers 0, 1, 3 instead of 0, 1, 2.
                    std::ranges::copy(equivalent, carried.end() - equivalent.size());
                    CHECK(ProfileVoter(copy, g).enter_timeout(20, carried, block) == 30);
                    CHECK(ProfileVoter(copy, g).reserve_timeout(30).value().high_qc == locked);
                    CHECK(ProfileVoter(copy, g).recover().value().block == parent.hash);
                    // A Timeout share of the next view carries the same lock from other signers.
                    copy.directory = dir / (phase == VotePhase::prepare ? "prepare-share" : "commit-share");
                    CHECK(ProfileVoter(copy, g).adopt_prepare(view, qc, block));
                    CHECK(ProfileVoter(copy, g).reserve_timeout(view));
                    auto share = decode_consensus_gossip(right_timeout);
                    std::ranges::copy(equivalent, share.begin() + 17);
                    CHECK(script.send_all(frame(2, 0, publication(topic, encode_consensus_gossip(share)))));
                    auto moved = ProfileVoter(copy, g).vote_peer(client_peer, stream, view, h.time, {});
                    CHECK(moved && moved->view == 20 && moved->vote.empty() && !client_peer.disconnected);
                    CHECK(ProfileVoter(copy, g).reserve_timeout(20).value().high_qc == qc);
                }
                CHECK(voter().enter_timeout(20, next->tc, block) == 30); // Not yet decided here.
                CHECK(voter().recover().value().block == parent.hash);
                auto damaged = next->tc;
                damaged.back() ^= 1;
                CHECK(!ProfileVoter(a, g).enter_timeout(20, damaged));
                auto rival = quorum(vote_message(VotePhase::commit, vm.chain_id, genesis, view, other.hash), other.hash);
                std::ranges::copy(rival, damaged.end() - rival.size());
                CHECK(!ProfileVoter(a, g).enter_timeout(20, damaged, conflict));
                auto rotation = encode_consensus_gossip(announce(3, 30, next->tc));
                CHECK(expect(frame(1, 0, publication(topic, rotation))));
                CHECK(script.send_all(frame(2, 0, publication(topic, rotation))));
                auto entered = ProfileVoter(a, g).vote_peer(client_peer, stream, 20, h.time, {});
                CHECK(entered && entered->view == 30 && entered->vote.empty());
                CHECK(ProfileVoter(a, g).reserve_timeout(30).value().high_qc == qc);
                secret = secrets[proposer];
            } else if (view == 14 || view == 18) {
                CHECK(follower().reserve(block, view, view, justify, proposal, h.time) == prepare);
                CHECK(follower().reserve_commit(view, qc, block) == commit);
            } else {
                if (view == 2) CHECK(follower().reserve(block, view, view, justify, proposal, h.time));
                CHECK(setenv("N42_TEST_FAIL_DIR_SYNC", "round1", 1) == 0);
                CHECK(!follower().reserve_timeout(view));
                CHECK(unsetenv("N42_TEST_FAIL_DIR_SYNC") == 0);
                CHECK(!follower().reserve(block, view, view, justify, proposal, h.time));
                CHECK(!follower().reserve_commit(view, qc, block));
                auto timeout = follower().reserve_timeout(view);
                auto expected = *prepare;
                expected.resize(56);
                expected[7] = 4;
                CHECK(timeout && timeout->message == expected && timeout->high_qc == prior_qc);
                CHECK(!follower().adopt_prepare(view - 1, qc, block));
                CHECK(!follower().adopt_prepare(view, decision, block));
                CHECK(!follower().adopt_prepare(view, qc, conflict));
                if (view == 2) {
                    auto timeout3 = voter().reserve_timeout(3);
                    CHECK(timeout3 && timeout3->high_qc == qc);
                    auto aggregate = quorum(timeout3->message, h.hash);
                    tc.resize(8);
                    tc[0] = 3;
                    append(tc, Bytes(aggregate).subspan(44));
                    append(tc, Data{151, 0, 0, 0});
                    append(tc, qc);
                    CHECK(network_tc == tc);
                    // The lagging member needs the block under the TC's PrepareQC.
                    CHECK(!follower().handle_gossip(notice, [&](const Hash&) { return conflict; }, view, h.time, {}));
                    auto caught_up = follower().handle_gossip(notice, lookup, view, h.time, {});
                    CHECK(caught_up && caught_up->view == 10 && caught_up->vote.empty());
                } else if (view == 10) {
                    // The old TC still authenticates view 3. Its attached HighQC is independent.
                    std::ranges::copy(decision, tc.end() - decision.size());
                    CHECK(!follower().enter_timeout(view, tc, conflict));
                    std::ranges::copy(qc, tc.end() - qc.size());
                    CHECK(!follower().enter_timeout(view, tc));
                    CHECK(!follower().enter_timeout(view, tc, conflict));
                    auto unchanged = follower().reserve_timeout(view);
                    CHECK(unchanged && unchanged->high_qc == prior_qc);
                    CHECK(follower().enter_timeout(view, tc, block) == view);
                } else CHECK(follower().adopt_prepare(view, qc, block));
                auto retry = follower().reserve_timeout(view);
                CHECK(retry && retry->message == expected && retry->high_qc == qc);
            }
            close(pair[0]);
            close(pair[1]);
            prior_qc = qc;
            auto competing = sign(vote_message(VotePhase::proposal, vm.chain_id, genesis, view + 1, other.hash));
            CHECK(!follower().reserve(conflict, view + 1, view + 1, justify, competing, other.time));
            if (view != 15 && view != 17 && view != 19) {
                CHECK(follower().recover().value().block == parent.hash);
                CHECK(follower().decide(decision));
            }
            CHECK(follower().recover().value().block == h.hash);
            justify = decision;
            if (view == 2) {
                CHECK(setenv("N42_TEST_FAIL_DIR_SYNC", "confirmed.chk", 1) == 0);
                CHECK(voter().decide(justify)); // The decision doesn't depend on this save.
                CHECK(unsetenv("N42_TEST_FAIL_DIR_SYNC") == 0);
                CHECK(fs::remove(dir / "confirmed.chk"));
            } else CHECK(voter().decide(justify));
            CHECK(voter().recover().value().block == h.hash);
            CHECK(snapshot_ok(dir / "confirmed.chk"));
            if (view == 2) {
                fs::rename(dir / "decision-1", dir / "archived");
                auto restored = voter().recover();
                fs::rename(dir / "archived", dir / "decision-1");
                CHECK(restored && restored->block == h.hash);
            }
            if (view == 10) {
                // Build a checkpoint above the range anchor, then archive the prefix.
                CHECK(fs::remove(dir / "confirmed.chk") && voter().recover());
                fs::rename(dir / "decision-1", dir / "archived");
                void_views = VoidViews{2, parent.hash, 2, 9};
                auto restored = voter().recover();
                CHECK(restored && restored->block == h.hash && void_views->certified);
                void_views = VoidViews{2, parent.hash, 3, 9};
                CHECK(!voter().recover());
                void_views = VoidViews{2, h.hash, 2, 9};
                CHECK(!voter().recover());
                void_views = VoidViews{2, parent.hash, 2, 9};
                fs::rename(dir / "decision-2", dir / "anchor");
                CHECK(!voter().recover());
                fs::rename(dir / "anchor", dir / "decision-2");
                fs::rename(dir / "archived", dir / "decision-1");
                void_views.reset();
            }
            auto result = execute_block(vm.accounts, vm.state, h, vm.chain_id, {}, txs, rewards);
            CHECK(result);
            if (view <= 2) {
                Address to{};
                to.back() = 0xe1;
                CHECK(result->receipts.size() == txs.size());
                for (const auto& receipt : result->receipts) CHECK(receipt.success);
                CHECK(vm.accounts.at(to).balance == amount);
                if (view == 1) CHECK(result->used == 183600);
                if (view == 2) {
                    Address target{};
                    target.back() = 1;
                    CHECK(vm.accounts.at(target).balance == 8);
                    CHECK(result->receipts[1].cumulative_gas - result->receipts[0].cumulative_gas == 443502 - 419502);
                }
            }
            if (view == 10) {
                Address target{};
                std::ranges::copy(unhex(contract), target.begin());
                CHECK(result->receipts.size() == 2 && result->receipts[0].success && result->receipts[1].success);
                CHECK(vm.accounts.at(target).balance == 980 && vm.accounts.at(target).nonce == 3);
            }
            if (view == 13) {
                CHECK(result->receipts.size() == 1 && result->receipts.front().success);
                const auto& authority = vm.accounts.at(*delegated->to);
                Data code{0xef, 1, 0};
                append(code, delegated->authorizations.front().address);
                CHECK(authority.nonce == 1 && authority.code == code);
                Hash slot{}, value{};
                slot.back() = 1;
                value.back() = 2;
                CHECK(authority.storage.get(slot) == value);
            }
            used = result->used;
            receipts = receipts_root(result->receipts);
            bloom = logs_bloom(result->receipts);
            requests = result->requests;
            parent = h;
            CommitteePool pool{{}, 200000, 512, 1000000};
            pool.seed.fill(1);
            evidence = evidence_root(parent, pool).value();
        }
        fs::remove_all(dir);
        std::cout << "Verified ten Profile 1 decisions with four disposable validators and VM replay\n";
        return 0;
    }
#endif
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
    CHECK(voter.height() == 0);
    auto changed = voter;
    changed.chain_id++;
    CHECK(!changed.height());
    changed = voter;
    changed.genesis[0] ^= 1;
    CHECK(!changed.height());
    changed = voter;
    changed.voter_key.back() ^= 1;
    CHECK(!changed.height());
    CHECK(!vote(1, first));
    CHECK(!vote(2, first, true));
    lock = {1, Hash{8}, 1};
    CHECK(!vote(2, first));
    lock = {3, first.hash, 1};
    CHECK(!vote(2, first));
    lock = justify;
    // Another process owns the journal until it releases the directory lock.
    int fd = open(dir.c_str(), O_RDONLY | O_DIRECTORY);
    CHECK(fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0);
    auto contender = fork();
    CHECK(contender >= 0);
    if (!contender) _exit(vote(2, first) ? 1 : 0);
    int status;
    CHECK(waitpid(contender, &status, 0) == contender && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(close(fd) == 0);
    CHECK(fs::copy_file(dir / "round1", dir / "round1.tmp001")); // Stale after the child votes.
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
        if (record_unwritable) _exit(3);
        _exit(vote(3, conflict) || !record_unwritable ? 1 : 0);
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
        auto result = execute_block(accounts, state, first, voter.chain_id, {}, {}, {}, next ? &second : nullptr);
        if (!result) return {};
        state_root = state.root();
        requests = result->requests;
        if (next && !execute_block(accounts, state, second, voter.chain_id, {}, {}, {})) return {};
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
    // The signer floor applies even to a valid vote at L. A Timeout is not a vote.
    void_views = VoidViews{1, first.hash, 7, 9};
    CHECK(!commit() && !vote(7, first) && !vote(9, first));
    auto other = voter;
    other.directory = dir / "timeout-only";
    CHECK(fs::create_directory(other.directory) && other.initialize({}));
    CHECK(other.reserve_timeout(8, keys) && other.recover(keys));
    void_views = VoidViews{1, first.hash, 5, 6};
    CHECK(!voter.recover(keys)); // The saved first vote was at view 6.
    void_views.reset();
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
    void_views = VoidViews{1, first.hash, 7, 9};
    CHECK(voter.recover(keys) && !vote(10, second)); // The block itself is of view 8.
    void_views.reset();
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
    void_views = VoidViews{1, first.hash, 6, 7};
    CHECK(!voter.recover(keys)); // The first durable decision is in the range.
    void_views.reset();
    auto ancestor = [&](unsigned n, Bytes raw) {
        Data row{0x80, 0x80};
        append(row, raw);
        append(row, keccak(row));
        std::ofstream out(dir / ("decision-" + std::to_string(n)), std::ios::binary);
        out.write(reinterpret_cast<const char*>(row.data()), row.size());
        return out.good();
    };
    CHECK(ancestor(1, block));
    CHECK(voter.recover(keys).value().block == second.hash);
    CHECK(ancestor(2, second_block));
    CHECK(!voter.recover(keys)); // The last block still needs a verified CommitQC.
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
