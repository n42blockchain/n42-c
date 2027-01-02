#include "live.hpp"
#include "../http.hpp"
#include <boost/json.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <snappy.h>
#include <sstream>
#include <thread>
#include <openssl/sha.h>

using namespace n42::cl;
namespace json = boost::json;
#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " #x "\n"; return 1; } } while (0)

static Data unpack(const std::filesystem::path& path) {
    std::ifstream in(path, std::ios::binary);
    const std::string packed(std::istreambuf_iterator<char>(in), {});
    std::string raw;
    if (!snappy::Uncompress(packed.data(), packed.size(), &raw)) throw std::runtime_error(path);
    return {raw.begin(), raw.end()};
}

// The smallest value of a type.
static Value zero(const Type& t) {
    if (t.kind == container) {
        Value out;
        for (auto* f : t.fields) out.children.push_back(zero(*f));
        return out;
    }
    return t.fixed ? decode(t, Data(t.fixed)) : Value{};
}

int main(int argc, char** argv) try {
    n42::HttpLimits limits;
    limits.secret.emplace().fill(7);
    json::value asked;
    std::string reply;
    n42::HttpServer server([&](std::string_view text) { asked = json::parse(text); return reply; }, 0, "127.0.0.1", limits);
    const Execution engine(server.port(), *limits.secret);
    using S = Choice::PayloadStatus;
    const auto answer = [](std::string status) { return R"({"jsonrpc":"2.0","id":1,"result":)" + status + "}"; };
    const auto throws = [](auto&& f) { try { f(); return false; } catch (const std::exception&) { return true; } };
    const std::string zeros = "0x" + std::string(64, '0');
    const std::string ones = "0x" + std::string(64, '1');

    // The place of a list is its EIP-7685 type. Every size is another one, so a new field in the middle shows.
    for (bool gloas : {false, true}) {
        const auto types = schema(true, gloas);
        const auto& lists = types.at("ExecutionRequests").fields;
        constexpr size_t sizes[]{192, 76, 116, 184, 68}; // Deposit, withdrawal, consolidation, builder deposit and exit.
        CHECK(lists.size() == (gloas ? 5 : 3));
        auto requests = zero(types.at("ExecutionRequests"));
        for (size_t i = 0; i < lists.size(); ++i) requests.children[i].children.push_back(zero(*lists[i]->fields[0]));
        reply = answer(R"({"status":"VALID"})");
        engine.new_payload(types, zero(types.at("ExecutionPayload")), {}, {}, requests);
        const auto& sent = asked.at("params").at(3).as_array();
        CHECK(sent.size() == lists.size());
        for (size_t i = 0; i < sent.size(); ++i) {
            const auto bytes = unhex(sent[i].as_string());
            CHECK(bytes.size() == 1 + sizes[i] && bytes[0] == i);
        }
    }

    for (bool gloas : {false, true}) {
        const auto types = schema(true, gloas);
        auto payload = zero(types.at("ExecutionPayload"));
        auto& p = payload.children;
        p[6].bytes = {0x34, 0x12, 0, 0, 0, 0, 0, 0};
        p[11].bytes[1] = 1;
        p[13].children.push_back({{2, 0xab}, {}});
        auto paid = zero(types.at("Withdrawal"));
        paid.children[3].bytes[0] = 9;
        p[14].children.push_back(paid);
        if (gloas) p[17].bytes = {0xc0};
        auto requests = zero(types.at("ExecutionRequests"));
        requests.children[1].children.push_back(zero(types.at("WithdrawalRequest")));
        Value commitments;
        commitments.children.push_back({Data(48, 5), {}});
        Hash parent{};
        parent.fill(0x11);

        reply = answer(R"({"status":"VALID","latestValidHash":")" + ones + R"(","validationError":null})");
        auto got = engine.new_payload(types, payload, commitments, parent, requests);
        CHECK(got.status == S::valid && got.latest_valid == parent);
        const auto& call = asked.as_object();
        CHECK(call.at("method") == (gloas ? "engine_newPayloadV5" : "engine_newPayloadV4"));
        const auto& params = call.at("params").as_array();
        CHECK(params.size() == 4);
        const auto& shown = params[0].as_object();
        CHECK(shown.size() == (gloas ? 19 : 17));
        CHECK(shown.at("blockNumber") == "0x1234" && shown.at("gasUsed") == "0x0" && shown.at("baseFeePerGas") == "0x100");
        CHECK(shown.at("blockHash") == zeros.c_str() && shown.at("extraData") == "0x");
        CHECK(shown.at("transactions").as_array() == json::array{"0x02ab"});
        CHECK(shown.at("withdrawals").at(0).at("amount") == "0x9" && shown.at("withdrawals").at(0).at("index") == "0x0");
        CHECK(!gloas || (shown.at("blockAccessList") == "0xc0" && shown.at("slotNumber") == "0x0"));
        unsigned char hash[32];
        const Data commitment(48, 5);
        SHA256(commitment.data(), commitment.size(), hash);
        hash[0] = 1;
        const auto named = unhex(params[1].at(0).as_string());
        CHECK(params[1].as_array().size() == 1 && std::ranges::equal(named, hash));
        CHECK(params[2] == ones.c_str());
        // Only the list that isn't empty, with its type in front: 20 + 48 + 8 bytes.
        CHECK(params[3].as_array().size() == 1 && params[3].at(0).as_string().size() == 2 + 2 * 77 && params[3].at(0).as_string().starts_with("0x01"));

        reply = answer(R"({"payloadStatus":{"status":"SYNCING","latestValidHash":null},"payloadId":null})");
        got = engine.forkchoice(parent, {}, {}, gloas);
        CHECK(got.status == S::syncing && !got.latest_valid);
        CHECK(asked.at("method") == (gloas ? "engine_forkchoiceUpdatedV4" : "engine_forkchoiceUpdatedV3"));
        CHECK(asked.at("params").at(0).at("headBlockHash") == ones.c_str() && asked.at("params").at(0).at("safeBlockHash") == zeros.c_str());
        CHECK(asked.at("params").at(1).is_null());

        reply = answer(R"({"status":"INVALID","latestValidHash":")" + zeros + "\"}");
        got = engine.new_payload(types, payload, commitments, parent, requests);
        CHECK(got.status == S::invalid && got.latest_valid == Hash{});
        // None of these says anything about the payload.
        for (auto bad : {answer(R"({"status":"GOOD"})"), answer(R"({"status":"VALID","latestValidHash":"0x12"})"),
                         std::string(R"({"jsonrpc":"2.0","id":1,"error":{"code":-38005,"message":"Unsupported fork"}})"), std::string("no")}) {
            reply = bad;
            CHECK(throws([&] { engine.new_payload(types, payload, commitments, parent, requests); }));
        }
    }
    auto other = *limits.secret;
    other[0] ^= 1;
    reply = answer(R"({"payloadStatus":{"status":"VALID"}})");
    CHECK(throws([&] { Execution(server.port(), other).forkchoice({}, {}, {}, false); }));
    CHECK(engine.forkchoice({}, {}, {}, false).status == S::valid);
    std::cout << "engine ok\n";

    {
        const auto base = schema(true, false).network;
        std::istringstream text("PRESET_BASE: 'minimal'\nGENESIS_FORK_VERSION: 0x10000000\nFULU_FORK_VERSION: 0x70000000 # seven\n"
            "GLOAS_FORK_VERSION: '0x80000000'\nELECTRA_FORK_EPOCH: 2\nGLOAS_FORK_EPOCH: 18446744073709551615\nMAX_BLOBS_PER_BLOCK: 6\n"
            "MAX_BLOBS_PER_BLOCK_ELECTRA: 9\nBLOB_SCHEDULE:\n  # later\n  - EPOCH: 5\n    MAX_BLOBS_PER_BLOCK: 15\n\n  - EPOCH: 7\n"
            "    MAX_BLOBS_PER_BLOCK: 21\nOTHER: []\n");
        const auto net = read_network(text, base);
        CHECK(net.genesis[0] == 0x10 && net.fulu[0] == 0x70 && net.gloas[0] == 0x80 && net.capella == base.capella);
        CHECK(net.gloas_epoch == UINT64_MAX && net.blobs == (std::map<uint64_t, size_t>{{2, 9}, {5, 15}, {7, 21}}));
        CHECK(blob_rule(net.blobs, 6) == std::pair(uint64_t(5), size_t(15)) && blob_rule(net.blobs, 0).second == 9);
        std::istringstream turned("BLOB_SCHEDULE:\n- MAX_BLOBS_PER_BLOCK: 15\n  EPOCH: 5\n- EPOCH: 7\n  MAX_BLOBS_PER_BLOCK: 21\nELECTRA_FORK_EPOCH: 2\n");
        CHECK(read_network(turned, base).blobs == (std::map<uint64_t, size_t>{{5, 15}, {7, 21}}));
        for (std::string bad : {"BLOB_SCHEDULE:\n  - EPOCH: 5\n  - EPOCH: 7\n    MAX_BLOBS_PER_BLOCK: 21\n", "BLOB_SCHEDULE:\n  - MAX_BLOBS_PER_BLOCK: 21\n", "GLOAS_FORK_EPOCH: soon\n", "FULU_FORK_VERSION: 0x70\n"}) {
            std::istringstream in(bad);
            CHECK(throws([&] { read_network(in, base); }));
        }
    }

    // A chain of the fork choice vectors, and an execution client that answers late, wrongly or not at all.
    if (argc != 2) return 1;
    const std::filesystem::path dir = argv[1] + std::string("/minimal/fulu/fork_choice/get_head/pyspec_tests/chain_no_attestations");
    auto types = schema(true, false);
    const auto load = [&](const char* type, const char* name) { return decode(types.at(type), unpack(dir / name)); };
    std::map<uint64_t, Value> chain;
    for (const auto& entry : std::filesystem::directory_iterator(dir))
        if (entry.path().filename().string().starts_with("block_")) {
            auto block = load("SignedBeaconBlock", entry.path().filename().c_str());
            const auto at = get(block.children[0].children[0]);
            chain[at] = std::move(block);
        }
    CHECK(chain.size() == 2);
    const auto id = [&](const Value& block) { return root(types.at("BeaconBlock"), block.children[0]); };
    const auto first = id(chain.begin()->second), second = id(chain.rbegin()->second);

    std::atomic<int> payloads, choices, mode; // 0 waits, 1 fails, 2 accepts, 3 refuses, 4 accepts heads and fails for payloads.
    std::atomic<bool> leave;
    std::string anchor_hash = [&] {
        const auto state = load("BeaconState", "anchor_state.ssz_snappy");
        std::string out = "0x";
        for (auto b : state.children[24].children[12].bytes) { char t[3]; snprintf(t, 3, "%02x", b); out += t; }
        return out;
    }();
    n42::HttpServer slow([&](std::string_view text) {
        const auto call = json::parse(text);
        const bool payload = call.at("method").as_string().starts_with("engine_newPayload");
        ++(payload ? payloads : choices);
        if (mode == 0) while (!leave && mode == 0) std::this_thread::sleep_for(std::chrono::milliseconds(5));
        if (mode < 2 || (mode == 4 && payload)) return std::string(R"({"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"INVALID"}})");
        const std::string state = mode != 3 ? R"({"status":"VALID","latestValidHash":null})" :
            R"({"status":"INVALID","latestValidHash":")" + anchor_hash + "\"}";
        return answer(payload ? state : R"({"payloadStatus":)" + state + "}");
    }, 0, "127.0.0.1", limits);
    {
        types.network.gloas_epoch = 1000; // So that a far epoch has another digest.
        // Started before the genesis of its chain: the clock stands at slot 0, and nothing is counted from below zero.
        Choice store(types, load("BeaconState", "anchor_state.ssz_snappy"), load("BeaconBlock", "anchor_block.ssz_snappy"), UINT64_MAX);
        store.genesis += 1000;
        store.time += 1000;
        const auto early = store.genesis - 100;
        mode = 2;
        Live live(store, Execution(slow.port(), *limits.secret, std::chrono::milliseconds(300)));
        live.add(chain.begin()->second);
        live.step(early);
        CHECK(!store.slot() && live.head == store.anchor && !store.finalized.epoch);
        CHECK(store.local_status(early) == store.local_status(store.genesis));
        CHECK(store.block_gossip(chain.begin()->second, early * 1000, 500) == Verdict::ignore);
        live.step(store.genesis + chain.begin()->first * store.duration);
        CHECK(store.slot() == chain.begin()->first && live.head == first);
        types.network.gloas_epoch = UINT64_MAX;
    }
    for (int last : {2, 3, 4}) {
        mode = payloads = choices = 0;
        const auto anchor = load("BeaconBlock", "anchor_block.ssz_snappy");
        Choice store(types, load("BeaconState", "anchor_state.ssz_snappy"), anchor, UINT64_MAX);
        const auto start = store.anchor;
        bool served = true;
        Live live(store, Execution(slow.port(), *limits.secret, std::chrono::milliseconds(300)));
        live.columns = [&](uint64_t, const Hash&) { served = false; return std::vector<Value>{}; };
        const auto now = store.genesis + 3 * store.duration;
        const auto run = [&](auto until) {
            const auto end = Live::Clock::now() + std::chrono::seconds(10);
            while (!until()) {
                const auto before = Live::Clock::now();
                live.step(now);
                // No call may hold up the thread that serves the peers.
                if (Live::Clock::now() - before > std::chrono::milliseconds(200) || before > end) return false;
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            return true;
        };
        // The child comes first, and the block between is asked for.
        live.add(chain.rbegin()->second);
        live.step(now);
        CHECK(live.head == start && live.missing() == first);
        live.add(chain.begin()->second);
        CHECK(run([&] { return payloads >= 1; }));
        CHECK(live.head == second && !live.missing() && store.payload_validity.empty());
        // Neither silence nor an error says "invalid". The same payload is asked again.
        CHECK(run([&] { return payloads >= 2; }));
        mode = 1;
        CHECK(run([&] { return payloads >= 3; }));
        CHECK(live.head == second && store.payload_validity.empty());
        choices = 0;
        mode = last;
        if (last != 3) {
            CHECK(run([&] { return choices >= 1 && store.payload_validity.size() == 2; }));
            CHECK(live.head == second && store.payload_validity.at(first) && store.payload_validity.at(second));
        } else {
            CHECK(run([&] { return store.payload_validity.size() == 2; }));
            CHECK(live.head == start && !store.payload_validity.at(first) && !store.payload_validity.at(second));
        }
        CHECK(served);
        if (last == 4) { // The last round. A vote that can't be checked goes, and the program stays.
            auto vote = zero(types.at("Attestation"));
            auto& data = vote.children[1].children;
            data[0].bytes[0] = 2;
            data[2].bytes.assign(second.begin(), second.end());
            data[4].children[1].bytes.assign(start.begin(), start.end());
            live.vote(vote);
            const auto type = types.extract("AttestationData");
            CHECK(throws([&] { store.attestation(vote); }));
            live.step(now);
        }
    }

    // Gloas: the payload comes by itself, and the next block builds on it.
    const auto gloas = schema(true, true);
    const auto at = argv[1] + std::string("/minimal/gloas/fork_choice/on_block/pyspec_tests/on_block_parent_full_accepts_verified_payload");
    std::vector<Value> blocks;
    Value envelope;
    for (const auto& entry : std::filesystem::directory_iterator(at)) {
        const auto name = entry.path().filename().string();
        if (name.starts_with("block_")) blocks.push_back(decode(gloas.at("SignedBeaconBlock"), unpack(entry.path())));
        if (name.starts_with("execution_")) envelope = decode(gloas.at("SignedExecutionPayloadEnvelope"), unpack(entry.path()));
    }
    const auto slot = [](const Value& b) { return get(b.children[0].children[0]); };
    std::ranges::sort(blocks, {}, slot);
    CHECK(blocks.size() == 2 && !envelope.children.empty());
    const auto base = root(gloas.at("BeaconBlock"), blocks[0].children[0]), child = root(gloas.at("BeaconBlock"), blocks[1].children[0]);
    const auto open = [&](const char* type, const char* name) { return decode(gloas.at(type), unpack(std::filesystem::path(at) / name)); };
    for (int last : {2, 3}) {
        mode = 2;
        payloads = choices = 0;
        Choice store(gloas, open("BeaconState", "anchor_state.ssz_snappy"), open("BeaconBlock", "anchor_block.ssz_snappy"), UINT64_MAX);
        anchor_hash = "0x" + std::string(64, '0');
        Live live(store, Execution(slow.port(), *limits.secret, std::chrono::milliseconds(300)));
        const auto now = store.genesis + slot(blocks[1]) * store.duration;
        const auto run = [&](auto until) {
            for (int i = 0; i < 2000 && !until(); ++i) {
                live.step(now);
                std::this_thread::sleep_for(std::chrono::milliseconds(2));
            }
            return until();
        };
        for (const auto& b : blocks) live.add(b);
        // Without the payload the next block waits, the payload is asked for, and the head stands on the one before.
        CHECK(run([&] { return choices >= 1; }));
        CHECK(live.head == base && payloads == 0 && !live.missing() && live.missing_envelope() == base);
        CHECK(store.payload_hash(store.head()) == store.payload_hash({store.anchor}));
        CHECK(live.needed(base));
        mode = last;
        live.add_envelope(envelope);
        CHECK(!live.missing_envelope());
        live.step(now);
        CHECK(live.head == child && store.blocks.at(base).verified);
        CHECK(run([&] { return store.payload_validity.contains(base); }));
        CHECK(payloads >= 1 && store.payload_validity.at(base) == (last == 2));
        // A refused payload takes only what was built on it. Its block stays.
        live.step(now);
        CHECK(live.head == (last == 2 ? child : base));
        if (last == 3) CHECK(store.head() == (Choice::Node{base, Choice::empty}) && store.invalid({child}) && !store.invalid({base}));
    }
    {
        // The payload of the head is asked for once, and the peer may not have it.
        Choice store(gloas, open("BeaconState", "anchor_state.ssz_snappy"), open("BeaconBlock", "anchor_block.ssz_snappy"), UINT64_MAX);
        Live live(store, Execution(slow.port(), *limits.secret, std::chrono::milliseconds(300)));
        live.add(blocks[0]);
        live.step(store.genesis + slot(blocks[0]) * store.duration);
        CHECK(live.head == base && live.missing_envelope() == base && !live.needed(base) && !live.missing_envelope());
    }
    {
        // From gossip: a payload before its block was imported, and a block before its parent and the parent's payload.
        Choice store(gloas, open("BeaconState", "anchor_state.ssz_snappy"), open("BeaconBlock", "anchor_block.ssz_snappy"), UINT64_MAX);
        Live live(store, Execution(slow.port(), *limits.secret, std::chrono::milliseconds(300)));
        const auto now = store.genesis + slot(blocks[1]) * store.duration;
        live.add_early(blocks[1]); // Two slots ahead of the clock.
        live.add_envelope(envelope); // Of no block that is known.
        live.add_early(blocks[0]); // Nothing is missing under it, so gossip ignored it for another reason.
        CHECK(!live.knows(base) && !live.knows(child));
        live.step(now);
        live.add_early(blocks[1]);
        CHECK(live.knows(child) && live.missing() == base);
        live.add(blocks[0]);
        live.add_envelope(envelope);
        live.step(now); // The block.
        live.step(now); // Its payload, and what builds on it.
        CHECK(live.head == child);
    }
    {
        // A peer fills the room with blocks of invented parents and goes. The next one is honest.
        Choice store(gloas, open("BeaconState", "anchor_state.ssz_snappy"), open("BeaconBlock", "anchor_block.ssz_snappy"), UINT64_MAX);
        Live live(store, Execution(slow.port(), *limits.secret, std::chrono::milliseconds(300)));
        const auto now = store.genesis + slot(blocks[1]) * store.duration;
        live.step(now);
        auto bad = blocks[0];
        for (; !live.full(); ++bad.children[0].children[2].bytes[0], ++bad.children[0].children[1].bytes[0]) live.add_early(bad);
        CHECK(live.missing() && live.missing() != base);
        live.lost();
        CHECK(!live.missing() && !live.full());
        for (const auto& b : blocks) live.add(b);
        live.add_envelope(envelope);
        live.step(now);
        live.step(now);
        CHECK(live.head == child);
    }
    leave = true;
    std::cout << "live ok\n";
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
