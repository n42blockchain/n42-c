#include "choice.hpp"
#include "../beacon.hpp"
#include <blst.h>
#include "transport.hpp"
#include <arpa/inet.h>
#include <sys/socket.h>
#include <unistd.h>
#include <algorithm>
#include <boost/multiprecision/cpp_int.hpp>
#include <filesystem>
#include <iostream>
#include <yaml.h>

using namespace n42::cl;
namespace fs = std::filesystem;
std::string read(const fs::path&);
Data unpack(const fs::path&);

namespace {
struct Document {
    yaml_document_t doc{};
    explicit Document(const std::string& text) {
        yaml_parser_t parser;
        if (!yaml_parser_initialize(&parser)) throw std::bad_alloc();
        yaml_parser_set_input_string(&parser, reinterpret_cast<const unsigned char*>(text.data()), text.size());
        bool ok = yaml_parser_load(&parser, &doc);
        yaml_parser_delete(&parser);
        if (!ok) throw std::invalid_argument("steps.yaml");
    }
    ~Document() { yaml_document_delete(&doc); }
};

struct Y {
    yaml_document_t* doc;
    yaml_node_t* node;
    explicit operator bool() const { return node != nullptr; }
    Y at(int i) const { return {doc, yaml_document_get_node(doc, i)}; }
    std::string text() const {
        if (!node || node->type != YAML_SCALAR_NODE) throw std::invalid_argument("missing scalar");
        return reinterpret_cast<const char*>(node->data.scalar.value);
    }
    uint64_t number() const { return std::stoull(text()); }
    ForkVersion version() const {
        auto bytes = unhex(text());
        ForkVersion v;
        if (bytes.size() != v.size()) throw std::invalid_argument("fork version");
        std::ranges::copy(bytes, v.begin());
        return v;
    }
    Hash hash() const {
        auto bytes = unhex(text());
        Hash h;
        if (bytes.size() != h.size()) throw std::invalid_argument("root");
        std::ranges::copy(bytes, h.begin());
        return h;
    }
    Y operator[](std::string_view name) const {
        if (!node || node->type != YAML_MAPPING_NODE) throw std::invalid_argument("steps mapping");
        auto& pairs = node->data.mapping.pairs;
        for (auto p = pairs.start; p != pairs.top; ++p) if (at(p->key).text() == name) return at(p->value);
        return {doc, nullptr};
    }
    std::vector<Y> list() const {
        if (!node || node->type != YAML_SEQUENCE_NODE) throw std::invalid_argument("steps sequence");
        std::vector<Y> out;
        auto& items = node->data.sequence.items;
        for (auto i = items.start; i != items.top; ++i) out.push_back(at(*i));
        return out;
    }
};

Choice::Node node(Y n) {
    return {n["root"].hash(), n["payload_status"] ? Choice::Status(n["payload_status"].number()) : Choice::pending};
}

void check(Choice& store, Y checks) {
    auto point = [](Y p) { return Choice::Checkpoint{p["epoch"].number(), p["root"].hash()}; };
    if (auto v = checks["time"]; v && v.number() != store.time) throw std::runtime_error("time");
    if (auto v = checks["genesis_time"]; v && v.number() != store.genesis) throw std::runtime_error("genesis");
    if (auto v = checks["justified_checkpoint"]; v && point(v) != store.justified) throw std::runtime_error("justified");
    if (auto v = checks["finalized_checkpoint"]; v && point(v) != store.finalized) throw std::runtime_error("finalized");
    if (auto v = checks["proposer_boost_root"]; v && v.hash() != store.boost) throw std::runtime_error("boost");
    auto weights = checks["viable_for_head_roots_and_weights"];
    if (auto v = checks["head"]; v || weights) {
        std::map<Choice::Node, uint64_t> leaves;
        auto head = store.head(weights ? &leaves : nullptr);
        if (v && (node(v) != head || v["slot"].number() != store.blocks.at(head.id).slot))
            throw std::runtime_error("head");
        if (weights) {
            std::map<Choice::Node, uint64_t> expected;
            for (auto item : weights.list()) expected[node(item)] = item["weight"].number();
            if (expected != leaves) throw std::runtime_error("weights");
        }
    }
    for (bool present : {false, true}) {
        auto v = checks[present ? "payload_timeliness_vote" : "payload_data_availability_vote"];
        if (!v) continue;
        auto& block = store.blocks.at(v["block_root"].hash());
        std::vector<int> expected;
        for (auto x : v["votes"].list()) expected.push_back(x.text() == "null" ? -1 : x.text() == "true");
        if (expected != (present ? block.presence : block.availability)) throw std::runtime_error("PTC");
    }
    if (checks["get_proposer_head"]) std::cout << "unchecked get_proposer_head ";
}
}

static Value zero(const Type& t) {
    Value out;
    if (t.kind == container) for (auto* part : t.fields) out.children.push_back(zero(*part));
    else if (t.fixed) out = decode(t, Data(t.fixed));
    return out;
}

// The chains of the transition cases, from Fulu blocks to Gloas blocks in one fork choice.
bool crossing(const Schema& gloas, const fs::path& dir) {
    Document doc(read(dir / "meta.yaml"));
    Y meta{&doc.doc, yaml_document_get_root_node(&doc.doc)};
    auto types = schema(gloas.at("ProposerLookahead").limit == 16, false);
    types.network.gloas_epoch = meta["fork_epoch"].number();
    auto state = decode(types.at("BeaconState"), unpack(dir / "pre.ssz_snappy"));
    // Only the header of the block under the state is known. Its body makes no difference here.
    auto header = state.children[4];
    auto sum = root(types.at("BeaconState"), state);
    const Value sum_value{{sum.begin(), sum.end()}, {}};
    if (std::ranges::all_of(header.children[3].bytes, [](auto b) { return !b; })) header.children[3] = sum_value;
    Value body;
    for (auto* f : types.at("BeaconBlockBody").fields) body.children.push_back(zero(*f));
    auto& h = header.children;
    Choice store(types, state, {{}, {state.children[2], h[1], h[2], sum_value, body}}, UINT64_MAX);
    const auto id = root(types.at("BeaconBlockHeader"), header);
    auto entry = store.blocks.extract(store.anchor);
    entry.key() = store.anchor = id;
    entry.mapped().slot = get(h[0]); // The state can be some empty slots further.
    store.blocks.insert(std::move(entry));
    // Checkpoints of the state that the case has no blocks for.
    store.justified = store.best_justified = {get(state.children[19].children[0]), id};
    store.finalized = store.best_finalized = {get(state.children[20].children[0]), id};
    const bool refused = !fs::exists(dir / "post.ssz_snappy");
    const auto count = meta["blocks_count"].number();
    auto last = store.anchor;
    for (size_t i = 0; i < count; ++i) {
        const auto first = meta["fork_block"] ? meta["fork_block"].number() + 1 : 0;
        const auto& rules = i < first ? types : gloas;
        auto block = decode(rules.at("SignedBeaconBlock"), unpack(dir / ("blocks_" + std::to_string(i) + ".ssz_snappy")));
        const auto at = get(block.children[0].children[0]);
        if (store.modern(at) != (i >= first)) throw std::runtime_error("fork of block " + std::to_string(i));
        store.tick(store.genesis + at * store.duration);
        store.blocks.at(last).verified = true; // The cases have no envelopes.
        if (!store.block(block, [](const Value&) { return true; })) {
            if (refused && i + 1 == count) return true;
            throw std::runtime_error("refused block " + std::to_string(i) + " slot " + std::to_string(at));
        }
        last = root(rules.at("BeaconBlock"), block.children[0]);
        if (store.head().id != last) throw std::runtime_error("head after block " + std::to_string(i));
    }
    return !refused && encode(store.rules_of(store.blocks.at(last).state).at("BeaconState"), store.blocks.at(last).state) == unpack(dir / "post.ssz_snappy");
}

bool choice(const Schema&, const fs::path&, bool prune);
bool choice(const Schema& types, const fs::path& dir) { return choice(types, dir, false); }
bool pruned_choice(const Schema& types, const fs::path& dir) { return choice(types, dir, true); }

bool choice(const Schema& types, const fs::path& dir, bool prune) {
    auto load = [&](const char* name, std::string file) {
        return decode(types.at(name), unpack(dir / (file + ".ssz_snappy")));
    };
    Document config(read(dir / "config.yaml"));
    Y params{&config.doc, yaml_document_get_root_node(&config.doc)};
    Choice store(types, load("BeaconState", "anchor_state"), load("BeaconBlock", "anchor_block"),
                 params["ATTESTER_SLASHINGS_DISABLED_EPOCH"].number());
    Document doc(read(dir / "steps.yaml"));
    Y steps{&doc.doc, yaml_document_get_root_node(&doc.doc)};
    auto engine = [](const Value&) { return true; };
    Y response{};
    size_t i = 0;
    for (auto step : steps.list()) {
        ++i;
        if (prune) store.prune();
        if (auto tick = step["tick"]) { store.tick(tick.number()); continue; }
        if (auto checks = step["checks"]) {
            check(store, checks);
            if (checks["get_proposer_head"]) std::cout << dir << '\n';
            continue;
        }
        if (step["payload_status"]) { response = step; continue; }
        bool accepted;
        if (auto v = step["block"]; v && response) {
            auto block = load("SignedBeaconBlock", v.text());
            auto& payload = block.children[0].children[4].children[9];
            if (response["block_hash"].hash() != root(types.at("Root"), payload.children[12])) return false;
            auto status = response["payload_status"];
            auto name = status["status"].text();
            auto latest = status["latest_valid_hash"];
            using S = Choice::PayloadStatus;
            if (name != "VALID" && name != "SYNCING" && name != "INVALID") return false;
            accepted = store.sync_block(block, name == "VALID" ? S::valid : name == "SYNCING" ? S::syncing : S::invalid,
                                        latest.text() == "null" ? std::nullopt : std::optional{latest.hash()});
            response = {};
        } else if (auto v = step["block"]) {
            std::vector<Value> columns;
            if (auto list = step["columns"])
                for (auto c : list.list()) columns.push_back(load("DataColumnSidecar", c.text()));
            accepted = store.block(load("SignedBeaconBlock", v.text()), engine, columns);
        } else if (auto v = step["attestation"])
            accepted = store.attestation(load("Attestation", v.text()));
        else if (auto v = step["attester_slashing"])
            accepted = store.slashing(load("AttesterSlashing", v.text()));
        else if (auto v = step["execution_payload"])
            accepted = store.envelope(load("SignedExecutionPayloadEnvelope", v.text()), engine);
        else if (auto v = step["payload_attestation_message"])
            accepted = store.payload_vote(load("PayloadAttestationMessage", v.text()));
        else throw std::invalid_argument("unknown step");
        if (accepted != (!step["valid"] || step["valid"].text() == "true"))
            throw std::runtime_error("step " + std::to_string(i) + (accepted ? " accepted" : " rejected"));
    }
    return i != 0 && !response;
}

bool merkle_proof(const Schema& types, const fs::path& dir) {
    Document doc(read(dir / "proof.yaml"));
    Y proof{&doc.doc, yaml_document_get_root_node(&doc.doc)};
    auto& type = types.at("BeaconBlockBody");
    auto body = decode(type, unpack(dir / "object.ssz_snappy"));
    auto index = proof["leaf_index"].number();
    auto h = root(types.at("BlobKZGCommitments"), body.children[11]);
    if (index != 27 || h != proof["leaf"].hash()) return false;
    for (auto sibling : proof["branch"].list()) {
        h = index & 1 ? pair(sibling.hash(), h) : pair(h, sibling.hash());
        index >>= 1;
    }
    return index == 1 && h == root(type, body);
}

static void blob_schedule(Choice& store, Y cfg) {
    if (auto schedule = cfg["BLOB_SCHEDULE"]) {
        store.blob_schedule[0] = cfg["MAX_BLOBS_PER_BLOCK_ELECTRA"].number();
        for (auto row : schedule.list())
            store.blob_schedule[row["EPOCH"].number()] = row["MAX_BLOBS_PER_BLOCK"].number();
    }
}

bool networking(const Schema& types, const fs::path& dir) {
    Document doc(read(dir / "meta.yaml"));
    Y meta{&doc.doc, yaml_document_get_root_node(&doc.doc)};
    if (auto topic = meta["topic"]) {
        // The mainnet aggregator-selection vectors use the v1.7.4 defaults.
        auto file = dir / "config.yaml";
        Document config(!fs::exists(file) && types.at("ProposerLookahead").limit == 64 &&
                        topic.text() == "beacon_aggregate_and_proof"
            ? "{ATTESTER_SLASHINGS_DISABLED_EPOCH: 501248, MAXIMUM_GOSSIP_CLOCK_DISPARITY: 500}"
            : read(file));
        Y cfg{&config.doc, yaml_document_get_root_node(&config.doc)};
        auto state = decode(types.at("BeaconState"), unpack(dir / "state.ssz_snappy"));
        bool payload = topic.text() == "payload_attestation_message";
        bool envelope = topic.text() == "execution_payload";
        bool bids = topic.text() == "execution_payload_bid";
        bool beacon = topic.text() == "beacon_block";
        bool single = topic.text() == "beacon_attestation";
        bool aggregate = topic.text() == "beacon_aggregate_and_proof";
        bool partial = topic.text() == "partial_data_column_sidecar";
        bool column = partial || topic.text() == "data_column_sidecar";
        if (column || aggregate || single || beacon || bids || envelope || payload || topic.text() == "proposer_preferences") {
            auto blocks = meta["blocks"].list();
            auto load = [&](Y b) {
                return decode(types.at("SignedBeaconBlock"), unpack(dir / (b["block"].text() + ".ssz_snappy")));
            };
            Choice store(types, std::move(state), load(blocks.at(0)).children[0], cfg["ATTESTER_SLASHINGS_DISABLED_EPOCH"].number());
            blob_schedule(store, cfg);
            for (size_t i = 1; i < blocks.size(); ++i) {
                auto block = load(blocks[i]);
                if (auto status = blocks[i]["payload_status"]; status && status.text() != "NOT_VALIDATED")
                    store.payload_validity[root(types.at("BeaconBlock"), block.children[0])] = status.text() == "VALID";
                if (blocks[i]["pending"] || blocks[i]["failed"]) {
                    store.blocks_without_state[root(types.at("BeaconBlock"), block.children[0])] = get(block.children[0].children[0]);
                    continue;
                }
                store.tick(store.genesis + get(block.children[0].children[0]) * store.duration + (blocks[i]["late"] ? (store.duration + 3) / 4 : 0));
                auto engine = [](const Value&) { return true; };
                if (!store.block(block, engine)) return false;
                if (auto file = blocks[i]["payload"]) {
                    auto signed_payload = decode(types.at("SignedExecutionPayloadEnvelope"), unpack(dir / (file.text() + ".ssz_snappy")));
                    if (!store.envelope(signed_payload, engine)) return false;
                }
            }
            if (auto headers = meta["seen_partial_data_column_headers"])
                for (auto h : headers.list())
                    store.column_headers[h["block_root"].hash()] = decode(types.at("PartialDataColumnHeader"),
                        unpack(dir / (h["header"].text() + ".ssz_snappy")));
            for (auto msg : meta["messages"].list()) {
                bool bid = bids && msg["message"].text().starts_with("execution_payload_bid_");
                auto name = partial ? "PartialDataColumnSidecar" : column ? "DataColumnSidecar" :
                            aggregate ? "SignedAggregateAndProof" : single ? "SingleAttestation" : beacon ? "SignedBeaconBlock" : bid ? "SignedExecutionPayloadBid" :
                            envelope ? "SignedExecutionPayloadEnvelope" : payload ? "PayloadAttestationMessage" :
                            "SignedProposerPreferences";
                auto input = decode(types.at(name), unpack(dir / (msg["message"].text() + ".ssz_snappy")));
                auto now = msg["current_time_ms"] ? msg["current_time_ms"].number() : 0;
                if (msg["current_time_ms"]) store.tick(now / 1000);
                auto skew = cfg["MAXIMUM_GOSSIP_CLOCK_DISPARITY"].number();
                auto fork = payload || bids || topic.text() == "proposer_preferences" ? cfg["GLOAS_FORK_EPOCH"].number() : 0;
                Verdict verdict;
                if (aggregate) verdict = store.attestation_gossip(input, now, skew, {});
                else if (single) verdict = store.attestation_gossip(input, now, skew, msg["subnet_id"].number());
                else if (beacon) verdict = store.block_gossip(input, now, skew);
                else if (column) {
                    Value group;
                    if (partial) group = decode(types.at("PartialDataColumnGroupID"), unpack(dir / (msg["group_id"].text() + ".ssz_snappy")));
                    auto subnet = msg[partial ? "column_index" : "subnet_id"].number();
                    verdict = store.column_gossip(input, now, skew, subnet, partial ? &group : nullptr);
                } else if (bid) {
                    auto due = (cfg["PAYLOAD_ATTESTATION_DUE_BPS"].number() * store.duration * 1000 + 5000) / 10000;
                    verdict = store.bid_gossip(input, now, skew, due);
                } else if (envelope) verdict = store.envelope_gossip(input);
                else if (payload) verdict = store.payload_gossip(input, now, skew, fork);
                else verdict = store.preference(input, now, skew, fork, cfg["GLOAS_FORK_VERSION"].version());
                auto result = verdict == Verdict::valid ? "valid" : verdict == Verdict::ignore ? "ignore" : "reject";
                if (msg["expected"].text() != result) return false;
            }
            return true;
        }
        if (topic.text().starts_with("sync_committee")) {
            bool aggregate = topic.text() == "sync_committee_contribution_and_proof";
            auto& message = types.at(aggregate ? "SignedContributionAndProof" : "SyncCommitteeMessage");
            auto blocks = meta["blocks"].list();
            Votes votes;
            for (size_t i = 1; i < blocks.size(); ++i) {
                auto block = decode(types.at("SignedBeaconBlock"), unpack(dir / (blocks[i]["block"].text() + ".ssz_snappy")));
                if (!apply_block(types, state, block, [](const Value&) { return true; }, votes)) return false;
            }
            SyncGossip sync;
            bool gloas = types.at("BeaconState").progressive;
            auto version = cfg[gloas ? "GLOAS_FORK_VERSION" : "FULU_FORK_VERSION"].version();
            if (!std::ranges::equal(version, state.children[3].children[1].bytes)) {
                sync.next_version = version;
                sync.next_epoch = cfg[gloas ? "GLOAS_FORK_EPOCH" : "FULU_FORK_EPOCH"].number();
            }
            for (auto msg : meta["messages"].list()) {
                auto input = decode(message, unpack(dir / (msg["message"].text() + ".ssz_snappy")));
                auto verdict = sync.check(types, state, input, aggregate, aggregate ? 0 : msg["subnet_id"].number(),
                    msg["current_time_ms"].number(), cfg["SLOT_DURATION_MS"].number(), cfg["MAXIMUM_GOSSIP_CLOCK_DISPARITY"].number());
                auto result = verdict == Verdict::valid ? "valid" : verdict == Verdict::ignore ? "ignore" : "reject";
                if (msg["expected"].text() != result) return false;
            }
            return true;
        }
        OperationGossip gossip;
        auto kind = topic.text() == "proposer_slashing" ? OperationGossip::proposer :
                    topic.text() == "attester_slashing" ? OperationGossip::attester :
                    topic.text() == "voluntary_exit" ? OperationGossip::exiting : OperationGossip::address;
        const char* names[]{"ProposerSlashing", "AttesterSlashing", "SignedVoluntaryExit", "SignedBLSToExecutionChange"};
        for (auto msg : meta["messages"].list()) {
            auto input = decode(types.at(names[kind]), unpack(dir / (msg["message"].text() + ".ssz_snappy")));
            auto verdict = gossip.check(types, state, input, kind, msg["current_time_ms"] ? msg["current_time_ms"].number() : 0,
                cfg["SLOT_DURATION_MS"].number(), cfg["MAXIMUM_GOSSIP_CLOCK_DISPARITY"].number(),
                cfg["ATTESTER_SLASHINGS_DISABLED_EPOCH"].number());
            auto result = verdict == Verdict::valid ? "valid" : verdict == Verdict::ignore ? "ignore" : "reject";
            if (msg["expected"].text() != result) return false;
        }
        return true;
    }
    auto expected = meta["result"].list();
    if (auto group = meta["custody_group"])
        return group.number() < custody_group_count && expected.size() == 1 && expected[0].number() == group.number();
    Hash id{};
    boost::multiprecision::uint256_t value(meta["node_id"].text());
    export_bits(value, id.begin(), 8, false);
    auto groups = custody_groups(id, meta["custody_group_count"].number());
    return std::ranges::equal(groups, expected, {}, {}, &Y::number);
}

bool choice_regressions(const fs::path& tests) {
    {
        auto types = schema(true, true);
        auto dir = tests / "minimal/gloas/networking/gossip_sync_committee_message/pyspec_tests/gossip_sync_committee_message__valid";
        auto state = decode(types.at("BeaconState"), unpack(dir / "state.ssz_snappy"));
        auto& s = state.children;
        s[3].children[1].bytes = {0x80, 0, 0, 0};
        // Validator zero signs a slot-zero message on a local network, with test scalar one.
        auto& key = s[11].children[0].children[0].bytes;
        blst_p1_compress(key.data(), blst_p1_generator());
        s[22].children[0].children[0].bytes = key;
        auto domain = n42::proposer_domain({0x80, 0, 0, 0}, root(types.at("Root"), s[1]));
        domain[0] = 7;
        auto signing = pair(Hash{}, domain);
        static constexpr unsigned char dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        blst_p2 signature;
        blst_hash_to_g2(&signature, signing.data(), signing.size(), dst, sizeof(dst) - 1, nullptr, 0);
        Value input{{}, {{Data(8)}, {Data(32)}, {Data(8)}, {Data(96)}}};
        blst_p2_compress(input.children[3].bytes.data(), &signature);
        if (SyncGossip{}.check(types, state, input, false, 0, 500, 6000, 500) != Verdict::valid)
            throw std::runtime_error("local sync committee fork version");
        std::cout << "local sync committee fork version passed\n";
    }
    {
        using namespace std::chrono;
        int fd[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) return false;
        n42::PeerSocket peer(fd[0]), remote(fd[1]);
        auto status = n42::PeerStream::rpc_frame(Data(92, 42));
        Data response{0};
        append(response, status);
        uint32_t ping[]{htonl(0x20001), 0, htonl(7)};
        if (!remote.send_all({reinterpret_cast<unsigned char*>(ping), sizeof ping}) ||
            !n42::PeerStream(remote, 2).write(status, true)) return false;
        uint32_t next = 3;
        wait_peer(peer, next, [&](uint32_t id, unsigned flags, Bytes body, uint32_t) {
            return id == 2 && flags == 4 && std::ranges::equal(body, status) &&
                   n42::PeerStream(peer, id).write(response, true);
        }, steady_clock::now() + milliseconds(30));
        // Ping ACK, Status response and the idle stream reset. The next stream still works.
        Data reply(36 + response.size());
        if (recv(fd[1], reply.data(), reply.size(), MSG_DONTWAIT) != ssize_t(reply.size()) ||
            reply[1] != 2 || reply[3] != 2 || reply[11] != 7 || reply[19] != 2 ||
            !std::ranges::equal(Bytes(reply).subspan(24, response.size()), response) ||
            reply[reply.size() - 9] != 8 || next != 5 || peer.disconnected ||
            !n42::PeerStream(remote, next).write(Data{9}, true) ||
            !n42::PeerStream(peer, next).read({reply.data(), 1}) || reply[0] != 9) return false;
        close(fd[0]);
        close(fd[1]);
        std::cout << "idle ping and status passed\n";
    }
    {
        std::map<uint64_t, Target> pending;
        for (unsigned i = 0; i < 6; ++i) pending[i] = {};
        std::vector<uint64_t> calls;
        for (auto round : {0, 1, 2, 3, 4, 5, 6}) {
            retry_targets(pending, round, [&](uint64_t slot, const Hash&) {
                calls.push_back(slot);
                return slot != 0 || round == 6;
            });
            if (round == 0 && calls.size() != 4) return false;
        }
        if (!pending.empty() || calls != std::vector<uint64_t>{0,1,2,3,4,5,0,0}) return false;
        for (unsigned i = 0; i < 128; ++i) pending[i] = {{}, i / 64};
        if (expire_targets(pending, 63) || pending.size() != 128 ||
            expire_targets(pending, 64) != 64 || pending.begin()->first != 64 ||
            expire_targets(pending, 65) != 64 || !pending.empty()) return false;
        std::cout << "bounded retries passed\n";
    }
    Value envelope;
    for (std::string name : {"execution_payload_envelope", "data_column_sidecar"}) {
        bool payload = name == "execution_payload_envelope";
        for (bool gloas : {false, true}) {
            if (payload && !gloas) continue;
            auto types = schema(true, gloas);
            auto topic = "gossip_" + name;
            auto dir = tests / "minimal" / (gloas ? "gloas" : "fulu") / "networking" /
                       topic / "pyspec_tests" / (topic + "__valid");
            Document doc(read(dir / "meta.yaml"));
            Y meta{&doc.doc, yaml_document_get_root_node(&doc.doc)};
            auto load = [&](const char* type, Y file) {
                return decode(types.at(type), unpack(dir / (file.text() + ".ssz_snappy")));
            };
            auto input = load(payload ? "SignedExecutionPayloadEnvelope" : "DataColumnSidecar",
                              meta["messages"].list().front()["message"]);
            auto signed_block = load("SignedBeaconBlock", meta["blocks"].list().back()["block"]);
            const auto& block = signed_block.children[0];
            auto anchor = load("SignedBeaconBlock", meta["blocks"].list().front()["block"]);
            Choice store(types, decode(types.at("BeaconState"), unpack(dir / "state.ssz_snappy")), anchor.children[0], UINT64_MAX);
            Document config(read(dir / "config.yaml"));
            blob_schedule(store, {&config.doc, yaml_document_get_root_node(&config.doc)});
            store.tick(store.genesis + store.duration);
            if (gloas && !store.block(signed_block, [](const Value&) { return true; })) return false;
            store.samples = {0};
            Gossip gossip(store, store.fork_digest(0));
            auto file = meta["messages"].list().front()["message"].text();
            auto packet = read(dir / (file + ".ssz_snappy"));
            auto key = payload ? "/execution_payload/" : "/data_column_sidecar_0/";
            auto topic_it = std::ranges::find_if(gossip.topics, [&](auto& t) { return t.find(key) != t.npos; });
            if (topic_it == gossip.topics.end() ||
                gossip.check(*topic_it, {reinterpret_cast<const unsigned char*>(packet.data()), packet.size()}, 6500) != Verdict::valid)
                return false;
            auto id = gloas ? root(types.at("BeaconBlock"), block) :
                              root(types.at("BeaconBlockHeader"), input.children[4].children[0]);
            if (payload) {
                if (!matches_envelope(types, id, block, input)) return false;
                id[0] ^= 1;
                if (matches_envelope(types, id, block, input)) return false;
                envelope = std::move(input);
            } else {
                auto bid = gloas ? &block.children[4].children[10].children[0] : nullptr;
                auto index = get(input.children[0]);
                if (verify_columns(types, id, {&input, 1}, bid, {index, index + 1}) != Verdict::ignore ||
                    verify_columns(types, id, {&input, 1}, bid, {index}) != Verdict::valid) return false;
                if (gloas) {
                    // Bind the envelope fixture to the column fixture's self-built bid.
                    auto& msg = envelope.children[0].children;
                    msg[0].children[7] = bid->children[5];
                    msg[0].children[12] = bid->children[2];
                    msg[3].bytes.assign(id.begin(), id.end());
                    // Minimal preset proposer 14 signs the modified message (domain 11).
                    envelope.children[1].bytes = unhex("0xad27b417727e650dce28dd29983dd9d6225841275ef8d878d21a2def5f4f6e2c"
                        "562f535bf12d3c77845b10e25d0ae8e80623a348660dc0a3b74151b6c210df7b"
                        "de16f980846b721727d03b41da9abb07dcf1fc2aa3fabbdca11bfd57cc21bf97");
                    int calls = 0;
                    auto engine = [&](const Value&) { ++calls; return true; };
                    if (verify_columns(types, id, {}, bid, store.samples) != Verdict::ignore ||
                        store.envelope(envelope, engine) || calls || store.blocks.at(id).verified ||
                        store.payload_validity.contains(id) || store.builder_exits.contains(id)) return false;
                    if (!store.envelope(envelope, engine, {&input, 1}) || calls != 1 || !store.blocks.at(id).verified)
                        return false;
                    std::cout << "late envelope column passed\n";
                }
                input.children[1].children[0].bytes[0] ^= 1;
                if (verify_columns(types, id, {&input, 1}, bid, {index}) != Verdict::reject) return false;
            }
        }
    }
    std::cout << "Fulu and Gloas column and envelope responses passed\n";

    Choice::Entry target{};
    target.presence = target.availability = {-1, -1, -1};
    Value ptc{Data(24), {}};
    ptc.bytes[8] = 1; // Seats zero and two belong to the same validator.
    Value data{{}, {{}, {}, Value{{1}, {}}, Value{{0}, {}}}};
    target.notify(data, ptc, Value{{1}, {}}, true);
    if (target.presence != std::vector<int>{1, -1, 1} || target.availability != std::vector<int>{0, -1, 0})
        throw std::runtime_error("missing repeated committee seat");
    std::cout << "repeated committee seats passed\n";

    auto types = schema(true, false);
    auto expected_id = unhex("0xcb32324cb3a4cd46954bae9d997da91064a26046");
    if (!std::ranges::equal(gossip_id("/eth2/01020304/beacon_block/ssz_snappy", Data{'a','b','c'}, true), expected_id))
        return false;
    // Both fixtures use validator zero. Only a repeat on the same topic is a duplicate.
    OperationGossip gossip;
    for (auto kind : {OperationGossip::exiting, OperationGossip::address}) {
        bool exit = kind == OperationGossip::exiting;
        std::string topic = exit ? "gossip_voluntary_exit" : "gossip_bls_to_execution_change";
        auto dir = tests / "minimal/fulu/networking" / topic / "pyspec_tests" / (topic + "__valid");
        Document doc(read(dir / "meta.yaml"));
        Y meta{&doc.doc, yaml_document_get_root_node(&doc.doc)};
        auto msg = meta["messages"].list().front();
        auto state = decode(types.at("BeaconState"), unpack(dir / "state.ssz_snappy"));
        auto input = decode(types.at(exit ? "SignedVoluntaryExit" : "SignedBLSToExecutionChange"),
                            unpack(dir / (msg["message"].text() + ".ssz_snappy")));
        for (auto expected : {Verdict::valid, Verdict::ignore})
            if (gossip.check(types, state, input, kind, msg["current_time_ms"].number(), 6000, 500, UINT64_MAX) != expected)
                return false;
    }
    std::cout << "independent operation topics passed\n";

    {
        auto dir = tests / "minimal/fulu/fork_choice/on_block/pyspec_tests/on_block_peerdas__ok";
        auto load = [&](const char* name, std::string file) {
            return decode(types.at(name), unpack(dir / (file + ".ssz_snappy")));
        };
        Document doc(read(dir / "steps.yaml"));
        Y steps{&doc.doc, yaml_document_get_root_node(&doc.doc)};
        Choice store(types, load("BeaconState", "anchor_state"), load("BeaconBlock", "anchor_block"), UINT64_MAX);
        store.samples = custody_groups({}, 8);
        if (store.modern(UINT64_MAX)) return false; // Without a Gloas epoch there is no slot of Gloas.
        Gossip gossip(store, store.fork_digest(0));
        for (auto step : steps.list()) if (auto file = step["block"]) {
            auto block = load("SignedBeaconBlock", file.text());
            if (store.slot() == 0) {
                auto compressed = read(dir / (file.text() + ".ssz_snappy"));
                Bytes packet{reinterpret_cast<const unsigned char*>(compressed.data()), compressed.size()};
                auto& topic = gossip.topics.front();
                if (gossip.check(topic, packet, 6000) != Verdict::valid ||
                    gossip.check(topic, packet, 6000) != Verdict::ignore ||
                    gossip.check(topic, Data{255}, 6000) != Verdict::reject) return false;
                // Whatever a message makes the checks throw, it is rejected.
                Gossip other(store, gossip.digest);
                auto type = types.extract("SignedBeaconBlock");
                if (other.check(topic, packet, 6000) != Verdict::reject) return false;
                types.insert(std::move(type));
                std::cout << "beacon gossip passed\n";
            }
            auto id = root(types.at("BeaconBlock"), block.children[0]);
            store.tick(store.genesis + get(block.children[0].children[0]) * store.duration);
            auto files = step["columns"].list();
            std::vector<Value> columns;
            for (auto i : store.samples) columns.push_back(load("DataColumnSidecar", files.at(i).text()));
            auto last = std::exchange(columns.back(), columns.front());
            bool executed = false;
            auto engine = [&](const Value&) { return executed = true; };
            if (store.block(block, engine, columns) || executed || store.blocks.contains(id) ||
                store.payload_validity.contains(id)) return false;
            columns.back() = std::move(last);
            if (!store.block(block, engine, columns) || !executed) return false;
        }
        std::cout << "late sampled columns passed\n";
    }

    {
        auto dir = tests / "mainnet/fulu/fork_choice/on_block/pyspec_tests/basic";
        auto chain = schema(false, false);
        Choice store(chain, decode(chain.at("BeaconState"), unpack(dir / "anchor_state.ssz_snappy")),
                     decode(chain.at("BeaconBlock"), unpack(dir / "anchor_block.ssz_snappy")), 501248);
        auto fork = store.genesis + 505600 * store.slots * store.duration;
        auto before = store.local_status(fork - 1), after = store.local_status(fork);
        if (store.compatible(before, after) || !store.compatible(after, after) ||
            !std::ranges::equal(Bytes(after).first(4), store.fork_digest(505600))) return false;
        store.samples = custody_groups({}, 8);
        Gossip gossip(store, store.fork_digest(505599));
        auto old = gossip.topics;
        std::vector<std::string> joined, left;
        auto send = [&](const auto& topics, bool subscribe) {
            auto& out = subscribe ? joined : left;
            out.insert(out.end(), topics.begin(), topics.end());
        };
        refresh_topics(gossip, before, send);
        if (!joined.empty() || !left.empty()) return false;
        refresh_topics(gossip, after, send);
        refresh_topics(gossip, after, send);
        if (old.size() != 14 || left != old || joined.size() != 16 || joined != gossip.topics ||
            joined != Gossip(store, store.fork_digest(505600)).topics ||
            gossip.check(old.front(), Data{255}, 0) != Verdict::ignore ||
            gossip.check(joined.front(), Data{255}, 0) != Verdict::reject) return false;
        // Replay consecutive responses around the vector's fork at slot 64.
        auto transition = tests / "mainnet/gloas/transition/core/pyspec_tests/normal_transition";
        Hash parent{};
        for (int i : {62, 63, 64}) {
            const auto& wire = store.response_types(store.fork_digest(i < 63 ? 505599 : 505600));
            auto bytes = unpack(transition / ("blocks_" + std::to_string(i) + ".ssz_snappy"));
            auto packet = decode(wire.at("SignedBeaconBlock"), bytes);
            const auto& block = packet.children[0];
            if (get(block.children[0]) != i + 1 ||
                (i > 62 && !std::ranges::equal(block.children[2].bytes, parent))) return false;
            parent = root(wire.at("BeaconBlock"), block);
        }
        std::cout << "cross-fork block responses passed\n";
        std::cout << "fork topic handover passed\n";
        std::cout << "status fork change passed\n";
    }

    // Restart at slot 9 after an empty epoch boundary. The next signed
    // block votes for a root older than the checkpoint.
    auto dir = tests / "minimal/fulu/fork_choice/on_block/pyspec_tests/new_finalized_slot_is_justified_checkpoint_ancestor";
    Document doc(read(dir / "steps.yaml"));
    Y steps{&doc.doc, yaml_document_get_root_node(&doc.doc)};
    auto state = decode(types.at("BeaconState"), unpack(dir / "anchor_state.ssz_snappy"));
    auto engine = [](const Value&) { return true; };
    Value anchor;
    for (auto step : steps.list()) if (auto file = step["block"]) {
        auto block = decode(types.at("SignedBeaconBlock"), unpack(dir / (file.text() + ".ssz_snappy")));
        if (anchor.children.empty()) {
            Votes votes;
            if (!apply_block(types, state, block, engine, votes)) return false;
            anchor = block.children[0];
            continue;
        }
        Choice store(types, std::move(state), anchor, UINT64_MAX);
        auto local = store.local_status(store.genesis);
        if (!store.compatible(local, local) ||
            !std::ranges::equal(Bytes(local).subspan(4, 32), store.blocks.at(store.anchor).state.children[5].children[8].bytes))
            return false;
        for (auto offset : {0, 4, 36, 84}) {
            auto bad = local;
            bad[offset] ^= 128;
            if (store.compatible(local, bad)) return false;
        }
        // A skipped epoch boundary can finalize an earlier head block.
        auto skipped = local;
        skipped[76] = skipped[84] = 1;
        std::copy_n(skipped.begin() + 4, 32, skipped.begin() + 44);
        if (!store.compatible(local, skipped)) return false;
        skipped[44] ^= 1;
        if (store.compatible(local, skipped)) return false;
        std::cout << "checkpoint status passed\n";
        store.tick(store.genesis + 10 * store.duration);
        if (store.finalized.epoch != 1 || !store.block(block, engine) ||
            store.head().id != root(types.at("BeaconBlock"), block.children[0])) return false;
        auto current = store.local_status(store.time);
        if (!std::ranges::equal(Bytes(current).subspan(44, 32), store.head().id) ||
            current[76] != 10 || current[84] != 9) return false;
        std::cout << "mid-epoch anchor passed\n";
        if (!store.votes.latest.empty()) throw std::runtime_error("unknown block vote counted");
        std::cout << "unknown block votes skipped\n";
        return true;
    }
    return false;
}
