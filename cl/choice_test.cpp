#include "choice.hpp"
#include <algorithm>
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

bool choice(const Schema& types, const fs::path& dir) {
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
    size_t i = 0;
    for (auto step : steps.list()) {
        ++i;
        if (auto tick = step["tick"]) { store.tick(tick.number()); continue; }
        if (auto checks = step["checks"]) {
            check(store, checks);
            if (checks["get_proposer_head"]) std::cout << dir << '\n';
            continue;
        }
        bool accepted;
        if (auto v = step["block"]) {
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
    return i != 0;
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

bool choice_regressions(const fs::path& tests) {
    Choice::Entry target{};
    target.presence = target.availability = {-1, -1, -1};
    Value ptc{Data(24), {}};
    ptc.bytes[8] = 1; // Seats zero and two belong to the same validator.
    Value data{{}, {{}, {}, Value{{1}, {}}, Value{{0}, {}}}};
    target.notify(data, ptc, Value{{1}, {}}, true);
    if (target.presence != std::vector<int>{1, -1, 1} || target.availability != std::vector<int>{0, -1, 0})
        throw std::runtime_error("missing repeated committee seat");
    std::cout << "repeated committee seats passed\n";

    // Restart at slot 9 after an empty epoch boundary. The next signed
    // block votes for a root older than the checkpoint.
    auto types = schema(true, false);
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
        if (Choice(types, state, anchor, UINT64_MAX, 2).finalized.epoch != 2) return false;
        Choice store(types, std::move(state), anchor, UINT64_MAX);
        store.tick(store.genesis + 10 * store.duration);
        if (store.finalized.epoch != 1 || !store.block(block, engine) ||
            store.head().id != root(types.at("BeaconBlock"), block.children[0])) return false;
        std::cout << "mid-epoch anchor passed\n";
        if (!store.votes.latest.empty()) throw std::runtime_error("unknown block vote counted");
        std::cout << "unknown block votes skipped\n";
        return true;
    }
    return false;
}
