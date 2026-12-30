#include "epoch.hpp"
#include "operations.hpp"
#include "../beacon.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <snappy.h>

namespace fs = std::filesystem;
using namespace n42::cl;

std::string read(const fs::path& file) {
    std::ifstream in(file, std::ios::binary);
    if (!in) throw std::runtime_error(file.string());
    return {std::istreambuf_iterator<char>(in), {}};
}

Data unpack(const fs::path& file) {
    auto packed = read(file);
    Data data;
    size_t size;
    if (!snappy::GetUncompressedLength(packed.data(), packed.size(), &size)) throw std::runtime_error(file.string());
    data.resize(size);
    if (!snappy::RawUncompress(packed.data(), packed.size(), reinterpret_cast<char*>(data.data())))
        throw std::runtime_error(file.string());
    return data;
}

// Check just the envelope step, not the fork-choice head or subsequent children.
static bool envelope(const Schema& types, const fs::path& dir) {
    auto steps = read(dir / "steps.yaml");
    auto input = [&](std::string prefix, const char* name) {
        auto file = steps.substr(steps.find(prefix), prefix.size() + 64);
        return decode(types.at(name), unpack(dir / (file + ".ssz_snappy")));
    };
    auto state = decode(types.at("BeaconState"), unpack(dir / "anchor_state.ssz_snappy"));
    Votes votes;
    auto block = input("block_0x", "SignedBeaconBlock");
    auto no_payload = [](const Value&) -> bool { throw std::logic_error("unexpected engine call"); };
    auto rejected = state;
    block.children[1].bytes[0] ^= 1;
    if (apply_block(types, rejected, block, no_payload, votes) || !votes.latest.empty() || !votes.equivocating.empty())
        return false;
    block.children[1].bytes[0] ^= 1;
    if (!apply_block(types, state, block, no_payload, votes)) return false;
    auto signed_payload = input("execution_payload_envelope_0x", "SignedExecutionPayloadEnvelope");
    auto pos = steps.find("valid:", steps.find("execution_payload:"));
    bool valid = steps.compare(pos, 11, "valid: true") == 0;
    if (!valid && steps.compare(pos, 12, "valid: false") != 0) return false;
    int calls = 0;
    auto engine = [&](const Value&) { ++calls; return true; };
    if (valid) {
        signed_payload.children[1].bytes[0] ^= 1;
        if (verify_envelope(types, state, signed_payload, engine) || calls) return false;
        signed_payload.children[1].bytes[0] ^= 1;
    }
    return verify_envelope(types, state, signed_payload, engine) == valid && calls == int(valid);
}

static bool chain(const Schema& types, const fs::path& dir) {
    auto& type = types.at("BeaconState");
    auto state = decode(type, unpack(dir / "pre.ssz_snappy"));
    auto post = dir / "post.ssz_snappy";
    if (fs::exists(dir / "slots.yaml")) {
        if (!advance_slots(types, state, std::stoull(read(dir / "slots.yaml")))) return false;
    } else {
        Votes votes;
        auto meta = read(dir / "meta.yaml");
        auto count = std::stoull(meta.substr(meta.find("blocks_count:") + 13));
        for (size_t i = 0; i < count; ++i) {
            auto block = decode(types.at("SignedBeaconBlock"), unpack(dir / ("blocks_" + std::to_string(i) + ".ssz_snappy")));
            if (!apply_block(types, state, block, [](const Value&) { return true; }, votes))
                return i + 1 == count && !fs::exists(post);
            // Independent expectations from the two minimal sanity fixtures.
            if (i == 0 && types.at("ProposerLookahead").limit == 16) {
                if (dir.filename() == "attester_slashing" && votes.equivocating != std::set<size_t>{6, 15, 30, 33})
                    return false;
                if (dir.filename() == "attestation") {
                    auto& att = block.children[0].children[4].children[5].children[0];
                    if (votes.latest.size() != 4) return false;
                    for (auto id : {2, 9, 25, 43}) {
                        auto& vote = votes.latest.at(id);
                        if (vote.slot != 8 || !std::ranges::equal(vote.root, att.children[1].children[2].bytes))
                            return false;
                    }
                }
            }
        }
    }
    return encode(type, state) == unpack(post);
}

static bool rewards(const Schema& types, const fs::path& dir) {
    auto state = decode(types.at("BeaconState"), unpack(dir / "pre.ssz_snappy"));
    auto deltas = reward_deltas(types, state);
    auto& list = types.at("Balances");
    Type pair{container, 0, {&list, &list}};
    size_t i = 0;
    for (std::string name : {"source", "target", "head", "inactivity_penalty"})
        if (encode(pair, deltas[i++]) != unpack(dir / (name + "_deltas.ssz_snappy"))) return false;
    return true;
}

static bool transition(const Schema& types, const fs::path& dir, bool minimal, bool epoch) {
    auto& type = types.at("BeaconState");
    auto state = decode(type, unpack(dir / "pre.ssz_snappy"));
    auto handler = dir.parent_path().parent_path().filename();
    auto input = [&](const char* name, std::string file) {
        return decode(types.at(name), unpack(dir / (file + ".ssz_snappy")));
    };
    Votes votes;
    bool accepted;
    if (epoch)
        accepted = process_epoch_step(types, state, handler.string());
    else if (handler == "voluntary_exit" || handler == "voluntary_exit_churn")
        accepted = process_voluntary_exit(types, state, input("SignedVoluntaryExit", "voluntary_exit"));
    else if (handler == "consolidation_request")
        accepted = process_consolidation_request(types, state, input("ConsolidationRequest", "consolidation_request"));
    else if (handler == "builder_deposit_request")
        accepted = process_builder_deposit_request(types, state, input("BuilderDepositRequest", "builder_deposit_request"));
    else if (handler == "builder_exit_request")
        accepted = process_builder_exit_request(types, state, input("BuilderExitRequest", "builder_exit_request"));
    else if (handler == "attestation") {
        uint64_t parent = 0;
        if (type.progressive) {
            auto meta = read(dir / "meta.yaml");
            parent = std::stoull(meta.substr(meta.find("parent_slot:") + 12));
        }
        accepted = process_attestation(types, state, input("Attestation", "attestation"), parent, &votes);
    } else if (handler == "sync_aggregate")
        accepted = process_sync_aggregate(types, state, input("SyncAggregate", "sync_aggregate"));
    else if (handler == "payload_attestation")
        accepted = process_payload_attestation(types, state, input("PayloadAttestation", "payload_attestation"));
    else if (handler == "execution_payload_bid")
        accepted = process_execution_payload_bid(types, state, input("SignedExecutionPayloadBid", "execution_payload_bid"));
    else if (handler == "parent_execution_payload")
        accepted = process_parent_execution_payload(types, state, input("BeaconBlock", "block"));
    else if (handler == "proposer_slashing")
        accepted = process_proposer_slashing(types, state, input("ProposerSlashing", "proposer_slashing"));
    else if (handler == "attester_slashing")
        accepted = process_attester_slashing(types, state, input("AttesterSlashing", "attester_slashing"), votes);
    else if (handler == "execution_payload") {
        auto verdict = read(dir / "execution.yaml");
        if (verdict != "{execution_valid: true}\n" && verdict != "{execution_valid: false}\n") return false;
        bool valid = verdict.find("true") != std::string::npos;
        int calls = 0;
        auto engine = [&](const Value&) { ++calls; return valid; };
        auto body = input("BeaconBlockBody", "body");
        accepted = process_execution_payload(types, state, body, engine);
        if (calls != (accepted || !valid)) return false;
    } else if (handler == "withdrawals")
        accepted = process_withdrawals(types, state, type.progressive ? Value{} : input("ExecutionPayload", "execution_payload"));
    else if (handler == "withdrawal_request")
        accepted = process_withdrawal_request(types, state, input("WithdrawalRequest", "withdrawal_request"));
    else if (handler == "block_header")
        accepted = process_block_header(types, state, input("BeaconBlock", "block"));
    else if (handler == "bls_to_execution_change")
        accepted = process_address_change(types, state, input("SignedBLSToExecutionChange", "address_change"), {0, 0, 0, static_cast<unsigned char>(minimal)});
    else if (handler == "deposit_request")
        accepted = process_deposit_request(types, state, input("DepositRequest", "deposit_request"));
    else throw std::invalid_argument(handler.string());
    auto post = dir / "post.ssz_snappy";
    return accepted ? encode(type, state) == unpack(post) : !fs::exists(post);
}

static bool check(const Schema& types, const fs::path& dir) {
    auto name = dir.parent_path().parent_path().filename().string();
    auto& type = types.at(name);
    auto bytes = unpack(dir / "serialized.ssz_snappy");
    bool valid = !fs::exists(dir / "meta.yaml") || read(dir / "meta.yaml").find("valid: false") == std::string::npos;
    try {
        auto value = decode(type, bytes);
        if (!valid || encode(type, value) != bytes) return false;
        auto roots = read(dir / "roots.yaml");
        auto hash = root(type, value);
        if (name == "BeaconBlockHeader") {
            auto header = n42::decode_beacon_header(bytes);
            if (!header || hash_tree_root(*header) != hash ||
                !std::ranges::equal(encode_beacon_header(*header), bytes)) return false;
        }
        return n42::codec::unhex(roots.substr(roots.find("0x"), 66)) == Data(hash.begin(), hash.end());
    } catch (const std::invalid_argument&) {
        return !valid;
    }
}

bool networking(const Schema&, const fs::path&);
bool choice_regressions(const fs::path&);
bool choice(const Schema&, const fs::path&);
bool merkle_proof(const Schema&, const fs::path&);

static bool fork_upgrade(const Schema& types, const fs::path& dir) {
    auto& post = types.at("BeaconState");
    auto previous = schema(types.at("ProposerLookahead").limit == 16, false);
    // Electra has the Fulu fields up to, but excluding, proposer_lookahead.
    if (!post.progressive) previous.at("BeaconState").fields.pop_back();
    auto state = decode(previous.at("BeaconState"), unpack(dir / "pre.ssz_snappy"));
    if (dir.parent_path().parent_path().filename() == "fork") upgrade(types, state);
    else {
        auto meta = read(dir / "meta.yaml");
        auto count = std::stoull(meta.substr(meta.find("blocks_count:") + 13));
        auto fork = std::stoull(meta.substr(meta.find("fork_epoch:") + 11)) * types.at("ProposerLookahead").limit / 2;
        auto pos = meta.find("fork_block:");
        auto first = pos == std::string::npos ? 0 : std::stoull(meta.substr(pos + 11)) + 1;
        Votes votes;
        for (size_t i = 0; i < count; ++i) {
            auto& current = i < first ? previous : types;
            auto block = decode(current.at("SignedBeaconBlock"), unpack(dir / ("blocks_" + std::to_string(i) + ".ssz_snappy")));
            if ((get(block.children[0].children[0]) < fork) != (i < first)) return false;
            if (i == first) {
                if (get(state.children[2]) > fork || !advance_slots(previous, state, fork - get(state.children[2]))) return false;
                upgrade(types, state);
            }
            if (!apply_block(current, state, block, [](const Value&) { return true; }, votes, i == first))
                return i + 1 == count && !fs::exists(dir / "post.ssz_snappy");
        }
    }
    return encode(post, state) == unpack(dir / "post.ssz_snappy");
}

int main(int argc, char** argv) {
    if (argc != 3) return 1;
    std::string_view runner = argv[2];
    if (runner == "choice_regressions") return !choice_regressions(argv[1]);
    const std::map<std::string_view, std::array<int, 4>> counts{
        {"ssz_static", {7380, 9065, 300, 451}}, {"epoch_processing", {158, 176, 143, 158}},
        {"operations", {373, 460, 337, 419}}, {"rewards", {46, 46, 46, 46}},
        {"sanity", {103, 105, 91, 90}}, {"finality", {5, 5, 5, 5}},
        {"networking", {221, 337, 220, 336}}, {"transition", {31, 37, 25, 29}}, {"fork", {20, 47, 18, 45}}, {"merkle_proof", {4, 0, 4, 0}},
        {"fork_choice", {74, 98, 43, 60}}, {"random", {16, 16, 16, 16}}, {"envelopes", {0, 15, 0, 15}}};
    if (!counts.contains(runner)) return 1;
    bool envelopes = runner == "envelopes";
    auto file = runner == "networking" ? "meta.yaml" : runner == "merkle_proof" ? "object.ssz_snappy" :
                envelopes || runner == "fork_choice" ? "steps.yaml" : runner == "ssz_static" ? "serialized.ssz_snappy" : "pre.ssz_snappy";
    auto run = runner == "networking" ? networking : runner == "fork" || runner == "transition" ? fork_upgrade : runner == "merkle_proof" ? merkle_proof :
               runner == "fork_choice" ? choice : envelopes ? envelope : runner == "ssz_static" ? check : runner == "rewards" ? rewards : chain;
    int i = 0;
    bool ok = true;
    for (auto preset : {"minimal", "mainnet"}) for (auto fork : {"fulu", "gloas"}) {
        bool minimal = preset == std::string_view("minimal"), gloas = fork == std::string_view("gloas");
        int total = counts.at(runner)[i++];
        if (!total) continue;
        auto types = schema(minimal, gloas);
        int passed = 0, failed = 0;
        auto path = fs::path(argv[1]) / preset / fork / (runner == "networking" ? "networking" : envelopes ? "fork_choice/on_execution_payload_envelope" : runner);
        if (fs::is_directory(path)) for (auto& entry : fs::recursive_directory_iterator(path)) {
            if (entry.path().filename() != file) continue;
            auto dir = entry.path().parent_path();
            if (runner == "networking") {
                auto topic = dir.parent_path().parent_path().filename().string();
                static const std::set<std::string_view> supported{
                    "beacon_aggregate_and_proof", "beacon_attestation", "beacon_block", "attester_slashing", "proposer_slashing", "execution_payload_bid", "execution_payload_envelope",
                    "payload_attestation_message", "proposer_preferences", "voluntary_exit",
                    "bls_to_execution_change", "sync_committee_message", "sync_committee_contribution_and_proof"};
                if (topic.starts_with("gossip_") && !supported.contains(std::string_view(topic).substr(7))) continue;
            }
            try {
                bool valid = runner == "operations" || runner == "epoch_processing"
                    ? transition(types, dir, minimal, runner == "epoch_processing") : run(types, dir);
                if (valid) { ++passed; continue; }
            } catch (const std::exception& e) {
                if (failed < 10 || runner == "fork_choice") std::cerr << e.what() << ' ';
            }
            if (++failed <= 10 || runner == "fork_choice") std::cerr << dir << '\n';
        }
        int left = total - passed - failed;
        std::cout << preset << '/' << fork << " " << runner << " passed=" << passed
                  << " failed=" << failed << " not_run=" << left << std::endl;
        ok &= !failed && (runner == "networking" ? passed == (minimal ? 175 : 174) + (gloas ? 143 : 0) : !left);
    }
    return !ok;
}
