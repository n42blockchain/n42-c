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

static std::string read(const fs::path& file) {
    std::ifstream in(file, std::ios::binary);
    if (!in) throw std::runtime_error(file.string());
    return {std::istreambuf_iterator<char>(in), {}};
}

static Data unpack(const fs::path& file) {
    auto packed = read(file);
    Data data;
    size_t size;
    if (!snappy::GetUncompressedLength(packed.data(), packed.size(), &size)) throw std::runtime_error(file.string());
    data.resize(size);
    if (!snappy::RawUncompress(packed.data(), packed.size(), reinterpret_cast<char*>(data.data())))
        throw std::runtime_error(file.string());
    return data;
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
        accepted = process_attestation(types, state, input("Attestation", "attestation"), parent, votes);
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

int main(int argc, char** argv) {
    if (argc != 3) return 1;
    std::string_view runner = argv[2];
    bool ops = runner == "operations";
    bool epoch = runner == "epoch_processing";
    bool ssz = runner == "ssz_static";
    bool blocks = runner == "sanity" || runner == "finality" || runner == "random";
    if (!ops && !epoch && !ssz && !blocks && runner != "rewards") return 1;
    int sanity[] = {103, 105, 91, 90};
    int epochs[] = {158, 176, 143, 158};
    int totals[] = {373, 460, 337, 419};
    int expected[] = {7380, 9065, 300, 451};
    int i = 0;
    bool ok = true;
    for (auto preset : {"minimal", "mainnet"}) for (auto fork : {"fulu", "gloas"}) {
        bool minimal = preset == std::string_view("minimal"), gloas = fork == std::string_view("gloas");
        auto types = schema(minimal, gloas);
        int passed = 0, failed = 0;
        auto path = fs::path(argv[1]) / preset / fork / runner;
        if (fs::is_directory(path)) for (auto& entry : fs::recursive_directory_iterator(path)) {
            if (entry.path().filename() != (ssz ? "serialized.ssz_snappy" : "pre.ssz_snappy")) continue;
            auto dir = entry.path().parent_path();
            try {
                bool valid = blocks ? chain(types, dir) : ssz ? check(types, dir) :
                             ops || epoch ? transition(types, dir, minimal, epoch) : rewards(types, dir);
                if (valid) { ++passed; continue; }
            } catch (const std::exception& e) {
                if (failed < 10) std::cerr << e.what() << ' ';
            }
            if (++failed <= 10) std::cerr << dir << '\n';
        }
        int total = runner == "sanity" ? sanity[i] : runner == "finality" ? 5 : runner == "random" ? 16 :
                    epoch ? epochs[i] : ops ? totals[i] : ssz ? expected[i] : 46;
        int left = total - passed - failed;
        ++i;
        std::cout << preset << '/' << fork << " " << runner << " passed=" << passed
                  << " failed=" << failed << " not_run=" << left << std::endl;
        ok &= !failed && !left;
    }
    return !ok;
}
