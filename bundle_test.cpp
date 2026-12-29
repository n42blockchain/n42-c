#include "bundle.hpp"
#include "allocation.hpp"
#include "json_input.hpp"
#include "rpc.hpp"
#include "vm_block.hpp"
#include "voting.hpp"
#include <blake3.h>
#include <boost/endian/conversion.hpp>
#include <boost/json/serialize.hpp>
#include <openssl/sha.h>
#include <cstring>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <unistd.h>

using namespace n42;
using namespace n42::codec;
using namespace boost::endian;
using boost::json::object;
namespace fs = std::filesystem;
#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (0)

static std::string hex(Bytes bytes, const char* prefix = "0x") {
    std::string out = prefix;
    for (auto b : bytes) out += {"0123456789abcdef"[b >> 4], "0123456789abcdef"[b & 15]};
    return out;
}
static Hash hash(const boost::json::value& text) {
    Hash out;
    std::ranges::copy(unhex(text.as_string()), out.begin());
    return out;
}
static void put(Data& out, uint64_t value, size_t size) {
    for (size_t i = 0; i < size; ++i) out.push_back(value >> (8 * i));
}
static Data header_of(Bytes block) {
    auto fields = take(block, true).value();
    return list(take(fields, true).value());
}

using Files = std::map<std::string, Data>;
struct Made { object manifest; Files files; };

// A bundle after block `height` of a chain of signed blocks. The slots of the tree are written down one by one.
static Made make(const object& genesis, const boost::json::array& chain, uint64_t height) {
    struct Slot { Hash key; Data value; bool live; };
    std::vector<Slot> slots;
    std::map<Hash, size_t> at;
    auto write = [&](const StateTree::Batch& batch) {
        for (const auto& [key, value] : batch) {
            if (auto it = at.find(key); it != at.end()) {
                slots[it->second].live = false;
                at.erase(it);
            }
            if (!value) continue;
            at[key] = slots.size();
            slots.push_back({key, *value, true});
        }
    };
    ReplayVM vm(genesis);
    write(changes({}, vm.accounts));
    std::vector<Data> blocks;
    for (const auto& block : chain) blocks.push_back(unhex(block.at("rlp").as_string()));
    for (uint64_t n = 1; n <= height; ++n) {
        const auto block = rpc_block(blocks[n - 1]).value();
        const auto before = vm.accounts;
        execute_block(vm.accounts, vm.state, block.header, vm.chain_id, vm.forks, block.transactions, block.rewards).value();
        write(changes(before, vm.accounts));
    }
    const auto pivot = block_header(blocks[height - 1]).value(), next = block_header(blocks[height]).value();
    const auto zero = block_header(blocks[0]).value().parent;
    Files files;
    files["block.rlp"] = blocks[height - 1];
    files["next-block.rlp"] = blocks[height];
    files["state.jsonl.header.rlp"] = header_of(blocks[height - 1]);
    files["next-header.rlp"] = header_of(blocks[height]);
    // The block after that one holds its certificate.
    const auto extra = block_header(blocks[height + 1]).value().extra;
    auto& anchor = files["commit-qc.bin"];
    put(anchor, extra.size() - 108, 4);
    append(anchor, Bytes(extra).subspan(12, extra.size() - 108));
    put(anchor, height + 1, 2);
    for (auto n = height + 1; n; --n) {
        const auto header = header_of(blocks[n - 1]);
        put(anchor, header.size(), 4);
        append(anchor, header);
    }
    std::string rows = "{\"root\":\"" + hex(next.state_root) + "\"}\n";
    std::map<Hash, Data> codes;
    size_t storage = 0;
    for (const auto& [address, account] : vm.accounts) {
        object row{{"address", hex(address)}, {"balance", "0x" + account.balance.str(0, std::ios::hex)}, {"nonce", "0x" + Fee(account.nonce).str(0, std::ios::hex)}};
        if (!account.code.empty()) {
            row["code"] = hex(account.code.bytes());
            codes[account.code.hash()] = account.code.bytes();
        }
        if (!account.storage.empty()) {
            object values;
            for (const auto& [slot, v] : account.storage) values[hex(slot)] = hex(v);
            storage += values.size();
            row["storage"] = std::move(values);
        }
        rows += boost::json::serialize(row) + '\n';
    }
    files["state.jsonl"] = Data(rows.begin(), rows.end());
    for (const auto& [id, code] : codes) {
        put(files["codes.bin"], code.size(), 4);
        append(files["codes.bin"], code);
    }
    auto& tree = files["qmdb.bin"];
    for (char c : std::string_view("N42QMDB\x03")) tree.push_back(c);
    put(tree, vm.chain_id, 8);
    append(tree, zero);
    put(tree, height, 8);
    append(tree, pivot.hash);
    append(tree, next.state_root);
    put(tree, slots.size(), 8);
    put(tree, slots.size(), 8);
    put(tree, slots.size() - at.size(), 8);
    for (size_t i = 0; i < slots.size(); ++i) {
        const auto& slot = slots[i];
        put(tree, i, 8);
        tree.push_back(slot.live ? 1 : 2);
        if (slot.live) {
            append(tree, slot.key);
            put(tree, slot.value.size(), 4);
            append(tree, slot.value);
        } else {
            Data leaf{1};
            append(leaf, slot.key);
            append(leaf, slot.value);
            Hash id;
            blake3_hasher h;
            blake3_hasher_init(&h);
            blake3_hasher_update(&h, leaf.data(), leaf.size());
            blake3_hasher_finalize(&h, id.data(), id.size());
            append(tree, id);
        }
    }
    tree.resize(tree.size() + 32);
    return {{{"format", "n42-cp1-bundle/2"}, {"chain_id", vm.chain_id}, {"genesis_hash", hex(zero)}, {"pivot_number", height},
             {"pivot_hash", hex(pivot.hash)}, {"post_state_root", hex(next.state_root)}, {"next_state_root", chain.at(height).at("stateRootAfter")},
             {"deferred_depth", 1}, {"root_label", "after the pivot"}, {"anchor_qc_view", next.view}, {"anchor_block_number", height + 1},
             {"anchor_block_hash", hex(next.hash)}, {"anchor_domain", "commit"}, {"anchor_lowest_header", 1}, {"accounts", vm.accounts.size()},
             {"storage_slots", storage}, {"qmdb_live_leaves", at.size()}, {"qmdb_next_slot", slots.size()}, {"empty_counts_complete", true},
             {"empty_accounts", 0}, {"empty_accounts_with_storage", 0}, {"retained_empty", 0}}, std::move(files)};
}

// Writes it with right checksums, so that no change is refused as a damaged copy. Empty when it was accepted.
static std::string outcome(const fs::path& dir, Made made, const object& genesis, Bundle* read = nullptr) {
    fs::remove_all(dir);
    fs::create_directory(dir);
    if (auto& tree = made.files["qmdb.bin"]; tree.size() >= 32) {
        blake3_hasher h;
        blake3_hasher_init(&h);
        blake3_hasher_update(&h, tree.data(), tree.size() - 32);
        blake3_hasher_finalize(&h, tree.data() + tree.size() - 32, 32);
    }
    object sums;
    for (const auto& [name, bytes] : made.files) {
        Hash sum;
        SHA256(bytes.data(), bytes.size(), sum.data());
        sums[name] = hex(sum, "");
        std::ofstream(dir / name, std::ios::binary).write(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }
    if (!made.manifest.contains("files_sha256")) made.manifest["files_sha256"] = std::move(sums);
    std::ofstream(dir / "bundle.json") << boost::json::serialize(made.manifest);
    try {
        auto bundle = read_bundle(dir, genesis);
        if (read) *read = std::move(bundle);
        return {};
    } catch (const std::runtime_error& e) {
        return e.what();
    }
}

int main(int argc, char** argv) {
    CHECK(argc == 2);
    std::ifstream input(argv[1]);
    const auto vector = boost::json::parse(std::string(std::istreambuf_iterator<char>(input), {}));
    const auto& genesis = vector.at("genesis").as_object();
    const auto& chain = vector.at("blocks").as_array();
    auto name = (fs::temp_directory_path() / "n42-bundle-XXXXXX").string();
    CHECK(mkdtemp(name.data()));
    const fs::path dir = fs::path(name) / "bundle";
    struct Clean { fs::path path; ~Clean() { fs::remove_all(path); } } clean{name};

    // Before and after the fork, and with the fork's first block as the next one.
    for (uint64_t height : {2, 5, 6, 7, 10}) {
        const auto made = make(genesis, chain, height);
        Bundle read{};
        const auto reason = outcome(dir, made, genesis, &read);
        if (!reason.empty()) std::cerr << "height " << height << ": " << reason << '\n';
        CHECK(reason.empty() && read.height == height && read.headers.size() == height + 1);
        CHECK(read.tree.root() == hash(chain.at(height - 1).at("stateRootAfter")));
    }
    const auto good = make(genesis, chain, 10);
    struct Case { std::string reason; std::function<void(Made&)> change; };
    auto flip = [](const char* file, size_t back) { return [=](Made& m) { auto& f = m.files[file]; f[f.size() - 1 - back] ^= 1; }; };
    auto edit = [](const char* from, const char* to) {
        return [=](Made& m) {
            auto& f = m.files["state.jsonl"];
            std::string text(f.begin(), f.end());
            const auto at = text.find(from);
            if (at != text.npos) text.replace(at, std::strlen(from), to);
            f = Data(text.begin(), text.end());
        };
    };
    const std::vector<Case> cases{
        {"the format isn't", [](Made& m) { m.manifest["format"] = "n42-cp1-bundle/1"; }},
        {"chain_id is", [](Made& m) { m.manifest["chain_id"] = 7742; }},
        {"genesis_hash is", [](Made& m) { m.manifest["genesis_hash"] = m.manifest["pivot_hash"]; }},
        {"pivot_number is", [](Made& m) { m.manifest["pivot_number"] = 9; }},
        {"accounts is", [](Made& m) { m.manifest["accounts"] = 1; }},
        {"storage_slots is", [](Made& m) { m.manifest["storage_slots"] = 1; }},
        {"qmdb_next_slot differs", [](Made& m) { m.manifest["qmdb_next_slot"] = 1; }},
        {"next_state_root is", [](Made& m) { m.manifest["next_state_root"] = m.manifest["post_state_root"]; }},
        {"next_state_root is missing", [](Made& m) { m.manifest.erase("next_state_root"); }},
        {"empty_accounts isn't 0", [](Made& m) { m.manifest["empty_accounts"] = 1; }},
        {"files_sha256 doesn't name", [](Made& m) { m.files.erase("codes.bin"); }},
        {"files_sha256 names another file", [](Made& m) { m.files["more"] = {1}; }},
        {"wrong sha256", [](Made& m) { m.manifest["files_sha256"] = object{{"block.rlp", std::string(64, '0')}}; }},
        {"the certificate isn't", [](Made& m) { m.files["commit-qc.bin"][60] ^= 1; }},
        {"a header in commit-qc.bin", flip("commit-qc.bin", 40)},
        {"wrong number of headers", [](Made& m) { m.files["commit-qc.bin"].push_back(0); }},
        {"a header file differs", flip("next-header.rlp", 0)},
        {"block.rlp isn't", flip("block.rlp", 0)},
        {"next-block.rlp isn't", [](Made& m) { m.files["next-block.rlp"] = m.files["block.rlp"]; }},
        {"wrong first line", edit("{\"root\":\"0x", "{\"root\":\"0x0000000000000000000000000000000000000000000000000000000000000000\"}\n{\"root\":\"0x")},
        {"isn't one plain object", edit("\"balance\"", "\"nonce\":\"0x0\",\"balance\"")},
        {"a row of state.jsonl isn't valid", edit("\"balance\"", "\"secretKey\":\"0x0\",\"balance\"")},
        {"has no equal value in state.jsonl", edit("\"balance\":\"0x", "\"balance\":\"0x1")},
        {"the last line", [](Made& m) { m.files["state.jsonl"].pop_back(); }},
        {"another version", [](Made& m) { m.files["qmdb.bin"][7] = 2; }},
        {"belongs to another state", [](Made& m) { m.files["qmdb.bin"][60] ^= 1; }},
        {"wrong number of slots", [](Made& m) { m.files["qmdb.bin"][121] ^= 1; }},
        {"wrong record", [](Made& m) { m.files["qmdb.bin"][144] ^= 1; }},
        {"wrong counts", [](Made& m) { m.files["qmdb.bin"][136] ^= 1; }},
        {"a code is missing", [](Made& m) { m.files["codes.bin"].clear(); }},
        {"wrong code", flip("codes.bin", 0)},
        {"codes.bin is cut short", [](Made& m) { m.files["codes.bin"].pop_back(); }},
    };
    for (const auto& one : cases) {
        auto made = good;
        one.change(made);
        const auto reason = outcome(dir, std::move(made), genesis);
        if (reason.find(one.reason) == reason.npos) {
            std::cerr << "expected \"" << one.reason << "\", got \"" << reason << "\"\n";
            return 1;
        }
    }
    // A dead slot's hash is bound by the root alone.
    {
        auto made = good;
        auto& tree = made.files["qmdb.bin"];
        for (size_t at = 144; at + 32 < tree.size();) {
            if (tree[at + 8] == 2) {
                tree[at + 9] ^= 1;
                break;
            }
            at += 45 + load_little_u32(&tree[at + 41]);
        }
        CHECK(outcome(dir, std::move(made), genesis) == "the tree doesn't have the certified root");
    }
    auto other = genesis;
    other["timestamp"] = "0x6b062501";
    CHECK(outcome(dir, good, other).starts_with("genesis_hash is"));
}
