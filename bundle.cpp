#include "bundle.hpp"
#include "allocation.hpp"
#include "block_zero.hpp"
#include "checkpoint.hpp"
#include "genesis.hpp"
#include "json_input.hpp"
#include "recording.hpp"
#include "rpc.hpp"
#include "seal.hpp"
#include "trie.hpp"
#include "vm_block.hpp"
#include <blake3.h>
#include <boost/endian/conversion.hpp>
#include <openssl/sha.h>
#include <fstream>
#include <set>

namespace n42 {
using namespace codec;
using namespace boost::endian;
namespace json = boost::json;

static void require(bool ok, const std::string& reason) {
    if (!ok) throw std::runtime_error(reason);
}

static std::string text(Bytes bytes) {
    std::string out;
    for (auto b : bytes) out += {"0123456789abcdef"[b >> 4], "0123456789abcdef"[b & 15]};
    return out;
}

static Data read_file(const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    require(bool(file), path.filename().string() + " is missing");
    Data bytes(file.tellg());
    file.seekg(0);
    require(bool(file.read(reinterpret_cast<char*>(bytes.data()), bytes.size())), "cannot read " + path.filename().string());
    return bytes;
}

// 0x and exactly 64 digits.
static Hash word(const json::value& value, const std::string& name) {
    require(value.is_string() && value.as_string().size() == 66 && value.as_string().starts_with("0x"), name + " isn't 32 bytes in hex");
    Hash out;
    std::ranges::copy(unhex(value.as_string()), out.begin());
    return out;
}

// The bytes from the front of `in`.
static Bytes cut(Bytes& in, size_t size, const char* name) {
    require(size <= in.size(), std::string(name) + " is cut short");
    auto out = in.first(size);
    in = in.subspan(size);
    return out;
}

static RpcBlock read_block(const Data& bytes, const Header& header, const char* name) {
    auto block = rpc_block(bytes);
    require(block && block->header.hash == header.hash && transaction_root(block->transactions) == header.tx_root &&
            rewards_root(block->rewards) == header.rewards_root, std::string(name) + " isn't the block of its header");
    return std::move(*block);
}

// The records of the tree in our compact form: the live keys, and the hashes of dead slots and dead twigs.
static StateTree read_tree(Bytes in, uint64_t chain, const Hash& genesis, const Header& pivot, const Hash& root,
                           const StateTree::Batch& live, uint64_t next_slot) {
    const char* name = "qmdb.bin";
    require(in.size() >= 176, "qmdb.bin is cut short");
    blake3_hasher hasher;
    Hash sum;
    blake3_hasher_init(&hasher);
    blake3_hasher_update(&hasher, in.data(), in.size() - 32);
    blake3_hasher_finalize(&hasher, sum.data(), sum.size());
    require(std::ranges::equal(sum, in.last(32)), "wrong checksum of qmdb.bin");
    in = in.first(in.size() - 32);
    auto head = cut(in, 144, name);
    require(std::ranges::equal(head.first(8), Bytes(reinterpret_cast<const unsigned char*>("N42QMDB\x03"), 8)), "another version of qmdb.bin");
    const auto entries = load_little_u64(&head[120]), dead = load_little_u64(&head[136]);
    require(load_little_u64(&head[8]) == chain && std::ranges::equal(head.subspan(16, 32), genesis) &&
            load_little_u64(&head[48]) == pivot.number && std::ranges::equal(head.subspan(56, 32), pivot.hash) &&
            std::ranges::equal(head.subspan(88, 32), root), "qmdb.bin belongs to another state");
    require(entries == load_little_u64(&head[128]) && entries / 2048 <= in.size() / 43 + 1, "wrong number of slots in qmdb.bin");
    Data proof;
    uint64_t slot = 0, hashes = 0;
    while (!in.empty()) {
        auto record = cut(in, 9, name);
        const auto kind = record[8];
        require(load_little_u64(record.data()) == slot && kind >= 1 && kind <= 3, "wrong record in qmdb.bin");
        if (kind == 1) {
            auto key = cut(in, 32, name);
            const auto length = load_little_u32(cut(in, 4, name).data());
            auto value = cut(in, length, name);
            Hash id;
            std::ranges::copy(key, id.begin());
            const auto it = live.find(id);
            require(it != live.end() && it->second && std::ranges::equal(*it->second, value),
                    "a live leaf of slot " + std::to_string(slot) + " has no equal value in state.jsonl");
            proof.push_back(255);
            append(proof, key);
            ++slot;
        } else {
            require(kind == 2 || (load_little_u16(cut(in, 2, name).data()) == 2048 && slot % 2048 == 0), "wrong dead twig in qmdb.bin");
            auto hash = cut(in, 32, name);
            require(kind == 3 || std::ranges::any_of(hash, std::identity{}), "a dead slot without a hash in qmdb.bin");
            proof.push_back(kind == 2 ? 0 : 11);
            append(proof, hash);
            slot += kind == 2 ? 1 : 2048;
            ++hashes;
        }
        require(slot <= entries, "too many slots in qmdb.bin");
    }
    require(slot == entries && hashes == dead, "wrong counts in qmdb.bin");
    // It refuses a key that is live twice, and a live value without a leaf.
    auto tree = StateTree::restore(proof, live);
    require(tree && tree->root() == root, "the tree doesn't have the certified root");
    require(tree->slots() == next_slot, "qmdb_next_slot differs");
    return std::move(*tree);
}

static void check_codes(Bytes in, const Accounts& accounts) {
    std::set<Hash> used;
    for (const auto& [address, account] : accounts) if (!account.code.empty()) used.insert(account.code.hash());
    auto next = used.begin();
    while (!in.empty()) {
        const auto length = load_little_u32(cut(in, 4, "codes.bin").data());
        require(length && length <= 16 << 20, "wrong length in codes.bin");
        // Both are in order, so this also finds a code that stands twice.
        require(next != used.end() && keccak(cut(in, length, "codes.bin")) == *next++, "wrong code in codes.bin");
    }
    require(next == used.end(), "a code is missing in codes.bin");
}

Bundle read_bundle(const std::filesystem::path& directory, const json::object& genesis) try {
    const auto raw = read_file(directory / "bundle.json");
    // It also refuses a name that stands twice.
    const auto parsed = parse_genesis_json({reinterpret_cast<const char*>(raw.data()), raw.size()});
    require(parsed.has_value(), "bundle.json isn't one plain object");
    const auto& manifest = *parsed;
    auto field = [&](const char* name) -> const json::value& {
        const auto* value = manifest.if_contains(name);
        require(value, std::string(name) + " is missing");
        return *value;
    };
    auto same_number = [&](const char* name, uint64_t found) {
        const auto& value = field(name);
        require(value.is_uint64() || (value.is_int64() && value.as_int64() >= 0), std::string(name) + " isn't a number");
        const auto given = value.to_number<uint64_t>();
        require(given == found, std::string(name) + " is " + std::to_string(given) + ", found " + std::to_string(found));
    };
    auto same_hash = [&](const char* name, const Hash& found) {
        const auto given = word(field(name), name);
        require(given == found, std::string(name) + " is " + text(given) + ", found " + text(found));
    };
    require(field("format") == "n42-cp1-bundle/2", "the format isn't n42-cp1-bundle/2");
    for (const char* name : {"root_label", "anchor_domain"}) require(field(name).is_string(), std::string(name) + " isn't a text");
    const auto after_next = word(field("next_state_root"), "next_state_root");
    require(field("empty_counts_complete") == true, "empty_counts_complete isn't true");
    for (const char* name : {"empty_accounts", "empty_accounts_with_storage", "retained_empty"})
        require(field(name) == 0, std::string(name) + " isn't 0: this client can't keep the leaf of an empty account");

    std::map<std::string, Data> files;
    const auto& sums = field("files_sha256").as_object();
    for (const char* name : {"block.rlp", "codes.bin", "commit-qc.bin", "next-block.rlp", "next-header.rlp", "qmdb.bin", "state.jsonl", "state.jsonl.header.rlp"}) {
        require(sums.contains(name), std::string("files_sha256 doesn't name ") + name);
        auto bytes = read_file(directory / name);
        Hash sum;
        SHA256(bytes.data(), bytes.size(), sum.data());
        require(sums.at(name) == json::value(text(sum)), std::string("wrong sha256 of ") + name);
        files[name] = std::move(bytes);
    }
    require(sums.size() == files.size(), "files_sha256 names another file");

    const auto& config = genesis.at("config").as_object();
    const auto zero = decode_header(block_zero(genesis).value()).value();
    const auto chain = config.at("chainId").to_number<uint64_t>();
    same_number("chain_id", chain);
    same_hash("genesis_hash", zero.hash);
    same_number("deferred_depth", 1);

    // The certificate and the chain of headers below it are what all else is bound to.
    std::vector<Data> keys;
    for (const auto& v : config.at("hotstuff").at("validators").as_array()) keys.push_back(unhex(v.at("blsKey").as_string()));
    Bytes in = files["commit-qc.bin"];
    const char* anchor = "commit-qc.bin";
    auto qc = cut(in, load_little_u32(cut(in, 4, anchor).data()), anchor);
    const auto cert = verify_qc(qc, keys, chain, zero.hash, VotePhase::commit);
    require(cert.has_value(), "the certificate isn't one of this genesis' validators");
    std::vector<Data> headers;
    std::vector<Header> chain_down;
    Hash expected = cert->block;
    for (auto left = load_little_u16(cut(in, 2, anchor).data()); left; --left) {
        auto bytes = cut(in, load_little_u32(cut(in, 4, anchor).data()), anchor);
        auto h = decode_header(bytes);
        require(h && h->hash == keccak(bytes) && h->hash == expected &&
                (chain_down.empty() || h->number + 1 == chain_down.back().number), "a header in commit-qc.bin breaks the chain");
        expected = h->parent;
        headers.emplace_back(bytes.begin(), bytes.end());
        chain_down.push_back(std::move(*h));
    }
    require(in.empty() && chain_down.size() >= 3, "wrong number of headers in commit-qc.bin");
    const auto& next = chain_down[0];
    const auto& pivot = chain_down[1];
    const auto& lowest = chain_down.back();
    require(pivot.number >= 2 && lowest.number == (pivot.number > 256 ? pivot.number - 255 : 1), "wrong number of headers in commit-qc.bin");
    require(lowest.number != 1 || lowest.parent == zero.hash, "the headers don't lead to this genesis");
    require(pivot.time >= fork_times(config).osaka, "the state is from before osakaTime");
    require(files["state.jsonl.header.rlp"] == headers[1] && files["next-header.rlp"] == headers[0], "a header file differs from commit-qc.bin");
    same_number("pivot_number", pivot.number);
    same_hash("pivot_hash", pivot.hash);
    same_hash("post_state_root", next.state_root);
    same_number("anchor_qc_view", cert->view);
    same_number("anchor_block_number", next.number);
    same_hash("anchor_block_hash", next.hash);
    same_number("anchor_lowest_header", lowest.number);
    read_block(files["block.rlp"], pivot, "block.rlp");
    const auto child = read_block(files["next-block.rlp"], next, "next-block.rlp");

    // The rows. The leaves of the tree bind all their values.
    const auto& rows = files["state.jsonl"];
    std::string_view lines(reinterpret_cast<const char*>(rows.data()), rows.size());
    Accounts accounts;
    std::string last;
    size_t slots = 0, count = 0;
    for (bool first = true; !lines.empty(); first = false) {
        const auto end = lines.find('\n');
        require(end != lines.npos, "the last line of state.jsonl has no end");
        auto row = parse_genesis_json(lines.substr(0, end));
        lines.remove_prefix(end + 1);
        require(row.has_value(), "a line of state.jsonl isn't one plain object");
        if (first) {
            require(row->size() == 1 && row->contains("root") && word(row->at("root"), "root") == next.state_root, "wrong first line of state.jsonl");
            continue;
        }
        const auto* name = row->if_contains("address");
        require(name && name->is_string() && name->as_string().size() == 42, "a row of state.jsonl has no address");
        auto address = text(unhex(name->as_string()));
        require(!count++ || address > last, "the rows of state.jsonl aren't in order");
        if (const auto* storage = row->if_contains("storage"))
            for (const auto& [slot, value] : storage->as_object()) {
                word(json::value(slot), "a slot of " + address);
                word(value, "a slot value of " + address);
                ++slots;
            }
        row->erase("address");
        auto read = read_accounts({{address, std::move(*row)}});
        require(read.has_value(), "a row of state.jsonl isn't valid");
        require(read->size() == 1, "state.jsonl has an empty account that the manifest doesn't count");
        accounts.insert_or_assign(read->begin()->first, std::move(read->begin()->second));
        last = std::move(address);
    }
    files.erase("state.jsonl");
    same_number("accounts", count);
    same_number("storage_slots", slots);
    const auto live = changes({}, accounts);
    same_number("qmdb_live_leaves", live.size());
    const auto& position = field("qmdb_next_slot");
    require(position.is_int64() || position.is_uint64(), "qmdb_next_slot isn't a number");
    auto tree = read_tree(files["qmdb.bin"], chain, zero.hash, pivot, next.state_root, live, position.to_number<uint64_t>());
    check_codes(files["codes.bin"], accounts);

    // The root doesn't bind the append position. The next block writes there.
    auto after = accounts.fork();
    auto written = tree.fork();
    require(execute_block(after, written, next, chain, fork_times(config), child.transactions, child.rewards).has_value(), "the next block can't be executed");
    require(written.root() == after_next, "next_state_root is " + text(after_next) + ", found " + text(written.root()));
    return {pivot.number, std::move(accounts), std::move(tree), std::move(files["block.rlp"]), std::move(files["next-block.rlp"]),
            Data(qc.begin(), qc.end()), std::move(headers)};
} catch (const std::runtime_error&) {
    throw;
} catch (const std::exception& e) { // A field of another type.
    throw std::runtime_error(std::string("not a valid bundle: ") + e.what());
}

void import_bundle(const std::filesystem::path& directory, const json::object& genesis, const std::filesystem::path& target) {
    std::error_code error;
    require(!std::filesystem::exists(target) || std::filesystem::is_empty(target, error), "the target directory isn't empty");
    auto bundle = read_bundle(directory, genesis);
    std::filesystem::create_directory(target);
    // The state belongs before the certified block, as with every confirmed state.
    const auto path = target / "confirmed.chk";
    const auto root = bundle.tree.root();
    const auto slots = bundle.tree.slots();
    require(save_validator_state(path, bundle.height + 1, bundle.accounts, bundle.tree), "cannot write the state");
    const auto expected = bundle.height + 1;
    // The state is read again in the place of this one.
    bundle.accounts = {};
    bundle.tree = {};
    uint64_t height{};
    bool compact{};
    const auto saved = read_validator_state(path, height, compact);
    require(saved && compact && height == expected && saved->tree.root() == root && saved->tree.slots() == slots, "the state on the disk differs");
    std::vector<Data> keys;
    for (const auto& v : genesis.at("config").at("hotstuff").at("validators").as_array()) keys.push_back(unhex(v.at("blsKey").as_string()));
    const RoundOne local{target, genesis.at("config").at("chainId").to_number<uint64_t>(), decode_header(block_zero(genesis).value()).value().hash, {}};
    require(local.start_from(bundle.next, bundle.certificate, keys), "cannot write the start record");
}
}
