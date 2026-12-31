#include "eth_header.hpp"
#include "trie.hpp"
#include <algorithm>
#include <boost/json.hpp>
#include <boost/endian/conversion.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace n42;
using namespace n42::codec;

static std::optional<Hash> hash_of(Bytes raw, EthFork fork) {
    const auto h = read_eth_header(raw, fork);
    return h ? std::optional(h->hash) : std::nullopt;
}

static bool check(const std::filesystem::path& path, EthFork fork, std::string_view expected) {
    std::ifstream in(path);
    auto g = boost::json::parse(in);
    auto text = [&](const char* key) { return std::string(g.at(key).as_string()); };
    auto num = [&](const char* key) { return std::stoull(text(key), nullptr, 0); };
    Data fields;
    auto field = [&](const auto& value) { append(fields, rlp(value)); };
    const auto trie = keccak(rlp(0));
    field(unhex(text("parentHash"))); field(keccak(list({}))); field(unhex(text("coinbase")));
    field(unhex(text("stateRoot"))); field(trie); field(trie); field(Data(256));
    field(num("difficulty"));
    const auto height = fields.size();
    field(num("number")); field(num("gasLimit"));
    field(num("gasUsed")); field(num("timestamp"));
    field(text("extraData").empty() ? Data{} : unhex(text("extraData")));
    field(unhex(text("mixHash")));
    Data nonce(8);
    boost::endian::store_big_u64(nonce.data(), num("nonce"));
    field(nonce);
    if (fork != EthFork::Frontier) field(1'000'000'000);

    auto raw = list(fields);
    auto hash = hash_of(raw, fork);
    if (!hash || !std::ranges::equal(*hash, unhex(expected))) return false;
    raw.push_back(0);
    if (hash_of(raw, fork)) return false;
    fields[height] = 0; // A zero integer requires the empty RLP string.
    if (hash_of(list(fields), fork)) return false;
    fields[height] = 0x80;
    field(Hash{});
    return !hash_of(list(fields), fork);
}

static bool link(Bytes parent, Bytes child) {
    auto valid = [&](Bytes raw) {
        const auto p = read_eth_header(parent, EthFork::Prague), c = read_eth_header(raw, EthFork::Prague);
        return p && c && eth_header_follows(*p, *c) && next_fee(p->fee, p->used, p->limit) == c->fee;
    };
    if (!valid(child)) return false;
    auto body = take(child, true).value();
    std::array<Bytes, 21> fields;
    for (auto& field : fields) field = take(body).value();
    auto replace = [&](size_t index, Data encoded) {
        Data out;
        for (size_t i = 0; i < fields.size(); ++i)
            append(out, i == index ? encoded : rlp(fields[i]));
        return valid(list(out));
    };
    constexpr uint64_t limit = 60'000'000, bound = limit / 1024;
    return !replace(0, rlp(Hash{})) && !replace(8, rlp(1)) && !replace(11, rlp(1)) &&
           !replace(15, rlp(1)) && !replace(10, rlp(limit + 1)) &&
           !replace(9, rlp(limit + bound)) && !replace(9, rlp(limit - bound)) &&
           replace(9, rlp(limit + bound - 1)) && replace(9, rlp(limit - bound + 1));
}

// Beacon API uses decimal strings and snake_case, Engine API uses hex and camelCase.
static bool payload(const std::filesystem::path& path, EthFork fork, Data* previous = nullptr) {
    std::ifstream in(path);
    auto doc = boost::json::parse(in);
    const bool prague = fork == EthFork::Prague;
    const auto& p = prague ? doc.at("newPayload").at("payload") :
        (fork == EthFork::Cancun ? doc.at("message").at("body") : doc).at("execution_payload");
    auto bytes = [&](const char* snake, const char* camel) {
        return unhex(p.at(prague ? camel : snake).as_string());
    };
    auto number = [](const boost::json::value& v) { return std::stoull(v.as_string().c_str(), nullptr, 0); };
    std::vector<Data> txs, withdrawals;
    for (auto& tx : p.at("transactions").as_array()) txs.push_back(unhex(tx.as_string()));
    for (auto& w : p.at("withdrawals").as_array()) {
        auto item = rlp(number(w.at("index")));
        append(item, rlp(number(w.at(prague ? "validatorIndex" : "validator_index"))));
        append(item, rlp(unhex(w.at("address").as_string())));
        append(item, rlp(number(w.at("amount"))));
        withdrawals.push_back(list(item));
    }
    Data fields;
    auto field = [&](const auto& value) { append(fields, rlp(value)); };
    field(bytes("parent_hash", "parentHash"));
    const auto ommers = fields.size();
    field(keccak(list({}))); field(bytes("fee_recipient", "feeRecipient"));
    field(bytes("state_root", "stateRoot")); field(transaction_root(txs));
    field(bytes("receipts_root", "receiptsRoot")); field(bytes("logs_bloom", "logsBloom"));
    const auto difficulty = fields.size();
    field(0); field(number(p.at(prague ? "blockNumber" : "block_number")));
    field(number(p.at(prague ? "gasLimit" : "gas_limit")));
    field(number(p.at(prague ? "gasUsed" : "gas_used")));
    field(number(p.at("timestamp"))); field(bytes("extra_data", "extraData"));
    field(bytes("prev_randao", "prevRandao")); field(Data(8));
    const auto nonce = fields.size() - 1;
    field(number(p.at(prague ? "baseFeePerGas" : "base_fee_per_gas")));
    field(transaction_root(withdrawals));
    if (fork == EthFork::Cancun) {
        field(number(p.at("blob_gas_used"))); field(number(p.at("excess_blob_gas")));
        field(unhex(doc.at("message").at("parent_root").as_string()));
    } else if (prague) {
        const auto& sidecar = doc.at("newPayload").at("sidecar");
        field(number(p.at("blobGasUsed"))); field(number(p.at("excessBlobGas")));
        field(unhex(sidecar.at("cancun").at("fields").at("parent_beacon_block_root").as_string()));
        if (!sidecar.at("prague").at("fields").at("requests").as_array().empty()) return false;
        field(unhex("0xe3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"));
    }
    auto raw = list(fields);
    auto hash = hash_of(raw, fork);
    if (!hash || !std::ranges::equal(*hash, bytes("block_hash", "blockHash"))) return false;
    if (previous) {
        if (!previous->empty() && !link(*previous, raw)) return false;
        *previous = std::move(raw);
    }
    for (auto pos : {ommers + 1, difficulty, nonce}) {
        auto changed = fields;
        changed[pos] = 1;
        if (hash_of(list(changed), fork)) return false;
    }
    return true;
}

int main(int argc, char** argv) {
    if (argc == 3 && std::string_view(argv[1]) == "--cancun") {
        if (!payload(argv[2], EthFork::Cancun)) return 7;
        std::cout << "Gnosis Deneb (Cancun) payload hash verified\n";
        return 0;
    }
    if (argc != 2) return 1;
    const std::filesystem::path dir(argv[1]);
    // Mainnet and Sepolia match N42-gov5/params/eth_chain_config.go.
    if (!check(dir / "mainnet.json", EthFork::Frontier,
               "0xd4e56740f876aef8c010b86a40d5f56745a118d0906a34e69aec8c0db1cb8fa3")) return 1;
    if (!check(dir / "sepolia.json", EthFork::London,
               "0x25a5cc106eea7138acab33231d7160d69cb777ee0c2c553fcddf5138993e6dd9")) return 2;
    // Holesky matches go-ethereum v1.15.11 params/config.go, not gov5's constant.
    if (!check(dir / "holesky.json", EthFork::London,
               "0xb5f7f912443c940f21fd611f12828d75b534364ed9e95ca4e307729a4661bde4")) return 3;
    auto fixtures = dir.parent_path().parent_path().parent_path() / "n42";
    if (!payload(fixtures / "alloy-rpc-types-beacon/src/examples/relay_single_payload.json", EthFork::Shanghai))
        return 4;
    std::vector<std::filesystem::path> paths;
    for (auto& entry : std::filesystem::directory_iterator(fixtures / "alloy-rpc-types-engine/testdata/payload")) {
        if (entry.path().extension() == ".json") paths.push_back(entry.path());
    }
    if (paths.size() != 5) return 6;
    std::ranges::sort(paths);
    Data previous;
    for (auto& path : paths) if (!payload(path, EthFork::Prague, &previous)) return 5;
    std::cout << "3 genesis hashes, 1 Shanghai and 5 Prague payload hashes, 4 Prague links verified\n";
}
