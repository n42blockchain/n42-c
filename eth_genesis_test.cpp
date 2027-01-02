#include "eth_engine.hpp"
#include "eth_genesis.hpp"
#include "genesis.hpp"
#include "json_input.hpp"
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <set>
#include <stdexcept>

using namespace n42;
namespace json = boost::json;

static std::string read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read " + path);
    return {std::istreambuf_iterator<char>(in), {}};
}

// Clients word their errors in their own way.
static void drop_messages(json::value& value) {
    if (auto* list = value.if_array()) for (auto& item : *list) drop_messages(item);
    if (auto* fields = value.if_object()) for (auto& [name, item] : *fields) {
        if (name == "error" && item.is_object()) item.get_object().erase("message");
        else if (name == "error" && item.is_string()) item = "";
        else drop_messages(item);
    }
}

// Requests with the answers of another client.
static int run_scripts(EthEngine& node, const std::string& directory) {
    std::set<std::filesystem::path> files;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(directory)) if (entry.path().extension() == ".io") files.insert(entry.path());
    size_t failed = 0;
    for (const auto& file : files) {
        std::ifstream in(file);
        json::value answer;
        bool shape_only = false, good = true;
        const bool whole = read_file(file).find("m.expected.result") != std::string::npos; // A script compares it.
        for (std::string line; std::getline(in, line) && !line.starts_with("--");) {
            if (line.starts_with("//")) shape_only |= !whole && line.find("speconly") != line.npos;
            if (line.starts_with(">>")) answer = json::parse(node.answer(line.substr(2), false));
            if (!line.starts_with("<<") || (shape_only && !answer.as_object().contains("error"))) continue;
            auto wanted = json::parse(line.substr(2));
            drop_messages(wanted);
            drop_messages(answer);
            good &= answer == wanted;
        }
        if (!good) std::cerr << file << " differs: " << json::serialize(answer).substr(0, 300) << '\n';
        failed += !good;
    }
    std::cout << files.size() - failed << " passed, " << failed << " failed\n";
    return failed || files.empty();
}

// The same block again, as calls without signatures.
static json::object as_calls(const json::object& block) {
    json::object overrides;
    for (const auto& [name, field] : {std::pair{"time", "timestamp"}, {"gasLimit", "gasLimit"}, {"feeRecipient", "miner"}, {"prevRandao", "mixHash"},
                                      {"beaconRoot", "parentBeaconBlockRoot"}, {"withdrawals", "withdrawals"}})
        if (const auto* value = block.if_contains(field)) overrides[name] = *value;
    json::array calls;
    for (const auto& item : block.at("transactions").as_array()) {
        auto call = item.as_object();
        if (call.contains("maxFeePerGas")) call.erase("gasPrice");
        calls.push_back(std::move(call));
    }
    return {{"validation", true}, {"blockStateCalls", json::array{json::object{{"blockOverrides", std::move(overrides)}, {"calls", std::move(calls)}}}}};
}

// The chain of ethereum/execution-apis goes through every fork up to Amsterdam.
static int import_history(const std::string& directory) {
    const auto text = read_file(directory + "/chain.rlp");
    const auto document = parse_genesis_json(read_file(directory + "/genesis.json")).value();
    std::vector<codec::Data> blocks;
    codec::Bytes left(reinterpret_cast<const unsigned char*>(text.data()), text.size());
    while (!left.empty()) {
        const auto start = left;
        codec::take(left, true).value();
        const auto block = start.first(start.size() - left.size());
        blocks.emplace_back(block.begin(), block.end());
    }
    auto start = [&] {
        auto genesis = read_eth_genesis(document);
        return std::make_unique<EthEngine>(std::move(genesis.accounts), genesis.header, genesis.chain, std::move(genesis.blobs), genesis.raw, genesis.history);
    };
    auto node = start();
    for (const auto& block : blocks) {
        // The same header with another body is refused, and does not spoil the block itself.
        auto wrong = block;
        wrong.back() ^= 1;
        if (node->import(wrong, false).empty()) return std::cerr << "changed block accepted\n", 1;
        const auto fresh = node->import(block);
        if (!fresh.empty()) return std::cerr << fresh << '\n', 1;
    }
    const auto head = parse_genesis_json(read_file(directory + "/headfcu.json"))->at("params").at(0).at("headBlockHash");
    const auto now = node->network();
    if (now.height != blocks.size() || codec::Data(now.head.begin(), now.head.end()) != codec::unhex(head.as_string())) return 1;
    // What the queries say of the old blocks. Raw ones are those of the file.
    auto ask = [&](const std::string& method, const std::string& params) {
        return json::parse(node->answer("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"" + method + "\",\"params\":" + params + "}", false)).as_object();
    };
    size_t logs_seen = 0, simulated = 0;
    const std::string no_ommers(json::string_view(ask("eth_getBlockByNumber", "[\"0x0\",false]").at("result").at("sha3Uncles").as_string()));
    for (size_t i = 0; i < blocks.size(); ++i) {
        const auto number = "\"0x" + Fee(i + 1).str(0, std::ios::hex) + "\"";
        if (codec::unhex(ask("debug_getRawBlock", "[" + number + "]").at("result").as_string()) != blocks[i]) return 1;
        const auto shown = ask("eth_getBlockByNumber", "[" + number + ",true]").at("result").as_object();
        if (shown.contains("withdrawals") != (i + 1 >= 39) || shown.contains("baseFeePerGas") != (i + 1 >= 27)) return 1;
        // The hashes of the ommers, whose headers are in the block.
        codec::Bytes rest = blocks[i];
        rest = *codec::take(rest, true);
        codec::take(rest, true), codec::take(rest, true);
        auto ommers = *codec::take(rest, true);
        size_t ommer = 0;
        const auto& uncles = shown.at("uncles").as_array();
        for (; !ommers.empty(); ++ommer) {
            const auto one = ommers;
            codec::take(ommers, true);
            const auto hash = codec::keccak(one.first(one.size() - ommers.size()));
            if (ommer >= uncles.size() || codec::unhex(uncles[ommer].as_string()) != codec::Data(hash.begin(), hash.end())) return std::cerr << "uncles of block " << i + 1 << '\n', 1;
        }
        if (uncles.size() != ommer || ask("eth_getUncleCountByBlockNumber", "[" + number + "]").at("result").as_string() != "0x" + std::to_string(ommer)) return 1;
        const auto receipts = ask("eth_getBlockReceipts", "[" + number + "]").at("result").as_array();
        for (const auto& receipt : receipts)
            if (receipt.as_object().contains("root") != (i + 1 < 9) || receipt.as_object().contains("status") == (i + 1 < 9)) return 1;
        // A simulation has no rewards for ommers, and no room for the second block.
        if (i != 1 && shown.at("sha3Uncles") == json::string_view(no_ommers)) {
            const auto parent = "\"0x" + Fee(i).str(0, std::ios::hex) + "\"";
            const auto answer = ask("eth_simulateV1", "[" + json::serialize(as_calls(shown)) + "," + parent + "]");
            if (!answer.contains("result")) return std::cerr << "block " << i + 1 << ' ' << json::serialize(answer) << '\n', 1;
            const auto again = answer.at("result").at(0).as_object();
            for (const auto* field : {"stateRoot", "receiptsRoot", "logsBloom", "gasUsed", "withdrawalsRoot", "baseFeePerGas", "blobGasUsed", "excessBlobGas", "blockAccessListHash", "requestsHash"})
                if (again.contains(field) != shown.contains(field) || (again.contains(field) && again.at(field) != shown.at(field)))
                    return std::cerr << "simulated block " << i + 1 << ' ' << field << '\n', 1;
            ++simulated;
        }
        // The logs in the frames are those of the receipts, in order.
        std::map<std::string, json::object> traced;
        auto collect = [&](auto& self, const json::object& frame) -> void {
            if (const auto* logs = frame.if_contains("logs")) for (const auto& log : logs->as_array()) {
                const auto index = std::string(log.at("index").as_string());
                traced[std::string(8 - index.size(), ' ') + index] = log.as_object();
            }
            if (const auto* calls = frame.if_contains("calls")) for (const auto& call : calls->as_array()) self(self, call.as_object());
        };
        const auto frames = ask("debug_traceBlockByNumber", "[" + number + ",{\"tracer\":\"callTracer\",\"tracerConfig\":{\"withLog\":true}}]").at("result").as_array();
        for (const auto& one : frames)
            collect(collect, one.at("result").as_object());
        auto at = traced.begin();
        for (const auto& receipt : receipts) for (const auto& log : receipt.at("logs").as_array()) {
            if (at == traced.end() || at->second.at("index") != log.at("logIndex") || at->second.at("address") != log.at("address") ||
                at->second.at("topics") != log.at("topics") || at->second.at("data") != log.at("data")) return std::cerr << "logs of block " << i + 1 << '\n', 1;
            ++at;
            ++logs_seen;
        }
        if (at != traced.end()) return std::cerr << "more logs in the trace\n", 1;
    }
    std::cout << logs_seen << " logs in traces, " << simulated << " blocks simulated\n";
    // Only a test network lets anybody build blocks.
    if (ask("testing_commitBlockV1", "[{},[]]").at("error").at("code") != -32601) return 1;
    if (ask("", "[]").at("error").at("code") != -32601) return 1;
    node->open_admin = true;
    node->check_blobs = check_blobs;
    node->answer(read_file(directory + "/headfcu.json"));
    if (run_scripts(*node, directory)) return 1;
    // The blobs of a sent transaction come back with a payload, and alone.
    node = start();
    for (const auto& block : blocks) if (!node->import(block).empty()) return 1;
    const auto text_of = read_file(directory + "/eth_sendRawTransaction/send-blob-tx.io");
    const auto start_of = text_of.find("\"0x03") + 1;
    const auto sent = text_of.substr(start_of, text_of.find('"', start_of) - start_of);
    auto engine = [&](const std::string& method, const std::string& params) {
        return json::parse(node->answer("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"" + method + "\",\"params\":" + params + "}")).as_object();
    };
    if (ask("eth_sendRawTransaction", "[\"" + sent + "\"]").at("error").at("message") != "missing or invalid blobs") return 1; // Nothing checks them.
    node->check_blobs = check_blobs;
    if (!ask("eth_sendRawTransaction", "[\"" + sent + "\"]").contains("result")) return 1;
    uint64_t seen = 0;
    const auto news = node->pooled(seen);
    if (news.size() != 1 || news[0].type != 3 || news[0].size != sent.size() / 2 - 1 || node->pooled(news[0].hash) != codec::unhex(sent)) return 1; // As it came.
    const auto last = ask("eth_getBlockByNumber", "[\"latest\",false]").at("result").as_object();
    const std::string zero = "\"0x" + std::string(64, '0') + "\"", hash = json::serialize(last.at("hash"));
    const auto later = "\"0x" + (Fee(std::string(last.at("timestamp").as_string())) + 12).str(0, std::ios::hex) + "\"";
    const auto begun = engine("engine_forkchoiceUpdatedV4", "[{\"headBlockHash\":" + hash + ",\"safeBlockHash\":" + zero + ",\"finalizedBlockHash\":" + zero +
        "},{\"timestamp\":" + later + ",\"prevRandao\":" + zero + ",\"suggestedFeeRecipient\":\"0x" + std::string(40, '0') + "\",\"withdrawals\":[],\"parentBeaconBlockRoot\":" + zero +
        ",\"slotNumber\":\"0x99\",\"targetGasLimit\":\"0x3938700\"}]");
    const auto payload = engine("engine_getPayloadV6", "[" + json::serialize(begun.at("result").at("payloadId")) + "]").at("result").as_object();
    const auto& bundle = payload.at("blobsBundle");
    std::cout << payload.at("executionPayload").at("transactions").as_array().size() << " transactions, " << bundle.at("blobs").as_array().size() << " blobs in the payload\n";
    if (bundle.at("blobs").as_array().size() != 1 || bundle.at("proofs").as_array().size() != 128 || payload.at("executionPayload").at("blobGasUsed") != "0x20000") return 1;
    const auto pooled = ask("eth_getTransactionByHash", "[\"0xad84278fa889f25676e9af54cc5250e4989f31690ae0ab9535839d6fc626ca15\"]").at("result").as_object();
    const auto wanted = json::serialize(pooled.at("blobVersionedHashes").at(0));
    const auto found = engine("engine_getBlobsV2", "[[" + wanted + "]]").at("result").as_array();
    if (found.size() != 1 || found[0].at("blob") != bundle.at("blobs").at(0) || found[0].at("proofs") != bundle.at("proofs")) return 1;
    if (!engine("engine_getBlobsV2", "[[" + wanted + "," + zero + "]]").at("result").is_null() || engine("engine_getBlobsV3", "[[" + zero + "," + wanted + "]]").at("result").as_array().size() != 2 ||
        engine("engine_getBlobsV1", "[[" + wanted + "]]").at("error").at("code") != -38005) return 1;
    // A changed blob or proof is refused, as is the transaction alone.
    for (const auto place : {size_t(20000), sent.size() - 3, size_t(0)}) {
        auto wrong = sent;
        if (place) wrong[place] = wrong[place] == '0' ? '1' : '0';
        else wrong = std::string(json::string_view(ask("eth_getRawTransactionByHash", "[" + json::serialize(pooled.at("hash")) + "]").at("result").as_string()));
        if (ask("eth_sendRawTransaction", "[\"" + wrong + "\"]").at("error").at("message") != "missing or invalid blobs") return std::cerr << "blob change " << place << '\n', 1;
    }
    return 0;
}

int main(int argc, char** argv) {
    if (argc > 1) return import_history(argv[1]);
    const std::string good = R"({"config":{"chainId":1,"amsterdamTime":0,"bpo1Time":20,"blobSchedule":{)"
        R"("BPO1":{"target":10,"max":15,"baseFeeUpdateFraction":8346193},"amsterdam":{"target":"0x06","max":"0x09","baseFeeUpdateFraction":"0x4c6964"},)"
        R"("BPO9":{"target":1,"max":1,"baseFeeUpdateFraction":1}}},"gasLimit":"0x01c9c380","difficulty":"0x00","timestamp":"0x0a",)"
        R"("alloc":{"00000000000000000000000000000000000000aa":{"nonce":"0x01","balance":"0x0010","code":"0x00","storage":{"0x01":"0x00","0x02":"0x03"}}}})";
    auto accepts = [](const std::string& text) {
        try {
            read_eth_genesis(parse_genesis_json(text).value());
            return true;
        } catch (const std::invalid_argument&) {
            return false;
        }
    };
    auto with = [&](std::string_view part, std::string_view other) {
        auto text = good;
        return text.replace(text.find(part), part.size(), other);
    };
    const auto genesis = read_eth_genesis(parse_genesis_json(good).value());
    const auto& [address, account] = *genesis.accounts.begin();
    if (genesis.chain != 1 || genesis.header.time != 10 || genesis.header.limit != 30'000'000 || genesis.blobs.size() != 2 ||
        genesis.blobs[0].max != 9 || genesis.blobs[1].since != 20 || address.back() != 0xaa || account.nonce != 1 ||
        account.balance != 16 || account.code.size() != 1 || account.storage.size() != 1 || account.storage.get([] { codec::Hash slot{}; slot.back() = 2; return slot; }()).back() != 3) return 1;
    // Of forks at the same time the newest one holds, in whatever order the file names them.
    for (const auto* newest : {"prague", "osaka", "bpo1", "bpo2", "amsterdam", "bpo3", "bpo5"}) {
        std::string times = "\"shanghaiTime\":0,", entries;
        for (const std::string name : {"homestead", "eip150", "eip155", "eip158", "byzantium", "constantinople", "petersburg", "istanbul", "berlin", "london", "mergeNetsplit"}) times += "\"" + name + "Block\":0,";
        for (const std::string name : {"amsterdam", "bpo1", "bpo2", "bpo3", "bpo4", "bpo5", "cancun", "osaka", "prague"}) { // As sorted by name.
            const std::string_view order = "cancun prague osaka bpo1 bpo2 amsterdam bpo3 bpo4 bpo5";
            if (order.find(name) > order.find(newest)) continue;
            times += "\"" + name + "Time\":0,";
            entries += "\"" + name + "\":{\"target\":1,\"max\":" + (name == newest ? "7" : "2") + ",\"baseFeeUpdateFraction\":1},";
        }
        entries.pop_back();
        const auto many = read_eth_genesis(parse_genesis_json("{\"config\":{\"chainId\":1," + times + "\"blobSchedule\":{" + entries +
            "}},\"gasLimit\":\"0x01c9c380\",\"difficulty\":\"0x00\",\"timestamp\":\"0x0a\",\"alloc\":{}}").value());
        if (many.blobs.back().max != 7) return std::cerr << "blob schedule up to " << newest << '\n', 1;
    }
    // go-ethereum writes null for what a genesis lacks.
    if (read_eth_genesis(parse_genesis_json(with("\"gasLimit\"", "\"baseFeePerGas\":null,\"mixHash\":null,\"gasLimit\"")).value()).header.hash != genesis.header.hash) return 1;
    // It also takes numbers as decimal text and no extra data as an empty text.
    if (read_eth_genesis(parse_genesis_json(with("\"0x0a\"", "\"10\",\"extraData\":\"\"")).value()).header.hash != genesis.header.hash) return 1;
    // Unlike other blocks, that of a network with a history of signers has more extra data than 32 bytes.
    if (read_eth_genesis(parse_genesis_json(with("\"gasLimit\"", "\"extraData\":\"0x" + std::string(234, '1') + "\",\"gasLimit\"")).value()).header.extra.size() != 117) return 1;
    // The first block may be one of proof of work on a network that has proof of stake after it.
    if (read_eth_genesis(parse_genesis_json(with("\"0x00\",\"time", "\"0x02\",\"time")).value()).header.difficulty != 2) return 1;
    // Another start, no blob schedule at the start, or a value that does not fit.
    for (const auto& text : {with("\"amsterdamTime\":0,", ""), with("\"amsterdamTime\":0", "\"amsterdamTime\":11"), 
                             with("\"amsterdam\":{", "\"prague\":{"), with("\"chainId\":1", "\"chainId\":\"0x10000000000000000\""),
                             with("\"0x02\":\"0x03\"", "\"0x02\":\"3\""), with("\"gasLimit\"", "\"limit\""), with("\"max\":15", "\"max\":9")})
        if (accepts(text)) return std::cerr << "accepted " << text << '\n', 1;
    // One that starts earlier needs the forks in between.
    std::string forks;
    for (std::string name : {"homesteadBlock", "eip150Block", "eip158Block", "byzantiumBlock", "constantinopleBlock", "petersburgBlock",
                             "istanbulBlock", "berlinBlock", "londonBlock", "mergeNetsplitBlock", "shanghaiTime", "cancunTime", "pragueTime", "osakaTime"})
        forks += "\"" + name + "\":0,";
    auto later = with("\"amsterdamTime\":0", forks + "\"amsterdamTime\":11");
    if (accepts(later)) return 1; // Cancun has blobs too.
    later.replace(later.find("\"BPO1\":"), 7, "\"cancun\":{\"target\":3,\"max\":6,\"baseFeeUpdateFraction\":3338477},\"BPO1\":");
    const auto before = read_eth_genesis(parse_genesis_json(later).value());
    if (before.history.at(0, 10) != EVMC_OSAKA || before.history.at(1, 11) != EVMC_AMSTERDAM || before.header.access_hash != codec::Hash{}) return 1;
    // Proof of stake from the start, told by its difficulty.
    auto merged = later;
    merged.replace(merged.find("\"mergeNetsplitBlock\":0"), 22, "\"terminalTotalDifficulty\":0");
    if (!accepts(merged) || read_eth_genesis(parse_genesis_json(merged).value()).history.numbers != before.history.numbers) return 1;
    if (accepts(merged.replace(merged.find("Difficulty\":0"), 13, "Difficulty\":1"))) return 1;
    auto gap = later;
    gap.erase(gap.find("\"osakaTime\":0,"), 14);
    if (accepts(gap)) return 1;
    const std::string largest = "115792089237316195423570985008687907853269984665640564039457584007913129639935";
    if (!accepts(with("\"0x0010\"", '"' + largest + '"'))) return 1;
    for (const std::string& bad : {largest.substr(0, 77) + "6", std::string(), std::string("-1"), std::string("1a")})
        if (accepts(with("\"0x0010\"", '"' + bad + '"'))) return 1;
    // Neither program takes the genesis of the other's chain.
    for (std::string name : {"n42Profile", "hotstuff", "consensus"})
        if (accepts(with("\"chainId\"", "\"" + name + "\":1,\"chainId\""))) return 1;
    return config_digest(parse_genesis_json(good)->at("config").as_object()) ? 1 : 0;
}
