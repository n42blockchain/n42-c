#include "eth_engine.hpp"
#include "eth_genesis.hpp"
#include "genesis.hpp"
#include "json_input.hpp"
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>

using namespace n42;
namespace json = boost::json;

static std::string read_file(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read " + path);
    return {std::istreambuf_iterator<char>(in), {}};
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
    const auto node = start();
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
    for (size_t i = 0; i < blocks.size(); ++i) {
        const auto number = "\"0x" + Fee(i + 1).str(0, std::ios::hex) + "\"";
        if (codec::unhex(ask("debug_getRawBlock", "[" + number + "]").at("result").as_string()) != blocks[i]) return 1;
        const auto shown = ask("eth_getBlockByNumber", "[" + number + ",true]").at("result").as_object();
        if (shown.contains("withdrawals") != (i + 1 >= 39) || shown.contains("baseFeePerGas") != (i + 1 >= 27)) return 1;
        const auto receipts = ask("eth_getBlockReceipts", "[" + number + "]").at("result").as_array();
        for (const auto& receipt : receipts)
            if (receipt.as_object().contains("root") != (i + 1 < 9) || receipt.as_object().contains("status") == (i + 1 < 9)) return 1;
    }
    if (ask("eth_config", "[]").at("result").at("current").at("forkId") != "0xf141e5fa") return 1;
    if (ask("eth_getLogs", "[{\"fromBlock\":\"0x38\",\"toBlock\":\"0x3e\"}]").at("error").at("code") != -32602) return 1;
    // Only a test network lets anybody build blocks.
    if (ask("testing_commitBlockV1", "[{},[]]").at("error").at("code") != -32601) return 1;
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
        account.balance != 16 || account.code.size() != 1 || account.storage.size() != 1 || account.storage.begin()->second.back() != 3) return 1;
    // Another start, no proof of stake, no blob schedule at the start, or a value that does not fit.
    for (const auto& text : {with("\"amsterdamTime\":0,", ""), with("\"amsterdamTime\":0", "\"amsterdamTime\":11"), with("\"0x00\",\"time", "\"0x02\",\"time"),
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
    auto gap = later;
    gap.erase(gap.find("\"osakaTime\":0,"), 14);
    if (accepts(gap)) return 1;
    // Neither program takes the genesis of the other's chain.
    for (std::string name : {"n42Profile", "hotstuff", "consensus"})
        if (accepts(with("\"chainId\"", "\"" + name + "\":1,\"chainId\""))) return 1;
    return config_digest(parse_genesis_json(good)->at("config").as_object()) ? 1 : 0;
}
