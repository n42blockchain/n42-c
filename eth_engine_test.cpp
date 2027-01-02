#include "eth_node_test.hpp"
#include <iostream>

// From Shanghai to Cancun: each fork has calls and fields of its own.
static void cross_fork() {
    json::object config{{"chainId", 1}, {"shanghaiTime", 0}, {"cancunTime", 20}, {"blobSchedule", {{"cancun", {{"target", 3}, {"max", 6}, {"baseFeeUpdateFraction", 3338477}}}}}};
    for (auto name : {"homesteadBlock", "eip150Block", "eip158Block", "byzantiumBlock", "constantinopleBlock", "petersburgBlock",
                      "istanbulBlock", "berlinBlock", "londonBlock", "mergeNetsplitBlock"}) config[name] = 0;
    const auto fits = creation(49152), too_long = creation(49153); // The most that Shanghai allows, and more.
    json::object alloc{{std::string(40, 'e'), json::object{{"balance", "0x0"}}}}; // An empty account.
    for (const auto& raw : {fits, too_long})
        alloc[sender_of(raw).substr(2)] = json::object{{"balance", "0xde0b6b3a7640000"}};
    auto genesis = read_eth_genesis(json::object{{"config", config}, {"gasLimit", "0x1c9c380"}, {"alloc", alloc}});
    const auto first = root_of(genesis);
    EthEngine node(std::move(genesis.accounts), genesis.header, genesis.chain, std::move(genesis.blobs), genesis.raw, genesis.history);
    auto state = [](const json::value& head) { return json::object{{"headBlockHash", head}, {"safeBlockHash", zero}, {"finalizedBlockHash", zero}}; };
    auto code = [&](std::string_view method, json::array params) {
        const auto got = json::parse(node.answer(json::serialize(json::object{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", std::move(params)}})));
        return got.as_object().contains("error") ? got.at("error").at("code").to_number<int>() : 0;
    };
    auto values = [](unsigned time, bool cancun) {
        json::object out{{"timestamp", "0x" + Fee(time).str(0, std::ios::hex)}, {"prevRandao", zero}, {"suggestedFeeRecipient", "0x" + std::string(40, '1')}, {"withdrawals", json::array{}}};
        if (cancun) out["parentBeaconBlockRoot"] = zero;
        return out;
    };
    check(code("engine_forkchoiceUpdatedV3", {state(first), values(1, true)}) == -38005 && code("engine_forkchoiceUpdatedV2", {state(first), values(20, false)}) == -38005 &&
          code("engine_forkchoiceUpdatedV2", {state(first), values(1, true)}) == -38003, "attributes of another fork");
    check(!code("eth_sendRawTransaction", {text_of(fits)}) && code("eth_sendRawTransaction", {text_of(too_long)}) == -32000, "size of init code");
    uint64_t seen = 0;
    const auto news = node.pooled(seen);
    check(news.size() == 1 && news[0].type == 2 && news[0].size == fits.size() && node.pooled(news[0].hash) == fits && seen == 1 && node.pooled(seen).empty(), "news of the pool");
    auto head = first;
    std::vector<json::value> hashes;
    for (unsigned i = 1; i <= 40; ++i) {
        const bool cancun = i >= 20;
        const auto id = call(node, cancun ? "engine_forkchoiceUpdatedV3" : "engine_forkchoiceUpdatedV2", {state(head), values(i, cancun)}).at("payloadId");
        check(code(cancun ? "engine_getPayloadV2" : "engine_getPayloadV3", {id}) == -38005, "payload of another fork");
        const auto payload = call(node, cancun ? "engine_getPayloadV3" : "engine_getPayloadV2", {id}).at("executionPayload");
        json::array params{payload};
        if (cancun) params.insert(params.end(), {json::array{}, zero});
        check(code(cancun ? "engine_newPayloadV2" : "engine_newPayloadV3", params) < 0, "version");
        check(call(node, cancun ? "engine_newPayloadV3" : "engine_newPayloadV2", params).at("status") == "VALID", "payload");
        if (cancun) { // Wrong blob hashes count for a known block too.
            params[1] = json::array(1, json::value(zero));
            check(call(node, "engine_newPayloadV3", params).at("status") == "INVALID", "blob hashes");
        }
        head = payload.at("blockHash");
        hashes.push_back(head);
    }
    call(node, "engine_forkchoiceUpdatedV3", {state(head)});
    // Bodies by number end with the chain, and by hash an unknown one is null.
    const auto by_number = call(node, "engine_getPayloadBodiesByRangeV1", {"0x1", "0x400"}).as_array();
    check(by_number.size() == 40 && by_number[0].at("transactions").as_array().size() == 1 && by_number[0].at("transactions").at(0) == json::value(text_of(fits)) &&
          by_number[1].at("transactions").as_array().empty() && by_number[1].at("withdrawals") == json::array{}, "bodies by number");
    check(call(node, "engine_getPayloadBodiesByRangeV1", {"0x28", "0x2"}).as_array().size() == 1 && call(node, "engine_getPayloadBodiesByRangeV1", {"0x29", "0x2"}).as_array().empty(), "end of the chain");
    check(call(node, "engine_getPayloadBodiesByHashV2", json::array{json::value(json::array{hashes[1], zero, first})}) ==
          json::array{{{"transactions", json::array{}}, {"withdrawals", json::array{}}, {"blockAccessList", nullptr}}, nullptr,
                      {{"transactions", json::array{}}, {"withdrawals", json::array{}}, {"blockAccessList", nullptr}}}, "bodies by hash");
    check(code("engine_getPayloadBodiesByRangeV1", {"0x0", "0x1"}) == -32602 && code("engine_getPayloadBodiesByRangeV1", {"0x1", "0x0"}) == -32602 &&
          code("engine_getPayloadBodiesByRangeV1", {"0x1", "0x401"}) == -38004 && code("engine_getPayloadBodiesByHashV1", json::array{json::value(json::array(1025, json::value(zero)))}) == -38004, "range");
    // A batch has an answer for each call.
    std::map<int64_t, json::value> answers;
    const auto batch = R"([{"id":1,"method":"eth_blockNumber"},{"id":2,"method":"eth_sendRawTransaction","params":["0x00"]},{"id":3,"method":"engine_exchangeCapabilities"},{"id":4,"method":"eth_chainId"}])";
    const auto answered = json::parse(node.answer(batch, false));
    for (const auto& one : answered.as_array()) answers[one.at("id").to_number<int64_t>()] = one;
    check(answers.size() == 4 && answers[1].at("result") == "0x28" && answers[2].at("error").at("code") == -32000 && answers[3].at("error").at("code") == -32601 && answers[4].at("result") == "0x1", "batch");
    check(json::parse(node.answer("[1]")).at(0).at("error").at("code") == -32600 && json::parse(node.answer("[]")).at("error").at("code") == -32600, "wrong batch");
    // Remade states know the empty account from none.
    Address empty;
    empty.fill(0xee);
    for (unsigned i : {0u, 25u}) check(node.state(hash_of(hashes[i]))->contains(empty), "empty account");
    check(eth_state_root(*node.state(hash_of(hashes[25])), true) == node.canonical(26)->state_root, "state root");
}

int main() try {
    cross_fork();

    const auto made = small_node();
    auto& node = *made;
    const auto raw = creation(9);
    EthEngine::Pooled asked[]{{codec::keccak(raw), 2, raw.size()}};
    check(node.offer(raw, asked), "matching announcement");
    for (int delta : {-10, -9, -8, 8, 9, 10}) {
        asked[0].size = raw.size() + delta;
        check(node.offer(raw, asked) == (std::abs(delta) <= 8), "announcement size tolerance");
    }
    asked[0].size = raw.size();
    asked[0].type = 3;
    check(!node.offer(raw, asked), "wrong announced type");

    std::vector<json::value> hashes{root_of(small_genesis())};
    std::vector<std::weak_ptr<const Accounts>> states;
    Address paid;
    paid.fill(0xbb);
    for (unsigned i = 1; i <= 100; ++i) {
        hashes.push_back(extend(node, hashes.back(), i, "0x1"));
        states.push_back(node.state(hash_of(hashes.back())));
    }
    // Old states go, and come again when they are asked for.
    check(std::ranges::count_if(states, &std::weak_ptr<const Accounts>::expired) > 50, "every state is kept");
    for (unsigned i : {1u, 40u, 100u}) check(node.state(hash_of(hashes[i]))->at(paid).balance == Fee(i) * 1'000'000'000, "state");
    // A branch from an old block, and back.
    const auto side = extend(node, hashes[30], 200, "0x64");
    check(node.state(hash_of(side))->at(paid).balance == Fee(130) * 1'000'000'000, "branch");
    check(choose(node, hashes[100]).at("payloadStatus").at("status") == "VALID", "back");
    check(call(node, "eth_getBalance", {"0x" + std::string(40, 'b'), "latest"}) == "0x174876e800", "balance");
    // A list that can't be read says nothing about the parent. One that can be read is wrong for this block.
    json::array sent;
    const auto parent = hashes[100];
    const auto last = node.header(codec::unhex(call(node, "debug_getRawHeader", {extend(node, parent, 300, "0x1", &sent)}).as_string())).value();
    const auto good = std::string(sent[0].at("blockAccessList").as_string());
    const auto with = [&](const std::string& list, bool known = true) {
        auto h = last;
        if (!known) h.parent.fill(1);
        h.access_hash = codec::keccak(codec::unhex(list));
        auto params = sent;
        auto& payload = params[0].as_object();
        payload["blockAccessList"] = list;
        payload["parentHash"] = text_of(h.parent);
        payload["blockHash"] = text_of(codec::keccak(write_eth_header(h, EthFork::Amsterdam)));
        const auto got = call(node, "engine_newPayloadV5", params);
        return std::pair{got.at("status"), got.at("latestValidHash")};
    };
    check(with(good) == std::pair<json::value, json::value>{"VALID", sent[0].at("blockHash")}, "right list");
    const auto entry = "94" + std::string(40, '1');
    for (const auto& list : {std::string("0x"), std::string("0x80"), std::string("0xc1"), good + "00", good.substr(0, good.size() - 2), "0xd5" + entry, "0xd6d5" + entry,
                             "0xdad9" + entry + "c0c0c0c0", "0xdcdb" + entry + "c0c0c0c0c0c0", "0xdcdb" + entry + "c0c0c1c0c0c0", "0xdddc" + entry + "c0c0c2c101c0c0"})
        for (bool known : {true, false}) check(with(list, known) == std::pair<json::value, json::value>{"INVALID", nullptr}, "unreadable list");
    check(with("0xdbda" + entry + "c0c0c0c0c0") == std::pair<json::value, json::value>{"INVALID", parent}, "wrong list");
    check(with("0xdbda" + entry + "c0c0c0c0c0", false) == std::pair<json::value, json::value>{"SYNCING", nullptr}, "unknown parent");
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
