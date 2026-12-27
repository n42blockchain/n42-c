#include "eth_engine.hpp"
#include "eth_genesis.hpp"
#include <algorithm>
#include <iostream>
#include <stdexcept>

using namespace n42;
namespace json = boost::json;

static void check(bool ok, const char* what) {
    if (!ok) throw std::runtime_error(what);
}

static json::value call(EthEngine& node, std::string_view method, json::array params) {
    const auto got = json::parse(node.answer(json::serialize(json::object{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", std::move(params)}})));
    if (!got.as_object().contains("result")) throw std::runtime_error(json::serialize(got));
    return got.at("result");
}

static const std::string zero = "0x" + std::string(64, '0');

static json::value choose(EthEngine& node, const json::value& head, json::value attributes = nullptr) {
    return call(node, "engine_forkchoiceUpdatedV4", {{{"headBlockHash", head}, {"safeBlockHash", zero}, {"finalizedBlockHash", zero}}, std::move(attributes)});
}

// A block of the node on that parent, which pays the amount to one account. It becomes the head.
static json::value extend(EthEngine& node, const json::value& parent, unsigned time, std::string_view amount) {
    const auto id = choose(node, parent, {{"timestamp", "0x" + Fee(time).str(0, std::ios::hex)}, {"prevRandao", zero},
        {"suggestedFeeRecipient", "0x" + std::string(40, '1')}, {"parentBeaconBlockRoot", zero}, {"slotNumber", "0x" + Fee(time).str(0, std::ios::hex)},
        {"targetGasLimit", "0x1c9c380"}, {"withdrawals", {{{"index", "0x0"}, {"validatorIndex", "0x0"}, {"address", "0x" + std::string(40, 'b')}, {"amount", amount}}}}}).at("payloadId");
    const auto built = call(node, "engine_getPayloadV6", {id});
    const auto& payload = built.at("executionPayload");
    check(call(node, "engine_newPayloadV5", {payload, json::array{}, zero, built.at("executionRequests")}).at("status") == "VALID", "payload");
    check(choose(node, payload.at("blockHash")).at("payloadStatus").at("status") == "VALID", "head");
    return payload.at("blockHash");
}

static codec::Hash hash_of(const json::value& text) {
    codec::Hash out;
    std::ranges::copy(codec::unhex(text.as_string()), out.begin());
    return out;
}

int main() try {
    const json::object stop{{"code", "0x00"}};
    auto genesis = read_eth_genesis(json::object{{"config", {{"chainId", 1}, {"amsterdamTime", 0},
        {"blobSchedule", {{"amsterdam", {{"target", 6}, {"max", 9}, {"baseFeeUpdateFraction", 5007716}}}}}}}, {"gasLimit", "0x1c9c380"},
        // The contracts that every block calls at its end.
        {"alloc", {{"00000961ef480eb55e80d19ad83579a64c007002", stop}, {"0000bbddc7ce488642fb579f8b00f3a590007251", stop},
                   {"0000bff46984e3725691fa540a8c7589300d8282", stop}, {"000064d678505ad48f8ccb093bc65613800e8282", stop}}}});
    std::string root = "0x";
    for (auto byte : genesis.header.hash) root += "0123456789abcdef"[byte >> 4], root += "0123456789abcdef"[byte & 15];
    EthEngine node(std::move(genesis.accounts), genesis.header, genesis.chain, std::move(genesis.blobs));

    std::vector<json::value> hashes{json::value(root)};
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
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
