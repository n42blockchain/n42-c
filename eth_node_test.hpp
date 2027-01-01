#pragma once
#include "eth_engine.hpp"
#include "eth_genesis.hpp"
#include "transaction.hpp"
#include <algorithm>
#include <stdexcept>

// A small Amsterdam network whose blocks a node builds itself.
using namespace n42;
namespace json = boost::json;

inline void check(bool ok, const char* what) {
    if (!ok) throw std::runtime_error(what);
}

inline json::value call(EthEngine& node, std::string_view method, json::array params) {
    const auto got = json::parse(node.answer(json::serialize(json::object{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", std::move(params)}})));
    if (!got.as_object().contains("result")) throw std::runtime_error(json::serialize(got));
    return got.at("result");
}

inline const std::string zero = "0x" + std::string(64, '0');

inline json::value choose(EthEngine& node, const json::value& head, json::value attributes = nullptr) {
    return call(node, "engine_forkchoiceUpdatedV4", {{{"headBlockHash", head}, {"safeBlockHash", zero}, {"finalizedBlockHash", zero}}, std::move(attributes)});
}

// A block of the node on that parent, which pays the amount to one account. It becomes the head.
// `sent` gets the parameters of its payload.
inline json::value extend(EthEngine& node, const json::value& parent, unsigned time, std::string_view amount, json::array* sent = nullptr) {
    const auto id = choose(node, parent, {{"timestamp", "0x" + Fee(time).str(0, std::ios::hex)}, {"prevRandao", zero},
        {"suggestedFeeRecipient", "0x" + std::string(40, '1')}, {"parentBeaconBlockRoot", zero}, {"slotNumber", "0x" + Fee(time).str(0, std::ios::hex)},
        {"targetGasLimit", "0x1c9c380"}, {"withdrawals", {{{"index", "0x0"}, {"validatorIndex", "0x0"}, {"address", "0x" + std::string(40, 'b')}, {"amount", amount}}}}}).at("payloadId");
    const auto built = call(node, "engine_getPayloadV6", {id});
    const auto& payload = built.at("executionPayload");
    const json::array params{payload, json::array{}, zero, built.at("executionRequests")};
    if (sent) *sent = params;
    check(call(node, "engine_newPayloadV5", params).at("status") == "VALID", "payload");
    check(choose(node, payload.at("blockHash")).at("payloadStatus").at("status") == "VALID", "head");
    return payload.at("blockHash");
}

inline codec::Hash hash_of(const json::value& text) {
    codec::Hash out;
    std::ranges::copy(codec::unhex(text.as_string()), out.begin());
    return out;
}

// Creates a contract with so many zero bytes of code. Whoever the signature belongs to sends it.
inline codec::Data creation(size_t size) {
    codec::Data fields;
    for (uint64_t n : {1, 0, 1, 2'000'000'000, 2'000'000}) codec::append(fields, codec::rlp(n));
    codec::append(fields, codec::rlp(codec::Data{}));
    codec::append(fields, codec::rlp(uint64_t(0)));
    codec::append(fields, codec::rlp(codec::Data(size)));
    codec::append(fields, codec::list(codec::Bytes{}));
    for (uint64_t n : {0, 1, 1}) codec::append(fields, codec::rlp(n));
    codec::Data out{2};
    codec::append(out, codec::list(fields));
    return out;
}

inline std::string text_of(codec::Bytes raw) {
    std::string out = "0x";
    for (auto byte : raw) out += "0123456789abcdef"[byte >> 4], out += "0123456789abcdef"[byte & 15];
    return out;
}

inline std::string sender_of(codec::Bytes raw) { return text_of(recover_sender(decode_transaction(raw, 1, INT64_MAX).value()).value()); }

inline EthGenesis small_genesis(uint64_t chain = 1) {
    const json::object stop{{"code", "0x00"}};
    return read_eth_genesis(json::object{{"config", {{"chainId", chain}, {"amsterdamTime", 0},
        {"blobSchedule", {{"amsterdam", {{"target", 6}, {"max", 9}, {"baseFeeUpdateFraction", 5007716}}}}}}}, {"gasLimit", "0x1c9c380"},
        // The contracts that every block calls at its end.
        {"alloc", {{"00000961ef480eb55e80d19ad83579a64c007002", stop}, {"0000bbddc7ce488642fb579f8b00f3a590007251", stop},
                   {"0000bff46984e3725691fa540a8c7589300d8282", stop}, {"000064d678505ad48f8ccb093bc65613800e8282", stop},
                   {sender_of(creation(8)).substr(2), json::object{{"balance", "0xde0b6b3a7640000"}}},
                   {sender_of(creation(9)).substr(2), json::object{{"balance", "0xde0b6b3a7640000"}}}}}});
}

inline json::value root_of(const EthGenesis& genesis) {
    std::string root = "0x";
    for (auto byte : genesis.header.hash) root += "0123456789abcdef"[byte >> 4], root += "0123456789abcdef"[byte & 15];
    return json::value(root);
}

inline std::unique_ptr<EthEngine> small_node(uint64_t chain = 1) {
    auto genesis = small_genesis(chain);
    return std::make_unique<EthEngine>(std::move(genesis.accounts), genesis.header, genesis.chain, std::move(genesis.blobs), genesis.raw);
}
