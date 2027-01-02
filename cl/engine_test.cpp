#include "engine.hpp"
#include "../http.hpp"
#include <boost/json.hpp>
#include <iostream>
#include <openssl/sha.h>

using namespace n42::cl;
namespace json = boost::json;
#define CHECK(x) do { if (!(x)) { std::cerr << __LINE__ << ": " #x "\n"; return 1; } } while (0)

// The smallest value of a type.
static Value zero(const Type& t) {
    if (t.kind == container) {
        Value out;
        for (auto* f : t.fields) out.children.push_back(zero(*f));
        return out;
    }
    return t.fixed ? decode(t, Data(t.fixed)) : Value{};
}

int main() try {
    n42::HttpLimits limits;
    limits.secret.emplace().fill(7);
    json::value asked;
    std::string reply;
    n42::HttpServer server([&](std::string_view text) { asked = json::parse(text); return reply; }, 0, "127.0.0.1", limits);
    const Execution engine(server.port(), *limits.secret);
    using S = Choice::PayloadStatus;
    const auto answer = [](std::string status) { return R"({"jsonrpc":"2.0","id":1,"result":)" + status + "}"; };
    const auto throws = [](auto&& f) { try { f(); return false; } catch (const std::exception&) { return true; } };
    const std::string zeros = "0x" + std::string(64, '0');
    const std::string ones = "0x" + std::string(64, '1');

    for (bool gloas : {false, true}) {
        const auto types = schema(true, gloas);
        auto payload = zero(types.at("ExecutionPayload"));
        auto& p = payload.children;
        p[6].bytes = {0x34, 0x12, 0, 0, 0, 0, 0, 0};
        p[11].bytes[1] = 1;
        p[13].children.push_back({{2, 0xab}, {}});
        auto paid = zero(types.at("Withdrawal"));
        paid.children[3].bytes[0] = 9;
        p[14].children.push_back(paid);
        if (gloas) p[17].bytes = {0xc0};
        auto requests = zero(types.at("ExecutionRequests"));
        requests.children[1].children.push_back(zero(types.at("WithdrawalRequest")));
        Value commitments;
        commitments.children.push_back({Data(48, 5), {}});
        Hash parent{};
        parent.fill(0x11);

        reply = answer(R"({"status":"VALID","latestValidHash":")" + ones + R"(","validationError":null})");
        auto got = engine.new_payload(types, payload, commitments, parent, requests);
        CHECK(got.status == S::valid && got.latest_valid == parent);
        const auto& call = asked.as_object();
        CHECK(call.at("method") == (gloas ? "engine_newPayloadV5" : "engine_newPayloadV4"));
        const auto& params = call.at("params").as_array();
        CHECK(params.size() == 4);
        const auto& shown = params[0].as_object();
        CHECK(shown.size() == (gloas ? 19 : 17));
        CHECK(shown.at("blockNumber") == "0x1234" && shown.at("gasUsed") == "0x0" && shown.at("baseFeePerGas") == "0x100");
        CHECK(shown.at("blockHash") == zeros.c_str() && shown.at("extraData") == "0x");
        CHECK(shown.at("transactions").as_array() == json::array{"0x02ab"});
        CHECK(shown.at("withdrawals").at(0).at("amount") == "0x9" && shown.at("withdrawals").at(0).at("index") == "0x0");
        CHECK(!gloas || (shown.at("blockAccessList") == "0xc0" && shown.at("slotNumber") == "0x0"));
        unsigned char hash[32];
        const Data commitment(48, 5);
        SHA256(commitment.data(), commitment.size(), hash);
        hash[0] = 1;
        const auto named = unhex(params[1].at(0).as_string());
        CHECK(params[1].as_array().size() == 1 && std::ranges::equal(named, hash));
        CHECK(params[2] == ones.c_str());
        // Only the list that isn't empty, with its type in front: 20 + 48 + 8 bytes.
        CHECK(params[3].as_array().size() == 1 && params[3].at(0).as_string().size() == 2 + 2 * 77 && params[3].at(0).as_string().starts_with("0x01"));

        reply = answer(R"({"payloadStatus":{"status":"SYNCING","latestValidHash":null},"payloadId":null})");
        got = engine.forkchoice(parent, {}, {}, gloas);
        CHECK(got.status == S::syncing && !got.latest_valid);
        CHECK(asked.at("method") == (gloas ? "engine_forkchoiceUpdatedV4" : "engine_forkchoiceUpdatedV3"));
        CHECK(asked.at("params").at(0).at("headBlockHash") == ones.c_str() && asked.at("params").at(0).at("safeBlockHash") == zeros.c_str());
        CHECK(asked.at("params").at(1).is_null());

        reply = answer(R"({"status":"INVALID","latestValidHash":")" + zeros + "\"}");
        got = engine.new_payload(types, payload, commitments, parent, requests);
        CHECK(got.status == S::invalid && got.latest_valid == Hash{});
        // None of these says anything about the payload.
        for (auto bad : {answer(R"({"status":"GOOD"})"), answer(R"({"status":"VALID","latestValidHash":"0x12"})"),
                         std::string(R"({"jsonrpc":"2.0","id":1,"error":{"code":-38005,"message":"Unsupported fork"}})"), std::string("no")}) {
            reply = bad;
            CHECK(throws([&] { engine.new_payload(types, payload, commitments, parent, requests); }));
        }
    }
    auto other = *limits.secret;
    other[0] ^= 1;
    reply = answer(R"({"payloadStatus":{"status":"VALID"}})");
    CHECK(throws([&] { Execution(server.port(), other).forkchoice({}, {}, {}, false); }));
    CHECK(engine.forkchoice({}, {}, {}, false).status == S::valid);
    std::cout << "engine ok\n";
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
