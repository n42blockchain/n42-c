#include "engine.hpp"
#include <algorithm>
#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/json.hpp>
#include <chrono>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <openssl/sha.h>

namespace n42::cl {
namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
namespace json = boost::json;

static std::string text(Bytes value) {
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out = "0x";
    out.reserve(2 + value.size() * 2);
    for (auto b : value) {
        out += digits[b >> 4];
        out += digits[b & 15];
    }
    return out;
}

// SSZ numbers are little-endian. The API wants the shortest big-endian text.
static std::string quantity(const Value& value) {
    auto out = text(Data(value.bytes.rbegin(), value.bytes.rend()));
    return "0x" + out.substr(std::min(out.find_first_not_of('0', 2), out.size() - 1));
}

static std::string base64url(Bytes value) {
    std::string out(4 * ((value.size() + 2) / 3) + 1, 0);
    out.resize(EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()), value.data(), int(value.size())));
    out.erase(std::min(out.find('='), out.size()));
    std::ranges::replace(out, '+', '-');
    std::ranges::replace(out, '/', '_');
    return out;
}

static Bytes view(std::string_view s) { return {reinterpret_cast<const unsigned char*>(s.data()), s.size()}; }

json::object Execution::call(std::string_view method, json::array params) const {
    using namespace std::chrono;
    const auto now = duration_cast<seconds>(system_clock::now().time_since_epoch()).count();
    auto token = base64url(view(R"({"alg":"HS256","typ":"JWT"})")) + '.' +
                 base64url(view("{\"iat\":" + std::to_string(now) + "}"));
    unsigned char mac[32];
    if (!HMAC(EVP_sha256(), secret.data(), int(secret.size()), view(token).data(), token.size(), mac, nullptr))
        throw std::runtime_error("JWT");
    token += '.' + base64url(mac);

    http::request<http::string_body> request{http::verb::post, "/", 11};
    request.set(http::field::host, "127.0.0.1");
    request.set(http::field::content_type, "application/json");
    request.set(http::field::authorization, "Bearer " + token);
    request.body() = json::serialize(json::object{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method}, {"params", std::move(params)}});
    request.prepare_payload();

    asio::io_context io;
    beast::flat_buffer buffer;
    http::response_parser<http::string_body> response;
    response.body_limit(1 << 20);
    auto done = asio::co_spawn(io, [&]() -> asio::awaitable<void> {
        beast::tcp_stream stream(io);
        stream.expires_after(seconds(8)); // The time that the API gives newPayload.
        co_await stream.async_connect(asio::ip::tcp::endpoint(asio::ip::address_v4::loopback(), port), asio::use_awaitable);
        co_await http::async_write(stream, request, asio::use_awaitable);
        co_await http::async_read(stream, buffer, response, asio::use_awaitable);
    }, asio::use_future);
    io.run();
    done.get();
    if (response.get().result() != http::status::ok)
        throw std::runtime_error("execution client: HTTP " + std::to_string(response.get().result_int()));
    auto answer = json::parse(response.get().body());
    if (const auto* error = answer.as_object().if_contains("error"))
        throw std::runtime_error("execution client: " + json::serialize(*error));
    return std::move(answer.as_object().at("result").as_object());
}

static Execution::Answer read(const json::object& result) {
    using S = Choice::PayloadStatus;
    const std::string_view name = result.at("status").as_string();
    Execution::Answer out{S::syncing, {}};
    if (name == "VALID") out.status = S::valid;
    else if (name == "INVALID") out.status = S::invalid;
    else if (name != "SYNCING" && name != "ACCEPTED") throw std::runtime_error("execution client: unknown status");
    if (const auto* latest = result.if_contains("latestValidHash"); latest && !latest->is_null()) {
        const auto bytes = unhex(latest->as_string());
        if (bytes.size() != 32) throw std::runtime_error("execution client: latestValidHash");
        std::ranges::copy(bytes, out.latest_valid.emplace().begin());
    }
    return out;
}

Execution::Answer Execution::new_payload(const Schema& types, const Value& payload, const Value& commitments,
                                         const Hash& parent_root, const Value& requests) const {
    const auto& p = payload.children;
    constexpr const char* names[]{"parentHash", "feeRecipient", "stateRoot", "receiptsRoot", "logsBloom", "prevRandao",
        "blockNumber", "gasLimit", "gasUsed", "timestamp", "extraData", "baseFeePerGas", "blockHash", "transactions",
        "withdrawals", "blobGasUsed", "excessBlobGas", "blockAccessList", "slotNumber"};
    json::object shown;
    for (size_t i = 0; i < p.size(); ++i) {
        const bool number = (i >= 6 && i <= 9) || i == 11 || i == 15 || i == 16 || i == 18;
        if (i != 13 && i != 14) shown[names[i]] = number ? quantity(p[i]) : text(p[i].bytes);
    }
    auto& transactions = shown["transactions"].emplace_array();
    for (const auto& tx : p[13].children) transactions.push_back(json::string(text(tx.bytes)));
    auto& withdrawals = shown["withdrawals"].emplace_array();
    for (const auto& w : p[14].children)
        withdrawals.push_back(json::object{{"index", quantity(w.children[0])}, {"validatorIndex", quantity(w.children[1])},
                                           {"address", text(w.children[2].bytes)}, {"amount", quantity(w.children[3])}});
    json::array hashes, lists;
    for (const auto& commitment : commitments.children) {
        Hash hash;
        SHA256(commitment.bytes.data(), commitment.bytes.size(), hash.data());
        hash[0] = 1; // EIP-4844
        hashes.push_back(json::string(text(hash)));
    }
    const auto& kinds = types.at("ExecutionRequests").fields;
    for (size_t i = 0; i < kinds.size(); ++i) if (!requests.children[i].children.empty()) {
        Data request{static_cast<unsigned char>(i)}; // EIP-7685
        append(request, encode(*kinds[i], requests.children[i]));
        lists.push_back(json::string(text(request)));
    }
    return read(call(p.size() > 17 ? "engine_newPayloadV5" : "engine_newPayloadV4",
                     {std::move(shown), std::move(hashes), json::string(text(parent_root)), std::move(lists)}));
}

Execution::Answer Execution::forkchoice(const Hash& head, const Hash& safe, const Hash& finalized, bool gloas) const {
    return read(call(gloas ? "engine_forkchoiceUpdatedV4" : "engine_forkchoiceUpdatedV3",
                     {json::object{{"headBlockHash", text(head)}, {"safeBlockHash", text(safe)}, {"finalizedBlockHash", text(finalized)}},
                      nullptr}).at("payloadStatus").as_object());
}
}
