#include "http.hpp"
#include "deep_stack.hpp"
#include <algorithm>
#include <boost/asio.hpp>
#include <boost/asio/experimental/awaitable_operators.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <boost/beast/websocket.hpp>
#include <boost/json.hpp>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <thread>

namespace n42 {
namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using asio::ip::tcp;

struct HttpServer::State {
    std::function<std::string(std::string_view)> answer;
    HttpLimits limits;
    std::function<HttpSession()> session;
    asio::io_context io{1};
    tcp::acceptor acceptor{io};
    size_t connections = 0;
    asio::thread_pool workers{0};
    std::vector<std::jthread> threads; // Of the workers. Their answers may run the EVM.
    std::thread thread;

    State(std::function<std::string(std::string_view)> a, HttpLimits l, std::function<HttpSession()> s)
        : answer(std::move(a)), limits(std::move(l)), session(std::move(s)) {
        for (size_t i = 0; i < limits.threads; ++i)
            threads.emplace_back([this] { on_deep_stack([this] { workers.attach(); }); });
    }
    ~State() {
        io.stop();
        if (thread.joinable()) thread.join();
        workers.stop();
        workers.join();
    }

    asio::awaitable<void> listen();
    asio::awaitable<void> serve(tcp::socket socket);
    asio::awaitable<void> talk(beast::tcp_stream stream, http::request<http::string_body> request);
    http::status judge(const http::request<http::string_body>& request) const;
    bool wants_metrics(const http::request<http::string_body>& request) const {
        return limits.metrics && request.method() == http::verb::get && request.target() == "/metrics" && !beast::websocket::is_upgrade(request);
    }
};

namespace {
bool same(beast::string_view a, beast::string_view b) { return beast::iequals(a, b); }

// Without the port, and without the brackets of an IPv6 address.
std::string host_name(std::string_view host) {
    if (host.starts_with('[')) return std::string(host.substr(1, host.find(']') - 1));
    return std::string(host.substr(0, host.find(':')));
}

// Empty unless it is base64url without padding.
std::string base64url(std::string text) {
    if (text.empty() || text.size() % 4 == 1 || text.find_first_of("+/=") != text.npos) return {};
    std::ranges::replace(text, '-', '+');
    std::ranges::replace(text, '_', '/');
    const auto missing = (4 - text.size() % 4) % 4;
    text.append(missing, '=');
    std::string out(text.size() / 4 * 3, 0);
    if (EVP_DecodeBlock(reinterpret_cast<unsigned char*>(out.data()), reinterpret_cast<const unsigned char*>(text.data()), int(text.size())) < 0) return {};
    out.resize(out.size() - missing);
    return out;
}

bool authorized(std::string_view field, const std::array<unsigned char, 32>& secret) {
    constexpr std::string_view scheme = "Bearer ";
    if (!field.starts_with(scheme)) return false;
    field.remove_prefix(scheme.size());
    const auto first = field.find('.'), last = field.rfind('.');
    if (first == last) return false; // Also when there is none.
    const auto mac = base64url(std::string(field.substr(last + 1)));
    unsigned char right[32];
    if (mac.size() != sizeof right || !HMAC(EVP_sha256(), secret.data(), int(secret.size()), reinterpret_cast<const unsigned char*>(field.data()), last, right, nullptr) ||
        CRYPTO_memcmp(mac.data(), right, sizeof right)) return false;
    boost::system::error_code failure;
    const auto head = boost::json::parse(base64url(std::string(field.substr(0, first))), failure);
    if (failure) return false;
    const auto claims = boost::json::parse(base64url(std::string(field.substr(first + 1, last - first - 1))), failure);
    if (failure || !head.is_object() || !claims.is_object()) return false;
    const auto* kind = head.get_object().if_contains("alg");
    const auto* issued = claims.get_object().if_contains("iat");
    if (!kind || *kind != "HS256" || !issued) return false;
    const auto time = issued->to_number<int64_t>(failure);
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    return !failure && time >= now - 60 && time <= now + 60;
}
}

// Everything that the header alone tells.
http::status HttpServer::State::judge(const http::request<http::string_body>& request) const {
    const bool upgrade = session && beast::websocket::is_upgrade(request), measured = wants_metrics(request);
    if (!upgrade && !measured && request.method() != http::verb::post) return http::status::method_not_allowed;
    if (request.count(http::field::host)) {
        const auto name = host_name(request[http::field::host]);
        boost::system::error_code failure;
        asio::ip::make_address(name, failure);
        if (failure && std::ranges::none_of(limits.hosts, [&](const auto& host) { return same(host, name); }))
            return http::status::forbidden;
    }
    if (limits.secret && (request.count(http::field::authorization) != 1 || !authorized(request[http::field::authorization], *limits.secret)))
        return http::status::unauthorized;
    // Browsers let any page open a WebSocket, but name the page's origin.
    if (upgrade) return request.count(http::field::origin) ? http::status::forbidden : http::status::ok;
    if (measured) return http::status::ok;
    // Browsers send this type to another origin only after a check that is never answered here.
    const std::string_view type = request[http::field::content_type];
    if (!same(beast::string_view(type.substr(0, type.find_first_of("; \t"))), "application/json"))
        return http::status::unsupported_media_type;
    return http::status::ok;
}

asio::awaitable<void> HttpServer::State::talk(beast::tcp_stream stream, http::request<http::string_body> request) {
    using namespace asio::experimental::awaitable_operators;
    stream.expires_never(); // The WebSocket has its own limits.
    beast::websocket::stream<beast::tcp_stream> socket(std::move(stream));
    // Beast would also send pings to a caller that only listens, and Blockscout's client fails at any ping.
    socket.set_option(beast::websocket::stream_base::timeout{limits.read, beast::websocket::stream_base::none(), false});
    socket.read_message_max(limits.body);
    socket.text(true);
    boost::system::error_code failure;
    co_await socket.async_accept(request, asio::redirect_error(asio::use_awaitable, failure));
    if (failure) co_return;

    auto caller = session();
    // One request waits here while the last one is answered. The next stays unread.
    std::string waiting;
    bool full = false, open = true;
    asio::steady_timer came(io), taken(io), look(io);
    // When the message being written has to be gone, and when a caller that got a ping has to be heard.
    using Clock = std::chrono::steady_clock;
    constexpr auto never = Clock::time_point::max();
    auto written = never, heard = never;
    socket.control_callback([&](beast::websocket::frame_type, beast::string_view) { heard = never; });
    auto end = [&] {
        open = false;
        socket.next_layer().close();
        came.cancel();
        taken.cancel();
        look.cancel();
    };
    auto read = [&]() -> asio::awaitable<void> {
        boost::system::error_code wrong;
        auto wait = asio::redirect_error(asio::use_awaitable, wrong);
        for (beast::flat_buffer buffer; open;) {
            co_await socket.async_read(buffer, wait);
            if (wrong) break;
            heard = never;
            while (open && full) {
                taken.expires_at(asio::steady_timer::time_point::max());
                co_await taken.async_wait(wait);
            }
            waiting = beast::buffers_to_string(buffer.data());
            buffer.consume(buffer.size());
            full = true;
            came.cancel();
        }
        end();
    };
    auto write = [&]() -> asio::awaitable<void> {
        boost::system::error_code wrong;
        auto wait = asio::redirect_error(asio::use_awaitable, wrong);
        auto sent = Clock::now();
        while (open) {
            std::vector<std::string> messages;
            bool failed = false;
            const bool asked = full;
            const auto request = std::move(waiting);
            full = false;
            taken.cancel();
            co_await asio::co_spawn(workers, [&]() -> asio::awaitable<void> {
                try {
                    if (asked) messages.push_back(caller.answer(request));
                    // Also after an answer, so a caller that always asks still gets them.
                    for (auto& message : caller.news()) messages.push_back(std::move(message));
                } catch (const std::exception&) {
                    failed = true;
                }
                co_return;
            }, asio::use_awaitable);
            if (failed) break;
            const bool ping = messages.empty() && heard == never && Clock::now() >= sent + limits.write;
            if (ping) sent = Clock::now(), heard = sent + limits.write;
            if (ping && open) co_await socket.async_ping({}, wait);
            for (const auto& message : messages) {
                written = Clock::now() + limits.write;
                if (open && !wrong) co_await socket.async_write(asio::buffer(message), wait);
                sent = Clock::now();
            }
            written = never;
            if (wrong) break;
            if (open && !full && messages.empty()) {
                came.expires_after(limits.news);
                co_await came.async_wait(wait);
                wrong = {};
            }
        }
        end();
    };
    auto watch = [&]() -> asio::awaitable<void> {
        boost::system::error_code wrong;
        while (open && Clock::now() < std::min(written, heard)) {
            look.expires_after(limits.news);
            co_await look.async_wait(asio::redirect_error(asio::use_awaitable, wrong));
        }
        end();
    };
    co_await (read() && write() && watch());
}

asio::awaitable<void> HttpServer::State::serve(tcp::socket socket) {
    struct Place {
        size_t& count;
        explicit Place(size_t& n) : count(n) { ++count; }
        ~Place() { --count; }
    } place(connections);
    beast::tcp_stream stream(std::move(socket));
    beast::flat_buffer buffer;
    boost::system::error_code failure;
    auto wait = asio::redirect_error(asio::use_awaitable, failure);
    for (bool more = true; more;) {
        http::request_parser<http::string_body> parser;
        parser.header_limit(static_cast<uint32_t>(limits.header));
        parser.body_limit(limits.body);
        stream.expires_after(limits.read);
        co_await http::async_read_header(stream, buffer, parser, wait);
        auto status = failure ? http::status::ok : judge(parser.get());
        if (!failure && status == http::status::ok) co_await http::async_read(stream, buffer, parser, wait);
        if (failure == http::error::body_limit) status = http::status::payload_too_large;
        else if (failure == http::error::header_limit) status = http::status::request_header_fields_too_large;
        else if (failure) co_return;

        const bool measured = wants_metrics(parser.get());
        if (status == http::status::ok && !measured && parser.get().method() != http::verb::post)
            co_return co_await talk(std::move(stream), parser.release());

        http::response<http::string_body> response(status, parser.get().version());
        if (status == http::status::ok && measured) response.body() = limits.metrics();
        else if (status == http::status::ok) {
            // The answer may take long, so the other connections go on meanwhile.
            co_await asio::co_spawn(workers, [&]() -> asio::awaitable<void> {
                try {
                    response.body() = answer(parser.get().body());
                } catch (const std::exception&) {
                    response.result(http::status::internal_server_error);
                    response.body().clear();
                }
                co_return;
            }, asio::use_awaitable);
        }
        more = status == http::status::ok && parser.keep_alive();
        if (response.result() == http::status::ok) response.set(http::field::content_type, measured ? "text/plain; version=0.0.4" : "application/json");
        if (status == http::status::method_not_allowed) response.set(http::field::allow, "POST");
        response.keep_alive(more);
        response.prepare_payload();
        stream.expires_after(limits.write);
        co_await http::async_write(stream, response, wait);
        if (failure) co_return;
    }
    // A close with unread bytes could destroy the answer on its way, so read on until the caller closes.
    stream.socket().shutdown(tcp::socket::shutdown_send, failure);
    stream.expires_after(limits.read);
    for (char rest[4096]; !failure;) co_await stream.async_read_some(asio::buffer(rest), wait);
}

asio::awaitable<void> HttpServer::State::listen() {
    boost::system::error_code failure;
    for (;;) {
        auto socket = co_await acceptor.async_accept(asio::redirect_error(asio::use_awaitable, failure));
        if (failure) { // Such as too many open files.
            asio::steady_timer pause(io, std::chrono::milliseconds(100));
            co_await pause.async_wait(asio::use_awaitable);
        } else if (connections < limits.connections) {
            // Memory can run out for one connection alone.
            try { asio::co_spawn(io, serve(std::move(socket)), [](std::exception_ptr) {}); } catch (const std::bad_alloc&) {}
        }
    }
}

HttpServer::HttpServer(std::function<std::string(std::string_view)> answer, uint16_t port,
                       const std::string& address, HttpLimits limits, std::function<HttpSession()> session)
    : state(std::make_unique<State>(std::move(answer), std::move(limits), std::move(session))) {
    const tcp::endpoint end(asio::ip::make_address(address), port);
    state->acceptor.open(end.protocol());
    state->acceptor.set_option(tcp::acceptor::reuse_address(true));
    state->acceptor.bind(end);
    state->acceptor.listen();
    asio::co_spawn(state->io, state->listen(), asio::detached);
    state->thread = std::thread([this] { state->io.run(); });
}

HttpServer::~HttpServer() = default;
uint16_t HttpServer::port() const { return state->acceptor.local_endpoint().port(); }
}
