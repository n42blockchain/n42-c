#include "http.hpp"
#include <algorithm>
#include <boost/asio.hpp>
#include <boost/beast/core.hpp>
#include <boost/beast/http.hpp>
#include <thread>

namespace n42 {
namespace asio = boost::asio;
namespace beast = boost::beast;
namespace http = beast::http;
using asio::ip::tcp;

struct HttpServer::State {
    std::function<std::string(std::string_view)> answer;
    HttpLimits limits;
    asio::io_context io{1};
    tcp::acceptor acceptor{io};
    size_t connections = 0;
    asio::thread_pool workers;
    std::thread thread;

    State(std::function<std::string(std::string_view)> a, HttpLimits l)
        : answer(std::move(a)), limits(std::move(l)), workers(limits.threads) {}
    ~State() {
        io.stop();
        if (thread.joinable()) thread.join();
        workers.stop();
        workers.join();
    }

    asio::awaitable<void> listen();
    asio::awaitable<void> serve(tcp::socket socket);
    http::status judge(const http::request<http::string_body>& request) const;
};

namespace {
bool same(beast::string_view a, beast::string_view b) { return beast::iequals(a, b); }

// Without the port, and without the brackets of an IPv6 address.
std::string host_name(std::string_view host) {
    if (host.starts_with('[')) return std::string(host.substr(1, host.find(']') - 1));
    return std::string(host.substr(0, host.find(':')));
}
}

// Everything that the header alone tells.
http::status HttpServer::State::judge(const http::request<http::string_body>& request) const {
    if (request.method() != http::verb::post) return http::status::method_not_allowed;
    if (request.count(http::field::host)) {
        const auto name = host_name(request[http::field::host]);
        boost::system::error_code failure;
        asio::ip::make_address(name, failure);
        if (failure && std::ranges::none_of(limits.hosts, [&](const auto& host) { return same(host, name); }))
            return http::status::forbidden;
    }
    // Browsers send this type to another origin only after a check that is never answered here.
    const std::string_view type = request[http::field::content_type];
    if (!same(beast::string_view(type.substr(0, type.find_first_of("; \t"))), "application/json"))
        return http::status::unsupported_media_type;
    return http::status::ok;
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
    const auto wait = asio::redirect_error(asio::use_awaitable, failure);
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

        http::response<http::string_body> response(status, parser.get().version());
        if (status == http::status::ok) {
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
        if (response.result() == http::status::ok) response.set(http::field::content_type, "application/json");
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
            asio::co_spawn(io, serve(std::move(socket)), [](std::exception_ptr) {});
        }
    }
}

HttpServer::HttpServer(std::function<std::string(std::string_view)> answer, uint16_t port,
                       const std::string& address, HttpLimits limits)
    : state(std::make_unique<State>(std::move(answer), std::move(limits))) {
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
