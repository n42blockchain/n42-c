#pragma once
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace n42 {
struct HttpLimits {
    size_t connections = 64;
    unsigned threads = 4; // That answer requests.
    size_t header = 8 << 10, body = 2 << 20;
    // For one whole request, with the wait for it, and for one whole answer.
    std::chrono::milliseconds read{10'000}, write{30'000};
    std::chrono::milliseconds news{200}; // Between two looks for messages to send on a WebSocket.
    // Host names that a request may give, besides any address. Others may be a web page's, rebound to this machine.
    std::vector<std::string> hosts{"localhost"};
    // With it, each request needs a token of the Engine API: JWT, HS256, issued within a minute of now.
    std::optional<std::array<unsigned char, 32>> secret;
    // With it, GET /metrics gets this text. It is called on the thread of all connections, so it must not wait.
    std::function<std::string()> metrics;
};

// One WebSocket connection. Its functions are not called at once, but from several threads.
struct HttpSession {
    std::function<std::string(std::string_view)> answer;
    // Messages to send unasked, or none for now. The connection ends when either function throws.
    std::function<std::vector<std::string>()> news;
};

// Takes JSON text by HTTP POST and returns what `answer` makes of it. Several threads call `answer` at once.
class HttpServer {
    struct State;
    std::unique_ptr<State> state;

public:
    // Port 0 takes a free one. Throws std::exception when it cannot listen.
    HttpServer(std::function<std::string(std::string_view)> answer, uint16_t port,
               const std::string& address = "127.0.0.1", HttpLimits limits = {},
               std::function<HttpSession()> session = {}); // With it, WebSockets are taken on the same port.
    ~HttpServer(); // Waits for the answers being made and drops all connections.
    uint16_t port() const;
};
}
