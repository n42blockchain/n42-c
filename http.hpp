#pragma once
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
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
    // Host names that a request may give, besides any address. Others may be a web page's, rebound to this machine.
    std::vector<std::string> hosts{"localhost"};
};

// Takes JSON text by HTTP POST and returns what `answer` makes of it. Several threads call `answer` at once.
class HttpServer {
    struct State;
    std::unique_ptr<State> state;

public:
    // Port 0 takes a free one. Throws std::exception when it cannot listen.
    HttpServer(std::function<std::string(std::string_view)> answer, uint16_t port,
               const std::string& address = "127.0.0.1", HttpLimits limits = {});
    ~HttpServer(); // Waits for the answers being made and drops all connections.
    uint16_t port() const;
};
}
