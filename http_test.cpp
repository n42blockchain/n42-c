#include "http.hpp"
#include <arpa/inet.h>
#include <atomic>
#include <iostream>
#include <memory>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace n42;
using namespace std::chrono_literals;

#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (0)

struct Client {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    bool open;
    explicit Client(uint16_t port, const char* address = "127.0.0.1") {
        timeval limit{10, 0};
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
        sockaddr_in to{};
        to.sin_family = AF_INET;
        to.sin_port = htons(port);
        inet_pton(AF_INET, address, &to.sin_addr);
        open = !connect(fd, reinterpret_cast<sockaddr*>(&to), sizeof to);
    }
    ~Client() { close(fd); }
    Client(const Client&) = delete;
    void write(std::string_view text) const {
        while (!text.empty()) {
            const auto n = send(fd, text.data(), text.size(), MSG_NOSIGNAL);
            if (n <= 0) return;
            text.remove_prefix(n);
        }
    }
    // Until the server closes, or until `size` bytes are here.
    std::string read(size_t size = SIZE_MAX) const {
        std::string out;
        char part[4096];
        while (out.size() < size)
            if (const auto n = recv(fd, part, sizeof part, 0); n > 0) out.append(part, n);
            else break;
        return out;
    }
};

static std::string post(std::string_view body, std::string_view fields = "Content-Type: application/json\r\n",
                        std::string_view host = "127.0.0.1:8545", std::string_view method = "POST") {
    return std::string(method) + " / HTTP/1.1\r\nHost: " + std::string(host) + "\r\n" + std::string(fields) +
           "Content-Length: " + std::to_string(body.size()) + "\r\n\r\n" + std::string(body);
}
static const std::string closing = "Content-Type: application/json\r\nConnection: close\r\n";

int main() {
    HttpLimits limits;
    limits.connections = 8;
    limits.threads = 2;
    limits.header = 1024;
    limits.body = 1000;
    limits.read = limits.write = 700ms;
    std::atomic_int started = 0;
    const auto answer = [&](std::string_view body) -> std::string {
        if (body == "throw") throw std::runtime_error("no");
        if (body == "large") return std::string(64 << 20, 'x');
        if (body == "slow") {
            ++started;
            std::this_thread::sleep_for(300ms);
        }
        return "<" + std::string(body) + ">";
    };
    HttpServer server(answer, 0, "127.0.0.1", limits);
    const auto port = server.port();
    auto ask = [&](const std::string& request) {
        Client client(port);
        client.write(request);
        return client.read();
    };
    auto status = [&](const std::string& request) {
        const auto text = ask(request);
        return text.starts_with("HTTP/1.1 ") ? std::stoi(text.substr(9, 3)) : 0;
    };

    const auto good = ask(post("{}", closing));
    CHECK(good.starts_with("HTTP/1.1 200 ") && good.ends_with("\r\n\r\n<{}>"));
    CHECK(good.find("Content-Type: application/json\r\n") != good.npos);
    {
        // One connection serves several requests, also when they come together.
        Client client(port);
        client.write(post("1") + post("2"));
        const auto one = client.read(good.size() - 25);
        client.write(post("3", closing));
        const auto all = one + client.read();
        CHECK(all.find("<1>") < all.find("<2>") && all.find("<2>") < all.find("<3>") && all.ends_with("<3>"));
    }
    // What a web page could send here without asking is refused, and nothing allows it to ask or to read.
    CHECK(status(post("", closing, "localhost", "GET")) == 405 && status(post("", closing, "localhost", "OPTIONS")) == 405);
    CHECK(status(post("{}", "")) == 415 && status(post("{}", "Content-Type: text/plain\r\n")) == 415);
    CHECK(status(post("{}", "Content-Type: application/jsonx\r\n")) == 415);
    CHECK(status(post("{}", "Content-Type: Application/JSON; charset=utf-8\r\nConnection: close\r\n")) == 200);
    CHECK(ask(post("{}", closing + "Origin: http://example.org\r\n")).find("Access-Control") == std::string::npos);
    CHECK(status(post("{}", closing, "example.org:8545")) == 403 && status(post("{}", closing, "localhost.example.org")) == 403);
    CHECK(status(post("{}", closing, "LOCALHOST:1")) == 200 && status(post("{}", closing, "[::1]:8545")) == 200);

    CHECK(status(post(std::string(1000, 'x'), closing)) == 200 && status(post(std::string(1001, 'x'), closing)) == 413);
    CHECK(status(post(std::string(1 << 20, 'x'), closing)) == 413);
    CHECK(status("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n3e9\r\n" +
                 std::string(1001, 'x') + "\r\n0\r\n\r\n") == 413);
    CHECK(status(post("{}", closing + "X: " + std::string(1024, 'x') + "\r\n")) == 431);
    CHECK(status(post("throw", closing)) == 500 && status("nonsense\r\n\r\n") == 0);

    auto since = [](auto start) { return std::chrono::steady_clock::now() - start; };
    {
        // Slow callers lose their own connections in time and cost the others nothing.
        const auto start = std::chrono::steady_clock::now();
        Client header(port), body(port), reader(port);
        header.write("POST / HTTP/1.1\r\n");
        body.write(post("{}", closing).substr(0, 90));
        reader.write(post("large", closing));
        CHECK(status(post("{}", closing)) == 200 && since(start) < 600ms);
        CHECK(header.read().empty() && body.read().empty() && since(start) > 600ms && since(start) < 5s);
        std::this_thread::sleep_for(300ms);
        const auto part = reader.read();
        CHECK(!part.empty() && part.size() < 64 << 20);
    }
    {
        // While one answer is made, others go on.
        Client slow(port);
        slow.write(post("slow", closing));
        while (!started) std::this_thread::sleep_for(1ms);
        const auto start = std::chrono::steady_clock::now();
        CHECK(status(post("{}", closing)) == 200 && since(start) < 250ms);
        CHECK(slow.read().ends_with("<slow>"));
    }
    {
        std::this_thread::sleep_for(100ms); // Until the server has seen the last ones go.
        std::vector<std::unique_ptr<Client>> all;
        while (all.size() < limits.connections) all.push_back(std::make_unique<Client>(port));
        std::this_thread::sleep_for(100ms);
        CHECK(status(post("{}", closing)) == 0);
        for (const auto& client : all) CHECK(client->read().empty());
        CHECK(status(post("{}", closing)) == 200);
    }
    bool refused = false;
    try {
        HttpServer second(answer, port);
    } catch (const std::exception&) {
        refused = true;
    }
    CHECK(refused);
    {
        // Ending with callers at every stage.
        HttpServer ending(answer, 0);
        CHECK(!Client(ending.port(), "127.0.0.2").open);
        Client idle(ending.port()), busy(ending.port()), reader(ending.port());
        started = 0;
        busy.write(post("slow"));
        reader.write(post("large"));
        while (!started) std::this_thread::sleep_for(1ms);
    }
}
