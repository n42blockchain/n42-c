#include "http.hpp"
#include "rpc.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <iostream>
#include <memory>
#include <openssl/evp.h>
#include <openssl/hmac.h>
#include <set>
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
            if (const auto n = recv(fd, part, std::min(sizeof part, size - out.size()), 0); n > 0) out.append(part, n);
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

static const std::string upgrade = "GET / HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                   "Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n";
// Masked with zeros, so the text stays readable.
static std::string frame(std::string_view text, unsigned char kind = 0x81) {
    std::string out{char(kind)};
    if (text.size() < 126) out += char(0x80 | text.size());
    else out += {char(0x80 | 126), char(text.size() >> 8), char(text.size())};
    return out + std::string(4, '\0') + std::string(text);
}

static std::string base64url(std::string_view text) {
    std::string out(4 * ((text.size() + 2) / 3) + 1, 0);
    out.resize(EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()), reinterpret_cast<const unsigned char*>(text.data()), int(text.size())));
    std::ranges::replace(out, '+', '-');
    std::ranges::replace(out, '/', '_');
    return out.substr(0, out.find('='));
}

static std::string token(std::string_view claims, std::string_view key, std::string_view head = R"({"alg":"HS256","typ":"JWT"})") {
    const auto text = base64url(head) + "." + base64url(claims);
    std::string mac(32, 0);
    HMAC(EVP_sha256(), key.data(), int(key.size()), reinterpret_cast<const unsigned char*>(text.data()), text.size(),
         reinterpret_cast<unsigned char*>(mac.data()), nullptr);
    return text + "." + base64url(mac);
}

static int authorization() {
    const std::string key(32, 's');
    HttpLimits limits;
    limits.secret.emplace();
    std::ranges::copy(key, limits.secret->begin());
    HttpServer server([](std::string_view text) { return std::string(text); }, 0, "127.0.0.1", limits);
    auto status = [&](const std::string& fields) {
        Client client(server.port());
        client.write(post("{}", closing + fields));
        return client.read().substr(9, 3);
    };
    auto bearer = [](const std::string& text) { return "Authorization: Bearer " + text + "\r\n"; };
    const auto now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    auto issued = [&](int64_t delta) { return "{\"iat\":" + std::to_string(now + delta) + "}"; };
    const auto good = token(issued(0), key);
    CHECK(status(bearer(good)) == "200" && status(bearer(token(issued(-50), key))) == "200" && status(bearer(token(issued(50), key))) == "200");
    CHECK(status(bearer(token("{\"id\":\"x\",\"iat\":" + std::to_string(now) + ",\"clv\":\"1\"}", key))) == "200");
    CHECK(status("") == "401" && status(bearer("")) == "401" && status("Authorization: Basic " + good + "\r\n") == "401");
    CHECK(status(bearer(good) + bearer(good)) == "401");
    CHECK(status(bearer(token(issued(-70), key))) == "401" && status(bearer(token(issued(70), key))) == "401");
    CHECK(status(bearer(token(issued(0), std::string(32, 't')))) == "401");
    CHECK(status(bearer(token("{}", key))) == "401" && status(bearer(token("{\"iat\":\"1\"}", key))) == "401" && status(bearer(token("[", key))) == "401");
    CHECK(status(bearer(token(issued(0), key, R"({"alg":"none"})"))) == "401" && status(bearer(token(issued(0), key, "{}"))) == "401");
    CHECK(status(bearer(good.substr(0, good.rfind('.') + 1))) == "401" && status(bearer(good.substr(0, good.size() - 1))) == "401");
    CHECK(status(bearer(good + ".")) == "401" && status(bearer(good + "=")) == "401" && status(bearer("..")) == "401" && status(bearer("a.b.c")) == "401");
    return 0;
}

static int websocket() {
    HttpLimits limits;
    limits.connections = 4;
    limits.threads = 2;
    limits.body = 1000;
    limits.read = limits.write = 700ms;
    limits.news = 20ms;
    std::atomic_int alive = 0, told = 0;
    auto session = [&] {
        ++alive;
        const std::shared_ptr<int> count(new int(0), [&](int* n) { delete n; --alive; });
        return HttpSession{[&, count](std::string_view text) -> std::string {
            if (text == "throw") throw std::runtime_error("no");
            if (text == "large") return std::string(64 << 20, 'x');
            if (text == "slow") std::this_thread::sleep_for(100ms);
            if (text == "news") *count = 2;
            if (text == "often") *count = 80;
            return "<" + std::string(text) + ">";
        }, [&, count] {
            std::vector<std::string> out;
            if (*count > 2) std::this_thread::sleep_for(20ms);
            if (*count) out.push_back("news" + std::to_string((*count)--)), ++told;
            return out;
        }};
    };
    auto answer = [](std::string_view text) { return "<" + std::string(text) + ">"; };
    HttpServer server(answer, 0, "127.0.0.1", limits, session), plain(answer, 0);
    const auto port = server.port();
    auto until = [](auto done) {
        for (int i = 0; i < 500 && !done(); ++i) std::this_thread::sleep_for(10ms);
        return done();
    };
    auto start = [&](const Client& client) {
        client.write(upgrade + "\r\n");
        std::string head;
        while (!head.ends_with("\r\n\r\n")) {
            const auto next = client.read(1);
            if (next.empty()) return false;
            head += next;
        }
        return head.starts_with("HTTP/1.1 101 ") && head.find("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=") != head.npos; // RFC 6455.
    };
    // The server's frames are not masked.
    auto next = [](const Client& client) {
        const auto head = client.read(2);
        return head.size() < 2 ? "closed" : client.read(static_cast<unsigned char>(head[1]));
    };
    auto refused = [](uint16_t to, const std::string& request) {
        Client client(to);
        client.write(request);
        return client.read().substr(9, 3);
    };
    // A web page may not open one, neither by another name of this machine nor at all.
    CHECK(refused(plain.port(), upgrade + "\r\n") == "405");
    CHECK(refused(port, upgrade + "Origin: http://localhost\r\n\r\n") == "403");
    auto foreign = upgrade;
    CHECK(refused(port, foreign.replace(foreign.find("localhost"), 9, "example.org") + "\r\n") == "403" && alive == 0);
    CHECK(refused(port, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n") == "405");
    {
        // Answers come in order, and news after the answer that asked for them. Others go on meanwhile.
        Client client(port), second(port);
        CHECK(start(client) && start(second) && until([&] { return alive == 2; }));
        client.write(frame("slow") + frame("2") + frame("news") + frame("4"));
        second.write(frame("one"));
        CHECK(next(second) == "<one>");
        second.write(frame("throw")); // At once, before a ping to it is due.
        CHECK(next(second) == "closed" && until([&] { return alive == 1; }));
        CHECK(next(client) == "<slow>" && next(client) == "<2>" && next(client) == "<news>");
        std::multiset<std::string> rest{next(client), next(client), next(client)};
        CHECK((rest == std::multiset<std::string>{"<4>", "news1", "news2"}) && told == 2);
        Client http(port); // On the same port.
        http.write(post("{}", closing));
        CHECK(http.read().ends_with("<{}>"));
        // Pieces of one message, then an orderly end.
        client.write(frame("ab", 0x01) + frame("cd", 0x80));
        CHECK(next(client) == "<abcd>");
        client.write(frame("", 0x88));
        CHECK(static_cast<unsigned char>(client.read(1).at(0)) == 0x88);
        shutdown(client.fd, SHUT_RDWR);
        CHECK(until([&] { return alive == 0; }));
    }
    {
        // Too long a message, a caller that stops reading and one that answers no ping lose the connection.
        Client longest(port), reader(port), silent(port);
        CHECK(start(longest) && start(reader) && start(silent) && until([&] { return alive == 3; }));
        longest.write(frame(std::string(1001, 'x')));
        CHECK(static_cast<unsigned char>(longest.read(1).at(0)) == 0x88); // Before any ping.
        reader.write(frame("large"));
        CHECK(until([&] { return alive == 0; }));
    }
    {
        // One that answers pings stays.
        Client client(port);
        CHECK(start(client));
        int pings = 0;
        for (const auto begin = std::chrono::steady_clock::now(); std::chrono::steady_clock::now() - begin < 2s;) {
            const auto ping = client.read(2);
            CHECK(ping.size() == 2 && static_cast<unsigned char>(ping[0]) == 0x89);
            client.write(frame(client.read(static_cast<unsigned char>(ping[1])), 0x8a));
            ++pings;
        }
        CHECK(pings < 5);
        client.write(frame("still"));
        CHECK(next(client) == "<still>");
        // Some clients fail at a ping, so one that gets other messages gets none.
        client.write(frame("often"));
        CHECK(next(client) == "<often>");
        const auto begin = std::chrono::steady_clock::now();
        for (int i = 80; i; --i) CHECK(next(client) == "news" + std::to_string(i));
        CHECK(std::chrono::steady_clock::now() - begin > 2 * limits.write);
    }
    {
        // Ending with callers at every stage.
        HttpServer ending(answer, 0, "127.0.0.1", limits, session);
        Client idle(ending.port()), busy(ending.port()), reader(ending.port());
        CHECK(start(idle) && start(busy) && start(reader));
        busy.write(frame("slow") + frame("slow") + frame("slow"));
        reader.write(frame("large"));
        std::this_thread::sleep_for(50ms);
    }
    CHECK(until([&] { return alive == 0; }));
    return 0;
}

// A contract that calls itself down to the EVM's limit of 1,024.
static bool deepest_call() {
    Accounts accounts;
    accounts[Address{0xaa}].code = codec::unhex("0x5f5f5f5f5f305af100");
    accounts[Address{0xaa}].nonce = 1;
    Header head{};
    head.number = head.time = 1;
    head.limit = 1ull << 50;
    RpcLimits limits;
    limits.gas = limits.request_gas = 1ull << 50;
    Rpc rpc(7742, accounts, nullptr, limits);
    RpcBlock block{head, 0, {}, {}, {}};
    block.rules.revision = 11; // Osaka. Amsterdam bounds the gas of a call.
    if (!rpc.add(std::move(block))) return false;
    HttpServer server([&](std::string_view text) { return rpc.answer(text); }, 0);
    Client client(server.port());
    const std::string body = R"({"id":1,"method":"debug_traceCall","params":[{"to":"0xaa00000000000000000000000000000000000000","gas":"0x1000000000000"},"latest",{"tracer":"callTracer"}]})";
    client.write("POST / HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: " + std::to_string(body.size()) + "\r\n\r\n" + body);
    const auto answer = client.read();
    size_t depth = 0;
    for (size_t at = 0; (at = answer.find("\"calls\"", at)) != answer.npos; ++at) ++depth;
    return depth == 1024;
}

int main() {
    CHECK(deepest_call());
    if (authorization() || websocket()) return 1;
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
    {
        limits.metrics = [] { return std::string("n42_view 7\n"); };
        HttpServer measured([](std::string_view) { return std::string("[]"); }, 0, "127.0.0.1", limits);
        auto get = [&](std::string_view target, std::string_view host = "localhost", std::string_view method = "GET") {
            Client client(measured.port());
            client.write(std::string(method) + ' ' + std::string(target) + " HTTP/1.1\r\nHost: " + std::string(host) + "\r\nConnection: close\r\n\r\n");
            return client.read();
        };
        const auto text = get("/metrics");
        CHECK(text.starts_with("HTTP/1.1 200 ") && text.ends_with("\r\n\r\nn42_view 7\n"));
        CHECK(text.find("Content-Type: text/plain; version=0.0.4\r\n") != text.npos && text.find("Access-Control") == text.npos);
        CHECK(get("/metrics", "example.org").starts_with("HTTP/1.1 403 ") && get("/").starts_with("HTTP/1.1 405 "));
        CHECK(get("/metrics/").starts_with("HTTP/1.1 405 ") && get("/metrics", "localhost", "HEAD").starts_with("HTTP/1.1 405 "));
        CHECK(ask("GET /metrics HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").starts_with("HTTP/1.1 405 ")); // Not given.
    }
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
