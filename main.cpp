#include "block_zero.hpp"
#include "header.hpp"
#include "genesis.hpp"
#include "json_input.hpp"
#include "recording.hpp"
#include "peer.hpp"
#include <sys/socket.h>
#include <unistd.h>
#ifdef N42_WITH_VM
#include "vm_block.hpp"
#include "bundle.hpp"
#include "pool.hpp"
#include "rpc.hpp"
#include "http.hpp"
#include <blst.h>
#include <openssl/crypto.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/stat.h>
#include "void_views.hpp"
#include "seal.hpp"
#include "checkpoint.hpp"
#include <algorithm>
#include <atomic>
#include <charconv>
#include <chrono>
#include <csignal>
#include <deque>
#include <future>
#include <list>
#include <map>
#include <mutex>
#include <thread>
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <vector>
#include <sstream>
#endif
#include <boost/algorithm/hex.hpp>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <iterator>

static std::string hex(std::span<const unsigned char> bytes) {
    std::string out = "0x";
    boost::algorithm::hex_lower(bytes.begin(), bytes.end(), std::back_inserter(out));
    return out;
}

static bool deadlines(int fd) {
    timeval timeout{5, 0};
    for (int option : {SO_RCVTIMEO, SO_SNDTIMEO})
        if (setsockopt(fd, SOL_SOCKET, option, &timeout, sizeof timeout)) return false;
    return true;
}

#ifdef N42_WITH_VM
static bool number(std::string_view text, auto& value) {
    auto [end, ec] = std::from_chars(text.data(), text.data() + text.size(), value);
    return ec == std::errc{} && end == text.data() + text.size() && value;
}

static bool endpoint(std::string_view route, sockaddr_in& address) {
    if (!route.starts_with("tcp:") && !route.starts_with("listen:")) return false;
    route.remove_prefix(route.find(':') + 1);
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    auto split = route.find(':');
    if (split != route.npos) {
        if (inet_pton(AF_INET, std::string(route.substr(0, split)).c_str(), &address.sin_addr) != 1) return false;
        route.remove_prefix(split + 1);
    }
    uint16_t port{};
    if (!number(route, port)) return false;
    address.sin_port = htons(port);
    return true;
}

static bool no_delay(int fd) {
    int one = 1;
    return !setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
}

static bool keepalive(int fd) {
#ifdef __APPLE__
    constexpr int idle = TCP_KEEPALIVE;
#else
    constexpr int idle = TCP_KEEPIDLE;
#endif
    int one = 1, probes = 2;
    return !setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &one, sizeof one) &&
           !setsockopt(fd, IPPROTO_TCP, idle, &one, sizeof one) &&
           !setsockopt(fd, IPPROTO_TCP, TCP_KEEPINTVL, &one, sizeof one) &&
           !setsockopt(fd, IPPROTO_TCP, TCP_KEEPCNT, &probes, sizeof probes);
}

static int open_tcp(std::string_view route) {
    sockaddr_in address{};
    if (!endpoint(route, address)) return -1;
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    auto addr = reinterpret_cast<sockaddr*>(&address);
    if (route.starts_with("listen:")) {
        int reuse = 1;
        if (!setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &reuse, sizeof reuse) &&
            !bind(fd, addr, sizeof address) && !listen(fd, SOMAXCONN)) return fd;
    } else if (deadlines(fd) && no_delay(fd) && !connect(fd, addr, sizeof address)) return fd;
    close(fd);
    return -1;
}

struct SigningKey {
    blst_scalar secret{};
    int fd = -1; // Holds the lock on the key file, one process for one key.
    ~SigningKey() {
        OPENSSL_cleanse(&secret, sizeof(secret));
        if (fd >= 0) close(fd);
    }

    n42::codec::Data load(const char* path) {
        fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
        if (fd < 0) return {};
        if (flock(fd, LOCK_EX | LOCK_NB)) {
            n42::node_log() << "Another process uses this key file\n";
            return {};
        }
        struct stat st{};
        unsigned char bytes[32];
        char text[68]{}; // Raw bytes, or hex with or without 0x and a newline.
        bool valid = !fstat(fd, &st) && S_ISREG(st.st_mode) && st.st_uid == geteuid() &&
                     (st.st_mode & 07777) == 0600 && st.st_size < ssize_t(sizeof(text)) && read(fd, text, sizeof(text)) == st.st_size;
        if (valid && st.st_size == sizeof(bytes)) std::copy_n(text, sizeof(bytes), bytes);
        else if (valid) {
            const char* digits = text + (text[0] == '0' && text[1] == 'x' ? 2 : 0);
            const auto end = text + st.st_size - (st.st_size && text[st.st_size - 1] == '\n');
            valid = end - digits == 2 * sizeof(bytes);
            for (size_t i = 0; valid && i < sizeof(bytes); ++i) {
                const auto [p, error] = std::from_chars(digits + 2 * i, digits + 2 * i + 2, bytes[i], 16);
                valid = error == std::errc{} && p == digits + 2 * i + 2;
            }
        }
        OPENSSL_cleanse(text, sizeof(text));
        if (valid) blst_scalar_from_bendian(&secret, bytes);
        OPENSSL_cleanse(bytes, sizeof(bytes));
        if (!valid || !blst_sk_check(&secret)) return {};
        blst_p1 pk;
        blst_sk_to_pk_in_g1(&pk, &secret);
        n42::codec::Data pub(48);
        blst_p1_compress(pub.data(), &pk);
        return pub;
    }

    n42::codec::Data sign(n42::codec::Bytes message) const {
        static constexpr unsigned char dst[] = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
        blst_p2 point, signature;
        blst_hash_to_g2(&point, message.data(), message.size(), dst, sizeof(dst) - 1, nullptr, 0);
        blst_sign_pk_in_g1(&signature, &point, &secret);
        n42::codec::Data out(96);
        blst_p2_compress(out.data(), &signature);
        return out;
    }
};

static std::atomic_bool stopping{};
static_assert(std::atomic_bool::is_always_lock_free);

static int vote(int argc, char** argv, const boost::json::object& genesis, const n42::Header& zero, uint64_t until = 0) {
    using namespace n42;
    const auto& hash = zero.hash;
    auto refuse = [](std::string_view why) {
        node_log() << "Ends: " << why << '\n';
        return 1;
    };
    uint64_t stop{};
    if (std::string_view(argv[5]) != "forever" && !number(argv[5], stop)) return refuse("expected a stop view or forever");
    bool internal = std::string_view(argv[1]) == "run";
    if (internal) {
        auto stop_node = [](int) { stopping = true; };
        std::signal(SIGINT, stop_node);
        std::signal(SIGTERM, stop_node);
    }
    bool follow = internal && std::string_view(argv[4]) == "--follow";
    if (follow && stop) return refuse("--follow runs forever");
    SigningKey key;
    auto pub = follow ? codec::Data{} : internal ? key.load(argv[4]) : codec::unhex(argv[4]);
    if (internal && !follow && pub.empty()) {
        node_log() << "Expected an owned mode 0600 file with a BLS signing key, 32 bytes or 64 hex digits\n";
        return 1;
    }
    RoundOne local{argv[3], genesis.at("config").at("chainId").to_number<uint64_t>(), hash, std::move(pub)};
    if (const auto silent = internal && !follow ? local.silent_until() : std::nullopt) {
        // Until then it is a follower, which has no key to sign with.
        node_log() << "Signs nothing before a commit above view " << *silent << '\n';
        std::vector<char*> args(argv, argv + argc);
        std::string mode = "--follow";
        args[4] = mode.data();
        const int code = vote(argc, args.data(), genesis, zero, *silent);
        if (code || stopping) return code;
        if (!ProfileVoter(local, genesis).join()) return refuse("this key can't take the directory over");
        node_log() << "Signs from now on\n";
    }
    Pool pool(local.chain_id, PoolLimits{.gas = zero.limit, .amsterdam_from = fork_times(genesis.at("config").as_object()).amsterdam, .falcon_from = falcon_from(genesis.at("config").as_object())});
    ProfileVoter voter(local, genesis, follow ? nullptr : &pool);
    const bool fresh = std::string_view(argv[argc - 1]) == "--new";
    if (fresh) --argc;
    uint16_t port{};
    RpcLimits limits;
    int options = 6;
    if (internal && options < argc && std::string_view(argv[options]) == "--rpc-port") {
        if (++options == argc || !number(argv[options++], port)) return refuse("wrong --rpc-port");
        if (options < argc && std::string_view(argv[options]) == "--rpc-states") {
            if (++options == argc || !number(argv[options++], limits.states) || limits.states > limits.blocks) return refuse("wrong --rpc-states");
        }
    }
    if (options >= argc) return refuse("no peer is given");
    const bool named = std::string_view(argv[options]) == "--noise-key";
    int first = options + (named ? 2 : 0);
    if (argc <= first) return refuse("no peer is given");
    NoiseIdentity sender = named ? NoiseIdentity(argv[options + 1]) : NoiseIdentity();
    if (named) node_log() << "Peer ID " << sender.peer_id() << '\n';
    if (fresh && !local.initialize({}) && !voter.join()) return refuse("the directory isn't new, and this key can't take it over");
    struct Running {
        int fd;
        ~Running() { if (fd >= 0) close(fd); }
    } running{open((local.directory / "running").c_str(), O_RDWR | O_CREAT | O_CLOEXEC, 0600)};
    if (running.fd < 0 || flock(running.fd, LOCK_EX | LOCK_NB)) {
        node_log() << "Another process runs in this directory, or it can't be written\n";
        return 1;
    }
    local.remove_cut_saves();
    if (void_views && !voter.recover()) return refuse("the journal can't be recovered with these void views");
    if (void_views && !save_void_views(local.directory)) return refuse("the void views can't be saved");
    auto sign = [&](codec::Bytes message) {
        if (internal) {
            node_log() << "own signature " << describe_signature(message) << '\n';
            return key.sign(message);
        }
        std::cout << hex(message) << std::endl;
        std::string signature;
        if (!std::cout || !std::getline(std::cin, signature) || signature.size() != 194)
            throw std::runtime_error("signer disconnected");
        return codec::unhex(signature);
    };
    using namespace std::chrono;
    struct Connection {
        int owned;
        PeerSocket peer;
        uint64_t height{};
        unsigned silent{}; // Status questions in a row without an answer.
        ~Connection() { if (owned >= 0) close(owned); }
    };
    using Link = std::unique_ptr<Connection>;
    auto negotiate = [&](Connection& connection, uint64_t committed) {
        auto& peer = connection.peer;
        auto height = peer_status(peer, hash, committed, true);
        if (!height || !PeerStream(peer, 3).identify() || !peer.subscribe(5, !follow)) return false;
        connection.height = *height;
        return true;
    };
    struct Route {
        std::string_view address;
        codec::Data pin;
        Link link;
        std::future<Link> pending;
        steady_clock::time_point retry_at{};
    };
    auto open_peer = [&](const Route& route, std::optional<uint64_t> committed) -> Link {
        if (!committed) return {};
        int fd;
        if (route.pin.empty()) {
            if (!number(route.address.substr(6), fd) || fd < 3 || !deadlines(fd)) return {};
        } else if ((fd = open_tcp(route.address)) < 0) return {};
        Link link(new Connection{route.pin.empty() ? -1 : fd, PeerSocket(fd, hash)});
        if (!route.pin.empty() && (!keepalive(fd) || !link->peer.noise(route.pin, sender))) return {};
        if (!negotiate(*link, *committed)) return {};
        return link;
    };
    struct Attempt {
        Link connection;
        std::atomic_bool authenticated{};
        std::future<bool> ready;
        ~Attempt() { if (connection) shutdown(connection->owned, SHUT_RDWR); }
    };
    struct Listener {
        int fd{-1};
        std::vector<codec::Bytes> pins;
        std::list<Attempt> pending;
        std::mutex mutex;
        std::optional<uint64_t> height;
        std::atomic_bool closing{};
        std::future<void> accepting;
        ~Listener() {
            closing = true;
            if (accepting.valid()) accepting.wait();
            if (fd >= 0) close(fd);
        }
    };
    std::vector<Route> routes;
    bool retry = !stop;
    for (int i = first; i < argc; ++i) {
        auto& route = routes.emplace_back();
        route.address = argv[i];
        if (route.address.starts_with("yamux:")) { retry = false; continue; }
        sockaddr_in address{};
        if (!endpoint(route.address, address) || ++i >= argc ||
            !std::string_view(argv[i]).starts_with("noise:")) return refuse("expected ADDRESS noise:PUBLIC_KEY for each peer");
        route.pin = codec::unhex(std::string_view(argv[i]).substr(6));
        if (route.pin.size() != 32 && route.pin.size() != 33) return refuse("a peer's public key has a wrong length");
    }
    if (follow && !retry) return refuse("--follow takes no yamux route");
    StateLock* relay_lock = nullptr;
    std::deque<codec::Hash> submitted;
    std::deque<std::pair<codec::Hash, uint64_t>> retries;
    std::atomic<uint64_t> shown_view = 0, shown_peers = 0; // For the metrics.
    std::optional<HttpServer> server;
    if (port) {
        auto& rpc = voter.enable_rpc(limits, [&] { server.reset(); relay_lock = nullptr; });
        relay_lock = rpc.pool_lock;
        if (!follow) rpc.publish = [&](codec::Bytes raw) {
            // Called under the pool lock. The pool already owns the bytes.
            if (submitted.size() + retries.size() == PoolLimits{zero.limit}.count) {
                if (retries.empty()) submitted.pop_front();
                else retries.pop_front();
            }
            submitted.push_back(codec::keccak(raw));
        };
        HttpLimits http;
        http.metrics = [&] {
            std::string out;
            auto gauge = [&](std::string name, uint64_t value) { out += "# TYPE " + name + " gauge\n" + name + ' ' + std::to_string(value) + '\n'; };
            if (rpc.ready) gauge("n42_final_block", rpc.decided);
            if (shown_view) gauge("n42_view", shown_view); // A follower has none.
            gauge("n42_peers", shown_peers);
            return out;
        };
        server.emplace([&rpc](std::string_view text) { return rpc.answer(text); }, port, "127.0.0.1", http, [&rpc] {
            auto session = std::make_shared<RpcSession>(rpc);
            return HttpSession{[session](std::string_view text) { return session->answer(text); },
                               [session] { return session->news(); }};
        });
        node_log() << "RPC listening on 127.0.0.1:" << server->port() << '\n';
    } else if (retry && !void_views && !fresh && !voter.recover()) {
        node_log() << "Cannot recover node journal, refusing to start\n";
        return 1;
    }
    if (retry && !fresh) node_log() << "Recovered journal at height " << local.height().value() << '\n';
    std::map<std::string_view, Listener> listeners;
    for (auto& route : routes) {
        if (!route.address.starts_with("listen:")) continue;
        auto& listener = listeners[route.address];
        if (listener.fd < 0) {
            listener.fd = open_tcp(route.address);
            if (listener.fd < 0 || fcntl(listener.fd, F_SETFL, O_NONBLOCK) < 0) return refuse("can't listen on " + std::string(route.address));
        }
        if (std::ranges::any_of(listener.pins, [&](auto p) { return std::ranges::equal(p, route.pin); })) return refuse("a peer is given twice");
        listener.pins.push_back(route.pin);
    }
    // Accept while the voting thread waits for a block. Only that thread reads the vote record.
    for (auto& [address, listener] : listeners) {
        listener.height = local.height();
        listener.accepting = std::async(std::launch::async, [&, range = void_views] {
            pollfd event{listener.fd, POLLIN, 0};
            while (!listener.closing) {
                if (poll(&event, 1, 100) <= 0) continue;
                int fd = accept(listener.fd, nullptr, nullptr);
                if (fd < 0) continue;
                std::lock_guard guard(listener.mutex);
                if (listener.pending.size() >= 32) {
                    auto oldest = std::ranges::find_if(listener.pending, [](auto& a) { return !a.authenticated; });
                    if (oldest == listener.pending.end()) { close(fd); continue; }
                    listener.pending.erase(oldest);
                }
                std::list<Attempt> added; // Only a set-up that has started joins the others.
                try {
                    auto& attempt = added.emplace_back();
                    attempt.connection.reset(new Connection{fd, PeerSocket(fd, hash)});
                    attempt.ready = std::async(std::launch::async, [&, fd, range, committed = listener.height,
                        pins = std::span(listener.pins), link = attempt.connection.get(), &authenticated = attempt.authenticated] {
                        void_views = range;
                        try {
                            if (!committed || fcntl(fd, F_SETFL, 0) || !deadlines(fd) || !no_delay(fd) || !keepalive(fd) ||
                                !link->peer.noise(pins, sender, true)) return false;
                            authenticated = true;
                            return negotiate(*link, *committed);
                        } catch (const std::exception&) { return false; }
                    });
                    listener.pending.splice(listener.pending.end(), added);
                } catch (const std::exception& e) { // Such as no thread left for it.
                    node_log() << "Cannot answer a connection: " << e.what() << '\n';
                }
            }
        });
    }
    // The height for the greeting is read from the vote record, so only once a view.
    auto incoming = [&](bool new_view = true) {
        bool added = false;
        if (listeners.empty()) return false;
        const auto height = new_view ? local.height() : std::nullopt;
        for (auto& [address, listener] : listeners) {
            std::lock_guard guard(listener.mutex);
            if (new_view) listener.height = height;
            auto& pending = listener.pending;
            for (auto it = pending.begin(); it != pending.end();) {
                if (it->ready.wait_for(seconds(0)) != std::future_status::ready) { ++it; continue; }
                if (it->ready.get()) {
                    auto pin = it->connection->peer.remote_pin();
                    for (auto& route : routes) {
                        if (route.address == address && !route.link && std::ranges::equal(route.pin, pin)) {
                            route.link = std::move(it->connection);
                            added = true;
                            break;
                        }
                    }
                }
                it = pending.erase(it);
            }
        }
        return added;
    };
    // Only connection setup runs off the voting thread. Transfer a fully negotiated socket once.
    auto refresh = [&](bool new_view = true) {
        bool added = incoming(new_view);
        for (auto& route : routes) {
            if (route.link || route.address.starts_with("listen:")) continue;
            if (!route.pending.valid()) {
                if (steady_clock::now() >= route.retry_at) try {
                    route.pending = std::async(std::launch::async, [&, range = void_views, committed = local.height()] {
                        void_views = range;
                        try { return open_peer(route, committed); }
                        catch (const std::exception&) { return Link{}; }
                    });
                } catch (const std::exception& e) {
                    node_log() << "Cannot dial a peer: " << e.what() << '\n';
                    route.retry_at = steady_clock::now() + seconds(3);
                }
            } else if (route.pending.wait_for(seconds(0)) == std::future_status::ready) {
                route.link = route.pending.get();
                if (route.link) added = true;
                else route.retry_at = steady_clock::now() + seconds(3);
            }
        }
        return added;
    };
    // A fresh voter can spend the entire first view on its first ready link.
    // Allow one dial retry before starting with a partial set of peers.
    if (retry && fresh) {
        auto until = steady_clock::now() + seconds(4);
        while (!stopping && steady_clock::now() < until) {
            refresh();
            if (std::ranges::all_of(routes, [](const Route& r) { return bool(r.link); })) break;
            std::this_thread::sleep_for(milliseconds(10));
        }
    }
    auto offset = [] { return system_clock::now().time_since_epoch() - steady_clock::now().time_since_epoch(); };
    auto previous = offset();
    auto check_clock = [&] {
        auto now = offset();
        if (abs(now - previous) >= seconds(1))
            node_log() << "Wall clock stepped by " << duration_cast<milliseconds>(now - previous).count()
                      << " ms, retaining monotonic deadlines and vote history\n";
        previous = now;
    };
    ProfileVoter::ViewClock clock;
    uint32_t stream = 5;
    uint64_t relay_view = 0;
    size_t messages = 0;
    bool refresh_heads = false;
    for (;;) {
        if (stopping) {
            node_log() << "Stopping node at a round boundary\n";
            return 0;
        }
        if (record_unwritable) {
            node_log() << "Stopping node, the vote record can't be written. Look at the disk, then start again\n";
            return 1;
        }
        check_clock();
        if (retry) refresh();
        std::vector<std::reference_wrapper<PeerSocket>> peers;
        std::vector<ProfileVoter::Source> sources;
        std::vector<std::pair<Connection*, PeerStream>> asked;
        bool behind = false;
        if (follow || refresh_heads) stream += 2; // The same number on each connection.
        for (auto& route : routes) {
            if (!retry && route.address.starts_with("listen:")) {
                auto until = steady_clock::now() + seconds(5);
                while (!route.link && steady_clock::now() < until) {
                    incoming();
                    if (!route.link) std::this_thread::sleep_for(milliseconds(10));
                }
                if (!route.link) return 1;
            } else if (!retry && !(route.link = open_peer(route, local.height()))) return 1;
            if (!route.link) continue;
            voter.serve(route.link->peer);
            route.link->peer.route = &route - routes.data();
            peers.emplace_back(route.link->peer);
            // The commit proof may have moved past the height advertised at handshake.
            if (follow || refresh_heads) {
                PeerStream question(route.link->peer, stream);
                if (question.ask_status()) asked.emplace_back(route.link.get(), question);
                else route.link->peer.drop("status");
            }
        }
        // Silent peers share one second. An answer that came in time may still wait behind them.
        const auto answers = steady_clock::now() + seconds(1);
        for (auto& [link, question] : asked) {
            auto height = question.status(std::max(answers, steady_clock::now() + milliseconds(20)), answers + milliseconds(500));
            link->silent = question.was_silent() ? link->silent + 1 : 0;
            // Without an answer it is no source this time.
            link->height = height.value_or(0);
            if (!height && (!question.was_refused() || link->silent == 3)) link->peer.drop("status");
        }
        for (auto& route : routes) if (route.link) sources.push_back({&route.link->peer, route.link->height});
        shown_peers = peers.size();
        if (peers.empty()) {
            std::this_thread::sleep_for(milliseconds(10));
            continue;
        }
        auto relay = [&] {
            if (!relay_lock || messages == 16) return;
            std::vector<codec::Data> batch;
            {
                std::lock_guard guard(*relay_lock);
                // n42-ra queues 16 messages per peer. Retry pending hashes at most once per view.
                size_t bytes = 5; // Tag and outer RLP list prefix.
                for (size_t checked = 0; checked < 4096 && batch.size() < (16 - messages) * 256; ++checked) {
                    if (submitted.empty() && (retries.empty() || retries.front().second == relay_view)) break;
                    auto hash = submitted.empty() ? retries.front().first : submitted.front();
                    auto tx = pool.find(hash);
                    // Each transaction needs at most four bytes for its RLP prefix.
                    if (tx && tx->size() + 9 <= 256 << 10) {
                        if (bytes + tx->size() + 4 > 256 << 10) break;
                        bytes += tx->size() + 4;
                        batch.push_back(*tx);
                        retries.emplace_back(hash, relay_view);
                    }
                    if (submitted.empty()) retries.pop_front();
                    else submitted.pop_front();
                }
            }
            for (size_t i = 0; i < batch.size(); i += 256) {
                const auto count = std::min<size_t>(256, batch.size() - i);
                PeerSocket::publish_transactions(peers, std::span(batch).subspan(i, count));
                ++messages;
            }
        };
        bool joined = false;
        auto next = [&](uint64_t view, bool leading) -> std::optional<ProfileVoter::Tick> {
            check_clock();
            // A new connection counts at once, not only in the next view. A leader keeps the view that it proposes in.
            auto& interrupted = peers.front().get().interrupted;
            interrupted = {};
            if (retry && !leading) interrupted = [&] { return joined = refresh(false); };
            if (retry && std::ranges::any_of(peers, [](PeerSocket& p) { return p.disconnected; })) return {};
            shown_view = view;
            if (stopping || record_unwritable || (stop && view >= stop) || stream == UINT32_MAX || (retry && refresh())) return {};
            if (relay_view != view) {
                relay_view = view;
                messages = 0;
            }
            relay();
            // A timeout may also request a view proof and its block.
            auto first = stream + 2;
            stream += std::min(!stop && peers.front().get().expired ? 6u : 4u, UINT32_MAX - stream);
            return ProfileVoter::Tick{std::nullopt, {}, first};
        };
        if (follow) {
            // Drain gossip and serve inbound RPCs between polls.
            voter.catch_up(sources, stream);
            if (void_views && void_views->wrong) return refuse("the void views don't fit the chain");
            if (const auto tip = until ? voter.recover() : std::nullopt; tip && tip->view > until) return 0;
            auto& timer = peers.front().get();
            timer.deadline = steady_clock::now() + seconds(2);
            while (PeerSocket::next_from(peers, hash, {})) {}
            timer.deadline = steady_clock::time_point::max();
            if (timer.expired && std::ranges::none_of(peers, [](PeerSocket& p) { return p.disconnected; })) continue;
        } else if (!retry || voter.catch_up(sources, stream)) {
            refresh_heads = false;
            if (relay_lock) peers.front().get().local_transactions = relay;
            auto stopped = voter.run_views(peers, 0, next, sign, !stop, &clock);
            peers.front().get().local_transactions = {};
            peers.front().get().interrupted = {};
            behind = refresh_heads = voter.behind(); // Ask the peers how far they are, then catch up.
            if (!retry) return stop && stopped && *stopped >= stop ? 0 : 1;
            if (stopped && stream != UINT32_MAX &&
                std::ranges::none_of(peers, [](PeerSocket& p) { return p.disconnected; })) continue;
        } else refresh_heads = true;
        if (void_views && void_views->wrong) return refuse("the void views don't fit the chain");
        if (!voter.recover()) return refuse("the journal can't be recovered");
        bool dropped = false;
        for (auto& route : routes) {
            if (route.link && route.link->peer.disconnected) {
                node_log() << "Peer disconnected route=" << (&route - routes.data()) << " peer=" << route.address << route.link->peer.drop_details() << '\n';
                route.link.reset();
                route.retry_at = steady_clock::now() + seconds(3);
                dropped = true;
            }
        }
        if (stream == UINT32_MAX) {
            for (auto& route : routes) route.link.reset();
            stream = 5;
        } else if (!dropped && !behind && !joined) {
            // A local failure has no offending route. Keep authenticated connections.
            std::this_thread::sleep_for(seconds(1));
        }
    }
}
#endif

static int run(int argc, char** argv) try {
    const std::string_view command = argc > 1 ? argv[1] : "";
    bool sync = false, voting = false, importing = false;
    bool recording = argc == 5 && command == "verify-recording";
    bool from_stdin = false;
#ifdef N42_WITH_VM
    std::optional<std::string_view> range, silent;
    for (int i = 2; i < argc; ++i) {
        const bool lost = std::string_view(argv[i]) == "--silent-until";
        if (!lost && std::string_view(argv[i]) != "--consensus.void-views") continue;
        auto& value = lost ? silent : range;
        if (value || i + 1 == argc) return 1;
        value = argv[i + 1];
        std::move(argv + i + 2, argv + argc, argv + i);
        argc -= 2;
        --i;
    }
    importing = argc == 5 && command == "import-bundle";
    voting = argc >= 7 && (command == "peer-vote" || command == "run");
    sync = argc >= 5 && command == "peer-sync";
    std::filesystem::path store;
    if (sync && argc >= 7 && std::string_view(argv[argc - 2]) == "--store") {
        store = argv[argc - 1];
        if (!std::filesystem::is_directory(store)) return 1;
        argc -= 2;
    }
    if ((range && !sync && !voting) || (silent && (command != "run" || !voting))) return 1;
    if (sync || voting) {
        if (!n42::load_void_views(voting ? std::filesystem::path(argv[3]) : store, range)) {
            std::cerr << "Invalid or conflicting void views\n";
            return 1;
        }
        if (auto& v = n42::void_views)
            std::cerr << "void views " << v->after + 1 << " to " << v->through << " after head "
                      << v->number << ":" << hex(v->hash) << '\n';
    }
    const bool execute = (argc == 5 || argc == 6) && command == "execute-recording";
    const bool repair = argc == 7 && command == "checkpoint-recording" && std::string_view(argv[6]) == "auto";
    const bool extend = argc == 7 && command == "checkpoint-suffix";
    const bool suffix = extend || ((argc == 7 || argc == 8) && command == "resume-suffix");
    const bool resume = suffix || repair || ((argc == 7 || argc == 8) && command == "resume-recording");
    const bool incremental = extend || repair || (argc == 6 && command == "checkpoint-recording");
    const bool export_checkpoint = (execute && argc == 6) || (resume && argc == 8);
    from_stdin = (resume || incremental) && std::string_view(argv[3]) == "-";
    recording |= execute || resume || incremental;
#endif
    if (!voting && !sync && !importing && !recording && (argc != 3 || (command != "genesis" && command != "peer-status"))) {
        std::cerr << "Usage: n42-c genesis FILE\n       n42-c peer-status GENESIS\n       n42-c verify-recording GENESIS RECORDING HEAD_HASH\n";
#ifdef N42_WITH_VM
        std::cerr << "       n42-c import-bundle GENESIS BUNDLE_DIRECTORY NEW_DIRECTORY\n"
                     "       n42-c peer-sync GENESIS (RANGE_FD... | yamux | [tcp:[IPv4:]PORT] noise:PUBLIC_KEY) [follow:|watch:][HEIGHT:]HEAD_HASH [--store DIRECTORY] [--consensus.void-views NUMBER:HASH:L:F]\n"
                     "       n42-c run GENESIS DIRECTORY --follow forever [--rpc-port PORT [--rpc-states N]] [--noise-key FILE] (tcp:[IPv4:]PORT noise:PUBLIC_KEY | listen:[IPv4:]PORT noise:PUBLIC_KEY)... [--new] [--consensus.void-views NUMBER:HASH:L:F]\n"
                     "       n42-c run GENESIS DIRECTORY BLS_KEY_FILE (STOP_VIEW | forever) [--rpc-port PORT [--rpc-states N]] [--noise-key FILE] (tcp:[IPv4:]PORT noise:PUBLIC_KEY | listen:[IPv4:]PORT noise:PUBLIC_KEY)... [--new] [--consensus.void-views NUMBER:HASH:L:F | --silent-until VIEW]\n"
                     "       n42-c peer-vote GENESIS DIRECTORY BLS_PUBLIC_KEY (STOP_VIEW | forever) [--noise-key FILE] (yamux:FD | tcp:[IPv4:]PORT noise:PUBLIC_KEY | listen:[IPv4:]PORT noise:PUBLIC_KEY)... [--new] [--consensus.void-views NUMBER:HASH:L:F]\n"
                     "       n42-c execute-recording GENESIS RECORDING HEAD_HASH [CHECKPOINT]\n"
                     "       n42-c checkpoint-recording GENESIS RECORDING HEAD_HASH DIRECTORY [auto]\n"
                     "       n42-c checkpoint-suffix GENESIS RECORDING HEAD_HASH DIRECTORY HEIGHT|auto\n"
                     "       n42-c resume-recording GENESIS RECORDING HEAD_HASH CHECKPOINT HEIGHT [OUTPUT]\n"
                     "       n42-c resume-recording GENESIS RECORDING HEAD_HASH DIRECTORY auto [OUTPUT]\n"
                     "       n42-c resume-suffix GENESIS RECORDING HEAD_HASH CHECKPOINT_OR_DIRECTORY HEIGHT [OUTPUT]\n"
                     "       n42-c resume-suffix GENESIS RECORDING HEAD_HASH DIRECTORY auto [OUTPUT]\n"
                     "       Use - for RECORDING in checkpoint-recording, resume-recording, resume-suffix or checkpoint-suffix.\n";
#endif
        return 2;
    }
    std::ifstream file(argv[2], std::ios::binary);
    if (!file) {
        std::cerr << "Cannot open genesis file\n";
        return 1;
    }
    const std::string text(std::istreambuf_iterator<char>{file}, {});
    auto genesis = n42::parse_genesis_json(text);
#ifdef N42_WITH_VM
    if (importing) try {
        if (!genesis) return 1;
        n42::import_bundle(argv[3], *genesis, argv[4]);
        std::cout << "Imported\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << "Bundle refused: " << e.what() << '\n';
        return 1;
    }
#endif
    if (recording) {
        std::ifstream recording_file;
        if (!from_stdin) recording_file.open(argv[3]);
        std::istream* blocks = from_stdin ? &std::cin : &recording_file;
        if (!genesis || !*blocks) return 1;
        auto read_error = [&] {
            std::cerr << "Cannot read recording from standard input\n";
            if (command == "resume-recording") std::cerr << "Retry the full recording from block 1\n";
            return 1;
        };
        auto head = n42::codec::unhex(argv[4]);
        std::string failure = "Invalid recording, genesis or expected head\n";
        n42::BlockVisitor visit;
        uint64_t headers_only{};
        std::istream* cached_headers = nullptr;
        uint64_t failed_row{};
        std::optional<uint64_t> unexpected_height;
#ifdef N42_WITH_VM
        std::optional<n42::ReplayVM> vm;
        std::vector<n42::codec::Hash> roots;
        n42::Accounts confirmed;
        uint64_t height{};
        const bool automatic = resume && !suffix && std::string_view(argv[6]) == "auto";
        const bool infer_height = suffix && std::string_view(argv[6]) == "auto";
        std::optional<n42::Checkpoint> saved;
        if (resume && !automatic && !infer_height) {
            std::string_view arg(argv[6]);
            auto [end, ec] = std::from_chars(arg.data(), arg.data() + arg.size(), height);
            if (ec != std::errc{} || end != arg.data() + arg.size()) return 2;
        }
        std::istringstream snapshot;
        const std::filesystem::path directory(argc > 5 ? argv[5] : "");
        auto checkpoint = directory;
        const auto retry_full = incremental ? "Retry with checkpoint-recording from block 1 using auto\n"
                                            : "Retry with resume-recording from block 1 using auto\n";
        auto header_error = [&] {
            std::cerr << "Cannot verify headers.txt at height " << failed_row;
            if (unexpected_height) std::cerr << ": found block " << *unexpected_height;
            std::cerr << '\n' << retry_full;
            return 1;
        };
        const bool full_history = extend || infer_height;
        if (full_history || (suffix && std::filesystem::is_directory(directory))) {
            std::ifstream history(checkpoint / "headers.txt");
            const bool read_only = !extend && !export_checkpoint;
            if (!history && (full_history || height)) {
                std::cerr << "Cannot open headers.txt\n";
                if (!export_checkpoint) std::cerr << retry_full;
                return 1;
            }
            std::string combined, line;
            uint64_t count{};
            while ((infer_height || count < height) && std::getline(history, line)) {
                combined += line + '\n';
                ++count;
            }
            if (infer_height) height = count;
            if (count != height || (infer_height && !height)) {
                std::cerr << "Missing checkpoint headers\n";
                if (!export_checkpoint) std::cerr << retry_full;
                return 1;
            }
            if (full_history && (history.peek() != std::char_traits<char>::eof() || history.bad())) {
                std::cerr << "Checkpoint history must end at the supplied height\n";
                return 1;
            }
            if (extend) {
                combined.append(std::istreambuf_iterator<char>{*blocks}, {});
                blocks = &snapshot;
            } else {
                cached_headers = &snapshot;
                if (infer_height) failure += "Suffix must start at block " + std::to_string(height + 1) + "\n";
                if (read_only && height) failure += retry_full;
            }
            snapshot.str(std::move(combined));
            checkpoint /= std::to_string(height) + ".chk";
        }
        if (suffix) headers_only = height;
        if (incremental || automatic) {
            // Authenticate the exact input before selecting or publishing checkpoints.
            if (automatic) {
                visit = [&](const auto& h, const auto*, auto, auto) {
                    roots.push_back(h.state_root);
                    return true;
                };
            }
            if (!extend) snapshot.str(std::string(std::istreambuf_iterator<char>{*blocks}, {}));
            if (from_stdin && std::ferror(stdin)) return read_error();
            // For extension the first H rows of the same stream are cached headers.
            if (!n42::verify_recording(*genesis, snapshot, head, visit, headers_only,
                                       extend ? &snapshot : nullptr, &failed_row, &unexpected_height)) {
                if (failed_row) return header_error();
                std::cerr << failure;
                if (extend) std::cerr << "Suffix must start at block " << height + 1 << "\n";
                return 1;
            }
            if (automatic) {
                // Header H + 1 confirms height H. Never load the speculative tip.
                while (roots.size() > 1) {
                    height = roots.size() - 1;
                    auto path = directory / (std::to_string(height) + ".chk");
                    if (std::filesystem::is_regular_file(std::filesystem::symlink_status(path)))
                        saved = n42::load_checkpoint(path, roots);
                    if (saved) break;
                    roots.pop_back();
                }
                if (!saved) {
                    std::cerr << "No valid confirmed execution checkpoint\n";
                    if (repair)
                        std::cerr << "Retry checkpoint-recording from block 1 without auto to rebuild from genesis\n";
                    else if (height && !export_checkpoint)
                        std::cerr << "Restore a verified checkpoint and retry the full recording from block 1\n";
                    return 1;
                }
                roots.clear();
            }
            snapshot.clear();
            snapshot.seekg(0);
            blocks = &snapshot;
        }
        if (execute || resume || incremental) {
            vm.emplace(*genesis, export_checkpoint || incremental || resume);
            visit = [&](const auto& h, const auto* child, auto raw, auto paid) {
                if (vm->journal) {
                    // Each header commits its parent, including genesis. Keep the tip speculative.
                    // Incremental saves already included the next header's root.
                    if (roots.size() < h.number) roots.push_back(h.state_root);
                    if (resume && h.number <= height) return child != nullptr;
                    if (resume && h.number - 1 == height) {
                        if (!automatic) saved = n42::load_checkpoint(checkpoint, roots);
                        if (!saved) {
                            if (full_history || (!incremental && !export_checkpoint))
                                failure = "Cannot verify execution checkpoint at height " + std::to_string(height) + "\n";
                            if (extend || (cached_headers && !export_checkpoint))
                                failure += retry_full;
                            return false;
                        }
                        vm->accounts = std::move(saved->accounts);
                        vm->state = std::move(saved->tree);
                        vm->journal = std::move(saved->journal);
                    }
                    if (!child && export_checkpoint) confirmed = vm->accounts;
                }
                if (!vm->apply(h, child, raw, paid)) return false;
                if (!incremental || !child) return true;
                roots.push_back(child->state_root);
                auto path = directory / (std::to_string(h.number) + ".chk");
                auto publication = n42::publish_checkpoint(path, *vm->journal, roots, vm->accounts);
                if (publication == n42::PublishResult::synced) return true;
                if (publication == n42::PublishResult::renamed_unsynced)
                    failure = "Replaced execution checkpoint at height " + std::to_string(h.number) +
                              " but directory sync failed\n";
                else
                    failure = "Cannot save execution checkpoint at height " + std::to_string(h.number) + "\n";
                if (extend) failure += "Retry the entire suffix from block " + std::to_string(height + 1) + "\n";
                else if (h.number > 1 || publication == n42::PublishResult::renamed_unsynced) failure += retry_full;
                return false;
            };
        }
#endif
        auto result = n42::verify_recording(*genesis, *blocks, head, visit, headers_only, cached_headers,
                                            &failed_row, &unexpected_height);
        if (from_stdin && std::ferror(stdin)) return read_error();
        if (!result) {
#ifdef N42_WITH_VM
            if (failed_row && !export_checkpoint) return header_error();
#endif
            std::cerr << failure;
            return 1;
        }
#ifdef N42_WITH_VM
        if (incremental) {
            // Keep only confirmed headers from the same authenticated input.
            snapshot.clear();
            snapshot.seekg(0);
            std::string headers, line, tag;
            for (size_t i = 1; i < result->blocks;) {
                if (!std::getline(snapshot, line)) return 1;
                std::istringstream(line) >> tag;
                if (tag == "block") {
                    headers += line + '\n';
                    ++i;
                }
            }
            auto publication = n42::save_headers(directory / "headers.txt", headers);
            if (publication == n42::PublishResult::renamed_unsynced) {
                std::cerr << "Replaced headers.txt but directory sync failed\n";
                if (extend)
                    std::cerr << "If headers.txt ends at height " << result->blocks - 1
                              << ", retry from block " << result->blocks << " with auto\n";
                else if (result->blocks > 1) std::cerr << retry_full;
                if (extend && height != result->blocks - 1)
                    std::cerr << "If headers.txt ends at height " << height
                              << ", retry from block " << height + 1 << " with auto\n";
                return 1;
            }
            if (publication == n42::PublishResult::failed) {
                std::cerr << "Cannot save checkpoint headers\n";
                if (extend)
                    std::cerr << "If headers.txt still ends at height " << height
                              << ", retry the entire suffix from block " << height + 1 << "\n";
                else if (result->blocks > 1) std::cerr << retry_full;
                return 1;
            }
        }
        if (export_checkpoint &&
            !n42::save_checkpoint(argv[argc - 1], *vm->journal, roots, confirmed)) {
            std::cerr << "Cannot save execution checkpoint\n";
            return 1;
        }
#endif
        std::cout << "{\"blocks\":" << result->blocks << ",\"certificates\":" << result->certificates
                  << ",\"transactions\":" << result->transactions;
#ifdef N42_WITH_VM
        if (vm) {
            if (resume) std::cout << ",\"resumedHeight\":" << height;
            std::cout << ",\"checkedBlocks\":" << vm->checked_blocks << ",\"checkedTransactions\":" << vm->checked_txs
                      << ",\"unconfirmedTipTransactions\":" << vm->tip_txs;
        } else
#endif
            std::cout << ",\"executionChecked\":false";
        std::cout << "}\n";
        return std::cout ? 0 : 1;
    }
    auto bytes = genesis ? n42::block_zero(*genesis) : std::nullopt;
    auto header = bytes ? n42::decode_header(*bytes) : std::nullopt;
    if (!header) {
        std::cerr << "Invalid Profile 1 genesis\n";
        return 1;
    }
#ifdef N42_WITH_VM
    if (silent) {
        uint64_t through;
        const n42::RoundOne own{argv[3], genesis->at("config").at("chainId").to_number<uint64_t>(), header->hash, {}};
        if (std::string_view(argv[4]) == "--follow" || !number(*silent, through) || !own.stay_silent(through)) {
            std::cerr << "--silent-until needs a new import and a view above its certificate\n";
            return 1;
        }
    }
    if (voting) return vote(argc, argv, *genesis, *header);
    std::vector<n42::codec::Data> headers;
    auto history = store / "peer.headers";
    if (sync && !store.empty()) {
        if (std::filesystem::exists(history)) {
            std::ifstream input(history);
            std::vector<n42::codec::Data> keys;
            const auto& config = genesis->at("config");
            if (n42::void_views)
                for (auto& v : config.at("hotstuff").at("validators").as_array())
                    keys.push_back(n42::codec::unhex(v.at("blsKey").as_string()));
            for (std::string line; std::getline(input, line);) {
                if (input.eof()) return 1;
                headers.push_back(n42::codec::unhex(line));
                if (!n42::void_views) continue;
                auto h = n42::decode_header(headers.back());
                if (!h || h->number != headers.size()) return 1;
                if (h->qc && h->qc->block == n42::void_views->hash &&
                    !n42::verify_commit_qc(*h, keys, config.at("chainId").to_number<uint64_t>(), header->hash)) return 1;
            }
            if (!input.eof() || input.bad() || headers.empty()) return 1;
        }
    }
    using Clock = std::chrono::steady_clock;
    std::vector<Clock::time_point> retry;
    size_t peer = 0;
    uint64_t anchor{};
    n42::codec::Data pin;
    if (sync && std::string_view(argv[argc - 1]).starts_with("watch:")) {
        std::string_view arg(argv[argc - 1]);
        arg.remove_prefix(6);
        auto colon = arg.find(':');
        if (argc < 6 || argc % 2 || store.empty() || colon == arg.npos ||
            !number(arg.substr(0, colon), anchor) || anchor < 2) return 1;
        for (int i = 3; i < argc - 1; i += 2) {
            sockaddr_in address{};
            std::string_view route(argv[i]), identity(argv[i + 1]);
            if (!route.starts_with("tcp:") || !endpoint(route, address) || !identity.starts_with("noise:")) return 1;
            auto key = n42::codec::unhex(identity.substr(6));
            if (key.size() != 32 && key.size() != 33) return 1;
            retry.emplace_back();
        }
        pin = n42::codec::unhex(arg.substr(colon + 1));
        if (pin.size() != 32) return 1;
        if (headers.size() >= anchor) {
            auto saved = n42::decode_header(headers[anchor - 1]);
            if (!saved || !std::ranges::equal(saved->hash, pin)) return 1;
        }
    }
    // An old history can end before the header carrying the configured commit. A setting that is saved already holds.
    bool pending = n42::void_views && headers.size() >= n42::void_views->number && !n42::void_views->certified &&
                   !std::filesystem::exists(store / "void-views");
    if (sync && !n42::save_void_views(pending ? std::filesystem::path{} : store)) return 1;

#endif
    while (sync || command == "peer-status") {
        int fd = STDIN_FILENO;
        std::string_view mode = sync && argc == 5 ? argv[3] : "";
#ifdef N42_WITH_VM
        int route = 3;
        if (anchor) {
            if (peer == retry.size()) {
                sleep(1);
                peer = 0;
            }
            route += 2 * peer;
            if (Clock::now() < retry[peer++]) continue;
        }
        struct Connection {
            int& fd;
            ~Connection() { if (fd >= 0 && fd != STDIN_FILENO) close(fd); }
        } connection{fd};
        if (sync && std::string_view(argv[3]).starts_with("tcp:")) {
            if (!anchor && (argc != 6 || !std::string_view(argv[4]).starts_with("noise:"))) return 1;
            mode = argv[route + 1];
            fd = open_tcp(argv[route]);
            if (fd < 0 && anchor) continue;
            if (fd < 0) return 1;
        }
#endif
        if (fd == STDIN_FILENO && !deadlines(fd)) return 1;
        n42::PeerSocket socket(fd);
        bool yamux = mode == "yamux" || mode.starts_with("noise:");
        bool ready = !mode.starts_with("noise:") || socket.noise(n42::codec::unhex(mode.substr(6)));
        auto head = ready ? n42::peer_status(socket, header->hash, 0, yamux) : std::nullopt;
#ifdef N42_WITH_VM
        if (anchor && (!head || *head < anchor || (headers.size() >= anchor && *head <= headers.size() + 1))) continue;
#endif
        if (!head) return 1;
#ifdef N42_WITH_VM
        if (sync) {
            if (*head < 2) return 1;
            std::vector<int> ranges;
            for (int i = 3; !yamux && i < argc - 1; ++i) {
                int fd;
                std::string_view arg(argv[i]);
                auto [end, ec] = std::from_chars(arg.data(), arg.data() + arg.size(), fd);
                if (ec != std::errc{} || end != arg.data() + arg.size() || fd < 3) return 1;
                if (!deadlines(fd)) return 1;
                ranges.push_back(fd);
            }
            auto count = yamux ? *head : std::min<uint64_t>(*head, 1024 * ranges.size());
            std::string_view target_arg = argv[argc - 1];
            bool follow = yamux && target_arg.starts_with("follow:");
            if (follow) target_arg.remove_prefix(7);
            const bool extending = anchor && headers.size() >= anchor;
            if (anchor) count = extending ? std::min<uint64_t>(*head, headers.size() + 1024) : anchor;
            else if (auto colon = target_arg.find(':'); colon != std::string_view::npos) {
                uint64_t height{};
                auto end = target_arg.data() + colon;
                auto [ptr, ec] = std::from_chars(target_arg.data(), end, height);
                if (ec != std::errc{} || ptr != end || height < 2 || (!follow && height > count)) return 1;
                count = height;
                target_arg.remove_prefix(colon + 1);
            } else if (follow) return 1;
            auto target = anchor ? pin : n42::codec::unhex(target_arg);
            if (!store.empty() && !yamux) return 1;
            std::vector<n42::codec::Hash> roots;
            auto resumed = headers.empty() ? 0 : headers.size() - 1;
            auto checkpoint = [&](size_t height) { return store / ("peer-" + std::to_string(height) + ".chk"); };
            n42::ReplayVM vm(*genesis, !store.empty());
            auto apply = [&](const auto& h, const auto* child, auto raw, auto paid) {
                // Later witnesses prove the prefix but do not enter this checkpoint.
                if (extending && h.number >= count) return true;
                if (vm.journal) {
                    roots.push_back(h.state_root);
                    if (extending && h.number == count - 1) return true;
                    if (h.number <= resumed) return child != nullptr;
                    if (resumed && h.number == resumed + 1) {
                        auto saved = n42::load_checkpoint(checkpoint(resumed), roots);
                        if (!saved) return false;
                        vm.accounts = std::move(saved->accounts);
                        vm.state = std::move(saved->tree);
                        vm.journal = std::move(saved->journal);
                    }
                }
                return !child || vm.apply(h, child, raw, paid);
            };
            auto previous = headers.size();
            auto refused = n42::void_views ? n42::void_views->refused : 0;
            if (!n42::verify_range(*genesis, ranges, count, target, apply, yamux ? &socket : nullptr, *head,
                                   store.empty() ? nullptr : &headers, extending ? anchor : 0) ||
                (pending && !n42::void_views->certified)) {
                if (!anchor || (n42::void_views && n42::void_views->wrong)) return 1;
                headers.resize(previous);
                if (n42::void_views && n42::void_views->refused != refused)
                    retry[peer - 1] = Clock::now() + std::chrono::minutes(5);
                std::cerr << "Peer range not verified\n";
                continue;
            }
            if (pending) {
                if (!n42::save_void_views(store)) return 1;
                pending = false;
            }
            if (extending) headers.resize(--count);
            if (vm.journal && vm.checked_blocks) {
                // Publish the history last so a failed update leaves the old checkpoint usable.
                if (!n42::save_checkpoint(checkpoint(count - 1), *vm.journal, roots, vm.accounts)) return 1;
                std::string rows;
                for (const auto& h : headers) rows += hex(h) + '\n';
                if (n42::save_headers(history, rows) != n42::PublishResult::synced) return 1;
            }
            std::cout << "{\"importedHeight\":" << resumed + vm.checked_blocks
                      << ",\"checkedTransactions\":" << vm.checked_txs << "}\n" << std::flush;
            if (anchor && std::cout) continue;
            return std::cout ? 0 : 1;
        }
#endif
        std::cout << "{\"genesisHash\":\"" << hex(header->hash) << "\",\"peerHeight\":" << *head << "}\n";
        return std::cout ? 0 : 1;
    }
    std::cout << "{\"genesisHash\":\"" << hex(header->hash)
              << "\",\"stateRoot\":\"" << hex(header->state_root)
              << "\",\"configDigest\":\"" << hex(header->extra) << "\"}\n";
    return std::cout ? 0 : 1;
} catch (const std::exception& e) {
    std::cerr << "Cannot process input: " << e.what() << '\n';
    return 1;
}

int main(int argc, char** argv) {
    int status = run(argc, argv);
#ifdef N42_WITH_VM
    if (n42::void_views && n42::void_views->live && n42::void_views->wrong) {
        std::cerr << "void_views_wrong\n";
        return 3;
    }
#endif
    return status;
}
