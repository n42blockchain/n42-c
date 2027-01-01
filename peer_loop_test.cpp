#include "peer.hpp"
#include "peer_test_chunk.hpp"
#include <algorithm>
#include <arpa/inet.h>
#include <atomic>
#include <ctime>
#include <future>
#include <iostream>
#include <mutex>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

using namespace n42;
using namespace n42::codec;
using namespace std::chrono;
using namespace std::chrono_literals;

#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (0)

static const Hash genesis = [] { Hash h; h.fill(7); return h; }();
static const std::string votes = "/n42/07070707/hotstuff_consensus/ssz_snappy", blocks = "/n42/07070707/block/ssz_snappy",
                         transactions = "/n42/07070707/transaction_v2/ssz_snappy";

static void add(Data& to, Bytes bytes) { to.insert(to.end(), bytes.begin(), bytes.end()); }
static Data text(std::string_view s) { return Data(s.begin(), s.end()); }
static Data line(const std::string& s) {
    Data out{static_cast<unsigned char>(s.size() + 1)};
    add(out, text(s + '\n'));
    return out;
}
static Data frame(uint32_t id, unsigned flags, Bytes body, unsigned kind = 0, uint32_t value = 0) {
    const uint32_t words[]{htonl(kind << 16 | flags), htonl(id), htonl(kind ? value : body.size())};
    const auto* raw = reinterpret_cast<const unsigned char*>(words);
    Data out(raw, raw + sizeof words);
    add(out, body);
    return out;
}
static Data sized(Bytes body) {
    Data out;
    auto n = body.size();
    for (; n >= 128; n >>= 7) out.push_back(n | 128);
    out.push_back(n);
    add(out, body);
    return out;
}
static Data field(unsigned char tag, Bytes body) {
    Data out{tag};
    add(out, sized(body));
    return out;
}
static Data publication(const std::string& topic, Bytes packet) {
    auto message = field(18, packet);
    add(message, field(34, text(topic)));
    return sized(field(18, message));
}

// A subscribed node with a scripted peer. Its socket limits are those of a real connection.
struct Link {
    int fd[2];
    std::unique_ptr<PeerSocket> node, remote;
    explicit Link(bool with_transactions = false, uint32_t first_grant = 0, bool small = false) {
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, fd)) std::abort();
        const int capacity = 8192;
        if (small) setsockopt(fd[0], SOL_SOCKET, SO_SNDBUF, &capacity, sizeof capacity);
        const timeval limit{5, 0};
        for (int option : {SO_RCVTIMEO, SO_SNDTIMEO}) setsockopt(fd[0], SOL_SOCKET, option, &limit, sizeof limit);
        setsockopt(fd[1], SOL_SOCKET, SO_SNDTIMEO, &limit, sizeof limit); // Not every system ends a blocked send on shutdown.
        node = std::make_unique<PeerSocket>(fd[0], genesis);
        remote = std::make_unique<PeerSocket>(fd[1]);
        Data join{8, 1};
        add(join, field(18, text(blocks)));
        const auto hello = line("/multistream/1.0.0"), mesh = line("/meshsub/1.2.0");
        for (const auto& part : {frame(2, 1, hello), frame(2, 0, mesh), frame(2, 0, sized(field(10, join))), frame(1, 2, {}, 1, first_grant),
                                 frame(1, 2, hello), frame(1, 0, mesh)}) remote->send_all(part);
        if (!node->subscribe(1, with_transactions)) std::abort();
        run(50ms);
        unsigned char greeting[4096];
        while (recv(fd[1], greeting, sizeof greeting, MSG_DONTWAIT) > 0) {}
    }
    ~Link() {
        hang_up();
        for (int end : fd) close(end);
    }
    // Ends the threads that read from this link, also after a failed check.
    struct End {
        const Link& link;
        ~End() { link.hang_up(); }
    };
    void hang_up() const { for (int end : fd) shutdown(end, SHUT_RDWR); }
    void run(milliseconds time) {
        node->deadline = steady_clock::now() + time;
        node->next_publication(genesis);
    }
    // The next frame from the node.
    struct Frame { uint32_t stream; unsigned char kind, flags; Data body; };
    std::optional<Frame> next() const {
        Data header(12);
        if (!remote->receive(header)) return {};
        uint32_t words[3];
        std::ranges::copy(header, reinterpret_cast<unsigned char*>(words));
        Frame out{ntohl(words[1]), header[1], header[3], Data(header[1] ? 0 : ntohl(words[2]))};
        if (!remote->receive(out.body)) return {};
        return out;
    }
    void request_block(uint32_t stream) const {
        remote->send_all(frame(stream, 1, line("/multistream/1.0.0")));
        remote->send_all(frame(stream, 0, line("/rpc/block_by_hash/1/ssz_snappy")));
        remote->send_all(frame(stream, 4, Hash{}));
    }
    // Leaves part of a block unsent, because the peer reads nothing.
    void fill(uint32_t stream) {
        node->lookup = [](uint64_t, const Hash*) { return Data(1 << 20, 42); };
        request_block(stream);
        run(300ms);
    }
};
static auto background(auto work) { return std::async(std::launch::async, std::move(work)); }

// A frame that comes byte by byte holds up neither the deadline nor another peer, and ends its connection in time.
static int slow_frame() {
    Link slow, other;
    const std::reference_wrapper<PeerSocket> peers[]{*slow.node, *other.node};
    const auto bytes = frame(2, 0, publication(votes, Data(100, 1)));
    std::atomic_bool end{};
    auto sent = background([&] {
        for (size_t i = 0; i < bytes.size() && !end; ++i) {
            send(slow.fd[1], &bytes[i], 1, MSG_NOSIGNAL);
            std::this_thread::sleep_for(100ms);
        }
        return true;
    });
    const Link::End ends[]{{slow}, {other}};
    auto turn = [&](milliseconds time) {
        slow.node->deadline = steady_clock::now() + time;
        return PeerSocket::next_from(peers, genesis, {});
    };
    const auto start = steady_clock::now();
    const bool nothing = !turn(300ms) && slow.node->expired && steady_clock::now() - start < 1s;
    other.remote->send_all(frame(2, 0, publication(votes, Data{2})));
    const auto vote = turn(300ms);
    const bool kept = !slow.node->disconnected;
    while (!slow.node->disconnected && steady_clock::now() - start < 8s) turn(1s);
    end = true;
    sent.wait();
    CHECK(nothing && vote && vote->packet == Data{2} && kept);
    CHECK(slow.node->disconnected && !other.node->disconnected && steady_clock::now() - start < 6s);
    return 0;
}

// A frame that has begun here can end in the answer to a question. Then nothing is stalled.
static int split_frame() {
    Link link;
    const auto bytes = frame(2, 0, publication(votes, Data{1}));
    const auto half = bytes.size() / 2;
    link.remote->send_all(Bytes(bytes).first(half));
    link.run(100ms);
    link.remote->send_all(Bytes(bytes).subspan(half));
    Data all(bytes.size());
    CHECK(link.node->receive(all) && all == bytes);
    link.run(6s);
    CHECK(!link.node->disconnected);
    return 0;
}

// A pending ping echo must not delay data or change the advertised stream credit.
static int stream_credit() {
    Link link;
    constexpr unsigned half = 128 << 10;
    auto sent = background([&] {
        return link.remote->send_all(frame(0, 1, {}, 2, 42)) &&
               link.remote->send_all(frame(3, 0, Data(half, 7))) &&
               link.remote->send_all(frame(3, 4, Data(2 * half, 7)));
    });
    const Link::End end{link};
    Data body(3 * half);
    CHECK(PeerStream(*link.node, 3).read(body) && sent.get() && body == Data(body.size(), 7));
    auto expected = frame(0, 2, {}, 2, 42);
    add(expected, frame(3, 0, {}, 1, half));
    Data reply(expected.size());
    CHECK(recv(link.fd[1], reply.data(), reply.size(), MSG_DONTWAIT) == ssize_t(reply.size()) && reply == expected);
    return 0;
}

// A lookup that gets no answer in time ends its own stream. A late answer does not disturb the connection.
static int late_answer() {
    for (int answers : {0, 1, 2, 3}) { // Frames that come before the peer goes silent.
        Link link;
        const Data hello = line("/multistream/1.0.0"), protocol = line("/rpc/block_by_hash/1/ssz_snappy");
        const std::array replies{frame(3, 2, hello), frame(3, 0, protocol), frame(3, 0, Data{0, 7, 7, 7, 7})};
        for (int i = 0; i < answers; ++i) link.remote->send_all(replies[i]);
        bool refused = false;
        const auto begin = steady_clock::now();
        CHECK(link.node->proposal_block(3, Hash{}, &refused, begin + 200ms).empty());
        const auto took = steady_clock::now() - begin;
        CHECK(took >= 200ms && took < 1s && refused && !link.node->disconnected);
        bool reset = false;
        while (!reset) {
            auto got = link.next();
            CHECK(got);
            reset = got->stream == 3 && got->flags == 8;
        }
        for (int i = answers; i < 3; ++i) link.remote->send_all(replies[i]);
        link.remote->send_all(frame(3, 4, Data(1000, 5)));
        // The next request on the same connection finds its own answer, and so does a vote.
        link.remote->send_all(frame(5, 8, {}, 1));
        refused = false;
        CHECK(link.node->proposal_block(5, Hash{}, &refused, steady_clock::now() + 1s).empty());
        CHECK(refused && !link.node->disconnected);
        link.remote->send_all(frame(2, 0, publication(votes, Data(100, 1))));
        link.node->deadline = steady_clock::now() + 1s;
        CHECK(link.node->next_publication(genesis) && !link.node->disconnected);
    }
    return 0;
}

// Peers are asked for their heights at once. A silent one or a refusal ends its own stream only.
static int statuses() {
    int fd[3][2];
    std::vector<std::unique_ptr<PeerSocket>> nodes, remotes;
    const Data hello = line("/multistream/1.0.0"), protocol = line("/rpc/status/1/ssz_snappy"), yamux = line("/yamux/1.0.0");
    // Reads one request and returns its body.
    auto request = [](PeerSocket& remote) {
        for (Data body;;) {
            Data header(12);
            if (!remote.receive(header)) return Data{};
            uint32_t words[3];
            std::ranges::copy(header, reinterpret_cast<unsigned char*>(words));
            if (!header[1]) {
                body.resize(ntohl(words[2]));
                if (!remote.receive(body)) return Data{};
            }
            if (header[3] & 4) return body;
        }
    };
    auto answer = [&](PeerSocket& remote, uint32_t id, Bytes status) {
        Data body{0};
        add(body, status);
        return remote.send_all(frame(id, 4, body));
    };
    for (auto& pair : fd) {
        CHECK(!socketpair(AF_UNIX, SOCK_STREAM, 0, pair));
        const timeval limit{5, 0};
        for (int end : pair) setsockopt(end, SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit);
        auto& node = *nodes.emplace_back(std::make_unique<PeerSocket>(pair[0], genesis));
        auto& remote = *remotes.emplace_back(std::make_unique<PeerSocket>(pair[1]));
        CHECK(remote.send_all(hello) && remote.send_all(yamux) && remote.send_all(frame(1, 2, hello)) &&
              remote.send_all(frame(1, 0, protocol)));
        auto serving = background([&] {
            Data lines(hello.size() + yamux.size());
            return remote.receive(lines) && answer(remote, 1, request(remote));
        });
        CHECK(peer_status(node, genesis, 5, true) == 5 && serving.get());
    }
    std::vector<PeerStream> asked;
    for (auto& node : nodes) CHECK(asked.emplace_back(*node, 3).ask_status());
    // The first peer stays silent, the second one refuses, and the third one answers.
    for (int at : {1, 2}) CHECK(remotes[at]->send_all(frame(3, 2, hello)) && remotes[at]->send_all(frame(3, 0, protocol)));
    CHECK(remotes[1]->send_all(frame(3, 4, Data{3, 1, 2})));
    CHECK(answer(*remotes[2], 3, request(*remotes[2])));
    const auto begin = steady_clock::now();
    const std::array<std::optional<uint64_t>, 3> expected{std::nullopt, std::nullopt, 5};
    for (int at = 0; at < 3; ++at) {
        CHECK(asked[at].status(std::max(begin + 300ms, steady_clock::now() + 20ms)) == expected[at]);
        CHECK(asked[at].was_refused() == (at < 2) && asked[at].was_silent() == !at && !nodes[at]->disconnected);
    }
    const auto took = steady_clock::now() - begin;
    CHECK(took >= 300ms && took < 2s);
    // A frame that has begun in time may end 200 ms late. The link stays. It is an answer, or the peer was silent.
    for (int at : {0, 1}) {
        PeerStream question(*nodes[at], 5);
        CHECK(question.ask_status());
        Data late;
        if (at) late = frame(3, 0, Data(1000, 1)); // Still of the question before.
        else {
            Data body{0};
            add(body, request(*remotes[at]));
            late = frame(5, 4, body);
            CHECK(remotes[at]->send_all(frame(5, 2, hello)) && remotes[at]->send_all(frame(5, 0, protocol)));
        }
        CHECK(remotes[at]->send_all(Bytes(late).first(20)));
        const auto start = steady_clock::now();
        auto rest = background([&] {
            std::this_thread::sleep_until(start + 500ms);
            return remotes[at]->send_all(Bytes(late).subspan(20));
        });
        const auto height = question.status(start + 300ms, start + 800ms);
        const auto waited = steady_clock::now() - start;
        CHECK(rest.get() && waited >= 500ms && waited < 750ms && !nodes[at]->disconnected);
        CHECK(height == (at ? std::nullopt : std::optional<uint64_t>(5)) && question.was_silent() == bool(at));
    }
    // The same budget applies when the echo's header arrives before its payload.
    PeerStream split(*nodes[2], 5);
    CHECK(split.ask_status());
    const auto echo = frame(5, 2, hello);
    CHECK(remotes[2]->send_all(Bytes(echo).first(12)));
    auto delayed = background([&] {
        std::this_thread::sleep_for(1500ms);
        remotes[2]->send_all(Bytes(echo).subspan(12));
    });
    const auto start = steady_clock::now();
    const auto height = split.status(start + 1s);
    const auto elapsed = steady_clock::now() - start;
    delayed.get();
    CHECK(!height && elapsed >= 900ms && elapsed < 1350ms);
    for (auto& pair : fd) for (int end : pair) close(end);
    return 0;
}

// An answer that comes byte by byte inside one frame costs the link half a second after the time for all answers.
// Peers share that half second.
static int slow_answers() {
    for (bool proof : {false, true}) {
        std::array<Link, 2> links;
        const auto protocol = line(proof ? "/rpc/view_cert/1/ssz_snappy" : "/rpc/status/1/ssz_snappy");
        std::atomic_bool stop = false;
        std::vector<std::future<void>> writing;
        for (auto& link : links) {
            link.remote->send_all(frame(3, 2, line("/multistream/1.0.0")));
            link.remote->send_all(frame(3, 0, protocol));
            writing.push_back(background([&] {
                Data body(100);
                body[1] = 72; // A good length, so that only the time can end it.
                const auto reply = frame(3, 4, body);
                for (size_t i = 0; i < reply.size() && !stop; ++i) {
                    if (!link.remote->send_all(Bytes(reply).subspan(i, 1))) break;
                    std::this_thread::sleep_for(100ms);
                }
            }));
        }
        const auto begin = steady_clock::now();
        for (auto& link : links) {
            PeerStream question(*link.node, 3);
            const auto until = std::max(begin + 1s, steady_clock::now() + 20ms);
            if (proof) CHECK(!question.view_proof(until, begin + 1500ms).kind);
            else CHECK(!question.status(until, begin + 1500ms));
            // Inside a frame the record order cannot be kept.
            CHECK(link.node->disconnected);
        }
        const auto took = steady_clock::now() - begin;
        stop = true;
        CHECK(took >= 1500ms && took < 1900ms);
    }
    return 0;
}

// Other traffic does not move the deadline, neither whole frames nor parts of one.
static int busy_lookup() {
    for (bool whole : {true, false}) {
        Link link;
        std::atomic_bool stop = false;
        auto writing = background([&] {
            const auto one = whole ? frame(2, 0, publication(votes, Data(10, 1))) : frame(2, 0, Data(2000, 1));
            for (size_t i = 0; !stop; i = whole ? 0 : i + 1) {
                if (!link.remote->send_all(whole ? Bytes(one) : Bytes(one).subspan(i, 1))) break;
                std::this_thread::sleep_for(5ms);
            }
        });
        bool refused = false;
        const auto begin = steady_clock::now();
        CHECK(link.node->proposal_block(3, Hash{}, &refused, begin + 300ms).empty());
        const auto took = steady_clock::now() - begin;
        stop = true;
        // Inside a frame the record order cannot be kept.
        CHECK(took < 1s && refused == whole && link.node->disconnected != whole);
    }
    return 0;
}

// A route that is gone is no reason to give up the others.
static int lost_route() {
    Link gone, live;
    std::array both{std::ref(*gone.node), std::ref(*live.node)};
    gone.hang_up();
    while (gone.node->publish_vote(Data(100, 1))) {}
    CHECK(gone.node->disconnected && !gone.node->can_publish() && !gone.node->can_publish(true));
    live.remote->send_all(frame(2, 0, publication(votes, Data(100, 1))));
    gone.node->deadline = steady_clock::now() + 2s;
    auto got = PeerSocket::next_from(both, genesis, {});
    CHECK(got && &got->source.get() == live.node.get() && live.node->can_publish());
    CHECK(!gone.node->next_publication(genesis) && !gone.node->expired);
    return 0;
}

// The idle loop sends a local batch on its topic. The queue is bounded and closed without a subscription.
// A caller that has something else to do, such as a new connection to take in, needn't wait for a message or the deadline.
static int interruption() {
    Link link;
    int asked = 0;
    link.node->interrupted = [&] { return ++asked == 3; };
    const auto start = steady_clock::now();
    link.node->deadline = start + 5s;
    CHECK(!link.node->next_publication(genesis) && asked == 3);
    CHECK(!link.node->expired && !link.node->disconnected && steady_clock::now() - start < 3s);
    return 0;
}

static int publication_order() {
    Link link(true);
    auto& node = *link.node;
    node.deadline = steady_clock::now() + 3s;
    const std::array<Data, 1> batch{Data{2, 1, 2, 3}};
    Data rpc;
    for (int i = 0; i < 33; ++i) add(rpc, publication(transactions, encode_tx_gossip(batch)));
    add(rpc, publication("/n42/h2/4/ssz_snappy", Data{7}));
    CHECK(link.remote->send_all(frame(2, 0, rpc)));
    auto decide = node.next_publication(genesis);
    CHECK(decide && decide->decisions && node.has_transactions() && !node.deferred_evictions);
    CHECK(decide->retain());
    PeerSocket::Publication inspected{Data{5}, false, node};
    CHECK(inspected.retain_timeout());
    for (unsigned char i = 1; i <= 31; ++i) {
        PeerSocket::Publication pending{Data{i}, false, node};
        CHECK(pending.retain());
    }
    for (unsigned char i = 31; i; --i) {
        auto got = node.next_publication(genesis);
        CHECK(got && !got->decisions && got->packet == Data{i});
    }
    auto last = node.next_publication(genesis);
    CHECK(last && last->decisions && last->packet == decide->packet);
    return 0;
}

// More transactions come beside an answer than the buffer holds. They go, and the votes and the link stay.
static int transactions_beside_an_answer() {
    Link link(true);
    std::jthread peer([&] {
        link.remote->send_all(frame(2, 0, publication(votes, Data{1})));
        for (int i = 0; i < 40; ++i) {
            link.remote->send_all(frame(2, 0, publication(transactions, Data(100'000, 5))));
            if (i == 20) link.remote->send_all(frame(2, 0, publication(votes, Data{2})));
        }
        const auto split = publication(votes, Data{3}); // Its end comes after the answer.
        link.remote->send_all(frame(2, 0, Bytes(split).first(9)));
        link.remote->send_all(frame(3, 8, {}));
        link.remote->send_all(frame(2, 0, Bytes(split).subspan(9)));
    });
    Link::End end{link};
    bool refused = false;
    CHECK(link.node->proposal_block(3, Hash{}, &refused, steady_clock::now() + 2s).empty() && refused && !link.node->disconnected);
    for (unsigned char i = 1; i <= 3; ++i) {
        link.node->deadline = steady_clock::now() + 1s;
        const auto vote = link.node->next_publication(genesis);
        CHECK(vote && vote->packet == Data{i});
    }
    return 0;
}

static int local_transaction() {
    Link on(true), off;
    const Data raw{2, 1, 2, 3};
    std::array peers{std::ref(*on.node), std::ref(*off.node)};
    std::vector<Data> batch(256, raw);
    bool sent = false;
    on.node->local_transactions = [&] {
        if (!sent) PeerSocket::publish_transactions(peers, batch);
        sent = true;
    };
    PeerSocket::publish_transactions(peers, {});
    on.run(300ms);
    on.node->local_transactions = {};
    CHECK(sent);
    off.run(50ms);
    const timeval limit{2, 0};
    CHECK(!setsockopt(on.fd[1], SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit));
    auto got = on.next();
    CHECK(got && got->stream == 1 && got->body == publication(transactions, encode_tx_gossip(batch)));
    unsigned char extra;
    CHECK(recv(on.fd[1], &extra, 1, MSG_DONTWAIT) < 0 && recv(off.fd[1], &extra, 1, MSG_DONTWAIT) < 0);
    for (int i = 0; i < 100'000; ++i) PeerSocket::publish_transactions(peers, {&raw, 1});
    const auto details = on.node->drop_details();
    const auto queued = std::stoul(details.substr(details.find("waiting_bytes=") + 14));
    CHECK(queued > 319 << 10 && queued <= 320 << 10);
    size_t bytes = 0;
    auto reading = background([&] {
        while (auto more = on.next()) bytes += more->body.size();
    });
    on.run(300ms);
    CHECK(!on.node->disconnected);
    on.hang_up();
    reading.get();
    // This peer grants one default window and no more.
    CHECK(bytes > 200 << 10 && bytes <= 256 << 10);
    return 0;
}

// A gossip stream may use all that the peer grants: with its first answer, or at the half and then during a lookup.
static int gossip_window() {
    for (uint32_t first_grant : {0u, 1u << 20}) {
        Link link(false, first_grant);
        const Data vote(20'000, 1);
        const int count = first_grant ? 60 : 20; // More than the first 256 KiB.
        std::atomic<int> arrived = 0;
        auto reading = background([&] {
            size_t taken = 0;
            bool granted = first_grant != 0;
            const auto wanted = publication(votes, vote).size();
            while (auto got = link.next()) {
                if (got->stream == 3 && got->kind == 0 && got->flags == 4) {
                    if (!granted) link.remote->send_all(frame(1, 0, {}, 1, taken)); // More than the half was read.
                    granted = true;
                    link.remote->send_all(frame(3, 8, {}, 1));
                } else if (got->stream == 3 && got->kind == 1) {
                    link.remote->send_all(frame(3, 2, line("/multistream/1.0.0")));
                    link.remote->send_all(frame(3, 0, line("/rpc/block_by_hash/1/ssz_snappy")));
                } else if (got->stream == 1) {
                    taken += got->body.size();
                    arrived = taken / wanted;
                }
            }
        });
        const Link::End end{link};
        for (int i = 0; i < count; ++i) {
            bool refused = false;
            if (i == 10) CHECK(link.node->proposal_block(3, Hash{}, &refused, steady_clock::now() + 2s).empty() && refused);
            CHECK(link.node->publish_vote(vote));
            link.run(5ms);
        }
        link.run(200ms);
        CHECK(arrived == count && !link.node->disconnected);
    }
    return 0;
}

// A peer that takes no vote for five seconds is dropped, and costs no time from then on.
static int stalled() {
    Link slow(false, 0, true), live;
    slow.fill(4);
    CHECK(slow.node->publish_vote(Data(100, 1)));
    std::array both{std::ref(*live.node), std::ref(*slow.node)};
    live.node->deadline = steady_clock::now() + 7s;
    auto used = [] {
        timespec t;
        clock_gettime(CLOCK_THREAD_CPUTIME_ID, &t);
        return t.tv_sec * 1000 + t.tv_nsec / 1'000'000;
    };
    const auto before = used();
    CHECK(!PeerSocket::next_from(both, genesis, {}) && live.node->expired && !live.node->disconnected);
    CHECK(slow.node->disconnected && slow.node->drop_details().find("rule=vote-stalled") != std::string::npos);
    CHECK(used() - before < 500);
    return 0;
}

// The time in which the node does something else is not the peer's.
static int busy() {
    Link link(false, 0, true);
    link.fill(4);
    CHECK(link.node->publish_vote(Data(100, 1)));
    std::atomic_bool arrived = false;
    auto reading = background([&] {
        while (auto got = link.next())
            if (got->stream == 1 && got->body == publication(votes, Data(100, 1))) arrived = true;
    });
    std::this_thread::sleep_for(5500ms);
    link.run(500ms);
    CHECK(arrived && !link.node->disconnected);
    link.hang_up();
    return 0;
}

// A peer that always has something to say does not keep the others from their blocks and votes.
static int flood() {
    Link loud(true), quiet;
    quiet.node->lookup = [](uint64_t, const Hash*) { return Data(300'000, 5); };
    std::array both{std::ref(*loud.node), std::ref(*quiet.node)};
    PeerSocket::queue_push(std::span(both).last(1), 3, genesis, Data(20'000'000, 9));
    std::atomic_bool stop = false, vote = false, reply = false;
    std::mutex quiet_write;
    auto reading = background([&] {
        Data end;
        while (auto got = quiet.next()) {
            if (got->kind) continue;
            if (got->stream == 4 && got->body.size() > 1000) reply = true;
            if (got->stream == 1) {
                add(end, got->body);
                if (end.size() > 400) end.erase(end.begin(), end.end() - 400);
                if (!std::ranges::search(end, Data(100, 201)).empty()) vote = true;
            }
            std::lock_guard lock(quiet_write);
            quiet.remote->send_all(frame(got->stream, 0, {}, 1, got->body.size()));
        }
    });
    quiet.run(5ms); // Enough to begin with the block, so that the vote has to wait for its end.
    auto replies = background([&] { while (loud.next()) {} });
    auto writing = background([&] {
        Data many;
        while (many.size() < 1 << 20) add(many, frame(2, 0, publication(transactions, Data(60, 1))));
        PeerSocket sender(loud.fd[1]); // The reader and writer keep separate state on shutdown.
        while (!stop && sender.send_all(many)) {}
    });
    const Link::End end_loud{loud}, end_quiet{quiet};
    std::this_thread::sleep_for(100ms);
    {
        std::lock_guard lock(quiet_write);
        quiet.request_block(4);
    }
    CHECK(quiet.node->publish_vote(Data(100, 201)));
    loud.node->deadline = steady_clock::now() + 4s;
    PeerSocket::next_from(both, genesis, {});
    stop = true;
    loud.hang_up();
    CHECK(vote && reply && !quiet.node->disconnected);
    quiet.hang_up();
    return 0;
}

// The turn goes on in the next call, although each call ends with a publication from another peer.
static int turns() {
    Link first, second, voter;
    std::array all{std::ref(*first.node), std::ref(*second.node), std::ref(*voter.node)};
    std::array<std::atomic<size_t>, 2> taken{};
    std::vector<std::future<void>> reading;
    int at = 0;
    for (Link* link : {&first, &second}) {
        link->node->lookup = [](uint64_t, const Hash*) { return Data(200'000, 5); };
        link->request_block(4);
        link->run(5ms); // Takes the request, and may write some of the block.
        reading.push_back(background([link, &sum = taken[at++]] { while (auto got = link->next()) sum += got->body.size(); }));
    }
    const Link::End end_first{first}, end_second{second};
    // Until the readers have taken all that was written.
    auto settled = [&] {
        for (std::array<size_t, 2> last{};;) {
            std::this_thread::sleep_for(200ms);
            const std::array now{taken[0].load(), taken[1].load()};
            if (now == last) return now;
            last = now;
        }
    };
    const auto before = settled();
    for (int i = 0; i < 8; ++i) {
        voter.remote->send_all(frame(2, 0, publication(votes, Data(100, i))));
        first.node->deadline = steady_clock::now() + 2s;
        CHECK(PeerSocket::next_from(all, genesis, {}));
        // A peer with a full buffer loses its turn. Let the reader take the fragment of this call.
        for (int wait = 0; wait < 100 && taken[0] + taken[1] < before[0] + before[1] + (i + 1) * 16384; ++wait)
            std::this_thread::sleep_for(5ms);
    }
    const auto after = settled();
    const auto one = after[0] - before[0], two = after[1] - before[1];
    CHECK(one && two && std::max(one, two) - std::min(one, two) <= 20'000);
    return 0;
}

namespace n42 {
uint32_t checksum(codec::Bytes data);
struct TransferTest {
    static int lookup_during_push() {
        Link link;
        auto& node = *link.node;
        unsigned calls = 0;
        node.lookup = [&](uint64_t, const Hash*) { ++calls; return Data{42}; };
        CHECK(node.respond(4, 1, line("/multistream/1.0.0"), 0, true));
        CHECK(node.respond(4, 0, line("/rpc/block_push/1/ssz_snappy"), 0, true));
        CHECK(node.respond(4, 0, Data(140 << 10), 0, true));
        link.request_block(6);
        link.run(100ms);
        CHECK(calls == 1 && node.inbound[1].space && !node.inbound[2].id);
        return 0;
    }

    static int ranges() {
        Link a, b, c, d;
        std::array peers{std::ref(*a.node), std::ref(*b.node), std::ref(*c.node), std::ref(*d.node)};
        Data raw(52), query;
        raw[0] = 20;
        raw[4] = 3;
        raw[12] = raw[44] = 1;
        chunk(query, raw);
        for (PeerSocket& node : peers) {
            node.lookup = [](uint64_t, const Hash*) { return Data(64, 42); };
            CHECK(node.respond(4, 1, line("/multistream/1.0.0"), 0, true));
            CHECK(node.respond(4, 0, line("/rpc/bodies_by_range/1/ssz_snappy"), 0, true));
            CHECK(node.respond(4, 4, query, 0, true));
            CHECK(node.requests == 7);
        }
        auto now = steady_clock::now(), wake = now + 10s;
        for (int body = 1; body <= 3; ++body, now += 3s) {
            for (size_t i = 0; i < peers.size(); ++i) CHECK(PeerSocket::schedule(peers, now, wake));
            for (PeerSocket& node : peers) {
                auto& slot = node.inbound[1];
                CHECK(slot.id == 4 && slot.space && slot.granted == now);
                CHECK(node.flush_blocks(slot, true));
                CHECK(body == 3 ? !slot.id : slot.left == uint64_t(3 - body) && !slot.space);
            }
        }
        return 0;
    }

    // Use a simulated clock and reservations, without waiting for a real timeout.
    static int run() {
        Link a, b, c;
        auto start = steady_clock::now(), wake = start + 10s;
        std::array peers{std::ref(*b.node), std::ref(*a.node), std::ref(*c.node)};
        auto& first = a.node->inbound[3];
        auto& second = b.node->inbound[3];
        first.id = second.id = 8;
        first.push = second.push = true;
        CHECK(a.node->reserve(first, false) && b.node->reserve(second, false));
        CHECK(first.space->size() == 193 << 20);
        first.granted = start;
        second.granted = start + 1s;
        CHECK(PeerSocket::schedule(peers, start + 6s, wake) && first.space && second.space);
        auto& cache = c.node->pushed;
        cache = Data{42};
        c.node->cached = BlockSpace::take(cache.size());
        unsigned calls = 0;
        c.node->lookup = [&](uint64_t, const Hash*) { ++calls; return Data{42}; };
        c.request_block(4);
        c.run(50ms);
        CHECK(!calls && !cache.empty());
        first.progress = start + 4900ms;
        CHECK(PeerSocket::schedule(peers, start + 4999ms, wake) && first.space);
        CHECK(PeerSocket::schedule(peers, start + 5s, wake) && !first.space && second.space);
        CHECK(PeerSocket::schedule(peers, start + 5s, wake) && calls == 1 && !cache.empty());
        CHECK(!a.node->disconnected && !b.node->disconnected && !c.node->disconnected);
        auto& range = b.node->inbound[2];
        range.range = true;
        CHECK(b.node->reserve(range, false));
        CHECK(range.space->size() == 129 << 20);
        auto& other = b.node->inbound[1];
        other.by_hash = true;
        CHECK(!b.node->reserve(other, false) && other.waiting && !other.space);
        return 0;
    }
};
}

static int transfer_order() {
    Link first, second;
    auto reserved = BlockSpace::take(BlockSpace::limit);
    CHECK(reserved);
    std::vector<int> order;
    auto queue = [&](Link& link, int index) {
        link.node->lookup = [&, index](uint64_t, const Hash*) {
            order.push_back(index);
            return Data(64, 42);
        };
        link.request_block(4);
        link.run(50ms);
    };
    queue(first, 1);
    queue(second, 2);
    CHECK(order.empty());
    reserved.reset();
    std::array peers{std::ref(*second.node), std::ref(*first.node)};
    second.node->deadline = steady_clock::now() + 200ms;
    PeerSocket::next_from(peers, genesis, {});
    CHECK((order == std::vector<int>{1, 2}));
    CHECK(!first.node->disconnected && !second.node->disconnected);
    return 0;
}

static int transfer_budget() {
    // Reserve the budget without allocating the payloads. A second owner keeps the reservation alive.
    auto first = BlockSpace::take(BlockSpace::limit);
    CHECK(first);
    auto last = first;
    first.reset();
    Link link;
    unsigned lookups = 0;
    link.node->lookup = [&](uint64_t, const Hash*) { ++lookups; return Data(64, 42); };
    link.request_block(4);
    CHECK(link.remote->send_all(frame(2, 0, publication(votes, Data{1}))));
    link.node->deadline = steady_clock::now() + 1s;
    auto vote = link.node->next_publication(genesis);
    CHECK(vote && vote->packet == Data{1} && !lookups && !link.node->disconnected);
    last.reset();
    link.run(100ms);
    CHECK(lookups == 1 && !link.node->disconnected && BlockSpace::take(BlockSpace::limit));
    return 0;
}

// A protocol that the node lacks gets "na", and the stream stays for the next proposal. A stream has four of them.
static int unknown_protocols() {
    Link link;
    const Link::End end{link};
    const auto hello = line("/multistream/1.0.0"), na = line("na"), by_hash = line("/rpc/block_by_hash/1/ssz_snappy");
    link.node->lookup = [](uint64_t, const Hash*) { return Data(100, 42); };
    const timeval limit{2, 0};
    CHECK(!setsockopt(link.fd[1], SOL_SOCKET, SO_RCVTIMEO, &limit, sizeof limit));
    auto ask = [&](uint32_t stream, std::initializer_list<Data> lines, size_t piece) {
        Data all = hello;
        for (const auto& one : lines) add(all, one);
        for (size_t at = 0; at < all.size(); at += piece)
            link.remote->send_all(frame(stream, at ? 0 : 1, Bytes(all).subspan(at, std::min(piece, all.size() - at))));
        link.run(100ms);
    };
    auto answers = [&](uint32_t stream, std::initializer_list<Data> lines) {
        for (const auto& one : lines)
            for (size_t at = 0; at < one.size();) {
                const auto got = link.next();
                if (!got || got->stream != stream) return false;
                if (got->kind) continue;
                if (got->body.size() > one.size() - at || !std::ranges::equal(got->body, Bytes(one).subspan(at, got->body.size()))) return false;
                at += got->body.size();
            }
        return true;
    };
    auto reset = [&](uint32_t stream) {
        for (;;) {
            const auto got = link.next();
            if (!got || got->stream != stream || !got->body.empty()) return false;
            if (got->flags & 8) return true;
        }
    };
    const auto ping = line("/ipfs/ping/1.0.0"), status = line("/rpc/status/2/ssz_snappy"), newer = line("/meshsub/1.3.0");
    // Whole and in pieces: nothing in common, and equal up to the version.
    uint32_t stream = 2;
    for (size_t piece : {1000, 7}) {
        ask(stream += 2, {ping, status, newer, line("ls"), by_hash}, piece);
        CHECK(answers(stream, {hello, na, na, na, na, by_hash}));
        link.remote->send_all(frame(stream, 4, Hash{}));
        link.run(100ms);
        const auto block = link.next();
        CHECK(block && block->stream == stream && block->body.size() > 100);
    }
    ask(stream += 2, {ping, ping, ping, ping, ping}, 1000);
    CHECK(answers(stream, {hello, na, na, na, na}) && reset(stream));
    // Neither a line without its end nor one that is too long.
    for (Data wrong : {Data{3, 'l', 's', 's'}, Data{0x80, 1}, Data{0}}) {
        ask(stream += 2, {wrong}, 1000);
        CHECK(answers(stream, {hello}) && reset(stream));
    }
    CHECK(!link.node->disconnected);
    return 0;
}

int main() {
    {
        // The checksum by the CPU's instruction is the one of Boost, also for data that does not begin at a word.
        Data bytes(65536 + 8);
        for (size_t i = 0; i < bytes.size(); ++i) bytes[i] = i * 7 + (i >> 8);
        auto compare = [&](size_t size) {
            for (size_t at = 0; at < 8; ++at) {
                const auto part = Bytes(bytes).subspan(at, size);
                boost::crc_optimal<32, 0x1edc6f41, 0xffffffff, 0xffffffff, true, true> crc;
                crc.process_bytes(part.data(), part.size());
                if (checksum(part) != std::rotr(uint32_t(crc.checksum()), 15) + 0xa282ead8u) return false;
            }
            return true;
        };
        for (size_t size = 0; size <= 64; ++size) if (!compare(size)) return 1;
        for (size_t size : {1000, 4095, 65535, 65536}) if (!compare(size)) return 1;
        CHECK(checksum(Bytes(reinterpret_cast<const unsigned char*>("123456789"), 9)) == std::rotr(0xe3069283u, 15) + 0xa282ead8u);
    }
    for (bool intercept : {false, true}) {
        Link link;
        PeerStream stream(*link.node, 3);
        auto hello = line("/multistream/1.0.0");
        unsigned calls = 0;
        if (intercept) stream.on_inbound = [&](uint32_t id, unsigned flags, Bytes data, uint32_t credit) {
            ++calls;
            return id == 4 && flags == 1 && std::ranges::equal(data, hello) && !credit;
        };
        CHECK(link.remote->send_all(frame(4, 1, hello)));
        CHECK(link.remote->send_all(frame(3, 0, PeerStream::rpc_frame(Data{42}))));
        CHECK(stream.rpc_chunk(1) == Data{42} && calls == unsigned(intercept));
        if (!intercept) {
            auto ack = link.next();
            CHECK(ack && ack->stream == 4 && ack->kind == 1 && ack->flags == 2);
        }
    }
    CHECK(!stream_credit());
    CHECK(!TransferTest::lookup_during_push());
    CHECK(!TransferTest::ranges());
    CHECK(!TransferTest::run());
    CHECK(!transfer_order());
    CHECK(!transfer_budget());
    {
        // Three distinct maximum-sized replies share a budget, but not a connection.
        Link links[3];
        for (auto& link : links) {
            link.node->lookup = [](uint64_t, const Hash*) { return Data(64 << 20, 42); };
            link.request_block(4);
            CHECK(link.remote->send_all(frame(2, 0, publication(votes, Data{1}))));
            link.node->deadline = steady_clock::now() + 10s;
            auto vote = link.node->next_publication(genesis);
            CHECK(vote && vote->packet == Data{1} && !link.node->disconnected);
        }
        CHECK(!BlockSpace::take(BlockSpace::limit - (192 << 20)));
        CHECK(BlockSpace::take(BlockSpace::limit - (195 << 20)));
    }
    CHECK(BlockSpace::take(BlockSpace::limit));
    std::vector<std::future<int>> all;
    for (auto* one : {unknown_protocols, publication_order, interruption, late_answer, statuses, slow_answers, slow_frame, split_frame, busy_lookup, lost_route, transactions_beside_an_answer, local_transaction, gossip_window, stalled, busy, flood, turns}) all.push_back(std::async(std::launch::async, one));
    int failed = 0;
    for (auto& one : all) failed |= one.get();
    return failed;
}
