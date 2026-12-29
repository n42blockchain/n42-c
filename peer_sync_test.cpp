#include "peer.hpp"
#include "json_input.hpp"
#include "recording.hpp"
#include "peer_test_chunk.hpp"
#include <cerrno>
#include <cstdio>
#include <netinet/in.h>
#include <poll.h>
#include <fstream>
#include <filesystem>
#include <string>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>

using namespace n42;
using namespace n42::codec;

static Data body(const Header& h, std::span<const Data> raw, std::span<const Reward> rewards) {
    Data header, txs, paid;
    auto field = [&](auto& value) { append(header, rlp(value)); };
    auto number = [](Fee value) {
        Data bytes;
        if (value) export_bits(value, std::back_inserter(bytes), 8);
        return rlp(bytes);
    };
    Hash zero{};
    field(h.parent); field(zero); field(h.maker); field(h.state_root); field(h.tx_root);
    field(h.receipts_root); field(h.bloom);
    for (auto n : {uint64_t{}, h.number, h.limit, h.used, h.time}) field(n);
    field(h.extra); field(zero); append(header, rlp(Data(8))); append(header, number(h.fee));
    field(h.rewards_root);
    append(header, rlp(0)); append(header, rlp(0)); field(h.evidence_root); field(h.requests_hash);
    append(header, rlp(0)); field(h.number); field(zero);
    for (auto& tx : raw) append(txs, rlp(tx));
    for (auto& reward : rewards) {
        auto entry = rlp(reward.address);
        append(entry, number(reward.wei));
        append(paid, list(entry));
    }
    auto block = list(header);
    append(block, list(txs)); append(block, list({})); append(block, list(paid));
    return list(block);
}

static bool finish_reply(int fd) {
    // After reading the full reply the peer can close before our half-close on macOS.
    return !shutdown(fd, SHUT_WR) || errno == ENOTCONN;
}

static bool serve(int fd, std::string_view protocol, Bytes reply, bool resumed = false) {
    for (auto line : {std::string_view("/multistream/1.0.0\n"), protocol}) {
        Data expected{static_cast<unsigned char>(line.size())};
        expected.insert(expected.end(), line.begin(), line.end());
        Data msg(expected.size());
        if (recv(fd, msg.data(), msg.size(), MSG_WAITALL) != ssize_t(msg.size()) || msg != expected ||
            send(fd, msg.data(), msg.size(), MSG_NOSIGNAL) != ssize_t(msg.size())) return false;
    }
    // Each fixture sends one Snappy chunk with a one-byte uncompressed size.
    // Waiting for EOF here can leave both ends waiting for the other on macOS.
    Data request(15);
    if (recv(fd, request.data(), 15, MSG_WAITALL) != 15) return false;
    auto n = request[12] | (request[13] << 8) | (request[14] << 16);
    if (n < 4 || n > 497) return false;
    request.resize(15 + n);
    if (recv(fd, request.data() + 15, n, MSG_WAITALL) != n) return false;
    // n42-ra's masked CRC for (start, count) = (1, 7) or (7, 1), step 1.
    if (protocol.starts_with("/rpc/bodies") && (request[0] != 52 ||
        Data(request.begin() + 15, request.begin() + 19) != unhex(resumed ? "0x9b3c46f3" : "0xbd9137df"))) return false;
    return send(fd, reply.data(), reply.size(), MSG_NOSIGNAL) == ssize_t(reply.size()) && finish_reply(fd);
}

static bool multiplex(int fd, Bytes status, Bytes first, Bytes last, bool reset, bool noise,
                      Bytes wrong_chain, bool duplicate_key, Bytes refresh = {}) {
    auto expect = [&](Bytes bytes) {
        Data msg(bytes.size());
        return recv(fd, msg.data(), msg.size(), MSG_WAITALL) == ssize_t(msg.size()) &&
               std::equal(msg.begin(), msg.end(), bytes.begin());
    };
    auto send_bytes = [&](Bytes bytes) {
        return send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL) == ssize_t(bytes.size());
    };
    auto header = [](unsigned char kind, unsigned char flags, unsigned char id, size_t size) {
        return Data{0, kind, 0, flags, 0, 0, 0, id, 0, 0,
                    static_cast<unsigned char>(size >> 8), static_cast<unsigned char>(size)};
    };
    auto select = [&](unsigned char id, std::string_view protocol) {
        for (auto line : {std::string_view("/multistream/1.0.0\n"), protocol}) {
            Data msg{static_cast<unsigned char>(line.size())};
            msg.insert(msg.end(), line.begin(), line.end());
            if (id && !expect(header(0, 0, id, msg.size()))) return false;
            if (!expect(msg)) return false;
            if (id == 1 && line == "/multistream/1.0.0\n" && !expect(header(2, 2, 0, 42))) return false;
            if (id == 1 && line == "/multistream/1.0.0\n") {
                // An inbound identify request overlaps the outbound status negotiation.
                auto send_part = [&](std::string_view part) {
                    return send_bytes(header(0, 0, 2, part.size())) &&
                           send_bytes(Data(part.begin(), part.end()));
                };
                auto reply = [&](std::string_view part, bool finish = false) {
                    return expect(header(0, finish ? 4 : 0, 2, part.size())) &&
                           expect(Data(part.begin(), part.end()));
                };
                if (!send_bytes(header(1, 1, 2, 0)) || !expect(header(1, 2, 2, 0)) ||
                    !send_part("\x13/multi") || !send_bytes(header(1, 1, 4, 0)) ||
                    !expect(header(1, 2, 4, 0)) || !send_bytes(header(1, 1, 6, 0)) ||
                    !expect(header(1, 8, 6, 0)) || !send_part("stream/1.0.0\n\x0f/ipfs/") ||
                    !reply("\x13/multistream/1.0.0\n") || !send_part("id/1.0.0\n") ||
                    !reply("\x0f/ipfs/id/1.0.0\n") ||
                    !reply("\x3d\x1a\x0e/ipfs/id/1.0.0\x1a\x18/rpc/status/1/ssz_snappy\x2a\x0a/n42/1.0.0\x32\x05n42-c", true) ||
                    !send_bytes(header(1, 4, 2, 0))) return false;
            }
            if ((id && !send_bytes(header(0, 0, id, msg.size()))) || !send_bytes(msg)) return false;
        }
        return true;
    };
    if (noise) {
        if (!select(0, "/noise\n") || !expect(Data{0, 32})) return false;
        Hash ephemeral;
        // A bogus responder message must stop the handshake before yamux.
        return recv(fd, ephemeral.data(), 32, MSG_WAITALL) == 32 && ephemeral != Hash{} &&
               send_bytes(Data{0, 128}) && send_bytes(Data(128)) && finish_reply(fd) &&
               recv(fd, ephemeral.data(), 1, 0) == 0;
    }
    if (!select(0, "/yamux/1.0.0\n")) return false;
    if (!send_bytes(header(2, 1, 0, 42))) return false;
    unsigned char id = 1;
    for (Bytes reply : {status, first, refresh, last}) {
        if (reply.empty()) continue;
        bool query = id == 1 || (id == 7 && !refresh.empty());
        if (id == 3) {
            if (!expect(header(1, 1, id, 0)) || !send_bytes(header(1, 2, id, 0)) ||
                !select(id, "/ipfs/id/1.0.0\n") || !expect(header(0, 4, id, 0))) return false;
            Data info{42, 10, 37, 8, 2, 18, 33};
            append(info, unhex("0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798"));
            info.insert(info.end(), {50, 1, 'a'});
            if (duplicate_key) info[40] = 10; // A second key instead of the agent name.
            if (!send_bytes(header(0, 0, id, 2)) || !send_bytes(Bytes(info).first(2)) ||
                !send_bytes(header(0, 4, id, info.size() - 2)) || !send_bytes(Bytes(info).subspan(2))) return false;
            if (duplicate_key) {
                unsigned char byte;
                return recv(fd, &byte, 1, 0) == 0;
            }
            id += 2;
        }
        if (!expect(header(1, 1, id, 0)) || !send_bytes(header(1, 2, id, 0)) ||
            !select(id, query ? "/rpc/status/1/ssz_snappy\n" : "/rpc/bodies_by_range/1/ssz_snappy\n")) return false;
        Data h(12);
        if (recv(fd, h.data(), h.size(), MSG_WAITALL) != 12 || h != header(0, 4, id, h.back())) return false;
        Data request(h.back());
        if (request.size() < 19 || recv(fd, request.data(), request.size(), MSG_WAITALL) != ssize_t(request.size()) ||
            request[0] != (query ? 72 : 52)) return false;
        if (id == 1) {
            for (std::string_view line : {"\x13/multistream/1.0.0\n", "\x19/rpc/status/1/ssz_snappy\n"}) {
                Data msg(line.begin(), line.end());
                auto h4 = header(0, 0, 4, msg.size());
                if (!send_bytes(h4) || !send_bytes(msg) || !expect(h4) || !expect(msg)) return false;
            }
            if (!wrong_chain.empty()) {
                unsigned char byte;
                return send_bytes(header(0, 4, 4, wrong_chain.size())) && send_bytes(wrong_chain) &&
                       recv(fd, &byte, 1, 0) == 0;
            }
            // The reverse request reports height 7. Our uncommitted import still advertises zero.
            if (!send_bytes(header(0, 0, 4, 5)) || !send_bytes(status.subspan(1, 5)) ||
                !send_bytes(header(0, 4, 4, status.size() - 6)) || !send_bytes(status.subspan(6)) ||
                !expect(header(0, 4, 4, 1 + request.size())) || !expect(Data{0}) || !expect(request)) return false;
        }
        if (!send_bytes(header(0, 0, id, 3)) || !send_bytes(reply.first(3)) ||
            !send_bytes(header(0, 0, id, reply.size() - 3)) || !send_bytes(reply.subspan(3))) return false;
        if (reset && id == 7 && !query) return send_bytes(header(1, 8, id, 0));
        if (!send_bytes(header(1, 4, id, 0))) return false;
        if (reset && id == 7 && query) {
            unsigned char byte;
            return recv(fd, &byte, 1, 0) == 0;
        }
        id += 2;
    }
    return true;
}

static bool dial(const char* cli, const char* path, const char* head) {
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    sockaddr_in address{};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t size = sizeof address;
    if (listener < 0) return false;
    if (bind(listener, reinterpret_cast<sockaddr*>(&address), size)) {
        if (errno != EPERM && errno != EACCES) return false;
        std::puts("TCP loopback unavailable: bind denied");
        close(listener);
        listener = -1;
    } else if (listen(listener, 1) || getsockname(listener, reinterpret_cast<sockaddr*>(&address), &size)) return false;

    const char* pin = "noise:0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";
    auto run = [&](std::string endpoint, const char* mode, bool valid) {
        int input[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, input)) return false;
        auto pid = fork();
        if (!pid) {
            if (listener >= 0) close(listener);
            close(input[1]);
            dup2(input[0], STDIN_FILENO);
            execl(cli, cli, "peer-sync", path, endpoint.c_str(), mode, head, nullptr);
            _exit(127);
        }
        close(input[0]);
        shutdown(input[1], SHUT_WR);
        bool ok = true;
        if (valid) {
            pollfd event{listener, POLLIN, 0};
            if (poll(&event, 1, 5000) != 1) return false;
            int fd = accept(listener, nullptr, nullptr);
            ok = fd >= 0 && multiplex(fd, {}, {}, {}, false, true, {}, false);
            close(fd);
        }
        char byte;
        int result;
        ok = pid > 0 && waitpid(pid, &result, 0) == pid && WIFEXITED(result) &&
             WEXITSTATUS(result) == 1 && ok && recv(input[1], &byte, 1, 0) == 0;
        close(input[1]);
        return ok;
    };
    // Invalid TCP arguments must never start plaintext status negotiation on stdin.
    if (!run("tcp:65536", pin, false) || !run("tcp:35001", "yamux", false)) return false;
    if (listener < 0) return true;
    auto port = std::to_string(ntohs(address.sin_port));
    bool ok = run("tcp:" + port, pin, true) && run("tcp:127.0.0.1:" + port, pin, true);
    close(listener);
    return ok;
}

int main(int argc, char** argv) {
    if (argc == 4 && std::string_view(argv[1]) == "--noise-pair") {
        PeerSocket first(3), second(4);
        NoiseIdentity sender;
        auto key = sender.public_key();
        auto id = sender.peer_id();
        if (!first.noise(unhex(argv[2]), sender) || !second.noise(unhex(argv[3]), sender)) return 1;
        return fwrite(key.data(), 1, key.size(), stdout) == key.size() && fputs(id.c_str(), stdout) >= 0 ? 0 : 1;
    }
    if (argc != 3) return 1;
    std::string prefix = argv[1], path = prefix + "-genesis.json";
    std::ifstream file(path), rows(prefix + ".txt");
    auto genesis = parse_genesis_json(std::string(std::istreambuf_iterator<char>{file}, {}));
    auto head = "0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96";
    bool emit = std::string_view(argv[2]) == "--emit-range";
    if (!emit && !dial(argv[2], path.c_str(), head)) return 1;
    Data status{0}, ahead{0}, behind{0}, answer;
    Hash chain;
    size_t last{}, sixth{};
    Data invalid, wrong_chain;
    auto encode = [&](const Header& h, const Header*, auto raw, auto paid) {
        if (h.number == 1) {
            chain = h.parent;
            Data ssz(72);
            ssz[0] = 8; ssz[4] = 40; ssz[64] = 7;
            for (size_t i = 0; i < 32; ++i) ssz[8 + i] = chain[i ^ 7];
            chunk(status, ssz);
            ssz[64] = 6;
            chunk(behind, ssz);
            ssz[64] = 8;
            chunk(ahead, ssz);
            ssz[39] ^= 1; // Keep the four-byte prefix and recompute the checksum.
            chunk(wrong_chain, ssz);
        }
        if (!h.number || paid.empty()) return false;
        last = answer.size();
        if (h.number == 6) sixth = last;
        answer.push_back(0);
        append(answer, Bytes(chain).first(4));
        if (h.number == 7) chunk(invalid, body(h, raw, paid.first(1)));
        chunk(answer, body(h, raw, paid));
        return true;
    };
    if (!genesis || !verify_recording(*genesis, rows, unhex(head), encode)) return 1;
    if (emit) return std::fwrite(answer.data(), 1, answer.size(), stdout) != answer.size();
    // The final catch-up block needs a commit proof. Vote and timeout replies cannot replace it.
    for (unsigned kind : {1, 2, 3}) {
        Data proof(37);
        proof[0] = kind;
        proof[33] = 3;
        Data payload{1, 2, 3}, reply{0};
        append(proof, payload);
        chunk(reply, proof);
        int pair[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return 1;
        auto pid = fork();
        if (!pid) {
            close(pair[0]);
            _exit(!serve(pair[1], "/rpc/view_cert/1/ssz_snappy\n", reply));
        }
        close(pair[1]);
        PeerSocket socket(pair[0]);
        auto result = PeerStream(socket).commit_proof();
        close(pair[0]);
        int status;
        if (pid < 0 || waitpid(pid, &status, 0) != pid || status || result != (kind == 2 ? payload : Data{})) return 1;
    }
    auto extension = [&](Data anchor, bool expected) {
        int pair[2];
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, pair)) return false;
        auto pid = fork();
        if (!pid) {
            close(pair[0]);
            _exit(!serve(pair[1], "/rpc/bodies_by_range/1/ssz_snappy\n", answer));
        }
        close(pair[1]);
        auto visit = [](const Header&, const Header*, auto, auto) { return true; };
        auto result = verify_range(*genesis, {pair, 1}, 7, anchor, visit, nullptr, 7, nullptr, 6);
        close(pair[0]);
        int status;
        return pid > 0 && waitpid(pid, &status, 0) == pid && status == 0 && result.has_value() == expected;
    };
    if (!extension(unhex("0x1bc690862bb9e7ef6662157371ecb02e951ce443301f9835a6849795f8e3924b"), true) ||
        !extension(unhex(head), false)) return 1;
    Bytes refresh, stored_reply;
    const char* store = nullptr;
    const char* range = nullptr;
    const std::string_view full_report = "{\"importedHeight\":6,\"checkedTransactions\":3}\n";
    auto success = full_report;
    auto run = [&](int expected, size_t split = 0, bool mux = false, bool noise = false, Bytes reverse = {}, bool duplicate_key = false) {
        int a[2], b[2], c[2], out[2];
        if (split && socketpair(AF_UNIX, SOCK_STREAM, 0, c)) return false;
        if (socketpair(AF_UNIX, SOCK_STREAM, 0, a) || socketpair(AF_UNIX, SOCK_STREAM, 0, b) || pipe(out)) return false;
        auto pid = fork();
        if (!pid) {
            if (split) close(c[1]);
            close(a[1]); close(b[1]); close(out[0]);
            dup2(a[0], STDIN_FILENO); dup2(out[1], STDOUT_FILENO);
            if (mux)
                execl(argv[2], argv[2], "peer-sync", path.c_str(), noise ?
                      "noise:0x0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" :
                      "yamux", head, store ? "--store" : nullptr, store, range ? "--consensus.void-views" : nullptr, range, nullptr);
            else if (split)
                execl(argv[2], argv[2], "peer-sync", path.c_str(), std::to_string(b[0]).c_str(),
                      std::to_string(c[0]).c_str(), head, nullptr);
            else
                execl(argv[2], argv[2], "peer-sync", path.c_str(), std::to_string(b[0]).c_str(), head, nullptr);
            _exit(127);
        }
        close(a[0]); close(b[0]); close(out[1]);
        if (split) close(c[0]);
        bool ok = mux ? multiplex(a[1], status, store ? stored_reply : Bytes(answer).first(last),
                                  store ? Bytes{} : Bytes(answer).subspan(last),
                                  expected, noise, reverse, duplicate_key, refresh) :
                  serve(a[1], "/rpc/status/1/ssz_snappy\n", status) &&
                  serve(b[1], "/rpc/bodies_by_range/1/ssz_snappy\n", Bytes(answer).first(split ? split : answer.size()));
        if (split) {
            ok = ok && serve(c[1], "/rpc/bodies_by_range/1/ssz_snappy\n", Bytes(answer).subspan(split), true);
            close(c[1]);
        }
        close(a[1]); close(b[1]);
        char output[256];
        auto n = read(out[0], output, sizeof output);
        close(out[0]);
        int result;
        return pid > 0 && waitpid(pid, &result, 0) == pid && WIFEXITED(result) &&
            WEXITSTATUS(result) == expected && ok && n >= 0 && std::string_view(output, n) ==
            (expected ? "" : success);
    };
    if (!run(1, 0, true, false, wrong_chain) || !run(1, 0, true, true)) return 1;
    if (!run(1, 0, true, false, {}, true)) return 1;
    if (!run(0) || !run(0, last) || !run(0, 0, true) || !run(1, 0, true)) return 1;
    // The peer advanced after we pinned block 7. Both transports must stop at 7.
    std::swap(status, ahead);
    auto pinned = std::string("7:") + head;
    auto trusted = head;
    head = pinned.c_str();
    if (!run(0, last) || !run(0, 0, true)) return 1;
    head = trusted;
    std::swap(status, ahead);
    auto follow = "follow:" + pinned;
    head = follow.c_str();
    std::swap(status, behind);
    Data changed{0};
    append(changed, wrong_chain);
    refresh = ahead;
    if (!run(0, 0, true)) return 1;
    refresh = status;
    if (!run(1, 0, true)) return 1;
    refresh = changed;
    if (!run(1, 0, true)) return 1;
    refresh = {};
    std::swap(status, behind);
    head = trusted;
    // Restart from the confirmed state at 5. Re-fetch block 6 for execution.
    auto restart = [&] {
        range = "8:0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa:100000:100001";
        stored_reply = Bytes(answer).first(last);
        head = "6:0x1bc690862bb9e7ef6662157371ecb02e951ce443301f9835a6849795f8e3924b";
        success = "{\"importedHeight\":5,\"checkedTransactions\":2}\n";
        if (!run(0, 0, true)) return false;
        range = nullptr;
        if (!std::filesystem::exists(std::filesystem::path(store) / "void-views")) return false;
        stored_reply = Bytes(answer).subspan(sixth);
        // The old history ends at 6. Fetch the witness, but never persist a void view from it.
        auto settings = std::filesystem::path(store) / "void-views";
        std::filesystem::rename(settings, settings.string() + ".saved");
        range = "6:0x1bc690862bb9e7ef6662157371ecb02e951ce443301f9835a6849795f8e3924b:6:7";
        head = trusted;
        if (!run(1, 0, true) || std::filesystem::exists(settings)) return false;
        std::filesystem::rename(settings.string() + ".saved", settings);
        range = nullptr;
        head = "0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a97";
        if (!run(1, 0, true)) return false;
        head = trusted;
        auto checkpoint = std::filesystem::path(store) / "peer-5.chk";
        auto backup = checkpoint.string() + ".bak";
        std::filesystem::rename(checkpoint, backup);
        std::ofstream(checkpoint) << "damaged";
        if (!run(1, 0, true)) return false;
        std::filesystem::rename(backup, checkpoint);
        success = "{\"importedHeight\":6,\"checkedTransactions\":1}\n";
        return run(0, 0, true);
    };
    char directory[] = "/tmp/n42-peer-XXXXXX";
    store = mkdtemp(directory);
    if (!store) return 1;
    // The header after the head may never carry its certificate. A setting that was saved in time still holds after a restart.
    auto again = [&] {
        range = "6:0x1bc690862bb9e7ef6662157371ecb02e951ce443301f9835a6849795f8e3924b:6:7";
        head = "6:0x1bc690862bb9e7ef6662157371ecb02e951ce443301f9835a6849795f8e3924b";
        success = "{\"importedHeight\":5,\"checkedTransactions\":2}\n";
        stored_reply = Bytes(answer).first(last);
        if (!run(0, 0, true)) return false;
        success = "{\"importedHeight\":5,\"checkedTransactions\":0}\n";
        stored_reply = Bytes(answer).first(last).subspan(sixth);
        const bool ok = run(0, 0, true);
        range = nullptr;
        return ok;
    };
    auto ok = again();
    std::filesystem::remove_all(directory);
    if (!ok) return 1;
    std::filesystem::create_directory(directory);
    head = trusted;
    ok = restart();
    std::filesystem::remove_all(directory);
    if (!ok) return 1;
    store = nullptr;
    success = full_report;
    auto full = answer;
    answer.resize(last);
    if (!run(1)) return 1;
    answer = std::move(full);
    head = "0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a97";
    if (!run(1)) return 1;
    head = trusted;
    answer[1] ^= 1;
    if (!run(1)) return 1;
    answer[1] ^= 1;
    answer.push_back(0);
    if (!run(1)) return 1;
    answer.resize(answer.size() - 2);
    if (!run(1)) return 1;
    answer.resize(last + 5);
    append(answer, invalid);
    return !run(1) || !run(1, last);
}
