#include "eth_node_test.hpp"
#include "eth_peer.hpp"
#include "trie.hpp"
#include <arpa/inet.h>
#include <chrono>
#include <iostream>
#include <sys/socket.h>
#include <thread>
#include <unistd.h>

static bool soon(const std::function<bool()>& done, int seconds = 20) {
    const auto until = std::chrono::steady_clock::now() + std::chrono::seconds(seconds);
    while (!done()) {
        if (std::chrono::steady_clock::now() > until) return false;
        std::this_thread::sleep_for(std::chrono::milliseconds(20));
    }
    return true;
}

static void receipts_test() {
    using namespace codec;
    const auto node = small_node();
    const auto genesis = root_of(small_genesis());
    const auto empty = rlp(hash_of(genesis)), unknown = rlp(Hash{});
    auto reply = [&](const Data& hashes, size_t limit = 2 << 20) { return eth_receipt_reply(*node, hashes, limit); };
    check(reply(empty) == Data{0xc1, 0xc0}, "known empty block");
    Data request = unknown;
    append(request, empty);
    check(reply(request) == Data{0xc0}, "unknown first");
    request.insert(request.begin(), empty.begin(), empty.end());
    check(reply(request) == Data{0xc1, 0xc0}, "unknown middle");
    request.clear();
    for (int i = 0; i < 4096; ++i) append(request, empty);
    check(reply(request) == list(Data(1024, 0xc0)), "receipt block limit");

    call(*node, "eth_sendRawTransaction", {text_of(creation(9))});
    const auto hash = extend(*node, genesis, 1, "0x1");
    const auto bal = node->access_list(hash_of(hash));
    check(keccak(bal) == node->canonical(1)->access_hash && node->access_list({}) == Data{0x80}, "access list or missing");
    request = rlp(hash_of(hash));
    append(request, empty);
    const auto one = reply(request, 1);
    Bytes wire = one;
    auto blocks = take(wire, true).value();
    auto block = take(blocks, true).value();
    auto fields = take(block, true).value();
    check(wire.empty() && blocks.empty() && block.empty(), "byte limit keeps the first block whole");
    const auto type = take(fields).value();
    check(type.size() == 1 && type.front() == 2, "typed receipt");
    Data payload = rlp(take(fields).value());
    append(payload, rlp(take(fields).value()));
    append(payload, rlp(Data(256))); // This creation emits no logs.
    append(payload, list(take(fields, true).value()));
    Data raw{2};
    append(raw, list(payload));
    const auto header = read_eth_header(node->headers(1, 1, 0, false).at(0), EthFork::Amsterdam).value();
    check(fields.empty() && transaction_root({&raw, 1}) == header.receipts_root, "receipt root");
    const auto two = small_node();
    for (auto size : {8, 9}) call(*two, "eth_sendRawTransaction", {text_of(creation(size))});
    request = rlp(hash_of(extend(*two, genesis, 1, "0x1")));
    const auto start = eth_receipt_reply(*two, request, 1, 0);
    const auto end = eth_receipt_reply(*two, request, 1, 1);
    check(start.front() == 1 && end.front() == 0x80, "last block incomplete only on first part");
    Data joined;
    for (auto part : {Bytes(start), Bytes(end)}) {
        part = part.subspan(1);
        auto group = take(part, true).value();
        append(joined, take(group, true).value());
    }
    check(list(list(joined)) == eth_receipt_reply(*two, request, 1024), "parts give the complete receipts");
    check(eth_peer_receipt({true, 21000, {}}, Data{0xc0}, nullptr) == Data{0xc6, 0x80, 1, 0x82, 0x52, 8, 0xc0}, "legacy receipt");
}

int main() try {
    receipts_test();
    const auto full = small_node(), empty = small_node(), other = small_node(2);
    std::vector<json::value> hashes{root_of(small_genesis())};
    for (unsigned i = 1; i <= 1100; ++i) hashes.push_back(extend(*full, hashes.back(), i, "0x1")); // More than one answer holds.

    check(full->access_list(hash_of(hashes[1])) == codec::Data{0x80}, "old access list");
    check(codec::keccak(full->access_list(hash_of(hashes.back()))) == full->canonical(1100)->access_hash, "recent access list");

    // Headers by number and by hash, both ways, with gaps, and never beyond the chain.
    auto numbers = [](const std::vector<codec::Data>& raw) {
        std::vector<uint64_t> out;
        for (const auto& one : raw) out.push_back(read_eth_header(one, EthFork::Amsterdam).value().number);
        return out;
    };
    using Numbers = std::vector<uint64_t>;
    check(numbers(full->headers(5, 3, 0, false)) == Numbers{5, 6, 7} && numbers(full->headers(5, 3, 1, true)) == Numbers{5, 3, 1} &&
          numbers(full->headers(hash_of(hashes[1099]), 9, 0, false)) == Numbers{1099, 1100} && numbers(full->headers(2, 9, 0, true)) == Numbers{2, 1, 0} &&
          numbers(full->headers(1, 3, 499, false)) == Numbers{1, 501, 1001} && full->headers(1101, 1, 0, false).empty() &&
          full->headers(0, UINT64_MAX, 0, false).size() == 1024 && numbers(full->headers(7, 2, UINT64_MAX, false)) == Numbers{7}, "headers");
    const auto header = read_eth_header(full->headers(3, 1, 0, false)[0], EthFork::Amsterdam).value();
    auto lists = [&](unsigned i) {
        const auto body = full->body(hash_of(hashes[i])).value();
        codec::Bytes in = body;
        const auto out = codec::take(in, true).value();
        return codec::Data(out.begin(), out.end());
    };
    // All of these blocks pay the same withdrawal.
    check(eth_body_matches(header, lists(3)) && eth_body_matches(header, lists(4)), "body");
    check(!eth_body_matches(header, codec::Data{0xc0, 0xc0, 0xc0}) && !eth_body_matches(header, codec::Data{0xc0, 0xc0}), "wrong body");

    // Forks that a peer may name.
    const auto fork = full->network().fork;
    check(full->same_forks(fork) && full->same_forks({fork.hash, 5000}) && !full->same_forks({fork.hash, 7}) && !full->same_forks({{1, 2, 3, 4}, 0}), "forks");

    EthPeers a(*full, "127.0.0.1", 0), b(*empty, "127.0.0.1", 0), c(*other, "127.0.0.1", 0);
    const auto address = a.enode();
    for (const std::string& bad : {std::string("enode://"), address.substr(8), address.substr(0, address.rfind(':')), address + "x",
                                   "enode://" + std::string(128, 'g') + "@127.0.0.1:1", address.substr(0, 137) + "localhost:1"})
        check(!b.add(bad), "bad enode");

    // Noise on the port, then a peer of another network, then one with another key.
    sockaddr_in to{};
    to.sin_family = AF_INET;
    to.sin_port = htons(std::stoi(address.substr(address.rfind(':') + 1)));
    inet_pton(AF_INET, "127.0.0.1", &to.sin_addr);
    const int udp = socket(AF_INET, SOCK_DGRAM, 0);
    check(udp >= 0 && !bind(udp, reinterpret_cast<const sockaddr*>(&to), sizeof to), "discovery off by default");
    close(udp);
    EthPeers discovery(*full, "127.0.0.1", {}, 0, 0);
    check(discovery.enode().find(":0?discport=") != std::string::npos && !discovery.add(address), "discovery only");
    for (int i = 0; i < 40; ++i) {
        const int fd = socket(AF_INET, SOCK_STREAM, 0);
        check(!connect(fd, reinterpret_cast<const sockaddr*>(&to), sizeof to), "connect");
        std::string noise(i * 60, static_cast<char>(i));
        check(send(fd, noise.data(), noise.size(), MSG_NOSIGNAL) >= 0, "send");
        close(fd);
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(500));
    check(c.add(address) && b.add(b.enode().substr(0, 136) + address.substr(136)), "dial");
    std::this_thread::sleep_for(std::chrono::seconds(1));
    check(!a.count() && !b.count() && !c.count(), "refused peers");

    check(b.add(address) && soon([&] { return a.count() == 1 && b.count() == 1; }), "peers");
    check(choose(*empty, hashes[1100]).at("payloadStatus").at("status") == "SYNCING", "syncing");
    check(soon([&] { return empty->knows(hash_of(hashes[1100])); }), "fetched");
    check(empty->network().height == 1100, "the head moves to the block it was told of");
    check(choose(*empty, hashes[1100]).at("payloadStatus").at("status") == "VALID" && !empty->wanted(), "synced");
    check(a.add(b.enode()), "dial");
    std::this_thread::sleep_for(std::chrono::milliseconds(300));
    check(a.count() == 1 && b.count() == 1, "one connection to each peer");
    // A transaction for one node reaches the other.
    const auto made_for_all = creation(9);
    call(*full, "eth_sendRawTransaction", {text_of(made_for_all)});
    check(soon([&] { return empty->pooled(codec::keccak(made_for_all)) == made_for_all; }), "transaction");
    // The consensus client has the last block, and the peer the one before it.
    const auto late = small_node(), last = small_node();
    for (unsigned i = 1; i <= 3; ++i) extend(*last, hashes[i - 1], i, "0x1");
    json::array payload;
    const auto made = extend(*last, hashes[3], 9, "0x2", &payload);
    check(call(*late, "engine_newPayloadV5", payload).at("status") == "SYNCING", "unknown parent");
    choose(*late, made);
    EthPeers d(*late, "127.0.0.1", 0);
    check(d.add(address) && soon([&] { return late->network().height == 4; }), "missing ancestors of a payload");
    // A block that nobody has.
    choose(*empty, json::value("0x" + std::string(64, '7')));
    std::this_thread::sleep_for(std::chrono::seconds(1));
    check(b.count() == 1 && empty->wanted(), "unknown block");
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
