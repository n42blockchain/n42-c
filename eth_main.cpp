#include "eth_engine.hpp"
#include "eth_genesis.hpp"
#include "eth_peer.hpp"
#include "http.hpp"
#include "json_input.hpp"
#include <boost/json.hpp>
#include <charconv>
#include <csignal>
#include <fstream>
#include <iostream>
#include <iterator>

using namespace n42;

static std::string read_file(const char* path) {
    std::ifstream in(path, std::ios::binary);
    std::string text{std::istreambuf_iterator<char>(in), {}};
    if (!in) throw std::runtime_error(std::string("cannot read ") + path);
    return text;
}

static uint16_t port(std::string_view text) {
    uint16_t out = 0;
    const auto [end, wrong] = std::from_chars(text.data(), text.data() + text.size(), out);
    if (wrong != std::errc{} || end != text.data() + text.size()) throw std::invalid_argument("invalid port");
    return out;
}

// An Ethereum execution client. It shares no directory, port or key with n42-c, and keeps everything in memory.
int main(int argc, char** argv) try {
    if (argc < 6) {
        std::cerr << "Usage: n42-c-eth GENESIS JWT_SECRET_FILE ADDRESS ENGINE_PORT RPC_PORT [--p2p=PORT] [--discv4=PORT] [--discv5=PORT] [--open-admin] [BLOCKS_FILE...]\n";
        return 2;
    }
    const auto document = parse_genesis_json(read_file(argv[1]));
    if (!document) throw std::invalid_argument("the genesis is not a JSON object without duplicate keys");
    auto genesis = read_eth_genesis(*document);
    auto digits = read_file(argv[2]);
    while (!digits.empty() && std::isspace(static_cast<unsigned char>(digits.back()))) digits.pop_back();
    const auto secret = codec::unhex(digits.starts_with("0x") ? digits : "0x" + digits);
    HttpLimits engine;
    if (secret.size() != 32) throw std::invalid_argument("the secret needs 32 bytes in hexadecimal digits");
    std::ranges::copy(secret, engine.secret.emplace().begin());
    engine.body = 64 << 20; // A payload has up to 8 MiB, written with two digits a byte.
    engine.read = std::chrono::minutes(2); // Consensus clients keep the connection between slots.

    sigset_t ends;
    sigemptyset(&ends);
    sigaddset(&ends, SIGINT);
    sigaddset(&ends, SIGTERM);
    pthread_sigmask(SIG_BLOCK, &ends, nullptr);
    EthEngine node(std::move(genesis.accounts), genesis.header, genesis.chain, std::move(genesis.blobs), genesis.raw, genesis.history);
    node.check_blobs = check_blobs;
    std::optional<uint16_t> p2p, discv4, discv5;
    int i = 6;
    for (; i < argc && std::string_view(argv[i]).starts_with("--"); ++i) {
        const std::string_view option = argv[i];
        if (option.starts_with("--p2p=")) p2p = port(option.substr(6));
        else if (option.starts_with("--discv4=")) discv4 = port(option.substr(9));
        else if (option.starts_with("--discv5=")) discv5 = port(option.substr(9));
        else if (option == "--open-admin") node.open_admin = true;
        else throw std::invalid_argument("unknown option " + std::string(option));
    }
    for (; i < argc; ++i) {
        const auto text = read_file(argv[i]);
        codec::Bytes left(reinterpret_cast<const unsigned char*>(text.data()), text.size());
        while (!left.empty()) {
            const auto block = left;
            const bool list = codec::take(left, true).has_value();
            const auto wrong = list ? node.import(block.first(block.size() - left.size())) : "block encoding";
            if (wrong.empty()) continue;
            std::cerr << "refused a block of " << argv[i] << ": " << wrong << '\n';
            break; // The rest of this file follows it.
        }
    }
    std::unique_ptr<EthPeers> peers;
    if (p2p || discv4 || discv5) {
        // Neither the seal of proof of work nor the origin of ommers is checked.
        if (p2p && genesis.history.at(genesis.header.number, genesis.header.time) < EVMC_PARIS) throw std::invalid_argument("devp2p needs proof of stake from genesis on");
        peers = std::make_unique<EthPeers>(node, argv[3], p2p, discv4, discv5);
        if (p2p) node.peers = [&](std::string_view method, const boost::json::array& params) -> boost::json::value {
            if (method == "admin_addPeer") return params.size() == 1 && params[0].is_string() && peers->add(params[0].get_string());
            char digits[20]{"0x"};
            return {std::string_view(digits, std::to_chars(digits + 2, std::end(digits), peers->count(), 16).ptr)};
        };
        std::cout << peers->enode() << std::endl;
    }
    const HttpServer trusted([&](std::string_view text) { return node.answer(text); }, port(argv[4]), argv[3], engine);
    const HttpServer open([&](std::string_view text) { return node.answer(text, false); }, port(argv[5]), argv[3]);
    std::cout << "engine=" << trusted.port() << " rpc=" << open.port() << std::endl;
    int ended;
    sigwait(&ends, &ended);
    return 0;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
