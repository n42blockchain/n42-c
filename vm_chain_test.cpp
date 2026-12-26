#include "allocation.hpp"
#include "vm_block.hpp"
#include "checkpoint.hpp"
#include "nested.hpp"
#include <unistd.h>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace n42;
using namespace n42::codec;

template<size_t N>
static std::array<unsigned char, N> fixed(const std::string& text) {
    auto data = unhex("0x" + text);
    std::array<unsigned char, N> result;
    if (data.size() != N) throw std::invalid_argument("wrong field length");
    std::ranges::copy(data, result.begin());
    return result;
}

static bool replay(const std::string& dir, const std::string& network, unsigned count, unsigned txs) {
    std::ifstream genesis(dir + "/genesis/" + network + ".json"), blocks(dir + "/execute-blocks.txt");
    auto json = boost::json::parse(genesis);
    const auto& config = json.at("config");
    const auto& hs = config.at("hotstuff");
    const auto chain = config.at("chainId").to_number<uint64_t>();
    const auto faucet = fixed<20>(std::string(hs.at("devFaucetAddress").as_string()).substr(2));
    auto accounts = read_accounts(json.at("alloc").as_object()).value();
    StateTree state;
    auto initial = changes({}, accounts);
    state.apply(initial);
    auto journal = encode_batch(initial);
    std::vector<Hash> roots{state.root()};
    std::string line;
    while (std::getline(blocks, line) && line != "genesis " + network) {}
    unsigned executed = 0;
    for (unsigned i = 1; i <= count; ++i) {
        if (!std::getline(blocks, line)) return false;
        std::istringstream row(line);
        Header h{};
        std::string tag, name, parent, maker, evidence, random, root, receipts, gas, requests;
        if (!(row >> tag >> name >> h.number >> h.time >> parent >> maker >> h.limit >> h.fee
                  >> evidence >> random >> root >> receipts >> gas >> requests) ||
            tag != "block" || h.number != i) return false;
        h.parent = fixed<32>(parent);
        h.maker = fixed<20>(maker);
        h.evidence_root = fixed<32>(evidence);
        std::vector<Data> raw;
        std::vector<std::pair<std::string, std::string>> expected;
        while (blocks.peek() == 'r') {
            std::getline(blocks, line);
            std::istringstream tx(line);
            std::string hex, status, paid;
            if (!(tx >> tag >> hex >> status >> paid) || tag != "raw") return false;
            raw.push_back(unhex("0x" + hex));
            expected.emplace_back(status, paid);
        }
        auto rewards = block_rewards(h.maker, faucet, quantity(hs.at("devBlockReward")));
        if (network == "state" && i == 2) {
            auto invalid = raw;
            invalid.emplace_back();
            auto old = accounts;
            auto hash = state.root();
            if (execute_block(accounts, state, h, chain, invalid, rewards) || hash != state.root() ||
                !changes(old, accounts).empty()) return false;
        }
        auto previous = accounts;
        auto result = execute_block(accounts, state, h, chain, raw, rewards);
        if (!result || result->receipts.size() != raw.size()) {
            std::cerr << "Cannot execute " << name << '\n';
            return false;
        }
        size_t index = 0;
        executed += raw.size();
        for (const auto& receipt : result->receipts) {
            const auto& [ok, paid] = expected.at(index++);
            if ((ok != "-" && std::to_string(receipt.success) != ok) ||
                (paid != "-" && std::to_string(receipt.cumulative_gas) != paid)) {
                std::cerr << name << " receipt " << index << " gas " << receipt.cumulative_gas
                          << " expected " << paid << '\n';
                return false;
            }
        }
        if (state.root() != fixed<32>(root) ||
            (receipts != "-" && receipts_root(result->receipts) != fixed<32>(receipts)) ||
            (gas != "-" && std::to_string(result->used) != gas) ||
            (requests != "-" && result->requests != fixed<32>(requests))) {
            std::cerr << "Mismatch in " << name << " state " << (state.root() == fixed<32>(root))
                      << " gas " << result->used << " receipts " << (receipts == "-" ||
                          receipts_root(result->receipts) == fixed<32>(receipts)) << '\n';
            return false;
        }
        append(journal, encode_batch(changes(previous, accounts)));
        roots.push_back(fixed<32>(root));
        if (i == (count + 1) / 2) {
            namespace fs = std::filesystem;
            auto dir = fs::temp_directory_path() / ("n42-" + network + "-" + std::to_string(getpid()));
            if (!fs::create_directory(dir)) return false;
            auto path = dir / "state";
            if (!save_checkpoint(path, journal, roots, accounts)) return false;
            auto restored = load_checkpoint(path, roots);
            fs::remove(path);
            fs::remove(dir);
            if (!restored) return false;
            ++accounts.begin()->second.nonce;
            if (restore_tree(journal, roots, &accounts)) return false;
            accounts = std::move(restored->accounts);
            state = std::move(restored->tree);
            journal = std::move(restored->journal);
        }
    }
    std::cout << network << ": " << count << " blocks, " << executed << " transactions\n";
    return executed == txs;
}

static bool context_code() {
    Header h{};
    h.number = 42;
    h.parent[31] = 17;
    Address to{1};
    NestedHost host(h, 1, to, {});
    evmc_message msg{};
    msg.recipient = msg.code_address = host.recipient;
    msg.gas = 100000;
    msg.kind = EVMC_CREATE;
    // Return NUMBER as a one-byte runtime. Unreachable bytes are not instructions.
    auto init = unhex("0x435f526001601ff3");
    init.resize(37, 0x0c);
    auto result = host.run(msg, init);
    if (result.status_code != EVMC_SUCCESS || host.world[to].code != Data{42}) return false;
    msg.kind = EVMC_CALL;
    auto read = host.run(msg, unhex("0x6029405f5260205ff3"));
    if (read.status_code != EVMC_SUCCESS || read.output_size != 32 || read.output_data[31] != 17) return false;
    auto invalid = host.run(msg, Data{0x0c});
    return invalid.status_code == EVMC_UNDEFINED_INSTRUCTION && !host.unsupported;
}

static bool empty_call() {
    Address from{1}, to{2};
    NestedHost host({}, 1, from, {});
    host.world[from].balance = 10;
    evmc_message msg{};
    msg.depth = 1;
    msg.gas = 5000;
    msg.sender = host.recipient;
    msg.recipient = msg.code_address = std::bit_cast<evmc::address>(to);
    auto empty = host.call(msg);
    if (empty.status_code != EVMC_SUCCESS || empty.gas_left != msg.gas ||
        host.world.contains(to) || !host.logs.empty()) return false;
    msg.value.bytes[31] = 3;
    auto paid = host.call(msg);
    if (paid.status_code != EVMC_SUCCESS || paid.gas_left != msg.gas ||
        host.world.at(from).balance != 7 || host.world.at(to).balance != 3 || host.logs.size() != 1) return false;
    msg.value = {};
    msg.recipient = msg.code_address = evmc::address{1};
    return host.call(msg).gas_left == msg.gas - 3000;
}

int main(int argc, char** argv) {
    if (argc != 2 || !context_code() || !empty_call()) return 1;
    return !replay(argv[1], "state", 7, 10) ||
           !replay(argv[1], "logs", 8, 16) || !replay(argv[1], "edges", 5, 13) ||
           !replay(argv[1], "requests", 8, 6) || !replay(argv[1], "plain", 1, 14) ||
           !replay(argv[1], "jumps", 1, 152);
}
