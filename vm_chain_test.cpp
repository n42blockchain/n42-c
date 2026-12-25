#include "allocation.hpp"
#include "contract.hpp"
#include "system_calls.hpp"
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

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::string dir(argv[1]);
    std::ifstream genesis(dir + "/genesis/state.json"), blocks(dir + "/execute-blocks.txt");
    auto json = boost::json::parse(genesis);
    const auto& config = json.at("config");
    const auto& hs = config.at("hotstuff");
    const auto chain = config.at("chainId").to_number<uint64_t>();
    const auto faucet = fixed<20>(std::string(hs.at("devFaucetAddress").as_string()).substr(2));
    auto accounts = read_accounts(json.at("alloc").as_object()).value();
    StateTree state;
    state.apply(changes({}, accounts));
    std::string line;
    if (!std::getline(blocks, line) || line != "genesis state") return 1;
    unsigned executed = 0;
    for (unsigned i = 1; i <= 7; ++i) {
        if (!std::getline(blocks, line)) return 1;
        std::istringstream row(line);
        Header h{};
        std::string tag, name, parent, maker, evidence, random, expected;
        if (!(row >> tag >> name >> h.number >> h.time >> parent >> maker >> h.limit >> h.fee
                  >> evidence >> random >> expected) || tag != "block" || h.number != i) return 1;
        h.parent = fixed<32>(parent);
        h.maker = fixed<20>(maker);
        auto root = fixed<32>(evidence);
        auto before = accounts;
        if (!run_system_calls(accounts, h, chain, root, true)) return 1;
        TransferGas gas;
        while (blocks.peek() == 'r') {
            std::getline(blocks, line);
            std::istringstream tx(line);
            std::string hex;
            if (!(tx >> tag >> hex) || tag != "raw") return 1;
            auto raw = unhex("0x" + hex);
            auto receipt = execute_transfer(accounts, gas, h, chain, raw);
            if (receipt ? !receipt->success : !execute_contract(accounts, gas, h, chain, raw)) {
                std::cerr << "Unsupported transaction in " << name << '\n';
                return 1;
            }
            ++executed;
        }
        if (!run_system_calls(accounts, h, chain, root, false)) return 1;
        for (auto& reward : block_rewards(h.maker, faucet, quantity(hs.at("devBlockReward"))))
            credit(accounts[reward.address], reward.wei);
        state.apply(changes(before, accounts));
        if (state.root() != fixed<32>(expected)) {
            std::cerr << "State mismatch in " << name << ", paid gas " << gas.paid << '\n';
            return 1;
        }
        std::cout << name << " state root matched\n";
    }
    return executed != 10;
}
