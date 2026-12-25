#include "transfer.hpp"
#include <algorithm>
#include <boost/json.hpp>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace n42;
using namespace n42::codec;

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::string dir(argv[1]);
    std::ifstream genesis(dir + "/genesis/logs.json"), blocks(dir + "/execute-blocks.txt");
    auto accounts = read_accounts(boost::json::parse(genesis).at("alloc").as_object()).value();
    Address sender, recipient{};
    recipient.back() = 0xe1;
    auto wallet = unhex("0xbbe8de86315808f7d16c5ae2650a17bbb22355f7");
    std::ranges::copy(wallet, sender.begin());
    auto initial = accounts.at(sender).balance;
    std::string line;
    while (std::getline(blocks, line) && line != "genesis logs") {}
    Header h{};
    uint64_t paid = 0;
    for (int i = 1; i <= 4; ++i) {
        std::string tag, name, parent, maker, evidence, random, state, root, raw;
        if (!std::getline(blocks, line)) return 1;
        std::istringstream row(line);
        if (!(row >> tag >> name >> h.number >> h.time >> parent >> maker >> h.limit >> h.fee
                  >> evidence >> random >> state >> root)) return 1;
        auto bytes = unhex("0x" + maker);
        if (bytes.size() != h.maker.size()) return 1;
        std::ranges::copy(bytes, h.maker.begin());
        if (!std::getline(blocks, line)) return 1;
        std::istringstream tx(line);
        if (!(tx >> tag >> raw)) return 1;
        TransferGas gas;
        auto transaction = unhex("0x" + raw);
        if (i == 1) {
            auto contract = accounts;
            contract[recipient].code = {0};
            if (execute_transfer(contract, gas, h, 1144, transaction) || gas.paid ||
                contract.at(sender).balance != initial) return 1;
        }
        auto result = execute_transfer(accounts, gas, h, 1144, transaction);
        if (i == 4) { // Contract creation is outside the transfer path.
            if (result || gas.paid || accounts.at(sender).nonce != 3) return 1;
            break;
        }
        uint64_t expected;
        bool success;
        if (!(tx >> success >> expected) || !result || result->success != success ||
            gas.paid != expected || !std::ranges::equal(receipts_root(std::span(&*result, 1)), unhex("0x" + root)))
            return 1;
        if (i == 1 && (gas.regular != 21'000 || gas.state != 183'600)) return 1;
        paid += gas.paid;
    }
    constexpr uint64_t ether = 1'000'000'000'000'000'000;
    if (accounts.at(sender).balance != initial - ether - paid * 2'000'000'000 ||
        accounts.at(recipient).balance != ether || accounts.at(h.maker).balance != paid * 1'000'000'000)
        return 1;
    // 21,000 gas covers the intrinsic charge but cannot create a fresh recipient.
    std::ifstream fixture(dir + "/includability.json");
    const auto vectors = boost::json::parse(fixture);
    for (auto& item : vectors.at("vectors").as_array()) {
        if (item.at("name") != "accept_intrinsic_transfer_exact") continue;
        auto state = read_accounts(item.at("parentState").as_object()).value();
        auto header = decode_header(unhex(item.at("header").as_string())).value();
        auto raw = unhex(item.at("body").at("transactions").at(0).as_string());
        TransferGas gas;
        auto failed = execute_transfer(state, gas, header, 1144, raw);
        if (!failed || failed->success || !failed->logs.empty() || gas.paid != 21'000 ||
            gas.state || gas.regular != gas.paid || state.size() != 2 ||
            execute_transfer(state, gas, header, 1144, raw)) return 1;
        std::cout << "3 V10 transfer receipts, balances, fees and new-account exhaustion\n";
        return 0;
    }
    return 1;
}
