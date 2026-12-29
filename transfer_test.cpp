#include "transfer.hpp"
#include <algorithm>
#include <boost/json.hpp>
#include <fstream>
#include <iostream>
#include <sstream>
#include <random>

using namespace n42;
using namespace n42::codec;

static bool compare_transfers(size_t n, bool osaka) {
    Header h{};
    h.limit = 21'000 * n;
    h.fee = 5;
    h.maker = Address{250};
    std::mt19937 rng(n);
    Accounts initial;
    std::vector<Signed> txs(n);
    std::vector<Address> keys;
    std::array<uint64_t, 32> nonces{};
    for (auto& [tx, sender] : txs) {
        const auto i = rng() % nonces.size();
        sender = Address{static_cast<unsigned char>(i + 1)};
        tx.to = Address{static_cast<unsigned char>(100 + rng() % 50)};
        tx.type = i % 3;
        tx.value = 1 + rng() % 100;
        tx.gas = 21'000;
        tx.fee = 9;
        tx.tip = tx.type == 2 ? rng() % 6 : tx.fee;
        tx.nonce = nonces[i]++;
        initial[sender].balance = 1'000'000'000;
        initial[*tx.to].balance = 1;
        keys.push_back(sender);
        keys.push_back(*tx.to);
    }
    auto serial = initial.fork(), parallel = initial.fork();
    auto places = parallel.load(keys, 4);
    TransferGas gas, expected;
    std::vector<Receipt> receipts, reference;
    for (const auto& one : txs) {
        auto receipt = execute_transfer(serial, expected, h, one, nullptr, nullptr, osaka);
        if (!receipt) return false;
        reference.push_back(std::move(*receipt));
    }
    auto& last = txs.back().tx;
    const auto original = last;
    auto* recipient = places.back();
    for (int i = 0; i < 7; ++i) {
        if (i == 0) ++last.nonce;
        if (i == 1) last.type = 4;
        if (i == 2) last.value = 2'000'000'000;
        if (i == 3) {
            last.to = txs.front().sender;
            places.back() = places.front();
        }
        if (i == 4) recipient->code = {0};
        if (i == 5) places.back() = nullptr;
        if (i == 6) --h.limit;
        if (execute_transfers(parallel, gas, h, txs, places, 4, receipts, osaka)) return false;
        if (i == 6) ++h.limit;
        recipient->code = {};
        if (!receipts.empty() || gas.paid || !changes(initial.fork(), parallel).empty()) return false;
        last = original;
        places.back() = recipient;
    }
    return execute_transfers(parallel, gas, h, txs, places, 4, receipts, osaka) &&
        gas.paid == expected.paid && gas.regular == expected.regular && gas.state == expected.state &&
        receipts_root(receipts) == receipts_root(reference) && logs_bloom(receipts) == logs_bloom(reference) &&
        changes(initial.fork(), serial) == changes(initial.fork(), parallel);
}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    for (size_t n : {127, 128, 129, 255, 256, 257, 1025})
        if (!compare_transfers(n, false) || !compare_transfers(n, true)) return 1;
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
