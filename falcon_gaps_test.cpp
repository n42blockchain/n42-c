#include "contract.hpp"
#include <boost/json.hpp>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace n42;

// Shared vectors: each block has one Falcon transaction and at most one fault.
int main(int argc, char** argv) try {
    if (argc != 2) return 1;
    std::ostringstream text;
    text << std::ifstream(argv[1]).rdbuf();
    const auto file = boost::json::parse(text.str());
    const auto& cases = file.at("cases").as_array();
    auto address = [](const char* name) {
        Address out;
        std::ranges::copy(codec::unhex(name), out.begin());
        return out;
    };
    const auto sender = address("0x7926ef8762a509d12e13a271d40781a08d0ea47e"), recipient = address("0xc94e7ef1d61d8267f0a5c854f7e0447c008084c0");
    int wrong = cases.size() != 8;
    for (const auto& one : cases) {
        Accounts accounts;
        accounts[sender].balance = accounts[recipient].balance = 1'000'000'000'000'000'000;
        Header h{};
        h.number = 1;
        h.limit = one.at("gasLimit").to_number<uint64_t>();
        h.fee = 7;
        TransferGas gas;
        BlockRules rules{};
        rules.falcon = true;
        const auto raw = codec::unhex(one.at("transactions").at(0).as_string());
        const auto got = execute_contract(accounts, gas, h, 1, raw, nullptr, nullptr, rules);
        if (got.has_value() == one.at("valid").as_bool() && (!got || (got->success && accounts.at(sender).nonce == 1))) continue;
        std::cerr << one.at("name").as_string() << '\n';
        wrong = 1;
    }
    return wrong;
} catch (const std::exception& e) {
    std::cerr << e.what() << '\n';
    return 1;
}
