#include "gas.hpp"
#include <boost/json.hpp>
#include <fstream>
#include <iostream>

using namespace n42;
int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::ifstream file(argv[1]);
    auto fixtures = boost::json::parse(file);
    size_t count = 0;
    bool self = false;
    for (const auto& item : fixtures.at("vectors").as_array()) {
        std::string_view name = item.at("name").as_string();
        if (name == "refuse_self_sponsored_authorization_alone") {
            auto tx = decode_transaction(codec::unhex(item.at("body").at("transactions").at(0).as_string()),
                                         fixtures.at("chainId").to_number<uint64_t>(), 480000000);
            if (!tx || !recover_sender(*tx) || tx->authorizations.size() != 1) return 1;
            self = recover_authority(tx->authorizations.front()) == recover_sender(*tx);
        }
        auto rule = name.substr(name.find('_') + 1);
        if (!(rule.starts_with("intrinsic_") || rule.starts_with("floor_gas_") ||
              rule.starts_with("execution_gas_") || rule.starts_with("fee_cap_") ||
              rule.starts_with("priority_fee_"))) continue;

        auto raw = codec::unhex(item.at("body").at("transactions").at(0).as_string());
        const auto& parent = item.at("parent");
        auto limit = parent.at("gasLimit").to_number<uint64_t>();
        auto base = next_fee(parent.at("baseFeePerGas").to_number<uint64_t>(),
                             parent.at("gasUsed").to_number<uint64_t>(), limit);
        if (!base) return 1;
        auto tx = decode_transaction(raw, fixtures.at("chainId").to_number<uint64_t>(), limit);
        if (!tx && rule != "priority_fee_above_fee_cap") return 1;
        auto sender = tx ? recover_sender(*tx) : std::nullopt;
        if (tx && !sender) return 1;
        bool accepted = sender && check_gas(*tx, *sender, *base);
        if (accepted != (item.at("vote").as_string() == "accept")) {
            std::cerr << name << '\n';
            return 1;
        }
        ++count;
    }
    std::cout << count << " fee and gas vectors\n";
    if (!self || count != 16) return 1;

    Transaction tx{};
    tx.fee = 12;
    tx.tip = 5;
    tx.data = {0, 1};
    tx.gas = 100'000;
    auto gas = check_gas(tx, {}, 10);
    if (!gas || gas->price != 12 || gas->tip != 2 ||
        gas->intrinsic != 24'022 || gas->floor != 24'128) return 1;
    gas = check_gas(tx, {}, 3);
    if (!gas || gas->price != 8 || gas->tip != 5) return 1;
    tx.tip = 13;
    if (check_gas(tx, {}, 3)) return 1;
}
