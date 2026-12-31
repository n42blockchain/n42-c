#include "inclusion_fixture.hpp"
#include "allocation.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>

using namespace n42;

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::ifstream file(argv[1]);
    auto vectors = boost::json::parse(file);
    auto chain = vectors.at("chainId").to_number<uint64_t>();
    unsigned checked = 0, accepted = 0;
    for (const auto& item : vectors.at("vectors").as_array()) {
        // Exclude block binding checks and the large generated transaction template.
        const auto& body = item.at("body");
        constexpr std::string_view block_rules[] = {
            "block_size", "payload_header", "header_form", "header_link", "committee_evidence",
            "deferred_fields", "tx_root", "rewards_root", "rewards_body", "body_verifiers", "body_zkproof"};
        if (!body.at("transactionTemplate").is_null() ||
            std::ranges::any_of(item.at("checks").as_array(), [&](const auto& rule) {
                return std::ranges::find(block_rules, std::string_view(rule.as_string())) != std::end(block_rules);
            })) continue;

        std::map<Address, SenderState> state;
        for (const auto& [key, account] : item.at("parentState").as_object()) {
            auto bytes = codec::unhex(key);
            Address address;
            if (bytes.size() != address.size()) return 1;
            std::ranges::copy(bytes, address.begin());
            state[address] = {static_cast<uint64_t>(quantity(account.at("nonce"))),
                              quantity(account.at("balance")), !codec::unhex(account.at("code").as_string()).empty()};
        }
        std::vector<codec::Data> raw;
        for (const auto& tx : body.at("transactions").as_array())
            raw.push_back(codec::unhex(tx.as_string()));
        auto h = decode_header(codec::unhex(item.at("header").as_string()));
        if (!h) { std::cerr << item.at("name") << " invalid header\n"; return 1; }
        bool ok = check_inclusion(raw, state, chain, h->fee, h->limit);
        if (ok != (item.at("vote").as_string() == "accept")) {
            std::cerr << item.at("name") << " unexpected vote\n";
            return 1;
        }
        accepted += ok;
        ++checked;
    }
    std::cout << checked << " vote checks, " << accepted << " accepted\n";
    return checked != 126;
}
