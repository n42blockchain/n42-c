#include "execution.hpp"
#include "transfer.hpp"
#include "transaction.hpp"
#include <sstream>
#include <boost/property_tree/json_parser.hpp>
#include <iostream>
#include <fstream>

using namespace n42;
using namespace n42::codec;

template<size_t N>
static std::array<unsigned char, N> fixed(const std::string& hex) {
    auto data = unhex(hex);
    if (data.size() != N) throw std::runtime_error("wrong fixture length");
    std::array<unsigned char, N> result;
    std::copy(data.begin(), data.end(), result.begin());
    return result;
}

int main(int argc, char** argv) {
    if (argc != 4) return 1;
    boost::property_tree::ptree vectors;
    boost::property_tree::read_json(argv[1], vectors);
    unsigned roots = 0;
    bool checked_body = false;
    for (const auto& [_, row] : vectors.get_child("withdrawalsRoots")) {
        std::vector<Reward> rewards;
        for (const auto& entry : row.get_child("rewards")) {
            const auto& r = entry.second;
            rewards.push_back({fixed<20>(r.get<std::string>("address")), Fee(r.get<std::string>("amountWei"))});
        }
        if (rewards_root(rewards) != fixed<32>(row.get<std::string>("withdrawalsRoot"))) return 1;
        if (row.get<std::string>("name").starts_with("A8 pair:")) {
            auto maker = rewards.at(0).address, faucet = rewards.at(1).address;
            if (block_rewards(maker, faucet, rewards.front().wei) != rewards) return 1;
            if (!block_rewards(maker, faucet, 0).empty()) return 1;

            // V1's B6 mutation keeps block 2 intact but pays only the faucet in the body.
            std::ifstream headers(argv[2]);
            for (std::string rule, name, hash, seal, hex; headers >> rule >> name >> hash >> seal >> hex;) {
                if (name != "body-rewards-differ-from-withdrawalsRoot") continue;
                auto h = decode_header(unhex("0x" + hex));
                if (!h || h->number != 2) return 1;
                auto paid = block_rewards(h->maker, faucet, rewards.front().wei);
                auto partial = std::span(paid).subspan(1);
                if (!check_rewards(*h, paid, paid) || check_rewards(*h, paid, partial) ||
                    check_rewards(*h, partial, paid) || check_rewards(*h, partial, partial)) return 1;
                checked_body = true;
            }
        }
        ++roots;
    }

    std::vector<Receipt> receipts;
    for (const auto& [_, row] : vectors.get_child("receipts")) {
        Receipt r{row.get<bool>("status"), row.get<uint64_t>("cumulativeGasUsed"), {}};
        for (const auto& entry : row.get_child("logs")) {
            const auto& log = entry.second;
            Log event{fixed<20>(log.get<std::string>("address")), {}, unhex(log.get<std::string>("data"))};
            for (const auto& topic : log.get_child("topics"))
                event.topics.push_back(fixed<32>(topic.second.data()));
            r.logs.push_back(std::move(event));
        }
        receipts.push_back(std::move(r));
    }
    for (const auto& [_, row] : vectors.get_child("receiptsRoots")) {
        std::vector<Receipt> selected;
        for (const auto& index : row.get_child("receiptIndexes"))
            selected.push_back(receipts.at(index.second.get_value<size_t>()));
        if (receipts_root(selected) != fixed<32>(row.get<std::string>("receiptsRoot"))) return 1;
        ++roots;
    }
    std::ifstream events(argv[3]);
    std::vector<Receipt> transfers;
    std::array<unsigned char, 256> combined{};
    if (logs_bloom({}) != combined) return 1;
    for (std::string line; std::getline(events, line);) {
        std::istringstream row(line);
        std::string kind, hex, bloom, root;
        if (!(row >> kind) || kind != "bloom") continue;
        if (!(row >> hex >> bloom >> root)) return 1;
        Header h{};
        h.limit = 480'000'000;
        h.fee = 1'000'000'000;
        auto raw = unhex("0x" + hex);
        auto tx = decode_transaction(raw, 1144, h.limit).value();
        Accounts accounts;
        auto& sender = accounts[recover_sender(tx).value()];
        sender.nonce = tx.nonce;
        sender.balance = Fee(1) << 128;
        // The first recipient is fresh, the second is the funded faucet.
        accounts[fixed<20>("0x42e9819036f61bf665d5f727e8c03121f12f586e")].balance = 1;
        TransferGas gas;
        transfers.push_back(execute_transfer(accounts, gas, h, 1144, raw).value());
        auto one = std::span(transfers).last(1);
        auto expected = fixed<256>("0x" + bloom);
        if (receipts_root(one) != fixed<32>("0x" + root) || logs_bloom(one) != expected) return 1;
        for (size_t i = 0; i < combined.size(); ++i) combined[i] |= expected[i];
    }
    if (transfers.size() != 2 || logs_bloom(transfers) != combined) return 1;
    std::vector<Receipt> block(16000);
    std::array<unsigned char, 256> expected{}, full;
    full.fill(0xff);
    if (logs_bloom(block) != expected) return 1;
    // A single log cannot saturate a bloom. Combine these independently of the block scan.
    size_t saturated = 0;
    for (size_t i = 0; i < block.size(); ++i) {
        Address from{static_cast<unsigned char>(i), static_cast<unsigned char>(i >> 8)};
        block[i].logs.push_back(transfer_log(from, {}, 1));
        auto one = logs_bloom({&block[i], 1});
        auto before = expected;
        for (size_t j = 0; j < expected.size(); ++j) expected[j] |= one[j];
        if (expected == full && !saturated) {
            saturated = i + 1;
            if (logs_bloom(std::span(block).first(i)) != before) return 1;
        }
    }
    if (!saturated || saturated >= block.size() || logs_bloom(std::span(block).first(saturated + 1)) != full ||
        logs_bloom(block) != full) return 1;
    std::cout << roots << " V2 roots and 2 transfer blooms\n";
    return roots != 10 || !checked_body;
}
