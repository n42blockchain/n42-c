#include "gas.hpp"
#include "allocation.hpp"
#include "block_zero.hpp"
#include "execution.hpp"
#include "json_input.hpp"
#include "seal.hpp"
#include "trie.hpp"
#include "transaction.hpp"
#ifdef N42_WITH_VM
#include "contract.hpp"
#include "system_calls.hpp"
#endif
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace n42;
using namespace n42::codec;

static Address address(std::string_view text) {
    auto bytes = unhex(text);
    Address out;
    if (bytes.size() != out.size()) throw std::invalid_argument("address length");
    std::ranges::copy(bytes, out.begin());
    return out;
}

// Both recordings contain only types 2 and 4, with empty access lists.
static Data recorded_tx(std::istringstream& row) {
    std::string hash, type, chain, nonce, tip, fee, gas, to, value, input, access, auth, v, r, s;
    if (!(row >> hash >> type >> chain >> nonce >> tip >> fee >> gas >> to >> value >>
          input >> access >> auth >> v >> r >> s) || access != "-" || (type != "2" && type != "4"))
        throw std::invalid_argument("unexpected transaction row");
    auto number = [](std::string x) {
        if (x == "0") return rlp(0);
        return rlp(unhex((x.size() % 2 ? "0x0" : "0x") + x));
    };
    auto bytes = [](const std::string& x) { return rlp(x == "-" ? Data{} : unhex("0x" + x)); };
    Data fields;
    for (auto& x : {chain, nonce, tip, fee, gas}) append(fields, number(x));
    append(fields, bytes(to)); append(fields, number(value)); append(fields, bytes(input));
    append(fields, list({}));
    if (type == "4") {
        Data entries;
        std::istringstream items(auth);
        for (std::string item; std::getline(items, item, ',');) {
            Data entry;
            std::istringstream parts(item);
            unsigned i = 0;
            for (std::string x; std::getline(parts, x, ':');)
                append(entry, i++ == 1 ? bytes(x) : number(x));
            append(entries, list(entry));
        }
        append(fields, list(entries));
    }
    for (auto& x : {v, r, s}) append(fields, number(x));
    Data raw{static_cast<unsigned char>(type.front() - '0')};
    append(raw, list(fields));
    if (!std::ranges::equal(keccak(raw), unhex("0x" + hash)))
        throw std::invalid_argument("transaction hash mismatch");
    return raw;
}

// The recorded RPC rows omit fields fixed by Profile 1.
static Header recorded_header(std::istringstream& row, bool empty_parent) {
    std::string hash, parent, maker, state, txs, receipts, bloom, number, limit, used, time,
                extra, fee, rewards, evidence, requests, registry;
    if (!(row >> hash >> parent >> maker >> state >> txs >> receipts >> bloom >> number >>
          limit >> used >> time >> extra >> fee >> rewards >> evidence >> requests >> registry))
        throw std::invalid_argument("short block row");
    Data fields;
    auto field = [&](const auto& value) { append(fields, rlp(value)); };
    auto bytes = [&](const std::string& s) { field(unhex("0x" + s)); };
    auto integer = [&](const std::string& s) { field(std::stoull(s, nullptr, 16)); };
    bytes(parent); field(Hash{}); bytes(maker); bytes(state);
    bytes(txs); bytes(receipts); bytes(bloom); field(0);
    integer(number); integer(limit); integer(used); integer(time); bytes(extra);
    field(Hash{}); field(Data(8)); integer(fee); bytes(rewards); field(0); field(0);
    bytes(evidence); bytes(requests); field(0); integer(number); bytes(registry);
    if (empty_parent && !std::ranges::equal(receipts_root({}), unhex("0x" + receipts)))
        throw std::invalid_argument("wrong deferred empty receipt root");
    auto h = decode_header(list(fields));
    if (!h || !std::ranges::equal(h->hash, unhex("0x" + hash)))
        throw std::invalid_argument("block hash mismatch at " + number);
    return *h;
}

static bool replay(const std::filesystem::path& dir, std::string name, unsigned count, unsigned txs) {
    std::ifstream file(dir / (name + "-genesis.json"));
    auto genesis = parse_genesis_json(std::string(std::istreambuf_iterator<char>(file), {}));
    if (!genesis) return false;
    const auto& config = genesis->at("config");
    const auto& hs = config.at("hotstuff");
    auto tenure = hs.at("leaderTenure").to_number<uint64_t>();
    auto interval = hs.at("blockIntervalMs").to_number<uint64_t>();
    auto faucet = address(hs.at("devFaucetAddress").as_string());
    auto reward = quantity(hs.at("devBlockReward"));
    std::vector<Address> members;
    std::vector<Data> keys;
    for (auto& v : hs.at("validators").as_array()) {
        members.push_back(address(v.at("address").as_string()));
        keys.push_back(unhex(v.at("blsKey").as_string()));
    }
    std::vector<Header> chain{decode_header(block_zero(*genesis).value()).value()};
    std::vector<Reward> paid;
#ifdef N42_WITH_VM
    auto accounts = read_accounts(genesis->at("alloc").as_object()).value();
    StateTree state;
    state.apply(changes({}, accounts));
    unsigned executed = 0, executed_txs = 0;
#endif
    std::vector<Data> raw;
    auto body_ok = [&] {
        auto& h = chain.back();
        return !h.number || (check_rewards(h, block_rewards(h.maker, faucet, reward), paid) &&
                             transaction_root(raw) == h.tx_root);
    };
    unsigned transactions = 0, certificates = 0;
    std::ifstream blocks(dir / (name + ".txt"));
    for (std::string line; std::getline(blocks, line);) {
        std::istringstream row(line);
        std::string tag;
        row >> tag;
        if (tag == "block") {
            if (!body_ok()) return false;
            paid.clear();
            const auto& parent = chain.back();
            auto h = recorded_header(row, parent.number && raw.empty());
#ifdef N42_WITH_VM
            // A10 puts the results of each block in its child.
            const auto chain_id = config.at("chainId").to_number<uint64_t>();
            TransferGas gas;
            std::vector<Receipt> receipts;
            if (parent.number) {
                auto before = accounts;
                if (!run_system_calls(accounts, parent, chain_id, parent.evidence_root, true)) return false;
                for (const auto& bytes : raw) {
                    auto receipt = execute_transfer(accounts, gas, parent, chain_id, bytes);
                    if (!receipt) receipt = execute_contract(accounts, gas, parent, chain_id, bytes);
                    if (!receipt) {
                        std::cerr << name << " unsupported transaction in block " << parent.number << '\n';
                        return false;
                    }
                    ++executed_txs;
                    receipts.push_back(std::move(*receipt));
                }
                if (!run_system_calls(accounts, parent, chain_id, parent.evidence_root, false)) return false;
                for (const auto& r : block_rewards(parent.maker, faucet, reward))
                    credit(accounts[r.address], r.wei);
                state.apply(changes(before, accounts));
                ++executed;
            }
            const auto root = parent.number ? receipts_root(receipts) : parent.receipts_root;
            if (h.used != std::max(gas.regular, gas.state) || h.state_root != state.root() ||
                h.receipts_root != root || h.bloom != logs_bloom(receipts) ||
                h.requests_hash != chain.front().requests_hash) {
                std::cerr << name << " deferred mismatch after " << parent.number
                          << " gas " << h.used << "/" << std::max(gas.regular, gas.state)
                          << " state " << (h.state_root == state.root())
                          << " receipts " << (h.receipts_root == root)
                          << " bloom " << (h.bloom == logs_bloom(receipts)) << '\n';
                return false;
            }
#endif
            raw.clear();
            if (!links(h, chain.back(), chain.front().time, interval) ||
                !check_committee(h, members, tenure, chain) ||
                !verify_seal(h, keys.at(*leader(keys.size(), tenure, h.view)))) return false;
            if (h.qc) {
                if (!verify_commit_qc(h, keys, config.at("chainId").to_number<uint64_t>(), chain.front().hash))
                    return false;
                ++certificates;
            }
            chain.push_back(std::move(h));
        } else if (tag == "reward") {
            std::string recipient, amount;
            if (!(row >> recipient >> amount)) return false;
            paid.push_back({address("0x" + recipient), Fee("0x" + amount) * 1'000'000'000});
        } else if (tag == "tx") {
            raw.push_back(recorded_tx(row));
            auto tx = decode_transaction(raw.back(), config.at("chainId").to_number<uint64_t>(), chain.back().limit);
            auto sender = tx ? recover_sender(*tx) : std::nullopt;
            if (!sender || !check_gas(*tx, *sender, chain.back().fee))
                return false;
            ++transactions;
        } else return false;
    }
#ifdef N42_WITH_VM
    if (executed != count - 1 || executed_txs + raw.size() != txs) return false;
    std::cout << name << ": " << executed << " parent blocks executed, " << executed_txs << " transactions\n";
#endif
    std::cout << name << ": " << chain.size() - 1 << " headers, " << certificates << " QCs, "
              << transactions << " transaction hashes\n";
    return body_ok() && chain.size() == count + 1 && transactions == txs;
}

int main(int argc, char** argv) try {
    return argc != 2 || !replay(argv[1], "contracts", 40, 167) || !replay(argv[1], "requests", 7, 7);
}
catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
