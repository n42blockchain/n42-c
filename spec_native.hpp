#pragma once
#include "contract.hpp"
#include "eth_engine.hpp"
#include "eth_genesis.hpp"
#include "system_calls.hpp"
#include "transaction.hpp"
#include "vm_block.hpp"
#include "world.hpp"
#include <ranges>
#include <set>
#include <test/state/state.hpp>
#include <test/utils/blockchaintest.hpp>
#include <test/utils/mpt_hash.hpp>
#include <test/utils/statetest.hpp>
#include <test/utils/utils.hpp>

namespace native {
using namespace n42;
namespace eth = evmone::state;
namespace test = evmone::test;

inline Accounts load(const test::TestState& source) {
    Accounts result;
    for (const auto& [addr, a] : source) {
        auto& out = result[std::bit_cast<Address>(addr)];
        out.nonce = a.nonce;
        import_bits(out.balance, &a.balance[0], &a.balance[0] + 4, 64, false);
        out.code = codec::Data(a.code.begin(), a.code.end());
        for (auto& [k, v] : a.storage)
            out.storage[std::bit_cast<codec::Hash>(k)] = std::bit_cast<codec::Hash>(v);
    }
    return result;
}

// Use Ethereum's trie only to compare the full state with the fixture.
inline auto root(const Accounts& accounts) {
    test::TestState result;
    for (const auto& [addr, a] : accounts) {
        if (a.empty()) continue;
        auto& out = result[std::bit_cast<evmc::address>(addr)];
        out.nonce = a.nonce;
        out.balance = word(a.balance);
        out.code.assign(a.code.begin(), a.code.end());
        a.storage.each([&](const codec::Hash& k, const codec::Hash& v) {
            out.storage[std::bit_cast<evmc::bytes32>(k)] = std::bit_cast<evmc::bytes32>(v);
        });
    }
    return eth::mpt_hash(result);
}

inline Header header(const eth::BlockInfo& b) {
    Header h{};
    h.number = b.number;
    h.limit = b.gas_limit;
    h.time = b.timestamp;
    h.maker = std::bit_cast<Address>(b.coinbase);
    h.parent = std::bit_cast<codec::Hash>(b.parent_hash);
    h.evidence_root = std::bit_cast<codec::Hash>(b.parent_beacon_block_root);
    h.fee = b.base_fee;
    return h;
}

inline BlockRules rules(const eth::BlockInfo& b, const eth::BlobParams& blobs) {
    BlockRules result{b.slot_number, std::bit_cast<codec::Hash>(b.prev_randao), true, eth::max_blob_gas_per_block(blobs)};
    const auto fee = b.blob_base_fee.value();
    import_bits(result.blob_fee, &fee[0], &fee[0] + 4, 64, false);
    return result;
}

inline std::optional<Receipt> execute(Accounts& accounts, TransferGas& gas, const Header& h,
                                      uint64_t chain, codec::Bytes raw, const BlockRules& rules, std::string* reason = nullptr) {
    auto receipt = execute_transfer(accounts, gas, h, chain, raw);
    if (receipt) return receipt;
    return execute_contract(accounts, gas, h, chain, raw, reason, nullptr, rules);
}

inline std::vector<eth::Log> logs(const Receipt& receipt) {
    std::vector<eth::Log> result;
    for (const auto& log : receipt.logs) {
        auto& entry = result.emplace_back();
        entry.addr = std::bit_cast<evmc::address>(log.address);
        entry.data.assign(log.data.begin(), log.data.end());
        for (auto& topic : log.topics) entry.topics.push_back(std::bit_cast<evmc::bytes32>(topic));
    }
    return result;
}

// Each text of the import has one exception of the specs. A transaction's text is its name.
// Only an access list out of order has two: a wrong form and a wrong list.
inline bool names(std::string_view expected, std::string_view reason) {
    static const std::map<std::string_view, std::string_view> exceptions{
        {"block hash", "INVALID_BLOCK_HASH"},
        {"block size", "RLP_BLOCK_LIMIT_EXCEEDED"},
        {"block encoding", "RLP_STRUCTURES_ENCODING"},
        {"header encoding", "INCORRECT_BLOCK_FORMAT"},
        {"gas limit", "INVALID_GASLIMIT"},
        {"gas used", "INVALID_GAS_USED"},
        {"base fee", "INVALID_BASEFEE_PER_GAS"},
        {"excess blob gas", "INCORRECT_EXCESS_BLOB_GAS"},
        {"blob gas used", "INCORRECT_BLOB_GAS_USED"},
        {"transaction encoding", "RLP_STRUCTURES_ENCODING"},
        {"withdrawals root", "INVALID_WITHDRAWALS_ROOT"},
        {"system call", "SYSTEM_CONTRACT_CALL_FAILED"},
        {"no system contract", "SYSTEM_CONTRACT_EMPTY"},
        {"deposit event", "INVALID_DEPOSIT_EVENT_LAYOUT"},
        {"requests hash", "INVALID_REQUESTS"},
        {"access list size", "BLOCK_ACCESS_LIST_GAS_LIMIT_EXCEEDED"},
        {"access list hash", "INVALID_BLOCK_ACCESS_LIST"},
        {"access list form", "INVALID_BLOCK_ACCESS_LIST"},
        {"access list order", "INCORRECT_BLOCK_FORMAT"},
    };
    if (reason == "access list order" && expected == "BlockException.INVALID_BLOCK_ACCESS_LIST") return true;
    const auto it = exceptions.find(reason);
    const auto name = it != exceptions.end() ? "BlockException." + std::string(it->second) : std::string(reason);
    for (const auto part : std::views::split(expected, '|')) if (std::ranges::equal(part, name)) return true;
    return false;
}

inline EthHistory history(const std::string& network) {
    const auto revisions = test::to_rev_schedule(network);
    if (revisions.get_revision(0) == EVMC_AMSTERDAM) return {};
    return {{{0, revisions.get_revision(0)}}, {{15'000, revisions.get_revision(15'000)}}};
}

inline void run(const test::StateTransitionTest& t) {
    for (auto& c : t.cases) {
        auto h = header(c.block);
        for (auto& e : c.expectations) {
            if (!e.txbytes) throw test::UnsupportedTestFeature("missing signed bytes");
            auto& raw = *e.txbytes;
            auto accounts = load(t.pre_state);
            TransferGas gas;
            std::string reason;
            auto rule = rules(c.block, test::get_blob_params(c.rev, t.blob_schedule));
            const bool old = c.rev < EVMC_AMSTERDAM;
            if (old) {
                rule.revision = c.rev;
                rule.empty_accounts = true;
                rule.hashes = &t.block_hashes;
                rule.difficulty = c.rev < EVMC_PARIS ? c.block.difficulty : 0;
            }
            auto r = old ? execute_contract(accounts, gas, h, c.block.chain_id, raw, &reason, nullptr, rule)
                         : execute(accounts, gas, h, c.block.chain_id, raw, rule, &reason);
            // State tests pay the block's maker a reward of zero.
            if (r && old) apply_diff(accounts, evmone::state::finalize(WorldView(accounts, h, true), c.rev, c.block.coinbase, 0, {}, {}), true);
            if (bool(r) != e.exception.empty()) throw std::runtime_error(r ? "accepted" : "rejected");
            if (!r && !names(e.exception, reason)) throw std::runtime_error("reason " + reason + " for " + e.exception);
            if ((old ? evmc::bytes32(std::bit_cast<evmc::bytes32>(eth_state_root(accounts, true))) : root(accounts)) != e.state_hash) throw std::runtime_error("state");
            if (test::logs_hash(r ? logs(*r) : std::vector<eth::Log>{}) != e.logs_hash)
                throw std::runtime_error("logs");
        }
    }
}

// State fixtures describe a single transaction, without the block's system calls and rewards.
inline bool profile1(const test::StateTransitionTest& t, const nlohmann::json& source, std::vector<std::string>& lines) {
    bool ok = true;
    for (const auto& c : t.cases) {
        const auto h = header(c.block);
        const BlockRules rule{.osaka = c.rev == EVMC_OSAKA, .falcon = true};
        const auto& post = source.at("post").at(rule.osaka ? "Osaka" : "Amsterdam");
        for (size_t i = 0; i < c.expectations.size(); ++i) {
            const auto& e = c.expectations[i];
            const auto& raw = e.txbytes.value();
            if (!raw.empty() && raw.front() == 3) continue;
            auto before = load(t.pre_state);
            StateTree tree;
            tree.apply(changes({}, before));
            auto accounts = before;
            TransferGas gas;
            auto r = rule.osaka ? execute_contract(accounts, gas, h, 1, raw, nullptr, nullptr, rule)
                                : execute(accounts, gas, h, 1, raw, rule);
            const auto writes = changes(before, accounts);
            if (r) tree.apply(writes);
            const auto key = t.name + " " + std::to_string(i);
            const auto used = r ? r->cumulative_gas : 0;
            lines.push_back(key + (!r ? " refused " : r->success ? " ok " : " revert ") +
                            std::to_string(used) + " 0x" + evmc::hex(std::bit_cast<evmc::bytes32>(tree.root())));
            const auto& expected = post.at(i);
            std::string diff;
            if (bool(r) != e.exception.empty()) diff += r ? " accepted" : " rejected";
            if (!r && !writes.empty()) diff += " changed";
            if (r && e.exception.empty()) {
                const auto& receipt = expected.at("receipt");
                if (r->success != receipt.at("status").get<bool>()) diff += " status";
                if (used != test::from_json<uint64_t>(receipt.at("cumulativeGasUsed"))) diff += " gas";
                if (test::logs_hash(logs(*r)) != e.logs_hash) diff += " logs";
                if (!changes(load(test::from_json<test::TestState>(expected.at("state"))), accounts).empty()) diff += " state";
            }
            if (!diff.empty()) {
                std::cerr << key << diff << '\n';
                ok = false;
            }
        }
    }
    return ok;
}

inline void transaction(const nlohmann::json& t) {
    const auto raw = *evmc::from_hex(t.at("txbytes").get<std::string>());
    for (const auto& [network, e] : t.at("result").items()) {
        const auto revision = transaction_rules(test::to_rev(network));
        const auto tx = decode_transaction(raw, 1, INT64_MAX, true, nullptr, revision);
        const auto sender = tx ? recover_sender(*tx, revision) : std::nullopt;
        if (e.contains("exception") == sender.has_value()) throw std::runtime_error(sender ? "accepted for " + e["exception"].get<std::string>() : "rejected");
        if (sender && (std::bit_cast<evmc::address>(*sender) != test::from_json<evmc::address>(e.at("sender")) ||
                       evmone::keccak256(raw) != test::from_json<evmc::bytes32>(e.at("hash")))) throw std::runtime_error("sender");
    }
}

inline std::vector<codec::Data> transactions(codec::Bytes block) {
    auto fields = codec::take(block, true).value();
    if (!codec::take(fields, true)) throw std::runtime_error("header");
    std::vector<codec::Data> result;
    for (auto txs = codec::take(fields, true).value(); !txs.empty();) {
        auto bytes = txs;
        if (txs.front() >= 0xc0) {
            if (!codec::take(txs, true)) throw std::runtime_error("legacy");
            bytes = bytes.first(bytes.size() - txs.size());
        } else bytes = codec::take(txs).value();
        result.emplace_back(bytes.begin(), bytes.end());
    }
    return result;
}

// Whole blocks with several transactions as an import of the own chain runs them, and once more with every transaction
// as a contract call. Rewards, withdrawals, blob transactions and blocks that must be refused are not among them.
inline bool profile1(const std::string& id, const nlohmann::json& source, std::vector<std::string>& lines, size_t& quick) {
    bool several = false;
    for (const auto& b : source.at("blocks")) {
        if (b.contains("expectException") || !b.at("withdrawals").empty()) return true;
        several |= b.at("transactions").size() > 1;
        for (const auto& tx : b.at("transactions")) if (tx.at("type") == "0x03") return true;
    }
    if (!several || id.find("state_test") != std::string::npos) return true;
    const auto t = test::make_blockchain_test(id, source);
    const ForkTimes forks{.amsterdam = t.network == "Osaka" ? UINT64_MAX : 0};
    const BlockRules rule{.osaka = t.network == "Osaka", .falcon = true};
    auto accounts = load(t.pre_state);
    StateTree tree;
    tree.apply(changes({}, accounts));
    bool ok = true;
    for (size_t i = 0; i < t.test_blocks.size(); ++i) {
        auto h = header(t.test_blocks[i].block_info);
        h.evidence_root = {};
        const auto raw = transactions(t.test_blocks[i].rlp);
        auto plain = accounts;
        TransferGas gas;
        std::vector<Receipt> receipts;
        codec::Hash requests{};
        bool taken = false, accepted = run_system_calls(plain, h, 1, nullptr, {}, rule);
        for (size_t n = 0; accepted && n < raw.size(); ++n) {
            auto other = plain;
            auto beside = gas;
            taken |= !rule.osaka && execute_transfer(other, beside, h, 1, raw[n]);
            auto r = execute_contract(plain, gas, h, 1, raw[n], nullptr, nullptr, rule);
            if ((accepted = r.has_value())) receipts.push_back(std::move(*r));
        }
        accepted = accepted && run_system_calls(plain, h, 1, &requests, receipts, rule);
        const auto before = accounts;
        const auto done = execute_block(accounts, tree, h, 1, forks, raw, {});
        quick += taken;
        const auto key = id + " " + std::to_string(i);
        std::string diff;
        if (bool(done) != accepted || !changes(accepted ? plain : before, accounts).empty() ||
            (done && (done->used != std::max(gas.regular, gas.state) || done->requests != requests ||
                      receipts_root(done->receipts) != receipts_root(receipts)))) diff += " roads";
        auto text = [](const codec::Hash& hash) { return " 0x" + evmc::hex(std::bit_cast<evmc::bytes32>(hash)); };
        lines.push_back(key + (done ? " ok " : " refused ") + std::to_string(done ? done->used : 0) +
                        text(receipts_root(done ? done->receipts : std::vector<Receipt>{})) + text(tree.root()));
        if (!done) diff += " refused";
        else if (const auto& b = source.at("blocks").at(i); b.contains("receipts")) {
            const auto& expected = b.at("receipts");
            if (expected.size() != raw.size()) diff += " count";
            else for (size_t n = 0; n < raw.size(); ++n) {
                if (done->receipts[n].success != expected[n].at("status").get<bool>()) diff += " status" + std::to_string(n);
                if (done->receipts[n].cumulative_gas != test::from_json<uint64_t>(expected[n].at("cumulativeGasUsed"))) diff += " gas" + std::to_string(n);
            }
        }
        if (!diff.empty()) {
            std::cerr << key << diff << '\n';
            ok = false;
        }
        if (!done) break;
    }
    return ok;
}

inline void run(const test::BlockchainTest& t) {
    if (!history(t.network).numbers.empty()) throw test::UnsupportedTestFeature("older fork");
    auto accounts = load(t.pre_state);
    auto parent = t.genesis_block_header.hash;
    for (auto& b : t.test_blocks) {
        const auto& bi = b.block_info;
        const auto& expected = b.expected_block_header;
        bool invalid_tx = b.expected_exception.find("TransactionException.") != std::string::npos;
        bool invalid_gas = b.expected_exception == "BlockException.INVALID_GAS_USED";
        bool invalid_call = b.expected_exception == "BlockException.SYSTEM_CONTRACT_CALL_FAILED";
        if (!b.expected_exception.empty() && !invalid_tx && !invalid_gas && !invalid_call)
            throw test::UnsupportedTestFeature(b.expected_exception);
        if (bi.parent_hash != parent) throw test::UnsupportedTestFeature("nonlinear parent");
        if (!bi.withdrawals.empty() || !bi.ommers.empty()) throw test::UnsupportedTestFeature("rewards");
        auto h = header(bi);
        const auto rule = rules(bi, test::get_blob_params(t.network, t.blob_schedule, bi.timestamp));
        auto staged = accounts;
        if (!run_system_calls(staged, h, bi.chain_id, nullptr, {}, rule)) throw std::runtime_error("pre-call");
        TransferGas gas;
        std::vector<eth::TransactionReceipt> receipts;
        std::vector<Receipt> results;
        bool rejected = false;
        for (const auto& bytes : transactions(b.rlp)) {
            auto r = execute(staged, gas, h, bi.chain_id, bytes, rule);
            if (!r) {
                if (!invalid_tx) throw std::runtime_error("rejected");
                rejected = true;
                break;
            }
            auto& out = receipts.emplace_back();
            if (bytes.front() < 0x80) out.type = static_cast<eth::Transaction::Type>(bytes.front());
            out.status = r->success ? EVMC_SUCCESS : EVMC_FAILURE;
            out.cumulative_gas_used = r->cumulative_gas;
            out.logs = logs(*r);
            out.logs_bloom_filter = eth::compute_bloom_filter(out.logs);
            results.push_back(std::move(*r));
        }
        if (invalid_tx) {
            if (!rejected) throw std::runtime_error("accepted");
            continue;
        }
        codec::Hash requests{};
        bool success = run_system_calls(staged, h, bi.chain_id, &requests, results, rule);
        if (invalid_call) {
            if (success) throw std::runtime_error("accepted-system-call");
            continue;
        }
        if (!success) throw std::runtime_error("post-call");
        bool matches = std::max(gas.regular, gas.state) == uint64_t(expected.gas_used);
        if (matches == invalid_gas) throw std::runtime_error("gas");
        if (invalid_gas) continue;
        if (gas.blob != expected.blob_gas_used) throw std::runtime_error("blob-gas");
        if (requests != std::bit_cast<codec::Hash>(expected.requests_hash)) throw std::runtime_error("requests");
        if (!std::ranges::equal(logs_bloom(results), expected.logs_bloom.bytes)) throw std::runtime_error("bloom");
        if (eth::mpt_hash(receipts) != expected.receipts_root) throw std::runtime_error("receipts");
        if (root(staged) != expected.state_root) throw std::runtime_error("state");
        accounts = std::move(staged);
        parent = expected.hash;
    }
    if (parent != t.expectation.last_block_hash) throw std::runtime_error("tip");
    const auto& post = t.expectation.post_state;
    auto hash = std::holds_alternative<test::TestState>(post)
        ? eth::mpt_hash(std::get<test::TestState>(post)) : std::get<evmc::bytes32>(post);
    if (root(accounts) != hash) throw std::runtime_error("post");
}

inline EthSchedule schedule(const std::string& network, const nlohmann::json& config) {
    if (!config.contains("blobSchedule")) return {{0, 0, 1}};
    const auto named = test::from_json<test::BlobSchedule>(config.at("blobSchedule"));
    EthSchedule result;
    for (int64_t since : {0, 15'000}) {
        const auto blobs = test::get_blob_params(network, named, since);
        result.push_back({blobs.target, blobs.max, blobs.base_fee_update_fraction, uint64_t(since)});
    }
    return result;
}

struct Known : eth::BlockHashes {
    std::map<int64_t, evmc::bytes32> all;
    evmc::bytes32 get_block_hash(int64_t number) const noexcept override {
        const auto it = all.find(number);
        return it == all.end() ? evmc::bytes32{} : it->second;
    }
};

// Imports the blocks of a fixture from their bytes alone.
inline void import(const nlohmann::json& t) {
    auto accounts = load(test::from_json<test::TestState>(t.at("pre")));
    const auto network = t.at("network").get<std::string>();
    const auto& config = t.at("config");
    const auto chain = test::from_json<uint64_t>(config.at("chainid"));
    const auto blobs = schedule(network, config);
    const auto genesis = test::from_json<evmc::bytes>(t.at("genesisRLP"));
    codec::Bytes input = genesis;
    auto rest = codec::take(input, true).value();
    auto first = rest;
    if (!codec::take(rest, true)) throw std::runtime_error("genesis");
    const auto forks = history(network);
    const bool old = !forks.numbers.empty();
    Known hashes;
    const EthPast past{forks, hashes};
    auto tip = forks.read(first.first(first.size() - rest.size())).value();
    hashes.all[tip.number] = std::bit_cast<evmc::bytes32>(tip.hash);
    if (tip.state_root != eth_state_root(accounts, old)) throw std::runtime_error("genesis-root");
    for (const auto& b : t.at("blocks")) {
        const auto raw = test::from_json<evmc::bytes>(b.at("rlp"));
        std::string reason;
        auto next = import_eth_block(accounts, tip, chain, blobs, raw, reason, nullptr, old ? &past : nullptr);
        if (const auto e = b.find("expectException"); e != b.end()) {
            if (next) throw std::runtime_error("import-accepted");
            // A block on its own has the hash of the access list only, and no fork says which field its header is missing.
            auto wanted = e->get<std::string>();
            if (reason == "access list hash" || reason == "header encoding") for (auto name : {"INVALID_BAL_HASH", "INVALID_BLOCK_HASH", "INCORRECT_BLOCK_FORMAT"})
                if (wanted.find(name) != std::string::npos) wanted = "";
            if (!wanted.empty() && !names(wanted, reason))
                throw std::runtime_error("import-reason " + reason + " for " + e->get<std::string>());
            if (eth_state_root(accounts, old) != tip.state_root) throw std::runtime_error("import-changed");
        } else {
            if (!next) throw std::runtime_error("import-refused " + reason);
            tip = *next;
            hashes.all[tip.number] = std::bit_cast<evmc::bytes32>(tip.hash);
        }
    }
    if (tip.hash != std::bit_cast<codec::Hash>(test::from_json<evmc::bytes32>(t.at("lastblockhash"))))
        throw std::runtime_error("import-tip");
}

inline codec::Hash hash_of(const nlohmann::json& text) {
    return std::bit_cast<codec::Hash>(test::from_json<evmc::bytes32>(text));
}

// The engine of a fixture. Calls go to it as text.
inline std::unique_ptr<EthEngine> start(const nlohmann::json& t) {
    const auto& config = t.at("config");
    const auto network = t.at("network").get<std::string>();
    // As the file that a node starts from.
    auto file = t.at("genesisBlockHeader");
    const auto hash = file.at("hash");
    file["alloc"] = t.at("pre");
    auto& forks = file["config"] = {{"chainId", config.at("chainid")}};
    if (config.contains("blobSchedule")) forks["blobSchedule"] = config.at("blobSchedule");
    const auto since = history(network);
    for (auto name : {"homesteadBlock", "eip150Block", "eip158Block", "byzantiumBlock", "constantinopleBlock", "petersburgBlock",
                      "istanbulBlock", "berlinBlock", "londonBlock", "mergeNetsplitBlock"}) forks[name] = 0;
    for (const auto& [name, revision] : {std::pair{"shanghaiTime", EVMC_SHANGHAI}, {"cancunTime", EVMC_CANCUN}, {"pragueTime", EVMC_PRAGUE},
                                         {"osakaTime", EVMC_OSAKA}, {"amsterdamTime", EVMC_AMSTERDAM}})
        if (since.at(0, 0) >= revision) forks[name] = 0;
        else if (since.at(0, 15'000) >= revision) forks[name] = 15'000;
    auto genesis = read_eth_genesis(boost::json::parse(file.dump()).as_object());
    if (hash_of(hash) != genesis.header.hash) throw std::runtime_error("genesis");
    return std::make_unique<EthEngine>(std::move(genesis.accounts), genesis.header, genesis.chain, schedule(network, config), codec::Bytes{}, genesis.history);
}

inline nlohmann::json call(EthEngine& node, const std::string& method, nlohmann::json params) {
    return nlohmann::json::parse(node.answer(nlohmann::json{{"jsonrpc", "2.0"}, {"id", 1}, {"method", method},
                                                            {"params", std::move(params)}}.dump()));
}

// Every valid block becomes the head.
inline void engine(const nlohmann::json& t) {
    const auto node = start(t);
    auto choose = [&](const nlohmann::json& hash, const std::string& version) {
        const std::string none = "0x" + std::string(64, '0');
        const auto got = call(*node, "engine_forkchoiceUpdatedV" + version, {{{"headBlockHash", hash}, {"safeBlockHash", none}, {"finalizedBlockHash", none}}, nullptr});
        if (!got.contains("result") || got["result"]["payloadStatus"]["status"] != "VALID" ||
            got["result"]["payloadStatus"]["latestValidHash"] != hash) throw std::runtime_error("engine-forkchoice");
    };
    choose(t.at("genesisBlockHeader").at("hash"), t.at("engineNewPayloads").at(0).at("forkchoiceUpdatedVersion"));
    for (const auto& p : t.at("engineNewPayloads")) {
        const auto& hash = p.at("params").at(0).at("blockHash");
        const auto got = call(*node, "engine_newPayloadV" + p.at("newPayloadVersion").get<std::string>(), p.at("params"));
        if (const auto code = p.find("errorCode"); code != p.end()) {
            if (!got.contains("error") || got["error"]["code"] != std::stoi(code->get<std::string>()))
                throw std::runtime_error("engine-code");
            continue;
        }
        if (!got.contains("result")) throw std::runtime_error("engine-error " + got.dump());
        const auto& result = got["result"];
        if (const auto e = p.find("validationError"); e != p.end()) {
            if (result["status"] != "INVALID") throw std::runtime_error("engine-accepted");
            if (!names(e->get<std::string>(), result["validationError"].get<std::string>()))
                throw std::runtime_error("engine-reason " + result["validationError"].dump() + " for " + e->get<std::string>());
        } else {
            if (result["status"] != "VALID" || result["latestValidHash"] != hash)
                throw std::runtime_error("engine-refused " + result.dump());
            choose(hash, p.at("forkchoiceUpdatedVersion"));
        }
    }
    const auto tip = node->forkchoice().head;
    if (tip != hash_of(t.at("lastblockhash"))) throw std::runtime_error("engine-tip");
    if (eth_state_root(*node->state(tip), !history(t.at("network")).numbers.empty()) != std::bit_cast<codec::Hash>(eth::mpt_hash(test::from_json<test::TestState>(t.at("postState")))))
        throw std::runtime_error("engine-post");
}

// Follows the steps of a reorg fixture. Each call may have one of several outcomes, with steps of its own.
struct Reorg {
    nlohmann::json test; // Payloads of the node join its blocks.
    EthEngine& node;
    nlohmann::json payload_id{}, built_on{}; // Of the last payload asked for, with its beacon root.

    std::string hash(const std::string& label) const {
        if (label == "zero") return "0x" + std::string(64, '0');
        if (label == "genesis") return test.at("genesisBlockHeader").at("hash");
        return test.at("blocks").at(label).at("payload").at("params").at(0).at("blockHash");
    }
    bool same(const nlohmann::json& label, const nlohmann::json& got) const {
        return label.is_null() || label == "null" ? got.is_null() : got == hash(label);
    }
    void outcome(const nlohmann::json& step, const nlohmann::json& got) {
        const auto* status = got.contains("error") ? nullptr : &got.at("result");
        if (status && status->contains("payloadStatus")) status = &status->at("payloadStatus");
        for (const auto& e : step.at("expect")) {
            if (e.contains("errorCode")) {
                if (status || got.at("error").at("code") != std::stoi(e.at("errorCode").get<std::string>())) continue;
            } else if (!status || status->at("status") != e.at("status") || !same(e.at("latestValidHash"), status->at("latestValidHash"))) continue;
            if (got.contains("result") && got.at("result").contains("payloadId")) {
                payload_id = got.at("result").at("payloadId");
                if (e.contains("payloadId") && (e.at("payloadId") == "null") != payload_id.is_null()) throw std::runtime_error("reorg-payload-id");
            }
            const auto& branches = step.at("branches");
            if (const auto next = branches.find(e.at("id").get<std::string>()); next != branches.end()) run(*next);
            return;
        }
        throw std::runtime_error("reorg-outcome " + got.dump() + " for " + step.at("expect").dump());
    }
    std::string raw(const nlohmann::json& tx) const {
        return test.at("blocks").at(tx.at("block").get<std::string>()).at("payload").at("params").at(0).at("transactions")
            .at(std::stoul(tx.at("index").get<std::string>(), nullptr, 0));
    }
    void run(const nlohmann::json& steps) {
        for (const auto& step : steps) {
            const auto type = step.at("type").get<std::string>();
            if (type == "newPayload") {
                const auto& payload = test.at("blocks").at(step.at("block").get<std::string>()).at("payload");
                outcome(step, call(node, "engine_newPayloadV" + payload.at("newPayloadVersion").get<std::string>(), payload.at("params")));
            } else if (type == "forkchoiceUpdated") {
                nlohmann::json params{{{"headBlockHash", hash(step.at("head"))}, {"safeBlockHash", hash(step.at("safe"))},
                                       {"finalizedBlockHash", hash(step.at("finalized"))}}};
                if (step.contains("payloadAttributes")) {
                    params.push_back(step.at("payloadAttributes"));
                    built_on = step.at("payloadAttributes").value("parentBeaconBlockRoot", nlohmann::json{});
                }
                outcome(step, call(node, "engine_forkchoiceUpdatedV" + step.at("version").get<std::string>(), std::move(params)));
            } else if (type == "sendRawTransaction") {
                const auto text = raw(step.at("tx"));
                const auto got = call(node, "eth_sendRawTransaction", {text});
                if (step.at("expect") != nlohmann::json{"accepted"} ||
                    got.value("result", "") != "0x" + evmc::hex(evmone::keccak256(*evmc::from_hex(text))))
                    throw std::runtime_error("reorg-transaction " + got.dump());
            } else if (type == "getPayload") {
                const auto got = call(node, "engine_getPayloadV" + step.at("version").get<std::string>(), {payload_id});
                if (!got.contains("result")) throw std::runtime_error("reorg-payload " + got.dump());
                const auto& built = got.at("result");
                const auto& payload = built.at("executionPayload");
                const auto transactions = payload.at("transactions").get<std::set<std::string>>();
                bool right = payload.at("parentHash") == hash(step.at("parent"));
                for (const auto& tx : step.at("transactionsInclude")) right = right && transactions.contains(raw(tx));
                for (const auto& tx : step.at("transactionsExclude")) right = right && !transactions.contains(raw(tx));
                if (!right) throw std::runtime_error("reorg-built " + step.dump());
                // Osaka's third way to ask for a payload has no new one to pass it on.
                const auto version = std::stoi(step.at("version").get<std::string>());
                nlohmann::json params{payload};
                if (version > 2) params.insert(params.end(), {nlohmann::json::array(), built_on});
                if (version > 3) params.push_back(built.at("executionRequests"));
                test["blocks"][step.at("bind").get<std::string>()]["payload"] = {{"newPayloadVersion", std::to_string(version - (version > 4))}, {"params", params}};
            } else if (type == "assertHead") {
                const auto now = node.forkchoice();
                const std::pair<const char*, codec::Hash> all[]{{"latest", now.head}, {"safe", now.safe}, {"finalized", now.finalized}};
                for (const auto& [name, got] : all)
                    if (step.contains(name) && hash_of(hash(step.at(name))) != got) throw std::runtime_error("reorg-head " + step.dump());
            } else if (type == "assertCanonical") {
                for (const auto& [number, label] : step.at("blocks").items()) {
                    const auto got = node.canonical(std::stoull(number, nullptr, 0));
                    if (label.is_null() ? got.has_value() : !got || got->hash != hash_of(hash(label)))
                        throw std::runtime_error("reorg-canonical " + step.dump());
                }
            } else if (type == "assertState") {
                const auto at = step.at("at") == "latest" ? node.forkchoice().head : hash_of(hash(step.at("at")));
                const auto state = node.state(at);
                for (const auto& [address, want] : step.at("accounts").items()) {
                    const auto found = state->find(std::bit_cast<Address>(test::from_json<evmc::address>(address)));
                    const auto account = found == state->end() ? Account{} : found->second;
                    if (want.is_null() ? !account.empty() :
                        (want.contains("balance") && word(account.balance) != intx::from_string<intx::uint256>(want.at("balance").get<std::string>())) ||
                        (want.contains("nonce") && account.nonce != test::from_json<uint64_t>(want.at("nonce"))) ||
                        (want.contains("code") && account.code.bytes() != codec::unhex(want.at("code").get<std::string>())))
                        throw std::runtime_error("reorg-state " + address);
                    if (want.contains("storage")) for (const auto& [slot, value] : want.at("storage").items()) {
                        if (account.storage.get(hash_of(slot)) != hash_of(value))
                            throw std::runtime_error("reorg-storage " + address);
                    }
                }
            } else if (type == "assertReceipt" || type == "assertTxStatus") {
                const bool receipt = type == "assertReceipt";
                const auto id = "0x" + evmc::hex(evmone::keccak256(*evmc::from_hex(raw(step.at("tx")))));
                const auto got = call(node, receipt ? "eth_getTransactionReceipt" : "eth_getTransactionByHash", {id}).at("result");
                const auto block = step.find(receipt ? "block" : "includedIn");
                bool right = got.is_null() || got.at(receipt ? "transactionHash" : "hash") == id;
                if (block != step.end()) right = right && !got.is_null() && got.at("blockHash") == hash(*block);
                else if (receipt) right = got.is_null();
                else {
                    const auto status = got.is_null() ? "dropped" : got.at("blockHash").is_null() ? "pending" : "included";
                    right = right && std::ranges::count(step.at("expect").get<std::vector<std::string>>(), status);
                }
                if (!right) throw std::runtime_error("reorg-query " + got.dump() + " for " + step.dump());
            } else if (type == "assertLogs") {
                const auto got = call(node, "eth_getLogs", {{{"address", step.at("address")}, {"fromBlock", step.at("fromBlock")},
                                                             {"toBlock", step.at("toBlock")}}}).at("result");
                std::vector<std::string> from, want;
                for (const auto& log : got) {
                    const std::string block = log.at("blockHash");
                    if (from.empty() || from.back() != block) from.push_back(block);
                }
                for (const auto& label : step.at("blocks")) want.push_back(hash(label));
                if (from != want) throw std::runtime_error("reorg-logs " + got.dump());
            } else throw test::UnsupportedTestFeature(type);
        }
    }
};

inline void reorg(const nlohmann::json& t) {
    const auto node = start(t);
    Reorg{t, *node}.run(t.at("steps"));
}
}
