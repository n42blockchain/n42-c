#pragma once
#include "contract.hpp"
#include "system_calls.hpp"
#include "world.hpp"
#include <test/utils/blockchaintest.hpp>
#include <test/utils/mpt_hash.hpp>
#include <test/utils/statetest.hpp>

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
        for (auto& [k, v] : a.storage)
            out.storage[std::bit_cast<evmc::bytes32>(k)] = std::bit_cast<evmc::bytes32>(v);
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
                                      uint64_t chain, codec::Bytes raw, const BlockRules& rules) {
    auto receipt = execute_transfer(accounts, gas, h, chain, raw);
    if (receipt) return receipt;
    return execute_contract(accounts, gas, h, chain, raw, nullptr, nullptr, rules);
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

inline void run(const test::StateTransitionTest& t) {
    for (auto& c : t.cases) {
        auto h = header(c.block);
        for (auto& e : c.expectations) {
            if (!e.txbytes) throw test::UnsupportedTestFeature("missing signed bytes");
            auto& raw = *e.txbytes;
            auto accounts = load(t.pre_state);
            TransferGas gas;
            auto r = execute(accounts, gas, h, c.block.chain_id, raw, rules(c.block, test::get_blob_params(c.rev, t.blob_schedule)));
            if (bool(r) != e.exception.empty()) throw std::runtime_error(r ? "accepted" : "rejected");
            if (root(accounts) != e.state_hash) throw std::runtime_error("state");
            if (test::logs_hash(r ? logs(*r) : std::vector<eth::Log>{}) != e.logs_hash)
                throw std::runtime_error("logs");
        }
    }
}

inline void run(const test::BlockchainTest& t) {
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
        codec::Bytes raw = b.rlp;
        auto fields = codec::take(raw, true).value();
        if (!codec::take(fields, true)) throw std::runtime_error("header");
        auto txs = codec::take(fields, true).value();
        bool rejected = false;
        while (!txs.empty()) {
            auto bytes = txs;
            if (txs.front() >= 0xc0) {
                if (!codec::take(txs, true)) throw std::runtime_error("legacy");
                bytes = bytes.first(bytes.size() - txs.size());
            } else bytes = codec::take(txs).value();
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
}
