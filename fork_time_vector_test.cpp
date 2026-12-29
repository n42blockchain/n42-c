#include "allocation.hpp"
#include "block_zero.hpp"
#include "execution.hpp"
#include "gas.hpp"
#include "genesis.hpp"
#include "recording.hpp"
#include "seal.hpp"
#include "transaction.hpp"
#include "vm_block.hpp"
#include <boost/endian/conversion.hpp>
#include <openssl/evp.h>
#include <fstream>
#include <iostream>
#include <iterator>
#include <sstream>

using namespace n42;
using namespace n42::codec;
using boost::json::object, boost::json::value;

template<size_t N> static std::array<unsigned char, N> fixed(const value& text) {
    const auto data = unhex(text.as_string());
    if (data.size() != N) throw std::invalid_argument("wrong field length");
    std::array<unsigned char, N> out;
    std::ranges::copy(data, out.begin());
    return out;
}
static value read(const std::string& path) {
    std::ifstream file(path);
    return boost::json::parse(std::string(std::istreambuf_iterator<char>(file), {}), {}, {.max_depth = 32});
}
static bool differs(const std::string& what) {
    std::cerr << "Different: " << what << '\n';
    return false;
}

// Rows and refusals on both sides of the Amsterdam time.
static bool rows(const std::string& dir) {
    const auto vector = read(dir + "/vectors/V12/amsterdam_time.json");
    const auto standard = read(dir + "/standard_genesis.json");
    const auto& config = standard.at("config").as_object();
    auto alloc = standard.at("alloc").as_object();
    for (const auto& [address, one] : vector.at("allocAdditions").as_object()) {
        auto entry = one.as_object();
        if (auto* code = entry.if_contains("code")) {
            const std::string text(code->as_string());
            Data bytes(text.size());
            const auto n = EVP_DecodeBlock(bytes.data(), reinterpret_cast<const unsigned char*>(text.data()), text.size());
            if (n < 0) return false;
            bytes.resize(n - std::ranges::count(text, '='));
            std::string hex = "0x";
            for (auto b : bytes) hex += {"0123456789abcdef"[b >> 4], "0123456789abcdef"[b & 15]};
            *code = hex;
        }
        if (auto* nonce = entry.if_contains("nonce")) *nonce = "0x" + std::to_string(nonce->to_number<uint64_t>());
        alloc[address] = std::move(entry);
    }
    auto accounts = read_accounts(alloc).value();
    StateTree state;
    state.apply(changes({}, accounts));
    if (state.root() != fixed<32>(vector.at("genesisQmdbStateRoot"))) return differs("genesis state root");
    const auto chain = config.at("chainId").to_number<uint64_t>();
    const ForkTimes forks{0, vector.at("configChanges").at("amsterdamTime").to_number<uint64_t>()};
    const auto& hs = config.at("hotstuff");
    for (const auto& block : vector.at("blocks").as_array()) {
        const auto& from = block.at("header");
        Header h{};
        h.number = from.at("number").to_number<uint64_t>();
        h.time = from.at("timestamp").to_number<uint64_t>();
        h.parent = fixed<32>(from.at("parentHash"));
        h.maker = fixed<20>(from.at("coinbase"));
        h.limit = from.at("gasLimit").to_number<uint64_t>();
        h.fee = from.at("baseFeePerGas").to_number<uint64_t>();
        h.evidence_root = fixed<32>(from.at("parentBeaconBlockRoot"));
        const auto name = "block " + std::to_string(h.number);
        std::vector<Data> raw;
        for (const auto& tx : block.at("transactions").as_array()) raw.push_back(unhex(tx.at("raw").as_string()));
        auto done = execute_block(accounts, state, h, chain, forks, raw,
                                  block_rewards(h.maker, fixed<20>(hs.at("devFaucetAddress")), quantity(hs.at("devBlockReward"))));
        if (!done || done->receipts.size() != raw.size()) return differs(name + " execution");
        for (size_t i = 0; i < raw.size(); ++i) {
            const auto& want = block.at("transactions").at(i);
            const auto& got = done->receipts[i];
            const auto row = name + " transaction " + std::to_string(i);
            if (got.success != (want.at("status").to_number<int>() == 1)) return differs(row + " status");
            if (got.cumulative_gas != want.at("cumulativeGasUsed").to_number<uint64_t>()) return differs(row + " gas");
            const auto& logs = want.at("logs").as_array();
            if (got.logs.size() != logs.size()) return differs(row + " logs");
            for (size_t j = 0; j < logs.size(); ++j) {
                std::vector<Hash> topics;
                for (const auto& topic : logs[j].at("topics").as_array()) topics.push_back(fixed<32>(topic));
                if (got.logs[j].address != fixed<20>(logs[j].at("address")) || got.logs[j].topics != topics ||
                    got.logs[j].data != unhex(logs[j].at("data").as_string())) return differs(row + " log");
            }
        }
        if (receipts_root(done->receipts) != fixed<32>(block.at("receiptsRoot"))) return differs(name + " receipts root");
        if (state.root() != fixed<32>(block.at("qmdbStateRoot"))) return differs(name + " state root");
        if (done->requests != fixed<32>(block.at("requestsHash"))) return differs(name + " requests hash");
        for (const auto& refusal : vector.at("refusals").as_array()) {
            if (refusal.at("block").to_number<uint64_t>() != h.number) continue;
            const Data one = unhex(refusal.at("raw").as_string());
            const auto which = name + ' ' + std::string(refusal.at("case").as_string());
            const auto tx = decode_transaction(one, chain, h.limit);
            const auto sender = tx ? recover_sender(*tx) : std::nullopt;
            if (!sender || check_gas(*tx, *sender, h.fee, h.time < forks.amsterdam)) return differs(which + " passes the vote check");
            auto after = accounts;
            auto tree = state;
            if (execute_block(after, tree, h, chain, forks, std::span(&one, 1), {})) return differs(which + " is executed");
        }
    }
    return true;
}

// Signed blocks. Those before the Osaka time are refused.
static bool chain(const std::string& path, bool refused) {
    const auto vector = read(path);
    const auto& genesis = vector.at("genesis").as_object();
    const auto& config = genesis.at("config").as_object();
    const auto zero = decode_header(block_zero(genesis).value()).value();
    if (zero.hash != fixed<32>(vector.at("genesisHash"))) return differs("genesis hash");
    const auto id = config.at("chainId").to_number<uint64_t>();
    std::vector<Data> blocks;
    for (const auto& block : vector.at("blocks").as_array()) blocks.push_back(unhex(block.at("rlp").as_string()));
    if (refused) blocks.resize(1);
    ReplayVM vm(genesis);
    size_t count = 0;
    std::string different;
    const auto head = fixed<32>(vector.at("blocks").at(blocks.size() - 1).at("hash"));
    const bool passed = verify_local_chain(genesis, zero, blocks, head, [&](const Header& h, const Header*,
            std::span<const Data> raw, std::span<const Reward> paid) {
        const auto& want = vector.at("blocks").at(count++);
        auto done = execute_block(vm.accounts, vm.state, h, id, vm.forks, raw, paid);
        const auto& txs = want.at("transactions").as_array();
        const char* field = h.hash != fixed<32>(want.at("hash")) ? "hash" : !done || done->receipts.size() != txs.size() ? "execution" :
            receipts_root(done->receipts) != fixed<32>(want.at("receiptsRoot")) ? "receipts root" :
            done->used != want.at("gasUsed").to_number<uint64_t>() ? "gas" :
            vm.state.root() != fixed<32>(want.at("stateRootAfter")) ? "state root" : nullptr;
        uint64_t before = 0;
        for (size_t i = 0; !field && i < txs.size(); ++i) {
            const auto& got = done->receipts[i];
            if (got.success != (txs[i].at("status").to_number<int>() == 1) || got.logs.size() != txs[i].at("logs").to_number<size_t>() ||
                got.cumulative_gas - std::exchange(before, got.cumulative_gas) != txs[i].at("gasUsed").to_number<uint64_t>()) field = "row";
        }
        if (field) different = "block " + std::to_string(h.number) + ' ' + field;
        return !field;
    });
    if (!different.empty()) return differs(different);
    if (refused) {
        const auto h = block_header(blocks[0]).value();
        return !passed && !count && !execute_block(vm.accounts, vm.state, h, id, vm.forks, {}, {}) ? true : differs("block 1 is accepted");
    }
    if (!passed || count != blocks.size()) return differs("chain");
    // Only the last certificate stands outside of the blocks.
    const auto& last = vector.at("headCommitQC");
    std::vector<Data> keys;
    for (const auto& v : config.at("hotstuff").at("validators").as_array()) keys.push_back(unhex(v.at("blsKey").as_string()));
    const auto& signers = last.at("signers").as_array();
    Data qc(150 + (signers.size() + 7) / 8);
    boost::endian::store_little_u64(qc.data(), last.at("view").to_number<uint64_t>());
    boost::endian::store_little_u32(qc.data() + 8, 32);
    std::ranges::copy(fixed<32>(last.at("blockHash")), qc.begin() + 12);
    boost::endian::store_little_u32(qc.data() + 44, 96);
    std::ranges::copy(fixed<96>(last.at("signature")), qc.begin() + 48);
    boost::endian::store_little_u32(qc.data() + 144, qc.size() - 148);
    boost::endian::store_little_u16(qc.data() + 148, signers.size());
    for (size_t i = 0; i < signers.size(); ++i) if (signers[i].as_bool()) qc[150 + i / 8] |= 1 << i % 8;
    const auto cert = verify_qc(qc, keys, id, zero.hash, VotePhase::commit);
    if (!cert || cert->block != head) return differs("last certificate");
    return true;
}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    const std::string dir(argv[1]);
    if (!rows(dir)) return 1;
    std::cout << "amsterdam_time.json equal\n";
    if (!chain(dir + "/chains/fork_chain_t.json", false)) return 1;
    std::cout << "fork_chain_t.json equal\n";
    if (!chain(dir + "/chains/fork_chain_s.json", true)) return 1;
    std::cout << "fork_chain_s.json: genesis equal, block 1 refused\n";
}
