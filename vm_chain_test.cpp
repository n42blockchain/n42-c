#include "allocation.hpp"
#include "vm_block.hpp"
#include "checkpoint.hpp"
#include "world.hpp"
#include "system_calls.hpp"
#include <test/state/system_contracts.hpp>
#include <evmone/evmone.h>
#include <test/state/host.hpp>
#include <unistd.h>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace n42;
using namespace n42::codec;

template<size_t N>
static std::array<unsigned char, N> fixed(const std::string& text) {
    auto data = unhex("0x" + text);
    std::array<unsigned char, N> result;
    if (data.size() != N) throw std::invalid_argument("wrong field length");
    std::ranges::copy(data, result.begin());
    return result;
}

static bool replay(const std::string& dir, const std::string& network, unsigned count, unsigned txs) {
    std::ifstream genesis(dir + "/genesis/" + network + ".json"), blocks(dir + "/execute-blocks.txt");
    auto json = boost::json::parse(genesis);
    const auto& config = json.at("config");
    const auto& hs = config.at("hotstuff");
    const auto chain = config.at("chainId").to_number<uint64_t>();
    const auto faucet = fixed<20>(std::string(hs.at("devFaucetAddress").as_string()).substr(2));
    auto accounts = read_accounts(json.at("alloc").as_object()).value();
    StateTree state;
    auto initial = changes({}, accounts);
    state.apply(initial);
    auto journal = encode_batch(initial);
    std::vector<Hash> roots{state.root()};
    std::string line;
    while (std::getline(blocks, line) && line != "genesis " + network) {}
    unsigned executed = 0;
    for (unsigned i = 1; i <= count; ++i) {
        if (!std::getline(blocks, line)) return false;
        std::istringstream row(line);
        Header h{};
        std::string tag, name, parent, maker, evidence, random, root, receipts, gas, requests;
        if (!(row >> tag >> name >> h.number >> h.time >> parent >> maker >> h.limit >> h.fee
                  >> evidence >> random >> root >> receipts >> gas >> requests) ||
            tag != "block" || h.number != i) return false;
        h.parent = fixed<32>(parent);
        h.maker = fixed<20>(maker);
        h.evidence_root = fixed<32>(evidence);
        std::vector<Data> raw;
        std::vector<std::pair<std::string, std::string>> expected;
        while (blocks.peek() == 'r') {
            std::getline(blocks, line);
            std::istringstream tx(line);
            std::string hex, status, paid;
            if (!(tx >> tag >> hex >> status >> paid) || tag != "raw") return false;
            raw.push_back(unhex("0x" + hex));
            expected.emplace_back(status, paid);
        }
        auto rewards = block_rewards(h.maker, faucet, quantity(hs.at("devBlockReward")));
        if (network == "state" && i == 2) {
            auto invalid = raw;
            invalid.emplace_back();
            auto old = accounts;
            auto hash = state.root();
            if (execute_block(accounts, state, h, chain, {}, invalid, rewards) || hash != state.root() ||
                !changes(old, accounts).empty()) return false;
        }
        auto previous = accounts;
        auto result = execute_block(accounts, state, h, chain, {}, raw, rewards);
        if (!result || result->receipts.size() != raw.size()) {
            std::cerr << "Cannot execute " << name << '\n';
            return false;
        }
        size_t index = 0;
        executed += raw.size();
        for (const auto& receipt : result->receipts) {
            const auto& [ok, paid] = expected.at(index++);
            if ((ok != "-" && std::to_string(receipt.success) != ok) ||
                (paid != "-" && std::to_string(receipt.cumulative_gas) != paid)) {
                std::cerr << name << " receipt " << index << " gas " << receipt.cumulative_gas
                          << " expected " << paid << '\n';
                return false;
            }
        }
        if (state.root() != fixed<32>(root) ||
            (receipts != "-" && receipts_root(result->receipts) != fixed<32>(receipts)) ||
            (gas != "-" && std::to_string(result->used) != gas) ||
            (requests != "-" && result->requests != fixed<32>(requests))) {
            std::cerr << "Mismatch in " << name << " state " << (state.root() == fixed<32>(root))
                      << " gas " << result->used << " receipts " << (receipts == "-" ||
                          receipts_root(result->receipts) == fixed<32>(receipts)) << '\n';
            return false;
        }
        append(journal, encode_batch(changes(previous, accounts)));
        roots.push_back(fixed<32>(root));
        if (i == (count + 1) / 2) {
            namespace fs = std::filesystem;
            auto dir = fs::temp_directory_path() / ("n42-" + network + "-" + std::to_string(getpid()));
            if (!fs::create_directory(dir)) return false;
            auto path = dir / "state";
            if (!save_checkpoint(path, journal, roots, accounts)) return false;
            auto restored = load_checkpoint(path, roots);
            fs::remove(path);
            fs::remove(dir);
            if (!restored) return false;
            ++accounts.begin()->second.nonce;
            if (restore_tree(journal, roots, &accounts)) return false;
            accounts = std::move(restored->accounts);
            state = std::move(restored->tree);
            journal = std::move(restored->journal);
        }
    }
    std::cout << network << ": " << count << " blocks, " << executed << " transactions\n";
    return executed == txs;
}

static bool host_calls() {
    Header h{};
    h.number = 42;
    h.parent[31] = 17;
    const evmc::address from{500}, created{501}, reader{502}, invalid{503}, target{504}, empty{505};
    Accounts accounts;
    h.fee = 7;
    auto history = std::bit_cast<Address>(evmone::state::HISTORY_STORAGE_ADDRESS);
    // System calls pay zero gas price while BASEFEE stays visible.
    accounts[history].code = unhex("0x3a5f5548600155");
    if (!run_system_calls(accounts, h, 1) || accounts[history].storage.size() != 1 ||
        accounts[history].storage.begin()->second.back() != 7) return false;
    accounts[std::bit_cast<Address>(created)].balance = 11;
    accounts[std::bit_cast<Address>(from)].balance = 10;
    accounts[std::bit_cast<Address>(reader)].code = unhex("0x6029405f5260205ff3");
    accounts[std::bit_cast<Address>(invalid)].code = {0x0c};
    accounts[std::bit_cast<Address>(target)].code = unhex("0x305f5260205ff3"); // Return ADDRESS.
    WorldView view(accounts, h);
    evmone::state::State state(view);
    auto block = block_info(h, 1);
    evmone::state::Transaction tx{};
    evmc::VM vm{evmc_create_evmone()};
    evmone::state::Host host(EVMC_AMSTERDAM, vm, state, block, view, tx);

    // Return NUMBER as a one-byte runtime. Unreachable bytes are not instructions.
    auto init = unhex("0x435f526001601ff3");
    init.resize(37, 0x0c);
    evmc_message create{};
    create.sender = from;
    create.recipient = created;
    create.gas = 100000;
    create.kind = EVMC_CREATE;
    create.input_data = init.data();
    create.input_size = init.size();
    if (host.call(create).status_code != EVMC_SUCCESS ||
        state.get(created).balance != 11 || !std::ranges::equal(state.get_code(created), Data{42})) return false;

    evmc_message msg{};
    msg.sender = from;
    msg.gas = 5000;
    msg.depth = 1;
    msg.recipient = msg.code_address = reader;
    auto read = host.call(msg);
    if (read.status_code != EVMC_SUCCESS || read.output_size != 32 || read.output_data[31] != 17) return false;
    msg.recipient = msg.code_address = invalid;
    if (host.call(msg).status_code != EVMC_UNDEFINED_INSTRUCTION) return false;

    msg.recipient = msg.code_address = empty;
    auto zero = host.call(msg);
    if (zero.status_code != EVMC_SUCCESS || zero.gas_left != msg.gas ||
        host.account_exists(empty) || !host.take_logs().empty()) return false;
    msg.value.bytes[31] = 3;
    auto paid = host.call(msg);
    if (paid.status_code != EVMC_SUCCESS || paid.gas_left != msg.gas ||
        state.get(from).balance != 7 || state.get(empty).balance != 3 || host.take_logs().size() != 1) return false;
    msg.value = {};
    msg.recipient = msg.code_address = evmc::address{1};
    if (host.call(msg).gas_left != msg.gas - 3000) return false;

    msg.recipient = msg.code_address = target;
    auto returns_address = [&] {
        auto result = host.call(msg);
        return result.status_code == EVMC_SUCCESS && result.output_size == 32 &&
               std::equal(result.output_data + 12, result.output_data + 32, msg.recipient.bytes);
    };
    msg.flags = EVMC_STATIC;
    if (!returns_address()) return false;
    msg.flags = 0;
    msg.depth = 1024;
    if (!returns_address()) return false;
    msg.depth = 1;
    msg.kind = EVMC_DELEGATECALL;
    msg.recipient = from;
    return returns_address();
}

// Deposit events of the deposit contract are requests of their block. One with another layout makes it invalid.
static bool deposits() {
    Header h{};
    h.number = 1;
    Accounts accounts;
    for (auto address : {evmone::state::WITHDRAWAL_REQUEST_ADDRESS, evmone::state::CONSOLIDATION_REQUEST_ADDRESS})
        accounts[std::bit_cast<Address>(address)].code = {0};
    const auto contract = fixed<20>("00000000219ab540356cbb839cbe05303d7705fa");
    const auto event = fixed<32>("649bbc62d0e31342afea4e5cd82d4049e7e1ee912fc0889aa790803be39038c5");
    Data data(576);
    size_t at = 160;
    unsigned char field = 0;
    for (size_t size : {48, 32, 8, 96, 8}) {
        data[32 * field + 30] = at >> 8, data[32 * field + 31] = at;
        data[at + 31] = size;
        std::fill_n(data.begin() + at + 32, size, ++field);
        at += 32 + (size + 31) / 32 * 32;
    }
    auto hash = [&](std::vector<Log> logs) -> std::optional<Hash> {
        const std::vector<Receipt> receipts{{true, 1, {logs.front()}}, {true, 2, {logs.begin() + 1, logs.end()}}};
        Hash out;
        return run_system_calls(accounts, h, 1, &out, receipts) ? std::optional(out) : std::nullopt;
    };
    const Log good{contract, {event}, data};
    const auto none = fixed<32>("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    const auto two = fixed<32>("b1b097ee2f60cce64dd4667b9770c6fc275280f48674f6e242a191373c82abe7");
    if (hash({good, {contract, {event, Hash{}}, data}}) != two) return false;
    if (hash({{contract, {}, data}, {contract, {Hash{}, event}, {}}, {Address{}, {event}, data}}) != none) return false;
    auto longer = data, moved = data;
    longer.resize(608);
    moved[31] ^= 32;
    for (const auto& wrong : {Data(data.begin(), data.end() - 1), longer, moved, Data{}})
        if (hash({good, {contract, {event}, wrong}})) return false;
    return true;
}

int main(int argc, char** argv) {
    if (argc != 2 || !host_calls() || !deposits()) return 1;
    return !replay(argv[1], "state", 7, 10) ||
           !replay(argv[1], "logs", 8, 16) || !replay(argv[1], "edges", 5, 13) ||
           !replay(argv[1], "requests", 8, 6) || !replay(argv[1], "plain", 1, 14) ||
           !replay(argv[1], "jumps", 1, 152);
}
