#include "json_input.hpp"
#include "recording.hpp"
#ifdef N42_WITH_VM
#include "vm_block.hpp"
#endif
#include <boost/json.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace n42;
using namespace n42::codec;

static bool replay(const std::filesystem::path& dir, std::string name, unsigned count, unsigned txs,
                   std::string_view head) {
    std::ifstream file(dir / (name + "-genesis.json")), blocks(dir / (name + ".txt"));
    auto genesis = parse_genesis_json(std::string(std::istreambuf_iterator<char>(file), {}));
    if (!genesis) return false;
    BlockVisitor visit;
#ifdef N42_WITH_VM
    auto chain_id = genesis->at("config").at("chainId").to_number<uint64_t>();
    auto accounts = read_accounts(genesis->at("alloc").as_object()).value();
    StateTree state;
    state.apply(changes({}, accounts));
    size_t executed = 0, executed_txs = 0, tip_txs = 0;
    visit = [&](const Header& h, const Header* child, std::span<const Data> raw, std::span<const Reward> paid) {
        if (h.number == 5 && child) {
            // A rejected deferred root must leave a valid retry possible.
            auto wrong = *child;
            wrong.state_root[0] ^= 1;
            auto original = accounts;
            auto root = state.root();
            if (execute_block(accounts, state, h, chain_id, raw, paid, &wrong) ||
                state.root() != root || !changes(original, accounts).empty()) return false;
        }
        auto result = execute_block(accounts, state, h, chain_id, raw, paid, child);
        if (!result || result->receipts.size() != raw.size()) return false;
        if (child) {
            ++executed;
            executed_txs += raw.size();
        } else tip_txs = raw.size();
        return true;
    };
#endif
    auto stats = verify_recording(*genesis, blocks, unhex(head), visit);
    if (!stats || stats->blocks != count || stats->transactions != txs || stats->certificates != count - 1)
        return false;
#ifdef N42_WITH_VM
    if (executed != count - 1 || executed_txs + tip_txs != txs) return false;
    std::cout << name << ": " << executed << " parent blocks executed, " << executed_txs
              << " transactions, " << tip_txs << " tip transactions without child commitments\n";
#endif
    std::cout << name << ": " << stats->blocks << " headers, " << stats->certificates << " QCs, "
              << stats->transactions << " transaction hashes\n";
    return true;
}

int main(int argc, char** argv) {
    return argc != 2 ||
        !replay(argv[1], "contracts", 40, 167, "0xc97b14849f0dca9b63ac411531ca65ce66d620a233c766dfd5ce1d67b516499a") ||
        !replay(argv[1], "requests", 7, 7, "0x83f0c9936a6ec2972ca431a34e843b215ccff7f22eb210d4b008e389c1739a96");
}
