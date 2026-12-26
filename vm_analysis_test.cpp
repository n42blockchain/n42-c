#include "vm.hpp"
#include "world.hpp"
#include <algorithm>
#include <chrono>
#include <evmone/evmone.h>
#include <iostream>
#include <test/state/state.hpp>

using namespace n42;
using namespace n42::codec;
namespace vmstate = evmone::state;

#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (0)

static Address at(unsigned char n) {
    Address a{};
    a.fill(0xaa);
    a.back() = n;
    return a;
}

struct Outcome {
    vmstate::TransactionReceipt receipt;
    double seconds;
};

static Outcome run(evmc_vm* raw, const Accounts& accounts, unsigned char to, int64_t gas) {
    Header head{};
    head.number = 1;
    head.limit = 30'000'000;
    const WorldView view(accounts, head);
    const auto block = block_info(head, 7742);
    vmstate::Transaction tx{};
    tx.type = vmstate::Transaction::Type::eip1559;
    tx.sender = std::bit_cast<evmc::address>(at(0));
    tx.to = std::bit_cast<evmc::address>(at(to));
    tx.chain_id = 7742;
    tx.gas_limit = gas;
    const auto props = std::get<vmstate::TransactionProperties>(
        vmstate::validate_transaction(view, block, tx, EVMC_AMSTERDAM, head.limit, head.limit, 0));
    evmc::VM vm{raw};
    const auto start = std::chrono::steady_clock::now();
    auto receipt = vmstate::transition(view, block, view, tx, EVMC_AMSTERDAM, vm, props);
    return {std::move(receipt), std::chrono::duration<double>(std::chrono::steady_clock::now() - start).count()};
}

static bool same(const vmstate::TransactionReceipt& a, const vmstate::TransactionReceipt& b) {
    auto log = [](const auto& x, const auto& y) { return x.addr == y.addr && x.data == y.data && x.topics == y.topics; };
    auto entry = [](const auto& x, const auto& y) {
        return x.addr == y.addr && x.nonce == y.nonce && x.balance == y.balance && x.code == y.code &&
               x.modified_storage == y.modified_storage;
    };
    return a.status == b.status && a.gas_used == b.gas_used && a.block_gas_used == b.block_gas_used &&
           a.state_gas_used == b.state_gas_used && std::ranges::equal(a.logs, b.logs, log) &&
           std::ranges::equal(a.state_diff.modified_accounts, b.state_diff.modified_accounts, entry) &&
           a.state_diff.deleted_accounts == b.state_diff.deleted_accounts;
}

int main() {
    Accounts accounts;
    accounts[at(0)].balance = Fee(1) << 80;
    Data large(65536, 0x5b);
    large[0] = 0;
    accounts[at(1)].code = large;
    // Calls the large contract until the gas ends.
    accounts[at(2)].code = unhex("0x5b600060006000600073" + std::string(38, 'a') + "0161fffffa50600056");
    // Two contracts of one size and different jump destinations, each called twice, and one with the first one's code.
    const auto jumps = unhex("0x6004565b5b600160005260206000f3"), stuck = unhex("0x600456605b600160005260206000f3");
    CHECK(jumps.size() == stuck.size());
    accounts[at(3)].code = jumps;
    accounts[at(4)].code = stuck;
    accounts[at(5)].code = jumps;
    std::string calls;
    for (int round = 0; round < 2; ++round)
        for (std::string kind : {"fa", "f4"})
            for (std::string n : {"03", "04", "05"}) // Log whether it went well and what it returned.
                calls += "6020600060006000" "73" + std::string(38, 'a') + n + "61ffff" + kind + "60205260406000a0";
    // Deploy a contract that jumps and logs at two places, then call what was made.
    calls += "7f600b600c600039600b6000f3" "6004565b5b60016000a000" + std::string(18, '0') + "600052";
    for (std::string salt : {"01", "02"})
        calls += "60" + salt + "602060006000f5" "6000600060006000600085" "61fffff1" "60205260406000a050";
    accounts[at(6)].code = unhex("0x" + calls + "00");
    // An account that delegates to the first one.
    accounts[at(7)].code = unhex("0xef0100" + std::string(38, 'a') + "03");
    accounts[at(8)].code = unhex("0x60206000600060006000" "73" + std::string(38, 'a') + "0761fffff160205260406000a0");

    for (unsigned char to : {3, 4, 5, 6, 7, 8}) {
        const auto mine = run(create_vm(), accounts, to, 5'000'000), evmone = run(evmc_create_evmone(), accounts, to, 5'000'000);
        CHECK(same(mine.receipt, evmone.receipt));
        CHECK((mine.receipt.status == EVMC_SUCCESS) == (to != 4));
        CHECK(mine.receipt.logs.size() == (to == 6 ? 16u : to == 8 ? 1u : 0u));
    }
    const auto mine = run(create_vm(), accounts, 2, 1'000'000), evmone = run(evmc_create_evmone(), accounts, 2, 1'000'000);
    CHECK(same(mine.receipt, evmone.receipt) && mine.seconds * 5 < evmone.seconds);
    std::cout << "A million gas of calls to a large contract: " << evmone.seconds * 1000 << " ms by evmone, "
              << mine.seconds * 1000 << " ms analyzed once\n";
}
