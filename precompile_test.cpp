#include "world.hpp"
#include <evmone/evmone.h>
#include <test/state/host.hpp>
#include <cstdio>
#include <fstream>

using namespace n42;
using namespace n42::codec;

static evmc::Result run(unsigned address, Bytes input, int64_t gas) {
    evmc_message msg{};
    msg.code_address = msg.recipient = evmc::address{address};
    msg.input_data = input.data();
    msg.input_size = input.size();
    msg.gas = gas;
    Accounts accounts;
    Header header{};
    WorldView view(accounts, header);
    evmone::state::State state(view);
    evmc::VM vm{evmc_create_evmone()};
    return evmone::state::Host(EVMC_AMSTERDAM, vm, state, block_info(header, 7742), view, {}).call(msg);
}

int main(int argc, char** argv) {
    struct Case { unsigned address; size_t input; int64_t gas; size_t output; };
    for (auto c : std::initializer_list<Case>{
        {1, 0, 3000, 0}, {2, 0, 60, 32}, {3, 0, 600, 32}, {4, 33, 21, 33},
        {5, 0, 500, 0}, {6, 0, 150, 64}, {7, 0, 6000, 64}, {8, 0, 45000, 32},
        {9, 213, 12, 64}, {11, 256, 375, 128}, {12, 160, 12000, 128},
        {13, 512, 600, 256}, {14, 288, 22500, 256}, {15, 384, 70300, 32},
        {16, 64, 5500, 128}, {17, 128, 23800, 256}, {256, 0, 6900, 0}}) {
        Data input(c.input);
        if (c.address == 9) input[3] = 12;
        if (c.address == 4) input.back() = 42;
        auto result = run(c.address, input, c.gas);
        if (result.status_code != EVMC_SUCCESS || result.gas_left || result.output_size != c.output ||
            (c.address == 4 && !std::ranges::equal(input, Bytes(result.output_data, result.output_size))) ||
            run(c.address, input, c.gas - 1).status_code != EVMC_OUT_OF_GAS) {
            std::fprintf(stderr, "Precompile %u failed\n", c.address);
            return 1;
        }
    }
    if (run(10, {}, 50000).status_code != EVMC_PRECOMPILE_FAILURE) return 1;
    if (argc == 1) return 0;
    std::ifstream file(argv[1]);
    std::string hex;
    std::getline(file, hex);
    unsigned count = 0, passed = 0;
    for (int valid; file >> hex >> valid; ++count) {
        auto input = unhex("0x" + hex);
        auto result = run(10, input, 50000);
        if (result.status_code != (valid ? EVMC_SUCCESS : EVMC_PRECOMPILE_FAILURE) ||
            result.gas_left || result.output_size != (valid ? 64u : 0u) ||
            run(10, input, 49999).status_code != EVMC_OUT_OF_GAS) return 1;
        passed += valid;
    }
    return count != 24 || passed != 12;
}
