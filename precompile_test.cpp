#include "world.hpp"
#include <evmone/evmone.h>
#include <test/state/host.hpp>
#include <test/state/precompiles_internal.hpp>
#include <test/state/precompiles_libsecp256k1.hpp>
#include <cstdio>
#include <fstream>
#include <random>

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

// The one in use, on libsecp256k1, against evmone's own.
static bool same_ecrecover(unsigned count, unsigned seed) {
    using Field = std::array<unsigned char, 32>;
    std::mt19937_64 random(seed);
    auto field = [](std::string_view hex) {
        Field out;
        std::ranges::copy(unhex("0x" + std::string(hex)), out.begin());
        return out;
    };
    auto pad = [&](std::string hex) { return field(std::string(64 - hex.size(), '0') + hex); };
    const std::string n = "fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd03641",
                      p = "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc";
    const Field g = field("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    const std::vector<Field> edges{pad("0"), pad("1"), pad("2"), pad("3"), field(n + "40"), field(n + "41"), field(n + "42"),
        field(p + "2e"), field(p + "2f"), field(p + "30"), field(std::string(64, 'f')), g,
        field("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0"),
        field("7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1"),
        pad("14551231950b75fc4402da1722fc9baee"), field("80" + std::string(62, '0'))};
    auto any = [&] {
        Field out;
        for (auto& byte : out) byte = random();
        return out;
    };
    auto value = [&] { return random() % 3 ? any() : edges[random() % edges.size()]; };
    unsigned found = 0, infinite = 0;
    for (unsigned i = 0; i < count; ++i) {
        auto hash = value(), v = pad(random() % 2 ? "1b" : "1c"), r = value(), s = value();
        if (random() % 8 == 0) v = std::array{pad("0"), pad("1"), pad("1a"), pad("1d"), pad("11b"), field("01" + std::string(60, '0') + "1b")}[random() % 6];
        const bool infinity = i % 16 == 0;
        if (infinity) { // R = G and s = hash give the point at infinity.
            v = pad("1b");
            r = g;
            s = hash = any();
        }
        Data input;
        for (const auto& part : {hash, v, r, s}) append(input, part);
        if (!infinity && random() % 8 == 0) input.resize(random() % 200, 0x5a);
        unsigned char mine[32], other[32], used[32];
        const auto a = evmone::state::ecrecover_execute_libsecp256k1(input.data(), input.size(), mine, 32);
        const auto b = evmone::state::ecrecover_execute_evmone(input.data(), input.size(), other, 32);
        const auto c = evmone::state::ecrecover_execute(input.data(), input.size(), used, 32);
        if (a.status_code != b.status_code || a.output_size != b.output_size || c.status_code != a.status_code ||
            c.output_size != a.output_size || !std::equal(mine, mine + a.output_size, other) ||
            !std::equal(mine, mine + a.output_size, used)) {
            std::fprintf(stderr, "ecrecover differs at %u of seed %u\n", i, seed);
            return false;
        }
        if (infinity && a.output_size) return false;
        found += a.output_size == 32;
        infinite += infinity;
    }
    std::printf("%u inputs, %u addresses, %u at infinity\n", count, found, infinite);
    return found > count / 5;
}

int main(int argc, char** argv) {
    if (argc > 2 && std::string_view(argv[1]) == "--ecrecover")
        return !same_ecrecover(std::stoul(argv[2]), argc > 3 ? std::stoul(argv[3]) : 1);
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
