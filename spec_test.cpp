#include <evmone/evmone.h>
#include <test/utils/blockchaintest.hpp>
#include <test/utils/statetest.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace evmone::test;

int main(int argc, char** argv) {
    if (argc != 2) return 2;
    evmc::VM vm{evmc_create_evmone()};
    size_t passed = 0, failed = 0, skipped = 0, valid = 0, invalid = 0;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(argv[1])) {
        if (!entry.is_regular_file() || entry.path().extension() != ".json") continue;
        std::ifstream input(entry.path());
        const auto tests = json::json::parse(input);
        for (const auto& [id, test] : tests.items()) {
            bool ok = true;
            TestReport report{[&](const Failure& failure) {
                ok = false;
                std::cerr << failure << '\n';
            }};
            try {
                if (test.contains("blocks")) {
                    for (const auto& block : test.at("blocks")) {
                        if (block.contains("expectException")) ++invalid;
                        else ++valid;
                    }
                    run_blockchain_test(make_blockchain_test(id, test), vm, report);
                } else {
                    run_state_test(make_state_test(id, test), vm, {std::cerr}, report);
                }
            } catch (const UnsupportedTestFeature& e) {
                std::cerr << "SKIP " << id << ' ' << e.what() << '\n';
                ++skipped;
                continue;
            } catch (const std::exception& e) {
                std::cerr << "FAIL " << id << ' ' << e.what() << '\n';
                ok = false;
            }
            if (ok) ++passed;
            else ++failed;
        }
    }
    std::cout << "tests=" << passed + failed + skipped << " passed=" << passed
              << " failed=" << failed << " skipped=" << skipped << " valid_blocks=" << valid
              << " invalid_blocks=" << invalid << '\n';
    return failed || !passed;
}
