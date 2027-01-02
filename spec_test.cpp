#include "spec_native.hpp"
#include <evmone/evmone.h>
#include <test/utils/blockchaintest.hpp>
#include <test/utils/statetest.hpp>
#include <filesystem>
#include <fstream>
#include <iostream>

using namespace evmone::test;

int main(int argc, char** argv) {
    bool profile = argc == 3 && std::string_view(argv[2]) == "--native";
    const bool own = argc == 3 && std::string_view(argv[2]) == "--profile1";
    if (argc != 2 && !profile && !own) return 2;
    std::vector<std::string> lines;
    size_t quick = 0; // Blocks with a transaction on the short road for transfers.
    bool blocks = false;
    evmc::VM vm{evmc_create_evmone()};
    size_t passed = 0, failed = 0, skipped = 0, valid = 0, invalid = 0;
    std::map<std::string, size_t> exclusions, partial;
    for (const auto& entry : std::filesystem::recursive_directory_iterator(argv[1])) {
        if (!entry.is_regular_file() || entry.path().extension() != ".json") continue;
        if (own) {
            auto path = entry.path().lexically_relative(argv[1]);
            if (*path.begin() != "for_osaka" && *path.begin() != "for_amsterdam") continue;
        }
        std::ifstream input(entry.path());
        const auto tests = json::json::parse(input);
        for (const auto& [id, test] : tests.items()) {
            bool ok = true;
            TestReport report{[&](const Failure& failure) {
                ok = false;
                std::cerr << failure << '\n';
            }};
            try {
                if (own) {
                    ok = test.contains("blocks") ? native::profile1(id, test, lines, quick)
                                                 : native::profile1(make_state_test(id, test), test, lines);
                    blocks |= test.contains("blocks");
                } else if (test.contains("steps")) {
                    if (!profile) throw UnsupportedTestFeature("engine");
                    native::reorg(test);
                } else if (test.contains("engineNewPayloads")) {
                    if (!profile) throw UnsupportedTestFeature("engine");
                    for (const auto& payload : test.at("engineNewPayloads")) {
                        if (payload.contains("validationError")) ++invalid;
                        else ++valid;
                    }
                    native::engine(test);
                } else if (test.contains("txbytes")) {
                    if (!profile) throw UnsupportedTestFeature("transaction");
                    native::transaction(test);
                } else if (test.contains("blocks")) {
                    for (const auto& block : test.at("blocks")) {
                        if (block.contains("expectException")) ++invalid;
                        else ++valid;
                    }
                    if (profile) native::import(test);
                    try {
                        auto chain = make_blockchain_test(id, test);
                        if (profile) native::run(chain);
                        else run_blockchain_test(chain, vm, report);
                    } catch (const UnsupportedTestFeature& e) {
                        if (!profile) throw;
                        ++partial[e.what()]; // Only the import covers the whole block.
                    }
                } else {
                    auto state = make_state_test(id, test);
                    if (profile) native::run(state);
                    else run_state_test(state, vm, {std::cerr}, report);
                }
            } catch (const UnsupportedTestFeature& e) {
                std::cerr << "SKIP " << id << ' ' << e.what() << '\n';
                ++exclusions[e.what()];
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
    if (own) {
        std::ranges::sort(lines);
        for (const auto& line : lines) std::cout << line << '\n';
        std::cerr << "cases=" << lines.size() << " failed=" << failed << " skipped=" << skipped << '\n';
        if (blocks) std::cerr << "short=" << quick << '\n';
        return failed || skipped || lines.size() != (blocks ? 1783 : 30027);
    }
    for (auto& [reason, count] : exclusions) std::cout << "skipped=" << count << " reason=" << reason << '\n';
    for (auto& [reason, count] : partial) std::cout << "import-only=" << count << " reason=" << reason << '\n';
    std::cout << "tests=" << passed + failed + skipped << " passed=" << passed
              << " failed=" << failed << " skipped=" << skipped << " valid_blocks=" << valid
              << " invalid_blocks=" << invalid << '\n';
    return failed || !passed;
}
