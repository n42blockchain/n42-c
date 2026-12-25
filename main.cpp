#include "block_zero.hpp"
#include "header.hpp"
#include "json_input.hpp"
#include "recording.hpp"
#ifdef N42_WITH_VM
#include "vm_block.hpp"
#endif
#include <boost/algorithm/hex.hpp>
#include <fstream>
#include <iostream>
#include <iterator>

static std::string hex(std::span<const unsigned char> bytes) {
    std::string out = "0x";
    boost::algorithm::hex_lower(bytes.begin(), bytes.end(), std::back_inserter(out));
    return out;
}

int main(int argc, char** argv) try {
    const std::string_view command = argc > 1 ? argv[1] : "";
    bool recording = argc == 5 && command == "verify-recording";
#ifdef N42_WITH_VM
    const bool execute = argc == 5 && command == "execute-recording";
    recording |= execute;
#endif
    if (!recording && (argc != 3 || command != "genesis")) {
        std::cerr << "Usage: n42-c genesis FILE\n       n42-c verify-recording GENESIS RECORDING HEAD_HASH\n";
#ifdef N42_WITH_VM
        std::cerr << "       n42-c execute-recording GENESIS RECORDING HEAD_HASH\n";
#endif
        return 2;
    }
    std::ifstream file(argv[2], std::ios::binary);
    if (!file) {
        std::cerr << "Cannot open genesis file\n";
        return 1;
    }
    const std::string text(std::istreambuf_iterator<char>{file}, {});
    auto genesis = n42::parse_genesis_json(text);
    if (recording) {
        std::ifstream blocks(argv[3]);
        if (!genesis || !blocks) return 1;
        n42::BlockVisitor visit;
#ifdef N42_WITH_VM
        std::optional<n42::ReplayVM> vm;
        if (execute) {
            vm.emplace(*genesis);
            visit = [&](const auto&... args) { return vm->apply(args...); };
        }
#endif
        auto result = n42::verify_recording(*genesis, blocks, n42::codec::unhex(argv[4]), visit);
        if (!result) {
            std::cerr << "Invalid recording, genesis or expected head\n";
            return 1;
        }
        std::cout << "{\"blocks\":" << result->blocks << ",\"certificates\":" << result->certificates
                  << ",\"transactions\":" << result->transactions;
#ifdef N42_WITH_VM
        if (vm) {
            std::cout << ",\"checkedBlocks\":" << vm->checked_blocks << ",\"checkedTransactions\":" << vm->checked_txs
                      << ",\"unconfirmedTipTransactions\":" << vm->tip_txs;
        } else
#endif
            std::cout << ",\"executionChecked\":false";
        std::cout << "}\n";
        return std::cout ? 0 : 1;
    }
    auto bytes = genesis ? n42::block_zero(*genesis) : std::nullopt;
    auto header = bytes ? n42::decode_header(*bytes) : std::nullopt;
    if (!header) {
        std::cerr << "Invalid Profile 1 genesis\n";
        return 1;
    }
    std::cout << "{\"genesisHash\":\"" << hex(header->hash)
              << "\",\"stateRoot\":\"" << hex(header->state_root)
              << "\",\"configDigest\":\"" << hex(header->extra) << "\"}\n";
    return std::cout ? 0 : 1;
} catch (const std::exception&) {
    std::cerr << "Cannot process input\n";
    return 1;
}
