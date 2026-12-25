#include "transaction.hpp"
#include <fstream>
#include <iostream>
#include <sstream>

using namespace n42;
using namespace n42::codec;

int main(int argc, char** argv) {
    if (argc != 3) return 1;
    std::ifstream blocks(argv[1]), validity(argv[2]);
    constexpr uint64_t chain = 1144, limit = 480'000'000;
    // Legacy v=27 omits the EIP-155 suffix. v=37 binds the same fields to chain 1.
    for (bool protected_tx : {false, true}) {
        auto tx = decode_transaction(unhex(protected_tx ? "0xcb8001825208808080250101"
                                                       : "0xcb80018252088080801b0101"), 1, limit);
        auto message = unhex(protected_tx ? "0xcb8001825208808080018080" : "0xc88001825208808080");
        if (!tx || tx->chain.has_value() != protected_tx || tx->signing_hash != keccak(message)) return 1;
    }
    size_t transactions = 0, valid = 0, invalid = 0;
    for (std::string line; std::getline(blocks, line);) {
        std::istringstream row(line);
        std::string name, root, hex;
        row >> name >> root;
        while (row >> hex) {
            auto bytes = unhex("0x" + hex);
            auto tx = decode_transaction(bytes, chain, limit);
            if (!tx || tx->type != 2 || tx->nonce != transactions++) return 1;
            if (decode_transaction(bytes, chain + 1, limit)) return 1;
            for (size_t n = 0; n < bytes.size(); ++n)
                if (decode_transaction(Bytes(bytes).first(n), chain, limit)) return 1;
            bytes.push_back(0);
            if (decode_transaction(bytes, chain, limit)) return 1;
        }
    }
    for (std::string name, result, hex; validity >> name >> result >> hex;) {
        auto bytes = unhex("0x" + hex);
        auto tx = decode_transaction(bytes, chain, limit);
        if (tx.has_value() != (result == "valid")) {
            std::cerr << name << '\n';
            return 1;
        }
        if (tx) {
            auto sender = recover_sender(*tx);
            if (!sender || !std::ranges::equal(*sender, unhex("0xbbe8de86315808f7d16c5ae2650a17bbb22355f7"))) return 1;
            auto bad = *tx;
            bad.s = std::numeric_limits<Fee>::max();
            if (recover_sender(bad)) return 1;
            bad.s = 0;
            if (recover_sender(bad)) return 1;
            ++valid;
            if (tx->type == 4 && tx->authorizations.size() != 1) return 1;
            if (decode_transaction(bytes, chain + 1, limit)) return 1;
        } else ++invalid;
    }
    std::cout << transactions << " transactions, " << valid << " accepted, " << invalid << " refused\n";
    return transactions != 6 || valid != 6 || invalid != 11;
}
