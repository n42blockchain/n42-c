#include "header.hpp"
#include <boost/algorithm/hex.hpp>
#include <fstream>
#include <iostream>
#include <vector>

using namespace n42;
int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::ifstream file(argv[1]);
    std::vector<Header> chain;
    unsigned rejected = 0;
    for (std::string rule, name, hash, seal, hex; file >> rule >> name >> hash >> seal >> hex;) {
        std::vector<unsigned char> bytes;
        boost::algorithm::unhex(hex, std::back_inserter(bytes));
        auto h = decode_header(bytes);
        if (rule == "valid") {
            if (!h || h->number != chain.size()) return 1;
            std::string actual;
            boost::algorithm::hex_lower(h->hash, std::back_inserter(actual));
            if (actual != hash) return 1;
            if (h->number == 1) {
                auto wrong = *h;
                wrong.parent[0] ^= 1;
                if (links(wrong, chain.front(), chain.front().time, 8000)) return 1;
                wrong = *h;
                wrong.used = wrong.limit + 1;
                if (links(wrong, chain.front(), chain.front().time, 8000)) return 1;
            }
            if (!chain.empty() && !links(*h, chain.back(), chain.front().time, 8000)) return 1;
            chain.push_back(*h);
            for (size_t i = 0; i < bytes.size(); ++i)
                if (decode_header(std::span(bytes).first(i))) return 1;
            // Replace the first 32-byte string with a noncanonical long string.
            auto malformed = bytes;
            malformed[3] = 0xb8;
            malformed.insert(malformed.begin() + 4, 32);
            if (++malformed[2] == 0) ++malformed[1];
            if (decode_header(malformed)) return 1;
            bytes.push_back(0);
            if (decode_header(bytes)) return 1;
        } else if (name == "extra-over-4096-bytes" ||
                   (rule == "B3" && name != "coinbase-not-the-leader") ||
                   (rule == "B6" && name == "withdrawalsRoot-absent") ||
                   rule == "B8" || rule == "B9" || rule == "B12") {
            if (h) { std::cerr << name; return 1; }
            ++rejected;
        } else if (rule == "A23" || rule == "B14" ||
                   (rule == "B4" && name != "timestamp-beyond-floor(now)+2")) {
            if (!h || links(*h, chain.at(1), chain.front().time, 8000)) {
                std::cerr << name;
                return 1;
            }
            ++rejected;
        }
    }
    std::cout << chain.size() << " valid, " << rejected << " rejected\n";
    return chain.size() != 3 || rejected != 15;
}
