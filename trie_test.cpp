#include "trie.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace n42::codec;
int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::ifstream file(argv[1]);
    unsigned count = 0;
    for (std::string line; std::getline(file, line);) {
        std::istringstream row(line);
        std::string name, expected, raw;
        row >> name >> expected;
        std::vector<Data> txs;
        while (row >> raw) txs.push_back(unhex("0x" + raw));
        if (!std::ranges::equal(n42::transaction_root(txs), unhex("0x" + expected))) return 1;
        ++count;
    }
    std::vector<Data> txs;
    for (size_t i = 0; i < 1000; ++i) txs.emplace_back(i % 40 + 1, i % 251);
    if (!std::ranges::equal(n42::transaction_root(txs),
            unhex("0x5cc773d429780a3f0ab938b7cddca937eec669c8c47cf28a07193b89d8e4982a"))) return 1;
    std::cout << count << " transaction roots and a 1000-item trie\n";
    return count != 8;
}
