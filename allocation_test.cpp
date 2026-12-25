#include "allocation.hpp"
#include "header.hpp"
#include <fstream>
#include <iostream>

using namespace n42;
int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::string dir(argv[1]);
    auto root = [&](std::string name) {
        std::ifstream f(dir + "/genesis/" + name + ".json");
        return allocation_root(boost::json::parse(f).at("alloc").as_object());
    };
    std::ifstream vectors(dir + "/profile-headers.txt");
    std::string raw;
    for (int i = 0; i < 5; ++i) if (!(vectors >> raw)) return 1;
    auto header = decode_header(codec::unhex("0x" + raw));
    if (!header || root("unbound") != header->state_root) return 1;
    for (auto s : {"bound-alloc_address_case_variant", "bound-alloc_address_without_0x",
                   "bound-storage_slot_short_long", "plain-storage_only_alloc_entry"})
        if (root(std::string("refused/") + s)) return 1;
    for (auto bad : {"", "00", "0x", "0x00", "-1", "0xg",
                     "115792089237316195423570985008687907853269984665640564039457584007913129639936"}) {
        try { quantity(bad); return 1; } catch (const std::invalid_argument&) {}
    }
    std::cout << "Genesis state root matches gov5\n";
}
