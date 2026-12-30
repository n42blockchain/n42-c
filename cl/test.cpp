#include "ssz.hpp"
#include "../beacon.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <snappy.h>

namespace fs = std::filesystem;
using namespace n42::cl;

static std::string read(const fs::path& file) {
    std::ifstream in(file, std::ios::binary);
    if (!in) throw std::runtime_error(file.string());
    return {std::istreambuf_iterator<char>(in), {}};
}

static bool check(const Schema& types, const fs::path& dir) {
    auto name = dir.parent_path().parent_path().filename().string();
    auto& type = types.at(name);
    auto packed = read(dir / "serialized.ssz_snappy");
    std::string raw;
    if (!snappy::Uncompress(packed.data(), packed.size(), &raw)) throw std::runtime_error(dir.string());
    bool valid = !fs::exists(dir / "meta.yaml") || read(dir / "meta.yaml").find("valid: false") == std::string::npos;
    try {
        Bytes bytes{reinterpret_cast<const unsigned char*>(raw.data()), raw.size()};
        auto value = decode(type, bytes);
        if (!valid || !std::ranges::equal(encode(type, value), bytes)) return false;
        auto roots = read(dir / "roots.yaml");
        auto hash = root(type, value);
        if (name == "BeaconBlockHeader") {
            auto header = n42::decode_beacon_header(bytes);
            if (!header || hash_tree_root(*header) != hash ||
                !std::ranges::equal(encode_beacon_header(*header), bytes)) return false;
        }
        return n42::codec::unhex(roots.substr(roots.find("0x"), 66)) == Data(hash.begin(), hash.end());
    } catch (const std::invalid_argument&) {
        return !valid;
    }
}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    int expected[] = {7380, 9065, 300, 451};
    int i = 0;
    bool ok = true;
    for (auto preset : {"minimal", "mainnet"}) for (auto fork : {"fulu", "gloas"}) {
        auto types = schema(preset == std::string_view("minimal"), fork == std::string_view("gloas"));
        int passed = 0, failed = 0;
        auto path = fs::path(argv[1]) / preset / fork / "ssz_static";
        if (fs::is_directory(path)) for (auto& entry : fs::recursive_directory_iterator(path)) {
            if (entry.path().filename() != "serialized.ssz_snappy") continue;
            auto dir = entry.path().parent_path();
            try {
                if (check(types, dir)) { ++passed; continue; }
            } catch (const std::exception& e) {
                if (failed < 10) std::cerr << e.what() << ' ';
            }
            if (++failed <= 10) std::cerr << dir << '\n';
        }
        int left = expected[i++] - passed - failed;
        std::cout << preset << '/' << fork << " ssz_static passed=" << passed
                  << " failed=" << failed << " not_run=" << left << std::endl;
        ok &= !failed && !left;
    }
    return !ok;
}
