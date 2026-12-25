#include "codec.hpp"
#include <boost/algorithm/hex.hpp>
#include <stdexcept>

using namespace n42::codec;
int main() {
    if (rlp(0) != Data{0x80} || rlp(127) != Data{127} || rlp(128) != Data{0x81,128} ||
        rlp(1024) != Data{0x82,4,0} || list({}) != Data{0xc0} ||
        list(rlp(1)) != Data{0xc1,1} || rlp(Data(55))[0] != 0xb7 ||
        rlp(Data(56))[0] != 0xb8 || list(Data(256))[0] != 0xf9 ||
        unhex("0xAAbb") != Data{170,187}) return 1;
    for (auto s : {"aa","0xz1","0x1"}) {
        try { unhex(s); return 1; } catch (const std::invalid_argument&) {}
    }
    auto large = list(Data(65536));
    Bytes input = large;
    auto body = take(input, true);
    if (!body || body->size() != 65536 || !input.empty()) return 1;
    for (auto bad : {Data{0x81, 1}, Data{0xb8, 1, 0}, Data{0xb9, 0, 56},
                     Data{0xbb, 255, 255, 255, 255}}) {
        input = bad;
        if (take(input) || input.size() != bad.size()) return 1;
    }
    std::string digest;
    boost::algorithm::hex_lower(keccak({}), std::back_inserter(digest));
    return digest != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470";
}
