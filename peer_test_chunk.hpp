#pragma once
#include "codec.hpp"
#include <boost/crc.hpp>
#include <bit>

namespace n42 {
inline void chunk(codec::Data& out, codec::Bytes payload) {
    size_t n = payload.size();
    while (n >= 128) {
        out.push_back(n | 128);
        n >>= 7;
    }
    out.push_back(n);
    out.insert(out.end(), {255, 6, 0, 0, 's', 'N', 'a', 'P', 'p', 'Y'});
    while (!payload.empty()) {
        auto part = payload.first(std::min<size_t>(65536, payload.size()));
        out.push_back(1);
        for (int i = 0; i < 3; ++i) out.push_back((part.size() + 4) >> (8 * i));
        boost::crc_optimal<32, 0x1edc6f41, 0xffffffff, 0xffffffff, true, true> crc;
        crc.process_bytes(part.data(), part.size());
        auto sum = std::rotr(uint32_t(crc.checksum()), 15) + 0xa282ead8u;
        for (int i = 0; i < 4; ++i) out.push_back(sum >> (8 * i));
        codec::append(out, part);
        payload = payload.subspan(part.size());
    }
}
}
