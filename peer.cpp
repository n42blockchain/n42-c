#include "peer.hpp"
#include <algorithm>
#include <bit>
#include <boost/crc.hpp>
#include <cerrno>
#include <sys/socket.h>

namespace n42 {
namespace {
using namespace codec;

bool send_all(int fd, Bytes bytes) {
    while (!bytes.empty()) {
        auto n = send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes = bytes.subspan(n);
    }
    return true;
}

bool receive(int fd, std::span<unsigned char> bytes) {
    while (!bytes.empty()) {
        auto n = recv(fd, bytes.data(), bytes.size(), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes = bytes.subspan(n);
    }
    return true;
}

bool negotiate(int fd, std::string_view protocol) {
    for (auto line : {std::string_view("/multistream/1.0.0"), protocol}) {
        Data message{static_cast<unsigned char>(line.size() + 1)};
        message.insert(message.end(), line.begin(), line.end());
        message.push_back('\n');
        unsigned char length;
        if (!send_all(fd, message) || !receive(fd, {&length, 1}) || length != message.front()) return false;
        Data echo(length);
        if (!receive(fd, echo) || !std::equal(echo.begin(), echo.end(), message.begin() + 1)) return false;
    }
    return true;
}

uint32_t checksum(Bytes data) {
    boost::crc_optimal<32, 0x1edc6f41, 0xffffffff, 0xffffffff, true, true> crc;
    crc.process_bytes(data.data(), data.size());
    return std::rotr(uint32_t(crc.checksum()), 15) + 0xa282ead8u;
}

constexpr unsigned char magic[] = {0xff, 6, 0, 0, 's', 'N', 'a', 'P', 'p', 'Y'};

// Short RPC requests fit in one Snappy block with one-byte lengths and offsets.
Data frame(Bytes data) {
    Data block{static_cast<unsigned char>(data.size())};
    size_t start = 0;
    auto literal = [&](size_t end) {
        if (end == start) return;
        auto length = end - start;
        if (length > 60) block.push_back(60 << 2);
        block.push_back(length > 60 ? length - 1 : (length - 1) << 2);
        append(block, data.subspan(start, length));
    };
    // Match the Snappy encoder's increasing search stride on incompressible input.
    size_t stride = 32;
    std::vector<bool> visited(data.size());
    for (size_t i = 1; i + 15 <= data.size();) {
        size_t distance = 1;
        visited[i] = true;
        auto key = data.subspan(i, 4);
        while (distance <= i) {
            if (visited[i - distance] && std::equal(key.begin(), key.end(), data.begin() + i - distance)) break;
            ++distance;
        }
        if (distance > i) {
            i += stride++ >> 5;
            continue;
        }
        literal(i);
        size_t length = 4;
        while (i + length < data.size() && data[i + length] == data[i + length - distance]) ++length;
        while (length) {
            size_t part = length > 64 && length < 68 ? 60 : std::min<size_t>(length, 64);
            if (part < 12) {
                block.push_back(1 + ((part - 4) << 2));
                block.push_back(distance);
            } else {
                block.push_back(2 + ((part - 1) << 2));
                block.push_back(distance);
                block.push_back(0);
            }
            length -= part;
            i += part;
        }
        start = i;
        stride = 32;
    }
    literal(data.size());
    Data out{static_cast<unsigned char>(data.size())};
    append(out, magic);
    bool raw = block.size() >= data.size();
    out.push_back(raw);
    auto payload = raw ? data : Bytes(block);
    out.insert(out.end(), {static_cast<unsigned char>(payload.size() + 4), 0, 0});
    auto sum = checksum(data);
    for (int i = 0; i < 4; ++i) out.push_back(sum >> (8 * i));
    append(out, payload);
    return out;
}

uint32_t little(Bytes bytes) {
    uint32_t value = 0;
    for (size_t i = 0; i < bytes.size(); ++i) value |= uint32_t(bytes[i]) << (8 * i);
    return value;
}

bool decompress(Bytes in, Data& out, size_t limit) {
    if (in.empty() || !in[0] || in[0] > limit) return false;
    size_t size = in[0];
    in = in.subspan(1);
    while (!in.empty()) {
        unsigned tag = in[0], kind = tag & 3;
        in = in.subspan(1);
        if (!kind) {
            size_t length = tag >> 2;
            if (length >= 60) {
                size_t width = length - 59;
                if (in.size() < width) return false;
                length = little(in.first(width));
                in = in.subspan(width);
            }
            if (length >= size - out.size() || length >= in.size()) return false;
            append(out, in.first(length + 1));
            in = in.subspan(length + 1);
        } else {
            size_t width = 1u << (kind - 1);
            if (in.size() < width) return false;
            size_t distance = little(in.first(width));
            in = in.subspan(width);
            if (kind == 1) distance += (tag & 0xe0) << 3;
            size_t length = kind == 1 ? 4 + ((tag >> 2) & 7) : 1 + (tag >> 2);
            if (!distance || distance > out.size() || length > size - out.size()) return false;
            while (length--) out.push_back(out[out.size() - distance]);
        }
    }
    return out.size() == size;
}

constexpr size_t status_size = 72;
constexpr unsigned char offsets[] = {8, 0, 0, 0, 40, 0, 0, 0};

Data read_status(int fd) {
    unsigned char code, prefix[1 + sizeof magic];
    if (!receive(fd, {&code, 1}) || code || !receive(fd, prefix) || prefix[0] != status_size ||
        !std::equal(std::begin(magic), std::end(magic), prefix + 1)) return {};
    Data ssz;
    while (ssz.size() < status_size) {
        unsigned char header[8];
        if (!receive(fd, header) || header[0] > 1) return {};
        auto length = little(Bytes(header).subspan(1, 3));
        if (length <= 4 || length > 4 + 32 + status_size * 7 / 6) return {};
        Data body(length - 4), decoded;
        if (!receive(fd, body)) return {};
        if (header[0]) decoded = std::move(body);
        else if (!decompress(body, decoded, status_size - ssz.size())) return {};
        if (decoded.size() > status_size - ssz.size() ||
            checksum(decoded) != little(Bytes(header).last(4))) return {};
        append(ssz, decoded);
    }
    return ssz;
}
}

std::optional<uint64_t> peer_status(int fd, const codec::Hash& genesis, uint64_t height) {
    if (!negotiate(fd, "/rpc/status/1/ssz_snappy")) return {};
    codec::Data local(status_size);
    std::copy(std::begin(offsets), std::end(offsets), local.begin());
    // SSZ reverses each 8-byte limb independently.
    for (size_t i = 0; i < genesis.size(); ++i) local[8 + i] = genesis[i ^ 7];
    for (size_t i = 0; i < 8; ++i) local[64 + i] = height >> (8 * i);
    if (!send_all(fd, frame(local)) || shutdown(fd, SHUT_WR)) return {};
    auto remote = read_status(fd);
    // Require both offsets, the entire genesis hash and zero high limbs of the height.
    if (remote.empty() || !std::equal(local.begin(), local.begin() + 64, remote.begin())) return {};
    uint64_t head = 0;
    for (size_t i = 0; i < 8; ++i) head |= uint64_t(remote[64 + i]) << (8 * i);
    return head;
}
}
