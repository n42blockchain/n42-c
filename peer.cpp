#include "peer.hpp"
#include "voting.hpp"
#include <algorithm>
#include <bit>
#include <arpa/inet.h>
#include <boost/crc.hpp>
#include <cerrno>
#include <sys/socket.h>

namespace n42 {
using namespace codec;

bool PeerSocket::send_raw(Bytes bytes) {
    while (!bytes.empty()) {
        auto n = send(fd, bytes.data(), bytes.size(), MSG_NOSIGNAL);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes = bytes.subspan(n);
    }
    return true;
}

bool PeerSocket::read_raw(std::span<unsigned char> bytes) {
    while (!bytes.empty()) {
        auto n = recv(fd, bytes.data(), bytes.size(), 0);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes = bytes.subspan(n);
    }
    return true;
}

namespace {
enum : unsigned char { data = 0, update = 1, ping = 2 };
enum : unsigned char { syn = 1, ack = 2, fin = 4, reset = 8 };

bool answer_status(PeerStream& reply, Bytes request, Bytes local);

bool send_header(PeerSocket& socket, unsigned char kind, unsigned char flags, uint32_t id, uint32_t value) {
    uint32_t words[]{htonl((uint32_t(kind) << 16) | flags), htonl(id), htonl(value)};
    return socket.send_all({reinterpret_cast<const unsigned char*>(words), sizeof words});
}
}

bool PeerStream::write(Bytes bytes, bool finish) {
    // Negotiation and our single request fit in the initial send window.
    if (id && !send_header(socket, data, finish ? fin : 0, id, bytes.size())) return false;
    return socket.send_all(bytes) && (id || !finish || !shutdown(socket.fd, SHUT_WR));
}

bool PeerSocket::respond(uint32_t stream, unsigned flags, Bytes bytes) {
    auto slot = std::ranges::find(inbound, stream, &Inbound::id);
    if (flags & reset) {
        if (slot != std::end(inbound)) *slot = {};
        return true;
    }
    if (flags & syn) {
        if (slot != std::end(inbound)) return false;
        slot = std::ranges::find(inbound, 0u, &Inbound::id);
        if (slot == std::end(inbound)) return send_header(*this, update, reset, stream, 0);
        slot->id = stream;
        if (!send_header(*this, update, ack, stream, 0)) return false;
    }
    if (slot == std::end(inbound)) return true;
    auto reject = [&] {
        *slot = {};
        return send_header(*this, update, reset, stream, 0);
    };
    constexpr std::string_view hello = "\x13/multistream/1.0.0\n";
    constexpr std::string_view identify = "\x0f/ipfs/id/1.0.0\n";
    constexpr std::string_view status = "\x19/rpc/status/1/ssz_snappy\n";
    PeerStream reply(*this, stream);
    auto& matched = slot->matched;
    while (!bytes.empty()) {
        if (matched == hello.size()) slot->status = bytes.front() == status.front();
        bool first = matched < hello.size();
        auto line = first ? hello : (slot->status ? status : identify);
        auto pos = first ? matched : matched - hello.size();
        if (pos == line.size()) break;
        if (bytes.front() != line[pos]) return reject();
        bytes = bytes.subspan(1);
        ++matched;
        if (pos + 1 == line.size() && !reply.write({reinterpret_cast<const unsigned char*>(line.data()), line.size()}))
            return false;
    }
    if (matched != hello.size() + (slot->status ? status : identify).size())
        return !(flags & fin) || reject();
    if (slot->status) {
        if (slot->request.size() + bytes.size() > 1024) return reject();
        append(slot->request, bytes);
        if (!(flags & fin)) return true;
        bool ok = answer_status(reply, slot->request, local_status);
        *slot = {};
        return ok;
    }
    if (!bytes.empty()) return reject();
    *slot = {};
    Data info{0};
    append(info, identity_field);
    auto field = [&](unsigned char tag, std::string_view text) {
        info.push_back(tag);
        info.push_back(text.size());
        info.insert(info.end(), text.begin(), text.end());
    };
    field(26, "/ipfs/id/1.0.0");
    field(26, "/rpc/status/1/ssz_snappy");
    field(42, "/n42/1.0.0");
    field(50, "n42-c");
    info.front() = info.size() - 1;
    return reply.write(info, true);
}

bool PeerStream::next_frame() {
    constexpr uint32_t window = 256 << 10;
    if (remaining || ended || failed) return !failed;
    failed = true;
    if (consumed >= window / 2) {
        if (!send_header(socket, update, 0, id, consumed)) return false;
        consumed = 0;
    }
    // Bound control traffic between data frames. Never treat transport EOF as FIN.
    for (int i = 0; i < 128; ++i) {
        uint32_t words[3];
        if (!socket.receive({reinterpret_cast<unsigned char*>(words), sizeof words})) return false;
        auto tag = ntohl(words[0]), stream = ntohl(words[1]), value = ntohl(words[2]);
        auto kind = tag >> 16, flags = tag & 0xffff;
        if (kind == ping && !stream && flags == syn) {
            if (!send_header(socket, ping, ack, 0, value)) return false;
            continue;
        }
        if (kind > update || !stream || flags > 15) return false;
        if (!(stream & 1)) {
            if (kind == data && value > window) return false;
            Data payload(kind == data ? value : 0);
            if (!socket.receive(payload) || !socket.respond(stream, flags, payload)) return false;
            continue;
        }
        if (stream < id && kind == update) continue;
        if (stream != id || (flags & (syn | reset))) return false;
        if (kind == data) {
            if (value > window - consumed) return false;
            remaining = value;
            consumed += value;
        }
        ended = flags & fin;
        if (remaining || ended) {
            failed = false;
            return true;
        }
    }
    return false;
}

bool PeerStream::read(std::span<unsigned char> bytes) {
    if (!id) return socket.receive(bytes);
    while (!bytes.empty()) {
        if (!next_frame() || !remaining) return false;
        auto n = std::min<size_t>(remaining, bytes.size());
        if (!socket.receive(bytes.first(n))) return false;
        remaining -= n;
        bytes = bytes.subspan(n);
    }
    return true;
}

bool PeerStream::negotiate(std::string_view protocol) {
    if (id && !send_header(socket, update, syn, id, 0)) return false;
    for (auto line : {std::string_view("/multistream/1.0.0"), protocol}) {
        Data message{static_cast<unsigned char>(line.size() + 1)};
        message.insert(message.end(), line.begin(), line.end());
        message.push_back('\n');
        unsigned char length;
        if (!write(message) || !read({&length, 1}) || length != message.front()) return false;
        Data echo(length);
        if (!read(echo) || !std::equal(echo.begin(), echo.end(), message.begin() + 1)) return false;
    }
    return true;
}

namespace {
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

// Both RPC lengths and Snappy block lengths fit in four base-128 digits.
size_t read_length(auto next, size_t limit) {
    size_t size = 0;
    for (unsigned shift = 0; shift < 28; shift += 7) {
        unsigned char byte;
        if (!next(byte)) return 0;
        size |= size_t(byte & 127) << shift;
        if (size > limit) return 0;
        if (!(byte & 128)) return shift && !byte ? 0 : size;
    }
    return 0;
}

bool decompress(Bytes in, Data& out, size_t limit) {
    auto size = read_length([&](unsigned char& byte) {
        if (in.empty()) return false;
        byte = in.front();
        in = in.subspan(1);
        return true;
    }, limit);
    if (!size) return false;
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

Data read_chunk(auto& stream, size_t limit) {
    auto size = read_length([&](unsigned char& byte) { return stream.read({&byte, 1}); }, limit);
    unsigned char prefix[sizeof magic];
    if (!size || !stream.read(prefix) || !std::ranges::equal(magic, prefix)) return {};
    size_t budget = 65536 + 2 * size;
    Data ssz;
    while (ssz.size() < size) {
        unsigned char header[8];
        if (!stream.read(header) || header[0] > 1) return {};
        auto length = little(Bytes(header).subspan(1, 3));
        auto remaining = std::min<size_t>(65536, size - ssz.size());
        if (length <= 4 || length > 4 + 32 + remaining * 7 / 6 || length + 4 > budget) return {};
        budget -= length + 4;
        Data body(length - 4), decoded;
        if (!stream.read(body)) return {};
        if (header[0]) decoded = std::move(body);
        else if (!decompress(body, decoded, remaining)) return {};
        if (decoded.size() > remaining ||
            checksum(decoded) != little(Bytes(header).last(4))) return {};
        append(ssz, decoded);
    }
    return ssz;
}

bool same_chain(Bytes remote, Bytes local) {
    // Both offsets, the entire genesis hash and zero high limbs of the height.
    return remote.size() == status_size && local.size() == status_size &&
           std::ranges::equal(remote.first(64), local.first(64));
}

bool answer_status(PeerStream& reply, Bytes request, Bytes local) {
    struct Reader {
        Bytes remaining;
        bool read(std::span<unsigned char> out) {
            if (remaining.size() < out.size()) return false;
            std::ranges::copy(remaining.first(out.size()), out.begin());
            remaining = remaining.subspan(out.size());
            return true;
        }
    } input{request};
    if (!same_chain(read_chunk(input, status_size), local) || !input.remaining.empty()) return false;
    Data response{0};
    append(response, frame(local));
    return reply.write(response, true);
}
}

// E16 uses raw Snappy with no RPC framing. One literal suffices for small messages.
static constexpr size_t consensus_limit = 5 + 8192;

Data encode_consensus_gossip(Bytes bare) {
    auto size = bare.size();
    if (!size || size > consensus_limit) return {};
    Data packet;
    if (size < 128) packet.push_back(size);
    else {
        packet.push_back(128 | (size & 127));
        packet.push_back(size >> 7);
    }
    if (size <= 60) packet.push_back((size - 1) << 2);
    else {
        packet.push_back((size <= 256 ? 60 : 61) << 2);
        packet.push_back((size - 1) & 255);
        if (size > 256) packet.push_back((size - 1) >> 8);
    }
    append(packet, bare);
    return packet;
}

Data decode_consensus_gossip(Bytes packet) {
    Data bare;
    if (!decompress(packet, bare, consensus_limit)) return {};
    return bare;
}

bool PeerStream::identify() {
    if (!negotiate("/ipfs/id/1.0.0") || !write({}, true)) return false;
    auto size = read_length([&](unsigned char& byte) { return read({&byte, 1}); }, 8192);
    Data message(size);
    if (!size || !read(message) || !finished()) return false;

    // n42-ra sends one message with length-delimited fields, including a single PublicKey.
    Bytes rest(message);
    Bytes key;
    auto next = [&](unsigned char& byte) {
        if (rest.empty()) return false;
        byte = rest.front();
        rest = rest.subspan(1);
        return true;
    };
    while (!rest.empty()) {
        auto tag = read_length(next, 0xffff);
        if (tag < 10 || (tag & 7) != 2 || rest.empty()) return false;
        bool empty = rest.front() == 0;
        auto length = read_length(next, size);
        if ((!length && !empty) || length > rest.size()) return false;
        if (tag == 10) {
            if (!key.empty() || !length) return false;
            key = rest.first(length);
        }
        rest = rest.subspan(length);
    }
    return !key.empty() && (!socket.encrypted || std::ranges::equal(key, socket.remote_key));
}

std::optional<uint64_t> peer_status(PeerSocket& socket, const codec::Hash& genesis, uint64_t height, bool yamux) {
    if (yamux && !PeerStream(socket).negotiate("/yamux/1.0.0")) return {};
    auto& local = socket.local_status;
    local.assign(status_size, 0);
    std::copy(std::begin(offsets), std::end(offsets), local.begin());
    // SSZ reverses each 8-byte limb independently.
    for (size_t i = 0; i < genesis.size(); ++i) local[8 + i] = genesis[i ^ 7];
    for (size_t i = 0; i < 8; ++i) local[64 + i] = height >> (8 * i);
    return PeerStream(socket, yamux ? 1 : 0).status();
}

std::optional<uint64_t> PeerStream::status() {
    const auto& local = socket.local_status;
    if (local.size() != status_size || !negotiate("/rpc/status/1/ssz_snappy") || !write(frame(local), true)) return {};
    unsigned char code;
    if (!read({&code, 1}) || code) return {};
    auto remote = read_chunk(*this, status_size);
    if (id && !finished()) return {};
    if (!same_chain(remote, local)) return {};
    uint64_t head = 0;
    for (size_t i = 0; i < 8; ++i) head |= uint64_t(remote[64 + i]) << (8 * i);
    return head;
}

Data PeerStream::block_by_hash(const Hash& genesis, const Hash& hash) {
    if (!negotiate("/rpc/block_by_hash/1/ssz_snappy") || !write(hash, true)) return {};
    auto block = read_body(genesis);
    if (block.empty() || !finished()) return {};
    auto header = block_header(block);
    if (!header || header->hash != hash) return {};
    return block;
}

bool PeerStream::request_range(uint64_t start, uint64_t count) {
    if (!start || !count || count > 1024 || !negotiate("/rpc/bodies_by_range/1/ssz_snappy")) return false;
    codec::Data request(52);
    request[0] = 20;
    for (size_t i = 0; i < 8; ++i) request[4 + i] = count >> (8 * i);
    request[12] = 1; // Step
    for (size_t i = 0; i < 8; ++i) request[44 + i] = start >> (8 * i);
    return write(frame(request), true);
}

codec::Data PeerStream::read_body(const codec::Hash& genesis) {
    unsigned char code, digest[4];
    if (!read({&code, 1}) || code || !read(digest) ||
        !std::equal(std::begin(digest), std::end(digest), genesis.begin())) return {};
    return read_chunk(*this, 64 << 20);
}

bool PeerStream::finished() {
    if (id) return next_frame() && ended && !remaining;
    unsigned char extra;
    ssize_t n;
    do n = recv(socket.fd, &extra, 1, MSG_PEEK); while (n < 0 && errno == EINTR);
    return n == 0;
}
}
