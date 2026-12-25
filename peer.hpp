#pragma once
#include "codec.hpp"

namespace n42 {
// One borrowed connection. Keep transport counters and unread plaintext across streams.
class PeerSocket {
    int fd;
    bool encrypted{};
    codec::Hash sending{}, receiving{};
    uint64_t sent{}, received{};
    codec::Data pending;
    size_t offset{};
    bool send_raw(codec::Bytes bytes);
    bool read_raw(std::span<unsigned char> bytes);
    bool send_packet(codec::Bytes bytes);
    codec::Data read_packet();
    codec::Data identity_field;
    uint32_t inbound{};
    size_t matched{};
    bool identify(uint32_t stream, unsigned flags, codec::Bytes bytes);
    friend class PeerStream;
public:
    explicit PeerSocket(int socket) : fd(socket) {}
    PeerSocket(const PeerSocket&) = delete;
    PeerSocket& operator=(const PeerSocket&) = delete;
    bool noise(codec::Bytes identity);
    bool send_all(codec::Bytes bytes);
    bool receive(std::span<unsigned char> bytes);
};

// The caller sets deadlines and closes the socket.
std::optional<uint64_t> peer_status(PeerSocket& socket, const codec::Hash& genesis, uint64_t height, bool yamux = false);

// One synchronous RPC at a time. Stream zero uses the supplied socket directly.
class PeerStream {
    PeerSocket& socket;
    uint32_t id;
    uint32_t remaining{}, consumed{};
    bool ended{}, failed{};
    bool next_frame();
public:
    PeerStream(PeerSocket& connection, uint32_t stream = 0) : socket(connection), id(stream) {}
    bool negotiate(std::string_view protocol);
    bool write(codec::Bytes bytes, bool finish = false);
    bool read(std::span<unsigned char> bytes);
    bool finished();
    bool request_range(uint64_t start, uint64_t count);
    codec::Data read_body(const codec::Hash& genesis);
};
}
