#pragma once
#include "codec.hpp"

namespace n42 {
// Borrow a fresh substream, or negotiate yamux on a post-Noise socket.
// The caller sets deadlines and closes the socket.
std::optional<uint64_t> peer_status(int fd, const codec::Hash& genesis, uint64_t height, bool yamux = false);

// One synchronous RPC at a time. Stream zero uses the supplied socket directly.
class PeerStream {
    int fd;
    uint32_t id;
    uint32_t remaining{}, consumed{};
    bool ended{}, failed{};
    bool next_frame();
public:
    PeerStream(int socket, uint32_t stream = 0) : fd(socket), id(stream) {}
    bool negotiate(std::string_view protocol);
    bool write(codec::Bytes bytes, bool finish = false);
    bool read(std::span<unsigned char> bytes);
    bool finished();
    bool request_range(uint64_t start, uint64_t count);
    codec::Data read_body(const codec::Hash& genesis);
};
}
