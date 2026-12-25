#pragma once
#include "codec.hpp"

namespace n42 {
// Borrow a fresh duplex socket bridged to a libp2p substream before protocol selection.
// The caller sets deadlines and closes the socket. Return only a matching chain's height.
std::optional<uint64_t> peer_status(int fd, const codec::Hash& genesis, uint64_t height);

// On a second stream from the same peer, request heights 1..count.
// Read exactly count untrusted RLP bodies, then require a clean EOF.
bool request_range(int fd, uint64_t count);
codec::Data read_body(int fd, const codec::Hash& genesis);
bool range_finished(int fd);
}
