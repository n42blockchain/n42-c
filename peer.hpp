#pragma once
#include "codec.hpp"

namespace n42 {
// Borrow a fresh duplex socket bridged to a libp2p substream before protocol selection.
// The caller sets deadlines and closes the socket. Return only a matching chain's height.
std::optional<uint64_t> peer_status(int fd, const codec::Hash& genesis, uint64_t height);
}
