#pragma once
#include "codec.hpp"

namespace n42 {
// RLP field counts for Ethereum execution headers. Fork selection belongs to the caller.
enum class EthFork { Frontier = 15, London = 16, Shanghai = 17, Cancun = 20, Prague = 21 };
std::optional<codec::Hash> eth_header_hash(codec::Bytes raw, EthFork fork);
// Same-fork Shanghai through Prague: ancestry, time, gas and EIP-1559 base fee.
bool eth_header_link(codec::Bytes parent, codec::Bytes child, EthFork fork);
}
