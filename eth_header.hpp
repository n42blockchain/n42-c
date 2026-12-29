#pragma once
#include "codec.hpp"
#include "header.hpp"

namespace n42 {
// RLP field counts for Ethereum execution headers. Fork selection belongs to the caller.
enum class EthFork { Frontier = 15, London = 16, Shanghai = 17, Cancun = 20, Prague = 21, Amsterdam = 23 };
struct EthHeader {
    codec::Hash hash{}, parent{}, state_root{}, tx_root{}, receipts_root{}, prev_randao{}, withdrawals_root{},
        beacon_root{}, requests_hash{}, access_hash{}, ommers{};
    Address maker{};
    std::array<unsigned char, 256> bloom{};
    std::array<unsigned char, 8> nonce{};
    uint64_t difficulty{}, number{}, limit{}, used{}, time{}, blobs_used{}, excess_blobs{}, slot{};
    Fee fee{};
    codec::Data extra;
};
// Fields that the fork does not have stay zero.
// That of a genesis block may have long extra data and, at any fork, a difficulty and a nonce.
std::optional<EthHeader> read_eth_header(codec::Bytes raw, EthFork fork, bool genesis = false);
// The encoded fields of that fork. The hash is not one.
codec::Data write_eth_header(const EthHeader& h, EthFork fork);
// Ancestry, time and gas, without the base fee.
bool eth_header_follows(const EthHeader& parent, const EthHeader& child);
std::optional<codec::Hash> eth_header_hash(codec::Bytes raw, EthFork fork);
// Same-fork Shanghai and later: ancestry, time, gas and EIP-1559 base fee.
bool eth_header_link(codec::Bytes parent, codec::Bytes child, EthFork fork);
}
