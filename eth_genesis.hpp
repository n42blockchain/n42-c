#pragma once
#include "eth_block.hpp"
#include <boost/json/object.hpp>

namespace n42 {
struct EthGenesis {
    uint64_t chain;
    EthSchedule blobs;
    Accounts accounts;
    EthHeader header;
    codec::Data raw; // The encoded header.
    EthHistory history;
};
// A genesis file in go-ethereum's layout, from any fork on. Throws std::invalid_argument for one that leaves out a fork in between,
// also for one of an N42 chain.
EthGenesis read_eth_genesis(const boost::json::object& genesis);
}
