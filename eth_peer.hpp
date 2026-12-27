#pragma once
#include "eth_engine.hpp"
#include <memory>
#include <string>

namespace n42 {
// Other execution clients over devp2p: RLPx with eth/69, on IPv4. It serves headers and bodies, fetches the blocks
// that the consensus client asked for and this node lacks, and shares the transactions of the pool. It takes no blocks
// that a peer announces.
class EthPeers {
    struct State;
    std::unique_ptr<State> state;

public:
    // With a new key. Port 0 takes a free one. Throws std::exception when it cannot listen.
    EthPeers(EthEngine& node, const std::string& address, uint16_t port);
    ~EthPeers(); // Ends all connections.
    // With the address that it listens on.
    std::string enode() const;
    // Starts one connection to enode://KEY@ADDRESS:PORT. False when that is malformed or no connection is free.
    bool add(std::string_view enode);
    size_t count() const; // Peers after both handshakes.
};
}
