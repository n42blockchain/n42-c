#pragma once
#include "accounts.hpp"
#include "eth_header.hpp"

namespace n42 {
struct EthBlobs {
    uint16_t target, max;
    uint32_t fraction; // Of the blob fee update.
    uint64_t since{};  // Time of the first block that they hold for.
};
using EthSchedule = std::vector<EthBlobs>; // Not empty, oldest first.

// Keccak Merkle Patricia root of the whole state.
codec::Hash eth_state_root(const Accounts& accounts);

// Checks an Amsterdam block in full against its parent, executes it and commits the result to the accounts.
// A refused block leaves them untouched and names the first rule it breaks.
// Transaction errors have the names of the Ethereum execution specs.
std::optional<EthHeader> import_eth_block(Accounts& accounts, const EthHeader& parent, uint64_t chain,
                                          const EthSchedule& schedule, codec::Bytes raw, std::string& reason);
}
