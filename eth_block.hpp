#pragma once
#include "accounts.hpp"
#include "eth_header.hpp"

namespace n42 {
struct EthBlobs {
    uint16_t target, max;
    uint32_t fraction; // Of the blob fee update.
};

// Keccak Merkle Patricia root of the whole state.
codec::Hash eth_state_root(const Accounts& accounts);

// Checks an Amsterdam block in full against its parent, executes it and commits the result to the accounts.
// A refused block leaves them untouched and names the first rule it breaks.
std::optional<EthHeader> import_eth_block(Accounts& accounts, const EthHeader& parent, uint64_t chain,
                                          const EthBlobs& blobs, codec::Bytes raw, std::string_view& reason);
}
