#pragma once
#include "accounts.hpp"
#include "eth_header.hpp"
#include "execution.hpp"
#include "pool.hpp"

namespace n42 {
struct EthBlobs {
    uint16_t target, max;
    uint32_t fraction; // Of the blob fee update.
    uint64_t since{};  // Time of the first block that they hold for.
};
using EthSchedule = std::vector<EthBlobs>; // Not empty, oldest first.

// Keccak Merkle Patricia root of the whole state.
codec::Hash eth_state_root(const Accounts& accounts);

struct EthBody {
    std::vector<codec::Data> transactions;
    std::vector<codec::Data> withdrawals; // Encoded items.
    std::vector<Receipt> receipts;
};

// Checks an Amsterdam block in full against its parent, executes it and commits the result to the accounts.
// A refused block leaves them untouched and names the first rule it breaks.
// Transaction errors have the names of the Ethereum execution specs.
std::optional<EthHeader> import_eth_block(Accounts& accounts, const EthHeader& parent, uint64_t chain,
                                          const EthSchedule& schedule, codec::Bytes raw, std::string& reason,
                                          EthBody* body = nullptr);

// Whether the lists after the header, as they are in a block, are those that it commits to.
bool eth_body_matches(const EthHeader& h, codec::Bytes lists);

SenderState eth_sender(const Accounts& accounts, const Address& address);

// Of a block with that header.
Fee eth_blob_fee(const EthSchedule& schedule, const EthHeader& h);

struct EthPayload {
    EthHeader header; // Without the hash and the roots of the lists.
    std::vector<codec::Data> transactions;
    codec::Data access_list;
    std::vector<codec::Data> requests;
    Fee value; // The tips.
};
// Fills a block after the parent from the pool. The caller sets time, fee recipient, randao, beacon root, slot and the
// wanted gas limit. The withdrawals are the encoded items. Throws std::runtime_error when even an empty block fails.
EthPayload build_eth_block(const Accounts& accounts, const EthHeader& parent, uint64_t chain, const EthSchedule& schedule,
                           EthHeader values, codec::Bytes withdrawals, const Pool& pool);
}
