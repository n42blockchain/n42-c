#pragma once
#include "accounts.hpp"
#include "eth_header.hpp"
#include "execution.hpp"
#include "pool.hpp"
#include "transfer.hpp"
#include <evmc/evmc.h>
#include <functional>
#include <set>

namespace n42 {
struct EthBlobs {
    uint16_t target, max;
    uint32_t fraction; // Of the blob fee update.
    uint64_t since{};  // Time of the first block that they hold for.
};
using EthSchedule = std::vector<EthBlobs>; // Not empty, oldest first.

// What a fork changes about blocks. The rest follows from the layout of its headers: base fees from London on, withdrawals
// from Shanghai, blobs and the beacon root from Cancun, requests from Prague and access lists from Amsterdam. Instructions,
// gas and the limits of transactions are the EVM's own by revision.
struct EthRules {
    evmc_revision revision;
    EthFork layout;
    uint8_t ether;      // Reward of a block. None after the merge.
    bool outcome;       // Receipts hold it, not the state root after the transaction.
    size_t largest;     // Block in bytes.
};
const EthRules& eth_rules(evmc_revision revision);

// The forks of a network that started before Amsterdam. Blocks from before it are taken from files only: neither the
// seal of proof of work nor the origin of ommers is checked.
struct EthHistory {
    // Each fork with its first block number or time, oldest first. Empty for a network that starts at Amsterdam.
    std::vector<std::pair<uint64_t, evmc_revision>> numbers, times;
    std::set<uint64_t> points{};       // Every number of a fork in the genesis file, for the fork id.
    std::optional<Address> deposits{}; // Another contract than Ethereum's own.
    evmc_revision at(uint64_t number, uint64_t time) const;
    // Of a block at that point of the network, with its fields.
    std::optional<EthHeader> read(codec::Bytes raw) const;
};

struct EthPast {
    const EthHistory& forks;
    const evmone::state::BlockHashes& hashes; // Of the ancestors.
};

// Keccak Merkle Patricia root of the whole state.
codec::Hash eth_state_root(const Accounts& accounts, bool empty_accounts = false);

// As eth_getProof gives them (EIP-1186).
struct EthProof {
    std::vector<codec::Data> account;
    codec::Hash storage_root{};
    std::vector<std::vector<codec::Data>> slots;
};
EthProof eth_proof(const Accounts& accounts, const Address& address, std::span<const codec::Hash> slots, bool empty_accounts = false);

struct EthBody {
    std::vector<codec::Data> transactions;
    std::vector<codec::Data> withdrawals; // Encoded items.
    std::vector<Receipt> receipts;
    codec::Data access_list{};
    std::vector<codec::Hash> roots; // After each transaction, before Byzantium.
};
// eth/69 includes the transaction type and omits the bloom.
codec::Data eth_peer_receipt(const Receipt& receipt, codec::Bytes transaction, const codec::Hash* root);
// A receipt as it is under the root of the block.
codec::Data eth_receipt(const Receipt& receipt, codec::Bytes transaction, const codec::Hash* root = nullptr);

// Checks a block in full against its parent, executes it and commits the result to the accounts.
// A refused block leaves them untouched and names the first rule it breaks.
// Transaction errors have the names of the Ethereum execution specs.
std::optional<EthHeader> import_eth_block(Accounts& accounts, const EthHeader& parent, uint64_t chain,
                                          const EthSchedule& schedule, codec::Bytes raw, std::string& reason,
                                          EthBody* body = nullptr, const EthPast* past = nullptr);

// Whether the lists after the header, as they are in a block, are those that it commits to.
bool eth_body_matches(const EthHeader& h, codec::Bytes lists);

SenderState eth_sender(const Accounts& accounts, const Address& address);

// Of a block with that header, and of one after it at that time.
Fee eth_blob_fee(const EthSchedule& schedule, const EthHeader& h);
Fee eth_next_blob_fee(const EthSchedule& schedule, const EthHeader& parent, uint64_t time, evmc_revision revision);

struct EthPayload {
    EthHeader header;
    std::vector<codec::Data> transactions;
    codec::Data access_list; // From Amsterdam on, as the requests from Prague on.
    std::vector<codec::Data> requests;
    Fee value; // The tips.
};
// Fills a block of proof of stake after the parent from the pool. The caller sets time, fee recipient, randao, beacon root, slot and the
// wanted gas limit. The withdrawals are the encoded items. Throws std::runtime_error when even an empty block fails, or
// when one of the given transactions, which replace the pool, does.
EthPayload build_eth_block(const Accounts& accounts, const EthHeader& parent, uint64_t chain, const EthSchedule& schedule,
                           EthHeader values, codec::Bytes withdrawals, const Pool& pool, const EthPast* past = nullptr,
                           const std::vector<codec::Data>* given = nullptr);

// Gives the receipt of a further call in place of a transaction, whose encoding it adds to the body, or none after the last one.
// The access list of the rules, if any, already has its index.
using EthCalls = std::function<std::optional<Receipt>(Accounts& accounts, TransferGas& gas, const Header& h, const BlockRules& rules, EthBody& body)>;
// Completes the header of a block that is only simulated, and commits it to the accounts. The caller sets everything that a block
// does not get from what it runs. The body has the withdrawals. Throws std::runtime_error.
void simulate_eth_block(Accounts& accounts, const EthHeader& parent, uint64_t chain, const EthSchedule& schedule, EthHeader& h,
                        EthBody& body, const EthPast* past, const EthCalls& calls);
}
