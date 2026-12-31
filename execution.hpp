#pragma once
#include "codec.hpp"
#include "header.hpp"

namespace n42 {

struct Reward {
    Address address;
    Fee wei;
    bool operator==(const Reward&) const = default;
};

struct BlockAccess;
}
namespace evmone::state { class BlockHashes; }
namespace n42 {
// Block values and requests that differ between networks. The defaults are Profile 1.
struct BlockRules {
    std::optional<uint64_t> slot; // The block number unless given.
    codec::Hash prev_randao{};
    bool builder_requests{};      // EIP-8282.
    uint64_t blob_limit{};        // Blob gas of a block. Blob transactions are refused at zero.
    Fee blob_fee{1};
    std::vector<codec::Data>* requests{}; // Takes the EIP-7685 requests of the block, without the empty ones.
    BlockAccess* access{}; // Records every state change where the network commits to an access list.
    std::optional<int> revision;  // Of the EVM, as evmc_revision. Amsterdam unless given.
    bool osaka{};                 // Before the Amsterdam time of Profile 1. It has no revision.
    bool empty_accounts{};        // They exist, as before EIP-161, where the map has them. Otherwise none does.
    int64_t difficulty{};         // Before proof of stake.
    std::optional<Address> deposits{}; // The contract whose events are deposit requests, where it is not Ethereum's own.
    const evmone::state::BlockHashes* hashes{}; // Of the ancestors, where the history contract does not hold them all.
    bool falcon{}; // Takes transactions of type 5. The caller knows from which block on.
};

struct Log {
    Address address;
    std::vector<codec::Hash> topics;
    codec::Data data;
};

struct Receipt {
    bool success;
    uint64_t cumulative_gas;
    std::vector<Log> logs;
};

// A8 applies from block 1 with the validated genesis settings.
std::vector<Reward> block_rewards(Address maker, Address faucet, Fee wei);
codec::Data encode_rewards(std::span<const Reward> rewards);
codec::Hash rewards_root(std::span<const Reward> rewards);
bool check_rewards(const Header& h, std::span<const Reward> paid, std::span<const Reward> body);
// The receipts root is the hash of this list.
codec::Data encode_receipts(std::span<const Receipt> receipts);
std::vector<Receipt> decode_receipts(codec::Bytes encoded); // Of bytes that match a receipts root.
codec::Hash receipts_root(std::span<const Receipt> receipts);
std::array<unsigned char, 256> logs_bloom(std::span<const Receipt> receipts);
}
