#pragma once
#include "codec.hpp"
#include "header.hpp"

namespace n42 {

struct Reward {
    Address address;
    Fee wei;
    bool operator==(const Reward&) const = default;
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
codec::Hash receipts_root(std::span<const Receipt> receipts, unsigned threads = 1);
std::array<unsigned char, 256> logs_bloom(std::span<const Receipt> receipts, unsigned threads = 1);
}
