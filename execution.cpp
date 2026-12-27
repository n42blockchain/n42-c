#include "execution.hpp"
#include "parallel.hpp"
#include <algorithm>
#include <mutex>

namespace n42 {
using namespace codec;

std::vector<Reward> block_rewards(Address maker, Address faucet, Fee wei) {
    if (!wei) return {};
    return {{maker, wei}, {faucet, wei}};
}

// B6 and B7 hash concatenated RLP items without an outer list or trie.
Data encode_rewards(std::span<const Reward> rewards) {
    Data encoded;
    for (const auto& reward : rewards) {
        Data amount;
        if (reward.wei) export_bits(reward.wei, std::back_inserter(amount), 8);
        auto fields = rlp(reward.address);
        append(fields, rlp(amount));
        append(encoded, list(fields));
    }
    return encoded;
}

Hash rewards_root(std::span<const Reward> rewards) {
    return keccak(encode_rewards(rewards));
}

bool check_rewards(const Header& h, std::span<const Reward> paid, std::span<const Reward> body) {
    return std::ranges::equal(paid, body) && rewards_root(paid) == h.rewards_root;
}

Hash receipts_root(std::span<const Receipt> receipts) {
    Data encoded;
    for (const auto& receipt : receipts) {
        Data logs;
        for (const auto& log : receipt.logs) {
            Data topics;
            for (const auto& topic : log.topics) append(topics, rlp(topic));
            auto entry = rlp(log.address);
            append(entry, list(topics));
            append(entry, rlp(log.data));
            append(logs, list(entry));
        }
        auto fields = rlp(receipt.success);
        append(fields, rlp(receipt.cumulative_gas));
        append(fields, list(logs));
        append(encoded, list(fields));
    }
    return keccak(encoded);
}

std::array<unsigned char, 256> logs_bloom(std::span<const Receipt> receipts, unsigned threads) {
    std::array<unsigned char, 256> all{};
    std::mutex merging;
    auto add = [](auto& bloom, Bytes value) {
        auto hash = keccak(value);
        for (int i : {0, 2, 4}) {
            const auto bit = ((hash[i] << 8) | hash[i + 1]) & 2047;
            bloom[255 - bit / 8] |= 1 << (bit % 8);
        }
    };
    in_parallel(receipts.size(), 256, threads, [&](size_t from, size_t to) {
        std::array<unsigned char, 256> bloom{};
        for (const auto& receipt : receipts.subspan(from, to - from)) {
            for (const auto& log : receipt.logs) {
                add(bloom, log.address);
                for (const auto& topic : log.topics) add(bloom, topic);
            }
        }
        std::lock_guard lock(merging);
        for (size_t i = 0; i < all.size(); ++i) all[i] |= bloom[i];
    });
    return all;
}
}
