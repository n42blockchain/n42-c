#include "execution.hpp"
#include <algorithm>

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

Data encode_receipts(std::span<const Receipt> receipts) {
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
    return encoded;
}

std::vector<Receipt> decode_receipts(Bytes encoded) {
    std::vector<Receipt> out;
    while (!encoded.empty()) {
        auto fields = take(encoded, true).value();
        auto& receipt = out.emplace_back();
        receipt.success = !take(fields).value().empty();
        const auto gas = take(fields).value();
        for (auto byte : gas) receipt.cumulative_gas = receipt.cumulative_gas << 8 | byte;
        for (auto logs = take(fields, true).value(); !logs.empty();) {
            auto entry = take(logs, true).value();
            auto& log = receipt.logs.emplace_back();
            std::ranges::copy(take(entry).value(), log.address.begin());
            for (auto topics = take(entry, true).value(); !topics.empty();)
                std::ranges::copy(take(topics).value(), log.topics.emplace_back().begin());
            const auto data = take(entry).value();
            log.data.assign(data.begin(), data.end());
        }
    }
    return out;
}

Hash receipts_root(std::span<const Receipt> receipts) {
    return keccak(encode_receipts(receipts));
}

std::array<unsigned char, 256> logs_bloom(std::span<const Receipt> receipts) {
    std::array<unsigned char, 256> bloom{};
    auto add = [&](Bytes value) {
        auto hash = keccak(value);
        for (int i : {0, 2, 4}) {
            const auto bit = ((hash[i] << 8) | hash[i + 1]) & 2047;
            bloom[255 - bit / 8] |= 1 << (bit % 8);
        }
    };
    for (const auto& receipt : receipts) {
        for (const auto& log : receipt.logs) {
            add(log.address);
            for (const auto& topic : log.topics) add(topic);
            if (std::ranges::all_of(bloom, [](auto byte) { return byte == 0xff; })) return bloom;
        }
    }
    return bloom;
}
}
