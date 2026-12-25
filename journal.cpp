#include "journal.hpp"
#include <algorithm>

namespace n42 {
using namespace codec;

Data encode_batch(const StateTree::Batch& batch) {
    Data payload;
    for (const auto& [key, value] : batch) {
        auto entry = rlp(key);
        if (value) append(entry, rlp(*value)); // Missing means deletion. Empty bytes are a value.
        append(payload, list(entry));
    }
    return list(payload);
}

std::optional<StateTree> restore_tree(Bytes journal, std::span<const Hash> roots,
                                      const Accounts* snapshot) {
    StateTree::Batch live;
    StateTree tree;
    for (const auto& root : roots) {
        auto payload = take(journal, true);
        if (!payload) return {};
        StateTree::Batch batch;
        while (!payload->empty()) {
            auto entry = take(*payload, true);
            if (!entry) return {};
            auto bytes = take(*entry);
            Hash key;
            if (!bytes || bytes->size() != key.size()) return {};
            std::ranges::copy(*bytes, key.begin());
            if (!batch.empty() && key <= batch.rbegin()->first) return {};
            auto& value = batch[key];
            if (!entry->empty()) {
                auto data = take(*entry);
                if (!data || !entry->empty()) return {};
                value.emplace(data->begin(), data->end());
            }
        }
        tree.apply(batch);
        if (snapshot) {
            for (auto& [key, value] : batch) {
                if (value) live[key] = std::move(value);
                else live.erase(key);
            }
        }
        if (tree.root() != root) return {};
    }
    if (!journal.empty() || (snapshot && changes({}, *snapshot) != live)) return {};
    return tree;
}
}
