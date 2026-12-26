#include "journal.hpp"
#include <algorithm>
#include <istream>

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

static bool apply_batch(StateTree& tree, StateTree::Batch* live, Bytes& journal) {
    auto payload = take(journal, true);
    if (!payload) return false;
    StateTree::Batch batch;
    while (!payload->empty()) {
        auto entry = take(*payload, true);
        if (!entry) return false;
        auto bytes = take(*entry);
        Hash key;
        if (!bytes || bytes->size() != key.size()) return false;
        std::ranges::copy(*bytes, key.begin());
        if (!batch.empty() && key <= batch.rbegin()->first) return false;
        auto& value = batch[key];
        if (!entry->empty()) {
            auto data = take(*entry);
            if (!data || !entry->empty()) return false;
            value.emplace(data->begin(), data->end());
        }
    }
    tree.apply(batch);
    if (live) {
        for (auto& [key, value] : batch) {
            if (value) (*live)[key] = std::move(value);
            else live->erase(key);
        }
    }
    return true;
}

// Stream one batch at a time. The caller must check the root against a certified header.
std::optional<StateTree> read_tree(std::istream& file, uint64_t& height, const Accounts& accounts) {
    StateTree tree(true);
    StateTree::Batch live;
    Data batch;
    for (height = 0; file.peek() != EOF; ++height) {
        int tag = file.get();
        if (tag < 0xc0 || tag > 0xfb) return {};
        batch.assign(1, tag);
        size_t size = tag - 0xc0;
        if (tag > 0xf7) {
            size = 0;
            for (int j = 0xf7; j < tag; ++j) {
                int byte = file.get();
                if (byte < 0) return {};
                batch.push_back(byte);
                size = size * 256 + byte;
            }
        }
        auto offset = batch.size();
        if (size > 64 << 20) return {};
        batch.resize(offset + size);
        if (!file.read(reinterpret_cast<char*>(batch.data() + offset), size)) return {};
        Bytes bytes = batch;
        if (!apply_batch(tree, &live, bytes) || !bytes.empty()) return {};
    }
    if (!height || file.bad() || changes({}, accounts) != live) return {};
    return tree;
}

std::optional<StateTree> restore_tree(Bytes journal, std::span<const Hash> roots,
                                      const Accounts* snapshot) {
    StateTree::Batch live;
    StateTree tree;
    for (const auto& root : roots) {
        if (!apply_batch(tree, snapshot ? &live : nullptr, journal)) return {};
        if (tree.root() != root) return {};
    }
    if (!journal.empty() || (snapshot && changes({}, *snapshot) != live)) return {};
    return tree;
}
}
