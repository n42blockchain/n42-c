#include "journal.hpp"
#include <iostream>

using namespace n42;
using namespace n42::codec;

int main() {
    StateTree tree;
    Data journal;
    std::vector<Hash> roots;
    auto record = [&](const StateTree::Batch& writes) {
        tree.apply(writes);
        roots.push_back(tree.root());
        append(journal, encode_batch(writes));
    };
    StateTree::Batch initial;
    for (unsigned i = 0; i < 2050; ++i) {
        Hash key{static_cast<unsigned char>(i >> 8), static_cast<unsigned char>(i)};
        initial[key] = rlp(i);
    }
    record(initial);
    record({});
    record({{Hash{}, std::nullopt}, {Hash{1}, Data{}}, {Hash{8}, Data{4}}});
    auto restored = restore_tree(journal, roots);
    if (!restored || restored->live() != tree.live() || restored->slots() != tree.slots()) return 1;
    StateTree::Batch next{{Hash{1}, Data{5}}, {Hash{8}, std::nullopt}};
    restored->apply(next);
    tree.apply(next);
    if (restored->root() != tree.root()) return 1;

    // Duplicate deletions have the same root as one deletion, but violate key order.
    auto deletion = list(rlp(Hash{}));
    auto duplicate = deletion;
    append(duplicate, deletion);
    std::array<Hash, 1> empty{};
    if (restore_tree(list(duplicate), empty) || restore_tree(list(list(rlp(0))), empty)) return 1;
    auto wrong = roots;
    wrong[0][0] ^= 1;
    if (restore_tree(journal, wrong)) return 1;
    auto damaged = journal;
    damaged.back() ^= 1;
    if (restore_tree(damaged, roots)) return 1;
    damaged = journal;
    append(damaged, list({}));
    if (restore_tree(damaged, roots)) return 1;
    journal.pop_back();
    if (restore_tree(journal, roots)) return 1;
    Accounts accounts;
    auto& contract = accounts[{}];
    contract.code = {0x60, 1, 0};
    contract.storage[{}] = Hash{1};
    auto genesis = changes({}, accounts);
    StateTree original;
    original.apply(genesis);
    std::array<Hash, 1> trusted{original.root()};
    auto bytes = encode_batch(genesis);
    if (!restore_tree(bytes, trusted, &accounts)) return 1;
    contract.code = {0x60, 2, 0};
    if (restore_tree(bytes, trusted, &accounts)) return 1;
    contract.code = {0x60, 1, 0};
    contract.storage.clear();
    if (restore_tree(bytes, trusted, &accounts)) return 1;
    std::cout << "Restored three QMDB batches and continued across a twig boundary\n";
}
