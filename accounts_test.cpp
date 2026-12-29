#include "accounts.hpp"
#include "journal.hpp"
#include "allocation.hpp"
#include <latch>
#include <thread>
#include <fstream>
#include <iostream>
#include <sstream>

using namespace n42;
using namespace n42::codec;

template<size_t N>
static std::array<unsigned char, N> fixed(const std::string& text) {
    auto bytes = unhex("0x" + text);
    if (bytes.size() != N) throw std::invalid_argument("invalid fixture length");
    std::array<unsigned char, N> result;
    std::ranges::copy(bytes, result.begin());
    return result;
}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::string dir(argv[1]);
    std::ifstream genesis(dir + "/genesis/state.json"), vectors(dir + "/profile-state.txt");
    auto accounts = read_accounts(boost::json::parse(genesis).at("alloc").as_object());
    if (!accounts || !changes(*accounts, *accounts).empty()) return 1;

    // Compare the ordered batch with independent map updates across twig and RLP boundaries.
    {
        Accounts before;
        StateTree flat, mapped;
        for (size_t n : {127, 128, 129, 255, 256, 257, 2047, 2048, 2049, 8193, 0}) {
            Accounts after;
            for (size_t i = 0; i < n; ++i) {
                Address address;
                std::copy_n(keccak(rlp(i)).begin(), address.size(), address.begin());
                auto& a = after[address];
                if (i % 31 == 0) a.storage[{}] = keccak(rlp(n));
                a.balance = i + n;
            }
            auto ordered = ordered_changes(before, after, 4);
            auto batch = changes(before, after);
            auto it = batch.begin();
            for (const auto& part : ordered) for (const auto& [key, value] : part) {
                if (it == batch.end() || it->first != key || it->second != value) return 1;
                ++it;
            }
            if (it != batch.end()) return 1;
            flat.apply_ordered(ordered, 4);
            mapped.apply(batch);
            if (flat.root() != mapped.root() || flat.slots() != mapped.slots()) return 1;
            before = std::move(after);
        }
    }

    {
        // The map in parts against the plain one, with keys that share a part and with empty parts.
        SplitMap<Address, int> split;
        std::map<Address, int> plain;
        auto same = [&] {
            const auto& fixed = split;
            return split.size() == plain.size() && split.empty() == plain.empty() && std::ranges::equal(fixed, plain);
        };
        if (!same()) return 1;
        for (size_t i = 0; i < 3000; ++i) {
            Address key{};
            std::copy_n(keccak(rlp(i % 1100)).begin(), 2, key.begin());
            key[0] &= i % 2 ? 0xff : 0x07;
            if (split.contains(key) != plain.contains(key) || (split.find(key) == split.end()) != !plain.contains(key)) return 1;
            if (i % 3 == 0) {
                if (split.erase(key) != plain.erase(key)) return 1;
            } else if (split.try_emplace(key, i).second != plain.try_emplace(key, i).second ||
                       split.insert_or_assign(key, i + 1).first->second != (plain[key] = i + 1)) return 1;
            if (i % 50 == 0 && !same()) return 1;
        }
        auto moved = std::exchange(split, {});
        if (!split.empty() || split.begin() != split.end() || !std::ranges::equal(std::as_const(moved), plain)) return 1;
        // Two undecided blocks with old, new and removed accounts, written by one thread and by several.
        Accounts base;
        StateTree saved(true);
        auto address = [](size_t i) {
            Address out;
            std::copy_n(keccak(rlp(i)).begin(), out.size(), out.begin());
            return out;
        };
        for (size_t i = 0; i < 6000; ++i) base[address(i)].balance = i + 1;
        saved.apply(changes({}, base));
        auto first = base.fork();
        std::vector<Address> wanted;
        for (size_t i = 0; i < 9000; ++i) wanted.push_back(address(i * 7 % 7000));
        const auto places = first.load(wanted, 4);
        for (size_t i = 0; i < wanted.size(); ++i) {
            if (!places[i] != !base.contains(wanted[i]) || (places[i] && places[i] != &first.find(wanted[i])->second)) return 1;
            if (places[i]) places[i]->nonce++;
        }
        for (size_t i = 6000; i < 6500; ++i) first[address(i)].balance = 1;
        auto tree = saved.fork();
        tree.apply_ordered(ordered_changes(base, first, 4), 4);
        first.freeze();
        tree.freeze();
        auto second = first;
        auto next = tree;
        for (size_t i = 0; i < 300; ++i) second[address(i * 11)] = {};
        next.apply_ordered(ordered_changes(first, second, 4), 4);
        second.freeze();
        next.freeze();
        Accounts merged[2]{base, base};
        StateTree trees[2]{saved, saved};
        for (unsigned i = 0; i < 2; ++i) {
            auto accounts = second;
            auto top = next;
            accounts.commit_to(merged[i], i ? 4 : 1);
            top.commit_to(trees[i], i ? 4 : 1);
            merged[i].drop_empty();
            if (trees[i].root() != next.root() || trees[i].live() != merged[i].size()) return 1;
            const auto again = StateTree::restore(trees[i].snapshot(), changes({}, merged[i]));
            if (!again || again->root() != next.root()) return 1;
        }
        if (!changes(merged[0], merged[1]).empty()) return 1;
        // The base takes over both blocks while a third one runs above them. Both ways end the same.
        auto run = [&](Accounts& accounts, StateTree& state) {
            const auto parent = accounts;
            accounts.load(wanted, 4);
            for (size_t i = 0; i < 9000; i += 3) accounts[address(i)].nonce += i;
            for (size_t i = 0; i < 400; ++i) accounts[address(i * 13)] = {};
            state.apply_ordered(ordered_changes(parent, accounts, 4), 4);
        };
        auto third = second;
        auto top = next;
        if (!third.covers(second) || !top.covers(next) || !third.covers(first) || first.covers(second) || tree.covers(next)) return 1;
        run(third, top);
        for (unsigned round = 0; round < 8; ++round) {
            auto accounts = base;
            auto slots = saved;
            std::array<Accounts, 2> blocks{accounts.fork(), {}};
            std::array<StateTree, 2> trees{slots.fork(), {}};
            for (unsigned i = 0; i < 2; ++i) {
                if (i) {
                    blocks[1] = blocks[0];
                    trees[1] = trees[0];
                }
                const auto parent = blocks[i];
                blocks[i].load(wanted, 4);
                for (size_t n = i; n < 7000; n += 2 + i) blocks[i][address(n)].balance += n;
                if (i) for (size_t n = 0; n < 300; ++n) blocks[i][address(n * 11)] = {};
                trees[i].apply_ordered(ordered_changes(parent, blocks[i], 4), 4);
                blocks[i].freeze();
                trees[i].freeze();
            }
            auto after = blocks[1], alone = blocks[1];
            auto after_tree = trees[1], alone_tree = trees[1];
            run(alone, alone_tree);
            {
                // In every other round the trees alone, so that no lock of the accounts puts them in an order.
                const auto leaves = ordered_changes(blocks[1], alone, 4);
                std::latch both(2);
                std::jthread running([&] {
                    both.arrive_and_wait();
                    if (round % 2) after_tree.apply_ordered(leaves, 4);
                    else run(after, after_tree);
                });
                both.arrive_and_wait();
                for (unsigned i = 0; i < 2; ++i) {
                    trees[i].commit_to(slots, 2, true);
                    if (round % 2 == 0) blocks[i].commit_to(accounts, 2, true);
                }
                if (round % 2) {
                    running.join();
                    after = alone;
                    for (auto& block : blocks) block.commit_to(accounts, 2, true);
                }
            }
            auto old = std::pair(accounts.cut(), slots.cut());
            if (!old.first || !old.second) return 1;
            // They have no other owner, and they can go while others read what is left.
            const std::weak_ptr accounts_gone = old.first, slots_gone = old.second;
            if (accounts_gone.use_count() != 1 || slots_gone.use_count() != 1 || accounts.cut() || slots.cut()) return 1;
            std::thread freeing([&] { old = {}; });
            const bool same = after_tree.root() == alone_tree.root() && changes(after, alone).empty();
            freeing.join();
            if (!same || !accounts_gone.expired() || !slots_gone.expired()) return 1;
            after.freeze();
            after_tree.freeze();
            after.commit_to(accounts, 4);
            after_tree.commit_to(slots, 4);
            accounts.drop_empty();
            const auto again = StateTree::restore(slots.snapshot(), changes({}, accounts));
            if (!again || again->root() != alone_tree.root()) return 1;
        }
    }

    Accounts before;
    StateTree tree;
    std::string root;
    int count = 0;
    Data journal;
    std::vector<Hash> roots;
    auto verify = [&] {
        auto snapshot = write_accounts(*accounts);
        auto decoded = read_accounts(boost::json::parse(boost::json::serialize(snapshot)).as_object());
        if (!decoded || changes({}, *decoded) != changes({}, *accounts)) return false;
        auto batch = changes(before, *accounts);
        append(journal, encode_batch(batch));
        roots.push_back(fixed<32>(root));
        tree.apply(batch);
        before = *accounts;
        ++count;
        if (tree.root() != roots.back()) return false;
        if (count == 4) {
            auto restored = restore_tree(journal, roots);
            if (!restored) return false;
            tree = std::move(*restored);
        }
        return true;
    };
    for (std::string line; std::getline(vectors, line);) {
        std::istringstream row(line);
        std::string kind, hash, value, address;
        if (!(row >> kind >> hash)) return 1;
        if (kind == "genesis" || kind == "block") {
            if (!root.empty() && !verify()) return 1;
            root = hash;
            continue;
        }
        if (!(row >> value >> address)) return 1;
        auto& account = (*accounts)[fixed<20>(address)];
        if (kind == "slot") {
            std::string slot;
            if (!(row >> slot)) return 1;
            account.storage[fixed<32>(slot)] = value == "-" ? Hash{} : fixed<32>(value);
        } else {
            std::string balance, code_hash;
            if (!(row >> account.nonce >> balance >> code_hash)) return 1;
            account.balance = quantity(boost::json::value(balance));
            // Runtime code returned by V3's contract-create transaction.
            if (address == "9ed59aadb0db1cb60a51b2b49af7e8aef24b9e5e")
                account.code = unhex("0x6020356000355500");
            if (keccak(account.code) != fixed<32>(code_hash)) return 1;
        }
    }
    if (!verify() || count != 8 || !restore_tree(journal, roots)) return 1;

    Accounts old;
    old[{}].nonce = 1;
    old[{}].storage[{}] = Hash{1};
    auto touched = old.fork();
    auto staged = touched;
    staged[{}].nonce++;
    staged[Address{1}].balance = 3;
    if (old.at({}).nonce != 1 || old.contains(Address{1}) || changes(touched, staged).size() != 2) return 1;
    auto merged = old;
    staged.commit_to(merged);
    if (merged.at({}).nonce != 2 || merged.at(Address{1}).balance != 3 || merged.at({}).storage != old.at({}).storage) return 1;
    // Undone changes give the state before them, for an account of its own block and for one that was new.
    {
        const auto first = undo(old, staged);
        auto later = merged;
        later[{}].storage[{}] = Hash{7};
        later[Address{2}].code = {1};
        const auto second = undo(merged, later);
        for (const auto& [undone, wanted] : {std::pair{std::vector{&second, &first}, &old}, {std::vector{&second}, &merged}}) {
            const auto past = later.before(undone);
            for (unsigned char i = 0; i < 4; ++i) past.contains(Address{i}); // Loads what it asks for.
            if (!changes(*wanted, past).empty()) return 1;
        }
        if (first.size() != 2 || second.size() != 2 || !undo(later, later).empty() || undo(old, {}).size() != 1) return 1;
        // The accounts that a fork has not loaded stay out of it.
        auto fork = later.fork();
        fork[Address{2}].nonce = 5;
        if (undo(later, fork).size() != 1 || fork.size() != 1) return 1;
    }
    // Each undecided block has a layer of its own and reads through to those before it.
    {
        const Address one{1}, two{2}, three{3}, four{4}, gone{5};
        Accounts base{{one, {1, 10, {}, {}}}, {two, {1, 20, {}, {}}}, {three, {1, 30, {}, {}}}, {four, {1, 40, {}, {}}}, {gone, {0, 50, {}, {}}}};
        base[four].storage[{}] = Hash{4};
        auto flat = base; // The same blocks in one map.
        auto grandparent = base.fork();
        for (auto* a : {&grandparent, &flat}) {
            (*a)[one].balance = 11;
            (*a)[three].balance = 31;
            (*a)[gone].balance = 0;
        }
        grandparent.freeze();
        const auto after_grandparent = flat;
        auto parent = grandparent;
        if (parent.size() || !parent.at(gone).empty()) return 1; // Deleted, though the base still has it.
        for (auto* a : {&parent, &flat}) {
            (*a)[two].balance = 21;
            (*a)[three].balance = 32;
            (*a)[four].storage[{}] = Hash{5};
            (*a)[gone] = {7, 70, {}, {}}; // Made again.
        }
        // Only its own changes count against its parent, all of them against the base.
        if (changes(grandparent, parent) != changes(after_grandparent, flat) || undo(grandparent, parent).size() != 4 ||
            changes(base.fork(), parent) != changes(base, flat) || undo(base, parent).size() != 5) return 1;
        parent.freeze();
        auto child = parent, sibling = parent;
        if (child.at(one).balance != 11 || child.at(two).balance != 21 || child.at(three).balance != 32 ||
            child.at(four).storage.at({}) != Hash{5} || child.at(gone).nonce != 7 || child.peek(Address{6})) return 1;
        sibling[one].balance = 99;
        sibling[Address{6}].balance = 1;
        sibling.freeze();
        // Loading ahead gives what the lookups give, and changes nothing that is there.
        auto loaded = parent;
        loaded[two].balance = 5;
        auto places = loaded.load({three, Address{6}, two, one, three, gone}, 4);
        if (places != std::vector<Account*>{&loaded.at(three), nullptr, &loaded.at(two), &loaded.at(one),
                                            &loaded.at(three), &loaded.at(gone)}) return 1;
        if (loaded.size() != 4 || loaded.at(two).balance != 5 || loaded.at(three).balance != 32 || loaded.at(gone).nonce != 7 ||
            loaded.contains(Address{6})) return 1;
        sibling = {}; // The dropped block leaves nothing in its parent, the child or the base.
        const auto same = [&](const Accounts& a, const Accounts& b) {
            for (unsigned char i = 1; i < 7; ++i) {
                const auto *x = a.peek(Address{i}), *y = b.peek(Address{i});
                if (!x != !y || (x && (x->nonce != y->nonce || x->balance != y->balance || x->storage != y->storage))) return false;
            }
            return true;
        };
        if (!same(parent, flat) || base.at(one).balance != 10 || base.contains(Address{6})) return 1;
        // Decided one after another, while the later ones still read through them.
        grandparent.commit_to(base);
        if (!same(base, after_grandparent) || !same(parent, flat) || parent.touched({}).size() != 4) return 1;
        child = parent;
        child[two].balance = 22;
        auto last = flat;
        last[two].balance = 22;
        child.freeze();
        parent.commit_to(base);
        if (!same(base, flat) || !same(child, last) || child.touched({}).size() != 1) return 1;
        child.commit_to(base);
        if (!same(base, last) || !same(child, last)) return 1;
        // Several at once, and into a map that is not their base.
        auto other = base;
        auto a = base.fork();
        a[one].balance = 12;
        a[two].balance = 23;
        a.freeze();
        auto b = a;
        b[one].balance = 13;
        b.freeze();
        auto copy = b;
        copy.commit_to(other);
        if (other.at(one).balance != 13 || other.at(two).balance != 23 || base.at(one).balance != 11 || b.touched({}).size() != 2) return 1;
        b.commit_to(base);
        if (!same(base, other) || !b.touched({}).empty()) return 1;
    }
    auto cleared = old;
    cleared[{}].storage.clear();
    if (changes(old, cleared).size() != 2) return 1;
    auto deleted = changes(old, {});
    if (deleted.size() != 2 || deleted.at(StateTree::key(Address{})) ||
        deleted.at(StateTree::key(Data(52)))) return 1;
    if (changes(old, Accounts{{{}, Account{}}}) != deleted) return 1;
    cleared[{}].storage[{}] = {};
    if (!changes(cleared, Accounts{{{}, Account{1, {}, {}, {}}}}).empty()) return 1;
    // The hash follows the code, also of a moved one.
    Code code{1, 2}, copy = code;
    const auto first = code.hash();
    if (first != keccak(Data{1, 2}) || copy != code || Code{}.hash() != keccak({}) || Code(Data{}) != Code{}) return 1;
    code = Data{3};
    if (code.hash() != keccak(Data{3}) || code == copy || copy.hash() != first) return 1;
    const Code taken = std::move(copy);
    if (taken.hash() != first || copy.hash() != keccak(copy)) return 1;
    Accounts edge;
    auto& a = edge[{}];
    a.nonce = UINT64_MAX;
    a.balance = std::numeric_limits<Fee>::max();
    a.code = {0, 255, 0};
    a.storage[{}] = Hash{1};
    a.storage[Hash{1}] = {};
    edge[Address{1}].storage[{}] = Hash{1}; // Empty accounts discard even stale storage.
    auto snapshot = write_accounts(edge);
    auto decoded = read_accounts(snapshot);
    if (snapshot.size() != 1 || !decoded || changes({}, *decoded) != changes({}, edge)) return 1;
    std::cout << count << " account state roots and JSON snapshots\n";
}
