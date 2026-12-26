#include "accounts.hpp"
#include "journal.hpp"
#include "allocation.hpp"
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
