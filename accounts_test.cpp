#include "accounts.hpp"
#include "allocation.hpp"
#include <fstream>
#include <iostream>
#include <random>
#include <sstream>
#include <thread>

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

// An account as a plain copy of all its slots, to compare with.
struct Plain {
    uint64_t nonce{};
    bool code{};
    std::map<Hash, Hash> slots;
};
using State = std::map<Address, Plain>;

static StateTree::Batch wanted_changes(const State& before, const State& after) {
    auto whole = [](const State& state) {
        Accounts all;
        for (const auto& [address, one] : state) {
            auto& account = all[address];
            account.nonce = one.nonce;
            if (one.code) account.code = {1};
            for (const auto& [slot, value] : one.slots) account.storage[slot] = value;
        }
        return all;
    };
    return changes(whole(before), whole(after));
}

// Forks hold the slots that they write and read the others below.
static bool test_forks() {
    const Address big{1}, fresh{2}, gone{3};
    Accounts base;
    base[big].nonce = base[gone].nonce = 1;
    for (unsigned i = 0; i < 1000; ++i) base[big].storage[Hash{static_cast<unsigned char>(i), static_cast<unsigned char>(i >> 8)}] = Hash{1};
    auto at = [](const Accounts& state, const Address& address, const Hash& slot) { return &state.at(address).storage.get(slot); };
    auto fork = base.fork();
    fork[big].storage[Hash{5}] = Hash{9};
    fork[big].storage.erase(Hash{6});
    fork[big].storage[Hash{7}] = {};
    const auto copy = fork; // As each execution and each kept block makes one.
    for (const auto* one : {&std::as_const(fork), &copy}) {
        if (at(*one, big, Hash{8}) != at(base, big, Hash{8})) return false; // The same place, so not copied.
        if (*at(*one, big, Hash{5}) != Hash{9} || *at(*one, big, Hash{6}) != Hash{} || *at(*one, big, Hash{7}) != Hash{} ||
            one->at(big).storage.contains(Hash{6}) || one->at(big).storage.size() != 998 || changes(base, *one).size() != 4) return false;
    }
    if (*at(base, big, Hash{5}) != Hash{1} || *at(base, big, Hash{6}) != Hash{1}) return false;
    size_t seen = 0;
    bool sorted = true;
    Hash last{};
    copy.at(big).storage.each([&](const Hash& slot, const Hash& value) {
        sorted = sorted && (!seen++ || last < slot) && value != Hash{};
        last = slot;
    });
    if (seen != 998 || !sorted) return false;
    const auto old = undo(base, copy);
    if (old.size() != 1 || old.at(big).storage.size() != 3 || old.at(big).storage.at(Hash{6}) != Hash{1}) return false;
    if (changes({}, copy) != changes({}, [&] { auto whole = base; Accounts(copy).commit_to(whole); return whole; }())) return false;
    { // A list of changes outlives the state that they were made on.
        auto state = std::make_unique<Accounts>(base);
        auto first = state->fork(), second = state->fork();
        first[big].storage[Hash{5}] = Hash{3};
        second[big].storage[Hash{6}] = Hash{4};
        second[big].storage.erase(Hash{7});
        Accounts list, saved = *state;
        state.reset();
        first.commit_to(list);
        second.commit_to(list);
        list.commit_to(saved);
        if (*at(saved, big, Hash{5}) != Hash{3} || *at(saved, big, Hash{6}) != Hash{4} || saved.at(big).storage.size() != 999) return false;
    }
    // Destroyed and made again: nothing of before shows.
    fork[big] = {};
    if (*at(fork, big, Hash{8}) != Hash{} || !fork.at(big).storage.empty() || changes(base, fork).size() != 1001) return false;
    fork[big].nonce = 1;
    fork[big].storage[Hash{8}] = Hash{2};
    const auto again = fork;
    if (*at(again, big, Hash{5}) != Hash{} || again.at(big).storage.size() != 1 || changes(base, again).size() != 1001 ||
        undo(base, again).at(big).storage.size() != 1000) return false;
    const auto* kept = at(base, big, Hash{9});
    auto one = copy;
    one.commit_to(base);
    if (at(base, big, Hash{9}) != kept || base.at(big).storage.size() != 998 || *at(base, big, Hash{5}) != Hash{9}) return false;
    if (!changes(base, copy).empty() || !undo(base, copy).empty()) return false; // The committed fork still tells the same.

    // Blocks at random on a confirmed state, against plain copies: a fork of each block goes on from the one before, side
    // blocks are dropped, and the oldest one is committed while the next ones stand. A list of changes is kept apart.
    // The confirmed state is also kept with someone reading it now and then, as a save does, and with an index above it,
    // which is one block ahead or some behind.
    std::mt19937 random(1);
    unsigned half = 0, shared = 0, behind = 0; // Times that only a part had moved down, and those of the index.
    for (int round = 0; round < 40; ++round) {
        Accounts state, saved;
        State plain;
        const std::array<Address, 8> all{big, fresh, gone, Address{4}, Address{5}, Address{6}, Address{7}, Address{8}};
        for (const auto& address : {big, gone}) {
            plain[address].nonce = state[address].nonce = 1;
            for (unsigned char i = 0; i < 12; ++i) plain[address].slots[Hash{i}] = state[address].storage[Hash{i}] = Hash{1, i};
        }
        saved = state;
        ConfirmedAccounts confirmed(state);
        std::shared_ptr<const Accounts> reader;
        Accounts changed, read;
        struct Block { Accounts after; State plain; };
        // Each block that the index still has to take, with its changes against the state before it.
        struct Index { ConfirmedAccounts::Below below; Accounts all; std::vector<Address> last; State plain; } index;
        index.below = confirmed.below();
        index.all = confirmed.above();
        index.plain = plain;
        std::vector<State> todo;
        auto follow = [&] {
            const auto& next = todo.front();
            auto after = index.all.fork();
            index.last.clear();
            for (const auto& address : all) {
                const auto was = std::as_const(index.plain).find(address), now = next.find(address);
                if (now == next.end() || (was != index.plain.end() && was->second.nonce == now->second.nonce &&
                                          was->second.code == now->second.code && was->second.slots == now->second.slots)) continue;
                index.last.push_back(address);
                auto& account = after[address];
                if (!now->second.nonce) account = {};
                else if (was != index.plain.end())
                    for (const auto& [slot, value] : was->second.slots) if (!now->second.slots.contains(slot)) account.storage.erase(slot);
                account.nonce = now->second.nonce;
                account.code = now->second.code ? Code{1} : Code{};
                for (const auto& [slot, value] : now->second.slots) if (account.storage.get(slot) != value) account.storage[slot] = value;
            }
            after.commit_to(index.all);
            index.plain = next;
            todo.erase(todo.begin());
        };
        std::vector<Block> open;
        for (int step = 0; step < 60; ++step) {
            auto execute = [&] {
                const Block start = open.empty() ? Block{state.fork(), plain} : open.back();
                auto next = start;
                for (auto n = random() % 6; n; --n) {
                    const auto& address = all[random() % all.size()];
                    const Hash slot{static_cast<unsigned char>(random() % 14)}, value{static_cast<unsigned char>(random() % 3)};
                    if (random() % 8 == 0) {
                        next.after[address] = {};
                        next.plain[address] = {};
                    } else if (random() % 8 == 0) next.after.contains(address); // Only looked at.
                    else {
                        auto& account = next.after[address];
                        account.nonce = ++next.plain[address].nonce;
                        account.code = {1};
                        next.plain[address].code = true;
                        if (value == Hash{} && random() % 2) account.storage.erase(slot);
                        else account.storage[slot] = value;
                        next.plain[address].slots[slot] = value;
                    }
                }
                return std::pair{start, next};
            };
            auto [start, next] = execute();
            if (changes(start.after, next.after) != wanted_changes(start.plain, next.plain)) return false;
            if (changes(state, next.after) != wanted_changes(plain, next.plain)) return false;
            // The undo data gives the state before, of a whole state and so of the next ones.
            {
                auto whole = state;
                auto after = next.after;
                const auto undone = undo(whole, after);
                after.commit_to(whole);
                const auto past = whole.before({&undone});
                for (const auto& address : all) past.contains(address);
                if (!changes(state, past).empty()) return false;
            }
            if (random() % 4 == 0) continue; // A side block.
            open.push_back(std::move(next));
            if (open.size() < 3) continue;
            {
                // The same block on forks of the confirmed state, and the next ones on top of it.
                auto one = confirmed.fork();
                for (const auto& [address, before] : undo(state, open.front().after)) {
                    const auto& now = open.front().after.at(address);
                    auto& account = one[address];
                    if (now.storage.written()) for (const auto& [slot, value] : *now.storage.written()) {
                        if (value == Hash{} && random() % 2) account.storage.erase(slot);
                        else account.storage[slot] = value;
                    } else account.storage = now.storage;
                    account.nonce = now.nonce;
                    account.code = now.code;
                }
                if (changes(confirmed.fork(), one) != wanted_changes(plain, open.front().plain)) return false;
                todo.push_back(open.front().plain);
                while (!todo.empty() && random() % 4) follow();
                bool level = todo.empty();
                if (level && random() % 4 == 0) { // One block ahead, and the next commit may bring more than that block.
                    confirmed.settle(1);
                    one = confirmed.fork().adopt(std::move(one));
                    if (!confirmed.waiting()) confirmed.shrink(index.below, index.all, &index.last);
                    level = false;
                }
                confirmed.commit(one, 1, level);
                behind += !level;
                if (level && !confirmed.waiting()) {
                    confirmed.shrink(index.below, index.all);
                    shared += !index.all.size();
                }
                auto seen = *index.below, above = index.all;
                above.commit_to(seen);
                if (changes({}, seen) != wanted_changes({}, index.plain)) return false;
                half += confirmed.waiting() && !reader;
                if (const auto whole = confirmed.copy(); changes(whole, {}) != wanted_changes(open.front().plain, {})) return false;
                const auto view = confirmed.fork();
                for (const auto& address : all) {
                    const auto it = open.front().plain.find(address);
                    const Plain want = it == open.front().plain.end() ? Plain{} : it->second;
                    const auto found = view.find(address);
                    std::map<Hash, Hash> slots;
                    if (found != view.end()) found->second.storage.each([&](const Hash& slot, const Hash& value) { slots.emplace(slot, value); });
                    auto wanted = want.slots;
                    std::erase_if(wanted, [](const auto& slot) { return slot.second == Hash{}; });
                    if (slots != wanted || (found != view.end() ? found->second.nonce : 0) != want.nonce ||
                        (found != view.end() && found->second.storage.empty() != wanted.empty())) return false;
                }
                if (reader && !changes(read, *reader).empty()) return false; // Nobody changes what is read.
                if (reader && random() % 6 == 0) reader.reset();
                else if (!reader && random() % 3 == 0 && (reader = confirmed.lend())) read = *reader;
            }
            auto first = open.front().after;
            auto noted = first;
            noted.commit_to(changed);
            first.commit_to(state);
            plain = open.front().plain;
            open.erase(open.begin());
            if (!wanted_changes(plain, {}).empty() && changes(state, {}) != wanted_changes(plain, {})) return false;
            for (const auto& later : open) if (changes(state, later.after) != wanted_changes(plain, later.plain)) return false;
            if (random() % 5 == 0) { // A save begins.
                changed.commit_to(saved);
                changed = {};
                if (!changes(state, saved).empty() || !changes(saved, state).empty()) return false;
            }
        }
    }
    return half > 20 && shared > 20 && behind > 20;
}

// A reader on another thread, as a save is: nothing may change what it reads, before its last look and its end.
static bool test_reader() {
    ConfirmedAccounts confirmed;
    auto block = [&](uint64_t nonce) {
        auto one = confirmed.fork();
        for (unsigned char i = 0; i < 20; ++i) {
            one[Address{i}].nonce = nonce;
            one[Address{i}].storage[Hash{1}] = Hash{static_cast<unsigned char>(nonce)};
        }
        confirmed.commit(one, 1);
    };
    block(1);
    for (uint64_t nonce = 2; nonce < 200; ++nonce) {
        auto reader = confirmed.lend();
        if (!reader) return false;
        bool same = true;
        std::jthread thread([&, reader = std::move(reader)]() mutable {
            for (const auto& [address, account] : *reader)
                same = same && account.nonce == nonce - 1 && account.storage.get(Hash{1})[0] == static_cast<unsigned char>(nonce - 1);
            reader.reset();
        });
        do block(nonce); while (confirmed.waiting()); // Goes on without a join, so only the end of the reader orders them.
        thread.join();
        if (!same) return false;
    }
    return true;
}

int main(int argc, char** argv) {
    if (argc != 2) return 1;
    std::string dir(argv[1]);
    std::ifstream genesis(dir + "/genesis/state.json"), vectors(dir + "/profile-state.txt");
    auto accounts = read_accounts(boost::json::parse(genesis).at("alloc").as_object());
    if (!accounts || !changes(*accounts, *accounts).empty()) return 1;

    Accounts before;
    StateTree tree(true);
    std::string root;
    int count = 0;
    auto verify = [&] {
        auto snapshot = write_accounts(*accounts);
        auto decoded = read_accounts(boost::json::parse(boost::json::serialize(snapshot)).as_object());
        if (!decoded || changes({}, *decoded) != changes({}, *accounts)) return false;
        auto batch = changes(before, *accounts);
        tree.apply(batch);
        before = *accounts;
        ++count;
        if (tree.root() != fixed<32>(root)) return false;
        if (count == 4) {
            auto restored = StateTree::restore(tree.snapshot(), changes({}, *accounts));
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
    if (!verify() || count != 8) return 1;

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
    if (merged.at({}).nonce != 2 || merged.at(Address{1}).balance != 3 || merged.at({}).storage.get({}) != Hash{1}) return 1;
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
    if (!test_forks() || !test_reader()) {
        std::cerr << "forks and their slots\n";
        return 1;
    }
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
