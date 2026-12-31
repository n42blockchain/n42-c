#include "checkpoint.hpp"
#include <boost/json/serialize.hpp>
#include <csignal>
#include <fstream>
#include <sys/resource.h>
#include <sys/wait.h>
#include <iostream>
#include <random>
#include <sstream>
#include <unistd.h>

using namespace n42;
using namespace n42::codec;
namespace fs = std::filesystem;

static std::string text(const fs::path& path) {
    std::ifstream file(path, std::ios::binary);
    std::stringstream all;
    all << file.rdbuf();
    return all.str();
}

// A saver that goes on from its last save writes the same file as one that copies the whole state.
struct Seat {
    fs::path dir;
    Accounts accounts;
    StateTree tree{true};
    std::optional<Accounts> changed;
    StateSaver saver;
    uint64_t height = 1;

    // As the voter does with a certified block.
    void block(const Accounts& after) {
        auto known = accounts.fork();
        for (const auto& [address, account] : after) known.find(address);
        auto staged = known;
        for (const auto& [address, account] : after) staged[address] = account;
        auto next = tree.fork();
        next.apply(changes(known, staged));
        next.commit_to(tree);
        if (!tree.follows()) changed.reset();
        if (changed) for (const auto& [address, account] : std::as_const(staged)) (*changed)[address] = account;
        staged.commit_to(accounts);
        ++height;
        saver.collect(tree);
    }
    // Between the start of the save and its end comes what `beside` does.
    bool save(const fs::path& name = "seat", const std::function<void()>& beside = {}) {
        auto own = tree;
        const auto path = dir / name;
        if (!save_validator_state(dir / "whole", height, accounts, own)) return false;
        const auto expected = text(dir / "whole");
        if (!saver.begin(path, height, accounts, tree, &changed)) return false;
        if (beside) beside();
        saver.running.wait();
        return fs::is_regular_file(path) && text(path) == expected;
    }
};

static Account account(uint64_t nonce, uint64_t slot = 0) {
    Account result;
    result.nonce = nonce;
    result.balance = nonce * 1000;
    if (slot) result.storage[Hash{static_cast<unsigned char>(slot)}] = Hash{static_cast<unsigned char>(nonce), 1};
    return result;
}

#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return false; } } while (false)
static bool saves(const fs::path& dir) {
    Seat seat{dir};
    Accounts many;
    for (int i = 0; i < 3000; ++i) many[{1, static_cast<unsigned char>(i >> 8), static_cast<unsigned char>(i)}] = account(i + 1, i % 200);
    const Address one{1, 0, 7}, other{1, 1, 9};
    seat.block(many);
    CHECK(!seat.changed && seat.save() && seat.changed);
    // A key changes, goes and comes again between two saves, and once more while the second is written.
    for (auto nonce : {5, 0, 6, 0, 7}) seat.block({{one, account(nonce, nonce)}});
    CHECK(seat.save("seat", [&] { for (auto nonce : {8, 0, 9}) seat.block({{one, account(nonce, nonce)}, {other, {}}}); }));
    CHECK(seat.save()); // With what came beside the last one.
    CHECK(seat.save()); // With nothing new.
    // The next block takes over the short list of a save. It doesn't wait for the next save, nor for one that runs.
    for (int i = 0; i < 40; ++i) seat.block({{one, account(i + 10, i + 1)}});
    CHECK(seat.save()); // This one begins with a long list and leaves a short one.
    const auto all = seat.tree.hashes();
    seat.block({{one, account(60, 1)}});
    const auto left = seat.tree.hashes();
    CHECK(left < all - 30 && seat.saver.kept.good && !seat.saver.kept.tree.hashes());
    for (bool good : {true, false}) { // One that fails without its accounts leaves a list all the same.
        std::promise<StateSaver::Kept> held;
        seat.saver.running = held.get_future();
        StateSaver::Kept made{seat.tree.lend(), {}, good};
        (void)made.tree.snapshot();
        for (int i = 0; i < 40; ++i) seat.block({{one, account(i + 70, i + 1)}});
        const auto grown = seat.tree.hashes();
        CHECK(!seat.saver.collect(seat.tree) && grown >= left + 40);
        held.set_value(std::move(made));
        seat.block({{one, account(61, 1)}});
        CHECK(seat.saver.kept.good == good && seat.tree.hashes() <= grown + 1);
        seat.saver.kept.good = false; // It has no accounts to go on from.
        CHECK(seat.save());
    }
    CHECK(seat.save());
    // A state that has changed on another way than by a block must not be saved as if nothing were wrong.
    const auto before = text(dir / "seat");
    auto kept = seat.accounts;
    seat.accounts[one].balance += 1;
    CHECK(seat.saver.begin(dir / "seat", seat.height, seat.accounts, seat.tree, &seat.changed));
    seat.saver.running.wait();
    CHECK(text(dir / "seat") == before); // It has saved what the blocks gave.
    (*seat.changed)[one] = seat.accounts[one];
    CHECK(seat.saver.begin(dir / "seat", seat.height, seat.accounts, seat.tree, &seat.changed));
    seat.saver.running.wait();
    CHECK(text(dir / "seat") == before); // The accounts and the tree part: refused.
    seat.accounts = std::move(kept);
    CHECK(seat.save()); // By a whole copy.
    // A save that fails before its list is up to date, and one that fails at the end.
    seat.block({{other, account(77, 3)}});
    CHECK(!seat.save("none/seat"));
    seat.block({{one, account(78, 4)}});
    CHECK(seat.save());
    fs::create_directory(dir / "taken");
    seat.block({{other, {}}});
    CHECK(!seat.save("taken"));
    seat.block({{one, account(80, 5)}});
    CHECK(seat.save() && seat.save());
    fs::remove(dir / "taken");
    // A block that is taken back: between two saves, beside one, and begun before one and ended after it.
    auto next = seat.accounts;
    next[one] = account(90, 6);
    const auto batch = changes(seat.accounts, next);
    bool back = false;
    auto undo = seat.tree.apply_reversible(batch);
    CHECK(seat.tree.rollback(std::move(undo)) && seat.save());
    CHECK(seat.save("seat", [&] { back = seat.tree.rollback(seat.tree.apply_reversible(batch)); }) && back);
    seat.block({{other, account(91, 2)}});
    CHECK(seat.save());
    seat.saver = {}; // Taking the last list back would void the undo.
    next = seat.accounts;
    next[one] = account(90, 6);
    undo = seat.tree.apply_reversible(changes(seat.accounts, next));
    std::swap(seat.accounts, next);
    CHECK(seat.save("seat", [&] { back = seat.tree.rollback(std::move(undo)); }) && back);
    std::swap(seat.accounts, next);
    seat.block({{other, account(92, 3)}});
    CHECK(seat.save());
    seat.block({{one, account(93)}});
    CHECK(seat.save());
    // A change that comes to the tree without a block.
    next = seat.accounts;
    next[one] = account(94, 7);
    seat.tree.apply(changes(seat.accounts, next));
    seat.accounts = next;
    CHECK(!seat.tree.follows() && seat.save());
    // A restart, then blocks, saves and failures at random. Some have more changes than there are keys.
    std::mt19937 random(42);
    for (int round = 0; round < 60; ++round) {
        if (round % 20 == 0) {
            if (seat.saver.running.valid()) seat.saver.running.wait();
            uint64_t height{};
            bool compact{};
            auto start = read_validator_state(dir / "seat", height, compact);
            CHECK(start && compact && start->tree.root() == seat.tree.root());
            seat.accounts = std::move(start->accounts);
            seat.tree = std::move(start->tree);
            seat.changed.reset();
            seat.saver = {};
        }
        auto some = [&](int blocks, int keys) {
            for (int i = 0; i < blocks; ++i) {
                Accounts batch;
                for (int k = 0; k < keys; ++k) {
                    const auto n = random() % 3000;
                    batch[{1, static_cast<unsigned char>(n >> 8), static_cast<unsigned char>(n)}] = account(random() % 4 ? random() % 1000 : 0, random() % 250);
                }
                seat.block(batch);
            }
        };
        some(random() % 5, round % 10 == 9 ? 3000 : 30);
        if (round % 7 == 3) CHECK(!seat.save("none/seat"));
        CHECK(seat.save("seat", [&] { some(random() % 3, 20); }));
        if (round % 20 == 19) CHECK(seat.save());
    }
    fs::remove(dir / "seat");
    fs::remove(dir / "whole");
    return true;
}

int main() {
    auto dir = fs::temp_directory_path() / ("n42-checkpoint-" + std::to_string(getpid()));
    if (!fs::create_directory(dir)) return 1;
    const auto path = dir / "state";
    Accounts accounts;
    accounts[{}].code = {0x60, 1, 0};
    auto batch = changes({}, accounts);
    StateTree tree;
    tree.apply(batch);
    auto journal = encode_batch(batch);
    std::vector<Hash> roots{tree.root()};
    if (load_checkpoint(path, roots) || !save_checkpoint(path, journal, roots, accounts)) return 1;

    // A rejected replacement or interrupted staging write leaves the first checkpoint readable.
    auto next = accounts;
    next[{}].storage[{}] = Hash{1};
    if (save_checkpoint(path, journal, roots, next)) return 1;

    auto loaded = load_checkpoint(path, roots);
    if (!loaded || loaded->journal != journal || !changes(accounts, loaded->accounts).empty()) return 1;
    batch = changes(loaded->accounts, next);
    loaded->tree.apply(batch);
    roots.push_back(loaded->tree.root());
    append(journal, encode_batch(batch));
    // Force a short write in another process, leaving the reader's file limit intact.
    auto child = fork();
    if (child < 0) return 1;
    if (!child) {
        signal(SIGXFSZ, SIG_IGN);
        rlimit limit{16, 16};
        if (setrlimit(RLIMIT_FSIZE, &limit)) _exit(2);
        _exit(save_checkpoint(path, journal, roots, next) ? 1 : 0);
    }
    int status;
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
    if (!load_checkpoint(path, std::span(roots).first(1))) return 1;
    if (!save_checkpoint(path, journal, roots, next)) return 1;
    auto restored = load_checkpoint(path, roots);
    if (!restored || restored->tree.root() != roots.back() || !changes(next, restored->accounts).empty()) return 1;
    auto wrong = roots;
    wrong.back()[0] ^= 1;
    if (load_checkpoint(path, wrong)) return 1;
    fs::resize_file(path, fs::file_size(path) - 1);
    if (load_checkpoint(path, roots)) return 1;
    if (save_checkpoint(dir, journal, roots, next)) return 1;
    fs::remove(path);
    // A state that is written in several parts gives the same line as one that is written at once.
    Accounts many;
    many[{}].nonce = 0; // Empty accounts first and last are left out.
    many[{0xff}].nonce = 0;
    for (int i = 0; i < 20000; ++i) {
        auto& account = many[{1, static_cast<unsigned char>(i >> 8), static_cast<unsigned char>(i)}];
        account.nonce = i;
        account.balance = i + 1;
        account.storage[{}] = Hash{1};
    }
    StateTree big(true);
    big.apply(changes({}, many));
    for (const auto& state : {many, Accounts{}}) {
        StateTree own(true);
        if (state.size()) own = big;
        if (!save_validator_state(path, 7, state, own)) return 1;
        std::ifstream file(path, std::ios::binary);
        std::string line;
        if (!std::getline(file, line) || line != boost::json::serialize(write_accounts(state))) return 1;
    }
    if (!save_validator_state(path, 7, many, big)) return 1;
    const auto size = fs::file_size(path);
    // A disk that is full in the middle leaves the older file.
    child = fork();
    if (child < 0) return 1;
    if (!child) {
        signal(SIGXFSZ, SIG_IGN);
        rlimit limit{size / 2, size / 2};
        if (setrlimit(RLIMIT_FSIZE, &limit)) _exit(2);
        _exit(save_validator_state(path, 8, many, big) ? 1 : 0);
    }
    if (waitpid(child, &status, 0) != child || !WIFEXITED(status) || WEXITSTATUS(status)) return 1;
    // Nor does a write that throws leave anything: this tree has no list to write.
    StateTree listless;
    const auto files = [] { return std::distance(fs::directory_iterator("/dev/fd"), {}); };
    const auto open = files();
    if (save_validator_state(path, 8, many, listless) || files() != open ||
        std::distance(fs::directory_iterator(dir), {}) != 1) return 1;
    uint64_t height{};
    bool compact{};
    auto saved = read_validator_state(path, height, compact);
    if (!saved || !compact || height != 7 || saved->tree.root() != big.root() || fs::file_size(path) != size) return 1;
    fs::remove(path);
    if (!saves(dir)) return 1;
    if (!fs::is_empty(dir) || !fs::remove(dir)) return 1;
    std::cout << "Verified checkpoint replacement, recovery and truncation rejection\n";
}
