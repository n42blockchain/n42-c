#include "checkpoint.hpp"
#include <boost/json/serialize.hpp>
#include <csignal>
#include <fstream>
#include <sys/resource.h>
#include <sys/wait.h>
#include <iostream>
#include <unistd.h>

using namespace n42;
using namespace n42::codec;
namespace fs = std::filesystem;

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
    if (!fs::is_empty(dir) || !fs::remove(dir)) return 1;
    std::cout << "Verified checkpoint replacement, recovery and truncation rejection\n";
}
