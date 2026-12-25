#include "checkpoint.hpp"
#include <csignal>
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
    if (!fs::is_empty(dir) || !fs::remove(dir)) return 1;
    std::cout << "Verified checkpoint replacement, recovery and truncation rejection\n";
}
