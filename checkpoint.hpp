#pragma once
#include "accounts.hpp"
#include <filesystem>
#include <future>
#include <string_view>

namespace n42 {
struct Checkpoint {
    Accounts accounts;
    StateTree tree;
};

#ifdef N42_TEST_FAIL_DIR_SYNC
enum class JournalFault { none, full, file_sync, renamed, dir_sync, synced };
inline JournalFault journal_fault{};
inline unsigned journal_write{};
#endif

enum class PublishResult { failed, renamed_unsynced, synced };
PublishResult save_headers(const std::filesystem::path& path, std::string_view headers);
bool save_validator_state(const std::filesystem::path& path, uint64_t height, const Accounts& accounts, StateTree& state);
// Writes confirmed states beside the voting, one at a time. Its end waits for the one that runs.
struct StateSaver {
    // What the last save held. The next one brings it up to date instead of copying the whole state.
    struct Kept {
        StateTree tree;
        Accounts accounts;
        bool good{};
    };
    std::future<Kept> running{};
    Kept kept{};
    std::future<void> freeing{};

    // Once a save has ended, the tree takes over the short list that it left, and the long one goes. False while it runs.
    // An undo of the tree from before is void after it.
    bool collect(StateTree& tree);
    // False while another one runs. `changed` holds each account that a commit has changed since the last begin(), or
    // nothing if that isn't known. Without the pointer every save copies the whole state and nothing is kept.
    bool begin(const std::filesystem::path& path, uint64_t height, const Accounts& accounts, StateTree& tree,
               std::optional<Accounts>* changed = nullptr);
};
// The caller must match the resulting state root to the certified header at height. Throws at the old form with batches.
std::optional<Checkpoint> read_validator_state(const std::filesystem::path& path, uint64_t& height);
}
