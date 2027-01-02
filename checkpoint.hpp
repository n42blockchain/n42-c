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
    // The tree of the last save. The next one brings it up to date instead of copying the whole tree.
    struct Kept {
        StateTree tree;
        bool good{};
    };
    std::future<Kept> running{};
    Kept kept{};
    std::future<void> freeing{};

    // Once a save has ended, the tree takes over the short list that it left, and the long one goes. False while it runs,
    // and while the long list of the save before goes. An undo of the tree from before is void after it.
    bool collect(StateTree& tree);
    // False while another one runs. The save reads the accounts themselves, so they must not change before it ends.
    bool begin(const std::filesystem::path& path, uint64_t height, std::shared_ptr<const Accounts> accounts, StateTree& tree);
};
// The caller must match the resulting state root to the certified header at height. Throws at the old form with batches.
std::optional<Checkpoint> read_validator_state(const std::filesystem::path& path, uint64_t& height);
}
