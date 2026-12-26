#pragma once
#include "journal.hpp"
#include <filesystem>
#include <string_view>

namespace n42 {
struct Checkpoint {
    Accounts accounts;
    StateTree tree;
    codec::Data journal;
};

enum class PublishResult { failed, renamed_unsynced, synced };
PublishResult save_headers(const std::filesystem::path& path, std::string_view headers);

// Supply roots from trusted headers, starting with genesis. Use one writer per path.
PublishResult publish_checkpoint(const std::filesystem::path& path, codec::Bytes journal,
                                 std::span<const codec::Hash> roots, const Accounts& accounts);
inline bool save_checkpoint(const std::filesystem::path& path, codec::Bytes journal,
                            std::span<const codec::Hash> roots, const Accounts& accounts) {
    return publish_checkpoint(path, journal, roots, accounts) == PublishResult::synced;
}
bool save_validator_state(const std::filesystem::path& path, uint64_t height, const Accounts& accounts, StateTree& state);
// The caller must match the resulting state root to the certified header at height.
std::optional<Checkpoint> read_validator_state(const std::filesystem::path& path, uint64_t& height, bool& compact);
std::optional<Checkpoint> load_checkpoint(const std::filesystem::path& path,
                                          std::span<const codec::Hash> roots);
}
