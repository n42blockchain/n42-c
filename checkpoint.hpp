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
bool save_checkpoint(const std::filesystem::path& path, codec::Bytes journal,
                     std::span<const codec::Hash> roots, const Accounts& accounts);
std::optional<Checkpoint> load_checkpoint(const std::filesystem::path& path,
                                          std::span<const codec::Hash> roots);
}
