#pragma once
#include "header.hpp"
#include "codec.hpp"
#include <filesystem>
#include <chrono>

namespace n42 {
struct VoidViews {
    uint64_t number;
    codec::Hash hash;
    uint64_t after, through;
    mutable bool wrong{};
    mutable bool certified{};
    bool live{};
    mutable uint64_t refused{};
    mutable std::chrono::steady_clock::time_point next_report{};

    static std::optional<VoidViews> parse(std::string_view value);
    std::string value() const;
    bool contains(uint64_t view) const { return after < view && view <= through; }
    bool refuse(uint64_t view) const;
    bool accepts(const Header& h) const;
    bool accepts(const Certificate& commit) const;
};

// One chain per serialized node session. Offline callers default to no range.
inline thread_local std::optional<VoidViews> void_views;
bool load_void_views(const std::filesystem::path& directory, std::optional<std::string_view> flag);
bool save_void_views(const std::filesystem::path& directory);
bool refuses_message(codec::Bytes bare);
}
