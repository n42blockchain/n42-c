#include "void_views.hpp"
#include "checkpoint.hpp"
#include <boost/algorithm/hex.hpp>
#include <charconv>
#include <fstream>
#include <iostream>
#include <algorithm>

namespace n42 {
static std::string hex_hash(const codec::Hash& hash) {
    std::string out = "0x";
    boost::algorithm::hex_lower(hash.begin(), hash.end(), std::back_inserter(out));
    return out;
}

std::optional<VoidViews> VoidViews::parse(std::string_view text) {
    auto part = [&] {
        auto field = text.substr(0, text.find(':'));
        text.remove_prefix(field.size());
        if (!text.empty()) text.remove_prefix(1);
        return field;
    };
    auto positive = [](std::string_view s, uint64_t& out) {
        if (s.empty() || s.front() == '0') return false;
        auto end = s.data() + s.size();
        auto [p, error] = std::from_chars(s.data(), end, out);
        return p == end && error == std::errc{};
    };
    VoidViews v{};
    if (!positive(part(), v.number)) return {};
    auto hash = part();
    if (hash.size() != 66 || !positive(part(), v.after) || !positive(text, v.through) ||
        v.after >= v.through || v.through == UINT64_MAX) return {};
    try {
        std::ranges::copy(codec::unhex(hash), v.hash.begin());
    } catch (const std::invalid_argument&) { return {}; }
    if (v.hash == codec::Hash{}) return {};
    return v;
}

std::string VoidViews::value() const {
    return std::to_string(number) + ":" + hex_hash(hash) + ":" + std::to_string(after) + ":" + std::to_string(through);
}

bool VoidViews::refuse(uint64_t view) const {
    ++refused;
    auto now = std::chrono::steady_clock::now();
    if (live && now >= next_report) {
        std::cerr << "void views: refused " << refused << " messages or blocks, last view " << view << '\n';
        next_report = now + std::chrono::minutes(1);
    }
    return true;
}

bool VoidViews::accepts(const Header& h) const {
    if (h.hash == hash && h.view > after) wrong = true;
    if ((h.number == number && h.hash != hash) ||
        (h.number > number && h.number - 1 == number && h.parent != hash) || contains(h.view)) {
        refuse(h.view);
        return false;
    }
    if (h.qc && contains(h.qc->view)) {
        refuse(h.qc->view);
        return false;
    }
    return !wrong;
}

bool VoidViews::accepts(const Certificate& commit) const {
    if (commit.block == hash && commit.view != after) wrong = true;
    if (commit.block == hash && commit.view == after) certified = true;
    return !wrong && !contains(commit.view);
}

static std::string file_text(const VoidViews& range) {
    auto text = range.value();
    auto digest = codec::keccak({reinterpret_cast<const unsigned char*>(text.data()), text.size()});
    return text + "\n" + hex_hash(digest) + "\n";
}

bool load_void_views(const std::filesystem::path& dir, std::optional<std::string_view> flag) {
    void_views = flag ? VoidViews::parse(*flag) : std::nullopt;
    if (flag && !void_views) return false;
    auto path = dir / "void-views";
    if (dir.empty() || !std::filesystem::exists(path)) return true;
    std::ifstream in(path, std::ios::binary);
    std::string line;
    if (!std::getline(in, line)) return false;
    auto held = VoidViews::parse(line);
    if (!held || (void_views && void_views->value() != line)) return false;
    std::string rest(std::istreambuf_iterator<char>{in}, {});
    if (in.bad() || line + "\n" + rest != file_text(*held)) return false;
    void_views = held;
    return true;
}

bool save_void_views(const std::filesystem::path& dir) {
    if (!void_views) return true;
    void_views->live = true;
    if (!void_views->certified) std::cerr << "void views: head " << void_views->number << " is not here yet\n";
    if (dir.empty()) return true;
    auto path = dir / "void-views";
    if (std::filesystem::exists(path)) return true;
    return save_headers(path, file_text(*void_views)) == PublishResult::synced;
}
}
