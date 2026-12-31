#include "checkpoint.hpp"
#include "json_input.hpp"
#include "voting.hpp"
#include <boost/json/serialize.hpp>
#include <boost/endian/conversion.hpp>
#include <cstdlib>
#include <csignal>
#include <fcntl.h>
#include <fstream>
#include <functional>
#include <unistd.h>
#ifdef __GLIBC__
#include <malloc.h>
#endif

namespace n42 {
namespace fs = std::filesystem;
using namespace codec;

static bool write_all(int fd, Bytes bytes) {
    while (!bytes.empty()) {
#ifdef N42_TEST_FAIL_DIR_SYNC
        if (journal_fault == JournalFault::full && !journal_write) {
            errno = ENOSPC;
            return false;
        }
#endif
        auto n = write(fd, bytes.data(), bytes.size());
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) return false;
        bytes = bytes.subspan(n);
    }
    return true;
}

static bool write_all(int fd, std::string_view text) {
    return write_all(fd, Bytes{reinterpret_cast<const unsigned char*>(text.data()), text.size()});
}

static PublishResult publish(const fs::path& path, const std::function<bool(int)>& text,
                             const std::function<bool(int)>& journal) {
    auto temp = path.string() + ".XXXXXX";
    int dir = open(path.has_parent_path() ? path.parent_path().c_str() : ".", O_RDONLY | O_DIRECTORY);
    if (dir < 0) return PublishResult::failed;
    int fd = mkstemp(temp.data());
    auto result = PublishResult::failed;
    if (fd >= 0) {
        int sync_file = fd;
#ifdef N42_TEST_FAIL_DIR_SYNC
        auto fault = JournalFault::none;
        if (journal_write && (path.filename() == "round1" || path.filename().string().starts_with("decision-")) &&
            !--journal_write) fault = journal_fault;
        if (fault == JournalFault::file_sync) sync_file = -1;
#endif
        bool ok = false;
        try {
            ok = text(fd);
#ifdef N42_TEST_FAIL_DIR_SYNC
            if (auto name = std::getenv("N42_TEST_HOLD_WRITE"); name && path.filename() == name)
                while (fs::exists(path.string() + ".hold")) usleep(1000);
#endif
            ok = ok && journal(fd) && fsync(sync_file) == 0;
        } catch (const std::exception&) { // No memory for a part. The file goes, as after a failed write.
            ok = false;
        }
        if (close(fd) != 0) ok = false;
        if (ok) ok = rename(temp.c_str(), path.c_str()) == 0;
        if (!ok) unlink(temp.c_str());
        else {
            int sync_fd = dir;
#ifdef N42_TEST_FAIL_DIR_SYNC
            if (fault == JournalFault::renamed) raise(SIGKILL);
            if (fault == JournalFault::dir_sync) sync_fd = -1;
            if (auto name = std::getenv("N42_TEST_KILL_AFTER_RENAME"); name && path.filename() == name) raise(SIGKILL);
            if (auto name = std::getenv("N42_TEST_FAIL_DIR_SYNC"); name && path.filename() == name) sync_fd = -1;
#endif
            result = fsync(sync_fd) == 0 ? PublishResult::synced : PublishResult::renamed_unsynced;
        }
#ifdef N42_TEST_FAIL_DIR_SYNC
        if (fault == JournalFault::synced && result == PublishResult::synced) raise(SIGKILL);
#endif
    }
    close(dir);
    return result;
}

// One JSON line, written in parts: the text of a whole state takes several times the memory of the state.
static bool write_accounts(int fd, const Accounts& accounts) {
    std::string part = "{";
    for (const auto& entry : accounts) {
        const auto one = boost::json::serialize(write_accounts(Accounts{entry}));
        if (one.size() == 2) continue; // An empty account
        part.append(one, 1, one.size() - 2) += ',';
        if (part.size() < 1 << 20) continue;
        // The last comma waits, because no account may follow.
        if (!write_all(fd, std::string_view(part).substr(0, part.size() - 1))) return false;
        part = ",";
    }
    if (part.size() > 1 || part == ",") part.pop_back();
    return write_all(fd, part + "}\n");
}

PublishResult save_headers(const fs::path& path, std::string_view headers) {
    return publish(path, [&](int fd) { return write_all(fd, headers); }, [](int) { return true; });
}

PublishResult publish_checkpoint(const fs::path& path, Bytes journal, std::span<const Hash> roots,
                                 const Accounts& accounts) {
    if (roots.empty() || !restore_tree(journal, roots, &accounts)) return PublishResult::failed;
    // One compact JSON line, then the binary journal. Publish both with a single rename.
    return publish(path, [&](int fd) { return write_accounts(fd, accounts); },
                   [&](int fd) { return write_all(fd, journal); });
}

bool save_validator_state(const fs::path& path, uint64_t height, const Accounts& accounts, StateTree& state) {
    // A zero byte distinguishes the snapshot from the old RLP batch journal.
    unsigned char header[9]{};
    boost::endian::store_little_u64(header + 1, height);
    return publish(path, [&](int fd) { return write_accounts(fd, accounts) && write_all(fd, Bytes(header)); },
                   [&](int fd) {
                       const auto bytes = state.snapshot();
                       // The accounts and the tree come here by two ways. A start must not be the first to see them part.
                       return state.saved(leaves(accounts)) && write_all(fd, bytes);
                   }) == PublishResult::synced;
}

bool StateSaver::collect(StateTree& tree) {
    if (!running.valid()) return true;
    if (running.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return false;
    kept = running.get();
    kept.good = tree.shorten(std::move(kept.tree)) && kept.good;
    try { // A long list takes some 70 ms to free. The voter doesn't wait for that.
        freeing = std::async(std::launch::async, [old = kept.tree.take_hashes()]() mutable { old.reset(); });
    } catch (const std::system_error&) {}
    return true;
}

bool StateSaver::begin(const fs::path& path, uint64_t height, const Accounts& accounts, StateTree& tree,
                       std::optional<Accounts>* changed) {
    if (!collect(tree)) return false;
    auto last = std::exchange(kept, {});
    auto failed = [=] {
        node_log() << "Cannot save the state of height " << height << " to " << path.filename().string()
                   << ", a restart uses the one before\n";
    };
    const bool keep = changed, goes_on = keep && last.good && *changed && tree.follows();
    try {
        std::future<Accounts> whole; // The caller waits for both copies.
        if (!goes_on) whole = std::async(std::launch::async, [&] { return Accounts(accounts); });
        auto lent = tree.lend(goes_on ? &last.tree : nullptr);
        auto entries = goes_on ? std::move(**changed) : whole.get();
        if (keep) {
            changed->emplace();
            node_log() << "Saving the state of height " << height << ", accounts " << (goes_on ? "changed=" : "whole=") << entries.size() << '\n';
        }
        running = std::async(std::launch::async, [=, last = std::move(last), entries = std::move(entries),
                                                  lent = std::move(lent)]() mutable {
            Kept now{std::move(lent), {}, false};
            try {
                if (goes_on) {
                    now.accounts = std::move(last.accounts);
                    entries.commit_to(now.accounts);
                } else now.accounts = std::move(entries);
                last = {};
                entries = {};
                now.good = save_validator_state(path, height, now.accounts, now.tree);
                if (!now.good) failed();
            } catch (const std::exception&) {
                failed();
                now.tree = {};
            }
            if (!keep || !now.good) now.accounts = {}; // The future would keep it until the next save.
#ifdef __GLIBC__
            malloc_trim(0);
#endif
            return now;
        });
    } catch (const std::exception&) {
        failed();
        if (keep) changed->reset();
    }
    return true;
}

static std::optional<Accounts> snapshot(std::istream& file) {
    std::string json;
    if (!std::getline(file, json)) return {};
    if (json.size() < 2 || json.front() != '{' || json.back() != '}') return {};
    // One account at a time. The whole object would take several times the memory of the accounts.
    Accounts accounts;
    for (size_t at = 1, end; at < json.size() - 1; at = end + 1) {
        bool quoted = false;
        int depth = 0;
        for (end = at; end < json.size() - 1 && (quoted || depth || json[end] != ','); ++end) {
            if (json[end] == '"') quoted = !quoted;
            else if (!quoted) depth += (json[end] == '{') - (json[end] == '}');
        }
        const auto row = parse_genesis_json("{" + json.substr(at, end - at) + "}");
        auto read = row && row->size() == 1 ? read_accounts(*row) : std::nullopt;
        if (!read) return {};
        for (auto& [address, account] : *read) {
            if (accounts.contains(address)) return {};
            accounts.insert_or_assign(address, std::move(account));
        }
    }
    return accounts;
}

std::optional<Checkpoint> read_validator_state(const fs::path& path, uint64_t& height, bool& compact) {
    std::ifstream file(path, std::ios::binary);
    auto accounts = snapshot(file);
    if (!accounts) return {};
    compact = file.peek() == 0;
    std::optional<StateTree> tree;
    if (compact) {
        unsigned char header[9];
        if (!file.read(reinterpret_cast<char*>(header), sizeof header)) return {};
        height = boost::endian::load_little_u64(header + 1);
        Data proof{std::istreambuf_iterator<char>(file), {}};
        if (!height || file.bad()) return {};
        tree = StateTree::restore(proof, changes({}, *accounts));
    } else tree = read_tree(file, height, *accounts);
    if (!tree) return {};
    return Checkpoint{std::move(*accounts), std::move(*tree), {}};
}

std::optional<Checkpoint> load_checkpoint(const fs::path& path, std::span<const Hash> roots) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const auto end = file.tellg();
    auto accounts = snapshot(file.seekg(0));
    const auto start = file.tellg();
    if (roots.empty() || !accounts || start < 0 || start >= end) return {};
    Data journal(end - start);
    if (!file.read(reinterpret_cast<char*>(journal.data()), journal.size())) return {};
    auto tree = restore_tree(journal, roots, &*accounts);
    if (!tree) return {};
    return Checkpoint{std::move(*accounts), std::move(*tree), std::move(journal)};
}
}
