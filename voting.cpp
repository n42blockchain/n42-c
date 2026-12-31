#include "voting.hpp"
#include "void_views.hpp"
#include "checkpoint.hpp"
#include "seal.hpp"
#include "peer.hpp"
#include "trie.hpp"
#include <algorithm>
#include <boost/algorithm/hex.hpp>
#include <boost/endian/conversion.hpp>
#include <chrono>
#include <cstdio>
#include <ctime>
#include <iomanip>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

namespace n42 {
using namespace codec;
using namespace boost::endian;

node_log::node_log() {
    using namespace std::chrono;
    auto now = system_clock::now();
    auto second = floor<seconds>(now);
    auto t = system_clock::to_time_t(second);
    std::tm utc{};
    gmtime_r(&t, &utc);
    auto us = duration_cast<microseconds>(now - second).count();
    *this << std::put_time(&utc, "%Y-%m-%dT%H:%M:%S.") << std::setfill('0')
          << std::setw(6) << us << std::setfill(' ') << "Z ";
}

node_log::~node_log() {
    const auto line = view();
    std::cerr.write(line.data(), line.size());
}

namespace {
bool above_floor(uint64_t view) {
    return !void_views || view > void_views->through;
}

// Lock the stable directory inode across read, check and replacement.
struct DirectoryLock {
    int fd;
    explicit DirectoryLock(const std::filesystem::path& dir)
        : fd(open(dir.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC)) {}
    bool acquire() const { return fd >= 0 && flock(fd, LOCK_EX | LOCK_NB) == 0; }
    ~DirectoryLock() { if (fd >= 0) close(fd); }
};

Data identity(const RoundOne& voter) {
    Data bytes{'N','4','2','R','1',1};
    if (voter.voter_key.empty()) bytes[3] = 'F';
    bytes.resize(14);
    store_little_u64(bytes.data() + 6, voter.chain_id);
    append(bytes, voter.genesis);
    append(bytes, voter.voter_key);
    return bytes;
}

// The bytes of a block, shared with those that were read or synced last.
struct Body {
    std::shared_ptr<const Data> kept{};
    auto data() const { return kept ? kept->data() : nullptr; }
    size_t size() const { return kept ? kept->size() : 0; }
    auto begin() const { return data(); }
    auto end() const { return data() + size(); }
};

struct Record {
    VoteWatermarks marks;
    Hash voted_block{};
    Data lock_qc{};
    Body block{};
    VotePhase phase{VotePhase::prepare};
    std::optional<Certificate> lock{};
    uint64_t height{};
    Hash tip{};
    uint64_t lock_height{};
    Hash lock_parent{};

    bool follows(const Hash& genesis, const Header& h) const {
        if (lock_height > height)
            return h.hash == lock->block || (h.number == lock_height + 1 && h.parent == lock->block);
        return h.number == height + 1 && h.parent == (height ? tip : genesis);
    }

    bool may_commit(uint64_t current, const Certificate& cert) const {
        return above_floor(current) && marks.may_commit(current, cert.view) &&
            marks.voted == current && voted_block == cert.block &&
            (!lock || current > lock->view || (current == lock->view && cert.block == lock->block));
    }

    bool matches_unpublished(const Certificate& cert, Bytes raw) const {
        return lock && lock->view == cert.view && lock->block == cert.block &&
            tip != cert.block && same_bytes(block, raw);
    }

    void set_lock(Certificate cert, Bytes qc, std::shared_ptr<const Data> body, VotePhase domain) {
        phase = domain;
        lock = cert;
        lock_qc.assign(qc.begin(), qc.end());
        block.kept = std::move(body);
    }
};

constexpr size_t max_block = 64 << 20; // Same bound as the Profile 1 range reader.

auto journal(const RoundOne& voter, uint64_t prepared) {
    return voter.directory / (prepared ? "prepare-" + std::to_string(prepared) : "round1");
}

bool persist(const std::filesystem::path& path, Bytes bytes, PublishTiming* timing = nullptr) {
    auto result = save_headers(path, {reinterpret_cast<const char*>(bytes.data()), bytes.size()}, timing);
    if (result == PublishResult::synced) return true;
    node_log() << (result == PublishResult::renamed_unsynced ? "Cannot sync " : "Cannot write ")
              << path.filename().string() << ", check free space and permissions\n";
    return false;
}

// Inline records and decisions start with neither tag. The digest follows the tag.
constexpr unsigned char names_body = 0, names_pieces = 1;
constexpr size_t piece_size = 1 << 20;

Hash body_digest(Bytes block, bool pieces, unsigned threads) {
    if (!pieces) return keccak(block);
    std::vector<Bytes> parts;
    for (size_t i = 0; i < block.size(); i += piece_size)
        parts.push_back(block.subspan(i, std::min(piece_size, block.size() - i)));
    return encoded_frame_root(parts, threads);
}

auto body_path(const std::filesystem::path& directory, const Hash& hash, bool pieces) {
    std::string name = pieces ? "body-p1-" : "body-";
    boost::algorithm::hex_lower(hash.begin(), hash.end(), std::back_inserter(name));
    return directory / name;
}

// The block must be durable before anything names it.
std::optional<Hash> save_body(const RoundOne& voter, Bytes block, std::shared_ptr<const Data> owner = {}) {
    auto& synced = voter.bodies->synced;
    auto lookup = [&]() -> std::optional<Hash> {
        std::lock_guard guard(voter.bodies->mutex);
        // The decision and tip usually refer to the same immutable body read from the lock.
        for (const auto& [hash, bytes] : synced)
            if (bytes->data() == block.data() && bytes->size() == block.size()) return hash;
        for (const auto& [hash, bytes] : synced)
            if (std::ranges::equal(*bytes, block)) return hash;
        return {};
    };
    if (auto hash = lookup()) return hash;
    std::lock_guard writer(voter.bodies->writer);
    if (auto hash = lookup()) return hash; // Another writer may have synced it while we waited.
    const bool pieces = block.size() > piece_size;
    const auto start = round_timing() ? round_ns() : 0;
    const auto hash = body_digest(block, pieces, voter.bodies->threads);
    const auto hashed = start ? round_ns() : 0;
    PublishTiming timing;
    if (!persist(body_path(voter.directory, hash, pieces), block, start ? &timing : nullptr)) return {};
    if (start) node_log() << "RoundTiming save_body bytes=" << block.size() << " hash_us=" << (hashed - start) / 1000
                          << " write_us=" << timing.write_ns / 1000 << " fsync_us=" << timing.fsync_ns / 1000 << '\n';
    if (!owner) owner = std::make_shared<const Data>(block.begin(), block.end());
    std::lock_guard guard(voter.bodies->mutex);
    if (synced.size() == 4) synced.erase(synced.begin());
    synced.emplace_back(hash, std::move(owner));
    return hash;
}

std::shared_ptr<const Data> read_body(const RoundOne& voter, const Hash& hash, bool pieces) {
    if (voter.bodies) {
        std::lock_guard guard(voter.bodies->mutex);
        for (const auto& [known, bytes] : voter.bodies->synced)
            if (known == hash && (bytes->size() > piece_size) == pieces) return bytes;
    }
    std::ifstream file(body_path(voter.directory, hash, pieces), std::ios::binary | std::ios::ate);
    const auto length = static_cast<size_t>(file.tellg());
    if (!file || length > max_block || (pieces && length <= piece_size)) return {};
    auto bytes = std::make_shared<Data>(length);
    file.seekg(0);
    if (!file.read(reinterpret_cast<char*>(bytes->data()), length) ||
        body_digest(*bytes, pieces, voter.bodies ? voter.bodies->threads : 1) != hash) return {};
    return bytes;
}

// The synced copy of a block, or a new one.
std::shared_ptr<const Data> kept_body(const RoundOne& voter, Bytes block) {
    if (voter.bodies) {
        std::lock_guard guard(voter.bodies->mutex);
        for (const auto& [hash, bytes] : voter.bodies->synced)
            if (same_bytes(*bytes, block)) return bytes;
    }
    return std::make_shared<const Data>(block.begin(), block.end());
}

bool persist_with(const RoundOne& voter, const std::filesystem::path& path, Data bytes, Bytes block) {
    if (voter.bodies && !block.empty()) {
        auto hash = save_body(voter, block);
        if (!hash) return false;
        Data named{block.size() > piece_size ? names_pieces : names_body};
        append(named, *hash);
        append(named, bytes);
        bytes = std::move(named);
    } else append(bytes, block);
    append(bytes, keccak(bytes));
    return persist(path, bytes);
}

bool save(const RoundOne& voter, const Record& record, uint64_t prepared = 0) {
    auto marks = record.marks;
    auto bytes = identity(voter);
    for (auto view : {marks.voted, marks.committed, marks.timed_out, marks.floor}) {
        unsigned char value[8];
        store_little_u64(value, view);
        append(bytes, value);
    }
    append(bytes, record.voted_block);
    if (record.lock) {
        // An empty PrepareQC slot marks a commit-domain lock. Legacy locks start with a QC.
        if (record.phase == VotePhase::commit) bytes.push_back(0x80);
        append(bytes, rlp(record.lock_qc));
        if (record.height) {
            Data head(8);
            store_little_u64(head.data(), record.height);
            append(head, record.tip);
            append(bytes, rlp(head));
        }
    }
    return persist_with(voter, journal(voter, prepared), std::move(bytes), record.lock ? Bytes(record.block) : Bytes{});
}

struct Read {
    Data bytes;
    std::shared_ptr<const Data> body{}; // The block at the end of the bytes, if they only name it.

    std::optional<Bytes> block(Bytes tail) const {
        if (!body) return tail;
        return tail.empty() ? std::optional<Bytes>(*body) : std::nullopt;
    }
};

std::optional<Read> read_shared(const RoundOne& voter, const std::filesystem::path& path) {
    std::ifstream file(path, std::ios::binary | std::ios::ate);
    const auto length = static_cast<size_t>(file.tellg());
    Hash checksum;
    if (length <= checksum.size() || length > max_block + 2048) return {};
    Data bytes(length - checksum.size());
    file.seekg(0);
    if (!file.read(reinterpret_cast<char*>(bytes.data()), bytes.size()) ||
        !file.read(reinterpret_cast<char*>(checksum.data()), checksum.size()) ||
        file.peek() != EOF || file.bad() || checksum != keccak(bytes)) return {};
    const bool pieces = bytes.front() == names_pieces;
    if (!pieces && bytes.front() != names_body) return Read{std::move(bytes)};
    Hash hash;
    if (bytes.size() < 1 + hash.size()) return {};
    std::copy_n(bytes.begin() + 1, hash.size(), hash.begin());
    auto block = read_body(voter, hash, pieces);
    if (!block) {
        node_log() << "Missing or damaged " << body_path(voter.directory, hash, pieces).filename().string() << ", named by "
                   << path.filename().string() << '\n';
        return {};
    }
    bytes.erase(bytes.begin(), bytes.begin() + 1 + hash.size());
    return Read{std::move(bytes), std::move(block)};
}

std::optional<Data> read_checked(const RoundOne& voter, const std::filesystem::path& path) {
    auto read = read_shared(voter, path);
    if (!read) return {};
    if (read->body) append(read->bytes, *read->body);
    return std::move(read->bytes);
}

std::optional<Record> load(const RoundOne& voter, bool replay = false, uint64_t prepared = 0) {
    auto prefix = identity(voter);
    const auto base = prefix.size() + 4 * 8 + 32;
    auto data = read_shared(voter, journal(voter, prepared));
    if (!data || data->bytes.size() < base || !std::equal(prefix.begin(), prefix.end(), data->bytes.begin())) return {};
    Bytes bytes = data->bytes;
    auto p = bytes.data() + prefix.size();
    Record record{{load_little_u64(p), load_little_u64(p + 8),
                   load_little_u64(p + 16), load_little_u64(p + 24)}};
    if (void_views && (void_views->contains(record.marks.voted) ||
                       void_views->contains(record.marks.committed))) return {};
    std::copy_n(p + 32, 32, record.voted_block.begin());
    Bytes tail = bytes.subspan(base);
    // A learned PrepareQC can be newer than our last CommitVote.
    if (!tail.empty() || data->body) {
        auto qc = take(tail);
        if (qc && qc->empty()) {
            record.phase = VotePhase::commit;
            qc = take(tail);
        }
        if (!qc || (tail.empty() && !data->body)) return {};
        // Legacy entries start directly with the block RLP list.
        if (!tail.empty() && tail.front() < 0xc0) {
            auto head = take(tail);
            if (!head || head->size() != 40) return {};
            record.height = load_little_u64(head->data());
            if (!record.height) return {};
            std::copy_n(head->begin() + 8, 32, record.tip.begin());
        }
        const auto block = data->block(tail);
        if (!block || block->empty() || block->size() > max_block) return {};
        tail = *block;
        record.lock = decode_qc(*qc);
        auto h = block_header(tail);
        if (!record.lock || !h || !h->number || h->hash != record.lock->block || h->view > record.lock->view ||
            (void_views && void_views->contains(record.lock->view)) ||
            (record.phase == VotePhase::commit && record.marks.floor < record.lock->view) ||
            record.lock->view < record.marks.committed || h->number > record.lock->view ||
            h->number < record.height || (h->number == record.height && h->hash != record.tip) ||
            (h->number == record.height + 1 && h->parent != (record.height ? record.tip : voter.genesis)) ||
            (!replay && (!voter.import_block || voter.import_block(tail) != record.lock->block))) return {};
        record.lock_height = h->number;
        record.lock_parent = h->parent;
        append(record.lock_qc, *qc);
        record.block.kept = data->body ? data->body : std::make_shared<const Data>(tail.begin(), tail.end());
    } else if (record.marks.committed) return {};
    if (prepared && prepared != record.lock_height) return {};
    return record;
}

std::optional<Certificate> paired(const RoundOne& voter, Bytes prepare, Bytes commit,
                                  std::span<const Data> keys) {
    auto cert = verify_qc(commit, keys, voter.chain_id, voter.genesis, VotePhase::commit);
    if (!cert) return {};
    auto lock = verify_qc(prepare, keys, voter.chain_id, voter.genesis, VotePhase::prepare);
    if (!lock || lock->view != cert->view || lock->block != cert->block) return {};
    return cert;
}

bool raise_lock(const RoundOne& voter, Record& record, const Certificate& cert, Bytes qc, Bytes block,
                VotePhase phase = VotePhase::prepare) {
    if (!voter.import_block || block.empty() || block.size() > max_block) return false;
    auto h = block_header(block);
    if (!h || h->hash != cert.block || h->view > cert.view ||
        (record.lock && (cert.view <= record.lock->view ||
            (record.lock_height == record.height && h->view <= record.lock->view))) ||
        voter.import_block(block) != cert.block) return false;
    if (!record.follows(voter.genesis, *h)) {
        // Only a higher verified QC may replace an unpublished prepare suffix.
        if (record.phase != VotePhase::prepare || h->number <= record.height ||
            h->number > record.lock_height) return false;
        if (h->number == record.lock_height) {
            if (h->parent != record.lock_parent) return false;
        } else {
            auto replaced = load(voter, true, h->number);
            if (!replaced || replaced->height > record.height || replaced->lock_parent != h->parent) return false;
        }
    }
    // Sync the old lock before round1 starts referring to it as an ancestor.
    if (record.lock_height > record.height && h->number > record.lock_height &&
        !save(voter, record, record.lock_height)) return false;
    record.lock_height = h->number;
    record.lock_parent = h->parent;
    record.set_lock(cert, qc, kept_body(voter, block), phase);
    return true;
}

std::optional<uint64_t> enter_view(const RoundOne& voter, uint64_t current, uint64_t target,
    const std::optional<Certificate>& high, Bytes qc, Bytes block, std::span<const Data> keys,
    VotePhase phase = VotePhase::prepare, bool commit_work = false) {
    // AM48 1.2–1.3: only a higher-view carrier can advance on QC(current), never a stale TC.
    bool advancing_tc = target > current;
    bool current_qc = !target && high && high->view == current;
    if (!current || (!current_qc && target <= current && (!high || high->view <= current)) ||
        std::ranges::find(keys, voter.voter_key) == keys.end()) return {};
    if (high) target = std::max(target, high->view + 1);
    DirectoryLock guard(voter.directory);
    if (!guard.acquire()) return {};
    auto record = load(voter);
    if (!record || !record->marks.may_vote(target, target)) return {};
    // AM48 B+: delivery or collection can outlast the durable CommitVote reservation.
    if (current_qc && phase == VotePhase::prepare && current > record->marks.timed_out &&
        current > record->marks.floor && (commit_work || record->may_commit(current, *high))) {
        if (!voter.import_block || voter.import_block(block) != high->block) return {};
        return current;
    }
    // A TC can advance past a weaker QC. It or a later message can name the same lock with another phase or signer set.
    // Keep the lock. Only a Decide publishes the block.
    if (record->lock && ((advancing_tc && (!high || high->view < record->lock->view)) ||
            (high && high->view == record->lock->view && high->block == record->lock->block))) {
        if (!verify_qc(record->lock_qc, keys, voter.chain_id, voter.genesis, record->phase)) return {};
    } else if (phase == VotePhase::commit && high &&
        ((record->height && record->tip == high->block) ||
         (current_qc && record->lock && record->lock->view == current))) {
        if (!record->lock || record->lock->block != high->block || record->lock->view != high->view ||
            !verify_qc(record->lock_qc, keys, voter.chain_id, voter.genesis, record->phase) ||
            (!block.empty() && !std::ranges::equal(block, record->block))) return {};
    } else if (!std::ranges::equal(qc, record->lock_qc)) {
        if (!high || (record->lock &&
            !verify_qc(record->lock_qc, keys, voter.chain_id, voter.genesis, record->phase)) ||
            !raise_lock(voter, *record, *high, qc, block, phase)) return {};
    } else if (!block.empty() && !std::ranges::equal(block, record->block)) return {};
    record->marks.floor = target - 1;
    if (!save(voter, *record)) return {};
    return target;
}

auto decision_path(const RoundOne& voter, uint64_t height) {
    return voter.directory / ("decision-" + std::to_string(height));
}

bool write_decision(const RoundOne& voter, uint64_t number, Bytes block, Bytes prepare, Bytes commit) {
    auto bytes = rlp(prepare);
    append(bytes, rlp(commit));
    return persist_with(voter, decision_path(voter, number), std::move(bytes), block);
}

// The committed tip in round1 is the publication boundary. A failed publish
// can leave decision files beyond it, so restart reads pending locks separately.
bool prepared_branch(const RoundOne& voter, const Record& record, std::span<const Data> keys,
                     uint64_t view, bool publishing) {
    auto parent = record.height ? record.tip : voter.genesis;
    for (auto n = record.height + 1; n < record.lock_height; ++n) {
        auto prior = load(voter, true, n);
        // An entry can be older than the tip, when a late Decide published a block below it.
        if (!prior || prior->height > record.height || prior->lock->view <= view || prior->lock_parent != parent ||
            !verify_qc(prior->lock_qc, keys, voter.chain_id, voter.genesis, prior->phase)) return false;
        parent = prior->lock->block;
        view = prior->lock->view;
        if (publishing) {
            if (!write_decision(voter, n, prior->block, {}, {})) return false;
        } else if (voter.import_block(prior->block) != parent) return false;
    }
    return record.lock->view > view && record.lock_parent == parent;
}

bool save_tip(const RoundOne& voter, Record& record, uint64_t height, const Hash& hash) {
    auto next = record.height + 1;
    record.height = height;
    record.tip = hash;
    if (!save(voter, record)) return false;
    std::error_code ec;
    for (; next < record.lock_height && next <= height; ++next) std::filesystem::remove(journal(voter, next), ec);
    return true;
}

bool publish(const RoundOne& voter, Record& record, const Header& h, Bytes commit_qc,
             std::span<const Data> keys) {
    if (h.number != record.height && !prepared_branch(voter, record, keys, 0, true)) return false;
    if (!write_decision(voter, h.number, record.block,
                        record.phase == VotePhase::prepare ? Bytes(record.lock_qc) : Bytes{}, commit_qc)) return false;
    return save_tip(voter, record, h.number, h.hash);
}
}

// round1 is replaced on every journal publication. Keep the old inode alive to prevent reuse.
void RoundOne::ReplayCheck::pin(const RoundOne& voter) {
    auto path = journal(voter, 0);
    auto file = std::shared_ptr<FILE>(std::fopen(path.c_str(), "r"), [](FILE* f) { if (f) std::fclose(f); });
    std::error_code error;
    auto stamp = std::filesystem::last_write_time(path, error);
    current = [file, path, stamp, error, pid = getpid()] {
        struct stat held{}, live{};
        std::error_code ec;
        return file && !error && pid == getpid() && !fstat(fileno(file.get()), &held) && !stat(path.c_str(), &live) &&
            held.st_dev == live.st_dev && held.st_ino == live.st_ino &&
            std::filesystem::last_write_time(path, ec) == stamp && !ec;
    };
}

// Feed leaders store compact references in both files. Pin them under the publication lock.
void RoundOne::ReplayCheck::pin_tip(const RoundOne& voter, uint64_t height) {
    pin(voter);
    auto read = [](const auto& path) {
        std::ifstream file(path, std::ios::binary | std::ios::ate);
        const auto n = static_cast<size_t>(file.tellg());
        if (!n || n > 4096) return Data{};
        Data bytes(n);
        file.seekg(0);
        if (!file.read(reinterpret_cast<char*>(bytes.data()), n) || file.peek() != EOF || file.bad()) return Data{};
        return bytes;
    };
    auto record = journal(voter, 0), decision = decision_path(voter, height);
    current = [=, same = std::move(current), a = read(record), b = read(decision)] {
        DirectoryLock guard(record.parent_path());
        return !a.empty() && !b.empty() && guard.acquire() && same() && read(record) == a && read(decision) == b;
    };
}

bool RoundOne::ReplayCheck::matches(uint64_t round, const Hash& requested, Bytes candidate) const {
    return view == round && requested == hash && body && same_bytes(*body, candidate);
}

// Whether the record is still the one that the CommitVote left, with its lock on the checked block.
static bool still_locked(const RoundOne::ReplayCheck& check, const std::optional<Record>& record) {
    return !check.prepare.empty() && check.current() && record && record->lock && record->phase == VotePhase::prepare &&
           record->lock_qc == check.prepare && check.matches(record->lock->view, record->lock->block, record->block);
}

bool RoundOne::sync_body(Bytes block) const {
    return bodies && !block.empty() && block.size() <= max_block && save_body(*this, block).has_value();
}

bool RoundOne::sync_body(std::shared_ptr<const Data> block) const {
    return bodies && block && !block->empty() && block->size() <= max_block && save_body(*this, *block, block).has_value();
}

std::optional<Header> block_header(Bytes raw) {
    auto fields = take(raw, true);
    if (!fields || !raw.empty()) return {};
    auto header = take(*fields, true);
    if (!header) return {};
    return decode_header(list(*header));
}

void RoundOne::remove_cut_saves() const {
    DirectoryLock guard(directory);
    if (!guard.acquire()) return;
    std::error_code error;
    std::vector<std::filesystem::path> cut;
    for (const auto& entry : std::filesystem::directory_iterator(directory, error)) {
        const auto name = entry.path().filename().string();
        const auto dot = name.rfind('.'); // mkstemp() put six letters or digits after it.
        const auto of = name.substr(0, dot);
        if ((of == "confirmed.chk" || of == "rpc-0.chk" || of == "rpc-1.chk") && name.size() == dot + 7 &&
            std::all_of(name.begin() + dot + 1, name.end(), [](unsigned char c) { return std::isalnum(c); }) &&
            entry.symlink_status(error).type() == std::filesystem::file_type::regular) cut.push_back(entry.path());
    }
    for (const auto& path : cut)
        if (std::filesystem::remove(path, error)) node_log() << "Removed " << path.filename().string() << ", a state save that was cut short\n";
}

bool RoundOne::initialize(VoteWatermarks marks) const {
    DirectoryLock guard(directory);
    return !marks.committed && (voter_key.empty() || valid_bls_key(voter_key)) && guard.acquire() &&
           std::filesystem::is_empty(directory) && save(*this, Record{marks});
}

std::optional<Data> RoundOne::reserve(const Header& h, uint64_t current, uint64_t view,
    const Certificate& justify, const Certificate& lock, std::span<const Header> ancestors,
    std::span<const Address> validators, uint64_t tenure, Bytes leader_key,
    Bytes proposal_signature, uint64_t now) const {
    return reserve_round(h, current, view, justify, lock, ancestors, validators, tenure,
                         leader_key, proposal_signature, now);
}

std::optional<Data> RoundOne::reserve_round(const Header& h, uint64_t current, uint64_t view,
    const Certificate& justify, const Certificate& lock, std::span<const Header> ancestors,
    std::span<const Address> validators, uint64_t tenure, Bytes leader_key,
    std::optional<Bytes> proposal_signature, uint64_t now, bool allow_repeat, ReplayCheck* check) const {
    if (voter_key.empty() || !above_floor(view) || (void_views && (!void_views->accepts(h) ||
        void_views->contains(justify.view) || void_views->contains(lock.view)))) return {};
    if (lock.view > current || !proposal_header_ok(h, view, justify, validators, tenure) ||
        !deferred_lock_ok(h, justify, lock, ancestors) || !live_time_ok(h.time, now) ||
        !verify_seal(h, leader_key)) return {};

    auto message = vote_message(VotePhase::proposal, chain_id, genesis, view, h.hash);
    if (proposal_signature) {
        if (!verify_bls_signature(leader_key, message, *proposal_signature)) return {};
    } else if (!std::ranges::equal(leader_key, voter_key)) return {};

    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto record = load(*this);
    // Several peers can relay one proposal. Never sign it twice.
    if (allow_repeat && record && record->marks.voted == view && record->voted_block == h.hash)
        return Data{};
    // A proposal can also come late, after the Timeout for its view. Neither is a fault of the peer that brings it.
    if (allow_repeat && record && record->marks.timed_out >= view) return Data{};
    if (!record || !record->marks.may_vote(current, view) ||
        !record->follows(genesis, h) ||
        (record->lock && (view <= record->lock->view ||
            !deferred_lock_ok(h, justify, *record->lock, ancestors)))) return {};
    record->marks.voted = view;
    record->voted_block = h.hash;
    const bool same = check && check->current();
    if (!save(*this, *record)) return {};
    if (same) {
        check->pin(*this);
        check->view = view;
        check->hash = h.hash;
        check->import = import_block;
    }
    return vote_message(VotePhase::prepare, chain_id, genesis, view, h.hash);
}

// Routing hint only. reserve_round still checks the durable slot before signing.
std::optional<bool> RoundOne::may_propose(uint64_t current) const {
    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto record = load(*this, true);
    if (!record) return {};
    return above_floor(current) && record->marks.may_vote(current, current) &&
           (!record->lock || current > record->lock->view);
}

// Routing hint only. Adoption rechecks the lock under the directory lock.
std::optional<uint64_t> RoundOne::lock_view() const {
    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto record = load(*this, true);
    if (!record) return {};
    return record->lock ? record->lock->view : 0;
}

Data RoundOne::highest_qc() const {
    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto record = load(*this, true);
    if (!record || !record->lock) return {};
    if (record->lock->block != record->tip) return std::move(record->lock_qc);
    auto bytes = read_checked(*this, decision_path(*this, record->height));
    if (!bytes) return {};
    Bytes raw = *bytes;
    if (!take(raw)) return {};
    auto proof = take(raw);
    return proof ? Data(proof->begin(), proof->end()) : Data{};
}

// The caller already knows this height is final. Its decision file is immutable.
Data RoundOne::decision_block(uint64_t number) const {
    auto bytes = read_checked(*this, decision_path(*this, number));
    if (!bytes) return {};
    Bytes raw = *bytes;
    if (!take(raw) || !take(raw)) return {};
    return {raw.begin(), raw.end()};
}

// The other block that is published, or saved under a lock that is not older than the CommitQC, at its height. Else zero.
Hash RoundOne::rival_of(uint64_t number, const Certificate& commit) const {
    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto record = load(*this, true);
    if (!record || !record->lock || !number || number > record->lock_height) return {};
    Data raw;
    if (number <= record->height) raw = decision_block(number);
    else if (record->lock->view < commit.view) return {}; // The CommitQC may still replace that branch.
    else if (number == record->lock_height) raw.assign(record->block.begin(), record->block.end());
    else if (auto prior = load(*this, true, number)) raw.assign(prior->block.begin(), prior->block.end());
    auto h = block_header(raw);
    return h && h->hash != commit.block ? h->hash : Hash{};
}

Data RoundOne::recent(uint64_t number, const Hash* hash, Bytes proposal) const {
    auto tip = height();
    if (!tip) return {};
    if (!proposal.empty()) {
        auto h = block_header(proposal);
        if (h && (hash ? h->hash == *hash : h->number == number && number > *tip))
            return {proposal.begin(), proposal.end()};
    }
    for (auto n = hash ? *tip : number; n && n <= *tip && (!hash || *tip - n < 32); --n) {
        auto raw = decision_block(n);
        auto h = block_header(raw);
        if (!h || h->number != n) return {};
        if (!hash || h->hash == *hash) return raw;
    }
    // The QC returned by view_cert may refer to an unpublished block.
    return hash ? locked_block(*hash) : Data{};
}

// Candidate only. Callers must replay the journal before view entry or finalization.
Data RoundOne::locked_block(const Hash& hash) const {
    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto record = load(*this, true);
    if (!record || !record->lock || record->tip == hash) return {};
    while (record->lock->block != hash) {
        if (record->lock_height <= record->height + 1) return {};
        record = load(*this, true, record->lock_height - 1);
        if (!record) return {};
    }
    return {record->block.begin(), record->block.end()};
}

// Only the final block needs a CommitQC. Its hash commits the entire replayed ancestry.
bool RoundOne::publish_range(uint64_t height, std::span<const Data> blocks, const Certificate& cert, Bytes proof) const {
    DirectoryLock guard(directory);
    if (!guard.acquire() || blocks.empty()) return false;
    auto record = load(*this, true);
    auto first = block_header(blocks.front());
    if (!record || record->height != height || !first ||
        first->parent != (height ? record->tip : genesis) ||
        (record->lock && (cert.view < record->lock->view ||
            (record->lock->view == cert.view && record->lock->block != cert.block)))) return false;
    if (record->phase == VotePhase::commit && record->lock_height > height) {
        const auto depth = record->lock_height - height;
        if (depth > blocks.size() || !std::ranges::equal(blocks[depth - 1], record->block)) return false;
    }
    for (size_t i = 0; i < blocks.size(); ++i)
        if (!write_decision(*this, ++height, blocks[i], {}, i + 1 == blocks.size() ? proof : Bytes{})) return false;
    record->set_lock(cert, proof, kept_body(*this, blocks.back()), VotePhase::commit);
    record->marks.floor = std::max(record->marks.floor, cert.view);
    return save_tip(*this, *record, height, cert.block);
}

std::optional<uint64_t> RoundOne::height() const {
    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto record = load(*this, true);
    if (!record) return {};
    return record->height;
}

std::optional<uint64_t> RoundOne::lock_time() const {
    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto record = load(*this, true);
    if (!record) return {};
    if (!record->lock) return 0;
    auto h = block_header(record->block);
    if (!h) return {};
    return h->time;
}

Data RoundOne::locked_block(std::optional<uint64_t> view, bool require_commit_vote) const {
    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto record = load(*this, true);
    if (!record || !record->lock || (view && record->lock->view != *view) || record->tip == record->lock->block ||
        (require_commit_vote && record->marks.committed != view)) return {};
    return {record->block.begin(), record->block.end()};
}

std::optional<Data> RoundOne::reserve_commit(uint64_t current, Bytes prepare_qc, Bytes block,
                                            std::span<const Data> keys) const {
    return process_prepare(current, prepare_qc, block, keys, false);
}

std::optional<Data> RoundOne::process_prepare(uint64_t current, Bytes prepare_qc, Bytes block,
                                             std::span<const Data> keys, bool allow_adoption, ReplayCheck* check) const {
    if (!import_block || block.empty() || block.size() > max_block ||
        std::ranges::find(keys, voter_key) == keys.end()) return {};
    auto cert = verify_qc(prepare_qc, keys, chain_id, genesis, VotePhase::prepare);
    if (!cert || cert->view != current) return {};

    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    if (check && !check->current()) {
        check->import = {}; // Ask the caller for a full replay.
        return {};
    }
    auto record = load(*this);
    if (!record) return {};
    if (!record->may_commit(current, *cert)) {
        // A matching Prepared may repeat even if we missed the proposal and only adopted its lock.
        if (allow_adoption && record->matches_unpublished(*cert, block)) return Data{};
        // AM48 §1.2: a current Prepared can raise the lock without authorizing a vote.
        if (!allow_adoption || !raise_lock(*this, *record, *cert, prepare_qc, block) ||
            !save(*this, *record)) return {};
        return Data{};
    }
    const bool raised = !record->matches_unpublished(*cert, block);
    if (raised && !raise_lock(*this, *record, *cert, prepare_qc, block)) return {};
    record->marks.committed = current;
    if (!save(*this, *record)) return {};

    if (check && raised) {
        check->pin(*this);
        check->prepare = record->lock_qc;
    }
    return vote_message(VotePhase::commit, chain_id, genesis, current, cert->block);
}

bool RoundOne::adopt_prepare(uint64_t current, Bytes prepare_qc, Bytes block,
                             std::span<const Data> keys) const {
    if (std::ranges::find(keys, voter_key) == keys.end()) return false;
    auto cert = verify_qc(prepare_qc, keys, chain_id, genesis, VotePhase::prepare);
    return cert && cert->view <= current && adopt_verified(*cert, prepare_qc, block, VotePhase::prepare);
}

bool RoundOne::adopt_verified(const Certificate& cert, Bytes qc, Bytes block, VotePhase phase,
                              bool allow_locked_parent) const {
    DirectoryLock guard(directory);
    if (!guard.acquire()) return false;
    auto record = load(*this);
    if (!record) return false;
    // A child can arrive after Prepared locked its parent but before Decide publishes it.
    if (allow_locked_parent && record->matches_unpublished(cert, block)) return true;
    if (!raise_lock(*this, *record, cert, qc, block, phase)) return false;
    // Commit locks require a covering floor on reload.
    if (phase == VotePhase::commit) record->marks.floor = std::max(record->marks.floor, cert.view);
    return save(*this, *record);
}

std::optional<TimeoutVote> RoundOne::reserve_timeout(uint64_t current, std::span<const Data> keys) const {
    DirectoryLock guard(directory);
    if (!current || current == UINT64_MAX || std::ranges::find(keys, voter_key) == keys.end() ||
        !guard.acquire()) return {};
    auto record = load(*this);
    if (!record || current < record->marks.voted || current < record->marks.timed_out ||
        (record->lock && (current < record->lock->view ||
            !verify_qc(record->lock_qc, keys, chain_id, genesis, record->phase)))) return {};
    record->marks.timed_out = current;
    if (!save(*this, *record)) return {};
    return TimeoutVote{vote_message(VotePhase::timeout, chain_id, genesis, current, {}),
                       std::move(record->lock_qc), record->lock && record->lock->block == record->tip};
}

std::optional<uint64_t> RoundOne::enter_commit(uint64_t current, Bytes commit, Bytes block,
    std::span<const Data> keys, ReplayCheck* check) const {
    if (!current || current == UINT64_MAX || !import_block || block.empty() || block.size() > max_block ||
        std::ranges::find(keys, voter_key) == keys.end()) return {};
    auto cert = verify_qc(commit, keys, chain_id, genesis, VotePhase::commit);
    auto h = block_header(block);
    if (!cert || !h || !h->number || h->hash != cert->block || h->view > cert->view) return {};
    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto record = load(*this);
    if (check && (!still_locked(*check, record) || !check->matches(cert->view, cert->block, block))) {
        check->prepare.clear(); // The caller must replay.
        return {};
    }
    if (!record || (record->lock &&
        !verify_qc(record->lock_qc, keys, chain_id, genesis, record->phase))) return {};
    auto target = std::max(current, cert->view + 1);
    // A late decision may arrive after voting or timing out in the current view.
    if (target == UINT64_MAX || target <= record->marks.floor ||
        target < record->marks.voted || target < record->marks.timed_out) return {};

    // A late Decide can name a block at or below a higher lock. Publish that far and keep the lock.
    if (record->lock && cert->view < record->lock->view && h->number > record->height && h->number <= record->lock_height) {
        const bool below = h->number < record->lock_height;
        auto named = below ? load(*this, true, h->number) : record;
        auto next = *record;
        next.height = h->number;
        next.tip = h->hash;
        // What stays above has to be readable after a restart before anything is written over.
        if (!named || !named->lock || named->lock->block != cert->block || !std::ranges::equal(named->block, block) ||
            (below && !prepared_branch(*this, next, keys, cert->view, true)) ||
            !prepared_branch(*this, *record, keys, 0, true) ||
            !write_decision(*this, h->number, block, {}, commit)) return {};
        record->marks.floor = target - 1;
        if (!save_tip(*this, *record, h->number, h->hash)) return {};
        return target;
    }

    // Retry a published decision or finish a matching PrepareQC without losing it.
    if (record->lock && record->lock->view == cert->view) {
        if (record->lock->block != cert->block || !same_bytes(record->block, block)) return {};
    } else if (!raise_lock(*this, *record, *cert, commit, block, VotePhase::commit)) return {};
    record->marks.floor = target - 1;
    if (!publish(*this, *record, *h, commit, keys)) return {};
    return target;
}

std::optional<uint64_t> RoundOne::enter_prepare(uint64_t current, Bytes prepare_qc, Bytes block,
    std::span<const Data> keys) const {
    if (block.empty()) return {};
    auto high = verify_qc(prepare_qc, keys, chain_id, genesis, VotePhase::prepare);
    if (!high || high->view <= current) return {};
    return enter_verified(current, *high, prepare_qc, block, VotePhase::prepare, keys);
}

std::optional<uint64_t> RoundOne::enter_verified(uint64_t current, const Certificate& cert, Bytes qc,
    Bytes block, VotePhase phase, std::span<const Data> keys, bool commit_work) const {
    return enter_view(*this, current, 0, cert, qc, block, keys, phase, commit_work);
}

std::optional<uint64_t> RoundOne::enter_timeout(uint64_t current, Bytes tc,
    std::span<const Data> keys, uint64_t tenure, uint64_t epoch_length, Bytes block) const {
    if (!tenure || !epoch_length) return {};
    auto timeout = verify_timeout(tc, keys, chain_id, genesis);
    if (!timeout) return {};
    auto next = after_timeout(tenure, epoch_length, timeout->view);
    if (!next) return {};
    // AM48 §1.3: a stale TC can raise the lock without leaving the current view.
    if (*next <= current && timeout->high && timeout->high->view <= current) {
        if (current == UINT64_MAX || std::ranges::find(keys, voter_key) == keys.end() ||
            !adopt_verified(*timeout->high, timeout->high_qc, block, timeout->phase)) return {};
        return current;
    }
    return enter_view(*this, current, *next, timeout->high, timeout->high_qc, block, keys, timeout->phase);
}

bool RoundOne::verify_decide(Bytes commit_qc, std::span<const Data> keys) const {
    DirectoryLock guard(directory);
    if (!guard.acquire()) return false;
    auto record = load(*this);
    return record && record->lock && paired(*this, record->lock_qc, commit_qc, keys);
}

bool RoundOne::decide(Bytes commit_qc, std::span<const Data> keys, ReplayCheck* check) const {
    DirectoryLock guard(directory);
    if (!guard.acquire()) return false;
    auto record = load(*this);
    if (check && !still_locked(*check, record)) {
        check->prepare.clear(); // The caller must replay the current lock.
        return false;
    }
    if (!record || !record->lock || !paired(*this, record->lock_qc, commit_qc, keys)) return false;
    auto h = block_header(record->block);
    if (!h || h->hash != record->lock->block || !h->number) return false;
    if (!publish(*this, *record, *h, commit_qc, keys)) return false;
    if (check && bodies) {
        check->pin_tip(*this, h->number);
        check->commit.assign(commit_qc.begin(), commit_qc.end());
        check->import = {};
    }
    return true;
}

std::optional<Certificate> RoundOne::recover(std::span<const Data> keys) const {
    return recover(keys, nullptr);
}

std::optional<Certificate> RoundOne::recover(std::span<const Data> keys, Data* tip_qc,
    uint64_t* persisted_view, uint64_t start, Data* high_qc) const {
    DirectoryLock guard(directory);
    if (!guard.acquire() || (!voter_key.empty() && std::ranges::find(keys, voter_key) == keys.end())) return {};
    auto record = load(*this, true);
    if (!record || (record->lock && !import_block)) return {};
    Certificate tip{0, genesis, 0};
    Hash parent = genesis;
    if (void_views && !void_views->certified && start > void_views->number) {
        // A range import may store the anchor's commit only in its child.
        auto header_at = [&](uint64_t n) -> std::optional<Header> {
            auto bytes = read_checked(*this, decision_path(*this, n));
            if (!bytes) return {};
            Bytes raw = *bytes;
            if (!take(raw) || !take(raw) || raw.size() > max_block) return {};
            return block_header(raw);
        };
        const auto n = void_views->number;
        auto anchor = header_at(n);
        auto child = header_at(n + 1);
        if (!anchor || anchor->number != n || anchor->hash != void_views->hash ||
            !child || child->number != n + 1 || child->parent != anchor->hash ||
            child->view <= void_views->through || !child->qc || child->qc->block != anchor->hash ||
            !verify_commit_qc(*child, keys, chain_id, genesis) || !void_views->certified) return {};
    }
    for (uint64_t n = start; n <= record->height; ++n) {
        auto bytes = read_shared(*this, decision_path(*this, n));
        if (!bytes) return {};
        Bytes raw = bytes->bytes;
        auto prepare = take(raw);
        auto commit = take(raw);
        const auto block = bytes->block(raw);
        if (!prepare || !commit || !block || block->size() > max_block) return {};
        raw = *block;
        auto h = block_header(raw);
        if (!h || h->number != n || ((n > start || start == 1) && h->parent != parent)) return {};
        parent = h->hash;
        if (commit->empty()) {
            if (n == start && start > 1) return {};
            if (!prepare->empty() || n == record->height || import_block(raw) != h->hash) return {};
            continue;
        }
        auto cert = prepare->empty() ? verify_qc(*commit, keys, chain_id, genesis, VotePhase::commit)
                                     : paired(*this, *prepare, *commit, keys);
        if (!cert || h->hash != cert->block ||
            h->view > cert->view || cert->view <= tip.view || cert->view > record->lock->view ||
            import_block(raw) != cert->block) return {};
        if (tip_qc && n == record->height) tip_qc->assign(commit->begin(), commit->end());
        tip = *cert;
    }
    if (record->height && tip.block != record->tip) return {};
    if (record->lock && !verify_qc(record->lock_qc, keys, chain_id, genesis, record->phase)) return {};
    if (high_qc) high_qc->clear();
    if (record->lock_height > record->height) {
        if (!prepared_branch(*this, *record, keys, tip.view, false) ||
            import_block(record->block) != record->lock->block) return {};
        if (high_qc) *high_qc = record->lock_qc;
    }
    if (persisted_view) {
        const auto& marks = record->marks;
        if (marks.floor == UINT64_MAX) return {};
        // View entry saves target - 1. A vote or timeout alone does not advance the view.
        *persisted_view = std::max({marks.voted, marks.committed, marks.timed_out,
            marks.floor ? marks.floor + 1 : 0, record->lock ? record->lock->view : 0});
    }
    return tip;
}
}
