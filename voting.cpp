#include "voting.hpp"
#include "checkpoint.hpp"
#include "seal.hpp"
#include <algorithm>
#include <boost/endian/conversion.hpp>
#include <fcntl.h>
#include <fstream>
#include <sys/file.h>
#include <unistd.h>

namespace n42 {
using namespace codec;
using namespace boost::endian;

namespace {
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
    bytes.resize(14);
    store_little_u64(bytes.data() + 6, voter.chain_id);
    append(bytes, voter.genesis);
    append(bytes, voter.voter_key);
    return bytes;
}

struct Record {
    VoteWatermarks marks;
    Hash voted_block{};
    Data prepare{}, block{};
    std::optional<Certificate> lock{};
};

constexpr size_t max_block = 64 << 20; // Same bound as the Profile 1 range reader.

bool save(const RoundOne& voter, const Record& record) {
    auto marks = record.marks;
    auto bytes = identity(voter);
    for (auto view : {marks.voted, marks.committed, marks.timed_out, marks.floor}) {
        unsigned char value[8];
        store_little_u64(value, view);
        append(bytes, value);
    }
    append(bytes, record.voted_block);
    if (record.lock) {
        append(bytes, rlp(record.prepare));
        append(bytes, record.block);
    }
    append(bytes, keccak(bytes));
    return save_headers(voter.directory / "round1",
        {reinterpret_cast<const char*>(bytes.data()), bytes.size()}) == PublishResult::synced;
}

std::optional<Record> load(const RoundOne& voter) {
    auto prefix = identity(voter);
    const auto base = prefix.size() + 4 * 8 + 32;
    std::ifstream file(voter.directory / "round1", std::ios::binary | std::ios::ate);
    const auto length = static_cast<size_t>(file.tellg());
    Hash checksum;
    if (length < base + checksum.size() || length > base + checksum.size() + 1024 + max_block) return {};
    Data bytes(length - checksum.size());
    file.seekg(0);
    if (!file.read(reinterpret_cast<char*>(bytes.data()), bytes.size()) ||
        !file.read(reinterpret_cast<char*>(checksum.data()), checksum.size()) ||
        file.peek() != EOF || file.bad() || checksum != keccak(bytes) ||
        !std::equal(prefix.begin(), prefix.end(), bytes.begin())) return {};
    auto p = bytes.data() + prefix.size();
    Record record{{load_little_u64(p), load_little_u64(p + 8),
                   load_little_u64(p + 16), load_little_u64(p + 24)}};
    std::copy_n(p + 32, 32, record.voted_block.begin());
    Bytes tail = Bytes(bytes).subspan(base);
    if (record.marks.committed) {
        auto qc = take(tail);
        if (!qc || tail.empty() || tail.size() > max_block) return {};
        record.lock = decode_qc(*qc);
        if (!record.lock || record.lock->view != record.marks.committed ||
            !voter.import_block || voter.import_block(tail) != record.lock->block) return {};
        append(record.prepare, *qc);
        append(record.block, tail);
    } else if (!tail.empty()) return {};
    return record;
}
}

bool RoundOne::initialize(VoteWatermarks marks) const {
    DirectoryLock guard(directory);
    return !marks.committed && valid_bls_key(voter_key) && guard.acquire() &&
           std::filesystem::is_empty(directory) && save(*this, Record{marks});
}

std::optional<Data> RoundOne::reserve(const Header& h, uint64_t current, uint64_t view,
    const Certificate& justify, const Certificate& lock, std::span<const Header> ancestors,
    std::span<const Address> validators, uint64_t tenure, Bytes leader_key,
    Bytes proposal_signature, uint64_t now) const {
    if (lock.view > current || !proposal_header_ok(h, view, justify, validators, tenure) ||
        !deferred_lock_ok(h, justify, lock, ancestors) || !live_time_ok(h.time, now) ||
        !verify_seal(h, leader_key)) return {};

    auto message = vote_message(VotePhase::proposal, chain_id, genesis, view, h.hash);
    if (!verify_bls_signature(leader_key, message, proposal_signature)) return {};

    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto record = load(*this);
    if (!record || !record->marks.may_vote(current, view) ||
        (record->lock && !deferred_lock_ok(h, justify, *record->lock, ancestors))) return {};
    record->marks.voted = view;
    record->voted_block = h.hash;
    if (!save(*this, *record)) return {};
    return vote_message(VotePhase::prepare, chain_id, genesis, view, h.hash);
}

std::optional<Data> RoundOne::reserve_commit(uint64_t current, Bytes prepare_qc, Bytes block,
                                            std::span<const Data> keys) const {
    if (!import_block || block.empty() || block.size() > max_block ||
        std::ranges::find(keys, voter_key) == keys.end()) return {};
    auto cert = verify_qc(prepare_qc, keys, chain_id, genesis, VotePhase::prepare);
    if (!cert || cert->view != current) return {};

    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto record = load(*this);
    if (!record || !record->marks.may_commit(current, cert->view) ||
        record->marks.voted != current || record->voted_block != cert->block ||
        import_block(block) != cert->block) return {};
    record->marks.committed = current;
    record->lock = cert;
    record->prepare.assign(prepare_qc.begin(), prepare_qc.end());
    record->block.assign(block.begin(), block.end());
    if (!save(*this, *record)) return {};

    return vote_message(VotePhase::commit, chain_id, genesis, current, cert->block);
}

bool RoundOne::verify_decide(Bytes commit_qc, std::span<const Data> keys) const {
    auto cert = verify_qc(commit_qc, keys, chain_id, genesis, VotePhase::commit);
    if (!cert) return false;
    DirectoryLock guard(directory);
    if (!guard.acquire()) return false;
    auto record = load(*this);
    return record && record->lock && record->lock->view == cert->view &&
           record->lock->block == cert->block &&
           verify_qc(record->prepare, keys, chain_id, genesis, VotePhase::prepare);
}
}
