#include "voting.hpp"
#include "checkpoint.hpp"
#include "seal.hpp"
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

bool save(const RoundOne& voter, VoteWatermarks marks, const Hash& block) {
    auto bytes = identity(voter);
    for (auto view : {marks.voted, marks.committed, marks.timed_out, marks.floor}) {
        unsigned char value[8];
        store_little_u64(value, view);
        append(bytes, value);
    }
    append(bytes, block);
    append(bytes, keccak(bytes));
    return save_headers(voter.directory / "round1",
        {reinterpret_cast<const char*>(bytes.data()), bytes.size()}) == PublishResult::synced;
}

std::optional<VoteWatermarks> load(const RoundOne& voter) {
    auto prefix = identity(voter);
    Data bytes(prefix.size() + 4 * 8 + 32);
    Hash checksum;
    std::ifstream file(voter.directory / "round1", std::ios::binary);
    if (!file.read(reinterpret_cast<char*>(bytes.data()), bytes.size()) ||
        !file.read(reinterpret_cast<char*>(checksum.data()), checksum.size()) ||
        file.peek() != EOF || file.bad() || checksum != keccak(bytes) ||
        !std::equal(prefix.begin(), prefix.end(), bytes.begin())) return {};
    auto p = bytes.data() + prefix.size();
    return VoteWatermarks{load_little_u64(p), load_little_u64(p + 8),
                          load_little_u64(p + 16), load_little_u64(p + 24)};
}
}

bool RoundOne::initialize(VoteWatermarks marks) const {
    DirectoryLock guard(directory);
    return valid_bls_key(voter_key) && guard.acquire() &&
           std::filesystem::is_empty(directory) && save(*this, marks, {});
}

std::optional<Data> RoundOne::reserve(const Header& h, uint64_t current, uint64_t view,
    const Certificate& justify, const Certificate& lock, std::span<const Header> ancestors,
    std::span<const Address> validators, uint64_t tenure, Bytes leader_key,
    Bytes proposal_signature, uint64_t now) const {
    if (lock.view > current || !proposal_header_ok(h, view, justify, validators, tenure) ||
        !deferred_lock_ok(h, justify, lock, ancestors) || !live_time_ok(h.time, now) ||
        !verify_seal(h, leader_key)) return {};

    Data message{'N','4','2','H','2','V','4',1};
    message.resize(120);
    store_little_u64(message.data() + 8, chain_id);
    std::copy(genesis.begin(), genesis.end(), message.begin() + 16);
    store_little_u64(message.data() + 48, view);
    std::copy(h.hash.begin(), h.hash.end(), message.begin() + 56);
    if (!verify_bls_signature(leader_key, message, proposal_signature)) return {};

    DirectoryLock guard(directory);
    if (!guard.acquire()) return {};
    auto marks = load(*this);
    if (!marks || !marks->may_vote(current, view)) return {};
    marks->voted = view;
    if (!save(*this, *marks, h.hash)) return {};
    message[7] = 2;
    message.resize(88);
    return message;
}
}
