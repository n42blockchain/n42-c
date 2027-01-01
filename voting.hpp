#pragma once
#include "header.hpp"
#include "codec.hpp"
#include <algorithm>
#include <filesystem>
#include <functional>
#include <sstream>
#include <memory>
#include <mutex>

namespace n42 {
struct node_log final : std::ostringstream {
    node_log();
    ~node_log();
};
enum class VotePhase;
std::optional<Header> block_header(codec::Bytes raw);

struct TimeoutVote {
    codec::Data message, high_qc;
    bool high_qc_finalized = false;
};

// Two views of one allocation need no look at the bytes.
inline bool same_bytes(codec::Bytes a, codec::Bytes b) {
    return a.size() == b.size() && (a.data() == b.data() || std::ranges::equal(a, b));
}

struct RoundOne {
    std::filesystem::path directory;
    uint64_t chain_id;
    codec::Hash genesis;
    codec::Data voter_key;

    // Independently import or confirm the full block and durable ancestry by hash.
    // Called under the directory lock, including on recovery. Must be idempotent.
    std::function<std::optional<codec::Hash>(codec::Bytes)> import_block{};

    struct ReplayCheck {
        uint64_t view{};
        codec::Hash hash{};
        std::shared_ptr<const codec::Data> body;
        codec::Data prepare, commit;
        decltype(import_block) import;
        std::function<bool()> current;
        void pin(const RoundOne& voter);
        void pin_tip(const RoundOne& voter, uint64_t height);
        bool matches(uint64_t round, const codec::Hash& requested, codec::Bytes candidate) const;
    };

    // With this, records name a block by its digest. The bytes stand once in their own file.
    // Without it they hold the bytes. Both forms are always read.
    struct Bodies {
        unsigned threads{1};
        std::mutex writer, mutex;
        std::vector<std::pair<codec::Hash, std::shared_ptr<const codec::Data>>> synced; // The last ones.
    };
    std::shared_ptr<Bodies> bodies{};
    bool sync_body(codec::Bytes block) const;
    bool sync_body(std::shared_ptr<const codec::Data> block) const; // Keeps the block without a copy.

    std::optional<codec::Data> reserve_commit(uint64_t current, codec::Bytes prepare_qc,
        codec::Bytes block, std::span<const codec::Data> keys) const;
    std::optional<uint64_t> enter_commit(uint64_t current, codec::Bytes commit, codec::Bytes block,
        std::span<const codec::Data> keys, ReplayCheck* check = nullptr) const;
    std::optional<uint64_t> enter_prepare(uint64_t current, codec::Bytes prepare_qc, codec::Bytes block,
        std::span<const codec::Data> keys) const;
    std::optional<uint64_t> enter_timeout(uint64_t current, codec::Bytes tc,
        std::span<const codec::Data> keys, uint64_t tenure, uint64_t epoch_length,
        codec::Bytes block = {}) const;
    bool adopt_prepare(uint64_t current, codec::Bytes prepare_qc, codec::Bytes block,
        std::span<const codec::Data> keys) const;
    std::optional<TimeoutVote> reserve_timeout(uint64_t current, std::span<const codec::Data> keys) const;
    bool verify_decide(codec::Bytes commit_qc, std::span<const codec::Data> keys) const;

    // Publish the certified branch above the committed tip. Replay before voting on restart.
    bool decide(codec::Bytes commit_qc, std::span<const codec::Data> keys, ReplayCheck* check = nullptr) const;
    // Returns the order certificate (view zero for genesis). Stage importer effects until success.
    std::optional<Certificate> recover(std::span<const codec::Data> keys) const;

    // Provision once for a new signer. Never initialize during recovery.
    bool initialize(VoteWatermarks marks) const;
    // Only at a start: removes the temporary files of state saves that a kill cut short.
    void remove_cut_saves() const;

    // Caller supplies a fully checked block, authenticated justify, current lock,
    // verified ancestry and the trusted leader key. Sign only the returned bytes.
    std::optional<codec::Data> reserve(const Header& h, uint64_t current, uint64_t view,
        const Certificate& justify, const Certificate& lock, std::span<const Header> ancestors,
        std::span<const Address> validators, uint64_t tenure, codec::Bytes leader_key,
        codec::Bytes proposal_signature, uint64_t now) const;
    std::optional<uint64_t> height() const;
private:
    friend class ProfileVoter;
    bool publish_range(uint64_t height, std::span<const codec::Data> blocks, const Certificate& cert,
                       codec::Bytes proof) const;
    std::optional<Certificate> recover(std::span<const codec::Data> keys, codec::Data* tip_qc,
        uint64_t* persisted_view = nullptr, uint64_t start = 1, codec::Data* high_qc = nullptr) const;
    std::optional<bool> may_propose(uint64_t current) const;
    std::optional<uint64_t> lock_view() const;
    codec::Data highest_qc() const;
    codec::Data decision_block(uint64_t number) const;
    codec::Hash rival_of(uint64_t number, const Certificate& commit) const;
    codec::Data recent(uint64_t number, const codec::Hash* hash, codec::Bytes proposal) const;
    std::optional<uint64_t> lock_time() const;
    codec::Data locked_block(const codec::Hash& hash) const;
    codec::Data locked_block(std::optional<uint64_t> view, bool require_commit_vote) const;
    std::optional<codec::Data> process_prepare(uint64_t current, codec::Bytes prepare_qc,
        codec::Bytes block, std::span<const codec::Data> keys, bool allow_adoption, ReplayCheck* check = nullptr) const;
    bool adopt_verified(const Certificate& cert, codec::Bytes qc, codec::Bytes block, VotePhase phase,
        bool allow_locked_parent = false) const;
    std::optional<uint64_t> enter_verified(uint64_t current, const Certificate& cert, codec::Bytes qc,
        codec::Bytes block, VotePhase phase, std::span<const codec::Data> keys, bool commit_work = false) const;
    std::optional<codec::Data> reserve_round(const Header& h, uint64_t current, uint64_t view,
        const Certificate& justify, const Certificate& lock, std::span<const Header> ancestors,
        std::span<const Address> validators, uint64_t tenure, codec::Bytes leader_key,
        std::optional<codec::Bytes> proposal_signature, uint64_t now, bool allow_repeat = false,
        ReplayCheck* check = nullptr) const;
};
}
