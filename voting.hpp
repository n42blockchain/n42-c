#pragma once
#include "header.hpp"
#include "codec.hpp"
#include <atomic>
#include <filesystem>
#include <functional>
#include <iosfwd>

namespace n42 {
std::ostream& node_log();
enum class VotePhase;
extern std::atomic_bool record_unwritable; // A write of the vote record or of a decision has failed.
std::optional<Header> block_header(codec::Bytes raw);

struct TimeoutVote {
    codec::Data message, high_qc;
    bool high_qc_finalized = false;
};

struct RoundOne {
    std::filesystem::path directory;
    uint64_t chain_id;
    codec::Hash genesis;
    codec::Data voter_key;

    // Independently import or confirm the full block and durable ancestry by hash.
    // Called under the directory lock, including on recovery. Must be idempotent.
    std::function<std::optional<codec::Hash>(codec::Bytes)> import_block{};

    std::optional<codec::Data> reserve_commit(uint64_t current, codec::Bytes prepare_qc,
        codec::Bytes block, std::span<const codec::Data> keys) const;
    std::optional<uint64_t> enter_commit(uint64_t current, codec::Bytes commit, codec::Bytes block,
        std::span<const codec::Data> keys) const;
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
    bool decide(codec::Bytes commit_qc, std::span<const codec::Data> keys) const;
    // Returns the order certificate (view zero for genesis). Stage importer effects until success.
    std::optional<Certificate> recover(std::span<const codec::Data> keys) const;

    // Provision once for a new signer. Never initialize during recovery.
    bool initialize(VoteWatermarks marks) const;
    // Instead of initialize(), for a node without a key: starts from a certified block whose ancestors it doesn't have.
    // The state before that block must be on the disk already. The record is written last, so before it nothing starts.
    bool start_from(codec::Bytes block, codec::Bytes commit_qc, std::span<const codec::Data> keys) const;
    // Makes a directory without a key the one of this voter, once. The committee starts together on the block here, with
    // void views after its certificate, or this voter's own record is lost and it waited for a commit above silent_until().
    bool join(std::span<const codec::Data> keys) const;
    // For a key whose record is lost: it signs nothing before others commit above that view.
    bool stay_silent(uint64_t through) const;
    std::optional<uint64_t> silent_until() const; // Only as long as the directory has no key.
    // Only at a start: removes the temporary files of state saves that a kill cut short.
    void remove_cut_saves() const;

    // Caller supplies a fully checked block, authenticated justify, current lock,
    // verified ancestry and the trusted leader key. Sign only the returned bytes.
    std::optional<codec::Data> reserve(const Header& h, uint64_t current, uint64_t view,
        const Certificate& justify, const Certificate& lock, std::span<const Header> ancestors,
        std::span<const Address> validators, uint64_t tenure, codec::Bytes leader_key,
        codec::Bytes proposal_signature, uint64_t now) const;
    std::optional<uint64_t> height() const;
    // The block that a peer asks for: the proposal at hand, one of the last 32 by its hash, any by its number, or one
    // that is saved but not published yet.
    codec::Data recent(uint64_t number, const codec::Hash* hash, codec::Bytes proposal) const;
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
    std::optional<uint64_t> lock_time() const;
    codec::Data locked_block(const codec::Hash& hash) const;
    codec::Data locked_block(std::optional<uint64_t> view, bool require_commit_vote) const;
    std::optional<codec::Data> process_prepare(uint64_t current, codec::Bytes prepare_qc,
        codec::Bytes block, std::span<const codec::Data> keys, bool allow_adoption) const;
    bool adopt_verified(const Certificate& cert, codec::Bytes qc, codec::Bytes block, VotePhase phase,
        bool allow_locked_parent = false) const;
    std::optional<uint64_t> enter_verified(uint64_t current, const Certificate& cert, codec::Bytes qc,
        codec::Bytes block, VotePhase phase, std::span<const codec::Data> keys, bool commit_work = false) const;
    std::optional<codec::Data> reserve_round(const Header& h, uint64_t current, uint64_t view,
        const Certificate& justify, const Certificate& lock, std::span<const Header> ancestors,
        std::span<const Address> validators, uint64_t tenure, codec::Bytes leader_key,
        std::optional<codec::Bytes> proposal_signature, uint64_t now, bool allow_repeat = false) const;
};
}
