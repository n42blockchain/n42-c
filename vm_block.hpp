#pragma once
#include "genesis.hpp"
#include "transfer.hpp"
#include "voting.hpp"
#include <chrono>
#include <future>

namespace n42 {
class Feed;
class History;
class PeerSocket;
class Pool;
class Rpc;
struct RpcLimits;

// Read the same clock as the slot wait, including immediately after a second boundary.
inline uint64_t wall_seconds() {
    using namespace std::chrono;
    return floor<seconds>(system_clock::now()).time_since_epoch().count();
}

struct ReplayVM {
    ReplayVM(uint64_t chain, const ForkTimes& forks) : chain_id(chain), forks(forks) {}
    explicit ReplayVM(const boost::json::object& genesis, bool record = false, bool snapshots = false);
    bool apply(const Header& h, const Header* child, std::span<const codec::Data> raw,
               std::span<const Reward> paid);

    uint64_t chain_id;
    ForkTimes forks;
    Accounts accounts;
    StateTree state;
    std::optional<codec::Data> journal;
    size_t checked_blocks{}, checked_txs{}, tip_txs{};
};

// Serialized local voting on direct successors of the durable committed tip.
class ProfileVoter {
public:
    size_t range_limit = 256 << 20; // Of the blocks that one answer brings, and one more.
private:
    RoundOne local;
    Pool* pending_pool;
    struct Queries;
    mutable std::shared_ptr<Queries> queries;
    boost::json::object genesis;
    Header genesis_header;
    std::vector<Address> members;
    std::vector<codec::Data> keys;
    uint64_t tenure, epoch_length;
    ForkTimes forks;
    ViewTiming timing;

    std::optional<codec::Data> encode_certificate(codec::Bytes certificate, codec::Data* decisions) const;
    std::optional<codec::Data> reserve_round(const Header& h, codec::Bytes block, uint64_t view,
        codec::Bytes justify, std::optional<codec::Bytes> signature, uint64_t now, bool allow_repeat = false) const;
    bool read_timeout(codec::Bytes bare, uint32_t& sender, codec::Bytes& qc, codec::Bytes& sig) const;
    std::optional<Certificate> verify_high(codec::Bytes qc, VotePhase& phase) const;
    std::optional<uint64_t> adopt_high(uint64_t current, const Certificate& cert, codec::Bytes qc,
        codec::Bytes block, VotePhase phase, uint64_t carrier = 0, bool allow_locked_parent = false) const;
    struct Confirmed;
    mutable std::shared_ptr<Confirmed> cached;
    struct Saving;
    mutable std::shared_ptr<Saving> saving; // Of the confirmed state.
    // A relay of the same proposal or its PrepareQC may not serve the body.
    mutable codec::Hash proposal_hash{};
    mutable std::shared_ptr<const codec::Data> proposal_body;
    mutable std::shared_ptr<const codec::Data> arrived; // The block of a proposal while reserve_round works on it, which handles no message.
    codec::Bytes proposed() const { return proposal_body ? codec::Bytes(*proposal_body) : codec::Bytes{}; }
    mutable codec::Data latest_tc;
    std::optional<uint64_t> adopt_timeout(uint64_t current, codec::Bytes tc,
        const std::function<codec::Data(const codec::Hash&)>& lookup, uint64_t scheduled = 0) const;
    mutable const char* vote_failure{};
    mutable uint64_t waiting_view{};
    mutable bool refused_child{}; // Scoped to one serialized gossip delivery.
    mutable bool missing{}; // The last replay lacked ancestors of its block.
    mutable uint64_t gap{}; // View of a verified certificate that names such a block.
    mutable PeerSocket* proposer_link{}; // Of the message that is handled. Read while this seat works on it.
    mutable uint64_t unfetched{}; // View of a verified certificate whose block didn't come.
    mutable bool behind_{};
    mutable std::optional<uint64_t> gap_height; // Where the last gap sent us to catch up.
    mutable std::chrono::milliseconds gap_wait{}; // Before another catch-up there.
    mutable std::chrono::steady_clock::time_point gap_until{};
    bool excuse_gap(const PeerSocket* bearer) const;
    bool skip_gap(const PeerSocket* bearer) const;
    std::nullopt_t drop_route(PeerSocket* peer) const;
    bool remember(Confirmed&& confirmed, int64_t journal_start = 0) const;
    std::optional<Certificate> recover_tip(uint64_t& persisted_view) const;
    struct Executions;
    std::shared_ptr<Executions> executions; // Empty unless share_executions was called.
    bool unexecuted{}, header_vote{}, early_body{};
    mutable uint64_t writing_view{};
    mutable std::shared_future<bool> writing_body;
    bool body_ready(uint64_t view) const { return view != writing_view || !writing_body.valid() || writing_body.get(); }
    unsigned frame_threads{};
    std::shared_ptr<Feed> feed;
    struct RoundCheck;
    mutable std::weak_ptr<RoundCheck> round_check;
    // What a seat of vote_unexecuted has checked for its Vote, until the Decide of that view or the next full replay.
    // It copies nothing: it holds the shared body of that one block, and of its parent for the lock from before.
    mutable std::shared_ptr<RoundCheck> vote_check;
    mutable std::optional<RoundOne::ReplayCheck> tip_check;
    size_t feed_limit{}; // Transactions in a block.
    struct Fed;
    mutable std::shared_ptr<Fed> fed; // The last batch and the block that got it.
    using Old = std::pair<std::shared_ptr<const void>, std::shared_ptr<const void>>;
    Old settle() const; // Before `cached` goes, or changes under the next batch. Returns the layers that it needs no more.
    std::shared_ptr<History> account_history;
    struct BuildContext;
    using ReplayBlocks = std::vector<std::shared_ptr<const codec::Data>>;
    std::shared_ptr<const codec::Data> replay_body(codec::Bytes block) const;
    std::optional<Certificate> history(RoundOne& voter, ReplayVM& vm, ReplayBlocks& blocks,
        std::optional<codec::Hash>& anchor, codec::Data* proof, uint64_t* persisted_view, codec::Data* high = nullptr) const;
    bool names_older(const Certificate& qc, const Header& anchor) const;
    std::optional<Certificate> replay(RoundOne& voter, codec::Bytes candidate = {},
        Confirmed* confirmed = nullptr, uint64_t* persisted_view = nullptr, BuildContext* build = nullptr,
        Certificate* lock = nullptr) const;

public:
    // Throws on invalid trusted genesis or signer configuration.
    ProfileVoter(RoundOne voter, const boost::json::object& config, Pool* pool = nullptr);
    // Stop all users of the returned reference before the index is discarded.
    Rpc& enable_rpc(const RpcLimits& limits, std::function<void()> stop);
    // Experimental. Execute each block once, recover its senders on that many threads and store its bytes once.
    // Throws except on test chains.
    void share_executions(unsigned threads, bool frames = false);
    // For load tests on chain 1220: vote on what the leader executed. All checks that need no execution stay.
    // Implies share_executions. Such a seat never leads.
    void vote_unexecuted(unsigned threads, bool frames = false);
    void vote_header(unsigned threads, bool frames = false);
    // For load tests, after share_executions: blocks take their transactions from the feed, up to `limit` each.
    void load_from(std::shared_ptr<Feed> source, size_t limit);
    // After share_executions: each decided block adds what its accounts were before it.
    void keep_history(std::shared_ptr<History> history);
    struct ExecutionCount { size_t blocks, reused, ahead, borrowed, prepacked, shared_seals; };
    ExecutionCount execution_count() const;
    void serve(PeerSocket& peer) const;
    std::optional<uint64_t> recover_view(std::span<const std::reference_wrapper<PeerSocket>> peers,
        uint32_t stream, uint64_t current) const;
    // Caller-owned work on the serialized consensus path. Zero means inactive.
    uint64_t pending_commit_view{}, collecting_commit_view{};
    enum class Batch { exact, transfer_pool, contract_pool };
    // Seal only. propose_peers still reserves the proposal and vote together.
    std::optional<codec::Data> build_block(uint64_t current, codec::Bytes commit_qc, uint64_t slot_time,
        std::span<const codec::Data> transactions, const std::function<codec::Data(codec::Bytes)>& sign,
        Batch batch = Batch::exact) const;
    std::optional<codec::Data> build_empty_block(uint64_t current, codec::Bytes commit_qc, uint64_t slot_time,
        const std::function<codec::Data(codec::Bytes)>& sign) const {
        return build_block(current, commit_qc, slot_time, {}, sign);
    }
    struct ConsensusResult {
        uint64_t view;
        codec::Data vote; // Empty for state updates without a vote.
        uint64_t replay_after{}; // Proposal awaits finality of this parent view.
        bool held_for_commit{}; // Recheck the proof when B+ clears, even without a child.
        uint64_t finalized{}; // Only set after accepting Decide.
    };
    struct LeaderProposal {
        std::shared_ptr<const codec::Data> block;
        ConsensusResult round;
        std::future<bool> syncing{};
    };
    struct Tick {
        std::optional<uint64_t> now; // With nullopt, wait for a leader slot or sample time at receipt.
        std::span<const codec::Data> pending;
        uint32_t stream; // Fresh lookup or push stream. Zero disables leader push.
        bool timeout{}; // Collect timeouts instead of leading or following.
    };
    struct ViewClock {
        uint64_t view{}, finalized{}, timeouts{};
        std::chrono::steady_clock::time_point deadline{};
        uint64_t left{}; // The view that was left early for a dropped link.
    };
    // The last run_views ended at a verified certificate for blocks that are missing here. Catch up before the next.
    bool behind() const { return behind_; }
    // Pass zero to resume from disk. Stop at the current view when next(view, leading) returns no work.
    std::optional<uint64_t> run_views(std::span<const std::reference_wrapper<PeerSocket>> peers,
        uint64_t current, const std::function<std::optional<Tick>(uint64_t, bool)>& next,
        const std::function<codec::Data(codec::Bytes)>& sign, bool automatic = false, ViewClock* clock = nullptr) const;
    // Use the latest due slot at a fixed time, or wait for the next live slot.
    std::optional<LeaderProposal> lead_peers(std::span<const std::reference_wrapper<PeerSocket>> peers,
        uint64_t current, std::optional<uint64_t> now, std::span<const codec::Data> pending,
        const std::function<codec::Data(codec::Bytes)>& sign, uint32_t push_stream) const;
    // Return the terminal gossip packet (Decide or a proof that advanced the view).
    std::optional<codec::Data> lead_round(std::span<const std::reference_wrapper<PeerSocket>> peers,
        uint64_t current, uint64_t now, std::span<const codec::Data> pending,
        const std::function<codec::Data(codec::Bytes)>& sign, uint32_t push_stream, uint64_t finalized = 0) const;
    std::optional<ConsensusResult> propose_peers(std::span<const std::reference_wrapper<PeerSocket>> peers,
        codec::Bytes block, uint64_t current, codec::Bytes justify, uint64_t now,
        const std::function<codec::Data(codec::Bytes)>& sign, uint32_t push_stream = 0) const;
    std::optional<ConsensusResult> vote_peer(PeerSocket& socket, uint32_t lookup_stream,
        uint64_t current, uint64_t now, const std::function<codec::Data(codec::Bytes)>& sign,
        uint64_t finalized = 0) const;
    // Use a fresh lookup stream ID. Only pass a finalized view after durable confirmation.
    std::optional<ConsensusResult> vote_peers(std::span<const std::reference_wrapper<PeerSocket>> peers,
        uint32_t lookup_stream, uint64_t current, std::optional<uint64_t> now,
        const std::function<codec::Data(codec::Bytes)>& sign, uint64_t finalized = 0) const;
    // Vote directly on a collected Prepared without waiting for a peer echo.
    std::optional<ConsensusResult> commit_peers(std::span<const std::reference_wrapper<PeerSocket>> peers,
        codec::Bytes prepared, codec::Bytes block, uint64_t current,
        const std::function<codec::Data(codec::Bytes)>& sign) const;
    struct TimeoutResult {
        uint64_t view;
        codec::Data tc; // Empty without a TC. A late Decide returns the current view.
        uint64_t finalized{}; // Only set after accepting Decide.
    };
    // With `leave` it returns after its own timeout is sent, if a link has ended by then.
    std::optional<TimeoutResult> timeout_peers(std::span<const std::reference_wrapper<PeerSocket>> peers,
        uint32_t lookup_stream, uint64_t current, const std::function<codec::Data(codec::Bytes)>& sign, bool leave = false) const;
    // Supply the proposal body to accept Decide while still collecting prepare votes.
    // Both peer collectors persist a matching decision before publishing it.
    std::optional<codec::Data> collect_peer(PeerSocket& socket, codec::Bytes local_vote, codec::Bytes block = {}) const;
    // Collect a signer quorum across ready connections, then publish on all open routes.
    std::optional<codec::Data> collect_peers(std::span<const std::reference_wrapper<PeerSocket>> peers,
        codec::Bytes local_vote, codec::Bytes block = {}, uint64_t finalized = 0) const;
    // Bind the decoder to the subscribed topic, never infer it from packet contents.
    enum class Topic { hotstuff_consensus, decisions };
    std::optional<ConsensusResult> handle_gossip(codec::Bytes packet,
        const std::function<codec::Data(const codec::Hash&)>& lookup, uint64_t current,
        uint64_t now, const std::function<codec::Data(codec::Bytes)>& sign,
        Topic topic = Topic::hotstuff_consensus,
        std::span<const std::reference_wrapper<PeerSocket>> live = {}) const;
    // The optional second publication is empty unless a Decide was formed.
    std::optional<codec::Data> collect_gossip(std::span<const codec::Data> packets,
        codec::Data* decisions = nullptr) const;
    // A single batch of bare votes for one phase, view and block. Returns Prepared or Decide.
    std::optional<codec::Data> collect_votes(std::span<const codec::Data> votes, size_t* checked = nullptr) const;
    // Decompressed E16 bare messages. Sign only after a durable reservation.
    std::optional<ConsensusResult> handle_consensus(codec::Bytes message, codec::Bytes block,
        uint64_t current, uint64_t now, const std::function<codec::Data(codec::Bytes)>& sign,
        const std::function<codec::Data(const codec::Hash&)>& lookup = {},
        std::span<const std::reference_wrapper<PeerSocket>> live = {}) const;
    std::optional<codec::Data> reserve(codec::Bytes block, uint64_t current, uint64_t view,
        codec::Bytes justify, codec::Bytes signature, uint64_t now) const;
    std::optional<codec::Data> reserve_commit(uint64_t current, codec::Bytes prepare, codec::Bytes block) const;
    std::optional<uint64_t> enter_commit(uint64_t current, codec::Bytes commit, codec::Bytes block) const;
    std::optional<uint64_t> enter_prepare(uint64_t current, codec::Bytes prepare, codec::Bytes block) const;
    std::optional<uint64_t> enter_timeout(uint64_t current, codec::Bytes tc, codec::Bytes block = {}) const;
    bool adopt_prepare(uint64_t current, codec::Bytes prepare, codec::Bytes block) const;
    std::optional<TimeoutVote> reserve_timeout(uint64_t current) const;
    bool decide(codec::Bytes commit, RoundCheck* check = nullptr) const;
    struct Source { PeerSocket* peer; uint64_t height; };
    bool catch_up(std::span<Source> sources, uint32_t& stream) const;
    bool catch_up(PeerSocket& peer, uint32_t& stream, uint64_t head, bool* failed = nullptr,
                  std::vector<codec::Data>* fetched = nullptr) const;
    std::optional<Certificate> recover() const;
private:
    std::shared_ptr<std::mutex> answering = std::make_shared<std::mutex>();
    std::optional<uint64_t> height_beside() const;
    bool catch_up_beside(std::span<Source> sources, uint32_t& stream, uint64_t saved) const;
    struct RoundResult {
        codec::Data packet;
        uint64_t view;
        uint64_t finalized;
    };
    std::optional<RoundResult> collect_phase(std::span<const std::reference_wrapper<PeerSocket>> peers,
        codec::Bytes local_vote, codec::Bytes block, uint64_t finalized, RoundCheck* check = nullptr) const;
    std::optional<RoundResult> drive_round(std::span<const std::reference_wrapper<PeerSocket>> peers,
        uint64_t current, std::optional<uint64_t> now, std::span<const codec::Data> pending,
        const std::function<codec::Data(codec::Bytes)>& sign, uint32_t push_stream, uint64_t finalized) const;
    std::shared_ptr<codec::Data> build_block(uint64_t current, codec::Bytes commit_qc, std::optional<uint64_t> slot_time,
        std::span<const codec::Data> transactions, const std::function<codec::Data(codec::Bytes)>& sign,
        Batch batch, codec::Data* tip_qc, std::span<const std::reference_wrapper<PeerSocket>> peers = {},
        std::future<bool>* syncing = nullptr) const;
};

struct BlockResult {
    std::vector<Receipt> receipts;
    uint64_t used{};
    codec::Hash requests{};
    bool parallel_transfers{};
};

// In offline replay, the next header commits this block's execution results. With `refused` the transactions that
// cannot be in the block are left out and named there, instead of failing it. `senders` holds them all, or none.
// With `next` it gets the fields that the next header repeats. The receipts root and the bloom are then computed
// beside the state. The bloom and the state each use up to `threads` threads.
std::optional<BlockResult> execute_block(Accounts& accounts, StateTree& state, const Header& h,
    uint64_t chain, const ForkTimes& forks, std::span<const codec::Data> raw, std::span<const Reward> rewards,
    const Header* child = nullptr, codec::Data* journal = nullptr, std::vector<size_t>* refused = nullptr,
    const SignedView& senders = {}, Header* next = nullptr, unsigned threads = 1);
}
