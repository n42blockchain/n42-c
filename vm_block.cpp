#include "vm_block.hpp"
#include "parallel.hpp"
#include "void_views.hpp"
#include "block_zero.hpp"
#include "allocation.hpp"
#include "trie.hpp"
#include "inclusion.hpp"
#include "gas.hpp"
#include "genesis.hpp"
#include "checkpoint.hpp"
#include "deep_stack.hpp"
#include "peer.hpp"
#include "feed.hpp"
#include "history.hpp"
#include "pool.hpp"
#include "rpc.hpp"
#include "recording.hpp"
#include "seal.hpp"
#include "contract.hpp"
#include "journal.hpp"
#include "system_calls.hpp"
#include <algorithm>
#include <atomic>
#include <boost/algorithm/hex.hpp>
#include <iostream>
#include <chrono>
#include <future>
#include <set>
#include <thread>
#include <blst.h>
#include <boost/json.hpp>
#include <boost/endian/conversion.hpp>

namespace n42 {
using namespace codec;

ReplayVM::ReplayVM(const boost::json::object& genesis, bool record, bool snapshots)
  : chain_id(genesis.at("config").at("chainId").to_number<uint64_t>()),
    forks(fork_times(genesis.at("config").as_object())),
    accounts(read_accounts(genesis.at("alloc").as_object()).value()), state(snapshots) {
    auto initial = changes({}, accounts);
    state.apply(initial);
    if (record) journal = encode_batch(initial);
}

bool ReplayVM::apply(const Header& h, const Header* child, std::span<const codec::Data> raw,
                     std::span<const Reward> paid) {
    auto result = execute_block(accounts, state, h, chain_id, forks, raw, paid, child, journal ? &*journal : nullptr);
    if (!result || result->receipts.size() != raw.size()) return false;
    if (child) {
        ++checked_blocks;
        checked_txs += raw.size();
    } else tip_txs = raw.size();
    return true;
}

static void log_failure(const Header& h, std::string_view transaction, std::string_view reason) {
    std::string hash = "0x";
    boost::algorithm::hex_lower(h.hash.begin(), h.hash.end(), std::back_inserter(hash));
    node_log() << "Execution failed height=" << h.number << " hash=" << hash << " tx=" << transaction
              << " reason=" << reason << '\n';
}

std::optional<BlockResult> execute_block(Accounts& accounts, StateTree& state, const Header& h,
    uint64_t chain, const ForkTimes& forks, std::span<const codec::Data> raw, std::span<const Reward> rewards,
    const Header* child, codec::Data* journal, std::vector<size_t>* refused, const SignedView& senders,
    Header* next, unsigned threads) {
    if (!senders.empty() && senders.size() != raw.size()) throw std::logic_error("senders of another block");
    BlockResult result;
    auto fail = [&](const Header& offending, std::string_view reason, bool transaction = false) -> std::optional<BlockResult> {
        log_failure(offending, transaction ? std::to_string(result.receipts.size()) : "none", reason);
        return {};
    };
    const BlockRules rules{.osaka = h.time < forks.amsterdam, .falcon = true};
    if (h.time < forks.osaka) return fail(h, "its time is before osakaTime");
    std::optional<ExecutionTeam> team;
    if (chain == 1220 && threads > 1 && !ExecutionTeam::current) {
        const auto* enabled = std::getenv("N42_EXEC_TEAM");
        if (enabled && std::string_view(enabled) == "1") team.emplace(threads);
    }
    auto staged = accounts;
    if (!run_system_calls(staged, h, chain, nullptr, {}, rules)) return fail(h, "pre-transaction system call");
    std::vector<Account*> places;
    if (threads > 1 && !senders.empty()) {
        std::vector<Address> needed(2 * senders.size());
        in_parallel(senders.size(), 1024, threads, [&](size_t from, size_t to) {
            for (size_t i = from; i < to; ++i) {
                needed[2 * i] = senders[i].sender;
                needed[2 * i + 1] = senders[i].tx.to.value_or(senders[i].sender);
            }
        });
        places = staged.load(needed, threads);
    }
    result.receipts.reserve(raw.size());
    TransferGas gas;
    result.parallel_transfers = !places.empty() && raw.size() >= 512 &&
        execute_transfers(staged, gas, h, senders, places, threads, result.receipts, rules.osaka);
    if (!result.parallel_transfers) for (const auto& bytes : raw) {
        const auto* known = senders.empty() ? nullptr : &senders[&bytes - raw.data()];
        auto* const* place = places.empty() ? nullptr : &places[2 * (&bytes - raw.data())];
        auto receipt = known ? execute_transfer(staged, gas, h, *known, place ? place[0] : nullptr, place ? place[1] : nullptr, rules.osaka)
                             : execute_transfer(staged, gas, h, chain, bytes, rules.osaka);
        if (!receipt) {
            places.clear(); // A contract may remove accounts.
            std::string reason;
            receipt = known ? execute_contract(staged, gas, h, chain, *known, &reason, nullptr, rules)
                            : execute_contract(staged, gas, h, chain, bytes, &reason, nullptr, rules);
            if (!receipt && refused) {
                refused->push_back(&bytes - raw.data());
                continue;
            }
            if (!receipt) return fail(h, reason.empty() ? "transaction rejected" : reason, true);
        }
        result.receipts.push_back(std::move(*receipt));
    }
    if (!run_system_calls(staged, h, chain, &result.requests, result.receipts, rules)) return fail(h, "post-transaction system call or deposit event");
    for (const auto& reward : rewards) credit(staged[reward.address], reward.wei);
    result.used = std::max(gas.regular, gas.state);
    if (child) {
        if (child->used != result.used) return fail(*child, "gas used mismatch");
        if (child->requests_hash != result.requests) return fail(*child, "requests hash mismatch");
        if (child->receipts_root != receipts_root(result.receipts)) return fail(*child, "receipts root mismatch");
        if (child->bloom != logs_bloom(result.receipts)) return fail(*child, "logs bloom mismatch");
    }
    // The receipts are final here. Their root and bloom need nothing of the state.
    std::future<Hash> receipts;
    std::future<decltype(Header::bloom)> bloom;
    if (next) {
        receipts = std::async(std::launch::async, [&] { return receipts_root(result.receipts, threads); });
        bloom = std::async(std::launch::async, [&] { return logs_bloom(result.receipts, threads); });
    }
    if (child) {
        auto writes = changes(accounts, staged, threads);
        auto undo = state.apply_reversible(writes);
        if (child->state_root != state.root()) {
            if (!state.rollback(std::move(undo))) throw std::logic_error("state rollback failed");
            return fail(*child, "state root mismatch");
        }
        if (journal) codec::append(*journal, encode_batch(writes));
    } else if (threads > 1) {
        auto leaves = ordered_changes(accounts, staged, threads);
        state.apply_ordered(leaves, threads);
        in_parallel(leaves.size(), 1, threads, [&](size_t i, size_t) { StateTree::Leaves::value_type().swap(leaves[i]); });
    } else state.apply(changes(accounts, staged));
    if (next) {
        next->state_root = state.root(threads);
        next->used = result.used;
        next->requests_hash = result.requests;
        next->receipts_root = receipts.get();
        next->bloom = bloom.get();
    }
    accounts = std::move(staged);
    return result;
}


ProfileVoter::ProfileVoter(RoundOne voter, const boost::json::object& config, Pool* pool)
    : local(std::move(voter)), pending_pool(pool), genesis(config) {
    auto zero = block_zero(genesis);
    if (!zero || keccak(*zero) != local.genesis ||
        genesis.at("config").at("chainId").to_number<uint64_t>() != local.chain_id)
        throw std::invalid_argument("voter genesis mismatch");
    genesis_header = decode_header(*zero).value();
    const auto& hs = genesis.at("config").at("hotstuff");
    timing = {hs.at("validators").as_array().size(), hs.at("baseTimeoutMs").to_number<uint64_t>(),
              hs.at("maxTimeoutMs").to_number<uint64_t>(), hs.at("blockIntervalMs").to_number<uint64_t>(),
              decode_header(*zero).value().time};
    tenure = hs.at("leaderTenure").to_number<uint64_t>();
    epoch_length = hs.at("epochLength").to_number<uint64_t>();
    forks = fork_times(genesis.at("config").as_object());
    for (const auto& v : hs.at("validators").as_array()) {
        Address address;
        std::ranges::copy(unhex(v.at("address").as_string()), address.begin());
        members.push_back(address);
        keys.push_back(unhex(v.at("blsKey").as_string()));
    }
    if (!local.voter_key.empty() && std::ranges::find(keys, local.voter_key) == keys.end())
        throw std::invalid_argument("voter outside committee");
}

static SenderState sender_state(const Accounts& accounts, const Address& sender) {
    auto it = accounts.find(sender);
    if (it == accounts.end()) return {};
    const auto& a = it->second;
    return {a.nonce, a.balance, !a.code.empty()};
}

struct ProfileVoter::Confirmed {
    uint64_t height{}, snapshot{};
    Accounts accounts;
    StateTree tree;
    std::vector<std::pair<Address, SenderState>> senders{};
    struct Applied {
        Accounts after;
        std::vector<Receipt> receipts;
    };
    std::optional<Applied> applied{};
    Hash block{}; // The one that follows this state, if known.
    uint64_t id = next_id(); // Tells the states that forks borrow apart.

    static uint64_t next_id() {
        static std::atomic<uint64_t> last;
        return ++last;
    }

    void after_execution(const Accounts& accounts, const Pool* pool) {
        if (!pool || !pool->size()) return;
        for (const auto& [key, account] : accounts.touched({}))
            if (pool->next_nonce(*key)) senders.emplace_back(*key, SenderState{account->nonce, account->balance, !account->code.empty()});
    }
};

struct ProfileVoter::RoundCheck : RoundOne::ReplayCheck {
    Confirmed confirmed;
};

// What the last blocks did, for the later steps of the same round. An entry belongs to the exact bytes of its block,
// which hold the parent's hash and the state root before it. Its state borrows the confirmed one, so it ends when that leaves its branch.
struct ProfileVoter::Executions {
    struct One {
        Header header; // Its state_root is the root before this block.
        std::shared_ptr<const Data> bytes;
        Accounts accounts;
        StateTree state;
        std::vector<Receipt> receipts{};
        Header next{}; // Only the fields that the next header repeats.
        size_t fingerprint{};
    };
    static constexpr size_t most = 8;
    unsigned threads;
    uint64_t base{}; // Id of the borrowed state. Zero when the states borrow nothing.
    std::vector<std::shared_ptr<const One>> kept{};
    ExecutionCount count{};
    bool share_sealed{};

    void borrow(uint64_t id) {
        if (id != base) kept.clear();
        base = id;
    }

    static size_t fingerprint(Bytes block) {
        return std::hash<std::string_view>{}({reinterpret_cast<const char*>(block.data()), block.size()});
    }

    std::shared_ptr<const One> find(Bytes block) const {
        bool possible = false;
        for (const auto& one : kept) {
            if (one->bytes->size() != block.size()) continue;
            if (one->bytes->data() == block.data()) return one;
            possible = true;
        }
        if (!possible) return {};
        // A hash only selects a candidate. Compare all bytes before trusting an external span.
        if (share_sealed) {
            auto h = block_header(block);
            if (h) for (const auto& one : kept)
                if (one->header.seal_hash == h->seal_hash && std::ranges::equal(*one->bytes, block)) return one;
            return {};
        }
        const auto hash = fingerprint(block);
        for (const auto& one : kept)
            if (one->fingerprint == hash && std::ranges::equal(*one->bytes, block)) return one;
        return {};
    }

    // Empty raw data stands for a checked block.
    std::shared_ptr<const One> run(const Header& h, const std::shared_ptr<const Data>& bytes, const Accounts& accounts, const StateTree& state,
        uint64_t chain, const ForkTimes& forks, std::span<const Data> raw, std::span<const Reward> paid, std::span<const Signed> senders) {
        if (h.state_root != state.root(threads)) return {};
        if (auto one = find(*bytes)) {
            ++count.reused;
            return one;
        }
        auto one = std::make_shared<One>(One{h, {}, accounts, state});
        auto result = execute_block(one->accounts, one->state, h, chain, forks, raw, paid, nullptr, nullptr, nullptr, senders,
                                    &one->next, threads);
        if (!result) return {};
        one->bytes = bytes;
        one->receipts = std::move(result->receipts);
        keep(one);
        return one;
    }

    void keep(const std::shared_ptr<One>& one, bool executed = true) {
        count.blocks += executed;
        if (!share_sealed) one->fingerprint = fingerprint(*one->bytes);
        one->accounts.freeze();
        one->state.freeze();
        if (kept.size() == most) kept.erase(kept.begin());
        kept.push_back(one);
    }

    // Keep the decided block and what follows it.
    void decided(const Confirmed& state) {
        borrow(state.id);
        std::set<Hash> line{state.block};
        std::erase_if(kept, [&](const auto& one) {
            if (one->header.hash != state.block && !line.contains(one->header.parent)) return true;
            line.insert(one->header.hash);
            return false;
        });
    }
};

void ProfileVoter::share_executions(unsigned threads, bool frames) {
    // No chain with real seats may depend on this.
    const auto chain = local.chain_id;
    if (!threads || (chain != 7742 && chain != 1220 && (chain < 1300 || chain > 1399)))
        throw std::invalid_argument("shared executions are for test chains only");
    if (frames && chain != 1220) throw std::invalid_argument("frame roots require chain 1220");
    frame_threads = frames ? threads : 0;
    executions = std::make_shared<Executions>(Executions{threads});
    if (!local.bodies) local.bodies = std::make_shared<RoundOne::Bodies>();
    local.bodies->threads = threads;
}

void ProfileVoter::vote_unexecuted(unsigned threads, bool frames) {
    // The constructor has refused a genesis with other settings .
    if (local.chain_id != 1220 || local.voter_key.empty())
        throw std::invalid_argument("votes without execution are for load tests on chain 1220 only");
    share_executions(threads, frames);
    unexecuted = true;
    uint64_t seat = std::ranges::find(keys, local.voter_key) - keys.begin();
    if (!seat && tenure == 1) seat = keys.size(); // View zero is genesis.
    if (seat <= UINT64_MAX / tenure)
        node_log() << "This seat cannot propose. Its first turn from genesis is view " << std::max<uint64_t>(1, seat * tenure) << ".\n";
    const auto* enabled = std::getenv("N42_EARLY_BODY");
    early_body = enabled && std::string_view(enabled) == "1";
}

void ProfileVoter::vote_header(unsigned threads, bool frames) {
    vote_unexecuted(threads, frames);
    local.bodies.reset(); // Persist the header inline in the vote record.
    header_vote = true;
}

struct ProfileVoter::Fed {
    Hash block;
    Feed::Batch batch;
    // The batch for the block after it, executed while the votes come in. Its state borrows the confirmed one.
    struct Next {
        uint64_t base;
        Header header{};
        Accounts accounts;
        StateTree state;
        Feed::Batch batch{};
        Data packed{};
        Hash root{};
        std::vector<size_t> refused{};
        std::optional<BlockResult> done{};
        Header after{};
    };
    std::shared_ptr<const Executions::One> parent{}; // Of the next batch.
    std::future<Next> next{};
    bool decided{};
};

ProfileVoter::Old ProfileVoter::settle() const {
    if (fed && fed->next.valid()) {
        feed->hurry(true);
        fed->next.wait();
    }
    if (!cached) return {};
    return {cached->accounts.cut(), cached->tree.cut()};
}

void ProfileVoter::load_from(std::shared_ptr<Feed> source, size_t limit) {
    if (!executions || unexecuted || !source || !limit) throw std::invalid_argument("a feed needs shared executions");
    const auto* enabled = std::getenv("N42_SHARE_SEALED");
    executions->share_sealed = local.chain_id == 1220 && enabled && std::string_view(enabled) == "1";
    feed = std::move(source);
    feed_limit = limit;
}

void ProfileVoter::keep_history(std::shared_ptr<History> history) {
    if (!executions || unexecuted) throw std::invalid_argument("the history needs shared executions");
    account_history = std::move(history);
}

ProfileVoter::ExecutionCount ProfileVoter::execution_count() const {
    return executions ? executions->count : ExecutionCount{};
}

static const char* mismatch(const Header& child, const Header& expected) {
    if (child.used != expected.used) return "gas used mismatch";
    if (child.requests_hash != expected.requests_hash) return "requests hash mismatch";
    if (child.receipts_root != expected.receipts_root) return "receipts root mismatch";
    if (child.bloom != expected.bloom) return "logs bloom mismatch";
    if (child.state_root != expected.state_root) return "state root mismatch";
    return nullptr;
}

// Writes confirmed states beside the voting, one at a time. Its end waits for the one that runs.
struct ProfileVoter::Saving {
    std::future<StateTree> running{};

    // False while another one runs.
    bool begin(const std::filesystem::path& path, uint64_t height, const Accounts& accounts, StateTree& tree) {
        auto failed = [=] {
            node_log() << "Cannot save the state of height " << height << " to " << path.filename().string()
                       << ", a restart uses the one before\n";
        };
        try {
            std::unique_ptr<StateTree> prior;
            if (running.valid()) {
                if (running.wait_for(std::chrono::seconds(0)) != std::future_status::ready) return false;
                prior = std::make_unique<StateTree>(running.get());
                tree.shorten(std::move(*prior));
            }
            // Pass one copy to the worker. Capturing the const reference by value copies it again on move.
            running = std::async(std::launch::async, [=, copy = tree.lend(), prior = std::move(prior)](Accounts saved) mutable {
                prior.reset();
                try {
                    if (!save_validator_state(path, height, saved, copy)) failed();
                    return std::move(copy);
                } catch (const std::exception&) {
                    failed();
                    return StateTree();
                }
            }, accounts);
        } catch (const std::exception&) {
            failed();
        }
        return true;
    }
};

// RPC reads the state after the last decision. The voter checkpoint precedes that block.
struct ProfileVoter::Queries {
    ReplayVM vm;
    StateLock lock;
    Rpc rpc;
    std::function<void()> stop;
    uint64_t height{}, target{};
    const size_t window;
    std::exception_ptr failure;
    Saving saving;
    std::jthread worker;

    Queries(const boost::json::object& genesis, Pool* pool, const RpcLimits& limits)
        : vm(genesis, false, true), rpc(vm.chain_id, vm.accounts, pool, limits), window(limits.blocks) {
        rpc.amsterdam_from = vm.forks.amsterdam;
        rpc.falcon_from = falcon_from(genesis.at("config").as_object());
        rpc.lock = &lock;
    }

    auto snapshot(const RoundOne& local, uint64_t generation) const {
        return local.directory / (generation % 2 ? "rpc-1.chk" : "rpc-0.chk");
    }

    void rebuild(const RoundOne& local, RpcBlock zero, std::stop_token cancel) {
        try {
            Confirmed tip;
            { std::lock_guard guard(lock); tip.height = target; }
            // Keep at least one full window after the checkpoint. The next header binds its root.
            if (window && tip.height / window >= 2) {
                const auto generation = tip.height / window - 1;
                const auto limit = generation * window;
                for (auto slot : {generation, generation - 1}) {
                    if (cancel.stop_requested()) return;
                    uint64_t saved{};
                    bool compact{};
                    auto state = read_validator_state(snapshot(local, slot), saved, compact);
                    if (!state || !compact || saved <= height || saved > limit) continue;
                    auto next = block_header(local.decision_block(saved + 1));
                    if (!next || next->number != saved + 1 || next->state_root != state->tree.root()) continue;
                    height = saved;
                    vm.accounts = std::move(state->accounts);
                    vm.state = std::move(state->tree);
                    if (height == limit) break;
                }
            }
            if (!height && !rpc.add(std::move(zero))) throw std::runtime_error("Cannot index genesis");
            while (!cancel.stop_requested()) {
                advance(local, tip, nullptr, cancel);
                std::lock_guard guard(lock);
                if (height == target) {
                    rpc.ready = true;
                    return;
                }
                tip.height = target;
            }
        } catch (...) {
            std::lock_guard guard(lock);
            failure = std::current_exception();
        }
    }

    void advance(const RoundOne& local, Confirmed& tip, Pool* pool, std::stop_token cancel = {}) {
        while (height < tip.height && !cancel.stop_requested()) {
            auto block = rpc_block(local.decision_block(height + 1));
            if (!block || block->header.number != height + 1 || block->header.state_root != vm.state.root())
                throw std::runtime_error("Cannot load final RPC block");
            auto after = vm.accounts.fork();
            if (tip.applied && height + 1 == tip.height) {
                after = std::move(tip.applied->after);
                vm.state.apply(changes(vm.accounts.fork(), after));
                block->receipts = std::move(tip.applied->receipts);
                tip.applied.reset();
            } else {
                // Startup and range imports must also fill the history before the tip.
                auto result = execute_block(after, vm.state, block->header, vm.chain_id, vm.forks,
                                            block->transactions, block->rewards);
                if (!result) throw std::runtime_error("Cannot execute final RPC block");
                block->receipts = std::move(result->receipts);
            }
            block->undo = undo(vm.accounts, after);
            std::unique_lock guard(lock, std::defer_lock);
            if (rpc.ready) guard.lock();
            if (pool) {
                Confirmed changed;
                changed.after_execution(after, pool);
                pool->advance(changed.senders);
            }
            after.commit_to(vm.accounts);
            if (!rpc.add(std::move(*block))) throw std::runtime_error("Cannot index final RPC block");
            ++height;
            if (guard.owns_lock()) guard.unlock();
            if (window && height % window == 0) {
                if (!rpc.ready && saving.running.valid()) saving.running.wait(); // No vote waits for the rebuild.
                if (!saving.begin(snapshot(local, height / window), height, vm.accounts, vm.state))
                    node_log() << "No RPC checkpoint at height " << height << ", the last one is still being written\n";
            }
        }
    }

    void publish(const RoundOne& local, Confirmed& tip, Pool* pool) {
        if (!rpc.ready) {
            std::lock_guard guard(lock);
            if (failure) std::rethrow_exception(failure);
            if (!rpc.ready) {
                target = tip.height;
                if (pool) pool->advance(tip.senders);
                return;
            }
        }
        advance(local, tip, pool);
    }
};

Rpc& ProfileVoter::enable_rpc(const RpcLimits& limits, std::function<void()> stop) {
    if (unexecuted) throw std::invalid_argument("a seat that does not execute has no state for RPC");
    if (!recover()) throw std::runtime_error("Cannot recover RPC state");
    queries = std::make_shared<Queries>(genesis, pending_pool, limits);
    queries->stop = std::move(stop);
    queries->rpc.genesis_time = timing.genesis;
    queries->rpc.interval = timing.interval;
    RpcBlock zero{genesis_header, block_zero(genesis)->size(), {}, {}, {}};
    if (cached && cached->height) {
        queries->rpc.ready = false;
        queries->target = cached->height;
        queries->worker = std::jthread([q = queries.get(), voter = local, zero = std::move(zero)](std::stop_token stop) mutable {
            on_deep_stack([&] { q->rebuild(voter, std::move(zero), stop); });
        });
    } else if (!queries->rpc.add(std::move(zero))) throw std::runtime_error("Cannot index genesis");
    return queries->rpc;
}

bool ProfileVoter::remember(Confirmed&& confirmed, int64_t journal_start) const {
    const auto published = journal_start ? round_ns() : 0;
    if (!confirmed.height) return false;
    if (queries) {
        try {
            queries->publish(local, confirmed, pending_pool);
        } catch (const std::exception& error) {
            if (!queries->stop) throw; // Startup has not exposed the server yet.
            node_log() << "Stopping RPC at height " << confirmed.height << " reason=" << error.what() << '\n';
            queries->stop();
            queries.reset();
        }
    } else if (pending_pool) pending_pool->advance(confirmed.senders);
    confirmed.senders.clear();
    // The next batch finds all that this merge changes in its own layers, so both can go on.
    const bool beside = fed && fed->next.valid() && cached && cached.use_count() == 1 &&
                        fed->parent->accounts.covers(confirmed.accounts) && fed->parent->state.covers(confirmed.tree);
    if (!beside) settle();
    const auto merging = journal_start ? round_ns() : 0;
    if (account_history && !account_history->height() && confirmed.height > 1 &&
        (!cached || cached->height != 1 || confirmed.height > 2)) {
        // A checkpoint can skip decisions whose history rows never reached disk.
        ReplayVM past(genesis);
        for (uint64_t n = 1; n < confirmed.height; ++n) {
            auto block = rpc_block(local.decision_block(n));
            auto after = past.accounts.fork();
            if (!block || block->header.number != n || block->header.state_root != past.state.root() ||
                !execute_block(after, past.state, block->header, past.chain_id, past.forks, block->transactions, block->rewards))
                throw std::runtime_error("Cannot rebuild account history");
            after.freeze();
            account_history->add(n, past.accounts, after);
            after.commit_to(past.accounts);
        }
    }
    // Decision files are the durable suffix. A failed or cut save leaves the previous one usable.
    if (cached) {
        if (cached.use_count() > 1) {
            cached = std::make_shared<Confirmed>(*cached);
            cached->id = Confirmed::next_id();
        }
        if (!unexecuted) {
            // The tree shares nothing with the accounts. An early exit waits for it too, and get() passes on what it throws.
            auto tree = std::async(executions ? std::launch::async : std::launch::deferred,
                                   [&] { confirmed.tree.commit_to(cached->tree, executions ? executions->threads : 1, beside); });
            if (account_history && confirmed.height > cached->height && confirmed.height - 1 > account_history->height())
                // Both are states before their block, so the changes are those of the block in between.
                account_history->add(confirmed.height - 1, cached->accounts, confirmed.accounts);
            confirmed.accounts.commit_to(cached->accounts, executions ? executions->threads : 1, beside);
            tree.get();
        }
        cached->height = confirmed.height;
        cached->block = confirmed.block;
    } else cached = std::make_shared<Confirmed>(std::move(confirmed));
    auto& current = *cached;
    if (fed && fed->block == current.block) fed->decided = true;
    if (executions) executions->decided(current);
    if (journal_start) {
        const auto end = round_ns();
        node_log() << "RoundTiming decision height=" << current.height << " journal_us=" << (published - journal_start) / 1000
                   << " ready_us=" << (merging - published) / 1000 << " merge_us=" << (end - merging) / 1000 << '\n';
    }
    // Scale the interval with live state, bounded to limit restart work.
    const auto interval = std::clamp<size_t>(current.tree.live() / 96, 32, 256);
    if (!current.snapshot || (current.snapshot == 1 && current.height > 1) ||
        current.height - current.snapshot >= interval) {
        if (!unexecuted) {
            if (!saving) saving = std::make_shared<Saving>();
            if (saving->begin(local.directory / "confirmed.chk", current.height, current.accounts, current.tree))
                current.snapshot = current.height;
        } else current.snapshot = current.height;
    }
    return true;
}

struct ProfileVoter::BuildContext {
    Header parent, child;
    std::optional<ReplayVM> vm;
    std::shared_ptr<const Executions::One> last{}; // When set, the state after the parent is here, not in vm.
    Data commit{}, high{};

    // A block that ran ahead brings its own state and needs no copy of the parent's.
    void load(const boost::json::object& genesis) {
        if (!vm) vm.emplace(genesis);
        if (!last) return;
        vm->accounts = last->accounts;
        vm->state = last->state;
        last.reset();
    }
};

std::shared_ptr<const Data> ProfileVoter::replay_body(Bytes block) const {
    for (const auto& held : {arrived, proposal_body})
        if (held && held->data() == block.data() && held->size() == block.size()) return held;
    if (executions) {
        if (auto one = executions->find(block)) {
            ++executions->count.borrowed;
            return one->bytes;
        }
    }
    return std::make_shared<const Data>(block.begin(), block.end());
}

std::optional<Certificate> ProfileVoter::history(RoundOne& voter, ReplayVM& vm, ReplayBlocks& blocks,
    std::optional<Hash>& anchor, Data* proof, uint64_t* persisted_view, Data* high) const {
    if (tip_check && !persisted_view && !round_check.expired() && cached && cached->block == tip_check->hash &&
        tip_check->current()) {
        vm.accounts = cached->accounts.fork();
        vm.state = cached->tree.fork();
        anchor = cached->block;
        blocks.push_back(tip_check->body);
        if (proof) *proof = tip_check->commit;
        if (high) high->clear();
        if (round_timing()) node_log() << "RoundTiming history reused view=" << tip_check->view << '\n';
        return decode_qc(tip_check->commit);
    }
    voter.import_block = [&](Bytes raw) -> std::optional<Hash> {
        auto h = block_header(raw);
        if (!h) return {};
        auto body = replay_body(raw);
        // Once compared, let later journal reads share the same immutable allocation.
        if (voter.bodies && body->data() != raw.data()) {
            std::lock_guard guard(voter.bodies->mutex);
            for (auto& entry : voter.bodies->synced)
                if (entry.second->data() == raw.data() && entry.second->size() == raw.size()) entry.second = body;
        }
        blocks.push_back(std::move(body));
        return h->hash;
    };
    // The checkpoint stores state before its header. Only a certified decision can anchor it.
    if (!cached && !unexecuted) {
        uint64_t start{};
        bool compact{};
        if (auto state = read_validator_state(voter.directory / "confirmed.chk", start, compact))
            cached = std::make_shared<Confirmed>(Confirmed{start, compact ? start : 0,
                std::move(state->accounts), std::move(state->tree)});
    }
    if (cached) {
        auto tip = voter.recover(keys, proof, persisted_view, cached->height, high);
        if (tip && !blocks.empty()) {
            auto h = block_header(*blocks.front());
            if (h && h->number == cached->height &&
                (unexecuted ? h->hash == cached->block : h->state_root == cached->tree.root())) {
                vm.accounts = cached->accounts.fork();
                vm.state = cached->tree.fork();
                anchor = h->hash;
                voter.import_block = {};
                return tip;
            }
        }
        settle();
        cached.reset();
        blocks.clear();
    }
    if (!unexecuted) vm = ReplayVM(genesis, false, true);
    auto tip = voter.recover(keys, proof, persisted_view, 1, high);
    voter.import_block = {};
    return tip;
}

// Whether a verified certificate names a published block below this one. The search by view starts at the last block from
// no later than the certificate. The named one can be below that: a leader can propose a block again in a later view, and
// so can the leaders of the blocks after it. Their number has no useful bound, but only a CommitQC against the published
// chain finds no block at all. A member that started from a later state holds none from before it. There the signatures decide.
bool ProfileVoter::names_older(const Certificate& qc, const Header& anchor) const {
    uint64_t found = 0, end = anchor.number;
    while (end - found > 1) {
        const auto middle = found + (end - found) / 2;
        const auto h = block_header(local.decision_block(middle));
        if (h && h->view > qc.view) end = middle;
        else found = middle;
    }
    for (; found; --found) {
        const auto h = block_header(local.decision_block(found));
        if (!h || h->hash == qc.block) return true;
    }
    return false;
}

std::optional<Certificate> ProfileVoter::replay(RoundOne& voter, Bytes candidate,
    Confirmed* confirmed, uint64_t* persisted_view, BuildContext* build, Certificate* lock) const {
    const auto start = round_timing() ? round_ns() : 0;
    missing = false;
    vote_check.reset();
    if (candidate.size() > 64 << 20 || (unexecuted && build)) return {};
    ReplayBlocks blocks;
    ReplayVM vm(local.chain_id, forks);
    std::optional<Hash> anchor;
    Data high;
    auto tip = history(voter, vm, blocks, anchor, build ? &build->commit : nullptr, persisted_view, &high);
    if (!tip) return {};
    const auto recovered = start ? round_ns() : 0;
    // Recovery verified both certificates. Only the published tip is final.
    auto highest = high.empty() ? *tip : decode_qc(high).value();
    if (lock) *lock = highest;
    if (build) build->high = high.empty() ? build->commit : std::move(high);
    Hash head = highest.block;
    std::shared_ptr<const Data> prior;
    const auto saved = blocks.size();
    if (!candidate.empty() && !(saved && same_bytes(*blocks.back(), candidate))) {
        auto h = block_header(candidate);
        if (!h) return {};
        // Truncate only the replay copy. The durable branch changes after QC verification.
        while (h->parent != head) {
            if (head == tip->block || blocks.empty()) {
                const auto height = voter.height();
                missing = height && h->number > *height + 1;
                return {};
            }
            head = block_header(*blocks.back())->parent;
            if (!prior) prior = std::move(blocks.back());
            blocks.pop_back();
        }
        blocks.push_back(replay_body(candidate));
        head = h->hash;
    }
    if (blocks.empty()) return tip;
    const auto ready = start ? round_ns() : 0;
    // Recovery may also replay an uncommitted lock above the published tip.
    const auto target = persisted_view ? tip->block : head;
    SharedWork work{};
    std::shared_ptr<const Executions::One> last_run; // The state after it is the current one.
    size_t visited = 0;
    if (executions) {
        executions->borrow(cached ? cached->id : 0);
        work.threads = executions->threads;
        work.unexecuted = unexecuted;
        work.header_vote = header_vote;
        work.checked = [&](Bytes block) { return executions->find(block) != nullptr; };
    }
    std::vector<Bytes> views;
    for (const auto& block : blocks) views.emplace_back(*block);
    if (!verify_local_chain(genesis, genesis_header, views, head, [&](const Header& h, const Header* child,
                std::span<const Data> raw, std::span<const Reward> paid) {
            if (unexecuted) {
                // Both test modes check the header, seal, certificate and ancestry.
                const auto& block = blocks[visited++];
                if (!executions->find(*block))
                    executions->keep(std::make_shared<Executions::One>(Executions::One{h, block, {}, {}}), false);
                if (confirmed && h.hash == target) {
                    confirmed->height = h.number;
                    confirmed->block = h.hash;
                }
                return true;
            }
            if (executions) {
                const auto& accounts = last_run ? last_run->accounts : vm.accounts;
                const auto& state = last_run ? last_run->state : vm.state;
                if (confirmed && h.hash == target) {
                    *confirmed = {h.number, 0, accounts, state};
                    confirmed->block = h.hash;
                }
                auto run = executions->run(h, blocks[visited++], accounts, state, vm.chain_id, vm.forks, raw, paid, work.senders);
                const auto* reason = run && child ? mismatch(*child, run->next) : nullptr;
                if (reason) log_failure(*child, "none", reason);
                if (!run || reason) {
                    if (child && child->hash == head && !candidate.empty()) refused_child = true;
                    return false;
                }
                last_run = run;
                if (build && !child) {
                    build->parent = h;
                    build->child = run->next;
                }
                if (confirmed && h.hash == target) {
                    if (!queries || !queries->rpc.ready) {
                        std::unique_lock<StateLock> guard;
                        if (queries) guard = std::unique_lock(queries->lock);
                        confirmed->after_execution(run->accounts, pending_pool);
                    } else if (!child && run->accounts.is_fork() && h.number == queries->height + 1)
                        confirmed->applied.emplace(run->accounts, run->receipts);
                }
                return true;
            }
            // Each header certifies the state before its own execution.
            if (confirmed && h.hash == target) *confirmed = {h.number, 0, vm.accounts, vm.state};
            if (build && !child) {
                auto result = execute_block(vm.accounts, vm.state, h, vm.chain_id, vm.forks, raw, paid);
                if (!result) return false;
                build->parent = h;
                auto& next = build->child;
                next.state_root = vm.state.root();
                next.used = result->used;
                next.requests_hash = result->requests;
                next.receipts_root = receipts_root(result->receipts);
                next.bloom = logs_bloom(result->receipts);
                return true;
            }
            // Keep the validated working fork until the journal publishes this decision.
            if (queries && queries->rpc.ready && confirmed && h.hash == target && !child && vm.accounts.is_fork() &&
                h.number == queries->height + 1) {
                auto result = execute_block(vm.accounts, vm.state, h, vm.chain_id, vm.forks, raw, paid);
                if (!result) return false;
                confirmed->applied.emplace(std::move(vm.accounts), std::move(result->receipts));
                return true;
            }
            if (vm.apply(h, child, raw, paid)) {
                if (confirmed && h.hash == target && (!queries || !queries->rpc.ready)) {
                    std::unique_lock<StateLock> guard;
                    if (queries) guard = std::unique_lock(queries->lock);
                    confirmed->after_execution(vm.accounts, pending_pool);
                }
                return true;
            }
            if (child && child->hash == head && !candidate.empty()) refused_child = true;
            return false;
        }, anchor ? &*anchor : nullptr,
            [&](const Certificate& qc) { return names_older(qc, *block_header(*blocks.front())); },
            executions ? &work : nullptr, frame_threads)) return {};
    if (build) {
        build->vm.emplace(std::move(vm));
        build->last = std::move(last_run);
    }
    if (lock && !candidate.empty())
        if (auto check = round_check.lock()) check->body = blocks.back();
    // Under the write lock accept only the revalidated lock or the exact new body.
    if (saved && saved < blocks.size()) prior = std::move(blocks[saved - 1]);
    voter.import_block = [prior = std::move(prior), last = std::move(blocks.back()), head,
                          parent = highest.block](Bytes raw) -> std::optional<Hash> {
        if (same_bytes(raw, *last)) return head;
        if (prior && same_bytes(raw, *prior)) return parent;
        return {};
    };
    if (start) {
        const auto end = round_ns();
        node_log() << "RoundTiming replay view=" << highest.view << " bytes=" << candidate.size()
                   << " history_us=" << (recovered - start) / 1000 << " candidate_us=" << (ready - recovered) / 1000
                   << " verify_us=" << (end - ready) / 1000 << " total_us=" << (end - start) / 1000 << '\n';
    }
    return tip;
}

// Profile 1 fixes changesHash to zero. The following field holds the entire bare message.
static Data decision_prefix(const RoundOne& local) {
    Data prefix{'N','4','2','H','2','V','4'};
    prefix.resize(15);
    boost::endian::store_little_u64(prefix.data() + 7, local.chain_id);
    append(prefix, local.genesis);
    append(prefix, Hash{});
    return prefix;
}

static Bytes unwrap_decision(Bytes packet, const RoundOne& local) {
    auto prefix = decision_prefix(local);
    if (packet.size() < prefix.size() || !std::ranges::equal(packet.first(prefix.size()), prefix)) return {};
    auto input = packet.subspan(prefix.size());
    Bytes bare;
    if (!read_field(input, bare) || !input.empty() || bare.empty() || bare[0] != 7) return {};
    return bare;
}

// Bare header, view, hash field, signer, signature field and empty TC.
static constexpr size_t min_vote_size = 5 + 8 + 36 + 4 + 100 + 4;

static bool is_vote(Bytes bare) {
    return bare.size() >= min_vote_size && bare.size() <= 5 + 8192 && (bare[0] == 2 || bare[0] == 3) &&
        boost::endian::load_little_u32(bare.data() + 1) == bare.size() - 5;
}

static bool same_round(Bytes a, Bytes b) {
    return a[0] == b[0] && std::ranges::equal(a.subspan(5, 44), b.subspan(5, 44));
}

static void finish_vote(Data& vote, uint32_t index, Bytes signature) {
    using namespace boost::endian;
    auto put = [&](uint32_t value) {
        vote.resize(vote.size() + 4);
        store_little_u32(vote.data() + vote.size() - 4, value);
    };
    put(index);
    put(signature.size());
    append(vote, signature);
    if (vote[0] != 6) put(0); // Empty attached QC for Proposal, TC for votes.
    if (vote[0] == 1) {
        put(32);
        append(vote, Hash{}); // Zero transaction hint.
    }
    store_little_u32(vote.data() + 1, vote.size() - 5);
}

std::optional<Certificate> ProfileVoter::verify_high(Bytes qc, VotePhase& phase) const {
    phase = VotePhase::prepare;
    if (auto cert = verify_qc(qc, keys, local.chain_id, local.genesis, phase)) return cert;
    phase = VotePhase::commit;
    return verify_qc(qc, keys, local.chain_id, local.genesis, phase);
}

// Route by view only. handle_consensus verifies the leader and both proofs.
static uint64_t proof_view(Bytes proof) {
    return proof.size() < 8 ? 0 : boost::endian::load_little_u64(proof.data());
}

static Bytes proposal_proof(Bytes bare) {
    auto input = bare.subspan(13);
    Bytes proposed, justify, signature, prepared;
    if (!read_field(input, proposed) || !read_field(input, justify)) return {};
    if (input.size() < 4) return {};
    input = input.subspan(4); // Proposer index.
    if (!read_field(input, signature) || !read_field(input, prepared)) return {};
    return proof_view(prepared) > proof_view(justify) ? prepared : justify;
}

// Route by HighQC view only. Verify both signatures before lookup.
static bool timeout_with_qc(Bytes bare, uint64_t min_qc) {
    using namespace boost::endian;
    return bare.size() >= 25 && bare[0] == 5 && load_little_u64(bare.data() + 5) != 0 &&
        load_little_u64(bare.data() + 17) >= min_qc;
}

// Route a later Timeout even if the sender's HighQC is still Start.
static Bytes advancing_tc(Bytes bare, uint64_t current, uint64_t tenure, uint64_t epoch) {
    if (bare.size() < 13 || bare[0] != 5 || proof_view(bare.subspan(5)) <= current) return {};
    auto input = bare.subspan(13);
    Bytes field, tc;
    if (!read_field(input, field) || input.size() < 4) return {};
    input = input.subspan(4);
    if (!read_field(input, field) || !read_field(input, tc) || tc.size() < 8 || !input.empty() ||
        after_timeout(tenure, epoch, proof_view(tc)) <= current) return {};
    return tc;
}

bool ProfileVoter::read_timeout(Bytes bare, uint32_t& sender, Bytes& qc, Bytes& sig) const {
    using namespace boost::endian;
    auto input = bare.subspan(13);
    if (load_little_u32(bare.data() + 1) != bare.size() - 5 ||
        !read_field(input, qc) || input.size() < 4) return false;
    sender = load_little_u32(input.data());
    input = input.subspan(4);
    Bytes attached;
    if (!read_field(input, sig) || !read_field(input, attached) || !input.empty()) return false;
    if (attached.empty()) return true;
    // A peer answers a member behind it with its last Timeout and its highest TC, which can be of that view or later.
    auto timeout = verify_timeout(attached, keys, local.chain_id, local.genesis);
    return timeout && after_timeout(tenure, epoch_length, timeout->view);
}

// Route by the scheduled view or the E11 HighQC. handle_gossip verifies both.
static bool relevant_new_view(Bytes bare, uint64_t current, uint64_t highest, size_t committee) {
    using namespace boost::endian;
    if (load_little_u64(bare.data() + 5) > current) return true;
    auto input = bare.subspan(13);
    Bytes proof, high_qc;
    const auto prefix = 114 + (committee + 7) / 8;
    if (!read_field(input, proof) || proof.size() < prefix) return false;
    auto tail = proof.subspan(prefix);
    return read_field(tail, high_qc) && high_qc.size() >= 8 && load_little_u64(high_qc.data()) > highest;
}

// The bearer of a verified certificate is not at fault when its block is above a gap here, or when it refuses the
// block. Leave the view loop to catch up.
bool ProfileVoter::excuse_gap(const PeerSocket* bearer) const {
    auto view = std::exchange(gap, 0);
    const auto missed = std::exchange(unfetched, 0);
    if (!view && bearer && bearer->lookup_refused) view = missed;
    const auto height = view ? local.height() : std::nullopt;
    if (!height) return false;
    using namespace std::chrono;
    const auto now = steady_clock::now();
    if (gap_height == height && now < gap_until) return true;
    gap_wait = gap_height == height ? std::min<milliseconds>(2 * gap_wait, seconds(8)) : seconds(1);
    gap_height = height;
    gap_until = now + gap_wait;
    behind_ = true;
    node_log() << "Certificate above a gap view=" << view << " height=" << *height;
    if (bearer) std::cerr << " route=" << bearer->route;
    std::cerr << '\n';
    return true;
}

// The last catch-up at this height is recent. Stay in the view loop and go on without the message.
bool ProfileVoter::skip_gap(const PeerSocket* bearer) const {
    if (!gap && !(unfetched && bearer && bearer->lookup_refused)) return false;
    if (!gap_height || gap_height != local.height() || std::chrono::steady_clock::now() >= gap_until) return false;
    gap = unfetched = 0;
    return true;
}

std::nullopt_t ProfileVoter::drop_route(PeerSocket* peer) const {
    if (!excuse_gap(peer) && peer) peer->drop("consensus");
    return std::nullopt;
}

static bool publishing(PeerSocket& peer) {
    return !peer.disconnected && peer.can_publish();
}

static ptrdiff_t connected(std::span<const std::reference_wrapper<PeerSocket>> peers) {
    return std::ranges::count_if(peers, [](PeerSocket& peer) { return !peer.disconnected; });
}

// After a wait for messages ended without one: whether only a connection was lost and others are left. A leader goes on
// then, because it proposes a view once and nobody collects the votes of that view a second time.
static bool only_lost_one(std::span<const std::reference_wrapper<PeerSocket>> peers, ptrdiff_t& links) {
    const auto left = connected(peers);
    return left && left < std::exchange(links, left);
}

static bool publish_to_peers(std::span<const std::reference_wrapper<PeerSocket>> peers, Bytes packet,
                             bool decision = false, Bytes proposal = {}) {
    bool sent = false;
    for (PeerSocket& peer : peers) {
        if (peer.disconnected || !peer.can_publish(decision)) continue;
        if (peer.publish_vote(packet, decision, proposal)) sent = true;
        else peer.drop("publish");
    }
    return sent;
}

std::optional<ProfileVoter::TimeoutResult> ProfileVoter::timeout_peers(
    std::span<const std::reference_wrapper<PeerSocket>> peers, uint32_t lookup_stream,
    uint64_t current, const std::function<Data(Bytes)>& sign, bool leave) const {
    using namespace boost::endian;
    if (!sign || !(lookup_stream & 1) ||
        !std::ranges::all_of(peers, [&](PeerSocket& p) { return p.subscribed_to(local.genesis); }) ||
        !std::ranges::any_of(peers, publishing)) return {};
    auto reserved = reserve_timeout(current);
    if (!reserved) return {};
    Data start(52);
    start[8] = 32;
    auto high = reserved->high_qc.empty() ? start : reserved->high_qc;
    uint64_t highest = 0;
    if (!reserved->high_qc.empty()) {
        // reserve_timeout already checked the journal signature in its saved domain.
        auto cert = decode_qc(high);
        if (!cert) return {};
        highest = cert->view;
    }
    const auto finalized = reserved->high_qc_finalized ? highest : 0;
    auto index = std::ranges::find(keys, local.voter_key) - keys.begin();
    auto signature = sign(reserved->message);
    if (!verify_bls_signature(local.voter_key, reserved->message, signature)) return {};
    auto broadcast = [&](unsigned char kind, uint64_t view, Bytes proof, Bytes sig) {
        Data bare(17);
        bare[0] = kind;
        store_little_u64(bare.data() + 5, view);
        store_little_u32(bare.data() + 13, proof.size());
        append(bare, proof);
        finish_vote(bare, index, sig);
        auto packet = encode_consensus_gossip(bare);
        if (packet.empty()) return false;
        return publish_to_peers(peers, packet);
    };
    if (!broadcast(5, current, high, signature)) return {};
    if (leave && std::ranges::any_of(peers, [](PeerSocket& p) { return p.disconnected; })) return {};

    // E11 TC: view, joined signatures and bitmap, then the highest verified QC.
    Data tc(114 + (keys.size() + 7) / 8);
    store_little_u64(tc.data(), current);
    store_little_u32(tc.data() + 8, 96);
    store_little_u32(tc.data() + 108, tc.size() - 112);
    store_little_u16(tc.data() + 112, keys.size());
    blst_p2 aggregate{};
    if (blst_aggregate_in_g2(&aggregate, &aggregate, signature.data()) != BLST_SUCCESS) return {};
    tc[114 + index / 8] |= 1u << (index % 8);
    PeerSocket* source = nullptr; // Of a highest certificate that is not locked yet.
    Hash hash{};
    Data block;
    for (unsigned count = 1; count < quorum_size(keys.size());) {
        Data proposal_qc;
        auto item = PeerSocket::next_from(peers, local.genesis, [&](const PeerSocket::Publication& pub) {
            if (pub.replay_after == current) return true;
            auto decoded = decode_consensus_gossip(pub.packet);
            Bytes bare = pub.decisions ? unwrap_decision(decoded, local) : Bytes(decoded);
            if (bare.size() < 13) return false;
            if (refuses_message(bare)) return true;
            if (bare[0] == 1) {
                // Route by either proof's view. The handler verifies both proofs and the leader.
                if (pub.replay_after) return false;
                const bool higher = load_little_u64(bare.data() + 5) > current;
                auto proof = proposal_proof(bare);
                if (higher && proof_view(proof) >= current) return true;
                if (proof_view(proof) <= highest) return false;
                proposal_qc.assign(proof.begin(), proof.end());
                return true;
            }
            if (bare[0] == 6) return relevant_new_view(bare, current, highest, keys.size());
            if (bare[0] == 4) return load_little_u64(bare.data() + 5) > highest;
            if (bare[0] == 7) {
                // A late Decide can finish an outstanding lock without advancing the view.
                auto view = load_little_u64(bare.data() + 5);
                return view > finalized && view >= highest;
            }
            if (bare[0] != 5) return false;
            // A future share can also raise the lock without advancing the view.
            return load_little_u64(bare.data() + 5) <= current || timeout_with_qc(bare, current) ||
                !advancing_tc(bare, current, tenure, epoch_length).empty() ||
                (bare.size() >= 25 && load_little_u64(bare.data() + 17) > highest);
        });
        if (!item) return {};
        block.clear(); // It belongs to the certificate of the last message.
        auto* sender_peer = &item->source.get();
        // B+ ends at local timeout. Recheck held proofs against the durable CommitVote body.
        if (item->held_view == current) block = local.locked_block(current, true);
        auto decoded = decode_consensus_gossip(item->packet);
        Bytes bare = item->decisions ? unwrap_decision(decoded, local) : Bytes(decoded);
        if (refuses_message(bare)) continue;
        auto view = load_little_u64(bare.data() + 5);
        auto skip = [&] { return skip_gap(sender_peer); };
        if (!advancing_tc(bare, current, tenure, epoch_length).empty()) {
            auto next = handle_gossip(item->packet, [&](const Hash& parent) {
                return sender_peer->proposal_block(lookup_stream, parent);
            }, current, 0, {});
            if (!next && skip()) continue;
            if (!next || next->view <= current) return drop_route(sender_peer);
            return TimeoutResult{next->view, {}};
        }
        if (bare[0] == 6) {
            auto input = bare.subspan(13);
            Bytes proof;
            if (!read_field(input, proof)) return drop_route(sender_peer);
            auto next = handle_gossip(item->packet, [&](const Hash& parent) {
                if (block.empty()) block = item->source.get().proposal_block(lookup_stream, parent);
                return block;
            }, current, 0, {});
            if (!next && skip()) continue;
            if (!next) return drop_route(sender_peer);
            if (next->view > current) return TimeoutResult{next->view, Data(proof.begin(), proof.end())};
            // NewView verified and persisted the lock in place. Only current Timeout shares count.
            auto tail = proof.subspan(tc.size());
            Bytes high_qc;
            if (!read_field(tail, high_qc) || high_qc.size() < 8) return drop_route(sender_peer);
            highest = load_little_u64(high_qc.data());
            high.assign(high_qc.begin(), high_qc.end());
            source = nullptr;
            continue;
        }
        if (bare[0] == 4) {
            // AM48 §1.2: after our Timeout, learn Prepared without signing or counting a share.
            auto input = bare.subspan(13);
            Bytes proposed, qc;
            if (view == UINT64_MAX || bare.size() > 5 + 8192 ||
                load_little_u32(bare.data() + 1) != bare.size() - 5 ||
                !read_field(input, proposed) || !read_field(input, qc) || !input.empty()) return drop_route(sender_peer);
            auto cert = verify_qc(qc, keys, local.chain_id, local.genesis, VotePhase::prepare);
            if (!cert || cert->view != view || !std::ranges::equal(proposed, cert->block)) return drop_route(sender_peer);
            if (block.empty() && highest > finalized) block = local.locked_block(cert->block);
            if (block.empty()) block = item->source.get().proposal_block(lookup_stream, cert->block);
            auto next = adopt_high(current, *cert, qc, block, VotePhase::prepare);
            if (!next && skip()) continue;
            if (!next) return drop_route(sender_peer);
            if (*next > current) return TimeoutResult{*next, {}};
            highest = view;
            high.assign(qc.begin(), qc.end());
            source = nullptr;
            continue;
        }
        if (bare[0] == 1 || bare[0] == 7) {
            // Keep a held child for replay. Decide can advance without a TC.
            if (item->replay_after && !item->retain()) return drop_route(sender_peer);
            auto jump = handle_consensus(bare, block, current, 0, {}, [&](const Hash& parent) {
                if (bare[0] == 7) {
                    auto locked = local.locked_block(parent);
                    if (!locked.empty()) return locked;
                }
                block = item->source.get().proposal_block(lookup_stream, parent);
                return block;
            });
            if (!jump && !item->replay_after && skip()) continue;
            if (!jump) return drop_route(sender_peer);
            if (bare[0] == 7) return TimeoutResult{jump->view, {}, jump->finalized};
            if (jump->view == current && !proposal_qc.empty()) {
                // AM48 §1.2: the handler persisted the highest proof. Keep collecting Timeout shares.
                highest = load_little_u64(proposal_qc.data());
                high = std::move(proposal_qc);
                source = nullptr;
                continue;
            }
            if (jump->view <= current) return drop_route(sender_peer);
            if (item->replay_after && jump->view != current + 1) return drop_route(sender_peer);
            if (!item->replay_after && jump->replay_after) {
                item->replay_after = jump->replay_after;
                if (!item->retain()) return drop_route(sender_peer);
            }
            return TimeoutResult{jump->view, {}};
        }
        if (!view) return drop_route(sender_peer);
        Bytes qc, sig;
        uint32_t sender;
        if (!read_timeout(bare, sender, qc, sig) || sender >= keys.size()) return drop_route(sender_peer);
        if (view == current) {
            auto& bits = tc[114 + sender / 8];
            auto bit = 1u << (sender % 8);
            // A retry can carry a newer HighQC without contributing another TC share.
            const bool counted = bits & bit;
            if (counted && (qc.size() < 8 || load_little_u64(qc.data()) <= highest)) continue;
            if (!verify_bls_signature(keys[sender], reserved->message, sig)) return drop_route(sender_peer);
            if (!counted) {
                if (blst_aggregate_in_g2(&aggregate, &aggregate, sig.data()) != BLST_SUCCESS) return drop_route(sender_peer);
                bits |= bit;
                ++count;
            }
        } else {
            // AM48 §1.2: an out-of-view Timeout carries an independent QC, never a current TC share.
            auto message = vote_message(VotePhase::timeout, local.chain_id, local.genesis, view, {});
            if (!verify_bls_signature(keys[sender], message, sig)) return drop_route(sender_peer);
        }
        if (std::ranges::equal(qc, start)) continue;
        VotePhase phase;
        auto cert = verify_high(qc, phase);
        if (!cert) return drop_route(sender_peer);
        // Keep the verified share for its own TC even when we only adopt its QC in place. One above a gap would be
        // read again at once.
        auto keep = [&] { return view <= current || item->retain_timeout(); };
        if (view > current && cert->view >= current) {
            if (block.empty() && highest > finalized) block = local.locked_block(cert->block);
            if (block.empty()) block = item->source.get().proposal_block(lookup_stream, cert->block);
            auto next = adopt_high(current, *cert, qc, block, phase, view);
            if (!next && skip()) continue;
            if (!next || !keep()) return drop_route(sender_peer);
            return TimeoutResult{*next, {}};
        }
        if (cert->view > highest) {
            if (block.empty() && highest > finalized) block = local.locked_block(cert->block);
            highest = cert->view;
            high.assign(qc.begin(), qc.end());
            source = sender_peer;
            hash = cert->block;
            // AM48 1.2: adopt a higher QC before waiting for another sender.
            if (count < quorum_size(keys.size())) {
                if (block.empty()) block = source->proposal_block(lookup_stream, hash);
                auto next = adopt_high(current, *cert, qc, block, phase);
                if (!next && skip()) continue;
                if (!next) return drop_route(sender_peer);
                if (*next > current) return keep() ? std::optional(TimeoutResult{*next, {}}) : drop_route(sender_peer);
                source = nullptr;
            }
        }
        if (!keep()) return drop_route(sender_peer);
    }
    blst_p2_compress(tc.data() + 12, &aggregate);
    tc.resize(tc.size() + 4);
    store_little_u32(tc.data() + tc.size() - 4, high.size());
    append(tc, high);
    if (source && block.empty()) block = source->proposal_block(lookup_stream, hash);
    auto next = enter_timeout(current, tc, block);
    if (!next && block.empty()) unfetched = highest;
    else if (!next && missing) gap = highest;
    if (!next) return drop_route(source);
    // AM48 names the scheduled view even when the HighQC moved us further.
    auto scheduled = after_timeout(tenure, epoch_length, current);
    if (scheduled && leader(keys.size(), tenure, *scheduled) == index) {
        auto message = vote_message(VotePhase::new_view, local.chain_id, local.genesis, *scheduled, {});
        auto sig = sign(message);
        if (!verify_bls_signature(local.voter_key, message, sig) || !broadcast(6, *scheduled, tc, sig)) return {};
    }
    return TimeoutResult{*next, std::move(tc)};
}

// Consume obsolete traffic before it fills the deferred queue. A timeout alone
// does not finalize a view, so late decisions above the confirmed tip still matter.
static std::optional<PeerSocket::Publication> next_consensus(
    std::span<const std::reference_wrapper<PeerSocket>> peers, const RoundOne& local,
    uint64_t current, uint64_t finalized, size_t members, auto accept,
    const std::function<bool(const PeerSocket::Publication&)>& retry_held = {}, bool voting = false) {
    if (finalized && finalized >= current) return {};
    for (;;) {
        bool stale = false;
        auto packet = PeerSocket::next_from(peers, local.genesis, [&](const PeerSocket::Publication& item) {
            if (item.lacks_body == current && !retry_held) return false;
            if (item.held_view && item.held_view == current)
                return retry_held && retry_held(item);
            if (item.held_view && !item.replay_after && !item.inspected_timeout) {
                // Only a child can be replayed after leaving the held view.
                stale = item.held_view < current;
                return stale;
            }
            auto decoded = decode_consensus_gossip(item.packet);
            Bytes bare = item.decisions ? unwrap_decision(decoded, local) : Bytes(decoded);
            if (refuses_message(bare)) return stale = true;
            if (bare.size() >= 13) {
                auto view = boost::endian::load_little_u64(bare.data() + 5);
                if (item.replay_after && view >= current &&
                    (view != current || (!voting && finalized < item.replay_after))) return false;
                // An old share cannot count again, but its HighQC can still raise the lock.
                if (item.inspected_timeout) return stale = view < current;
                if (bare[0] == 5) stale = view < current && !timeout_with_qc(bare, finalized + 1);
                else if (bare[0] == 6) stale = !relevant_new_view(bare, current, finalized, members);
                else if (is_vote(bare) || item.replay_after) stale = view < current;
                else if (bare[0] == 1 || bare[0] == 4 || bare[0] == 7)
                    stale = finalized && view <= finalized;
            }
            return stale || accept(bare, item.decisions);
        });
        if (!stale) return packet;
    }
}

std::optional<ProfileVoter::ConsensusResult> ProfileVoter::vote_peer(PeerSocket& socket,
    uint32_t lookup_stream, uint64_t current, uint64_t now, const std::function<Data(Bytes)>& sign, uint64_t finalized) const {
    auto peer = std::ref(socket);
    return vote_peers({&peer, 1}, lookup_stream, current, now, sign, finalized);
}

std::optional<ProfileVoter::ConsensusResult> ProfileVoter::vote_peers(
    std::span<const std::reference_wrapper<PeerSocket>> peers, uint32_t lookup_stream,
    uint64_t current, std::optional<uint64_t> at, const std::function<Data(Bytes)>& sign, uint64_t finalized) const {
    if (!(lookup_stream & 1)) return {};
    auto routed = [&] {
        return std::ranges::any_of(peers, publishing);
    };
    unsigned vote_kind = 0;
    bool needs_vote = false, retain_share = false, retry_timeout = false;
    uint64_t proof_view = 0;
    bool decision = false;
    Data parent;
    auto message = next_consensus(peers, local, current, finalized, keys.size(), [&](Bytes bare, bool decisions) {
        decision = decisions || (!bare.empty() && bare[0] == 7);
        if (decision) return true;
        if (!advancing_tc(bare, current, tenure, epoch_length).empty()) return true;
        if (timeout_with_qc(bare, finalized + 1)) {
            auto view = boost::endian::load_little_u64(bare.data() + 5);
            retain_share = view >= current;
            proof_view = boost::endian::load_little_u64(bare.data() + 17);
            retry_timeout = view > current && proof_view == current;
            return true;
        }
        if (!bare.empty() && bare[0] == 5) return false;
        if (is_vote(bare)) return false;
        needs_vote = !bare.empty() && (bare.front() == 1 || bare.front() == 4);
        if (needs_vote && bare.size() >= 13 && boost::endian::load_little_u64(bare.data() + 5) == current)
            vote_kind = bare.front();
        return true;
    }, [&](const PeerSocket::Publication& item) {
        if (!current || pending_commit_view == current || collecting_commit_view == current) return false;
        parent = local.locked_block(current, true);
        return !parent.empty() || item.held_for_collection;
    }, bool(sign));
    if (!message) return {};
    auto ballot = vote_kind == 1 ? "Vote" : "CommitVote";
    auto report = [&](const char* why) {
        if (vote_kind && sign) node_log() << "No " << ballot << " view=" << current << " reason=" << why << '\n';
    };
    if (vote_kind && !at) node_log() << "Received " << (vote_kind == 1 ? "Proposal" : "Prepared")
                                   << " view=" << current << '\n';
    if (needs_vote && !routed()) {
        report("no publishing peer");
        return {};
    }
    const auto now = at ? *at : wall_seconds();
    if (message->held_view && message->held_view == current) {
        if (message->inspected_timeout) {
            // After collection closes, a matching Round-1 vote can still hold B+ until delivery.
            message->held_for_collection = false;
            message->held_view = parent.empty() ? current : 0;
            if (!message->retain()) return {};
            return handle_gossip(message->packet, [&](const Hash& hash) {
                return parent.empty() ? message->source.get().proposal_block(lookup_stream, hash) : parent;
            }, current, now, {});
        }
        // An external collector can close without a local CommitVote or saved body.
        auto result = handle_consensus(decode_consensus_gossip(message->packet), parent, current, now, {},
            [&](const Hash& hash) { return message->source.get().proposal_block(lookup_stream, hash); });
        message->held_for_collection = false;
        message->held_view = result && result->held_for_commit ? current : 0;
        if ((message->held_view || message->replay_after) && !message->retain()) return {};
        return result;
    }
    vote_failure = "message validation failed";
    refused_child = false;
    gap = unfetched = 0;
    bool lookup_refused = false, used_stream = false, retry_child = false;
    struct Link {
        PeerSocket*& link;
        ~Link() { link = nullptr; }
    } link{proposer_link};
    if (unexecuted) proposer_link = &message->source.get();
    auto result = handle_gossip(message->packet, [&](const Hash& hash) {
        // Only verified Timeout shares may stay queued for their own view.
        if (retain_share) {
            message->held_view = retry_timeout ? current : 0;
            message->held_for_collection = retry_timeout && collecting_commit_view == current;
            if (!message->retain_timeout()) return Data{};
        }
        if (decision || proof_view) {
            auto locked = local.locked_block(hash);
            if (!locked.empty()) return locked;
        }
        // Each RPC needs its own stream. Resume the child after saving the parent.
        if (used_stream) {
            retry_child = true;
            return Data{};
        }
        used_stream = true;
        auto& source = message->source.get();
        const bool relay = vote_kind == 1 && peers.size() > 1;
        std::chrono::steady_clock::duration grace = std::chrono::milliseconds(500);
        auto lookup = [&](PeerSocket& peer) {
            using namespace std::chrono;
            const auto end = peers.front().get().deadline;
            // The wait for frames, half a second, does not count against the body.
            const auto time = milliseconds(&peer == &source && peer.frame_inbox ? 1500 : 1000);
            auto until = relay ? std::min(end, steady_clock::now() + time) : steady_clock::time_point::max();
            bool refused = false;
            // Frames that have begun by then share one half second for the whole round.
            auto body = peer.proposal_block(lookup_stream, hash, &refused, until, relay ? std::min(end, until + grace) : until, vote_kind == 1 && &peer == &source, peers);
            if (const auto now = steady_clock::now(); now > until) grace -= std::min(grace, now - until);
            lookup_refused = body.empty() && (lookup_refused || refused);
            return body;
        };
        auto block = lookup(source);
        const bool slow = source.lookup_silent;
        if (relay && block.empty()) {
            // A stream number is local to the connection. Ask each route at most once.
            for (PeerSocket& peer : peers) {
                if (&peer == &source || peer.disconnected) continue;
                if (std::chrono::steady_clock::now() >= peers.front().get().deadline) break;
                block = lookup(peer);
                if (!block.empty()) break;
            }
            // Nobody else has it. A proposer that was only slow gets the rest of the round. Its first stream can't stay
            // open for that: while others are asked it is not read, and its window ends after 256 KiB.
            const auto end = peers.front().get().deadline;
            const auto id = lookup_stream + (source.frame_inbox ? 4 : 2); // Missing frames had a stream too.
            if (block.empty() && slow && !source.disconnected && id > lookup_stream && std::chrono::steady_clock::now() < end) {
                block = source.proposal_block(id, hash, nullptr, end, end);
                lookup_refused = lookup_refused && block.empty(); // A wrong body costs the link.
            }
        }
        // A PRUNE can arrive during lookup. Do not consume a vote without a route.
        if (needs_vote && !routed()) return Data{};
        return block;
    }, current, now, sign, message->decisions ? Topic::decisions : Topic::hotstuff_consensus,
        at ? peers.first(0) : peers);
    if (!result) report(!routed() ? "no publishing peer" : retry_child ? "parent fetched, retrying child" :
                        lookup_refused ? "peer refused block lookup" : vote_failure);
    else if (result->vote.empty()) report("already voted or deferred");
    if (retry_child && message->retain()) return ConsensusResult{current, {}};
    // A relay may refuse just this RPC. Keep the other routes and wait for another copy.
    if (!result && (lookup_refused || refused_child) && needs_vote) return ConsensusResult{current, {}};
    // Give up only the route that delivered an unusable message.
    if (!result && skip_gap(&message->source.get())) return ConsensusResult{current, {}};
    if (!result && !excuse_gap(&message->source.get())) {
        auto decoded = decode_consensus_gossip(message->packet);
        Bytes bare = message->decisions ? unwrap_decision(decoded, local) : Bytes(decoded);
        auto sender = std::ranges::find_if(peers, [&](PeerSocket& p) { return &p == &message->source.get(); });
        message->source.get().drop("vote kind=" + std::to_string(bare.empty() ? 0 : bare.front()) +
            " view=" + std::to_string(bare.size() < 13 ? 0 : boost::endian::load_little_u64(bare.data() + 5)) +
            " sender=" + std::to_string(sender - peers.begin()) +
            " why=" + (refused_child ? "child-mismatch" : lookup_refused ? "refused-lookup" : used_stream ? "after-lookup" : "invalid"));
    }
    if (result && retain_share && !message->inspected_timeout && !message->retain_timeout()) return {};
    if (result && (result->replay_after || result->held_for_commit)) {
        message->replay_after = result->replay_after;
        message->held_view = result->held_for_commit ? current : 0;
        message->held_for_collection = result->held_for_commit && collecting_commit_view == current;
        if (!message->retain()) return {};
        if (result->replay_after && !result->held_for_commit && result->view == current && !used_stream)
            if (auto next = recover_view(peers, lookup_stream, current)) result->view = *next;
        if (!skip_gap(nullptr) && excuse_gap(nullptr)) return {};
    }
    if (result && !result->vote.empty()) {
        if (!publish_to_peers(peers, result->vote)) {
            report("vote publication failed");
            return {};
        }
        if (vote_kind && !at) node_log() << "Sent " << ballot << " view=" << current << '\n';
    }
    return result;
}

std::optional<ProfileVoter::ConsensusResult> ProfileVoter::commit_peers(
    std::span<const std::reference_wrapper<PeerSocket>> peers, Bytes prepared, Bytes block,
    uint64_t current, const std::function<Data(Bytes)>& sign) const {
    auto bare = decode_consensus_gossip(prepared);
    if (bare.size() < 13 || bare.front() != 4 ||
        boost::endian::load_little_u64(bare.data() + 5) != current) return {};
    auto refuse = [&](const char* reason) -> std::optional<ConsensusResult> {
        node_log() << "No CommitVote view=" << current << " reason=" << reason << '\n';
        return {};
    };
    if (!std::ranges::all_of(peers, [&](PeerSocket& p) { return p.subscribed_to(local.genesis); }) ||
        !std::ranges::any_of(peers, publishing)) return refuse("no publishing route");
    vote_failure = "invalid Prepared";
    auto result = handle_consensus(bare, block, current, 0, sign);
    if (!result) return refuse(vote_failure);
    if (result->vote.empty()) return refuse("already voted");
    result->vote = encode_consensus_gossip(result->vote);
    if (!publish_to_peers(peers, result->vote)) return refuse("vote publication failed");
    return result;
}

std::optional<ProfileVoter::ConsensusResult> ProfileVoter::handle_gossip(Bytes packet,
    const std::function<Data(const Hash&)>& lookup, uint64_t current, uint64_t now,
    const std::function<Data(Bytes)>& sign, Topic topic,
    std::span<const std::reference_wrapper<PeerSocket>> live) const {
    auto decoded = decode_consensus_gossip(packet);
    Bytes bare = topic == Topic::decisions ? unwrap_decision(decoded, local) : Bytes(decoded);
    if (refuses_message(bare)) return {};
    auto attached = advancing_tc(bare, current, tenure, epoch_length);
    if (!attached.empty() || timeout_with_qc(bare, 1)) {
        auto view = boost::endian::load_little_u64(bare.data() + 5);
        Bytes qc, sig;
        uint32_t sender;
        if (!lookup || !read_timeout(bare, sender, qc, sig) || sender >= keys.size()) return {};
        auto message = vote_message(VotePhase::timeout, local.chain_id, local.genesis, view, {});
        if (!verify_bls_signature(keys[sender], message, sig)) return {};
        if (!attached.empty()) {
            auto next = adopt_timeout(current, attached, lookup);
            if (!next) return {};
            return ConsensusResult{*next, {}};
        }
        VotePhase phase;
        auto cert = verify_high(qc, phase);
        if (!cert) return {};
        if (cert->view < current && local.lock_view() >= cert->view) return ConsensusResult{current, {}};
        auto next = adopt_high(current, *cert, qc, lookup(cert->block), phase, view, true);
        // Only a B+ hold returns the current view without adopting the proof.
        if (!next || (view > current && *next == current && cert->view == current)) return {};
        return ConsensusResult{*next, {}};
    }
    if (bare.size() >= 13 && bare[0] == 6) {
        using namespace boost::endian;
        auto view = load_little_u64(bare.data() + 5);
        auto input = bare.subspan(13);
        Bytes tc, signature;
        if (load_little_u32(bare.data() + 1) != bare.size() - 5 || !view || view == UINT64_MAX ||
            !read_field(input, tc) || input.size() < 4) return {};
        auto sender = load_little_u32(input.data());
        input = input.subspan(4);
        auto message = vote_message(VotePhase::new_view, local.chain_id, local.genesis, view, {});
        if (leader(keys.size(), tenure, view) != sender || !read_field(input, signature) ||
            !input.empty() || !verify_bls_signature(keys[sender], message, signature)) return {};
        auto next = adopt_timeout(current, tc, lookup, view);
        if (!next) return {};
        return ConsensusResult{*next, {}};
    }
    if (!lookup) return {};
    auto result = handle_consensus(bare, {}, current, now, sign, lookup, live);
    if (result && !result->vote.empty()) result->vote = encode_consensus_gossip(result->vote);
    return result;
}

std::optional<Data> ProfileVoter::collect_gossip(std::span<const Data> packets, Data* decisions) const {
    if (decisions) decisions->clear();
    if (packets.size() > keys.size()) return {};
    std::vector<Data> votes;
    for (Bytes packet : packets) {
        auto vote = decode_consensus_gossip(packet);
        if (!is_vote(vote)) return {};
        votes.push_back(std::move(vote));
    }
    auto certificate = collect_votes(votes);
    if (!certificate) return {};
    return encode_certificate(*certificate, decisions);
}

std::optional<Data> ProfileVoter::collect_peer(PeerSocket& socket, Bytes local_vote, Bytes block) const {
    auto peer = std::ref(socket);
    return collect_peers({&peer, 1}, local_vote, block);
}

std::optional<Data> ProfileVoter::collect_peers(std::span<const std::reference_wrapper<PeerSocket>> peers,
    Bytes local_vote, Bytes block, uint64_t finalized) const {
    auto result = collect_phase(peers, local_vote, block, finalized);
    if (!result) return {};
    return std::move(result->packet);
}

static bool fast_qc(uint64_t chain) {
    const auto* enabled = std::getenv("N42_FAST_QC");
    return chain == 1220 && enabled && std::string_view(enabled) == "1";
}

std::optional<ProfileVoter::RoundResult> ProfileVoter::collect_phase(std::span<const std::reference_wrapper<PeerSocket>> peers,
    Bytes local_vote, Bytes block, uint64_t finalized, RoundCheck* check) const {
    const auto quorum = quorum_size(keys.size());
    if (peers.empty()) return {};
    auto first = decode_consensus_gossip(local_vote);
    if (!is_vote(first) || refuses_message(first)) return {};
    auto index = boost::endian::load_little_u32(first.data() + 49);
    if (index >= keys.size() || keys[index] != local.voter_key) return {};

    // Signature validation runs after collection. Preserve the route for each share.
    std::vector<PeerSocket*> origins{nullptr};
    PeerSocket* source = nullptr;
    std::vector<Data> votes;
    std::vector<size_t> positions(keys.size(), quorum);
    positions[index] = 0;
    votes.push_back(std::move(first));
    const bool preparing = votes.front()[0] == 2;
    std::optional<Data> certificate;
    const auto view = boost::endian::load_little_u64(votes.front().data() + 5);
    Data locked;
    std::optional<uint64_t> highest;
    auto links = connected(peers);
    const bool fast = fast_qc(local.chain_id);
    for (;;) {
        if (votes.size() == quorum) {
            size_t checked = 0;
            if (fast) certificate = collect_votes(votes);
            if (!certificate) certificate = collect_votes(votes, &checked);
            if (certificate) {
                source = nullptr;
                break;
            }
            if (!checked || checked >= origins.size()) return {};
            drop_route(origins[checked]);
            if (!fast) return {};
            positions[boost::endian::load_little_u32(votes[checked].data() + 49)] = quorum;
            votes.erase(votes.begin() + checked);
            origins.erase(origins.begin() + checked);
            for (auto& pos : positions) if (pos > checked && pos < quorum) --pos;
            continue;
        }
        bool proof_packet = false;
        uint64_t timeout_view = 0;
        auto packet = next_consensus(peers, local, view, finalized, keys.size(), [&](Bytes bare, bool) {
            if (!advancing_tc(bare, view, tenure, epoch_length).empty()) {
                proof_packet = true;
                return true;
            }
            // Proposal and Timeout carry the same AM48 lock and B+ entry rules.
            if (bare.size() >= 13 && (bare[0] == 1 || timeout_with_qc(bare, finalized + 1))) {
                Bytes proof;
                if (bare[0] == 1) proof = proposal_proof(bare);
                else {
                    auto input = bare.subspan(13);
                    if (!read_field(input, proof)) return false;
                }
                auto carrier = boost::endian::load_little_u64(bare.data() + 5);
                auto at = proof_view(proof);
                if (at <= finalized) return false;
                if (at < view || (at == view && carrier <= view)) {
                    // A CommitVote already locked this view. Only a newer lock needs replay.
                    if (!preparing) return false;
                    if (!highest) highest = local.lock_view();
                    if (!highest) return true; // Fail collection on an unreadable journal.
                    if (at <= *highest) return false;
                    highest = at;
                } else if (at == view && !verify_qc(proof, keys, local.chain_id, local.genesis, VotePhase::commit))
                    return false; // Keep PrepareQC(V) queued until collection closes.
                proof_packet = true;
                if (bare[0] == 5) timeout_view = carrier;
                return true;
            }
            if (bare.size() >= 13 && bare[0] == 6) {
                proof_packet = relevant_new_view(bare, view, view, keys.size());
                return proof_packet;
            }
            if (bare.size() >= 49 && (bare[0] == 4 || bare[0] == 7) &&
                std::ranges::equal(bare.subspan(13, 36), Bytes(votes.front()).subspan(13, 36))) {
                const auto proof_view = boost::endian::load_little_u64(bare.data() + 5);
                if (proof_view < view || (bare[0] == 4 && !preparing && proof_view == view)) return false;
                // Future QCs require replay. A CommitVote already has a durable body.
                const bool replay_required = proof_view > view || (preparing && bare[0] == 7);
                if (replay_required && (!preparing || block.empty())) {
                    Hash hash;
                    std::ranges::copy(bare.subspan(17, 32), hash.begin());
                    locked = local.locked_block(hash);
                    if (locked.empty()) return false;
                    block = locked;
                }
                certificate.emplace(bare.begin(), bare.end());
                return true;
            }
            if (is_vote(bare)) return same_round(bare, votes.front());
            // Leave proposals and other certificates for vote_peer. Fail on unsupported input.
            return bare.empty() || (bare[0] != 1 && bare[0] != 4 && bare[0] != 5 && bare[0] != 7);
        });
        if (!packet) {
            if (only_lost_one(peers, links)) continue;
            return {};
        }
        const auto arrival = round_timing() ? round_ns() : 0;
        source = &packet->source.get();
        if (certificate) break;
        if (packet->decisions) return drop_route(source);
        if (proof_packet) {
            bool lacking = false;
            auto next = handle_gossip(packet->packet, [&](const Hash& hash) {
                const bool own = std::ranges::equal(hash, Bytes(votes.front()).subspan(17, 32));
                auto body = own ? Data(block.begin(), block.end()) : Data{};
                if (body.empty()) body = local.locked_block(hash);
                lacking = body.empty();
                return body;
            }, view, 0, {});
            if (!next && lacking) {
                unfetched = 0;
                packet->lacks_body = view;
                packet->retain();
                continue;
            }
            if (!next && skip_gap(source)) continue;
            if (!next || next->view < view) return drop_route(source);
            if (timeout_view >= next->view && !packet->retain_timeout()) return drop_route(source);
            if (next->replay_after) {
                packet->replay_after = next->replay_after;
                if (!packet->retain()) return drop_route(source);
            }
            if (next->view == view) continue;
            return RoundResult{std::move(packet->packet), next->view, finalized};
        }
        auto vote = decode_consensus_gossip(packet->packet);
        if (!is_vote(vote)) return drop_route(source);
        auto sender = boost::endian::load_little_u32(vote.data() + 49);
        if (arrival) node_log() << "RoundTiming vote view=" << view << " phase=" << (preparing ? "prepare" : "commit")
                                << " signer=" << sender << " fd=" << source->descriptor() << " arrival_us=" << arrival / 1000 << '\n';
        if (sender >= keys.size()) return drop_route(source);
        if (positions[sender] != quorum) {
            // The same signature is the same vote. A signer can repeat it with another TC attached.
            auto& held = votes[positions[sender]];
            if (std::ranges::equal(Bytes(held).subspan(53, 100), Bytes(vote).subspan(53, 100))) continue;
            // A signer has one signature for a round. Drop the route of the false one and collect on.
            Hash hash;
            std::ranges::copy(Bytes(held).subspan(17, 32), hash.begin());
            auto& origin = origins[positions[sender]];
            Bytes input = Bytes(held).subspan(53), signature;
            if (!origin || (read_field(input, signature) && verify_bls_signature(keys[sender], vote_message(preparing ? VotePhase::prepare : VotePhase::commit,
                    local.chain_id, local.genesis, view, hash), signature))) drop_route(source);
            else {
                drop_route(origin);
                origin = source;
                held = std::move(vote); // Checked with the others at the quorum.
            }
            continue;
        }
        positions[sender] = votes.size();
        origins.push_back(source);
        votes.push_back(std::move(vote));
    }
    Data decisions;
    auto active = view;
    if (source || certificate->front() == 7) {
        using namespace boost::endian;
        Bytes bare = *certificate, qc;
        auto input = bare.subspan(49);
        if (bare.size() > 5 + 8192 || load_little_u32(bare.data() + 1) != bare.size() - 5 ||
            load_little_u32(bare.data() + 13) != 32 ||
            !read_field(input, qc) || !input.empty()) return drop_route(source);
        auto cert = bare.front() == 4
            ? verify_qc(qc, keys, local.chain_id, local.genesis, VotePhase::prepare)
            : decode_qc(qc);
        if (!cert || cert->view != load_little_u64(bare.data() + 5) ||
            !std::ranges::equal(bare.subspan(17, 32), cert->block)) return drop_route(source);
        if (bare.front() == 4 && cert->view > view) {
            auto next = adopt_high(view, *cert, qc, block, VotePhase::prepare);
            if (!next) return drop_route(source);
            active = *next;
        } else if (bare.front() == 7) {
            if (preparing || cert->view > view) {
                if (!enter_commit(view, qc, block)) return drop_route(source);
            } else if (!decide(qc, check)) return drop_route(source);
            finalized = cert->view;
            active = finalized + 1;
        }
    }
    auto result = encode_certificate(*certificate, &decisions);
    if (!result) return {};
    bool sent = publish_to_peers(peers, *result);
    if (!decisions.empty()) sent |= publish_to_peers(peers, decisions, true);
    if (!sent) return {};
    return RoundResult{std::move(*result), active, finalized};
}

std::optional<Data> ProfileVoter::encode_certificate(Bytes certificate, Data* decisions) const {
    if (decisions && certificate.front() == 7) {
        auto envelope = decision_prefix(local);
        auto offset = envelope.size();
        envelope.resize(offset + 4);
        boost::endian::store_little_u32(envelope.data() + offset, certificate.size());
        append(envelope, certificate);
        *decisions = encode_consensus_gossip(envelope);
        if (decisions->empty()) return {};
    }
    return encode_consensus_gossip(certificate);
}

std::optional<Data> ProfileVoter::collect_votes(std::span<const Data> votes, size_t* checked) const {
    using namespace boost::endian;
    if (checked) *checked = 0;
    if (votes.empty() || votes.size() > keys.size()) return {};
    Bytes first = votes.front();
    if (!is_vote(first) || load_little_u32(first.data() + 13) != 32)
        return {};
    auto phase = first[0] == 2 ? VotePhase::prepare : VotePhase::commit;
    auto view = load_little_u64(first.data() + 5);
    if (!view || view == UINT64_MAX) return {};
    Hash hash;
    std::ranges::copy(first.subspan(17, 32), hash.begin());
    auto message = vote_message(phase, local.chain_id, local.genesis, view, hash);

    // QC starts with the same view and hash field as the votes.
    Data qc(150 + (keys.size() + 7) / 8);
    std::ranges::copy(first.subspan(5, 44), qc.begin());
    store_little_u32(qc.data() + 44, 96);
    store_little_u32(qc.data() + 144, qc.size() - 148);
    store_little_u16(qc.data() + 148, keys.size());
    blst_p2 aggregate{};
    const bool joined = !checked && fast_qc(local.chain_id);
    for (Bytes vote : votes) {
        if (!is_vote(vote) || !same_round(first, vote) || refuses_message(vote)) return {};
        auto index = load_little_u32(vote.data() + 49);
        auto input = vote.subspan(53);
        Bytes signature, tc;
        if (index >= keys.size() || !read_field(input, signature) || !read_field(input, tc) ||
            !input.empty()) return {};
        if (!tc.empty()) {
            auto timeout = verify_timeout(tc, keys, local.chain_id, local.genesis);
            if (!timeout || after_timeout(tenure, epoch_length, timeout->view).value_or(UINT64_MAX) > view)
                return {};
        }
        auto& bits = qc[150 + index / 8];
        auto bit = 1u << (index % 8);
        if (bits & bit) return {};
        if (signature.size() != 96) return {};
        const auto start = !joined && round_timing() ? round_ns() : 0;
        const bool valid = joined || verify_bls_signature(keys[index], message, signature);
        if (start) {
            const auto end = round_ns();
            node_log() << "RoundTiming verify view=" << view << " phase=" << (phase == VotePhase::prepare ? "prepare" : "commit")
                       << " signer=" << index << " start_us=" << start / 1000 << " verify_us=" << (end - start) / 1000
                       << " valid=" << valid << '\n';
        }
        if (!valid || blst_aggregate_in_g2(&aggregate, &aggregate, signature.data()) != BLST_SUCCESS) return {};
        bits |= bit;
        if (checked) ++*checked;
    }
    blst_p2_compress(qc.data() + 48, &aggregate);
    // A valid aggregate proves no individual share, so never use these shares as evidence about a member.
    if (!verify_qc(qc, keys, local.chain_id, local.genesis, phase)) return {};

    Data result(first.begin(), first.begin() + 49);
    result[0] = first[0] == 2 ? 4 : 7;
    result.resize(53);
    store_little_u32(result.data() + 49, qc.size());
    append(result, qc);
    store_little_u32(result.data() + 1, result.size() - 5);
    return result;
}

std::optional<uint64_t> ProfileVoter::adopt_high(uint64_t current, const Certificate& cert, Bytes qc,
    Bytes block, VotePhase phase, uint64_t carrier, bool allow_locked_parent) const {
    auto voter = local;
    if (!current || current == UINT64_MAX) return {};
    if (block.empty()) {
        unfetched = cert.view;
        return {};
    }
    if (!replay(voter, block)) {
        gap = missing ? cert.view : 0;
        return {};
    }
    if (cert.view > current || (cert.view == current && carrier > current))
        return voter.enter_verified(current, cert, qc, block, phase, keys,
            pending_commit_view == current || collecting_commit_view == current);
    if (!voter.adopt_verified(cert, qc, block, phase, allow_locked_parent)) return {};
    return current;
}

static bool wait_until_slot(std::chrono::sys_time<std::chrono::milliseconds> boundary,
    std::span<const std::reference_wrapper<PeerSocket>> peers, const Hash& hash) {
    using namespace std::chrono;
    if (peers.empty()) return false;
    auto& timer = peers.front().get();
    const auto deadline = timer.deadline;
    auto links = connected(peers);
    while (system_clock::now() < boundary) {
        auto left = ceil<steady_clock::duration>(boundary - system_clock::now());
        auto now = steady_clock::now();
        timer.deadline = std::min(deadline, now + std::min(left, steady_clock::time_point::max() - now));
        // Answer transport requests and leave gossip in the existing bounded queue.
        PeerSocket::next_from(peers, hash, [](const auto&) { return false; });
        timer.deadline = deadline;
        if (steady_clock::now() >= deadline || (!timer.expired && !only_lost_one(peers, links))) return false;
        timer.expired = false;
    }
    return true;
}

std::optional<ProfileVoter::ConsensusResult> ProfileVoter::handle_consensus(Bytes message, Bytes block,
    uint64_t current, uint64_t now, const std::function<Data(Bytes)>& sign,
    const std::function<Data(const Hash&)>& lookup,
    std::span<const std::reference_wrapper<PeerSocket>> live) const {
    using namespace boost::endian;
    if (message.size() < 13 || message.size() > 5 + 8192 ||
        load_little_u32(message.data() + 1) != message.size() - 5 ||
        (block.empty() && !lookup) || block.size() > 64 << 20) return {};
    if (refuses_message(message)) return {};
    auto kind = message[0];
    auto view = load_little_u64(message.data() + 5);
    auto input = message.subspan(13);
    Bytes hash, qc;
    if (!view || view == UINT64_MAX || !read_field(input, hash) || hash.size() != 32 ||
        !read_field(input, qc)) return {};

    Hash requested;
    std::ranges::copy(hash, requested.begin());
    Data fetched;
    std::shared_ptr<const Data> body; // Owns what `block` views, whatever happens to `arrived`.
    auto load_block = [&](const Hash& id) {
        if (block.empty() && id == proposal_hash) block = proposed();
        if (block.empty()) {
            fetched = lookup(id);
            block = fetched;
        }
        if (block.empty()) vote_failure = "block lookup returned no body";
        return !block.empty() && block.size() <= 64 << 20;
    };
    std::optional<Data> reserved;
    if (kind == 1) {
        auto proposer = leader(keys.size(), tenure, view);
        if (input.size() < 4 || proposer != load_little_u32(input.data())) return {};
        input = input.subspan(4);
        Bytes signature, prepared, transactions;
        if (!read_field(input, signature) || signature.size() != 96 ||
            !read_field(input, prepared) || !read_field(input, transactions) ||
            transactions.size() != Hash{}.size() || !input.empty()) return {};
        std::optional<Certificate> attached;
        if (!prepared.empty()) {
            attached = verify_qc(prepared, keys, local.chain_id, local.genesis, VotePhase::prepare);
            if (!attached) return {};
        }
        Data start(52);
        start[8] = 32;
        if (qc.empty()) return {};
        if (std::ranges::equal(qc, start)) qc = {};
        // AM36 item 5 and AM48 §1.2: process the highest independent proof before voting.
        if (!qc.empty() || attached) {
            auto domain = vote_message(VotePhase::proposal, local.chain_id, local.genesis, view, requested);
            if (!verify_bls_signature(keys[*proposer], domain, signature)) return {};
            auto phase = VotePhase::prepare;
            std::optional<Certificate> cert;
            if (!qc.empty()) {
                cert = verify_high(qc, phase);
                if (!cert) return {};
            }
            Bytes proof = qc;
            bool use_attachment = attached && (!cert || attached->view > cert->view);
            if (use_attachment) {
                cert = attached;
                proof = prepared;
                phase = VotePhase::prepare;
            }
            // A current proposal may extend a prepared parent without a separate Decide.
            if (cert->view < current) {
                auto voter = local;
                Certificate lock{};
                auto tip = replay(voter, {}, nullptr, nullptr, nullptr, &lock);
                if (!tip) return {};
                if (view != current && cert->view <= lock.view)
                    return ConsensusResult{current, {}, view > current ? cert->view : 0};
                if (view == current && cert->view <= (sign ? lock.view : tip->view)) cert.reset();
            }
            if (cert) {
                // A restarted voter may already hold the certified body even if the peer dropped it.
                if (block.empty()) {
                    fetched = local.locked_block(cert->block);
                    block = fetched;
                }
                if (!load_block(cert->block)) return {};
                bool parent = !use_attachment && requested != cert->block && cert->view < view;
                auto next = adopt_high(current, *cert, proof, block, phase, view, parent && view == current);
                if (!next) return {};
                // AM48 §1.2: keep the child until Decide publishes its parent.
                bool held = view > current && cert->view == current && *next == current;
                bool child = parent && view == (held ? current + 1 : *next);
                if (!child || held || view != current || !lookup || !sign)
                    return ConsensusResult{*next, {}, child ? cert->view : 0, held};
                block = {};
                fetched.clear();
            }
        }
        if (!sign || current != view || !load_block(requested)) return {};
        auto h = block_header(block);
        if (!h || !std::ranges::equal(hash, h->hash)) return {};
        if (!std::ranges::equal(transactions, Hash{}) && !std::ranges::equal(transactions, h->tx_root)) return {};
        if (!live.empty()) now = wall_seconds();
        if (!live.empty() && !live_time_ok(h->time, now)) {
            using namespace std::chrono;
            // Proposals without a parent proof have not yet authenticated the leader.
            if (qc.empty() && !attached) {
                auto domain = vote_message(VotePhase::proposal, local.chain_id, local.genesis, view, requested);
                if (!verify_bls_signature(keys[*proposer], domain, signature)) return {};
            }
            const auto due = h->time - 2;
            if (due > uint64_t(floor<seconds>(system_clock::time_point::max()).time_since_epoch().count())) return {};
            if (waiting_view != view) {
                node_log() << "Waiting for proposal time view=" << view << " timestamp=" << h->time << '\n';
                waiting_view = view;
            }
            if (!wait_until_slot(sys_seconds{seconds(due)}, live, local.genesis) ||
                steady_clock::now() >= live.front().get().deadline || !std::ranges::any_of(live, publishing)) return ConsensusResult{current, {}};
            now = wall_seconds();
        }
        vote_failure = "proposal header or time rejected";
        const PeerSocket::ReadAhead ahead(proposer_link, answering.get());
        if (!fetched.empty()) block = *(body = std::make_shared<const Data>(std::move(fetched)));
        arrived = body;
        reserved = reserve_round(*h, block, view, qc, signature, now, true);
        arrived.reset();
    } else {
        if ((kind != 4 && kind != 7) || !input.empty()) return {};
        bool learn = kind == 4 && view != current;
        auto cert = learn ? verify_qc(qc, keys, local.chain_id, local.genesis, VotePhase::prepare)
                          : decode_qc(qc);
        if (!cert || cert->view != view || !std::ranges::equal(hash, cert->block)) return {};
        // Below our lock it changes nothing.
        if (learn && view < current && local.lock_view() > view) return ConsensusResult{current, {}};
        // A newer PrepareQC can certify the same block across views.
        if (kind == 4 && block.empty()) {
            fetched = local.locked_block(requested);
            block = fetched;
        }
        if (!load_block(requested)) {
            if (learn || (kind == 7 && verify_qc(qc, keys, local.chain_id, local.genesis, VotePhase::commit))) unfetched = view;
            return {};
        }
        if (kind == 7 || learn) {
            // A late Prepared can repeat the unpublished lock while we wait for Decide.
            const PeerSocket::ReadAhead ahead(proposer_link, answering.get());
            auto next = learn ? adopt_high(current, *cert, qc, block, VotePhase::prepare, 0, view < current)
                              : enter_commit(current, qc, block);
            if (!next) {
                if (kind != 7 || !verify_qc(qc, keys, local.chain_id, local.genesis, VotePhase::commit)) return {};
                if (auto h = block_header(block)) {
                    if (auto rival = local.rival_of(h->number, *cert); rival != Hash{}) {
                        std::string hashes = " block=0x";
                        boost::algorithm::hex_lower(h->hash, std::back_inserter(hashes));
                        hashes += " ours=0x";
                        boost::algorithm::hex_lower(rival, std::back_inserter(hashes));
                        node_log() << "CONFLICTING DECIDE view=" << view << " height=" << h->number << hashes << '\n';
                    }
                }
                // A true Decide below our lock costs no route, even if it cannot be published on this branch.
                if (!gap && view < current && local.lock_view() > view) return ConsensusResult{current, {}};
                return {};
            }
            return ConsensusResult{*next, {}, 0, false, learn ? 0 : view};
        }
        if (!sign || !body_ready(view)) return {};
        const PeerSocket::ReadAhead ahead(proposer_link, answering.get());
        auto voter = local;
        auto check = round_check.lock();
        if (check && check->import && check->matches(view, requested, block)) {
            vote_failure = "prepare certificate or commit reservation rejected";
            voter.import_block = check->import;
            reserved = voter.process_prepare(current, qc, block, keys, true, check.get());
            if (reserved && check->import && round_timing()) node_log() << "RoundTiming replay reused view=" << view << '\n';
            if (!reserved) vote_check.reset();
        } else check.reset();
        if (!check || !check->import) {
            vote_failure = "prepared block replay failed";
            if (!replay(voter, block)) {
                gap = missing && verify_qc(qc, keys, local.chain_id, local.genesis, VotePhase::prepare) ? view : 0;
                return {};
            }
            vote_failure = "prepare certificate or commit reservation rejected";
            reserved = voter.process_prepare(current, qc, block, keys, true);
        }
    }
    if (!reserved) return {};
    if (body) {
        proposal_hash = requested;
        proposal_body = std::move(body);
    }
    if (reserved->empty()) return ConsensusResult{current, {}};
    // Both votes carry the validated view and hash, signer index, signature and empty TC.
    Data vote{static_cast<unsigned char>(kind == 1 ? 2 : 3)};
    vote.resize(5);
    append(vote, message.subspan(5, 44));
    vote_failure = "invalid local signature";
    auto signature = sign(*reserved);
    if (!verify_bls_signature(local.voter_key, *reserved, signature)) return {};
    finish_vote(vote, std::ranges::find(keys, local.voter_key) - keys.begin(), signature);
    return ConsensusResult{view, std::move(vote)};
}

std::optional<Data> ProfileVoter::build_block(uint64_t current, Bytes commit_qc, uint64_t slot_time,
    std::span<const Data> transactions, const std::function<Data(Bytes)>& sign, Batch batch) const {
    auto block = build_block(current, commit_qc, slot_time, transactions, sign, batch, nullptr);
    if (!block) return {};
    return std::move(*block);
}

static std::optional<uint64_t> wait_for_slot(uint64_t genesis, uint64_t parent, uint64_t interval,
    std::span<const std::reference_wrapper<PeerSocket>> peers, const Hash& hash) {
    using namespace std::chrono;
    const auto due = next_slot(genesis, parent, interval);
    if (!due) return {};
    if (!wait_until_slot(sys_time<milliseconds>{milliseconds(*due)}, peers, hash)) return {};
    return *due / 1000;
}

std::shared_ptr<Data> ProfileVoter::build_block(uint64_t current, Bytes commit_qc, std::optional<uint64_t> slot_time,
    std::span<const Data> transactions, const std::function<Data(Bytes)>& sign, Batch batch, Data* tip_qc,
    std::span<const std::reference_wrapper<PeerSocket>> peers, std::future<bool>* syncing) const {
    auto index = leader(keys.size(), tenure, current);
    if (!sign || !current || current == UINT64_MAX || !index || keys[*index] != local.voter_key) return {};
    if (void_views && current <= void_views->through) return {};
    const auto& zero = genesis_header;
    BuildContext build{zero, zero, {}}; // Block 1 carries genesis results.
    auto voter = local;
    Certificate highest{};
    auto tip = replay(voter, {}, nullptr, nullptr, &build, &highest);
    if (!tip || current <= highest.view) return {};
    if (tip_qc) {
        *tip_qc = std::move(build.high);
    } else if (highest.view) {
        VotePhase phase;
        auto qc = verify_high(commit_qc, phase);
        if (!qc || qc->view != highest.view || qc->block != highest.block ||
            (highest.block == tip->block && phase != VotePhase::commit)) return {};
    } else if (!commit_qc.empty()) return {};
    // The outer proposal justifies the parent. The sealed header carries the latest commit.
    commit_qc = build.commit;

    const auto& parent = build.parent;
    auto& h = build.child;
    const auto& hs = genesis.at("config").at("hotstuff");
    auto fee = next_fee(parent.fee, parent.used, parent.limit);
    if (!fee) return {};
    h.parent = parent.hash;
    h.number = parent.number + 1;
    h.limit = parent.limit;
    h.fee = *fee;
    auto interval = hs.at("blockIntervalMs").to_number<uint64_t>();
    const bool own_time = !slot_time;
    if (!slot_time) {
        slot_time = wait_for_slot(zero.time, parent.time, interval, peers, local.genesis);
        if (!slot_time) return {};
    } else if (tip_qc && interval && interval % 1000 == 0 && *slot_time >= zero.time) {
        *slot_time -= (*slot_time - zero.time) % (interval / 1000);
    }
    h.time = *slot_time;
    h.view = current;
    if (!links(h, parent, zero.time, interval)) return {};
    if (h.time < forks.osaka) {
        node_log() << "Refused to build a block at height " << h.number << ", its time is before osakaTime " << forks.osaka << '\n';
        return {};
    }

    const auto& params = hs.at("committeePool");
    CommitteePool pool{{}, params.at("poolSize").to_number<uint64_t>(),
                       params.at("committeeSize").to_number<uint64_t>(), params.at("rampBlocks").to_number<uint64_t>()};
    std::ranges::copy(unhex(params.at("seedHex").as_string()), pool.seed.begin());
    auto evidence = evidence_root(parent, pool);
    if (!evidence) return {};
    Address faucet;
    std::ranges::copy(unhex(hs.at("devFaucetAddress").as_string()), faucet.begin());
    auto maker = members[*index];
    auto rewards = block_rewards(maker, faucet, quantity(hs.at("devBlockReward")));
    auto paid = encode_rewards(rewards);
    const TransactionRules kinds{.newest = h.number >= falcon_from(genesis.at("config").as_object()) ? 5 : 4};
    std::vector<Data> picked, selected;
    std::vector<Signed> senders;
    const auto began = std::chrono::steady_clock::now();
    const bool from_feed = feed && batch == Batch::contract_pool && transactions.empty();
    std::optional<Fed::Next> ahead;
    Old old; // The next batch frees them beside its execution. That takes too long for this thread.
    if (from_feed) {
        const auto waiting = round_timing() ? round_ns() : 0;
        if (fed && fed->next.valid()) {
            using namespace std::chrono;
            if (feed->sends_batch() && !peers.empty())
                while (fed->next.wait_for(seconds(0)) != std::future_status::ready)
                    if (!wait_until_slot(ceil<milliseconds>(system_clock::now()) + milliseconds(5), peers, local.genesis)) break;
            ahead = fed->next.get();
        }
        const auto executed = waiting ? round_ns() : 0;
        old = settle();
        if (waiting) node_log() << "RoundTiming next wait_us=" << (executed - waiting) / 1000
                                << " settle_us=" << (round_ns() - executed) / 1000 << '\n';
        if (fed && fed->block != parent.hash) {
            if (ahead) feed->give_back(std::move(ahead->batch));
            ahead.reset();
            if (!fed->decided) feed->give_back(std::move(fed->batch));
        }
        if (ahead && ahead->batch.raw.empty()) ahead.reset();
        if (ahead) feed->pace();
        if (fed) feed->reuse(std::move(fed->batch));
        fed = std::make_shared<Fed>(Fed{{}, ahead ? std::move(ahead->batch) : feed->take(feed_limit, (64 << 20) - 16384)});
        if (ahead) {
            // The parent gives all other fields that the execution reads.
            const auto& used = ahead->header;
            if (const auto time = h.time; own_time) {
                h.time = used.time;
                if (!links(h, parent, zero.time, interval)) h.time = time;
            }
            if (!ahead->done || !ahead->refused.empty() || used.parent != h.parent || used.fee != h.fee || used.maker != maker ||
                used.time != h.time || !cached || ahead->base != cached->id)
                ahead.reset();
        }
        picked = std::move(fed->batch.raw);
        transactions = picked;
        batch = Batch::exact; // The execution checks each transaction.
    } else if (pending_pool && batch == Batch::contract_pool && transactions.empty()) {
        build.load(genesis);
        auto state = [&](const Address& address) { return sender_state(build.vm->accounts, address); };
        std::unique_lock<StateLock> guard;
        if (queries) guard = std::unique_lock(queries->lock);
        for (int step = 0; step < 4; ++step)
            PeerSocket::relay_transactions(peers, [&](Bytes raw) { return pending_pool->add(raw, state, h.fee, h.number, h.time); });
        picked = pending_pool->pick(state, h.number, h.fee, h.limit, (64 << 20) - 16384);
        transactions = picked;
    }
    if (batch != Batch::exact) {
        build.load(genesis);
        const auto& accounts = build.vm->accounts;
        InclusionState inclusion;
        uint64_t remaining = h.limit;
        size_t space = 64 << 20;
        uint64_t falcons = h.limit / falcon_share;
        std::vector<std::optional<Signed>> known;
        if (executions) known = recover_all(transactions, local.chain_id, h.limit, executions->threads, kinds);
        for (const auto& raw : transactions) {
            if (selected.size() == h.limit / minimum_tx_gas) break;
            if (raw.size() > space) continue;
            auto* signed_tx = known.empty() ? nullptr : &known[&raw - transactions.data()];
            if (signed_tx && !*signed_tx) continue;
            std::optional<Transaction> decoded;
            if (!signed_tx) decoded = decode_transaction(raw, local.chain_id, h.limit, false, nullptr, kinds);
            const auto* tx = signed_tx ? &(*signed_tx)->tx : decoded ? &*decoded : nullptr;
            if (!tx || !tx->chain || tx->gas > remaining || (tx->type == 5 && !falcons)) continue;
            const bool builtin = tx->to && precompile(*tx->to);
            auto target = tx->to ? accounts.find(*tx->to) : accounts.end();
            if (tx->type == 4 || !tx->to || builtin || (target != accounts.end() && !target->second.code.empty())) {
                if (batch != Batch::contract_pool) continue;
            }
            auto sender = signed_tx ? std::optional((*signed_tx)->sender) : recover_sender(*tx);
            if (!sender || !check_gas(*tx, *sender, h.fee, h.time < forks.amsterdam)) {
                if (!picked.empty() && h.time >= forks.amsterdam && (!sender || !check_gas(*tx, *sender, 0))) {
                    // It came before the Amsterdam time and can't run any more.
                    std::unique_lock<StateLock> guard;
                    if (queries) guard = std::unique_lock(queries->lock);
                    pending_pool->erase(keccak(raw));
                }
                continue;
            }
            auto payer = accounts.find(*sender);
            if (payer == accounts.end()) continue;
            const auto& account = payer->second;
            if (!inclusion.reserve(*tx, *sender, {account.nonce, account.balance, !account.code.empty()})) continue;
            remaining -= tx->gas;
            space -= raw.size();
            falcons -= tx->type == 5;
            selected.push_back(raw);
            if (signed_tx) senders.push_back(std::move(**signed_tx));
        }
        transactions = selected;
    }
    if (transactions.size() > h.limit / minimum_tx_gas) return {};
    const auto encoding = from_feed && round_timing() ? round_ns() : 0;
    const auto* prepared = from_feed && frame_threads && !fed->batch.parts.empty() ? &fed->batch : nullptr;
    Data encoded;
    if (!prepared) for (const auto& tx : transactions) {
        if (tx.size() > (64 << 20) - encoded.size()) return {};
        append(encoded, rlp(tx));
        if (encoded.size() > 64 << 20) return {};
    }
    Data extra{'N','4','2','H'};
    extra.resize(12);
    boost::endian::store_little_u64(extra.data() + 4, current);
    append(extra, commit_qc);
    extra.resize(extra.size() + 96);
    Data fee_bytes;
    if (h.fee) export_bits(h.fee, std::back_inserter(fee_bytes), 8);
    Data fields;
    auto field = [&](const auto& value) { append(fields, rlp(value)); };
    field(h.parent); field(Hash{}); field(maker); field(h.state_root);
    field(ahead ? ahead->root : prepared ? keccak(prepared->hashes) :
          frame_threads ? frame_root(transactions, frame_threads) : transaction_root(transactions));
    field(h.receipts_root); field(h.bloom); field(0);
    field(h.number); field(h.limit); field(h.used); field(h.time); field(extra);
    auto seal_offset = fields.size() - 96;
    field(Hash{}); field(Data(8)); field(fee_bytes); field(keccak(paid)); field(0); field(0);
    field(*evidence); field(h.requests_hash); field(0); field(h.number); field(parent.mobile_registry_root);
    auto body = list(fields);
    auto header = decode_header(body);
    if (!header) return {};
    seal_offset += body.size() - fields.size();
    size_t size = encoded.size();
    if (prepared) for (const auto& part : prepared->parts) size += part.size();
    const auto prefix = list_prefix(size);
    const auto payments = list(paid);
    const auto payload = body.size() + prefix.size() + size + 1 + payments.size();
    auto owner = std::make_shared<Data>(list_prefix(payload));
    auto& block = *owner;
    if (block.size() + payload > 64 << 20) return {};
    seal_offset += block.size();
    const auto offset = block.size() + body.size() + prefix.size();
    const bool packed = ahead && prepared && ahead->packed.size() == offset + size;
    if (!packed) block.reserve(block.size() + payload);
    append(block, body);
    append(block, prefix);
    auto finish_body = [&] {
        if (packed) {
            std::ranges::copy(block, ahead->packed.begin());
            block = std::move(ahead->packed);
            ++executions->count.prepacked;
        } else if (prepared) for (const auto& part : prepared->parts) append(block, part);
        else append(block, encoded);
        block.push_back(0xc0);
        append(block, payments);
    };
    // The completed execution and the seal only need the header, not the encoded frames.
    std::future<void> writing;
    if (ahead && prepared && !packed) writing = std::async(std::launch::async, finish_body);
    else finish_body();
    std::optional<BlockResult> done;
    Header after; // Only the fields that the next header repeats.
    if (ahead) {
        if (!build.vm) build.vm.emplace(genesis);
        build.vm->accounts = std::move(ahead->accounts);
        build.vm->state = std::move(ahead->state);
        done = std::move(ahead->done);
        ++executions->count.ahead;
        after = std::move(ahead->after);
    } else if (!transactions.empty()) {
        build.load(genesis);
        std::vector<size_t> refused;
        if (!from_feed && executions && senders.empty()) {
            for (auto& one : recover_all(transactions, local.chain_id, h.limit, executions->threads, kinds)) {
                if (!one) return {};
                senders.push_back(std::move(*one));
            }
        }
        done = execute_block(build.vm->accounts, build.vm->state, *header, local.chain_id, forks, transactions,
                             rewards, nullptr, nullptr, &refused, from_feed ? SignedView(fed->batch.senders) : SignedView(senders),
                             executions ? &after : nullptr, executions ? executions->threads : 1);
        const bool valid = done.has_value();
        if (!valid || !refused.empty()) {
            if (picked.empty()) return {};
            std::vector<Data> rest;
            std::set<Address> senders; // With a refused transaction. Those after it only lack its nonce.
            std::unique_lock<StateLock> guard;
            if (queries) guard = std::unique_lock(queries->lock);
            for (size_t i = 0; valid && i < transactions.size(); ++i) {
                if (!std::ranges::binary_search(refused, i)) {
                    rest.push_back(transactions[i]);
                    continue;
                }
                if (from_feed) continue;
                const auto tx = decode_transaction(transactions[i], local.chain_id, h.limit, false, nullptr, kinds);
                if (senders.insert(recover_sender(*tx).value()).second) pending_pool->erase(keccak(transactions[i]));
            }
            if (guard) guard.unlock();
            fed.reset();
            node_log() << "Pool block failed execution, proposing " << rest.size() << " of " << transactions.size()
                       << " transactions view=" << current << '\n';
            return build_block(current, commit_qc, h.time, rest, sign, Batch::exact, tip_qc, peers, syncing);
        }
    }
    const auto sealing = encoding ? round_ns() : 0;
    auto seal = sign(header->seal_hash);
    if (!verify_bls_signature(local.voter_key, header->seal_hash, seal)) return {};
    const auto sealed_at = encoding ? round_ns() : 0;
    if (writing.valid()) writing.get();
    std::ranges::copy(seal, block.begin() + seal_offset);
    if (encoding && ahead) {
        const auto end = round_ns();
        node_log() << "RoundTiming proposal view=" << current << " bytes=" << block.size()
                   << " encode_seal_us=" << (end - encoding) / 1000 << " seal_us=" << (sealed_at - sealing) / 1000 << '\n';
    }
    // The worker owns the sealed bytes even if the proposal fails or times out.
    std::shared_ptr<const Data> sealed_bytes;
    if (syncing && executions->share_sealed) {
        sealed_bytes = owner;
        ++executions->count.shared_seals;
    } else if (syncing || (executions && done)) sealed_bytes = std::make_shared<const Data>(block);
    if (syncing)
        *syncing = std::async(std::launch::async, [voter = local, sealed_bytes] { return voter.sync_body(sealed_bytes); });
    if (executions && done) {
        // The seal is no input of the execution.
        executions->borrow(cached ? cached->id : 0);
        auto sealed = block_header(block).value();
        executions->keep(std::make_shared<Executions::One>(Executions::One{std::move(sealed), sealed_bytes,
            std::move(build.vm->accounts), std::move(build.vm->state), std::move(done->receipts), std::move(after)}));
    }
    if (from_feed) {
        fed->block = block_header(block).value().hash;
        fed->batch.raw = std::move(picked);
        node_log() << "Fed block view=" << current << " height=" << h.number << " transactions=" << fed->batch.raw.size()
                   << " bytes=" << block.size() << " build_ms=" << std::chrono::duration_cast<std::chrono::milliseconds>(
                          std::chrono::steady_clock::now() - began).count() << (ahead ? " ahead" : "") << '\n';
        const auto one = executions->kept.empty() ? nullptr : executions->kept.back();
        if (cached && one && one->header.hash == fed->block) {
            auto child = one->next;
            const auto next = next_fee(one->header.fee, one->header.used, h.limit);
            const auto due = next_slot(zero.time, h.time, interval);
            const auto root = evidence_root(one->header, pool);
            child.parent = fed->block;
            child.number = h.number + 1;
            child.limit = h.limit;
            child.maker = maker;
            if (next && due && root) {
                child.fee = *next;
                child.evidence_root = *root;
                child.time = *due / 1000;
                feed->hurry(false);
                fed->parent = one;
                const auto* enabled = std::getenv("N42_PREPACK");
                const bool pack = local.chain_id == 1220 && enabled && std::string_view(enabled) == "1";
                fed->next = std::async(std::launch::async, [door = feed, most = feed_limit, chain = local.chain_id, forks = forks,
                        pack, offset, tail = 1 + payments.size(), frame_threads = frame_threads, old = std::move(old),
                        threads = executions->threads, rewards, next = Fed::Next{cached->id, std::move(child), one->accounts, one->state}]() mutable {
                    Feed::Batch retired;
                    const auto begun = round_timing() ? round_ns() : 0;
                    next.batch = door->take(most, (64 << 20) - 16384, true, &retired);
                    if (next.batch.raw.empty()) return std::move(next);
                    auto root = std::async(std::launch::async, [&] {
                        retired = {}; // Release the previous frames alongside execution.
                        const auto start = round_timing() ? round_ns() : 0;
                        old = {};
                        if (start) node_log() << "RoundTiming release layers_us=" << (round_ns() - start) / 1000 << '\n';
                        if (frame_threads && !next.batch.parts.empty()) {
                            // Guess only the prefix length. The actual header is written after execution.
                            if (pack) {
                                size_t capacity = offset + tail;
                                for (const auto& part : next.batch.parts) capacity += part.size();
                                next.packed.reserve(capacity);
                                next.packed.resize(offset);
                                for (const auto& part : next.batch.parts) append(next.packed, part);
                            }
                            return keccak(next.batch.hashes);
                        }
                        return frame_threads ? frame_root(next.batch.raw, frame_threads) : transaction_root(next.batch.raw);
                    });
                    const auto taken = begun ? round_ns() : 0;
                    next.done = execute_block(next.accounts, next.state, next.header, chain, forks, next.batch.raw, rewards, nullptr, nullptr,
                                              &next.refused, next.batch.senders, &next.after, threads);
                    const auto executed = begun ? round_ns() : 0;
                    next.root = root.get();
                    if (begun) node_log() << "RoundTiming ahead height=" << next.header.number << " take_us=" << (taken - begun) / 1000
                                          << " execute_us=" << (executed - taken) / 1000 << " root_us=" << (round_ns() - executed) / 1000 << '\n';
                    return std::move(next);
                });
            }
        }
    }
    return owner;
}

std::optional<uint64_t> ProfileVoter::run_views(
    std::span<const std::reference_wrapper<PeerSocket>> peers, uint64_t current,
    const std::function<std::optional<Tick>(uint64_t, bool)>& next,
    const std::function<Data(Bytes)>& sign, bool automatic, ViewClock* clock) const {
    ViewClock single;
    auto& pace = clock ? *clock : single;
    using namespace std::chrono;
    if (!next || !sign || peers.empty()) return {};
    auto& timer = peers.front().get();
    // A question to a peer doesn't outlast the view.
    auto end_view = [&](steady_clock::time_point end) {
        timer.deadline = end;
        for (PeerSocket& peer : peers) peer.answers_until = end;
    };
    struct Reset {
        PeerSocket& peer;
        const decltype(end_view)& end;
        ~Reset() { end(steady_clock::time_point::max()); peer.expired = false; }
    } reset{timer, end_view};
    auto& timed_view = pace.view;
    auto& timeouts = pace.timeouts;
    uint64_t persisted_view;
    auto tip = recover_tip(persisted_view);
    if (!tip || tip->view == UINT64_MAX) return {};
    auto finalized = tip->view;
    if (finalized > pace.finalized) pace = {0, finalized};
    if (automatic && timed_view) end_view(pace.deadline);
    // AM38 item 9: resume unfinished votes, but never propose in the saved view.
    const auto proposal_floor = current ? 0 : persisted_view;
    if (!current) current = std::max(finalized + 1, proposal_floor);
    behind_ = false;
    while (current > finalized && current != UINT64_MAX) {
        if (behind_) return {};
        auto index = leader(keys.size(), tenure, current);
        if (!index) return {};
        bool leading = current > proposal_floor && keys[*index] == local.voter_key;
        if (leading) {
            auto available = local.may_propose(current);
            if (!available) return {};
            leading = *available;
        }
        auto tick = next(current, leading);
        if (!tick) return current;
        auto arm = [&](uint64_t wait) {
            auto now = steady_clock::now();
            pace.deadline = now + milliseconds(std::min<uint64_t>(wait,
                duration_cast<milliseconds>(steady_clock::time_point::max() - now).count()));
            end_view(pace.deadline);
            timer.expired = false;
        };
        // A live finite run must also wait through slots longer than the socket idle timeout.
        if ((automatic || !tick->now) && timed_view != current) {
            auto parent = local.lock_time();
            if (!parent) return {};
            auto now = duration_cast<milliseconds>(system_clock::now().time_since_epoch()).count();
            arm(timing.wait_ms(timeouts, *parent, now));
            timed_view = current;
        }
        // Between the messages of this view. The state is a fork of the cached one and ends when that changes.
        std::optional<BuildContext> parent;
        std::weak_ptr<Confirmed> base; // A shared one would make each decision copy the whole state.
        uint64_t base_height = 0;
        if (pending_pool) peers.front().get().background = [&] {
            if (!parent || base.lock() != cached || (cached && cached->height != base_height)) {
                auto voter = local;
                parent = BuildContext{genesis_header, genesis_header, {}};
                if (!replay(voter, {}, nullptr, nullptr, &*parent)) return false;
                parent->load(genesis);
                base = cached;
                base_height = cached ? cached->height : 0;
            }
            auto fee = next_fee(parent->parent.fee, parent->parent.used, parent->parent.limit);
            if (!fee) return false;
            auto state = [&](const Address& address) { return sender_state(parent->vm->accounts, address); };
            std::unique_lock<StateLock> guard;
            if (queries) guard = std::unique_lock(queries->lock);
            PeerSocket::relay_transactions(peers, [&](Bytes raw) { return pending_pool->add(raw, state, *fee, parent->parent.number + 1, next_slot(genesis_header.time, parent->parent.time, timing.interval).value_or(UINT64_MAX) / 1000); });
            return true;
        };
        struct Reset {
            PeerSocket& peer;
            ~Reset() { peer.background = {}; }
        } reset{peers.front()};
        auto before = finalized;
        if (tick->timeout || (automatic && timer.expired)) {
            if (automatic) arm(timing.base);
            const bool leave = automatic && pace.left != current;
            auto result = timeout_peers(peers, tick->stream, current, sign, leave);
            if (!result) {
                // A link ended, maybe for this member's own silence. See how far the others are, then go on at once.
                // Once a view: a peer that comes and goes must not keep this member from the Timeouts of the others.
                if (leave && !timer.expired && std::ranges::any_of(peers, [](PeerSocket& p) { return p.disconnected; })) {
                    pace.deadline = steady_clock::now();
                    pace.left = current;
                }
                if (!automatic || !timer.expired) return {};
                // One more timeout passed without a certificate. Ask before signing again.
                if (tick->stream <= UINT32_MAX - 4) {
                    if (auto entered = recover_view(peers, tick->stream + 2, current)) {
                        current = *entered;
                        ++timeouts;
                    }
                    if (!skip_gap(nullptr)) excuse_gap(nullptr);
                }
                continue;
            }
            if (result->view > current) ++timeouts;
            current = result->view;
            if (result->finalized) finalized = result->finalized;
        } else if (leading) {
            auto result = drive_round(peers, current, tick->now, tick->pending, sign, tick->stream, finalized);
            if (!result && automatic && timer.expired) continue;
            if (!result || result->view <= current) return {};
            current = result->view;
            finalized = result->finalized;
        } else {
            auto result = vote_peers(peers, tick->stream, current, tick->now, sign, finalized);
            if (!result && automatic && timer.expired) continue;
            if (!result) return {};
            current = result->view;
            // A late Decide can change the finalized tip without advancing the view.
            if (result->finalized) finalized = result->finalized;
        }
        if (finalized > before) {
            if (automatic) node_log() << "Finalized view=" << finalized << " peers=" << peers.size() << '\n';
            pace = {0, finalized};
        }
    }
    return {};
}

std::optional<ProfileVoter::LeaderProposal> ProfileVoter::lead_peers(
    std::span<const std::reference_wrapper<PeerSocket>> peers, uint64_t current, std::optional<uint64_t> now,
    std::span<const Data> pending, const std::function<Data(Bytes)>& sign, uint32_t push_stream) const {
    Data justify;
    std::future<bool> syncing;
    auto block = build_block(current, {}, now, pending, sign, Batch::contract_pool, &justify, peers,
                             feed && local.chain_id == 1220 ? &syncing : nullptr);
    if (!block) return {};
    const auto at = now ? *now : wall_seconds();
    if (push_stream && !(push_stream & 1)) return {};
    auto vote = propose_peers(peers, *block, current, justify, at, sign, now ? push_stream : 0);
    if (!vote) return {};
    // Feed voters can still request the full block by hash.
    if (!now && !feed) PeerSocket::queue_push(peers, push_stream, local.genesis, *block);
    return LeaderProposal{std::move(block), std::move(*vote), std::move(syncing)};
}

std::optional<Data> ProfileVoter::lead_round(std::span<const std::reference_wrapper<PeerSocket>> peers,
    uint64_t current, uint64_t now, std::span<const Data> pending,
    const std::function<Data(Bytes)>& sign, uint32_t push_stream, uint64_t finalized) const {
    auto result = drive_round(peers, current, now, pending, sign, push_stream, finalized);
    if (!result) return {};
    return std::move(result->packet);
}

static bool reuses_replay(const RoundOne& voter) {
    const auto* enabled = std::getenv("N42_REUSE_REPLAY");
    return voter.chain_id == 1220 && enabled && std::string_view(enabled) == "1";
}

std::optional<ProfileVoter::RoundResult> ProfileVoter::drive_round(std::span<const std::reference_wrapper<PeerSocket>> peers,
    uint64_t current, std::optional<uint64_t> now, std::span<const Data> pending,
    const std::function<Data(Bytes)>& sign, uint32_t push_stream, uint64_t finalized) const {
    std::shared_ptr<RoundCheck> check;
    if (feed && reuses_replay(local)) check = std::make_shared<RoundCheck>();
    if (tip_check && (!check || tip_check->view + 1 != current)) tip_check.reset();
    if (check) round_check = check;
    auto proposal = lead_peers(peers, current, now, pending, sign, push_stream);
    tip_check.reset();
    if (check) round_check.reset();
    if (!proposal) return {};
    struct Reset {
        bool& enabled;
        ~Reset() { enabled = false; }
    } reset{peers.front().get().parallel_bodies};
    reset.enabled = bool(feed);
    auto result = collect_phase(peers, proposal->round.vote, *proposal->block, finalized);
    // Only a same-view Prepared leaves the leader in this view.
    if (!result || result->view != current) return result;
    if (proposal->syncing.valid()) {
        const auto start = round_timing() ? round_ns() : 0;
        if (!proposal->syncing.get()) return {};
        if (start) node_log() << "RoundTiming body view=" << current << " wait_us=" << (round_ns() - start) / 1000 << '\n';
    }
    if (check) round_check = check;
    auto commit = commit_peers(peers, result->packet, *proposal->block, current, sign);
    if (check) round_check.reset();
    if (!commit) return {};
    auto decision = collect_phase(peers, commit->vote, *proposal->block, finalized, check.get());
    if (decision && check && !check->commit.empty()) tip_check.emplace(std::move(*check));
    return decision;
}

std::optional<uint64_t> ProfileVoter::adopt_timeout(uint64_t current, Bytes tc,
    const std::function<Data(const Hash&)>& lookup, uint64_t scheduled) const {
    auto timeout = verify_timeout(tc, keys, local.chain_id, local.genesis);
    if (!timeout || (scheduled && after_timeout(tenure, epoch_length, timeout->view) != scheduled)) return {};
    auto voter = local;
    Certificate lock{};
    auto tip = replay(voter, {}, nullptr, nullptr, nullptr, &lock);
    if (!tip) return {};
    Data block;
    if (scheduled && scheduled <= current && (!timeout->high || timeout->high->view <= std::min(current, lock.view)))
        return current;
    if (timeout->high && timeout->high->view >= lock.view && timeout->high->block != tip->block) {
        // Replay checked the outstanding body. A later HighQC can certify it again.
        block = local.locked_block(timeout->high->block);
        if (block.empty()) {
            if (!lookup) return {};
            block = lookup(timeout->high->block);
            if (block.empty()) {
                unfetched = timeout->high->view;
                return {};
            }
            if (!replay(voter, block)) {
                gap = missing ? timeout->high->view : 0;
                return {};
            }
        } else if (!voter.import_block || voter.import_block(block) != timeout->high->block) return {};
    }
    auto next = voter.enter_timeout(current, tc, keys, tenure, epoch_length, block);
    if (next && *next > current && timeout->view > proof_view(latest_tc)) latest_tc.assign(tc.begin(), tc.end());
    return next;
}

std::optional<uint64_t> ProfileVoter::recover_view(std::span<const std::reference_wrapper<PeerSocket>> peers,
    uint32_t stream, uint64_t current) const {
    if (!(stream & 1) || stream > UINT32_MAX - 2) return {};
    using namespace std::chrono;
    // Ask all peers at once, so that silent ones share one second. The whole recovery ends after three.
    const auto start = steady_clock::now(), answers = start + seconds(1), end = start + seconds(3);
    std::vector<std::pair<PeerSocket*, PeerStream>> asked;
    for (PeerSocket& peer : peers)
        if (PeerStream request(peer, stream); !peer.disconnected && request.ask_view_proof(current))
            asked.emplace_back(&peer, request);
    for (auto& [peer, request] : asked) {
        if (steady_clock::now() >= end) break;
        // An answer that came in time may still wait behind a silent peer.
        // A lookup in between can take longer than the time that all share for a frame that has begun.
        const auto now = steady_clock::now();
        auto proof = request.view_proof(std::max(answers, now + milliseconds(20)),
                                        std::min(end, std::max(answers + milliseconds(500), now + milliseconds(200))));
        auto lookup = [&](const Hash& hash) { return peer->proposal_block(stream + 2, hash, nullptr, end); };
        std::optional<uint64_t> next;
        if (proof.kind == 3) next = adopt_timeout(current, proof.bytes, lookup);
        else if (proof.kind) {
            auto phase = proof.kind == 1 ? VotePhase::prepare : VotePhase::commit;
            auto cert = verify_qc(proof.bytes, keys, local.chain_id, local.genesis, phase);
            if (!cert || cert->view < current) continue;
            auto block = local.locked_block(cert->block);
            if (block.empty()) block = lookup(cert->block);
            next = adopt_high(current, *cert, proof.bytes, block, phase, cert->view + 1);
        }
        if (next && *next > current) return next;
        if (gap) break; // This member is behind. The others would bring the same block, which it can't use yet.
    }
    return {};
}

void ProfileVoter::serve(PeerSocket& peer) const {
    // Several links are read at once in a catch-up. The lock of the directory does not wait.
    peer.committed_height = [this] { std::lock_guard guard(*answering); return local.height(); };
    peer.view_proof = [this](uint64_t view) -> ViewProof {
        std::lock_guard guard(*answering);
        auto qc = local.highest_qc();
        auto rank = qc.empty() ? 0 : proof_view(qc) + 1;
        if (!latest_tc.empty() && after_timeout(tenure, epoch_length, proof_view(latest_tc)) > std::max(rank, view))
            return {3, latest_tc};
        if (rank <= view) return {};
        VotePhase phase;
        if (!verify_high(qc, phase)) return {};
        return {uint8_t(phase == VotePhase::prepare ? 1 : 2), std::move(qc)};
    };
    peer.header_vote = header_vote;
    if (local.chain_id == 1220) peer.lookup_header = [this](uint64_t number, const Hash* hash) {
        std::lock_guard guard(*answering);
        auto header = [](Bytes raw) {
            auto fields = take(raw, true);
            auto item = fields ? take(*fields, true) : std::nullopt;
            return item ? list(list(*item)) : Data{};
        };
        if (hash && *hash == proposal_hash) return header(proposed());
        return header(local.recent(number, hash, proposed()));
    };
    peer.decided = [this](uint64_t number) { return local.decision_block(number); };
    peer.lookup = [this](uint64_t number, const Hash* hash) {
        std::lock_guard guard(*answering);
        return local.recent(number, hash, proposed());
    };
}

std::optional<ProfileVoter::ConsensusResult> ProfileVoter::propose_peers(
    std::span<const std::reference_wrapper<PeerSocket>> peers, Bytes block, uint64_t current,
    Bytes justify, uint64_t now, const std::function<Data(Bytes)>& sign, uint32_t push_stream) const {
    using namespace boost::endian;
    auto index = leader(keys.size(), tenure, current);
    // Hash, justify, signer, signature, empty PrepareQC and zero transaction hint.
    if (push_stream && (!(push_stream & 1) || block.size() > 64 << 20)) return {};
    if (unexecuted || !sign || !current || current == UINT64_MAX || !index || keys[*index] != local.voter_key ||
        block.empty() || block.size() > 64 << 20 || justify.size() > 8192 - (8 + 36 + 4 + 4 + 100 + 4 + 36) ||
        !std::ranges::all_of(peers, [&](PeerSocket& p) { return p.subscribed_to(local.genesis); }) ||
        !std::ranges::any_of(peers, publishing)) return {};
    auto h = block_header(block);
    if (!h) return {};
    // F6: consume the same durable slot for our proposal and our Round-1 vote.
    auto reserved = reserve_round(*h, block, current, justify, std::nullopt, now);
    if (!reserved) return {};
    Data proposal(17);
    proposal[0] = 1;
    store_little_u64(proposal.data() + 5, current);
    store_little_u32(proposal.data() + 13, 32);
    append(proposal, h->hash);
    Data vote = proposal;
    vote[0] = 2;
    Data start(52);
    start[8] = 32;
    if (justify.empty()) justify = start;
    proposal.resize(53);
    store_little_u32(proposal.data() + 49, justify.size());
    append(proposal, justify);
    auto message = vote_message(VotePhase::proposal, local.chain_id, local.genesis, current, h->hash);
    auto signature = sign(message);
    if (!verify_bls_signature(local.voter_key, message, signature)) return {};
    finish_vote(proposal, *index, signature);
    auto own = sign(*reserved);
    if (!verify_bls_signature(local.voter_key, *reserved, own)) return {};
    finish_vote(vote, *index, own);
    auto packet = encode_consensus_gossip(proposal);
    auto reply = encode_consensus_gossip(vote);
    if (packet.empty() || reply.empty()) return {};
    proposal_hash = h->hash;
    proposal_body = replay_body(block);
    if (push_stream) {
        for (PeerSocket& peer : peers)
            if (publishing(peer) && !PeerStream(peer, push_stream).push_block(local.genesis, block))
                peer.drop("push");
    }
    if (fed && fed->block == h->hash && !fed->batch.hashes.empty())
        for (PeerSocket& peer : peers)
            if (publishing(peer)) peer.publish_manifest(block, fed->batch.hashes);
    if (!publish_to_peers(peers, packet, false, block) || !publish_to_peers(peers, reply)) return {};
    return ConsensusResult{current, std::move(reply)};
}

std::optional<Data> ProfileVoter::reserve(Bytes block, uint64_t current, uint64_t view,
    Bytes justify, Bytes signature, uint64_t now) const {
    if (block.empty() || block.size() > 64 << 20) return {};
    auto h = block_header(block);
    if (!h) return {};
    if (current != view) return {};
    return reserve_round(*h, block, view, justify, signature, now);
}

std::optional<Data> ProfileVoter::reserve_round(const Header& h, Bytes block, uint64_t view,
    Bytes justify, std::optional<Bytes> signature, uint64_t now, bool allow_repeat) const {
    const auto start = signature && round_timing() ? round_ns() : 0;
    Certificate parent{0, local.genesis, 0};
    if (!justify.empty()) {
        VotePhase phase;
        auto qc = verify_high(justify, phase);
        if (!qc) return {};
        parent = *qc;
    }
    if (!proposal_header_ok(h, view, parent, members, tenure) ||
        !live_time_ok(h.time, now)) return {};
    auto voter = local;
    Certificate lock{};
    const auto justified = start ? round_ns() : 0;
    if (early_body && !header_vote && signature && view > writing_view) {
        const auto message = vote_message(VotePhase::proposal, local.chain_id, local.genesis, view, h.hash);
        if (!verify_bls_signature(keys[*leader(keys.size(), tenure, view)], message, *signature)) return {};
        writing_body = std::async(std::launch::async, [voter, body = replay_body(block)] { return voter.sync_body(body); });
        writing_view = view;
    }
    if (start) node_log() << "RoundTiming proposal check view=" << view << " justify_us=" << (justified - start) / 1000
                          << " body_us=" << (round_ns() - justified) / 1000 << '\n';
    auto check = signature ? nullptr : round_check.lock();
    if (signature && unexecuted && !header_vote && reuses_replay(local)) round_check = check = std::make_shared<RoundCheck>();
    if (check) check->pin(voter);
    vote_failure = "proposal replay failed";
    if (!replay(voter, block, check ? &check->confirmed : nullptr, nullptr, nullptr, &lock)) return {};
    if (allow_repeat) node_log() << (unexecuted ? "Proposal checked without execution view=" : "Proposal executed view=") << view << " height=" << h.number << '\n';
    vote_failure = "vote reservation rejected";
    auto reserved = voter.reserve_round(h, view, view, parent, lock, {}, members, tenure,
                                        keys[*leader(keys.size(), tenure, view)], signature, now, allow_repeat, check.get());
    if (signature && check && check->import) vote_check = std::move(check); // Only a Vote that was reserved now.
    return reserved;
}

std::optional<Data> ProfileVoter::reserve_commit(uint64_t current, Bytes prepare, Bytes block) const {
    auto voter = local;
    if (block.empty() || !body_ready(current) || !replay(voter, block)) return {};
    return voter.reserve_commit(current, prepare, block, keys);
}

bool ProfileVoter::adopt_prepare(uint64_t current, Bytes prepare, Bytes block) const {
    auto voter = local;
    return !block.empty() && replay(voter, block) && voter.adopt_prepare(current, prepare, block, keys);
}

std::optional<TimeoutVote> ProfileVoter::reserve_timeout(uint64_t current) const {
    auto voter = local;
    if (!replay(voter)) return {};
    return voter.reserve_timeout(current, keys);
}

std::optional<uint64_t> ProfileVoter::enter_commit(uint64_t current, Bytes commit, Bytes block) const {
    auto voter = local;
    Confirmed confirmed;
    if (block.empty()) return {};
    if (auto check = std::exchange(vote_check, {}); check && !check->prepare.empty() && check->confirmed.block == check->hash) {
        voter.import_block = check->import;
        const auto start = round_timing() ? round_ns() : 0;
        const auto next = voter.enter_commit(current, commit, block, keys, check.get());
        if (next) {
            if (start) node_log() << "RoundTiming decide reused view=" << check->view << '\n';
            return remember(std::move(check->confirmed), start) ? next : std::nullopt;
        }
        if (!check->prepare.empty()) return {}; // The refusal is not the check's.
    }
    if (!replay(voter, block, &confirmed)) {
        if (auto cert = missing ? verify_qc(commit, keys, local.chain_id, local.genesis, VotePhase::commit) : std::nullopt)
            gap = cert->view;
        return {};
    }
    const auto start = round_timing() ? round_ns() : 0;
    auto next = voter.enter_commit(current, commit, block, keys);
    if (!next || !remember(std::move(confirmed), start)) return {};
    return next;
}

std::optional<uint64_t> ProfileVoter::enter_prepare(uint64_t current, Bytes prepare, Bytes block) const {
    auto voter = local;
    if (block.empty() || !replay(voter, block)) return {};
    return voter.enter_prepare(current, prepare, block, keys);
}

std::optional<uint64_t> ProfileVoter::enter_timeout(uint64_t current, Bytes tc, Bytes block) const {
    auto voter = local;
    if (!replay(voter, block)) return {};
    auto next = voter.enter_timeout(current, tc, keys, tenure, epoch_length, block);
    if (next && *next > current && proof_view(tc) > proof_view(latest_tc)) latest_tc.assign(tc.begin(), tc.end());
    return next;
}

bool ProfileVoter::decide(Bytes commit, RoundCheck* check) const {
    auto voter = local;
    if (check && !check->prepare.empty() && check->confirmed.block == check->hash) {
        voter.import_block = check->import;
        const auto start = round_timing() ? round_ns() : 0;
        if (voter.decide(commit, keys, check)) {
            if (start) node_log() << "RoundTiming decide reused view=" << check->view << '\n';
            return remember(std::move(check->confirmed), start);
        }
        if (!check->prepare.empty()) return false;
    }
    Confirmed confirmed;
    if (!replay(voter, {}, &confirmed)) return false;
    const auto start = round_timing() ? round_ns() : 0;
    return voter.decide(commit, keys) && remember(std::move(confirmed), start);
}

bool ProfileVoter::catch_up(std::span<Source> sources, uint32_t& stream) const {
    std::ranges::sort(sources, std::greater{}, &Source::height);
    // The proposer sends the frames of the blocks that it builds meanwhile. Its link is read all the time, so that this
    // seat has them when it is back, and is asked for old blocks only after the others.
    struct Newest {
        std::shared_ptr<FrameInbox> inbox;
        ~Newest() { if (inbox) inbox->newest_first = false; }
    } frames{unexecuted && sources.size() > 1 ? sources[0].peer->frame_inbox : nullptr};
    std::optional<PeerSocket::ReadAhead> ahead;
    if (frames.inbox)
        if (auto own = std::ranges::find(sources, frames.inbox->proposer(), [](const Source& s) { return s.peer->route; }); own != sources.end()) {
            std::rotate(own, own + 1, sources.end());
            frames.inbox->newest_first = true;
            ahead.emplace(sources.back().peer);
        }
    // A seat that executes nothing waits for the bodies most of the time. Ask up to four peers that are equally far.
    if (unexecuted) {
        std::vector<Source> able(sources.begin(), sources.end() - bool(ahead));
        for (auto before = height_beside(); before;) {
            size_t n = 0;
            while (n < able.size() && n < 4 && able[n].height + 8 >= able[0].height) ++n;
            if (n < 2 || able[n - 1].height < *before + 2) break;
            // The peers have moved on as well and prove a newer block now. Their heights are asked before the rest.
            if (catch_up_beside(std::span(able).first(n), stream, *before)) return true;
            // Ask others for what a peer did not bring. After a wrong block they are asked one by one below.
            if (!std::erase_if(able, [](const Source& source) { return !source.height; })) break;
        }
    }
    for (auto [peer, head] : sources) {
        if (peer == sources.back().peer) ahead.reset();
        bool failed = false;
        if (catch_up(*peer, stream, head, &failed)) return true;
        // It said that it is ahead, but did not deliver. The bearers of the certificates are not to pay for that.
        if (failed && behind_) peer->drop("catch-up");
        if (void_views && void_views->wrong) break;
    }
    return false;
}

std::optional<uint64_t> ProfileVoter::height_beside() const {
    std::lock_guard guard(*answering);
    return local.height();
}

// Each peer brings the next block that nobody has been asked for, while this thread checks and saves those before, in order
// of height. True if it saved any. A height that fails when the other peers are done is left to the next call. All that is
// fetched and not saved yet is bounded by twice `range_limit`.
bool ProfileVoter::catch_up_beside(std::span<Source> sources, uint32_t& stream, uint64_t saved) const {
    const auto target = sources.back().height, before = saved;
    auto next = saved;
    size_t largest = 0, running = sources.size();
    bool stop = false;
    std::map<uint64_t, Data> ready;
    std::vector<uint64_t> missed; // Heights that a peer did not bring.
    std::mutex lock;
    std::condition_variable changed;
    struct AtEnd {
        std::function<void()> end;
        ~AtEnd() { end(); }
    };
    auto work = [&](Source& source) {
        std::unique_lock guard(lock);
        // Also after an exception, which is thrown only with the lock held: the saving thread waits for this count.
        const AtEnd leave{[&] {
            --running;
            changed.notify_all();
        }};
        for (;;) {
            changed.wait(guard, [&] {
                const auto room = std::max<uint64_t>(sources.size() + 1, 2 * range_limit / (largest ? largest : 64 << 20));
                return stop || !missed.empty() || next >= target || next < saved + room;
            });
            if (stop || (missed.empty() && next >= target) || stream > UINT32_MAX - 4) break;
            const auto height = missed.empty() ? ++next : missed.back();
            if (!missed.empty()) missed.pop_back();
            const auto id = stream += 2;
            guard.unlock();
            Data block;
            try {
                PeerStream range(*source.peer, id);
                if (range.request_range(height, 1, std::chrono::steady_clock::now() + std::chrono::seconds(10)))
                    block = range.read_body(local.genesis);
                if (block.empty() || !range.finished()) {
                    if (range.was_silent()) range.abandon();
                    block.clear();
                }
            } catch (const std::exception&) { block.clear(); } // No memory for it.
            guard.lock();
            if (block.empty()) {
                missed.push_back(height);
                source.height = 0;
                break;
            }
            largest = std::max(largest, block.size());
            ready.emplace(height, std::move(block));
            changed.notify_all();
        }
    };
    std::vector<std::future<void>> tasks;
    const AtEnd end{[&] {
        std::lock_guard guard(lock);
        stop = true;
        changed.notify_all();
    }};
    std::vector<Data> blocks; // The last one is certified by its child and stays for the next round.
    for (auto& source : sources) tasks.push_back(std::async(std::launch::async, work, std::ref(source)));
    for (;;) {
        {
            std::unique_lock guard(lock);
            changed.wait(guard, [&] {
                return !running || (ready.contains(saved + blocks.size() + 1) && (!blocks.empty() || ready.contains(saved + 2)));
            });
            while (auto item = ready.extract(saved + blocks.size() + 1)) blocks.push_back(std::move(item.mapped()));
        }
        if (blocks.size() < 2) break;
        uint32_t unused = 1;
        catch_up(*sources[0].peer, unused, target, nullptr, &blocks);
        const auto after = height_beside();
        if (!after || *after <= saved) break;
        std::lock_guard guard(lock);
        if (round_timing()) node_log() << "RoundTiming piece blocks=" << *after - saved << " ready=" << ready.size() << '\n';
        saved = *after;
        changed.notify_all();
    }
    end.end();
    for (auto& task : tasks) task.get();
    return saved > before;
}

bool ProfileVoter::catch_up(PeerSocket& peer, uint32_t& stream, uint64_t head, bool* failed, std::vector<Data>* fetched) const {
    // Links are read without this lock, and only then.
    std::unique_lock guard(*answering);
    auto height = local.height();
    if (!height) return false;
    if (*height >= head) return true;
    auto count = fetched ? fetched->size() : std::min<uint64_t>(head - *height, local.voter_key.empty() ? 64 : 256);
    bool ignored;
    auto& fault = failed ? *failed : ignored; // Of the peer, not of this node.
    PeerStream range(peer, stream += 2);
    // A peer that refuses is honest. Only silence and wrong data count.
    auto stopped = [&] {
        fault = !range.was_refused() || range.was_silent();
        return false;
    };
    // One answer has bounds in time and memory. The next question asks for the blocks beyond them.
    guard.unlock();
    if (!fetched && !range.request_range(*height + 1, count, std::chrono::steady_clock::now() + std::chrono::seconds(30))) return stopped();
    guard.lock();
    std::vector<Data> blocks;
    auto voter = local;
    ReplayVM vm(local.chain_id, forks);
    std::optional<Hash> anchor;
    ReplayBlocks recovered;
    auto tip = history(voter, vm, recovered, anchor, nullptr, nullptr);
    if (!tip) return false;
    while (!recovered.empty() && block_header(*recovered.back())->hash != tip->block) recovered.pop_back();
    guard.unlock();
    size_t bytes = 0;
    bool cut = false;
    for (uint64_t i = 0; i < count; ++i) {
        // The last of two blocks certifies the others.
        if (!fetched && bytes > range_limit && i >= 2) range.abandon();
        auto block = fetched ? std::move((*fetched)[i]) : range.was_silent() ? Data{} : range.read_body(local.genesis);
        if ((cut = range.was_silent()) && i >= 2) {
            count = i;
            break;
        }
        bytes += block.size();
        auto h = block_header(block);
        if (!h || h->number != *height + i + 1 || h->view <= tip->view) return stopped();
        blocks.push_back(std::move(block));
    }
    if (!fetched && !cut && !range.finished()) return stopped();
    // The proof can be for a newer block, or come from another peer.
    auto proof = !fetched && count == head - *height ? PeerStream(peer, stream += 2).commit_proof() : Data{};
    auto cert = verify_qc(proof, keys, local.chain_id, local.genesis, VotePhase::commit);
    auto last = block_header(blocks.back());
    if (!last || !cert || cert->block != last->hash) {
        // The peer may have moved on during the download. Use its last embedded parent proof.
        if (!last || count < 2 || !last->qc || last->qc->block != last->parent || last->extra.size() < 108) return false;
        proof.assign(last->extra.begin() + 12, last->extra.end() - 96);
        cert = verify_qc(proof, keys, local.chain_id, local.genesis, VotePhase::commit);
        if (fetched) fetched->assign(1, std::move(blocks.back()));
        blocks.pop_back();
        last = block_header(blocks.back());
    }
    if (!cert || !last || cert->block != last->hash || cert->view < last->view) return false;
    guard.lock();
    Confirmed confirmed;
    fault = true;
    SharedWork work{};
    work.header_vote = header_vote;
    work.unexecuted = unexecuted; // The same checks as for a vote of this seat.
    work.checked = [&](Bytes block) { return executions->find(block) != nullptr; };
    std::vector<Bytes> views;
    for (const auto& body : recovered) views.emplace_back(*body);
    for (const auto& body : blocks) views.emplace_back(body);
    if (!verify_local_chain(genesis, genesis_header, views, cert->block, [&](const Header& h, const Header* child, auto raw, auto paid) {
            if (unexecuted) return true;
            // The checkpoint precedes the tip. Execute the tip on a disposable fork before publishing.
            if (child) return vm.apply(h, child, raw, paid);
            auto probe = vm;
            if (!probe.apply(h, nullptr, raw, paid)) return false;
            if (!queries || !queries->rpc.ready) {
                std::unique_lock<StateLock> guard;
                if (queries) guard = std::unique_lock(queries->lock);
                confirmed.after_execution(probe.accounts, pending_pool);
            }
            return true;
        }, anchor ? &*anchor : nullptr,
            [&](const Certificate& qc) { return names_older(qc, *block_header(views.front())); }, unexecuted ? &work : nullptr, frame_threads)) return false;
    fault = false;
    confirmed.height = last->number;
    confirmed.block = last->hash;
    confirmed.accounts = std::move(vm.accounts);
    confirmed.tree = std::move(vm.state);
    return local.publish_range(*height, blocks, *cert, proof) &&
           remember(std::move(confirmed)) && last->number == head;
}

std::optional<Certificate> ProfileVoter::recover() const {
    uint64_t persisted_view;
    return recover_tip(persisted_view);
}

std::optional<Certificate> ProfileVoter::recover_tip(uint64_t& persisted_view) const {
    Confirmed confirmed;
    auto voter = local;
    auto tip = replay(voter, {}, &confirmed, &persisted_view);
    if (!tip || (tip->view && !remember(std::move(confirmed)))) return {};
    return tip;
}
}
