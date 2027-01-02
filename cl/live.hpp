#pragma once
#include "engine.hpp"
#include <chrono>
#include <future>

namespace n42::cl {
// Applies blocks and votes to the fork choice and lets the execution client follow it. Blocks come in optimistically.
// At most one call to the execution client runs, on a thread of its own, so a slow one holds up nothing here.
class Live {
public:
    using Clock = std::chrono::steady_clock;
    // The sampled columns of a block that has blobs, or fewer. They are asked for again after a second.
    using Columns = std::function<std::vector<Value>(const Hash& id, const Value& signed_block)>;

private:
    Choice& store;
    Execution engine;
    using Slot = std::pair<uint64_t, Hash>;
    struct Waiting { Value block; Clock::time_point due{}; };
    std::map<Slot, Waiting> waiting;
    std::map<Slot, Value> unasked; // Imported, and no answer about the payload yet.
    std::set<Hash> rejected;
    std::vector<Value> votes;
    struct Call { Slot block; bool payload; Hash head; std::future<Execution::Answer> answer; };
    std::optional<Call> call;
    Clock::time_point next_call{}, next_choice{};
    bool failed{}; // The last payload got no answer. The head has its turn before the next try.
    Hash told{}; // The head that the execution client has heard of last.
    std::string shown;

    Hash payload_hash(const Hash& id) const;
    void hear();
    void ask();
    void show();

public:
    Live(Choice& store, Execution engine) : store(store), engine(std::move(engine)) {}
    Columns columns; // Of the peer that is connected.
    Hash head; // After the last step.
    void add(Value signed_block);
    void vote(Value attestation);
    void step(uint64_t unix_seconds);
    bool knows(const Hash& id) const;
    bool full() const { return waiting.size() >= 128; }
    std::optional<Hash> missing() const; // A parent that no block brought.
};
}
