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
    using Columns = std::function<std::vector<Value>(uint64_t slot, const Hash& id)>;

private:
    Choice& store;
    Execution engine;
    using Slot = std::pair<uint64_t, Hash>;
    struct Waiting { Value block; Clock::time_point due{}; };
    std::map<Slot, Waiting> waiting;
    std::map<Hash, Waiting> envelopes; // Gloas payloads, by their block.
    std::map<Slot, Value> unasked; // Imported, and no answer about the payload yet: the Fulu block or the envelope.
    std::set<Hash> rejected;
    std::vector<Value> votes;
    struct Call { Slot block; bool payload; Hash hash; std::future<Execution::Answer> answer; };
    std::optional<Call> call;
    Clock::time_point next_call{}, next_choice{};
    bool failed{}; // The last payload got no answer. The head has its turn before the next try.
    Choice::Node tip;
    Hash asked{}; // The last head whose payload was asked for.
    Hash told{}; // The payload of the head that the execution client has heard of last.
    std::string shown;

    bool lacks_payload(const Value& signed_block) const;
    Verdict available(uint64_t slot, const Hash& id, const Value& commitments, const Value* bid, std::vector<Value>& data);
    void take_envelopes();
    void hear();
    void ask();
    void show();

public:
    Live(Choice& store, Execution engine) : store(store), engine(std::move(engine)) {}
    Columns columns; // Of the peer that is connected.
    Hash head; // After the last step.
    void add(Value signed_block);
    void add_early(Value signed_block); // Unchecked, from gossip: taken if only its parent or the parent's payload is missing.
    void add_envelope(Value signed_envelope); // For a block that is here or waits.
    void vote(Value attestation);
    void lost(); // The peer. What it left unfinished may hang on nothing that exists, so the next one is asked anew.
    void step(uint64_t unix_seconds);
    bool knows(const Hash& id) const;
    bool full() const { return waiting.size() >= 128; }
    std::optional<Hash> missing() const; // A parent that no block brought.
    // A block that the next one builds on with its payload. Once, also the head: when gossip missed its payload, it
    // drops the next block too, and so on.
    std::optional<Hash> missing_envelope();
    bool needed(const Hash& id) const; // A waiting block builds on this payload.
};
}
