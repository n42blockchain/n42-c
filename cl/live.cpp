#include "live.hpp"
#include <algorithm>
#include <iostream>

namespace n42::cl {
using namespace std::chrono;

static Hash parent(const Value& signed_block) {
    Hash out;
    std::ranges::copy(signed_block.children[0].children[2].bytes, out.begin());
    return out;
}

static uint64_t slot_of(const Value& signed_block) { return get(signed_block.children[0].children[0]); }

// The block builds on a payload that isn't here yet.
bool Live::lacks_payload(const Value& block) const {
    const auto before = store.blocks.find(parent(block));
    return before != store.blocks.end() && store.modern(before->second.slot) && !before->second.verified &&
        block.children[0].children[4].children[10].children[0].children[0].bytes == before->second.state.children[43].children[2].bytes;
}

bool Live::knows(const Hash& id) const {
    return store.blocks.contains(id) || rejected.contains(id) ||
           std::ranges::any_of(waiting, [&](auto& w) { return w.first.second == id; });
}

void Live::add(Value block) {
    const auto at = slot_of(block);
    const auto id = root(store.rules(at).at("BeaconBlock"), block.children[0]);
    if (knows(id)) return;
    if (full()) waiting.erase(std::prev(waiting.end())); // The oldest ones can be used first.
    waiting[{at, id}] = {std::move(block)};
}

void Live::add_early(Value block) {
    const auto at = slot_of(block);
    if (!full() && at > store.finalized.epoch * store.slots && at <= store.slot() + 1 &&
        (!store.blocks.contains(parent(block)) || lacks_payload(block))) add(std::move(block));
}

void Live::add_envelope(Value envelope) {
    Hash id;
    std::ranges::copy(envelope.children[0].children[3].bytes, id.begin());
    const auto block = store.blocks.find(id);
    if (block != store.blocks.end() && block->second.verified) return;
    if (knows(id) && envelopes.size() < 128) envelopes.try_emplace(id, Waiting{std::move(envelope)});
}

void Live::lost() {
    columns = {};
    waiting.clear();
    envelopes.clear();
}

void Live::vote(Value attestation) {
    if (votes.size() < 4096) votes.push_back(std::move(attestation));
}

std::optional<Hash> Live::missing() const {
    for (const auto& [slot, w] : waiting) if (const auto id = parent(w.block); !knows(id)) return id;
    return {};
}

bool Live::needed(const Hash& id) const {
    return std::ranges::any_of(waiting, [&](auto& w) { return parent(w.second.block) == id && lacks_payload(w.second.block); });
}

std::optional<Hash> Live::missing_envelope() {
    for (const auto& [slot, w] : waiting)
        if (const auto id = parent(w.block); lacks_payload(w.block) && !envelopes.contains(id)) return id;
    if (head == asked || head == Hash{}) return {};
    asked = head;
    const auto& entry = store.blocks.at(head);
    if (!store.modern(entry.slot) || entry.verified || envelopes.contains(head)) return {};
    return head;
}

void Live::hear() {
    if (!call || call->answer.wait_for(seconds(0)) != std::future_status::ready) return;
    auto done = std::move(*call);
    call.reset();
    try {
        const auto answer = done.answer.get();
        if (done.payload) unasked.erase(done.block);
        else told = done.hash, next_choice = Clock::now() + seconds(store.duration);
        if (store.blocks.contains(done.block.second)) store.judge(done.block.second, answer.status, answer.latest_valid);
    } catch (const std::exception& e) {
        // No answer says nothing about the payload. Ask again later.
        std::cout << e.what() << std::endl;
        next_call = Clock::now() + seconds(2);
        failed = done.payload;
    }
}

void Live::ask() {
    const auto now = Clock::now();
    if (call || now < next_call) return;
    std::erase_if(unasked, [&](auto& b) { return store.payload_validity.contains(b.first.second); }); // The head's answer covers it.
    if (!unasked.empty() && !std::exchange(failed, false)) {
        const auto& [block, signed_block] = *unasked.begin();
        const auto& types = store.rules(block.first);
        if (store.modern(block.first)) {
            const auto it = store.blocks.find(block.second);
            if (it == store.blocks.end()) { // Finality went another way.
                unasked.erase(unasked.begin());
                return;
            }
            call = Call{block, true, {}, std::async(std::launch::async,
                [this, &types, e = signed_block.children[0].children, blobs = it->second.state.children[43].children[10]] {
                    Hash before;
                    std::ranges::copy(e[4].bytes, before.begin());
                    return engine.new_payload(types, e[0], blobs, before, e[1]);
                })};
            return;
        }
        call = Call{block, true, {}, std::async(std::launch::async, [this, &types, b = signed_block] {
            const auto& body = b.children[0].children[4].children;
            return engine.new_payload(types, body[9], body[11], parent(b), body[12]);
        })};
        return;
    }
    // The same head once more in each slot.
    if (head == Hash{}) return;
    const auto hash = store.payload_hash(tip);
    if (told == hash && now < next_choice) return;
    call = Call{{0, store.payload_block(tip)}, false, hash, std::async(std::launch::async,
        [this, hash, s = store.payload_hash({store.justified.id}), f = store.payload_hash({store.finalized.id}),
         gloas = store.modern(store.blocks.at(head).slot)] { return engine.forkchoice(hash, s, f, gloas); })};
}

Verdict Live::available(uint64_t at, const Hash& id, const Value& commitments, const Value* bid, std::vector<Value>& data) {
    if (commitments.children.empty()) return Verdict::valid;
    if (columns) data = columns(at, id);
    const auto verdict = verify_columns(store.rules(at), id, data, bid, store.samples);
    if (verdict == Verdict::reject) throw std::runtime_error("invalid columns");
    return verdict;
}

void Live::take_envelopes() {
    const auto now = Clock::now();
    // While columns are read, gossip can bring more of them.
    std::vector<Hash> keys;
    for (const auto& [id, w] : envelopes) if (w.due <= now) keys.push_back(id);
    for (const auto& id : keys) {
        const auto block = store.blocks.find(id);
        if (block == store.blocks.end()) {
            if (get(envelopes.at(id).block.children[0].children[0].children[18]) <= store.finalized.epoch * store.slots) envelopes.erase(id);
            continue;
        }
        auto envelope = std::move(envelopes.extract(id).mapped().block);
        const auto at = block->second.slot;
        if (!store.modern(at)) continue;
        const auto& bid = block->second.state.children[43];
        std::vector<Value> data;
        if (available(at, id, bid.children[10], &bid, data) == Verdict::ignore) {
            envelopes[id] = {std::move(envelope), now + seconds(1)};
            continue;
        }
        const auto hashes = [&](const Value& e) { return execution_hash_matches(store.rules(at), e); };
        if (!store.envelope(envelope, hashes, data)) throw std::runtime_error("invalid payload envelope");
        unasked.emplace(Slot{at, id}, std::move(envelope));
    }
}

void Live::step(uint64_t unix_seconds) {
    store.tick(std::max(unix_seconds, store.time));
    hear();
    take_envelopes();
    const auto now = Clock::now();
    // While columns are read, gossip can bring more blocks.
    std::vector<Slot> keys;
    for (const auto& [key, w] : waiting) keys.push_back(key);
    for (const auto& key : keys) {
        const auto& [at, id] = key;
        if (at > store.slot()) break;
        const auto it = waiting.find(key);
        if (it == waiting.end() || it->second.due > now) continue;
        const auto before = parent(it->second.block);
        if (!store.blocks.contains(before) && !rejected.contains(before) && at > store.finalized.epoch * store.slots) continue;
        const bool gloas = store.modern(at);
        if (gloas && lacks_payload(it->second.block)) continue;
        auto block = std::move(waiting.extract(it).mapped().block);
        std::vector<Value> data;
        if (!gloas && store.blocks.contains(before) &&
            available(at, id, block.children[0].children[4].children[11], nullptr, data) == Verdict::ignore) {
            waiting[key] = {std::move(block), now + seconds(1)};
            continue;
        }
        bool good = false;
        try {
            good = gloas ? store.block(block, [](const Value&) { return true; }) :
                store.sync_block(block, Choice::PayloadStatus::syncing, {}, data);
        } catch (const std::logic_error&) {} // A value that no valid block has.
        if (good && !gloas) unasked.emplace(key, std::move(block));
        if (!good) {
            std::cout << "rejected block slot=" << at << std::endl;
            if (rejected.size() == 1024) rejected.clear();
            rejected.insert(id);
        }
    }
    // A vote counts from the next slot on. One for a block that is still missing has one more slot.
    std::erase_if(votes, [&](const Value& v) {
        const auto at = get(v.children[1].children[0]);
        if (at >= store.slot()) return false;
        try {
            return store.attestation(v) || at + 2 < store.slot();
        } catch (const std::exception&) {
            return true; // It would throw again.
        }
    });
    if (unasked.size() > 1024) unasked.erase(unasked.begin()); // The head's answer covers it.
    store.prune();
    tip = store.head();
    head = tip.id;
    ask();
    show();
}

void Live::show() {
    const auto text = [](const Hash& h) {
        std::string out = "0x";
        for (size_t i = 0; i < 32; ++i) {
            constexpr std::string_view digits = "0123456789abcdef";
            out += digits[h[i] >> 4];
            out += digits[h[i] & 15];
        }
        return out;
    };
    const auto valid = store.payload_validity.find(store.payload_block(tip));
    auto line = "head slot=" + std::to_string(store.blocks.at(head).slot) + " root=" + text(head) +
        " justified=" + std::to_string(store.justified.epoch) + " finalized=" + std::to_string(store.finalized.epoch) + ' ' +
        text(store.finalized.id) + " payload=" + text(store.payload_hash(tip)) +
        (valid != store.payload_validity.end() && valid->second ? " valid" : " optimistic");
    if (line == shown) return;
    shown = std::move(line);
    std::cout << shown << std::endl;
}
}
