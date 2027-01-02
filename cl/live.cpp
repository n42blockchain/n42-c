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

Hash Live::payload_hash(const Hash& id) const {
    Hash out;
    std::ranges::copy(store.blocks.at(id).state.children[24].children[12].bytes, out.begin());
    return out;
}

bool Live::knows(const Hash& id) const {
    return store.blocks.contains(id) || rejected.contains(id) ||
           std::ranges::any_of(waiting, [&](auto& w) { return w.first.second == id; });
}

void Live::add(Value block) {
    const auto id = root(store.types.at("BeaconBlock"), block.children[0]);
    if (knows(id)) return;
    if (full()) waiting.erase(std::prev(waiting.end())); // The oldest ones can be used first.
    const auto at = get(block.children[0].children[0]);
    waiting[{at, id}] = {std::move(block)};
}

void Live::vote(Value attestation) {
    if (votes.size() < 4096) votes.push_back(std::move(attestation));
}

std::optional<Hash> Live::missing() const {
    for (const auto& [slot, w] : waiting) if (const auto id = parent(w.block); !knows(id)) return id;
    return {};
}

void Live::hear() {
    if (!call || call->answer.wait_for(seconds(0)) != std::future_status::ready) return;
    auto done = std::move(*call);
    call.reset();
    try {
        const auto answer = done.answer.get();
        if (done.payload) unasked.erase(done.block);
        else told = done.head, next_choice = Clock::now() + seconds(store.duration);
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
        call = Call{block, true, {}, std::async(std::launch::async, [this, b = signed_block] {
            const auto& body = b.children[0].children[4].children;
            return engine.new_payload(store.types, body[9], body[11], parent(b), body[12]);
        })};
        return;
    }
    // The same head once more in each slot.
    if (head == Hash{} || (told == head && now < next_choice)) return;
    call = Call{{0, head}, false, head, std::async(std::launch::async,
        [this, h = payload_hash(head), s = payload_hash(store.justified.id), f = payload_hash(store.finalized.id)] {
            return engine.forkchoice(h, s, f, false);
        })};
}

void Live::step(uint64_t unix_seconds) {
    store.tick(std::max(unix_seconds, store.time));
    hear();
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
        auto block = std::move(waiting.extract(it).mapped().block);
        std::vector<Value> data;
        if (store.blocks.contains(before) && !block.children[0].children[4].children[11].children.empty()) {
            if (columns) data = columns(id, block);
            const auto verdict = verify_columns(store.types, id, data, nullptr, store.samples);
            if (verdict == Verdict::reject) throw std::runtime_error("invalid columns");
            if (verdict == Verdict::ignore) {
                waiting[key] = {std::move(block), now + seconds(1)};
                continue;
            }
        }
        bool good = false;
        try {
            good = store.sync_block(block, Choice::PayloadStatus::syncing, {}, data);
        } catch (const std::logic_error&) {} // A value that no valid block has.
        if (good) unasked.emplace(key, std::move(block));
        else {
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
    head = store.head().id;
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
    const auto valid = store.payload_validity.find(head);
    auto line = "head slot=" + std::to_string(store.blocks.at(head).slot) + " root=" + text(head) +
        " justified=" + std::to_string(store.justified.epoch) + " finalized=" + std::to_string(store.finalized.epoch) + ' ' +
        text(store.finalized.id) + " payload=" + text(payload_hash(head)) +
        (valid != store.payload_validity.end() && valid->second ? " valid" : " optimistic");
    if (line == shown) return;
    shown = std::move(line);
    std::cout << shown << std::endl;
}
}
