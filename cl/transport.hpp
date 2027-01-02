#pragma once
#include "../peer.hpp"
#include "live.hpp"
#include <algorithm>
#include <map>
#include <string_view>

namespace n42::cl {
struct Target {
    codec::Hash id;
    uint64_t born{}, due{born}, delay{2};
};

inline size_t expire_targets(std::map<uint64_t, Target>& targets, uint64_t round) {
    return std::erase_if(targets, [&](auto& t) { return round - t.second.born >= 64; });
}

inline void retry_targets(std::map<uint64_t, Target>& targets, uint64_t round, auto fetch) {
    for (int i = 0; i < 4 && !targets.empty(); ++i) {
        auto it = std::ranges::min_element(targets, {}, [](auto& t) { return t.second.due; });
        auto& t = it->second;
        if (t.due > round) break;
        if (fetch(it->first, t.id)) targets.erase(it);
        else {
            t.due = round + t.delay;
            t.delay = std::min<uint64_t>(16, t.delay * 2);
        }
    }
}

inline void wait_peer(PeerSocket& peer, uint32_t& next, const auto& inbound, std::chrono::steady_clock::time_point until) {
    PeerStream idle(peer, next);
    next += 2;
    idle.limit(until, until + std::chrono::seconds(5)); // A frame that has begun may end after it.
    idle.on_inbound = inbound;
    unsigned char byte;
    if (idle.read({&byte, 1}) || peer.disconnected || (idle.was_refused() && !idle.was_silent()))
        throw std::runtime_error("unexpected idle stream response or disconnect");
}

inline void refresh_topics(Gossip& gossip, codec::Bytes status, auto send) {
    auto& digest = gossip.digest;
    if (std::ranges::equal(status.first(4), digest)) return;
    send(gossip.topics, false);
    std::copy_n(status.begin(), 4, digest.begin());
    gossip.topics = Gossip(gossip.store, digest).topics;
    send(gossip.topics, true);
}

// With `live` the blocks are applied too, from a Fulu checkpoint.
void dial(std::string_view addr, Choice& store, bool follow, Live* live = nullptr);
// Keeps to one of the peers, separated by commas, and goes to the next one when it is lost. Returns after SIGINT or SIGTERM.
void follow(std::string_view peers, Choice& store, const Execution& engine);
}
