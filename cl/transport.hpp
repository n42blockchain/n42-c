#pragma once
#include "../codec.hpp"
#include <algorithm>
#include <map>
#include <string_view>

namespace n42::cl {
struct Target {
    codec::Hash id;
    uint64_t due{}, delay{2};
};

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

struct Choice;
void dial(std::string_view addr, Choice& store, bool follow);
}
