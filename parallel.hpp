#pragma once
#include <algorithm>
#include <atomic>
#include <future>
#include <vector>

namespace n42 {
// Calls work(from, to) for parts of [0, count) on up to that many threads, the caller's included.
void in_parallel(size_t count, size_t step, unsigned threads, const auto& work) {
    std::atomic<size_t> next{};
    auto run = [&] {
        for (size_t at; (at = next.fetch_add(step)) < count;) work(at, std::min(at + step, count));
    };
    std::vector<std::future<void>> others;
    for (size_t i = 1; i < std::min<size_t>(threads, (count + step - 1) / step); ++i)
        others.push_back(std::async(std::launch::async, run));
    run();
    for (auto& other : others) other.get();
}
}
