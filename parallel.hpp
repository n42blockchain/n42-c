#pragma once
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <future>
#include <span>
#include <utility>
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

// The numbers below count in 256 groups, by the byte that `of` gives for each. A group keeps their order.
class ByteGroups {
    std::vector<uint32_t> places;
    std::array<size_t, 257> starts{};
public:
    ByteGroups(size_t count, unsigned threads, const auto& of) : places(count) {
        constexpr size_t step = 4096;
        std::vector<std::array<uint32_t, 256>> counts((count + step - 1) / step);
        in_parallel(count, step, threads, [&](size_t from, size_t to) {
            for (size_t i = from; i < to; ++i) ++counts[from / step][of(i)];
        });
        size_t sum = 0;
        for (size_t group = 0; group < 256; ++group) {
            starts[group] = sum;
            for (auto& part : counts) sum += std::exchange(part[group], static_cast<uint32_t>(sum));
        }
        starts[256] = sum;
        in_parallel(count, step, threads, [&](size_t from, size_t to) {
            for (size_t i = from; i < to; ++i) places[counts[from / step][of(i)]++] = static_cast<uint32_t>(i);
        });
    }
    std::span<uint32_t> operator[](size_t group) { return std::span(places).subspan(starts[group], starts[group + 1] - starts[group]); }
};
}
