#pragma once
#include <algorithm>
#include <array>
#include <atomic>
#include <cstdint>
#include <functional>
#include <future>
#include <mutex>
#include <span>
#include <thread>
#include <utility>
#include <vector>

namespace n42 {
// One caller owns the team for one block. Each step finishes before its captures expire.
class ExecutionTeam {
    std::atomic<unsigned> epoch{1};
    std::atomic<unsigned> remaining{};
    std::function<void(unsigned)> task;
    std::vector<std::jthread> workers;

    void stop() {
        epoch.store(0);
        epoch.notify_all();
    }

    void worker(unsigned id) {
        current = this;
        unsigned seen = 1;
        for (;;) {
            for (unsigned i = 0; i < 128 && epoch.load() == seen; ++i) {}
            epoch.wait(seen);
            seen = epoch.load();
            if (!seen) return;
            task(id);
            if (--remaining == 0) remaining.notify_one();
        }
    }

public:
    static inline thread_local ExecutionTeam* current{};
    explicit ExecutionTeam(unsigned threads) {
        try {
            for (unsigned i = 1; i < threads; ++i)
                workers.emplace_back([this, i] { worker(i); });
        } catch (...) {
            stop();
            throw;
        }
        current = this;
    }
    ~ExecutionTeam() { current = nullptr; stop(); }

    void run(size_t width, const auto& work) {
        if (task) return work(); // Nested calls stay on their caller.
        std::exception_ptr error;
        std::mutex lock;
        task = [&](unsigned id) {
            if (id >= width) return;
            try { work(); }
            catch (...) {
                std::lock_guard guard(lock);
                if (!error) error = std::current_exception();
            }
        };
        remaining = workers.size();
        epoch.fetch_add(1);
        epoch.notify_all();
        task(0);
        while (auto n = remaining.load()) remaining.wait(n);
        task = {};
        if (error) std::rethrow_exception(error);
    }
};

// Calls work(from, to) for parts of [0, count) on up to that many threads, the caller's included.
void in_parallel(size_t count, size_t step, unsigned threads, const auto& work) {
    std::atomic<size_t> next{};
    auto run = [&] {
        for (size_t at; (at = next.fetch_add(step)) < count;) work(at, std::min(at + step, count));
    };
    const auto width = std::min<size_t>(threads, (count + step - 1) / step);
    if (auto* team = ExecutionTeam::current) return team->run(width, run);
    std::vector<std::future<void>> others;
    for (size_t i = 1; i < width; ++i)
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
