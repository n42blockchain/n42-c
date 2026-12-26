#include "profile1.hpp"
#include <fstream>
#include <iostream>
#include <sstream>

using namespace n42;
#define CHECK(expr) do { if (!(expr)) { std::cerr << "failed: " #expr "\n"; return 1; } } while (0)

int main(int argc, char** argv) {
    ViewTiming t{7, 6000, 30000, 500, 0};
    CHECK(t.wait_ms(0, 0, 0) == 6000);
    CHECK(t.wait_ms(2, 0, 0) == 6000);
    CHECK(t.wait_ms(3, 0, 0) == 12000);
    CHECK(t.wait_ms(6, 0, 0) == 24000);
    CHECK(t.wait_ms(9, 0, 0) == 30000);
    t = {4, 100, 200, 1000, 1};
    CHECK(t.wait_ms(0, 1, 1000) == 1100);
    CHECK(t.wait_ms(2, 1, 1500) == 700);
    CHECK(t.wait_ms(UINT64_MAX, 1, 1500) == 1000);
    if (argc == 2) {
        std::ifstream file(argv[1]);
        unsigned count = 0, votes = 0, merges = 0;
        for (std::string line; std::getline(file, line);) {
            std::istringstream row(line);
            std::string kind;
            row >> kind;
            uint64_t a, b, v, expected;
            if (kind == "leader") {
                CHECK(row >> a >> b >> v >> expected);
                CHECK(leader(a, b, v) == expected);
            } else if (kind == "epoch") {
                bool boundary;
                CHECK(row >> a >> v >> expected >> std::boolalpha >> boundary);
                CHECK(epoch(a, v) == (Epoch{expected, boundary}));
            } else if (kind == "after") {
                CHECK(row >> a >> b >> v >> expected);
                CHECK(after_timeout(a, b, v) == expected);
            } else if (kind == "vote") {
                VoteWatermarks marks;
                std::string phase;
                bool allowed;
                CHECK(row >> phase >> marks.voted >> marks.committed >> marks.timed_out >> a >> v >> std::boolalpha >> allowed);
                CHECK(phase == "round1" || phase == "commit");
                CHECK((phase == "round1" ? marks.may_vote(a, v) : marks.may_commit(a, v)) == allowed);
                ++votes;
            } else if (kind == "merge") {
                VoteWatermarks left, right, merged;
                for (auto x : {&left, &right, &merged}) CHECK(row >> x->voted >> x->committed >> x->timed_out);
                CHECK(left.merge(right) == merged && right.merge(left) == merged);
                ++merges;
            } else continue;
            ++count;
        }
        std::cout << count << " shared cases\n";
        CHECK(count >= 282 && votes == 16 && merges == 2);
        return 0;
    }
    CHECK(leader(7, 8, 56) == 0);
    CHECK(!leader(0, 8, 1) && leader(7, 0, 1) == 1);
    CHECK(!epoch(0, 1));
    CHECK(epoch(200, 201) == (Epoch{1, true}));
    CHECK(epoch(1, 1) == (Epoch{0, false}));
    CHECK(!after_timeout(8, 200, UINT64_MAX));
    CHECK(after_timeout(8, 10, 8) == 11);
    VoteWatermarks marks{2, 1, 3, 5};
    CHECK(!marks.may_vote(5, 5) && !marks.may_commit(5, 5));
    CHECK(marks.may_vote(6, 6) && marks.may_commit(6, 6));
    CHECK(!marks.may_vote(6, 7) && !marks.may_commit(6, 7));
    CHECK(!marks.may_vote(UINT64_MAX, UINT64_MAX) && !marks.may_commit(UINT64_MAX, UINT64_MAX));
    CHECK(marks.merge({}).floor == 5 && VoteWatermarks{}.merge(marks).floor == 5);
    constexpr uint64_t limit = 20'000'000;
    CHECK(next_fee(1'000'000'000, limit / 2, limit) == 1'000'000'000);
    CHECK(next_fee(1'000'000'000, limit, limit) == 1'125'000'000);
    CHECK(next_fee(1'000'000'000, 0, limit) == 875'000'000);
    CHECK(next_fee(1'000'000'000, 9'000'000, limit) == 987'500'000);
    CHECK(next_fee(1, limit / 2 + 1, limit) == 2);
    CHECK(next_fee(7, 0, limit) == 7);
    CHECK(next_fee(0, 0, limit) == 0);
    CHECK(!next_fee(1, 0, 1) && !next_fee(1, limit + 1, limit));
    const auto max = std::numeric_limits<Fee>::max();
    CHECK(!next_fee(max, limit, limit));
    CHECK(next_fee(max, 0, limit) == max - max / 8);
}
