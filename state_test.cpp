#include "allocation.hpp"
#include "state.hpp"
#include <boost/algorithm/hex.hpp>
#include <array>
#include <fstream>
#include <future>
#include <iostream>
#include <random>
#include <sstream>
#include <thread>

using namespace n42;
using namespace n42::codec;

static std::string hex(const Hash& h) {
    std::string result;
    boost::algorithm::hex_lower(h, std::back_inserter(result));
    return result;
}

static Data little(uint64_t n) {
    Data bytes(8);
    for (auto& b : bytes) { b = n & 255; n >>= 8; }
    return bytes;
}

static Hash key(uint64_t n) {
    Hash h{};
    std::ranges::copy(little(n), h.begin());
    return h;
}

static bool reversible_batches() {
    StateTree tree;
    StateTree::Batch start, crossing, last;
    for (size_t i = 0; i < 2047; ++i) start[key(i)] = little(i);
    for (size_t i = 2047; i < 4100; ++i) crossing[key(i)] = little(i);
    crossing[key(3)] = little(5);
    crossing[key(4)] = std::nullopt;
    last[key(4)] = little(6);
    last[key(7)] = std::nullopt;
    last[key(4099)] = little(10);

    auto a = tree.apply_reversible(start);
    const auto first = tree.root();
    auto b = tree.apply_reversible(crossing);
    const auto second = tree.root();
    auto c = tree.apply_reversible(last);
    const auto final = tree.root();
    if (tree.rollback(std::move(b)) || tree.root() != final) return false;
    if (!tree.rollback(std::move(c)) || tree.root() != second || tree.live() != 4099) return false;
    if (!tree.rollback(std::move(b)) || tree.root() != first || tree.slots() != 2047) return false;
    auto removed = tree.apply_reversible({{key(5), std::nullopt}, {key(4000), std::nullopt}});
    if (tree.live() != 2046 || !tree.rollback(std::move(removed)) || tree.root() != first) return false;
    if (!tree.rollback(std::move(a)) || tree.live() || tree.slots() || tree.root() != Hash{}) return false;
    tree.apply(start);
    auto full = tree.apply_reversible({{key(2047), little(2047)}});
    if (tree.slots() != 2048 || !tree.rollback(std::move(full)) || tree.root() != first) return false;
    auto stale = tree.apply_reversible(crossing);
    tree.apply(last);
    return !tree.rollback(std::move(stale)) && tree.root() == final;
}

static bool snapshots() {
    StateTree state(true);
    StateTree::Batch live{{key(1), little(1)}, {key(2), little(0)}};
    state.apply(live);
    for (int i = 1; i < 8200; ++i) state.apply({{key(2), little(i)}});
    live[key(2)] = little(8199);
    auto undo = state.apply_reversible({{key(2), std::nullopt}, {key(3), little(7)}});
    if (!state.rollback(std::move(undo))) return false;
    auto cycle = [](StateTree& tree) {
        auto erased = tree.apply_reversible({{key(1), std::nullopt}, {key(2), std::nullopt}});
        auto recreated = tree.apply_reversible({{key(1), little(11)}, {key(2), little(22)}});
        return tree.rollback(std::move(recreated)) && tree.rollback(std::move(erased));
    };
    auto copy = state;
    auto fork = state.fork();
    if (!cycle(copy) || !cycle(fork)) return false;
    fork.commit_to(state);
    if (state.root() != copy.root() || state.live() != live.size() ||
        state.live() != copy.live() || state.snapshot() != copy.snapshot()) return false;

    auto branch = state.fork();
    auto old = state.root();
    auto discarded = branch.apply_reversible({{key(1), std::nullopt}, {key(2), little(13)}});
    if (!branch.rollback(std::move(discarded)) || branch.root() != old) return false;
    StateTree::Batch update{{key(1), std::nullopt}, {key(3), little(17)}};
    branch.apply(update);
    if (state.root() != old || branch.root() == old) return false;
    auto expected = state;
    expected.apply(update);
    branch.commit_to(state);
    if (state.root() != expected.root() || state.live() != expected.live()) return false;
    state.apply({{key(1), little(1)}, {key(3), std::nullopt}});
    auto bytes = state.snapshot();
    if (bytes.size() > 2048) return false;
    auto restored = StateTree::restore(bytes, live);
    if (!restored || restored->root() != state.root() || restored->slots() != state.slots()) return false;
    auto wrong = live;
    wrong[key(2)] = little(3);
    auto mismatch = StateTree::restore(bytes, wrong);
    if (mismatch && mismatch->root() == state.root()) return false;
    bytes.pop_back();
    if (StateTree::restore(bytes, live)) return false;
    for (size_t i = 0; i < 2100; ++i) {
        StateTree::Batch update{{key(1), little(i)}};
        state.apply(update);
        restored->apply(update);
    }
    live[key(1)] = little(2099);
    auto again = StateTree::restore(restored->snapshot(), live);
    return again && again->root() == state.root();
}

// A branch that goes on while its older batches are committed adds each leaf once.
static bool long_branch(bool frozen) {
    StateTree straight(true), saved(true);
    StateTree::Batch live;
    auto tip = saved.fork();
    for (uint64_t round = 0; round < 12; ++round) {
        StateTree::Batch batch;
        for (uint64_t i = 0; i < 500; ++i) live[key(i * (round + 1))] = batch[key(i * (round + 1))] = little(round);
        for (uint64_t i = round; i < 200; i += 7) {
            batch[key(i)] = std::nullopt;
            live.erase(key(i));
        }
        if (frozen) tip.freeze();
        auto next = tip;
        if (round) tip.commit_to(saved); // While the batch after it runs.
        next.apply(batch);
        tip = std::move(next);
        straight.apply(batch);
    }
    tip.commit_to(saved);
    const auto bytes = saved.snapshot();
    const auto restored = StateTree::restore(bytes, live);
    return bytes == straight.snapshot() && restored && restored->root() == straight.root();
}

// One key at a time never completes a twig at once, so it checks the way over whole twigs.
static bool threads() {
    StateTree each(true), whole(true), many(true);
    for (uint64_t round = 0; round < 4; ++round) {
        StateTree::Batch batch;
        for (uint64_t i = 0; i < 7000; ++i) {
            auto hash = StateTree::key(little((i * 7919 + round * 3001) % 20'000));
            if ((i + round) % 9) batch[hash] = Data(1 + i % 90, static_cast<unsigned char>(round + i));
            else batch[hash] = std::nullopt;
        }
        for (const auto& change : batch) each.apply({change});
        auto undo = whole.apply_reversible(batch);
        const auto root = whole.root();
        if (!whole.rollback(std::move(undo))) return false;
        whole.apply(batch);
        auto fork = many.fork();
        fork.apply(batch, 8);
        if (fork.root(8) != root) return false;
        fork.commit_to(many);
        if (each.root() != root || whole.root() != root || many.root(3) != root || each.slots() != many.slots() ||
            each.live() != many.live() || each.live() != whole.live()) return false;
        // Later batches start from compact proofs as well.
        if (round % 2) {
            const auto bytes = each.snapshot();
            if (whole.snapshot() != bytes || many.snapshot() != bytes) return false;
        }
    }
    return true;
}

static bool regrow_twigs() {
    Data prefix(7 * 33);
    for (size_t i = 0; i < prefix.size(); i += 33) prefix[i] = 11;
    auto tree = StateTree::restore(prefix, {}).value();
    const auto before = tree.root();
    StateTree::Batch batch;
    for (size_t i = 0; i < 2049; ++i) batch[key(i)] = little(i);
    auto undo = tree.apply_reversible(batch);
    const auto discarded = tree.root(); // The eight-twig interval lives in the retained prefix.
    if (!tree.rollback(std::move(undo)) || tree.root() != before) return false;
    batch[key(0)] = little(2049);
    tree.apply(batch);
    auto fresh = StateTree::restore(prefix, {}).value();
    fresh.apply(batch);
    return tree.root() != discarded && tree.root() == fresh.root();
}

// Compare with a tree that has never computed a root, including the 512 to 513 twig step.
static bool changed_twigs() {
    std::mt19937 random(81);
    Data prefix(504 * 33); // Inactive twigs in a compact snapshot.
    for (size_t i = 0; i < prefix.size(); i += 33) prefix[i] = 11;
    auto tree = StateTree::restore(prefix, {}).value();
    StateTree::Batch live;
    for (unsigned round = 0; round < 12; ++round) {
        StateTree::Batch changes;
        for (unsigned i = 0; i < (round ? 800 : 16384); ++i) {
            auto k = key(round ? random() % 20000 : i);
            if (round && random() % 3 == 0) {
                changes[k] = std::nullopt;
                live.erase(k);
            } else live[k] = changes[k] = little(random());
        }
        auto fork = tree.fork();
        fork.apply(changes, 4);
        auto reader = std::async(std::launch::async, [&] { return fork.root(4); });
        auto copy = fork;
        if (copy.root() != reader.get()) return false;
        fork.commit_to(tree);
        auto full = StateTree::restore(tree.snapshot(), live);
        if (!full || full->root() != tree.root()) return false;
    }
    return true;
}

// Each root is asked for before and after each change, and compared with a tree that took the same batches and never gave one.
static bool kept_roots() {
    std::vector<StateTree::Batch> taken;
    auto fresh = [&] {
        StateTree plain;
        for (const auto& batch : taken) plain.apply(batch);
        return plain.root();
    };
    auto batch = [&](size_t from, size_t to, uint64_t value) -> const StateTree::Batch& {
        auto& last = taken.emplace_back();
        for (size_t i = from; i < to; ++i) last[key(i)] = value ? std::optional(little(value)) : std::nullopt;
        return last;
    };
    StateTree state(true);
    auto same = [&](const StateTree& tree) { return tree.root() == fresh() && tree.root(3) == fresh(); };
    if (!same(state)) return false;
    state.apply(batch(0, 5000, 1));
    if (!same(state)) return false;
    state.apply(batch(10, 11, 0)); // A deletion adds no leaf and clears one bit.
    if (!same(state)) return false;
    auto parts = std::make_unique<StateTree::Leaves>();
    for (const auto& [k, value] : batch(0, 300, 2)) (*parts)[k.front()].emplace_back(k, value);
    state.apply_ordered(*parts, 3);
    if (!same(state)) return false;
    auto undo = state.apply_reversible(batch(20, 30, 0));
    if (!same(state)) return false;
    taken.pop_back();
    if (!state.rollback(std::move(undo)) || !same(state)) return false;

    auto fork = state.fork();
    if (!same(fork)) return false;
    fork.apply(batch(100, 4000, 3), 3);
    if (!same(fork) || fork.root() == state.root()) return false;
    fork.freeze();
    auto child = fork; // The next block on the same base.
    if (!same(child)) return false;
    child.apply(batch(5000, 5001, 4));
    if (!same(child) || child.root() == fork.root()) return false;
    const auto middle = fork.root();
    fork.commit_to(state, 3);
    if (state.root() != middle || !same(child)) return false;
    child.commit_to(state);
    if (!same(state)) return false;

    // While others ask a copy for its root, the first tree goes on.
    const auto copy = state;
    const auto before = fresh();
    std::array<std::future<bool>, 3> readers;
    for (auto& reader : readers) reader = std::async(std::launch::async, [&] {
        for (int i = 0; i < 20; ++i) if (copy.root() != before || StateTree(copy).root() != before || copy.fork().root() != before) return false;
        return true;
    });
    state.apply(batch(0, 100, 5), 3);
    bool good = same(state);
    for (auto& reader : readers) good &= reader.get();
    if (!good || copy.root() != before) return false;

    auto lent = state.lend();
    state.apply(batch(200, 210, 6));
    const auto bytes = lent.snapshot();
    if (!state.shorten(std::move(lent)) || !same(state)) return false;
    StateTree::Batch live;
    for (const auto& one : taken) for (const auto& [k, value] : one) live[k] = value;
    std::erase_if(live, [](const auto& entry) { return !entry.second; });
    auto again = StateTree::restore(state.snapshot(), live);
    if (!same(state) || !again || !same(*again)) return false;
    again->apply(batch(0, 3, 7));
    return same(*again) && !bytes.empty();
}

// A copy shortens the list of nodes while blocks go on.
static bool lending() {
    StateTree state(true), plain(true);
    StateTree::Batch live;
    auto apply = [&](const StateTree::Batch& batch, bool forked = false) {
        plain.apply(batch);
        if (forked) {
            auto fork = state.fork();
            fork.apply(batch);
            fork.commit_to(state);
        } else state.apply(batch);
        for (const auto& [name, value] : batch) {
            if (value) live[name] = value;
            else live.erase(name);
        }
    };
    auto same = [&] {
        auto left = state, right = plain;
        const auto bytes = left.snapshot();
        const auto again = StateTree::restore(bytes, live);
        return state.root() == plain.root() && bytes == right.snapshot() && again && again->root() == state.root();
    };
    for (int i = 0; i < 5000; ++i) apply({{key(i % 7), little(i)}, {key(100 + i), little(i)}});
    for (int round = 0; round < 3; ++round) {
        auto copy = state.lend();
        // Meanwhile come changes and deletions of what the copy holds, over the end of a twig.
        for (int i = 0; i < 1500; ++i)
            apply({{key(i % 7), little(i + round)}, {key(100 + 1500 * round + i), std::nullopt}, {key(9000 + i), little(round)}}, i % 2);
        const auto root = state.root();
        (void)copy.snapshot();
        auto twice = copy;
        if (!state.shorten(std::move(copy)) || state.root() != root || !same()) return false;
        if (state.shorten(std::move(twice)) || !same()) return false; // Once only.
    }
    // Not after the front has changed, nor into another tree.
    auto late = state.lend();
    (void)state.snapshot();
    if (state.shorten(std::move(late)) || !same()) return false;
    auto undo = state.apply_reversible({{key(1), little(1)}});
    late = state.lend();
    if (!state.rollback(std::move(undo)) || state.shorten(std::move(late)) || !same()) return false;
    // An undo from before the list became shorter is void.
    undo = state.apply_reversible({{key(1), little(5)}});
    plain.apply({{key(1), little(5)}});
    live[key(1)] = little(5);
    late = state.lend();
    (void)late.snapshot();
    if (!state.shorten(std::move(late)) || state.rollback(std::move(undo)) || !same()) return false;
    // Of two copies only the last one, and none of another tree that also lent one.
    late = state.lend();
    apply({{key(2), little(3)}});
    auto last = state.lend();
    auto other = plain.lend();
    auto foreign = last;
    if (state.shorten(std::move(late)) || plain.shorten(std::move(foreign)) || state.shorten(std::move(other))) return false;
    (void)last.snapshot();
    return state.shorten(std::move(last)) && !state.shorten(StateTree()) && same();
}

// Copies share the pieces of a list. Each must stay what it was, whatever becomes of the others.
static bool pieces() {
    std::mt19937_64 random(20261229);
    std::vector<std::pair<PieceList<int>, std::vector<int>>> lists(6);
    for (int step = 0; step < 30000; ++step) {
        auto& [list, plain] = lists[random() % lists.size()];
        const auto& [other, others] = lists[random() % lists.size()];
        const size_t some = random() % 3 ? random() % 40 : random() % 5000;
        switch (random() % 8) {
        case 0: list = other; plain = others; break;
        case 1: list.drop_front(some); plain.erase(plain.begin(), plain.begin() + std::min(some, plain.size())); break;
        case 2: list.drop_back(some); plain.resize(plain.size() - std::min(some, plain.size())); break;
        case 3: if (&list != &other && plain.size() < 50000) { list.append(other); plain.insert(plain.end(), others.begin(), others.end()); } break;
        case 4: if (step % 9 == 0) list = PieceList(std::vector<int>(plain)); break;
        default: for (size_t i = 0; i < some; ++i) list.push_back(step), plain.push_back(step);
        }
        if (step % 50 == 0) for (const auto& [each, expected] : lists) {
            std::vector<int> seen;
            each.each([&](int i) { seen.push_back(i); });
            if (seen != expected || each.size() != expected.size()) return false;
        }
    }
    return true;
}

// The copy is read on its own thread, as for a save, while the tree goes on by small and large blocks.
static bool written_beside() {
    StateTree state(true);
    StateTree::Batch live;
    auto apply = [&](int from, int count, int value) {
        StateTree::Batch batch;
        for (int i = from; i < from + count; ++i) live[key(i)] = batch[key(i)] = little(value);
        auto fork = state.fork();
        fork.apply(batch);
        fork.commit_to(state);
    };
    apply(0, 3000, 0);
    for (int round = 1; round <= 4; ++round) {
        auto still = state;
        const auto expected = still.snapshot();
        const auto then = live;
        const auto root = state.root();
        auto copy = state.lend();
        Data bytes;
        {
            std::jthread writer([&] { bytes = copy.snapshot(); });
            for (int i = 0; i < 40; ++i) apply(50 * i, i % 8 ? 20 : 2500, 100 * round + i);
        }
        const auto again = StateTree::restore(bytes, then);
        if (bytes != expected || !again || again->root() != root || !state.shorten(std::move(copy))) return false;
        auto last = state;
        const auto now = StateTree::restore(last.snapshot(), live);
        if (!now || now->root() != state.root()) return false;
    }
    return true;
}

int main(int argc, char** argv) {
    if (argc != 2 || !pieces() || !written_beside() || !reversible_batches() || !threads() || !long_branch(false) || !long_branch(true) || !snapshots() || !lending() || !regrow_twigs() || !changed_twigs() || !kept_roots()) return 1;
    std::string dir(argv[1]);
    std::ifstream tree_cases(dir + "/profile-tree.txt");
    std::string first, updated, removed;
    size_t slots, live;
    if (!(tree_cases >> first >> updated >> removed >> slots >> live)) return 1;
    StateTree tree;
    if (StateTree::key(key(7)) != key(7)) return 1;
    if (tree.root() != Hash{}) return 1;
    // Snapshots from the full zero-padded reduction before and across a twig boundary.
    Data sequence;
    auto fill = [&](size_t count) {
        for (size_t i = tree.slots(); i < count; ++i) {
            tree.apply({{key(i), little(i)}});
            append(sequence, tree.root());
        }
        return hex(tree.root());
    };
    if (fill(13) != "1aa3e1e9c2ee973ed4c0f755148d48dac97aea9448b28d34867a7a87ccf2d50e" ||
        fill(2047) != "2742219b44b3ab0262d119093cd2ccf04bf8f4341bc98b8a5b7e0357b2fe6a3f" ||
        fill(2048) != "a1da96c136ab4ae5f772167d3a2ac2bf72d4a629f4fe22311f3f06f8de078178" ||
        fill(2049) != "34ff8213cc77e7494114de2c41bbf3d570d82d50713d5b516292607555e0b601" ||
        fill(2050) != first) return 1;
    if (hex(keccak(sequence)) != "7f70da779d66e9d2a1032a102ef1842ed690622954e983f61569caad742556fc") return 1;
    for (auto i : {7, 2048}) tree.apply({{key(i), little(1000000 + i)}});
    if (hex(tree.root()) != updated) return 1;
    for (auto i : {9, 2049, 9}) tree.apply({{key(i), std::nullopt}});
    if (hex(tree.root()) != removed || tree.slots() != slots || tree.live() != live) return 1;

    std::ifstream genesis(dir + "/genesis/state.json"), cases(dir + "/profile-state.txt");
    auto state = allocation_state(boost::json::parse(genesis).at("alloc").as_object());
    if (!state) return 1;
    StateTree::Batch batch;
    std::string expected;
    int roots = 0;
    auto check = [&] {
        state->apply(batch);
        batch.clear();
        ++roots;
        return hex(state->root()) == expected;
    };
    for (std::string line; std::getline(cases, line);) {
        std::istringstream row(line);
        std::string kind, hash, value, address, slot;
        if (!(row >> kind >> hash)) return 1;
        if (kind == "block" || kind == "genesis") {
            if (!expected.empty() && !check()) return 1;
            expected = hash;
            continue;
        }
        if (!(row >> value >> address)) return 1;
        if (kind == "slot" && !(row >> slot)) return 1;
        const auto k = StateTree::key(unhex("0x" + address + slot));
        if (hex(k) != hash) return 1;
        batch[k] = value == "-" ? std::nullopt : std::optional(unhex("0x" + value));
    }
    if (!check() || roots != 8) return 1;
    std::cout << "8 state roots and 3 cross-twig roots match gov5\n";
}
