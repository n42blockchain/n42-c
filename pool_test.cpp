#include "pool.hpp"
#include "falcon_data_test.hpp"
#include "inclusion_fixture.hpp"
#include <algorithm>
#include <iostream>
#include <memory>
#include <random>
#include <secp256k1_recovery.h>

using namespace n42;
using namespace n42::codec;

#define CHECK(x) do { if (!(x)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (0)

namespace {
constexpr uint64_t chain = 7742;
constexpr uint64_t gwei = 1'000'000'000;
const Fee ether = Fee(gwei) * gwei;
const Address target{42};

struct Spec {
    uint64_t nonce{}, tip = gwei, fee = 10 * gwei, gas = 100'000, value{}, chain_id = chain;
    uint8_t type = 2;
    size_t data{};
    std::vector<unsigned> signers{}; // Keys that authorize delegation.
    Data blob_fee{};
};

Hash key(unsigned id) { return keccak(Data{'p', 'o', 'o', 'l', static_cast<unsigned char>(id)}); }

void sign(Data& fields, const Hash& hash, unsigned id, uint64_t v = 0) {
    static auto ctx = std::unique_ptr<secp256k1_context, decltype(&secp256k1_context_destroy)>(
        secp256k1_context_create(SECP256K1_CONTEXT_NONE), secp256k1_context_destroy);
    secp256k1_ecdsa_recoverable_signature sig;
    if (!secp256k1_ecdsa_sign_recoverable(ctx.get(), &sig, hash.data(), key(id).data(), nullptr, nullptr)) std::abort();
    unsigned char compact[64];
    int parity;
    secp256k1_ecdsa_recoverable_signature_serialize_compact(ctx.get(), compact, &parity, &sig);
    append(fields, rlp(v + parity));
    for (Bytes n : {Bytes(compact, 32), Bytes(compact + 32, 32)}) {
        while (n.front() == 0) n = n.subspan(1);
        append(fields, rlp(n));
    }
}

Data make(unsigned id, const Spec& s) {
    Data fields;
    if (s.type) append(fields, rlp(s.chain_id));
    append(fields, rlp(s.nonce));
    if (s.type >= 2) append(fields, rlp(s.tip));
    append(fields, rlp(s.fee));
    append(fields, rlp(s.gas));
    append(fields, rlp(target));
    append(fields, rlp(s.value));
    append(fields, rlp(Data(s.data, 1)));
    if (!s.type) { // Unprotected legacy.
        auto hash = keccak(list(fields));
        sign(fields, hash, id, 27);
        return list(fields);
    }
    append(fields, list({}));
    if (s.type == 3) {
        append(fields, rlp(s.blob_fee));
        Hash blob{1};
        append(fields, list(rlp(blob)));
    }
    if (s.type == 4) {
        Data all;
        for (auto signer : s.signers) {
            auto one = rlp(chain);
            append(one, rlp(target));
            append(one, rlp(0));
            Data message{5};
            append(message, list(one));
            sign(one, keccak(message), signer);
            append(all, list(one));
        }
        append(fields, list(all));
    }
    Data raw{s.type};
    append(raw, list(fields));
    sign(fields, keccak(raw), id);
    raw.resize(1);
    append(raw, list(fields));
    return raw;
}

Address address(unsigned id) {
    return recover_sender(decode_transaction(make(id, {}), chain, 30'000'000).value()).value();
}
}

int main() {
    using enum PoolResult;
    std::map<Address, SenderState> accounts;
    std::vector<Address> who;
    for (unsigned i = 0; i < 8; ++i) accounts[who.emplace_back(address(i))] = {0, ether, false};
    Pool::State state = [&](const Address& a) {
        auto it = accounts.find(a);
        return it == accounts.end() ? SenderState{} : it->second;
    };
    const PoolLimits usual{30'000'000};
    const Fee base = gwei;
    const size_t room = 1 << 20;
    auto pick = [&](const Pool& pool, uint64_t number = 2) { return pool.pick(state, number, base, usual.gas, room); };
    using List = std::vector<Data>;

    { // Ethereum accepts a long run, but not a gap beyond the usual window.
        auto limits = ethereum_pool;
        limits.count = 2001;
        Pool pool(chain, limits);
        const auto other = make(1, {});
        CHECK(pool.add(other, state, base) == added);
        CHECK(pool.add(make(0, {.nonce = 64}), state, base) == too_far_ahead);
        for (uint64_t i = 0; i < 2000; ++i)
            CHECK(pool.add(make(0, {.nonce = i, .gas = 30'000}), state, base) == added);
        CHECK(pool.next_nonce(who[0]) == 2000 && pool.find(keccak(other)));
        CHECK(pool.add(make(0, {.nonce = 2000, .tip = 2 * gwei}), state, base) == full);
        CHECK(pool.find(keccak(other)) && pool.next_nonce(who[0]) == 2000);
        CHECK(pool.add(make(0, {.nonce = 2001}), state, base) == too_far_ahead);
        CHECK(pool.add(make(0, {.nonce = 2000, .value = 500'000'000'000'000'000}), state, base) == balance);
        CHECK(pool.erase(keccak(make(0, {.nonce = 99, .gas = 30'000}))));
        CHECK(pool.add(make(0, {.nonce = 2000}), state, base) == too_far_ahead);
    }

    { // Signature, chain and shape.
        Pool pool(chain, usual);
        auto good = make(0, {});
        CHECK(pool.add(good, state, base) == added && pool.add(good, state, base) == known);
        CHECK(*pool.find(keccak(good)) == good && pool.size() == 1 && pool.next_nonce(who[0]) == 1);
        CHECK(pool.add(make(1, {.chain_id = chain + 1}), state, base) == invalid);
        CHECK(pool.add(make(1, {.type = 0}), state, base) == no_chain);
        CHECK(pool.add(make(1, {.gas = 14'999}), state, base) == invalid);
        CHECK(pool.add(make(1, {.gas = usual.gas + 1}), state, base) == invalid);
        CHECK(pool.add(Data(usual.longest + 1, 1), state, base) == too_long);
        CHECK(pool.add(Data{3, 0xc0}, state, base) == invalid);
        auto damaged = good;
        damaged.back() ^= 1; // Recovers another, empty account or nothing.
        auto result = pool.add(damaged, state, base);
        CHECK(result == invalid || result == balance);
        Pool small(chain, {.gas = 60'000'000});
        CHECK(small.add(make(1, {.gas = (1 << 25) + 1}), state, base) == too_much_gas);
        accounts[who[1]].has_code = true;
        CHECK(pool.add(make(1, {}), state, base) == has_code);
        accounts[who[1]].has_code = false;
        CHECK(pool.size() == 1 && pick(pool) == List{good});
    }
    { // Nonce order, gaps, least prices.
        Pool pool(chain, usual);
        accounts[who[0]].nonce = 5;
        CHECK(pool.add(make(0, {.nonce = 4}), state, base) == used_nonce);
        CHECK(pool.add(make(0, {.nonce = 69}), state, base) == too_far_ahead);
        auto a = make(0, {.nonce = 5}), b = make(0, {.nonce = 6, .tip = 2 * gwei}), c = make(0, {.nonce = 7});
        CHECK(pool.add(c, state, base) == added && pool.next_nonce(who[0]) == 5 && pick(pool).empty());
        CHECK(pool.add(a, state, base) == added && pool.next_nonce(who[0]) == 6 && pick(pool) == List{a});
        CHECK(pool.add(b, state, base) == added && pool.next_nonce(who[0]) == 8);
        CHECK((pick(pool) == List{a, b, c}));
        {
            // Best tips first, with those behind a nonce gap marked.
            const auto listed = pool.list(9, room);
            CHECK(listed.size() == 3 && *listed[0].raw == b && listed[0].sender == who[0] && listed[0].nonce == 6 && pool.behind_gaps() == 0);
            CHECK(pool.list(2, room).size() == 2 && pool.list(9, b.size()).size() == 1 && pool.list(9, b.size() - 1).empty());
            for (const auto& one : listed) CHECK(one.ready);
        }
        CHECK(pool.erase(keccak(b)) && !pool.erase(keccak(b)) && pick(pool) == List{a});
        CHECK(pool.behind_gaps() == 1);
        for (const auto& one : pool.list(9, room)) CHECK(one.ready == (one.nonce == 5));
        CHECK(pool.add(make(1, {.tip = usual.least_tip - 1}), state, base) == too_cheap);
        CHECK(pool.add(make(1, {.tip = usual.least_tip, .fee = gwei / 2 - 1}), state, base) == too_cheap);
        auto low = make(1, {.tip = usual.least_tip, .fee = gwei / 2});
        CHECK(pool.add(low, state, base) == added && pick(pool) == List{a}); // Waits for a lower base fee.
        CHECK(pool.pick(state, 0, gwei / 4, usual.gas, room).size() == 2);
        accounts[who[0]].nonce = 0;
    }
    { // A blob fee whose product wraps around to a cost of nothing.
        auto limits = usual;
        limits.blobs = true;
        Pool pool(chain, limits);
        const Fee fee = 0 - Fee(10 * gwei);
        Data wide(32);
        for (size_t i = 0; i < 32; ++i) wide[i] = static_cast<unsigned char>((fee >> (8 * (31 - i))) & 0xff);
        CHECK(pool.add(make(9, {.gas = 131'072, .type = 3, .blob_fee = wide}), state, base) == balance);
        // The first of a sender with too many blobs or too low a fee for them leaves the room to others.
        const auto first = make(0, {.gas = 131'072, .type = 3, .blob_fee = {1}}), other = make(1, {.tip = 2 * gwei, .gas = 131'072, .type = 3, .blob_fee = {3}});
        const auto next = make(0, {.nonce = 1}), plain = make(2, {.gas = usual.gas - 131'072});
        for (const auto& raw : {first, next, other, plain}) CHECK(pool.add(raw, state, base) == added);
        CHECK((pool.pick(state, 2, base, usual.gas, room, 1, 1) == List{other, plain}));
        CHECK((pool.pick(state, 2, base, usual.gas, room, 2, 2) == List{other, plain}));
        CHECK((pool.pick(state, 2, base, usual.gas, room, 2, 1) == List{other, first, next}));
        CHECK(pick(pool) == List{plain});
    }

    { // The balance covers the whole queue. A replacement releases what it replaces.
        Pool pool(chain, usual);
        const Fee each = Fee(10 * gwei) * 100'000;
        accounts[who[0]].balance = each * 2;
        CHECK(pool.add(make(0, {}), state, base) == added && pool.add(make(0, {.nonce = 1}), state, base) == added);
        CHECK(pool.add(make(0, {.nonce = 2}), state, base) == balance);
        accounts[who[0]].balance = each * 2 + each / 10;
        CHECK(pool.add(make(0, {.tip = gwei * 11 / 10, .fee = 11 * gwei - 1}), state, base) == not_raised);
        CHECK(pool.add(make(0, {.tip = gwei * 11 / 10 - 1, .fee = 11 * gwei}), state, base) == not_raised);
        CHECK(pool.add(make(0, {.tip = gwei * 11 / 10, .fee = 11 * gwei, .value = 1}), state, base) == balance);
        auto raised = make(0, {.tip = gwei * 11 / 10, .fee = 11 * gwei});
        CHECK(pool.add(raised, state, base) == added && pool.size() == 2 && pick(pool).front() == raised);
        CHECK(!pool.find(keccak(make(0, {}))));
        accounts[who[0]].balance = ether;
    }
    { // Limits per sender. A lower nonce displaces the highest one, a higher one is refused.
        PoolLimits few = usual;
        few.count_each = 3;
        Pool pool(chain, few);
        for (uint64_t n : {1, 2, 3}) CHECK(pool.add(make(0, {.nonce = n}), state, base) == added);
        const auto before = pool.bytes();
        CHECK(pool.add(make(0, {.nonce = 4}), state, base) == sender_full && pool.bytes() == before);
        CHECK(pool.add(make(0, {}), state, base) == added && pool.size() == 3 && pool.next_nonce(who[0]) == 3);
        few.bytes_each = 10'000;
        Pool bytes(chain, few);
        CHECK(bytes.add(make(0, {.data = 3000}), state, base) == invalid); // Below its calldata floor.
        CHECK(bytes.add(make(0, {.gas = 300'000, .data = 3000}), state, base) == added);
        CHECK(bytes.add(make(0, {.nonce = 1, .gas = 300'000, .data = 3000}), state, base) == sender_full);
        CHECK(bytes.size() == 1);
    }
    { // A full pool drops the last nonce of the sender that pays least. Refusals restore everything.
        PoolLimits few = usual;
        few.count = 4;
        Pool pool(chain, few);
        for (uint64_t n : {0, 1}) CHECK(pool.add(make(0, {.nonce = n, .tip = (n + 1) * gwei}), state, base) == added);
        for (unsigned i : {1, 2}) CHECK(pool.add(make(i, {.tip = 3 * gwei}), state, base) == added);
        const auto before = pool.bytes();
        const auto picked = pick(pool);
        CHECK(pool.add(make(3, {.tip = gwei / 2}), state, base) == full);
        CHECK(pool.add(make(3, {.tip = gwei}), state, base) == full); // Equal price, but it came later.
        CHECK(pool.bytes() == before && pick(pool) == picked && !pool.next_nonce(who[3]));
        CHECK(pool.add(make(3, {.tip = 2 * gwei}), state, base) == added && pool.size() == 4);
        CHECK(pool.next_nonce(who[0]) == 1); // Nonce 1 paid more, but nothing remains behind a gap.
        // The fee cap decides at a high base fee.
        Pool capped(chain, few);
        for (unsigned i : {0, 1, 2}) CHECK(capped.add(make(i, {.tip = gwei, .fee = 20 * gwei}), state, base) == added);
        CHECK(capped.add(make(3, {.tip = 9 * gwei, .fee = 9 * gwei}), state, 9 * gwei) == added);
        CHECK(capped.add(make(4, {.tip = gwei, .fee = 20 * gwei}), state, 9 * gwei) == added);
        CHECK(!capped.next_nonce(who[3]) && capped.size() == 4);
        // At equal pay the later one goes, whether its tip or its fee cap decides.
        few.count = 2;
        for (bool cap_last : {false, true}) {
            Pool tie(chain, few);
            const Spec by_tip{.tip = gwei, .fee = 20 * gwei}, by_cap{.tip = 9 * gwei, .fee = 10 * gwei};
            CHECK(tie.add(make(0, cap_last ? by_tip : by_cap), state, 9 * gwei) == added);
            CHECK(tie.add(make(1, cap_last ? by_cap : by_tip), state, 9 * gwei) == added);
            CHECK(tie.add(make(2, {.tip = 2 * gwei, .fee = 20 * gwei}), state, 9 * gwei) == added);
            CHECK(tie.next_nonce(who[0]) && !tie.next_nonce(who[1]));
        }
        few.count = 4;
        // Entries behind a gap take at most half.
        Pool gaps(chain, few);
        CHECK(gaps.add(make(0, {.nonce = 1}), state, base) == added && gaps.add(make(1, {.nonce = 1}), state, base) == added);
        CHECK(gaps.add(make(2, {.nonce = 1, .tip = 9 * gwei}), state, base) == gap && gaps.size() == 2);
        CHECK(gaps.add(make(0, {}), state, base) == added && gaps.add(make(2, {.nonce = 1}), state, base) == added);
        few.count = 100;
        few.bytes = 15'000;
        Pool wide(chain, few);
        CHECK(wide.add(make(0, {.nonce = 1, .gas = 300'000, .data = 2000}), state, base) == added);
        CHECK(wide.add(make(1, {.nonce = 1, .gas = 300'000, .data = 2000}), state, base) == gap);
        few.bytes = 8000;
        Pool bytes(chain, few);
        CHECK(bytes.add(make(0, {.gas = 300'000, .data = 3000}), state, base) == added);
        CHECK(bytes.add(make(1, {.gas = 600'000, .data = 6000}), state, base) == full && bytes.size() == 1);
    }
    { // Entries stay until their block is final, so a replaced block needs no return path.
        Pool pool(chain, usual);
        List own;
        for (uint64_t n = 0; n < 4; ++n) CHECK(pool.add(own.emplace_back(make(0, {.nonce = n})), state, base) == added);
        accounts[who[0]].nonce = 2; // Nonces 0 and 1 ran in a block that is not final.
        CHECK((pick(pool) == List{own[2], own[3]}));
        CHECK(pool.add(own.emplace_back(make(0, {.nonce = 4})), state, base) == added && pool.size() == 5);
        accounts[who[0]].nonce = 1; // Another branch replaced it.
        CHECK((pick(pool) == List{own[1], own[2], own[3], own[4]}));
        const Fee each = Fee(10 * gwei) * 100'000;
        std::pair<Address, SenderState> final{who[0], {2, each * 2, false}};
        pool.advance({&final, 1}); // Nonces 0 and 1 are used, and 4 is no longer covered.
        CHECK(pool.size() == 2 && !pool.find(keccak(own[1])) && pool.find(keccak(own[3])) && !pool.find(keccak(own[4])));
        CHECK(pool.next_nonce(who[0]) == 4);
        accounts[who[0]].nonce = 4; // Both ran, but only nonce 2 is final now.
        CHECK(pool.add(make(0, {.nonce = 6}), state, base) == added && pool.next_nonce(who[0]) == 4);
        final.second = {3, ether, false};
        pool.advance({&final, 1});
        CHECK(pool.size() == 2 && pool.next_nonce(who[0]) == 4);
        // Nonces 0 to 3 ran without passing through this pool. Finality at 2 is no gap before 4.
        accounts[who[1]].nonce = 4;
        CHECK(pool.add(make(1, {.nonce = 4}), state, base) == added);
        std::pair<Address, SenderState> behind{who[1], {2, ether, false}};
        pool.advance({&behind, 1});
        CHECK(pool.next_nonce(who[1]) == 5 && pool.erase(keccak(make(1, {.nonce = 4}))));
        accounts[who[1]].nonce = 0;
        final.second.has_code = true;
        pool.advance({&final, 1});
        CHECK(!pool.size() && !pool.bytes() && !pool.next_nonce(who[0]));
        accounts[who[0]].nonce = 0;
    }
    { // Highest tip first at the current base fee, within gas and bytes.
        Pool pool(chain, usual);
        auto a = make(0, {.tip = 2 * gwei, .gas = 16'000'000}), b = make(1, {.tip = 5 * gwei, .gas = 16'000'000});
        auto c = make(2, {.tip = 7 * gwei, .fee = 15 * gwei / 2, .gas = 14'000'000});
        for (auto& raw : {a, b, c}) CHECK(pool.add(raw, state, base) == added);
        CHECK((pick(pool) == List{c, b})); // Never above the block's gas.
        CHECK((pool.pick(state, 0, 3 * gwei, usual.gas, room) == List{b, c})); // The cap leaves c 4.5 gwei.
        CHECK(pool.pick(state, 0, base, usual.gas, c.size() + 9) == List{c});
        CHECK(pool.pick(state, 0, base, 13'999'999, room).empty());
        // One sender may not declare more than its share of a large block.
        Pool large(chain, {.gas = 120'000'000});
        for (uint64_t n : {0, 1, 2}) CHECK(large.add(make(3, {.nonce = n, .gas = 16'000'000}), state, base) == added);
        CHECK(large.pick(state, 0, base, 120'000'000, room).size() == 2);
    }
    { // An authority cannot also send in the block.
        Pool pool(chain, usual);
        CHECK(pool.add(make(0, {.type = 4, .signers = {0}}), state, base) == own_authorization && !pool.size());
        auto carrier = make(0, {.tip = 2 * gwei, .type = 4, .signers = {1, 2}});
        auto sender = make(1, {}), other = make(3, {.tip = gwei / 2});
        for (auto& raw : {carrier, sender, other}) CHECK(pool.add(raw, state, base) == added);
        CHECK((pick(pool) == List{carrier, other}));
        CHECK((pick(pool, 0) == List{sender, other}) && (pick(pool, 1) == List{carrier, other}));
        PoolLimits one = usual;
        one.authorizations = 1;
        CHECK(Pool(chain, one).add(carrier, state, base) == too_many_authorizations);
    }
    { // Anyone can carry an old authorization, and an authority can keep sending. Neither shuts out the other.
        for (bool carried : {true, false}) for (uint64_t start : {0, 1, 2}) {
            Pool pool(chain, usual);
            accounts[who[1]].nonce = 9; // Uses up the authorization for nonce 0.
            const Spec carrying{.tip = 5 * gwei, .type = 4, .signers = {1}};
            auto waiting = carried ? make(1, {.nonce = 9}) : make(0, {.type = 4, .signers = {1}});
            unsigned blocks = 0;
            for (bool found = false; !found; ++blocks) {
                CHECK(blocks < 3);
                auto rival = carried ? carrying : Spec{.tip = 5 * gwei};
                rival.nonce = carried ? blocks : 9 + blocks;
                rival.signers = carried ? std::vector<unsigned>{1} : std::vector<unsigned>{};
                CHECK(pool.add(make(carried ? 2 : 1, rival), state, base) == added);
                if (!blocks) CHECK(pool.add(waiting, state, base) == added);
                auto chosen = pick(pool, start + blocks);
                CHECK(check_inclusion(chosen, accounts, chain, base, usual.gas));
                found = std::ranges::find(chosen, waiting) != chosen.end();
                for (auto& raw : chosen) CHECK(accounts[recover_sender(decode_transaction(raw, chain, usual.gas).value()).value()].reserve(
                    decode_transaction(raw, chain, usual.gas).value()));
            }
            for (auto& [_, account] : accounts) account = {0, ether, false};
        }
        { // The second rotation favors a carrier over an earlier sender. The third favors the earlier one.
            Pool pool(chain, usual);
            auto own = make(1, {}), carrier = make(0, {.type = 4, .signers = {1}});
            CHECK(pool.add(own, state, base) == added && pool.add(carrier, state, base) == added);
            CHECK(pick(pool, 0) == List{own} && pick(pool, 1) == List{carrier} && pick(pool, 2) == List{own});
        }
        { // Entries set aside return when the one they waited for no longer has room.
            Pool pool(chain, usual);
            auto b = make(0, {.tip = 9 * gwei, .gas = 2'000'000, .type = 4, .signers = {1}});
            auto c = make(2, {.tip = 8 * gwei, .gas = 2'000'000, .type = 4, .signers = {1}});
            auto d = make(3, {.tip = 5 * gwei, .gas = 15'000'000}), e = make(4, {.tip = 3 * gwei, .gas = 12'000'000});
            for (auto& raw : {b, c, d, e, make(1, {.gas = 5'000'000})}) CHECK(pool.add(raw, state, base) == added);
            CHECK((pick(pool, 0) == List{d, e, b}));
        }
        // A carrier without room keeps nobody out.
        Pool pool(chain, usual);
        auto large = make(3, {.tip = 9 * gwei, .gas = 29'000'000}), own = make(1, {});
        auto carrier = make(0, {.tip = 5 * gwei, .gas = 2'000'000, .type = 4, .signers = {1}});
        for (auto& raw : {carrier, large, own}) CHECK(pool.add(raw, state, base) == added);
        for (uint64_t n : {0, 1, 2}) CHECK((pick(pool, n) == List{large, own}));
    }
    { // State is read only for senders that the order reaches. At equal tips the earlier arrival comes first.
        Pool pool(chain, usual);
        List all;
        for (unsigned i = 0; i < 8; ++i) CHECK(pool.add(all.emplace_back(make(i, {.gas = 10'000'000})), state, base) == added);
        size_t asked = 0;
        auto counted = [&](const Address& a) { ++asked; return state(a); };
        CHECK((pool.pick(counted, 0, base, usual.gas, room) == List{all[0], all[1], all[2]}) && asked == 3);
    }
    // Random use under tight limits. Every pick must pass the AM19 rule that voters apply.
    PoolLimits tight = usual;
    tight.count = 24;
    tight.count_each = 5;
    tight.bytes = 26'000;
    Pool pool(chain, tight);
    std::mt19937 rng(7742);
    size_t taken = 0, refused = 0;
    std::vector<Data> seen;
    for (int step = 0; step < 6000; ++step) {
        auto id = rng() % who.size();
        auto& account = accounts[who[id]];
        const Fee fee = gwei / 2 + rng() % (3 * gwei);
        if (rng() % 8 == 0) account.balance = Fee(rng() % 40) * ether / 20;
        Spec s{.nonce = account.nonce + rng() % 6, .tip = gwei / 4 + rng() % (4 * gwei), .gas = 300'000 + rng() % 9'000'000};
        s.fee = s.tip + rng() % (4 * gwei);
        s.data = rng() % 4 ? 0 : rng() % 4000;
        if (rng() % 6 == 0) s.type = 4, s.signers = {static_cast<unsigned>(rng() % who.size())};
        const auto size = pool.size(), bytes = pool.bytes();
        const auto before = pool.pick(state, step, fee, usual.gas, room);
        std::vector<std::optional<uint64_t>> next;
        for (auto& a : who) next.push_back(pool.next_nonce(a));
        auto raw = make(id, s);
        if (pool.add(raw, state, fee) == added) seen.push_back(raw);
        else {
            ++refused;
            CHECK(pool.size() == size && pool.bytes() == bytes && pool.pick(state, step, fee, usual.gas, room) == before);
            for (size_t i = 0; i < who.size(); ++i) CHECK(pool.next_nonce(who[i]) == next[i]);
        }
        CHECK(pool.size() <= tight.count && pool.bytes() <= tight.bytes);
        const auto chosen = pool.pick(state, step, fee, usual.gas, room);
        CHECK(check_inclusion(chosen, accounts, chain, fee, usual.gas));
        taken += chosen.size();
        if (step % 5) continue;
        // Run the block. Half of them become final.
        std::map<Address, SenderState> changed;
        for (auto& each : chosen) {
            auto tx = decode_transaction(each, chain, usual.gas).value();
            auto sender = recover_sender(tx).value();
            CHECK(accounts[sender].reserve(tx));
            changed[sender] = accounts[sender];
        }
        if (rng() % 2) for (auto& [who, now] : accounts) changed[who] = now;
        else continue;
        std::vector<std::pair<Address, SenderState>> final(changed.begin(), changed.end());
        pool.advance(final);
        size_t found = 0;
        for (auto& each : seen) {
            if (!pool.find(keccak(each))) continue;
            auto tx = decode_transaction(each, chain, usual.gas).value();
            CHECK(tx.nonce >= accounts[recover_sender(tx).value()].nonce);
            ++found;
        }
        CHECK(found == pool.size());
    }
    CHECK(taken > 1000 && refused > 1000);
    std::vector<std::pair<Address, SenderState>> gone;
    for (auto& a : who) gone.push_back({a, {UINT64_MAX, 0, false}});
    pool.advance(gone);
    CHECK(!pool.size() && !pool.bytes());
    // A block has room for one of the two Falcon transactions and then takes another type, whatever it pays.
    Pool few(chain, {.gas = 150'000, .falcon_from = 3});
    const auto rich = [](const Address&) { return SenderState{0, ether, false}; };
    const auto cheap = make(1, {.tip = gwei / 2, .gas = 50'000});
    CHECK(few.add(falcon_transaction(0), rich, 1, 2) == PoolResult::invalid);
    for (const auto& raw : {falcon_transaction(0), falcon_transaction(1), cheap}) CHECK(few.add(raw, rich, 1, 3) == PoolResult::added);
    CHECK((few.pick(rich, 3, 1, 150'000, 1 << 20) == std::vector{falcon_transaction(0), cheap}) && few.size() == 3);
    CHECK(few.pick(rich, 3, 1, 160'000, 1 << 20).size() == 3);
    std::cout << "Pool rules and " << taken << " random selections passed (" << seen.size() << " added, " << refused << " refused)\n";
}
