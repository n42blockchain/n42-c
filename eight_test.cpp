#include "eight_keys.h"
#include "transaction.hpp"
#include <algorithm>
#include <chrono>
#include <iostream>
#include <memory>
#include <random>
#include <secp256k1_recovery.h>
#include <string_view>
#define CHECK(value) do { if (!(value)) { std::cerr << "Failed line " << __LINE__ << '\n'; return 1; } } while (0)
using namespace n42;
using Key = std::array<unsigned char, 64>;

static std::optional<Key> alone(const n42_signature& one) {
    std::array<unsigned char, 64> compact;
    std::copy_n(one.s, 32, std::copy_n(one.r, 32, compact.begin()));
    secp256k1_ecdsa_recoverable_signature signature;
    secp256k1_pubkey key;
    if (one.parity > 1 ||
        !secp256k1_ecdsa_recoverable_signature_parse_compact(secp256k1_context_static, &signature, compact.data(), one.parity) ||
        !secp256k1_ecdsa_recover(secp256k1_context_static, &key, &signature, one.hash)) return {};
    std::array<unsigned char, 65> bytes;
    size_t size = bytes.size();
    secp256k1_ec_pubkey_serialize(secp256k1_context_static, bytes.data(), &size, &key, SECP256K1_EC_UNCOMPRESSED);
    Key out;
    std::copy(bytes.begin() + 1, bytes.end(), out.begin());
    return out;
}

int main() {
    const auto multiples = std::make_unique<uint64_t[][8]>(n42_multiples);
    n42_generator_multiples(multiples.get());
    std::unique_ptr<secp256k1_context, void (*)(secp256k1_context*)> context(
        secp256k1_context_create(SECP256K1_CONTEXT_NONE), secp256k1_context_destroy);
    std::mt19937_64 random(1220);
    auto fill = [&](unsigned char* out) { for (size_t i = 0; i < 32; ++i) out[i] = static_cast<unsigned char>(random()); };
    auto sign = [&] {
        n42_signature one{};
        std::array<unsigned char, 32> secret;
        fill(secret.data());
        fill(one.hash);
        secp256k1_ecdsa_recoverable_signature signature;
        if (!secp256k1_ecdsa_sign_recoverable(context.get(), &signature, one.hash, secret.data(), nullptr, nullptr)) std::abort();
        std::array<unsigned char, 64> compact;
        int parity;
        secp256k1_ecdsa_recoverable_signature_serialize_compact(context.get(), compact.data(), &parity, &signature);
        std::copy_n(compact.begin(), 32, one.r);
        std::copy_n(compact.begin() + 32, 32, one.s);
        one.parity = static_cast<unsigned char>(parity);
        return one;
    };
    // The bits that are set have the keys of libsecp256k1. `all` counts those that have one.
    size_t done = 0, all = 0;
    auto same = [&](std::span<n42_signature> lanes) {
        const auto bits = n42_recover_keys(multiples.get(), lanes.data(), static_cast<unsigned>(lanes.size()));
        for (size_t i = 0; i < lanes.size(); ++i) {
            const auto expected = alone(lanes[i]);
            all += expected.has_value();
            if (!(bits >> i & 1)) continue;
            ++done;
            if (!expected || !std::ranges::equal(*expected, lanes[i].key)) return false;
        }
        return !(bits >> lanes.size());
    };
    const bool can = [&] {
        auto one = sign();
        return n42_recover_keys(multiples.get(), &one, 1) != 0;
    }();
    std::array<n42_signature, 8> lanes;
    for (size_t round = 0; round < 12'800; ++round) {
        for (auto& one : lanes) one = sign();
        CHECK(same(lanes));
    }
    CHECK(all == 102'400 && done == (can ? all : 0));
    // Any r, s and hash: about half of the r are no x of a point.
    done = all = 0;
    for (size_t round = 0; round < 2'000; ++round) {
        for (auto& one : lanes) {
            fill(one.hash);
            fill(one.r);
            fill(one.s);
            one.parity = random() % 2;
        }
        CHECK(same(lanes));
    }
    CHECK(all > 7'000 && all < 9'000 && done == (can ? all : 0));

    using Number = std::array<unsigned char, 32>;
    auto number = [](std::string_view text) {
        const auto bytes = codec::unhex(text);
        Number out{};
        std::copy(bytes.begin(), bytes.end(), out.end() - bytes.size());
        return out;
    };
    const auto x_of_g = number("0x79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798");
    const std::array numbers{
        number("0x"), number("0x01"), number("0x02"), number("0x03"), number("0x04"), number("0x05"), x_of_g,
        number("0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a0"), // Half of the order, and one more.
        number("0x7fffffffffffffffffffffffffffffff5d576e7357a4501ddfe92f46681b20a1"),
        number("0x5363ad4cc05c30e0a5261c028812645a122e22ea20816678df02967c1b23bd72"), // Lambda.
        number("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364140"), // The order is one more.
        number("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141"),
        number("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364142"),
        number("0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364143"),
        number("0xfffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2e"),
        number("0xffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff")};
    // One such lane among good ones never disturbs them. Parity 2 and 3 stand for r + n, which no transaction may use.
    done = all = 0;
    size_t cases = 0, at_infinity = 0;
    for (const auto& r : numbers) for (const auto& s : numbers) for (const auto& hash : numbers)
        for (unsigned char parity = 0; parity < 4; ++parity) {
            const auto lane = cases++ % 8;
            for (auto& one : lanes) if (cases % 64 == 1 || &one == &lanes[(lane + 7) % 8]) one = sign();
            auto& one = lanes[lane];
            std::ranges::copy(r, one.r);
            std::ranges::copy(s, one.s);
            std::ranges::copy(hash, one.hash);
            one.parity = parity;
            // With G for the point, s - hash times it is the key times r. The same number twice gives none.
            if (r == x_of_g && !parity && s == hash && s != Number{} && s < numbers[11]) {
                CHECK(!alone(one));
                ++at_infinity;
            }
            const auto before = done;
            CHECK(same(lanes));
            CHECK(done >= before + (can ? 7 : 0));
        }
    CHECK(at_infinity > 5);
    // Two equal points, the other parity, and fewer than eight.
    done = all = 0;
    for (unsigned count = 1; count <= 8; ++count) {
        for (auto& one : lanes) one = sign();
        lanes[count - 1] = lanes[0];
        if (count > 2) {
            lanes[1] = lanes[0];
            lanes[1].parity ^= 1;
        }
        CHECK(same(std::span(lanes).first(count)));
    }
    CHECK(done == (can ? all : 0));

    // As transactions, with those that the rules refuse between them. The order stays.
    std::vector<Transaction> list;
    auto fee = [](const unsigned char* bytes) {
        Fee out;
        import_bits(out, bytes, bytes + 32);
        return out;
    };
    for (size_t i = 0; i < 1'003; ++i) {
        const auto one = sign();
        Transaction tx{};
        std::copy_n(one.hash, 32, tx.signing_hash.begin());
        tx.type = 2;
        tx.parity = one.parity;
        tx.r = fee(one.r);
        tx.s = fee(one.s);
        if (i % 7 == 1) tx.r = i % 2 ? Fee{0} : fee(numbers[11 + i % 5].data());
        if (i % 11 == 1) tx.s = fee(numbers[i % numbers.size()].data());
        if (i % 13 == 1) tx.parity = i % 5;
        if (i % 17 == 1) tx.r = i;
        list.push_back(std::move(tx));
    }
    const auto senders = recover_senders(list);
    CHECK(senders.size() == list.size() && recover_senders({}).empty());
    size_t refused = 0;
    for (size_t i = 0; i < list.size(); ++i) {
        CHECK(senders[i] == recover_sender(list[i]));
        refused += !senders[i];
    }
    CHECK(refused > 100 && refused < 400);

    std::vector<n42_signature> many(8'000);
    std::ranges::generate(many, sign);
    auto clock = [&](auto&& work) {
        const auto start = std::chrono::steady_clock::now();
        work();
        return std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - start).count() / many.size();
    };
    std::cout << (can ? "eight at once " : "not on this processor ")
              << clock([&] { for (size_t i = 0; i < many.size(); i += 8) n42_recover_keys(multiples.get(), &many[i], 8); })
              << " us a key, libsecp256k1 " << clock([&] { for (const auto& one : many) (void)alone(one); }) << '\n';
}
