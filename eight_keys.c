// The numbers around eight.c. They use the internal functions of the pinned libsecp256k1, which are all static.
#include <stdbool.h>
#include <stdint.h>
#include "eight_keys.h"
#include "util.h"
#include "int128_impl.h"
#include "field_impl.h"
#include "scalar_impl.h"
#include "group_impl.h"

bool n42_recover_eight(const uint64_t fixed[n42_multiples][8], const uint64_t in[17][8], uint64_t out[12][8]);

static void to_words(const unsigned char bytes[32], uint64_t words[4]) {
    for (int i = 0; i < 4; i++) {
        words[i] = 0;
        for (int j = 0; j < 8; j++) words[i] = words[i] << 8 | bytes[8 * (3 - i) + j];
    }
}

static void field_words(secp256k1_fe* a, uint64_t words[4]) {
    unsigned char bytes[32];
    secp256k1_fe_normalize_var(a);
    secp256k1_fe_get_b32(bytes, a);
    to_words(bytes, words);
}

// From the lane's numbers in three rows of four words each.
static void field_of(secp256k1_fe* a, const uint64_t rows[4][8], unsigned lane) {
    unsigned char bytes[32];
    for (int i = 0; i < 32; i++) bytes[i] = (unsigned char)(rows[3 - i / 8][lane] >> (56 - 8 * (i % 8)));
    (void)secp256k1_fe_set_b32_limit(a, bytes); // They are below p.
}

void n42_generator_multiples(uint64_t out[n42_multiples][8]) {
    secp256k1_gej sum;
    secp256k1_gej_set_ge(&sum, &secp256k1_ge_const_g);
    for (int i = 0; i < n42_multiples; i++) {
        secp256k1_ge point;
        secp256k1_gej copy = sum;
        secp256k1_ge_set_gej_var(&point, &copy);
        field_words(&point.x, out[i]);
        field_words(&point.y, out[i] + 4);
        secp256k1_gej_add_ge_var(&sum, &sum, &secp256k1_ge_const_g, NULL);
    }
}

// k is `low` + `high` times lambda, each of 128 bits or its negative.
static void split(const secp256k1_scalar* k, uint64_t in[17][8], unsigned at, unsigned lane) {
    secp256k1_scalar parts[2];
    secp256k1_scalar_split_lambda(&parts[0], &parts[1], k);
    for (unsigned i = 0; i < 2; i++) {
        const int negative = secp256k1_scalar_is_high(&parts[i]);
        if (negative) secp256k1_scalar_negate(&parts[i], &parts[i]);
        unsigned char bytes[32];
        uint64_t words[4];
        secp256k1_scalar_get_b32(bytes, &parts[i]);
        to_words(bytes, words);
        in[5 + 2 * (at + i)][lane] = words[0];
        in[6 + 2 * (at + i)][lane] = words[1];
        in[13 + at + i][lane] = (uint64_t)negative;
    }
}

unsigned n42_recover_keys(const uint64_t multiples[n42_multiples][8], struct n42_signature* all, unsigned count) {
    uint64_t in[17][8] = {{0}}, out[12][8];
    secp256k1_scalar r[8], s[8], products[8], inverse;
    unsigned good = 0;
    // One inversion for all. A lane that is out of range takes no part and has no digits, so its sum stays empty.
    secp256k1_scalar product = secp256k1_scalar_one;
    for (unsigned i = 0; i < count; i++) {
        int high_r, high_s;
        secp256k1_scalar_set_b32(&r[i], all[i].r, &high_r);
        secp256k1_scalar_set_b32(&s[i], all[i].s, &high_s);
        if (high_r || high_s || secp256k1_scalar_is_zero(&r[i]) || secp256k1_scalar_is_zero(&s[i]) || all[i].parity > 1) continue;
        good |= 1u << i;
        products[i] = product;
        secp256k1_scalar_mul(&product, &product, &r[i]);
    }
    if (!good) return 0;
    secp256k1_scalar_inverse_var(&inverse, &product);
    for (unsigned i = count; i-- > 0;) {
        if (!(good >> i & 1)) continue;
        secp256k1_scalar one, hash;
        secp256k1_scalar_mul(&one, &inverse, &products[i]);
        secp256k1_scalar_mul(&inverse, &inverse, &r[i]);
        secp256k1_scalar_set_b32(&hash, all[i].hash, NULL);
        secp256k1_scalar_mul(&hash, &hash, &one);
        secp256k1_scalar_negate(&hash, &hash);
        secp256k1_scalar_mul(&s[i], &s[i], &one);
        split(&hash, in, 0, i);
        split(&s[i], in, 2, i);
        uint64_t x[4];
        to_words(all[i].r, x);
        for (int j = 0; j < 4; j++) in[j][i] = x[j];
        in[4][i] = all[i].parity;
    }
    if (!n42_recover_eight(multiples, (const uint64_t(*)[8])in, out)) return 0;
    // One inversion for all z again.
    secp256k1_fe z[8], before[8], whole = secp256k1_fe_one, back;
    for (unsigned i = 0; i < count; i++) {
        if (!(good >> i & 1)) continue;
        field_of(&z[i], (const uint64_t(*)[8])out + 8, i);
        if (secp256k1_fe_normalizes_to_zero_var(&z[i])) {
            good &= ~(1u << i);
            continue;
        }
        before[i] = whole;
        secp256k1_fe_mul(&whole, &whole, &z[i]);
    }
    if (!good) return 0;
    secp256k1_fe_inv_var(&back, &whole);
    for (unsigned i = count; i-- > 0;) {
        if (!(good >> i & 1)) continue;
        secp256k1_fe one, square, x, y;
        secp256k1_fe_mul(&one, &back, &before[i]);
        secp256k1_fe_mul(&back, &back, &z[i]);
        secp256k1_fe_sqr(&square, &one);
        field_of(&x, (const uint64_t(*)[8])out, i);
        field_of(&y, (const uint64_t(*)[8])out + 4, i);
        secp256k1_fe_mul(&x, &x, &square);
        secp256k1_fe_mul(&square, &square, &one);
        secp256k1_fe_mul(&y, &y, &square);
        secp256k1_fe_normalize_var(&x);
        secp256k1_fe_normalize_var(&y);
        secp256k1_fe_get_b32(all[i].key, &x);
        secp256k1_fe_get_b32(all[i].key + 32, &y);
    }
    return good;
}
