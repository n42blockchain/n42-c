// The curve's part of recovering eight keys of secp256k1 at once, with the instructions AVX-512 IFMA. Taken unchanged
// from n42-ra, crates/secp/src/eight.c, but for this comment and the processors without them. All values are public,
// and it has no memory of its own. What it can't do it leaves to the caller.

#ifdef __x86_64__

#include <immintrin.h>
#include <stdbool.h>
#include <stdint.h>

#define IFMA __attribute__((target("avx512f,avx512ifma")))
#define INLINE static inline __attribute__((always_inline)) IFMA

typedef __m512i V;
// Eight numbers modulo p = 2^256 - C, each as five limbs below 2^52. A number may be p or more, but is below 2^260,
// that is 16 p. The comments say how many times p a number can be, but for the little that a product has above p.
typedef struct { V at[5]; } F;
typedef struct { F x, y, z; } P;

#define C 0x1000003d1
#define LOW ((1ull << 52) - 1)
#define ALL(n) _mm512_set1_epi64((long long)(n))
#define FOR(i, n) for (int i = 0; i < (n); i++)

// Makes limbs of 63 bits and a sign into those of 52 bits. The number has to be from 0 to 2^260.
INLINE F carried(F a) {
    FOR(i, 4) {
        a.at[i + 1] = _mm512_add_epi64(a.at[i + 1], _mm512_srai_epi64(a.at[i], 52));
        a.at[i] = _mm512_and_si512(a.at[i], ALL(LOW));
    }
    return a;
}

// a + times p - b, where b is at most times p.
INLINE F minus(F a, F b, long long times) {
    FOR(i, 5) {
        long long p = i == 0 ? (long long)LOW + 1 - C : i < 4 ? (long long)LOW : (1ll << 48) - 1;
        a.at[i] = _mm512_add_epi64(_mm512_sub_epi64(a.at[i], b.at[i]), ALL(times * p));
    }
    return carried(a);
}

INLINE F shifted(F a, int bits) {
    FOR(i, 5) a.at[i] = _mm512_slli_epi64(a.at[i], bits);
    return carried(a);
}

INLINE F plus(F a, F b) {
    FOR(i, 5) a.at[i] = _mm512_add_epi64(a.at[i], b.at[i]);
    return carried(a);
}

// At most 1, and less than 2^256 + 2^76.
INLINE F times(F a, F b) {
    V t[11];
    FOR(i, 11) t[i] = _mm512_setzero_si512();
    FOR(i, 5) FOR(j, 5) {
        t[i + j] = _mm512_madd52lo_epu64(t[i + j], a.at[i], b.at[j]);
        t[i + j + 1] = _mm512_madd52hi_epu64(t[i + j + 1], a.at[i], b.at[j]);
    }
    // 2^260 is 16 C. The upper half is below 2^260, so its limbs take all of it.
    F high, low;
    FOR(i, 5) high.at[i] = t[i + 5];
    high = carried(high);
    V over = _mm512_setzero_si512();
    FOR(i, 5) t[i] = _mm512_madd52lo_epu64(t[i], high.at[i], ALL(16ll * C));
    FOR(i, 4) t[i + 1] = _mm512_madd52hi_epu64(t[i + 1], high.at[i], ALL(16ll * C));
    over = _mm512_madd52hi_epu64(over, high.at[4], ALL(16ll * C));
    FOR(i, 5) low.at[i] = t[i];
    low = carried(low);
    // The same with all from 2^256 on, which is below 2^43.
    over = _mm512_add_epi64(_mm512_slli_epi64(over, 4), _mm512_srli_epi64(low.at[4], 48));
    low.at[4] = _mm512_and_si512(low.at[4], ALL(LOW >> 4));
    low.at[0] = _mm512_madd52lo_epu64(low.at[0], over, ALL(C));
    low.at[1] = _mm512_madd52hi_epu64(low.at[1], over, ALL(C));
    return carried(low);
}

// a to the power 2^squares, times b.
IFMA static __attribute__((noinline)) F then(F a, int squares, F b) {
    FOR(i, squares) a = times(a, a);
    return times(a, b);
}

// The one number below p.
INLINE F reduced(F a) {
    F one = {{ALL(1), ALL(0), ALL(0), ALL(0), ALL(0)}};
    a = times(a, one);
    F more = a;
    more.at[0] = _mm512_add_epi64(more.at[0], ALL(C));
    more = carried(more);
    __mmask8 is_over = _mm512_test_epi64_mask(more.at[4], ALL(1ull << 48));
    more.at[4] = _mm512_and_si512(more.at[4], ALL(LOW >> 4));
    FOR(i, 5) a.at[i] = _mm512_mask_mov_epi64(a.at[i], is_over, more.at[i]);
    return a;
}

INLINE F of_words(const V w[4]) {
    V low = ALL(LOW);
    return (F){{
        _mm512_and_si512(w[0], low),
        _mm512_and_si512(_mm512_or_si512(_mm512_srli_epi64(w[0], 52), _mm512_slli_epi64(w[1], 12)), low),
        _mm512_and_si512(_mm512_or_si512(_mm512_srli_epi64(w[1], 40), _mm512_slli_epi64(w[2], 24)), low),
        _mm512_and_si512(_mm512_or_si512(_mm512_srli_epi64(w[2], 28), _mm512_slli_epi64(w[3], 36)), low),
        _mm512_srli_epi64(w[3], 16),
    }};
}

INLINE void to_words(F a, uint64_t out[4][8]) {
    a = reduced(a);
    FOR(i, 4) {
        V word = _mm512_or_si512(_mm512_srli_epi64(a.at[i], 12 * i), _mm512_slli_epi64(a.at[i + 1], 52 - 12 * i));
        _mm512_storeu_si512(out[i], word);
    }
}

// No y is 0, so z only becomes 0 if it was. Of the result, x and y are at most 10, and z 2.
IFMA static __attribute__((noinline)) P doubled(P a) {
    F yy = times(a.y, a.y), four = shifted(times(a.x, yy), 2), xx = times(a.x, a.x), slope = plus(xx, shifted(xx, 1));
    P sum;
    sum.x = minus(times(slope, slope), shifted(four, 1), 9);
    sum.y = minus(times(slope, minus(four, sum.x, 11)), shifted(times(yy, yy), 3), 9);
    sum.z = shifted(times(a.y, a.z), 1);
    return sum;
}

// z becomes 0 if both have the same x, and stays 0 if it was. Then the sum is wrong, and so is all that follows.
// Of a and b, x and y are at most 11. Of the sum they are at most 5, and z 1. With `is_plain` the z of b is taken for 1.
INLINE P added(P a, P b, bool is_plain) {
    F aa = times(a.z, a.z), x = a.x, y = a.y, z = a.z;
    if (!is_plain) {
        F bb = times(b.z, b.z);
        x = times(x, bb), y = times(y, times(bb, b.z)), z = times(z, b.z);
    }
    F across = minus(times(b.x, aa), x, 11), up = minus(times(b.y, times(aa, a.z)), y, 11);
    F square = times(across, across), cube = times(square, across), middle = times(x, square);
    P sum;
    sum.x = minus(times(up, up), plus(cube, shifted(middle, 1)), 4);
    sum.y = minus(times(up, minus(middle, sum.x, 6)), times(y, cube), 2);
    sum.z = times(z, across);
    return sum;
}

INLINE void choose(P *a, __mmask8 where, const P *b) {
    FOR(i, 15) ((V *)a)[i] = _mm512_mask_mov_epi64(((V *)a)[i], where, ((const V *)b)[i]);
}

#define PLACES 26 // digits of 5 bits, for numbers of 128 bits
#define OWN 16    // multiples of a point
#define FIXED 512 // multiples of the generator, for digits of 10 bits

// The digits from -(2^bits / 2) + 1 to 2^bits / 2 of the numbers in two rows, or their negatives.
static void digits(const uint64_t in[2][8], const uint64_t *is_negative, int bits, int64_t out[][8]) {
    FOR(lane, 8) {
        unsigned __int128 rest = (unsigned __int128)in[1][lane] << 64 | in[0][lane];
        int64_t carry = 0, whole = 1ll << bits;
        FOR(at, 130 / bits) {
            int64_t digit = (int64_t)(rest & (whole - 1)) + carry;
            carry = digit > whole / 2;
            digit -= carry ? whole : 0;
            out[at][lane] = is_negative[lane] ? -digit : digit;
            rest >>= bits;
        }
    }
}

// Adds a digit's multiple to the sum, where `is_empty` says which sums have nothing yet.
INLINE void add_digit(P *sum, __mmask8 *is_empty, P multiple, V digit, bool is_turned, bool is_plain) {
    const V root[4] = {ALL(0xc1396c28719501ee), ALL(0x9cf0497512f58995), ALL(0x6e64479eac3434e9), ALL(0x7ae96a2b657c0710)};
    F none = {{ALL(0), ALL(0), ALL(0), ALL(0), ALL(0)}}, negated = minus(none, multiple.y, 11);
    __mmask8 is_negative = _mm512_cmplt_epi64_mask(digit, ALL(0)), is_any = _mm512_test_epi64_mask(digit, digit);
    FOR(i, 5) multiple.y.at[i] = _mm512_mask_mov_epi64(multiple.y.at[i], is_negative, negated.at[i]);
    if (is_turned) multiple.x = times(multiple.x, of_words(root));
    P next = added(*sum, multiple, is_plain);
    choose(sum, is_any & ~*is_empty, &next);
    choose(sum, is_any & *is_empty, &multiple);
    *is_empty &= ~is_any;
}

// `fixed` has x and y of 1 to 512 times the generator G. The rows of `in`: 4 for the x of a point R, then whether its y
// is odd, then for each of four numbers 2 with its size, and then 4 with whether they are negative. The sum is
// (a + b L) G + (c + d L) R, where L turns x by the root above. `out` gets its x, y and z as X/Z^2 and Y/Z^3. If z is 0,
// this says nothing: there is no such R, or the sum came upon two points with the same x. Returns false, and does
// nothing, on a processor without the instructions.
IFMA static __attribute__((noinline)) void recover_eight(const uint64_t fixed[FIXED][8], const uint64_t in[17][8], uint64_t out[12][8]) {
    V words[4];
    FOR(i, 4) words[i] = _mm512_loadu_si512(in[i]);
    F x = of_words(words), one = {{ALL(1), ALL(0), ALL(0), ALL(0), ALL(0)}}, seven = {{ALL(7), ALL(0), ALL(0), ALL(0), ALL(0)}};
    F square = plus(times(times(x, x), x), seven);
    // The power (p + 1) / 4, whose bits are 223 ones, 0, 22 ones, 0000, 11 and 00.
    F two = then(square, 1, square), three = then(two, 1, square), six = then(three, 3, three), nine = then(six, 3, three);
    F of_11 = then(nine, 2, two), of_22 = then(of_11, 11, of_11), of_44 = then(of_22, 22, of_22), of_88 = then(of_44, 44, of_44);
    F of_220 = then(then(of_88, 88, of_88), 44, of_44), of_223 = then(of_220, 3, three);
    F y = reduced(then(then(then(of_223, 23, of_22), 6, two), 2, one));
    F rest = reduced(minus(times(y, y), square, 2));
    V any = rest.at[0];
    FOR(i, 5) any = _mm512_or_si512(any, rest.at[i]);
    __mmask8 is_wrong = _mm512_test_epi64_mask(any, any);
    F none = {{ALL(0), ALL(0), ALL(0), ALL(0), ALL(0)}}, negated = minus(none, y, 1);
    __mmask8 is_other = _mm512_test_epi64_mask(_mm512_xor_si512(y.at[0], _mm512_loadu_si512(in[4])), ALL(1));
    FOR(i, 5) y.at[i] = _mm512_mask_mov_epi64(y.at[i], is_other, negated.at[i]);

    P own[OWN];
    own[0] = (P){x, y, one};
    for (int n = 2; n <= OWN; n++) own[n - 1] = n % 2 ? added(own[n - 2], own[0], true) : doubled(own[n / 2 - 1]);

    int64_t places[4][PLACES][8];
    FOR(i, 4) digits(in + 5 + 2 * i, in[13 + i], i < 2 ? 10 : 5, places[i]);
    P sum = own[0];
    __mmask8 is_empty = 0xff;
    const V lanes = _mm512_set_epi64(7, 6, 5, 4, 3, 2, 1, 0);
    for (int at = PLACES - 1; at >= 0; at--) {
        if (at < PLACES - 1) FOR(i, 5) sum = doubled(sum);
        FOR(i, 4) {
            bool is_fixed = i < 2;
            if (is_fixed && at % 2) continue;
            V digit = _mm512_loadu_si512(places[i][is_fixed ? at / 2 : at]);
            // The first multiple stands in for that of the digit 0, which isn't used.
            V index = _mm512_sub_epi64(_mm512_max_epi64(_mm512_abs_epi64(digit), ALL(1)), ALL(1));
            P multiple = {one, one, one};
            if (is_fixed) {
                V word[8];
                index = _mm512_slli_epi64(index, 3);
                FOR(j, 8) word[j] = _mm512_i64gather_epi64(index, &fixed[0][j], 8);
                multiple.x = of_words(word), multiple.y = of_words(word + 4);
            } else {
                index = _mm512_add_epi64(_mm512_mul_epu32(index, ALL(sizeof(P) / 8)), lanes);
                FOR(j, 15) ((V *)&multiple)[j] = _mm512_i64gather_epi64(index, (const long long *)&((V *)own)[j], 8);
            }
            add_digit(&sum, &is_empty, multiple, digit, i % 2, is_fixed);
        }
    }
    FOR(i, 5) sum.z.at[i] = _mm512_maskz_mov_epi64((__mmask8)~(is_wrong | is_empty), sum.z.at[i]);
    to_words(sum.x, out), to_words(sum.y, out + 4), to_words(sum.z, out + 8);
}

// Apart from the rest, as the compiler may use the instructions anywhere in a function that may have them.
bool n42_recover_eight(const uint64_t fixed[FIXED][8], const uint64_t in[17][8], uint64_t out[12][8]) {
    __builtin_cpu_init();
    if (!__builtin_cpu_supports("avx512f") || !__builtin_cpu_supports("avx512ifma")) return false;
    recover_eight(fixed, in, out);
    return true;
}
#else
#include <stdbool.h>
#include <stdint.h>
bool n42_recover_eight(const uint64_t fixed[512][8], const uint64_t in[17][8], uint64_t out[12][8]) {
    (void)fixed, (void)in, (void)out;
    return false;
}
#endif
