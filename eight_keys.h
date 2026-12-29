#pragma once
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

enum { n42_multiples = 512 };
// x and y of 1, 2, 3 and so on times the generator, for n42_recover_keys.
void n42_generator_multiples(uint64_t out[n42_multiples][8]);

// All numbers are big-endian. The key is x and y.
struct n42_signature { unsigned char hash[32], r[32], s[32], parity, key[64]; };
// The keys of up to eight signatures at once. Returns a bit for each one that has its key now. The others are wrong,
// came upon a rare case, or the processor lacks the instructions: libsecp256k1 has to look at them.
unsigned n42_recover_keys(const uint64_t multiples[n42_multiples][8], struct n42_signature* all, unsigned count);

#ifdef __cplusplus
}
#endif
