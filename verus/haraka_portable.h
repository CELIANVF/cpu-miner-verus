#ifndef SPX_HARAKA_H
#define SPX_HARAKA_H

#ifdef __EMSCRIPTEN__
// WASM SIMD support - use Emscripten's native SIMD types
// With -msimd128, Emscripten provides v128_t through wasm_simd128.h
#include <wasm_simd128.h>
// Define __m128i as v128_t for compatibility with existing code
// Note: v128_t is the native WASM SIMD type (128-bit vector)
typedef v128_t __m128i;
#elif defined(ARM)
#include "sse2neon/sse2neon.h"
#else
#include "immintrin.h"
#endif

#define NUMROUNDS 5

#ifdef _WIN32
typedef unsigned long long u64;
#else
typedef unsigned long u64;
#endif
typedef __m128i u128;

#ifdef __cplusplus
extern "C" {
#endif
extern void aesenc(unsigned char *s, const unsigned char *rk);
#ifdef __cplusplus
}
#endif

#define AES2_EMU(s0, s1, rci) \
  aesenc((unsigned char *)&s0, (unsigned char *)&(rc[rci])); \
  aesenc((unsigned char *)&s1, (unsigned char *)&(rc[rci + 1])); \
  aesenc((unsigned char *)&s0, (unsigned char *)&(rc[rci + 2])); \
  aesenc((unsigned char *)&s1, (unsigned char *)&(rc[rci + 3]));

typedef unsigned int uint32_t;

static inline __m128i _mm_unpacklo_epi32_emu(__m128i a, __m128i b)
{
    uint32_t result[4] __attribute__((aligned(16)));
    uint32_t *tmp1 = (uint32_t *)&a, *tmp2 = (uint32_t *)&b;
    result[0] = tmp1[0];
    result[1] = tmp2[0];
    result[2] = tmp1[1];
    result[3] = tmp2[1];
#ifdef __EMSCRIPTEN__
    return wasm_v128_load(result);
#else
    return *(__m128i *)result;
#endif
}

static inline __m128i _mm_unpackhi_epi32_emu(__m128i a, __m128i b)
{
    uint32_t result[4] __attribute__((aligned(16)));
    uint32_t *tmp1 = (uint32_t *)&a, *tmp2 = (uint32_t *)&b;
    result[0] = tmp1[2];
    result[1] = tmp2[2];
    result[2] = tmp1[3];
    result[3] = tmp2[3];
#ifdef __EMSCRIPTEN__
    return wasm_v128_load(result);
#else
    return *(__m128i *)result;
#endif
}

#define MIX2_EMU(s0, s1) \
  tmp = _mm_unpacklo_epi32_emu(s0, s1); \
  s1 = _mm_unpackhi_epi32_emu(s0, s1); \
  s0 = tmp;

/* load constants */
void load_constants_port();

/* Tweak constants with seed */
void tweak_constants(const unsigned char *pk_seed, const unsigned char *sk_seed, 
	                 unsigned long long seed_length);

/* Haraka Sponge */
void haraka_S(unsigned char *out, unsigned long long outlen,
              const unsigned char *in, unsigned long long inlen);

/* Applies the 512-bit Haraka permutation to in. */
void haraka512_perm(unsigned char *out, const unsigned char *in);

/* Implementation of Haraka-512 */
void haraka512_port(unsigned char *out, const unsigned char *in);

/* Implementation of Haraka-512 */
void haraka512_port_keyed(unsigned char *out, const unsigned char *in, const u128 *rc);

/* Applies the 512-bit Haraka permutation to in, using zero key. */
void haraka512_perm_zero(unsigned char *out, const unsigned char *in);

/* Implementation of Haraka-512, using zero key */
void haraka512_port_zero(unsigned char *out, const unsigned char *in);

/* Implementation of Haraka-256 */
void haraka256_port(unsigned char *out, const unsigned char *in);

/* Implementation of Haraka-256 using sk.seed constants */
void haraka256_sk(unsigned char *out, const unsigned char *in);

#ifdef __EMSCRIPTEN__
/* WASM aliases - map standard names to portable versions */
#define haraka256 haraka256_port
#define haraka512 haraka512_port
#define load_constants load_constants_port
#endif

#endif
