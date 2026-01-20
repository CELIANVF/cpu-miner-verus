// Simplified wrapper for verusscan that removes dependencies on full miner.h
// Don't include the header here to avoid linkage conflicts
#include "../miner_simple.h"
#define MAX_THREADS 32
#include "verus_clhash.h"
#include "../uint256.h"
#ifdef __EMSCRIPTEN__
// WASM: Use portable version only
#include "haraka_portable.h"
#else
#include "haraka.h"
#include "haraka_portable.h"
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <assert.h>
#include <algorithm>
#include <sys/time.h>
#ifdef __EMSCRIPTEN__
#include <wasm_simd128.h>
#else
#include <immintrin.h>
#endif

#define VERUS_KEY_SIZE 8832
#define VERUS_KEY_SIZE128 552
#define EQNONCE_OFFSET 30
#define NONCE_OFT EQNONCE_OFFSET

static bool init[MAX_THREADS] = { 0 };
static __thread uint32_t throughput = 0;
extern struct work_restart *work_restart;
// Debug flag from main program
extern bool opt_debug;

#ifndef htobe32
#define htobe32(x) swab32(x)
#endif

// Full 256-bit hash-to-target comparison
// Returns true if hash < target (valid share)
static bool fulltest(const uint32_t *hash, const uint32_t *target) {
	for (int i = 0; i < 8; i++) {
		if (hash[i] > target[i]) {
			return false;  // hash is greater than target - invalid
		}
		if (hash[i] < target[i]) {
			return true;   // hash is less than target - valid
		}
		// if equal, continue to next word
	}
	return true;  // hash == target is valid
}

// Simple target ratio calculation
static void simple_store_hash_target_ratio(uint32_t* hash, uint32_t* target, struct work* work, int nonce) {
	if (nonce >= MAX_NONCES) return;

	/*
	 * Compute the share ratio using the full 256-bit values rather than
	 * only the top 64 bits. Using only the top 64 bits can severely
	 * overestimate the share difficulty and cause pools to reject shares
	 * as "low difficulty" despite the miner thinking they're valid.
	 */

	// Convert hash and target (uint32_t[8]) into big-endian byte vectors
	unsigned char hbytes[32];
	unsigned char tbytes[32];
	for (int i = 0; i < 8; i++) {
		hbytes[i*4 + 0] = (unsigned char)((hash[i] >> 24) & 0xff);
		hbytes[i*4 + 1] = (unsigned char)((hash[i] >> 16) & 0xff);
		hbytes[i*4 + 2] = (unsigned char)((hash[i] >> 8) & 0xff);
		hbytes[i*4 + 3] = (unsigned char)(hash[i] & 0xff);
		tbytes[i*4 + 0] = (unsigned char)((target[i] >> 24) & 0xff);
		tbytes[i*4 + 1] = (unsigned char)((target[i] >> 16) & 0xff);
		tbytes[i*4 + 2] = (unsigned char)((target[i] >> 8) & 0xff);
		tbytes[i*4 + 3] = (unsigned char)(target[i] & 0xff);
	}

	// Build uint256 values from the byte vectors (little-endian expected by uint256)
	std::vector<unsigned char> hv(hbytes, hbytes + 32);
	std::vector<unsigned char> tv(tbytes, tbytes + 32);
	std::reverse(hv.begin(), hv.end());
	std::reverse(tv.begin(), tv.end());
	uint256 hu(hv);
	uint256 tu(tv);

	double hval = hu.getdouble();
	double tval = tu.getdouble();

	if (hval > 0.0) {
		work->shareratio[nonce] = tval / hval;
		work->sharediff[nonce] = work->targetdiff * work->shareratio[nonce];

		if (opt_debug) {
			// Print useful debug info to correlate miner's computed diff with pool rejection
			printf("DEBUG: share index=%d nonce=0x%08x sharediff=%.6f (tval=%.6f hval=%.6f)\n",
				nonce, work->nonces[nonce], work->sharediff[nonce], tval, hval);
			printf("DEBUG: target words (msw->lsw): %08x %08x %08x %08x %08x %08x %08x %08x\n",
				target[7], target[6], target[5], target[4], target[3], target[2], target[1], target[0]);
			printf("DEBUG: hash   words (msw->lsw): %08x %08x %08x %08x %08x %08x %08x %08x\n",
				hash[7], hash[6], hash[5], hash[4], hash[3], hash[2], hash[1], hash[0]);
		}
	}
}

extern "C" inline void GenNewCLKey(unsigned char *seedBytes32, u128 *keyback)
{
	int n256blks = VERUS_KEY_SIZE >> 5;
	int nbytesExtra = VERUS_KEY_SIZE & 0x1f;
	unsigned char *pkey = (unsigned char*)keyback;
	unsigned char *psrc = seedBytes32;
	for (int i = 0; i < n256blks; i++)
	{
		haraka256(pkey, psrc);
		psrc = pkey;
		pkey += 32;
	}
	if (nbytesExtra)
	{
		unsigned char buf[32];
		haraka256(buf, psrc);
		memcpy(pkey, buf, nbytesExtra);
	}
}

extern "C" inline void FixKey(uint32_t *fixrand, uint32_t *fixrandex, u128 *keyback,
	u128 * g_prand, u128 *g_prandex)
{
	for (int i = 31; i > -1; i--)
	{
		keyback[fixrandex[i]] = g_prandex[i];
		keyback[fixrand[i]] = g_prand[i];
	}
}

extern "C" inline void VerusHashHalf(void *result2, unsigned char *data, int len)
{
	alignas(32) unsigned char buf1[64] = { 0 }, buf2[64];
	unsigned char *curBuf = buf1, *result = buf2;
	int curPos = 0;
	std::fill(buf1, buf1 + sizeof(buf1), 0);

	unsigned char *tmp;
	load_constants();

	for (int pos = 0; pos < len; )
	{
		int room = 32 - curPos;
		if (len - pos >= room)
		{
			memcpy(curBuf + 32 + curPos, data + pos, room);
			haraka512(result, curBuf);
			tmp = curBuf;
			curBuf = result;
			result = tmp;
			pos += room;
			curPos = 0;
		}
		else
		{
			memcpy(curBuf + 32 + curPos, data + pos, len - pos);
			curPos += len - pos;
			pos = len;
		}
	}

	memcpy(curBuf + 47, curBuf, 16);
	memcpy(curBuf + 63, curBuf, 1);
	memcpy(result2, curBuf, 64);
}

extern "C" void inline Verus2hash(unsigned char *hash, unsigned char *curBuf, unsigned char *nonce,
	u128  * __restrict data_key, uint8_t *gpu_init, uint32_t *fixrand, uint32_t *fixrandex, u128 *g_prand,
	u128 *g_prandex, int version)
{
#ifdef __EMSCRIPTEN__
	// WASM-compatible version using scalar operations
	unsigned char ch = curBuf[0];
	// Manual shuffle equivalent to _mm_shuffle_epi8
	unsigned char fill1[16];
	unsigned char *src = curBuf;
	for (int i = 0; i < 16; i++) {
		fill1[i] = src[(i + 1) % 16];
	}
	memcpy(&curBuf[32 + 16], fill1, 16);
	curBuf[32 + 15] = ch;
	uint64_t intermediate;
	memcpy(curBuf + 32, nonce, 15);

	intermediate = verusclhashv2_2(data_key, curBuf, 511, fixrand, fixrandex, g_prand, g_prandex);
	// Manual shuffle for fill2 - emulates shuf2 = {1,2,3,4,5,6,7,0,1,2,3,4,5,6,7,0}
	// This rotates each 8-byte half left by 1 byte
	unsigned char fill2[16];
	unsigned char *intermediate_bytes = (unsigned char *)&intermediate;
	// First 8 bytes: rotate left by 1
	for (int i = 0; i < 7; i++) {
		fill2[i] = intermediate_bytes[i + 1];
	}
	fill2[7] = intermediate_bytes[0];
	// Second 8 bytes: same rotation pattern
	for (int i = 0; i < 7; i++) {
		fill2[8 + i] = intermediate_bytes[i + 1];
	}
	fill2[15] = intermediate_bytes[0];
	memcpy(&curBuf[32 + 16], fill2, 16);
	curBuf[32 + 15] = intermediate_bytes[0];
	intermediate &= 511;
	haraka512_port_keyed(hash, curBuf, data_key + intermediate);
	FixKey(fixrand, fixrandex, data_key, g_prand, g_prandex);
#else
	static const __m128i shuf1 = _mm_setr_epi8(1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 0);
	const __m128i fill1 = _mm_shuffle_epi8(_mm_load_si128((u128 *)curBuf), shuf1);
	static const __m128i shuf2 = _mm_setr_epi8(1, 2, 3, 4, 5, 6, 7, 0, 1, 2, 3, 4, 5, 6, 7, 0);
	unsigned char ch = curBuf[0];
	_mm_store_si128((u128 *)(&curBuf[32 + 16]), fill1);
	curBuf[32 + 15] = ch;
	uint64_t intermediate;
	memcpy(curBuf + 32, nonce, 15);

	intermediate = verusclhashv2_2(data_key, curBuf, 511, fixrand, fixrandex, g_prand, g_prandex);
	__m128i fill2 = _mm_shuffle_epi8(_mm_loadl_epi64((u128 *)&intermediate), shuf2);
	_mm_store_si128((u128 *)(&curBuf[32 + 16]), fill2);
	curBuf[32 + 15] = *((unsigned char *)&intermediate);
	intermediate &= 511;
	haraka512_keyed(hash, curBuf, data_key + intermediate);
	FixKey(fixrand, fixrandex, data_key, g_prand, g_prandex);
#endif
}

// Static buffer for data_key to avoid malloc/free on every call
// This is thread-local in native builds, but WASM is single-threaded so static is fine
static u128 *g_data_key = NULL;
static const size_t DATA_KEY_SIZE = VERUS_KEY_SIZE + 1024;

extern "C" int scanhash_verus(int thr_id, struct work *work, uint32_t max_nonce, unsigned long *hashes_done)
{
	uint32_t *pdata = work->data;
	uint32_t *ptarget = work->target;
	uint8_t blockhash_half[64] = { 0 };
	uint8_t gpuinit = 0;
	struct timeval tv_start, tv_end;
	
	// Reuse static buffer instead of malloc/free every call
	if (!g_data_key) {
		g_data_key = (u128*)malloc(DATA_KEY_SIZE);
		if (!g_data_key) return 0; // Allocation failed
	}
	u128 *data_key = g_data_key;
	u128 *data_key_prand = data_key + VERUS_KEY_SIZE128;
	u128 *data_key_prandex = data_key + VERUS_KEY_SIZE128 + 32;

	// Start from the nonce in pdata - caller manages thread-specific ranges
	uint32_t nonce_buf = pdata[EQNONCE_OFFSET];
	uint32_t start_nonce = nonce_buf;  // Remember starting nonce for hash count
	uint32_t fixrand[32];
	uint32_t fixrandex[32];

	unsigned char block_41970[3] = { 0xfd, 0x40, 0x05};
	uint8_t  full_data[140 + 3 + 1344] = { 0 };
	uint8_t* sol_data = &full_data[140];

	memcpy(full_data, pdata, 140);
	memcpy(sol_data, block_41970, 3);
	memcpy(sol_data + 3, work->solution, 1344);
	uint8_t version = work->solution[0];
	uint8_t nonceSpace[15] = {0};

	if (version >= 7 && work->solution[5] > 0) {
		memset(full_data + 4, 0, 96);
		memset(full_data + 4 + 32 + 32 + 32 + 4, 0, 4);
		memset(full_data + 4 + 32 + 32 + 32 + 4 + 4, 0, 32);
		memset(sol_data + 3 + 8, 0, 64);
		memcpy(nonceSpace, &pdata[EQNONCE_OFFSET - 3], 7);
		memcpy(nonceSpace + 7, &pdata[EQNONCE_OFFSET + 2], 4);
	}

	uint32_t  vhash[8] = { 0 };
	VerusHashHalf(blockhash_half, (unsigned char*)full_data, 1487);
	GenNewCLKey((unsigned char*)blockhash_half, data_key);

	gettimeofday(&tv_start, NULL);
	throughput = 1;
	const uint32_t Htarg = ptarget[7];

	do {
		*hashes_done = (nonce_buf - start_nonce) + throughput;  // Count of hashes, not raw nonce
		((uint32_t *)(&nonceSpace[11]))[0] = nonce_buf;
		Verus2hash((unsigned char *)vhash, (unsigned char *)blockhash_half, nonceSpace, data_key, 
				&gpuinit, fixrand, fixrandex, data_key_prand, data_key_prandex, version);

		// CRITICAL FIX: Use full 256-bit comparison instead of just checking highest word
		bool htarg_pass = (vhash[7] <= Htarg);
		bool full_pass = fulltest(vhash, ptarget);
		
		// Debug logging disabled for performance - uncomment for debugging
		// #define VERUS_DEBUG_HASHES
		#ifdef VERUS_DEBUG_HASHES
		if (nonce_buf == 0) {
			printf("HASH_CHECK nonce=%08x: ", nonce_buf);
			printf("%08x %08x %08x %08x %08x %08x %08x %08x\n",
			       vhash[7], vhash[6], vhash[5], vhash[4], vhash[3], vhash[2], vhash[1], vhash[0]);
		}
		if (nonce_buf < 10 || (htarg_pass && !full_pass)) {
			printf("DEBUG nonce=%08x: vhash[7]=%08x Htarg=%08x htarg_pass=%d full_pass=%d\n",
			       nonce_buf, vhash[7], Htarg, htarg_pass, full_pass);
		}
		#endif
		
		if (htarg_pass && full_pass) {
			#ifdef VERUS_DEBUG_HASHES
			printf("✓✓✓ SHARE FOUND! nonce=%08x vhash[7]=%08x (target[7]=%08x)\n", 
			       nonce_buf, vhash[7], ptarget[7]);
			printf("  Full hash: %08x %08x %08x %08x %08x %08x %08x %08x\n",
			       vhash[7], vhash[6], vhash[5], vhash[4], vhash[3], vhash[2], vhash[1], vhash[0]);
			#endif
			work->valid_nonces++;
			// CRITICAL FIX: DO NOT copy zeroed full_data back to work->data!
			// full_data has been zeroed for hashing (version >= 7), but work->data
			// must keep the ORIGINAL values for ntime and other fields.
			// Working miners (ccminer, cpu-miner) do NOT do this copy.
			// memcpy(work->data, full_data, 140);  // ← REMOVED!
			int nonce = work->valid_nonces - 1;
			work->nonces[nonce] = nonce_buf;
			pdata[EQNONCE_OFFSET] = nonce_buf;  // Update the nonce in pdata
			
			memcpy(work->extra, sol_data, 1347);
			memcpy(work->extra + 1332, nonceSpace, 15);
			simple_store_hash_target_ratio(vhash, work->target, work, nonce);
			
			// CRITICAL FIX: Advance nonce immediately before exiting to prevent
			// finding the same share again on next scan iteration
			nonce_buf += 100000; // Skip far ahead immediately
			if (nonce_buf >= max_nonce) {
				nonce_buf = max_nonce - 1; // Prevent overflow
			}
			goto out;
		}

		if ((uint64_t)throughput + (uint64_t)nonce_buf >= (uint64_t)max_nonce) {
			break;
		}
        nonce_buf += throughput;
    } while (work_restart == NULL || !work_restart[thr_id].restart);

out:
	gettimeofday(&tv_end, NULL);
	// Move to next nonce for next call
	// nonce_buf has already been advanced by 100000 if a share was found (see line above goto out)
	// If no share was found, advance by 1
	if (work->valid_nonces == 0) {
		// No share found - continue from next nonce
		pdata[NONCE_OFT] = nonce_buf + 1;
	} else {
		// Share found - nonce_buf was already advanced by 100000 before goto out
		// Just ensure it's within bounds
		if (nonce_buf >= max_nonce) {
			// Would overflow - set to max safe value
			pdata[NONCE_OFT] = max_nonce - 1;
		} else {
			pdata[NONCE_OFT] = nonce_buf;
		}
	}
	// Note: data_key is now a static buffer (g_data_key), don't free it here
	return work->valid_nonces;
}

extern "C" void free_verushash(int thr_id)
{
	if (!init[thr_id])
		return;
	init[thr_id] = false;
	
	// Free the static data_key buffer
	if (g_data_key) {
		free(g_data_key);
		g_data_key = NULL;
	}
}
