#ifndef MINER_SIMPLE_H
#define MINER_SIMPLE_H

#include <stdint.h>
#include <stdbool.h>
#include <pthread.h>
#include <sys/time.h>

#define MAX_NONCES 4

// Simplified work structure
struct work {
	uint32_t data[48];
	uint32_t target[8];
	char job_id[128];
	uint8_t valid_nonces;
	uint32_t nonces[MAX_NONCES];
	double sharediff[MAX_NONCES];
	double shareratio[MAX_NONCES];
	double targetdiff;
	uint32_t height;
	uint32_t scanned_from;
	uint32_t scanned_to;
	uint8_t extra[1388];
	uint8_t solution[1344];
};

// Work restart structure
struct work_restart {
	volatile uint32_t restart;
	char padding[128 - sizeof(uint32_t)];
};

// Thread info
struct thr_info {
	int id;
	pthread_t pth;
};

// Verus scan function - declared in verusscan_simple.h

// Utility functions
static inline uint32_t swab32(uint32_t v) {
	return __builtin_bswap32(v);
}

static inline uint64_t swab64(uint64_t v) {
	return __builtin_bswap64(v);
}

#endif
