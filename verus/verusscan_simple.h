#ifndef VERUSSCAN_SIMPLE_H
#define VERUSSCAN_SIMPLE_H

#include "../miner_simple.h"

#define MAX_THREADS 32

#ifdef __cplusplus
extern "C" {
#endif

extern int scanhash_verus(int thr_id, struct work *work, uint32_t max_nonce, unsigned long *hashes_done);
extern void free_verushash(int thr_id);

#ifdef __cplusplus
}
#endif

#endif
