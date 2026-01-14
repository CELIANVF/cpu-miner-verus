#ifndef STRATUM_H
#define STRATUM_H

#include <stdint.h>
#include <stdbool.h>
#include <curl/curl.h>
#include <jansson.h>
#include <pthread.h>
#include "miner_simple.h"

#define RBUFSIZE 2048
#define RECVSIZE (RBUFSIZE - 4)
#define CURL_ERROR_SIZE 256
#define USER_AGENT "cpu-miner-verus/1.0"

struct stratum_job {
	char *job_id;
	unsigned char prevhash[32];
	size_t coinbase_size;
	unsigned char *coinbase;
	unsigned char *xnonce2;
	int merkle_count;
	unsigned char **merkle;
	unsigned char version[4];
	unsigned char nbits[4];
	unsigned char ntime[4];
	unsigned char extra[64]; // For target storage
	bool clean;
	unsigned char nreward[2];
	uint32_t height;
	uint32_t shares_count;
	double diff;
	unsigned char solution[1344];
};

struct stratum_ctx {
	char *url;
	CURL *curl;
	char *curl_url;
	char curl_err_str[CURL_ERROR_SIZE];
	curl_socket_t sock;
	size_t sockbuf_size;
	char *sockbuf;
	double next_diff;
	double sharediff;
	char *session_id;
	size_t xnonce1_size;
	unsigned char *xnonce1;
	size_t xnonce2_size;
	struct stratum_job job;
	struct timeval tv_submit;
	uint32_t answer_msec;
	int pooln;
	time_t tm_connected;
	int rpc2;
	int is_equihash;
	int srvtime_diff;
	time_t last_share_submit;
	time_t last_share_response;
	int pending_shares;
	// Statistics tracking
	uint64_t accepted_shares;
	uint64_t rejected_shares;
	double last_hashrate;

	// Store last submission info for auto-retry on specific pool errors
	char *last_submit_json;           // duplicated JSON of last submission
	char last_nonce_pool[64];         // hex string of nonce submitted (pool nonce)
	char last_nonce_hdr[128];         // hex string of header-derived nonce (fallback)
	int last_submit_retries;          // number of retries for last submission
};

extern struct stratum_ctx stratum;
extern pthread_mutex_t stratum_sock_lock;
extern pthread_mutex_t stratum_work_lock;

// Stratum functions
bool stratum_connect(struct stratum_ctx *sctx, const char *url);
void stratum_disconnect(struct stratum_ctx *sctx);
void stratum_free_job(struct stratum_ctx *sctx);
bool stratum_subscribe(struct stratum_ctx *sctx);
bool stratum_authorize(struct stratum_ctx *sctx, const char *user, const char *pass);
bool stratum_send_line(struct stratum_ctx *sctx, char *s);
char *stratum_recv_line(struct stratum_ctx *sctx);
bool stratum_socket_full(struct stratum_ctx *sctx, int timeout);
bool stratum_handle_method(struct stratum_ctx *sctx, const char *s);
bool stratum_handle_response(struct stratum_ctx *sctx, char *buf);
bool equi_stratum_notify(struct stratum_ctx *sctx, json_t *params);
bool equi_stratum_set_target(struct stratum_ctx *sctx, json_t *params);
bool equi_stratum_submit(struct stratum_ctx *sctx, struct work *work, const char *user);
bool equi_stratum_show_message(struct stratum_ctx *sctx, json_t *id, json_t *params);
void equi_work_set_target(struct work* work, double diff);
double target_to_diff_verus(uint32_t target);

// Utility functions
bool hex2bin(void *output, const char *hexstr, size_t len);
char *bin2hex(const unsigned char *in, size_t len);
void cbin2hex(char *out, const char *in, size_t len);
bool get_work_from_stratum(struct work *work);

#endif
