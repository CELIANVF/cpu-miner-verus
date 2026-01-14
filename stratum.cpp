// Full Stratum Protocol Implementation from ccminer (util.cpp and equi/equi-stratum.cpp)
// Adapted for CPU-only miner - uses full ccminer stratum code, not simplified
#include "stratum.h"
#include "miner_simple.h"
#define EQNONCE_OFFSET 30
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/tcp.h>
#include <errno.h>
#include <time.h>
#include <math.h>
#include <sys/select.h>
#include <stdarg.h>
#include <ctype.h>

// JSON loading macro (from ccminer)
#define JSON_LOADS(str, err_ptr) json_loads((str), 0, (err_ptr))

// Logging levels (from ccminer)
#ifndef LOG_ERR
#define LOG_ERR     3
#define LOG_WARNING 4
#define LOG_NOTICE  5
#define LOG_INFO    6
#define LOG_DEBUG   7
#define LOG_BLUE    0x10
#define LOG_RAW     0x99
#endif

// Color codes (from ccminer)
#define CL_N    "\x1B[0m"
#define CL_RED  "\x1B[31m"
#define CL_GRN  "\x1B[32m"
#define CL_YLW  "\x1B[33m"
#define CL_BLU  "\x1B[34m"
#define CL_MAG  "\x1B[35m"
#define CL_CYN  "\x1B[36m"
#define CL_WHT  "\x1B[37m"
#define CL_GRY  "\x1B[90m"

// Global options (stubs for GPU-specific code)
extern bool opt_debug;
extern bool opt_protocol;
extern int opt_timeout;
extern bool opt_extranonce;
extern bool opt_quiet;
extern volatile time_t g_work_time;

// Function to signal CPU threads to restart work when new job arrives
extern void signal_work_restart(void);

// Stub functions for GPU-specific code
static void restart_threads(void) {
	// CPU-only: signal all CPU threads to restart work
	signal_work_restart();
}

static void get_currentalgo(char *algo, size_t len) {
	strncpy(algo, "verus", len);
	algo[len-1] = '\0';
}

// Simple applog function (from ccminer util.cpp)
void applog(int prio, const char *fmt, ...) {
	va_list ap;
	va_start(ap, fmt);
	
	const char* color = "";
	const time_t now = time(NULL);
	char *f;
	int len;
	struct tm tm;
	
	localtime_r(&now, &tm);
	
	switch (prio) {
		case LOG_ERR:     color = CL_RED; break;
		case LOG_WARNING: color = CL_YLW; break;
		case LOG_NOTICE:  color = CL_WHT; break;
		case LOG_INFO:    color = ""; break;
		case LOG_DEBUG:   color = CL_GRY; break;
		case LOG_BLUE:
			prio = LOG_NOTICE;
			color = CL_CYN;
			break;
	}
	
	if (prio == LOG_DEBUG && !opt_debug) {
		va_end(ap);
		return;
	}
	
	len = 40 + (int) strlen(fmt) + 2;
	f = (char*) alloca(len);
	sprintf(f, "[%d-%02d-%02d %02d:%02d:%02d]%s %s%s\n",
		tm.tm_year + 1900,
		tm.tm_mon + 1,
		tm.tm_mday,
		tm.tm_hour,
		tm.tm_min,
		tm.tm_sec,
		color,
		fmt,
		CL_N
	);
	if (prio == LOG_RAW) {
		sprintf(f, "%s%s\n", fmt, CL_N);
	}
	
	vfprintf(stdout, f, ap);
	fflush(stdout);
	
	va_end(ap);
}

// Global stratum context
struct stratum_ctx stratum = {0};
pthread_mutex_t stratum_sock_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t stratum_work_lock = PTHREAD_MUTEX_INITIALIZER;

// Socket helper functions
static bool socket_blocks(void) {
	return errno == EAGAIN || errno == EWOULDBLOCK || errno == EINPROGRESS;
}

static bool send_line(curl_socket_t sock, char *s) {
	ssize_t len, sent = 0;
	
	len = (ssize_t)strlen(s);
	s[len++] = '\n';

	while (len > 0) {
		struct timeval timeout = {0, 0};
		ssize_t n;
		fd_set wd;

		FD_ZERO(&wd);
		FD_SET(sock, &wd);
		if (select((int)sock + 1, NULL, &wd, NULL, &timeout) < 1)
			return false;
		n = send(sock, s + sent, len, 0);
		if (n < 0) {
			if (!socket_blocks())
				return false;
			n = 0;
		}
		sent += n;
		len -= n;
	}

	return true;
}

static bool socket_full(curl_socket_t sock, int timeout) {
	struct timeval tv;
	fd_set rd;
	FD_ZERO(&rd);
	FD_SET(sock, &rd);
	tv.tv_sec = timeout;
	tv.tv_usec = 0;
	return select((int)sock + 1, &rd, NULL, NULL, &tv) > 0;
}

bool stratum_socket_full(struct stratum_ctx *sctx, int timeout) {
	if (!sctx->sockbuf) return false;
	return strlen(sctx->sockbuf) || socket_full(sctx->sock, timeout);
}

// Utility functions
bool hex2bin(void *output, const char *hexstr, size_t len) {
	unsigned char *p = (unsigned char *) output;
	char hex_byte[4];
	char *ep;

	hex_byte[2] = '\0';

	while (*hexstr && len) {
		if (!hexstr[1]) {
			applog(LOG_ERR, "hex2bin str truncated");
			return false;
		}
		hex_byte[0] = hexstr[0];
		hex_byte[1] = hexstr[1];
		*p = (unsigned char) strtol(hex_byte, &ep, 16);
		if (*ep) {
			applog(LOG_ERR, "hex2bin failed on '%s'", hex_byte);
			return false;
		}
		p++;
		hexstr += 2;
		len--;
	}

	return (len == 0 && *hexstr == 0) ? true : false;
}

char *bin2hex(const unsigned char *in, size_t len) {
	char *s = (char*)malloc((len * 2) + 1);
	if (!s) return NULL;
	cbin2hex(s, (const char *)in, len);
	return s;
}

void cbin2hex(char *out, const char *in, size_t len) {
	unsigned int i;
	for (i = 0; i < len; i++)
		sprintf(out + (i * 2), "%02x", (uint8_t)in[i]);
}

static inline uint32_t le32dec(const void *pp) {
	const uint8_t *p = (uint8_t const *)pp;
	return ((uint32_t)(p[0]) + ((uint32_t)(p[1]) << 8) +
		((uint32_t)(p[2]) << 16) + ((uint32_t)(p[3]) << 24));
}

static inline uint32_t be32dec(const void *pp) {
	const uint8_t *p = (uint8_t const *)pp;
	return ((uint32_t)(p[3]) + ((uint32_t)(p[2]) << 8) +
		((uint32_t)(p[1]) << 16) + ((uint32_t)(p[0]) << 24));
}

static inline void le32enc(void *pp, uint32_t x) {
	uint8_t *p = (uint8_t *)pp;
	p[0] = x & 0xff;
	p[1] = (x >> 8) & 0xff;
	p[2] = (x >> 16) & 0xff;
	p[3] = (x >> 24) & 0xff;
}

#if LIBCURL_VERSION_NUM >= 0x071101
static curl_socket_t opensocket_grab_cb(void *clientp, curlsocktype purpose,
	struct curl_sockaddr *addr) {
	curl_socket_t *sock = (curl_socket_t *)clientp;
	*sock = socket(addr->family, addr->socktype, addr->protocol);
	return *sock;
}
#endif

bool stratum_connect(struct stratum_ctx *sctx, const char *url) {
	CURL *curl;
	int rc;

	pthread_mutex_lock(&stratum_sock_lock);
	if (sctx->curl)
		curl_easy_cleanup(sctx->curl);
	sctx->curl = curl_easy_init();
	if (!sctx->curl) {
		pthread_mutex_unlock(&stratum_sock_lock);
		return false;
	}
	curl = sctx->curl;
	if (!sctx->sockbuf) {
		sctx->sockbuf = (char*)calloc(RBUFSIZE, 1);
		sctx->sockbuf_size = RBUFSIZE;
	}
	sctx->sockbuf[0] = '\0';
	
	// Initialize timeout tracking
	sctx->last_share_submit = 0;
	sctx->last_share_response = time(NULL);
	sctx->pending_shares = 0;
	// Initialize statistics tracking
	sctx->accepted_shares = 0;
	sctx->rejected_shares = 0;
	sctx->last_hashrate = 0.0;
	
	pthread_mutex_unlock(&stratum_sock_lock);

	if (url != sctx->url) {
		free(sctx->url);
		sctx->url = strdup(url);
	}
	free(sctx->curl_url);
	// Convert stratum+tcp:// to http:// for curl
	const char *proto = strstr(url, "://");
	if (proto && !strncasecmp(url, "stratum+tcp", 11)) {
		sctx->curl_url = (char*)malloc(strlen(url)+1);
		sprintf(sctx->curl_url, "http%s", proto);
	} else {
		sctx->curl_url = strdup(url);
	}

	curl_easy_setopt(curl, CURLOPT_URL, sctx->curl_url);
	curl_easy_setopt(curl, CURLOPT_FRESH_CONNECT, 1);
	curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT, opt_timeout);
	curl_easy_setopt(curl, CURLOPT_ERRORBUFFER, sctx->curl_err_str);
	curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1);
	curl_easy_setopt(curl, CURLOPT_TCP_NODELAY, 1);
	if (opt_protocol)
		applog(LOG_DEBUG, "Connecting to %s", sctx->curl_url);
#if LIBCURL_VERSION_NUM >= 0x071101
	curl_easy_setopt(curl, CURLOPT_OPENSOCKETFUNCTION, opensocket_grab_cb);
	curl_easy_setopt(curl, CURLOPT_OPENSOCKETDATA, &sctx->sock);
#endif
	curl_easy_setopt(curl, CURLOPT_CONNECT_ONLY, 1);

	rc = curl_easy_perform(curl);
	if (rc) {
		const char *curl_err = curl_easy_strerror((CURLcode)rc);
		if (!curl_err || opt_debug)
			applog(LOG_ERR, "CURL error: %s", curl_err ? curl_err : sctx->curl_err_str);
		curl_easy_cleanup(curl);
		sctx->curl = NULL;
		pthread_mutex_unlock(&stratum_sock_lock);
		return false;
	}

#if LIBCURL_VERSION_NUM < 0x071101
	curl_easy_getinfo(curl, CURLINFO_LASTSOCKET, (long *)&sctx->sock);
#endif

	pthread_mutex_unlock(&stratum_sock_lock);
	return true;
}

void stratum_free_job(struct stratum_ctx *sctx)
{
	pthread_mutex_lock(&stratum_work_lock);
	if (sctx->job.job_id) {
		free(sctx->job.job_id);
		sctx->job.job_id = NULL;
	}
	if (sctx->job.merkle_count) {
		for (int i = 0; i < sctx->job.merkle_count; i++) {
			free(sctx->job.merkle[i]);
			sctx->job.merkle[i] = NULL;
		}
		free(sctx->job.merkle);
		sctx->job.merkle = NULL;
		sctx->job.merkle_count = 0;
	}
	free(sctx->job.coinbase);
	sctx->job.coinbase = NULL;
	memset(&(sctx->job.job_id), 0, sizeof(struct stratum_job));
	pthread_mutex_unlock(&stratum_work_lock);
}

void stratum_disconnect(struct stratum_ctx *sctx) {
	pthread_mutex_lock(&stratum_sock_lock);
	if (sctx->curl) {
		curl_easy_cleanup(sctx->curl);
		sctx->curl = NULL;
		if (sctx->sockbuf)
			sctx->sockbuf[0] = '\0';
	}
	if (sctx->job.job_id) {
		stratum_free_job(sctx);
	}
	pthread_mutex_unlock(&stratum_sock_lock);
}

static const char *get_stratum_session_id(json_t *val)
{
	json_t *arr_val;
	int i, n;

	arr_val = json_array_get(val, 0);
	if (!arr_val || !json_is_array(arr_val))
		return NULL;
	n = (int) json_array_size(arr_val);
	for (i = 0; i < n; i++) {
		const char *notify;
		json_t *arr = json_array_get(arr_val, i);
		if (!arr || !json_is_array(arr))
			break;
		notify = json_string_value(json_array_get(arr, 0));
		if (!notify)
			continue;
		if (!strcasecmp(notify, "mining.notify"))
			return json_string_value(json_array_get(arr, 1));
	}
	return NULL;
}

static bool stratum_parse_extranonce(struct stratum_ctx *sctx, json_t *params, int pndx) {
	const char* xnonce1;
	int xn2_size;

	xnonce1 = json_string_value(json_array_get(params, pndx));
	if (!xnonce1) {
		applog(LOG_ERR, "Failed to get extranonce1");
		goto out;
	}
	xn2_size = (int) json_integer_value(json_array_get(params, pndx+1));
	if (!xn2_size) {
		char algo[64] = { 0 };
		get_currentalgo(algo, sizeof(algo));
		if (strcmp(algo, "verus") == 0) {
			int xn1_size = (int)strlen(xnonce1) / 2;
			xn2_size = 32 - xn1_size;
			if (xn1_size < 3 || xn1_size > 12) {
				applog(LOG_ERR, "Unsupported extranonce size of %d (12 maxi)", xn1_size);
				goto out;
			}
			goto skip_n2;
		} else {
			applog(LOG_ERR, "Failed to get extranonce2_size");
			goto out;
		}
	}
	if (xn2_size < 2 || xn2_size > 16) {
		// For Verus, allow larger xn2_size
		char algo[64] = { 0 };
		get_currentalgo(algo, sizeof(algo));
		if (strcmp(algo, "verus") == 0 && xn2_size <= 32) {
			// Allow up to 32 for Verus
		} else {
			applog(LOG_ERR, "Failed to get valid n2size in parse_extranonce (%d)", xn2_size);
			goto out;
		}
	}
skip_n2:
	pthread_mutex_lock(&stratum_work_lock);
	if (sctx->xnonce1)
		free(sctx->xnonce1);
	sctx->xnonce1_size = strlen(xnonce1) / 2;
	sctx->xnonce1 = (unsigned char*) calloc(1, sctx->xnonce1_size);
	if (!sctx->xnonce1) {
		applog(LOG_ERR, "Failed to alloc xnonce1");
		pthread_mutex_unlock(&stratum_work_lock);
		goto out;
	}
	hex2bin(sctx->xnonce1, xnonce1, sctx->xnonce1_size);
	sctx->xnonce2_size = xn2_size;
	pthread_mutex_unlock(&stratum_work_lock);

	if (pndx == 0 && opt_debug) /* pool dynamic change */
		applog(LOG_DEBUG, "Stratum set nonce %s with extranonce2 size=%d",
			xnonce1, xn2_size);

	return true;
out:
	return false;
}

bool stratum_subscribe(struct stratum_ctx *sctx) {
	char *s, *sret = NULL;
	const char *sid;
	json_t *val = NULL, *res_val, *err_val;
	json_error_t err;
	bool ret = false, retry = false;

	if (sctx->rpc2) return true;

start:
	s = (char*)malloc(128 + (sctx->session_id ? strlen(sctx->session_id) : 0));
	if (retry)
		sprintf(s, "{\"id\": 1, \"method\": \"mining.subscribe\", \"params\": []}");
	else if (sctx->session_id)
		sprintf(s, "{\"id\": 1, \"method\": \"mining.subscribe\", \"params\": [\"" USER_AGENT "\", \"%s\"]}", sctx->session_id);
	else
		sprintf(s, "{\"id\": 1, \"method\": \"mining.subscribe\", \"params\": [\"" USER_AGENT "\"]}");

	if (!stratum_send_line(sctx, s))
		goto out;

	if (!socket_full(sctx->sock, 10)) {
		applog(LOG_ERR, "stratum_subscribe timed out");
		goto out;
	}

	sret = stratum_recv_line(sctx);
	if (!sret)
		goto out;

	val = JSON_LOADS(sret, &err);
	free(sret);
	if (!val) {
		applog(LOG_ERR, "JSON decode failed(%d): %s", err.line, err.text);
		goto out;
	}

	if (json_integer_value(json_object_get(val, "id")) != 1) {
		applog(LOG_WARNING, "Stratum subscribe answer id is not correct!");
	}

	res_val = json_object_get(val, "result");
	err_val = json_object_get(val, "error");

	if (!res_val || json_is_null(res_val) ||
	    (err_val && !json_is_null(err_val))) {
		free(s);
		if (err_val)
			s = json_dumps(err_val, JSON_INDENT(3));
		else
			s = strdup("(unknown reason)");
		applog(LOG_ERR, "JSON-RPC call failed: %s", s);
		free(s);
		goto out;
	}

	// sid is param 1, extranonce params are 2 and 3
	if (!stratum_parse_extranonce(sctx, res_val, 1)) {
		applog(LOG_ERR, "stratum_subscribe: failed to parse extranonce");
		goto out;
	}

	ret = true;

	// session id (optional)
	sid = get_stratum_session_id(res_val);
	if (opt_debug && sid)
		applog(LOG_DEBUG, "Stratum session id: %s", sid);

	pthread_mutex_lock(&stratum_work_lock);
	if (sctx->session_id)
		free(sctx->session_id);
	sctx->session_id = sid ? strdup(sid) : NULL;
	sctx->next_diff = 1.0;
	pthread_mutex_unlock(&stratum_work_lock);

out:
	free(s);
	if (val)
		json_decref(val);

	if (!ret) {
		if (sret && !retry) {
			retry = true;
			goto start;
		}
	}

	return ret;
}

bool stratum_authorize(struct stratum_ctx *sctx, const char *user, const char *pass) {
	json_t *val = NULL, *res_val, *err_val;
	char *s, *sret;
	json_error_t err;
	bool ret = false;

	s = (char*)malloc(80 + strlen(user) + strlen(pass));
	sprintf(s, "{\"id\": 2, \"method\": \"mining.authorize\", \"params\": [\"%s\", \"%s\"]}",
	        user, pass);

	if (!stratum_send_line(sctx, s))
		goto out;

	while (1) {
		sret = stratum_recv_line(sctx);
		if (!sret)
			goto out;
		if (!stratum_handle_method(sctx, sret))
			break;
		free(sret);
	}

	val = JSON_LOADS(sret, &err);
	free(sret);
	if (!val) {
		applog(LOG_ERR, "JSON decode failed(%d): %s", err.line, err.text);
		goto out;
	}

	if (json_integer_value(json_object_get(val, "id")) != 2) {
		applog(LOG_WARNING, "Stratum authorize answer id is not correct!");
	}
	res_val = json_object_get(val, "result");
	err_val = json_object_get(val, "error");

	if (!res_val || json_is_false(res_val) ||
	    (err_val && !json_is_null(err_val)))  {
		if (err_val && json_is_array(err_val)) {
			const char* reason = json_string_value(json_array_get(err_val, 1));
			applog(LOG_ERR, "Stratum authentication failed (%s)", reason);
		}
		else applog(LOG_ERR, "Stratum authentication failed");
		goto out;
	}

	sctx->tm_connected = time(NULL);
	ret = true;

	if (!opt_extranonce)
		goto out;

	// subscribe to extranonce (optional)
	sprintf(s, "{\"id\": 3, \"method\": \"mining.extranonce.subscribe\", \"params\": []}");

	if (!stratum_send_line(sctx, s))
		goto out;

	// reduced timeout to handle pools ignoring this method without answer
	if (!socket_full(sctx->sock, 1)) {
		if (opt_debug)
			applog(LOG_DEBUG, "stratum extranonce subscribe timed out");
		goto out;
	}

	sret = stratum_recv_line(sctx);
	if (sret) {
		json_t *extra = JSON_LOADS(sret, &err);
		if (!extra) {
			applog(LOG_WARNING, "JSON decode failed(%d): %s", err.line, err.text);
		} else {
			if (json_integer_value(json_object_get(extra, "id")) != 3) {
				// we receive a standard method if extranonce is ignored
				if (!stratum_handle_method(sctx, sret))
					applog(LOG_WARNING, "Stratum extranonce answer id was not correct!");
			} else {
				res_val = json_object_get(extra, "result");
				if (opt_debug && (!res_val || json_is_false(res_val)))
					applog(LOG_DEBUG, "extranonce subscribe not supported");
			}
			json_decref(extra);
		}
		free(sret);
	}

out:
	free(s);
	if (val)
		json_decref(val);

	return ret;
}

bool stratum_send_line(struct stratum_ctx *sctx, char *s) {
	bool ret = false;

	if (opt_protocol)
		applog(LOG_DEBUG, "> %s", s);

	pthread_mutex_lock(&stratum_sock_lock);
	ret = send_line(sctx->sock, s);
	pthread_mutex_unlock(&stratum_sock_lock);

	return ret;
}

static void stratum_buffer_append(struct stratum_ctx *sctx, const char *s) {
	size_t old, snew;
	old = strlen(sctx->sockbuf);
	snew = old + strlen(s) + 1;
	if (snew >= sctx->sockbuf_size) {
		sctx->sockbuf_size = snew + (RBUFSIZE - (snew % RBUFSIZE));
		sctx->sockbuf = (char*)realloc(sctx->sockbuf, sctx->sockbuf_size);
	}
	strcpy(sctx->sockbuf + old, s);
}

char *stratum_recv_line(struct stratum_ctx *sctx) {
	ssize_t len, buflen;
	char *tok, *sret = NULL;
	int timeout = opt_timeout;

	if (!sctx->sockbuf)
		return NULL;

	if (!strstr(sctx->sockbuf, "\n")) {
		bool ret = true;
		time_t rstart = time(NULL);
		if (!socket_full(sctx->sock, timeout)) {
			applog(LOG_ERR, "stratum_recv_line timed out");
			goto out;
		}
		do {
			char s[RBUFSIZE];
			ssize_t n;
			memset(s, 0, RBUFSIZE);
			n = recv(sctx->sock, s, RECVSIZE, 0);
			if (!n) {
				ret = false;
				break;
			}
			if (n < 0) {
				if (!socket_blocks() || !socket_full(sctx->sock, 1)) {
					ret = false;
					break;
				}
			} else
				stratum_buffer_append(sctx, s);
		} while (time(NULL) - rstart < timeout && !strstr(sctx->sockbuf, "\n"));

		if (!ret) {
			if (opt_debug) applog(LOG_ERR, "stratum_recv_line failed");
			goto out;
		}
	}

	buflen = (ssize_t)strlen(sctx->sockbuf);
	tok = strtok(sctx->sockbuf, "\n");
	if (!tok) {
		applog(LOG_ERR, "stratum_recv_line failed to parse a newline-terminated string");
		goto out;
	}
	sret = strdup(tok);
	len = (ssize_t)strlen(sret);

	if (buflen > len + 1)
		memmove(sctx->sockbuf, sctx->sockbuf + len + 1, buflen - len + 1);
	else
		sctx->sockbuf[0] = '\0';

out:
	if (sret && opt_protocol)
		applog(LOG_DEBUG, "< %s", sret);
	return sret;
}

// getblocheight function removed - not used in equihash/verus stratum path

static bool stratum_set_difficulty(struct stratum_ctx *sctx, json_t *params)
{
	double diff;

	diff = json_number_value(json_array_get(params, 0));
	if (diff <= 0.0)
		return false;

	pthread_mutex_lock(&stratum_work_lock);
	sctx->next_diff = diff;
	pthread_mutex_unlock(&stratum_work_lock);

	return true;
}

static bool stratum_reconnect(struct stratum_ctx *sctx, json_t *params)
{
	json_t *port_val;
	const char *host;
	int port;

	host = json_string_value(json_array_get(params, 0));
	port_val = json_array_get(params, 1);
	if (json_is_string(port_val))
		port = atoi(json_string_value(port_val));
	else
		port = (int) json_integer_value(port_val);
	if (!host || !port)
		return false;
	
	free(sctx->url);
	sctx->url = (char*)malloc(32 + strlen(host));
	sprintf(sctx->url, "stratum+tcp://%s:%d", host, port);

	applog(LOG_NOTICE, "Server requested reconnection to %s", sctx->url);

	stratum_disconnect(sctx);

	return true;
}

static bool stratum_pong(struct stratum_ctx *sctx, json_t *id)
{
	char buf[64];
	bool ret = false;

	if (!id || json_is_null(id))
		return ret;

	sprintf(buf, "{\"id\":%d,\"result\":\"pong\",\"error\":null}",
		(int) json_integer_value(id));
	ret = stratum_send_line(sctx, buf);

	return ret;
}

static bool stratum_get_algo(struct stratum_ctx *sctx, json_t *id, json_t *params)
{
	char algo[64] = { 0 };
	char *s;
	json_t *val;
	bool ret = true;

	if (!id || json_is_null(id))
		return false;

	get_currentalgo(algo, sizeof(algo));

	val = json_object();
	json_object_set(val, "id", id);
	json_object_set_new(val, "error", json_null());
	json_object_set_new(val, "result", json_string(algo));

	s = json_dumps(val, 0);
	ret = stratum_send_line(sctx, s);
	json_decref(val);
	free(s);

	return ret;
}

static bool stratum_get_version(struct stratum_ctx *sctx, json_t *id, json_t *params)
{
	char *s;
	json_t *val;
	bool ret = true;

	if (!id || json_is_null(id))
		return false;

	val = json_object();
	json_object_set(val, "id", id);
	json_object_set_new(val, "result", json_string(USER_AGENT));
	if (ret) json_object_set_new(val, "error", json_null());

	s = json_dumps(val, 0);
	ret = stratum_send_line(sctx, s);

	json_decref(val);
	free(s);

	return ret;
}

static bool stratum_show_message(struct stratum_ctx *sctx, json_t *id, json_t *params)
{
	char *s;
	json_t *val;
	bool ret;

	if (sctx->is_equihash)
		return equi_stratum_show_message(sctx, id, params);

	val = json_array_get(params, 0);
	if (val)
		applog(LOG_NOTICE, "MESSAGE FROM SERVER: %s", json_string_value(val));
	
	if (!id || json_is_null(id))
		return true;

	val = json_object();
	json_object_set(val, "id", id);
	json_object_set_new(val, "error", json_null());
	json_object_set_new(val, "result", json_true());
	s = json_dumps(val, 0);
	ret = stratum_send_line(sctx, s);
	json_decref(val);
	free(s);

	return ret;
}

static bool json_object_set_error(json_t *result, int code, const char *msg)
{
	json_t *val = json_object();
	json_object_set_new(val, "code", json_integer(code));
	json_object_set_new(val, "message", json_string(msg));
	return json_object_set_new(result, "error", val) != -1;
}

static bool stratum_unknown_method(struct stratum_ctx *sctx, json_t *id)
{
	char *s;
	json_t *val;
	bool ret = false;

	if (!id || json_is_null(id))
		return ret;

	val = json_object();
	json_object_set(val, "id", id);
	json_object_set_new(val, "result", json_false());
	json_object_set_error(val, 38, "unknown method"); // ENOSYS

	s = json_dumps(val, 0);
	ret = stratum_send_line(sctx, s);
	json_decref(val);
	free(s);

	return ret;
}

bool stratum_handle_method(struct stratum_ctx *sctx, const char *s) {
	json_t *val, *id, *params;
	json_error_t err;
	const char *method;
	bool ret = false;

	val = JSON_LOADS(s, &err);
	if (!val) {
		applog(LOG_ERR, "JSON decode failed(%d): %s", err.line, err.text);
		goto out;
	}

	method = json_string_value(json_object_get(val, "method"));
	if (!method)
		goto out;
	id = json_object_get(val, "id");
	params = json_object_get(val, "params");

	if (!strcasecmp(method, "mining.notify")) {
		ret = equi_stratum_notify(sctx, params);
		// restart_threads() is now called inside equi_stratum_notify() 
		// only when job_id changes or clean flag is set
		goto out;
	}
	if (!strcasecmp(method, "mining.ping")) { // cgminer 4.7.1+
		if (opt_debug) applog(LOG_DEBUG, "Pool ping");
		ret = stratum_pong(sctx, id);
		goto out;
	}
	if (!strcasecmp(method, "mining.set_difficulty")) {
		ret = stratum_set_difficulty(sctx, params);
		goto out;
	}
	if (!strcasecmp(method, "mining.set_target")) {
		sctx->is_equihash = true;
		ret = equi_stratum_set_target(sctx, params);
		goto out;
	}
	if (!strcasecmp(method, "mining.set_extranonce")) {
		ret = stratum_parse_extranonce(sctx, params, 0);
		goto out;
	}
	if (!strcasecmp(method, "client.reconnect")) {
		ret = stratum_reconnect(sctx, params);
		goto out;
	}
	if (!strcasecmp(method, "client.get_algo")) { // ccminer only yet!
		if (!opt_quiet) applog(LOG_NOTICE, "Pool asked your algo parameter");
		ret = stratum_get_algo(sctx, id, params);
		goto out;
	}
	if (!strcasecmp(method, "client.get_version")) { // common
		ret = stratum_get_version(sctx, id, params);
		goto out;
	}
	if (!strcasecmp(method, "client.show_message")) { // common
		ret = stratum_show_message(sctx, id, params);
		goto out;
	}
	

	if (!ret) {
		// don't fail = disconnect stratum on unknown (and optional?) methods
		if (opt_debug) applog(LOG_WARNING, "unknown stratum method %s!", method);
		ret = stratum_unknown_method(sctx, id);
	}

out:
	if (val)
		json_decref(val);

	return ret;
}

// Verus/Equihash specific functions
double target_to_diff_verus(uint32_t target) {
	const unsigned exponent_diff = 8 * (0x20 - ((target >> 24) & 0xFF));
	const double significand = target & 0xFFFFFF;
	return ldexp(0x0f0f0f / significand, exponent_diff);
}

bool equi_stratum_set_target(struct stratum_ctx *sctx, json_t *params) {
	uint8_t target_bin[32], target_be[32];
	const char *target_hex = json_string_value(json_array_get(params, 0));
	if (!target_hex || strlen(target_hex) == 0)
		return false;

	hex2bin(target_bin, target_hex, 32);
	memset(target_be, 0x00, 32);

	uint8_t *bits_start = NULL;
	int filled = 0;
	for (int i = 0; i < 32; i++) {
		if (filled == 8) break;
		target_be[31 - i] = target_bin[i];
		if (target_bin[i]) {
			filled++;
			if (bits_start == NULL)
				bits_start = &target_bin[i];
		}
	}

	int padding = &target_bin[31] - bits_start;
	uint32_t target_bits;
	uint8_t exponent = ((padding * 8 + 1) + 7) / 8;

	memcpy(&target_bits, &target_be[exponent - 3], 3);
	target_bits |= (exponent << 24);

	memcpy(sctx->job.extra, target_be, 32);

	pthread_mutex_lock(&stratum_work_lock);
	sctx->next_diff = target_to_diff_verus(target_bits);
	pthread_mutex_unlock(&stratum_work_lock);

	return true;
}

bool equi_stratum_show_message(struct stratum_ctx *sctx, json_t *id, json_t *params)
{
	char *s;
	json_t *val;
	bool ret;

	val = json_array_get(params, 0);
	if (val) {
		const char* data = json_string_value(val);
		if (data && strlen(data)) {
			char symbol[32] = { 0 };
			uint32_t height = 0;
			int ss = sscanf(data, "equihash %s block %u", symbol, &height);
			if (height && ss > 1) sctx->job.height = height;
		}
	}

	if (!id || json_is_null(id))
		return true;

	val = json_object();
	json_object_set(val, "id", id);
	json_object_set_new(val, "error", json_null());
	json_object_set_new(val, "result", json_true());
	s = json_dumps(val, 0);
	ret = stratum_send_line(sctx, s);
	json_decref(val);
	free(s);

	return ret;
}

bool equi_stratum_notify(struct stratum_ctx *sctx, json_t *params) {
	const char *job_id, *version, *prevhash, *coinb1, *coinb2, *nbits, *stime, *solution = NULL;
	size_t coinb1_size, coinb2_size;
	bool clean, ret = false;
	bool needs_restart = false; // Declare at function scope
	bool job_id_changed = false; // Declare at function scope
	int ntime, p = 0;

	job_id = json_string_value(json_array_get(params, p++));
	version = json_string_value(json_array_get(params, p++));
	prevhash = json_string_value(json_array_get(params, p++));
	coinb1 = json_string_value(json_array_get(params, p++)); //merkle
	coinb2 = json_string_value(json_array_get(params, p++)); //blank (reserved)
	stime = json_string_value(json_array_get(params, p++));
	nbits = json_string_value(json_array_get(params, p++));
	clean = json_is_true(json_array_get(params, p)); p++;
	solution = json_string_value(json_array_get(params, p++));

	if (!job_id || !prevhash || !coinb1 || !coinb2 || !version || !nbits || !stime ||
	    strlen(prevhash) != 64 || strlen(version) != 8 ||
	    strlen(coinb1) != 64 || strlen(coinb2) != 64 ||
	    strlen(nbits) != 8 || strlen(stime) != 8) {
		applog(LOG_ERR, "Stratum notify: invalid parameters");
		goto out;
	}
	hex2bin(sctx->job.solution, solution, 1344);
	/* store stratum server time diff */
	hex2bin((unsigned char *)&ntime, stime, 4);
	ntime = ntime - (int) time(0);
	if (ntime > sctx->srvtime_diff) {
		sctx->srvtime_diff = ntime;
		if (opt_protocol && ntime > 20)
			applog(LOG_DEBUG, "stratum time is at least %ds in the future", ntime);
	}

	pthread_mutex_lock(&stratum_work_lock);
	hex2bin(sctx->job.version, version, 4);
	hex2bin(sctx->job.prevhash, prevhash, 32);

	coinb1_size = strlen(coinb1) / 2;
	coinb2_size = strlen(coinb2) / 2;
	sctx->job.coinbase_size = coinb1_size + coinb2_size + // merkle + reserved
		sctx->xnonce1_size + sctx->xnonce2_size; // extranonce and...

	sctx->job.coinbase = (unsigned char*) realloc(sctx->job.coinbase, sctx->job.coinbase_size);
	hex2bin(sctx->job.coinbase, coinb1, coinb1_size);
	hex2bin(sctx->job.coinbase + coinb1_size, coinb2, coinb2_size);

	sctx->job.xnonce2 = sctx->job.coinbase + coinb1_size + coinb2_size + sctx->xnonce1_size;
	if (!sctx->job.job_id || strcmp(sctx->job.job_id, job_id))
		memset(sctx->job.xnonce2, 0, sctx->xnonce2_size);
	memcpy(sctx->job.coinbase + coinb1_size + coinb2_size, sctx->xnonce1, sctx->xnonce1_size);

	for (int i = 0; i < sctx->job.merkle_count; i++)
		free(sctx->job.merkle[i]);
	free(sctx->job.merkle);
	sctx->job.merkle = NULL;
	sctx->job.merkle_count = 0;

	// Check if job_id changed or clean flag before updating (while holding lock)
	job_id_changed = (!sctx->job.job_id || strcmp(sctx->job.job_id, job_id) != 0);
	// Only restart when clean flag is set (new block found) - this matches ccminer's behavior
	// When job_id changes without clean flag, threads will pick up new work on next iteration
	// without interrupting their current scan, improving performance
	needs_restart = clean; // Only restart on clean flag (new block)
	
	free(sctx->job.job_id);
	sctx->job.job_id = strdup(job_id);

	hex2bin(sctx->job.nbits, nbits, 4);
	hex2bin(sctx->job.ntime, stime, 4);
	sctx->job.clean = clean;

	sctx->job.diff = sctx->next_diff;
	pthread_mutex_unlock(&stratum_work_lock);

	// Signal restart only if clean flag is set (new block) or this is a truly new job
	// This reduces excessive restarts when pool sends frequent notifications with same job_id
	if (needs_restart) {
		signal_work_restart();
	}

	ret = true;

out:
	return ret;
}

void equi_work_set_target(struct work* work, double diff) {
	work->targetdiff = diff;
	// Target is set from stratum
}

bool get_work_from_stratum(struct work *work) {
	struct stratum_ctx *sctx = &stratum;
	int i;

	if (!sctx->job.job_id) {
		return false;
	}

	pthread_mutex_lock(&stratum_work_lock);

	snprintf(work->job_id, sizeof(work->job_id), "%07x %s",
		be32dec(sctx->job.ntime) & 0xfffffff, sctx->job.job_id);

	/* Increment extranonce2 */
	for (i = 0; i < (int)sctx->xnonce2_size && !++sctx->job.xnonce2[i]; i++);

	/* Assemble block header for Equihash/Verus */
	memset(work->data, 0, sizeof(work->data));
	work->data[0] = le32dec(sctx->job.version);
	for (i = 0; i < 8; i++)
		work->data[1 + i] = le32dec((uint32_t *)sctx->job.prevhash + i);

	memcpy(&work->data[9], sctx->job.coinbase, 32+32); // merkle [9..16] + reserved
	work->data[25] = le32dec(sctx->job.ntime);
	work->data[26] = le32dec(sctx->job.nbits);
	memcpy(&work->solution, sctx->job.solution, 1344);
	memcpy(&work->data[27], sctx->xnonce1, sctx->xnonce1_size & 0x1F);
	work->data[35] = 0x80;

	work->height = sctx->job.height;
	work->targetdiff = sctx->job.diff;

	// For Verus/Equihash, the target is provided by the pool via mining.set_target
	// and stored in sctx->job.extra. Copy it directly to work->target.
	// The target is set when mining.set_target is received (is_equihash flag is set)
	if (sctx->is_equihash) {
		// Pool has provided a target via mining.set_target - use it
		memcpy(work->target, sctx->job.extra, 32);
	} else {
		// No target set yet - WAIT for mining.set_target from pool
		// DO NOT mine with a calculated target as it will be incorrect
		// Verus/Equihash requires the exact target from the pool
		// Setting target to all zeros prevents mining until pool sends mining.set_target
		memset(work->target, 0, sizeof(work->target));
		
		if (opt_debug) {
			applog(LOG_DEBUG, "Waiting for mining.set_target from pool (diff=%.3f)", sctx->job.diff);
		}
	}
	
	equi_work_set_target(work, sctx->job.diff);

	pthread_mutex_unlock(&stratum_work_lock);

	return true;
}

bool equi_stratum_submit(struct stratum_ctx *sctx, struct work *work, const char *user) {
	char s[20*1024];
	char timehex[16] = {0};
	char *jobid, *noncestr, *solhex;
	int idnonce = work->valid_nonces - 1;

	// Use the first valid nonce
	if (idnonce < 0) return false;
	
	// Check if stratum connection is still valid
	if (!sctx->curl || !sctx->sock) {
		if (opt_debug) applog(LOG_DEBUG, "Stratum connection not available for share submission");
		return false;
	}

	// For Verus, when we copy full_data back to work->data, the coinbase is already there
	// But we need to reconstruct work->data[27] onwards with: extranonce1 + extranonce2 + nonce_buf
	// The coinbase in work->data[9] contains: coinb1 (32 bytes) + coinb2 (32 bytes) + extranonce1 + extranonce2
	// So extranonce2 is embedded in the coinbase at work->data[9], after coinb1 + coinb2 + extranonce1
	
	// First, restore extranonce1 at work->data[27]
	memcpy(&work->data[27], sctx->xnonce1, sctx->xnonce1_size & 0x1F);
	
	// Extract extranonce2 from the coinbase in work->data[9]
	// work->data[9] is at byte offset 9*4 = 36
	// coinb1 = 32 bytes, coinb2 = 32 bytes, so extranonce2 starts at byte 36 + 64 + xnonce1_size
	// Use byte pointers to handle alignment
	unsigned char *coinbase_start = (unsigned char*)(&work->data[9]);
	unsigned char *extranonce2_src = coinbase_start + 64 + sctx->xnonce1_size; // coinb1 + coinb2 + extranonce1
	unsigned char *extranonce2_dst = (unsigned char*)(&work->data[27]) + sctx->xnonce1_size;
	memcpy(extranonce2_dst, extranonce2_src, sctx->xnonce2_size);
	
	// Set the nonce_buf at work->data[30]
	work->data[EQNONCE_OFFSET] = work->nonces[idnonce];
	
	// For Verus the pool nonce (nonceSpace, 15 bytes) is copied into work->extra by the scanner at offset 1332.
	// Use that explicit 15-byte pool nonce as the nonce parameter (this avoids taking unrelated header bytes).
	unsigned char *pool_nonce = work->extra + 1332;
	size_t pool_nonce_len = 15;
	noncestr = bin2hex(pool_nonce, pool_nonce_len);

	// Also compute the original header-derived nonce (extranonce2 + nonce_buf) for comparison/fallback
	unsigned char *nonce_hdr = (unsigned char*)(&work->data[27]);
	size_t nonce_hdr_len = 32 - sctx->xnonce1_size;
	char *noncestr_hdr = bin2hex(&nonce_hdr[sctx->xnonce1_size], nonce_hdr_len);

	solhex = (char*)calloc(1, 1344*2 + 64);
	if (!solhex || !noncestr) {
		if (solhex) free(solhex);
		if (noncestr) free(noncestr);
		return false;
	}
	// solhex contains the full solution hex including the appended nonceSpace at the end
	cbin2hex(solhex, (const char*)work->extra, 1347);

	char* solHexRestore = (char*)calloc(129, 1);
	cbin2hex(solHexRestore, (const char*)&work->solution[8], 64);
	memcpy(&solhex[6+16], solHexRestore, 128);

	// Initialize jobid and timehex before logging
	if (work->job_id && work->job_id[0]) {
		jobid = (strlen(work->job_id) > 8) ? work->job_id + 8 : work->job_id;
	} else {
		jobid = sctx->job.job_id ? sctx->job.job_id : (char*)"";
	}
	// Swap bytes for time and format
	uint32_t time_val = work->data[25];
	time_val = ((time_val & 0x000000FF) << 24) | ((time_val & 0x0000FF00) << 8) |
	           ((time_val & 0x00FF0000) >> 8) | ((time_val & 0xFF000000) >> 24);
	sprintf(timehex, "%08x", time_val);

	// Debug: log the assembled submission components (short/partial solhex) when debug is enabled
	if (opt_debug) {
		applog(LOG_DEBUG, "Stratum job_id='%s' (len=%d) work.job_id='%s' (len=%d)",
			sctx->job.job_id ? sctx->job.job_id : "(null)", sctx->job.job_id ? (int)strlen(sctx->job.job_id) : 0,
			work->job_id, (int)strlen(work->job_id));

		applog(LOG_DEBUG, "Submitting share: user=%s jobid=%s time=%s nonce_pool=%s nonce_hdr=%s solhex_prefix=%.48s",
			user, jobid, timehex, noncestr, noncestr_hdr ? noncestr_hdr : "(null)", solhex);

		/* Extra detailed debug for nonce verification */
		applog(LOG_DEBUG, "Pool nonce (hex, len=%zu): %s", pool_nonce_len, noncestr);
		if (noncestr_hdr) applog(LOG_DEBUG, "Header-derived nonce (hex, len=%zu): %s", nonce_hdr_len, noncestr_hdr);
		applog(LOG_DEBUG, "Solhex (prefix 256): %.256s", solhex);
	}

	snprintf(s, sizeof(s), "{\"method\":\"mining.submit\",\"params\":"
		"[\"%s\",\"%s\",\"%s\",\"%s\",\"%s\"], \"id\":%u}",
		user, jobid, timehex, noncestr, solhex,
		sctx->job.shares_count + 10);

	if (opt_debug) applog(LOG_DEBUG, "Prepared submit JSON: %s", s);

	free(solHexRestore);
	free(solhex);

	gettimeofday(&sctx->tv_submit, NULL);

	// Store last submission info for possible retry on certain errors
	if (sctx->last_submit_json) {
		free(sctx->last_submit_json);
		sctx->last_submit_json = NULL;
	}
	// Duplicate the JSON we will send so we can retry with a modified nonce if needed
	sctx->last_submit_json = strdup(s);
	if (opt_debug && sctx->last_submit_json) applog(LOG_DEBUG, "Stored last_submit_json: %s", sctx->last_submit_json);
	/* Store nonces into sctx BEFORE freeing the local strings so retry can use them */
	if (noncestr) {
		strncpy(sctx->last_nonce_pool, noncestr, sizeof(sctx->last_nonce_pool)-1);
		sctx->last_nonce_pool[sizeof(sctx->last_nonce_pool)-1] = '\0';
		free(noncestr);
		noncestr = NULL;
	}
	if (noncestr_hdr) {
		strncpy(sctx->last_nonce_hdr, noncestr_hdr, sizeof(sctx->last_nonce_hdr)-1);
		sctx->last_nonce_hdr[sizeof(sctx->last_nonce_hdr)-1] = '\0';
		free(noncestr_hdr);
		noncestr_hdr = NULL;
	}
	sctx->last_submit_retries = 0;

	if (!stratum_send_line(sctx, s)) {
		if (opt_debug) applog(LOG_ERR, "%s stratum_send_line failed - connection may be closed", __func__);
		return false;
	}

	sctx->sharediff = work->sharediff[idnonce];
	sctx->job.shares_count++;
	
	// Track share submission for timeout detection
	sctx->last_share_submit = time(NULL);
	sctx->pending_shares++;

	return true;
}

// Handle pool response to share submission
bool stratum_handle_response(struct stratum_ctx *sctx, char *buf) {
	json_t *val, *err_val, *res_val, *id_val;
	json_error_t err;
	int num = 0;
	double sharediff = sctx->sharediff;
	bool ret = false;
	bool accepted = false;
	const char *reason = NULL;

	val = JSON_LOADS(buf, &err);
	if (!val) {
		if (opt_debug) applog(LOG_DEBUG, "JSON decode failed(%d): %s", err.line, err.text);
		goto out;
	}

	res_val = json_object_get(val, "result");
	err_val = json_object_get(val, "error");
	id_val = json_object_get(val, "id");

	if (!id_val || json_is_null(id_val))
		goto out;

	// Check if this is a share submission response (id >= 10)
	num = (int) json_integer_value(id_val);
	if (num < 10)
		goto out; // Not a share submission response

	// Check if share was accepted
	accepted = json_is_true(res_val);
	if (err_val && !json_is_null(err_val)) {
		reason = json_string_value(json_array_get(err_val, 1));
	}

	if (accepted) {
		sctx->accepted_shares++;
		uint64_t total = sctx->accepted_shares + sctx->rejected_shares;
		char rate_str[32] = "";
		
		// Format hashrate if available
		if (sctx->last_hashrate > 0) {
			if (sctx->last_hashrate < 1000) {
				sprintf(rate_str, ", %.2f H/s", sctx->last_hashrate);
			} else if (sctx->last_hashrate < 1000000) {
				sprintf(rate_str, ", %.2f kH/s", sctx->last_hashrate / 1000);
			} else {
				sprintf(rate_str, ", %.2f MH/s", sctx->last_hashrate / 1000000);
			}
		}
		
		applog(LOG_NOTICE, "accepted: %llu/%llu (diff %.3f)%s yes!",
			(unsigned long long)sctx->accepted_shares,
			(unsigned long long)total,
			sharediff, rate_str);
	} else {
		sctx->rejected_shares++;
		uint64_t total = sctx->accepted_shares + sctx->rejected_shares;
		/* Log full pool response when rejecting a share to aid debugging */
		if (opt_debug) {
			applog(LOG_DEBUG, "Pool response JSON: %s", buf);
			if (err_val && !json_is_null(err_val)) {
				applog(LOG_DEBUG, "Pool error object: %s", json_dumps(err_val, 0));
			}
			if (res_val && !json_is_null(res_val)) {
				applog(LOG_DEBUG, "Pool result object: %s", json_dumps(res_val, 0));
			}
		}
		applog(LOG_WARNING, "rejected: %llu/%llu (diff %.3f)%s%s",
			(unsigned long long)sctx->rejected_shares,
			(unsigned long long)total,
			sharediff,
			reason ? " - Reason: " : "",
			reason ? reason : "");

		/*
		 * If the pool reported that the pool nonce is missing, try a single
		 * automatic retry replacing the pool nonce parameter with the header-derived
		 * nonce (stored in sctx->last_nonce_hdr). This works around pools that
		 * require a different nonce form than the one produced from work->extra.
		 */
		if (reason && sctx->last_submit_json && sctx->last_nonce_hdr[0] != '\0' &&
			 sctx->last_submit_retries == 0 &&
			 (strstr(reason, "pool nonce missing") || strstr(reason, "nonce missing") || strstr(reason, "pool_nonce_missing"))) {
			char *p = NULL;
			char *newjson = NULL;
			size_t oldlen = strlen(sctx->last_nonce_pool);
			size_t newlen = strlen(sctx->last_nonce_hdr);
			char *found = strstr(sctx->last_submit_json, sctx->last_nonce_pool);
			if (found) {
				/* build new JSON with replacement */
				size_t prefix_len = (size_t)(found - sctx->last_submit_json);
				size_t suffix_len = strlen(sctx->last_submit_json) - prefix_len - oldlen;
				newjson = (char*)malloc(prefix_len + newlen + suffix_len + 1);
				if (newjson) {
					memcpy(newjson, sctx->last_submit_json, prefix_len);
					memcpy(newjson + prefix_len, sctx->last_nonce_hdr, newlen);
					memcpy(newjson + prefix_len + newlen, found + oldlen, suffix_len);
					newjson[prefix_len + newlen + suffix_len] = '\0';
					/* send retry */
					if (opt_debug) applog(LOG_DEBUG, "Retrying share with header-derived nonce: %s", sctx->last_nonce_hdr);
				if (opt_debug) applog(LOG_DEBUG, "Retry JSON (preview): %.512s", newjson);
					if (stratum_send_line(sctx, newjson)) {
						sctx->last_submit_retries++;
						/* update tracking as if a new submission was sent */
						sctx->last_share_submit = time(NULL);
						sctx->pending_shares++;
						applog(LOG_NOTICE, "Retrying share submission with alternate nonce (attempt %d)", sctx->last_submit_retries);
					}
					free(newjson);
				}
			}
		}
	}
	
	// Track share response received
	sctx->last_share_response = time(NULL);
	if (sctx->pending_shares > 0) {
		sctx->pending_shares--;
	}

	ret = true;
out:
	if (val)
		json_decref(val);

	return ret;
}
