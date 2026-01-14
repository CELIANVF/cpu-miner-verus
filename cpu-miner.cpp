// Simplified CPU-only Verus Miner
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <signal.h>
#include <getopt.h>
#include <sys/time.h>
#include <time.h>
#include "miner_simple.h"
#include "verus/verusscan_simple.h"
#include "stratum.h"

// Global work_restart for verusscan
struct work_restart *work_restart = NULL;

// Global variables for stratum (from ccminer)
bool opt_debug = true; // Enabled for debugging share submissions (set to false when done)
bool opt_protocol = false;
int opt_timeout = 300; // curl timeout
bool opt_extranonce = true;
bool opt_quiet = false;
volatile time_t g_work_time = 0;

// Work staleness timeout (seconds)
#define WORK_STALE_TIMEOUT 60

// Global variables
static volatile bool g_abort = false;
int g_threads = 1; // Made non-static so verusscan can access it
static char *g_url = NULL;
static char *g_user = NULL;
static char *g_pass = NULL;
static struct work_restart *g_work_restart = NULL;
static struct work g_work;
static pthread_mutex_t g_work_lock = PTHREAD_MUTEX_INITIALIZER;
static bool g_have_stratum = false;

// Function to signal all threads to restart work (called from stratum when new job arrives)
void signal_work_restart(void) {
    if (g_work_restart) {
        for (int i = 0; i < g_threads; i++) {
            g_work_restart[i].restart = 1;
        }
    }
}

// Signal handler
void signal_handler(int sig) {
    g_abort = true;
    // Set g_have_stratum to false to prevent share submissions after shutdown
    g_have_stratum = false;
}

// Simple hashrate formatting
void format_hashrate(double hashrate, char *output) {
    if (hashrate < 1000) {
        sprintf(output, "%.2f H/s", hashrate);
    } else if (hashrate < 1000000) {
        sprintf(output, "%.2f KH/s", hashrate / 1000);
    } else if (hashrate < 1000000000) {
        sprintf(output, "%.2f MH/s", hashrate / 1000000);
    } else {
        sprintf(output, "%.2f GH/s", hashrate / 1000000000);
    }
}

// Mining thread
void *miner_thread(void *arg) {
    int thr_id = *(int*)arg;
    struct work work;
    unsigned long hashes_done = 0;
    uint32_t max_nonce = UINT32_MAX;
    struct timeval tv_start, tv_end;
    time_t last_log = 0;
    uint32_t thread_start = (UINT32_MAX / g_threads) * thr_id;
    uint32_t thread_end = (UINT32_MAX / g_threads) * (thr_id + 1);
    char last_job_id[128] = {0}; // Track last job_id to detect job changes
    uint32_t last_submitted_nonce = 0; // Track last submitted nonce to prevent duplicates
    
    printf("Thread %d started\n", thr_id);
    
    while (!g_abort) {
        uint32_t saved_nonce = work.data[30]; // Save current nonce position
        time_t now = time(NULL);
        
        // Check if work is stale (older than WORK_STALE_TIMEOUT seconds)
        bool work_is_stale = (g_have_stratum && g_work_time > 0 && 
                              (now - g_work_time) > WORK_STALE_TIMEOUT);
        
        // Get work from stratum or use test work
        pthread_mutex_lock(&g_work_lock);
        if (g_have_stratum) {
            // Check if current stratum job_id changed (pool sent new job)
            bool job_id_changed = false;
            if (stratum.job.job_id && work.data[0] != 0) {
                // Extract job_id from work.job_id (format: "XXXXXXX job_id_string")
                char *work_job_id_part = work.job_id;
                if (strlen(work.job_id) > 8) {
                    work_job_id_part = work.job_id + 8; // Skip first 8 chars (time prefix)
                }
                // Compare with current stratum job_id
                if (strcmp(work_job_id_part, stratum.job.job_id) != 0) {
                    job_id_changed = true;
                    if (!opt_quiet) {
                        printf("Thread %d: Pool sent new job, refreshing work\n", thr_id);
                    }
                }
            }
            
            // Force refresh if work is stale, job_id changed, or if we don't have work yet
            bool need_new_work = work_is_stale || job_id_changed || work.data[0] == 0;
            
            if (work_is_stale && !opt_quiet) {
                printf("Thread %d: Work is stale (%ld seconds old), requesting fresh work\n", 
                       thr_id, (long)(now - g_work_time));
            }
            
            if (need_new_work) {
                if (!get_work_from_stratum(&work)) {
                    pthread_mutex_unlock(&g_work_lock);
                    usleep(100000);
                    continue;
                }
                g_work_time = time(NULL);
                
                // Only reset nonce if job_id actually changed
                if (strcmp(work.job_id, last_job_id) != 0) {
                    saved_nonce = 0; // Reset nonce on new job
                    last_submitted_nonce = 0; // Reset submitted nonce tracking on new job
                    strncpy(last_job_id, work.job_id, sizeof(last_job_id) - 1);
                    last_job_id[sizeof(last_job_id) - 1] = '\0';
                }
            }
            // If work is still valid and not stale, don't get new work - keep current nonce position
        } else {
            // In test mode, only copy if this is the first iteration
            if (work.data[0] == 0) {
                memcpy(&work, &g_work, sizeof(work));
                saved_nonce = 0; // First time, start fresh
            }
            // Otherwise keep the same work and continue with saved nonce
        }
        pthread_mutex_unlock(&g_work_lock);
        
        if (work.data[0] == 0) {
            usleep(100000); // Wait 100ms if no work
            continue;
        }
        
        // Initialize or restore nonce for this thread
        if (saved_nonce == 0 || saved_nonce < thread_start || saved_nonce >= thread_end) {
            work.data[30] = thread_start;
        } else {
            work.data[30] = saved_nonce;
        }
        // scanhash_verus will update work.data[30] to the final nonce it checked
        
        gettimeofday(&tv_start, NULL);
        hashes_done = 0;
        
        // Mine - scanhash_verus will update work.data[30] to the final nonce
        int found = scanhash_verus(thr_id, &work, max_nonce, &hashes_done);
        
        // Wrap around if we've reached the end of this thread's range
        if (work.data[30] >= thread_end) {
            work.data[30] = thread_start;
        }
        
        gettimeofday(&tv_end, NULL);
        
        double elapsed = (tv_end.tv_sec - tv_start.tv_sec) + 
                       (tv_end.tv_usec - tv_start.tv_usec) / 1000000.0;
        
        if (elapsed > 0) {
            double hashrate = hashes_done / elapsed;
            time_t now = time(NULL);
            
            if (now - last_log >= 10) { // Log every 10 seconds
                char rate[32];
                format_hashrate(hashrate, rate);
                printf("Thread %d: %s\n", thr_id, rate);
                last_log = now;
            }
            
            if (found > 0) {
                uint32_t found_nonce = work.nonces[0];
                printf("Thread %d: Found share! Nonce: %08x\n", thr_id, found_nonce);
                
                // CRITICAL FIX: Don't submit if this is the same nonce we just submitted
                // This prevents duplicate submission spam
                if (found_nonce == last_submitted_nonce && strcmp(work.job_id, last_job_id) == 0) {
                    printf("Thread %d: Skipping duplicate nonce %08x\n", thr_id, found_nonce);
                    work.valid_nonces = 0;
                    // Force nonce advancement
                    work.data[30] += 100000;
                    if (work.data[30] >= thread_end) {
                        work.data[30] = thread_start;
                    }
                    continue; // Skip submission, go to next iteration
                }
                
                // CRITICAL FIX: Don't submit shares from stale work to avoid "job not found" rejections
                // Check if work is stale (by time) OR from an old job (job_id mismatch)
                time_t now_check = time(NULL);
                bool work_stale_by_time = (g_have_stratum && g_work_time > 0 && 
                                           (now_check - g_work_time) > WORK_STALE_TIMEOUT);
                
                // Check if work job_id matches current stratum job_id (pool may have sent new job)
                bool work_stale_by_job_id = false;
                if (g_have_stratum) {
                    pthread_mutex_lock(&g_work_lock);
                    // Extract job_id from work.job_id (format: "XXXXXXX job_id_string")
                    char *work_job_id_part = work.job_id;
                    if (strlen(work.job_id) > 8) {
                        work_job_id_part = work.job_id + 8; // Skip first 8 chars (time prefix)
                    }
                    // Compare with current stratum job_id
                    if (stratum.job.job_id && strcmp(work_job_id_part, stratum.job.job_id) != 0) {
                        work_stale_by_job_id = true;
                    }
                    pthread_mutex_unlock(&g_work_lock);
                }
                
                if (work_stale_by_time || work_stale_by_job_id) {
                    if (work_stale_by_time) {
                        printf("Thread %d: Skipping share submission - work is stale (%ld seconds old)\n", 
                               thr_id, (long)(now_check - g_work_time));
                    } else {
                        // Don't print message if we're about to refresh - avoid spam
                        // The "Pool sent new job, refreshing work" message will show at start of next iteration
                    }
                    work.valid_nonces = 0;
                    // Invalidate work immediately so next iteration gets fresh work
                    work.data[0] = 0;
                    continue; // Skip submission, get fresh work on next iteration
                }
                
                // Submit share to pool
                if (g_have_stratum && g_user) {
                    // Store hashrate for statistics display (approximate total = thread_rate * threads)
                    if (elapsed > 0) {
                        double thread_hashrate = hashes_done / elapsed;
                        extern struct stratum_ctx stratum;
                        // Approximate total hashrate (thread hashrate * number of threads)
                        // This is an approximation; actual total would require summing all threads
                        stratum.last_hashrate = thread_hashrate * g_threads;
                    }
                    
                    if (equi_stratum_submit(&stratum, &work, g_user)) {
                        printf("Thread %d: Share submitted successfully!\n", thr_id);
                        last_submitted_nonce = found_nonce; // Track submitted nonce
                    } else {
                        printf("Thread %d: Share submission failed\n", thr_id);
                    }
                }
                // Reset valid nonces for next scan
                work.valid_nonces = 0;
                
                // The nonce has already been advanced in verusscan_simple.cpp
                // Just ensure we don't reset it
                // Small delay to allow pool to process submission
                usleep(50000); // 50ms - give pool time to process
            }
        }
        
        if (g_work_restart && g_work_restart[thr_id].restart) {
            g_work_restart[thr_id].restart = 0;
            // Invalidate work to force refresh on next iteration
            work.data[0] = 0;
            // Reduced verbosity: only print restart message once per thread per restart event
            // The thread will pick up new work on next iteration anyway
        }
        
        usleep(1000); // Small delay
    }
    
    printf("Thread %d stopped\n", thr_id);
    return NULL;
}

// Stratum thread - handles pool communication
void *stratum_thread(void *arg) {
    struct stratum_ctx *sctx = &stratum;
    int failures = 0;
    char *sret;
    
    printf("Stratum thread started\n");
    
    if (!g_url || !g_user) {
        printf("No pool URL/user specified, stratum thread exiting\n");
        return NULL;
    }
    
    while (!g_abort) {
        // Connect to pool
        if (!sctx->curl) {
            printf("Connecting to %s...\n", g_url);
            if (!stratum_connect(sctx, g_url)) {
                printf("Connection failed, retrying in 5 seconds...\n");
                sleep(5);
                failures++;
                if (failures > 10) {
                    printf("Too many connection failures, exiting\n");
                    g_abort = true;
                    break;
                }
                continue;
            }
            printf("Connected!\n");
            
            // Subscribe
            if (!stratum_subscribe(sctx)) {
                printf("Subscribe failed\n");
                stratum_disconnect(sctx);
                sleep(5);
                continue;
            }
            printf("Subscribed\n");
            
            // Authorize
            if (!stratum_authorize(sctx, g_user, g_pass ? g_pass : "x")) {
                printf("Authorization failed\n");
                stratum_disconnect(sctx);
                sleep(5);
                continue;
            }
            printf("Authorized as %s\n", g_user);
            
            g_have_stratum = true;
            failures = 0;
            
            // Initialize timeout tracking
            sctx->last_share_submit = 0;
            sctx->last_share_response = time(NULL);
            sctx->pending_shares = 0;
            // Initialize statistics tracking
            sctx->accepted_shares = 0;
            sctx->rejected_shares = 0;
            sctx->last_hashrate = 0.0;
        }
        
        // Check for share submission timeout (no response for 30 seconds)
        time_t now = time(NULL);
        if (sctx->pending_shares > 0 && 
            sctx->last_share_submit > 0 &&
            (now - sctx->last_share_submit) > 30) {
            printf("Warning: No share response for %ld seconds (pending: %d)\n", 
                   (long)(now - sctx->last_share_submit), sctx->pending_shares);
            
            // If we've been waiting too long, assume connection is dead
            if ((now - sctx->last_share_submit) > 60) {
                printf("Connection timeout: No share response for 60+ seconds, reconnecting...\n");
                stratum_disconnect(sctx);
                g_have_stratum = false;
                sleep(5);
                continue;
            }
        }
        
        // Listen for messages
        if (stratum_socket_full(sctx, 1)) {
            sret = stratum_recv_line(sctx);
            if (sret) {
                // Try to handle as a method (mining.notify, etc.)
                if (!stratum_handle_method(sctx, sret)) {
                    // If not a method, it's a response (share submission result, etc.)
                    stratum_handle_response(sctx, sret);
                }
                free(sret);
            } else {
                // Connection lost
                printf("Connection lost, reconnecting...\n");
                stratum_disconnect(sctx);
                g_have_stratum = false;
                sleep(5);
            }
        }
        
        usleep(100000); // 100ms
    }
    
    stratum_disconnect(sctx);
    printf("Stratum thread stopped\n");
    return NULL;
}

// Simple test work
void init_test_work() {
    memset(&g_work, 0, sizeof(g_work));
    // Set a simple test target (very easy for testing)
    memset(g_work.target, 0xFF, sizeof(g_work.target));
    g_work.target[7] = 0x7FFFFFFF; // Easy target
    g_work.targetdiff = 0.001;
    
    // Set some test data
    for (int i = 0; i < 35; i++) {
        g_work.data[i] = i + 1;
    }
    
    // Set solution (required for Verus)
    g_work.solution[0] = 7; // Version
    for (int i = 1; i < 1344; i++) {
        g_work.solution[i] = i % 256;
    }
}

void print_usage(const char *prog) {
    printf("Usage: %s [OPTIONS]\n", prog);
    printf("Options:\n");
    printf("  -a, --algo=ALGO     Algorithm (verus)\n");
    printf("  -o, --url=URL       Pool URL\n");
    printf("  -u, --user=USER     Username\n");
    printf("  -p, --pass=PASS     Password\n");
    printf("  -t, --threads=N     Number of threads (default: 1)\n");
    printf("  -h, --help          Show this help\n");
}

int main(int argc, char *argv[]) {
    int opt;
    struct option long_options[] = {
        {"algo", required_argument, 0, 'a'},
        {"url", required_argument, 0, 'o'},
        {"user", required_argument, 0, 'u'},
        {"pass", required_argument, 0, 'p'},
        {"threads", required_argument, 0, 't'},
        {"help", no_argument, 0, 'h'},
        {0, 0, 0, 0}
    };
    
    printf("*************************************************************\n");
    printf("*  CPU-Only Verus Miner v1.0                               *\n");
    printf("*************************************************************\n\n");
    
    // Parse arguments
    while ((opt = getopt_long(argc, argv, "a:o:u:p:t:h", long_options, NULL)) != -1) {
        switch (opt) {
            case 'a':
                if (strcmp(optarg, "verus") != 0) {
                    printf("Error: Only 'verus' algorithm supported\n");
                    return 1;
                }
                break;
            case 'o':
                g_url = strdup(optarg);
                break;
            case 'u':
                g_user = strdup(optarg);
                break;
            case 'p':
                g_pass = strdup(optarg);
                break;
            case 't':
                g_threads = atoi(optarg);
                if (g_threads < 1) g_threads = 1;
                if (g_threads > 32) g_threads = 32;
                break;
            case 'h':
                print_usage(argv[0]);
                return 0;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }
    
    if (!g_url || !g_user) {
        printf("Warning: No pool URL or user specified. Running in test mode.\n");
        printf("Use -o for pool URL and -u for username\n\n");
    }
    
    // Setup signal handlers
    signal(SIGINT, signal_handler);
    signal(SIGTERM, signal_handler);
    
    // Allocate work restart array
    g_work_restart = (struct work_restart*)calloc(g_threads, sizeof(struct work_restart));
    if (!g_work_restart) {
        printf("Error: Failed to allocate memory\n");
        return 1;
    }
    // Set global work_restart pointer for verusscan
    work_restart = g_work_restart;
    
    // Initialize test work (fallback if no pool)
    init_test_work();
    
    // Create stratum thread if pool URL provided
    pthread_t stratum_thr = 0;
    if (g_url && g_user) {
        if (pthread_create(&stratum_thr, NULL, stratum_thread, NULL) != 0) {
            printf("Error: Failed to create stratum thread\n");
            return 1;
        }
        // Wait a bit for connection
        sleep(2);
    }
    
    // Create mining threads
    pthread_t *threads = (pthread_t*)malloc(g_threads * sizeof(pthread_t));
    int *thread_ids = (int*)malloc(g_threads * sizeof(int));
    
    printf("Starting %d mining thread(s)...\n", g_threads);
    
    for (int i = 0; i < g_threads; i++) {
        thread_ids[i] = i;
        if (pthread_create(&threads[i], NULL, miner_thread, &thread_ids[i]) != 0) {
            printf("Error: Failed to create thread %d\n", i);
            return 1;
        }
    }
    
    if (g_have_stratum) {
        printf("Mining on pool: %s\n", g_url);
    } else if (g_url) {
        printf("Waiting for pool connection...\n");
    } else {
        printf("Mining in test mode (no pool). Press Ctrl+C to stop.\n\n");
    }
    
    // Wait for threads
    for (int i = 0; i < g_threads; i++) {
        pthread_join(threads[i], NULL);
    }
    
    if (stratum_thr) {
        pthread_join(stratum_thr, NULL);
    }
    
    free(threads);
    free(thread_ids);
    free(g_work_restart);
    if (g_url) free(g_url);
    if (g_user) free(g_user);
    if (g_pass) free(g_pass);
    
    stratum_disconnect(&stratum);
    
    printf("\nMining stopped.\n");
    return 0;
}
