#ifndef NC_RATELIMIT_CB_H
#define NC_RATELIMIT_CB_H

/*
 * Rate Limiter, Circuit Breaker & Bulkhead Engine (experimental runtime surface).
 *
 * Components:
 *   1. Thread-safe keyed Token Bucket limiter (fixed-capacity hash table
 *      with O(1) LRU eviction, fractional refill rate, burst capacity,
 *      retry_after_ms calculation, injectable clock now_ms).
 *   2. Thread-safe keyed Sliding Window Counter limiter (weighted previous +
 *      current window approximation, remaining & reset_ms for X-RateLimit-*).
 *   3. Thread-safe 3-State Circuit Breaker (CLOSED -> OPEN -> HALF_OPEN ->
 *      CLOSED / OPEN, failure threshold & rolling-window failure rate,
 *      cooldown with bounded probe calls, injectable clock now_ms).
 *   4. Thread-safe Bulkhead concurrency limiter (try_acquire / release,
 *      max in-flight cap, high watermark, and rejection counter).
 *
 * Part of nomancry-inprod/nomancry Wave 4 (#34).
 * Compiles cleanly under strict ISO C99 (-std=c99 -Wall -Wextra -Werror -pthread)
 * on Linux, macOS, and Windows (MSVC/MinGW/Clang).
 * Zero external dependencies. Co-includable with runtime/nc_rt.h in any order.
 */

#ifndef _WIN32
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef __APPLE__
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#endif
#endif

#include <limits.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#include <time.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* -------------------------------------------------------------------------- */
/* Common constants, return codes, mutex, clock, and hashing helpers          */
/* -------------------------------------------------------------------------- */

#define NC_RLCB_KEY_MAX     128
#define NC_CB_NUM_BUCKETS   16
#define NC_RLCB_EPS         1e-12

typedef enum {
    NC_RLCB_ERR    = -1,
    NC_RLCB_OK     =  0,
    NC_RLCB_DENIED =  1
} nc_rlcb_status;

typedef struct {
#ifdef _WIN32
    CRITICAL_SECTION cs;
#else
    pthread_mutex_t mu;
#endif
} nc_rlcb_mutex;

static inline int nc_rlcb_mutex_init(nc_rlcb_mutex* m) {
#ifdef _WIN32
    InitializeCriticalSection(&m->cs);
    return 0;
#else
    return pthread_mutex_init(&m->mu, NULL) == 0 ? 0 : -1;
#endif
}

static inline void nc_rlcb_mutex_destroy(nc_rlcb_mutex* m) {
#ifdef _WIN32
    DeleteCriticalSection(&m->cs);
#else
    pthread_mutex_destroy(&m->mu);
#endif
}

static inline void nc_rlcb_mutex_lock(nc_rlcb_mutex* m) {
#ifdef _WIN32
    EnterCriticalSection(&m->cs);
#else
    pthread_mutex_lock(&m->mu);
#endif
}

static inline void nc_rlcb_mutex_unlock(nc_rlcb_mutex* m) {
#ifdef _WIN32
    LeaveCriticalSection(&m->cs);
#else
    pthread_mutex_unlock(&m->mu);
#endif
}

/* Monotonic wall-independent clock in milliseconds (always >= 0). */
static inline int64_t nc_rlcb_now_ms(void) {
#ifdef _WIN32
    return (int64_t)(GetTickCount64() & 0x7FFFFFFFFFFFFFFFULL);
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        return 0;
    }
    return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
#endif
}

/* Use injected clock when now_ms >= 0; live monotonic clock otherwise. */
static inline int64_t nc_rlcb_resolve_now(int64_t now_ms) {
    return (now_ms >= 0) ? now_ms : nc_rlcb_now_ms();
}

/* Ceiling of a non-negative double millisecond value without requiring -lm. */
static inline int64_t nc_rlcb_ceil_ms(double ms) {
    int64_t i;
    if (ms <= 0.0) return 0;
    if (ms >= 9.0e18) return INT64_MAX;
    i = (int64_t)ms;
    return ((double)i < ms - NC_RLCB_EPS) ? (i + 1) : i;
}

/* FNV-1a 64-bit hash for arbitrary byte keys. */
static inline uint64_t nc_rlcb_hash_key(const char* key, size_t len) {
    uint64_t h = 14695981039346656037ULL;
    size_t i;
    for (i = 0; i < len; i++) {
        h ^= (uint64_t)(unsigned char)key[i];
        h *= 1099511628211ULL;
    }
    return h;
}

/* Smallest power of two >= n (minimum 16). */
static inline size_t nc_rlcb_next_pow2(size_t n) {
    size_t p = 16;
    while (p < n && p <= (SIZE_MAX >> 1)) {
        p <<= 1;
    }
    return p;
}

/* Hash table slot sentinels. */
#define NC_RLCB_SLOT_EMPTY     ((int32_t)-1)
#define NC_RLCB_SLOT_TOMBSTONE ((int32_t)-2)

/* -------------------------------------------------------------------------- */
/* 1. Thread-Safe Keyed Token Bucket Rate Limiter (with LRU eviction)         */
/* -------------------------------------------------------------------------- */

typedef struct {
    int      allowed;          /* 1 if permitted, 0 if rate-limited */
    double   remaining;        /* tokens remaining after this decision */
    int64_t  retry_after_ms;   /* 0 if allowed; >0 ms to wait; -1 if impossible */
    int      evicted;          /* 1 if inserting this key evicted the LRU entry */
} nc_tb_result;

typedef struct {
    uint64_t allowed;
    uint64_t denied;
    uint64_t evictions;
    size_t   active_keys;
    size_t   max_keys;
} nc_tb_stats;

typedef struct {
    int      in_use;
    char     key[NC_RLCB_KEY_MAX];
    size_t   key_len;
    uint64_t hash;
    double   tokens;
    int64_t  last_refill_ms;
    int32_t  lru_prev;
    int32_t  lru_next;
} nc_tb_entry;

typedef struct {
    size_t            max_keys;
    size_t            active_keys;
    size_t            table_cap;
    size_t            tombstones;
    double            refill_rate_per_sec;
    double            burst_capacity;

    nc_tb_entry*  entries;
    int32_t*          table;
    int32_t           lru_head; /* most recently used */
    int32_t           lru_tail; /* least recently used */
    int32_t           free_head;

    uint64_t          stats_allowed;
    uint64_t          stats_denied;
    uint64_t          stats_evictions;

    nc_rlcb_mutex mu;
} nc_token_bucket;

static inline void nc_tb_lru_remove(nc_token_bucket* tb, int32_t idx) {
    nc_tb_entry* e = &tb->entries[idx];
    if (e->lru_prev >= 0) {
        tb->entries[e->lru_prev].lru_next = e->lru_next;
    } else if (tb->lru_head == idx) {
        tb->lru_head = e->lru_next;
    }
    if (e->lru_next >= 0) {
        tb->entries[e->lru_next].lru_prev = e->lru_prev;
    } else if (tb->lru_tail == idx) {
        tb->lru_tail = e->lru_prev;
    }
    e->lru_prev = -1;
    e->lru_next = -1;
}

static inline void nc_tb_lru_push_front(nc_token_bucket* tb, int32_t idx) {
    nc_tb_entry* e = &tb->entries[idx];
    e->lru_prev = -1;
    e->lru_next = tb->lru_head;
    if (tb->lru_head >= 0) {
        tb->entries[tb->lru_head].lru_prev = idx;
    } else {
        tb->lru_tail = idx;
    }
    tb->lru_head = idx;
}

static inline void nc_tb_rehash(nc_token_bucket* tb) {
    size_t i;
    size_t mask = tb->table_cap - 1;
    for (i = 0; i < tb->table_cap; i++) {
        tb->table[i] = NC_RLCB_SLOT_EMPTY;
    }
    tb->tombstones = 0;
    for (i = 0; i < tb->max_keys; i++) {
        if (!tb->entries[i].in_use) continue;
        size_t pos = (size_t)tb->entries[i].hash & mask;
        while (tb->table[pos] != NC_RLCB_SLOT_EMPTY) {
            pos = (pos + 1) & mask;
        }
        tb->table[pos] = (int32_t)i;
    }
}

static inline int32_t nc_tb_find_slot(
    const nc_token_bucket* tb,
    const char*                key,
    size_t                     key_len,
    uint64_t                   hash,
    size_t*                    out_insert_pos
) {
    size_t mask = tb->table_cap - 1;
    size_t pos = (size_t)hash & mask;
    size_t first_tomb = SIZE_MAX;
    size_t probed;

    for (probed = 0; probed < tb->table_cap; probed++) {
        int32_t idx = tb->table[pos];
        if (idx == NC_RLCB_SLOT_EMPTY) {
            if (out_insert_pos) {
                *out_insert_pos = (first_tomb != SIZE_MAX) ? first_tomb : pos;
            }
            return -1;
        }
        if (idx == NC_RLCB_SLOT_TOMBSTONE) {
            if (first_tomb == SIZE_MAX) first_tomb = pos;
        } else {
            const nc_tb_entry* e = &tb->entries[idx];
            if (e->hash == hash && e->key_len == key_len &&
                (key_len == 0 || memcmp(e->key, key, key_len) == 0)) {
                if (out_insert_pos) *out_insert_pos = pos;
                return idx;
            }
        }
        pos = (pos + 1) & mask;
    }
    if (out_insert_pos) *out_insert_pos = first_tomb;
    return -1;
}

static inline void nc_tb_remove_table_entry(
    nc_token_bucket* tb,
    int32_t              entry_idx
) {
    const nc_tb_entry* e = &tb->entries[entry_idx];
    size_t mask = tb->table_cap - 1;
    size_t pos = (size_t)e->hash & mask;
    size_t probed;

    for (probed = 0; probed < tb->table_cap; probed++) {
        int32_t slot = tb->table[pos];
        if (slot == entry_idx) {
            tb->table[pos] = NC_RLCB_SLOT_TOMBSTONE;
            tb->tombstones++;
            return;
        }
        if (slot == NC_RLCB_SLOT_EMPTY) {
            return;
        }
        pos = (pos + 1) & mask;
    }
}

static inline nc_token_bucket* nc_tb_create(
    size_t max_keys,
    double refill_rate_per_sec,
    double burst_capacity
) {
    nc_token_bucket* tb;
    size_t i;

    if (max_keys == 0 || max_keys > (size_t)INT32_MAX / 2 ||
        refill_rate_per_sec < 0.0 || burst_capacity <= 0.0) {
        return NULL;
    }

    tb = (nc_token_bucket*)calloc(1, sizeof(nc_token_bucket));
    if (!tb) return NULL;

    tb->max_keys = max_keys;
    tb->table_cap = nc_rlcb_next_pow2(max_keys * 2);
    tb->refill_rate_per_sec = refill_rate_per_sec;
    tb->burst_capacity = burst_capacity;
    tb->lru_head = -1;
    tb->lru_tail = -1;

    tb->entries = (nc_tb_entry*)calloc(max_keys, sizeof(nc_tb_entry));
    if (!tb->entries) {
        free(tb);
        return NULL;
    }
    tb->table = (int32_t*)malloc(tb->table_cap * sizeof(int32_t));
    if (!tb->table) {
        free(tb->entries);
        free(tb);
        return NULL;
    }
    if (nc_rlcb_mutex_init(&tb->mu) != 0) {
        free(tb->table);
        free(tb->entries);
        free(tb);
        return NULL;
    }

    for (i = 0; i < tb->table_cap; i++) {
        tb->table[i] = NC_RLCB_SLOT_EMPTY;
    }
    for (i = 0; i < max_keys; i++) {
        tb->entries[i].lru_prev = -1;
        tb->entries[i].lru_next = (i + 1 < max_keys) ? (int32_t)(i + 1) : -1;
    }
    tb->free_head = 0;
    return tb;
}

static inline void nc_tb_destroy(nc_token_bucket* tb) {
    if (!tb) return;
    nc_rlcb_mutex_destroy(&tb->mu);
    free(tb->table);
    free(tb->entries);
    free(tb);
}

static inline int nc_tb_allow_len(
    nc_token_bucket* tb,
    const char*          key,
    size_t               key_len,
    double               cost,
    int64_t              now_ms,
    nc_tb_result*    out
) {
    int64_t  now;
    uint64_t hash;
    size_t   insert_pos = 0;
    int32_t  idx;
    nc_tb_entry* e;
    int      evicted = 0;
    int      allowed = 0;
    double   remaining = 0.0;
    int64_t  retry_after_ms = 0;

    if (!tb || !key || key_len > NC_RLCB_KEY_MAX || cost <= 0.0) {
        return NC_RLCB_ERR;
    }

    now = nc_rlcb_resolve_now(now_ms);
    hash = nc_rlcb_hash_key(key, key_len);

    nc_rlcb_mutex_lock(&tb->mu);

    idx = nc_tb_find_slot(tb, key, key_len, hash, &insert_pos);
    if (idx < 0) {
        if (tb->free_head >= 0) {
            idx = tb->free_head;
            tb->free_head = tb->entries[idx].lru_next;
            tb->active_keys++;
        } else {
            idx = tb->lru_tail;
            nc_tb_lru_remove(tb, idx);
            nc_tb_remove_table_entry(tb, idx);
            tb->stats_evictions++;
            evicted = 1;
        }

        if (tb->tombstones * 2 >= tb->table_cap) {
            nc_tb_rehash(tb);
            (void)nc_tb_find_slot(tb, key, key_len, hash, &insert_pos);
        } else if (evicted) {
            (void)nc_tb_find_slot(tb, key, key_len, hash, &insert_pos);
        }

        e = &tb->entries[idx];
        e->in_use = 1;
        if (key_len > 0) memcpy(e->key, key, key_len);
        if (key_len < NC_RLCB_KEY_MAX) e->key[key_len] = '\0';
        e->key_len = key_len;
        e->hash = hash;
        e->tokens = tb->burst_capacity;
        e->last_refill_ms = now;
        e->lru_prev = -1;
        e->lru_next = -1;

        tb->table[insert_pos] = idx;
        nc_tb_lru_push_front(tb, idx);
    } else {
        e = &tb->entries[idx];
        if (now > e->last_refill_ms) {
            double elapsed_s = (double)(now - e->last_refill_ms) / 1000.0;
            e->tokens += elapsed_s * tb->refill_rate_per_sec;
            if (e->tokens > tb->burst_capacity) {
                e->tokens = tb->burst_capacity;
            }
            e->last_refill_ms = now;
        }
        if (tb->lru_head != idx) {
            nc_tb_lru_remove(tb, idx);
            nc_tb_lru_push_front(tb, idx);
        }
    }

    if (cost > tb->burst_capacity + NC_RLCB_EPS) {
        allowed = 0;
        remaining = e->tokens;
        retry_after_ms = -1;
        tb->stats_denied++;
    } else if (e->tokens + NC_RLCB_EPS >= cost) {
        e->tokens -= cost;
        if (e->tokens < 0.0) e->tokens = 0.0;
        allowed = 1;
        remaining = e->tokens;
        retry_after_ms = 0;
        tb->stats_allowed++;
    } else {
        double deficit = cost - e->tokens;
        allowed = 0;
        remaining = e->tokens;
        if (tb->refill_rate_per_sec > 0.0) {
            retry_after_ms = nc_rlcb_ceil_ms(
                (deficit / tb->refill_rate_per_sec) * 1000.0);
            if (retry_after_ms <= 0) retry_after_ms = 1;
        } else {
            retry_after_ms = -1;
        }
        tb->stats_denied++;
    }

    nc_rlcb_mutex_unlock(&tb->mu);

    if (out) {
        out->allowed = allowed;
        out->remaining = remaining;
        out->retry_after_ms = retry_after_ms;
        out->evicted = evicted;
    }
    return allowed ? NC_RLCB_OK : NC_RLCB_DENIED;
}

static inline int nc_tb_allow(
    nc_token_bucket* tb,
    const char*          key,
    double               cost,
    int64_t              now_ms,
    nc_tb_result*    out
) {
    if (!key) return NC_RLCB_ERR;
    return nc_tb_allow_len(tb, key, strlen(key), cost, now_ms, out);
}

static inline int nc_tb_get_stats(nc_token_bucket* tb, nc_tb_stats* out) {
    if (!tb || !out) return NC_RLCB_ERR;
    nc_rlcb_mutex_lock(&tb->mu);
    out->allowed = tb->stats_allowed;
    out->denied = tb->stats_denied;
    out->evictions = tb->stats_evictions;
    out->active_keys = tb->active_keys;
    out->max_keys = tb->max_keys;
    nc_rlcb_mutex_unlock(&tb->mu);
    return NC_RLCB_OK;
}

/* -------------------------------------------------------------------------- */
/* 2. Thread-Safe Keyed Sliding Window Counter Rate Limiter                   */
/* -------------------------------------------------------------------------- */

typedef struct {
    int      allowed;         /* 1 if permitted, 0 if rate-limited */
    uint64_t limit;           /* X-RateLimit-Limit */
    uint64_t remaining;       /* X-RateLimit-Remaining */
    int64_t  reset_ms;        /* ms until current window resets */
    int64_t  retry_after_ms;  /* 0 if allowed; >0 ms estimate until next allowed */
    double   estimated_count; /* weighted count before or after decision */
} nc_sw_result;

typedef struct {
    uint64_t allowed;
    uint64_t denied;
    uint64_t evictions;
    size_t   active_keys;
    size_t   max_keys;
} nc_sw_stats;

typedef struct {
    int      in_use;
    char     key[NC_RLCB_KEY_MAX];
    size_t   key_len;
    uint64_t hash;
    int64_t  window_idx;
    uint64_t curr_count;
    uint64_t prev_count;
    int32_t  lru_prev;
    int32_t  lru_next;
} nc_sw_entry;

typedef struct {
    size_t            max_keys;
    size_t            active_keys;
    size_t            table_cap;
    size_t            tombstones;
    uint64_t          limit;
    int64_t           window_ms;

    nc_sw_entry*  entries;
    int32_t*          table;
    int32_t           lru_head;
    int32_t           lru_tail;
    int32_t           free_head;

    uint64_t          stats_allowed;
    uint64_t          stats_denied;
    uint64_t          stats_evictions;

    nc_rlcb_mutex mu;
} nc_sliding_window;

static inline void nc_sw_lru_remove(nc_sliding_window* sw, int32_t idx) {
    nc_sw_entry* e = &sw->entries[idx];
    if (e->lru_prev >= 0) {
        sw->entries[e->lru_prev].lru_next = e->lru_next;
    } else if (sw->lru_head == idx) {
        sw->lru_head = e->lru_next;
    }
    if (e->lru_next >= 0) {
        sw->entries[e->lru_next].lru_prev = e->lru_prev;
    } else if (sw->lru_tail == idx) {
        sw->lru_tail = e->lru_prev;
    }
    e->lru_prev = -1;
    e->lru_next = -1;
}

static inline void nc_sw_lru_push_front(nc_sliding_window* sw, int32_t idx) {
    nc_sw_entry* e = &sw->entries[idx];
    e->lru_prev = -1;
    e->lru_next = sw->lru_head;
    if (sw->lru_head >= 0) {
        sw->entries[sw->lru_head].lru_prev = idx;
    } else {
        sw->lru_tail = idx;
    }
    sw->lru_head = idx;
}

static inline void nc_sw_rehash(nc_sliding_window* sw) {
    size_t i;
    size_t mask = sw->table_cap - 1;
    for (i = 0; i < sw->table_cap; i++) {
        sw->table[i] = NC_RLCB_SLOT_EMPTY;
    }
    sw->tombstones = 0;
    for (i = 0; i < sw->max_keys; i++) {
        if (!sw->entries[i].in_use) continue;
        size_t pos = (size_t)sw->entries[i].hash & mask;
        while (sw->table[pos] != NC_RLCB_SLOT_EMPTY) {
            pos = (pos + 1) & mask;
        }
        sw->table[pos] = (int32_t)i;
    }
}

static inline int32_t nc_sw_find_slot(
    const nc_sliding_window* sw,
    const char*                  key,
    size_t                       key_len,
    uint64_t                     hash,
    size_t*                      out_insert_pos
) {
    size_t mask = sw->table_cap - 1;
    size_t pos = (size_t)hash & mask;
    size_t first_tomb = SIZE_MAX;
    size_t probed;

    for (probed = 0; probed < sw->table_cap; probed++) {
        int32_t idx = sw->table[pos];
        if (idx == NC_RLCB_SLOT_EMPTY) {
            if (out_insert_pos) {
                *out_insert_pos = (first_tomb != SIZE_MAX) ? first_tomb : pos;
            }
            return -1;
        }
        if (idx == NC_RLCB_SLOT_TOMBSTONE) {
            if (first_tomb == SIZE_MAX) first_tomb = pos;
        } else {
            const nc_sw_entry* e = &sw->entries[idx];
            if (e->hash == hash && e->key_len == key_len &&
                (key_len == 0 || memcmp(e->key, key, key_len) == 0)) {
                if (out_insert_pos) *out_insert_pos = pos;
                return idx;
            }
        }
        pos = (pos + 1) & mask;
    }
    if (out_insert_pos) *out_insert_pos = first_tomb;
    return -1;
}

static inline void nc_sw_remove_table_entry(
    nc_sliding_window* sw,
    int32_t                entry_idx
) {
    const nc_sw_entry* e = &sw->entries[entry_idx];
    size_t mask = sw->table_cap - 1;
    size_t pos = (size_t)e->hash & mask;
    size_t probed;

    for (probed = 0; probed < sw->table_cap; probed++) {
        int32_t slot = sw->table[pos];
        if (slot == entry_idx) {
            sw->table[pos] = NC_RLCB_SLOT_TOMBSTONE;
            sw->tombstones++;
            return;
        }
        if (slot == NC_RLCB_SLOT_EMPTY) {
            return;
        }
        pos = (pos + 1) & mask;
    }
}

static inline nc_sliding_window* nc_sw_create(
    size_t   max_keys,
    uint64_t limit,
    int64_t  window_ms
) {
    nc_sliding_window* sw;
    size_t i;

    if (max_keys == 0 || max_keys > (size_t)INT32_MAX / 2 ||
        limit == 0 || window_ms <= 0) {
        return NULL;
    }

    sw = (nc_sliding_window*)calloc(1, sizeof(nc_sliding_window));
    if (!sw) return NULL;

    sw->max_keys = max_keys;
    sw->table_cap = nc_rlcb_next_pow2(max_keys * 2);
    sw->limit = limit;
    sw->window_ms = window_ms;
    sw->lru_head = -1;
    sw->lru_tail = -1;

    sw->entries = (nc_sw_entry*)calloc(max_keys, sizeof(nc_sw_entry));
    if (!sw->entries) {
        free(sw);
        return NULL;
    }
    sw->table = (int32_t*)malloc(sw->table_cap * sizeof(int32_t));
    if (!sw->table) {
        free(sw->entries);
        free(sw);
        return NULL;
    }
    if (nc_rlcb_mutex_init(&sw->mu) != 0) {
        free(sw->table);
        free(sw->entries);
        free(sw);
        return NULL;
    }

    for (i = 0; i < sw->table_cap; i++) {
        sw->table[i] = NC_RLCB_SLOT_EMPTY;
    }
    for (i = 0; i < max_keys; i++) {
        sw->entries[i].lru_prev = -1;
        sw->entries[i].lru_next = (i + 1 < max_keys) ? (int32_t)(i + 1) : -1;
    }
    sw->free_head = 0;
    return sw;
}

static inline void nc_sw_destroy(nc_sliding_window* sw) {
    if (!sw) return;
    nc_rlcb_mutex_destroy(&sw->mu);
    free(sw->table);
    free(sw->entries);
    free(sw);
}

static inline int nc_sw_allow_len(
    nc_sliding_window* sw,
    const char*            key,
    size_t                 key_len,
    int64_t                now_ms,
    nc_sw_result*      out
) {
    int64_t  now;
    int64_t  cur_idx;
    int64_t  elapsed_ms;
    int64_t  reset_ms;
    uint64_t hash;
    size_t   insert_pos = 0;
    int32_t  idx;
    nc_sw_entry* e;
    double   prev_weight;
    double   est;
    int      evicted = 0;
    int      allowed = 0;
    uint64_t remaining = 0;
    int64_t  retry_after_ms = 0;

    if (!sw || !key || key_len > NC_RLCB_KEY_MAX) {
        return NC_RLCB_ERR;
    }

    now = nc_rlcb_resolve_now(now_ms);
    cur_idx = now / sw->window_ms;
    elapsed_ms = now % sw->window_ms;
    reset_ms = sw->window_ms - elapsed_ms;
    prev_weight = (double)reset_ms / (double)sw->window_ms;
    hash = nc_rlcb_hash_key(key, key_len);

    nc_rlcb_mutex_lock(&sw->mu);

    idx = nc_sw_find_slot(sw, key, key_len, hash, &insert_pos);
    if (idx < 0) {
        if (sw->free_head >= 0) {
            idx = sw->free_head;
            sw->free_head = sw->entries[idx].lru_next;
            sw->active_keys++;
        } else {
            idx = sw->lru_tail;
            nc_sw_lru_remove(sw, idx);
            nc_sw_remove_table_entry(sw, idx);
            sw->stats_evictions++;
            evicted = 1;
        }

        if (sw->tombstones * 2 >= sw->table_cap) {
            nc_sw_rehash(sw);
            (void)nc_sw_find_slot(sw, key, key_len, hash, &insert_pos);
        } else if (evicted) {
            (void)nc_sw_find_slot(sw, key, key_len, hash, &insert_pos);
        }

        e = &sw->entries[idx];
        e->in_use = 1;
        if (key_len > 0) memcpy(e->key, key, key_len);
        if (key_len < NC_RLCB_KEY_MAX) e->key[key_len] = '\0';
        e->key_len = key_len;
        e->hash = hash;
        e->window_idx = cur_idx;
        e->curr_count = 0;
        e->prev_count = 0;
        e->lru_prev = -1;
        e->lru_next = -1;

        sw->table[insert_pos] = idx;
        nc_sw_lru_push_front(sw, idx);
    } else {
        e = &sw->entries[idx];
        if (cur_idx == e->window_idx + 1) {
            e->prev_count = e->curr_count;
            e->curr_count = 0;
            e->window_idx = cur_idx;
        } else if (cur_idx > e->window_idx + 1) {
            e->prev_count = 0;
            e->curr_count = 0;
            e->window_idx = cur_idx;
        }
        if (sw->lru_head != idx) {
            nc_sw_lru_remove(sw, idx);
            nc_sw_lru_push_front(sw, idx);
        }
    }

    est = (double)e->prev_count * prev_weight + (double)e->curr_count;

    if (est + 1.0 <= (double)sw->limit + NC_RLCB_EPS) {
        double est_after;
        e->curr_count++;
        est_after = est + 1.0;
        est = est_after;
        allowed = 1;
        if (est_after >= (double)sw->limit - NC_RLCB_EPS) {
            remaining = 0;
        } else {
            remaining = (uint64_t)((double)sw->limit - est_after + NC_RLCB_EPS);
        }
        retry_after_ms = 0;
        sw->stats_allowed++;
    } else {
        allowed = 0;
        remaining = 0;
        if (e->curr_count >= sw->limit || e->prev_count == 0) {
            retry_after_ms = reset_ms;
        } else {
            double needed_weight = ((double)sw->limit - (double)e->curr_count - 1.0) /
                                   (double)e->prev_count;
            if (needed_weight <= 0.0) {
                retry_after_ms = reset_ms;
            } else {
                int64_t target_elapsed =
                    nc_rlcb_ceil_ms((1.0 - needed_weight) * (double)sw->window_ms);
                retry_after_ms = target_elapsed - elapsed_ms;
                if (retry_after_ms < 1) retry_after_ms = 1;
                if (retry_after_ms > reset_ms) retry_after_ms = reset_ms;
            }
        }
        sw->stats_denied++;
    }

    nc_rlcb_mutex_unlock(&sw->mu);

    if (out) {
        out->allowed = allowed;
        out->limit = sw->limit;
        out->remaining = remaining;
        out->reset_ms = reset_ms;
        out->retry_after_ms = retry_after_ms;
        out->estimated_count = est;
    }
    return allowed ? NC_RLCB_OK : NC_RLCB_DENIED;
}

static inline int nc_sw_allow(
    nc_sliding_window* sw,
    const char*            key,
    int64_t                now_ms,
    nc_sw_result*      out
) {
    if (!key) return NC_RLCB_ERR;
    return nc_sw_allow_len(sw, key, strlen(key), now_ms, out);
}

static inline int nc_sw_get_stats(nc_sliding_window* sw, nc_sw_stats* out) {
    if (!sw || !out) return NC_RLCB_ERR;
    nc_rlcb_mutex_lock(&sw->mu);
    out->allowed = sw->stats_allowed;
    out->denied = sw->stats_denied;
    out->evictions = sw->stats_evictions;
    out->active_keys = sw->active_keys;
    out->max_keys = sw->max_keys;
    nc_rlcb_mutex_unlock(&sw->mu);
    return NC_RLCB_OK;
}

/* -------------------------------------------------------------------------- */
/* 3. Thread-Safe 3-State Circuit Breaker                                     */
/* -------------------------------------------------------------------------- */

typedef enum {
    NC_CB_CLOSED    = 0,
    NC_CB_OPEN      = 1,
    NC_CB_HALF_OPEN = 2
} nc_cb_state_t;

typedef struct {
    uint32_t failure_threshold;           /* trip after N failures in window (0=off) */
    double   failure_rate_threshold;      /* trip if rate >= threshold (0.0=off) */
    uint32_t min_requests;                /* min calls in window for rate check */
    int64_t  window_ms;                   /* rolling window duration in ms */
    int64_t  cooldown_ms;                 /* OPEN duration before HALF_OPEN */
    uint32_t half_open_max_probes;        /* max probe calls allowed in HALF_OPEN */
    uint32_t half_open_success_threshold; /* consecutive successes to close */
} nc_cb_config;

typedef struct {
    nc_cb_state_t state;
    uint64_t          allowed;
    uint64_t          rejected;
    uint64_t          successes;
    uint64_t          failures;
    uint64_t          trips;
    uint64_t          transitions;
    uint32_t          half_open_probes_issued;
    uint32_t          half_open_successes;
} nc_cb_stats;

typedef struct {
    int64_t  bucket_idx;
    uint32_t total;
    uint32_t failures;
} nc_cb_bucket;

typedef struct {
    nc_cb_config  cfg;
    int64_t           bucket_ms;

    nc_cb_state_t state;
    int64_t           opened_at_ms;
    uint32_t          half_open_probes_issued;
    uint32_t          half_open_in_flight;
    uint32_t          half_open_successes;

    nc_cb_bucket  buckets[NC_CB_NUM_BUCKETS];

    uint64_t          stats_allowed;
    uint64_t          stats_rejected;
    uint64_t          stats_successes;
    uint64_t          stats_failures;
    uint64_t          stats_trips;
    uint64_t          stats_transitions;

    nc_rlcb_mutex mu;
} nc_circuit_breaker;

static inline void nc_cb_clear_buckets(nc_circuit_breaker* cb) {
    size_t i;
    for (i = 0; i < NC_CB_NUM_BUCKETS; i++) {
        cb->buckets[i].bucket_idx = -1;
        cb->buckets[i].total = 0;
        cb->buckets[i].failures = 0;
    }
}

static inline void nc_cb_record_bucket(
    nc_circuit_breaker* cb,
    int64_t                 now,
    int                     is_failure
) {
    int64_t bidx = now / cb->bucket_ms;
    size_t slot = (size_t)(bidx % (int64_t)NC_CB_NUM_BUCKETS);
    nc_cb_bucket* b = &cb->buckets[slot];
    if (b->bucket_idx != bidx) {
        b->bucket_idx = bidx;
        b->total = 0;
        b->failures = 0;
    }
    b->total++;
    if (is_failure) b->failures++;
}

static inline void nc_cb_sum_window(
    const nc_circuit_breaker* cb,
    int64_t                       now,
    uint32_t*                     out_total,
    uint32_t*                     out_failures
) {
    int64_t cur_bidx = now / cb->bucket_ms;
    uint32_t total = 0;
    uint32_t failures = 0;
    size_t i;

    for (i = 0; i < NC_CB_NUM_BUCKETS; i++) {
        const nc_cb_bucket* b = &cb->buckets[i];
        if (b->bucket_idx >= 0 && b->bucket_idx <= cur_bidx &&
            (cur_bidx - b->bucket_idx) < (int64_t)NC_CB_NUM_BUCKETS) {
            total += b->total;
            failures += b->failures;
        }
    }
    *out_total = total;
    *out_failures = failures;
}

static inline void nc_cb_maybe_advance_open(nc_circuit_breaker* cb, int64_t now) {
    if (cb->state == NC_CB_OPEN && (now - cb->opened_at_ms) >= cb->cfg.cooldown_ms) {
        cb->state = NC_CB_HALF_OPEN;
        cb->half_open_probes_issued = 0;
        cb->half_open_in_flight = 0;
        cb->half_open_successes = 0;
        cb->stats_transitions++;
    }
}

static inline nc_circuit_breaker* nc_cb_create(const nc_cb_config* cfg) {
    nc_circuit_breaker* cb;

    if (!cfg || cfg->window_ms <= 0 || cfg->cooldown_ms < 0) {
        return NULL;
    }
    if (cfg->failure_threshold == 0 && cfg->failure_rate_threshold <= 0.0) {
        return NULL;
    }
    if (cfg->failure_rate_threshold < 0.0 || cfg->failure_rate_threshold > 1.0) {
        return NULL;
    }

    cb = (nc_circuit_breaker*)calloc(1, sizeof(nc_circuit_breaker));
    if (!cb) return NULL;

    cb->cfg = *cfg;
    if (cb->cfg.half_open_max_probes == 0) cb->cfg.half_open_max_probes = 1;
    if (cb->cfg.half_open_success_threshold == 0) {
        cb->cfg.half_open_success_threshold = cb->cfg.half_open_max_probes;
    }
    cb->bucket_ms = cb->cfg.window_ms / (int64_t)NC_CB_NUM_BUCKETS;
    if (cb->bucket_ms < 1) cb->bucket_ms = 1;

    cb->state = NC_CB_CLOSED;
    nc_cb_clear_buckets(cb);

    if (nc_rlcb_mutex_init(&cb->mu) != 0) {
        free(cb);
        return NULL;
    }
    return cb;
}

static inline void nc_cb_destroy(nc_circuit_breaker* cb) {
    if (!cb) return;
    nc_rlcb_mutex_destroy(&cb->mu);
    free(cb);
}

static inline nc_cb_state_t nc_cb_state(
    nc_circuit_breaker* cb,
    int64_t                 now_ms
) {
    nc_cb_state_t st;
    int64_t now;
    if (!cb) return NC_CB_OPEN;
    now = nc_rlcb_resolve_now(now_ms);
    nc_rlcb_mutex_lock(&cb->mu);
    nc_cb_maybe_advance_open(cb, now);
    st = cb->state;
    nc_rlcb_mutex_unlock(&cb->mu);
    return st;
}

/* Returns 1 if call is allowed to proceed, 0 if rejected (OPEN or probe cap). */
static inline int nc_cb_allow(nc_circuit_breaker* cb, int64_t now_ms) {
    int64_t now;
    int allowed = 0;

    if (!cb) return 0;
    now = nc_rlcb_resolve_now(now_ms);

    nc_rlcb_mutex_lock(&cb->mu);
    nc_cb_maybe_advance_open(cb, now);

    if (cb->state == NC_CB_CLOSED) {
        allowed = 1;
        cb->stats_allowed++;
    } else if (cb->state == NC_CB_HALF_OPEN) {
        if (cb->half_open_probes_issued < cb->cfg.half_open_max_probes) {
            cb->half_open_probes_issued++;
            cb->half_open_in_flight++;
            allowed = 1;
            cb->stats_allowed++;
        } else {
            allowed = 0;
            cb->stats_rejected++;
        }
    } else {
        allowed = 0;
        cb->stats_rejected++;
    }

    nc_rlcb_mutex_unlock(&cb->mu);
    return allowed;
}

static inline void nc_cb_record_success(nc_circuit_breaker* cb, int64_t now_ms) {
    int64_t now;
    if (!cb) return;
    now = nc_rlcb_resolve_now(now_ms);

    nc_rlcb_mutex_lock(&cb->mu);
    cb->stats_successes++;

    if (cb->state == NC_CB_CLOSED) {
        nc_cb_record_bucket(cb, now, 0);
    } else if (cb->state == NC_CB_HALF_OPEN) {
        if (cb->half_open_in_flight > 0) cb->half_open_in_flight--;
        cb->half_open_successes++;
        if (cb->half_open_successes >= cb->cfg.half_open_success_threshold) {
            cb->state = NC_CB_CLOSED;
            cb->half_open_probes_issued = 0;
            cb->half_open_in_flight = 0;
            cb->half_open_successes = 0;
            nc_cb_clear_buckets(cb);
            cb->stats_transitions++;
        }
    }

    nc_rlcb_mutex_unlock(&cb->mu);
}

static inline void nc_cb_record_failure(nc_circuit_breaker* cb, int64_t now_ms) {
    int64_t now;
    if (!cb) return;
    now = nc_rlcb_resolve_now(now_ms);

    nc_rlcb_mutex_lock(&cb->mu);
    cb->stats_failures++;

    if (cb->state == NC_CB_CLOSED) {
        uint32_t total = 0;
        uint32_t failures = 0;
        int trip = 0;

        nc_cb_record_bucket(cb, now, 1);
        nc_cb_sum_window(cb, now, &total, &failures);

        if (cb->cfg.failure_threshold > 0 && failures >= cb->cfg.failure_threshold) {
            trip = 1;
        }
        if (!trip && cb->cfg.failure_rate_threshold > 0.0 &&
            total >= cb->cfg.min_requests && total > 0) {
            double rate = (double)failures / (double)total;
            if (rate + NC_RLCB_EPS >= cb->cfg.failure_rate_threshold) {
                trip = 1;
            }
        }
        if (trip) {
            cb->state = NC_CB_OPEN;
            cb->opened_at_ms = now;
            cb->half_open_probes_issued = 0;
            cb->half_open_in_flight = 0;
            cb->half_open_successes = 0;
            cb->stats_trips++;
            cb->stats_transitions++;
        }
    } else if (cb->state == NC_CB_HALF_OPEN) {
        cb->state = NC_CB_OPEN;
        cb->opened_at_ms = now;
        cb->half_open_probes_issued = 0;
        cb->half_open_in_flight = 0;
        cb->half_open_successes = 0;
        cb->stats_trips++;
        cb->stats_transitions++;
    }

    nc_rlcb_mutex_unlock(&cb->mu);
}

static inline void nc_cb_reset(nc_circuit_breaker* cb) {
    if (!cb) return;
    nc_rlcb_mutex_lock(&cb->mu);
    cb->state = NC_CB_CLOSED;
    cb->opened_at_ms = 0;
    cb->half_open_probes_issued = 0;
    cb->half_open_in_flight = 0;
    cb->half_open_successes = 0;
    nc_cb_clear_buckets(cb);
    nc_rlcb_mutex_unlock(&cb->mu);
}

static inline int nc_cb_get_stats(nc_circuit_breaker* cb, nc_cb_stats* out) {
    if (!cb || !out) return NC_RLCB_ERR;
    nc_rlcb_mutex_lock(&cb->mu);
    out->state = cb->state;
    out->allowed = cb->stats_allowed;
    out->rejected = cb->stats_rejected;
    out->successes = cb->stats_successes;
    out->failures = cb->stats_failures;
    out->trips = cb->stats_trips;
    out->transitions = cb->stats_transitions;
    out->half_open_probes_issued = cb->half_open_probes_issued;
    out->half_open_successes = cb->half_open_successes;
    nc_rlcb_mutex_unlock(&cb->mu);
    return NC_RLCB_OK;
}

/* -------------------------------------------------------------------------- */
/* 4. Thread-Safe Bulkhead Concurrency Limiter                                */
/* -------------------------------------------------------------------------- */

typedef struct {
    size_t   max_in_flight;
    size_t   in_flight;
    size_t   high_watermark;
    uint64_t acquired_total;
    uint64_t released_total;
    uint64_t rejected_total;
} nc_bulkhead_stats;

typedef struct {
    size_t            max_in_flight;
    size_t            in_flight;
    size_t            high_watermark;
    uint64_t          acquired_total;
    uint64_t          released_total;
    uint64_t          rejected_total;
    nc_rlcb_mutex mu;
} nc_bulkhead;

static inline nc_bulkhead* nc_bulkhead_create(size_t max_in_flight) {
    nc_bulkhead* bh;
    if (max_in_flight == 0) return NULL;
    bh = (nc_bulkhead*)calloc(1, sizeof(nc_bulkhead));
    if (!bh) return NULL;
    bh->max_in_flight = max_in_flight;
    if (nc_rlcb_mutex_init(&bh->mu) != 0) {
        free(bh);
        return NULL;
    }
    return bh;
}

static inline void nc_bulkhead_destroy(nc_bulkhead* bh) {
    if (!bh) return;
    nc_rlcb_mutex_destroy(&bh->mu);
    free(bh);
}

/* Returns 1 if slot acquired, 0 if rejected (at max_in_flight). */
static inline int nc_bulkhead_try_acquire(nc_bulkhead* bh) {
    int ok = 0;
    if (!bh) return 0;
    nc_rlcb_mutex_lock(&bh->mu);
    if (bh->in_flight < bh->max_in_flight) {
        bh->in_flight++;
        bh->acquired_total++;
        if (bh->in_flight > bh->high_watermark) {
            bh->high_watermark = bh->in_flight;
        }
        ok = 1;
    } else {
        bh->rejected_total++;
        ok = 0;
    }
    nc_rlcb_mutex_unlock(&bh->mu);
    return ok;
}

static inline int nc_bulkhead_release(nc_bulkhead* bh) {
    int rc = NC_RLCB_OK;
    if (!bh) return NC_RLCB_ERR;
    nc_rlcb_mutex_lock(&bh->mu);
    if (bh->in_flight > 0) {
        bh->in_flight--;
        bh->released_total++;
    } else {
        rc = NC_RLCB_ERR;
    }
    nc_rlcb_mutex_unlock(&bh->mu);
    return rc;
}

static inline int nc_bulkhead_get_stats(
    nc_bulkhead*       bh,
    nc_bulkhead_stats* out
) {
    if (!bh || !out) return NC_RLCB_ERR;
    nc_rlcb_mutex_lock(&bh->mu);
    out->max_in_flight = bh->max_in_flight;
    out->in_flight = bh->in_flight;
    out->high_watermark = bh->high_watermark;
    out->acquired_total = bh->acquired_total;
    out->released_total = bh->released_total;
    out->rejected_total = bh->rejected_total;
    nc_rlcb_mutex_unlock(&bh->mu);
    return NC_RLCB_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_RATELIMIT_CB_H */
