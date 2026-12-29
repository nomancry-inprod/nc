#ifndef NC_STRUCTURED_ASYNC_BRIDGE_H
#define NC_STRUCTURED_ASYNC_BRIDGE_H

/*
 * Nomancry Structured Async Bridge (ISO C99, header-only, all static inline).
 * Provides:
 *   - Hierarchical cancel tokens (safe parent/child close in any order)
 *   - Cancellable sleep (async_sleep_ms)
 *   - Bounded MPMC i64 async channel (async_chan_*)
 *   - Task timeout with deferred leak-free reaping (async_timeout_task)
 *   - Two-task race with safe loser drain (async_race_2)
 *
 * All functions use strict ISO C99, -pthread on POSIX, Win32 primitives on _WIN32,
 * and zero -lm dependency.
 */

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <pthread.h>
#endif

#define NC_SA_SLICE_MS 5

/* ---- Time & sync primitives ---- */

static inline int64_t nc_sa_now_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#elif defined(CLOCK_MONOTONIC)
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000L);
    }
    return (int64_t)time(NULL) * 1000;
#else
    return (int64_t)time(NULL) * 1000;
#endif
}

static inline void nc_sa_raw_sleep_ms(int64_t ms) {
    if (ms <= 0) return;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec req;
    req.tv_sec = (time_t)(ms / 1000);
    req.tv_nsec = (long)((ms % 1000) * 1000000L);
    while (nanosleep(&req, &req) == -1 && errno == EINTR) {
    }
#endif
}

#ifdef _WIN32
typedef CRITICAL_SECTION nc_sa_mutex_t;
typedef CONDITION_VARIABLE nc_sa_cond_t;

static inline void nc_sa_mutex_init(nc_sa_mutex_t* m) { InitializeCriticalSection(m); }
static inline void nc_sa_mutex_destroy(nc_sa_mutex_t* m) { DeleteCriticalSection(m); }
static inline void nc_sa_mutex_lock(nc_sa_mutex_t* m) { EnterCriticalSection(m); }
static inline void nc_sa_mutex_unlock(nc_sa_mutex_t* m) { LeaveCriticalSection(m); }

static inline void nc_sa_cond_init(nc_sa_cond_t* c) { InitializeConditionVariable(c); }
static inline void nc_sa_cond_destroy(nc_sa_cond_t* c) { (void)c; }
static inline void nc_sa_cond_signal(nc_sa_cond_t* c) { WakeConditionVariable(c); }
static inline void nc_sa_cond_broadcast(nc_sa_cond_t* c) { WakeAllConditionVariable(c); }
static inline void nc_sa_cond_timedwait_ms(nc_sa_cond_t* c, nc_sa_mutex_t* m, int64_t ms) {
    if (ms < 0) ms = 0;
    (void)SleepConditionVariableCS(c, m, (DWORD)ms);
}
#else
typedef pthread_mutex_t nc_sa_mutex_t;
typedef pthread_cond_t nc_sa_cond_t;

static inline void nc_sa_mutex_init(nc_sa_mutex_t* m) { (void)pthread_mutex_init(m, NULL); }
static inline void nc_sa_mutex_destroy(nc_sa_mutex_t* m) { (void)pthread_mutex_destroy(m); }
static inline void nc_sa_mutex_lock(nc_sa_mutex_t* m) { (void)pthread_mutex_lock(m); }
static inline void nc_sa_mutex_unlock(nc_sa_mutex_t* m) { (void)pthread_mutex_unlock(m); }

static inline void nc_sa_cond_init(nc_sa_cond_t* c) { (void)pthread_cond_init(c, NULL); }
static inline void nc_sa_cond_destroy(nc_sa_cond_t* c) { (void)pthread_cond_destroy(c); }
static inline void nc_sa_cond_signal(nc_sa_cond_t* c) { (void)pthread_cond_signal(c); }
static inline void nc_sa_cond_broadcast(nc_sa_cond_t* c) { (void)pthread_cond_broadcast(c); }
static inline void nc_sa_cond_timedwait_ms(nc_sa_cond_t* c, nc_sa_mutex_t* m, int64_t ms) {
    struct timespec ts;
    if (ms < 0) ms = 0;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t)(ms / 1000);
    ts.tv_nsec += (long)((ms % 1000) * 1000000L);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    (void)pthread_cond_timedwait(c, m, &ts);
}
#endif

/* ---- Hierarchical Cancel Token ---- */

typedef struct nc_sa_cancel_node {
    int                           cancelled;
    struct nc_sa_cancel_node* parent;
    struct nc_sa_cancel_node** children;
    size_t                        child_count;
    size_t                        child_cap;
    nc_sa_cond_t              cv;
} nc_sa_cancel_t;

#ifdef _WIN32
static INIT_ONCE __nc_sa_cancel_once = INIT_ONCE_STATIC_INIT;
static CRITICAL_SECTION __nc_sa_cancel_mu;
static BOOL CALLBACK __nc_sa_cancel_mu_init(PINIT_ONCE o, PVOID p, PVOID* ctx) {
    (void)o; (void)p; (void)ctx;
    InitializeCriticalSection(&__nc_sa_cancel_mu);
    return TRUE;
}
static inline void nc_sa_cancel_lock(void) {
    (void)InitOnceExecuteOnce(&__nc_sa_cancel_once, __nc_sa_cancel_mu_init, NULL, NULL);
    EnterCriticalSection(&__nc_sa_cancel_mu);
}
static inline void nc_sa_cancel_unlock(void) {
    LeaveCriticalSection(&__nc_sa_cancel_mu);
}
#else
static pthread_mutex_t __nc_sa_cancel_mu = PTHREAD_MUTEX_INITIALIZER;
static inline void nc_sa_cancel_lock(void) { (void)pthread_mutex_lock(&__nc_sa_cancel_mu); }
static inline void nc_sa_cancel_unlock(void) { (void)pthread_mutex_unlock(&__nc_sa_cancel_mu); }
#endif

static inline int64_t nc_sa_cancel_new(void) {
    nc_sa_cancel_t* tok = (nc_sa_cancel_t*)calloc(1, sizeof(nc_sa_cancel_t));
    if (!tok) return 0;
    nc_sa_cond_init(&tok->cv);
    return (int64_t)(intptr_t)tok;
}

static inline int64_t nc_sa_cancel_child(int64_t parent_h) {
    nc_sa_cancel_t* parent = (nc_sa_cancel_t*)(intptr_t)parent_h;
    nc_sa_cancel_t* tok = (nc_sa_cancel_t*)calloc(1, sizeof(nc_sa_cancel_t));
    if (!tok) return 0;
    nc_sa_cond_init(&tok->cv);
    if (parent) {
        nc_sa_cancel_lock();
        tok->parent = parent;
        if (parent->cancelled) {
            tok->cancelled = 1;
        }
        if (parent->child_count == parent->child_cap) {
            size_t new_cap = (parent->child_cap == 0) ? 4U : (parent->child_cap * 2U);
            nc_sa_cancel_t** nb = (nc_sa_cancel_t**)realloc(
                parent->children, new_cap * sizeof(nc_sa_cancel_t*));
            if (nb) {
                parent->children = nb;
                parent->child_cap = new_cap;
            }
        }
        if (parent->child_count < parent->child_cap) {
            parent->children[parent->child_count++] = tok;
        }
        nc_sa_cancel_unlock();
    }
    return (int64_t)(intptr_t)tok;
}

static inline void nc_sa_cancel_cascade_locked(nc_sa_cancel_t* tok) {
    size_t i;
    if (!tok) return;
    if (!tok->cancelled) {
        tok->cancelled = 1;
        nc_sa_cond_broadcast(&tok->cv);
    }
    for (i = 0; i < tok->child_count; i++) {
        nc_sa_cancel_cascade_locked(tok->children[i]);
    }
}

static inline void nc_sa_cancel_cancel(int64_t tok_h) {
    nc_sa_cancel_t* tok = (nc_sa_cancel_t*)(intptr_t)tok_h;
    if (!tok) return;
    nc_sa_cancel_lock();
    nc_sa_cancel_cascade_locked(tok);
    nc_sa_cancel_unlock();
}

static inline int nc_sa_cancel_is_cancelled(int64_t tok_h) {
    nc_sa_cancel_t* tok = (nc_sa_cancel_t*)(intptr_t)tok_h;
    int c;
    if (!tok) return 0;
    nc_sa_cancel_lock();
    c = tok->cancelled;
    nc_sa_cancel_unlock();
    return c;
}

static inline void nc_sa_cancel_close(int64_t tok_h) {
    nc_sa_cancel_t* tok = (nc_sa_cancel_t*)(intptr_t)tok_h;
    size_t i;
    if (!tok) return;
    nc_sa_cancel_lock();
    if (tok->parent) {
        nc_sa_cancel_t* p = tok->parent;
        for (i = 0; i < p->child_count; i++) {
            if (p->children[i] == tok) {
                p->children[i] = p->children[p->child_count - 1U];
                p->child_count--;
                break;
            }
        }
        tok->parent = NULL;
    }
    for (i = 0; i < tok->child_count; i++) {
        if (tok->children[i]) {
            tok->children[i]->parent = NULL;
        }
    }
    free(tok->children);
    tok->children = NULL;
    tok->child_count = 0;
    tok->child_cap = 0;
    nc_sa_cancel_unlock();
    nc_sa_cond_destroy(&tok->cv);
    free(tok);
}

/* ---- Cancellable Sleep ---- */

static inline int nc_sa_sleep_ms(int64_t ms, int64_t tok_h) {
    nc_sa_cancel_t* tok = (nc_sa_cancel_t*)(intptr_t)tok_h;
    int64_t deadline;
    if (!tok) {
        nc_sa_raw_sleep_ms(ms);
        return 1;
    }
    if (ms <= 0) {
        return nc_sa_cancel_is_cancelled(tok_h) ? 0 : 1;
    }
    deadline = nc_sa_now_ms() + ms;
    nc_sa_cancel_lock();
    while (!tok->cancelled) {
        int64_t rem = deadline - nc_sa_now_ms();
        if (rem <= 0) {
            nc_sa_cancel_unlock();
            return 1;
        }
        nc_sa_cond_timedwait_ms(&tok->cv, &__nc_sa_cancel_mu, rem);
    }
    nc_sa_cancel_unlock();
    return 0;
}

/* ---- Bounded MPMC Async Channel (i64) ---- */

typedef struct {
    int64_t*          buf;
    size_t            cap;
    size_t            head;
    size_t            tail;
    size_t            len;
    int               closed;
    nc_sa_mutex_t mu;
    nc_sa_cond_t  not_empty;
    nc_sa_cond_t  not_full;
} nc_sa_chan_t;

static inline int64_t nc_sa_chan_new(int64_t cap) {
    nc_sa_chan_t* ch;
    size_t c = (cap > 0) ? (size_t)cap : 1U;
    ch = (nc_sa_chan_t*)calloc(1, sizeof(nc_sa_chan_t));
    if (!ch) return 0;
    ch->buf = (int64_t*)calloc(c, sizeof(int64_t));
    if (!ch->buf) {
        free(ch);
        return 0;
    }
    ch->cap = c;
    nc_sa_mutex_init(&ch->mu);
    nc_sa_cond_init(&ch->not_empty);
    nc_sa_cond_init(&ch->not_full);
    return (int64_t)(intptr_t)ch;
}

static inline int nc_sa_chan_send(int64_t ch_h, int64_t val, int64_t tok_h) {
    nc_sa_chan_t* ch = (nc_sa_chan_t*)(intptr_t)ch_h;
    if (!ch) return 0;
    nc_sa_mutex_lock(&ch->mu);
    for (;;) {
        if (ch->closed) {
            nc_sa_mutex_unlock(&ch->mu);
            return 0;
        }
        if (nc_sa_cancel_is_cancelled(tok_h)) {
            nc_sa_mutex_unlock(&ch->mu);
            return 0;
        }
        if (ch->len < ch->cap) {
            ch->buf[ch->tail] = val;
            ch->tail = (ch->tail + 1U) % ch->cap;
            ch->len++;
            nc_sa_cond_signal(&ch->not_empty);
            nc_sa_mutex_unlock(&ch->mu);
            return 1;
        }
        nc_sa_cond_timedwait_ms(&ch->not_full, &ch->mu, NC_SA_SLICE_MS);
    }
}

static inline int nc_sa_chan_recv(int64_t ch_h, int64_t tok_h, int64_t* out_val) {
    nc_sa_chan_t* ch = (nc_sa_chan_t*)(intptr_t)ch_h;
    if (!ch) return 0;
    nc_sa_mutex_lock(&ch->mu);
    for (;;) {
        if (ch->len > 0) {
            int64_t v = ch->buf[ch->head];
            ch->head = (ch->head + 1U) % ch->cap;
            ch->len--;
            nc_sa_cond_signal(&ch->not_full);
            nc_sa_mutex_unlock(&ch->mu);
            if (out_val) *out_val = v;
            return 1;
        }
        if (ch->closed) {
            nc_sa_mutex_unlock(&ch->mu);
            return 0;
        }
        if (nc_sa_cancel_is_cancelled(tok_h)) {
            nc_sa_mutex_unlock(&ch->mu);
            return 0;
        }
        nc_sa_cond_timedwait_ms(&ch->not_empty, &ch->mu, NC_SA_SLICE_MS);
    }
}

static inline void nc_sa_chan_close(int64_t ch_h) {
    nc_sa_chan_t* ch = (nc_sa_chan_t*)(intptr_t)ch_h;
    if (!ch) return;
    nc_sa_mutex_lock(&ch->mu);
    ch->closed = 1;
    nc_sa_cond_broadcast(&ch->not_empty);
    nc_sa_cond_broadcast(&ch->not_full);
    nc_sa_mutex_unlock(&ch->mu);
}

static inline void nc_sa_chan_free(int64_t ch_h) {
    nc_sa_chan_t* ch = (nc_sa_chan_t*)(intptr_t)ch_h;
    if (!ch) return;
    nc_sa_cond_destroy(&ch->not_empty);
    nc_sa_cond_destroy(&ch->not_full);
    nc_sa_mutex_destroy(&ch->mu);
    free(ch->buf);
    free(ch);
}

/* ---- Task timeout & race helpers (requires nc_async_runtime.h) ---- */
#ifdef NC_ASYNC_RUNTIME_H

/*
 * Both helpers consume their tasks: a later `await` of one of them stops the
 * program, as does passing them a task that was already awaited.
 */
static inline int nc_sa_timeout_task_i64(
    nc_task_handle_t task,
    int64_t timeout_ms,
    int64_t* out_val
) {
    void* raw = NULL;
    int rc = nc_async_await_or_abandon(&task, &raw, timeout_ms, NULL, free);
    if (rc == NC_ASYNC_AWAITED) nc_task_fail("task was already awaited");
    if (rc == NC_ASYNC_OK && out_val) {
        *out_val = raw ? *(int64_t*)raw : 0;
    }
    free(raw);
    return rc == NC_ASYNC_OK;
}

static inline int64_t nc_sa_race_2_i64(
    nc_task_handle_t t1,
    nc_task_handle_t t2
) {
    nc_task_handle_t handles[2];
    size_t winner = 0;
    void* raw = NULL;
    void* loser_raw = NULL;
    int64_t val = 0;
    int rc;
    handles[0] = t1;
    handles[1] = t2;
    rc = nc_async_select_first(handles, 2U, &winner, NULL, -1, NULL);
    if (rc == NC_ASYNC_AWAITED) nc_task_fail("task was already awaited");
    rc = nc_async_await(&handles[winner], &raw, -1, NULL);
    if (rc == NC_ASYNC_AWAITED) nc_task_fail("task was already awaited");
    if (rc == NC_ASYNC_OK && raw) {
        val = *(int64_t*)raw;
    }
    free(raw);
    rc = nc_async_await(&handles[winner == 0U ? 1U : 0U], &loser_raw, -1, NULL);
    if (rc == NC_ASYNC_AWAITED) nc_task_fail("task was already awaited");
    free(loser_raw);
    return val;
}

#endif /* NC_ASYNC_RUNTIME_H */

#endif /* NC_STRUCTURED_ASYNC_BRIDGE_H */
