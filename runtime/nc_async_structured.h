#ifndef NC_ASYNC_STRUCTURED_H
#define NC_ASYNC_STRUCTURED_H

/*
 * Structured Async Concurrency Runtime — Strict ISO C99
 *
 * Part of nomancry-inprod/nomancry Wave 15 Track 5.
 * Integrates with runtime/nc_async_runtime.h cross-OS POSIX/Win32 primitives.
 *
 * Features:
 *   - Hierarchical ref-counted cancellation token (nc_sasync_cancel_t) with
 *     parent->descendant cascade, monotonic deadline (cancel_after_ms), and
 *     immediate condvar waiter wakeup (sub-millisecond cancellation latency).
 *   - Structured TaskGroup / nursery (nc_task_group_t) with spawn,
 *     fail_and_cancel, wait_all (guarantees zero orphan threads), and destroy.
 *   - Cancellable timeout runner (nc_async_timeout_ms).
 *   - Race / select combinators (nc_async_race_2, nc_async_select_any)
 *     that immediately cancel losing tasks and join all threads cleanly.
 *   - Bounded MPMC async channel (nc_sasync_chan_t) with backpressure,
 *     graceful close draining, non-blocking try_send/try_recv, and immediate
 *     wakeup on cancellation or close.
 *   - Interruptible sleep (nc_sasync_sleep_ms).
 *   - int64_t-handle-based C wrappers (nc_sasync_*) for .nc codegen.
 *
 * Strict ISO C99, -O2 -Wall -Wextra -Werror -pthread, zero -lm,
 * all functions static inline, cross-OS POSIX/Win32.
 */

#include "nc_async_runtime.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ============================================================================
 * Cross-OS Thread Helpers
 * ============================================================================ */

typedef struct nc_sasync_thread_ctx {
#ifdef _WIN32
    DWORD (WINAPI *win_fn)(LPVOID);
#else
    void* (*posix_fn)(void*);
#endif
    void* arg;
} nc_sasync_thread_ctx_t;

#ifdef _WIN32
typedef DWORD (WINAPI *nc_sasync_thread_entry_t)(LPVOID);
static inline int nc_sasync_thread_spawn(
    nc_async_thread_t* out_thread,
    nc_sasync_thread_entry_t entry,
    void* arg
) {
    HANDLE h = CreateThread(NULL, 0, entry, arg, 0, NULL);
    if (!h) return NC_ASYNC_ERR;
    *out_thread = h;
    return NC_ASYNC_OK;
}
static inline void nc_sasync_thread_join(nc_async_thread_t thread) {
    (void)WaitForSingleObject(thread, INFINITE);
    (void)CloseHandle(thread);
}
#define NC_SASYNC_THREAD_RET DWORD WINAPI
#define NC_SASYNC_THREAD_RETURN return 0
#else
typedef void* (*nc_sasync_thread_entry_t)(void*);
static inline int nc_sasync_thread_spawn(
    nc_async_thread_t* out_thread,
    nc_sasync_thread_entry_t entry,
    void* arg
) {
    return pthread_create(out_thread, NULL, entry, arg) == 0
        ? NC_ASYNC_OK
        : NC_ASYNC_ERR;
}
static inline void nc_sasync_thread_join(nc_async_thread_t thread) {
    (void)pthread_join(thread, NULL);
}
#define NC_SASYNC_THREAD_RET void*
#define NC_SASYNC_THREAD_RETURN return NULL
#endif

/* ============================================================================
 * Hierarchical Ref-Counted Cancellation Token (nc_sasync_cancel_t)
 *
 * Lock ordering (strict, deadlock-free):
 *   1. notify_mu  ->  waiter->mu  (during broadcast only)
 *   2. parent->mu ->  child->mu   (strict tree order: root -> leaf)
 *   3. chan->mu   ->  tok->mu     (inside chan_send / chan_recv)
 * tok->mu is ALWAYS a leaf lock when not acquiring child->mu.
 * notify_mu is NEVER acquired while holding chan->mu or tok->mu.
 * ============================================================================ */

typedef struct nc_sasync_waiter {
    nc_async_mutex_t* mu;
    nc_async_cond_t*  cv;
} nc_sasync_waiter_t;

typedef struct nc_sasync_cancel {
    nc_async_mutex_t          mu;
    nc_async_mutex_t          notify_mu;
    nc_async_cond_t           sleep_cv;
    int64_t                       ref_count;
    int                           cancelled;
    int64_t                       deadline_ms; /* 0 = unbounded */
    char                          reason[NC_ASYNC_REASON_MAX];
    struct nc_sasync_cancel*  parent;
    struct nc_sasync_cancel** children;
    size_t                        child_count;
    size_t                        child_cap;
    nc_sasync_waiter_t*       waiters;
    size_t                        waiter_count;
    size_t                        waiter_cap;
} nc_sasync_cancel_t;

static inline nc_sasync_cancel_t* nc_sasync_cancel_create(void) {
    nc_sasync_cancel_t* tok = (nc_sasync_cancel_t*)calloc(1U, sizeof(*tok));
    if (!tok) return NULL;
    if (nc_async_mutex_init(&tok->mu) != 0) {
        free(tok);
        return NULL;
    }
    if (nc_async_mutex_init(&tok->notify_mu) != 0) {
        nc_async_mutex_destroy(&tok->mu);
        free(tok);
        return NULL;
    }
    if (nc_async_cond_init(&tok->sleep_cv) != 0) {
        nc_async_mutex_destroy(&tok->notify_mu);
        nc_async_mutex_destroy(&tok->mu);
        free(tok);
        return NULL;
    }
    tok->ref_count = 1;
    return tok;
}

static inline nc_sasync_cancel_t* nc_sasync_cancel_retain(nc_sasync_cancel_t* tok) {
    if (!tok) return NULL;
    nc_async_mutex_lock(&tok->mu);
    tok->ref_count++;
    nc_async_mutex_unlock(&tok->mu);
    return tok;
}

static inline nc_sasync_cancel_t* nc_sasync_cancel_child(nc_sasync_cancel_t* parent) {
    nc_sasync_cancel_t* child = nc_sasync_cancel_create();
    if (!child) return NULL;
    if (!parent) return child;

    /* Retain parent so parent stays alive for child's entire lifetime. */
    (void)nc_sasync_cancel_retain(parent);

    nc_async_mutex_lock(&parent->mu);
    if (parent->child_count == parent->child_cap) {
        size_t new_cap = (parent->child_cap == 0U) ? 4U : (parent->child_cap * 2U);
        nc_sasync_cancel_t** nb = (nc_sasync_cancel_t**)realloc(
            parent->children, new_cap * sizeof(nc_sasync_cancel_t*)
        );
        if (!nb) {
            parent->ref_count--;
            nc_async_mutex_unlock(&parent->mu);
            nc_async_cond_destroy(&child->sleep_cv);
            nc_async_mutex_destroy(&child->notify_mu);
            nc_async_mutex_destroy(&child->mu);
            free(child);
            return NULL;
        }
        parent->children = nb;
        parent->child_cap = new_cap;
    }
    parent->children[parent->child_count++] = child;

    /* Inherit parent's cancellation state and tighter deadline immediately. */
    nc_async_mutex_lock(&child->mu);
    child->parent = parent;
    child->deadline_ms = nc_async_min_deadline(parent->deadline_ms, child->deadline_ms);
    if (parent->cancelled) {
        child->cancelled = 1;
        memcpy(child->reason, parent->reason, NC_ASYNC_REASON_MAX);
    }
    nc_async_mutex_unlock(&child->mu);
    nc_async_mutex_unlock(&parent->mu);

    return child;
}

static inline void nc_sasync_cancel_release(nc_sasync_cancel_t* tok) {
    nc_sasync_cancel_t* p;
    int last = 0;
    if (!tok) return;

    p = tok->parent;
    if (p) {
        /* Lock parent->mu before tok->mu so detach + ref_count==0 is atomic
         * with respect to cancel_trigger(parent) snapshotting children. */
        nc_async_mutex_lock(&p->mu);
        nc_async_mutex_lock(&tok->mu);
        tok->ref_count--;
        if (tok->ref_count == 0) {
            size_t i;
            for (i = 0U; i < p->child_count; i++) {
                if (p->children[i] == tok) {
                    p->children[i] = p->children[p->child_count - 1U];
                    p->child_count--;
                    break;
                }
            }
            last = 1;
        }
        nc_async_mutex_unlock(&tok->mu);
        nc_async_mutex_unlock(&p->mu);
    } else {
        nc_async_mutex_lock(&tok->mu);
        tok->ref_count--;
        if (tok->ref_count == 0) {
            last = 1;
        }
        nc_async_mutex_unlock(&tok->mu);
    }

    if (last) {
        free(tok->children);
        free(tok->waiters);
        nc_async_cond_destroy(&tok->sleep_cv);
        nc_async_mutex_destroy(&tok->notify_mu);
        nc_async_mutex_destroy(&tok->mu);
        free(tok);
        if (p) {
            nc_sasync_cancel_release(p);
        }
    }
}

static inline void nc_sasync_cancel_destroy(nc_sasync_cancel_t* tok) {
    nc_sasync_cancel_release(tok);
}

static inline void nc_sasync_cancel_register_waiter(
    nc_sasync_cancel_t* tok,
    nc_async_mutex_t* mu,
    nc_async_cond_t* cv
) {
    if (!tok || !mu || !cv) return;
    nc_async_mutex_lock(&tok->notify_mu);
    if (tok->waiter_count == tok->waiter_cap) {
        size_t new_cap = (tok->waiter_cap == 0U) ? 4U : (tok->waiter_cap * 2U);
        nc_sasync_waiter_t* nb = (nc_sasync_waiter_t*)realloc(
            tok->waiters, new_cap * sizeof(nc_sasync_waiter_t)
        );
        if (nb) {
            tok->waiters = nb;
            tok->waiter_cap = new_cap;
        }
    }
    if (tok->waiter_count < tok->waiter_cap) {
        tok->waiters[tok->waiter_count].mu = mu;
        tok->waiters[tok->waiter_count].cv = cv;
        tok->waiter_count++;
    }
    nc_async_mutex_unlock(&tok->notify_mu);
}

static inline void nc_sasync_cancel_unregister_waiter(
    nc_sasync_cancel_t* tok,
    nc_async_mutex_t* mu,
    nc_async_cond_t* cv
) {
    size_t i;
    if (!tok || !mu || !cv) return;
    nc_async_mutex_lock(&tok->notify_mu);
    for (i = 0U; i < tok->waiter_count; i++) {
        if (tok->waiters[i].mu == mu && tok->waiters[i].cv == cv) {
            tok->waiters[i] = tok->waiters[tok->waiter_count - 1U];
            tok->waiter_count--;
            break;
        }
    }
    nc_async_mutex_unlock(&tok->notify_mu);
}

static inline void nc_sasync_cancel_trigger_reason(
    nc_sasync_cancel_t* tok,
    const char* reason
) {
    nc_sasync_cancel_t** snapshot = NULL;
    size_t n = 0U;
    size_t i;
    char reason_buf[NC_ASYNC_REASON_MAX];

    if (!tok) return;
    memset(reason_buf, 0, sizeof(reason_buf));
    if (reason && reason[0] != '\0') {
        size_t rlen = strlen(reason);
        if (rlen >= NC_ASYNC_REASON_MAX) rlen = NC_ASYNC_REASON_MAX - 1U;
        memcpy(reason_buf, reason, rlen);
    } else {
        memcpy(reason_buf, "cancelled", 9U);
    }

    nc_async_mutex_lock(&tok->mu);
    if (!tok->cancelled) {
        tok->cancelled = 1;
        memcpy(tok->reason, reason_buf, NC_ASYNC_REASON_MAX);
    } else {
        memcpy(reason_buf, tok->reason, NC_ASYNC_REASON_MAX);
    }
    nc_async_cond_broadcast(&tok->sleep_cv);

    if (tok->child_count > 0U) {
        n = tok->child_count;
        snapshot = (nc_sasync_cancel_t**)malloc(n * sizeof(nc_sasync_cancel_t*));
        if (snapshot) {
            for (i = 0U; i < n; i++) {
                nc_sasync_cancel_t* c = tok->children[i];
                nc_async_mutex_lock(&c->mu);
                c->ref_count++;
                nc_async_mutex_unlock(&c->mu);
                snapshot[i] = c;
            }
        } else {
            n = 0U;
        }
    }
    nc_async_mutex_unlock(&tok->mu);

    /* Broadcast all registered waiters immediately (outside tok->mu). */
    nc_async_mutex_lock(&tok->notify_mu);
    for (i = 0U; i < tok->waiter_count; i++) {
        nc_async_mutex_t* wmu = tok->waiters[i].mu;
        nc_async_cond_t*  wcv = tok->waiters[i].cv;
        nc_async_mutex_lock(wmu);
        nc_async_cond_broadcast(wcv);
        nc_async_mutex_unlock(wmu);
    }
    nc_async_mutex_unlock(&tok->notify_mu);

    /* Cascade cancellation to all retained descendant snapshots. */
    if (snapshot) {
        for (i = 0U; i < n; i++) {
            nc_sasync_cancel_trigger_reason(snapshot[i], reason_buf);
            nc_sasync_cancel_release(snapshot[i]);
        }
        free(snapshot);
    }
}

static inline void nc_sasync_cancel_trigger(nc_sasync_cancel_t* tok) {
    nc_sasync_cancel_trigger_reason(tok, "cancelled");
}

static inline void nc_sasync_cancel_after_ms(nc_sasync_cancel_t* tok, int64_t delay_ms) {
    int64_t dl;
    if (!tok) return;
    if (delay_ms <= 0) {
        nc_sasync_cancel_trigger_reason(tok, "deadline_exceeded");
        return;
    }
    dl = nc_async_deadline_from_timeout(delay_ms);
    nc_async_mutex_lock(&tok->mu);
    tok->deadline_ms = nc_async_min_deadline(tok->deadline_ms, dl);
    nc_async_cond_broadcast(&tok->sleep_cv);
    nc_async_mutex_unlock(&tok->mu);
}

static inline int64_t nc_sasync_cancel_deadline_ms(const nc_sasync_cancel_t* tok) {
    int64_t dl = 0;
    const nc_sasync_cancel_t* cur = tok;
    while (cur) {
        int64_t cdl;
        nc_async_mutex_t* mu = (nc_async_mutex_t*)&cur->mu;
        nc_async_mutex_lock(mu);
        cdl = cur->deadline_ms;
        cur = cur->parent;
        nc_async_mutex_unlock(mu);
        dl = nc_async_min_deadline(dl, cdl);
    }
    return dl;
}

static inline bool nc_sasync_cancel_is_cancelled(const nc_sasync_cancel_t* tok) {
    int64_t now;
    const nc_sasync_cancel_t* cur = tok;
    if (!tok) return false;
    now = nc_async_now_ms();
    while (cur) {
        int c = 0;
        int64_t dl = 0;
        const nc_sasync_cancel_t* parent;
        nc_async_mutex_t* mu = (nc_async_mutex_t*)&cur->mu;
        nc_async_mutex_lock(mu);
        c = cur->cancelled;
        dl = cur->deadline_ms;
        parent = cur->parent;
        nc_async_mutex_unlock(mu);
        if (c) return true;
        if (dl > 0 && now >= dl) return true;
        cur = parent;
    }
    return false;
}

static inline void nc_sasync_cancel_get_reason(
    const nc_sasync_cancel_t* tok,
    char* out,
    size_t out_cap
) {
    nc_async_mutex_t* mu;
    if (!out || out_cap == 0U) return;
    out[0] = '\0';
    if (!tok) return;
    mu = (nc_async_mutex_t*)&tok->mu;
    nc_async_mutex_lock(mu);
    if (tok->reason[0] != '\0') {
        size_t len = strlen(tok->reason);
        if (len >= out_cap) len = out_cap - 1U;
        memcpy(out, tok->reason, len);
        out[len] = '\0';
    } else if (tok->deadline_ms > 0 && nc_async_now_ms() >= tok->deadline_ms) {
        const char* msg = "deadline_exceeded";
        size_t len = strlen(msg);
        if (len >= out_cap) len = out_cap - 1U;
        memcpy(out, msg, len);
        out[len] = '\0';
    }
    nc_async_mutex_unlock(mu);
}

/* ============================================================================
 * Interruptible Sleep (nc_sasync_sleep_ms)
 * ============================================================================ */

static inline int nc_sasync_sleep_ms(int64_t ms, nc_sasync_cancel_t* cancel) {
    int64_t target;
    if (ms <= 0) {
        return nc_sasync_cancel_is_cancelled(cancel)
            ? NC_ASYNC_CANCELLED
            : NC_ASYNC_OK;
    }
    if (!cancel) {
        uint32_t chunk;
        while (ms > 0) {
            chunk = (ms > 1000000LL) ? 1000000U : (uint32_t)ms;
            nc_async_sleep_ms(chunk);
            ms -= (int64_t)chunk;
        }
        return NC_ASYNC_OK;
    }

    target = nc_async_deadline_from_timeout(ms);
    nc_async_mutex_lock(&cancel->mu);
    for (;;) {
        int64_t now;
        int64_t eff_dl;
        int64_t rem;
        int64_t wait_ms;

        if (cancel->cancelled) {
            nc_async_mutex_unlock(&cancel->mu);
            return NC_ASYNC_CANCELLED;
        }
        now = nc_async_now_ms();
        if (cancel->deadline_ms > 0 && now >= cancel->deadline_ms) {
            nc_async_mutex_unlock(&cancel->mu);
            return NC_ASYNC_CANCELLED;
        }
        /* Check ancestor cancellation without holding cancel->mu while walking. */
        if (cancel->parent) {
            nc_sasync_cancel_t* p = cancel->parent;
            nc_async_mutex_unlock(&cancel->mu);
            if (nc_sasync_cancel_is_cancelled(p)) {
                return NC_ASYNC_CANCELLED;
            }
            nc_async_mutex_lock(&cancel->mu);
            if (cancel->cancelled) {
                nc_async_mutex_unlock(&cancel->mu);
                return NC_ASYNC_CANCELLED;
            }
            now = nc_async_now_ms();
        }
        rem = target - now;
        if (rem <= 0) {
            nc_async_mutex_unlock(&cancel->mu);
            return NC_ASYNC_OK;
        }
        eff_dl = nc_async_min_deadline(target, cancel->deadline_ms);
        wait_ms = eff_dl - now;
        if (wait_ms <= 0) {
            nc_async_mutex_unlock(&cancel->mu);
            return (cancel->deadline_ms > 0 && eff_dl == cancel->deadline_ms)
                ? NC_ASYNC_CANCELLED
                : NC_ASYNC_OK;
        }
        if (wait_ms > NC_ASYNC_CANCEL_SLICE_MS && cancel->parent) {
            wait_ms = NC_ASYNC_CANCEL_SLICE_MS;
        }
        (void)nc_async_cond_timedwait_ms(&cancel->sleep_cv, &cancel->mu, wait_ms);
    }
}

/* ============================================================================
 * Structured Task Function Type & TaskGroup (Nursery)
 * ============================================================================ */

typedef int64_t (*nc_sasync_fn)(void* arg, nc_sasync_cancel_t* cancel);

typedef struct {
    nc_sasync_fn        fn;
    void*                   arg;
    nc_sasync_cancel_t* cancel;
    nc_async_thread_t   thread;
    int64_t                 result;
    int                     started;
    int                     joined;
} nc_sasync_task_slot_t;

typedef struct {
    nc_sasync_cancel_t*     root_cancel;
    nc_sasync_task_slot_t** tasks;
    size_t                      task_count;
    size_t                      task_cap;
    int64_t                     first_err;
    nc_async_mutex_t        mu;
} nc_task_group_t;

static inline NC_SASYNC_THREAD_RET nc_sasync_group_worker(void* raw) {
    nc_sasync_task_slot_t* slot = (nc_sasync_task_slot_t*)raw;
    if (slot && slot->fn) {
        slot->result = slot->fn(slot->arg, slot->cancel);
    }
    NC_SASYNC_THREAD_RETURN;
}

static inline nc_task_group_t* nc_task_group_create(nc_sasync_cancel_t* parent) {
    nc_task_group_t* g = (nc_task_group_t*)calloc(1U, sizeof(*g));
    if (!g) return NULL;
    if (nc_async_mutex_init(&g->mu) != 0) {
        free(g);
        return NULL;
    }
    g->root_cancel = parent
        ? nc_sasync_cancel_child(parent)
        : nc_sasync_cancel_create();
    if (!g->root_cancel) {
        nc_async_mutex_destroy(&g->mu);
        free(g);
        return NULL;
    }
    return g;
}

static inline nc_sasync_cancel_t* nc_task_group_cancel_token(nc_task_group_t* g) {
    return g ? g->root_cancel : NULL;
}

static inline int nc_task_group_spawn(
    nc_task_group_t* g,
    nc_sasync_fn fn,
    void* arg,
    nc_sasync_cancel_t* cancel_token
) {
    nc_sasync_task_slot_t* slot;
    if (!g || !fn) return NC_ASYNC_ERR;

    slot = (nc_sasync_task_slot_t*)calloc(1U, sizeof(*slot));
    if (!slot) return NC_ASYNC_ERR;
    slot->fn = fn;
    slot->arg = arg;
    slot->cancel = cancel_token
        ? nc_sasync_cancel_retain(cancel_token)
        : nc_sasync_cancel_child(g->root_cancel);
    if (!slot->cancel) {
        free(slot);
        return NC_ASYNC_ERR;
    }

    nc_async_mutex_lock(&g->mu);
    if (g->task_count == g->task_cap) {
        size_t new_cap = (g->task_cap == 0U) ? 8U : (g->task_cap * 2U);
        nc_sasync_task_slot_t** nb = (nc_sasync_task_slot_t**)realloc(
            g->tasks, new_cap * sizeof(nc_sasync_task_slot_t*)
        );
        if (!nb) {
            nc_async_mutex_unlock(&g->mu);
            nc_sasync_cancel_release(slot->cancel);
            free(slot);
            return NC_ASYNC_ERR;
        }
        g->tasks = nb;
        g->task_cap = new_cap;
    }
    g->tasks[g->task_count++] = slot;
    nc_async_mutex_unlock(&g->mu);

    if (nc_sasync_thread_spawn(&slot->thread, nc_sasync_group_worker, slot) != NC_ASYNC_OK) {
        slot->started = 0;
        slot->joined = 1;
        return NC_ASYNC_ERR;
    }
    slot->started = 1;
    return NC_ASYNC_OK;
}

static inline void nc_task_group_fail_and_cancel(nc_task_group_t* g, int64_t err_code) {
    if (!g) return;
    nc_async_mutex_lock(&g->mu);
    if (g->first_err == 0 && err_code != 0) {
        g->first_err = err_code;
    }
    nc_async_mutex_unlock(&g->mu);
    nc_sasync_cancel_trigger_reason(g->root_cancel, "group_failed");
}

static inline int64_t nc_task_group_first_error(const nc_task_group_t* g) {
    int64_t err;
    nc_async_mutex_t* mu;
    if (!g) return 0;
    mu = (nc_async_mutex_t*)&g->mu;
    nc_async_mutex_lock(mu);
    err = g->first_err;
    nc_async_mutex_unlock(mu);
    return err;
}

static inline size_t nc_task_group_task_count(const nc_task_group_t* g) {
    size_t n;
    nc_async_mutex_t* mu;
    if (!g) return 0U;
    mu = (nc_async_mutex_t*)&g->mu;
    nc_async_mutex_lock(mu);
    n = g->task_count;
    nc_async_mutex_unlock(mu);
    return n;
}

static inline int64_t nc_task_group_result_at(const nc_task_group_t* g, size_t idx) {
    int64_t res = 0;
    nc_async_mutex_t* mu;
    if (!g) return 0;
    mu = (nc_async_mutex_t*)&g->mu;
    nc_async_mutex_lock(mu);
    if (idx < g->task_count && g->tasks[idx]) {
        res = g->tasks[idx]->result;
    }
    nc_async_mutex_unlock(mu);
    return res;
}

static inline int64_t nc_task_group_wait_all(nc_task_group_t* g) {
    size_t i = 0U;
    if (!g) return 0;

    for (;;) {
        nc_sasync_task_slot_t* slot = NULL;
        nc_async_mutex_lock(&g->mu);
        if (i < g->task_count) {
            slot = g->tasks[i++];
        }
        nc_async_mutex_unlock(&g->mu);
        if (!slot) break;
        if (slot->started && !slot->joined) {
            nc_sasync_thread_join(slot->thread);
            slot->joined = 1;
        }
    }
    return nc_task_group_first_error(g);
}

static inline void nc_task_group_destroy(nc_task_group_t* g) {
    size_t i;
    if (!g) return;
    /* Structured concurrency invariant: never leave orphan threads. */
    (void)nc_task_group_wait_all(g);
    for (i = 0U; i < g->task_count; i++) {
        if (g->tasks[i]) {
            nc_sasync_cancel_release(g->tasks[i]->cancel);
            free(g->tasks[i]);
        }
    }
    free(g->tasks);
    nc_sasync_cancel_release(g->root_cancel);
    nc_async_mutex_destroy(&g->mu);
    free(g);
}

/* ============================================================================
 * Timeout Wrapper (nc_async_timeout_ms)
 * ============================================================================ */

typedef struct {
    bool    completed;
    bool    timed_out;
    bool    cancelled;
    int64_t result;
} nc_async_timeout_result_t;

typedef struct {
    nc_sasync_fn        fn;
    void*                   arg;
    nc_sasync_cancel_t* cancel;
    nc_async_mutex_t    mu;
    nc_async_cond_t     done_cv;
    int                     done;
    int64_t                 result;
} nc_sasync_timeout_ctx_t;

static inline NC_SASYNC_THREAD_RET nc_sasync_timeout_worker(void* raw) {
    nc_sasync_timeout_ctx_t* ctx = (nc_sasync_timeout_ctx_t*)raw;
    int64_t res = 0;
    if (ctx->fn) {
        res = ctx->fn(ctx->arg, ctx->cancel);
    }
    nc_async_mutex_lock(&ctx->mu);
    ctx->result = res;
    ctx->done = 1;
    nc_async_cond_broadcast(&ctx->done_cv);
    nc_async_mutex_unlock(&ctx->mu);
    NC_SASYNC_THREAD_RETURN;
}

static inline nc_async_timeout_result_t nc_async_timeout_ms(
    nc_sasync_fn fn,
    void* arg,
    int64_t timeout_ms,
    nc_sasync_cancel_t* parent_cancel
) {
    nc_async_timeout_result_t out;
    nc_sasync_timeout_ctx_t ctx;
    nc_async_thread_t thread;
    int64_t deadline;

    memset(&out, 0, sizeof(out));
    if (!fn) return out;

    memset(&ctx, 0, sizeof(ctx));
    ctx.fn = fn;
    ctx.arg = arg;
    ctx.cancel = parent_cancel
        ? nc_sasync_cancel_child(parent_cancel)
        : nc_sasync_cancel_create();
    if (!ctx.cancel) return out;

    if (nc_async_mutex_init(&ctx.mu) != 0) {
        nc_sasync_cancel_release(ctx.cancel);
        return out;
    }
    if (nc_async_cond_init(&ctx.done_cv) != 0) {
        nc_async_mutex_destroy(&ctx.mu);
        nc_sasync_cancel_release(ctx.cancel);
        return out;
    }

    if (timeout_ms <= 0) {
        out.timed_out = true;
        nc_sasync_cancel_trigger_reason(ctx.cancel, "timeout");
        nc_async_cond_destroy(&ctx.done_cv);
        nc_async_mutex_destroy(&ctx.mu);
        nc_sasync_cancel_release(ctx.cancel);
        return out;
    }

    deadline = nc_async_deadline_from_timeout(timeout_ms);
    if (nc_sasync_thread_spawn(&thread, nc_sasync_timeout_worker, &ctx) != NC_ASYNC_OK) {
        nc_async_cond_destroy(&ctx.done_cv);
        nc_async_mutex_destroy(&ctx.mu);
        nc_sasync_cancel_release(ctx.cancel);
        return out;
    }

    if (parent_cancel) {
        nc_sasync_cancel_register_waiter(parent_cancel, &ctx.mu, &ctx.done_cv);
    }

    nc_async_mutex_lock(&ctx.mu);
    while (!ctx.done) {
        int64_t rem = deadline - nc_async_now_ms();
        if (rem <= 0) {
            out.timed_out = true;
            break;
        }
        if (parent_cancel && nc_sasync_cancel_is_cancelled(parent_cancel)) {
            out.cancelled = true;
            break;
        }
        (void)nc_async_cond_timedwait_ms(&ctx.done_cv, &ctx.mu, rem);
    }
    nc_async_mutex_unlock(&ctx.mu);

    if (parent_cancel) {
        nc_sasync_cancel_unregister_waiter(parent_cancel, &ctx.mu, &ctx.done_cv);
    }

    if (out.timed_out) {
        nc_sasync_cancel_trigger_reason(ctx.cancel, "timeout");
    } else if (out.cancelled) {
        nc_sasync_cancel_trigger_reason(ctx.cancel, "parent_cancelled");
    }

    /* Always join worker cleanly before returning. */
    nc_sasync_thread_join(thread);

    if (!out.timed_out && !out.cancelled) {
        out.completed = true;
        out.result = ctx.result;
    }

    nc_async_cond_destroy(&ctx.done_cv);
    nc_async_mutex_destroy(&ctx.mu);
    nc_sasync_cancel_release(ctx.cancel);
    return out;
}

/* ============================================================================
 * Race / Select Combinators (nc_async_race_2, nc_async_select_any)
 * ============================================================================ */

typedef struct {
    int64_t winner_index; /* -1 on error or empty task list */
    bool    completed;
    int64_t result;
} nc_async_select_result_t;

typedef struct {
    nc_sasync_fn fn;
    void*            arg;
} nc_async_task_spec_t;

typedef struct {
    nc_async_mutex_t    mu;
    nc_async_cond_t     done_cv;
    int                     has_winner;
    int64_t                 winner_index;
    int64_t                 winner_result;
    size_t                  finished_count;
} nc_sasync_race_shared_t;

typedef struct {
    nc_sasync_race_shared_t* shared;
    nc_sasync_fn             fn;
    void*                        arg;
    nc_sasync_cancel_t*      cancel;
    size_t                       index;
    nc_async_thread_t        thread;
    int                          started;
} nc_sasync_race_slot_t;

static inline NC_SASYNC_THREAD_RET nc_sasync_race_worker(void* raw) {
    nc_sasync_race_slot_t* slot = (nc_sasync_race_slot_t*)raw;
    int64_t res = 0;
    if (slot->fn) {
        res = slot->fn(slot->arg, slot->cancel);
    }
    nc_async_mutex_lock(&slot->shared->mu);
    if (!slot->shared->has_winner) {
        slot->shared->has_winner = 1;
        slot->shared->winner_index = (int64_t)slot->index;
        slot->shared->winner_result = res;
        nc_async_cond_broadcast(&slot->shared->done_cv);
    }
    slot->shared->finished_count++;
    nc_async_mutex_unlock(&slot->shared->mu);
    NC_SASYNC_THREAD_RETURN;
}

static inline nc_async_select_result_t nc_async_select_any(
    const nc_async_task_spec_t* tasks,
    size_t count,
    nc_sasync_cancel_t* parent_cancel
) {
    nc_async_select_result_t out;
    nc_sasync_race_shared_t shared;
    nc_sasync_race_slot_t* slots;
    nc_sasync_cancel_t* race_cancel;
    size_t i;

    out.winner_index = -1;
    out.completed = false;
    out.result = 0;
    if (!tasks || count == 0U) return out;

    memset(&shared, 0, sizeof(shared));
    shared.winner_index = -1;
    if (nc_async_mutex_init(&shared.mu) != 0) return out;
    if (nc_async_cond_init(&shared.done_cv) != 0) {
        nc_async_mutex_destroy(&shared.mu);
        return out;
    }

    race_cancel = parent_cancel
        ? nc_sasync_cancel_child(parent_cancel)
        : nc_sasync_cancel_create();
    slots = (nc_sasync_race_slot_t*)calloc(count, sizeof(nc_sasync_race_slot_t));
    if (!race_cancel || !slots) {
        free(slots);
        nc_sasync_cancel_release(race_cancel);
        nc_async_cond_destroy(&shared.done_cv);
        nc_async_mutex_destroy(&shared.mu);
        return out;
    }

    for (i = 0U; i < count; i++) {
        slots[i].shared = &shared;
        slots[i].fn = tasks[i].fn;
        slots[i].arg = tasks[i].arg;
        slots[i].index = i;
        slots[i].cancel = nc_sasync_cancel_child(race_cancel);
        if (!slots[i].cancel) {
            nc_sasync_cancel_trigger_reason(race_cancel, "spawn_failed");
            break;
        }
        if (nc_sasync_thread_spawn(&slots[i].thread, nc_sasync_race_worker, &slots[i]) != NC_ASYNC_OK) {
            nc_sasync_cancel_trigger_reason(race_cancel, "spawn_failed");
            break;
        }
        slots[i].started = 1;
    }

    nc_async_mutex_lock(&shared.mu);
    while (!shared.has_winner && shared.finished_count < count) {
        int any_running = 0;
        for (i = 0U; i < count; i++) {
            if (slots[i].started) any_running = 1;
        }
        if (!any_running) break;
        nc_async_cond_wait(&shared.done_cv, &shared.mu);
    }
    if (shared.has_winner) {
        out.completed = true;
        out.winner_index = shared.winner_index;
        out.result = shared.winner_result;
    }
    nc_async_mutex_unlock(&shared.mu);

    /* Immediately cancel all losing tasks. */
    for (i = 0U; i < count; i++) {
        if ((int64_t)i != out.winner_index && slots[i].cancel) {
            nc_sasync_cancel_trigger_reason(slots[i].cancel, "lost_race");
        }
    }

    /* Join every spawned thread cleanly (0 orphans, 0 leaks). */
    for (i = 0U; i < count; i++) {
        if (slots[i].started) {
            nc_sasync_thread_join(slots[i].thread);
        }
        nc_sasync_cancel_release(slots[i].cancel);
    }

    free(slots);
    nc_sasync_cancel_release(race_cancel);
    nc_async_cond_destroy(&shared.done_cv);
    nc_async_mutex_destroy(&shared.mu);
    return out;
}

static inline nc_async_select_result_t nc_async_race_2(
    nc_sasync_fn fn_a,
    void* arg_a,
    nc_sasync_fn fn_b,
    void* arg_b,
    nc_sasync_cancel_t* parent_cancel
) {
    nc_async_task_spec_t specs[2];
    specs[0].fn = fn_a;
    specs[0].arg = arg_a;
    specs[1].fn = fn_b;
    specs[1].arg = arg_b;
    return nc_async_select_any(specs, 2U, parent_cancel);
}

/* ============================================================================
 * Bounded Async MPMC Channel (nc_sasync_chan_t)
 *
 * Uses cancel waiter registration for immediate wakeup on cancellation
 * or close, with backpressure and graceful close draining.
 * ============================================================================ */

typedef struct {
    int64_t*             buf;
    size_t               cap;
    size_t               head;
    size_t               tail;
    size_t               count;
    int                  closed;
    nc_async_mutex_t mu;
    nc_async_cond_t  not_empty;
    nc_async_cond_t  not_full;
} nc_sasync_chan_t;

static inline nc_sasync_chan_t* nc_sasync_chan_create(size_t cap) {
    nc_sasync_chan_t* ch;
    if (cap == 0U || cap > SIZE_MAX / sizeof(int64_t)) return NULL;
    ch = (nc_sasync_chan_t*)calloc(1U, sizeof(*ch));
    if (!ch) return NULL;
    ch->buf = (int64_t*)malloc(cap * sizeof(int64_t));
    if (!ch->buf) {
        free(ch);
        return NULL;
    }
    if (nc_async_mutex_init(&ch->mu) != 0) {
        free(ch->buf);
        free(ch);
        return NULL;
    }
    if (nc_async_cond_init(&ch->not_empty) != 0) {
        nc_async_mutex_destroy(&ch->mu);
        free(ch->buf);
        free(ch);
        return NULL;
    }
    if (nc_async_cond_init(&ch->not_full) != 0) {
        nc_async_cond_destroy(&ch->not_empty);
        nc_async_mutex_destroy(&ch->mu);
        free(ch->buf);
        free(ch);
        return NULL;
    }
    ch->cap = cap;
    return ch;
}

static inline void nc_sasync_chan_close(nc_sasync_chan_t* ch) {
    if (!ch) return;
    nc_async_mutex_lock(&ch->mu);
    ch->closed = 1;
    nc_async_cond_broadcast(&ch->not_empty);
    nc_async_cond_broadcast(&ch->not_full);
    nc_async_mutex_unlock(&ch->mu);
}

static inline bool nc_sasync_chan_is_closed(const nc_sasync_chan_t* ch) {
    int c;
    nc_async_mutex_t* mu;
    if (!ch) return true;
    mu = (nc_async_mutex_t*)&ch->mu;
    nc_async_mutex_lock(mu);
    c = ch->closed;
    nc_async_mutex_unlock(mu);
    return c != 0;
}

static inline size_t nc_sasync_chan_len(const nc_sasync_chan_t* ch) {
    size_t n;
    nc_async_mutex_t* mu;
    if (!ch) return 0U;
    mu = (nc_async_mutex_t*)&ch->mu;
    nc_async_mutex_lock(mu);
    n = ch->count;
    nc_async_mutex_unlock(mu);
    return n;
}

static inline void nc_sasync_chan_destroy(nc_sasync_chan_t* ch) {
    if (!ch) return;
    free(ch->buf);
    nc_async_cond_destroy(&ch->not_full);
    nc_async_cond_destroy(&ch->not_empty);
    nc_async_mutex_destroy(&ch->mu);
    free(ch);
}

static inline int nc_sasync_chan_try_send(nc_sasync_chan_t* ch, int64_t val) {
    if (!ch || !ch->buf) return NC_ASYNC_ERR;
    nc_async_mutex_lock(&ch->mu);
    if (ch->closed) {
        nc_async_mutex_unlock(&ch->mu);
        return NC_ASYNC_CLOSED;
    }
    if (ch->count == ch->cap) {
        nc_async_mutex_unlock(&ch->mu);
        return NC_ASYNC_FULL;
    }
    ch->buf[ch->tail] = val;
    ch->tail = (ch->tail + 1U) % ch->cap;
    ch->count++;
    nc_async_cond_signal(&ch->not_empty);
    nc_async_mutex_unlock(&ch->mu);
    return NC_ASYNC_OK;
}

static inline int nc_sasync_chan_try_recv(nc_sasync_chan_t* ch, int64_t* out_val) {
    if (!ch || !out_val || !ch->buf) return NC_ASYNC_ERR;
    nc_async_mutex_lock(&ch->mu);
    if (ch->count == 0U) {
        int closed = ch->closed;
        nc_async_mutex_unlock(&ch->mu);
        return closed ? NC_ASYNC_CLOSED : NC_ASYNC_EMPTY;
    }
    *out_val = ch->buf[ch->head];
    ch->head = (ch->head + 1U) % ch->cap;
    ch->count--;
    nc_async_cond_signal(&ch->not_full);
    nc_async_mutex_unlock(&ch->mu);
    return NC_ASYNC_OK;
}

static inline int nc_sasync_chan_send(
    nc_sasync_chan_t* ch,
    int64_t val,
    nc_sasync_cancel_t* cancel
) {
    int rc = NC_ASYNC_OK;
    if (!ch || !ch->buf) return NC_ASYNC_ERR;
    if (cancel) {
        nc_sasync_cancel_register_waiter(cancel, &ch->mu, &ch->not_full);
    }

    nc_async_mutex_lock(&ch->mu);
    while (ch->count == ch->cap && !ch->closed) {
        if (cancel && nc_sasync_cancel_is_cancelled(cancel)) {
            rc = NC_ASYNC_CANCELLED;
            break;
        }
        if (cancel) {
            int64_t dl = nc_sasync_cancel_deadline_ms(cancel);
            if (dl > 0) {
                int64_t rem = dl - nc_async_now_ms();
                if (rem <= 0) {
                    rc = NC_ASYNC_CANCELLED;
                    break;
                }
                (void)nc_async_cond_timedwait_ms(&ch->not_full, &ch->mu, rem);
                continue;
            }
        }
        nc_async_cond_wait(&ch->not_full, &ch->mu);
    }
    if (rc == NC_ASYNC_OK) {
        if (ch->closed) {
            rc = NC_ASYNC_CLOSED;
        } else {
            ch->buf[ch->tail] = val;
            ch->tail = (ch->tail + 1U) % ch->cap;
            ch->count++;
            nc_async_cond_signal(&ch->not_empty);
        }
    }
    nc_async_mutex_unlock(&ch->mu);

    if (cancel) {
        nc_sasync_cancel_unregister_waiter(cancel, &ch->mu, &ch->not_full);
    }
    return rc;
}

static inline int nc_sasync_chan_recv(
    nc_sasync_chan_t* ch,
    int64_t* out_val,
    nc_sasync_cancel_t* cancel
) {
    int rc = NC_ASYNC_OK;
    if (!ch || !out_val || !ch->buf) return NC_ASYNC_ERR;
    if (cancel) {
        nc_sasync_cancel_register_waiter(cancel, &ch->mu, &ch->not_empty);
    }

    nc_async_mutex_lock(&ch->mu);
    while (ch->count == 0U && !ch->closed) {
        if (cancel && nc_sasync_cancel_is_cancelled(cancel)) {
            rc = NC_ASYNC_CANCELLED;
            break;
        }
        if (cancel) {
            int64_t dl = nc_sasync_cancel_deadline_ms(cancel);
            if (dl > 0) {
                int64_t rem = dl - nc_async_now_ms();
                if (rem <= 0) {
                    rc = NC_ASYNC_CANCELLED;
                    break;
                }
                (void)nc_async_cond_timedwait_ms(&ch->not_empty, &ch->mu, rem);
                continue;
            }
        }
        nc_async_cond_wait(&ch->not_empty, &ch->mu);
    }
    if (rc == NC_ASYNC_OK) {
        if (ch->count == 0U) {
            rc = NC_ASYNC_CLOSED;
        } else {
            *out_val = ch->buf[ch->head];
            ch->head = (ch->head + 1U) % ch->cap;
            ch->count--;
            nc_async_cond_signal(&ch->not_full);
        }
    }
    nc_async_mutex_unlock(&ch->mu);

    if (cancel) {
        nc_sasync_cancel_unregister_waiter(cancel, &ch->mu, &ch->not_empty);
    }
    return rc;
}

/* ============================================================================
 * int64_t-Handle C Wrappers (nc_sasync_*) for .nc Codegen
 * ============================================================================ */

/* Cancel token handles */
static inline int64_t nc_sasync_cancel_new(void) {
    return (int64_t)(uintptr_t)nc_sasync_cancel_create();
}

static inline int64_t nc_sasync_cancel_new_child(int64_t parent_handle) {
    return (int64_t)(uintptr_t)nc_sasync_cancel_child(
        (nc_sasync_cancel_t*)(uintptr_t)parent_handle
    );
}

static inline void nc_sasync_cancel_fire(int64_t handle) {
    nc_sasync_cancel_trigger((nc_sasync_cancel_t*)(uintptr_t)handle);
}

static inline void nc_sasync_cancel_set_timeout_ms(int64_t handle, int64_t delay_ms) {
    nc_sasync_cancel_after_ms((nc_sasync_cancel_t*)(uintptr_t)handle, delay_ms);
}

static inline int64_t nc_sasync_cancel_check(int64_t handle) {
    return nc_sasync_cancel_is_cancelled((const nc_sasync_cancel_t*)(uintptr_t)handle)
        ? 1
        : 0;
}

static inline void nc_sasync_cancel_free(int64_t handle) {
    nc_sasync_cancel_release((nc_sasync_cancel_t*)(uintptr_t)handle);
}

/* Interruptible sleep handle wrapper */
static inline int64_t nc_sasync_sleep(int64_t ms, int64_t cancel_handle) {
    return (int64_t)nc_sasync_sleep_ms(
        ms,
        (nc_sasync_cancel_t*)(uintptr_t)cancel_handle
    );
}

/* TaskGroup handles */
static inline int64_t nc_sasync_group_new(int64_t parent_cancel_handle) {
    return (int64_t)(uintptr_t)nc_task_group_create(
        (nc_sasync_cancel_t*)(uintptr_t)parent_cancel_handle
    );
}

static inline int64_t nc_sasync_group_cancel_token(int64_t group_handle) {
    return (int64_t)(uintptr_t)nc_task_group_cancel_token(
        (nc_task_group_t*)(uintptr_t)group_handle
    );
}

static inline int64_t nc_sasync_group_spawn(
    int64_t group_handle,
    nc_sasync_fn fn,
    void* arg,
    int64_t cancel_handle
) {
    return (int64_t)nc_task_group_spawn(
        (nc_task_group_t*)(uintptr_t)group_handle,
        fn,
        arg,
        (nc_sasync_cancel_t*)(uintptr_t)cancel_handle
    );
}

static inline void nc_sasync_group_fail(int64_t group_handle, int64_t err_code) {
    nc_task_group_fail_and_cancel((nc_task_group_t*)(uintptr_t)group_handle, err_code);
}

static inline int64_t nc_sasync_group_wait_all(int64_t group_handle) {
    return nc_task_group_wait_all((nc_task_group_t*)(uintptr_t)group_handle);
}

static inline int64_t nc_sasync_group_result_at(int64_t group_handle, int64_t idx) {
    if (idx < 0) return 0;
    return nc_task_group_result_at(
        (const nc_task_group_t*)(uintptr_t)group_handle,
        (size_t)idx
    );
}

static inline int64_t nc_sasync_group_count(int64_t group_handle) {
    return (int64_t)nc_task_group_task_count(
        (const nc_task_group_t*)(uintptr_t)group_handle
    );
}

static inline void nc_sasync_group_free(int64_t group_handle) {
    nc_task_group_destroy((nc_task_group_t*)(uintptr_t)group_handle);
}

/* Channel handles */
static inline int64_t nc_sasync_chan_new(int64_t cap) {
    if (cap <= 0) return 0;
    return (int64_t)(uintptr_t)nc_sasync_chan_create((size_t)cap);
}

static inline int64_t nc_sasync_chan_send_h(
    int64_t chan_handle,
    int64_t val,
    int64_t cancel_handle
) {
    return (int64_t)nc_sasync_chan_send(
        (nc_sasync_chan_t*)(uintptr_t)chan_handle,
        val,
        (nc_sasync_cancel_t*)(uintptr_t)cancel_handle
    );
}

static inline int64_t nc_sasync_chan_recv_h(
    int64_t chan_handle,
    int64_t* out_val,
    int64_t cancel_handle
) {
    return (int64_t)nc_sasync_chan_recv(
        (nc_sasync_chan_t*)(uintptr_t)chan_handle,
        out_val,
        (nc_sasync_cancel_t*)(uintptr_t)cancel_handle
    );
}

static inline int64_t nc_sasync_chan_try_send_h(int64_t chan_handle, int64_t val) {
    return (int64_t)nc_sasync_chan_try_send(
        (nc_sasync_chan_t*)(uintptr_t)chan_handle,
        val
    );
}

static inline int64_t nc_sasync_chan_try_recv_h(int64_t chan_handle, int64_t* out_val) {
    return (int64_t)nc_sasync_chan_try_recv(
        (nc_sasync_chan_t*)(uintptr_t)chan_handle,
        out_val
    );
}

static inline void nc_sasync_chan_close_h(int64_t chan_handle) {
    nc_sasync_chan_close((nc_sasync_chan_t*)(uintptr_t)chan_handle);
}

static inline int64_t nc_sasync_chan_len_h(int64_t chan_handle) {
    return (int64_t)nc_sasync_chan_len((const nc_sasync_chan_t*)(uintptr_t)chan_handle);
}

static inline void nc_sasync_chan_free(int64_t chan_handle) {
    nc_sasync_chan_destroy((nc_sasync_chan_t*)(uintptr_t)chan_handle);
}

/* Timeout & Race handles */
static inline int64_t nc_sasync_timeout_call(
    nc_sasync_fn fn,
    void* arg,
    int64_t timeout_ms,
    int64_t parent_cancel_handle,
    int64_t* out_timed_out
) {
    nc_async_timeout_result_t r = nc_async_timeout_ms(
        fn,
        arg,
        timeout_ms,
        (nc_sasync_cancel_t*)(uintptr_t)parent_cancel_handle
    );
    if (out_timed_out) *out_timed_out = r.timed_out ? 1 : 0;
    return r.completed ? r.result : 0;
}

static inline int64_t nc_sasync_race2_call(
    nc_sasync_fn fn_a,
    void* arg_a,
    nc_sasync_fn fn_b,
    void* arg_b,
    int64_t parent_cancel_handle,
    int64_t* out_winner_idx
) {
    nc_async_select_result_t r = nc_async_race_2(
        fn_a, arg_a,
        fn_b, arg_b,
        (nc_sasync_cancel_t*)(uintptr_t)parent_cancel_handle
    );
    if (out_winner_idx) *out_winner_idx = r.winner_index;
    return r.completed ? r.result : 0;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_ASYNC_STRUCTURED_H */
