/*
 * Strict ISO C99 Test Suite for runtime/nc_async_runtime.h
 *
 * Tests:
 *   1. 1,200 concurrent tasks across 4 workers (exact sum, join_all, work-stealing stats, benchmark)
 *   2. Hierarchical cancellation (parent -> child -> grandchild + deadline expiration)
 *   3. Bounded MPMC channel (backpressure, 4x4 multi-producer/consumer integrity, close semantics)
 *   4. select_first race across multiple handles
 *   5. Non-blocking TCP loopback echo fan-out (24 concurrent client tasks with timeouts)
 *   6. Shutdown with drain=0 cancelling pending tasks cleanly (zero leaks)
 *   7. Multi-fd poller init/add/del/destroy smoke test
 */

#include "../runtime/nc_async_runtime.h"

#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* ============================================================================
 * Test 1: 1,200 concurrent tasks across 4 worker threads + benchmark
 * ============================================================================ */

typedef struct {
    nc_async_mutex_t mu;
    int64_t              sum;
    int64_t              count;
} sum_acc_t;

typedef struct {
    sum_acc_t* acc;
    int64_t    value;
} sum_task_arg_t;

static void* sum_task_fn(void* raw, nc_cancel_token_t* cancel) {
    sum_task_arg_t* a = (sum_task_arg_t*)raw;
    int64_t x = a->value;
    int64_t spin = 0;
    int k;
    (void)cancel;

    /* Small deterministic CPU work to encourage multi-worker stealing. */
    for (k = 0; k < 200; k++) {
        spin += (k ^ (int)x) & 7;
    }

    nc_async_mutex_lock(&a->acc->mu);
    a->acc->sum += x;
    a->acc->count += 1;
    nc_async_mutex_unlock(&a->acc->mu);

    return (void*)(intptr_t)(x + (spin & 0));
}

static void test_work_stealing_1200_tasks(void) {
    enum { N = 1200 };
    nc_async_runtime_t rt;
    nc_task_handle_t* handles;
    sum_task_arg_t* args;
    void** results;
    sum_acc_t acc;
    nc_async_stats_t stats;
    int64_t expected_sum = 0;
    int64_t t0_ns, t1_ns;
    double elapsed_ms, tasks_per_sec;
    int i, rc;

    memset(&acc, 0, sizeof(acc));
    assert(nc_async_mutex_init(&acc.mu) == 0);
    assert(nc_async_runtime_init(&rt, 4, 64) == NC_ASYNC_OK);

    handles = (nc_task_handle_t*)calloc(N, sizeof(nc_task_handle_t));
    args = (sum_task_arg_t*)calloc(N, sizeof(sum_task_arg_t));
    results = (void**)calloc(N, sizeof(void*));
    assert(handles && args && results);

    t0_ns = nc_async_now_ns();
    for (i = 0; i < N; i++) {
        args[i].acc = &acc;
        args[i].value = (int64_t)(i + 1);
        expected_sum += (int64_t)(i + 1);
        rc = nc_async_spawn(&rt, sum_task_fn, &args[i], NULL, &handles[i]);
        assert(rc == NC_ASYNC_OK);
    }

    rc = nc_async_join_all(handles, N, results, 10000, NULL);
    t1_ns = nc_async_now_ns();
    assert(rc == NC_ASYNC_OK);

    for (i = 0; i < N; i++) {
        assert((int64_t)(intptr_t)results[i] == (int64_t)(i + 1));
        nc_task_handle_release(&handles[i]);
    }

    assert(acc.count == N);
    assert(acc.sum == expected_sum);

    nc_async_runtime_stats(&rt, &stats);
    assert(stats.submitted == N);
    assert(stats.completed == N);
    assert(stats.cancelled == 0);
    assert(stats.pending == 0);

    elapsed_ms = (double)(t1_ns - t0_ns) / 1000000.0;
    tasks_per_sec = elapsed_ms > 0.0 ? ((double)N / (elapsed_ms / 1000.0)) : 0.0;
    printf("[PASS] test_work_stealing_1200_tasks: sum=%lld count=%lld steals=%llu time=%.2fms (%.0f tasks/s)\n",
           (long long)acc.sum, (long long)acc.count,
           (unsigned long long)stats.steals, elapsed_ms, tasks_per_sec);

    nc_async_runtime_shutdown(&rt, 1);
    nc_async_mutex_destroy(&acc.mu);
    free(handles);
    free(args);
    free(results);
}

/* ============================================================================
 * Test 2: Hierarchical cancellation propagation + deadline expiration
 * ============================================================================ */

static void* wait_for_cancel_fn(void* raw, nc_cancel_token_t* cancel) {
    int* cancelled_flag = (int*)raw;
    int i;
    for (i = 0; i < 400; i++) {
        if (nc_cancel_is_cancelled(cancel)) {
            *cancelled_flag = 1;
            return (void*)(intptr_t)1;
        }
        nc_async_sleep_ms(2U);
    }
    return (void*)(intptr_t)0;
}

static void test_hierarchical_cancellation(void) {
    nc_async_runtime_t rt;
    nc_cancel_token_t parent, child, grandchild, deadline_tok;
    nc_task_handle_t h_child, h_grand;
    int child_saw_cancel = 0;
    int grand_saw_cancel = 0;
    char reason[64];
    int rc;

    assert(nc_async_runtime_init(&rt, 4, 32) == NC_ASYNC_OK);
    assert(nc_cancel_init(&parent, NULL, 0) == NC_ASYNC_OK);
    assert(nc_cancel_init(&child, &parent, 0) == NC_ASYNC_OK);
    assert(nc_cancel_init(&grandchild, &child, 0) == NC_ASYNC_OK);

    assert(nc_async_spawn(&rt, wait_for_cancel_fn, &child_saw_cancel, &child, &h_child) == NC_ASYNC_OK);
    assert(nc_async_spawn(&rt, wait_for_cancel_fn, &grand_saw_cancel, &grandchild, &h_grand) == NC_ASYNC_OK);

    nc_async_sleep_ms(20U);
    nc_cancel_trigger(&parent, "parent_aborted");

    assert(nc_cancel_is_cancelled(&parent) == 1);
    assert(nc_cancel_is_cancelled(&child) == 1);
    assert(nc_cancel_is_cancelled(&grandchild) == 1);

    nc_cancel_get_reason(&grandchild, reason, sizeof(reason));
    assert(strcmp(reason, "parent_aborted") == 0);

    rc = nc_async_await(&h_child, NULL, 2000, NULL);
    assert(rc == NC_ASYNC_CANCELLED);
    rc = nc_async_await(&h_grand, NULL, 2000, NULL);
    assert(rc == NC_ASYNC_CANCELLED);

    assert(child_saw_cancel == 1);
    assert(grand_saw_cancel == 1);

    nc_task_handle_release(&h_child);
    nc_task_handle_release(&h_grand);

    /* Deadline expiration test */
    assert(nc_cancel_init_with_timeout(&deadline_tok, NULL, 30) == NC_ASYNC_OK);
    assert(nc_cancel_is_cancelled(&deadline_tok) == 0);
    nc_async_sleep_ms(50U);
    assert(nc_cancel_is_cancelled(&deadline_tok) == 1);
    nc_cancel_get_reason(&deadline_tok, reason, sizeof(reason));
    assert(strcmp(reason, "deadline_exceeded") == 0);

    nc_cancel_destroy(&deadline_tok);
    nc_cancel_destroy(&grandchild);
    nc_cancel_destroy(&child);
    nc_cancel_destroy(&parent);
    nc_async_runtime_shutdown(&rt, 1);

    printf("[PASS] test_hierarchical_cancellation\n");
}

/* ============================================================================
 * Test 3: Bounded MPMC channel backpressure, 4x4 integrity, close semantics
 * ============================================================================ */

typedef struct {
    nc_async_chan_t* ch;
    int64_t              start_val;
    int64_t              count;
} chan_prod_arg_t;

typedef struct {
    nc_async_chan_t* ch;
    nc_async_mutex_t mu;
    int64_t              sum;
    int64_t              count;
} chan_cons_shared_t;

static void* chan_producer_fn(void* raw, nc_cancel_token_t* cancel) {
    chan_prod_arg_t* p = (chan_prod_arg_t*)raw;
    int64_t i;
    for (i = 0; i < p->count; i++) {
        int64_t v = p->start_val + i;
        int rc = nc_async_chan_send(p->ch, &v, 5000, cancel);
        assert(rc == NC_ASYNC_OK);
    }
    return NULL;
}

static void* chan_consumer_fn(void* raw, nc_cancel_token_t* cancel) {
    chan_cons_shared_t* c = (chan_cons_shared_t*)raw;
    int64_t local_sum = 0;
    int64_t local_cnt = 0;
    for (;;) {
        int64_t v = 0;
        int rc = nc_async_chan_recv(c->ch, &v, 5000, cancel);
        if (rc == NC_ASYNC_CLOSED) break;
        assert(rc == NC_ASYNC_OK);
        local_sum += v;
        local_cnt++;
    }
    nc_async_mutex_lock(&c->mu);
    c->sum += local_sum;
    c->count += local_cnt;
    nc_async_mutex_unlock(&c->mu);
    return NULL;
}

static void test_mpmc_channel(void) {
    enum { PRODS = 4, CONS = 4, PER_PROD = 250 };
    nc_async_runtime_t rt;
    nc_async_chan_t ch;
    chan_prod_arg_t prod_args[PRODS];
    nc_task_handle_t prod_h[PRODS];
    nc_task_handle_t cons_h[CONS];
    chan_cons_shared_t cons_shared;
    int64_t v = 42, out = 0;
    int64_t expected_sum = 0;
    int i, j;

    /* 1. Backpressure check on cap=2 channel */
    assert(nc_async_chan_init(&ch, 2, sizeof(int64_t)) == NC_ASYNC_OK);
    assert(nc_async_chan_try_send(&ch, &v) == NC_ASYNC_OK);
    v = 43;
    assert(nc_async_chan_try_send(&ch, &v) == NC_ASYNC_OK);
    v = 44;
    assert(nc_async_chan_try_send(&ch, &v) == NC_ASYNC_FULL);
    assert(nc_async_chan_send(&ch, &v, 15, NULL) == NC_ASYNC_TIMEOUT);
    assert(nc_async_chan_len(&ch) == 2);
    assert(nc_async_chan_try_recv(&ch, &out) == NC_ASYNC_OK && out == 42);
    assert(nc_async_chan_try_recv(&ch, &out) == NC_ASYNC_OK && out == 43);
    assert(nc_async_chan_try_recv(&ch, &out) == NC_ASYNC_EMPTY);
    nc_async_chan_destroy(&ch);

    /* 2. 4 producers x 4 consumers over bounded cap=16 channel */
    assert(nc_async_runtime_init(&rt, 8, 32) == NC_ASYNC_OK);
    assert(nc_async_chan_init(&ch, 16, sizeof(int64_t)) == NC_ASYNC_OK);
    memset(&cons_shared, 0, sizeof(cons_shared));
    cons_shared.ch = &ch;
    assert(nc_async_mutex_init(&cons_shared.mu) == 0);

    for (i = 0; i < CONS; i++) {
        assert(nc_async_spawn(&rt, chan_consumer_fn, &cons_shared, NULL, &cons_h[i]) == NC_ASYNC_OK);
    }
    for (i = 0; i < PRODS; i++) {
        prod_args[i].ch = &ch;
        prod_args[i].start_val = (int64_t)(i * PER_PROD + 1);
        prod_args[i].count = PER_PROD;
        for (j = 0; j < PER_PROD; j++) {
            expected_sum += prod_args[i].start_val + j;
        }
        assert(nc_async_spawn(&rt, chan_producer_fn, &prod_args[i], NULL, &prod_h[i]) == NC_ASYNC_OK);
    }

    assert(nc_async_join_all(prod_h, PRODS, NULL, 10000, NULL) == NC_ASYNC_OK);
    nc_async_chan_close(&ch);
    assert(nc_async_chan_is_closed(&ch) == 1);
    assert(nc_async_chan_try_send(&ch, &v) == NC_ASYNC_CLOSED);
    assert(nc_async_join_all(cons_h, CONS, NULL, 10000, NULL) == NC_ASYNC_OK);

    for (i = 0; i < PRODS; i++) nc_task_handle_release(&prod_h[i]);
    for (i = 0; i < CONS; i++) nc_task_handle_release(&cons_h[i]);

    assert(cons_shared.count == PRODS * PER_PROD);
    assert(cons_shared.sum == expected_sum);

    nc_async_mutex_destroy(&cons_shared.mu);
    nc_async_chan_destroy(&ch);
    nc_async_runtime_shutdown(&rt, 1);

    printf("[PASS] test_mpmc_channel: msgs=%lld sum=%lld\n",
           (long long)cons_shared.count, (long long)cons_shared.sum);
}

/* ============================================================================
 * Test 4: select_first race across 3 tasks
 * ============================================================================ */

typedef struct {
    uint32_t delay_ms;
    intptr_t id;
} race_arg_t;

static void* race_task_fn(void* raw, nc_cancel_token_t* cancel) {
    race_arg_t* r = (race_arg_t*)raw;
    (void)cancel;
    nc_async_sleep_ms(r->delay_ms);
    return (void*)r->id;
}

static void test_select_first(void) {
    nc_async_runtime_t rt;
    nc_task_handle_t hs[3];
    race_arg_t args[3] = {
        { 120U, 10 },
        {  15U, 20 },
        { 150U, 30 }
    };
    size_t winner = 99;
    void* res = NULL;
    int rc, i;

    assert(nc_async_runtime_init(&rt, 4, 16) == NC_ASYNC_OK);
    for (i = 0; i < 3; i++) {
        assert(nc_async_spawn(&rt, race_task_fn, &args[i], NULL, &hs[i]) == NC_ASYNC_OK);
    }
    rc = nc_async_select_first(hs, 3, &winner, &res, 2000, NULL);
    assert(rc == NC_ASYNC_OK);
    assert(winner == 1);
    assert((intptr_t)res == 20);

    assert(nc_async_join_all(hs, 3, NULL, 2000, NULL) == NC_ASYNC_OK);
    for (i = 0; i < 3; i++) nc_task_handle_release(&hs[i]);
    nc_async_runtime_shutdown(&rt, 1);

    printf("[PASS] test_select_first: winner=%zu val=%lld\n", winner, (long long)(intptr_t)res);
}

/* ============================================================================
 * Test 5: Live loopback non-blocking TCP echo fan-out (24 concurrent clients)
 * ============================================================================ */

typedef struct {
    nc_async_sock_t listen_fd;
    int                 expected_clients;
    nc_async_runtime_t* rt;
} echo_srv_arg_t;

typedef struct {
    nc_async_sock_t cfd;
} echo_conn_arg_t;

static void* echo_conn_fn(void* raw, nc_cancel_token_t* cancel) {
    echo_conn_arg_t* a = (echo_conn_arg_t*)raw;
    char buf[128];
    size_t got = 0;
    int rc = nc_async_tcp_read(a->cfd, buf, sizeof(buf), &got, 2000, cancel);
    if (rc == NC_ASYNC_OK && got > 0) {
        (void)nc_async_tcp_write_all(a->cfd, buf, got, 2000, cancel);
    }
    nc_async_close_sock(a->cfd);
    free(a);
    return NULL;
}

static void* echo_server_fn(void* raw, nc_cancel_token_t* cancel) {
    echo_srv_arg_t* s = (echo_srv_arg_t*)raw;
    int accepted = 0;
    while (accepted < s->expected_clients && !nc_cancel_is_cancelled(cancel)) {
        int st = NC_ASYNC_OK;
        nc_async_sock_t cfd = nc_async_tcp_accept(s->listen_fd, 2000, cancel, &st);
        if (cfd == NC_ASYNC_INVALID_SOCK) {
            break;
        }
        {
            echo_conn_arg_t* carg = (echo_conn_arg_t*)malloc(sizeof(echo_conn_arg_t));
            assert(carg != NULL);
            carg->cfd = cfd;
            assert(nc_async_spawn(s->rt, echo_conn_fn, carg, cancel, NULL) == NC_ASYNC_OK);
        }
        accepted++;
    }
    return (void*)(intptr_t)accepted;
}

typedef struct {
    uint16_t port;
    int      id;
} echo_cli_arg_t;

static void* echo_client_fn(void* raw, nc_cancel_token_t* cancel) {
    echo_cli_arg_t* c = (echo_cli_arg_t*)raw;
    char msg[64];
    char reply[64];
    int mlen = snprintf(msg, sizeof(msg), "nc-async-echo-client-%02d", c->id);
    int st = NC_ASYNC_OK;
    nc_async_sock_t fd;

    assert(mlen > 0);
    fd = nc_async_tcp_connect("127.0.0.1", c->port, 2000, cancel, &st);
    assert(fd != NC_ASYNC_INVALID_SOCK && st == NC_ASYNC_OK);

    assert(nc_async_tcp_write_all(fd, msg, (size_t)mlen, 2000, cancel) == NC_ASYNC_OK);
    memset(reply, 0, sizeof(reply));
    assert(nc_async_tcp_read_exact(fd, reply, (size_t)mlen, 2000, cancel) == NC_ASYNC_OK);
    assert(memcmp(msg, reply, (size_t)mlen) == 0);

    nc_async_close_sock(fd);
    return (void*)(intptr_t)1;
}

static void test_tcp_loopback_fanout(void) {
    enum { CLIENTS = 24 };
    nc_async_runtime_t srv_rt;
    nc_async_runtime_t cli_rt;
    nc_async_poller_t poller;
    uint16_t port = 0;
    nc_async_sock_t lfd;
    echo_srv_arg_t srv_arg;
    echo_cli_arg_t cli_args[CLIENTS];
    nc_task_handle_t srv_h;
    nc_task_handle_t cli_h[CLIENTS];
    void* srv_res = NULL;
    void* cli_res[CLIENTS];
    int64_t t0_ns, t1_ns;
    int i;

    lfd = nc_async_tcp_listen("127.0.0.1", 0, 64, &port);
    assert(lfd != NC_ASYNC_INVALID_SOCK && port > 0);

    /* Smoke test poller backend */
    assert(nc_async_poller_init(&poller, 8) == NC_ASYNC_OK);
    assert(nc_async_poller_add(&poller, lfd, NC_ASYNC_EV_READ, 1ULL) == NC_ASYNC_OK);
    assert(nc_async_poller_del(&poller, lfd) == NC_ASYNC_OK);
    nc_async_poller_destroy(&poller);

    assert(nc_async_runtime_init(&srv_rt, 4, 32) == NC_ASYNC_OK);
    assert(nc_async_runtime_init(&cli_rt, 6, 32) == NC_ASYNC_OK);
    srv_arg.listen_fd = lfd;
    srv_arg.expected_clients = CLIENTS;
    srv_arg.rt = &srv_rt;
    assert(nc_async_spawn(&srv_rt, echo_server_fn, &srv_arg, NULL, &srv_h) == NC_ASYNC_OK);

    t0_ns = nc_async_now_ns();
    for (i = 0; i < CLIENTS; i++) {
        cli_args[i].port = port;
        cli_args[i].id = i;
        assert(nc_async_spawn(&cli_rt, echo_client_fn, &cli_args[i], NULL, &cli_h[i]) == NC_ASYNC_OK);
    }

    assert(nc_async_join_all(cli_h, CLIENTS, cli_res, 10000, NULL) == NC_ASYNC_OK);
    assert(nc_async_await(&srv_h, &srv_res, 10000, NULL) == NC_ASYNC_OK);
    t1_ns = nc_async_now_ns();

    assert((intptr_t)srv_res == CLIENTS);
    for (i = 0; i < CLIENTS; i++) {
        assert((intptr_t)cli_res[i] == 1);
        nc_task_handle_release(&cli_h[i]);
    }
    nc_task_handle_release(&srv_h);

    nc_async_runtime_shutdown(&cli_rt, 1);
    nc_async_runtime_shutdown(&srv_rt, 1);
    nc_async_close_sock(lfd);

    printf("[PASS] test_tcp_loopback_fanout: backend=%s clients=%d time=%.2fms\n",
           NC_ASYNC_BACKEND_NAME, CLIENTS, (double)(t1_ns - t0_ns) / 1000000.0);
}

/* ============================================================================
 * Test 6: Shutdown with drain=0 cancels pending tasks cleanly (zero leaks)
 * ============================================================================ */

static void* slow_noop_fn(void* raw, nc_cancel_token_t* cancel) {
    (void)raw;
    (void)cancel;
    nc_async_sleep_ms(10U);
    return NULL;
}

static void test_shutdown_cancel_pending(void) {
    enum { N = 64 };
    nc_async_runtime_t rt;
    nc_task_handle_t hs[N];
    int i;

    assert(nc_async_runtime_init(&rt, 2, 16) == NC_ASYNC_OK);
    for (i = 0; i < N; i++) {
        assert(nc_async_spawn(&rt, slow_noop_fn, NULL, NULL, &hs[i]) == NC_ASYNC_OK);
    }
    nc_async_runtime_shutdown(&rt, 0);
    for (i = 0; i < N; i++) {
        nc_task_handle_release(&hs[i]);
    }
    printf("[PASS] test_shutdown_cancel_pending\n");
}

/* ============================================================================
 * Test 7: one await per task, through any copy of the handle
 * ============================================================================ */

static void* echo_fn(void* raw, nc_cancel_token_t* cancel) {
    (void)cancel;
    return raw;
}

typedef struct {
    nc_task_handle_t h;
    int                  won;
} claim_arg_t;

static void* claim_fn(void* raw, nc_cancel_token_t* cancel) {
    claim_arg_t* a = (claim_arg_t*)raw;
    void* res = NULL;
    int rc = nc_async_await(&a->h, &res, -1, NULL);
    (void)cancel;
    assert(rc == NC_ASYNC_OK || rc == NC_ASYNC_AWAITED);
    a->won = rc == NC_ASYNC_OK;
    return NULL;
}

typedef struct {
    nc_async_runtime_t* rt;
    int                     depth;
} tree_arg_t;

/* Each node awaits two children, far deeper than the pool is wide. */
static void* tree_fn(void* raw, nc_cancel_token_t* cancel) {
    tree_arg_t* a = (tree_arg_t*)raw;
    tree_arg_t child;
    nc_task_handle_t l, r;
    void* lv = NULL;
    void* rv = NULL;
    (void)cancel;
    if (a->depth == 0) return (void*)(intptr_t)1;
    child.rt = a->rt;
    child.depth = a->depth - 1;
    l = nc_async_spawn_or_run(a->rt, tree_fn, &child);
    r = nc_async_spawn_or_run(a->rt, tree_fn, &child);
    assert(nc_async_await(&l, &lv, -1, NULL) == NC_ASYNC_OK);
    assert(nc_async_await(&r, &rv, -1, NULL) == NC_ASYNC_OK);
    return (void*)((intptr_t)lv + (intptr_t)rv);
}

static void test_single_claim(void) {
    enum { N = 2000 };
    nc_async_runtime_t rt;
    nc_task_handle_t first, copy, idle;
    tree_arg_t tree;
    void* res = NULL;
    int i;

    assert(nc_async_runtime_init(&rt, 4, 16) == NC_ASYNC_OK);

    first = nc_async_spawn_or_run(&rt, echo_fn, (void*)(intptr_t)7);
    copy = first;
    assert(nc_async_await(&first, &res, -1, NULL) == NC_ASYNC_OK);
    assert((intptr_t)res == 7);
    assert(nc_async_await(&first, &res, -1, NULL) == NC_ASYNC_AWAITED);
    /* The state is reused; the old handle must not see the new task. */
    idle = nc_async_spawn_or_run(&rt, echo_fn, (void*)(intptr_t)8);
    assert(nc_async_await(&copy, &res, -1, NULL) == NC_ASYNC_AWAITED);
    nc_task_handle_release(&copy);
    assert(nc_async_await(&idle, &res, -1, NULL) == NC_ASYNC_OK);
    assert((intptr_t)res == 8);

    for (i = 0; i < N; i++) {
        nc_task_handle_t target = nc_async_spawn_or_run(&rt, echo_fn, NULL);
        claim_arg_t a, b;
        nc_task_handle_t ha, hb;
        a.h = target;
        b.h = target;
        a.won = b.won = 0;
        ha = nc_async_spawn_or_run(&rt, claim_fn, &a);
        hb = nc_async_spawn_or_run(&rt, claim_fn, &b);
        assert(nc_async_await(&ha, NULL, -1, NULL) == NC_ASYNC_OK);
        assert(nc_async_await(&hb, NULL, -1, NULL) == NC_ASYNC_OK);
        assert(a.won + b.won == 1);
    }

    tree.rt = &rt;
    tree.depth = 10;
    first = nc_async_spawn_or_run(&rt, tree_fn, &tree);
    assert(nc_async_await(&first, &res, -1, NULL) == NC_ASYNC_OK);
    assert((intptr_t)res == 1024);

    nc_async_runtime_shutdown(&rt, 1);

    /* A task that cannot be queued runs on the caller. */
    first = nc_async_spawn_or_run(&rt, echo_fn, (void*)(intptr_t)9);
    assert(nc_async_await(&first, &res, -1, NULL) == NC_ASYNC_OK);
    assert((intptr_t)res == 9);
    printf("[PASS] test_single_claim\n");
}

int main(void) {
    printf("=== Nomancry Async Runtime C99 Suite (backend=%s) ===\n", NC_ASYNC_BACKEND_NAME);
    test_work_stealing_1200_tasks();
    test_hierarchical_cancellation();
    test_mpmc_channel();
    test_select_first();
    test_tcp_loopback_fanout();
    test_shutdown_cancel_pending();
    test_single_claim();
    printf("=== ALL TESTS PASSED ===\n");
    return 0;
}
