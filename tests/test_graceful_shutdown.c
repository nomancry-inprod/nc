#define _POSIX_C_SOURCE 200809L
#include <assert.h>
#include <poll.h>
#include <pthread.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#include "nc_shutdown.h"

static int tests_passed = 0;

#define RUN_TEST(fn)                                    \
    do {                                                \
        fn();                                           \
        tests_passed++;                                 \
        printf("[PASS] %s\n", #fn);                     \
    } while (0)

static void sleep_ms(int ms) {
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    nanosleep(&ts, NULL);
}

static void test_null_safety(void) {
    nc_shutdown_destroy(NULL);
    nc_shutdown_begin(NULL);
    nc_shutdown_stop_accept(NULL);
    nc_shutdown_leave(NULL);
    nc_shutdown_unregister_signals(NULL);
    assert(nc_shutdown_init(NULL) == -1);
    assert(nc_shutdown_register_signals(NULL) == -1);
    assert(nc_shutdown_wake_fd(NULL) == -1);
    assert(nc_shutdown_poll_signal(NULL) == 0);
    assert(nc_shutdown_state(NULL) == NC_SHUTDOWN_STOPPED);
    assert(nc_shutdown_is_accepting(NULL) == false);
    assert(nc_shutdown_enter(NULL) == false);
    assert(nc_shutdown_in_flight(NULL) == 0);
    assert(nc_shutdown_drain(NULL, 10) == false);
    assert(nc_shutdown_drain_until(NULL, 10) == false);
    assert(nc_shutdown_register_hook(NULL, NULL, NULL, 0, NULL) == -1);
    assert(nc_shutdown_run_hooks(NULL) == 0);
    assert(nc_shutdown_execute(NULL, 10) == false);
}

static void test_state_machine_and_inflight(void) {
    nc_shutdown_t s;
    assert(nc_shutdown_init(&s) == 0);
    assert(nc_shutdown_state(&s) == NC_SHUTDOWN_RUNNING);
    assert(nc_shutdown_is_accepting(&s) == true);
    assert(nc_shutdown_in_flight(&s) == 0);

    assert(nc_shutdown_enter(&s) == true);
    assert(nc_shutdown_enter(&s) == true);
    assert(nc_shutdown_in_flight(&s) == 2);
    assert(s.total_entered == 2);

    /* Stop accepting; idempotent. */
    nc_shutdown_stop_accept(&s);
    nc_shutdown_begin(&s);
    assert(nc_shutdown_state(&s) == NC_SHUTDOWN_DRAINING);
    assert(nc_shutdown_is_accepting(&s) == false);

    /* New requests rejected while draining. */
    assert(nc_shutdown_enter(&s) == false);
    assert(s.total_rejected == 1);
    assert(nc_shutdown_in_flight(&s) == 2);

    /* Leave and verify underflow protection. */
    nc_shutdown_leave(&s);
    assert(nc_shutdown_in_flight(&s) == 1);
    nc_shutdown_leave(&s);
    assert(nc_shutdown_in_flight(&s) == 0);
    nc_shutdown_leave(&s); /* extra leave must not go negative */
    assert(nc_shutdown_in_flight(&s) == 0);

    nc_shutdown_destroy(&s);
}

static void test_drain_immediate_and_timeout(void) {
    nc_shutdown_t s;
    assert(nc_shutdown_init(&s) == 0);

    /* Immediate drain with 0 in-flight. */
    assert(nc_shutdown_drain(&s, 100) == true);
    assert(nc_shutdown_state(&s) == NC_SHUTDOWN_DRAINING);
    nc_shutdown_destroy(&s);

    /* Timeout when a request never leaves. */
    assert(nc_shutdown_init(&s) == 0);
    assert(nc_shutdown_enter(&s) == true);
    int64_t t0 = nc_shutdown_mono_ms();
    assert(nc_shutdown_drain(&s, 0) == false);
    assert(nc_shutdown_drain(&s, -5) == false);
    assert(nc_shutdown_drain(&s, 40) == false);
    int64_t elapsed = nc_shutdown_mono_ms() - t0;
    assert(elapsed >= 30);

    /* Overflow guard. */
    int64_t far = nc_shutdown_deadline_from_now(INT64_MAX);
    assert(far == INT64_MAX);

    nc_shutdown_leave(&s);
    assert(nc_shutdown_drain(&s, 50) == true);
    nc_shutdown_destroy(&s);
}

typedef struct {
    nc_shutdown_t* s;
    int delay_ms;
} slow_req_ctx_t;

static void* slow_req_thread(void* arg) {
    slow_req_ctx_t* ctx = (slow_req_ctx_t*)arg;
    sleep_ms(ctx->delay_ms);
    nc_shutdown_leave(ctx->s);
    return NULL;
}

static void test_multithread_drain_succeeds(void) {
    nc_shutdown_t s;
    assert(nc_shutdown_init(&s) == 0);

    pthread_t threads[4];
    slow_req_ctx_t ctxs[4];
    for (int i = 0; i < 4; i++) {
        assert(nc_shutdown_enter(&s) == true);
        ctxs[i].s = &s;
        ctxs[i].delay_ms = 15 + i * 15;
        assert(pthread_create(&threads[i], NULL, slow_req_thread, &ctxs[i]) == 0);
    }
    assert(nc_shutdown_in_flight(&s) == 4);

    int64_t t0 = nc_shutdown_mono_ms();
    bool drained = nc_shutdown_drain(&s, 1000);
    int64_t elapsed = nc_shutdown_mono_ms() - t0;
    assert(drained == true);
    assert(nc_shutdown_in_flight(&s) == 0);
    assert(elapsed >= 45 && elapsed < 900);

    for (int i = 0; i < 4; i++) {
        assert(pthread_join(threads[i], NULL) == 0);
    }
    nc_shutdown_destroy(&s);
}

typedef struct {
    nc_shutdown_t* s;
    int entered;
} racer_ctx_t;

static void* racer_thread(void* arg) {
    racer_ctx_t* ctx = (racer_ctx_t*)arg;
    ctx->entered = 0;
    for (int i = 0; i < 200; i++) {
        if (nc_shutdown_enter(ctx->s)) {
            ctx->entered++;
            sleep_ms(1);
            nc_shutdown_leave(ctx->s);
        } else {
            break;
        }
    }
    return NULL;
}

static void test_multithread_enter_drain_race(void) {
    nc_shutdown_t s;
    assert(nc_shutdown_init(&s) == 0);

    const int n_threads = 6;
    pthread_t threads[6];
    racer_ctx_t ctxs[6];
    for (int i = 0; i < n_threads; i++) {
        ctxs[i].s = &s;
        ctxs[i].entered = 0;
        assert(pthread_create(&threads[i], NULL, racer_thread, &ctxs[i]) == 0);
    }

    sleep_ms(15);
    nc_shutdown_begin(&s);
    assert(nc_shutdown_drain(&s, 2000) == true);
    assert(nc_shutdown_in_flight(&s) == 0);

    int64_t sum = 0;
    for (int i = 0; i < n_threads; i++) {
        assert(pthread_join(threads[i], NULL) == 0);
        sum += ctxs[i].entered;
    }
    assert(sum == s.total_entered);
    assert(sum > 0);
    assert(nc_shutdown_enter(&s) == false);
    nc_shutdown_destroy(&s);
}

static void test_posix_sigterm_and_sigint(void) {
    nc_shutdown_t s;
    assert(nc_shutdown_init(&s) == 0);
    assert(nc_shutdown_register_signals(&s) == 0);
    assert(nc_shutdown_register_signals(&s) == 0); /* idempotent */

    int wfd = nc_shutdown_wake_fd(&s);
    assert(wfd >= 0);
    assert(nc_shutdown_poll_signal(&s) == 0);
    assert(nc_shutdown_is_accepting(&s) == true);

    /* Raise SIGTERM and verify self-pipe wakes poll(). */
    assert(raise(SIGTERM) == 0);
    struct pollfd pfd;
    pfd.fd = wfd;
    pfd.events = POLLIN;
    pfd.revents = 0;
    int pr = poll(&pfd, 1, 500);
    assert(pr == 1);
    assert((pfd.revents & POLLIN) != 0);

    int sig = nc_shutdown_poll_signal(&s);
    assert(sig == SIGTERM);
    assert(nc_shutdown_is_accepting(&s) == false);
    assert(nc_shutdown_state(&s) == NC_SHUTDOWN_DRAINING);
    assert(s.last_signal == SIGTERM);

    /* Unregister resets global flag and restores handler; re-register for SIGINT. */
    nc_shutdown_unregister_signals(&s);
    assert(nc_shutdown_wake_fd(&s) == -1);
    nc_shutdown_destroy(&s);

    assert(nc_shutdown_init(&s) == 0);
    assert(nc_shutdown_register_signals(&s) == 0);
    assert(nc_shutdown_is_accepting(&s) == true);
    assert(raise(SIGINT) == 0);
    assert(nc_shutdown_is_accepting(&s) == false);
    assert(nc_shutdown_poll_signal(&s) == SIGINT);
    assert(s.last_signal == SIGINT);
    nc_shutdown_destroy(&s);
}

typedef struct {
    nc_shutdown_t* s;
    int log[16];
    size_t len;
} hook_log_t;

typedef struct {
    hook_log_t* log;
    int id;
    bool check_unlocked;
} hook_item_t;

static void record_hook(void* ctx) {
    hook_item_t* item = (hook_item_t*)ctx;
    if (item->check_unlocked) {
        /* Must not deadlock when calling back into shutdown state/in_flight. */
        assert(nc_shutdown_state(item->log->s) == NC_SHUTDOWN_STOPPED);
        assert(nc_shutdown_in_flight(item->log->s) == 0);
    }
    assert(item->log->len < 16);
    item->log->log[item->log->len++] = item->id;
}

static void test_ordered_shutdown_hooks(void) {
    nc_shutdown_t s;
    assert(nc_shutdown_init(&s) == 0);

    hook_log_t hlog;
    memset(&hlog, 0, sizeof(hlog));
    hlog.s = &s;

    hook_item_t items[5] = {
        { &hlog, 901, true  }, /* priority 90 (DB #1) */
        { &hlog, 501, false }, /* priority 50 (worker #1) */
        { &hlog, 101, true  }, /* priority 10 (listener #1) */
        { &hlog, 502, false }, /* priority 50 (worker #2, FIFO tie-break) */
        { &hlog, 902, false }  /* priority 90 (DB #2, FIFO tie-break) */
    };

    assert(nc_shutdown_register_hook(&s, NULL, NULL, 10, "bad") == -1);
    assert(nc_shutdown_register_hook(&s, record_hook, &items[0], 90, "db_pool_1") == 0);
    assert(nc_shutdown_register_hook(&s, record_hook, &items[1], 50, "workers_1") == 0);
    assert(nc_shutdown_register_hook(&s, record_hook, &items[2], 10, "listener") == 0);
    assert(nc_shutdown_register_hook(&s, record_hook, &items[3], 50, "workers_2") == 0);
    assert(nc_shutdown_register_hook(&s, record_hook, &items[4], 90, "db_pool_2") == 0);

    size_t ran = nc_shutdown_run_hooks(&s);
    assert(ran == 5);
    assert(hlog.len == 5);
    assert(hlog.log[0] == 101);
    assert(hlog.log[1] == 501);
    assert(hlog.log[2] == 502);
    assert(hlog.log[3] == 901);
    assert(hlog.log[4] == 902);
    assert(nc_shutdown_state(&s) == NC_SHUTDOWN_STOPPED);

    /* Idempotent second call & rejects late hook registration. */
    assert(nc_shutdown_run_hooks(&s) == 0);
    assert(nc_shutdown_register_hook(&s, record_hook, &items[0], 1, "late") == -1);

    nc_shutdown_destroy(&s);
}

static void test_execute_orchestrator(void) {
    nc_shutdown_t s;
    assert(nc_shutdown_init(&s) == 0);

    hook_log_t hlog;
    memset(&hlog, 0, sizeof(hlog));
    hlog.s = &s;
    hook_item_t listener = { &hlog, 10, true };
    hook_item_t db = { &hlog, 90, true };
    assert(nc_shutdown_register_hook(&s, record_hook, &db, 90, "db") == 0);
    assert(nc_shutdown_register_hook(&s, record_hook, &listener, 10, "listener") == 0);

    assert(nc_shutdown_enter(&s) == true);
    pthread_t t;
    slow_req_ctx_t ctx = { &s, 20 };
    assert(pthread_create(&t, NULL, slow_req_thread, &ctx) == 0);

    bool ok = nc_shutdown_execute(&s, 500);
    assert(ok == true);
    assert(pthread_join(t, NULL) == 0);
    assert(hlog.len == 2);
    assert(hlog.log[0] == 10);
    assert(hlog.log[1] == 90);
    assert(nc_shutdown_state(&s) == NC_SHUTDOWN_STOPPED);

    nc_shutdown_destroy(&s);
}

int main(void) {
    RUN_TEST(test_null_safety);
    RUN_TEST(test_state_machine_and_inflight);
    RUN_TEST(test_drain_immediate_and_timeout);
    RUN_TEST(test_multithread_drain_succeeds);
    RUN_TEST(test_multithread_enter_drain_race);
    RUN_TEST(test_posix_sigterm_and_sigint);
    RUN_TEST(test_ordered_shutdown_hooks);
    RUN_TEST(test_execute_orchestrator);
    printf("ALL GRACEFUL SHUTDOWN TESTS PASSED (%d/%d)\n", tests_passed, tests_passed);
    return 0;
}
