#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "nc_rt.h"

static int g_checks = 0;
static int g_failures = 0;

#define CHECK(cond, msg) do { \
    g_checks++; \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        g_failures++; \
    } \
} while (0)

static void test_null_safety(void) {
    nc_strbuf_t sb;
    nc_strbuf_init(NULL);
    nc_strbuf_t_free(NULL);
    CHECK(nc_strbuf_t_reserve(NULL, 16U) == -1, "reserve(NULL) returns -1");
    CHECK(nc_strbuf_append(NULL, "hi") == -1, "append(NULL, str) returns -1");
    CHECK(nc_strbuf_append_len(NULL, "hi", 2U) == -1, "append_len(NULL, str, n) returns -1");
    CHECK(strcmp(nc_strbuf_finish(NULL), "") == 0, "finish(NULL) returns empty");

    nc_strbuf_init(&sb);
    CHECK(nc_strbuf_append(&sb, NULL) == 0, "append(&sb, NULL) is no-op");
    CHECK(nc_strbuf_append_len(&sb, NULL, 0U) == 0, "append_len(&sb, NULL, 0) is no-op");
    CHECK(nc_strbuf_append_len(&sb, NULL, 4U) == -1, "append_len(&sb, NULL, 4) returns -1");
    CHECK(sb.data == NULL && sb.len == 0U && sb.cap == 0U, "sb untouched after null ops");
    CHECK(nc_strbuf_t_reserve(&sb, SIZE_MAX) == -1, "reserve SIZE_MAX rejected");
    nc_strbuf_t_free(&sb);
}

static void test_empty_and_reserved_empty(void) {
    nc_strbuf_t sb;
    nc_str s;

    nc_strbuf_init(&sb);
    s = nc_strbuf_finish(&sb);
    CHECK(s != NULL && strcmp(s, "") == 0, "finish empty returns \"\"");
    CHECK(nc_str_len_fast(s) == 0U, "empty nc_str len == 0");
    nc_str_dec(s);
    nc_strbuf_t_free(&sb);

    nc_strbuf_init(&sb);
    CHECK(nc_strbuf_t_reserve(&sb, 128U) == 0, "reserve 128 succeeds");
    CHECK(sb.data != NULL && sb.cap >= 129U && sb.len == 0U, "reserved empty state");
    s = nc_strbuf_finish(&sb);
    CHECK(s != NULL && strcmp(s, "") == 0, "finish reserved-empty returns \"\"");
    CHECK(sb.data == NULL && sb.len == 0U && sb.cap == 0U, "reserved-empty freed on finish");
    nc_str_dec(s);
    nc_strbuf_t_free(&sb);
}

static void test_small_and_finish_ownership(void) {
    nc_strbuf_t sb;
    nc_str s;
    const char raw[] = { '!', 'A', '\0', 'B' };

    nc_strbuf_init(&sb);
    CHECK(nc_strbuf_append(&sb, "hello") == 0, "append hello");
    CHECK(nc_strbuf_append_len(&sb, ", world", 7U) == 0, "append_len world");
    CHECK(nc_strbuf_append_len(&sb, raw, 4U) == 0, "append_len with embedded NUL");
    CHECK(sb.len == 16U, "len == 16");
    CHECK(sb.cap >= 64U, "initial cap >= 64");
    CHECK(memcmp(sb.data, "hello, world!A\0B", 16U) == 0, "exact bytes incl NUL");
    CHECK(sb.data[16] == '\0', "trailing NUL terminator");

    s = nc_strbuf_finish(&sb);
    CHECK(sb.data == NULL && sb.len == 0U && sb.cap == 0U, "sb reset after finish");
    CHECK(s != NULL, "finished nc_str non-NULL");
    CHECK(!nc_str_is_static(s), "finished non-empty nc_str is heap-owned");
    CHECK(nc_str_len_fast(s) == 16U, "nc_str_len_fast matches 16");
    CHECK(memcmp(s, "hello, world!A\0B", 16U) == 0, "owned nc_str bytes intact");

    /* Releasing finished nc_str should not crash and safe double-free of sb is no-op */
    nc_strbuf_t_free(&sb);
    nc_str_dec(s);
}

static void test_large_100k_and_bench(void) {
    const size_t N = 100000U;
    const char* chunk = "abcd1234";
    const size_t chunk_len = 8U;
    const size_t expected_len = N * chunk_len;
    size_t i;

    /* Correctness + benchmark for nc_strbuf_append */
    nc_strbuf_t sb;
    nc_strbuf_init(&sb);
    int64_t t0 = nc_mono_now_ns();
    for (i = 0U; i < N; i++) {
        if (nc_strbuf_append(&sb, chunk) != 0) {
            CHECK(0, "nc_strbuf_append failed during 100k loop");
            break;
        }
    }
    nc_str s_sb = nc_strbuf_finish(&sb);
    int64_t t1 = nc_mono_now_ns();

    CHECK(s_sb != NULL, "100k strbuf result non-NULL");
    CHECK(nc_str_len_fast(s_sb) == expected_len, "100k strbuf len == 800000");
    CHECK(memcmp(s_sb, chunk, chunk_len) == 0, "100k strbuf prefix matches");
    CHECK(memcmp(s_sb + expected_len - chunk_len, chunk, chunk_len) == 0, "100k strbuf suffix matches");

    /* Benchmark for nc_str_concat_take */
    nc_str s_cc = "";
    int64_t t2 = nc_mono_now_ns();
    for (i = 0U; i < N; i++) {
        s_cc = nc_str_concat_take(s_cc, chunk);
    }
    int64_t t3 = nc_mono_now_ns();

    CHECK(s_cc != NULL, "100k concat_take result non-NULL");
    CHECK(nc_str_len_fast(s_cc) == expected_len, "100k concat_take len == 800000");
    CHECK(memcmp(s_sb, s_cc, expected_len + 1U) == 0, "100k strbuf and concat_take match byte-for-byte");

    double ms_sb = (double)(t1 - t0) / 1e6;
    double ms_cc = (double)(t3 - t2) / 1e6;
    double speedup = (ms_sb > 0.0) ? (ms_cc / ms_sb) : 0.0;
    printf("BENCH 100000 appends (8 bytes/append, total %lu bytes):\n", (unsigned long)expected_len);
    printf("  nc_strbuf_append   : %.3f ms\n", ms_sb);
    printf("  nc_str_concat_take : %.3f ms\n", ms_cc);
    printf("  speedup            : %.2fx\n", speedup);

    /* Multi-round average (5 rounds) for stable measurement */
    const int rounds = 5;
    int r;
    int64_t sb_total_ns = 0;
    int64_t cc_total_ns = 0;
    for (r = 0; r < rounds; r++) {
        nc_strbuf_t rb;
        nc_strbuf_init(&rb);
        int64_t a0 = nc_mono_now_ns();
        for (i = 0U; i < N; i++) {
            (void)nc_strbuf_append_len(&rb, chunk, chunk_len);
        }
        nc_str out_rb = nc_strbuf_finish(&rb);
        int64_t a1 = nc_mono_now_ns();
        sb_total_ns += (a1 - a0);
        nc_str_dec(out_rb);

        nc_str out_cc = "";
        int64_t b0 = nc_mono_now_ns();
        for (i = 0U; i < N; i++) {
            out_cc = nc_str_concat_take(out_cc, chunk);
        }
        int64_t b1 = nc_mono_now_ns();
        cc_total_ns += (b1 - b0);
        nc_str_dec(out_cc);
    }
    double avg_sb = ((double)sb_total_ns / (double)rounds) / 1e6;
    double avg_cc = ((double)cc_total_ns / (double)rounds) / 1e6;
    printf("BENCH 100000 append_len vs concat_take (%d-round avg):\n", rounds);
    printf("  nc_strbuf_append_len : %.3f ms\n", avg_sb);
    printf("  nc_str_concat_take   : %.3f ms\n", avg_cc);
    printf("  speedup              : %.2fx\n", (avg_sb > 0.0) ? (avg_cc / avg_sb) : 0.0);

    nc_str_dec(s_sb);
    nc_str_dec(s_cc);
}

int main(void) {
    test_null_safety();
    test_empty_and_reserved_empty();
    test_small_and_finish_ownership();
    test_large_100k_and_bench();

    printf("test_strbuf_fast: %d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
