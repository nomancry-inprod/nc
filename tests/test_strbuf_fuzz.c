#include <assert.h>
#include <inttypes.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nc_rt.h"

static int g_tests_run = 0;
static int g_tests_passed = 0;
static int g_tests_failed = 0;

#define CHECK(cond, msg)                                                       \
    do {                                                                       \
        g_tests_run++;                                                         \
        if (cond) {                                                            \
            g_tests_passed++;                                                  \
        } else {                                                               \
            g_tests_failed++;                                                  \
            fprintf(stderr, "FAIL [%s:%d]: %s\n", __FILE__, __LINE__, (msg)); \
        }                                                                      \
    } while (0)

#define CHECK_STR_EQ(actual, expected, msg)                                    \
    do {                                                                       \
        const char* _a = (actual);                                             \
        const char* _e = (expected);                                           \
        g_tests_run++;                                                         \
        if (_a && _e && strcmp(_a, _e) == 0) {                                 \
            g_tests_passed++;                                                  \
        } else {                                                               \
            g_tests_failed++;                                                  \
            fprintf(stderr, "FAIL [%s:%d]: %s (got=\"%s\", exp=\"%s\")\n",     \
                    __FILE__, __LINE__, (msg), _a ? _a : "(null)",             \
                    _e ? _e : "(null)");                                       \
        }                                                                      \
    } while (0)

/* Deterministic PRNG: xorshift64 */
static uint64_t rng_state = 0x123456789ABCDEF0ULL;

static uint64_t rng_next(void) {
    uint64_t x = rng_state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    rng_state = x;
    return x;
}

static size_t rng_range(size_t max_excl) {
    if (max_excl == 0u) return 0u;
    return (size_t)(rng_next() % (uint64_t)max_excl);
}

/* Reference buffer model for differential fuzzing */
typedef struct ref_buf {
    char* data;
    size_t len;
    size_t cap;
} ref_buf;

static ref_buf ref_new(void) {
    ref_buf r;
    r.data = NULL;
    r.len = 0u;
    r.cap = 0u;
    return r;
}

static void ref_free(ref_buf* r) {
    free(r->data);
    r->data = NULL;
    r->len = 0u;
    r->cap = 0u;
}

static void ref_reset(ref_buf* r) {
    r->len = 0u;
    if (r->data) r->data[0] = '\0';
}

static void ref_push(ref_buf* r, const char* s, size_t n) {
    if (n == 0u) return;
    size_t need = r->len + n + 1u;
    if (need > r->cap) {
        size_t nc = r->cap ? r->cap : 64u;
        while (nc < need) nc *= 2u;
        char* p = (char*)realloc(r->data, nc);
        if (!p) abort();
        r->data = p;
        r->cap = nc;
    }
    memcpy(r->data + r->len, s, n);
    r->len += n;
    r->data[r->len] = '\0';
}

static void ref_push_json_str(ref_buf* r, const char* s) {
    static const char hex[] = "0123456789abcdef";
    const unsigned char* p = (const unsigned char*)(s ? s : "");
    ref_push(r, "\"", 1u);
    while (*p) {
        unsigned char c = *p++;
        switch (c) {
            case '"':  ref_push(r, "\\\"", 2u); break;
            case '\\': ref_push(r, "\\\\", 2u); break;
            case '\b': ref_push(r, "\\b", 2u);  break;
            case '\f': ref_push(r, "\\f", 2u);  break;
            case '\n': ref_push(r, "\\n", 2u);  break;
            case '\r': ref_push(r, "\\r", 2u);  break;
            case '\t': ref_push(r, "\\t", 2u);  break;
            default:
                if (c < 0x20u) {
                    char esc[6];
                    esc[0] = '\\';
                    esc[1] = 'u';
                    esc[2] = '0';
                    esc[3] = '0';
                    esc[4] = hex[(c >> 4) & 0x0Fu];
                    esc[5] = hex[c & 0x0Fu];
                    ref_push(r, esc, 6u);
                } else if (c >= 0x80u) {
                    /* Whole UTF-8 sequences as they are, any other byte as U+FFFD. The regex
                     * code's decoder is separate from the one the JSON writer uses. */
                    uint32_t cp = 0;
                    size_t n = 0;
                    if (nc_utf8_decode_strict(p - 1, strlen((const char*)p - 1), &cp, &n)) {
                        ref_push(r, (const char*)p - 1, n);
                        p += n - 1u;
                    } else {
                        ref_push(r, "\xEF\xBF\xBD", 3u);
                    }
                } else {
                    char ch = (char)c;
                    ref_push(r, &ch, 1u);
                }
                break;
        }
    }
    ref_push(r, "\"", 1u);
}

static void test_invalid_and_lifecycle(void) {
    nc_strbuf bad;
    memset(&bad, 0, sizeof(bad));

    CHECK(nc_strbuf_push(NULL, "x", 1u) == -1, "push NULL sb");
    CHECK(nc_strbuf_push(&bad, "x", 1u) == -1, "push bad magic");
    CHECK(nc_strbuf_reserve(NULL, 10u) == -1, "reserve NULL sb");
    CHECK(nc_strbuf_reserve(&bad, 10u) == -1, "reserve bad magic");
    CHECK(nc_strbuf_len(NULL) == 0u, "len NULL sb");
    CHECK(nc_strbuf_len(&bad) == 0u, "len bad magic");
    CHECK(nc_strbuf_to_str(NULL) == NULL, "to_str NULL sb");
    CHECK(nc_strbuf_to_str(&bad) == NULL, "to_str bad magic");
    CHECK(nc_strbuf_finish_own(NULL) == NULL, "finish_own NULL sb");
    CHECK(nc_strbuf_finish_own(&bad) == NULL, "finish_own bad magic");
    CHECK(nc_strbuf_push_i64(NULL, 0) == -1, "push_i64 NULL sb");
    CHECK(nc_strbuf_push_i64(&bad, 42) == -1, "push_i64 bad magic");
    CHECK(nc_strbuf_push_json_str(NULL, "a") == -1, "push_json_str NULL sb");
    CHECK(nc_strbuf_push_json_str(&bad, "a") == -1, "push_json_str bad magic");

    nc_strbuf_reset(NULL);
    nc_strbuf_reset(&bad);
    nc_strbuf_free(NULL);
    nc_strbuf_free(&bad);

    nc_strbuf sb = nc_strbuf_new();
    CHECK(sb.magic == NC_STRBUF_MAGIC, "new magic");
    CHECK(sb.data == NULL && sb.len == 0u && sb.cap == 0u, "new empty");
    CHECK(nc_strbuf_push(&sb, NULL, 0u) == 0, "push NULL len 0");
    CHECK(nc_strbuf_push(&sb, NULL, 1u) == -1, "push NULL len 1");

    nc_strbuf_free(&sb);
    CHECK(sb.magic == 0u && sb.data == NULL && sb.len == 0u && sb.cap == 0u, "freed cleared");
    /* Double free must be safe no-op */
    nc_strbuf_free(&sb);
    CHECK(nc_strbuf_push(&sb, "a", 1u) == -1, "push after free fails");
    CHECK(nc_strbuf_reserve(&sb, 8u) == -1, "reserve after free fails");
    CHECK(nc_strbuf_finish_own(&sb) == NULL, "finish_own after free fails");
}

static void test_reset(void) {
    nc_strbuf sb = nc_strbuf_new();
    /* Reset on fresh empty buffer */
    nc_strbuf_reset(&sb);
    CHECK(nc_strbuf_len(&sb) == 0u, "reset empty len");
    char* s0 = nc_strbuf_to_str(&sb);
    CHECK_STR_EQ(s0, "", "to_str after empty reset");
    free(s0);

    CHECK(nc_strbuf_push(&sb, "hello, world!", 13u) == 0, "push before reset");
    size_t cap_before = sb.cap;
    CHECK(cap_before >= 14u, "cap >= 14");

    nc_strbuf_reset(&sb);
    CHECK(nc_strbuf_len(&sb) == 0u, "len 0 after reset");
    CHECK(sb.cap == cap_before, "reset preserves capacity");
    CHECK(sb.data != NULL && sb.data[0] == '\0', "reset NUL-terminates data[0]");

    char* s1 = nc_strbuf_to_str(&sb);
    CHECK_STR_EQ(s1, "", "to_str after reset");
    free(s1);

    char* own = nc_strbuf_finish_own(&sb);
    CHECK_STR_EQ(own, "", "finish_own after reset");
    nc_str_dec(own);

    CHECK(nc_strbuf_push(&sb, "reuse", 5u) == 0, "push after reset");
    CHECK(nc_strbuf_len(&sb) == 5u, "len after reuse");
    char* s2 = nc_strbuf_to_str(&sb);
    CHECK_STR_EQ(s2, "reuse", "to_str after reuse");
    free(s2);

    /* Multiple consecutive resets */
    nc_strbuf_reset(&sb);
    nc_strbuf_reset(&sb);
    CHECK(nc_strbuf_len(&sb) == 0u && sb.data[0] == '\0', "double reset");

    nc_strbuf_free(&sb);
}

static void test_reserve(void) {
    nc_strbuf sb = nc_strbuf_new();

    /* reserve(0) on fresh buffer */
    CHECK(nc_strbuf_reserve(&sb, 0u) == 0, "reserve 0 on fresh");
    CHECK(sb.cap >= 1u && sb.len == 0u && sb.data != NULL, "reserve 0 allocated");

    /* small reserves */
    CHECK(nc_strbuf_reserve(&sb, 1u) == 0, "reserve 1");
    CHECK(nc_strbuf_reserve(&sb, 15u) == 0, "reserve 15");
    size_t cap_after_small = sb.cap;
    CHECK(cap_after_small >= NC_STRBUF_INIT_CAP, "init cap >= 64");

    /* repeated growth */
    const size_t steps[] = { 63u, 64u, 65u, 128u, 257u, 1024u, 4096u, 16384u, 65536u, 262144u, 1048576u };
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        size_t extra = steps[i];
        CHECK(nc_strbuf_reserve(&sb, extra) == 0, "reserve step");
        CHECK(sb.cap >= sb.len + extra + 1u, "cap satisfies extra + 1");
        /* Write pattern into reserved tail then append */
        if (i < 5) {
            CHECK(nc_strbuf_push(&sb, "abcd", 4u) == 0, "push after reserve");
        }
    }

    /* overflow guards */
    CHECK(nc_strbuf_reserve(&sb, SIZE_MAX) == -1, "reserve SIZE_MAX overflows");
    CHECK(nc_strbuf_reserve(&sb, SIZE_MAX - sb.len) == -1, "reserve SIZE_MAX - len overflows");
    CHECK(nc_strbuf_reserve(&sb, SIZE_MAX - sb.len + 1u) == -1, "reserve SIZE_MAX - len + 1 overflows");

    /* verify earlier pushed data survived all reallocs */
    CHECK(nc_strbuf_len(&sb) == 20u, "len preserved across reserves");
    char* s = nc_strbuf_to_str(&sb);
    CHECK_STR_EQ(s, "abcdabcdabcdabcdabcd", "data preserved across reserves");
    free(s);

    /* large reserve (4 MiB) */
    CHECK(nc_strbuf_reserve(&sb, 4u * 1024u * 1024u) == 0, "reserve 4 MiB");
    CHECK(sb.cap >= sb.len + 4u * 1024u * 1024u + 1u, "cap >= 4 MiB + len + 1");

    nc_strbuf_free(&sb);
}

static void test_push_i64(void) {
    const struct {
        int64_t val;
        const char* expected;
    } cases[] = {
        { 0, "0" },
        { 1, "1" },
        { -1, "-1" },
        { 9, "9" },
        { -9, "-9" },
        { 10, "10" },
        { -10, "-10" },
        { 1234567890LL, "1234567890" },
        { -1234567890LL, "-1234567890" },
        { INT64_MAX, "9223372036854775807" },
        { INT64_MAX - 1, "9223372036854775806" },
        { INT64_MIN, "-9223372036854775808" },
        { INT64_MIN + 1, "-9223372036854775807" },
    };

    for (size_t i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
        nc_strbuf sb = nc_strbuf_new();
        CHECK(nc_strbuf_push_i64(&sb, cases[i].val) == 0, "push_i64 rc");
        char* s = nc_strbuf_to_str(&sb);
        CHECK_STR_EQ(s, cases[i].expected, "push_i64 value");
        free(s);
        nc_strbuf_free(&sb);
    }

    /* Concatenate multiple i64 values in one buffer */
    nc_strbuf sb = nc_strbuf_new();
    CHECK(nc_strbuf_push_i64(&sb, INT64_MIN) == 0, "concat INT64_MIN");
    CHECK(nc_strbuf_push(&sb, ",", 1u) == 0, "concat comma 1");
    CHECK(nc_strbuf_push_i64(&sb, -1) == 0, "concat -1");
    CHECK(nc_strbuf_push(&sb, ",", 1u) == 0, "concat comma 2");
    CHECK(nc_strbuf_push_i64(&sb, 0) == 0, "concat 0");
    CHECK(nc_strbuf_push(&sb, ",", 1u) == 0, "concat comma 3");
    CHECK(nc_strbuf_push_i64(&sb, INT64_MAX) == 0, "concat INT64_MAX");
    char* joined = nc_strbuf_to_str(&sb);
    CHECK_STR_EQ(joined, "-9223372036854775808,-1,0,9223372036854775807", "concat i64");
    free(joined);
    nc_strbuf_free(&sb);
}

static void test_push_json_str(void) {
    /* NULL and empty */
    {
        nc_strbuf sb = nc_strbuf_new();
        CHECK(nc_strbuf_push_json_str(&sb, NULL) == 0, "json NULL");
        char* s = nc_strbuf_to_str(&sb);
        CHECK_STR_EQ(s, "\"\"", "json NULL -> \"\"");
        free(s);
        nc_strbuf_reset(&sb);

        CHECK(nc_strbuf_push_json_str(&sb, "") == 0, "json empty");
        s = nc_strbuf_to_str(&sb);
        CHECK_STR_EQ(s, "\"\"", "json empty -> \"\"");
        free(s);
        nc_strbuf_free(&sb);
    }

    /* Fast path (no escapes) */
    {
        nc_strbuf sb = nc_strbuf_new();
        CHECK(nc_strbuf_push_json_str(&sb, "plain ASCII 123 !@# /~") == 0, "json fast path");
        char* s = nc_strbuf_to_str(&sb);
        CHECK_STR_EQ(s, "\"plain ASCII 123 !@# /~\"", "json fast path value");
        free(s);
        nc_strbuf_free(&sb);
    }

    /* Quotes, backslashes, \b\f\n\r\t */
    {
        nc_strbuf sb = nc_strbuf_new();
        CHECK(nc_strbuf_push_json_str(&sb, "\"\\\b\f\n\r\t") == 0, "json named escapes");
        char* s = nc_strbuf_to_str(&sb);
        CHECK_STR_EQ(s, "\"\\\"\\\\\\b\\f\\n\\r\\t\"", "json named escapes value");
        free(s);
        nc_strbuf_free(&sb);
    }

    /* All control chars 0x01..0x1f */
    {
        char ctrl[32];
        for (int c = 1; c <= 0x1f; c++) {
            ctrl[c - 1] = (char)c;
        }
        ctrl[31] = '\0';

        ref_buf ref = ref_new();
        ref_push_json_str(&ref, ctrl);

        nc_strbuf sb = nc_strbuf_new();
        CHECK(nc_strbuf_push_json_str(&sb, ctrl) == 0, "json all ctrl 0x01..0x1f");
        char* s = nc_strbuf_to_str(&sb);
        CHECK_STR_EQ(s, ref.data, "json ctrl exact match");
        free(s);
        nc_strbuf_free(&sb);
        ref_free(&ref);
    }

    /* UTF-8 multibyte bytes (2-byte, 3-byte Thai, 4-byte emoji) + DEL 0x7f + raw high bytes */
    {
        const char* utf8_samples[] = {
            "\xC3\xA9",                         /* é */
            "\xE0\xB8\xAA\xE0\xB8\xA7\xE0\xB8\xB1\xE0\xB8\xAA\xE0\xB8\x94\xE0\xB8\xB5", /* สวัสดี */
            "\xF0\x9F\x98\x80",                 /* 😀 */
            "mix:\x7F:\xC3\xA9:\"\n:\x01:\xFF"
        };
        for (size_t i = 0; i < sizeof(utf8_samples) / sizeof(utf8_samples[0]); i++) {
            ref_buf ref = ref_new();
            ref_push_json_str(&ref, utf8_samples[i]);
            nc_strbuf sb = nc_strbuf_new();
            CHECK(nc_strbuf_push_json_str(&sb, utf8_samples[i]) == 0, "json utf8 rc");
            char* s = nc_strbuf_to_str(&sb);
            CHECK_STR_EQ(s, ref.data, "json utf8 value");
            free(s);
            nc_strbuf_free(&sb);
            ref_free(&ref);
        }
    }

    /* Single-char check for each 0x01..0x1f individually */
    for (unsigned int c = 1u; c <= 0x1fu; c++) {
        char in[2] = { (char)c, '\0' };
        char exp[10];
        if (c == '\b') strcpy(exp, "\"\\b\"");
        else if (c == '\f') strcpy(exp, "\"\\f\"");
        else if (c == '\n') strcpy(exp, "\"\\n\"");
        else if (c == '\r') strcpy(exp, "\"\\r\"");
        else if (c == '\t') strcpy(exp, "\"\\t\"");
        else snprintf(exp, sizeof(exp), "\"\\u00%02x\"", c);

        nc_strbuf sb = nc_strbuf_new();
        CHECK(nc_strbuf_push_json_str(&sb, in) == 0, "json single ctrl rc");
        char* s = nc_strbuf_to_str(&sb);
        CHECK_STR_EQ(s, exp, "json single ctrl value");
        free(s);
        nc_strbuf_free(&sb);
    }
}

static void test_finish_own(void) {
    /* Fresh empty buffer */
    nc_strbuf sb = nc_strbuf_new();
    char* empty = nc_strbuf_finish_own(&sb);
    CHECK_STR_EQ(empty, "", "finish_own fresh empty");
    nc_str_dec(empty);

    /* Non-empty buffer, verify zero-copy move ownership and reset */
    CHECK(nc_strbuf_push(&sb, "alpha", 5u) == 0, "push alpha");
    char* o1 = nc_strbuf_finish_own(&sb);
    CHECK_STR_EQ(o1, "alpha", "finish_own alpha");
    CHECK(nc_strbuf_len(&sb) == 0u, "sb empty after finish_own");

    CHECK(nc_strbuf_push(&sb, "-beta", 5u) == 0, "push -beta");
    char* o2 = nc_strbuf_finish_own(&sb);
    CHECK_STR_EQ(o1, "alpha", "o1 unaffected after reuse");
    CHECK_STR_EQ(o2, "-beta", "finish_own -beta after reuse");
    CHECK(nc_strbuf_len(&sb) == 0u, "sb empty after second finish_own");

    nc_strbuf_reset(&sb);
    CHECK_STR_EQ(o2, "-beta", "o2 unaffected after reset");

    char* o3 = nc_strbuf_finish_own(&sb);
    CHECK_STR_EQ(o3, "", "finish_own after reset");

    nc_str_dec(o1);
    nc_str_dec(o2);
    nc_str_dec(o3);
    nc_strbuf_free(&sb);

    /* Embedded NUL bytes preserved in len and finish_own */
    sb = nc_strbuf_new();
    const char bin[5] = { 'A', '\0', 'B', '\0', 'C' };
    CHECK(nc_strbuf_push(&sb, bin, 5u) == 0, "push embedded NUL");
    CHECK(nc_strbuf_len(&sb) == 5u, "len preserves embedded NUL");
    char* obin = nc_strbuf_finish_own(&sb);
    CHECK(obin != NULL && memcmp(obin, bin, 5u) == 0 && obin[5] == '\0',
          "finish_own preserves embedded NUL and NUL-terminates");
    nc_str_dec(obin);
    nc_strbuf_free(&sb);
}

static void test_fuzz_random_sequences(void) {
    const int iterations = 2000;
    int mismatch_count = 0;

    for (int trial = 0; trial < 20; trial++) {
        nc_strbuf sb = nc_strbuf_new();
        ref_buf ref = ref_new();

        for (int step = 0; step < iterations / 20; step++) {
            size_t op = rng_range(7u);
            if (op == 0u) {
                /* push random binary/ascii chunk */
                size_t len = rng_range(129u);
                char buf[129];
                for (size_t i = 0; i < len; i++) {
                    buf[i] = (char)(rng_range(256u));
                }
                int rc = nc_strbuf_push(&sb, buf, len);
                CHECK(rc == 0, "fuzz push rc");
                ref_push(&ref, buf, len);
            } else if (op == 1u) {
                /* reserve random amount */
                size_t extra = rng_range(1025u);
                int rc = nc_strbuf_reserve(&sb, extra);
                CHECK(rc == 0, "fuzz reserve rc");
            } else if (op == 2u) {
                /* push_i64 */
                int64_t v = (int64_t)rng_next();
                char tmp[32];
                snprintf(tmp, sizeof(tmp), "%" PRId64, v);
                int rc = nc_strbuf_push_i64(&sb, v);
                CHECK(rc == 0, "fuzz push_i64 rc");
                ref_push(&ref, tmp, strlen(tmp));
            } else if (op == 3u) {
                /* push_json_str with mix of escapes, ctrl chars, ASCII, UTF-8 bytes */
                size_t len = rng_range(80u);
                char buf[81];
                for (size_t i = 0; i < len; i++) {
                    size_t cls = rng_range(4u);
                    if (cls == 0u) {
                        buf[i] = (char)(1u + rng_range(0x1fu)); /* 0x01..0x1f */
                    } else if (cls == 1u) {
                        const char specials[] = "\"\\\b\f\n\r\t";
                        buf[i] = specials[rng_range(sizeof(specials) - 1u)];
                    } else if (cls == 2u) {
                        buf[i] = (char)(0x20u + rng_range(0x5fu)); /* printable ASCII */
                    } else {
                        buf[i] = (char)(0x80u + rng_range(0x80u)); /* high byte / UTF-8 */
                    }
                }
                buf[len] = '\0';
                int rc = nc_strbuf_push_json_str(&sb, buf);
                CHECK(rc == 0, "fuzz push_json_str rc");
                ref_push_json_str(&ref, buf);
            } else if (op == 4u) {
                /* reset (less frequent so buffers grow) */
                if (rng_range(4u) == 0u) {
                    nc_strbuf_reset(&sb);
                    ref_reset(&ref);
                }
            } else if (op == 5u) {
                /* finish_own moves ownership and resets sb */
                char* own = nc_strbuf_finish_own(&sb);
                if (!own || (ref.len > 0u && memcmp(own, ref.data, ref.len) != 0) || own[ref.len] != '\0') {
                    mismatch_count++;
                }
                nc_str_dec(own);
                ref_reset(&ref);
            } else {
                /* to_str snapshot check */
                char* ts = nc_strbuf_to_str(&sb);
                if (!ts || (ref.len > 0u && memcmp(ts, ref.data, ref.len) != 0) || ts[ref.len] != '\0') {
                    mismatch_count++;
                }
                free(ts);
            }

            /* Differential invariant check after every op */
            if (nc_strbuf_len(&sb) != ref.len) {
                mismatch_count++;
            } else if (ref.len > 0u) {
                if (!sb.data || sb.cap < ref.len + 1u || sb.data[ref.len] != '\0' ||
                    memcmp(sb.data, ref.data, ref.len) != 0) {
                    mismatch_count++;
                }
            }
        }

        nc_strbuf_free(&sb);
        ref_free(&ref);
    }

    CHECK(mismatch_count == 0, "fuzz differential mismatch count == 0");
}

int main(void) {
    test_invalid_and_lifecycle();
    test_reset();
    test_reserve();
    test_push_i64();
    test_push_json_str();
    test_finish_own();
    test_fuzz_random_sequences();

    printf("RESULT: %d/%d passed, %d failed\n",
           g_tests_passed, g_tests_run, g_tests_failed);
    return (g_tests_failed == 0) ? 0 : 1;
}
