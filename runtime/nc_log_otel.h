/* Structured JSON Logger, W3C Trace Context Propagator & PII Redactor for Nomancry.
 *
 * Strict ISO C99, header-only, zero external dependencies, zero heap allocations
 * on the logging hot path, cross-platform (POSIX pthread_mutex_t + Win32 CRITICAL_SECTION),
 * and co-includable with runtime/nc_rt.h.
 */

#ifndef NC_LOG_OTEL_H
#define NC_LOG_OTEL_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#  define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#  define _DARWIN_C_SOURCE
#endif

#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

#ifdef _WIN32
#  ifndef WIN32_LEAN_AND_MEAN
#    define WIN32_LEAN_AND_MEAN
#  endif
#  include <windows.h>
#else
#  include <pthread.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define NC_LOG_OK          0
#define NC_LOG_ERR_ARG    (-1)
#define NC_LOG_ERR_TRACE  (-2)
#define NC_LOG_ERR_TRUNC  (-3)
#define NC_LOG_ERR_FULL   (-4)
#define NC_LOG_ERR_EMPTY  (-5)

#define NC_TRACEPARENT_LEN     55u
#define NC_TRACEPARENT_BUF_LEN 56u
#define NC_TRACE_ID_HEX_LEN    33u
#define NC_SPAN_ID_HEX_LEN     17u
#define NC_LOG_MAX_LINE        4096u
#define NC_LOG_REDACTED_STR    "[REDACTED]"

typedef enum {
    NC_LOG_DEBUG = 0,
    NC_LOG_INFO  = 1,
    NC_LOG_WARN  = 2,
    NC_LOG_ERROR = 3
} nc_log_level_t;

typedef enum {
    NC_LOG_FIELD_STR  = 0,
    NC_LOG_FIELD_I64  = 1,
    NC_LOG_FIELD_U64  = 2,
    NC_LOG_FIELD_F64  = 3,
    NC_LOG_FIELD_BOOL = 4
} nc_log_field_kind_t;

typedef struct {
    const char* key;
    nc_log_field_kind_t kind;
    union {
        const char* str_val;
        int64_t     i64_val;
        uint64_t    u64_val;
        double      f64_val;
        int         bool_val;
    } v;
} nc_log_field_t;

typedef struct {
    uint8_t version;
    uint8_t trace_id[16];
    uint8_t span_id[8];
    uint8_t flags;
    int     valid;
} nc_trace_ctx_t;

typedef void (*nc_log_sink_fn)(
    nc_log_level_t level,
    const char* json_line,
    size_t len,
    void* user_data
);

typedef uint64_t (*nc_log_clock_fn)(void* user_data);

typedef struct {
    char*    storage;
    size_t   slot_count;
    size_t   slot_size;
    size_t   head;
    size_t   tail;
    size_t   count;
    uint64_t dropped;
} nc_log_ring_t;

typedef struct {
#ifdef _WIN32
    CRITICAL_SECTION mu;
#else
    pthread_mutex_t mu;
#endif
    int                 initialized;
    nc_log_level_t  min_level;
    nc_log_sink_fn  sink;
    void*               sink_user_data;
    nc_log_clock_fn clock_fn;
    void*               clock_user_data;
    nc_log_ring_t*  ring;
} nc_logger_t;

/* ---- Field constructors ---- */

static inline nc_log_field_t nc_log_str(const char* key, const char* val) {
    nc_log_field_t f;
    f.key = key;
    f.kind = NC_LOG_FIELD_STR;
    f.v.str_val = val;
    return f;
}

static inline nc_log_field_t nc_log_i64(const char* key, int64_t val) {
    nc_log_field_t f;
    f.key = key;
    f.kind = NC_LOG_FIELD_I64;
    f.v.i64_val = val;
    return f;
}

static inline nc_log_field_t nc_log_u64(const char* key, uint64_t val) {
    nc_log_field_t f;
    f.key = key;
    f.kind = NC_LOG_FIELD_U64;
    f.v.u64_val = val;
    return f;
}

static inline nc_log_field_t nc_log_f64(const char* key, double val) {
    nc_log_field_t f;
    f.key = key;
    f.kind = NC_LOG_FIELD_F64;
    f.v.f64_val = val;
    return f;
}

static inline nc_log_field_t nc_log_bool(const char* key, int val) {
    nc_log_field_t f;
    f.key = key;
    f.kind = NC_LOG_FIELD_BOOL;
    f.v.bool_val = val ? 1 : 0;
    return f;
}

/* ---- Internal mutex helpers ---- */

static inline int nc_log_mu_init_(nc_logger_t* logger) {
#ifdef _WIN32
    InitializeCriticalSection(&logger->mu);
    return NC_LOG_OK;
#else
    return pthread_mutex_init(&logger->mu, NULL) == 0 ? NC_LOG_OK : NC_LOG_ERR_ARG;
#endif
}

static inline void nc_log_mu_destroy_(nc_logger_t* logger) {
#ifdef _WIN32
    DeleteCriticalSection(&logger->mu);
#else
    (void)pthread_mutex_destroy(&logger->mu);
#endif
}

static inline void nc_log_lock_(nc_logger_t* logger) {
#ifdef _WIN32
    EnterCriticalSection(&logger->mu);
#else
    (void)pthread_mutex_lock(&logger->mu);
#endif
}

static inline void nc_log_unlock_(nc_logger_t* logger) {
#ifdef _WIN32
    LeaveCriticalSection(&logger->mu);
#else
    (void)pthread_mutex_unlock(&logger->mu);
#endif
}

/* ---- Internal time & random helpers ---- */

static inline uint64_t nc_log_now_ms_(void) {
#ifdef _WIN32
    FILETIME ft;
    uint64_t t;
    GetSystemTimeAsFileTime(&ft);
    t = (((uint64_t)ft.dwHighDateTime) << 32) | (uint64_t)ft.dwLowDateTime;
    /* Convert 100-ns intervals since 1601-01-01 to Unix epoch ms */
    return (t >= 116444736000000000ULL)
        ? (t - 116444736000000000ULL) / 10000ULL
        : 0ULL;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
    }
    return (uint64_t)time(NULL) * 1000ULL;
#endif
}

static inline uint64_t nc_log_splitmix64_(uint64_t* state) {
    uint64_t z = (*state += 0x9e3779b97f4a7c15ULL);
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9ULL;
    z = (z ^ (z >> 27)) * 0x94d049bb133111ebULL;
    return z ^ (z >> 31);
}

static inline void nc_log_random_bytes_(uint8_t* dst, size_t n) {
#ifdef _WIN32
    static CRITICAL_SECTION rng_mu;
    static LONG rng_mu_state = 0;
    static uint64_t rng_state = 0;
    uint64_t seed;
    size_t i = 0;
    while (InterlockedCompareExchange(&rng_mu_state, 1, 0) != 0) {
        if (rng_mu_state == 2) break;
    }
    if (rng_mu_state == 1) {
        InitializeCriticalSection(&rng_mu);
        InterlockedExchange(&rng_mu_state, 2);
    }
    EnterCriticalSection(&rng_mu);
    if (rng_state == 0) {
        seed = nc_log_now_ms_() ^ (uint64_t)(uintptr_t)&dst ^ (uint64_t)GetCurrentThreadId();
        rng_state = seed ? seed : 0x243f6a8885a308d3ULL;
    }
    while (i < n) {
        uint64_t r = nc_log_splitmix64_(&rng_state);
        size_t chunk = (n - i < 8u) ? (n - i) : 8u;
        size_t j;
        for (j = 0; j < chunk; j++) {
            dst[i + j] = (uint8_t)((r >> (j * 8u)) & 0xffu);
        }
        i += chunk;
    }
    LeaveCriticalSection(&rng_mu);
#else
    static pthread_mutex_t rng_mu = PTHREAD_MUTEX_INITIALIZER;
    static uint64_t rng_state = 0;
    FILE* fp = fopen("/dev/urandom", "rb");
    if (fp != NULL) {
        size_t got = fread(dst, 1, n, fp);
        fclose(fp);
        if (got == n) return;
    }
    (void)pthread_mutex_lock(&rng_mu);
    if (rng_state == 0) {
        uint64_t seed = nc_log_now_ms_() ^ (uint64_t)(uintptr_t)&dst;
        rng_state = seed ? seed : 0x243f6a8885a308d3ULL;
    }
    {
        size_t i = 0;
        while (i < n) {
            uint64_t r = nc_log_splitmix64_(&rng_state);
            size_t chunk = (n - i < 8u) ? (n - i) : 8u;
            size_t j;
            for (j = 0; j < chunk; j++) {
                dst[i + j] = (uint8_t)((r >> (j * 8u)) & 0xffu);
            }
            i += chunk;
        }
    }
    (void)pthread_mutex_unlock(&rng_mu);
#endif
}

/* ---- Internal hex & string helpers ---- */

static inline int nc_log_hex_nibble_(char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    return -1;
}

static inline int nc_log_parse_hex_(const char* s, uint8_t* out, size_t nbytes) {
    size_t i;
    for (i = 0; i < nbytes; i++) {
        int hi = nc_log_hex_nibble_(s[i * 2u]);
        int lo = nc_log_hex_nibble_(s[i * 2u + 1u]);
        if (hi < 0 || lo < 0) return -1;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return 0;
}

static inline void nc_log_encode_hex_(const uint8_t* src, size_t nbytes, char* out) {
    static const char hex[] = "0123456789abcdef";
    size_t i;
    for (i = 0; i < nbytes; i++) {
        out[i * 2u]      = hex[(src[i] >> 4) & 0x0fu];
        out[i * 2u + 1u] = hex[src[i] & 0x0fu];
    }
    out[nbytes * 2u] = '\0';
}

static inline int nc_log_all_zero_(const uint8_t* buf, size_t n) {
    size_t i;
    for (i = 0; i < n; i++) {
        if (buf[i] != 0u) return 0;
    }
    return 1;
}

static inline char nc_log_ascii_tolower_(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + ('a' - 'A'));
    return c;
}

static inline int nc_log_stricmp_(const char* a, const char* b) {
    while (*a && *b) {
        char ca = nc_log_ascii_tolower_(*a);
        char cb = nc_log_ascii_tolower_(*b);
        if (ca != cb) return (int)(unsigned char)ca - (int)(unsigned char)cb;
        a++;
        b++;
    }
    return (int)(unsigned char)nc_log_ascii_tolower_(*a) -
           (int)(unsigned char)nc_log_ascii_tolower_(*b);
}

static inline int nc_log_is_b64url_(char c) {
    return (c >= 'a' && c <= 'z') ||
           (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') ||
           c == '-' || c == '_';
}

/* ---- W3C Trace Context (traceparent) ---- */

static inline int nc_trace_is_valid(const nc_trace_ctx_t* ctx) {
    if (!ctx || !ctx->valid) return 0;
    if (ctx->version == 0xffu) return 0;
    if (nc_log_all_zero_(ctx->trace_id, 16u)) return 0;
    if (nc_log_all_zero_(ctx->span_id, 8u)) return 0;
    return 1;
}

static inline int nc_trace_parse(const char* traceparent, nc_trace_ctx_t* out) {
    nc_trace_ctx_t tmp;
    if (!out) return NC_LOG_ERR_ARG;
    memset(out, 0, sizeof(*out));
    if (!traceparent) return NC_LOG_ERR_TRACE;
    if (strlen(traceparent) != NC_TRACEPARENT_LEN) return NC_LOG_ERR_TRACE;
    if (traceparent[2] != '-' || traceparent[35] != '-' || traceparent[52] != '-') {
        return NC_LOG_ERR_TRACE;
    }

    memset(&tmp, 0, sizeof(tmp));
    if (nc_log_parse_hex_(traceparent, &tmp.version, 1u) != 0) {
        return NC_LOG_ERR_TRACE;
    }
    if (tmp.version == 0xffu || tmp.version != 0x00u) {
        return NC_LOG_ERR_TRACE;
    }
    if (nc_log_parse_hex_(traceparent + 3, tmp.trace_id, 16u) != 0) {
        return NC_LOG_ERR_TRACE;
    }
    if (nc_log_parse_hex_(traceparent + 36, tmp.span_id, 8u) != 0) {
        return NC_LOG_ERR_TRACE;
    }
    if (nc_log_parse_hex_(traceparent + 53, &tmp.flags, 1u) != 0) {
        return NC_LOG_ERR_TRACE;
    }
    if (nc_log_all_zero_(tmp.trace_id, 16u) || nc_log_all_zero_(tmp.span_id, 8u)) {
        return NC_LOG_ERR_TRACE;
    }
    tmp.valid = 1;
    *out = tmp;
    return NC_LOG_OK;
}

static inline int nc_trace_new(nc_trace_ctx_t* out, uint8_t flags) {
    if (!out) return NC_LOG_ERR_ARG;
    memset(out, 0, sizeof(*out));
    out->version = 0x00u;
    out->flags = flags;
    do {
        nc_log_random_bytes_(out->trace_id, 16u);
    } while (nc_log_all_zero_(out->trace_id, 16u));
    do {
        nc_log_random_bytes_(out->span_id, 8u);
    } while (nc_log_all_zero_(out->span_id, 8u));
    out->valid = 1;
    return NC_LOG_OK;
}

static inline int nc_trace_child(const nc_trace_ctx_t* parent, nc_trace_ctx_t* child) {
    if (!child || !nc_trace_is_valid(parent)) return NC_LOG_ERR_TRACE;
    memset(child, 0, sizeof(*child));
    child->version = parent->version;
    memcpy(child->trace_id, parent->trace_id, 16u);
    child->flags = parent->flags;
    do {
        nc_log_random_bytes_(child->span_id, 8u);
    } while (nc_log_all_zero_(child->span_id, 8u) ||
             memcmp(child->span_id, parent->span_id, 8u) == 0);
    child->valid = 1;
    return NC_LOG_OK;
}

static inline int nc_trace_format(const nc_trace_ctx_t* ctx, char out[NC_TRACEPARENT_BUF_LEN]) {
    if (!out || !nc_trace_is_valid(ctx)) return NC_LOG_ERR_TRACE;
    nc_log_encode_hex_(&ctx->version, 1u, out);
    out[2] = '-';
    nc_log_encode_hex_(ctx->trace_id, 16u, out + 3);
    out[35] = '-';
    nc_log_encode_hex_(ctx->span_id, 8u, out + 36);
    out[52] = '-';
    nc_log_encode_hex_(&ctx->flags, 1u, out + 53);
    out[55] = '\0';
    return NC_LOG_OK;
}

/* ---- PII & Secret Redactor ---- */

static inline int nc_log_is_redacted_key(const char* key) {
    static const char* const denylist[] = {
        "authorization",
        "password",
        "passwd",
        "secret",
        "token",
        "api_key",
        "apikey",
        "cookie",
        "set-cookie",
        "private_key",
        "ssn"
    };
    size_t i;
    if (!key) return 0;
    for (i = 0; i < sizeof(denylist) / sizeof(denylist[0]); i++) {
        if (nc_log_stricmp_(key, denylist[i]) == 0) return 1;
    }
    return 0;
}

static inline size_t nc_log_match_jwt_(const char* s) {
    size_t i = 0;
    size_t dots = 0;
    size_t seg_len = 0;
    if (!s || s[0] != 'e' || s[1] != 'y' || s[2] != 'J') return 0;
    i = 3;
    seg_len = 3;
    while (s[i] != '\0') {
        if (nc_log_is_b64url_(s[i])) {
            seg_len++;
            i++;
        } else if (s[i] == '.' && dots < 2u && seg_len > 0u) {
            dots++;
            seg_len = 0;
            i++;
        } else {
            break;
        }
    }
    if (dots == 2u && seg_len > 0u) return i;
    return 0;
}

static inline size_t nc_log_match_bearer_(const char* s) {
    static const char prefix[] = "bearer ";
    size_t i;
    if (!s) return 0;
    for (i = 0; i < 7u; i++) {
        if (nc_log_ascii_tolower_(s[i]) != prefix[i]) return 0;
    }
    if (s[7] == '\0' || s[7] == ' ' || s[7] == '\t' || s[7] == '\r' || s[7] == '\n') {
        return 0;
    }
    i = 7u;
    while (s[i] != '\0' && s[i] != ' ' && s[i] != '\t' && s[i] != '\r' && s[i] != '\n') {
        i++;
    }
    return i;
}

static inline int nc_log_value_has_secret(const char* val) {
    const char* p = val;
    if (!val) return 0;
    while (*p != '\0') {
        if (nc_log_match_bearer_(p) > 0u) return 1;
        if (nc_log_match_jwt_(p) > 0u) return 1;
        p++;
    }
    return 0;
}

/* ---- Stack-buffer JSON writer ---- */

typedef struct {
    char*  buf;
    size_t cap;
    size_t len;
    int    truncated;
} nc_log_buf_t;

static inline void nc_log_buf_putc_(nc_log_buf_t* b, char c) {
    if (b->cap == 0u) {
        b->truncated = 1;
        return;
    }
    if (b->len + 1u < b->cap) {
        b->buf[b->len++] = c;
    } else {
        b->truncated = 1;
    }
}

static inline void nc_log_buf_puts_(nc_log_buf_t* b, const char* s) {
    if (!s) return;
    while (*s != '\0') {
        nc_log_buf_putc_(b, *s++);
    }
}

static inline void nc_log_buf_escape_char_(nc_log_buf_t* b, unsigned char uc) {
    static const char hex[] = "0123456789abcdef";
    switch (uc) {
        case '"':  nc_log_buf_puts_(b, "\\\""); break;
        case '\\': nc_log_buf_puts_(b, "\\\\"); break;
        case '\b': nc_log_buf_puts_(b, "\\b");  break;
        case '\f': nc_log_buf_puts_(b, "\\f");  break;
        case '\n': nc_log_buf_puts_(b, "\\n");  break;
        case '\r': nc_log_buf_puts_(b, "\\r");  break;
        case '\t': nc_log_buf_puts_(b, "\\t");  break;
        default:
            if (uc < 0x20u) {
                nc_log_buf_puts_(b, "\\u00");
                nc_log_buf_putc_(b, hex[(uc >> 4) & 0x0fu]);
                nc_log_buf_putc_(b, hex[uc & 0x0fu]);
            } else {
                nc_log_buf_putc_(b, (char)uc);
            }
            break;
    }
}

static inline void nc_log_buf_json_str_(nc_log_buf_t* b, const char* s) {
    const unsigned char* p = (const unsigned char*)(s ? s : "");
    nc_log_buf_putc_(b, '"');
    while (*p != '\0') {
        nc_log_buf_escape_char_(b, *p++);
    }
    nc_log_buf_putc_(b, '"');
}

/* Like nc_log_buf_json_str_, but redacts inline Bearer / JWT tokens. */
static inline void nc_log_buf_json_msg_(nc_log_buf_t* b, const char* s) {
    const char* p = s ? s : "";
    nc_log_buf_putc_(b, '"');
    while (*p != '\0') {
        size_t m = nc_log_match_bearer_(p);
        if (m == 0u) m = nc_log_match_jwt_(p);
        if (m > 0u) {
            nc_log_buf_puts_(b, NC_LOG_REDACTED_STR);
            p += m;
        } else {
            nc_log_buf_escape_char_(b, (unsigned char)(*p));
            p++;
        }
    }
    nc_log_buf_putc_(b, '"');
}

static inline const char* nc_log_level_name(nc_log_level_t level) {
    switch (level) {
        case NC_LOG_DEBUG: return "DEBUG";
        case NC_LOG_INFO:  return "INFO";
        case NC_LOG_WARN:  return "WARN";
        case NC_LOG_ERROR: return "ERROR";
        default:               return "UNKNOWN";
    }
}

static inline int nc_log_format_json(
    char* out,
    size_t out_cap,
    nc_log_level_t level,
    uint64_t ts_ms,
    const nc_trace_ctx_t* trace,
    const char* msg,
    const nc_log_field_t* fields,
    size_t nfields,
    size_t* out_len
) {
    nc_log_buf_t b;
    char trace_hex[NC_TRACE_ID_HEX_LEN];
    char span_hex[NC_SPAN_ID_HEX_LEN];
    char numbuf[64];
    size_t i;

    if (!out || out_cap == 0u) return NC_LOG_ERR_ARG;

    b.buf = out;
    b.cap = out_cap;
    b.len = 0u;
    b.truncated = 0;

    if (nc_trace_is_valid(trace)) {
        nc_log_encode_hex_(trace->trace_id, 16u, trace_hex);
        nc_log_encode_hex_(trace->span_id, 8u, span_hex);
    } else {
        trace_hex[0] = '\0';
        span_hex[0] = '\0';
    }

    nc_log_buf_puts_(&b, "{\"level\":");
    nc_log_buf_json_str_(&b, nc_log_level_name(level));

    snprintf(numbuf, sizeof(numbuf), "%llu", (unsigned long long)ts_ms);
    nc_log_buf_puts_(&b, ",\"ts_ms\":");
    nc_log_buf_puts_(&b, numbuf);

    nc_log_buf_puts_(&b, ",\"trace_id\":");
    nc_log_buf_json_str_(&b, trace_hex);

    nc_log_buf_puts_(&b, ",\"span_id\":");
    nc_log_buf_json_str_(&b, span_hex);

    nc_log_buf_puts_(&b, ",\"msg\":");
    nc_log_buf_json_msg_(&b, msg ? msg : "");

    for (i = 0; i < nfields; i++) {
        const nc_log_field_t* f = &fields[i];
        if (!f->key) continue;

        nc_log_buf_putc_(&b, ',');
        nc_log_buf_json_str_(&b, f->key);
        nc_log_buf_putc_(&b, ':');

        if (nc_log_is_redacted_key(f->key)) {
            nc_log_buf_json_str_(&b, NC_LOG_REDACTED_STR);
            continue;
        }

        switch (f->kind) {
            case NC_LOG_FIELD_STR:
                if (f->v.str_val && nc_log_value_has_secret(f->v.str_val)) {
                    nc_log_buf_json_str_(&b, NC_LOG_REDACTED_STR);
                } else {
                    nc_log_buf_json_str_(&b, f->v.str_val ? f->v.str_val : "");
                }
                break;
            case NC_LOG_FIELD_I64:
                snprintf(numbuf, sizeof(numbuf), "%lld", (long long)f->v.i64_val);
                nc_log_buf_puts_(&b, numbuf);
                break;
            case NC_LOG_FIELD_U64:
                snprintf(numbuf, sizeof(numbuf), "%llu", (unsigned long long)f->v.u64_val);
                nc_log_buf_puts_(&b, numbuf);
                break;
            case NC_LOG_FIELD_F64:
                if (isnan(f->v.f64_val) || isinf(f->v.f64_val)) {
                    nc_log_buf_puts_(&b, "null");
                } else {
                    snprintf(numbuf, sizeof(numbuf), "%.17g", f->v.f64_val);
                    nc_log_buf_puts_(&b, numbuf);
                }
                break;
            case NC_LOG_FIELD_BOOL:
                nc_log_buf_puts_(&b, f->v.bool_val ? "true" : "false");
                break;
            default:
                nc_log_buf_puts_(&b, "null");
                break;
        }
    }

    nc_log_buf_putc_(&b, '}');
    b.buf[b.len] = '\0';

    if (out_len) *out_len = b.len;
    return b.truncated ? NC_LOG_ERR_TRUNC : NC_LOG_OK;
}

/* ---- Bounded ring buffer helpers ---- */

static inline int nc_log_ring_init(
    nc_log_ring_t* ring,
    char* storage,
    size_t slot_count,
    size_t slot_size
) {
    if (!ring || !storage || slot_count == 0u || slot_size < 2u) {
        return NC_LOG_ERR_ARG;
    }
    ring->storage = storage;
    ring->slot_count = slot_count;
    ring->slot_size = slot_size;
    ring->head = 0u;
    ring->tail = 0u;
    ring->count = 0u;
    ring->dropped = 0u;
    return NC_LOG_OK;
}

static inline int nc_log_ring_push_locked_(
    nc_log_ring_t* ring,
    const char* line,
    size_t len
) {
    char* slot;
    size_t copy_len;
    if (!ring || !ring->storage) return NC_LOG_ERR_ARG;
    if (ring->count >= ring->slot_count) {
        ring->dropped++;
        return NC_LOG_ERR_FULL;
    }
    slot = ring->storage + ring->tail * ring->slot_size;
    copy_len = (len < ring->slot_size - 1u) ? len : (ring->slot_size - 1u);
    memcpy(slot, line, copy_len);
    slot[copy_len] = '\0';
    ring->tail = (ring->tail + 1u) % ring->slot_count;
    ring->count++;
    return NC_LOG_OK;
}

/* ---- Logger lifecycle & thread-safe emission ---- */

static inline int nc_log_init(
    nc_logger_t* logger,
    nc_log_level_t min_level,
    nc_log_sink_fn sink,
    void* user_data
) {
    if (!logger) return NC_LOG_ERR_ARG;
    memset(logger, 0, sizeof(*logger));
    if (nc_log_mu_init_(logger) != NC_LOG_OK) {
        return NC_LOG_ERR_ARG;
    }
    logger->initialized = 1;
    logger->min_level = min_level;
    logger->sink = sink;
    logger->sink_user_data = user_data;
    logger->clock_fn = NULL;
    logger->clock_user_data = NULL;
    logger->ring = NULL;
    return NC_LOG_OK;
}

static inline void nc_log_destroy(nc_logger_t* logger) {
    if (!logger || !logger->initialized) return;
    nc_log_mu_destroy_(logger);
    logger->initialized = 0;
}

static inline void nc_log_set_level(nc_logger_t* logger, nc_log_level_t min_level) {
    if (!logger || !logger->initialized) return;
    nc_log_lock_(logger);
    logger->min_level = min_level;
    nc_log_unlock_(logger);
}

static inline void nc_log_set_ring(nc_logger_t* logger, nc_log_ring_t* ring) {
    if (!logger || !logger->initialized) return;
    nc_log_lock_(logger);
    logger->ring = ring;
    nc_log_unlock_(logger);
}

static inline void nc_log_set_clock(
    nc_logger_t* logger,
    nc_log_clock_fn fn,
    void* user_data
) {
    if (!logger || !logger->initialized) return;
    nc_log_lock_(logger);
    logger->clock_fn = fn;
    logger->clock_user_data = user_data;
    nc_log_unlock_(logger);
}

static inline int nc_log_write(
    nc_logger_t* logger,
    nc_log_level_t level,
    const nc_trace_ctx_t* trace,
    const char* msg,
    const nc_log_field_t* fields,
    size_t nfields
) {
    char line[NC_LOG_MAX_LINE];
    size_t len = 0u;
    uint64_t ts_ms;
    nc_log_clock_fn clk;
    void* clk_ud;
    nc_log_level_t min_lvl;
    int rc;

    if (!logger || !logger->initialized) return NC_LOG_ERR_ARG;

    nc_log_lock_(logger);
    min_lvl = logger->min_level;
    clk = logger->clock_fn;
    clk_ud = logger->clock_user_data;
    nc_log_unlock_(logger);

    if ((int)level < (int)min_lvl) {
        return NC_LOG_OK;
    }

    ts_ms = clk ? clk(clk_ud) : nc_log_now_ms_();
    rc = nc_log_format_json(
        line, sizeof(line), level, ts_ms, trace, msg, fields, nfields, &len
    );

    nc_log_lock_(logger);
    if (logger->ring) {
        int ring_rc = nc_log_ring_push_locked_(logger->ring, line, len);
        if (rc == NC_LOG_OK && ring_rc != NC_LOG_OK) {
            rc = ring_rc;
        }
    }
    if (logger->sink) {
        logger->sink(level, line, len, logger->sink_user_data);
    }
    nc_log_unlock_(logger);

    return rc;
}

static inline int nc_log_ring_pop(
    nc_logger_t* logger,
    char* out,
    size_t out_cap,
    size_t* out_len
) {
    const char* slot;
    size_t slen;
    size_t copy_len;

    if (!logger || !logger->initialized || !out || out_cap == 0u) {
        return NC_LOG_ERR_ARG;
    }

    nc_log_lock_(logger);
    if (!logger->ring || logger->ring->count == 0u) {
        nc_log_unlock_(logger);
        return NC_LOG_ERR_EMPTY;
    }
    slot = logger->ring->storage + logger->ring->head * logger->ring->slot_size;
    slen = strlen(slot);
    copy_len = (slen < out_cap - 1u) ? slen : (out_cap - 1u);
    memcpy(out, slot, copy_len);
    out[copy_len] = '\0';
    logger->ring->head = (logger->ring->head + 1u) % logger->ring->slot_count;
    logger->ring->count--;
    nc_log_unlock_(logger);

    if (out_len) *out_len = copy_len;
    return NC_LOG_OK;
}

static inline uint64_t nc_log_ring_dropped(nc_logger_t* logger) {
    uint64_t d = 0u;
    if (!logger || !logger->initialized) return 0u;
    nc_log_lock_(logger);
    if (logger->ring) d = logger->ring->dropped;
    nc_log_unlock_(logger);
    return d;
}

static inline size_t nc_log_ring_count(nc_logger_t* logger) {
    size_t c = 0u;
    if (!logger || !logger->initialized) return 0u;
    nc_log_lock_(logger);
    if (logger->ring) c = logger->ring->count;
    nc_log_unlock_(logger);
    return c;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_LOG_OTEL_H */
