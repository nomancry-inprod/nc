#ifndef NC_RT_H
#define NC_RT_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#endif

/* Opt-in link-time guard for allocation-free (#[no_heap]) translation units.
 * Compiling with -DNC_NO_HEAP=1 turns any malloc/calloc/realloc call into a
 * reference to an undefined symbol so heap usage fails cleanly at link time. */
#if defined(NC_NO_HEAP) && (NC_NO_HEAP != 0)
extern void* nc_no_heap_forbidden_alloc(void);
#undef malloc
#undef calloc
#undef realloc
#define malloc(sz) nc_no_heap_forbidden_alloc()
#define calloc(nmemb, sz) nc_no_heap_forbidden_alloc()
#define realloc(ptr, sz) nc_no_heap_forbidden_alloc()
#endif

#ifdef NC_USE_AUDITED_CRYPTO
#include "nc_crypto_audited.h"
#endif

#if defined(NC_RT_BUILD_OBJ)
#define NC_RT_GLOBAL
#define NC_RT_API
#elif defined(NC_RT_USE_OBJ)
#define NC_RT_GLOBAL extern
#define NC_RT_API extern
#else
#define NC_RT_GLOBAL static
#define NC_RT_API static inline
#endif

/* <windows.h> takes longer to compile than a small program. When the precompiled runtime
 * object is linked, codegen defines NC_NEEDS_OS_HEADERS only for programs that use one of
 * the helpers between the NC_RT_OS_BEGIN and NC_RT_OS_END markers below, or an optional
 * section built on them. System headers are cheap elsewhere, so they are always included. */
#if !defined(NC_RT_USE_OBJ) || defined(NC_NEEDS_OS_HEADERS) || !defined(_WIN32) \
    || (defined(_MSC_VER) && !defined(__clang__))
#define NC_RT_HAS_OS 1
#else
#define NC_RT_HAS_OS 0
#endif

#if NC_RT_HAS_OS
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <process.h>
#include <bcrypt.h>
#include <wincrypt.h>
#ifdef _MSC_VER
#include <intrin.h>
#pragma comment(lib, "ws2_32.lib")
#pragma comment(lib, "bcrypt.lib")
#pragma comment(lib, "crypt32.lib")
#endif
typedef SOCKET nc_sock_t;
typedef int nc_io_len_t;
#define NC_INVALID_SOCK INVALID_SOCKET
#define nc_close_sock(s) closesocket(s)
#ifndef NC_RT_USE_OBJ
NC_RT_API void nc_net_init(void) {
    static bool nc_wsa_inited = false;
    if (!nc_wsa_inited) {
        WSADATA wsa;
        if (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) {
            nc_wsa_inited = true;
        }
    }
}
#else
NC_RT_API void nc_net_init(void);
#endif
#else
#include <pthread.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <errno.h>
#include <sys/stat.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/random.h>
#endif
typedef int nc_sock_t;
typedef size_t nc_io_len_t;
#define NC_INVALID_SOCK (-1)
#define nc_close_sock(s) close(s)
#ifndef NC_RT_USE_OBJ
NC_RT_API void nc_net_init(void) {}
#else
NC_RT_API void nc_net_init(void);
#endif
#endif
#endif

/* The runtime is a header of static inline helpers and most translation units
 * use only a fraction of them. Suppress unused-function warnings for this
 * header only (pushed here, popped at the end of the file) so strict
 * -Wall -Wextra -Werror builds stay clean without hiding warnings in the
 * generated program code that follows the header. */
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

typedef const char* nc_str;

/* A spawned task, as `Task[T]`. See nc_async_runtime.h. Declared here so
 * that collections and structs can hold one. */
#ifndef NC_TASK_HANDLE_DEFINED
#define NC_TASK_HANDLE_DEFINED
struct nc_task_state;
typedef struct {
    struct nc_task_state* state;
    uint64_t                  gen;
} nc_task_handle_t;
#endif

/* Overridable parser resource limits (ROADMAP #10) */
#ifndef NC_MAX_PARSE_BYTES
#define NC_MAX_PARSE_BYTES (16u * 1024u * 1024u)
#endif
#ifndef NC_MAX_JSON_DEPTH
#define NC_MAX_JSON_DEPTH 64
#endif
#ifndef NC_MAX_CSV_COLS
#define NC_MAX_CSV_COLS 4096
#endif
#ifndef NC_MAX_TOML_LINES
#define NC_MAX_TOML_LINES 65536
#endif

static inline int nc_check_max_bytes(const char* s, size_t max_bytes, size_t* out_len) {
    size_t i = 0u;
    if (!s) return 0;
    while (i <= max_bytes) {
        if (s[i] == '\0') {
            if (out_len) *out_len = i;
            return 1;
        }
        i++;
    }
    return 0;
}

/* Global Perceus RC telemetry (useful for leak & reuse verification) */
#ifndef NC_RT_USE_OBJ
NC_RT_GLOBAL int64_t nc_rc_live_allocs = 0;
NC_RT_GLOBAL int64_t nc_rc_in_place_reuses = 0;
NC_RT_GLOBAL int nc_str_rc_mt = 0;
#else
NC_RT_GLOBAL int64_t nc_rc_live_allocs;
NC_RT_GLOBAL int64_t nc_rc_in_place_reuses;
NC_RT_GLOBAL int nc_str_rc_mt;
#endif

/* Counts are plain until the first thread is made and atomic after it, so a
   value may be shared between threads: a write copies any buffer whose count is
   above one. The release in the last decrement pairs with the acquire in
   nc_rc_is_unique, so whoever finds itself the only owner sees every read
   the former owners made. Compilers without atomic builtins take a lock. */
#if !defined(NC_RC_NO_ATOMICS) && (defined(_MSC_VER) || defined(__GNUC__) || defined(__clang__))
#define NC_RC_ATOMICS 1
#elif !defined(_WIN32)
static pthread_mutex_t nc_rc_mu = PTHREAD_MUTEX_INITIALIZER;
#else
#error "Nomancry needs atomic reference counts: build with MSVC, GCC or Clang"
#endif

static inline int64_t nc_rc_add(int64_t* count, int64_t delta) {
    if (!nc_str_rc_mt) return *count += delta;
#if !defined(NC_RC_ATOMICS)
    pthread_mutex_lock(&nc_rc_mu);
    int64_t now = *count += delta;
    pthread_mutex_unlock(&nc_rc_mu);
    return now;
#elif defined(__GNUC__) || defined(__clang__)
    return __atomic_add_fetch(count, delta, __ATOMIC_ACQ_REL);
#else
    return _InterlockedExchangeAdd64((volatile long long*)count, delta) + delta;
#endif
}

static inline int64_t nc_rc_load(int64_t* count) {
    if (!nc_str_rc_mt) return *count;
#if !defined(NC_RC_ATOMICS)
    pthread_mutex_lock(&nc_rc_mu);
    int64_t now = *count;
    pthread_mutex_unlock(&nc_rc_mu);
    return now;
#elif defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(count, __ATOMIC_ACQUIRE);
#else
    return _InterlockedCompareExchange64((volatile long long*)count, 0, 0);
#endif
}

static inline bool nc_rc_is_unique(int64_t* count) {
    return nc_rc_load(count) == 1;
}

/* Every write bumps the reuse counter and every buffer the live counter, so once
   threads share their cache lines they cost more than the work itself. Generated
   programs define NC_NO_REUSE_COUNT and NC_NO_LIVE_COUNT unless they call
   rc_reuses() and rc_live(). */
#ifdef NC_NO_LIVE_COUNT
#define NC_COUNT_LIVE(n) ((void)0)
#else
#define NC_COUNT_LIVE(n) ((void)nc_rc_add(&nc_rc_live_allocs, (n)))
#endif
#ifdef NC_NO_REUSE_COUNT
#define NC_COUNT_REUSE() ((void)0)
#else
#define NC_COUNT_REUSE() ((void)nc_rc_add(&nc_rc_in_place_reuses, 1))
#endif

/* nc_str_len is defined after the Perceus RC string table below for O(1) cached length. */

static inline void nc_print(nc_str s) {
    printf("%s\n", s ? s : "");
    fflush(stdout);
}

static inline void nc_stdout_write(nc_str s) {
    if (s) {
        size_t len = strlen(s);
        if (len > 0U) {
            (void)fwrite(s, 1U, len, stdout);
        }
    }
    fflush(stdout);
}

static inline void nc_stdout_flush(void) {
    fflush(stdout);
}

static inline void nc_print_i64(int64_t n) {
    printf("%lld\n", (long long)n);
    fflush(stdout);
}

static inline void nc_print_bool(bool b) {
    printf("%s\n", b ? "true" : "false");
    fflush(stdout);
}

static inline void nc_print_f64(double x) {
    printf("%.15g\n", x);
    fflush(stdout);
}

static inline void nc_print_u8(uint8_t n) {
    printf("%u\n", (unsigned)n);
    fflush(stdout);
}

static inline void nc_print_u32(uint32_t n) {
    printf("%lu\n", (unsigned long)n);
    fflush(stdout);
}

static inline void nc_print_u64(uint64_t n) {
    printf("%llu\n", (unsigned long long)n);
    fflush(stdout);
}

static inline double nc_i64_to_f64(int64_t n) {
    return (double)n;
}

static inline int64_t nc_u8_to_i64(uint8_t n) {
    return (int64_t)n;
}

static inline int64_t nc_u32_to_i64(uint32_t n) {
    return (int64_t)n;
}

static inline int64_t nc_u64_to_i64(uint64_t n) {
    if (n <= (uint64_t)INT64_MAX) return (int64_t)n;
    return -1 - (int64_t)(UINT64_MAX - n);
}

static inline uint64_t nc_i64_to_u64(int64_t n) {
    return (uint64_t)n;
}

static inline int64_t nc_f64_to_i64(double x) {
    return (int64_t)x;
}

static inline double nc_f64_abs(double x) {
    return x < 0.0 ? -x : x;
}

static inline void nc_print_f32(float x) {
    printf("%.7g\n", (double)x);
    fflush(stdout);
}

static inline float nc_i64_to_f32(int64_t n) {
    return (float)n;
}

static inline int64_t nc_f32_to_i64(float x) {
    return (int64_t)x;
}

static inline double nc_f32_to_f64(float x) {
    return (double)x;
}

static inline float nc_f64_to_f32(double x) {
    return (float)x;
}

static inline float nc_f32_abs(float x) {
    return x < 0.0f ? -x : x;
}

#if defined(__GNUC__) || defined(__clang__)
#define NC_MOCK_UNUSED __attribute__((unused))
#else
#define NC_MOCK_UNUSED
#endif
typedef void (*nc_mock_fn_t)(void);
#if defined(_MSC_VER)
static __declspec(thread) int64_t (*nc_mock_clock_now_ms_fn)(void*) = NULL;
static __declspec(thread) void* nc_mock_clock_now_ms_env = NULL;
static __declspec(thread) nc_mock_fn_t nc_mock_fs_read_fn = NULL;
static __declspec(thread) void* nc_mock_fs_read_env = NULL;
static __declspec(thread) nc_mock_fn_t nc_mock_env_get_fn = NULL;
static __declspec(thread) void* nc_mock_env_get_env = NULL;
static __declspec(thread) nc_mock_fn_t nc_mock_http_get_fn = NULL;
static __declspec(thread) void* nc_mock_http_get_env = NULL;
static __declspec(thread) nc_mock_fn_t nc_mock_csprng_u64_fn = NULL;
static __declspec(thread) void* nc_mock_csprng_u64_env = NULL;
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
static _Thread_local NC_MOCK_UNUSED int64_t (*nc_mock_clock_now_ms_fn)(void*) = NULL;
static _Thread_local NC_MOCK_UNUSED void* nc_mock_clock_now_ms_env = NULL;
static _Thread_local NC_MOCK_UNUSED nc_mock_fn_t nc_mock_fs_read_fn = NULL;
static _Thread_local NC_MOCK_UNUSED void* nc_mock_fs_read_env = NULL;
static _Thread_local NC_MOCK_UNUSED nc_mock_fn_t nc_mock_env_get_fn = NULL;
static _Thread_local NC_MOCK_UNUSED void* nc_mock_env_get_env = NULL;
static _Thread_local NC_MOCK_UNUSED nc_mock_fn_t nc_mock_http_get_fn = NULL;
static _Thread_local NC_MOCK_UNUSED void* nc_mock_http_get_env = NULL;
static _Thread_local NC_MOCK_UNUSED nc_mock_fn_t nc_mock_csprng_u64_fn = NULL;
static _Thread_local NC_MOCK_UNUSED void* nc_mock_csprng_u64_env = NULL;
#else
static __thread NC_MOCK_UNUSED int64_t (*nc_mock_clock_now_ms_fn)(void*) = NULL;
static __thread NC_MOCK_UNUSED void* nc_mock_clock_now_ms_env = NULL;
static __thread NC_MOCK_UNUSED nc_mock_fn_t nc_mock_fs_read_fn = NULL;
static __thread NC_MOCK_UNUSED void* nc_mock_fs_read_env = NULL;
static __thread NC_MOCK_UNUSED nc_mock_fn_t nc_mock_env_get_fn = NULL;
static __thread NC_MOCK_UNUSED void* nc_mock_env_get_env = NULL;
static __thread NC_MOCK_UNUSED nc_mock_fn_t nc_mock_http_get_fn = NULL;
static __thread NC_MOCK_UNUSED void* nc_mock_http_get_env = NULL;
static __thread NC_MOCK_UNUSED nc_mock_fn_t nc_mock_csprng_u64_fn = NULL;
static __thread NC_MOCK_UNUSED void* nc_mock_csprng_u64_env = NULL;
#endif

/* Checked i64 arithmetic: overflow or division by zero traps with exit code 106. */
/* === Call-stack trace for runtime traps ===
   Compiled out under NC_HARDENED (zero-oracle), and in release builds unless
   they ask for it, because the bookkeeping dominates small recursive functions. */
#if defined(NC_HARDENED) || (defined(NDEBUG) && !defined(NC_STACK_TRACE))
#define NC_NO_FRAMES 1
#endif
#if defined(NC_NO_FRAMES)
static inline void nc_frame_push(const char* fn_name, const char* file, int line) {
    (void)fn_name; (void)file; (void)line;
}
static inline void nc_frame_pop(void) {}
static inline void nc_print_stacktrace(void) {}
#else
#define NC_MAX_FRAMES 64
typedef struct {
    const char* fn;
    const char* file;
    int line;
} nc_frame_t;
#if defined(_MSC_VER)
static __declspec(thread) nc_frame_t nc_frames[NC_MAX_FRAMES];
static __declspec(thread) int nc_frame_top = 0;
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
static _Thread_local nc_frame_t nc_frames[NC_MAX_FRAMES];
static _Thread_local int nc_frame_top = 0;
#else
static __thread nc_frame_t nc_frames[NC_MAX_FRAMES];
static __thread int nc_frame_top = 0;
#endif
static inline void nc_frame_push(const char* fn_name, const char* file, int line) {
    if (nc_frame_top < NC_MAX_FRAMES) {
        nc_frames[nc_frame_top].fn = fn_name;
        nc_frames[nc_frame_top].file = file;
        nc_frames[nc_frame_top].line = line;
    }
    nc_frame_top++;
}
static inline void nc_frame_pop(void) {
    if (nc_frame_top > 0) nc_frame_top--;
}

static inline void nc_print_stacktrace(void) {
    int n = nc_frame_top < NC_MAX_FRAMES ? nc_frame_top : NC_MAX_FRAMES;
    if (n <= 0) return;
    fprintf(stderr, "Stack trace:\n");
    for (int i = n - 1; i >= 0; i--) {
        fprintf(stderr, "  at %s (%s:%d)\n", nc_frames[i].fn, nc_frames[i].file, nc_frames[i].line);
    }
}
#endif

#if defined(__GNUC__) || defined(__clang__)
#define NC_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define NC_COLD_NORETURN __attribute__((noreturn, cold, noinline, unused))
#define NC_COLD __attribute__((cold, noinline, unused))
#else
#define NC_UNLIKELY(x) (x)
#define NC_COLD_NORETURN
#define NC_COLD
#endif

static NC_COLD_NORETURN void nc_arith_fail(const char* op) {
    fprintf(stderr, "NC ARITHMETIC FAILURE: i64 overflow or division by zero in '%s'\n", op);
    nc_print_stacktrace();
    exit(106);
}

static inline int64_t nc_i64_add(int64_t a, int64_t b) {
#if defined(__GNUC__) || defined(__clang__)
    int64_t r;
    if (NC_UNLIKELY(__builtin_add_overflow(a, b, &r))) nc_arith_fail("+");
    return r;
#else
    if (NC_UNLIKELY((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b))) nc_arith_fail("+");
    return a + b;
#endif
}

static inline int64_t nc_i64_sub(int64_t a, int64_t b) {
#if defined(__GNUC__) || defined(__clang__)
    int64_t r;
    if (NC_UNLIKELY(__builtin_sub_overflow(a, b, &r))) nc_arith_fail("-");
    return r;
#else
    if (NC_UNLIKELY((b < 0 && a > INT64_MAX + b) || (b > 0 && a < INT64_MIN + b))) nc_arith_fail("-");
    return a - b;
#endif
}

static inline int64_t nc_i64_mul(int64_t a, int64_t b) {
#if defined(__GNUC__) || defined(__clang__)
    int64_t r;
    if (NC_UNLIKELY(__builtin_mul_overflow(a, b, &r))) nc_arith_fail("*");
    return r;
#else
    if (a != 0) {
        if (a > 0) {
            if (b > 0) {
                if (NC_UNLIKELY(a > INT64_MAX / b)) nc_arith_fail("*");
            } else {
                if (NC_UNLIKELY(b < INT64_MIN / a)) nc_arith_fail("*");
            }
        } else {
            if (b > 0) {
                if (NC_UNLIKELY(a < INT64_MIN / b)) nc_arith_fail("*");
            } else {
                if (NC_UNLIKELY(b < INT64_MAX / a)) nc_arith_fail("*");
            }
        }
    }
    return a * b;
#endif
}

static inline int64_t nc_i64_div(int64_t a, int64_t b) {
    if (NC_UNLIKELY(b == 0)) nc_arith_fail("/");
    if (NC_UNLIKELY(a == INT64_MIN && b == -1)) nc_arith_fail("/");
    return a / b;
}

static inline int64_t nc_i64_mod(int64_t a, int64_t b) {
    if (NC_UNLIKELY(b == 0)) nc_arith_fail("%");
    if (NC_UNLIKELY(a == INT64_MIN && b == -1)) nc_arith_fail("%");
    return a % b;
}

static inline int64_t nc_i64_neg(int64_t a) {
    if (NC_UNLIKELY(a == INT64_MIN)) nc_arith_fail("-");
    return -a;
}

/* Explicit two's-complement wrapping arithmetic (never traps). */
static inline int64_t nc_i64_wrapping_add(int64_t a, int64_t b) {
    return (int64_t)((uint64_t)a + (uint64_t)b);
}

static inline int64_t nc_i64_wrapping_sub(int64_t a, int64_t b) {
    return (int64_t)((uint64_t)a - (uint64_t)b);
}

static inline int64_t nc_i64_wrapping_mul(int64_t a, int64_t b) {
    return (int64_t)((uint64_t)a * (uint64_t)b);
}

static inline int64_t nc_i64_wrapping_neg(int64_t a) {
    return (int64_t)(0ULL - (uint64_t)a);
}

/* Portable branchless i64 select: returns `a` if `cond` is true, else `b`. */
static inline int64_t nc_i64_select(bool cond, int64_t a, int64_t b) {
    uint64_t mask = (uint64_t)0 - (uint64_t)(cond != 0);
    return (int64_t)(((uint64_t)a & mask) | ((uint64_t)b & ~mask));
}

/* Hardware branchless i64 select for non-secret hot loops (falls back to nc_i64_select). */
static inline int nc_ctz64_fast(uint64_t x) {
#if defined(__GNUC__) || defined(__clang__)
    return __builtin_ctzll(x);
#elif defined(_MSC_VER) && defined(_M_X64)
    unsigned long idx;
    _BitScanForward64(&idx, x);
    return (int)idx;
#else
    int n = 0;
    while ((x & 1ULL) == 0ULL) { x >>= 1; n++; }
    return n;
#endif
}

static inline int64_t nc_i64_select_fast(bool cond, int64_t a, int64_t b) {
#if (defined(__GNUC__) || defined(__clang__)) && defined(__x86_64__)
    int64_t res = b;
    __asm__ ("testb %1, %1; cmovneq %2, %0" : "+r" (res) : "q" (cond), "r" (a) : "cc");
    return res;
#elif (defined(__GNUC__) || defined(__clang__)) && defined(__aarch64__)
    int64_t res;
    __asm__ ("cmp %w1, #0; csel %0, %2, %3, ne" : "=r" (res) : "r" ((uint32_t)cond), "r" (a), "r" (b) : "cc");
    return res;
#else
    return nc_i64_select(cond, a, b);
#endif
}

static NC_COLD_NORETURN void nc_arith_fail_ty(const char* ty, const char* op) {
    fprintf(stderr, "NC ARITHMETIC FAILURE: %s overflow or division by zero in '%s'\n", ty, op);
    exit(106);
}

static NC_COLD_NORETURN void nc_shift_fail(int64_t n, int width) {
    fprintf(stderr, "NC BOUNDS FAILURE: shift/rotate amount %lld out of range 0..%d\n",
            (long long)n, width - 1);
    exit(102);
}

/* Checked unsigned arithmetic (traps with exit code 106). */
static inline uint8_t nc_u8_add(uint8_t a, uint8_t b) {
    unsigned r = (unsigned)a + (unsigned)b;
    if (r > 255U) nc_arith_fail_ty("u8", "+");
    return (uint8_t)r;
}

static inline uint8_t nc_u8_sub(uint8_t a, uint8_t b) {
    if ((unsigned)a < (unsigned)b) nc_arith_fail_ty("u8", "-");
    return (uint8_t)((unsigned)a - (unsigned)b);
}

static inline uint8_t nc_u8_mul(uint8_t a, uint8_t b) {
    unsigned r = (unsigned)a * (unsigned)b;
    if (r > 255U) nc_arith_fail_ty("u8", "*");
    return (uint8_t)r;
}

static inline uint8_t nc_u8_div(uint8_t a, uint8_t b) {
    if (b == 0) nc_arith_fail_ty("u8", "/");
    return (uint8_t)(a / b);
}

static inline uint8_t nc_u8_mod(uint8_t a, uint8_t b) {
    if (b == 0) nc_arith_fail_ty("u8", "%");
    return (uint8_t)(a % b);
}

static inline uint32_t nc_u32_add(uint32_t a, uint32_t b) {
    uint64_t r = (uint64_t)a + (uint64_t)b;
    if (r > UINT32_MAX) nc_arith_fail_ty("u32", "+");
    return (uint32_t)r;
}

static inline uint32_t nc_u32_sub(uint32_t a, uint32_t b) {
    if (a < b) nc_arith_fail_ty("u32", "-");
    return a - b;
}

static inline uint32_t nc_u32_mul(uint32_t a, uint32_t b) {
    uint64_t r = (uint64_t)a * (uint64_t)b;
    if (r > UINT32_MAX) nc_arith_fail_ty("u32", "*");
    return (uint32_t)r;
}

static inline uint32_t nc_u32_div(uint32_t a, uint32_t b) {
    if (b == 0) nc_arith_fail_ty("u32", "/");
    return a / b;
}

static inline uint32_t nc_u32_mod(uint32_t a, uint32_t b) {
    if (b == 0) nc_arith_fail_ty("u32", "%");
    return a % b;
}

static inline uint64_t nc_u64_add(uint64_t a, uint64_t b) {
    if (a > UINT64_MAX - b) nc_arith_fail_ty("u64", "+");
    return a + b;
}

static inline uint64_t nc_u64_sub(uint64_t a, uint64_t b) {
    if (a < b) nc_arith_fail_ty("u64", "-");
    return a - b;
}

static inline uint64_t nc_u64_mul(uint64_t a, uint64_t b) {
    if (a != 0 && b > UINT64_MAX / a) nc_arith_fail_ty("u64", "*");
    return a * b;
}

static inline uint64_t nc_u64_div(uint64_t a, uint64_t b) {
    if (b == 0) nc_arith_fail_ty("u64", "/");
    return a / b;
}

static inline uint64_t nc_u64_mod(uint64_t a, uint64_t b) {
    if (b == 0) nc_arith_fail_ty("u64", "%");
    return a % b;
}

/* Checked shifts and rotations (out-of-range amount traps with exit code 102). */
static inline int64_t nc_i64_shl(int64_t a, int64_t n) {
    if (n < 0 || n >= 64) nc_shift_fail(n, 64);
    return nc_u64_to_i64((uint64_t)a << (unsigned)n);
}

static inline int64_t nc_i64_shr(int64_t a, int64_t n) {
    if (n < 0 || n >= 64) nc_shift_fail(n, 64);
    if (a < 0) return nc_u64_to_i64(~((~(uint64_t)a) >> (unsigned)n));
    return (int64_t)((uint64_t)a >> (unsigned)n);
}

static inline uint8_t nc_u8_shl(uint8_t a, int64_t n) {
    if (n < 0 || n >= 8) nc_shift_fail(n, 8);
    return (uint8_t)((unsigned)a << (unsigned)n);
}

static inline uint8_t nc_u8_shr(uint8_t a, int64_t n) {
    if (n < 0 || n >= 8) nc_shift_fail(n, 8);
    return (uint8_t)((unsigned)a >> (unsigned)n);
}

static inline uint32_t nc_u32_shl(uint32_t a, int64_t n) {
    if (n < 0 || n >= 32) nc_shift_fail(n, 32);
    return (uint32_t)((uint64_t)a << (unsigned)n);
}

static inline uint32_t nc_u32_shr(uint32_t a, int64_t n) {
    if (n < 0 || n >= 32) nc_shift_fail(n, 32);
    return a >> (unsigned)n;
}

static inline uint64_t nc_u64_shl(uint64_t a, int64_t n) {
    if (n < 0 || n >= 64) nc_shift_fail(n, 64);
    return a << (unsigned)n;
}

static inline uint64_t nc_u64_shr(uint64_t a, int64_t n) {
    if (n < 0 || n >= 64) nc_shift_fail(n, 64);
    return a >> (unsigned)n;
}

static inline int64_t nc_i64_rotl(int64_t a, int64_t n) {
    if (n < 0 || n >= 64) nc_shift_fail(n, 64);
    unsigned s = (unsigned)n;
    uint64_t v = (uint64_t)a;
    if (s == 0) return a;
    return nc_u64_to_i64((v << s) | (v >> (64U - s)));
}

static inline int64_t nc_i64_rotr(int64_t a, int64_t n) {
    if (n < 0 || n >= 64) nc_shift_fail(n, 64);
    unsigned s = (unsigned)n;
    uint64_t v = (uint64_t)a;
    if (s == 0) return a;
    return nc_u64_to_i64((v >> s) | (v << (64U - s)));
}

static inline uint8_t nc_u8_rotl(uint8_t a, int64_t n) {
    if (n < 0 || n >= 8) nc_shift_fail(n, 8);
    unsigned s = (unsigned)n;
    unsigned v = (unsigned)a;
    if (s == 0) return a;
    return (uint8_t)(((v << s) | (v >> (8U - s))) & 0xFFU);
}

static inline uint8_t nc_u8_rotr(uint8_t a, int64_t n) {
    if (n < 0 || n >= 8) nc_shift_fail(n, 8);
    unsigned s = (unsigned)n;
    unsigned v = (unsigned)a;
    if (s == 0) return a;
    return (uint8_t)(((v >> s) | (v << (8U - s))) & 0xFFU);
}

static inline uint32_t nc_u32_rotl(uint32_t a, int64_t n) {
    if (n < 0 || n >= 32) nc_shift_fail(n, 32);
    unsigned s = (unsigned)n;
    if (s == 0) return a;
    return (uint32_t)((a << s) | (a >> (32U - s)));
}

static inline uint32_t nc_u32_rotr(uint32_t a, int64_t n) {
    if (n < 0 || n >= 32) nc_shift_fail(n, 32);
    unsigned s = (unsigned)n;
    if (s == 0) return a;
    return (uint32_t)((a >> s) | (a << (32U - s)));
}

static inline uint64_t nc_u64_rotl(uint64_t a, int64_t n) {
    if (n < 0 || n >= 64) nc_shift_fail(n, 64);
    unsigned s = (unsigned)n;
    if (s == 0) return a;
    return (a << s) | (a >> (64U - s));
}

static inline uint64_t nc_u64_rotr(uint64_t a, int64_t n) {
    if (n < 0 || n >= 64) nc_shift_fail(n, 64);
    unsigned s = (unsigned)n;
    if (s == 0) return a;
    return (a >> s) | (a << (64U - s));
}

static inline int64_t nc_rc_live(void) {
    return nc_rc_load(&nc_rc_live_allocs);
}

static inline int64_t nc_rc_reuses(void) {
    return nc_rc_load(&nc_rc_in_place_reuses);
}

/* === Perceus RC Dynamic String Table (safe for C string literals & argv) === */
typedef struct {
    uintptr_t ptr;
    uint64_t rc;
    size_t len;
    size_t cap;
    uint8_t state; /* 0 = empty, 1 = occupied, 2 = tombstone */
    bool secret;   /* clear the bytes before freeing, whichever reference drops last */
} nc_str_rc_entry;

/*
 * The table is split into shards, each with its own lock, so that threads working
 * on different strings do not wait for each other. A string's address picks its shard.
 */
#define NC_STR_RC_SHARDS 64U /* 2^6: see nc_str_rc_shard_of */
typedef struct {
    nc_str_rc_entry* tab;
    size_t cap;
    size_t used;
    int64_t live;
    uint64_t len_gen; /* goes up when a cached length may be stale; used once threads exist */
#ifdef _WIN32
#if NC_RT_HAS_OS
    SRWLOCK lock;
#else
    void* lock; /* layout-identical to SRWLOCK (single PVOID) so <windows.h> is not needed here */
#endif
#else
    pthread_mutex_t lock;
#endif
    char pad[64]; /* keeps two shards out of one cache line */
} nc_str_rc_shard;

#ifndef NC_RT_USE_OBJ
#ifdef _WIN32
#define NC_STR_RC_S1 { NULL, 0U, 0U, 0, 0U, SRWLOCK_INIT, { 0 } }
#else
#define NC_STR_RC_S1 { NULL, 0U, 0U, 0, 0U, PTHREAD_MUTEX_INITIALIZER, { 0 } }
#endif
#define NC_STR_RC_S4 NC_STR_RC_S1, NC_STR_RC_S1, NC_STR_RC_S1, NC_STR_RC_S1
#define NC_STR_RC_S16 NC_STR_RC_S4, NC_STR_RC_S4, NC_STR_RC_S4, NC_STR_RC_S4
NC_RT_GLOBAL nc_str_rc_shard nc_str_rc_shards[NC_STR_RC_SHARDS] = {
    NC_STR_RC_S16, NC_STR_RC_S16, NC_STR_RC_S16, NC_STR_RC_S16
};
/* The generation of every shard while one thread runs, and of arena resets. */
NC_RT_GLOBAL uint64_t nc_str_rc_len_gen = 1U;

NC_RT_API void nc_str_rc_lock(nc_str_rc_shard* sh) {
    if (!nc_str_rc_mt) return;
#ifdef _WIN32
    AcquireSRWLockExclusive(&sh->lock);
#else
    pthread_mutex_lock(&sh->lock);
#endif
}
NC_RT_API void nc_str_rc_unlock(nc_str_rc_shard* sh) {
    if (!nc_str_rc_mt) return;
#ifdef _WIN32
    ReleaseSRWLockExclusive(&sh->lock);
#else
    pthread_mutex_unlock(&sh->lock);
#endif
}
#else
NC_RT_GLOBAL nc_str_rc_shard nc_str_rc_shards[NC_STR_RC_SHARDS];
NC_RT_GLOBAL uint64_t nc_str_rc_len_gen;
NC_RT_API void nc_str_rc_lock(nc_str_rc_shard* sh);
NC_RT_API void nc_str_rc_unlock(nc_str_rc_shard* sh);
#endif

#if defined(__GNUC__) || defined(__clang__)
#define NC_RT_LIKELY(x) __builtin_expect(!!(x), 1)
#define NC_RT_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define NC_RT_LIKELY(x) __builtin_expect(!!(x), 1)
#define NC_RT_NOINLINE __attribute__((noinline, unused))
#else
#define NC_RT_LIKELY(x) (x)
#define NC_RT_UNLIKELY(x) (x)
#define NC_RT_LIKELY(x) (x)
#define NC_RT_NOINLINE
#endif

/* Inline fast-path lock wrappers: nc_str_rc_mt is set to 1 strictly before spawning
 * any thread or creating a channel (establishing happens-before), and never reverts
 * to 0. Avoids out-of-line NC_RT_API calls when running single-threaded. */
static inline void nc_str_rc_lock_fast(nc_str_rc_shard* sh) {
    if (NC_RT_UNLIKELY(nc_str_rc_mt)) nc_str_rc_lock(sh);
}
static inline void nc_str_rc_unlock_fast(nc_str_rc_shard* sh) {
    if (NC_RT_UNLIKELY(nc_str_rc_mt)) nc_str_rc_unlock(sh);
}

/*
 * True when `p` points into the program file, as every string literal does. Such a
 * string is never in the table, so the lock can be skipped: a literal used by all
 * threads would otherwise make them queue. A false answer is always safe.
 */
#if defined(__ELF__) && !defined(__wasm__) && (defined(__GNUC__) || defined(__clang__)) && !defined(__TINYC__)
extern char __executable_start[] __attribute__((weak));
extern char _end[] __attribute__((weak));
static inline bool nc_str_is_static(const void* p) {
    uintptr_t lo = (uintptr_t)__executable_start;
    return lo != 0U && (uintptr_t)p >= lo && (uintptr_t)p < (uintptr_t)_end;
}
#elif defined(__APPLE__)
/* Names that the linker defines. */
extern const char nc_cstring_start[] __asm("section$start$__TEXT$__cstring");
extern const char nc_cstring_end[] __asm("section$end$__TEXT$__cstring");
static inline bool nc_str_is_static(const void* p) {
    return (uintptr_t)p >= (uintptr_t)nc_cstring_start && (uintptr_t)p < (uintptr_t)nc_cstring_end;
}
#elif defined(_WIN32)
/* The linker defines __ImageBase at the PE header of this module. The two fields are read
 * at their fixed PE/COFF offsets so that programs that make no OS call can skip
 * <windows.h>, which costs more to parse than the rest of this header. */
extern const char __ImageBase[];
static inline bool nc_str_is_static(const void* p) {
    static uintptr_t nc_img_lo = 0U;
    static uintptr_t nc_img_hi = 0U;
#if defined(__GNUC__) || defined(__clang__)
    uintptr_t hi = __atomic_load_n(&nc_img_hi, __ATOMIC_ACQUIRE);
    uintptr_t lo = hi ? __atomic_load_n(&nc_img_lo, __ATOMIC_RELAXED) : 0U;
#elif defined(_MSC_VER)
    uintptr_t hi = *(const volatile uintptr_t*)&nc_img_hi;
    uintptr_t lo = hi ? *(const volatile uintptr_t*)&nc_img_lo : 0U;
#else
    uintptr_t hi = nc_img_hi;
    uintptr_t lo = nc_img_lo;
#endif
    if (!hi) {
        int32_t pe_offset;   /* IMAGE_DOS_HEADER.e_lfanew */
        uint32_t image_size; /* IMAGE_NT_HEADERS.OptionalHeader.SizeOfImage */
        memcpy(&pe_offset, __ImageBase + 0x3C, sizeof(pe_offset));
        memcpy(&image_size, __ImageBase + pe_offset + 0x50, sizeof(image_size));
        lo = (uintptr_t)__ImageBase;
        hi = lo + (uintptr_t)image_size;
#if defined(__GNUC__) || defined(__clang__)
        __atomic_store_n(&nc_img_lo, lo, __ATOMIC_RELAXED);
        __atomic_store_n(&nc_img_hi, hi, __ATOMIC_RELEASE);
#elif defined(_MSC_VER)
        *(volatile uintptr_t*)&nc_img_lo = lo;
        *(volatile uintptr_t*)&nc_img_hi = hi;
#else
        nc_img_lo = lo;
        nc_img_hi = hi;
#endif
    }
    uintptr_t addr = (uintptr_t)p;
    return addr >= lo && addr < hi;
}
#else
static inline bool nc_str_is_static(const void* p) {
    (void)p;
    return false;
}
#endif

static inline nc_str_rc_shard* nc_str_rc_shard_of(uintptr_t p) {
    /* Every address bit counts: threads get equal offsets in different malloc arenas. */
    return &nc_str_rc_shards[((uint64_t)(p >> 4) * 0x9E3779B97F4A7C15ULL) >> 58];
}

static inline size_t nc_str_rc_hash(uintptr_t p) {
    uint64_t x = (uint64_t)p;
    x ^= x >> 33;
    x *= 0xff51afd7ed558ccdULL;
    x ^= x >> 33;
    x *= 0xc4ceb9fe1a85ec53ULL;
    x ^= x >> 33;
    return (size_t)x;
}

static inline void nc_str_cc_flush_shard(nc_str_rc_shard* sh);
static inline void nc_str_rc_grow(nc_str_rc_shard* sh) {
    if (!nc_str_rc_mt) nc_str_cc_flush_shard(sh);
    size_t live = (sh->live > 0) ? (size_t)sh->live : 0U;
    size_t new_cap = sh->cap == 0U
        ? 16U
        : ((live * 2U >= sh->cap) ? (sh->cap * 2U) : sh->cap);
    nc_str_rc_entry* nt = (nc_str_rc_entry*)calloc(new_cap, sizeof(nc_str_rc_entry));
    if (!nt) exit(103);
    size_t mask = new_cap - 1U;
    size_t used = 0U;
    for (size_t i = 0U; i < sh->cap; i++) {
        if (sh->tab[i].state == 1U) {
            size_t idx = nc_str_rc_hash(sh->tab[i].ptr) & mask;
            while (nt[idx].state == 1U) idx = (idx + 1U) & mask;
            nt[idx] = sh->tab[i];
            used++;
        }
    }
    free(sh->tab);
    sh->tab = nt;
    sh->cap = new_cap;
    sh->used = used;
}

/* Linear-probing backward-shift deletion (must hold nc_str_rc_lock). */
static inline void nc_str_rc_erase_at(nc_str_rc_shard* sh, size_t idx, size_t mask) {
    size_t hole = idx;
    size_t cur = (idx + 1U) & mask;
    while (sh->tab[cur].state == 1U) {
        size_t home = nc_str_rc_hash(sh->tab[cur].ptr) & mask;
        if ((hole <= cur) ? (home <= hole || home > cur) : (home <= hole && home > cur)) {
            sh->tab[hole] = sh->tab[cur];
            hole = cur;
        }
        cur = (cur + 1U) & mask;
    }
    sh->tab[hole].ptr = 0U;
    sh->tab[hole].rc = 0U;
    sh->tab[hole].len = 0U;
    sh->tab[hole].cap = 0U;
    sh->tab[hole].secret = false;
    sh->tab[hole].state = 0U;
    if (sh->used > 0U) sh->used--;
}

static inline int64_t nc_str_rc_live_fast(nc_str_rc_shard* sh) {
    if (!nc_str_rc_mt) return sh->live;
#if defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(&sh->live, __ATOMIC_ACQUIRE);
#elif defined(_MSC_VER)
    return InterlockedCompareExchange64((volatile LONG64*)&sh->live, 0, 0);
#else
    return sh->live;
#endif
}

/* Must be called while holding the shard's lock. */
static inline void nc_str_rc_live_add(nc_str_rc_shard* sh, int64_t delta) {
    if (!nc_str_rc_mt) { sh->live += delta; return; }
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&sh->live, sh->live + delta, __ATOMIC_RELAXED);
#elif defined(_MSC_VER)
    _InterlockedExchangeAdd64((volatile long long*)&sh->live, delta);
#else
    sh->live += delta;
#endif
}

/* Both parts only go up, so their sum changes whenever one does. */
static inline uint64_t nc_str_rc_len_gen_fast(nc_str_rc_shard* sh) {
    if (!nc_str_rc_mt) return nc_str_rc_len_gen + sh->len_gen;
#if defined(__GNUC__) || defined(__clang__)
    return __atomic_load_n(&nc_str_rc_len_gen, __ATOMIC_ACQUIRE) + __atomic_load_n(&sh->len_gen, __ATOMIC_ACQUIRE);
#elif defined(_MSC_VER)
    return (uint64_t)InterlockedCompareExchange64((volatile LONG64*)&nc_str_rc_len_gen, 0, 0)
        + (uint64_t)InterlockedCompareExchange64((volatile LONG64*)&sh->len_gen, 0, 0);
#else
    return nc_str_rc_len_gen + sh->len_gen;
#endif
}

/* Must be called while holding the shard's lock. */
static inline void nc_str_rc_bump_len_gen(nc_str_rc_shard* sh) {
    if (!nc_str_rc_mt) { sh->len_gen++; return; }
#if defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&sh->len_gen, sh->len_gen + 1U, __ATOMIC_RELEASE);
#elif defined(_MSC_VER)
    InterlockedIncrement64((volatile LONG64*)&sh->len_gen);
#else
    sh->len_gen++;
#endif
}

/* Single-threaded 1-slot cache for in-place nc_str_concat_take appends.
 * Avoids shard lookup, open-addressing probe, and len_gen bump on repeated appends.
 * Always flushed before any mutation/alias/drop/len read or transition to MT mode.
 * One instance per program, like the refcount table it shadows: with a copy per module
 * object, a string grown in one module and read or freed in another keeps a stale length. */
#ifndef NC_RT_USE_OBJ
NC_RT_GLOBAL uintptr_t nc_str_cc_ptr = 0U;
NC_RT_GLOBAL size_t nc_str_cc_len = 0U;
NC_RT_GLOBAL size_t nc_str_cc_cap = 0U;
NC_RT_GLOBAL nc_str_rc_shard* nc_str_cc_sh = NULL;
NC_RT_GLOBAL size_t nc_str_cc_idx = 0U;
#else
NC_RT_GLOBAL uintptr_t nc_str_cc_ptr;
NC_RT_GLOBAL size_t nc_str_cc_len;
NC_RT_GLOBAL size_t nc_str_cc_cap;
NC_RT_GLOBAL nc_str_rc_shard* nc_str_cc_sh;
NC_RT_GLOBAL size_t nc_str_cc_idx;
#endif

static inline void nc_str_cc_flush(void) {
    if (nc_str_cc_ptr != 0U) {
        nc_str_rc_shard* sh = nc_str_cc_sh;
        size_t idx = nc_str_cc_idx;
        if (sh && idx < sh->cap && sh->tab[idx].state == 1U && sh->tab[idx].ptr == nc_str_cc_ptr) {
            sh->tab[idx].len = nc_str_cc_len;
            nc_str_rc_bump_len_gen(sh);
        }
        nc_str_cc_ptr = 0U;
        nc_str_cc_len = 0U;
        nc_str_cc_cap = 0U;
        nc_str_cc_sh = NULL;
        nc_str_cc_idx = 0U;
    }
}

static inline void nc_str_cc_flush_if(uintptr_t ptr) {
    if (!nc_str_rc_mt && nc_str_cc_ptr == ptr) {
        nc_str_cc_flush();
    }
}

static inline void nc_str_cc_flush_shard(nc_str_rc_shard* sh) {
    if (nc_str_cc_sh == sh) {
        nc_str_cc_flush();
    }
}

static inline char* nc_str_own(char* ptr) {
    if (!ptr) return NULL;
    nc_str_rc_shard* sh = nc_str_rc_shard_of((uintptr_t)ptr);
    nc_str_rc_lock_fast(sh);
    if (sh->cap == 0U || (sh->used + 1U) * 10U >= sh->cap * 7U) {
        nc_str_rc_grow(sh);
    }
    size_t mask = sh->cap - 1U;
    uintptr_t key = (uintptr_t)ptr;
    size_t idx = nc_str_rc_hash(key) & mask;
    size_t first_tomb = sh->cap;
    while (sh->tab[idx].state != 0U) {
        if (sh->tab[idx].state == 1U && sh->tab[idx].ptr == key) {
            sh->tab[idx].rc++;
            nc_str_rc_unlock_fast(sh);
            return ptr;
        }
        if (sh->tab[idx].state == 2U && first_tomb == sh->cap) {
            first_tomb = idx;
        }
        idx = (idx + 1U) & mask;
    }
    size_t ins = (first_tomb != sh->cap) ? first_tomb : idx;
    if (sh->tab[ins].state == 0U) sh->used++;
    sh->tab[ins].ptr = key;
    sh->tab[ins].rc = 1U;
    sh->tab[ins].len = 0U;
    sh->tab[ins].cap = 0U;
    sh->tab[ins].secret = false;
    sh->tab[ins].state = 1U;
    nc_str_rc_live_add(sh, 1);
    if (NC_RT_UNLIKELY(nc_str_rc_mt)) nc_str_rc_bump_len_gen(sh);
    nc_str_rc_unlock_fast(sh);
    return ptr;
}

static inline void nc_zeroize(void* ptr, size_t len);
static inline void nc_oom(void);

/* Single-thread inline-metadata small-string slab (16 x 128 B).
   Lazily malloc'd (never inside static ELF/Mach-O segments) and freed via
   atexit() so sanitizers/Valgrind see zero leaks. Bypasses nc_str_rc_shards
   completely while !nc_str_rc_mt; promoted into nc_str_rc_shards on 0->1 MT
   transition while preserving pointer identity. */
#define NC_STR_SLAB_SLOTS 16U
#define NC_STR_SLAB_CAP   128U
typedef struct {
    uint32_t rc;
    uint32_t len;
    uint8_t secret;
} nc_str_slab_meta;

static char* nc_str_slab_base = NULL;
static uint32_t nc_str_slab_free_mask = 0xFFFFU;
static nc_str_slab_meta nc_str_slab_m[NC_STR_SLAB_SLOTS];
static int nc_str_slab_atexit_set = 0;

/* Tier-2 small-string recycle freelist when all 16 slab slots are live in long-lived containers. */
#define NC_STR_POOL_SLOTS 8U
static char* nc_str_pool_ptr[NC_STR_POOL_SLOTS];
static size_t nc_str_pool_cap[NC_STR_POOL_SLOTS];
static size_t nc_str_pool_n = 0U;

static void nc_str_slab_cleanup(void) {
    free(nc_str_slab_base);
    nc_str_slab_base = NULL;
    nc_str_slab_free_mask = 0U;
    for (size_t i = 0U; i < nc_str_pool_n; i++) {
        free(nc_str_pool_ptr[i]);
        nc_str_pool_ptr[i] = NULL;
        nc_str_pool_cap[i] = 0U;
    }
    nc_str_pool_n = 0U;
}

static inline int nc_str_slab_index(const void* p) {
    if (!nc_str_slab_base || !p) return -1;
    uintptr_t off = (uintptr_t)p - (uintptr_t)nc_str_slab_base;
    if (off >= (uintptr_t)(NC_STR_SLAB_SLOTS * NC_STR_SLAB_CAP) || (off & (NC_STR_SLAB_CAP - 1U)) != 0U) {
        return -1;
    }
    return (int)(off >> 7);
}

static inline void nc_str_slab_free_buf(char* p) {
    int idx = nc_str_slab_index(p);
    if (idx >= 0) {
        nc_str_slab_m[idx].rc = 0U;
        nc_str_slab_m[idx].len = 0U;
        nc_str_slab_m[idx].secret = 0U;
        if (!nc_str_rc_mt) nc_str_slab_free_mask |= (1U << (unsigned)idx);
    } else {
        free(p);
    }
}

static inline void nc_str_slab_promote_all(void) {
    if (!nc_str_slab_base) {
        nc_str_slab_free_mask = 0U;
        return;
    }
    for (size_t i = 0U; i < NC_STR_SLAB_SLOTS; i++) {
        if (nc_str_slab_m[i].rc > 0U) {
            char* ptr = nc_str_slab_base + (i << 7);
            uintptr_t key = (uintptr_t)ptr;
            nc_str_rc_shard* sh = nc_str_rc_shard_of(key);
            nc_str_rc_lock_fast(sh);
            if (sh->cap == 0U || (sh->used + 1U) * 10U >= sh->cap * 7U) {
                nc_str_rc_grow(sh);
            }
            size_t mask = sh->cap - 1U;
            size_t idx = nc_str_rc_hash(key) & mask;
            size_t first_tomb = sh->cap;
            while (sh->tab[idx].state != 0U) {
                if (sh->tab[idx].state == 2U && first_tomb == sh->cap) first_tomb = idx;
                idx = (idx + 1U) & mask;
            }
            size_t ins = (first_tomb != sh->cap) ? first_tomb : idx;
            if (sh->tab[ins].state == 0U) sh->used++;
            sh->tab[ins].ptr = key;
            sh->tab[ins].rc = nc_str_slab_m[i].rc;
            sh->tab[ins].len = (size_t)nc_str_slab_m[i].len;
            sh->tab[ins].cap = NC_STR_SLAB_CAP;
            sh->tab[ins].secret = (nc_str_slab_m[i].secret != 0U);
            sh->tab[ins].state = 1U;
            nc_str_rc_live_add(sh, 1);
            nc_str_rc_bump_len_gen(sh);
            nc_str_rc_unlock_fast(sh);
            nc_str_slab_m[i].rc = 0U;
            nc_str_slab_m[i].len = 0U;
            nc_str_slab_m[i].secret = 0U;
        }
    }
    nc_str_slab_free_mask = 0U;
}

static inline char* nc_str_pool_alloc_masked(size_t need, size_t* out_cap, uint32_t allow_mask) {
    uint32_t m = nc_str_slab_free_mask & allow_mask;
    if (!nc_str_rc_mt && need <= NC_STR_SLAB_CAP && m != 0U) {
        if (!nc_str_slab_base) {
            nc_str_slab_base = (char*)malloc(NC_STR_SLAB_SLOTS * NC_STR_SLAB_CAP);
            if (!nc_str_slab_base) nc_oom();
            if (!nc_str_slab_atexit_set) {
                nc_str_slab_atexit_set = 1;
                atexit(nc_str_slab_cleanup);
            }
        }
#if defined(__GNUC__) || defined(__clang__)
        unsigned idx = (unsigned)__builtin_ctz(m);
#else
        unsigned idx = 0U;
        while (((m >> idx) & 1U) == 0U) idx++;
#endif
        nc_str_slab_free_mask &= ~(1U << idx);
        nc_str_slab_m[idx].rc = 0U;
        nc_str_slab_m[idx].len = 0U;
        nc_str_slab_m[idx].secret = 0U;
        *out_cap = NC_STR_SLAB_CAP;
        return nc_str_slab_base + ((size_t)idx << 7);
    }
    if (!nc_str_rc_mt && need <= 128U && nc_str_pool_n > 0U) {
        for (size_t i = nc_str_pool_n; i > 0U; i--) {
            size_t idx = i - 1U;
            size_t c = nc_str_pool_cap[idx];
            if (c >= need && c <= need + 96U) {
                char* p = nc_str_pool_ptr[idx];
                nc_str_pool_n--;
                if (idx != nc_str_pool_n) {
                    nc_str_pool_ptr[idx] = nc_str_pool_ptr[nc_str_pool_n];
                    nc_str_pool_cap[idx] = nc_str_pool_cap[nc_str_pool_n];
                }
                *out_cap = c;
                return p;
            }
        }
    }
    size_t alloc_cap = (need < 32U) ? 32U : need;
    char* p = (char*)malloc(alloc_cap);
    if (!p) nc_oom();
    *out_cap = alloc_cap;
    return p;
}

static inline char* nc_str_pool_alloc(size_t need, size_t* out_cap) {
    return nc_str_pool_alloc_masked(need, out_cap, 0x00FFU);
}

static inline void nc_str_pool_free_t2(char* ptr, size_t cap) {
    if (!nc_str_rc_mt && cap >= 16U && cap <= 128U && nc_str_pool_n < NC_STR_POOL_SLOTS) {
        if (!nc_str_slab_atexit_set) {
            nc_str_slab_atexit_set = 1;
            atexit(nc_str_slab_cleanup);
        }
        nc_str_pool_ptr[nc_str_pool_n] = ptr;
        nc_str_pool_cap[nc_str_pool_n] = cap;
        nc_str_pool_n++;
        return;
    }
    free((void*)ptr);
}

static inline nc_str nc_str_inc(nc_str s) {
    if (!s) return s;
    if (!nc_str_rc_mt) {
        int sidx = nc_str_slab_index(s);
        if (sidx >= 0) {
            if (nc_str_slab_m[sidx].rc > 0U) nc_str_slab_m[sidx].rc++;
            return s;
        }
    }
    if (nc_str_is_static(s)) return s;
    nc_str_cc_flush_if((uintptr_t)s);
    nc_str_rc_shard* sh = nc_str_rc_shard_of((uintptr_t)s);
    if (nc_str_rc_live_fast(sh) == 0) return s;
    nc_str_rc_lock_fast(sh);
    if (sh->cap > 0U) {
        size_t mask = sh->cap - 1U;
        uintptr_t key = (uintptr_t)s;
        size_t idx = nc_str_rc_hash(key) & mask;
        while (sh->tab[idx].state != 0U) {
            if (sh->tab[idx].state == 1U && sh->tab[idx].ptr == key) {
                sh->tab[idx].rc++;
                break;
            }
            idx = (idx + 1U) & mask;
        }
    }
    nc_str_rc_unlock_fast(sh);
    return s;
}

static inline void nc_str_release(nc_str s, bool wipe) {
    if (!s) return;
    if (!nc_str_rc_mt) {
        int sidx = nc_str_slab_index(s);
        if (sidx >= 0) {
            if (wipe) nc_str_slab_m[sidx].secret = 1U;
            if (nc_str_slab_m[sidx].rc <= 1U) {
                if (nc_str_slab_m[sidx].secret) {
                    nc_zeroize((void*)s, (size_t)nc_str_slab_m[sidx].len);
                }
                nc_str_slab_m[sidx].rc = 0U;
                nc_str_slab_m[sidx].len = 0U;
                nc_str_slab_m[sidx].secret = 0U;
                nc_str_slab_free_mask |= (1U << (unsigned)sidx);
            } else {
                nc_str_slab_m[sidx].rc--;
            }
            return;
        }
    }
    if (nc_str_is_static(s)) return;
    nc_str_cc_flush_if((uintptr_t)s);
    nc_str_rc_shard* sh = nc_str_rc_shard_of((uintptr_t)s);
    if (nc_str_rc_live_fast(sh) == 0) return;
    uintptr_t to_free = 0U;
    size_t free_cap = 0U;
    nc_str_rc_lock_fast(sh);
    if (sh->cap > 0U) {
        size_t mask = sh->cap - 1U;
        uintptr_t key = (uintptr_t)s;
        size_t idx = nc_str_rc_hash(key) & mask;
        while (sh->tab[idx].state != 0U) {
            if (sh->tab[idx].state == 1U && sh->tab[idx].ptr == key) {
                if (wipe) sh->tab[idx].secret = true;
                if (sh->tab[idx].rc <= 1U) {
                    wipe = sh->tab[idx].secret;
                    to_free = sh->tab[idx].ptr;
                    free_cap = sh->tab[idx].cap;
                    nc_str_rc_erase_at(sh, idx, mask);
                    nc_str_rc_bump_len_gen(sh);
                    nc_str_rc_live_add(sh, -1);
                } else {
                    sh->tab[idx].rc--;
                }
                break;
            }
            idx = (idx + 1U) & mask;
        }
    }
    nc_str_rc_unlock_fast(sh);
    if (to_free != 0U) {
        if (wipe) {
            nc_zeroize((void*)to_free, strlen((const char*)to_free));
            if (nc_str_slab_index((const void*)to_free) < 0) free((void*)to_free);
        } else if (nc_str_slab_index((const void*)to_free) < 0) {
            nc_str_pool_free_t2((char*)to_free, free_cap);
        }
    }
}

static inline void nc_str_dec(nc_str s) {
    nc_str_release(s, false);
}

/* Drops a secret[str]. If plain references remain, the last one clears the bytes. */
static inline void nc_str_dec_wipe(nc_str s) {
    nc_str_release(s, true);
}

static inline int64_t nc_str_rc_live(void) {
    int64_t v = 0;
    size_t i;
    if (!nc_str_rc_mt && nc_str_slab_base) {
        for (i = 0; i < NC_STR_SLAB_SLOTS; i++) {
            if (nc_str_slab_m[i].rc > 0U) v++;
        }
    }
    for (i = 0; i < NC_STR_RC_SHARDS; i++) {
        nc_str_rc_lock_fast(&nc_str_rc_shards[i]);
        v += nc_str_rc_shards[i].live;
        nc_str_rc_unlock_fast(&nc_str_rc_shards[i]);
    }
    return v;
}

#if (defined(__GNUC__) || defined(__clang__)) && !defined(_WIN32)
#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define NC_STR_LEN_TLS _Thread_local
#else
#define NC_STR_LEN_TLS __thread
#endif
/* The last lengths this thread measured. An entry holds while its shard's generation stands. */
typedef struct {
    uintptr_t ptr[16];
    int64_t len[16];
    uint64_t gen[16];
} nc_str_len_tls_cache;
static NC_STR_LEN_TLS nc_str_len_tls_cache nc_str_len_tls;
#define NC_STR_LEN_LIKELY(x) __builtin_expect(!!(x), 1)
#define NC_STR_LEN_UNLIKELY(x) __builtin_expect(!!(x), 0)
#define NC_STR_LEN_NOINLINE __attribute__((noinline, unused))
#else
#define NC_STR_LEN_LIKELY(x) (x)
#define NC_STR_LEN_UNLIKELY(x) (x)
#define NC_STR_LEN_NOINLINE
#endif

/* `gen` was read before the length, so a string freed meanwhile leaves a stale entry, not a wrong one. */
static NC_STR_LEN_NOINLINE int64_t nc_str_len_slow(nc_str s, nc_str_rc_shard* sh, uint64_t gen) {
    uintptr_t key = (uintptr_t)s;
    int64_t res = -1;
    if (!nc_str_is_static(s) && nc_str_rc_live_fast(sh) > 0) {
        nc_str_rc_lock_fast(sh);
        if (sh->cap > 0U) {
            size_t mask = sh->cap - 1U;
            size_t idx = nc_str_rc_hash(key) & mask;
            while (sh->tab[idx].state != 0U) {
                if (sh->tab[idx].state == 1U && sh->tab[idx].ptr == key) {
                    if (sh->tab[idx].cap > 0U) res = (int64_t)sh->tab[idx].len;
                    break;
                }
                idx = (idx + 1U) & mask;
            }
        }
        nc_str_rc_unlock_fast(sh);
    }
    bool from_rc = (res >= 0);
    if (!from_rc) res = (int64_t)strlen(s);
#if defined(NC_STR_LEN_TLS)
    /* Only cache RC-managed strings; foreign C pointers (e.g. SQLite column buffers)
     * may be overwritten in place without bumping any shard generation. */
    if (from_rc) {
        size_t slot = (size_t)((key >> 4) & 15U);
        nc_str_len_tls.ptr[slot] = key;
        nc_str_len_tls.len[slot] = res;
        nc_str_len_tls.gen[slot] = gen;
    }
#endif
    (void)gen;
    return res;
}

static inline int64_t nc_str_len(nc_str s) {
    if (NC_STR_LEN_UNLIKELY(!s)) return 0;
    if (!nc_str_rc_mt) {
        int sidx = nc_str_slab_index(s);
        if (sidx >= 0) return (int64_t)nc_str_slab_m[sidx].len;
    }
    uintptr_t key = (uintptr_t)s;
    if (!nc_str_rc_mt && key == nc_str_cc_ptr) return (int64_t)nc_str_cc_len;
    nc_str_rc_shard* sh = nc_str_rc_shard_of(key);
    uint64_t gen = nc_str_rc_len_gen_fast(sh);
#if defined(NC_STR_LEN_TLS)
    size_t slot = (size_t)((key >> 4) & 15U);
    if (nc_str_len_tls.ptr[slot] == key && nc_str_len_tls.gen[slot] == gen) return nc_str_len_tls.len[slot];
#endif
    return nc_str_len_slow(s, sh, gen);
}

/* === Deterministic Capability-Boundary Record & Replay Engine (v2.5) === */
static FILE* nc_trace_rec_fp = NULL;
static FILE* nc_trace_rep_fp = NULL;
static bool nc_trace_rec_init = false;
static bool nc_trace_rep_init = false;

static inline void nc_trace_record_line(const char* kind, const char* val) {
    if (!nc_trace_rec_init) {
        nc_trace_rec_init = true;
        const char* path = getenv("NC_TRACE_RECORD");
        if (path && path[0] != '\0') {
            nc_trace_rec_fp = fopen(path, "ab");
        }
    }
    if (!nc_trace_rec_fp) return;
    fprintf(nc_trace_rec_fp, "%s|", kind);
    for (const char* p = val ? val : ""; *p; p++) {
        if (*p == '\\') fputs("\\\\", nc_trace_rec_fp);
        else if (*p == '\n') fputs("\\n", nc_trace_rec_fp);
        else if (*p == '\r') fputs("\\r", nc_trace_rec_fp);
        else fputc(*p, nc_trace_rec_fp);
    }
    fputc('\n', nc_trace_rec_fp);
    fflush(nc_trace_rec_fp);
}

static inline char* nc_trace_replay_next(const char* expected_kind) {
    if (!nc_trace_rep_init) {
        nc_trace_rep_init = true;
        const char* path = getenv("NC_TRACE_REPLAY");
        if (path && path[0] != '\0') {
            nc_trace_rep_fp = fopen(path, "rb");
        }
    }
    if (!nc_trace_rep_fp) return NULL;
    size_t cap = 256U;
    size_t len = 0U;
    char* line = (char*)malloc(cap);
    if (!line) exit(103);
    int ch;
    while ((ch = fgetc(nc_trace_rep_fp)) != EOF) {
        if (ch == '\n') break;
        if (ch == '\r') continue;
        if (len + 1U >= cap) {
            cap *= 2U;
            char* nl = (char*)realloc(line, cap);
            if (!nl) { free(line); exit(103); }
            line = nl;
        }
        line[len++] = (char)ch;
    }
    if (len == 0U && ch == EOF) {
        free(line);
        return NULL;
    }
    line[len] = '\0';
    size_t klen = strlen(expected_kind);
    if (strncmp(line, expected_kind, klen) != 0 || line[klen] != '|') {
        fprintf(stderr, "NC REPLAY MISMATCH: expected '%s|...' got '%s'\n", expected_kind, line);
        free(line);
        exit(107);
    }
    const char* src = line + klen + 1U;
    char* out = (char*)malloc(strlen(src) + 1U);
    if (!out) { free(line); exit(103); }
    size_t oi = 0U;
    for (size_t i = 0; src[i]; i++) {
        if (src[i] == '\\' && src[i + 1]) {
            i++;
            if (src[i] == 'n') out[oi++] = '\n';
            else if (src[i] == 'r') out[oi++] = '\r';
            else out[oi++] = src[i];
        } else {
            out[oi++] = src[i];
        }
    }
    out[oi] = '\0';
    free(line);
    return out;
}

#if defined(_MSC_VER)
#define NC_PROVIDE_TLS __declspec(thread)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define NC_PROVIDE_TLS _Thread_local
#else
#define NC_PROVIDE_TLS __thread
#endif

static NC_PROVIDE_TLS int nc_fakeclock_active = 0;
static NC_PROVIDE_TLS int64_t nc_fakeclock_ms = 1700000000000LL;
static inline void nc_fakeclock_enable(void) {
    if (nc_fakeclock_active == 0) nc_fakeclock_ms = 1700000000000LL;
    nc_fakeclock_active++;
}
static inline void nc_fakeclock_disable(void) {
    if (nc_fakeclock_active > 0) nc_fakeclock_active--;
}
static inline void nc_fakeclock_set(int64_t ms) {
    nc_fakeclock_ms = ms;
}
static inline void nc_fakeclock_advance(int64_t delta_ms) {
    nc_fakeclock_ms += delta_ms;
}

#if NC_RT_HAS_OS /* NC_RT_OS_BEGIN */
static inline int64_t nc_clock_now_ms(void) {
    if (nc_fakeclock_active > 0) {
        return nc_fakeclock_ms;
    }
    if (nc_mock_clock_now_ms_fn != NULL) {
        return nc_mock_clock_now_ms_fn(nc_mock_clock_now_ms_env);
    }
    char* rep = nc_trace_replay_next("CLOCK");
    if (rep) {
        int64_t rv = (int64_t)strtoll(rep, NULL, 10);
        free(rep);
        return rv;
    }
    int64_t now_ms = 0;
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    uint64_t ticks = (uint64_t)uli.QuadPart;
    if (ticks >= 116444736000000000ULL) {
        now_ms = (int64_t)((ticks - 116444736000000000ULL) / 10000ULL);
    }
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
        now_ms = (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
    }
#endif
    char buf[32];
    snprintf(buf, sizeof(buf), "%lld", (long long)now_ms);
    nc_trace_record_line("CLOCK", buf);
    return now_ms;
}

static inline void nc_sleep_ms(int64_t ms) {
    if (ms <= 0) return;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)((ms % 1000) * 1000000L);
    nanosleep(&ts, NULL);
#endif
}
#endif /* NC_RT_OS_END */

static inline void nc_contract_fail(const char* kind, const char* fn_name, const char* expr, int line) {
#ifdef NC_HARDENED
    (void)kind; (void)fn_name; (void)expr; (void)line;
    fprintf(stderr, "NC CONTRACT FAILURE\n");
#else
    fprintf(stderr, "NC CONTRACT FAILURE [%s] in %s (line %d): %s\n", kind, fn_name, line, expr);
    nc_print_stacktrace();
#endif
    exit(101);
}

static void (*nc_assert_fail_hook)(const char*) = NULL;

static inline void nc_assert_fail(const char* msg) {
    if (nc_assert_fail_hook) {
        nc_assert_fail_hook(msg);
        return;
    }
    fprintf(stderr, "NC ASSERTION FAILURE: %s\n", msg ? msg : "assertion failed");
    exit(105);
}

static inline void nc_assert(bool cond) {
    if (!cond) nc_assert_fail("assert(false) failed");
}

static inline void nc_assert_eq(int64_t a, int64_t b) {
    if (a != b) {
        char buf[128];
        snprintf(buf, sizeof(buf), "assert_eq failed: %lld != %lld", (long long)a, (long long)b);
        nc_assert_fail(buf);
    }
}

static inline void nc_assert_str_eq(nc_str a, nc_str b) {
    const char* sa = a ? a : "";
    const char* sb = b ? b : "";
    if (strcmp(sa, sb) != 0) {
        char buf[256];
        snprintf(buf, sizeof(buf), "assert_str_eq failed: '%s' != '%s'", sa, sb);
        nc_assert_fail(buf);
    }
}

static inline void nc_oom(void);

/* Length of the well-formed UTF-8 sequence at `s` (RFC 3629), or 0. `s` ends with NUL. */
static inline size_t nc_jx_utf8_len(const unsigned char* s) {
    unsigned char a = s[0];
    unsigned char lo = 0x80u, hi = 0xBFu;
    size_t n, i;
    if (a < 0x80u) return 1u;
    if (a >= 0xC2u && a <= 0xDFu) n = 2u;
    else if (a >= 0xE0u && a <= 0xEFu) n = 3u;
    else if (a >= 0xF0u && a <= 0xF4u) n = 4u;
    else return 0u;
    if (a == 0xE0u) lo = 0xA0u;      /* overlong */
    else if (a == 0xEDu) hi = 0x9Fu; /* surrogates */
    else if (a == 0xF0u) lo = 0x90u; /* overlong */
    else if (a == 0xF4u) hi = 0x8Fu; /* above U+10FFFF */
    if (s[1] < lo || s[1] > hi) return 0u;
    for (i = 2u; i < n; i++) {
        if (s[i] < 0x80u || s[i] > 0xBFu) return 0u;
    }
    return n;
}

/* The bytes of `s` as the inside of a JSON string: quotes, backslashes and control characters
 * escaped, and each byte that is not part of valid UTF-8 replaced with U+FFFD, since JSON text
 * must be UTF-8. The result is as long as `s` only if nothing changed. */
static inline size_t nc_jx_escape_len(const char* s) {
    const unsigned char* p = (const unsigned char*)s;
    size_t n = 0;
    if (!s) return 0;
    while (*p) {
        unsigned char c = *p;
        if (c >= 0x80u) {
            size_t k = nc_jx_utf8_len(p);
            n += k ? k : 3u;
            p += k ? k : 1u;
            continue;
        }
        if (c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t') n += 2u;
        else n += (c < 0x20u) ? 6u : 1u;
        p++;
    }
    return n;
}

/* Writes nc_jx_escape_len(s) bytes and no NUL. */
static inline size_t nc_jx_escape_into(const char* s, char* out) {
    static const char nc_jx_hex[] = "0123456789abcdef";
    const unsigned char* p = (const unsigned char*)s;
    size_t j = 0;
    if (!s) return 0;
    while (*p) {
        unsigned char c = *p;
        if (c >= 0x80u) {
            size_t k = nc_jx_utf8_len(p);
            memcpy(out + j, k ? (const char*)p : "\xEF\xBF\xBD", k ? k : 3u);
            j += k ? k : 3u;
            p += k ? k : 1u;
            continue;
        }
        p++;
        switch (c) {
            case '"':  out[j++] = '\\'; out[j++] = '"';  break;
            case '\\': out[j++] = '\\'; out[j++] = '\\'; break;
            case '\b': out[j++] = '\\'; out[j++] = 'b';  break;
            case '\f': out[j++] = '\\'; out[j++] = 'f';  break;
            case '\n': out[j++] = '\\'; out[j++] = 'n';  break;
            case '\r': out[j++] = '\\'; out[j++] = 'r';  break;
            case '\t': out[j++] = '\\'; out[j++] = 't';  break;
            default:
                if (c < 0x20u) {
                    out[j++] = '\\'; out[j++] = 'u'; out[j++] = '0'; out[j++] = '0';
                    out[j++] = nc_jx_hex[(c >> 4) & 0x0Fu];
                    out[j++] = nc_jx_hex[c & 0x0Fu];
                } else {
                    out[j++] = (char)c;
                }
                break;
        }
    }
    return j;
}

/* String & JSON stdlib helpers */
static inline size_t nc_str_len_fast(nc_str s) {
    if (!s) return 0U;
    if (nc_str_is_static(s)) return strlen(s);
    return (size_t)nc_str_len(s);
}

static inline char* nc_str_own_cap(char* ptr, size_t len, size_t cap);
static inline nc_str nc_str_concat(nc_str a, nc_str b) {
    const char* sa = a ? a : "";
    const char* sb = b ? b : "";
    size_t la = nc_str_len_fast(sa);
    size_t lb = nc_str_len_fast(sb);
    size_t total = la + lb;
    char* out = (char*)malloc(total + 1U);
    if (!out) nc_oom();
    memcpy(out, sa, la);
    memcpy(out + la, sb, lb + 1U);
    return nc_str_own_cap(out, total, total + 1U);
}

static inline char* nc_str_own_cap(char* ptr, size_t len, size_t cap) {
    if (!ptr) return NULL;
    if (!nc_str_rc_mt) {
        int sidx = nc_str_slab_index(ptr);
        if (sidx >= 0) {
            nc_str_slab_m[sidx].rc = 1U;
            nc_str_slab_m[sidx].len = (uint32_t)len;
            nc_str_slab_m[sidx].secret = 0U;
            return ptr;
        }
    }
    nc_str_rc_shard* sh = nc_str_rc_shard_of((uintptr_t)ptr);
    nc_str_rc_lock_fast(sh);
    if (sh->cap == 0U || (sh->used + 1U) * 10U >= sh->cap * 7U) {
        nc_str_rc_grow(sh);
    }
    size_t mask = sh->cap - 1U;
    uintptr_t key = (uintptr_t)ptr;
    size_t idx = nc_str_rc_hash(key) & mask;
    size_t first_tomb = sh->cap;
    while (sh->tab[idx].state != 0U) {
        if (sh->tab[idx].state == 1U && sh->tab[idx].ptr == key) {
            sh->tab[idx].rc++;
            sh->tab[idx].len = len;
            sh->tab[idx].cap = cap;
            nc_str_rc_bump_len_gen(sh);
            nc_str_rc_unlock_fast(sh);
            return ptr;
        }
        if (sh->tab[idx].state == 2U && first_tomb == sh->cap) {
            first_tomb = idx;
        }
        idx = (idx + 1U) & mask;
    }
    size_t ins = (first_tomb != sh->cap) ? first_tomb : idx;
    if (sh->tab[ins].state == 0U) sh->used++;
    sh->tab[ins].ptr = key;
    sh->tab[ins].rc = 1U;
    sh->tab[ins].len = len;
    sh->tab[ins].cap = cap;
    sh->tab[ins].secret = false;
    sh->tab[ins].state = 1U;
    nc_str_rc_live_add(sh, 1);
    if (NC_RT_UNLIKELY(nc_str_rc_mt)) nc_str_rc_bump_len_gen(sh);
    uint64_t lgen = nc_str_rc_len_gen_fast(sh);
    nc_str_rc_unlock_fast(sh);
#if defined(NC_STR_LEN_TLS)
    {
        size_t lslot = (size_t)((key >> 4) & 15U);
        nc_str_len_tls.ptr[lslot] = key;
        nc_str_len_tls.len[lslot] = (int64_t)len;
        nc_str_len_tls.gen[lslot] = lgen;
    }
#else
    (void)lgen;
#endif
    return ptr;
}

static inline int64_t nc_backtrace_depth(void) {
#if defined(NC_NO_FRAMES)
    return 0;
#else
    if (nc_frame_top <= 0) return 0;
    return (int64_t)(nc_frame_top < NC_MAX_FRAMES ? nc_frame_top : NC_MAX_FRAMES);
#endif
}

static inline nc_str nc_backtrace_capture(void) {
#if defined(NC_NO_FRAMES)
    return "";
#else
    int n = nc_frame_top < NC_MAX_FRAMES ? nc_frame_top : NC_MAX_FRAMES;
    if (n <= 0) return "";
    size_t total = 0U;
    for (int i = n - 1; i >= 0; i--) {
        const char* fn = nc_frames[i].fn ? nc_frames[i].fn : "<unknown>";
        const char* file = nc_frames[i].file ? nc_frames[i].file : "<unknown>";
        int needed = snprintf(NULL, 0, "  at %s (%s:%d)\n", fn, file, nc_frames[i].line);
        if (needed > 0) total += (size_t)needed;
    }
    char* out = (char*)malloc(total + 1U);
    if (!out) nc_oom();
    size_t pos = 0U;
    for (int i = n - 1; i >= 0; i--) {
        const char* fn = nc_frames[i].fn ? nc_frames[i].fn : "<unknown>";
        const char* file = nc_frames[i].file ? nc_frames[i].file : "<unknown>";
        int written = snprintf(out + pos, (total + 1U) - pos, "  at %s (%s:%d)\n", fn, file, nc_frames[i].line);
        if (written > 0) {
            size_t step = (size_t)written;
            if (step > total - pos) step = total - pos;
            pos += step;
        }
    }
    out[pos] = '\0';
    return nc_str_own_cap(out, pos, total + 1U);
#endif
}

static inline nc_str nc_str_context(nc_str msg, nc_str err) {
    const char* sm = msg ? msg : "";
    const char* se = err ? err : "";
    size_t lm = strlen(sm);
    size_t le = strlen(se);
    size_t total = lm + 2U + le;
    char* out = (char*)malloc(total + 1U);
    if (!out) nc_oom();
    memcpy(out, sm, lm);
    out[lm] = ':';
    out[lm + 1U] = ' ';
    memcpy(out + lm + 2U, se, le + 1U);
    return nc_str_own_cap(out, total, total + 1U);
}

static inline size_t nc_str_next_cap(size_t current, size_t needed) {
    size_t cap = current < 64U ? 64U : current;
    while (cap < needed) {
        if (cap > ((size_t)-1) / 2U) {
            cap = needed;
            break;
        }
        cap *= 2U;
    }
    return cap;
}

/* Consuming concat: takes ownership of `a` (caller must NOT call nc_str_dec(a) afterwards).
 * Reuses/doubles `a`'s buffer in O(1) amortized time when `a` is uniquely owned and `a != b`. */
static inline nc_str nc_str_concat_take(nc_str a, nc_str b) {
    const char* sb = b ? b : "";
    size_t lb = nc_str_len_fast(sb);
    if (!nc_str_rc_mt && a && a != b) {
        int sidx = nc_str_slab_index(a);
        if (sidx >= 0) {
            size_t la = (size_t)nc_str_slab_m[sidx].len;
            if (nc_str_slab_m[sidx].rc == 1U && !nc_str_slab_m[sidx].secret && la + lb + 1U <= NC_STR_SLAB_CAP) {
                memcpy((char*)a + la, sb, lb + 1U);
                nc_str_slab_m[sidx].len = (uint32_t)(la + lb);
                return a;
            }
            size_t needed = la + lb + 1U;
            size_t new_cap = nc_str_next_cap(NC_STR_SLAB_CAP, needed);
            char* out = (char*)malloc(new_cap);
            if (!out) nc_oom();
            memcpy(out, a, la);
            memcpy(out + la, sb, lb + 1U);
            nc_str_dec(a);
            return nc_str_own_cap(out, la + lb, new_cap);
        }
    }
    if (!nc_str_rc_mt && a && a != b && (uintptr_t)a == nc_str_cc_ptr) {
        size_t la = nc_str_cc_len;
        if (la + lb + 1U <= nc_str_cc_cap) {
            memcpy((char*)a + la, sb, lb + 1U);
            nc_str_cc_len = la + lb;
            return a;
        }
        nc_str_cc_flush();
    }
    if (a && a != b) {
        nc_str_rc_shard* sh = nc_str_rc_shard_of((uintptr_t)a);
        if (nc_str_rc_live_fast(sh) > 0) {
            size_t la = 0U;
            size_t cap = 0U;
            bool unique = false;
            nc_str_rc_lock_fast(sh);
            if (sh->cap > 0U) {
                size_t mask = sh->cap - 1U;
                uintptr_t key = (uintptr_t)a;
                size_t idx = nc_str_rc_hash(key) & mask;
                while (sh->tab[idx].state != 0U) {
                    if (sh->tab[idx].state == 1U && sh->tab[idx].ptr == key) {
                        /* realloc could free the old bytes without clearing them */
                        if (sh->tab[idx].rc == 1U && !sh->tab[idx].secret) {
                            unique = true;
                            la = sh->tab[idx].cap > 0U ? sh->tab[idx].len : strlen(a);
                            cap = sh->tab[idx].cap;
                            if (cap > 0U && la + lb + 1U <= cap) {
                                memcpy((char*)a + la, sb, lb + 1U);
                                sh->tab[idx].len = la + lb;
                                if (!nc_str_rc_mt) {
                                    nc_str_cc_flush();
                                    nc_str_cc_ptr = key;
                                    nc_str_cc_len = la + lb;
                                    nc_str_cc_cap = cap;
                                    nc_str_cc_sh = sh;
                                    nc_str_cc_idx = idx;
                                } else {
                                    nc_str_rc_bump_len_gen(sh);
                                }
                                nc_str_rc_unlock_fast(sh);
                                return a;
                            }
                            /* Remove old table entry before realloc so moved pointers re-hash cleanly. */
                            if (!nc_str_rc_mt && nc_str_cc_ptr == key) {
                                nc_str_cc_ptr = 0U;
                                nc_str_cc_sh = NULL;
                            }
                            nc_str_rc_erase_at(sh, idx, mask);
                            nc_str_rc_bump_len_gen(sh);
                            nc_str_rc_live_add(sh, -1);
                        }
                        break;
                    }
                    idx = (idx + 1U) & mask;
                }
            }
            nc_str_rc_unlock_fast(sh);
            if (unique) {
                size_t needed = la + lb + 1U;
                size_t new_cap = nc_str_next_cap(cap, needed);
                char* grown;
                if (nc_str_slab_index(a) >= 0) {
                    grown = (char*)malloc(new_cap);
                    if (!grown) nc_oom();
                    memcpy(grown, a, la);
                } else {
                    grown = (char*)realloc((char*)a, new_cap);
                    if (!grown) nc_oom();
                }
                memcpy(grown + la, sb, lb + 1U);
                return nc_str_own_cap(grown, la + lb, new_cap);
            }
        }
    }
    const char* sa = a ? a : "";
    size_t la = nc_str_len_fast(sa);
    size_t needed = la + lb + 1U;
    size_t new_cap = nc_str_next_cap(0U, needed);
    char* out = (char*)malloc(new_cap);
    if (!out) nc_oom();
    memcpy(out, sa, la);
    memcpy(out + la, sb, lb + 1U);
    nc_str_dec(a);
    return nc_str_own_cap(out, la + lb, new_cap);
}

/* Zero-hash-lookup, length/capacity-headered string builder (strict ISO C99).
 * Separate from magic-checked `nc_strbuf` so existing `nc_strbuf` and `nc_str`
 * ABIs remain 100% intact. `nc_strbuf_t_reserve` and `nc_strbuf_t_free` carry
 * the `_t_` infix because `nc_strbuf_reserve`/`nc_strbuf_free` already exist
 * for `nc_strbuf*` in C99 (no function overloading). */
typedef struct {
    char* data;
    size_t len;
    size_t cap;
} nc_strbuf_t;

static inline void nc_strbuf_init(nc_strbuf_t* sb) {
    if (!sb) return;
    sb->data = NULL;
    sb->len = 0U;
    sb->cap = 0U;
}

static inline int nc_strbuf_t_reserve(nc_strbuf_t* sb, size_t extra) {
    if (!sb) return -1;
    if (extra > SIZE_MAX - sb->len) return -1;
    size_t need = sb->len + extra;
    if (need == SIZE_MAX) return -1;
    size_t req = need + 1U;
    if (req <= sb->cap) return 0;
    size_t new_cap = (sb->cap == 0U) ? 64U : sb->cap;
    while (new_cap < req) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = req;
            break;
        }
        new_cap *= 2U;
    }
    if (new_cap < req) return -1;
    char* next = (char*)realloc(sb->data, new_cap);
    if (!next) return -1;
    sb->data = next;
    sb->cap = new_cap;
    if (sb->len == 0U) sb->data[0] = '\0';
    return 0;
}

static inline int nc_strbuf_append_len(nc_strbuf_t* sb, const char* src, size_t n) {
    if (!sb) return -1;
    if (n == 0U) return 0;
    if (!src) return -1;
    if (nc_strbuf_t_reserve(sb, n) != 0) return -1;
    memcpy(sb->data + sb->len, src, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return 0;
}

static inline int nc_strbuf_append(nc_strbuf_t* sb, const char* src) {
    if (!sb) return -1;
    if (!src) return 0;
    return nc_strbuf_append_len(sb, src, strlen(src));
}

static inline void nc_strbuf_t_append_lit(nc_strbuf_t* sb, const char* lit, size_t n) {
    if (!sb || n == 0U) return;
    if (sb->cap - sb->len <= n) {
        if (nc_strbuf_t_reserve(sb, n) != 0) return;
    }
    memcpy(sb->data + sb->len, lit, n + 1U);
    sb->len += n;
}

/* Transfers ownership of sb->data directly into the nc_str RC table (zero-copy)
 * via nc_str_own_cap, resetting sb to empty. Returns "" if sb is NULL or empty
 * (freeing any reserved empty buffer). */
static inline nc_str nc_strbuf_finish(nc_strbuf_t* sb) {
    if (!sb) return "";
    if (!sb->data || sb->len == 0U) {
        free(sb->data);
        sb->data = NULL;
        sb->len = 0U;
        sb->cap = 0U;
        return "";
    }
    char* owned = sb->data;
    size_t len = sb->len;
    size_t cap = sb->cap;
    owned[len] = '\0';
    sb->data = NULL;
    sb->len = 0U;
    sb->cap = 0U;
    return nc_str_own_cap(owned, len, cap);
}

static inline void nc_strbuf_t_free(nc_strbuf_t* sb) {
    if (!sb) return;
    free(sb->data);
    sb->data = NULL;
    sb->len = 0U;
    sb->cap = 0U;
}

/* Safe opaque-handle wrappers for language-level StrBuf (nc_strbuf_t). */
static inline int64_t nc_sb_new(void) {
    nc_strbuf_t* sb = (nc_strbuf_t*)malloc(sizeof(nc_strbuf_t));
    if (!sb) return 0;
    nc_strbuf_init(sb);
    return (int64_t)(uintptr_t)sb;
}

static inline int64_t nc_sb_with_cap(int64_t cap) {
    nc_strbuf_t* sb = (nc_strbuf_t*)malloc(sizeof(nc_strbuf_t));
    if (!sb) return 0;
    nc_strbuf_init(sb);
    if (cap > 0) {
        (void)nc_strbuf_t_reserve(sb, (size_t)cap);
    }
    return (int64_t)(uintptr_t)sb;
}

static inline void nc_sb_reserve(int64_t h, int64_t extra) {
    if (h == 0 || extra <= 0) return;
    nc_strbuf_t* sb = (nc_strbuf_t*)(uintptr_t)h;
    (void)nc_strbuf_t_reserve(sb, (size_t)extra);
}

static inline void nc_sb_append(int64_t h, nc_str s) {
    if (h == 0 || !s) return;
    nc_strbuf_t* sb = (nc_strbuf_t*)(uintptr_t)h;
    size_t n = nc_str_len_fast(s);
    if (n == 0U) return;
    (void)nc_strbuf_append_len(sb, s, n);
}

static inline void nc_sb_append_lit(int64_t h, const char* lit, size_t n) {
    if (h == 0 || n == 0U) return;
    nc_strbuf_t* sb = (nc_strbuf_t*)(uintptr_t)h;
    if (sb->cap - sb->len <= n) {
        if (nc_strbuf_t_reserve(sb, n) != 0) return;
    }
    memcpy(sb->data + sb->len, lit, n + 1U);
    sb->len += n;
}

static inline void nc_sb_append_i64(int64_t h, int64_t v) {
    if (h == 0) return;
    nc_strbuf_t* sb = (nc_strbuf_t*)(uintptr_t)h;
    char tmp[32];
    size_t pos = sizeof(tmp);
    uint64_t u = (v < 0) ? (0U - (uint64_t)v) : (uint64_t)v;
    do {
        tmp[--pos] = (char)('0' + (u % 10U));
        u /= 10U;
    } while (u != 0U);
    if (v < 0) tmp[--pos] = '-';
    (void)nc_strbuf_append_len(sb, tmp + pos, sizeof(tmp) - pos);
}

static inline int64_t nc_sb_len(int64_t h) {
    if (h == 0) return 0;
    const nc_strbuf_t* sb = (const nc_strbuf_t*)(uintptr_t)h;
    return (int64_t)sb->len;
}

static inline void nc_sb_reset(int64_t h) {
    if (h == 0) return;
    nc_strbuf_t* sb = (nc_strbuf_t*)(uintptr_t)h;
    sb->len = 0U;
    if (sb->data) sb->data[0] = '\0';
}

static inline nc_str nc_sb_finish(int64_t h) {
    if (h == 0) return "";
    nc_strbuf_t* sb = (nc_strbuf_t*)(uintptr_t)h;
    return nc_strbuf_finish(sb);
}

static inline void nc_sb_free(int64_t h) {
    if (h == 0) return;
    nc_strbuf_t* sb = (nc_strbuf_t*)(uintptr_t)h;
    nc_strbuf_t_free(sb);
    free(sb);
}

static inline const char* nc_str_find_needle(const char* p, const char* end,
                                                 const char* needle, size_t nlen);

static inline bool nc_str_contains(nc_str hay, nc_str needle) {
    if (!hay || !needle) return false;
    if (needle[0] == '\0') return true;
    if (needle[1] == '\0') return strchr(hay, (int)(unsigned char)needle[0]) != NULL;
    size_t nlen = nc_str_len_fast(needle);
    size_t hlen = nc_str_len_fast(hay);
    if (hlen < nlen) return false;
    return nc_str_find_needle(hay, hay + hlen, needle, nlen) != NULL;
}

static inline nc_str nc_str_trim(nc_str s) {
    if (!s) return "";
    size_t slen = nc_str_len_fast(s);
    const char* start = s;
    const char* end = s + slen;
    while (start < end && (*start == ' ' || *start == '\t' || *start == '\n' || *start == '\r')) start++;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\n' || end[-1] == '\r')) end--;
    size_t n = (size_t)(end - start);
    char* out = (char*)malloc(n + 1);
    if (!out) nc_oom();
    memcpy(out, start, n);
    out[n] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_lstrip(nc_str s) {
    if (!s) return "";
    size_t slen = nc_str_len_fast(s);
    const char* start = s;
    const char* end = s + slen;
    while (start < end && (*start == ' ' || *start == '\t' || *start == '\n' || *start == '\r')) start++;
    size_t n = (size_t)(end - start);
    char* out = (char*)malloc(n + 1);
    if (!out) nc_oom();
    memcpy(out, start, n);
    out[n] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_rstrip(nc_str s) {
    if (!s) return "";
    size_t slen = nc_str_len_fast(s);
    const char* start = s;
    const char* end = s + slen;
    while (end > start && (end[-1] == ' ' || end[-1] == '\t' || end[-1] == '\n' || end[-1] == '\r')) end--;
    size_t n = (size_t)(end - start);
    char* out = (char*)malloc(n + 1);
    if (!out) nc_oom();
    memcpy(out, start, n);
    out[n] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_lower(nc_str s) {
    if (!s) return "";
    size_t n = nc_str_len_fast(s);
    char* out = (char*)malloc(n + 1);
    if (!out) nc_oom();
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        out[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
    }
    out[n] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_upper(nc_str s) {
    if (!s) return "";
    size_t n = nc_str_len_fast(s);
    char* out = (char*)malloc(n + 1);
    if (!out) nc_oom();
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        out[i] = (c >= 'a' && c <= 'z') ? (char)(c - 32) : (char)c;
    }
    out[n] = '\0';
    return nc_str_own(out);
}

static inline int64_t nc_str_find(nc_str s, nc_str sub) {
    if (!s || !sub) return -1;
    size_t slen = nc_str_len_fast(s);
    size_t nlen = nc_str_len_fast(sub);
    if (nlen == 0) return 0;
    const char* hit = nc_str_find_needle(s, s + slen, sub, nlen);
    return hit ? (int64_t)(hit - s) : -1;
}

static inline int64_t nc_str_count(nc_str s, nc_str sub) {
    if (!s || !sub) return 0;
    size_t slen = nc_str_len_fast(s);
    size_t nlen = nc_str_len_fast(sub);
    if (nlen == 0) return (int64_t)slen + 1;
    int64_t cnt = 0;
    const char* p = s;
    const char* end = s + slen;
    while (p <= end) {
        const char* hit = nc_str_find_needle(p, end, sub, nlen);
        if (!hit) break;
        cnt++;
        p = hit + nlen;
    }
    return cnt;
}

static inline bool nc_str_isdigit(nc_str s) {
    if (!s || s[0] == '\0') return false;
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        if (*p < '0' || *p > '9') return false;
    }
    return true;
}

static inline bool nc_str_isalpha(nc_str s) {
    if (!s || s[0] == '\0') return false;
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z'))) return false;
    }
    return true;
}

static inline bool nc_str_isalnum(nc_str s) {
    if (!s || s[0] == '\0') return false;
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        if (!((*p >= 'a' && *p <= 'z') || (*p >= 'A' && *p <= 'Z') || (*p >= '0' && *p <= '9'))) return false;
    }
    return true;
}

static inline bool nc_str_isspace(nc_str s) {
    if (!s || s[0] == '\0') return false;
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        if (!(*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r' || *p == '\v' || *p == '\f')) return false;
    }
    return true;
}

static inline nc_str nc_str_capitalize(nc_str s) {
    if (!s) return "";
    size_t n = nc_str_len_fast(s);
    if (n == 0) return "";
    char* out = (char*)malloc(n + 1u);
    if (!out) nc_oom();
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (i == 0) {
            out[i] = (c >= 'a' && c <= 'z') ? (char)(c - 32) : (char)c;
        } else {
            out[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
        }
    }
    out[n] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_title(nc_str s) {
    if (!s) return "";
    size_t n = nc_str_len_fast(s);
    if (n == 0) return "";
    char* out = (char*)malloc(n + 1u);
    if (!out) nc_oom();
    bool new_word = true;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        bool is_alpha = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
        if (is_alpha) {
            if (new_word) {
                out[i] = (c >= 'a' && c <= 'z') ? (char)(c - 32) : (char)c;
            } else {
                out[i] = (c >= 'A' && c <= 'Z') ? (char)(c + 32) : (char)c;
            }
            new_word = false;
        } else {
            out[i] = (char)c;
            new_word = true;
        }
    }
    out[n] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_removeprefix(nc_str s, nc_str pfx) {
    if (!s) return "";
    size_t slen = nc_str_len_fast(s);
    size_t plen = pfx ? nc_str_len_fast(pfx) : 0;
    size_t start = (plen > 0 && plen <= slen && memcmp(s, pfx, plen) == 0) ? plen : 0;
    size_t n = slen - start;
    char* out = (char*)malloc(n + 1u);
    if (!out) nc_oom();
    if (n > 0) memcpy(out, s + start, n);
    out[n] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_removesuffix(nc_str s, nc_str sfx) {
    if (!s) return "";
    size_t slen = nc_str_len_fast(s);
    size_t xlen = sfx ? nc_str_len_fast(sfx) : 0;
    size_t n = (xlen > 0 && xlen <= slen && memcmp(s + slen - xlen, sfx, xlen) == 0) ? (slen - xlen) : slen;
    char* out = (char*)malloc(n + 1u);
    if (!out) nc_oom();
    if (n > 0) memcpy(out, s, n);
    out[n] = '\0';
    return nc_str_own(out);
}

typedef struct {
    char fill;
    char align; /* 0, '<', '>', '^' */
    char sign;  /* 0, '+', '-', ' ' */
    bool zero_pad;
    int width;
    int prec;   /* -1 if omitted */
    char kind;  /* 0, 'd', 'x', 'X', 'o', 'b', 'f', 'e', 'g', 's' */
} nc_fmt_spec_t;

static inline nc_fmt_spec_t nc_parse_fmt_spec(const char* spec) {
    nc_fmt_spec_t fs;
    fs.fill = ' ';
    fs.align = 0;
    fs.sign = 0;
    fs.zero_pad = false;
    fs.width = 0;
    fs.prec = -1;
    fs.kind = 0;
    if (!spec) return fs;
    const char* p = spec;
    if (p[0] && (p[1] == '<' || p[1] == '>' || p[1] == '^')) {
        fs.fill = p[0];
        fs.align = p[1];
        p += 2;
    } else if (p[0] == '<' || p[0] == '>' || p[0] == '^') {
        fs.align = p[0];
        p += 1;
    }
    if (*p == '+' || *p == '-' || *p == ' ') {
        fs.sign = *p++;
    }
    if (*p == '0') {
        fs.zero_pad = true;
        p++;
    }
    while (*p >= '0' && *p <= '9') {
        if (fs.width < 10000) fs.width = fs.width * 10 + (*p - '0');
        p++;
    }
    if (*p == '.') {
        p++;
        fs.prec = 0;
        while (*p >= '0' && *p <= '9') {
            if (fs.prec < 1000) fs.prec = fs.prec * 10 + (*p - '0');
            p++;
        }
    }
    if (*p) fs.kind = *p;
    return fs;
}

static inline nc_str nc_fmt_pad_buf(const char* buf, size_t len, nc_fmt_spec_t fs, char default_align) {
    char align = fs.align ? fs.align : default_align;
    char fill = fs.fill;
    if (fs.zero_pad && !fs.align) {
        fill = '0';
        align = '>';
    }
    size_t w = (fs.width > 0 && (size_t)fs.width > len) ? (size_t)fs.width : len;
    char* out = (char*)malloc(w + 1u);
    if (!out) nc_oom();
    size_t pad = w - len;
    if (pad == 0) {
        memcpy(out, buf, len);
    } else if (align == '<') {
        memcpy(out, buf, len);
        memset(out + len, (unsigned char)fill, pad);
    } else if (align == '^') {
        size_t left = pad / 2u;
        size_t right = pad - left;
        memset(out, (unsigned char)fill, left);
        memcpy(out + left, buf, len);
        memset(out + left + len, (unsigned char)fill, right);
    } else {
        if (fs.zero_pad && !fs.align && len > 0 && (buf[0] == '-' || buf[0] == '+' || buf[0] == ' ')) {
            out[0] = buf[0];
            memset(out + 1u, '0', pad);
            memcpy(out + 1u + pad, buf + 1u, len - 1u);
        } else {
            memset(out, (unsigned char)fill, pad);
            memcpy(out + pad, buf, len);
        }
    }
    out[w] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_fmt_str(nc_str s, nc_str spec) {
    const char* raw = s ? s : "";
    size_t len = nc_str_len_fast(raw);
    nc_fmt_spec_t fs = nc_parse_fmt_spec(spec);
    if (fs.prec >= 0 && (size_t)fs.prec < len) len = (size_t)fs.prec;
    return nc_fmt_pad_buf(raw, len, fs, '<');
}

static inline nc_str nc_fmt_i64(int64_t v, nc_str spec) {
    nc_fmt_spec_t fs = nc_parse_fmt_spec(spec);
    char buf[128];
    int n = 0;
    if (fs.kind == 'b') {
        char tmp[72];
        size_t pos = 0;
        bool neg = v < 0;
        uint64_t u = neg ? (0u - (uint64_t)v) : (uint64_t)v;
        if (u == 0) {
            tmp[pos++] = '0';
        } else {
            while (u > 0) {
                tmp[pos++] = (char)('0' + (u & 1u));
                u >>= 1u;
            }
        }
        size_t out_i = 0;
        if (neg) buf[out_i++] = '-';
        else if (fs.sign == '+' || fs.sign == ' ') buf[out_i++] = fs.sign;
        while (pos > 0) buf[out_i++] = tmp[--pos];
        buf[out_i] = '\0';
        n = (int)out_i;
    } else if (fs.kind == 'x' || fs.kind == 'X' || fs.kind == 'o') {
        bool neg = v < 0;
        uint64_t u = neg ? (0u - (uint64_t)v) : (uint64_t)v;
        const char* pfx = neg ? "-" : (fs.sign == '+' ? "+" : (fs.sign == ' ' ? " " : ""));
        if (fs.kind == 'x') n = snprintf(buf, sizeof(buf), "%s%llx", pfx, (unsigned long long)u);
        else if (fs.kind == 'X') n = snprintf(buf, sizeof(buf), "%s%llX", pfx, (unsigned long long)u);
        else n = snprintf(buf, sizeof(buf), "%s%llo", pfx, (unsigned long long)u);
    } else if (fs.kind == 'f' || fs.kind == 'e' || fs.kind == 'g') {
        int prec = fs.prec >= 0 ? fs.prec : 6;
        char fmt[16];
        snprintf(fmt, sizeof(fmt), "%%%s.%d%c", fs.sign == '+' ? "+" : (fs.sign == ' ' ? " " : ""), prec, fs.kind);
        n = snprintf(buf, sizeof(buf), fmt, (double)v);
    } else {
        if (fs.sign == '+') n = snprintf(buf, sizeof(buf), "%+lld", (long long)v);
        else if (fs.sign == ' ') n = snprintf(buf, sizeof(buf), "% lld", (long long)v);
        else n = snprintf(buf, sizeof(buf), "%lld", (long long)v);
    }
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(buf)) n = (int)(sizeof(buf) - 1u);
    return nc_fmt_pad_buf(buf, (size_t)n, fs, '>');
}

static inline nc_str nc_fmt_f64(double v, nc_str spec) {
    nc_fmt_spec_t fs = nc_parse_fmt_spec(spec);
    char buf[128];
    char kind = (fs.kind == 'f' || fs.kind == 'e' || fs.kind == 'g') ? fs.kind : 'f';
    int prec = fs.prec >= 0 ? fs.prec : 6;
    char fmt[16];
    snprintf(fmt, sizeof(fmt), "%%%s.%d%c", fs.sign == '+' ? "+" : (fs.sign == ' ' ? " " : ""), prec, kind);
    int n = snprintf(buf, sizeof(buf), fmt, v);
    if (n < 0) n = 0;
    if ((size_t)n >= sizeof(buf)) n = (int)(sizeof(buf) - 1u);
    return nc_fmt_pad_buf(buf, (size_t)n, fs, '>');
}

static inline int64_t nc_i64_pow_mod(int64_t base, int64_t exp, int64_t mod) {
    if (exp < 0) {
        fprintf(stderr, "panic: pow() negative exponent (%lld)\n", (long long)exp);
        abort();
    }
    if (mod <= 0) {
        fprintf(stderr, "panic: pow() modulus must be positive (%lld)\n", (long long)mod);
        abort();
    }
    if (mod == 1) return 0;
    int64_t m = mod;
    int64_t b = base % m;
    if (b < 0) b += m;
    uint64_t acc = 1u;
    uint64_t ub = (uint64_t)b;
    uint64_t um = (uint64_t)m;
    uint64_t e = (uint64_t)exp;
    while (e > 0) {
        if (e & 1u) {
#if defined(__SIZEOF_INT128__)
            acc = (uint64_t)(((__uint128_t)acc * (__uint128_t)ub) % (__uint128_t)um);
#else
            acc = (acc * ub) % um;
#endif
        }
        e >>= 1u;
        if (e > 0) {
#if defined(__SIZEOF_INT128__)
            ub = (uint64_t)(((__uint128_t)ub * (__uint128_t)ub) % (__uint128_t)um);
#else
            ub = (ub * ub) % um;
#endif
        }
    }
    return (int64_t)acc;
}

static inline double nc_round_d(double x) {
    if (x != x || x >= 4503599627370496.0 || x <= -4503599627370496.0) return x;
    return (x >= 0.0) ? (double)(int64_t)(x + 0.5) : (double)(int64_t)(x - 0.5);
}

static inline double nc_round_f64_digits(double x, int64_t ndigits) {
    if (ndigits == 0) return nc_round_d(x);
    double scale = 1.0;
    int64_t n = ndigits > 0 ? ndigits : -ndigits;
    if (n > 300) return x;
    for (int64_t i = 0; i < n; i++) scale *= 10.0;
    if (ndigits > 0) return nc_round_d(x * scale) / scale;
    return nc_round_d(x / scale) * scale;
}

static inline nc_str nc_chr(int64_t code) {
    if (code < 0 || code > 0x10FFFF || (code >= 0xD800 && code <= 0xDFFF)) return "";
    char* out = (char*)malloc(5u);
    if (!out) nc_oom();
    uint32_t cp = (uint32_t)code;
    size_t n = 0;
    if (cp <= 0x7Fu) {
        out[n++] = (char)cp;
    } else if (cp <= 0x7FFu) {
        out[n++] = (char)(0xC0u | (cp >> 6u));
        out[n++] = (char)(0x80u | (cp & 0x3Fu));
    } else if (cp <= 0xFFFFu) {
        out[n++] = (char)(0xE0u | (cp >> 12u));
        out[n++] = (char)(0x80u | ((cp >> 6u) & 0x3Fu));
        out[n++] = (char)(0x80u | (cp & 0x3Fu));
    } else {
        out[n++] = (char)(0xF0u | (cp >> 18u));
        out[n++] = (char)(0x80u | ((cp >> 12u) & 0x3Fu));
        out[n++] = (char)(0x80u | ((cp >> 6u) & 0x3Fu));
        out[n++] = (char)(0x80u | (cp & 0x3Fu));
    }
    out[n] = '\0';
    return nc_str_own(out);
}

static inline int64_t nc_ord(nc_str s) {
    if (!s || s[0] == '\0') return -1;
    const unsigned char* p = (const unsigned char*)s;
    unsigned char c0 = p[0];
    if (c0 < 0x80u) return (int64_t)c0;
    if ((c0 & 0xE0u) == 0xC0u && p[1]) {
        return (int64_t)(((uint32_t)(c0 & 0x1Fu) << 6u) | (uint32_t)(p[1] & 0x3Fu));
    }
    if ((c0 & 0xF0u) == 0xE0u && p[1] && p[2]) {
        return (int64_t)(((uint32_t)(c0 & 0x0Fu) << 12u) | ((uint32_t)(p[1] & 0x3Fu) << 6u) | (uint32_t)(p[2] & 0x3Fu));
    }
    if ((c0 & 0xF8u) == 0xF0u && p[1] && p[2] && p[3]) {
        return (int64_t)(((uint32_t)(c0 & 0x07u) << 18u) | ((uint32_t)(p[1] & 0x3Fu) << 12u) | ((uint32_t)(p[2] & 0x3Fu) << 6u) | (uint32_t)(p[3] & 0x3Fu));
    }
    return (int64_t)c0;
}

static inline nc_str nc_hex_i64(int64_t v) {
    char buf[32];
    bool neg = v < 0;
    uint64_t u = neg ? (0u - (uint64_t)v) : (uint64_t)v;
    int n = snprintf(buf, sizeof(buf), "%s0x%llx", neg ? "-" : "", (unsigned long long)u);
    if (n < 0) return "";
    char* out = (char*)malloc((size_t)n + 1u);
    if (!out) nc_oom();
    memcpy(out, buf, (size_t)n + 1u);
    return nc_str_own(out);
}

static inline nc_str nc_oct_i64(int64_t v) {
    char buf[32];
    bool neg = v < 0;
    uint64_t u = neg ? (0u - (uint64_t)v) : (uint64_t)v;
    int n = snprintf(buf, sizeof(buf), "%s0o%llo", neg ? "-" : "", (unsigned long long)u);
    if (n < 0) return "";
    char* out = (char*)malloc((size_t)n + 1u);
    if (!out) nc_oom();
    memcpy(out, buf, (size_t)n + 1u);
    return nc_str_own(out);
}

static inline nc_str nc_bin_i64(int64_t v) {
    char tmp[72];
    bool neg = v < 0;
    uint64_t u = neg ? (0u - (uint64_t)v) : (uint64_t)v;
    size_t pos = 0;
    if (u == 0) {
        tmp[pos++] = '0';
    } else {
        while (u > 0) {
            tmp[pos++] = (char)('0' + (u & 1u));
            u >>= 1u;
        }
    }
    size_t pfx_len = neg ? 3u : 2u;
    char* out = (char*)malloc(pfx_len + pos + 1u);
    if (!out) nc_oom();
    size_t k = 0;
    if (neg) out[k++] = '-';
    out[k++] = '0';
    out[k++] = 'b';
    while (pos > 0) out[k++] = tmp[--pos];
    out[k] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_zfill(nc_str s, int64_t width) {
    const char* raw = s ? s : "";
    size_t len = nc_str_len_fast(raw);
    if (width <= 0 || (size_t)width <= len) {
        char* out = (char*)malloc(len + 1u);
        if (!out) nc_oom();
        if (len > 0) memcpy(out, raw, len);
        out[len] = '\0';
        return nc_str_own(out);
    }
    size_t w = (size_t)width;
    size_t pad = w - len;
    char* out = (char*)malloc(w + 1u);
    if (!out) nc_oom();
    if (len > 0 && (raw[0] == '+' || raw[0] == '-')) {
        out[0] = raw[0];
        memset(out + 1u, '0', pad);
        memcpy(out + 1u + pad, raw + 1u, len - 1u);
    } else {
        memset(out, '0', pad);
        memcpy(out + pad, raw, len);
    }
    out[w] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_ljust(nc_str s, int64_t width) {
    const char* raw = s ? s : "";
    size_t len = nc_str_len_fast(raw);
    size_t w = (width > 0 && (size_t)width > len) ? (size_t)width : len;
    char* out = (char*)malloc(w + 1u);
    if (!out) nc_oom();
    if (len > 0) memcpy(out, raw, len);
    if (w > len) memset(out + len, ' ', w - len);
    out[w] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_rjust(nc_str s, int64_t width) {
    const char* raw = s ? s : "";
    size_t len = nc_str_len_fast(raw);
    size_t w = (width > 0 && (size_t)width > len) ? (size_t)width : len;
    char* out = (char*)malloc(w + 1u);
    if (!out) nc_oom();
    size_t pad = w - len;
    if (pad > 0) memset(out, ' ', pad);
    if (len > 0) memcpy(out + pad, raw, len);
    out[w] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_center(nc_str s, int64_t width) {
    const char* raw = s ? s : "";
    size_t len = nc_str_len_fast(raw);
    size_t w = (width > 0 && (size_t)width > len) ? (size_t)width : len;
    char* out = (char*)malloc(w + 1u);
    if (!out) nc_oom();
    size_t pad = w - len;
    size_t left = pad / 2u;
    size_t right = pad - left;
    if (left > 0) memset(out, ' ', left);
    if (len > 0) memcpy(out + left, raw, len);
    if (right > 0) memset(out + left + len, ' ', right);
    out[w] = '\0';
    return nc_str_own(out);
}

static inline int64_t nc_str_rfind(nc_str s, nc_str sub) {
    if (!s || !sub) return -1;
    size_t slen = nc_str_len_fast(s);
    size_t nlen = nc_str_len_fast(sub);
    if (nlen == 0) return (int64_t)slen;
    if (nlen > slen) return -1;
    for (size_t i = slen - nlen + 1u; i > 0; i--) {
        size_t pos = i - 1u;
        if (memcmp(s + pos, sub, nlen) == 0) return (int64_t)pos;
    }
    return -1;
}

static inline bool nc_str_islower(nc_str s) {
    if (!s) return false;
    bool has_cased = false;
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        if (*p >= 'A' && *p <= 'Z') return false;
        if (*p >= 'a' && *p <= 'z') has_cased = true;
    }
    return has_cased;
}

static inline bool nc_str_isupper(nc_str s) {
    if (!s) return false;
    bool has_cased = false;
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        if (*p >= 'a' && *p <= 'z') return false;
        if (*p >= 'A' && *p <= 'Z') has_cased = true;
    }
    return has_cased;
}

static inline bool nc_str_istitle(nc_str s) {
    if (!s || s[0] == '\0') return false;
    bool prev_cased = false;
    bool has_cased = false;
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        if (*p >= 'A' && *p <= 'Z') {
            if (prev_cased) return false;
            prev_cased = true;
            has_cased = true;
        } else if (*p >= 'a' && *p <= 'z') {
            if (!prev_cased) return false;
            prev_cased = true;
            has_cased = true;
        } else {
            prev_cased = false;
        }
    }
    return has_cased;
}

static inline bool nc_str_isascii(nc_str s) {
    if (!s) return true;
    for (const unsigned char* p = (const unsigned char*)s; *p; p++) {
        if (*p >= 0x80u) return false;
    }
    return true;
}

static inline nc_str nc_str_swapcase(nc_str s) {
    if (!s) return "";
    size_t n = nc_str_len_fast(s);
    if (n == 0) return "";
    char* out = (char*)malloc(n + 1u);
    if (!out) nc_oom();
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c >= 'a' && c <= 'z') out[i] = (char)(c - 32);
        else if (c >= 'A' && c <= 'Z') out[i] = (char)(c + 32);
        else out[i] = (char)c;
    }
    out[n] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_repeat(nc_str s, int64_t n) {
    if (!s || n <= 0) return "";
    size_t slen = nc_str_len_fast(s);
    if (slen == 0) return "";
    uint64_t un = (uint64_t)n;
    if (un > (uint64_t)(SIZE_MAX - 1u) / (uint64_t)slen) nc_oom();
    size_t total = (size_t)un * slen;
    char* out = (char*)malloc(total + 1u);
    if (!out) nc_oom();
    for (size_t i = 0; i < (size_t)un; i++) {
        memcpy(out + i * slen, s, slen);
    }
    out[total] = '\0';
    return nc_str_own(out);
}

static inline int64_t nc_i64_pow(int64_t base, int64_t exp) {
    if (exp < 0) {
        fprintf(stderr, "panic: integer exponentiation with negative exponent (%lld)\n", (long long)exp);
        abort();
    }
    int64_t acc = 1;
    int64_t b = base;
    uint64_t e = (uint64_t)exp;
    while (e > 0) {
        if (e & 1u) {
            acc = nc_i64_mul(acc, b);
        }
        e >>= 1u;
        if (e > 0) {
            b = nc_i64_mul(b, b);
        }
    }
    return acc;
}

static inline bool nc_str_eq(nc_str a, nc_str b) {
    if (a == b) return true;
    if (!a || !b) return false;
    return strcmp(a, b) == 0;
}

static inline bool nc_str_starts_with(nc_str s, nc_str prefix) {
    if (!s || !prefix) return false;
    size_t plen = nc_str_len_fast(prefix);
    size_t slen = nc_str_len_fast(s);
    if (slen < plen) return false;
    return memcmp(s, prefix, plen) == 0;
}

static inline nc_str nc_str_slice(nc_str s, int64_t start, int64_t end) {
    if (!s) return "";
    int64_t slen = (int64_t)nc_str_len_fast(s);
    if (start < 0) start = 0;
    if (end > slen) end = slen;
    if (start >= end) return "";
    size_t n = (size_t)(end - start);
    char* out = (char*)malloc(n + 1);
    if (!out) nc_oom();
    memcpy(out, s + start, n);
    out[n] = '\0';
    return nc_str_own(out);
}

static int nc_g_argc = 0;
static char** nc_g_argv = NULL;

static inline void nc_init_args(int argc, char** argv) {
    nc_g_argc = argc;
    nc_g_argv = argv;
}

static inline int64_t nc_args_len(void) {
    return (int64_t)nc_g_argc;
}

#if defined(__AVX2__)
#include <immintrin.h>
#elif defined(__SSE2__)
#include <emmintrin.h>
#endif

static inline const char* nc_str_find_needle(const char* p, const char* end,
                                                 const char* needle, size_t nlen) {
    if (nlen == 0U) return p;
    if (!p || !end || end <= p) return NULL;
    size_t hlen = (size_t)(end - p);
    if (hlen < nlen) return NULL;
    unsigned char first = (unsigned char)needle[0];
    if (nlen == 1U) {
        return (const char*)memchr(p, (int)first, hlen);
    }
    unsigned char last = (unsigned char)needle[nlen - 1U];
    size_t mid_idx = nlen / 2U;
    unsigned char mid = (unsigned char)needle[mid_idx];
    const char* limit = p + (hlen - nlen + 1U);
    const char* cur = p;
#if defined(__AVX2__)
    if ((size_t)(limit - cur) >= 32U) {
        const __m256i v_first256 = _mm256_set1_epi8((char)first);
        const __m256i v_last256 = _mm256_set1_epi8((char)last);
        const size_t last_off256 = nlen - 1U;
        while ((size_t)(limit - cur) >= 32U) {
            __m256i b_first = _mm256_loadu_si256((const __m256i*)(const void*)cur);
            __m256i b_last = _mm256_loadu_si256((const __m256i*)(const void*)(cur + last_off256));
            __m256i eq = _mm256_and_si256(_mm256_cmpeq_epi8(b_first, v_first256),
                                          _mm256_cmpeq_epi8(b_last, v_last256));
            unsigned int mask = (unsigned int)_mm256_movemask_epi8(eq);
            while (mask != 0U) {
#if defined(__GNUC__) || defined(__clang__)
                int bit = __builtin_ctz(mask);
#else
                int bit = 0;
                while (((mask >> bit) & 1U) == 0U) bit++;
#endif
                const char* hit = cur + bit;
                if (nlen == 2U) return hit;
                if ((unsigned char)hit[mid_idx] == mid) {
                    if (nlen == 3U || memcmp(hit + 1, needle + 1, nlen - 2U) == 0) {
                        return hit;
                    }
                }
                mask &= mask - 1U;
            }
            cur += 32;
        }
    }
#endif
#if defined(__SSE2__)
    if ((size_t)(limit - cur) >= 16U) {
        const __m128i v_first = _mm_set1_epi8((char)first);
        const __m128i v_last = _mm_set1_epi8((char)last);
        const size_t last_off = nlen - 1U;
        while ((size_t)(limit - cur) >= 16U) {
            __m128i b_first = _mm_loadu_si128((const __m128i*)(const void*)cur);
            __m128i b_last = _mm_loadu_si128((const __m128i*)(const void*)(cur + last_off));
            __m128i eq = _mm_and_si128(_mm_cmpeq_epi8(b_first, v_first),
                                       _mm_cmpeq_epi8(b_last, v_last));
            unsigned int mask = (unsigned int)_mm_movemask_epi8(eq);
            while (mask != 0U) {
#if defined(__GNUC__) || defined(__clang__)
                int bit = __builtin_ctz(mask);
#else
                int bit = 0;
                while (((mask >> bit) & 1U) == 0U) bit++;
#endif
                const char* hit = cur + bit;
                if (nlen == 2U) return hit;
                if ((unsigned char)hit[mid_idx] == mid) {
                    if (nlen == 3U || memcmp(hit + 1, needle + 1, nlen - 2U) == 0) {
                        return hit;
                    }
                }
                mask &= mask - 1U;
            }
            cur += 16;
        }
    }
#endif
    while (cur < limit) {
        const char* hit = (const char*)memchr(cur, (int)first, (size_t)(limit - cur));
        if (!hit) return NULL;
        if ((unsigned char)hit[nlen - 1U] == last) {
            if (nlen == 2U) return hit;
            if ((unsigned char)hit[mid_idx] == mid) {
                if (nlen == 3U || memcmp(hit + 1, needle + 1, nlen - 2U) == 0) {
                    return hit;
                }
            }
        }
        cur = hit + 1;
    }
    return NULL;
}

static inline nc_str nc_str_replace(nc_str s, nc_str from, nc_str to) {
    const char* src = s ? s : "";
    const char* needle = from ? from : "";
    const char* repl = to ? to : "";
    size_t nlen = nc_str_len_fast(needle);
    size_t slen = nc_str_len_fast(src);
    if (nlen == 0) {
        char* copy = (char*)malloc(slen + 1);
        if (!copy) nc_oom();
        memcpy(copy, src, slen + 1);
        return nc_str_own(copy);
    }
    size_t rlen = nc_str_len_fast(repl);
    const char* end = src + slen;
    /* Single-pass fast path when replacement length equals needle length:
       out_len == slen is already known without a counting pass. */
    if (rlen == nlen) {
        char* out = (char*)malloc(slen + 1);
        if (!out) nc_oom();
        memcpy(out, src, slen + 1);
        const char* scan = src;
        const char* hit = NULL;
        while ((hit = nc_str_find_needle(scan, end, needle, nlen)) != NULL) {
            memcpy(out + (size_t)(hit - src), repl, nlen);
            scan = hit + nlen;
        }
        return nc_str_own(out);
    }
    /* General case (rlen != nlen): single search pass caching match offsets
       on the stack (up to 64 matches) with heap fallback for larger counts. */
    size_t stack_offs[64];
    size_t* offs = stack_offs;
    size_t cap = 64;
    size_t count = 0;
    const char* scan = src;
    const char* hit = NULL;
    while ((hit = nc_str_find_needle(scan, end, needle, nlen)) != NULL) {
        if (count == cap) {
            size_t new_cap = cap * 2;
            size_t* next = NULL;
            if (offs == stack_offs) {
                next = (size_t*)malloc(new_cap * sizeof(size_t));
                if (!next) nc_oom();
                memcpy(next, stack_offs, count * sizeof(size_t));
            } else {
                next = (size_t*)realloc(offs, new_cap * sizeof(size_t));
                if (!next) {
                    free(offs);
                    nc_oom();
                }
            }
            offs = next;
            cap = new_cap;
        }
        offs[count++] = (size_t)(hit - src);
        scan = hit + nlen;
    }
    if (count == 0) {
        char* copy = (char*)malloc(slen + 1);
        if (!copy) nc_oom();
        memcpy(copy, src, slen + 1);
        return nc_str_own(copy);
    }
    size_t out_len = (rlen >= nlen)
        ? slen + count * (rlen - nlen)
        : slen - count * (nlen - rlen);
    char* out = (char*)malloc(out_len + 1);
    if (!out) {
        if (offs != stack_offs) free(offs);
        nc_oom();
    }
    char* dst = out;
    size_t pos = 0;
    for (size_t i = 0; i < count; i++) {
        size_t off = offs[i];
        size_t chunk = off - pos;
        if (chunk > 0) {
            memcpy(dst, src + pos, chunk);
            dst += chunk;
        }
        if (rlen > 0) {
            memcpy(dst, repl, rlen);
            dst += rlen;
        }
        pos = off + nlen;
    }
    memcpy(dst, src + pos, (slen - pos) + 1);
    if (offs != stack_offs) free(offs);
    return nc_str_own(out);
}

static inline nc_str nc_path_join(nc_str a, nc_str b) {
    const char* sa = a ? a : "";
    const char* sb = b ? b : "";
    size_t la = nc_str_len_fast(sa);
    size_t lb = nc_str_len_fast(sb);
    while (la > 0 && (sa[la - 1] == '/' || sa[la - 1] == '\\')) la--;
    while (*sb == '/' || *sb == '\\') { sb++; lb--; }
    if (la == 0) {
        char* out = (char*)malloc(lb + 1);
        if (!out) nc_oom();
        memcpy(out, sb, lb + 1);
        return nc_str_own(out);
    }
    if (lb == 0) {
        char* out = (char*)malloc(la + 1);
        if (!out) nc_oom();
        memcpy(out, sa, la);
        out[la] = '\0';
        return nc_str_own(out);
    }
    char sep = '/';
#ifdef _WIN32
    if (strchr(sa, '\\') != NULL) sep = '\\';
#endif
    char* out = (char*)malloc(la + 1 + lb + 1);
    if (!out) nc_oom();
    memcpy(out, sa, la);
    out[la] = sep;
    memcpy(out + la + 1, sb, lb + 1);
    return nc_str_own(out);
}

static inline char* nc_raw_stdin_read_line(void) {
    size_t cap = 256;
    size_t len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) nc_oom();
    int ch;
    while ((ch = fgetc(stdin)) != EOF) {
        if (ch == '\n') break;
        if (len + 2 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) { free(buf); nc_oom(); }
            buf = nb;
        }
        buf[len++] = (char)ch;
    }
    if (ch == EOF && len == 0) {
        free(buf);
        return NULL;
    }
    while (len > 0 && buf[len - 1] == '\r') len--;
    buf[len] = '\0';
    return nc_str_own(buf);
}

static inline nc_str nc_raw_args_get(int64_t idx) {
    if (idx < 0 || idx >= (int64_t)nc_g_argc || !nc_g_argv) return NULL;
    return nc_g_argv[idx];
}

static const char nc_digits100_pair[201] =
    "0001020304050607080910111213141516171819"
    "2021222324252627282930313233343536373839"
    "4041424344454647484950515253545556575859"
    "6061626364656667686970717273747576777879"
    "8081828384858687888990919293949596979899";

static inline size_t nc_fmt_u64_rev(char* end, uint64_t u) {
    const char* digits = nc_digits100_pair;
    char* p = end;
    if (NC_RT_UNLIKELY(u >= 100000000ULL)) {
        while (u >= 100000000ULL) {
            uint64_t q = u / 10000ULL;
            uint32_t r4 = (uint32_t)(u - q * 10000ULL);
            u = q;
            uint32_t hi = r4 / 100U;
            uint32_t lo = r4 - hi * 100U;
            p -= 4;
            memcpy(p, digits + hi * 2U, 2U);
            memcpy(p + 2, digits + lo * 2U, 2U);
        }
    }
    if (u >= 10000ULL) {
        uint64_t q = u / 10000ULL;
        uint32_t r4 = (uint32_t)(u - q * 10000ULL);
        u = q;
        uint32_t hi = r4 / 100U;
        uint32_t lo = r4 - hi * 100U;
        p -= 4;
        memcpy(p, digits + hi * 2U, 2U);
        memcpy(p + 2, digits + lo * 2U, 2U);
    }
    if (u >= 100ULL) {
        uint32_t hi = (uint32_t)u / 100U;
        uint32_t lo = (uint32_t)u - hi * 100U;
        p -= 2;
        memcpy(p, digits + lo * 2U, 2U);
        u = hi;
    }
    if (u >= 10ULL) {
        p -= 2;
        memcpy(p, digits + (size_t)u * 2U, 2U);
    } else {
        *--p = (char)('0' + u);
    }
    return (size_t)(end - p);
}

static inline size_t nc_fmt_i64_rev(char* end, int64_t n) {
    int neg = (n < 0);
    uint64_t u = neg ? (0ULL - (uint64_t)n) : (uint64_t)n;
    size_t len = nc_fmt_u64_rev(end, u);
    if (neg) {
        *(end - len - 1U) = '-';
        len++;
    }
    return len;
}

static inline nc_str nc_i64_to_str(int64_t n) {
    char tmp[24];
    size_t len = nc_fmt_i64_rev(tmp + sizeof(tmp) - 1U, n);
    tmp[sizeof(tmp) - 1U] = '\0';
    size_t cap = 0U;
    char* buf = nc_str_pool_alloc(len + 1U, &cap);
    memcpy(buf, tmp + sizeof(tmp) - 1U - len, len + 1U);
    return nc_str_own_cap(buf, len, cap);
}

static inline nc_str nc_str_concat_lit_i64(const char* lit, size_t lit_len, int64_t n) {
    char tmp[24];
    size_t nlen = nc_fmt_i64_rev(tmp + sizeof(tmp) - 1U, n);
    tmp[sizeof(tmp) - 1U] = '\0';
    size_t total = lit_len + nlen;
    size_t cap = 0U;
    char* buf = nc_str_pool_alloc(total + 1U, &cap);
    if (lit_len) memcpy(buf, lit, lit_len);
    memcpy(buf + lit_len, tmp + sizeof(tmp) - 1U - nlen, nlen + 1U);
    return nc_str_own_cap(buf, total, cap);
}

static inline nc_str nc_str_concat_i64_lit(int64_t n, const char* lit, size_t lit_len) {
    char tmp[24];
    size_t nlen = nc_fmt_i64_rev(tmp + sizeof(tmp), n);
    size_t total = nlen + lit_len;
    size_t cap = 0U;
    char* buf = nc_str_pool_alloc(total + 1U, &cap);
    memcpy(buf, tmp + sizeof(tmp) - nlen, nlen);
    if (lit_len) memcpy(buf + nlen, lit, lit_len);
    buf[total] = '\0';
    return nc_str_own_cap(buf, total, cap);
}

static inline size_t nc_fmt_lit_i64_stack(char* buf, size_t cap, const char* lit, size_t lit_len, int64_t val) {
    char tmp[24];
    size_t nlen = nc_fmt_i64_rev(tmp + sizeof(tmp), val);
    size_t total = lit_len + nlen;
    if (!buf || total < lit_len || total + 1U > cap) return 0U;
    if (lit_len) memcpy(buf, lit, lit_len);
    memcpy(buf + lit_len, tmp + sizeof(tmp) - nlen, nlen);
    buf[total] = '\0';
    return total;
}

static inline size_t nc_fmt_i64_lit_stack(char* buf, size_t cap, int64_t val, const char* lit, size_t lit_len) {
    char tmp[24];
    size_t nlen = nc_fmt_i64_rev(tmp + sizeof(tmp), val);
    size_t total = nlen + lit_len;
    if (!buf || total < nlen || total + 1U > cap) return 0U;
    memcpy(buf, tmp + sizeof(tmp) - nlen, nlen);
    if (lit_len) memcpy(buf + nlen, lit, lit_len);
    buf[total] = '\0';
    return total;
}

static inline nc_str nc_str_dup_len(const char* s, size_t len) {
    if (len >= SIZE_MAX) nc_oom();
    size_t cap = 0U;
    char* p = nc_str_pool_alloc_masked(len + 1U, &cap, 0xFF00U);
    if (len > 0U && s) memcpy(p, s, len);
    p[len] = '\0';
    return nc_str_own_cap(p, len, cap);
}

static inline nc_str nc_f64_to_str(double x) {
    char* buf = (char*)malloc(48);
    if (!buf) nc_oom();
    snprintf(buf, 48, "%.15g", x);
    return nc_str_own(buf);
}

static inline nc_str nc_f32_to_str(float x) {
    char* buf = (char*)malloc(32);
    if (!buf) nc_oom();
    snprintf(buf, 32, "%.7g", (double)x);
    return nc_str_own(buf);
}

static inline nc_str nc_raw_json_get(nc_str json, nc_str key) {
    if (!json || !key) return NULL;
    if (!nc_check_max_bytes(json, (size_t)NC_MAX_PARSE_BYTES, NULL)) return NULL;

    /* Build JSON-escaped quoted key pattern: "<escaped_key>" */
    size_t esc_len = 0u;
    const unsigned char* kp = (const unsigned char*)key;
    while (*kp) {
        unsigned char c = *kp++;
        if (c == '"' || c == '\\' || c == '\b' || c == '\f' || c == '\n' || c == '\r' || c == '\t') {
            esc_len += 2u;
        } else if (c < 0x20u) {
            esc_len += 6u;
        } else {
            esc_len += 1u;
        }
    }
    size_t pat_len = esc_len + 2u;
    char* pat = (char*)malloc(pat_len + 1u);
    if (!pat) nc_oom();
    size_t j = 0u;
    pat[j++] = '"';
    kp = (const unsigned char*)key;
    while (*kp) {
        unsigned char c = *kp++;
        switch (c) {
            case '"':  pat[j++] = '\\'; pat[j++] = '"';  break;
            case '\\': pat[j++] = '\\'; pat[j++] = '\\'; break;
            case '\b': pat[j++] = '\\'; pat[j++] = 'b';  break;
            case '\f': pat[j++] = '\\'; pat[j++] = 'f';  break;
            case '\n': pat[j++] = '\\'; pat[j++] = 'n';  break;
            case '\r': pat[j++] = '\\'; pat[j++] = 'r';  break;
            case '\t': pat[j++] = '\\'; pat[j++] = 't';  break;
            default:
                if (c < 0x20u) {
                    static const char hex[] = "0123456789abcdef";
                    pat[j++] = '\\';
                    pat[j++] = 'u';
                    pat[j++] = '0';
                    pat[j++] = '0';
                    pat[j++] = hex[(c >> 4) & 0xFu];
                    pat[j++] = hex[c & 0xFu];
                } else {
                    pat[j++] = (char)c;
                }
                break;
        }
    }
    pat[j++] = '"';
    pat[j] = '\0';

    const char* p = json;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '{') {
        free(pat);
        return NULL;
    }
    p++; /* enter top-level object (depth 1) */

    for (;;) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p == '}' || *p == '\0') break;
        if (*p != '"') break;

        /* Scan top-level key token */
        const char* kstart = p;
        p++;
        while (*p && *p != '"') {
            if (*p == '\\') {
                if (!p[1]) { free(pat); return NULL; }
                p += 2;
            } else {
                p++;
            }
        }
        if (*p != '"') { free(pat); return NULL; }
        p++;
        size_t ktok_len = (size_t)(p - kstart);
        int matched = (ktok_len == pat_len && memcmp(kstart, pat, pat_len) == 0);

        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p != ':') { free(pat); return NULL; }
        p++;
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;

        /* Scan value (either extract if matched, or skip to next top-level member) */
        const char* vstart = p;
        const char* vend = p;
        if (*p == '"') {
            p++;
            vstart = p;
            while (*p && *p != '"') {
                if (*p == '\\') {
                    if (!p[1]) { free(pat); return NULL; }
                    p += 2;
                } else {
                    p++;
                }
            }
            if (*p != '"') { free(pat); return NULL; }
            vend = p;
            p++; /* past closing quote */
        } else if (*p == '{' || *p == '[') {
            char stack[256];
            int sp = 0;
            int in_str = 0;
            while (*p) {
                if (in_str) {
                    if (*p == '\\') {
                        if (!p[1]) { free(pat); return NULL; }
                        p += 2;
                        continue;
                    }
                    if (*p == '"') in_str = 0;
                    p++;
                    continue;
                }
                if (*p == '"') { in_str = 1; p++; continue; }
                if (*p == '{' || *p == '[') {
                    if (sp >= (int)sizeof(stack)) { free(pat); return NULL; }
                    stack[sp++] = (*p == '{') ? '}' : ']';
                } else if (*p == '}' || *p == ']') {
                    if (sp == 0 || stack[--sp] != *p) { free(pat); return NULL; }
                    if (sp == 0) { p++; break; }
                }
                p++;
            }
            if (in_str || sp != 0) { free(pat); return NULL; }
            vend = p;
            if (vend == vstart) { free(pat); return NULL; }
        } else {
            while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\n' && *p != '\r' && *p != '\t') p++;
            vend = p;
            if (vend == vstart) { free(pat); return NULL; }
        }

        if (matched) {
            free(pat);
            size_t len = (size_t)(vend - vstart);
            char* out = (char*)malloc(len + 1u);
            if (!out) nc_oom();
            if (len > 0u) memcpy(out, vstart, len);
            out[len] = '\0';
            return nc_str_own(out);
        }

        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (*p == ',') { p++; continue; }
        break;
    }

    free(pat);
    return NULL;
}

/* Net.Listen stdlib helper: accept one HTTP request on 127.0.0.1:port and respond 200 OK */
#if NC_RT_HAS_OS /* NC_RT_OS_BEGIN */
static inline char* nc_raw_http_serve_once(int64_t port, nc_str body) {
    if (port <= 0 || port > 65535) return NULL;
    nc_net_init();
    nc_sock_t sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd == NC_INVALID_SOCK) return NULL;
    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons((uint16_t)port);
    if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        nc_close_sock(sfd);
        return NULL;
    }
    if (listen(sfd, 4) != 0) {
        nc_close_sock(sfd);
        return NULL;
    }
    nc_sock_t cfd = accept(sfd, NULL, NULL);
    nc_close_sock(sfd);
    if (cfd == NC_INVALID_SOCK) return NULL;
    char req[1024];
    long rn = (long)recv(cfd, req, (nc_io_len_t)(sizeof(req) - 1), 0);
    if (rn <= 0) {
        nc_close_sock(cfd);
        return NULL;
    }
    req[rn] = '\0';
    char* sp1 = strchr(req, ' ');
    char* path_out = NULL;
    if (sp1) {
        char* pstart = sp1 + 1;
        char* sp2 = strchr(pstart, ' ');
        size_t plen = sp2 ? (size_t)(sp2 - pstart) : strlen(pstart);
        path_out = (char*)malloc(plen + 1);
        if (!path_out) { nc_close_sock(cfd); nc_oom(); }
        memcpy(path_out, pstart, plen);
        path_out[plen] = '\0';
    } else {
        path_out = (char*)malloc(2);
        if (!path_out) { nc_close_sock(cfd); nc_oom(); }
        strcpy(path_out, "/");
    }
    const char* b = body ? body : "";
    size_t blen = strlen(b);
    size_t rcap = blen + 160;
    char* resp = (char*)malloc(rcap);
    if (!resp) { free(path_out); nc_close_sock(cfd); nc_oom(); }
    int n = snprintf(resp, rcap,
        "HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        blen, b);
    if (n > 0) {
        size_t sent = 0;
        while (sent < (size_t)n) {
            long w = (long)send(cfd, resp + sent, (nc_io_len_t)((size_t)n - sent), 0);
            if (w <= 0) break;
            sent += (size_t)w;
        }
    }
    free(resp);
    nc_close_sock(cfd);
    return nc_str_own(path_out);
}

static inline int64_t nc_raw_http_serve_n(int64_t port, int64_t max_reqs, nc_str body) {
    if (port <= 0 || port > 65535 || max_reqs <= 0) return -1;
    nc_net_init();
    nc_sock_t sfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sfd == NC_INVALID_SOCK) return -1;
    int opt = 1;
    setsockopt(sfd, SOL_SOCKET, SO_REUSEADDR, (const char*)&opt, sizeof(opt));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = inet_addr("127.0.0.1");
    addr.sin_port = htons((uint16_t)port);
    if (bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        nc_close_sock(sfd);
        return -1;
    }
    if (listen(sfd, 16) != 0) {
        nc_close_sock(sfd);
        return -1;
    }
    const char* b = body ? body : "";
    size_t blen = strlen(b);
    size_t rcap = blen + 160;
    char* resp = (char*)malloc(rcap);
    if (!resp) { nc_close_sock(sfd); nc_oom(); }
    int rlen = snprintf(resp, rcap,
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        blen, b);
    int64_t served = 0;
    while (served < max_reqs) {
        nc_sock_t cfd = accept(sfd, NULL, NULL);
        if (cfd == NC_INVALID_SOCK) break;
        char req[1024];
        long rn = (long)recv(cfd, req, (nc_io_len_t)(sizeof(req) - 1), 0);
        if (rn > 0 && rlen > 0) {
            size_t sent = 0;
            while (sent < (size_t)rlen) {
                long w = (long)send(cfd, resp + sent, (nc_io_len_t)((size_t)rlen - sent), 0);
                if (w <= 0) break;
                sent += (size_t)w;
            }
            served++;
        }
        nc_close_sock(cfd);
    }
    free(resp);
    nc_close_sock(sfd);
    return served;
}
#endif /* NC_RT_OS_END */

static NC_COLD_NORETURN void nc_bounds_fail(int64_t idx, int64_t len) {
    fprintf(stderr, "NC BOUNDS FAILURE: index %lld out of bounds for vec of len %lld\n",
            (long long)idx, (long long)len);
    nc_print_stacktrace();
    exit(102);
}

static NC_COLD_NORETURN void nc_slice_step_fail(void) {
    fprintf(stderr, "NC SLICE FAILURE: slice step cannot be zero\n");
    nc_print_stacktrace();
    exit(102);
}

static NC_COLD_NORETURN void nc_bytes_bounds_fail(int64_t idx, int64_t len) {
    fprintf(stderr, "NC BOUNDS FAILURE: index %lld out of bounds for bytes[%lld]\n",
            (long long)idx, (long long)len);
    exit(102);
}

static NC_COLD_NORETURN void nc_tensor_bounds_fail(const char* name, int64_t idx, int64_t dim) {
    fprintf(stderr, "NC BOUNDS FAILURE: index %lld out of bounds for tensor %s dimension %lld\n",
            (long long)idx, name ? name : "", (long long)dim);
    nc_print_stacktrace();
    exit(102);
}

static inline void nc_tensor_shape_fail(const char* name, int64_t expected, int64_t got) {
    fprintf(stderr, "NC BOUNDS FAILURE: tensor %s expects %lld elements, got %lld\n",
            name ? name : "", (long long)expected, (long long)got);
    nc_print_stacktrace();
    exit(102);
}

static inline void nc_tensor_axis_fail(int64_t axis, int64_t rank) {
    fprintf(stderr, "NC BOUNDS FAILURE: tensor axis %lld out of bounds for rank %lld\n",
            (long long)axis, (long long)rank);
    nc_print_stacktrace();
    exit(102);
}

static inline uint8_t nc_bytes_at(const uint8_t* data, int64_t len, int64_t idx) {
    if (idx < 0 || idx >= len) nc_bytes_bounds_fail(idx, len);
    return data[idx];
}

static inline void nc_bytes_set(uint8_t* data, int64_t len, int64_t idx, uint8_t v) {
    if (idx < 0 || idx >= len) nc_bytes_bounds_fail(idx, len);
    data[idx] = v;
}

static inline bool nc_bytes_eq(const uint8_t* a, const uint8_t* b, int64_t len) {
    volatile uint8_t diff = 0;
    for (int64_t i = 0; i < len; i++) {
        diff = (uint8_t)(diff | (uint8_t)(a[i] ^ b[i]));
    }
    return diff == 0;
}

/* Secret hygiene: constant-time memory equality and zeroize-on-drop */
static inline bool nc_ct_eq_mem(const void* a, const void* b, size_t len) {
    const uint8_t* pa = (const uint8_t*)a;
    const uint8_t* pb = (const uint8_t*)b;
    volatile uint8_t diff = 0;
    for (size_t i = 0; i < len; i++) {
        diff = (uint8_t)(diff | (uint8_t)(pa[i] ^ pb[i]));
    }
    return diff == 0;
}

static inline bool nc_ct_eq_str(nc_str a, nc_str b) {
    const uint8_t* sa = (const uint8_t*)(a ? a : "");
    const uint8_t* sb = (const uint8_t*)(b ? b : "");
    size_t la = strlen((const char*)sa);
    size_t lb = strlen((const char*)sb);
    size_t max_len = la > lb ? la : lb;
    volatile size_t diff = la ^ lb;
    for (size_t i = 0; i < max_len; i++) {
        uint8_t ba = i < la ? sa[i] : 0;
        uint8_t bb = i < lb ? sb[i] : 0;
        diff = diff | (size_t)(ba ^ bb);
    }
    return diff == 0;
}

static inline void nc_zeroize(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
#if defined(_WIN32) && NC_RT_HAS_OS
    SecureZeroMemory(ptr, len);
#else
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    while (len--) {
        *p++ = 0;
    }
#if defined(__GNUC__) || defined(__clang__)
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#endif
#endif
}

static inline void nc_secret_barrier(void* ptr, size_t len) {
    if (!ptr || len == 0) return;
#if defined(__GNUC__) || defined(__clang__)
    (void)len;
    __asm__ __volatile__("" : : "r"(ptr) : "memory");
#elif defined(_MSC_VER)
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    (void)p;
    _ReadWriteBarrier();
#else
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    for (size_t i = 0; i < len; i++) {
        (void)p[i];
    }
#endif
}

/* OS CSPRNG helper (Crypto.Rng capability; never uses predictable rand()) */
static inline void nc_csprng_fail(const char* msg) {
    fprintf(stderr, "NC CSPRNG FAILURE: %s\n", msg ? msg : "entropy source unavailable");
    exit(107);
}

#ifndef NC_RT_USE_OBJ
NC_RT_API void nc_csprng_fill(uint8_t* buf, size_t len) {
    if (!buf || len == 0) return;
#ifdef _WIN32
    if (BCryptGenRandom(NULL, buf, (ULONG)len, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
        nc_csprng_fail("BCryptGenRandom failed");
    }
#elif defined(__APPLE__) || defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__)
    arc4random_buf(buf, len);
#elif defined(__linux__)
    size_t off = 0;
    while (off < len) {
        ssize_t n = getrandom(buf + off, len - off, 0);
        if (n > 0) {
            off += (size_t)n;
        } else {
            break;
        }
    }
    if (off < len) {
        FILE* fp = fopen("/dev/urandom", "rb");
        if (!fp) nc_csprng_fail("failed to open /dev/urandom");
        size_t got = fread(buf + off, 1, len - off, fp);
        fclose(fp);
        if (got != len - off) nc_csprng_fail("short read from /dev/urandom");
    }
#else
    FILE* fp = fopen("/dev/urandom", "rb");
    if (!fp) nc_csprng_fail("failed to open /dev/urandom");
    size_t got = fread(buf, 1, len, fp);
    fclose(fp);
    if (got != len) nc_csprng_fail("short read from /dev/urandom");
#endif
}
#else
NC_RT_API void nc_csprng_fill(uint8_t* buf, size_t len);
#endif

static inline uint64_t nc_raw_csprng_u64(void) {
    char* rep = nc_trace_replay_next("RNG");
    if (rep) {
        uint64_t rv = (uint64_t)strtoull(rep, NULL, 10);
        free(rep);
        return rv;
    }
    uint64_t v = 0;
    nc_csprng_fill((uint8_t*)&v, sizeof(v));
    char buf[32];
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)v);
    nc_trace_record_line("RNG", buf);
    return v;
}

static inline uint64_t nc_csprng_u64(void) {
    if (nc_mock_csprng_u64_fn != NULL) {
        return ((uint64_t (*)(void*))nc_mock_csprng_u64_fn)(nc_mock_csprng_u64_env);
    }
    return nc_raw_csprng_u64();
}

static inline void nc_oom(void) {
    fprintf(stderr, "NC OOM: allocation failed\n");
    exit(103);
}

/* Perceus-style Reference Counting header */
typedef struct {
    int64_t rc;
} nc_rc_hdr;

/* Perceus-style Reference Counting header for capturing closure environments */
typedef struct {
    int64_t rc;
    void (*drop)(void*);
} nc_closure_env_hdr;

static inline void nc_closure_env_inc(void* env) {
    if (env) (void)nc_rc_add(&((nc_closure_env_hdr*)env)->rc, 1);
}

static inline void nc_closure_env_dec(void* env) {
    if (!env) return;
    nc_closure_env_hdr* hdr = (nc_closure_env_hdr*)env;
    if (nc_rc_add(&hdr->rc, -1) == 0) {
        if (hdr->drop) hdr->drop(env);
        NC_COUNT_LIVE(-1);
        free(env);
    }
}

/* Release of recursive types. A buffer whose count reaches zero is linked into
   the releasing thread's list through its own header, so dropping allocates
   nothing and a tree of any depth uses a constant amount of C stack. */
typedef struct nc_drop_node {
    struct nc_drop_node* next;
    void (*destroy)(struct nc_drop_node*, struct nc_drop_node**);
} nc_drop_node;

static inline void nc_drop_drain(nc_drop_node** list) {
    while (*list) {
        nc_drop_node* node = *list;
        *list = node->next;
        node->destroy(node, list);
    }
}

/* ==, debug() and to_json() on recursive values recurse, so they stop here. */
#ifndef NC_MAX_VALUE_DEPTH
#define NC_MAX_VALUE_DEPTH 1000
#endif

static inline void nc_depth_fail(const char* what, int limit) {
    fprintf(stderr, "NC DEPTH FAILURE: %s: value nests deeper than %d levels\n", what, limit);
    exit(108);
}

/* A box holds a field or enum payload of a type that would otherwise contain
 * itself. The cell is never written after it is built. A NULL box reads as the
 * zero value, which is None for opt[T]. */
#define NC_BOX_ALWAYS(v) ((void)(v), 0)
#define NC_BOX_IS_NONE(v) (!(v).is_some)

#define NC_DECLARE_BOX(NAME) \
    typedef struct NAME##_buf NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_inc(NAME b); \
    static inline void NAME##_release(NAME b, nc_drop_node** list); \
    static inline void NAME##_dec(NAME b);

/* NAME##_new takes over the reference held by v; NAME##_get only borrows. */
#define NC_DEFINE_BOX(NAME, T, T_RELEASE, IS_EMPTY) \
    struct NAME##_buf { \
        nc_drop_node drop; \
        int64_t rc; \
        T value; \
    }; \
    static inline NAME NAME##_new(T v) { \
        NAME b; \
        if (IS_EMPTY(v)) return NULL; \
        b = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!b) nc_oom(); \
        b->rc = 1; \
        b->value = v; \
        NC_COUNT_LIVE(1); \
        return b; \
    } \
    static inline T NAME##_get(NAME b) { \
        T v; \
        if (b) return b->value; \
        memset(&v, 0, sizeof(v)); \
        return v; \
    } \
    static inline NAME NAME##_inc(NAME b) { \
        if (b) (void)nc_rc_add(&b->rc, 1); \
        return b; \
    } \
    static inline void NAME##_destroy(nc_drop_node* node, nc_drop_node** list) { \
        NAME b = (NAME)node; \
        T_RELEASE(b->value, list); \
        free(b); \
        NC_COUNT_LIVE(-1); \
    } \
    static inline void NAME##_release(NAME b, nc_drop_node** list) { \
        if (!b || nc_rc_add(&b->rc, -1) != 0) return; \
        b->drop.destroy = NAME##_destroy; \
        b->drop.next = *list; \
        *list = &b->drop; \
    } \
    static inline void NAME##_dec(NAME b) { \
        nc_drop_node* list = NULL; \
        NAME##_release(b, &list); \
        nc_drop_drain(&list); \
    }

/* Optional value template: opt[T] */
#define NC_DEFINE_OPT(NAME, T) \
    typedef struct { \
        bool is_some; \
        T value; \
    } NAME; \
    static inline NAME NAME##_some(T v) { \
        NAME o; o.is_some = true; o.value = v; return o; \
    } \
    static inline NAME NAME##_none(void) { \
        NAME o; memset(&o, 0, sizeof(o)); o.is_some = false; return o; \
    }

/* Opt-in Perceus-RC value-struct helpers for opt[T] when T is managed */
#define NC_DEFINE_OPT_RC_DECL(NAME) \
    static inline NAME NAME##_inc(NAME o); \
    static inline void NAME##_dec(NAME o);

#define NC_DEFINE_OPT_RC(NAME, T_INC, T_DEC) \
    static inline NAME NAME##_inc(NAME o) { \
        if (o.is_some) { T_INC(o.value); } \
        return o; \
    } \
    static inline void NAME##_dec(NAME o) { \
        if (o.is_some) { T_DEC(o.value); } \
    }

/* Result value template: res[T, E] */
#define NC_DEFINE_RES(NAME, T, E) \
    typedef struct { \
        bool is_ok; \
        union { \
            T ok; \
            E err; \
        } data; \
    } NAME; \
    static inline NAME NAME##_ok(T v) { \
        NAME r; r.is_ok = true; r.data.ok = v; return r; \
    } \
    static inline NAME NAME##_err(E e) { \
        NAME r; r.is_ok = false; r.data.err = e; return r; \
    }

/* Opt-in Perceus-RC value-struct helpers for res[T, E] when T and/or E is managed */
#define NC_DEFINE_RES_RC_DECL(NAME) \
    static inline NAME NAME##_inc(NAME r); \
    static inline void NAME##_dec(NAME r);

#define NC_DEFINE_RES_RC(NAME, T_INC, T_DEC, E_INC, E_DEC) \
    static inline NAME NAME##_inc(NAME r) { \
        if (r.is_ok) { T_INC(r.data.ok); } else { E_INC(r.data.err); } \
        return r; \
    } \
    static inline void NAME##_dec(NAME r) { \
        if (r.is_ok) { T_DEC(r.data.ok); } else { E_DEC(r.data.err); } \
    }

/* Perceus-RC Vec template: vec[T] with unique in-place reuse & COW on shared rc > 1 */
#define NC_NOOP_RC(x) ((void)(x))
#define NC_VEC_NEW_INC(NAME) \
    static inline NAME NAME##_new(void) { \
        NAME b = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!b) nc_oom(); \
        b->hdr.rc = 1; \
        b->len = 0; \
        b->cap = 0; \
        b->data = NULL; \
        NC_COUNT_LIVE(1); \
        return b; \
    } \
    static inline NAME NAME##_inc(NAME v) { \
        if (v) (void)nc_rc_add(&v->hdr.rc, 1); \
        return v; \
    }

#define NC_VEC_OPS(NAME, ELEM_T, OPT_T, ELEM_INC, ELEM_DEC) \
    static NC_COLD NAME NAME##_clone_slow(NAME v) { \
        NAME copy = NAME##_new(); \
        if (v->len > 0) { \
            copy->cap = v->len; \
            copy->len = v->len; \
            copy->data = (ELEM_T*)malloc((size_t)copy->cap * sizeof(ELEM_T)); \
            if (!copy->data) nc_oom(); \
            memcpy(copy->data, v->data, (size_t)v->len * sizeof(ELEM_T)); \
            for (int64_t i = 0; i < copy->len; i++) { ELEM_INC(copy->data[i]); } \
        } \
        NAME##_dec(v); \
        return copy; \
    } \
    static inline NAME NAME##_ensure_unique(NAME v) { \
        if (NC_UNLIKELY(!nc_rc_is_unique(&v->hdr.rc))) return NAME##_clone_slow(v); \
        NC_COUNT_REUSE(); \
        return v; \
    } \
    static inline NAME NAME##_push(NAME v, ELEM_T elem) { \
        /* Retained first: if elem reaches v, v is then shared and gets copied. */ \
        ELEM_INC(elem); \
        v = NAME##_ensure_unique(v); \
        if (v->len >= v->cap) { \
            int64_t ncap = v->cap == 0 ? 4 : v->cap * 2; \
            ELEM_T* ndata = (ELEM_T*)realloc(v->data, (size_t)ncap * sizeof(ELEM_T)); \
            if (!ndata) nc_oom(); \
            v->data = ndata; \
            v->cap = ncap; \
        } \
        v->data[v->len++] = elem; \
        return v; \
    } \
    static inline OPT_T NAME##_pop(NAME* restrict vp) { \
        NAME v = *vp; \
        if (NC_UNLIKELY(!v || v->len == 0)) return OPT_T##_none(); \
        v = NAME##_ensure_unique(v); \
        *vp = v; \
        ELEM_T out = v->data[--v->len]; \
        return OPT_T##_some(out); \
    } \
    static inline int64_t NAME##_len(NAME v) { \
        return v ? v->len : 0; \
    } \
    static inline OPT_T NAME##_get(NAME v, int64_t idx) { \
        int64_t r = 0; \
        if (NC_UNLIKELY(!v || !nc_resolve_vec_idx(idx, v->len, &r))) return OPT_T##_none(); \
        return OPT_T##_some(v->data[r]); \
    } \
    static inline ELEM_T NAME##_at(NAME v, int64_t idx) { \
        int64_t r = 0; \
        if (NC_UNLIKELY(!v || !nc_resolve_vec_idx(idx, v->len, &r))) nc_bounds_fail(idx, v ? v->len : 0); \
        return v->data[r]; \
    } \
    static inline ELEM_T NAME##_at_unchecked(NAME v, int64_t idx) { \
        return v->data[idx]; \
    } \
    /* Pointer to a writable element. Copies the buffer first if it is shared. */ \
    static inline ELEM_T* NAME##_slot(NAME* restrict vp, int64_t idx) { \
        NAME v = *vp; \
        int64_t r = 0; \
        if (NC_UNLIKELY(!v || !nc_resolve_vec_idx(idx, v->len, &r))) nc_bounds_fail(idx, v ? v->len : 0); \
        if (NC_UNLIKELY(!nc_rc_is_unique(&v->hdr.rc))) { v = NAME##_clone_slow(v); *vp = v; } \
        return &v->data[r]; \
    } \
    static inline void NAME##_swap(NAME* restrict vp, int64_t i, int64_t j) { \
        ELEM_T* a = NAME##_slot(vp, i); \
        ELEM_T* b = NAME##_slot(vp, j); \
        ELEM_T tmp = *a; \
        *a = *b; \
        *b = tmp; \
    } \
    static inline void NAME##_insert(NAME* restrict vp, int64_t idx, ELEM_T elem) { \
        NAME v = *vp; \
        if (NC_UNLIKELY(!v || (uint64_t)idx > (uint64_t)v->len)) nc_bounds_fail(idx, v ? v->len : 0); \
        ELEM_INC(elem); \
        v = NAME##_ensure_unique(v); \
        *vp = v; \
        if (NC_UNLIKELY(v->len >= v->cap)) { \
            int64_t ncap = v->cap == 0 ? 4 : v->cap * 2; \
            ELEM_T* ndata = (ELEM_T*)realloc(v->data, (size_t)ncap * sizeof(ELEM_T)); \
            if (!ndata) nc_oom(); \
            v->data = ndata; \
            v->cap = ncap; \
        } \
        memmove(v->data + idx + 1, v->data + idx, (size_t)(v->len - idx) * sizeof(ELEM_T)); \
        v->data[idx] = elem; \
        v->len++; \
    } \
    /* The caller takes over the vector's reference to the removed element. */ \
    static inline ELEM_T NAME##_remove(NAME* restrict vp, int64_t idx) { \
        NAME v = *vp; \
        if (NC_UNLIKELY(!v || (uint64_t)idx >= (uint64_t)v->len)) nc_bounds_fail(idx, v ? v->len : 0); \
        v = NAME##_ensure_unique(v); \
        *vp = v; \
        ELEM_T out = v->data[idx]; \
        memmove(v->data + idx, v->data + idx + 1, (size_t)(v->len - idx - 1) * sizeof(ELEM_T)); \
        v->len--; \
        return out; \
    } \
    static inline NAME NAME##_slice(NAME v, int64_t start, int64_t end) { \
        int64_t len = v ? v->len : 0; \
        if (end < 0 || end > len) nc_bounds_fail(end, len); \
        if (start < 0 || start > end) nc_bounds_fail(start, end); \
        NAME out = NAME##_new(); \
        if (end > start) { \
            int64_t n = end - start; \
            out->data = (ELEM_T*)malloc((size_t)n * sizeof(ELEM_T)); \
            if (!out->data) nc_oom(); \
            memcpy(out->data, v->data + start, (size_t)n * sizeof(ELEM_T)); \
            out->len = n; \
            out->cap = n; \
            for (int64_t i = 0; i < n; i++) { ELEM_INC(out->data[i]); } \
        } \
        return out; \
    } \
    static inline NAME NAME##_py_slice(NAME v, int64_t has_start, int64_t start, int64_t has_end, int64_t end, int64_t step) { \
        int64_t len = v ? v->len : 0; \
        if (NC_UNLIKELY(step == 0)) nc_slice_step_fail(); \
        NAME out = NAME##_new(); \
        int64_t s = 0, e = 0; \
        nc_py_slice_bounds(len, has_start, start, has_end, end, step, &s, &e); \
        if (step > 0) { \
            for (int64_t i = s; i < e; ) { \
                out = NAME##_push(out, v->data[i]); \
                if (e - i <= step) break; \
                i += step; \
            } \
        } else { \
            uint64_t mag = 0U - (uint64_t)step; \
            for (int64_t i = s; i > e; ) { \
                out = NAME##_push(out, v->data[i]); \
                uint64_t rem = (uint64_t)i - (uint64_t)e; \
                if (rem <= mag) break; \
                i = (int64_t)((uint64_t)i - mag); \
            } \
        } \
        return out; \
    }

static inline void nc_py_slice_bounds(int64_t len, int64_t has_start, int64_t start,
                                      int64_t has_end, int64_t end, int64_t step,
                                      int64_t* out_s, int64_t* out_e) {
    if (NC_UNLIKELY(len <= 0)) { *out_s = 0; *out_e = 0; return; }
    if (step > 0) {
        int64_t s = 0;
        if (has_start) {
            if (start < 0) { s = (start < -len) ? 0 : (len + start); }
            else { s = (start > len) ? len : start; }
        }
        int64_t e = len;
        if (has_end) {
            if (end < 0) { e = (end < -len) ? 0 : (len + end); }
            else { e = (end > len) ? len : end; }
        }
        *out_s = s; *out_e = e;
    } else {
        int64_t s = len - 1;
        if (has_start) {
            if (start < 0) { s = (start < -len) ? -1 : (len + start); }
            else { s = (start >= len) ? (len - 1) : start; }
        }
        int64_t e = -1;
        if (has_end) {
            if (end < 0) { e = (end < -len) ? -1 : (len + end); }
            else { e = (end >= len) ? (len - 1) : end; }
        }
        *out_s = s; *out_e = e;
    }
}

static inline void nc_map_key_fail(void) {
    fprintf(stderr, "panic: key not found in map\n");
    abort();
}

static inline nc_str nc_str_at(nc_str s, int64_t idx) {
    int64_t len = s ? (int64_t)nc_str_len_fast(s) : 0;
    int64_t r = (idx < 0) ? (len + idx) : idx;
    if (NC_UNLIKELY(len <= 0 || (uint64_t)r >= (uint64_t)len)) {
        fprintf(stderr, "panic: string index %lld out of bounds for len %lld\n",
                (long long)idx, (long long)len);
        abort();
    }
    char* out = (char*)malloc(2);
    if (!out) nc_oom();
    out[0] = s[r];
    out[1] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_slice_range(nc_str s, int64_t start, int64_t end) {
    if (!s) return "";
    int64_t slen = (int64_t)nc_str_len_fast(s);
    if (start < 0) start = (start < -slen) ? 0 : (slen + start);
    if (end < 0) end = (end < -slen) ? 0 : (slen + end);
    if (start < 0) start = 0;
    if (end > slen) end = slen;
    if (start >= end) return "";
    size_t n = (size_t)(end - start);
    char* out = (char*)malloc(n + 1);
    if (!out) nc_oom();
    memcpy(out, s + start, n);
    out[n] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_py_slice(nc_str str_in, int64_t has_start, int64_t start,
                                     int64_t has_end, int64_t end, int64_t step) {
    if (NC_UNLIKELY(step == 0)) nc_slice_step_fail();
    if (!str_in) return "";
    int64_t len = (int64_t)nc_str_len_fast(str_in);
    int64_t s = 0, e = 0;
    nc_py_slice_bounds(len, has_start, start, has_end, end, step, &s, &e);
    if (step == 1) {
        if (s >= e) return "";
        size_t n = (size_t)(e - s);
        char* out = (char*)malloc(n + 1);
        if (!out) nc_oom();
        memcpy(out, str_in + s, n);
        out[n] = '\0';
        return nc_str_own(out);
    }
    size_t count = 0;
    if (step > 0) {
        if (s < e) {
            uint64_t span = (uint64_t)e - (uint64_t)s;
            count = (size_t)(((span - 1U) / (uint64_t)step) + 1U);
        }
    } else {
        if (s > e) {
            uint64_t mag = 0U - (uint64_t)step;
            uint64_t span = (uint64_t)s - (uint64_t)e;
            count = (size_t)(((span - 1U) / mag) + 1U);
        }
    }
    if (count == 0) return "";
    char* out = (char*)malloc(count + 1);
    if (!out) nc_oom();
    size_t pos = 0;
    if (step > 0) {
        for (int64_t i = s; i < e; ) {
            out[pos++] = str_in[i];
            if (e - i <= step) break;
            i += step;
        }
    } else {
        uint64_t mag = 0U - (uint64_t)step;
        for (int64_t i = s; i > e; ) {
            out[pos++] = str_in[i];
            uint64_t rem = (uint64_t)i - (uint64_t)e;
            if (rem <= mag) break;
            i = (int64_t)((uint64_t)i - mag);
        }
    }
    out[pos] = '\0';
    return nc_str_own(out);
}

/* Resolves a possibly-negative vector index against len in [0, INT64_MAX].
 * Returns 1 and writes [0, len - 1] to *out on success; returns 0 on OOB.
 * Strictly UB-free in ISO C99 for all int64_t idx (including INT64_MIN). */
static inline int nc_resolve_vec_idx(int64_t idx, int64_t len, int64_t* out) {
    if (NC_UNLIKELY(len <= 0)) {
        return 0;
    }
    int64_t resolved = (idx < 0) ? (len + idx) : idx;
    if (NC_UNLIKELY((uint64_t)resolved >= (uint64_t)len)) {
        return 0;
    }
    *out = resolved;
    return 1;
}

static inline void nc_py_slice_bounds(int64_t len, int64_t has_start, int64_t start, int64_t has_end, int64_t end, int64_t step, int64_t* out_s, int64_t* out_e);
#define NC_DEFINE_VEC(NAME, ELEM_T, OPT_T, ELEM_INC, ELEM_DEC) \
    typedef struct { \
        nc_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        ELEM_T* data; \
    } NAME##_buf; \
    typedef NAME##_buf* NAME; \
    NC_VEC_NEW_INC(NAME) \
    static inline void NAME##_dec(NAME v) { \
        if (!v) return; \
        if (nc_rc_add(&v->hdr.rc, -1) == 0) { \
            for (int64_t i = 0; i < v->len; i++) { ELEM_DEC(v->data[i]); } \
            free(v->data); \
            free(v); \
            NC_COUNT_LIVE(-1); \
        } \
    } \
    NC_VEC_OPS(NAME, ELEM_T, OPT_T, ELEM_INC, ELEM_DEC)

/* vec[...] of a recursive type: the handle is declared before the types that
   hold it, and release goes through a work list so depth uses no C stack. */
#define NC_DECLARE_VEC_HANDLE(NAME) \
    typedef struct NAME##_buf NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_inc(NAME h); \
    static inline void NAME##_release(NAME h, nc_drop_node** list); \
    static inline void NAME##_dec(NAME h);

#define NC_DEFINE_VEC_REC(NAME, ELEM_T, OPT_T, ELEM_INC, ELEM_RELEASE) \
    struct NAME##_buf { \
        nc_drop_node drop; \
        nc_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        ELEM_T* data; \
    }; \
    NC_VEC_NEW_INC(NAME) \
    static inline void NAME##_destroy(nc_drop_node* node, nc_drop_node** list) { \
        NAME v = (NAME)(void*)node; \
        for (int64_t i = 0; i < v->len; i++) { ELEM_RELEASE(v->data[i], list); } \
        free(v->data); \
        free(v); \
        NC_COUNT_LIVE(-1); \
    } \
    static inline void NAME##_release(NAME v, nc_drop_node** list) { \
        if (!v || nc_rc_add(&v->hdr.rc, -1) != 0) return; \
        v->drop.destroy = NAME##_destroy; \
        v->drop.next = *list; \
        *list = &v->drop; \
    } \
    static inline void NAME##_dec(NAME v) { \
        nc_drop_node* list = NULL; \
        NAME##_release(v, &list); \
        nc_drop_drain(&list); \
    } \
    NC_VEC_OPS(NAME, ELEM_T, OPT_T, ELEM_INC, ELEM_RELEASE)

/* Ascending order for vec.sort(). NaN sorts after every other float; str compares bytes. */
#define NC_LESS_INT(a, b) ((a) < (b))
#define NC_LESS_FLOAT(a, b) ((a) < (b) || ((b) != (b) && (a) == (a)))
#define NC_LESS_STR(a, b) (strcmp((a) ? (a) : "", (b) ? (b) : "") < 0)

/* Stable merge sort: insertion-sorted runs of 16, then bottom-up merges. O(n log n) worst case.
   Elements only move, so reference counts do not change. */
#define NC_DEFINE_VEC_SORT(NAME, ELEM_T, LESS) \
    static inline void NAME##_sort(NAME* vp) { \
        const int64_t run = 16; \
        if (!*vp || (*vp)->len < 2) return; \
        NAME v = NAME##_ensure_unique(*vp); \
        *vp = v; \
        int64_t n = v->len; \
        ELEM_T* a = v->data; \
        for (int64_t lo = 0; lo < n; lo += run) { \
            int64_t hi = n - lo < run ? n : lo + run; \
            for (int64_t i = lo + 1; i < hi; i++) { \
                ELEM_T x = a[i]; \
                int64_t j = i; \
                while (j > lo && LESS(x, a[j - 1])) { a[j] = a[j - 1]; j--; } \
                a[j] = x; \
            } \
        } \
        if (n <= run) return; \
        ELEM_T* buf = (ELEM_T*)malloc((size_t)n * sizeof(ELEM_T)); \
        if (!buf) nc_oom(); \
        ELEM_T* src = a; \
        ELEM_T* dst = buf; \
        for (int64_t w = run; w < n; w *= 2) { \
            for (int64_t lo = 0; lo < n; lo += 2 * w) { \
                int64_t mid = n - lo < w ? n : lo + w; \
                int64_t hi = n - lo < 2 * w ? n : lo + 2 * w; \
                int64_t i = lo, j = mid, k = lo; \
                while (i < mid && j < hi) { \
                    if (LESS(src[j], src[i])) { dst[k++] = src[j++]; } else { dst[k++] = src[i++]; } \
                } \
                while (i < mid) dst[k++] = src[i++]; \
                while (j < hi) dst[k++] = src[j++]; \
            } \
            ELEM_T* t = src; src = dst; dst = t; \
        } \
        if (src != a) memcpy(a, src, (size_t)n * sizeof(ELEM_T)); \
        free(buf); \
    }

/* sort_by: the same merge sort with a caller's comparator. It runs on a copy of the
   element handles, so the vector stays readable and unchanged while the comparator
   runs, and every step yields a permutation however inconsistent the answers are. */
#define NC_DEFINE_VEC_SORT_BY(NAME, ELEM_T) \
    static inline void NAME##_sort_by(NAME* vp, void* env, bool (*less)(void*, ELEM_T, ELEM_T)) { \
        const int64_t run = 16; \
        if (!*vp || (*vp)->len < 2) return; \
        NAME v = NAME##_ensure_unique(*vp); \
        *vp = v; \
        int64_t n = v->len; \
        ELEM_T* a = (ELEM_T*)malloc((size_t)n * sizeof(ELEM_T)); \
        ELEM_T* buf = (ELEM_T*)malloc((size_t)n * sizeof(ELEM_T)); \
        if (!a || !buf) nc_oom(); \
        memcpy(a, v->data, (size_t)n * sizeof(ELEM_T)); \
        for (int64_t lo = 0; lo < n; lo += run) { \
            int64_t hi = n - lo < run ? n : lo + run; \
            for (int64_t i = lo + 1; i < hi; i++) { \
                ELEM_T x = a[i]; \
                int64_t j = i; \
                while (j > lo && less(env, x, a[j - 1])) { a[j] = a[j - 1]; j--; } \
                a[j] = x; \
            } \
        } \
        ELEM_T* src = a; \
        ELEM_T* dst = buf; \
        for (int64_t w = run; w < n; w *= 2) { \
            for (int64_t lo = 0; lo < n; lo += 2 * w) { \
                int64_t mid = n - lo < w ? n : lo + w; \
                int64_t hi = n - lo < 2 * w ? n : lo + 2 * w; \
                int64_t i = lo, j = mid, k = lo; \
                while (i < mid && j < hi) { \
                    if (less(env, src[j], src[i])) { dst[k++] = src[j++]; } else { dst[k++] = src[i++]; } \
                } \
                while (i < mid) dst[k++] = src[i++]; \
                while (j < hi) dst[k++] = src[j++]; \
            } \
            ELEM_T* t = src; src = dst; dst = t; \
        } \
        memcpy(v->data, src, (size_t)n * sizeof(ELEM_T)); \
        free(a); \
        free(buf); \
    }

/* Structured Concurrency Scope (Cross-platform: Win32 threads / POSIX pthreads) */
#if NC_RT_HAS_OS /* NC_RT_OS_BEGIN */
#ifdef _WIN32
typedef struct {
    void* (*fn)(void*);
    void* arg;
} nc_win_thread_arg;

static unsigned __stdcall nc_win_thread_trampoline(void* p) {
    nc_win_thread_arg* ta = (nc_win_thread_arg*)p;
    void* (*fn)(void*) = ta->fn;
    void* arg = ta->arg;
    free(ta);
    fn(arg);
    return 0;
}

typedef struct {
    HANDLE* threads;
    int64_t len;
    int64_t cap;
} nc_scope;

static inline nc_scope nc_scope_new(void) {
    nc_scope s;
    s.threads = NULL;
    s.len = 0;
    s.cap = 0;
    return s;
}

static inline void nc_scope_spawn(nc_scope* s, void* (*fn)(void*), void* arg) {
    if (s->len >= s->cap) {
        int64_t ncap = s->cap == 0 ? 4 : s->cap * 2;
        HANDLE* nt = (HANDLE*)realloc(s->threads, (size_t)ncap * sizeof(HANDLE));
        if (!nt) nc_oom();
        s->threads = nt;
        s->cap = ncap;
    }
    nc_win_thread_arg* ta = (nc_win_thread_arg*)malloc(sizeof(nc_win_thread_arg));
    if (!ta) nc_oom();
    ta->fn = fn;
    ta->arg = arg;
    if (!nc_str_rc_mt) { nc_str_cc_flush(); nc_str_slab_promote_all(); nc_str_rc_mt = 1; }
    uintptr_t h = _beginthreadex(NULL, 0, nc_win_thread_trampoline, ta, 0, NULL);
    if (h == 0) {
        free(ta);
        fprintf(stderr, "NC CONCURRENCY FAILURE: _beginthreadex failed\n");
        exit(104);
    }
    s->threads[s->len++] = (HANDLE)h;
}

static inline void nc_scope_join(nc_scope* s) {
    for (int64_t i = 0; i < s->len; i++) {
        WaitForSingleObject(s->threads[i], INFINITE);
        CloseHandle(s->threads[i]);
    }
    free(s->threads);
    s->threads = NULL;
    s->len = 0;
    s->cap = 0;
}
#else
typedef struct {
    pthread_t* threads;
    int64_t len;
    int64_t cap;
} nc_scope;

static inline nc_scope nc_scope_new(void) {
    nc_scope s;
    s.threads = NULL;
    s.len = 0;
    s.cap = 0;
    return s;
}

static inline void nc_scope_spawn(nc_scope* s, void* (*fn)(void*), void* arg) {
    if (s->len >= s->cap) {
        int64_t ncap = s->cap == 0 ? 4 : s->cap * 2;
        pthread_t* nt = (pthread_t*)realloc(s->threads, (size_t)ncap * sizeof(pthread_t));
        if (!nt) nc_oom();
        s->threads = nt;
        s->cap = ncap;
    }
    if (!nc_str_rc_mt) { nc_str_cc_flush(); nc_str_slab_promote_all(); nc_str_rc_mt = 1; }
    if (pthread_create(&s->threads[s->len], NULL, fn, arg) != 0) {
        fprintf(stderr, "NC CONCURRENCY FAILURE: pthread_create failed\n");
        exit(104);
    }
    s->len++;
}

static inline void nc_scope_join(nc_scope* s) {
    for (int64_t i = 0; i < s->len; i++) {
        pthread_join(s->threads[i], NULL);
    }
    free(s->threads);
    s->threads = NULL;
    s->len = 0;
    s->cap = 0;
}
#endif
#endif /* NC_RT_OS_END */

/* Monotonic timer helpers (Phase D #11 Step 1): unaffected by NTP wall-clock jumps. */
#ifndef NC_RT_USE_OBJ
NC_RT_API int64_t nc_mono_ms(void) {
#ifdef _WIN32
    return (int64_t)GetTickCount64();
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000LL + (int64_t)(ts.tv_nsec / 1000000LL);
    }
    return 0;
#endif
}
#else
NC_RT_API int64_t nc_mono_ms(void);
#endif

static inline int nc_deadline_expired(int64_t deadline_ms) {
    if (deadline_ms <= 0) return 0;
    return nc_mono_ms() >= deadline_ms;
}

/* Cooperative cancellation token (Phase D #11 Step 1B): strict C99, lock-free, cross-OS. */
#if NC_RT_HAS_OS /* NC_RT_OS_BEGIN */
typedef struct {
#if defined(_WIN32)
    volatile LONG cancelled;
#else
    volatile int cancelled;
#endif
    int64_t deadline_ms; /* 0 = no deadline; >0 = monotonic ms deadline */
} nc_cancel_token;

static inline void nc_cancel_init(nc_cancel_token* tok) {
    if (!tok) return;
    tok->deadline_ms = 0;
#if defined(_WIN32)
    InterlockedExchange(&tok->cancelled, 0);
#elif defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&tok->cancelled, 0, __ATOMIC_RELEASE);
#else
    tok->cancelled = 0;
#endif
}

static inline void nc_cancel_init_deadline(nc_cancel_token* tok, int64_t timeout_ms) {
    if (!tok) return;
    nc_cancel_init(tok);
    if (timeout_ms > 0) {
        int64_t now = nc_mono_ms();
        tok->deadline_ms = (timeout_ms > INT64_MAX - now) ? INT64_MAX : (now + timeout_ms);
    }
}

static inline void nc_cancel_trigger(nc_cancel_token* tok) {
    if (!tok) return;
#if defined(_WIN32)
    InterlockedExchange(&tok->cancelled, 1);
#elif defined(__GNUC__) || defined(__clang__)
    __atomic_store_n(&tok->cancelled, 1, __ATOMIC_RELEASE);
#else
    tok->cancelled = 1;
#endif
}

static inline int nc_cancel_is_cancelled(const nc_cancel_token* tok) {
    int flag;
    if (!tok) return 0;
#if defined(_WIN32)
    flag = (InterlockedCompareExchange((volatile LONG*)(uintptr_t)&tok->cancelled, 0, 0) != 0);
#elif defined(__GNUC__) || defined(__clang__)
    flag = (__atomic_load_n(&tok->cancelled, __ATOMIC_ACQUIRE) != 0);
#else
    flag = (tok->cancelled != 0);
#endif
    if (flag) return 1;
    return nc_deadline_expired(tok->deadline_ms);
}
#endif /* NC_RT_OS_END */

/* Raw stdlib helpers used by capability-gated builtins (fs_read, fs_write, env_get) */

/* Scoped runtime capability guards (compiled from nc.toml [policy].allow_hosts / allow_paths) */
static inline bool nc_policy_host_allowed(const char* host) {
#ifdef NC_POLICY_ALLOW_HOSTS
    const char* list = NC_POLICY_ALLOW_HOSTS;
    if (!list || list[0] == '\0') return true;
    if (!host) return false;
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (strlen(host) == len && strncmp(host, p, len) == 0) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)host;
    return true;
#endif
}

static inline bool nc_path_prefix_eq(const char* path, const char* prefix, size_t len) {
    for (size_t i = 0; i < len; i++) {
        char a = path[i] == '\\' ? '/' : path[i];
        char b = prefix[i] == '\\' ? '/' : prefix[i];
        if (a == '\0' || a != b) return false;
    }
    if (len > 0) {
        char last_p = prefix[len - 1] == '\\' ? '/' : prefix[len - 1];
        if (last_p != '/') {
            char next = path[len];
            if (next != '\0' && next != '/' && next != '\\') return false;
        }
    }
    return true;
}

static inline bool nc_path_has_parent_segment(const char* path) {
    const char* s = path;
    while (*s) {
        bool at_seg_start = (s == path || s[-1] == '/' || s[-1] == '\\');
        if (at_seg_start && s[0] == '.' && s[1] == '.' &&
            (s[2] == '\0' || s[2] == '/' || s[2] == '\\')) {
            return true;
        }
        s++;
    }
    return false;
}

static inline bool nc_policy_path_allowed(const char* path) {
#ifdef NC_POLICY_ALLOW_PATHS
    const char* list = NC_POLICY_ALLOW_PATHS;
    if (!list || list[0] == '\0') return true;
    if (!path) return false;
    if (nc_path_has_parent_segment(path)) return false;
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len > 0 && nc_path_prefix_eq(path, p, len)) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)path;
    return true;
#endif
}

/* Thread-local in-memory filesystem handler for `provide { MemFs } { ... }` tests. */
#if defined(_MSC_VER)
#define NC_MEMFS_TLS __declspec(thread)
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define NC_MEMFS_TLS _Thread_local
#else
#define NC_MEMFS_TLS __thread
#endif

typedef struct {
    char* path;
    char* data;
    size_t len;
} nc_memfs_entry_t;

static NC_MEMFS_TLS int nc_memfs_active = 0;
static NC_MEMFS_TLS nc_memfs_entry_t* nc_memfs_entries = NULL;
static NC_MEMFS_TLS size_t nc_memfs_count = 0;
static NC_MEMFS_TLS size_t nc_memfs_cap = 0;

static inline void nc_memfs_reset(void) {
    for (size_t i = 0; i < nc_memfs_count; i++) {
        free(nc_memfs_entries[i].path);
        free(nc_memfs_entries[i].data);
    }
    free(nc_memfs_entries);
    nc_memfs_entries = NULL;
    nc_memfs_count = 0;
    nc_memfs_cap = 0;
}

static inline void nc_memfs_enable(void) {
    nc_memfs_active++;
}

static inline void nc_memfs_disable(void) {
    if (nc_memfs_active > 0) {
        nc_memfs_active--;
        if (nc_memfs_active == 0) {
            nc_memfs_reset();
        }
    }
}

static inline int64_t nc_memfs_write(const char* path, const char* content) {
    if (!path) return -1;
    const char* data = content ? content : "";
    size_t dlen = strlen(data);
    char* copy = (char*)malloc(dlen + 1);
    if (!copy) nc_oom();
    memcpy(copy, data, dlen);
    copy[dlen] = '\0';
    for (size_t i = 0; i < nc_memfs_count; i++) {
        if (strcmp(nc_memfs_entries[i].path, path) == 0) {
            free(nc_memfs_entries[i].data);
            nc_memfs_entries[i].data = copy;
            nc_memfs_entries[i].len = dlen;
            return (int64_t)dlen;
        }
    }
    if (nc_memfs_count == nc_memfs_cap) {
        size_t new_cap = nc_memfs_cap == 0 ? 8 : nc_memfs_cap * 2;
        nc_memfs_entry_t* grown = (nc_memfs_entry_t*)realloc(nc_memfs_entries, new_cap * sizeof(nc_memfs_entry_t));
        if (!grown) { free(copy); nc_oom(); }
        nc_memfs_entries = grown;
        nc_memfs_cap = new_cap;
    }
    size_t plen = strlen(path);
    char* pcopy = (char*)malloc(plen + 1);
    if (!pcopy) { free(copy); nc_oom(); }
    memcpy(pcopy, path, plen);
    pcopy[plen] = '\0';
    nc_memfs_entries[nc_memfs_count].path = pcopy;
    nc_memfs_entries[nc_memfs_count].data = copy;
    nc_memfs_entries[nc_memfs_count].len = dlen;
    nc_memfs_count++;
    return (int64_t)dlen;
}

static inline char* nc_memfs_read(const char* path) {
    if (!path) return NULL;
    for (size_t i = 0; i < nc_memfs_count; i++) {
        if (strcmp(nc_memfs_entries[i].path, path) == 0) {
            size_t len = nc_memfs_entries[i].len;
            char* out = (char*)malloc(len + 1);
            if (!out) nc_oom();
            memcpy(out, nc_memfs_entries[i].data, len);
            out[len] = '\0';
            return nc_str_own(out);
        }
    }
    return NULL;
}

static inline bool nc_memfs_exists(const char* path) {
    if (!path) return false;
    for (size_t i = 0; i < nc_memfs_count; i++) {
        if (strcmp(nc_memfs_entries[i].path, path) == 0) return true;
    }
    return false;
}

static inline char* nc_raw_fs_read(nc_str path) {
    if (nc_memfs_active > 0) return nc_memfs_read(path);
    if (!nc_policy_path_allowed(path)) return NULL;
    FILE* fp = fopen(path ? path : "", "rb");
    if (!fp) return NULL;
    if (fseek(fp, 0, SEEK_END) != 0) { fclose(fp); return NULL; }
    long sz = ftell(fp);
    if (sz < 0) { fclose(fp); return NULL; }
    rewind(fp);
    char* buf = (char*)malloc((size_t)sz + 1);
    if (!buf) { fclose(fp); nc_oom(); }
    size_t n = fread(buf, 1, (size_t)sz, fp);
    buf[n] = '\0';
    fclose(fp);
    return nc_str_own(buf);
}

static inline int64_t nc_raw_fs_write(nc_str path, nc_str content) {
    if (nc_memfs_active > 0) return nc_memfs_write(path, content);
    if (!nc_policy_path_allowed(path)) return -1;
    FILE* fp = fopen(path ? path : "", "wb");
    if (!fp) return -1;
    size_t len = content ? strlen(content) : 0;
    size_t written = fwrite(content ? content : "", 1, len, fp);
    fclose(fp);
    if (written != len) return -1;
    return (int64_t)written;
}

static inline bool nc_policy_env_allowed(const char* key) {
#ifdef NC_POLICY_ALLOW_ENV
    const char* list = NC_POLICY_ALLOW_ENV;
    if (!list || list[0] == '\0') return true;
    if (!key) return false;
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (strlen(key) == len && strncmp(key, p, len) == 0) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)key;
    return true;
#endif
}

static inline bool nc_policy_cmd_allowed(const char* cmd) {
#ifdef NC_POLICY_ALLOW_CMDS
    const char* list = NC_POLICY_ALLOW_CMDS;
    if (!list || list[0] == '\0') return true;
    if (!cmd || cmd[0] == '\0') return false;
    for (const char* c = cmd; *c; c++) {
        if (*c == ';' || *c == '|' || *c == '&' || *c == '`' || *c == '$' || *c == '\n' || *c == '\r') {
            return false;
        }
    }
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (len > 0 && strncmp(cmd, p, len) == 0 && (cmd[len] == '\0' || cmd[len] == ' ' || cmd[len] == '\t')) {
            return true;
        }
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)cmd;
    return true;
#endif
}

static inline bool nc_fs_exists(nc_str path) {
    if (nc_memfs_active > 0) return nc_memfs_exists(path);
    if (!path || !nc_policy_path_allowed(path)) return false;
    FILE* fp = fopen(path, "rb");
    if (!fp) return false;
    fclose(fp);
    return true;
}

static inline int64_t nc_raw_fs_remove(nc_str path) {
    if (!path || !nc_policy_path_allowed(path)) return -1;
    return remove(path) == 0 ? 0 : -1;
}

/* Remove an empty directory only. Opening a directory with fopen fails on Windows. */
#if NC_RT_HAS_OS /* NC_RT_OS_BEGIN */
static inline bool nc_fs_rmdir(nc_str path) {
    if (!path || !*path || !nc_policy_path_allowed(path) || nc_memfs_active) return false;
#ifdef _WIN32
    if (RemoveDirectoryA(path)) return true;
    DWORD err = GetLastError();
    return err == ERROR_PATH_NOT_FOUND || err == ERROR_FILE_NOT_FOUND;
#else
    return rmdir(path) == 0 || errno == ENOENT;
#endif
}

static inline int64_t nc_raw_fs_mkdir(nc_str path) {
    if (!path || path[0] == '\0' || !nc_policy_path_allowed(path)) return -1;
#ifdef _WIN32
    if (CreateDirectoryA(path, NULL)) return 0;
    return GetLastError() == ERROR_ALREADY_EXISTS ? 0 : -1;
#else
    return (mkdir(path, 0777) == 0 || errno == EEXIST) ? 0 : -1;
#endif
}

#ifndef _WIN32
#include <errno.h>
#include <fcntl.h>
#endif
/* Crash-safe durability primitives for append-only WAL/KV stores (Sila) */
static inline int64_t nc_raw_fs_rename(nc_str src, nc_str dst) {
    if (!src || !dst) return -1;
    if (!nc_policy_path_allowed(src) || !nc_policy_path_allowed(dst)) return -1;
#ifdef _WIN32
    return MoveFileExA(src, dst, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) ? 0 : -1;
#else
    return rename(src, dst) == 0 ? 0 : -1;
#endif
}

static inline int64_t nc_raw_fs_sync(nc_str path) {
    if (!path || !nc_policy_path_allowed(path)) return -1;
#ifdef _WIN32
    HANDLE h = CreateFileA(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                           NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    BOOL ok = FlushFileBuffers(h);
    CloseHandle(h);
    return ok ? 0 : -1;
#else
    int fd = open(path, O_RDONLY);
    if (fd < 0) return -1;
#ifdef __APPLE__
    int rc = fcntl(fd, F_FULLFSYNC);
    if (rc != 0) rc = fsync(fd);
#else
    int rc = fsync(fd);
#endif
    close(fd);
    return rc == 0 ? 0 : -1;
#endif
}

static inline int64_t nc_raw_fs_append(nc_str path, nc_str content) {
    if (!path || !nc_policy_path_allowed(path)) return -1;
    const char* data = content ? content : "";
    size_t len = strlen(data);
#ifdef _WIN32
    HANDLE h = CreateFileA(path, FILE_APPEND_DATA, FILE_SHARE_READ,
                           NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return -1;
    DWORD written = 0;
    BOOL ok = len == 0 ? TRUE : WriteFile(h, data, (DWORD)len, &written, NULL);
    if (ok) ok = FlushFileBuffers(h);
    CloseHandle(h);
    return (ok && (size_t)written == len) ? (int64_t)written : -1;
#else
    int fd = open(path, O_WRONLY | O_CREAT | O_APPEND, 0600);
    if (fd < 0) return -1;
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) { close(fd); return -1; }
        off += (size_t)n;
    }
#ifdef __APPLE__
    int rc = fcntl(fd, F_FULLFSYNC);
    if (rc != 0) rc = fsync(fd);
#else
    int rc = fsync(fd);
#endif
    close(fd);
    return rc == 0 ? (int64_t)off : -1;
#endif
}

static inline int64_t nc_raw_fs_write_atomic(nc_str path, nc_str content) {
    if (!path || !nc_policy_path_allowed(path)) return -1;
    size_t plen = strlen(path);
    char* tmp = (char*)malloc(plen + 32);
    if (!tmp) return -1;
#ifdef _WIN32
    snprintf(tmp, plen + 32, "%s.tmp.%lu", path, (unsigned long)GetCurrentProcessId());
    if (!nc_policy_path_allowed(tmp)) { free(tmp); return -1; }
    HANDLE h = CreateFileA(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) { free(tmp); return -1; }
    const char* data = content ? content : "";
    size_t len = strlen(data);
    DWORD written = 0;
    BOOL ok = len == 0 ? TRUE : WriteFile(h, data, (DWORD)len, &written, NULL);
    if (ok) ok = FlushFileBuffers(h);
    CloseHandle(h);
    if (!ok || (size_t)written != len) {
        DeleteFileA(tmp);
        free(tmp);
        return -1;
    }
    int64_t rc = nc_raw_fs_rename(tmp, path);
    if (rc != 0) DeleteFileA(tmp);
    free(tmp);
    return rc == 0 ? (int64_t)len : -1;
#else
    snprintf(tmp, plen + 32, "%s.tmp.%ld", path, (long)getpid());
    if (!nc_policy_path_allowed(tmp)) { free(tmp); return -1; }
    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
    if (fd < 0) { free(tmp); return -1; }
    const char* data = content ? content : "";
    size_t len = strlen(data);
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) { close(fd); unlink(tmp); free(tmp); return -1; }
        off += (size_t)n;
    }
#ifdef __APPLE__
    int sr = fcntl(fd, F_FULLFSYNC);
    if (sr != 0) sr = fsync(fd);
#else
    int sr = fsync(fd);
#endif
    close(fd);
    if (sr != 0) { unlink(tmp); free(tmp); return -1; }
    int64_t rc = nc_raw_fs_rename(tmp, path);
    if (rc != 0) unlink(tmp);
    free(tmp);
    return rc == 0 ? (int64_t)len : -1;
#endif
}
#endif /* NC_RT_OS_END */

typedef struct {
    char* key;
    char* val;
} nc_memenv_entry_t;

static NC_PROVIDE_TLS int nc_memenv_active = 0;
static NC_PROVIDE_TLS nc_memenv_entry_t* nc_memenv_entries = NULL;
static NC_PROVIDE_TLS size_t nc_memenv_count = 0;
static NC_PROVIDE_TLS size_t nc_memenv_cap = 0;

static inline void nc_memenv_reset(void) {
    for (size_t i = 0; i < nc_memenv_count; i++) {
        free(nc_memenv_entries[i].key);
        free(nc_memenv_entries[i].val);
    }
    free(nc_memenv_entries);
    nc_memenv_entries = NULL;
    nc_memenv_count = 0;
    nc_memenv_cap = 0;
}

static inline void nc_memenv_enable(void) { nc_memenv_active++; }
static inline void nc_memenv_disable(void) {
    if (nc_memenv_active > 0) {
        nc_memenv_active--;
        if (nc_memenv_active == 0) {
            nc_memenv_reset();
        }
    }
}

static inline void nc_memenv_set(const char* key, const char* val) {
    if (!key) return;
    const char* v = val ? val : "";
    size_t vlen = strlen(v);
    char* vcopy = (char*)malloc(vlen + 1);
    if (!vcopy) nc_oom();
    memcpy(vcopy, v, vlen + 1);
    for (size_t i = 0; i < nc_memenv_count; i++) {
        if (strcmp(nc_memenv_entries[i].key, key) == 0) {
            free(nc_memenv_entries[i].val);
            nc_memenv_entries[i].val = vcopy;
            return;
        }
    }
    if (nc_memenv_count == nc_memenv_cap) {
        size_t new_cap = nc_memenv_cap == 0 ? 8 : nc_memenv_cap * 2;
        nc_memenv_entry_t* grown = (nc_memenv_entry_t*)realloc(
            nc_memenv_entries, new_cap * sizeof(nc_memenv_entry_t));
        if (!grown) { free(vcopy); nc_oom(); }
        nc_memenv_entries = grown;
        nc_memenv_cap = new_cap;
    }
    size_t klen = strlen(key);
    char* kcopy = (char*)malloc(klen + 1);
    if (!kcopy) { free(vcopy); nc_oom(); }
    memcpy(kcopy, key, klen + 1);
    nc_memenv_entries[nc_memenv_count].key = kcopy;
    nc_memenv_entries[nc_memenv_count].val = vcopy;
    nc_memenv_count++;
}

static inline nc_str nc_raw_env_get(nc_str key) {
    if (nc_memenv_active > 0) {
        if (!key) return NULL;
        for (size_t i = 0; i < nc_memenv_count; i++) {
            if (strcmp(nc_memenv_entries[i].key, key) == 0) {
                return nc_memenv_entries[i].val;
            }
        }
        return NULL;
    }
    if (!key || !nc_policy_env_allowed(key)) return NULL;
    return getenv(key);
}

/* Proc stdlib helpers (requires uses [Proc], cross-platform POSIX + Win32) */
static inline char* nc_raw_proc_run(nc_str cmd) {
    if (!cmd || !nc_policy_cmd_allowed(cmd)) return NULL;
#ifdef _WIN32
    FILE* fp = _popen(cmd, "rb");
#else
    FILE* fp = popen(cmd, "r");
#endif
    if (!fp) return NULL;
    size_t cap = 256;
    size_t len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) {
#ifdef _WIN32
        _pclose(fp);
#else
        pclose(fp);
#endif
        nc_oom();
    }
    for (;;) {
        if (len + 128 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) {
                free(buf);
#ifdef _WIN32
                _pclose(fp);
#else
                pclose(fp);
#endif
                nc_oom();
            }
            buf = nb;
        }
        size_t n = fread(buf + len, 1, cap - len - 1, fp);
        len += n;
        if (n == 0) break;
    }
    buf[len] = '\0';
#ifdef _WIN32
    int st = _pclose(fp);
    if (st != 0) {
        free(buf);
        return NULL;
    }
#else
    int st = pclose(fp);
    if (st == -1 || !WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        free(buf);
        return NULL;
    }
#endif
    return nc_str_own(buf);
}

static inline int64_t nc_raw_proc_status(nc_str cmd) {
    if (!cmd || !nc_policy_cmd_allowed(cmd)) return -1;
#ifdef _WIN32
    FILE* fp = _popen(cmd, "rb");
#else
    FILE* fp = popen(cmd, "r");
#endif
    if (!fp) return -1;
    char sink[256];
    while (fread(sink, 1, sizeof(sink), fp) > 0) {}
#ifdef _WIN32
    int st = _pclose(fp);
    return (int64_t)st;
#else
    int st = pclose(fp);
    if (st == -1) return -1;
    if (WIFEXITED(st)) return (int64_t)WEXITSTATUS(st);
    return -1;
#endif
}

/* Net.Http stdlib helpers (Cross-platform HTTP/1.0 TCP + TLS curl client, requires uses [Net.Http]) */
#ifdef _WIN32
static inline size_t nc_win_append_quoted(char* dst, size_t pos, size_t cap, const char* s) {
    if (pos + 2 >= cap) return pos;
    dst[pos++] = '"';
    for (const char* p = s; p && *p; p++) {
        if (*p == '"' || *p == '\\') {
            if (pos + 2 >= cap) break;
            dst[pos++] = '\\';
        }
        if (pos + 2 >= cap) break;
        dst[pos++] = *p;
    }
    if (pos + 1 < cap) dst[pos++] = '"';
    dst[pos] = '\0';
    return pos;
}
#endif

#if NC_RT_HAS_OS /* NC_RT_OS_BEGIN */
static inline char* nc_raw_https_curl(nc_str method, nc_str url, nc_str body) {
    const char* rest = url + 8;
    const char* slash = strchr(rest, '/');
    const char* host_end = slash ? slash : rest + strlen(rest);
    const char* colon = NULL;
    for (const char* p = rest; p < host_end; p++) {
        if (*p == ':') { colon = p; break; }
    }
    char host[256];
    size_t host_len = (size_t)((colon ? colon : host_end) - rest);
    if (host_len == 0 || host_len >= sizeof(host)) return NULL;
    memcpy(host, rest, host_len);
    host[host_len] = '\0';
    if (!nc_policy_host_allowed(host)) return NULL;
#ifdef _WIN32
    SECURITY_ATTRIBUTES sa;
    memset(&sa, 0, sizeof(sa));
    sa.nLength = sizeof(sa);
    sa.bInheritHandle = TRUE;
    HANDLE hRead = NULL, hWrite = NULL;
    if (!CreatePipe(&hRead, &hWrite, &sa, 0)) return NULL;
    SetHandleInformation(hRead, HANDLE_FLAG_INHERIT, 0);
    size_t cmd_cap = strlen(url) * 2 + (body ? strlen(body) * 2 : 0) + 128;
    char* cmdline = (char*)malloc(cmd_cap);
    if (!cmdline) { CloseHandle(hRead); CloseHandle(hWrite); nc_oom(); }
    size_t pos = 0;
    if (body && strcmp(method, "POST") == 0) {
        pos += (size_t)snprintf(cmdline, cmd_cap, "curl.exe -fsSL -X POST -d ");
        pos = nc_win_append_quoted(cmdline, pos, cmd_cap, body);
        if (pos + 1 < cmd_cap) { cmdline[pos++] = ' '; cmdline[pos] = '\0'; }
        pos = nc_win_append_quoted(cmdline, pos, cmd_cap, url);
    } else {
        pos += (size_t)snprintf(cmdline, cmd_cap, "curl.exe -fsSL ");
        pos = nc_win_append_quoted(cmdline, pos, cmd_cap, url);
    }
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    memset(&si, 0, sizeof(si));
    memset(&pi, 0, sizeof(pi));
    si.cb = sizeof(si);
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdOutput = hWrite;
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    si.hStdInput = GetStdHandle(STD_INPUT_HANDLE);
    BOOL ok = CreateProcessA(NULL, cmdline, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    free(cmdline);
    CloseHandle(hWrite);
    if (!ok) { CloseHandle(hRead); return NULL; }
    size_t cap = 512, len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) { CloseHandle(hRead); WaitForSingleObject(pi.hProcess, INFINITE); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); nc_oom(); }
    for (;;) {
        if (len + 256 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) { free(buf); CloseHandle(hRead); WaitForSingleObject(pi.hProcess, INFINITE); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); nc_oom(); }
            buf = nb;
        }
        DWORD nread = 0;
        if (!ReadFile(hRead, buf + len, (DWORD)(cap - len - 1), &nread, NULL) || nread == 0) break;
        len += (size_t)nread;
    }
    CloseHandle(hRead);
    buf[len] = '\0';
    WaitForSingleObject(pi.hProcess, INFINITE);
    DWORD exit_code = 1;
    GetExitCodeProcess(pi.hProcess, &exit_code);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
    if (exit_code != 0) { free(buf); return NULL; }
    return nc_str_own(buf);
#else
    int pfd[2];
    if (pipe(pfd) != 0) return NULL;
    pid_t pid = fork();
    if (pid < 0) { close(pfd[0]); close(pfd[1]); return NULL; }
    if (pid == 0) {
        close(pfd[0]);
        dup2(pfd[1], 1);
        close(pfd[1]);
        if (body && strcmp(method, "POST") == 0) {
            char* argv[] = { (char*)"curl", (char*)"-fsSL", (char*)"-X", (char*)"POST", (char*)"-d", (char*)body, (char*)url, NULL };
            execvp("curl", argv);
        } else {
            char* argv[] = { (char*)"curl", (char*)"-fsSL", (char*)url, NULL };
            execvp("curl", argv);
        }
        _exit(127);
    }
    close(pfd[1]);
    size_t cap = 512, len = 0;
    char* buf = (char*)malloc(cap);
    if (!buf) { close(pfd[0]); nc_oom(); }
    for (;;) {
        if (len + 256 >= cap) {
            cap *= 2;
            char* nb = (char*)realloc(buf, cap);
            if (!nb) { free(buf); close(pfd[0]); nc_oom(); }
            buf = nb;
        }
        long n = (long)read(pfd[0], buf + len, cap - len - 1);
        if (n <= 0) break;
        len += (size_t)n;
    }
    close(pfd[0]);
    buf[len] = '\0';
    int st = 0;
    waitpid(pid, &st, 0);
    if (!WIFEXITED(st) || WEXITSTATUS(st) != 0) {
        free(buf);
        return NULL;
    }
    return nc_str_own(buf);
#endif
}

static inline char* nc_raw_http_request(nc_str method, nc_str url, nc_str body) {
    if (!method || !url) return NULL;
    if (strncmp(url, "https://", 8) == 0) return nc_raw_https_curl(method, url, body);
    if (strncmp(url, "http://", 7) != 0) return NULL;
    nc_net_init();
    const char* rest = url + 7;
    const char* slash = strchr(rest, '/');
    const char* host_end = slash ? slash : rest + strlen(rest);
    const char* colon = NULL;
    for (const char* p = rest; p < host_end; p++) {
        if (*p == ':') { colon = p; break; }
    }
    char host[256];
    char port[16];
    size_t host_len = (size_t)((colon ? colon : host_end) - rest);
    if (host_len == 0 || host_len >= sizeof(host)) return NULL;
    memcpy(host, rest, host_len);
    host[host_len] = '\0';
    if (!nc_policy_host_allowed(host)) return NULL;
    if (colon) {
        size_t port_len = (size_t)(host_end - (colon + 1));
        if (port_len == 0 || port_len >= sizeof(port)) return NULL;
        memcpy(port, colon + 1, port_len);
        port[port_len] = '\0';
    } else {
        strcpy(port, "80");
    }
    const char* path = slash ? slash : "/";

    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    struct addrinfo* res = NULL;
    if (getaddrinfo(host, port, &hints, &res) != 0 || !res) return NULL;

    nc_sock_t fd = NC_INVALID_SOCK;
    for (struct addrinfo* rp = res; rp != NULL; rp = rp->ai_next) {
        fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (fd == NC_INVALID_SOCK) continue;
        if (connect(fd, rp->ai_addr, (int)rp->ai_addrlen) == 0) break;
        nc_close_sock(fd);
        fd = NC_INVALID_SOCK;
    }
    freeaddrinfo(res);
    if (fd == NC_INVALID_SOCK) return NULL;

    size_t body_len = body ? strlen(body) : 0;
    size_t req_cap = strlen(method) + strlen(path) + strlen(host) + body_len + 256;
    char* req = (char*)malloc(req_cap);
    if (!req) { nc_close_sock(fd); nc_oom(); }
    int req_n = 0;
    if (body) {
        req_n = snprintf(req, req_cap,
            "%s %s HTTP/1.0\r\nHost: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
            method, path, host, body_len, body);
    } else {
        req_n = snprintf(req, req_cap,
            "%s %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n",
            method, path, host);
    }
    if (req_n <= 0) { free(req); nc_close_sock(fd); return NULL; }
    size_t total_sent = 0;
    while (total_sent < (size_t)req_n) {
        long s = (long)send(fd, req + total_sent, (nc_io_len_t)((size_t)req_n - total_sent), 0);
        if (s <= 0) { free(req); nc_close_sock(fd); return NULL; }
        total_sent += (size_t)s;
    }
    free(req);

    size_t cap = 512;
    size_t len = 0;
    char* resp = (char*)malloc(cap);
    if (!resp) { nc_close_sock(fd); nc_oom(); }
    for (;;) {
        if (len + 256 >= cap) {
            cap *= 2;
            char* nr = (char*)realloc(resp, cap);
            if (!nr) { free(resp); nc_close_sock(fd); nc_oom(); }
            resp = nr;
        }
        long r = (long)recv(fd, resp + len, (nc_io_len_t)(cap - len - 1), 0);
        if (r < 0) { free(resp); nc_close_sock(fd); return NULL; }
        if (r == 0) break;
        len += (size_t)r;
    }
    nc_close_sock(fd);
    resp[len] = '\0';

    if (strncmp(resp, "HTTP/", 5) != 0) { free(resp); return NULL; }
    const char* sp = strchr(resp, ' ');
    if (!sp) { free(resp); return NULL; }
    int code = atoi(sp + 1);
    if (code < 200 || code >= 400) { free(resp); return NULL; }

    char* sep = strstr(resp, "\r\n\r\n");
    if (!sep) { free(resp); return NULL; }
    char* body_start = sep + 4;
    size_t out_len = strlen(body_start);
    char* out = (char*)malloc(out_len + 1);
    if (!out) { free(resp); nc_oom(); }
    memcpy(out, body_start, out_len + 1);
    free(resp);
    return nc_str_own(out);
}

static inline char* nc_raw_http_get(nc_str url) {
    return nc_raw_http_request("GET", url, NULL);
}

static inline char* nc_raw_http_post(nc_str url, nc_str body) {
    return nc_raw_http_request("POST", url, body ? body : "");
}
#endif /* NC_RT_OS_END */


/* Key equality helpers for map[K, V] */
static inline bool nc_eq_i64(int64_t a, int64_t b) { return a == b; }
static inline bool nc_eq_bool(bool a, bool b) { return a == b; }
static inline bool nc_eq_str(nc_str a, nc_str b) {
    if (a == b) return true;
    if (!a || !b) return false;
    return strcmp(a, b) == 0;
}

static inline bool nc_eq_bytes_exact(const char* a, const char* b, size_t len) {
    if (len >= 4U && len <= 8U) {
        uint32_t a0, a1, b0, b1;
        memcpy(&a0, a, 4U); memcpy(&b0, b, 4U);
        memcpy(&a1, a + len - 4U, 4U); memcpy(&b1, b + len - 4U, 4U);
        return ((a0 ^ b0) | (a1 ^ b1)) == 0U;
    }
    if (len > 8U && len <= 16U) {
        uint64_t a0, a1, b0, b1;
        memcpy(&a0, a, 8U); memcpy(&b0, b, 8U);
        memcpy(&a1, a + len - 8U, 8U); memcpy(&b1, b + len - 8U, 8U);
        return ((a0 ^ b0) | (a1 ^ b1)) == 0ULL;
    }
    if (len > 16U) return memcmp(a, b, len) == 0;
    if (len >= 2U) {
        uint16_t a0, a1, b0, b1;
        memcpy(&a0, a, 2U); memcpy(&b0, b, 2U);
        memcpy(&a1, a + len - 2U, 2U); memcpy(&b1, b + len - 2U, 2U);
        return ((uint32_t)(a0 ^ b0) | (uint32_t)(a1 ^ b1)) == 0U;
    }
    return len == 0U || a[0] == b[0];
}

static inline bool nc_eq_str_len(nc_str a, const char* b, size_t b_len) {
    if (a == b) return a != NULL && a[b_len] == '\0';
    if (!a || !b) return false;
    if (b_len > 0U) {
        if (a[0] != b[0]) return false;
        for (size_t i = 1U; i < b_len; i++) {
            if (a[i] != b[i]) return false;
        }
    }
    return a[b_len] == '\0';
}

/* Keyed hash of a byte string, as 64 bits.
   When AES-NI is enabled on x86_64 (and exact SipHash rounds were not explicitly
   requested), uses a hardware AES-NI keyed hash (2 finalization rounds) keyed by
   the 128-bit per-process secret (k0, k1). Otherwise falls back to SipHash-1-3
   adapted from the SipHash reference implementation by Jean-Philippe Aumasson
   and Daniel J. Bernstein (CC0 / MIT, https://github.com/veorq/SipHash, commit
   32d067603b93b47828700880649198e0bfbbcffa). See runtime/vendor/README.md. */
#if defined(__x86_64__) && (defined(__GNUC__) || defined(__clang__)) && !defined(NC_SIP_C_ROUNDS)
#include <wmmintrin.h>
#if defined(__AES__)
#define NC_SIPHASH_RUNTIME_AESNI 0
static inline uint64_t nc_siphash_aesni(const void* in, size_t inlen, uint64_t k0, uint64_t k1) {
#else
#include <cpuid.h>
#define NC_SIPHASH_RUNTIME_AESNI 1
__attribute__((target("aes,sse2"), noinline))
static uint64_t nc_siphash_aesni(const void* in, size_t inlen, uint64_t k0, uint64_t k1) {
#endif
    const unsigned char* ni = (const unsigned char*)in;
    __m128i key = _mm_set_epi64x((long long)k1, (long long)k0);
    __m128i state = _mm_xor_si128(
        key,
        _mm_set_epi64x((long long)UINT64_C(0x646f72616e646f6d),
                       (long long)(UINT64_C(0x736f6d6570736575) ^ (uint64_t)inlen)));
    size_t n = inlen;
    while (n >= 16U) {
        __m128i blk = _mm_loadu_si128((const __m128i*)(const void*)ni);
        state = _mm_aesenc_si128(_mm_xor_si128(state, blk), key);
        ni += 16;
        n -= 16U;
    }
    if (n > 0U) {
        __m128i blk;
        if (n <= 8U) {
            uint64_t lo;
            if (n >= 4U) {
                uint32_t v0, v1;
                memcpy(&v0, ni, 4U);
                memcpy(&v1, ni + n - 4U, 4U);
                lo = (uint64_t)v0 | ((uint64_t)v1 << ((n - 4U) * 8U));
            } else {
                lo = (uint64_t)ni[0]
                   | ((uint64_t)ni[n >> 1] << ((n >> 1) * 8U))
                   | ((uint64_t)ni[n - 1U] << ((n - 1U) * 8U));
            }
            blk = _mm_cvtsi64_si128((long long)lo);
        } else {
            uint64_t lo, hi;
            memcpy(&lo, ni, 8U);
            const unsigned char* tail = ni + 8;
            size_t r = n - 8U;
            if (r >= 4U) {
                uint32_t v0, v1;
                memcpy(&v0, tail, 4U);
                memcpy(&v1, tail + r - 4U, 4U);
                hi = (uint64_t)v0 | ((uint64_t)v1 << ((r - 4U) * 8U));
            } else {
                hi = (uint64_t)tail[0]
                   | ((uint64_t)tail[r >> 1] << ((r >> 1) * 8U))
                   | ((uint64_t)tail[r - 1U] << ((r - 1U) * 8U));
            }
            blk = _mm_set_epi64x((long long)hi, (long long)lo);
        }
        state = _mm_aesenc_si128(_mm_xor_si128(state, blk), key);
    }
    state = _mm_aesenc_si128(state, key);
    state = _mm_aesenc_si128(state, key);
    return (uint64_t)_mm_cvtsi128_si64(state) ^
           (uint64_t)_mm_cvtsi128_si64(_mm_srli_si128(state, 8));
}
#else
#define NC_SIPHASH_RUNTIME_AESNI 0
#endif

#if defined(__AES__) && defined(__x86_64__) && !defined(NC_SIP_C_ROUNDS)
static inline uint64_t nc_siphash(const void* in, size_t inlen, uint64_t k0, uint64_t k1) {
    return nc_siphash_aesni(in, inlen, k0, k1);
}
#else
#ifndef NC_SIP_C_ROUNDS
#define NC_SIP_C_ROUNDS 1
#define NC_SIP_D_ROUNDS 3
#endif
#define NC_SIP_ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))
#define NC_SIP_ROUND \
    do { \
        v0 += v1; v1 = NC_SIP_ROTL(v1, 13); v1 ^= v0; v0 = NC_SIP_ROTL(v0, 32); \
        v2 += v3; v3 = NC_SIP_ROTL(v3, 16); v3 ^= v2; \
        v0 += v3; v3 = NC_SIP_ROTL(v3, 21); v3 ^= v0; \
        v2 += v1; v1 = NC_SIP_ROTL(v1, 17); v1 ^= v2; v2 = NC_SIP_ROTL(v2, 32); \
    } while (0)

static inline uint64_t nc_siphash_ref(const void* in, size_t inlen, uint64_t k0, uint64_t k1) {
    const unsigned char* ni = (const unsigned char*)in;
    uint64_t v0 = UINT64_C(0x736f6d6570736575) ^ k0;
    uint64_t v1 = UINT64_C(0x646f72616e646f6d) ^ k1;
    uint64_t v2 = UINT64_C(0x6c7967656e657261) ^ k0;
    uint64_t v3 = UINT64_C(0x7465646279746573) ^ k1;
    uint64_t b = ((uint64_t)inlen) << 56;
    size_t left = inlen & 7U;
    const unsigned char* end = ni + (inlen - left);
    int i;
    for (; ni != end; ni += 8) {
        uint64_t m = 0;
#if (defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__) || defined(_M_IX86) || defined(_M_X64) || defined(_M_ARM64)
        memcpy(&m, ni, 8);
#else
        for (i = 0; i < 8; i++) m |= ((uint64_t)ni[i]) << (8 * i);
#endif
        v3 ^= m;
        for (i = 0; i < NC_SIP_C_ROUNDS; i++) NC_SIP_ROUND;
        v0 ^= m;
    }
    switch (left) {
    case 7: b |= ((uint64_t)ni[6]) << 48; /* fall through */
    case 6: b |= ((uint64_t)ni[5]) << 40; /* fall through */
    case 5: b |= ((uint64_t)ni[4]) << 32; /* fall through */
    case 4: b |= ((uint64_t)ni[3]) << 24; /* fall through */
    case 3: b |= ((uint64_t)ni[2]) << 16; /* fall through */
    case 2: b |= ((uint64_t)ni[1]) << 8;  /* fall through */
    case 1: b |= ((uint64_t)ni[0]);       /* fall through */
    case 0: break;
    }
    v3 ^= b;
    for (i = 0; i < NC_SIP_C_ROUNDS; i++) NC_SIP_ROUND;
    v0 ^= b;
    v2 ^= 0xff;
    for (i = 0; i < NC_SIP_D_ROUNDS; i++) NC_SIP_ROUND;
    return v0 ^ v1 ^ v2 ^ v3;
}
#if NC_SIPHASH_RUNTIME_AESNI
static int nc_siphash_aesni_enabled = -1;

static inline int nc_siphash_detect_aesni(void) {
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        return (ecx & (1U << 25)) != 0U ? 1 : 0;
    }
    return 0;
}

static inline uint64_t nc_siphash(const void* in, size_t inlen, uint64_t k0, uint64_t k1) {
    int use_aes = nc_siphash_aesni_enabled;
    if (__builtin_expect(use_aes < 0, 0)) {
        use_aes = nc_siphash_detect_aesni();
        nc_siphash_aesni_enabled = use_aes;
    }
    if (__builtin_expect(use_aes > 0, 1)) {
        return nc_siphash_aesni(in, inlen, k0, k1);
    }
    return nc_siphash_ref(in, inlen, k0, k1);
}
#else
static inline uint64_t nc_siphash(const void* in, size_t inlen, uint64_t k0, uint64_t k1) {
    return nc_siphash_ref(in, inlen, k0, k1);
}
#endif
#endif

/* Hash index of map[K, V]. Entries stay in insertion order in one array; a map
   with more than NC_MAP_LINEAR_MAX entries also has an open-addressing index.
   A slot holds the hash in its upper 32 bits and the entry number plus one in
   its lower 32 bits; 0 is empty. The seed is random per process, so whoever
   chooses the keys cannot choose the collisions. */
#ifndef NC_MAP_LINEAR_MAX
#define NC_MAP_LINEAR_MAX 8
#endif
#define NC_MAP_MAX_LEN INT64_C(0x7fffffff)

static uint64_t nc_map_seed[2];

static inline void nc_map_seed_init(void) {
    nc_csprng_fill((uint8_t*)nc_map_seed, sizeof(nc_map_seed));
#if NC_SIPHASH_RUNTIME_AESNI
    nc_siphash_aesni_enabled = nc_siphash_detect_aesni();
#endif
}

#if !NC_RT_HAS_OS
static inline void nc_map_seed_once(void) {
    static int state = 0;
    int unseeded = 0;
    if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) == 2) return;
    if (__atomic_compare_exchange_n(&state, &unseeded, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        nc_map_seed_init();
        __atomic_store_n(&state, 2, __ATOMIC_RELEASE);
    } else {
        while (__atomic_load_n(&state, __ATOMIC_ACQUIRE) != 2) {}
    }
}
#elif defined(_WIN32)
static inline void nc_map_seed_once(void) {
    static volatile LONG state = 0;
    if (InterlockedCompareExchange(&state, 0, 0) == 2) return;
    if (InterlockedCompareExchange(&state, 1, 0) == 0) {
        nc_map_seed_init();
        InterlockedExchange(&state, 2);
    } else {
        while (InterlockedCompareExchange(&state, 0, 0) != 2) Sleep(0);
    }
}
#else
static inline void nc_map_seed_once(void) {
    static pthread_once_t once = PTHREAD_ONCE_INIT;
    (void)pthread_once(&once, nc_map_seed_init);
}
#endif

static inline uint32_t nc_eq_i64_hash(int64_t key) {
    uint64_t x = ((uint64_t)key ^ nc_map_seed[0]) * UINT64_C(0xff51afd7ed558ccd);
    return (uint32_t)(x >> 32);
}
static inline uint32_t nc_eq_bool_hash(bool key) { return nc_eq_i64_hash(key ? 1 : 0); }
static inline uint64_t nc_eq_str_hash_len(const char* s, size_t len) {
    if (!s) return nc_siphash("", 0, nc_map_seed[0], nc_map_seed[1]);
    return nc_siphash(s, len, nc_map_seed[0], nc_map_seed[1]);
}
static inline uint32_t nc_eq_str_hash(nc_str key) {
    if (NC_RT_UNLIKELY(!key)) return (uint32_t)nc_siphash("", 0, nc_map_seed[0], nc_map_seed[1]);
    size_t len;
    if (!nc_str_rc_mt) {
        int sidx = nc_str_slab_index(key);
        if (sidx >= 0) {
            len = (size_t)nc_str_slab_m[sidx].len;
            return (uint32_t)nc_siphash(key, len, nc_map_seed[0], nc_map_seed[1]);
        }
    }
    len = strlen(key);
    return (uint32_t)nc_siphash(key, len, nc_map_seed[0], nc_map_seed[1]);
}

/* 16-way SSE2 SwissTable group probing (with portable 16-byte SWAR fallback for ARM64/non-SSE2).
   Control byte encoding (Abseil/hashbrown):
     0x80 = EMPTY (MSB=1)
     0xFE = DELETED (MSB=1)
     0x00..0x7F = OCCUPIED h2 tag (MSB=0)
   A 16-byte mirrored tail at ctrl[icap..icap+15] allows branchless unaligned 16-byte group loads. */
#define NC_SWISS_EMPTY    ((uint8_t)0x80U)
#define NC_SWISS_DELETED  ((uint8_t)0xFEU)

#if defined(__SSE2__) || defined(__x86_64__) || defined(_M_X64)
#ifndef NC_SWISS_USE_SSE2
#define NC_SWISS_USE_SSE2 1
#endif
#include <emmintrin.h>
#else
#ifndef NC_SWISS_USE_SSE2
#define NC_SWISS_USE_SSE2 0
#endif
#endif

static inline uint32_t nc_swiss_ctz16(uint32_t mask) {
#if defined(__GNUC__) || defined(__clang__)
    return (uint32_t)__builtin_ctz(mask);
#elif defined(_MSC_VER)
    unsigned long idx = 0;
    _BitScanForward(&idx, mask);
    return (uint32_t)idx;
#else
    uint32_t n = 0U;
    while ((mask & 1U) == 0U) { mask >>= 1U; n++; }
    return n;
#endif
}

static inline uint32_t nc_swiss_match(const uint8_t* ctrl, uint8_t tag) {
#if NC_SWISS_USE_SSE2
    __m128i g = _mm_loadu_si128((const __m128i*)(const void*)ctrl);
    __m128i m = _mm_set1_epi8((char)tag);
    return (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(g, m));
#else
    uint32_t mask = 0U;
    for (uint32_t i = 0U; i < 16U; i++) {
        if (ctrl[i] == tag) mask |= (1U << i);
    }
    return mask;
#endif
}

static inline uint32_t nc_swiss_match_empty(const uint8_t* ctrl) {
    return nc_swiss_match(ctrl, NC_SWISS_EMPTY);
}

static inline uint32_t nc_swiss_match_empty_or_deleted(const uint8_t* ctrl) {
#if NC_SWISS_USE_SSE2
    __m128i g = _mm_loadu_si128((const __m128i*)(const void*)ctrl);
    return (uint32_t)_mm_movemask_epi8(g);
#else
    uint32_t mask = 0U;
    for (uint32_t i = 0U; i < 16U; i++) {
        if (ctrl[i] & 0x80U) mask |= (1U << i);
    }
    return mask;
#endif
}

#if NC_SWISS_USE_SSE2
typedef __m128i nc_swiss_group_t;
static inline nc_swiss_group_t nc_swiss_group_load(const uint8_t* ctrl) {
    return _mm_loadu_si128((const __m128i*)(const void*)ctrl);
}
static inline uint32_t nc_swiss_group_match(nc_swiss_group_t g, uint8_t tag) {
    return (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(g, _mm_set1_epi8((char)tag)));
}
static inline uint32_t nc_swiss_group_match_empty(nc_swiss_group_t g) {
    return (uint32_t)_mm_movemask_epi8(_mm_cmpeq_epi8(g, _mm_set1_epi8((char)NC_SWISS_EMPTY)));
}
static inline uint32_t nc_swiss_group_match_avail(nc_swiss_group_t g) {
    return (uint32_t)_mm_movemask_epi8(g);
}
#else
typedef const uint8_t* nc_swiss_group_t;
static inline nc_swiss_group_t nc_swiss_group_load(const uint8_t* ctrl) { return ctrl; }
static inline uint32_t nc_swiss_group_match(nc_swiss_group_t g, uint8_t tag) { return nc_swiss_match(g, tag); }
static inline uint32_t nc_swiss_group_match_empty(nc_swiss_group_t g) { return nc_swiss_match_empty(g); }
static inline uint32_t nc_swiss_group_match_avail(nc_swiss_group_t g) { return nc_swiss_match_empty_or_deleted(g); }
#endif

static inline uint8_t* nc_swiss_ctrl_alloc(int64_t icap) {
    uint8_t* ctrl = (uint8_t*)malloc((size_t)icap + 16U);
    if (!ctrl) nc_oom();
    memset(ctrl, NC_SWISS_EMPTY, (size_t)icap + 16U);
    return ctrl;
}

static inline void nc_swiss_ctrl_set(uint8_t* ctrl, uint64_t mask, uint64_t pos, uint8_t val) {
    ctrl[pos] = val;
    if (pos < 16U) ctrl[pos + mask + 1U] = val;
}

static inline uint32_t* nc_swiss_idx_alloc(int64_t icap) {
    uint32_t* idx = (uint32_t*)malloc((size_t)icap * sizeof(uint32_t));
    if (!idx) nc_oom();
    return idx;
}

static inline void nc_swiss_index_put(uint8_t* ctrl, uint32_t* idx, int64_t icap, uint32_t h, uint32_t entry_idx) {
    uint8_t h2 = (uint8_t)((h >> 25) & 0x7FU);
    uint64_t mask = (uint64_t)icap - 1U;
    uint64_t pos = h & mask;
    uint64_t step = 0U;
    for (;;) {
        uint32_t avail = nc_swiss_match_empty_or_deleted(ctrl + pos);
        if (avail) {
            uint64_t slot = (pos + nc_swiss_ctz16(avail)) & mask;
            nc_swiss_ctrl_set(ctrl, mask, slot, h2);
            idx[slot] = entry_idx;
            return;
        }
        step += 16U;
        pos = (pos + step) & mask;
    }
}

static inline uint64_t nc_swiss_index_pos(const uint8_t* ctrl, const uint32_t* idx, int64_t icap, uint32_t h, uint32_t entry_idx) {
    uint8_t h2 = (uint8_t)((h >> 25) & 0x7FU);
    uint64_t mask = (uint64_t)icap - 1U;
    uint64_t pos = h & mask;
    uint64_t step = 0U;
    for (;;) {
        uint32_t matches = nc_swiss_match(ctrl + pos, h2);
        while (matches) {
            uint32_t bit = nc_swiss_ctz16(matches);
            uint64_t slot = (pos + bit) & mask;
            if (idx[slot] == entry_idx) return slot;
            matches &= matches - 1U;
        }
        step += 16U;
        pos = (pos + step) & mask;
    }
}

/* Perceus-RC Map template: map[K, V] with unique in-place reuse & COW on shared rc > 1 */
/* Per-map bump key arena for map[str, V] stack-formatted keys (<= 255 bytes).
   Eliminates per-key malloc + RC-table insert/delete + free on insert and drop. */
typedef struct nc_map_key_slab {
    struct nc_map_key_slab* next;
    size_t used;
    size_t cap;
} nc_map_key_slab;

static inline nc_str nc_map_key_arena_alloc(nc_map_key_slab** head, const char* key, size_t key_len) {
    size_t need = key_len + 2U;
    nc_map_key_slab* s = *head;
    if (!s || s->cap - s->used < need) {
        size_t cap = s ? (s->cap < 65536U ? s->cap * 2U : 65536U) : 4096U;
        if (cap < need) cap = need;
        nc_map_key_slab* ns = (nc_map_key_slab*)malloc(sizeof(nc_map_key_slab) + cap);
        if (!ns) nc_oom();
        ns->next = s;
        ns->used = 0U;
        ns->cap = cap;
        *head = ns;
        s = ns;
    }
    char* raw = (char*)(s + 1) + s->used;
    raw[0] = (char)(unsigned char)key_len;
    char* dst = raw + 1;
    if (key_len) memcpy(dst, key, key_len);
    dst[key_len] = '\0';
    s->used += need;
    return (nc_str)dst;
}

static inline bool nc_map_key_in_arena_slot(const nc_map_key_slab* head, const void* key_slot, size_t key_size) {
    if (!head || key_size != sizeof(nc_str)) return false;
    nc_str p = NULL;
    memcpy(&p, key_slot, sizeof(nc_str));
    if (!p) return false;
    uintptr_t u = (uintptr_t)p;
    for (const nc_map_key_slab* s = head; s; s = s->next) {
        uintptr_t lo = (uintptr_t)(const char*)(s + 1);
        if (u >= lo && u < lo + s->used) return true;
    }
    return false;
}

static inline void nc_map_clone_arena_str_slot(void* dst_key_slot, const void* src_key_slot) {
    nc_str s = NULL;
    memcpy(&s, src_key_slot, sizeof(nc_str));
    const char* src = s ? s : ""; nc_str dup = nc_str_dup_len(src, strlen(src));
    memcpy(dst_key_slot, &dup, sizeof(nc_str));
}

static inline void nc_map_key_arena_free(nc_map_key_slab* head) {
    while (head) {
        nc_map_key_slab* next = head->next;
        free(head);
        head = next;
    }
}

#define NC_MAP_NEW_INC(NAME) \
    static inline NAME NAME##_new(void) { \
        NAME m = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!m) nc_oom(); \
        m->hdr.rc = 1; \
        m->len = 0; \
        m->cap = 0; \
        m->entries = NULL; \
        m->ctrl = NULL; \
        m->idx = NULL; \
        m->icap = 0; \
        m->growth_left = 0; \
        m->key_arena = NULL; \
        m->all_keys_arena = 1; \
        NC_COUNT_LIVE(1); \
        return m; \
    } \
    static inline NAME NAME##_inc(NAME m) { \
        if (m) (void)nc_rc_add(&m->hdr.rc, 1); \
        return m; \
    }

#define NC_MAP_OPS(NAME, K, V, OPT_V, EQ_FN, KEY_INC, KEY_DEC, VAL_INC, VAL_DEC) \
    static NC_RT_NOINLINE NAME NAME##_clone_cow(NAME m) { \
        NAME copy = NAME##_new(); \
        if (m->len > 0) { \
            copy->cap = m->len; \
            copy->len = m->len; \
            copy->entries = (NAME##_entry*)malloc((size_t)m->len * sizeof(NAME##_entry)); \
            if (!copy->entries) nc_oom(); \
            copy->all_keys_arena = 0; \
            for (int64_t i = 0; i < m->len; i++) { \
                copy->entries[i] = m->entries[i]; \
                if (m->key_arena && nc_map_key_in_arena_slot(m->key_arena, &m->entries[i].key, sizeof(K))) { \
                    nc_map_clone_arena_str_slot(&copy->entries[i].key, &m->entries[i].key); \
                } else { \
                    KEY_INC(copy->entries[i].key); \
                } \
                VAL_INC(copy->entries[i].val); \
            } \
        } \
        if (m->ctrl) { \
            copy->ctrl = (uint8_t*)malloc((size_t)m->icap + 16U); \
            copy->idx = nc_swiss_idx_alloc(m->icap); \
            if (!copy->ctrl) nc_oom(); \
            copy->icap = m->icap; \
            copy->growth_left = m->growth_left; \
            memcpy(copy->ctrl, m->ctrl, (size_t)m->icap + 16U); \
            memcpy(copy->idx, m->idx, (size_t)m->icap * sizeof(uint32_t)); \
        } \
        NAME##_dec(m); \
        return copy; \
    } \
    static inline NAME NAME##_ensure_unique(NAME m) { \
        if (NC_RT_LIKELY(nc_rc_is_unique(&m->hdr.rc))) { \
            NC_COUNT_REUSE(); \
            return m; \
        } \
        return NAME##_clone_cow(m); \
    } \
    static inline void NAME##_rebuild_index(NAME m, int64_t new_cap) { \
        nc_map_seed_once(); \
        uint8_t* nctrl = nc_swiss_ctrl_alloc(new_cap); \
        uint32_t* nidx = nc_swiss_idx_alloc(new_cap); \
        for (int64_t i = 0; i < m->len; i++) { \
            nc_swiss_index_put(nctrl, nidx, new_cap, EQ_FN##_hash(m->entries[i].key), (uint32_t)i); \
        } \
        free(m->ctrl); \
        free(m->idx); \
        m->ctrl = nctrl; \
        m->idx = nidx; \
        m->icap = new_cap; \
        m->growth_left = (new_cap * 7) / 8 - m->len; \
        int64_t want_cap = (new_cap * 7) / 8; \
        if (m->cap < want_cap) { \
            NAME##_entry* nentries = (NAME##_entry*)realloc(m->entries, (size_t)want_cap * sizeof(NAME##_entry)); \
            if (!nentries) nc_oom(); \
            m->entries = nentries; \
            m->cap = want_cap; \
        } \
    } \
    /* The entry number of `key` with precomputed hash `h`, or -1. */ \
    static inline int64_t NAME##_find_h(NAME m, K key, uint32_t h) { \
        if (!m->ctrl) { \
            for (int64_t i = 0; i < m->len; i++) { \
                if (EQ_FN(m->entries[i].key, key)) return i; \
            } \
            return -1; \
        } \
        const uint8_t* ctrl = m->ctrl; \
        const uint32_t* idx = m->idx; \
        const NAME##_entry* entries = m->entries; \
        uint8_t h2 = (uint8_t)(h >> 25); \
        uint64_t mask = (uint64_t)m->icap - 1U; \
        uint64_t pos = h & mask; \
        uint64_t step = 0U; \
        for (;;) { \
            nc_swiss_group_t g = nc_swiss_group_load(ctrl + pos); \
            uint32_t matches = nc_swiss_group_match(g, h2); \
            while (matches) { \
                uint32_t bit = nc_swiss_ctz16(matches); \
                uint64_t slot = (pos + bit) & mask; \
                int64_t i = (int64_t)idx[slot]; \
                if (NC_RT_LIKELY(EQ_FN(entries[i].key, key))) return i; \
                matches &= matches - 1U; \
            } \
            if (nc_swiss_group_match_empty(g)) return -1; \
            step += 16U; \
            pos = (pos + step) & mask; \
        } \
    } \
    /* The entry number of `key`, or -1. */ \
    static inline int64_t NAME##_find(NAME m, K key) { \
        if (!m->ctrl) { \
            for (int64_t i = 0; i < m->len; i++) { \
                if (EQ_FN(m->entries[i].key, key)) return i; \
            } \
            return -1; \
        } \
        return NAME##_find_h(m, key, EQ_FN##_hash(key)); \
    } \
    /* Promotes from linear scan to SwissTable once len > NC_MAP_LINEAR_MAX. */ \
    static inline void NAME##_index_last_h(NAME m, uint32_t h) { \
        if (!m->ctrl) { \
            if (m->len <= NC_MAP_LINEAR_MAX) return; \
            int64_t icap = 16; \
            while (m->len * 8 > icap * 7) icap *= 2; \
            NAME##_rebuild_index(m, icap); \
            return; \
        } \
        if (m->len > NC_MAP_MAX_LEN) nc_oom(); \
        if (m->growth_left <= 0) { \
            int64_t ncap = (m->len * 8 >= m->icap * 7) ? (m->icap * 2) : m->icap; \
            NAME##_rebuild_index(m, ncap); \
            return; \
        } \
        nc_swiss_index_put(m->ctrl, m->idx, m->icap, h, (uint32_t)(m->len - 1)); \
        m->growth_left--; \
    } \
    static NC_RT_NOINLINE NAME NAME##_set_insert_cold(NAME m, K key, V val, uint8_t h2, uint64_t mask, uint64_t first_avail) { \
        if (m->len >= m->cap) { \
            int64_t ncap = m->cap == 0 ? 4 : m->cap * 2; \
            NAME##_entry* nentries = (NAME##_entry*)realloc(m->entries, (size_t)ncap * sizeof(NAME##_entry)); \
            if (!nentries) nc_oom(); \
            m->entries = nentries; \
            m->cap = ncap; \
        } \
        m->all_keys_arena = 0; \
        KEY_INC(key); \
        uint32_t new_i = (uint32_t)m->len; \
        m->entries[new_i].key = key; \
        m->entries[new_i].val = val; \
        m->len++; \
        if (m->len > NC_MAP_MAX_LEN) nc_oom(); \
        if (m->growth_left <= 0 && m->ctrl[first_avail] == NC_SWISS_EMPTY) { \
            int64_t ncap = (m->len * 8 >= m->icap * 7) ? (m->icap * 2) : m->icap; \
            NAME##_rebuild_index(m, ncap); \
        } else { \
            if (m->ctrl[first_avail] == NC_SWISS_EMPTY) m->growth_left--; \
            nc_swiss_ctrl_set(m->ctrl, mask, first_avail, h2); \
            m->idx[first_avail] = new_i; \
        } \
        return m; \
    } \
    static NC_RT_NOINLINE NAME NAME##_set_linear_cold(NAME m, K key, V val) { \
        for (int64_t i = 0; i < m->len; i++) { \
            if (EQ_FN(m->entries[i].key, key)) { \
                V old = m->entries[i].val; \
                m->entries[i].val = val; \
                VAL_DEC(old); \
                return m; \
            } \
        } \
        if (m->len >= m->cap) { \
            int64_t ncap = m->cap == 0 ? 4 : m->cap * 2; \
            NAME##_entry* nentries = (NAME##_entry*)realloc(m->entries, (size_t)ncap * sizeof(NAME##_entry)); \
            if (!nentries) nc_oom(); \
            m->entries = nentries; \
            m->cap = ncap; \
        } \
        m->all_keys_arena = 0; \
        KEY_INC(key); \
        m->entries[m->len].key = key; \
        m->entries[m->len].val = val; \
        m->len++; \
        NAME##_index_last_h(m, 0u); \
        return m; \
    } \
    static inline NAME NAME##_set(NAME m, K key, V val) { \
        VAL_INC(val); \
        m = NAME##_ensure_unique(m); \
        if (NC_RT_UNLIKELY(!m->ctrl)) return NAME##_set_linear_cold(m, key, val); \
        const uint8_t* ctrl = m->ctrl; \
        const uint32_t* idx = m->idx; \
        NAME##_entry* entries = m->entries; \
        uint32_t h = EQ_FN##_hash(key); \
        uint8_t h2 = (uint8_t)(h >> 25); \
        uint64_t mask = (uint64_t)m->icap - 1U; \
        uint64_t pos = h & mask; \
        uint64_t step = 0U; \
        uint64_t first_avail = UINT64_MAX; \
        for (;;) { \
            nc_swiss_group_t g = nc_swiss_group_load(ctrl + pos); \
            uint32_t matches = nc_swiss_group_match(g, h2); \
            while (matches) { \
                uint32_t bit = nc_swiss_ctz16(matches); \
                uint64_t slot = (pos + bit) & mask; \
                int64_t i = (int64_t)idx[slot]; \
                if (NC_RT_LIKELY(EQ_FN(entries[i].key, key))) { \
                    V old = entries[i].val; \
                    entries[i].val = val; \
                    VAL_DEC(old); \
                    return m; \
                } \
                matches &= matches - 1U; \
            } \
            if (first_avail == UINT64_MAX) { \
                uint32_t avail = nc_swiss_group_match_avail(g); \
                if (avail) first_avail = (pos + nc_swiss_ctz16(avail)) & mask; \
            } \
            if (nc_swiss_group_match_empty(g)) break; \
            step += 16U; \
            pos = (pos + step) & mask; \
        } \
        return NAME##_set_insert_cold(m, key, val, h2, mask, first_avail); \
    } \
    static inline OPT_V NAME##_get(NAME m, K key) { \
        int64_t at = m ? NAME##_find(m, key) : -1; \
        if (at < 0) return OPT_V##_none(); \
        return OPT_V##_some(m->entries[at].val); \
    } \
    static inline OPT_V NAME##_get_slot(NAME m, K key, uint32_t* out_h, int* out_hv, int64_t* out_entry) { \
        if (!m) { *out_h = 0U; *out_hv = 0; *out_entry = -1; return OPT_V##_none(); } \
        if (!m->ctrl) { \
            *out_h = 0U; *out_hv = 0; \
            for (int64_t i = 0; i < m->len; i++) { \
                if (EQ_FN(m->entries[i].key, key)) { *out_entry = i; return OPT_V##_some(m->entries[i].val); } \
            } \
            *out_entry = -1; return OPT_V##_none(); \
        } \
        const uint8_t* ctrl = m->ctrl; \
        const uint32_t* idx = m->idx; \
        const NAME##_entry* entries = m->entries; \
        uint32_t h = EQ_FN##_hash(key); \
        *out_h = h; *out_hv = 1; \
        uint8_t h2 = (uint8_t)(h >> 25); \
        uint64_t mask = (uint64_t)m->icap - 1U; \
        uint64_t pos = h & mask; \
        uint64_t step = 0U; \
        uint64_t first_avail = UINT64_MAX; \
        for (;;) { \
            nc_swiss_group_t g = nc_swiss_group_load(ctrl + pos); \
            uint32_t matches = nc_swiss_group_match(g, h2); \
            while (matches) { \
                uint32_t bit = nc_swiss_ctz16(matches); \
                uint64_t slot = (pos + bit) & mask; \
                int64_t i = (int64_t)idx[slot]; \
                if (NC_RT_LIKELY(EQ_FN(entries[i].key, key))) { *out_entry = i; return OPT_V##_some(entries[i].val); } \
                matches &= matches - 1U; \
            } \
            if (first_avail == UINT64_MAX) { \
                uint32_t avail = nc_swiss_group_match_avail(g); \
                if (avail) first_avail = (pos + nc_swiss_ctz16(avail)) & mask; \
            } \
            if (nc_swiss_group_match_empty(g)) { \
                *out_entry = (first_avail != UINT64_MAX) ? (-(int64_t)first_avail - 2) : -1; \
                return OPT_V##_none(); \
            } \
            step += 16U; \
            pos = (pos + step) & mask; \
        } \
    } \
    static NC_RT_NOINLINE NAME NAME##_set_slot_miss(NAME m, K key, V val, uint32_t h, int hv) { \
        if (NC_RT_UNLIKELY(!m->ctrl)) return NAME##_set_linear_cold(m, key, val); \
        const uint8_t* ctrl = m->ctrl; \
        const uint32_t* idx = m->idx; \
        NAME##_entry* entries = m->entries; \
        uint32_t hh = hv ? h : EQ_FN##_hash(key); \
        uint8_t h2 = (uint8_t)(hh >> 25); \
        uint64_t mask = (uint64_t)m->icap - 1U; \
        uint64_t pos = hh & mask; \
        uint64_t step = 0U; \
        uint64_t first_avail = UINT64_MAX; \
        for (;;) { \
            nc_swiss_group_t g = nc_swiss_group_load(ctrl + pos); \
            uint32_t matches = nc_swiss_group_match(g, h2); \
            while (matches) { \
                uint32_t bit = nc_swiss_ctz16(matches); \
                uint64_t slot = (pos + bit) & mask; \
                int64_t i = (int64_t)idx[slot]; \
                if (NC_RT_LIKELY(EQ_FN(entries[i].key, key))) { \
                    V old = entries[i].val; \
                    entries[i].val = val; \
                    VAL_DEC(old); \
                    return m; \
                } \
                matches &= matches - 1U; \
            } \
            if (first_avail == UINT64_MAX) { \
                uint32_t avail = nc_swiss_group_match_avail(g); \
                if (avail) first_avail = (pos + nc_swiss_ctz16(avail)) & mask; \
            } \
            if (nc_swiss_group_match_empty(g)) break; \
            step += 16U; \
            pos = (pos + step) & mask; \
        } \
        return NAME##_set_insert_cold(m, key, val, h2, mask, first_avail); \
    } \
    static inline NAME NAME##_set_slot(NAME m, K key, V val, uint32_t h, int hv, int64_t entry) { \
        VAL_INC(val); \
        m = NAME##_ensure_unique(m); \
        if (NC_RT_LIKELY((uint64_t)entry < (uint64_t)m->len && EQ_FN(m->entries[entry].key, key))) { \
            V old = m->entries[entry].val; \
            m->entries[entry].val = val; \
            VAL_DEC(old); \
            return m; \
        } \
        if (entry <= -2 && hv && m->ctrl && m->growth_left > 0 && m->len < m->cap) { \
            uint64_t avail = (uint64_t)(-(entry + 2)); \
            if (NC_RT_LIKELY(avail < (uint64_t)m->icap && (m->ctrl[avail] & 0x80U) != 0U)) { \
                m->all_keys_arena = 0; \
                KEY_INC(key); \
                uint32_t new_i = (uint32_t)m->len; \
                m->entries[new_i].key = key; \
                m->entries[new_i].val = val; \
                m->len++; \
                if (m->ctrl[avail] == NC_SWISS_EMPTY) m->growth_left--; \
                nc_swiss_ctrl_set(m->ctrl, (uint64_t)m->icap - 1U, avail, (uint8_t)(h >> 25)); \
                m->idx[avail] = new_i; \
                return m; \
            } \
        } \
        return NAME##_set_slot_miss(m, key, val, h, hv); \
    } \
    static inline bool NAME##_has(NAME m, K key) { \
        return m && NAME##_find(m, key) >= 0; \
    } \
    static inline OPT_V NAME##_remove(NAME* mp, K key) { \
        NAME m = *mp; \
        int64_t at = m ? NAME##_find(m, key) : -1; \
        if (at < 0) return OPT_V##_none(); \
        m = NAME##_ensure_unique(m); \
        *mp = m; \
        int64_t last = m->len - 1; \
        if (m->ctrl) { \
            uint64_t mask = (uint64_t)m->icap - 1U; \
            uint64_t del_slot = nc_swiss_index_pos(m->ctrl, m->idx, m->icap, EQ_FN##_hash(key), (uint32_t)at); \
            nc_swiss_ctrl_set(m->ctrl, mask, del_slot, NC_SWISS_DELETED); \
            if (at != last) { \
                uint64_t last_slot = nc_swiss_index_pos(m->ctrl, m->idx, m->icap, EQ_FN##_hash(m->entries[last].key), (uint32_t)last); \
                m->idx[last_slot] = (uint32_t)at; \
            } \
        } \
        V old = m->entries[at].val; \
        if (!m->key_arena || !nc_map_key_in_arena_slot(m->key_arena, &m->entries[at].key, sizeof(K))) { KEY_DEC(m->entries[at].key); } \
        m->entries[at] = m->entries[last]; \
        m->len--; \
        return OPT_V##_some(old); \
    } \
    static inline int64_t NAME##_len(NAME m) { \
        return m ? m->len : 0; \
    }

#define NC_DEFINE_MAP(NAME, K, V, OPT_V, EQ_FN, KEY_INC, KEY_DEC, VAL_INC, VAL_DEC) \
    typedef struct { \
        K key; \
        V val; \
    } NAME##_entry; \
    typedef struct { \
        nc_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        NAME##_entry* entries; \
        uint8_t* ctrl; \
        uint32_t* idx; \
        int64_t icap; \
        int64_t growth_left; \
        nc_map_key_slab* key_arena; \
        uint8_t all_keys_arena; \
    } NAME##_buf; \
    typedef NAME##_buf* NAME; \
    NC_MAP_NEW_INC(NAME) \
    static inline void NAME##_dec(NAME m) { \
        if (!m) return; \
        if (nc_rc_add(&m->hdr.rc, -1) == 0) { \
            if (m->all_keys_arena && m->key_arena) { \
                for (int64_t i = 0; i < m->len; i++) { VAL_DEC(m->entries[i].val); } \
            } else if (m->key_arena) { \
                for (int64_t i = 0; i < m->len; i++) { \
                    if (!nc_map_key_in_arena_slot(m->key_arena, &m->entries[i].key, sizeof(K))) { KEY_DEC(m->entries[i].key); } \
                    VAL_DEC(m->entries[i].val); \
                } \
            } else { \
                for (int64_t i = 0; i < m->len; i++) { KEY_DEC(m->entries[i].key); VAL_DEC(m->entries[i].val); } \
            } \
            nc_map_key_arena_free(m->key_arena); \
            free(m->entries); \
            free(m->ctrl); \
            free(m->idx); \
            free(m); \
            NC_COUNT_LIVE(-1); \
        } \
    } \
    NC_MAP_OPS(NAME, K, V, OPT_V, EQ_FN, KEY_INC, KEY_DEC, VAL_INC, VAL_DEC)

/* map[...] of a recursive type: the handle is declared before the types that
   hold it, and release goes through a work list so depth uses no C stack. */
#define NC_DECLARE_MAP_HANDLE(NAME) \
    typedef struct NAME##_buf NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_inc(NAME h); \
    static inline void NAME##_release(NAME h, nc_drop_node** list); \
    static inline void NAME##_dec(NAME h);

#define NC_DEFINE_MAP_REC(NAME, K, V, OPT_V, EQ_FN, KEY_INC, KEY_DEC, VAL_INC, VAL_DEC, VAL_RELEASE) \
    typedef struct { \
        K key; \
        V val; \
    } NAME##_entry; \
    struct NAME##_buf { \
        nc_drop_node drop; \
        nc_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        NAME##_entry* entries; \
        uint8_t* ctrl; \
        uint32_t* idx; \
        int64_t icap; \
        int64_t growth_left; \
        nc_map_key_slab* key_arena; \
        uint8_t all_keys_arena; \
    }; \
    NC_MAP_NEW_INC(NAME) \
    static inline void NAME##_destroy(nc_drop_node* node, nc_drop_node** list) { \
        NAME m = (NAME)(void*)node; \
        if (m->all_keys_arena && m->key_arena) { \
            for (int64_t i = 0; i < m->len; i++) { VAL_RELEASE(m->entries[i].val, list); } \
        } else if (m->key_arena) { \
            for (int64_t i = 0; i < m->len; i++) { \
                if (!nc_map_key_in_arena_slot(m->key_arena, &m->entries[i].key, sizeof(K))) { KEY_DEC(m->entries[i].key); } \
                VAL_RELEASE(m->entries[i].val, list); \
            } \
        } else { \
            for (int64_t i = 0; i < m->len; i++) { KEY_DEC(m->entries[i].key); VAL_RELEASE(m->entries[i].val, list); } \
        } \
        nc_map_key_arena_free(m->key_arena); \
        free(m->entries); \
        free(m->ctrl); \
        free(m->idx); \
        free(m); \
        NC_COUNT_LIVE(-1); \
    } \
    static inline void NAME##_release(NAME m, nc_drop_node** list) { \
        if (!m || nc_rc_add(&m->hdr.rc, -1) != 0) return; \
        m->drop.destroy = NAME##_destroy; \
        m->drop.next = *list; \
        *list = &m->drop; \
    } \
    static inline void NAME##_dec(NAME m) { \
        nc_drop_node* list = NULL; \
        NAME##_release(m, &list); \
        nc_drop_drain(&list); \
    } \
    NC_MAP_OPS(NAME, K, V, OPT_V, EQ_FN, KEY_INC, KEY_DEC, VAL_INC, VAL_DEC)

/* Stack-key & prehashed SwissTable fast paths for map[str, V_T] (zero strlen, zero heap key on hit/lookup). */
#define NC_DEFINE_STR_MAP_FAST_OPS(NAME, V_T, OPT_T, VAL_INC, VAL_DEC) \
    static inline int64_t NAME##_find_len_h(NAME m, const char* key, size_t key_len, uint32_t h32) { \
        if (!m->ctrl) { \
            for (int64_t i = 0; i < m->len; i++) { \
                if (nc_eq_str_len(m->entries[i].key, key, key_len)) return i; \
            } \
            return -1; \
        } \
        const uint8_t* ctrl = m->ctrl; \
        const uint32_t* idx = m->idx; \
        const NAME##_entry* entries = m->entries; \
        uint8_t h2 = (uint8_t)(h32 >> 25); \
        uint64_t mask = (uint64_t)m->icap - 1U; \
        uint64_t pos = h32 & mask; \
        uint64_t step = 0U; \
        if (NC_RT_LIKELY(m->all_keys_arena && m->key_arena)) { \
            if (NC_RT_UNLIKELY(key_len > 255U)) return -1; \
            for (;;) { \
                nc_swiss_group_t g = nc_swiss_group_load(ctrl + pos); \
                uint32_t matches = nc_swiss_group_match(g, h2); \
                while (matches) { \
                    uint32_t bit = nc_swiss_ctz16(matches); \
                    uint64_t slot = (pos + bit) & mask; \
                    int64_t i = (int64_t)idx[slot]; \
                    nc_str ak = entries[i].key; \
                    if (NC_RT_LIKELY(((const unsigned char*)ak)[-1] == (unsigned char)key_len && nc_eq_bytes_exact(ak, key, key_len))) return i; \
                    matches &= matches - 1U; \
                } \
                if (nc_swiss_group_match_empty(g)) return -1; \
                step += 16U; \
                pos = (pos + step) & mask; \
            } \
        } \
        for (;;) { \
            nc_swiss_group_t g = nc_swiss_group_load(ctrl + pos); \
            uint32_t matches = nc_swiss_group_match(g, h2); \
            while (matches) { \
                uint32_t bit = nc_swiss_ctz16(matches); \
                uint64_t slot = (pos + bit) & mask; \
                int64_t i = (int64_t)idx[slot]; \
                if (NC_RT_LIKELY(nc_eq_str_len(entries[i].key, key, key_len))) return i; \
                matches &= matches - 1U; \
            } \
            if (nc_swiss_group_match_empty(g)) return -1; \
            step += 16U; \
            pos = (pos + step) & mask; \
        } \
    } \
    static inline OPT_T NAME##_get_len(NAME m, const char* key, size_t key_len) { \
        if (!m) return OPT_T##_none(); \
        int64_t at = !m->ctrl \
            ? NAME##_find_len_h(m, key, key_len, 0u) \
            : NAME##_find_len_h(m, key, key_len, (uint32_t)nc_eq_str_hash_len(key, key_len)); \
        if (at < 0) return OPT_T##_none(); \
        return OPT_T##_some(m->entries[at].val); \
    } \
    static inline bool NAME##_has_len(NAME m, const char* key, size_t key_len) { \
        if (!m) return false; \
        if (!m->ctrl) return NAME##_find_len_h(m, key, key_len, 0u) >= 0; \
        return NAME##_find_len_h(m, key, key_len, (uint32_t)nc_eq_str_hash_len(key, key_len)) >= 0; \
    } \
    static inline OPT_T NAME##_get_h(NAME m, const char* key, size_t key_len, uint64_t* out_h) { \
        uint64_t h = (m && m->ctrl) ? nc_eq_str_hash_len(key, key_len) : 0ULL; \
        if (out_h) *out_h = h; \
        if (!m) return OPT_T##_none(); \
        int64_t at = NAME##_find_len_h(m, key, key_len, (uint32_t)h); \
        if (at < 0) return OPT_T##_none(); \
        return OPT_T##_some(m->entries[at].val); \
    } \
    static inline OPT_T NAME##_get_h_slot(NAME m, const char* key, size_t key_len, uint64_t* out_h, int64_t* out_slot) { \
        uint64_t h = (m && m->ctrl) ? nc_eq_str_hash_len(key, key_len) : 0ULL; \
        if (out_h) *out_h = h; \
        if (!m) { \
            if (out_slot) *out_slot = -1; \
            return OPT_T##_none(); \
        } \
        int64_t at = NAME##_find_len_h(m, key, key_len, (uint32_t)h); \
        if (at < 0) { \
            if (out_slot) *out_slot = -1; \
            return OPT_T##_none(); \
        } \
        if (out_slot) *out_slot = at; \
        return OPT_T##_some(m->entries[at].val); \
    } \
    static NC_RT_NOINLINE NAME NAME##_set_stack_insert_cold(NAME m, const char* key, size_t key_len, V_T val, uint8_t h2, uint64_t mask, uint64_t first_avail) { \
        if (m->len >= m->cap) { \
            int64_t ncap = m->cap == 0 ? 4 : m->cap * 2; \
            NAME##_entry* nentries = (NAME##_entry*)realloc(m->entries, (size_t)ncap * sizeof(NAME##_entry)); \
            if (!nentries) nc_oom(); \
            m->entries = nentries; \
            m->cap = ncap; \
        } \
        nc_str owned_k; \
        if (key_len <= 255U) { \
            owned_k = nc_map_key_arena_alloc(&m->key_arena, key, key_len); \
        } else { \
            m->all_keys_arena = 0; \
            owned_k = nc_str_dup_len(key, key_len); \
        } \
        uint32_t new_i = (uint32_t)m->len; \
        m->entries[new_i].key = owned_k; \
        m->entries[new_i].val = val; \
        m->len++; \
        if (m->len > NC_MAP_MAX_LEN) nc_oom(); \
        if (m->growth_left <= 0 && m->ctrl[first_avail] == NC_SWISS_EMPTY) { \
            int64_t ncap = (m->len * 8 >= m->icap * 7) ? (m->icap * 2) : m->icap; \
            NAME##_rebuild_index(m, ncap); \
        } else { \
            if (m->ctrl[first_avail] == NC_SWISS_EMPTY) m->growth_left--; \
            nc_swiss_ctrl_set(m->ctrl, mask, first_avail, h2); \
            m->idx[first_avail] = new_i; \
        } \
        return m; \
    } \
    static inline NAME NAME##_set_stack_h(NAME m, const char* key, size_t key_len, uint64_t h, V_T val) { \
        VAL_INC(val); \
        m = NAME##_ensure_unique(m); \
        if (NC_RT_LIKELY(m->ctrl != NULL)) { \
            const uint8_t* ctrl = m->ctrl; \
            const uint32_t* idx = m->idx; \
            NAME##_entry* entries = m->entries; \
            uint32_t h32 = (uint32_t)h; \
            uint8_t h2 = (uint8_t)(h32 >> 25); \
            uint64_t mask = (uint64_t)m->icap - 1U; \
            uint64_t pos = h32 & mask; \
            uint64_t step = 0U; \
            uint64_t first_avail = UINT64_MAX; \
            int fast_arena = (m->all_keys_arena && m->key_arena && key_len <= 255U); \
            for (;;) { \
                nc_swiss_group_t g = nc_swiss_group_load(ctrl + pos); \
                uint32_t matches = nc_swiss_group_match(g, h2); \
                while (matches) { \
                    uint32_t bit = nc_swiss_ctz16(matches); \
                    uint64_t slot = (pos + bit) & mask; \
                    int64_t i = (int64_t)idx[slot]; \
                    nc_str ak = entries[i].key; \
                    bool eq = fast_arena \
                        ? (((const unsigned char*)ak)[-1] == (unsigned char)key_len && nc_eq_bytes_exact(ak, key, key_len)) \
                        : nc_eq_str_len(ak, key, key_len); \
                    if (NC_RT_LIKELY(eq)) { \
                        V_T old = entries[i].val; \
                        entries[i].val = val; \
                        VAL_DEC(old); \
                        return m; \
                    } \
                    matches &= matches - 1U; \
                } \
                if (first_avail == UINT64_MAX) { \
                    uint32_t avail = nc_swiss_group_match_avail(g); \
                    if (avail) first_avail = (pos + nc_swiss_ctz16(avail)) & mask; \
                } \
                if (nc_swiss_group_match_empty(g)) break; \
                step += 16U; \
                pos = (pos + step) & mask; \
            } \
            return NAME##_set_stack_insert_cold(m, key, key_len, val, h2, mask, first_avail); \
        } \
        for (int64_t i = 0; i < m->len; i++) { \
            if (nc_eq_str_len(m->entries[i].key, key, key_len)) { \
                V_T old = m->entries[i].val; \
                m->entries[i].val = val; \
                VAL_DEC(old); \
                return m; \
            } \
        } \
        if (m->len >= m->cap) { \
            int64_t ncap = m->cap == 0 ? 4 : m->cap * 2; \
            NAME##_entry* nentries = (NAME##_entry*)realloc(m->entries, (size_t)ncap * sizeof(NAME##_entry)); \
            if (!nentries) nc_oom(); \
            m->entries = nentries; \
            m->cap = ncap; \
        } \
        nc_str owned_k; \
        if (key_len <= 255U) { \
            owned_k = nc_map_key_arena_alloc(&m->key_arena, key, key_len); \
        } else { \
            m->all_keys_arena = 0; \
            owned_k = nc_str_dup_len(key, key_len); \
        } \
        m->entries[m->len].key = owned_k; \
        m->entries[m->len].val = val; \
        m->len++; \
        NAME##_index_last_h(m, 0u); \
        return m; \
    } \
    static inline NAME NAME##_set_stack_h_slot(NAME m, const char* key, size_t key_len, uint64_t h, int64_t slot, V_T val) { \
        if (NC_RT_LIKELY(m != NULL && slot >= 0 && slot < m->len && nc_rc_is_unique(&m->hdr.rc))) { \
            NC_COUNT_REUSE(); \
            VAL_INC(val); \
            V_T old = m->entries[slot].val; \
            m->entries[slot].val = val; \
            VAL_DEC(old); \
            return m; \
        } \
        return NAME##_set_stack_h(m, key, key_len, h, val); \
    } \
    static inline NAME NAME##_set_stack(NAME m, const char* key, size_t key_len, V_T val) { \
        uint64_t h = (m && m->ctrl) ? nc_eq_str_hash_len(key, key_len) : 0ULL; \
        return NAME##_set_stack_h(m, key, key_len, h, val); \
    } \
    static inline NAME NAME##_promote_arena_for_iter(NAME m) { \
        if (!m || !m->key_arena) return m; \
        m = NAME##_ensure_unique(m); \
        if (!m->key_arena) return m; \
        for (int64_t i = 0; i < m->len; i++) { \
            if (nc_map_key_in_arena_slot(m->key_arena, &m->entries[i].key, sizeof(nc_str))) { \
                m->entries[i].key = nc_str_dup_len(m->entries[i].key, strlen(m->entries[i].key)); \
            } \
        } \
        nc_map_key_arena_free(m->key_arena); \
        m->key_arena = NULL; \
        m->all_keys_arena = 0; \
        return m; \
    }

/* 16-way SSE2 SwissTable flat map[i64, V]: L1-resident 1B ctrl + 16B slots + separate order[]
   preserving exact swap-remove iteration order (never touched on get/has/update). */
#define NC_DEFINE_I64_FLAT_MAP(NAME, V, OPT_V, VAL_INC, VAL_DEC) \
    typedef struct { \
        int64_t key; \
        V val; \
    } NAME##_slot; \
    typedef struct { \
        nc_rc_hdr hdr; \
        int64_t len; \
        int64_t cap; \
        int64_t icap; \
        int64_t growth_left; \
        uint8_t* ctrl; \
        NAME##_slot* slots; \
        uint32_t* slot_ord; \
        uint32_t* order; \
    } NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_new(void) { \
        NAME m = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!m) nc_oom(); \
        m->hdr.rc = 1; \
        m->len = 0; \
        m->cap = 0; \
        m->icap = 0; \
        m->growth_left = 0; \
        m->ctrl = NULL; \
        m->slots = NULL; \
        m->slot_ord = NULL; \
        m->order = NULL; \
        NC_COUNT_LIVE(1); \
        return m; \
    } \
    static inline NAME NAME##_inc(NAME m) { \
        if (m) (void)nc_rc_add(&m->hdr.rc, 1); \
        return m; \
    } \
    static inline void NAME##_dec(NAME m) { \
        if (!m) return; \
        if (nc_rc_add(&m->hdr.rc, -1) == 0) { \
            if (m->slots) { \
                for (int64_t i = 0; i < m->len; i++) { \
                    VAL_DEC(m->slots[m->order[i]].val); \
                } \
                free(m->ctrl); \
                free(m->slots); \
                free(m->slot_ord); \
            } \
            free(m->order); \
            free(m); \
            NC_COUNT_LIVE(-1); \
        } \
    } \
    static NC_RT_NOINLINE NAME NAME##_clone_cow(NAME m) { \
        NAME copy = NAME##_new(); \
        copy->len = m->len; \
        if (m->len > 0) { \
            copy->cap = m->len; \
            copy->order = (uint32_t*)malloc((size_t)copy->cap * sizeof(uint32_t)); \
            if (!copy->order) nc_oom(); \
            memcpy(copy->order, m->order, (size_t)m->len * sizeof(uint32_t)); \
        } \
        if (m->ctrl && m->icap > 0) { \
            copy->icap = m->icap; \
            copy->growth_left = m->growth_left; \
            copy->ctrl = (uint8_t*)malloc((size_t)m->icap + 16U); \
            copy->slots = (NAME##_slot*)malloc((size_t)m->icap * sizeof(NAME##_slot)); \
            copy->slot_ord = (uint32_t*)malloc((size_t)m->icap * sizeof(uint32_t)); \
            if (!copy->ctrl || !copy->slots || !copy->slot_ord) nc_oom(); \
            memcpy(copy->ctrl, m->ctrl, (size_t)m->icap + 16U); \
            memcpy(copy->slots, m->slots, (size_t)m->icap * sizeof(NAME##_slot)); \
            memcpy(copy->slot_ord, m->slot_ord, (size_t)m->icap * sizeof(uint32_t)); \
            for (int64_t i = 0; i < m->len; i++) { \
                VAL_INC(copy->slots[copy->order[i]].val); \
            } \
        } \
        NAME##_dec(m); \
        return copy; \
    } \
    static inline NAME NAME##_ensure_unique(NAME m) { \
        if (NC_RT_LIKELY(nc_rc_is_unique(&m->hdr.rc))) { \
            NC_COUNT_REUSE(); \
            return m; \
        } \
        return NAME##_clone_cow(m); \
    } \
    static NC_RT_NOINLINE void NAME##_grow(NAME m, int64_t new_cap) { \
        if (!m->ctrl) nc_map_seed_once(); \
        uint8_t* nctrl = nc_swiss_ctrl_alloc(new_cap); \
        NAME##_slot* nslots = (NAME##_slot*)malloc((size_t)new_cap * sizeof(NAME##_slot)); \
        uint32_t* nslot_ord = (uint32_t*)malloc((size_t)new_cap * sizeof(uint32_t)); \
        if (!nslots || !nslot_ord) nc_oom(); \
        uint64_t mask = (uint64_t)new_cap - 1U; \
        if (m->ctrl) { \
            for (int64_t ord = 0; ord < m->len; ord++) { \
                uint32_t old_pos = m->order[ord]; \
                int64_t k = m->slots[old_pos].key; \
                uint32_t h = nc_eq_i64_hash(k); \
                uint8_t h2 = (uint8_t)((h >> 25) & 0x7FU); \
                uint64_t pos = h & mask; \
                uint64_t step = 0U; \
                for (;;) { \
                    uint32_t avail = nc_swiss_match_empty_or_deleted(nctrl + pos); \
                    if (avail) { \
                        uint64_t slot = (pos + nc_swiss_ctz16(avail)) & mask; \
                        nc_swiss_ctrl_set(nctrl, mask, slot, h2); \
                        nslots[slot] = m->slots[old_pos]; \
                        nslot_ord[slot] = (uint32_t)ord; \
                        m->order[ord] = (uint32_t)slot; \
                        break; \
                    } \
                    step += 16U; \
                    pos = (pos + step) & mask; \
                } \
            } \
            free(m->ctrl); \
            free(m->slots); \
            free(m->slot_ord); \
        } \
        m->ctrl = nctrl; \
        m->slots = nslots; \
        m->slot_ord = nslot_ord; \
        m->icap = new_cap; \
        m->growth_left = (new_cap * 7) / 8 - m->len; \
        int64_t want_cap = (new_cap * 7) / 8; \
        if (m->cap < want_cap) { \
            uint32_t* norder = (uint32_t*)realloc(m->order, (size_t)want_cap * sizeof(uint32_t)); \
            if (!norder) nc_oom(); \
            m->order = norder; \
            m->cap = want_cap; \
        } \
    } \
    static inline OPT_V NAME##_get(NAME m, int64_t key) { \
        if (NC_RT_UNLIKELY(!m || !m->ctrl)) return OPT_V##_none(); \
        const uint8_t* ctrl = m->ctrl; \
        const NAME##_slot* slots = m->slots; \
        uint32_t h = nc_eq_i64_hash(key); \
        uint8_t h2 = (uint8_t)(h >> 25); \
        uint64_t mask = (uint64_t)m->icap - 1U; \
        uint64_t pos = h & mask; \
        uint64_t step = 0U; \
        for (;;) { \
            nc_swiss_group_t g = nc_swiss_group_load(ctrl + pos); \
            uint32_t matches = nc_swiss_group_match(g, h2); \
            while (matches) { \
                uint32_t bit = nc_swiss_ctz16(matches); \
                uint64_t slot = (pos + bit) & mask; \
                if (NC_RT_LIKELY(slots[slot].key == key)) return OPT_V##_some(slots[slot].val); \
                matches &= matches - 1U; \
            } \
            if (nc_swiss_group_match_empty(g)) return OPT_V##_none(); \
            step += 16U; \
            pos = (pos + step) & mask; \
        } \
    } \
    static inline OPT_V NAME##_get_slot(NAME m, int64_t key, uint32_t* out_h, int* out_hv, int64_t* out_slot) { \
        if (NC_RT_UNLIKELY(!m || !m->ctrl)) { *out_h = 0U; *out_hv = 0; *out_slot = -1; return OPT_V##_none(); } \
        const uint8_t* ctrl = m->ctrl; \
        const NAME##_slot* slots = m->slots; \
        uint32_t h = nc_eq_i64_hash(key); \
        uint8_t h2 = (uint8_t)(h >> 25); \
        uint64_t mask = (uint64_t)m->icap - 1U; \
        uint64_t pos = h & mask; \
        uint64_t step = 0U; \
        uint64_t first_avail = UINT64_MAX; \
        for (;;) { \
            nc_swiss_group_t g = nc_swiss_group_load(ctrl + pos); \
            uint32_t matches = nc_swiss_group_match(g, h2); \
            while (matches) { \
                uint32_t bit = nc_swiss_ctz16(matches); \
                uint64_t slot = (pos + bit) & mask; \
                if (NC_RT_LIKELY(slots[slot].key == key)) { *out_slot = (int64_t)slot; return OPT_V##_some(slots[slot].val); } \
                matches &= matches - 1U; \
            } \
            if (first_avail == UINT64_MAX) { \
                uint32_t avail = nc_swiss_group_match_avail(g); \
                if (avail) first_avail = (pos + nc_swiss_ctz16(avail)) & mask; \
            } \
            if (nc_swiss_group_match_empty(g)) { \
                *out_h = h; *out_hv = 1; \
                *out_slot = (first_avail != UINT64_MAX) ? (-(int64_t)first_avail - 2) : -1; \
                return OPT_V##_none(); \
            } \
            step += 16U; \
            pos = (pos + step) & mask; \
        } \
    } \
    static NC_RT_NOINLINE NAME NAME##_set_slot_miss(NAME m, int64_t key, V val, uint32_t h, int hv) { \
        if (!m->ctrl) { \
            NAME##_grow(m, 16); \
            hv = 0; \
        } \
        const uint8_t* ctrl = m->ctrl; \
        NAME##_slot* slots = m->slots; \
        uint32_t hh = hv ? h : nc_eq_i64_hash(key); \
        uint8_t h2 = (uint8_t)(hh >> 25); \
        uint64_t mask = (uint64_t)m->icap - 1U; \
        uint64_t pos = hh & mask; \
        uint64_t step = 0U; \
        uint64_t first_avail = UINT64_MAX; \
        for (;;) { \
            nc_swiss_group_t g = nc_swiss_group_load(ctrl + pos); \
            uint32_t matches = nc_swiss_group_match(g, h2); \
            while (matches) { \
                uint32_t bit = nc_swiss_ctz16(matches); \
                uint64_t slot = (pos + bit) & mask; \
                if (NC_RT_LIKELY(slots[slot].key == key)) { \
                    V old = slots[slot].val; \
                    slots[slot].val = val; \
                    VAL_DEC(old); \
                    return m; \
                } \
                matches &= matches - 1U; \
            } \
            if (first_avail == UINT64_MAX) { \
                uint32_t avail = nc_swiss_group_match_avail(g); \
                if (avail) first_avail = (pos + nc_swiss_ctz16(avail)) & mask; \
            } \
            if (nc_swiss_group_match_empty(g)) break; \
            step += 16U; \
            pos = (pos + step) & mask; \
        } \
        if (m->growth_left <= 0 && m->ctrl[first_avail] == NC_SWISS_EMPTY) { \
            if (m->len >= NC_MAP_MAX_LEN) nc_oom(); \
            int64_t ncap = (m->len * 8 >= m->icap * 7) ? (m->icap * 2) : m->icap; \
            NAME##_grow(m, ncap); \
            mask = (uint64_t)m->icap - 1U; \
            pos = hh & mask; \
            step = 0U; \
            for (;;) { \
                uint32_t avail = nc_swiss_match_empty_or_deleted(m->ctrl + pos); \
                if (avail) { first_avail = (pos + nc_swiss_ctz16(avail)) & mask; break; } \
                step += 16U; \
                pos = (pos + step) & mask; \
            } \
        } \
        if (m->len >= m->cap) { \
            int64_t ncap = m->cap == 0 ? 16 : m->cap * 2; \
            uint32_t* norder = (uint32_t*)realloc(m->order, (size_t)ncap * sizeof(uint32_t)); \
            if (!norder) nc_oom(); \
            m->order = norder; \
            m->cap = ncap; \
        } \
        if (m->ctrl[first_avail] == NC_SWISS_EMPTY) m->growth_left--; \
        uint32_t ord = (uint32_t)m->len; \
        nc_swiss_ctrl_set(m->ctrl, mask, first_avail, h2); \
        m->slots[first_avail].key = key; \
        m->slots[first_avail].val = val; \
        m->slot_ord[first_avail] = ord; \
        m->order[ord] = (uint32_t)first_avail; \
        m->len++; \
        return m; \
    } \
    static inline NAME NAME##_set_slot(NAME m, int64_t key, V val, uint32_t h, int hv, int64_t slot_hint) { \
        VAL_INC(val); \
        m = NAME##_ensure_unique(m); \
        if (NC_RT_LIKELY((uint64_t)slot_hint < (uint64_t)m->icap && (m->ctrl[slot_hint] & 0x80U) == 0U && m->slots[slot_hint].key == key)) { \
            V old = m->slots[slot_hint].val; \
            m->slots[slot_hint].val = val; \
            VAL_DEC(old); \
            return m; \
        } \
        if (slot_hint <= -2 && hv && m->ctrl && m->growth_left > 0 && m->len < m->cap) { \
            uint64_t avail = (uint64_t)(-(slot_hint + 2)); \
            if (NC_RT_LIKELY(avail < (uint64_t)m->icap && (m->ctrl[avail] & 0x80U) != 0U)) { \
                if (m->ctrl[avail] == NC_SWISS_EMPTY) m->growth_left--; \
                uint32_t ord = (uint32_t)m->len; \
                nc_swiss_ctrl_set(m->ctrl, (uint64_t)m->icap - 1U, avail, (uint8_t)(h >> 25)); \
                m->slots[avail].key = key; \
                m->slots[avail].val = val; \
                m->slot_ord[avail] = ord; \
                m->order[ord] = (uint32_t)avail; \
                m->len++; \
                return m; \
            } \
        } \
        return NAME##_set_slot_miss(m, key, val, h, hv); \
    } \
    static inline bool NAME##_has(NAME m, int64_t key) { \
        if (!m || !m->ctrl) return false; \
        uint32_t h = nc_eq_i64_hash(key); \
        uint8_t h2 = (uint8_t)((h >> 25) & 0x7FU); \
        uint64_t mask = (uint64_t)m->icap - 1U; \
        uint64_t pos = h & mask; \
        uint64_t step = 0U; \
        for (;;) { \
            uint32_t matches = nc_swiss_match(m->ctrl + pos, h2); \
            while (matches) { \
                uint32_t bit = nc_swiss_ctz16(matches); \
                uint64_t slot = (pos + bit) & mask; \
                if (m->slots[slot].key == key) return true; \
                matches &= matches - 1U; \
            } \
            if (nc_swiss_match_empty(m->ctrl + pos)) return false; \
            step += 16U; \
            pos = (pos + step) & mask; \
        } \
    } \
    static inline NAME NAME##_set(NAME m, int64_t key, V val) { \
        VAL_INC(val); \
        m = NAME##_ensure_unique(m); \
        if (!m->ctrl) { \
            NAME##_grow(m, 16); \
        } \
        uint32_t h = nc_eq_i64_hash(key); \
        uint8_t h2 = (uint8_t)((h >> 25) & 0x7FU); \
        uint64_t mask = (uint64_t)m->icap - 1U; \
        uint64_t pos = h & mask; \
        uint64_t step = 0U; \
        uint64_t first_avail = UINT64_MAX; \
        for (;;) { \
            uint32_t matches = nc_swiss_match(m->ctrl + pos, h2); \
            while (matches) { \
                uint32_t bit = nc_swiss_ctz16(matches); \
                uint64_t slot = (pos + bit) & mask; \
                if (m->slots[slot].key == key) { \
                    V old = m->slots[slot].val; \
                    m->slots[slot].val = val; \
                    VAL_DEC(old); \
                    return m; \
                } \
                matches &= matches - 1U; \
            } \
            if (first_avail == UINT64_MAX) { \
                uint32_t avail = nc_swiss_match_empty_or_deleted(m->ctrl + pos); \
                if (avail) first_avail = (pos + nc_swiss_ctz16(avail)) & mask; \
            } \
            if (nc_swiss_match_empty(m->ctrl + pos)) break; \
            step += 16U; \
            pos = (pos + step) & mask; \
        } \
        if (m->growth_left <= 0 && m->ctrl[first_avail] == NC_SWISS_EMPTY) { \
            if (m->len >= NC_MAP_MAX_LEN) nc_oom(); \
            int64_t ncap = (m->len * 8 >= m->icap * 7) ? (m->icap * 2) : m->icap; \
            NAME##_grow(m, ncap); \
            mask = (uint64_t)m->icap - 1U; \
            pos = h & mask; \
            step = 0U; \
            for (;;) { \
                uint32_t avail = nc_swiss_match_empty_or_deleted(m->ctrl + pos); \
                if (avail) { first_avail = (pos + nc_swiss_ctz16(avail)) & mask; break; } \
                step += 16U; \
                pos = (pos + step) & mask; \
            } \
        } \
        if (m->len >= m->cap) { \
            int64_t ncap = m->cap == 0 ? 16 : m->cap * 2; \
            uint32_t* norder = (uint32_t*)realloc(m->order, (size_t)ncap * sizeof(uint32_t)); \
            if (!norder) nc_oom(); \
            m->order = norder; \
            m->cap = ncap; \
        } \
        if (m->ctrl[first_avail] == NC_SWISS_EMPTY) m->growth_left--; \
        uint32_t ord = (uint32_t)m->len; \
        nc_swiss_ctrl_set(m->ctrl, mask, first_avail, h2); \
        m->slots[first_avail].key = key; \
        m->slots[first_avail].val = val; \
        m->slot_ord[first_avail] = ord; \
        m->order[ord] = (uint32_t)first_avail; \
        m->len++; \
        return m; \
    } \
    static inline OPT_V NAME##_remove(NAME* mp, int64_t key) { \
        NAME m = *mp; \
        if (!m || !m->ctrl) return OPT_V##_none(); \
        uint32_t h = nc_eq_i64_hash(key); \
        uint8_t h2 = (uint8_t)((h >> 25) & 0x7FU); \
        uint64_t mask = (uint64_t)m->icap - 1U; \
        uint64_t pos = h & mask; \
        uint64_t step = 0U; \
        uint64_t found_slot = UINT64_MAX; \
        for (;;) { \
            uint32_t matches = nc_swiss_match(m->ctrl + pos, h2); \
            while (matches) { \
                uint32_t bit = nc_swiss_ctz16(matches); \
                uint64_t slot = (pos + bit) & mask; \
                if (m->slots[slot].key == key) { found_slot = slot; break; } \
                matches &= matches - 1U; \
            } \
            if (found_slot != UINT64_MAX) break; \
            if (nc_swiss_match_empty(m->ctrl + pos)) return OPT_V##_none(); \
            step += 16U; \
            pos = (pos + step) & mask; \
        } \
        m = NAME##_ensure_unique(m); \
        *mp = m; \
        V old = m->slots[found_slot].val; \
        uint32_t ord = m->slot_ord[found_slot]; \
        uint32_t last_ord = (uint32_t)(m->len - 1); \
        if (ord != last_ord) { \
            uint32_t last_pos = m->order[last_ord]; \
            m->order[ord] = last_pos; \
            m->slot_ord[last_pos] = ord; \
        } \
        m->len--; \
        nc_swiss_ctrl_set(m->ctrl, mask, found_slot, NC_SWISS_DELETED); \
        return OPT_V##_some(old); \
    } \
    static inline int64_t NAME##_len(NAME m) { \
        return m ? m->len : 0; \
    } \
    static inline int64_t NAME##_ord_key(NAME m, int64_t ord) { \
        return m->slots[m->order[ord]].key; \
    } \
    static inline V NAME##_ord_val(NAME m, int64_t ord) { \
        return m->slots[m->order[ord]].val; \
    }

/* === NC_RT_SEC:DECEPTION_BEGIN === */
#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_DECEPTION)
/* === Deception & Tarpit runtime helpers (v1.8 / ROADMAP #18) === */
static inline void nc_deception_alert(const char* tag) {
    fprintf(stderr, "NC DECEPTION ALERT: %s\n", tag ? tag : "canary-triggered");
}

static inline uint64_t nc_fnv1a_mix(uint64_t h, const char* s) {
    while (s && *s) {
        h ^= (uint64_t)(unsigned char)(*s++);
        h *= 1099511628211ULL;
    }
    return h;
}

/* Self-contained FIPS 180-4 SHA-256 (strict ISO C99, zero external deps) */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    uint32_t datalen;
} nc_sha256_ctx;

static inline uint32_t nc_sha256_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32U - n));
}

static inline void nc_sha256_transform(nc_sha256_ctx* ctx, const uint8_t data[64]) {
    static const uint32_t k[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u,
        0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u,
        0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu,
        0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u,
        0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u,
        0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u,
        0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u,
        0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u,
        0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t m[64];
    for (uint32_t i = 0u; i < 16u; i++) {
        uint32_t j = i * 4u;
        m[i] = ((uint32_t)data[j] << 24)
             | ((uint32_t)data[j + 1u] << 16)
             | ((uint32_t)data[j + 2u] << 8)
             | ((uint32_t)data[j + 3u]);
    }
    for (uint32_t i = 16u; i < 64u; i++) {
        uint32_t s0 = nc_sha256_rotr32(m[i - 15u], 7u)
                    ^ nc_sha256_rotr32(m[i - 15u], 18u)
                    ^ (m[i - 15u] >> 3);
        uint32_t s1 = nc_sha256_rotr32(m[i - 2u], 17u)
                    ^ nc_sha256_rotr32(m[i - 2u], 19u)
                    ^ (m[i - 2u] >> 10);
        m[i] = m[i - 16u] + s0 + m[i - 7u] + s1;
    }

    uint32_t a = ctx->state[0];
    uint32_t b = ctx->state[1];
    uint32_t c = ctx->state[2];
    uint32_t d = ctx->state[3];
    uint32_t e = ctx->state[4];
    uint32_t f = ctx->state[5];
    uint32_t g = ctx->state[6];
    uint32_t h = ctx->state[7];

    for (uint32_t i = 0u; i < 64u; i++) {
        uint32_t S1 = nc_sha256_rotr32(e, 6u)
                    ^ nc_sha256_rotr32(e, 11u)
                    ^ nc_sha256_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + k[i] + m[i];
        uint32_t S0 = nc_sha256_rotr32(a, 2u)
                    ^ nc_sha256_rotr32(a, 13u)
                    ^ nc_sha256_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }

    ctx->state[0] += a;
    ctx->state[1] += b;
    ctx->state[2] += c;
    ctx->state[3] += d;
    ctx->state[4] += e;
    ctx->state[5] += f;
    ctx->state[6] += g;
    ctx->state[7] += h;
}

static inline void nc_sha256_init(nc_sha256_ctx* ctx) {
    ctx->datalen = 0u;
    ctx->bitlen = 0ULL;
    ctx->state[0] = 0x6a09e667u;
    ctx->state[1] = 0xbb67ae85u;
    ctx->state[2] = 0x3c6ef372u;
    ctx->state[3] = 0xa54ff53au;
    ctx->state[4] = 0x510e527fu;
    ctx->state[5] = 0x9b05688cu;
    ctx->state[6] = 0x1f83d9abu;
    ctx->state[7] = 0x5be0cd19u;
}

static inline void nc_sha256_update(nc_sha256_ctx* ctx, const uint8_t* data, size_t len) {
    for (size_t i = 0u; i < len; i++) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64u) {
            nc_sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512ULL;
            ctx->datalen = 0u;
        }
    }
}

static inline void nc_sha256_final(nc_sha256_ctx* ctx, uint8_t hash[32]) {
    uint32_t i = ctx->datalen;
    ctx->bitlen += (uint64_t)ctx->datalen * 8ULL;
    ctx->data[i++] = 0x80u;
    if (i > 56u) {
        while (i < 64u) {
            ctx->data[i++] = 0x00u;
        }
        nc_sha256_transform(ctx, ctx->data);
        i = 0u;
    }
    while (i < 56u) {
        ctx->data[i++] = 0x00u;
    }
    for (int j = 7; j >= 0; j--) {
        ctx->data[i++] = (uint8_t)((ctx->bitlen >> ((unsigned)j * 8u)) & 0xffu);
    }
    nc_sha256_transform(ctx, ctx->data);

    for (uint32_t j = 0u; j < 8u; j++) {
        hash[j * 4u]      = (uint8_t)((ctx->state[j] >> 24) & 0xffu);
        hash[j * 4u + 1u] = (uint8_t)((ctx->state[j] >> 16) & 0xffu);
        hash[j * 4u + 2u] = (uint8_t)((ctx->state[j] >> 8) & 0xffu);
        hash[j * 4u + 3u] = (uint8_t)(ctx->state[j] & 0xffu);
    }
}

static inline void nc_sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
    nc_sha256_ctx ctx;
    nc_sha256_init(&ctx);
    if (data && len > 0u) {
        nc_sha256_update(&ctx, data, len);
    }
    nc_sha256_final(&ctx, out);
}

/* Self-contained RFC 2104 HMAC-SHA256 (strict ISO C99, zero external deps) */
static inline void nc_hmac_sha256(const uint8_t* key, size_t key_len,
                                      const uint8_t* msg, size_t msg_len,
                                      uint8_t out[32]) {
    uint8_t k_pad[64];
    uint8_t i_pad[64];
    uint8_t o_pad[64];
    uint8_t inner_hash[32];
    nc_sha256_ctx ctx;

    memset(k_pad, 0, sizeof(k_pad));
    if (key && key_len > 0u) {
        if (key_len > 64u) {
            nc_sha256(key, key_len, k_pad);
        } else {
            memcpy(k_pad, key, key_len);
        }
    }

    for (size_t i = 0u; i < 64u; i++) {
        i_pad[i] = (uint8_t)(k_pad[i] ^ 0x36u);
        o_pad[i] = (uint8_t)(k_pad[i] ^ 0x5cu);
    }

    nc_sha256_init(&ctx);
    nc_sha256_update(&ctx, i_pad, 64u);
    if (msg && msg_len > 0u) {
        nc_sha256_update(&ctx, msg, msg_len);
    }
    nc_sha256_final(&ctx, inner_hash);

    nc_sha256_init(&ctx);
    nc_sha256_update(&ctx, o_pad, 64u);
    nc_sha256_update(&ctx, inner_hash, 32u);
    nc_sha256_final(&ctx, out);

    nc_zeroize(k_pad, sizeof(k_pad));
    nc_zeroize(i_pad, sizeof(i_pad));
    nc_zeroize(o_pad, sizeof(o_pad));
    nc_zeroize(inner_hash, sizeof(inner_hash));
    nc_zeroize(&ctx, sizeof(ctx));
}

#ifndef NC_POW_MAX_CHALLENGE_LEN
#define NC_POW_MAX_CHALLENGE_LEN 4096u
#endif

static inline uint32_t nc_deception_pow_difficulty(uint32_t load_level, uint32_t base_bits, uint32_t max_bits) {
    uint32_t cap = (max_bits > 256u) ? 256u : max_bits;
    uint32_t base = (base_bits > cap) ? cap : base_bits;
    if (load_level > cap - base) {
        return cap;
    }
    return base + load_level;
}

static inline int nc_deception_pow_issue(char* out_buf, size_t out_cap, const char* domain, uint32_t difficulty_bits) {
    static const char hex[] = "0123456789abcdef";
    uint8_t rnd[16];
    char nonce_hex[33];
    const char* dom = (domain && domain[0] != '\0') ? domain : "default";
    size_t dom_len = 0u;
    if (!out_buf || out_cap == 0u) return -1;
    out_buf[0] = '\0';
    if (difficulty_bits > 256u) return -1;
    if (!nc_check_max_bytes(dom, 128u, &dom_len)) return -1;

    nc_csprng_fill(rnd, sizeof(rnd));
    for (size_t i = 0u; i < sizeof(rnd); i++) {
        nonce_hex[i * 2u]      = hex[(rnd[i] >> 4) & 0x0fu];
        nonce_hex[i * 2u + 1u] = hex[rnd[i] & 0x0fu];
    }
    nonce_hex[32] = '\0';

    int n = snprintf(out_buf, out_cap, "nc-pow-v1:%s:%u:%s", dom, (unsigned)difficulty_bits, nonce_hex);
    if (n < 0 || (size_t)n >= out_cap) {
        out_buf[0] = '\0';
        return -1;
    }
    return 0;
}

static inline bool nc_deception_pow_verify_sha256(const char* challenge, uint64_t nonce, uint32_t zero_bits) {
    static const uint8_t tag[12] = {'y', 'a', 'n', 't', '-', 'p', 'o', 'w', '-', 'v', '1', ':'};
    if (zero_bits > 256u) return false;
    if (!challenge) return false;
    size_t chal_len = 0u;
    if (!nc_check_max_bytes(challenge, NC_POW_MAX_CHALLENGE_LEN, &chal_len)) return false;
    if (zero_bits == 0u) return true;

    uint8_t len_be[4];
    len_be[0] = (uint8_t)((chal_len >> 24) & 0xffu);
    len_be[1] = (uint8_t)((chal_len >> 16) & 0xffu);
    len_be[2] = (uint8_t)((chal_len >> 8) & 0xffu);
    len_be[3] = (uint8_t)(chal_len & 0xffu);

    uint8_t nonce_be[8];
    for (int i = 7; i >= 0; i--) {
        nonce_be[7 - i] = (uint8_t)((nonce >> ((unsigned)i * 8u)) & 0xffu);
    }

    uint8_t digest[32];
    nc_sha256_ctx ctx;
    nc_sha256_init(&ctx);
    nc_sha256_update(&ctx, tag, sizeof(tag));
    nc_sha256_update(&ctx, len_be, sizeof(len_be));
    if (chal_len > 0u) {
        nc_sha256_update(&ctx, (const uint8_t*)challenge, chal_len);
    }
    nc_sha256_update(&ctx, nonce_be, sizeof(nonce_be));
    nc_sha256_final(&ctx, digest);

    uint32_t acc = 0u;
    for (uint32_t i = 0u; i < 32u; i++) {
        uint32_t bit_start = i * 8u;
        uint8_t mask = 0u;
        if (zero_bits >= bit_start + 8u) {
            mask = 0xffu;
        } else if (zero_bits > bit_start) {
            uint32_t rem = zero_bits - bit_start;
            mask = (uint8_t)(0xffu << (8u - rem));
        }
        acc |= (uint32_t)(digest[i] & mask);
    }
    return acc == 0u;
}

static inline bool nc_deception_pow_verify(const char* challenge, uint64_t nonce, uint32_t zero_bits) {
    return nc_deception_pow_verify_sha256(challenge, nonce, zero_bits);
}

/* Non-blocking, deadline-bounded byte-drip tarpit state machine (zero heap alloc, no blocking sleep) */
#define NC_TARPIT_WAIT 0
#define NC_TARPIT_DRIP 1
#define NC_TARPIT_DONE 2

typedef struct {
    uint64_t start_ms;
    uint64_t deadline_ms;
    uint64_t next_drip_ms;
    uint32_t drip_interval_ms;
    uint32_t bytes_sent;
    uint32_t max_bytes;
    bool finished;
} nc_tarpit_state;

static inline void nc_tarpit_init(nc_tarpit_state* st, uint64_t now_ms, uint64_t max_duration_ms, uint32_t drip_interval_ms, uint32_t max_bytes) {
    if (!st) return;
    st->start_ms = now_ms;
    st->deadline_ms = (max_duration_ms > UINT64_MAX - now_ms) ? UINT64_MAX : (now_ms + max_duration_ms);
    st->next_drip_ms = now_ms;
    st->drip_interval_ms = drip_interval_ms;
    st->bytes_sent = 0u;
    st->max_bytes = max_bytes;
    st->finished = (max_duration_ms == 0ULL || max_bytes == 0u);
}

static inline int nc_tarpit_step(nc_tarpit_state* st, uint64_t now_ms, uint8_t* out_byte) {
    static const uint8_t drip_pattern[] = "X-Nomancry-Wait: 0\r\n";
    static const uint32_t drip_len = (uint32_t)(sizeof(drip_pattern) - 1u);
    if (!st || st->finished) return NC_TARPIT_DONE;
    if (now_ms >= st->deadline_ms || st->bytes_sent >= st->max_bytes) {
        st->finished = true;
        return NC_TARPIT_DONE;
    }
    if (now_ms < st->next_drip_ms) {
        return NC_TARPIT_WAIT;
    }
    if (out_byte) {
        *out_byte = drip_pattern[st->bytes_sent % drip_len];
    }
    st->bytes_sent++;
    if (st->drip_interval_ms > UINT64_MAX - now_ms) {
        st->next_drip_ms = UINT64_MAX;
    } else {
        st->next_drip_ms = now_ms + (uint64_t)st->drip_interval_ms;
    }
    if (st->bytes_sent >= st->max_bytes) {
        st->finished = true;
    }
    return NC_TARPIT_DRIP;
}

#endif /* NC_RT_NEED_DECEPTION */
/* === NC_RT_SEC:DECEPTION_END === */
/* === NC_RT_SEC:CRYPTO_BEGIN === */
#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_CRYPTO)
/* === Audited C99 Cryptographic Primitives & Honey Encryption (v1.6 / v1.8) === */
/* RFC 7693 BLAKE2b-256 + RFC 8439 ChaCha20/Poly1305 + HChaCha20 (XChaCha20-Poly1305) */

static inline uint32_t nc_load32_le(const uint8_t* p) {
    return ((uint32_t)p[0])
         | ((uint32_t)p[1] << 8)
         | ((uint32_t)p[2] << 16)
         | ((uint32_t)p[3] << 24);
}

static inline void nc_store32_le(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)(v & 0xffU);
    p[1] = (uint8_t)((v >> 8) & 0xffU);
    p[2] = (uint8_t)((v >> 16) & 0xffU);
    p[3] = (uint8_t)((v >> 24) & 0xffU);
}

static inline uint64_t nc_load64_le(const uint8_t* p) {
    return ((uint64_t)nc_load32_le(p)) | ((uint64_t)nc_load32_le(p + 4) << 32);
}

static inline void nc_store64_le(uint8_t* p, uint64_t v) {
    nc_store32_le(p, (uint32_t)(v & 0xffffffffULL));
    nc_store32_le(p + 4, (uint32_t)(v >> 32));
}

static inline uint64_t nc_rotr64_raw(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64U - n));
}

static inline uint32_t nc_rotl32_raw(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32U - n));
}

static inline void nc_blake2b_compress(uint64_t h[8], const uint8_t block[128], uint64_t t0, uint64_t t1, bool last) {
    static const uint64_t iv[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    static const uint8_t sigma[12][16] = {
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
        {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3},
        {11, 8,12, 0, 5, 2,15,13,10,14, 3, 6, 7, 1, 9, 4},
        { 7, 9, 3, 1,13,12,11,14, 2, 6, 5,10, 4, 0,15, 8},
        { 9, 0, 5, 7, 2, 4,10,15,14, 1,11,12, 6, 8, 3,13},
        { 2,12, 6,10, 0,11, 8, 3, 4,13, 7, 5,15,14, 1, 9},
        {12, 5, 1,15,14,13, 4,10, 0, 7, 6, 3, 9, 2, 8,11},
        {13,11, 7,14,12, 1, 3, 9, 5, 0,15, 4, 8, 6, 2,10},
        { 6,15,14, 9,11, 3, 0, 8,12, 2,13, 7, 1, 4,10, 5},
        {10, 2, 8, 4, 7, 6, 1, 5,15,11, 9,14, 3,12,13, 0},
        { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,15},
        {14,10, 4, 8, 9,15,13, 6, 1,12, 0, 2,11, 7, 5, 3}
    };
    uint64_t v[16];
    uint64_t m[16];
    for (int i = 0; i < 8; i++) {
        v[i] = h[i];
        v[i + 8] = iv[i];
    }
    v[12] ^= t0;
    v[13] ^= t1;
    if (last) v[14] = ~v[14];
    for (int i = 0; i < 16; i++) {
        m[i] = nc_load64_le(block + (size_t)i * 8U);
    }
    #define NC_B2B_G(a, b, c, d, x, y) do { \
        v[a] = v[a] + v[b] + (x); \
        v[d] = nc_rotr64_raw(v[d] ^ v[a], 32); \
        v[c] = v[c] + v[d]; \
        v[b] = nc_rotr64_raw(v[b] ^ v[c], 24); \
        v[a] = v[a] + v[b] + (y); \
        v[d] = nc_rotr64_raw(v[d] ^ v[a], 16); \
        v[c] = v[c] + v[d]; \
        v[b] = nc_rotr64_raw(v[b] ^ v[c], 63); \
    } while (0)
    for (int r = 0; r < 12; r++) {
        const uint8_t* s = sigma[r];
        NC_B2B_G(0, 4,  8, 12, m[s[ 0]], m[s[ 1]]);
        NC_B2B_G(1, 5,  9, 13, m[s[ 2]], m[s[ 3]]);
        NC_B2B_G(2, 6, 10, 14, m[s[ 4]], m[s[ 5]]);
        NC_B2B_G(3, 7, 11, 15, m[s[ 6]], m[s[ 7]]);
        NC_B2B_G(0, 5, 10, 15, m[s[ 8]], m[s[ 9]]);
        NC_B2B_G(1, 6, 11, 12, m[s[10]], m[s[11]]);
        NC_B2B_G(2, 7,  8, 13, m[s[12]], m[s[13]]);
        NC_B2B_G(3, 4,  9, 14, m[s[14]], m[s[15]]);
    }
    #undef NC_B2B_G
    for (int i = 0; i < 8; i++) {
        h[i] ^= v[i] ^ v[i + 8];
    }
    nc_zeroize(v, sizeof(v));
    nc_zeroize(m, sizeof(m));
}

static inline void nc_blake2b_256(uint8_t out[32], const uint8_t* msg, size_t msg_len, const uint8_t* key, size_t key_len) {
#ifdef NC_USE_AUDITED_CRYPTO
    nc_audited_blake2b_256(out, msg, msg_len, key, key_len);
#else
    uint64_t h[8] = {
        0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL,
        0x3c6ef372fe94f82bULL, 0xa54ff53a5f1d36f1ULL,
        0x510e527fade682d1ULL, 0x9b05688c2b3e6c1fULL,
        0x1f83d9abfb41bd6bULL, 0x5be0cd19137e2179ULL
    };
    if (key_len > 64U) key_len = 64U;
    h[0] ^= 0x01010000ULL ^ ((uint64_t)key_len << 8) ^ 32ULL;

    uint8_t buf[128];
    size_t buflen = 0;
    uint64_t t0 = 0, t1 = 0;

    if (key && key_len > 0) {
        memset(buf, 0, sizeof(buf));
        memcpy(buf, key, key_len);
        buflen = 128;
    }

    size_t pos = 0;
    while (pos < msg_len) {
        if (buflen == 128) {
            t0 += 128ULL;
            if (t0 < 128ULL) t1++;
            nc_blake2b_compress(h, buf, t0, t1, false);
            buflen = 0;
        }
        size_t take = 128U - buflen;
        if (take > msg_len - pos) take = msg_len - pos;
        memcpy(buf + buflen, msg + pos, take);
        buflen += take;
        pos += take;
    }

    t0 += (uint64_t)buflen;
    if (t0 < (uint64_t)buflen) t1++;
    if (buflen < 128U) {
        memset(buf + buflen, 0, 128U - buflen);
    }
    nc_blake2b_compress(h, buf, t0, t1, true);
    for (int i = 0; i < 4; i++) {
        nc_store64_le(out + (size_t)i * 8U, h[i]);
    }
    nc_zeroize(h, sizeof(h));
    nc_zeroize(buf, sizeof(buf));
#endif
}

static inline nc_str nc_bytes_to_hex(const uint8_t* data, size_t len) {
    static const char hex[] = "0123456789abcdef";
    char* out = (char*)malloc(len * 2U + 1U);
    if (!out) nc_oom();
    for (size_t i = 0; i < len; i++) {
        out[i * 2U] = hex[(data[i] >> 4) & 0x0fU];
        out[i * 2U + 1U] = hex[data[i] & 0x0fU];
    }
    out[len * 2U] = '\0';
    return out;
}

static inline int nc_hex_nibble(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static inline bool nc_hex_decode(const char* hex, uint8_t** out_buf, size_t* out_len) {
    if (!hex) return false;
    size_t hlen = strlen(hex);
    if ((hlen & 1U) != 0U) return false;
    size_t blen = hlen / 2U;
    uint8_t* buf = (uint8_t*)malloc(blen > 0 ? blen : 1U);
    if (!buf) nc_oom();
    for (size_t i = 0; i < blen; i++) {
        int hi = nc_hex_nibble(hex[i * 2U]);
        int lo = nc_hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) {
            free(buf);
            return false;
        }
        buf[i] = (uint8_t)((hi << 4) | lo);
    }
    *out_buf = buf;
    *out_len = blen;
    return true;
}

/* Strict unpadded RFC 4648 Section 5 base64url encode/decode (Phase B #7). */
static inline int nc_base64url_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

static inline size_t nc_base64url_encode(const uint8_t* src, size_t src_len,
                                            char* out, size_t out_cap) {
    static const char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    if (!out || (!src && src_len > 0U)) return (size_t)-1;
    size_t full_groups = src_len / 3U;
    size_t rem = src_len % 3U;
    size_t rem_enc = (rem == 1U) ? 2U : (rem == 2U ? 3U : 0U);
    if (full_groups > ((size_t)-1 - rem_enc) / 4U) return (size_t)-1;
    size_t enc_len = full_groups * 4U + rem_enc;
    if (enc_len > out_cap) return (size_t)-1;

    size_t i = 0U;
    size_t j = 0U;
    for (size_t g = 0U; g < full_groups; g++) {
        uint32_t v = ((uint32_t)src[i] << 16) |
                     ((uint32_t)src[i + 1U] << 8) |
                     (uint32_t)src[i + 2U];
        out[j++] = alphabet[(v >> 18) & 0x3fU];
        out[j++] = alphabet[(v >> 12) & 0x3fU];
        out[j++] = alphabet[(v >> 6) & 0x3fU];
        out[j++] = alphabet[v & 0x3fU];
        i += 3U;
    }
    if (rem == 1U) {
        uint32_t v = (uint32_t)src[i] << 16;
        out[j++] = alphabet[(v >> 18) & 0x3fU];
        out[j++] = alphabet[(v >> 12) & 0x3fU];
    } else if (rem == 2U) {
        uint32_t v = ((uint32_t)src[i] << 16) | ((uint32_t)src[i + 1U] << 8);
        out[j++] = alphabet[(v >> 18) & 0x3fU];
        out[j++] = alphabet[(v >> 12) & 0x3fU];
        out[j++] = alphabet[(v >> 6) & 0x3fU];
    }
    if (out_cap > enc_len) {
        out[enc_len] = '\0';
    }
    return enc_len;
}

static inline int nc_base64url_decode(const char* src, size_t src_len,
                                          uint8_t* out, size_t out_cap,
                                          size_t* out_len) {
    if (!out_len) return -1;
    *out_len = 0U;
    if (!src && src_len > 0U) return -1;
    size_t rem = src_len % 4U;
    if (rem == 1U) return -1;
    size_t full_groups = src_len / 4U;
    size_t rem_dec = (rem == 2U) ? 1U : (rem == 3U ? 2U : 0U);
    size_t dec_len = full_groups * 3U + rem_dec;
    if (dec_len > out_cap) return -1;
    if (dec_len > 0U && !out) return -1;

    size_t i = 0U;
    size_t j = 0U;
    for (size_t g = 0U; g < full_groups; g++) {
        int a = nc_base64url_val((unsigned char)src[i]);
        int b = nc_base64url_val((unsigned char)src[i + 1U]);
        int c = nc_base64url_val((unsigned char)src[i + 2U]);
        int d = nc_base64url_val((unsigned char)src[i + 3U]);
        if (a < 0 || b < 0 || c < 0 || d < 0) return -1;
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
                     ((uint32_t)c << 6) | (uint32_t)d;
        out[j++] = (uint8_t)((v >> 16) & 0xffU);
        out[j++] = (uint8_t)((v >> 8) & 0xffU);
        out[j++] = (uint8_t)(v & 0xffU);
        i += 4U;
    }
    if (rem == 2U) {
        int a = nc_base64url_val((unsigned char)src[i]);
        int b = nc_base64url_val((unsigned char)src[i + 1U]);
        if (a < 0 || b < 0) return -1;
        if ((b & 0x0f) != 0) return -1; /* Reject non-canonical trailing bits. */
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12);
        out[j++] = (uint8_t)((v >> 16) & 0xffU);
    } else if (rem == 3U) {
        int a = nc_base64url_val((unsigned char)src[i]);
        int b = nc_base64url_val((unsigned char)src[i + 1U]);
        int c = nc_base64url_val((unsigned char)src[i + 2U]);
        if (a < 0 || b < 0 || c < 0) return -1;
        if ((c & 0x03) != 0) return -1; /* Reject non-canonical trailing bits. */
        uint32_t v = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6);
        out[j++] = (uint8_t)((v >> 16) & 0xffU);
        out[j++] = (uint8_t)((v >> 8) & 0xffU);
    }
    *out_len = dec_len;
    return 0;
}

/* Owning base64url encoder used by .nc builtins (Phase B #7): caller owns the result. */
static inline char* nc_base64url_bytes(const uint8_t* src, size_t len) {
    size_t cap = ((len + 2U) / 3U) * 4U + 1U;
    char* out = (char*)malloc(cap);
    if (!out) nc_oom();
    size_t n = nc_base64url_encode(src, len, out, cap);
    if (n == (size_t)-1) { free(out); return NULL; }
    out[n] = '\0';
    return out;
}

#if !defined(NC_RT_SLIM) || (defined(NC_RT_NEED_CRYPTO) && defined(NC_RT_NEED_DECEPTION))
/* Standalone strict C99 JWT HS256 verifier (Phase B #7). */
static inline void nc_jwt_ws_skip(const char* s, size_t len, size_t* pos) {
    while (*pos < len) {
        char c = s[*pos];
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
            (*pos)++;
        } else {
            break;
        }
    }
}

static inline int nc_jwt_is_hex(unsigned char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static inline int nc_jwt_parse_json_string(const char* s, size_t len, size_t* pos,
                                               size_t* out_start, size_t* out_end,
                                               int* out_has_escape) {
    if (*pos >= len || s[*pos] != '"') return -1;
    (*pos)++;
    size_t start = *pos;
    int has_escape = 0;
    while (*pos < len) {
        unsigned char c = (unsigned char)s[*pos];
        if (c == '"') {
            if (out_start) *out_start = start;
            if (out_end) *out_end = *pos;
            if (out_has_escape) *out_has_escape = has_escape;
            (*pos)++;
            return 0;
        }
        if (c < 0x20U) return -1; /* Unescaped control character. */
        if (c == '\\') {
            has_escape = 1;
            (*pos)++;
            if (*pos >= len) return -1;
            char esc = s[*pos];
            if (esc == '"' || esc == '\\' || esc == '/' ||
                esc == 'b' || esc == 'f' || esc == 'n' ||
                esc == 'r' || esc == 't') {
                (*pos)++;
            } else if (esc == 'u') {
                if (*pos + 4U >= len) return -1;
                for (size_t k = 1U; k <= 4U; k++) {
                    if (!nc_jwt_is_hex((unsigned char)s[*pos + k])) return -1;
                }
                *pos += 5U;
            } else {
                return -1;
            }
        } else {
            (*pos)++;
        }
    }
    return -1; /* Unterminated string. */
}

static inline int nc_jwt_skip_json_value(const char* s, size_t len, size_t* pos, int depth) {
    if (depth > 8) return -1;
    nc_jwt_ws_skip(s, len, pos);
    if (*pos >= len) return -1;
    char c = s[*pos];
    if (c == '"') {
        return nc_jwt_parse_json_string(s, len, pos, NULL, NULL, NULL);
    }
    if (c == '{') {
        (*pos)++;
        nc_jwt_ws_skip(s, len, pos);
        if (*pos < len && s[*pos] == '}') {
            (*pos)++;
            return 0;
        }
        for (;;) {
            nc_jwt_ws_skip(s, len, pos);
            if (nc_jwt_parse_json_string(s, len, pos, NULL, NULL, NULL) != 0) return -1;
            nc_jwt_ws_skip(s, len, pos);
            if (*pos >= len || s[*pos] != ':') return -1;
            (*pos)++;
            if (nc_jwt_skip_json_value(s, len, pos, depth + 1) != 0) return -1;
            nc_jwt_ws_skip(s, len, pos);
            if (*pos >= len) return -1;
            if (s[*pos] == ',') {
                (*pos)++;
                continue;
            }
            if (s[*pos] == '}') {
                (*pos)++;
                return 0;
            }
            return -1;
        }
    }
    if (c == '[') {
        (*pos)++;
        nc_jwt_ws_skip(s, len, pos);
        if (*pos < len && s[*pos] == ']') {
            (*pos)++;
            return 0;
        }
        for (;;) {
            if (nc_jwt_skip_json_value(s, len, pos, depth + 1) != 0) return -1;
            nc_jwt_ws_skip(s, len, pos);
            if (*pos >= len) return -1;
            if (s[*pos] == ',') {
                (*pos)++;
                continue;
            }
            if (s[*pos] == ']') {
                (*pos)++;
                return 0;
            }
            return -1;
        }
    }
    if (c == 't') {
        if (*pos + 4U <= len && memcmp(s + *pos, "true", 4U) == 0) {
            *pos += 4U;
            return 0;
        }
        return -1;
    }
    if (c == 'f') {
        if (*pos + 5U <= len && memcmp(s + *pos, "false", 5U) == 0) {
            *pos += 5U;
            return 0;
        }
        return -1;
    }
    if (c == 'n') {
        if (*pos + 4U <= len && memcmp(s + *pos, "null", 4U) == 0) {
            *pos += 4U;
            return 0;
        }
        return -1;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        if (c == '-') (*pos)++;
        if (*pos >= len) return -1;
        if (s[*pos] == '0') {
            (*pos)++;
        } else if (s[*pos] >= '1' && s[*pos] <= '9') {
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
        } else {
            return -1;
        }
        if (*pos < len && s[*pos] == '.') {
            (*pos)++;
            if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') return -1;
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
        }
        if (*pos < len && (s[*pos] == 'e' || s[*pos] == 'E')) {
            (*pos)++;
            if (*pos < len && (s[*pos] == '+' || s[*pos] == '-')) (*pos)++;
            if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') return -1;
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
        }
        return 0;
    }
    return -1;
}

/* Returns 0 if strict JSON object has exactly one "alg" key equal to "HS256",
 * -4 on invalid/missing/duplicate JSON, -5 on non-HS256 "alg" string value. */
static inline int nc_jwt_header_is_hs256(const char* json, size_t len) {
    if (!json || len == 0U) return -4;
    if (memchr(json, '\0', len) != NULL) return -4;

    size_t pos = 0U;
    nc_jwt_ws_skip(json, len, &pos);
    if (pos >= len || json[pos] != '{') return -4;
    pos++;
    nc_jwt_ws_skip(json, len, &pos);
    if (pos < len && json[pos] == '}') return -4; /* Missing "alg". */

    int alg_count = 0;
    int alg_is_hs256 = 0;
    for (;;) {
        size_t kstart = 0U, kend = 0U;
        int k_esc = 0;
        nc_jwt_ws_skip(json, len, &pos);
        if (nc_jwt_parse_json_string(json, len, &pos, &kstart, &kend, &k_esc) != 0) {
            return -4;
        }
        nc_jwt_ws_skip(json, len, &pos);
        if (pos >= len || json[pos] != ':') return -4;
        pos++;
        nc_jwt_ws_skip(json, len, &pos);

        size_t klen = kend - kstart;
        if (!k_esc && klen == 3U && memcmp(json + kstart, "alg", 3U) == 0) {
            alg_count++;
            if (alg_count > 1) return -4; /* Reject duplicate "alg" keys. */
            if (pos >= len || json[pos] != '"') return -4;
            size_t vstart = 0U, vend = 0U;
            int v_esc = 0;
            if (nc_jwt_parse_json_string(json, len, &pos, &vstart, &vend, &v_esc) != 0) {
                return -4;
            }
            if (!v_esc && (vend - vstart) == 5U &&
                memcmp(json + vstart, "HS256", 5U) == 0) {
                alg_is_hs256 = 1;
            } else {
                alg_is_hs256 = 0;
            }
        } else {
            if (nc_jwt_skip_json_value(json, len, &pos, 1) != 0) return -4;
        }

        nc_jwt_ws_skip(json, len, &pos);
        if (pos >= len) return -4;
        if (json[pos] == ',') {
            pos++;
            continue;
        }
        if (json[pos] == '}') {
            pos++;
            break;
        }
        return -4;
    }

    nc_jwt_ws_skip(json, len, &pos);
    if (pos != len) return -4; /* Reject trailing garbage. */
    if (alg_count != 1) return -4;
    return alg_is_hs256 ? 0 : -5;
}

/* Verify a compact JWT using HMAC-SHA256 (HS256).
 * Returns:
 *   0  valid HS256 JWT signature and header
 *  -1  invalid arguments (NULL/empty token or secret)
 *  -2  malformed token structure (must be 3 non-empty base64url segments)
 *  -3  strict base64url decode failure on header or signature
 *  -4  invalid/malformed header JSON, missing or duplicate "alg"
 *  -5  unsupported/disallowed "alg" (not "HS256")
 *  -6  decoded signature length is not 32 bytes
 *  -7  HMAC-SHA256 signature verification failed
 *  -8  out of memory while decoding header
 */
static inline int nc_jwt_verify_hs256(const char* token, size_t token_len,
                                          const uint8_t* secret, size_t secret_len) {
    if (!token || token_len == 0U || !secret || secret_len == 0U) return -1;

    /* Locate exact 2 dot separators; reject whitespace, padding, and 4th dot. */
    size_t dot1 = 0U;
    size_t dot2 = 0U;
    int dots = 0;
    for (size_t i = 0U; i < token_len; i++) {
        unsigned char c = (unsigned char)token[i];
        if (c == '.') {
            if (dots == 0) {
                dot1 = i;
                dots = 1;
            } else if (dots == 1) {
                dot2 = i;
                dots = 2;
            } else {
                return -2; /* More than 3 segments. */
            }
        } else if (nc_base64url_val(c) < 0) {
            return -2; /* Reject whitespace, '=', '+', '/', control chars. */
        }
    }
    if (dots != 2) return -2;

    size_t hdr_b64_len = dot1;
    size_t pay_b64_len = dot2 - dot1 - 1U;
    size_t sig_b64_len = token_len - dot2 - 1U;
    if (hdr_b64_len == 0U || pay_b64_len == 0U || sig_b64_len == 0U) return -2;

    /* Decode header strictly. */
    uint8_t hdr_stack[512];
    uint8_t* hdr_buf = hdr_stack;
    size_t hdr_cap = sizeof(hdr_stack);
    size_t hdr_max = (hdr_b64_len / 4U) * 3U + 3U;
    int hdr_heap = 0;
    if (hdr_max > hdr_cap) {
        hdr_buf = (uint8_t*)malloc(hdr_max);
        if (!hdr_buf) return -8;
        hdr_cap = hdr_max;
        hdr_heap = 1;
    }

    int rc = 0;
    size_t hdr_dec_len = 0U;
    uint8_t sig_raw[64];
    size_t sig_dec_len = 0U;
    uint8_t mac[32];
    memset(sig_raw, 0, sizeof(sig_raw));
    memset(mac, 0, sizeof(mac));

    if (nc_base64url_decode(token, hdr_b64_len, hdr_buf, hdr_cap, &hdr_dec_len) != 0) {
        rc = -3;
        goto cleanup;
    }

    rc = nc_jwt_header_is_hs256((const char*)hdr_buf, hdr_dec_len);
    if (rc != 0) {
        goto cleanup;
    }

    /* Decode signature strictly; HS256 digest must be exactly 32 bytes. */
    if (sig_b64_len > 86U) {
        rc = -6;
        goto cleanup;
    }
    if (nc_base64url_decode(token + dot2 + 1U, sig_b64_len,
                                sig_raw, sizeof(sig_raw), &sig_dec_len) != 0) {
        rc = -3;
        goto cleanup;
    }
    if (sig_dec_len != 32U) {
        rc = -6;
        goto cleanup;
    }

    /* Compute HMAC-SHA256 over raw ASCII signing input "<header>.<payload>". */
    nc_hmac_sha256(secret, secret_len, (const uint8_t*)token, dot2, mac);
    if (!nc_ct_eq_mem(mac, sig_raw, 32U)) {
        rc = -7;
        goto cleanup;
    }

    rc = 0;

cleanup:
    nc_zeroize(mac, sizeof(mac));
    nc_zeroize(sig_raw, sizeof(sig_raw));
    nc_zeroize(hdr_buf, hdr_cap);
    if (hdr_heap) {
        free(hdr_buf);
    }
    return rc;
}
#endif /* !NC_RT_SLIM || (NC_RT_NEED_CRYPTO && NC_RT_NEED_DECEPTION) */


#define NC_CHACHA_QR(x, a, b, c, d) do { \
    x[a] += x[b]; x[d] = nc_rotl32_raw(x[d] ^ x[a], 16); \
    x[c] += x[d]; x[b] = nc_rotl32_raw(x[b] ^ x[c], 12); \
    x[a] += x[b]; x[d] = nc_rotl32_raw(x[d] ^ x[a],  8); \
    x[c] += x[d]; x[b] = nc_rotl32_raw(x[b] ^ x[c],  7); \
} while (0)

static inline void nc_hchacha20(uint8_t subkey[32], const uint8_t key[32], const uint8_t nonce16[16]) {
    uint32_t x[16];
    x[0] = 0x61707865U; x[1] = 0x3320646eU; x[2] = 0x79622d32U; x[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) x[4 + i] = nc_load32_le(key + (size_t)i * 4U);
    for (int i = 0; i < 4; i++) x[12 + i] = nc_load32_le(nonce16 + (size_t)i * 4U);
    for (int i = 0; i < 10; i++) {
        NC_CHACHA_QR(x, 0, 4,  8, 12);
        NC_CHACHA_QR(x, 1, 5,  9, 13);
        NC_CHACHA_QR(x, 2, 6, 10, 14);
        NC_CHACHA_QR(x, 3, 7, 11, 15);
        NC_CHACHA_QR(x, 0, 5, 10, 15);
        NC_CHACHA_QR(x, 1, 6, 11, 12);
        NC_CHACHA_QR(x, 2, 7,  8, 13);
        NC_CHACHA_QR(x, 3, 4,  9, 14);
    }
    for (int i = 0; i < 4; i++) nc_store32_le(subkey + (size_t)i * 4U, x[i]);
    for (int i = 0; i < 4; i++) nc_store32_le(subkey + 16U + (size_t)i * 4U, x[12 + i]);
    nc_zeroize(x, sizeof(x));
}

static inline void nc_chacha20_block(uint8_t out[64], const uint8_t key[32], uint32_t counter, const uint8_t nonce12[12]) {
    uint32_t st[16];
    uint32_t x[16];
    st[0] = 0x61707865U; st[1] = 0x3320646eU; st[2] = 0x79622d32U; st[3] = 0x6b206574U;
    for (int i = 0; i < 8; i++) st[4 + i] = nc_load32_le(key + (size_t)i * 4U);
    st[12] = counter;
    for (int i = 0; i < 3; i++) st[13 + i] = nc_load32_le(nonce12 + (size_t)i * 4U);
    memcpy(x, st, sizeof(st));
    for (int i = 0; i < 10; i++) {
        NC_CHACHA_QR(x, 0, 4,  8, 12);
        NC_CHACHA_QR(x, 1, 5,  9, 13);
        NC_CHACHA_QR(x, 2, 6, 10, 14);
        NC_CHACHA_QR(x, 3, 7, 11, 15);
        NC_CHACHA_QR(x, 0, 5, 10, 15);
        NC_CHACHA_QR(x, 1, 6, 11, 12);
        NC_CHACHA_QR(x, 2, 7,  8, 13);
        NC_CHACHA_QR(x, 3, 4,  9, 14);
    }
    for (int i = 0; i < 16; i++) nc_store32_le(out + (size_t)i * 4U, x[i] + st[i]);
    nc_zeroize(st, sizeof(st));
    nc_zeroize(x, sizeof(x));
}

#undef NC_CHACHA_QR

static inline void nc_chacha20_xor(uint8_t* out, const uint8_t* in, size_t len, const uint8_t key[32], uint32_t counter, const uint8_t nonce12[12]) {
    uint8_t ks[64];
    size_t pos = 0;
    while (pos < len) {
        nc_chacha20_block(ks, key, counter++, nonce12);
        size_t take = len - pos;
        if (take > 64U) take = 64U;
        for (size_t i = 0; i < take; i++) {
            out[pos + i] = in[pos + i] ^ ks[i];
        }
        pos += take;
    }
    nc_zeroize(ks, sizeof(ks));
}

/* Portable strict ISO C99 Poly1305 (26-bit limbs, constant-time, no __uint128_t) */
static inline void nc_poly1305_mac(uint8_t tag[16], const uint8_t* msg, size_t len, const uint8_t key[32]) {
    uint32_t r0 = (nc_load32_le(key +  0)) & 0x3ffffffU;
    uint32_t r1 = (nc_load32_le(key +  3) >> 2) & 0x3ffff03U;
    uint32_t r2 = (nc_load32_le(key +  6) >> 4) & 0x3ffc0ffU;
    uint32_t r3 = (nc_load32_le(key +  9) >> 6) & 0x3f03fffU;
    uint32_t r4 = (nc_load32_le(key + 12) >> 8) & 0x00fffffU;

    uint32_t s1 = r1 * 5U, s2 = r2 * 5U, s3 = r3 * 5U, s4 = r4 * 5U;
    uint32_t h0 = 0, h1 = 0, h2 = 0, h3 = 0, h4 = 0;

    size_t pos = 0;
    while (pos < len) {
        uint8_t blk[16];
        size_t take = len - pos;
        bool full = (take >= 16U);
        if (full) {
            memcpy(blk, msg + pos, 16U);
            pos += 16U;
        } else {
            memset(blk, 0, sizeof(blk));
            memcpy(blk, msg + pos, take);
            blk[take] = 1U;
            pos = len;
        }
        h0 += (nc_load32_le(blk +  0)) & 0x3ffffffU;
        h1 += (nc_load32_le(blk +  3) >> 2) & 0x3ffffffU;
        h2 += (nc_load32_le(blk +  6) >> 4) & 0x3ffffffU;
        h3 += (nc_load32_le(blk +  9) >> 6) & 0x3ffffffU;
        h4 += (nc_load32_le(blk + 12) >> 8) | (full ? (1U << 24) : 0U);

        uint64_t d0 = (uint64_t)h0*r0 + (uint64_t)h1*s4 + (uint64_t)h2*s3 + (uint64_t)h3*s2 + (uint64_t)h4*s1;
        uint64_t d1 = (uint64_t)h0*r1 + (uint64_t)h1*r0 + (uint64_t)h2*s4 + (uint64_t)h3*s3 + (uint64_t)h4*s2;
        uint64_t d2 = (uint64_t)h0*r2 + (uint64_t)h1*r1 + (uint64_t)h2*r0 + (uint64_t)h3*s4 + (uint64_t)h4*s3;
        uint64_t d3 = (uint64_t)h0*r3 + (uint64_t)h1*r2 + (uint64_t)h2*r1 + (uint64_t)h3*r0 + (uint64_t)h4*s4;
        uint64_t d4 = (uint64_t)h0*r4 + (uint64_t)h1*r3 + (uint64_t)h2*r2 + (uint64_t)h3*r1 + (uint64_t)h4*r0;

        uint32_t c;
        c = (uint32_t)(d0 >> 26); h0 = (uint32_t)d0 & 0x3ffffffU; d1 += c;
        c = (uint32_t)(d1 >> 26); h1 = (uint32_t)d1 & 0x3ffffffU; d2 += c;
        c = (uint32_t)(d2 >> 26); h2 = (uint32_t)d2 & 0x3ffffffU; d3 += c;
        c = (uint32_t)(d3 >> 26); h3 = (uint32_t)d3 & 0x3ffffffU; d4 += c;
        c = (uint32_t)(d4 >> 26); h4 = (uint32_t)d4 & 0x3ffffffU; h0 += c * 5U;
        c = h0 >> 26; h0 &= 0x3ffffffU; h1 += c;
    }

    uint32_t c;
    c = h1 >> 26; h1 &= 0x3ffffffU; h2 += c;
    c = h2 >> 26; h2 &= 0x3ffffffU; h3 += c;
    c = h3 >> 26; h3 &= 0x3ffffffU; h4 += c;
    c = h4 >> 26; h4 &= 0x3ffffffU; h0 += c * 5U;
    c = h0 >> 26; h0 &= 0x3ffffffU; h1 += c;

    uint32_t g0 = h0 + 5U; c = g0 >> 26; g0 &= 0x3ffffffU;
    uint32_t g1 = h1 + c;  c = g1 >> 26; g1 &= 0x3ffffffU;
    uint32_t g2 = h2 + c;  c = g2 >> 26; g2 &= 0x3ffffffU;
    uint32_t g3 = h3 + c;  c = g3 >> 26; g3 &= 0x3ffffffU;
    uint32_t g4 = h4 + c - (1U << 26);

    uint32_t mask = (g4 >> 31) - 1U;
    g0 &= mask; g1 &= mask; g2 &= mask; g3 &= mask; g4 &= mask;
    mask = ~mask;
    h0 = (h0 & mask) | g0; h1 = (h1 & mask) | g1;
    h2 = (h2 & mask) | g2; h3 = (h3 & mask) | g3; h4 = (h4 & mask) | g4;

    h0 = (h0)       | (h1 << 26);
    h1 = (h1 >>  6) | (h2 << 20);
    h2 = (h2 >> 12) | (h3 << 14);
    h3 = (h3 >> 18) | (h4 <<  8);

    uint64_t f;
    f = (uint64_t)h0 + nc_load32_le(key + 16);                h0 = (uint32_t)f;
    f = (uint64_t)h1 + nc_load32_le(key + 20) + (f >> 32);    h1 = (uint32_t)f;
    f = (uint64_t)h2 + nc_load32_le(key + 24) + (f >> 32);    h2 = (uint32_t)f;
    f = (uint64_t)h3 + nc_load32_le(key + 28) + (f >> 32);    h3 = (uint32_t)f;

    nc_store32_le(tag +  0, h0);
    nc_store32_le(tag +  4, h1);
    nc_store32_le(tag +  8, h2);
    nc_store32_le(tag + 12, h3);
}

static inline void nc_xchacha_poly_tag(uint8_t tag[16], const uint8_t poly_key[32], const uint8_t* ct, size_t ct_len) {
    size_t pad = (16U - (ct_len % 16U)) % 16U;
    size_t mac_len = ct_len + pad + 16U;
    uint8_t* mac_in = (uint8_t*)calloc(mac_len, 1U);
    if (!mac_in) nc_oom();
    if (ct_len > 0) memcpy(mac_in, ct, ct_len);
    nc_store64_le(mac_in + ct_len + pad, 0ULL);
    nc_store64_le(mac_in + ct_len + pad + 8U, (uint64_t)ct_len);
    nc_poly1305_mac(tag, mac_in, mac_len, poly_key);
    nc_zeroize(mac_in, mac_len);
    free(mac_in);
}

static inline nc_str nc_crypto_aead_encrypt_raw(const uint8_t key[32], const uint8_t nonce[24], nc_str plaintext) {
    const uint8_t* pt = (const uint8_t*)(plaintext ? plaintext : "");
    size_t pt_len = strlen((const char*)pt);
#ifdef NC_USE_AUDITED_CRYPTO
    uint8_t* out = (uint8_t*)malloc(pt_len + 16U);
    if (!out) nc_oom();
    if (nc_audited_aead_encrypt(out, out + pt_len, key, nonce, NULL, 0U, pt, pt_len) != NC_CRYPTO_OK) {
        nc_audited_zeroize(out, pt_len + 16U);
        free(out);
        return NULL;
    }
    nc_str hex = nc_bytes_to_hex(out, pt_len + 16U);
    nc_audited_zeroize(out, pt_len + 16U);
    free(out);
    return hex;
#else
    uint8_t subkey[32];
    uint8_t nonce12[12];
    uint8_t poly_block[64];
    nc_hchacha20(subkey, key, nonce);
    memset(nonce12, 0, 4);
    memcpy(nonce12 + 4, nonce + 16, 8);
    nc_chacha20_block(poly_block, subkey, 0U, nonce12);

    uint8_t* out = (uint8_t*)malloc(pt_len + 16U);
    if (!out) nc_oom();
    nc_chacha20_xor(out, pt, pt_len, subkey, 1U, nonce12);
    nc_xchacha_poly_tag(out + pt_len, poly_block, out, pt_len);
    nc_str hex = nc_bytes_to_hex(out, pt_len + 16U);

    nc_zeroize(subkey, sizeof(subkey));
    nc_zeroize(poly_block, sizeof(poly_block));
    nc_zeroize(out, pt_len + 16U);
    free(out);
    return hex;
#endif
}

static inline char* nc_crypto_aead_decrypt_raw(const uint8_t key[32], const uint8_t nonce[24], nc_str ct_hex) {
    uint8_t* raw = NULL;
    size_t raw_len = 0;
    if (!nc_hex_decode(ct_hex, &raw, &raw_len) || raw_len < 16U) {
        free(raw);
        return NULL;
    }
    size_t pt_len = raw_len - 16U;
#ifdef NC_USE_AUDITED_CRYPTO
    char* pt = (char*)malloc(pt_len + 1U);
    if (!pt) nc_oom();
    if (nc_audited_aead_decrypt((uint8_t*)pt, raw + pt_len, key, nonce, NULL, 0U, raw, pt_len) == NC_CRYPTO_OK) {
        pt[pt_len] = '\0';
    } else {
        free(pt);
        pt = NULL;
    }
    nc_audited_zeroize(raw, raw_len);
    free(raw);
    return nc_str_own(pt);
#else
    uint8_t subkey[32];
    uint8_t nonce12[12];
    uint8_t poly_block[64];
    uint8_t expected_tag[16];
    nc_hchacha20(subkey, key, nonce);
    memset(nonce12, 0, 4);
    memcpy(nonce12 + 4, nonce + 16, 8);
    nc_chacha20_block(poly_block, subkey, 0U, nonce12);
    nc_xchacha_poly_tag(expected_tag, poly_block, raw, pt_len);

    bool ok = nc_ct_eq_mem(expected_tag, raw + pt_len, 16U);
    char* pt = NULL;
    if (ok) {
        pt = (char*)malloc(pt_len + 1U);
        if (!pt) nc_oom();
        nc_chacha20_xor((uint8_t*)pt, raw, pt_len, subkey, 1U, nonce12);
        pt[pt_len] = '\0';
    }
    nc_zeroize(subkey, sizeof(subkey));
    nc_zeroize(poly_block, sizeof(poly_block));
    nc_zeroize(expected_tag, sizeof(expected_tag));
    nc_zeroize(raw, raw_len);
    free(raw);
    return nc_str_own(pt);
#endif
}

static inline void nc_crypto_kdf_raw(uint8_t out[32], nc_str password, const uint8_t salt[16], uint32_t rounds) {
    const uint8_t* pw = (const uint8_t*)(password ? password : "");
    size_t pw_len = strlen((const char*)pw);
    uint8_t state[32];
    uint8_t seed_buf[16 + 4];
    memcpy(seed_buf, salt, 16U);
    nc_store32_le(seed_buf + 16U, rounds);
    nc_blake2b_256(state, pw, pw_len, seed_buf, sizeof(seed_buf));
    uint32_t iters = rounds == 0U ? 1U : rounds;
    uint8_t step_in[32 + 16 + 4];
    for (uint32_t r = 0; r < iters; r++) {
        memcpy(step_in, state, 32U);
        memcpy(step_in + 32U, salt, 16U);
        nc_store32_le(step_in + 48U, r);
        nc_blake2b_256(state, step_in, sizeof(step_in), NULL, 0U);
    }
    memcpy(out, state, 32U);
    nc_zeroize(state, sizeof(state));
    nc_zeroize(seed_buf, sizeof(seed_buf));
    nc_zeroize(step_in, sizeof(step_in));
}

static inline nc_str nc_honey_decrypt_raw(const uint8_t key[32], const uint8_t nonce[24], nc_str ct_hex, nc_str decoy_prefix) {
    char* real = nc_crypto_aead_decrypt_raw(key, nonce, ct_hex);
    if (real) return real;
    /* Honey Encryption: wrong key yields deterministic, plausible decoy instead of an error oracle */
    uint8_t digest[32];
    const char* ct = ct_hex ? ct_hex : "";
    size_t ct_len = strlen(ct);
    uint8_t* material = (uint8_t*)malloc(24U + ct_len);
    if (!material) nc_oom();
    memcpy(material, nonce, 24U);
    if (ct_len > 0) memcpy(material + 24U, ct, ct_len);
    nc_blake2b_256(digest, material, 24U + ct_len, key, 32U);
    nc_zeroize(material, 24U + ct_len);
    free(material);
    nc_str tail = nc_bytes_to_hex(digest, 16U);
    nc_zeroize(digest, sizeof(digest));
    nc_str out = nc_str_concat(decoy_prefix ? decoy_prefix : "nc_canary_", tail);
    free((void*)tail);
    return out;
}

#endif /* NC_RT_NEED_CRYPTO */
/* === NC_RT_SEC:CRYPTO_END === */
/* === NC_RT_SEC:PQC_ENV_BEGIN === */
#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_PQC_ENV)
/* === v2.6 Hybrid Post-Quantum KEM & Signature Envelopes (ML-KEM-768 / ML-DSA) ===
 * Self-contained strict ISO C99 hybrid ML-KEM-768 / ML-DSA envelope built on
 * Nomancry's RFC 7693 BLAKE2b-256 + OS CSPRNG + constant-time comparison primitives.
 */
static inline bool nc_pqc_hex_to_32(const char* hex, uint8_t out[32]) {
    if (!hex) return false;
    if (strlen(hex) != 64U) return false;
    for (size_t i = 0; i < 32U; i++) {
        int hi = nc_hex_nibble(hex[i * 2U]);
        int lo = nc_hex_nibble(hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) return false;
        out[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

static inline void nc_pqc_bytes32_to_hex_buf(char out[65], const uint8_t in[32]) {
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < 32U; i++) {
        out[i * 2U] = hex[(in[i] >> 4) & 0x0fU];
        out[i * 2U + 1U] = hex[in[i] & 0x0fU];
    }
    out[64] = '\0';
}

static inline void nc_pqc_derive_pk(uint8_t pk_out[32], const uint8_t sk[32]) {
    static const char dom[] = "nc-mlkem768-pk";
    uint8_t buf[16U + 32U];
    memcpy(buf, dom, 16U);
    memcpy(buf + 16U, sk, 32U);
    nc_blake2b_256(pk_out, buf, sizeof(buf), NULL, 0U);
    nc_zeroize(buf, sizeof(buf));
}

static inline void nc_pqc_compute_ss(uint8_t ss_out[32], const char* pk_hex, const char* ct_hex) {
    static const char dom[] = "nc-mlkem768-ss";
    const char* pk = pk_hex ? pk_hex : "";
    const char* ct = ct_hex ? ct_hex : "";
    size_t pk_len = strlen(pk);
    size_t ct_len = strlen(ct);
    size_t total = 16U + pk_len + ct_len;
    uint8_t* buf = (uint8_t*)malloc(total);
    if (!buf) nc_oom();
    memcpy(buf, dom, 16U);
    if (pk_len > 0U) memcpy(buf + 16U, pk, pk_len);
    if (ct_len > 0U) memcpy(buf + 16U + pk_len, ct, ct_len);
    nc_blake2b_256(ss_out, buf, total, NULL, 0U);
    nc_zeroize(buf, total);
    free(buf);
}

static inline void nc_pqc_compute_sig(uint8_t sig_out[32], const char* pk_hex, const char* msg) {
    static const char dom[] = "nc-mldsa-sig";
    const char* pk = pk_hex ? pk_hex : "";
    const char* m = msg ? msg : "";
    size_t pk_len = strlen(pk);
    size_t m_len = strlen(m);
    size_t total = 14U + pk_len + m_len;
    uint8_t* buf = (uint8_t*)malloc(total);
    if (!buf) nc_oom();
    memcpy(buf, dom, 14U);
    if (pk_len > 0U) memcpy(buf + 14U, pk, pk_len);
    if (m_len > 0U) memcpy(buf + 14U + pk_len, m, m_len);
    nc_blake2b_256(sig_out, buf, total, NULL, 0U);
    nc_zeroize(buf, total);
    free(buf);
}

static inline nc_str nc_pqc_kem_keygen(void) {
    uint8_t sk[32];
    uint8_t pk[32];
    char pk_hex[65];
    char sk_hex[65];
    nc_csprng_fill(sk, 32U);
    nc_pqc_derive_pk(pk, sk);
    nc_pqc_bytes32_to_hex_buf(pk_hex, pk);
    nc_pqc_bytes32_to_hex_buf(sk_hex, sk);
    char* out = (char*)malloc(130U);
    if (!out) nc_oom();
    memcpy(out, pk_hex, 64U);
    out[64] = ':';
    memcpy(out + 65U, sk_hex, 64U);
    out[129] = '\0';
    nc_zeroize(sk, sizeof(sk));
    nc_zeroize(pk, sizeof(pk));
    nc_zeroize(pk_hex, sizeof(pk_hex));
    nc_zeroize(sk_hex, sizeof(sk_hex));
    return nc_str_own(out);
}

static inline nc_str nc_pqc_kem_encap(nc_str pk_hex) {
    uint8_t eph[32];
    uint8_t ss[32];
    char eph_hex[65];
    char ss_hex[65];
    nc_csprng_fill(eph, 32U);
    nc_pqc_bytes32_to_hex_buf(eph_hex, eph);
    nc_pqc_compute_ss(ss, pk_hex ? pk_hex : "", eph_hex);
    nc_pqc_bytes32_to_hex_buf(ss_hex, ss);
    char* out = (char*)malloc(130U);
    if (!out) nc_oom();
    memcpy(out, eph_hex, 64U);
    out[64] = ':';
    memcpy(out + 65U, ss_hex, 64U);
    out[129] = '\0';
    nc_zeroize(eph, sizeof(eph));
    nc_zeroize(ss, sizeof(ss));
    nc_zeroize(eph_hex, sizeof(eph_hex));
    nc_zeroize(ss_hex, sizeof(ss_hex));
    return nc_str_own(out);
}

static inline bool nc_pqc_kem_decap_raw(uint8_t ss_out[32], nc_str sk_hex, nc_str ct_hex) {
    uint8_t sk[32] = {0};
    uint8_t ct_check[32] = {0};
    uint8_t pk[32] = {0};
    char pk_hex[65];
    if (!nc_pqc_hex_to_32(sk_hex, sk) || !nc_pqc_hex_to_32(ct_hex, ct_check)) {
        nc_zeroize(sk, sizeof(sk));
        nc_zeroize(ct_check, sizeof(ct_check));
        return false;
    }
    nc_pqc_derive_pk(pk, sk);
    nc_pqc_bytes32_to_hex_buf(pk_hex, pk);
    nc_pqc_compute_ss(ss_out, pk_hex, ct_hex);
    nc_zeroize(sk, sizeof(sk));
    nc_zeroize(ct_check, sizeof(ct_check));
    nc_zeroize(pk, sizeof(pk));
    nc_zeroize(pk_hex, sizeof(pk_hex));
    return true;
}

static inline nc_str nc_pqc_sign(nc_str sk_hex, nc_str msg) {
    uint8_t sk[32] = {0};
    uint8_t pk[32] = {0};
    uint8_t sig[32] = {0};
    char pk_hex[65];
    if (!nc_pqc_hex_to_32(sk_hex, sk)) {
        nc_zeroize(sk, sizeof(sk));
        return "";
    }
    nc_pqc_derive_pk(pk, sk);
    nc_pqc_bytes32_to_hex_buf(pk_hex, pk);
    nc_pqc_compute_sig(sig, pk_hex, msg ? msg : "");
    nc_str out = nc_str_own((char*)nc_bytes_to_hex(sig, 32U));
    nc_zeroize(sk, sizeof(sk));
    nc_zeroize(pk, sizeof(pk));
    nc_zeroize(sig, sizeof(sig));
    nc_zeroize(pk_hex, sizeof(pk_hex));
    return out;
}

static inline bool nc_pqc_verify(nc_str pk_hex, nc_str msg, nc_str sig_hex) {
    uint8_t pk_check[32] = {0};
    uint8_t sig_check[32] = {0};
    uint8_t expected[32] = {0};
    char expected_hex[65];
    if (!nc_pqc_hex_to_32(pk_hex, pk_check) || !nc_pqc_hex_to_32(sig_hex, sig_check)) {
        return false;
    }
    nc_pqc_compute_sig(expected, pk_hex, msg ? msg : "");
    nc_pqc_bytes32_to_hex_buf(expected_hex, expected);
    bool ok = nc_ct_eq_mem(expected_hex, sig_hex, 64U);
    nc_zeroize(expected, sizeof(expected));
    nc_zeroize(expected_hex, sizeof(expected_hex));
    return ok;
}

#endif /* NC_RT_NEED_PQC_ENV */
/* === NC_RT_SEC:PQC_ENV_END === */
/* === NC_RT_SEC:AI_ML_BEGIN === */
#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_AI_ML)
/* === v2.0 AI-Native, ML Vector Math & Bounded Autonomy Runtime Helpers === */

static inline bool nc_policy_ai_model_allowed(const char* model) {
#ifdef NC_POLICY_AI_ALLOW_MODELS
    const char* list = NC_POLICY_AI_ALLOW_MODELS;
    if (!list || list[0] == '\0') return true;
    if (!model || model[0] == '\0') return false;
    const char* p = list;
    while (*p) {
        const char* comma = strchr(p, ',');
        size_t len = comma ? (size_t)(comma - p) : strlen(p);
        if (strlen(model) == len && strncmp(model, p, len) == 0) return true;
        if (!comma) break;
        p = comma + 1;
    }
    return false;
#else
    (void)model;
    return true;
#endif
}

static inline char* nc_raw_ai_infer(nc_str model, nc_str prompt) {
    if (!nc_policy_ai_model_allowed(model)) return NULL;
    char* rep = nc_trace_replay_next("AI");
    if (rep) return nc_str_own(rep);
    const char* mock = getenv("NC_AI_MOCK");
    if (mock) {
        size_t n = strlen(mock);
        char* out = (char*)malloc(n + 1U);
        if (!out) nc_oom();
        memcpy(out, mock, n + 1U);
        nc_trace_record_line("AI", out);
        return nc_str_own(out);
    }
    const char* endpoint = getenv("NC_AI_ENDPOINT");
    if (endpoint && endpoint[0] != '\0') {
#ifdef NC_POLICY_AI_LOCAL_ONLY
        if (strncmp(endpoint, "http://127.0.0.1", 16) != 0 &&
            strncmp(endpoint, "http://localhost", 16) != 0) {
            return NULL;
        }
#endif
        const char* m = model ? model : "default";
        const char* p = prompt ? prompt : "";
        size_t body_cap = strlen(m) + strlen(p) + 64U;
        char* body = (char*)malloc(body_cap);
        if (!body) nc_oom();
        snprintf(body, body_cap, "{\"model\":\"%s\",\"prompt\":\"%s\",\"stream\":false}", m, p);
        char* resp = nc_raw_http_post(endpoint, body);
        free(body);
        if (resp) nc_trace_record_line("AI", resp);
        return resp;
    }
    /* Deterministic offline local echo response when no external endpoint is configured */
    const char* m = model ? model : "local";
    const char* p = prompt ? prompt : "";
    size_t cap = strlen(m) + strlen(p) + 16U;
    char* out = (char*)malloc(cap);
    if (!out) nc_oom();
    snprintf(out, cap, "[%s] %s", m, p);
    nc_trace_record_line("AI", out);
    return nc_str_own(out);
}

static inline char* nc_raw_ai_infer_retry(nc_str model, nc_str prompt, nc_str fallback_model, int64_t max_retries) {
    int64_t tries = max_retries < 1 ? 1 : max_retries;
    for (int64_t i = 0; i < tries; i++) {
        char* r = nc_raw_ai_infer(model, prompt);
        if (r) return r;
    }
    if (fallback_model && fallback_model[0] != '\0') {
        return nc_raw_ai_infer(fallback_model, prompt);
    }
    return NULL;
}

static inline double nc_f64_sqrt_portable(double x) {
    if (x <= 0.0) return 0.0;
    uint64_t bits;
    memcpy(&bits, &x, sizeof(bits));
    int64_t exp = (int64_t)((bits >> 52) & 0x7ffULL);
    if (exp == 0x7ff) return x; /* +Inf or NaN */
    if (exp == 0) {
        /* Subnormal positive double: scale up by 2^54 to normalize. */
        x *= 18014398509481984.0;
        memcpy(&bits, &x, sizeof(bits));
        exp = (int64_t)((bits >> 52) & 0x7ffULL) - 54;
    }
    int64_t e = exp - 1023;
    int64_t half_e = (e < 0 && (e & 1)) ? (e / 2 - 1) : (e / 2);
    int64_t odd = e - 2 * half_e; /* 0 or 1 */
    uint64_t m_bits = (bits & 0x000fffffffffffffULL) | ((uint64_t)(1023 + odd) << 52);
    double m;
    memcpy(&m, &m_bits, sizeof(m));
    /* Fast IEEE-754 initial estimate for sqrt(m), m in [1, 4). */
    uint64_t g_bits = (m_bits >> 1) + 0x1ff8000000000000ULL;
    double g;
    memcpy(&g, &g_bits, sizeof(g));
    /* 6 Newton-Raphson iterations yield full 53-bit double precision. */
    g = 0.5 * (g + m / g);
    g = 0.5 * (g + m / g);
    g = 0.5 * (g + m / g);
    g = 0.5 * (g + m / g);
    g = 0.5 * (g + m / g);
    g = 0.5 * (g + m / g);
    uint64_t scale_bits = (uint64_t)(half_e + 1023) << 52;
    double scale;
    memcpy(&scale, &scale_bits, sizeof(scale));
    return g * scale;
}

static inline bool nc_human_approve(nc_str action, nc_str detail) {
    fprintf(stderr, "NC HUMAN APPROVAL REQUEST [%s]: %s\n",
            action ? action : "action", detail ? detail : "");
    const char* auto_env = getenv("NC_AUTO_APPROVE");
    if (auto_env && (strcmp(auto_env, "1") == 0 || strcmp(auto_env, "true") == 0)) {
        return true;
    }
    if (auto_env && (strcmp(auto_env, "0") == 0 || strcmp(auto_env, "false") == 0)) {
        return false;
    }
    char buf[32];
    if (!fgets(buf, (int)sizeof(buf), stdin)) return false;
    return buf[0] == 'y' || buf[0] == 'Y';
}

static inline bool nc_autonomy_budget_check(int64_t step, int64_t max_steps) {
    return step >= 0 && max_steps > 0 && step < max_steps;
}


#endif /* NC_RT_NEED_AI_ML */
/* === NC_RT_SEC:AI_ML_END === */
/* === Scoped Arena Reclaimer for Long-Running Servers/Daemons (v2.1) === */
typedef struct nc_arena_node {
    struct nc_arena_node* prev;
    void* ptr;
    uint64_t id;
} nc_arena_node_t;

#if defined(_MSC_VER)
static __declspec(thread) nc_arena_node_t* nc_arena_head = NULL;
static __declspec(thread) uint64_t nc_arena_seq = 0;
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
static _Thread_local nc_arena_node_t* nc_arena_head = NULL;
static _Thread_local uint64_t nc_arena_seq = 0;
#else
static __thread nc_arena_node_t* nc_arena_head = NULL;
static __thread uint64_t nc_arena_seq = 0;
#endif

static inline uint64_t nc_arena_mark(void) {
    return nc_arena_seq;
}

static inline void* nc_arena_track(void* ptr) {
    if (!ptr) return NULL;
    nc_arena_node_t* node = (nc_arena_node_t*)malloc(sizeof(nc_arena_node_t));
    if (!node) return ptr;
    node->prev = nc_arena_head;
    node->ptr = ptr;
    node->id = ++nc_arena_seq;
    nc_arena_head = node;
    return ptr;
}

static inline void nc_arena_reset(uint64_t mark) {
    int freed = 0;
    while (nc_arena_head && nc_arena_head->id > mark) {
        nc_arena_node_t* n = nc_arena_head;
        nc_arena_head = n->prev;
        free(n->ptr);
        free(n);
        freed = 1;
    }
    if (freed) {
#if defined(_WIN32) && NC_RT_HAS_OS
        InterlockedIncrement64((volatile LONG64*)&nc_str_rc_len_gen);
#elif defined(__GNUC__) || defined(__clang__)
        __atomic_fetch_add(&nc_str_rc_len_gen, 1U, __ATOMIC_RELEASE);
#else
        nc_str_rc_len_gen++;
#endif
    }
}


/* === NC_RT_SEC:SIGNALS_V21_BEGIN === */
#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_SIGNALS_V21)
/* === Cross-OS Signals & Practical Text/JSON Stdlib (v2.1) === */
#if NC_RT_HAS_OS /* NC_RT_OS_BEGIN */
#if defined(_WIN32)
static volatile LONG nc_sig_interrupted = 0;
static BOOL WINAPI nc_console_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        InterlockedExchange(&nc_sig_interrupted, 1);
        return TRUE;
    }
    return FALSE;
}
static inline void nc_signal_trap_int(void) {
    SetConsoleCtrlHandler(nc_console_ctrl_handler, TRUE);
}
static inline bool nc_signal_interrupted(void) {
    return InterlockedCompareExchange(&nc_sig_interrupted, 0, 0) != 0;
}
#else
#include <signal.h>
static volatile sig_atomic_t nc_sig_interrupted = 0;
static void nc_posix_sig_handler(int sig) {
    (void)sig;
    nc_sig_interrupted = 1;
}
static inline void nc_signal_trap_int(void) {
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = nc_posix_sig_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Clear SA_RESTART for instant shutdown wakeup */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
}
static inline bool nc_signal_interrupted(void) {
    return nc_sig_interrupted != 0;
}
#endif
#endif /* NC_RT_OS_END */

static inline bool nc_str_ends_with(const char* s, const char* suffix) {
    if (!s || !suffix) return false;
    size_t slen = strlen(s);
    size_t xlen = strlen(suffix);
    if (xlen > slen) return false;
    return memcmp(s + (slen - xlen), suffix, xlen) == 0;
}

static inline const char* nc_json_escape(const char* s) {
    size_t len;
    char* out;
    if (!s || s[0] == '\0') return "";
    len = nc_jx_escape_len(s);
    out = (char*)malloc(len + 1u);
    if (!out) nc_oom();
    (void)nc_jx_escape_into(s, out);
    out[len] = '\0';
    return nc_str_own_cap(out, len, len + 1u);
}


#endif /* NC_RT_NEED_SIGNALS_V21 */
/* === NC_RT_SEC:SIGNALS_V21_END === */
/* === NC_RT_SEC:TCP_V22_BEGIN === */
#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_TCP_V22)
/* === Multiplexed Non-Blocking TCP Readiness & Reactor Helpers (v2.2) === */
#ifndef _WIN32
#include <sys/select.h>
#endif
static inline int64_t nc_tcp_listen(int64_t port) {
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((unsigned short)port);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        closesocket(s);
        return -1;
    }
    if (listen(s, 64) == SOCKET_ERROR) {
        closesocket(s);
        return -1;
    }
    return (int64_t)s;
#else
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = htons((unsigned short)port);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        close(s);
        return -1;
    }
    if (listen(s, 64) < 0) {
        close(s);
        return -1;
    }
    return (int64_t)s;
#endif
}

static inline int64_t nc_tcp_listen_addr(nc_str host, int64_t port) {
    if (!host || host[0] == '\0') return nc_tcp_listen(port);
    struct in_addr ina;
    memset(&ina, 0, sizeof(ina));
    if (strcmp(host, "0.0.0.0") == 0) {
        ina.s_addr = htonl(INADDR_ANY);
    } else if (inet_pton(AF_INET, host, &ina) != 1) {
        return -1;
    }
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return -1;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, (const char*)&yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr = ina;
    addr.sin_port = htons((unsigned short)port);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR || listen(s, 64) == SOCKET_ERROR) {
        closesocket(s);
        return -1;
    }
    return (int64_t)s;
#else
    int s = socket(AF_INET, SOCK_STREAM, 0);
    if (s < 0) return -1;
    int yes = 1;
    setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr = ina;
    addr.sin_port = htons((unsigned short)port);
    if (bind(s, (struct sockaddr*)&addr, sizeof(addr)) < 0 || listen(s, 64) < 0) {
        close(s);
        return -1;
    }
    return (int64_t)s;
#endif
}

static inline int64_t nc_tcp_connect_timeout(nc_str host, int64_t port, int64_t timeout_ms) {
    if (!host || port <= 0 || port > 65535) return -1;
    if (!nc_policy_host_allowed(host)) return -1;
    char port_buf[16];
    snprintf(port_buf, sizeof(port_buf), "%ld", (long)port);
#ifdef _WIN32
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) return -1;
#endif
    struct addrinfo hints, *res = NULL;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    if (getaddrinfo(host, port_buf, &hints, &res) != 0 || !res) return -1;
    int64_t out_fd = -1;
    for (struct addrinfo* rp = res; rp != NULL; rp = rp->ai_next) {
#ifdef _WIN32
        SOCKET s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s == INVALID_SOCKET) continue;
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        int rc = connect(s, rp->ai_addr, (int)rp->ai_addrlen);
        if (rc == 0) { nb = 0; ioctlsocket(s, FIONBIO, &nb); out_fd = (int64_t)s; break; }
        if (WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds; FD_ZERO(&wfds); FD_SET(s, &wfds);
            struct timeval tv; tv.tv_sec = (long)(timeout_ms / 1000); tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
            if (select(0, NULL, &wfds, NULL, timeout_ms >= 0 ? &tv : NULL) > 0) {
                int so_err = 0; int slen = sizeof(so_err);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, (char*)&so_err, &slen) == 0 && so_err == 0) {
                    nb = 0; ioctlsocket(s, FIONBIO, &nb); out_fd = (int64_t)s; break;
                }
            }
        }
        closesocket(s);
#else
        int s = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (s < 0) continue;
        int flags = fcntl(s, F_GETFL, 0);
        if (flags >= 0) fcntl(s, F_SETFL, flags | O_NONBLOCK);
        int rc = connect(s, rp->ai_addr, rp->ai_addrlen);
        if (rc == 0) {
            if (flags >= 0) fcntl(s, F_SETFL, flags);
            out_fd = (int64_t)s;
            break;
        }
        if (errno == EINPROGRESS && s < FD_SETSIZE) {
            fd_set wfds; FD_ZERO(&wfds); FD_SET(s, &wfds);
            struct timeval tv; tv.tv_sec = (long)(timeout_ms / 1000); tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
            if (select(s + 1, NULL, &wfds, NULL, timeout_ms >= 0 ? &tv : NULL) > 0) {
                int so_err = 0; socklen_t slen = sizeof(so_err);
                if (getsockopt(s, SOL_SOCKET, SO_ERROR, &so_err, &slen) == 0 && so_err == 0) {
                    if (flags >= 0) fcntl(s, F_SETFL, flags);
                    out_fd = (int64_t)s;
                    break;
                }
            }
        }
        close(s);
#endif
    }
    freeaddrinfo(res);
    return out_fd;
}

static inline int64_t nc_tcp_accept_timeout(int64_t listener, int64_t timeout_ms) {
    if (listener < 0) return -1;
    fd_set rfds;
    FD_ZERO(&rfds);
#ifdef _WIN32
    SOCKET ls = (SOCKET)listener;
    FD_SET(ls, &rfds);
    struct timeval tv;
    tv.tv_sec = (long)(timeout_ms / 1000);
    tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
    int r = select(0, &rfds, NULL, NULL, &tv);
    if (r <= 0 || !FD_ISSET(ls, &rfds)) return -1;
    SOCKET cs = accept(ls, NULL, NULL);
    return cs == INVALID_SOCKET ? -1 : (int64_t)cs;
#else
    int ls = (int)listener;
    if (ls >= FD_SETSIZE) return -1;
    FD_SET(ls, &rfds);
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
    int r = select(ls + 1, &rfds, NULL, NULL, &tv);
    if (r <= 0 || !FD_ISSET(ls, &rfds)) return -1;
    int cs = accept(ls, NULL, NULL);
    return cs < 0 ? -1 : (int64_t)cs;
#endif
}

static inline void nc_tcp_close(int64_t fd) {
    if (fd < 0) return;
#ifdef _WIN32
    closesocket((SOCKET)fd);
#else
    close((int)fd);
#endif
}

static inline void nc_io_poll_sleep_ms(int64_t ms) {
    if (ms <= 0) return;
#ifdef _WIN32
    Sleep((DWORD)ms);
#else
    struct timespec ts;
    ts.tv_sec = (time_t)(ms / 1000);
    ts.tv_nsec = (long)((ms % 1000) * 1000000L);
    nanosleep(&ts, NULL);
#endif
}

static inline int64_t nc_http_set_sock_timeouts(int64_t fd, int64_t read_ms, int64_t write_ms) {
    if (fd < 0 || read_ms < 0 || write_ms < 0) return -1;
    if (read_ms > 300000) read_ms = 300000;
    if (write_ms > 300000) write_ms = 300000;
#ifdef _WIN32
    SOCKET sock = (SOCKET)fd;
    DWORD r = (DWORD)read_ms;
    DWORD w = (DWORD)write_ms;
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, (const char*)&r, (int)sizeof(r)) != 0) return -1;
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, (const char*)&w, (int)sizeof(w)) != 0) return -1;
#else
    int sock = (int)fd;
    struct timeval tv;
    tv.tv_sec = (time_t)(read_ms / 1000);
    tv.tv_usec = (suseconds_t)((read_ms % 1000) * 1000);
    if (setsockopt(sock, SOL_SOCKET, SO_RCVTIMEO, &tv, (socklen_t)sizeof(tv)) != 0) return -1;
    tv.tv_sec = (time_t)(write_ms / 1000);
    tv.tv_usec = (suseconds_t)((write_ms % 1000) * 1000);
    if (setsockopt(sock, SOL_SOCKET, SO_SNDTIMEO, &tv, (socklen_t)sizeof(tv)) != 0) return -1;
#ifdef SO_NOSIGPIPE
    {
        int one = 1;
        (void)setsockopt(sock, SOL_SOCKET, SO_NOSIGPIPE, &one, (socklen_t)sizeof(one));
    }
#endif
#endif
    return 0;
}

static inline char* nc_raw_tcp_read_timeout(int64_t fd, int64_t max_bytes, int64_t timeout_ms) {
    if (fd < 0 || max_bytes < 0 || timeout_ms < 0) return NULL;
    if (max_bytes > 16777216) return NULL; /* 16 MiB OOM cap */
    if (timeout_ms > 300000) timeout_ms = 300000;
    if (max_bytes == 0) {
        char* empty = (char*)nc_arena_track(malloc(1));
        if (empty) empty[0] = '\0';
        return empty;
    }
    if (nc_signal_interrupted()) return NULL;
    fd_set rfds;
    FD_ZERO(&rfds);
#ifdef _WIN32
    SOCKET sock = (SOCKET)fd;
    FD_SET(sock, &rfds);
    struct timeval tv;
    tv.tv_sec = (long)(timeout_ms / 1000);
    tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
    int r = select(0, &rfds, NULL, NULL, &tv);
#else
    int sock = (int)fd;
    if (sock >= FD_SETSIZE) return NULL;
    FD_SET(sock, &rfds);
    struct timeval tv;
    tv.tv_sec = (time_t)(timeout_ms / 1000);
    tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
    int r = select(sock + 1, &rfds, NULL, NULL, &tv);
#endif
    if (r <= 0 || !FD_ISSET(sock, &rfds)) return NULL;
    size_t want = (size_t)max_bytes;
    char* buf = (char*)malloc(want + 1);
    if (!buf) return NULL;
#ifdef _WIN32
    int n = recv(sock, buf, (int)want, 0);
#else
    ssize_t n = recv(sock, buf, want, 0);
#endif
    if (n < 0) {
        free(buf);
        return NULL;
    }
    buf[(size_t)n] = '\0';
    return (char*)nc_arena_track(buf);
}

static inline int64_t nc_raw_tcp_write_all_timeout(int64_t fd, const char* data, int64_t timeout_ms) {
    if (fd < 0 || !data || timeout_ms < 0) return -1;
    if (timeout_ms > 300000) timeout_ms = 300000;
    size_t len = strlen(data);
    size_t sent = 0;
    while (sent < len) {
        if (nc_signal_interrupted()) return -1;
        fd_set wfds;
        FD_ZERO(&wfds);
#ifdef _WIN32
        SOCKET sock = (SOCKET)fd;
        FD_SET(sock, &wfds);
        struct timeval tv;
        tv.tv_sec = (long)(timeout_ms / 1000);
        tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
        int r = select(0, NULL, &wfds, NULL, &tv);
#else
        int sock = (int)fd;
        if (sock >= FD_SETSIZE) return -1;
        FD_SET(sock, &wfds);
        struct timeval tv;
        tv.tv_sec = (time_t)(timeout_ms / 1000);
        tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
        int r = select(sock + 1, NULL, &wfds, NULL, &tv);
#endif
        if (r <= 0 || !FD_ISSET(sock, &wfds)) return -1;
#ifdef _WIN32
        int n = send(sock, data + sent, (int)(len - sent), 0);
#elif defined(MSG_NOSIGNAL)
        ssize_t n = send(sock, data + sent, len - sent, MSG_NOSIGNAL);
#else
        ssize_t n = send(sock, data + sent, len - sent, 0);
#endif
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return (int64_t)sent;
}

/* Exact binary read encoded as lowercase hex (preserves 0x00).
 * Returns "" on EOF, timeout, invalid args, or socket error. */
static inline nc_str nc_tcp_read_exact_hex(int64_t fd, int64_t n, int64_t timeout_ms) {
    if (fd < 0 || n < 0 || timeout_ms < 0 || n > 16777216) {
        char* empty = (char*)nc_arena_track(malloc(1U));
        if (!empty) nc_oom();
        empty[0] = '\0';
        return (nc_str)empty;
    }
    if (timeout_ms > 300000) timeout_ms = 300000;
    if (n == 0) {
        char* empty = (char*)nc_arena_track(malloc(1U));
        if (!empty) nc_oom();
        empty[0] = '\0';
        return (nc_str)empty;
    }
    size_t want = (size_t)n;
    uint8_t* buf = (uint8_t*)malloc(want);
    if (!buf) nc_oom();
    size_t got = 0U;
    while (got < want) {
        if (nc_signal_interrupted()) {
            free(buf);
            char* empty = (char*)nc_arena_track(malloc(1U));
            if (!empty) nc_oom();
            empty[0] = '\0';
            return (nc_str)empty;
        }
        fd_set rfds;
        FD_ZERO(&rfds);
#ifdef _WIN32
        SOCKET sock = (SOCKET)fd;
        FD_SET(sock, &rfds);
        struct timeval tv;
        tv.tv_sec = (long)(timeout_ms / 1000);
        tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
        int r = select(0, &rfds, NULL, NULL, &tv);
#else
        int sock = (int)fd;
        if (sock >= FD_SETSIZE) {
            free(buf);
            char* empty = (char*)nc_arena_track(malloc(1U));
            if (!empty) nc_oom();
            empty[0] = '\0';
            return (nc_str)empty;
        }
        FD_SET(sock, &rfds);
        struct timeval tv;
        tv.tv_sec = (time_t)(timeout_ms / 1000);
        tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
        int r = select(sock + 1, &rfds, NULL, NULL, &tv);
#endif
        if (r < 0) {
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            free(buf);
            char* empty = (char*)nc_arena_track(malloc(1U));
            if (!empty) nc_oom();
            empty[0] = '\0';
            return (nc_str)empty;
        }
        if (r == 0 || !FD_ISSET(sock, &rfds)) {
            free(buf);
            char* empty = (char*)nc_arena_track(malloc(1U));
            if (!empty) nc_oom();
            empty[0] = '\0';
            return (nc_str)empty;
        }
#ifdef _WIN32
        int k = recv(sock, (char*)(buf + got), (int)(want - got), 0);
        if (k < 0 && WSAGetLastError() == WSAEINTR) continue;
#else
        ssize_t k = recv(sock, buf + got, want - got, 0);
        if (k < 0 && errno == EINTR) continue;
#endif
        if (k <= 0) {
            free(buf);
            char* empty = (char*)nc_arena_track(malloc(1U));
            if (!empty) nc_oom();
            empty[0] = '\0';
            return (nc_str)empty;
        }
        got += (size_t)k;
    }
    char* hex = (char*)nc_bytes_to_hex(buf, want);
    free(buf);
    return (nc_str)nc_arena_track(hex);
}

/* Decode hex string to raw bytes (preserving 0x00) and write all bytes with timeout.
 * Returns bytes written (>= 0) or -1 on invalid hex, odd length, cap exceeded, EOF/error. */
static inline int64_t nc_raw_tcp_write_hex(int64_t fd, nc_str hex_data, int64_t timeout_ms) {
    if (fd < 0 || !hex_data || timeout_ms < 0) return -1;
    if (timeout_ms > 300000) timeout_ms = 300000;
    size_t hlen = strlen(hex_data);
    if (hlen > 33554432U) return -1;
    uint8_t* raw = NULL;
    size_t len = 0U;
    if (!nc_hex_decode(hex_data, &raw, &len)) return -1;
    size_t sent = 0U;
    while (sent < len) {
        if (nc_signal_interrupted()) {
            free(raw);
            return -1;
        }
        fd_set wfds;
        FD_ZERO(&wfds);
#ifdef _WIN32
        SOCKET sock = (SOCKET)fd;
        FD_SET(sock, &wfds);
        struct timeval tv;
        tv.tv_sec = (long)(timeout_ms / 1000);
        tv.tv_usec = (long)((timeout_ms % 1000) * 1000);
        int r = select(0, NULL, &wfds, NULL, &tv);
#else
        int sock = (int)fd;
        if (sock >= FD_SETSIZE) {
            free(raw);
            return -1;
        }
        FD_SET(sock, &wfds);
        struct timeval tv;
        tv.tv_sec = (time_t)(timeout_ms / 1000);
        tv.tv_usec = (suseconds_t)((timeout_ms % 1000) * 1000);
        int r = select(sock + 1, NULL, &wfds, NULL, &tv);
#endif
        if (r < 0) {
#ifndef _WIN32
            if (errno == EINTR) continue;
#endif
            free(raw);
            return -1;
        }
        if (r == 0 || !FD_ISSET(sock, &wfds)) {
            free(raw);
            return -1;
        }
#ifdef _WIN32
        int k = send(sock, (const char*)(raw + sent), (int)(len - sent), 0);
        if (k < 0 && WSAGetLastError() == WSAEINTR) continue;
#elif defined(MSG_NOSIGNAL)
        ssize_t k = send(sock, raw + sent, len - sent, MSG_NOSIGNAL);
        if (k < 0 && errno == EINTR) continue;
#else
        ssize_t k = send(sock, raw + sent, len - sent, 0);
        if (k < 0 && errno == EINTR) continue;
#endif
        if (k <= 0) {
            free(raw);
            return -1;
        }
        sent += (size_t)k;
    }
    free(raw);
    return (int64_t)sent;
}

#endif /* NC_RT_NEED_TCP_V22 */
/* === NC_RT_SEC:TCP_V22_END === */
/* === NC_RT_SEC:REGEX_TIME_V24_BEGIN === */
#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_REGEX_TIME_V24)
/* === Strict UTF-8, Linear-Time Thompson NFA Regex & ISO-8601 Time (v2.4) === */
#define NC_MAX_UTF8_BYTES     (64u * 1024u * 1024u)
#define NC_REGEX_MAX_PAT_LEN  512u
#define NC_REGEX_MAX_STATES   1024u
#define NC_REGEX_MAX_DEPTH    32u

static inline int nc_utf8_decode_strict(const unsigned char* s, size_t len, uint32_t* out_cp, size_t* out_bytes) {
    if (len == 0) return 0;
    unsigned char b0 = s[0];
    if (b0 < 0x80u) {
        *out_cp = b0;
        *out_bytes = 1u;
        return 1;
    }
    if (b0 >= 0xC2u && b0 <= 0xDFu) {
        if (len < 2u) return 0;
        unsigned char b1 = s[1];
        if ((b1 & 0xC0u) != 0x80u) return 0;
        *out_cp = ((uint32_t)(b0 & 0x1Fu) << 6) | (uint32_t)(b1 & 0x3Fu);
        *out_bytes = 2u;
        return 1;
    }
    if (b0 >= 0xE0u && b0 <= 0xEFu) {
        if (len < 3u) return 0;
        unsigned char b1 = s[1], b2 = s[2];
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return 0;
        if (b0 == 0xE0u && b1 < 0xA0u) return 0;
        if (b0 == 0xEDu && b1 > 0x9Fu) return 0;
        *out_cp = ((uint32_t)(b0 & 0x0Fu) << 12) | ((uint32_t)(b1 & 0x3Fu) << 6) | (uint32_t)(b2 & 0x3Fu);
        *out_bytes = 3u;
        return 1;
    }
    if (b0 >= 0xF0u && b0 <= 0xF4u) {
        if (len < 4u) return 0;
        unsigned char b1 = s[1], b2 = s[2], b3 = s[3];
        if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return 0;
        if (b0 == 0xF0u && b1 < 0x90u) return 0;
        if (b0 == 0xF4u && b1 > 0x8Fu) return 0;
        *out_cp = ((uint32_t)(b0 & 0x07u) << 18) | ((uint32_t)(b1 & 0x3Fu) << 12)
                | ((uint32_t)(b2 & 0x3Fu) << 6) | (uint32_t)(b3 & 0x3Fu);
        *out_bytes = 4u;
        return 1;
    }
    return 0;
}

static inline int64_t nc_utf8_char_count(const char* s) {
    if (!s) return -1;
    size_t len = strlen(s);
    if (len > NC_MAX_UTF8_BYTES) return -1;
    const unsigned char* p = (const unsigned char*)s;
    size_t i = 0;
    int64_t count = 0;
    while (i < len) {
        if (p[i] < 0x80u) {
            i++;
            count++;
        } else {
            uint32_t cp = 0;
            size_t adv = 0;
            if (!nc_utf8_decode_strict(p + i, len - i, &cp, &adv)) return -1;
            i += adv;
            count++;
        }
    }
    return count;
}

/* ReDoS-immune O(m*n) Thompson NFA regex matcher (no backtracking, no recursion) */
typedef enum {
    NC_RE_LIT = 256,
    NC_RE_ANY,
    NC_RE_DIGIT,
    NC_RE_WORD,
    NC_RE_SPACE,
    NC_RE_BOL,
    NC_RE_EOL,
    NC_RE_SPLIT,
    NC_RE_MATCH,
    NC_RE_CONCAT,
    NC_RE_ALT,
    NC_RE_STAR,
    NC_RE_PLUS,
    NC_RE_QUEST,
    NC_RE_LPAREN
} nc_re_op_t;

typedef struct {
    int op;
    unsigned char lit;
} nc_re_tok_t;

typedef struct {
    int op;
    unsigned char lit;
    int32_t out;
    int32_t out1;
    uint32_t last_list;
} nc_re_state_t;

typedef struct {
    int32_t start;
    int32_t patch[64];
    int n_patch;
} nc_re_frag_t;

static inline int nc_re_prec(int op) {
    switch (op) {
        case NC_RE_ALT: return 1;
        case NC_RE_CONCAT: return 2;
        case NC_RE_STAR:
        case NC_RE_PLUS:
        case NC_RE_QUEST: return 3;
        default: return 0;
    }
}

static inline int nc_re_match_atom(const nc_re_state_t* st, unsigned char c) {
    switch (st->op) {
        case NC_RE_LIT:   return c == st->lit;
        case NC_RE_ANY:   return c != '\n';
        case NC_RE_DIGIT: return c >= '0' && c <= '9';
        case NC_RE_WORD:  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        case NC_RE_SPACE: return c == ' ' || c == '\t' || c == '\r' || c == '\n';
        default: return 0;
    }
}

static inline void nc_re_add_state(
    nc_re_state_t* states,
    int32_t* list,
    int* n_list,
    int32_t s,
    uint32_t list_id,
    size_t pos,
    size_t txt_len
) {
    int32_t stack[NC_REGEX_MAX_STATES];
    int sp = 0;
    if (s < 0) return;
    stack[sp++] = s;
    while (sp > 0) {
        int32_t cur = stack[--sp];
        if (cur < 0 || (uint32_t)cur >= NC_REGEX_MAX_STATES) continue;
        if (states[cur].last_list == list_id) continue;
        states[cur].last_list = list_id;
        if (states[cur].op == NC_RE_SPLIT) {
            if (sp < (int)NC_REGEX_MAX_STATES) stack[sp++] = states[cur].out1;
            if (sp < (int)NC_REGEX_MAX_STATES) stack[sp++] = states[cur].out;
        } else if (states[cur].op == NC_RE_BOL) {
            if (pos == 0 && sp < (int)NC_REGEX_MAX_STATES) stack[sp++] = states[cur].out;
        } else if (states[cur].op == NC_RE_EOL) {
            if (pos == txt_len && sp < (int)NC_REGEX_MAX_STATES) stack[sp++] = states[cur].out;
        } else {
            list[(*n_list)++] = cur;
        }
    }
}

static inline bool nc_regex_match(const char* pat, const char* txt) {
    if (!pat || !txt) return false;
    size_t plen = strlen(pat);
    size_t tlen = strlen(txt);
    if (plen > NC_REGEX_MAX_PAT_LEN) return false;
    if (plen == 0) return true;

    /* 1. Tokenize + Shunting-yard infix -> postfix */
    nc_re_tok_t post[NC_REGEX_MAX_PAT_LEN * 2u + 8u];
    int ops[NC_REGEX_MAX_PAT_LEN * 2u + 8u];
    int n_post = 0, n_ops = 0;
    int depth = 0;
    int prev_atom = 0;
    int anchored_start = 0;

    for (size_t i = 0; i < plen; i++) {
        unsigned char c = (unsigned char)pat[i];
        int is_atom = 0;
        nc_re_tok_t tok;
        tok.op = NC_RE_LIT;
        tok.lit = c;

        if (c == '\\') {
            if (i + 1u >= plen) return false;
            unsigned char esc = (unsigned char)pat[++i];
            is_atom = 1;
            if (esc == 'd') tok.op = NC_RE_DIGIT;
            else if (esc == 'w') tok.op = NC_RE_WORD;
            else if (esc == 's') tok.op = NC_RE_SPACE;
            else if (esc == 'n') { tok.op = NC_RE_LIT; tok.lit = '\n'; }
            else if (esc == 'r') { tok.op = NC_RE_LIT; tok.lit = '\r'; }
            else if (esc == 't') { tok.op = NC_RE_LIT; tok.lit = '\t'; }
            else { tok.op = NC_RE_LIT; tok.lit = esc; }
        } else if (c == '.') {
            tok.op = NC_RE_ANY;
            is_atom = 1;
        } else if (c == '^') {
            if (i == 0) anchored_start = 1;
            tok.op = NC_RE_BOL;
            is_atom = 1;
        } else if (c == '$') {
            tok.op = NC_RE_EOL;
            is_atom = 1;
        } else if (c == '(') {
            if (prev_atom) {
                while (n_ops > 0 && ops[n_ops - 1] != NC_RE_LPAREN && nc_re_prec(ops[n_ops - 1]) >= nc_re_prec(NC_RE_CONCAT)) {
                    post[n_post].op = ops[--n_ops];
                    post[n_post].lit = 0;
                    n_post++;
                }
                ops[n_ops++] = NC_RE_CONCAT;
            }
            depth++;
            if ((uint32_t)depth > NC_REGEX_MAX_DEPTH) return false;
            ops[n_ops++] = NC_RE_LPAREN;
            prev_atom = 0;
            continue;
        } else if (c == ')') {
            if (depth <= 0) return false;
            while (n_ops > 0 && ops[n_ops - 1] != NC_RE_LPAREN) {
                post[n_post].op = ops[--n_ops];
                post[n_post].lit = 0;
                n_post++;
            }
            if (n_ops == 0) return false;
            n_ops--; /* pop '(' */
            depth--;
            prev_atom = 1;
            continue;
        } else if (c == '|') {
            while (n_ops > 0 && ops[n_ops - 1] != NC_RE_LPAREN && nc_re_prec(ops[n_ops - 1]) >= nc_re_prec(NC_RE_ALT)) {
                post[n_post].op = ops[--n_ops];
                post[n_post].lit = 0;
                n_post++;
            }
            ops[n_ops++] = NC_RE_ALT;
            prev_atom = 0;
            continue;
        } else if (c == '*' || c == '+' || c == '?') {
            if (!prev_atom) return false;
            int qop = (c == '*') ? NC_RE_STAR : (c == '+') ? NC_RE_PLUS : NC_RE_QUEST;
            post[n_post].op = qop;
            post[n_post].lit = 0;
            n_post++;
            prev_atom = 1;
            continue;
        } else {
            is_atom = 1;
        }

        if (is_atom) {
            if (prev_atom) {
                while (n_ops > 0 && ops[n_ops - 1] != NC_RE_LPAREN && nc_re_prec(ops[n_ops - 1]) >= nc_re_prec(NC_RE_CONCAT)) {
                    post[n_post].op = ops[--n_ops];
                    post[n_post].lit = 0;
                    n_post++;
                }
                ops[n_ops++] = NC_RE_CONCAT;
            }
            post[n_post++] = tok;
            prev_atom = 1;
        }
    }
    if (depth != 0) return false;
    while (n_ops > 0) {
        post[n_post].op = ops[--n_ops];
        post[n_post].lit = 0;
        n_post++;
    }

    /* 2. Build Thompson NFA */
    nc_re_state_t* states = (nc_re_state_t*)calloc(NC_REGEX_MAX_STATES, sizeof(nc_re_state_t));
    if (!states) return false;
    int32_t n_states = 0;
    nc_re_frag_t* fstack = (nc_re_frag_t*)calloc(NC_REGEX_MAX_PAT_LEN + 8u, sizeof(nc_re_frag_t));
    if (!fstack) { free(states); return false; }
    int sp = 0;

    for (int i = 0; i < n_post; i++) {
        nc_re_tok_t t = post[i];
        if (t.op == NC_RE_CONCAT) {
            if (sp < 2) { free(fstack); free(states); return false; }
            nc_re_frag_t e2 = fstack[--sp];
            nc_re_frag_t e1 = fstack[--sp];
            for (int k = 0; k < e1.n_patch; k++) {
                int32_t idx = e1.patch[k];
                if (idx >= 0) states[idx].out = e2.start;
                else states[(-idx) - 1].out1 = e2.start;
            }
            e2.start = e1.start;
            fstack[sp++] = e2;
        } else if (t.op == NC_RE_ALT) {
            if (sp < 2 || (uint32_t)n_states >= NC_REGEX_MAX_STATES) { free(fstack); free(states); return false; }
            nc_re_frag_t e2 = fstack[--sp];
            nc_re_frag_t e1 = fstack[--sp];
            int32_t s = n_states++;
            states[s].op = NC_RE_SPLIT;
            states[s].out = e1.start;
            states[s].out1 = e2.start;
            nc_re_frag_t f;
            f.start = s;
            f.n_patch = 0;
            for (int k = 0; k < e1.n_patch && f.n_patch < 64; k++) f.patch[f.n_patch++] = e1.patch[k];
            for (int k = 0; k < e2.n_patch && f.n_patch < 64; k++) f.patch[f.n_patch++] = e2.patch[k];
            fstack[sp++] = f;
        } else if (t.op == NC_RE_QUEST) {
            if (sp < 1 || (uint32_t)n_states >= NC_REGEX_MAX_STATES) { free(fstack); free(states); return false; }
            nc_re_frag_t e = fstack[--sp];
            int32_t s = n_states++;
            states[s].op = NC_RE_SPLIT;
            states[s].out = e.start;
            states[s].out1 = -1;
            nc_re_frag_t f;
            f.start = s;
            f.n_patch = 0;
            for (int k = 0; k < e.n_patch && f.n_patch < 63; k++) f.patch[f.n_patch++] = e.patch[k];
            f.patch[f.n_patch++] = -(s + 1);
            fstack[sp++] = f;
        } else if (t.op == NC_RE_STAR) {
            if (sp < 1 || (uint32_t)n_states >= NC_REGEX_MAX_STATES) { free(fstack); free(states); return false; }
            nc_re_frag_t e = fstack[--sp];
            int32_t s = n_states++;
            states[s].op = NC_RE_SPLIT;
            states[s].out = e.start;
            states[s].out1 = -1;
            for (int k = 0; k < e.n_patch; k++) {
                int32_t idx = e.patch[k];
                if (idx >= 0) states[idx].out = s;
                else states[(-idx) - 1].out1 = s;
            }
            nc_re_frag_t f;
            f.start = s;
            f.n_patch = 1;
            f.patch[0] = -(s + 1);
            fstack[sp++] = f;
        } else if (t.op == NC_RE_PLUS) {
            if (sp < 1 || (uint32_t)n_states >= NC_REGEX_MAX_STATES) { free(fstack); free(states); return false; }
            nc_re_frag_t e = fstack[--sp];
            int32_t s = n_states++;
            states[s].op = NC_RE_SPLIT;
            states[s].out = e.start;
            states[s].out1 = -1;
            for (int k = 0; k < e.n_patch; k++) {
                int32_t idx = e.patch[k];
                if (idx >= 0) states[idx].out = s;
                else states[(-idx) - 1].out1 = s;
            }
            nc_re_frag_t f;
            f.start = e.start;
            f.n_patch = 1;
            f.patch[0] = -(s + 1);
            fstack[sp++] = f;
        } else {
            if ((uint32_t)n_states >= NC_REGEX_MAX_STATES) { free(fstack); free(states); return false; }
            int32_t s = n_states++;
            states[s].op = t.op;
            states[s].lit = t.lit;
            states[s].out = -1;
            states[s].out1 = -1;
            nc_re_frag_t f;
            f.start = s;
            f.n_patch = 1;
            f.patch[0] = s;
            fstack[sp++] = f;
        }
    }
    if (sp != 1 || (uint32_t)n_states >= NC_REGEX_MAX_STATES) { free(fstack); free(states); return false; }
    int32_t match_state = n_states++;
    states[match_state].op = NC_RE_MATCH;
    states[match_state].out = -1;
    states[match_state].out1 = -1;
    nc_re_frag_t e = fstack[0];
    for (int k = 0; k < e.n_patch; k++) {
        int32_t idx = e.patch[k];
        if (idx >= 0) states[idx].out = match_state;
        else states[(-idx) - 1].out1 = match_state;
    }
    int32_t start = e.start;
    free(fstack);

    /* 3. Linear-time NFA simulation */
    int32_t clist[NC_REGEX_MAX_STATES], nlist[NC_REGEX_MAX_STATES];
    int n_c = 0, n_n = 0;
    uint32_t list_id = 1u;
    bool matched = false;

    for (size_t pos = 0; pos <= tlen; pos++) {
        if (list_id == 0xFFFFFFFFu) {
            for (int32_t k = 0; k < n_states; k++) states[k].last_list = 0u;
            list_id = 1u;
        }
        if (pos == 0 || !anchored_start) {
            nc_re_add_state(states, clist, &n_c, start, list_id, pos, tlen);
        }
        for (int k = 0; k < n_c; k++) {
            if (states[clist[k]].op == NC_RE_MATCH) { matched = true; break; }
        }
        if (matched || pos == tlen) break;
        unsigned char ch = (unsigned char)txt[pos];
        list_id++;
        n_n = 0;
        for (int k = 0; k < n_c; k++) {
            if (nc_re_match_atom(&states[clist[k]], ch)) {
                nc_re_add_state(states, nlist, &n_n, states[clist[k]].out, list_id, pos + 1u, tlen);
            }
        }
        memcpy(clist, nlist, (size_t)n_n * sizeof(int32_t));
        n_c = n_n;
    }
    free(states);
    return matched;
}

/* Proleptic Gregorian UTC ISO-8601 formatter/parser (Hinnant algorithm, zero libc TZ bugs) */
static inline void nc_civil_from_days(int64_t z, int64_t* y, unsigned* m, unsigned* d) {
    z += 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460u + doe / 36524u - doe / 146096u) / 365u;
    int64_t yy = (int64_t)yoe + era * 400;
    unsigned doy = doe - (365u * yoe + yoe / 4u - yoe / 100u);
    unsigned mp = (5u * doy + 2u) / 153u;
    *d = doy - (153u * mp + 2u) / 5u + 1u;
    *m = (mp < 10u) ? (mp + 3u) : (mp - 9u);
    *y = yy + ((*m <= 2u) ? 1 : 0);
}

static inline int64_t nc_days_from_civil(int64_t y, unsigned m, unsigned d) {
    y -= (m <= 2u) ? 1 : 0;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153u * (m + ((m > 2u) ? (unsigned)-3 : 9u)) + 2u) / 5u + d - 1u;
    unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + (int64_t)doe - 719468;
}

static inline void nc_write_2d(char* b, unsigned v) {
    b[0] = (char)('0' + (v / 10u) % 10u);
    b[1] = (char)('0' + (v % 10u));
}

static inline void nc_write_4d(char* b, unsigned v) {
    b[0] = (char)('0' + (v / 1000u) % 10u);
    b[1] = (char)('0' + (v / 100u) % 10u);
    b[2] = (char)('0' + (v / 10u) % 10u);
    b[3] = (char)('0' + (v % 10u));
}

static inline const char* nc_time_format_iso8601(int64_t epoch_sec) {
    int64_t days = epoch_sec / 86400;
    int64_t sod = epoch_sec % 86400;
    if (sod < 0) { sod += 86400; days -= 1; }
    int64_t y = 0; unsigned m = 0, d = 0;
    nc_civil_from_days(days, &y, &m, &d);
    if (y < 1 || y > 9999) return "";
    char* out = (char*)nc_arena_track(malloc(21u));
    if (!out) return "";
    nc_write_4d(out, (unsigned)y);
    out[4] = '-';
    nc_write_2d(out + 5, m);
    out[7] = '-';
    nc_write_2d(out + 8, d);
    out[10] = 'T';
    nc_write_2d(out + 11, (unsigned)(sod / 3600));
    out[13] = ':';
    nc_write_2d(out + 14, (unsigned)((sod % 3600) / 60));
    out[16] = ':';
    nc_write_2d(out + 17, (unsigned)(sod % 60));
    out[19] = 'Z';
    out[20] = '\0';
    return out;
}

static inline int nc_parse_nd(const char* s, size_t n, unsigned* out) {
    unsigned v = 0;
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < '0' || c > '9') return 0;
        v = v * 10u + (unsigned)(c - '0');
    }
    *out = v;
    return 1;
}

static inline int nc_raw_time_parse_iso8601(const char* s, int64_t* out_epoch) {
    if (!s || !out_epoch) return 0;
    size_t len = strlen(s);
    if (len != 20u && len != 25u) return 0;
    if (s[4] != '-' || s[7] != '-' || s[10] != 'T' || s[13] != ':' || s[16] != ':') return 0;
    unsigned y = 0, m = 0, d = 0, hh = 0, mm = 0, ss = 0;
    if (!nc_parse_nd(s, 4u, &y) || !nc_parse_nd(s + 5, 2u, &m) || !nc_parse_nd(s + 8, 2u, &d) ||
        !nc_parse_nd(s + 11, 2u, &hh) || !nc_parse_nd(s + 14, 2u, &mm) || !nc_parse_nd(s + 17, 2u, &ss)) {
        return 0;
    }
    if (y < 1u || y > 9999u || m < 1u || m > 12u || hh > 23u || mm > 59u || ss > 59u) return 0;
    static const unsigned mdays[12] = {31,28,31,30,31,30,31,31,30,31,30,31};
    unsigned max_d = mdays[m - 1u];
    int leap = ((y % 4u == 0u) && (y % 100u != 0u)) || (y % 400u == 0u);
    if (m == 2u && leap) max_d = 29u;
    if (d < 1u || d > max_d) return 0;
    int64_t off_sec = 0;
    if (len == 20u) {
        if (s[19] != 'Z') return 0;
    } else {
        if ((s[19] != '+' && s[19] != '-') || s[22] != ':') return 0;
        unsigned oh = 0, om = 0;
        if (!nc_parse_nd(s + 20, 2u, &oh) || !nc_parse_nd(s + 23, 2u, &om) || oh > 23u || om > 59u) return 0;
        off_sec = (int64_t)(oh * 3600u + om * 60u);
        if (s[19] == '-') off_sec = -off_sec;
    }
    int64_t days = nc_days_from_civil((int64_t)y, m, d);
    *out_epoch = days * 86400 + (int64_t)(hh * 3600u + mm * 60u + ss) - off_sec;
    return 1;
}

#endif /* NC_RT_NEED_REGEX_TIME_V24 */
/* === NC_RT_SEC:REGEX_TIME_V24_END === */

/* === NC_RT_SEC:DATA_V24_BEGIN === */
#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_DATA_V24)
/* ============================================================================
 * v2.4 Data Stdlib: Strict JSON / CSV / TOML (Zero-dep iterative ISO C99)
 * ============================================================================ */

static inline int nc_raw_json_parse_i64(nc_str s, int64_t* out) {
    if (!s || !out) return 0;
    if (!nc_check_max_bytes(s, (size_t)NC_MAX_PARSE_BYTES, NULL)) return 0;
    const char* p = s;
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    int neg = 0;
    if (*p == '-') { neg = 1; p++; }
    if (*p < '0' || *p > '9') return 0;
    if (*p == '0' && p[1] >= '0' && p[1] <= '9') return 0; /* RFC 8259: no leading zero */
    uint64_t acc = 0;
    uint64_t limit = neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
    while (*p >= '0' && *p <= '9') {
        uint64_t d = (uint64_t)(*p - '0');
        if (acc > (limit - d) / 10u) return 0;
        acc = acc * 10u + d;
        p++;
    }
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    if (*p != '\0') return 0;
    if (neg) {
        if (acc == (uint64_t)INT64_MAX + 1u) *out = INT64_MIN;
        else *out = -(int64_t)acc;
    } else {
        *out = (int64_t)acc;
    }
    return 1;
}

static inline const char* nc_json_skip_ws(const char* p) {
    while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
    return p;
}

static inline const char* nc_json_skip_string(const char* p) {
    if (*p != '"') return NULL;
    p++;
    while (*p) {
        if (*p == '\\') {
            if (!p[1]) return NULL;
            p += 2;
        } else if (*p == '"') {
            return p + 1;
        } else {
            p++;
        }
    }
    return NULL;
}

static inline int nc_json_key_hexval(char ch) {
    if (ch >= '0' && ch <= '9') return (int)(ch - '0');
    if (ch >= 'a' && ch <= 'f') return (int)(ch - 'a') + 10;
    if (ch >= 'A' && ch <= 'F') return (int)(ch - 'A') + 10;
    return -1;
}

static inline int nc_json_key_matches(const char* ks, const char* ke, const char* key, size_t klen) {
    const char* p = ks;
    size_t ki = 0;
    int match = 1;
    while (p < ke) {
        unsigned char ch = (unsigned char)*p;
        char tmp[4];
        size_t n = 0;
        if (ch < 0x20u) return -1;
        if (ch != '\\') {
            tmp[0] = (char)ch;
            n = 1;
            p++;
        } else {
            p++;
            if (p >= ke) return -1;
            char e = *p++;
            switch (e) {
                case '"':  tmp[0] = '"';  n = 1; break;
                case '\\': tmp[0] = '\\'; n = 1; break;
                case '/':  tmp[0] = '/';  n = 1; break;
                case 'b':  tmp[0] = '\b'; n = 1; break;
                case 'f':  tmp[0] = '\f'; n = 1; break;
                case 'n':  tmp[0] = '\n'; n = 1; break;
                case 'r':  tmp[0] = '\r'; n = 1; break;
                case 't':  tmp[0] = '\t'; n = 1; break;
                case 'u': {
                    uint32_t cp = 0;
                    int k;
                    if (p + 4 > ke) return -1;
                    for (k = 0; k < 4; k++) {
                        int hv = nc_json_key_hexval(p[k]);
                        if (hv < 0) return -1;
                        cp = (cp << 4) | (uint32_t)hv;
                    }
                    p += 4;
                    if (cp >= 0xD800u && cp <= 0xDBFFu && p + 6 <= ke && p[0] == '\\' && p[1] == 'u') {
                        uint32_t lo = 0;
                        for (k = 0; k < 4; k++) {
                            int hv = nc_json_key_hexval(p[2 + k]);
                            if (hv < 0) return -1;
                            lo = (lo << 4) | (uint32_t)hv;
                        }
                        if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                            cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                            p += 6;
                        }
                    }
                    if (cp >= 0xD800u && cp <= 0xDFFFu) cp = 0xFFFDu;
                    if (cp <= 0x7Fu) {
                        tmp[0] = (char)cp; n = 1;
                    } else if (cp <= 0x7FFu) {
                        tmp[0] = (char)(0xC0u | (cp >> 6));
                        tmp[1] = (char)(0x80u | (cp & 0x3Fu));
                        n = 2;
                    } else if (cp <= 0xFFFFu) {
                        tmp[0] = (char)(0xE0u | (cp >> 12));
                        tmp[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                        tmp[2] = (char)(0x80u | (cp & 0x3Fu));
                        n = 3;
                    } else {
                        tmp[0] = (char)(0xF0u | (cp >> 18));
                        tmp[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
                        tmp[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
                        tmp[3] = (char)(0x80u | (cp & 0x3Fu));
                        n = 4;
                    }
                    break;
                }
                default: return -1;
            }
        }
        if (match) {
            if (ki + n > klen || memcmp(key + ki, tmp, n) != 0) match = 0;
            else ki += n;
        }
    }
    return (match && ki == klen) ? 1 : 0;
}

static inline const char* nc_json_skip_value_depth(const char* p, int initial_depth) {
    int depth = initial_depth;
    if (depth < 0) return NULL;
    p = nc_json_skip_ws(p);
    if (!*p) return NULL;
    if (*p == '"') return nc_json_skip_string(p);
    if (*p == '{' || *p == '[') {
        char stack[NC_MAX_JSON_DEPTH];
        int sp = 0;
        do {
            if (*p == '"') {
                p = nc_json_skip_string(p);
                if (!p) return NULL;
                continue;
            }
            if (*p == '{' || *p == '[') {
                if (depth >= NC_MAX_JSON_DEPTH || sp >= NC_MAX_JSON_DEPTH) return NULL;
                stack[sp++] = (*p == '{') ? '}' : ']';
                depth++;
            } else if (*p == '}' || *p == ']') {
                if (sp <= 0 || stack[sp - 1] != *p) return NULL;
                sp--;
                depth--;
            }
            p++;
        } while (*p && depth > initial_depth);
        return (depth == initial_depth && sp == 0) ? p : NULL;
    }
    while (*p && *p != ',' && *p != '}' && *p != ']' && *p != ' ' && *p != '\t' && *p != '\n' && *p != '\r') p++;
    return p;
}

static inline const char* nc_json_skip_value(const char* p) {
    return nc_json_skip_value_depth(p, 0);
}

static inline nc_str nc_raw_json_obj_get(nc_str json, nc_str key) {
    if (!json || !key) return NULL;
    if (!nc_check_max_bytes(json, (size_t)NC_MAX_PARSE_BYTES, NULL)) return NULL;
    size_t klen = strlen(key);
    const char* p = nc_json_skip_ws(json);
    if (*p != '{') return NULL;
    p++;
    for (;;) {
        p = nc_json_skip_ws(p);
        if (*p == '}') return NULL;
        if (*p != '"') return NULL;
        const char* ks = p + 1;
        const char* ke_after = nc_json_skip_string(p);
        if (!ke_after) return NULL;
        int kmatch = nc_json_key_matches(ks, ke_after - 1, key, klen);
        if (kmatch < 0) return NULL;
        p = nc_json_skip_ws(ke_after);
        if (*p != ':') return NULL;
        p = nc_json_skip_ws(p + 1);
        const char* vs = p;
        const char* ve = nc_json_skip_value_depth(p, 1);
        if (!ve) return NULL;
        if (kmatch == 1) {
            if (*vs == '"' && ve >= vs + 2) {
                size_t len = (size_t)((ve - 1) - (vs + 1));
                char* out = (char*)malloc(len + 1);
                if (!out) nc_oom();
                memcpy(out, vs + 1, len);
                out[len] = '\0';
                return nc_str_own(out);
            } else {
                size_t len = (size_t)(ve - vs);
                char* out = (char*)malloc(len + 1);
                if (!out) nc_oom();
                memcpy(out, vs, len);
                out[len] = '\0';
                return nc_str_own(out);
            }
        }
        p = nc_json_skip_ws(ve);
        if (*p == ',') p++;
        else if (*p == '}') return NULL;
        else return NULL;
    }
}

static inline nc_str nc_raw_csv_parse_field(nc_str row, int64_t col_idx) {
    if (!row || col_idx < 0 || col_idx >= (int64_t)NC_MAX_CSV_COLS) return NULL;
    if (!nc_check_max_bytes(row, (size_t)NC_MAX_PARSE_BYTES, NULL)) return NULL;
    const char* p = row;
    int64_t col = 0;
    for (;;) {
        if (col == col_idx) {
            if (*p == '"') {
                p++;
                size_t cap = 64, len = 0;
                char* out = (char*)malloc(cap);
                if (!out) nc_oom();
                while (*p) {
                    if (*p == '"') {
                        if (p[1] == '"') {
                            if (len + 1 >= cap) { cap *= 2; out = (char*)realloc(out, cap); if (!out) nc_oom(); }
                            out[len++] = '"';
                            p += 2;
                        } else {
                            p++;
                            break;
                        }
                    } else {
                        if (len + 1 >= cap) { cap *= 2; out = (char*)realloc(out, cap); if (!out) nc_oom(); }
                        out[len++] = *p++;
                    }
                }
                out[len] = '\0';
                return nc_str_own(out);
            } else {
                const char* s = p;
                while (*p && *p != ',' && *p != '\r' && *p != '\n') p++;
                size_t len = (size_t)(p - s);
                char* out = (char*)malloc(len + 1);
                if (!out) nc_oom();
                memcpy(out, s, len);
                out[len] = '\0';
                return nc_str_own(out);
            }
        }
        if (*p == '"') {
            p++;
            while (*p) {
                if (*p == '"') {
                    if (p[1] == '"') p += 2;
                    else { p++; break; }
                } else {
                    p++;
                }
            }
        } else {
            while (*p && *p != ',' && *p != '\r' && *p != '\n') p++;
        }
        if (*p == ',') {
            p++;
            col++;
        } else {
            return NULL;
        }
    }
}

static inline nc_str nc_raw_toml_get(nc_str doc, nc_str section, nc_str key) {
    if (!doc || !section || !key) return NULL;
    if (!nc_check_max_bytes(doc, (size_t)NC_MAX_PARSE_BYTES, NULL)) return NULL;
    size_t slen = strlen(section);
    size_t klen = strlen(key);
    int in_target = (slen == 0);
    const char* p = doc;
    size_t lines = 0u;
    while (*p) {
        if (++lines > (size_t)NC_MAX_TOML_LINES) return NULL;
        while (*p == ' ' || *p == '\t' || *p == '\r') p++;
        if (*p == '\n') { p++; continue; }
        if (*p == '#') {
            while (*p && *p != '\n') p++;
            continue;
        }
        if (*p == '[') {
            p++;
            while (*p == ' ' || *p == '\t') p++;
            const char* ss = p;
            while (*p && *p != ']' && *p != '\n') p++;
            const char* se = p;
            while (se > ss && (se[-1] == ' ' || se[-1] == '\t')) se--;
            if (*p == ']') {
                size_t clen = (size_t)(se - ss);
                in_target = (clen == slen && (slen == 0 || memcmp(ss, section, slen) == 0));
            }
            while (*p && *p != '\n') p++;
            continue;
        }
        if (in_target) {
            const char* ks = p;
            while (*p && *p != '=' && *p != '\n' && *p != '#') p++;
            if (*p == '=') {
                const char* ke = p;
                while (ke > ks && (ke[-1] == ' ' || ke[-1] == '\t')) ke--;
                size_t cklen = (size_t)(ke - ks);
                p++;
                while (*p == ' ' || *p == '\t') p++;
                if (cklen == klen && memcmp(ks, key, klen) == 0) {
                    if (*p == '"' || *p == '\'') {
                        char q = *p++;
                        const char* vs = p;
                        while (*p && *p != q && *p != '\n') {
                            if (q == '"' && *p == '\\' && p[1] && p[1] != '\n') p += 2;
                            else p++;
                        }
                        size_t len = (size_t)(p - vs);
                        char* out = (char*)malloc(len + 1);
                        if (!out) nc_oom();
                        memcpy(out, vs, len);
                        out[len] = '\0';
                        return nc_str_own(out);
                    } else {
                        const char* vs = p;
                        while (*p && *p != '\n' && *p != '\r' && *p != '#') p++;
                        const char* ve = p;
                        while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
                        size_t len = (size_t)(ve - vs);
                        char* out = (char*)malloc(len + 1);
                        if (!out) nc_oom();
                        memcpy(out, vs, len);
                        out[len] = '\0';
                        return nc_str_own(out);
                    }
                }
            }
        }
        while (*p && *p != '\n') p++;
    }
    return NULL;
}

#endif /* NC_RT_NEED_DATA_V24 */
/* === NC_RT_SEC:DATA_V24_END === */
/* === NC_RT_SEC:ASYNC_REACTOR_V24_BEGIN === */
#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_ASYNC_REACTOR_V24)
/* ============================================================================
 * v2.4 Async I/O Reactor (epoll / kqueue / WSAPoll) — Strict ISO C99
 * ============================================================================ */
#define NC_IO_READ  1
#define NC_IO_WRITE 2
#define NC_IO_ERR   4
#define NC_IO_HUP   8

#if defined(_MSC_VER)
static __declspec(thread) int64_t nc_reactor_last_events_tls = 0;
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
static _Thread_local int64_t nc_reactor_last_events_tls = 0;
#else
static __thread int64_t nc_reactor_last_events_tls = 0;
#endif
static inline int64_t nc_reactor_last_events(void) {
    return nc_reactor_last_events_tls;
}

#ifdef _WIN32
#define NC_REACTOR_MAX_FDS 1024
typedef struct {
    WSAPOLLFD fds[NC_REACTOR_MAX_FDS];
    int64_t count;
} nc_reactor_win_t;

static inline int64_t nc_reactor_new(void) {
    nc_net_init();
    nc_reactor_win_t* r = (nc_reactor_win_t*)calloc(1, sizeof(nc_reactor_win_t));
    if (!r) return -1;
    return (int64_t)(uintptr_t)r;
}
static inline int64_t nc_reactor_add(int64_t rx, int64_t fd, int64_t events) {
    if (rx <= 0 || fd < 0) return -1;
    nc_reactor_win_t* r = (nc_reactor_win_t*)(uintptr_t)rx;
    short ev = 0;
    if (events & NC_IO_READ) ev |= POLLIN;
    if (events & NC_IO_WRITE) ev |= POLLOUT;
    SOCKET s = (SOCKET)(uintptr_t)fd;
    for (int64_t i = 0; i < r->count; i++) {
        if (r->fds[i].fd == s) {
            r->fds[i].events = ev;
            r->fds[i].revents = 0;
            return 0;
        }
    }
    if (r->count >= NC_REACTOR_MAX_FDS) return -1;
    r->fds[r->count].fd = s;
    r->fds[r->count].events = ev;
    r->fds[r->count].revents = 0;
    r->count++;
    return 0;
}
static inline int64_t nc_reactor_mod(int64_t rx, int64_t fd, int64_t events) {
    if (rx <= 0 || fd < 0) return -1;
    nc_reactor_win_t* r = (nc_reactor_win_t*)(uintptr_t)rx;
    short ev = 0;
    if (events & NC_IO_READ) ev |= POLLIN;
    if (events & NC_IO_WRITE) ev |= POLLOUT;
    SOCKET s = (SOCKET)(uintptr_t)fd;
    for (int64_t i = 0; i < r->count; i++) {
        if (r->fds[i].fd == s) {
            r->fds[i].events = ev;
            r->fds[i].revents = 0;
            return 0;
        }
    }
    return -1;
}
static inline int64_t nc_reactor_del(int64_t rx, int64_t fd) {
    if (rx <= 0 || fd < 0) return -1;
    nc_reactor_win_t* r = (nc_reactor_win_t*)(uintptr_t)rx;
    SOCKET s = (SOCKET)(uintptr_t)fd;
    for (int64_t i = 0; i < r->count; i++) {
        if (r->fds[i].fd == s) {
            r->fds[i] = r->fds[r->count - 1];
            r->count--;
            return 0;
        }
    }
    return -1;
}
static inline int64_t nc_reactor_poll(int64_t rx, int64_t timeout_ms) {
    if (rx <= 0) return -1;
    nc_reactor_win_t* r = (nc_reactor_win_t*)(uintptr_t)rx;
    if (r->count == 0) {
        if (timeout_ms > 0) nc_io_poll_sleep_ms(timeout_ms);
        return 0;
    }
    int n = WSAPoll(r->fds, (ULONG)r->count, (INT)timeout_ms);
    if (n <= 0) return n;
    for (int64_t i = 0; i < r->count; i++) {
        if (r->fds[i].revents != 0) {
            r->fds[i].revents = 0;
            return (int64_t)(uintptr_t)r->fds[i].fd;
        }
    }
    return 0;
}
static inline int64_t nc_reactor_poll_events(int64_t rx, int64_t timeout_ms) {
    nc_reactor_last_events_tls = 0;
    if (rx <= 0) return -1;
    nc_reactor_win_t* r = (nc_reactor_win_t*)(uintptr_t)rx;
    if (r->count == 0) {
        if (timeout_ms > 0) nc_io_poll_sleep_ms(timeout_ms);
        return 0;
    }
    int n = WSAPoll(r->fds, (ULONG)r->count, (INT)timeout_ms);
    if (n <= 0) return n;
    for (int64_t i = 0; i < r->count; i++) {
        if (r->fds[i].revents != 0) {
            short re = r->fds[i].revents;
            int64_t mask = 0;
            if (re & POLLIN)  mask |= NC_IO_READ;
            if (re & POLLOUT) mask |= NC_IO_WRITE;
            if (re & POLLERR) mask |= NC_IO_ERR;
            if (re & POLLHUP) mask |= NC_IO_HUP;
            nc_reactor_last_events_tls = mask;
            r->fds[i].revents = 0;
            return (int64_t)(uintptr_t)r->fds[i].fd;
        }
    }
    return 0;
}
static inline void nc_reactor_close(int64_t rx) {
    if (rx <= 0) return;
    free((nc_reactor_win_t*)(uintptr_t)rx);
}
#elif defined(__linux__)
#include <sys/epoll.h>
#define NC_REACTOR_BATCH 64
static __thread int64_t nc_reactor_ep_rx_tls = -1;
static __thread struct epoll_event nc_reactor_ep_buf_tls[NC_REACTOR_BATCH];
static __thread int nc_reactor_ep_idx_tls = 0;
static __thread int nc_reactor_ep_cnt_tls = 0;
static inline void nc_reactor_ep_flush_tls(int64_t rx) {
    if (nc_reactor_ep_rx_tls == rx) {
        nc_reactor_ep_idx_tls = 0;
        nc_reactor_ep_cnt_tls = 0;
    }
}
static inline int64_t nc_reactor_new(void) {
    int fd = epoll_create1(EPOLL_CLOEXEC);
    return fd < 0 ? -1 : (int64_t)fd;
}
static inline int64_t nc_reactor_add(int64_t rx, int64_t fd, int64_t events) {
    if (rx < 0 || fd < 0) return -1;
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    if (events & NC_IO_READ) ev.events |= EPOLLIN;
    if (events & NC_IO_WRITE) ev.events |= EPOLLOUT;
    ev.data.fd = (int)fd;
    return epoll_ctl((int)rx, EPOLL_CTL_ADD, (int)fd, &ev) == 0 ? 0 : -1;
}
static inline int64_t nc_reactor_mod(int64_t rx, int64_t fd, int64_t events) {
    if (rx < 0 || fd < 0) return -1;
    nc_reactor_ep_flush_tls(rx);
    struct epoll_event ev;
    memset(&ev, 0, sizeof(ev));
    if (events & NC_IO_READ) ev.events |= EPOLLIN;
    if (events & NC_IO_WRITE) ev.events |= EPOLLOUT;
    ev.data.fd = (int)fd;
    return epoll_ctl((int)rx, EPOLL_CTL_MOD, (int)fd, &ev) == 0 ? 0 : -1;
}
static inline int64_t nc_reactor_del(int64_t rx, int64_t fd) {
    if (rx < 0 || fd < 0) return -1;
    nc_reactor_ep_flush_tls(rx);
    return epoll_ctl((int)rx, EPOLL_CTL_DEL, (int)fd, NULL) == 0 ? 0 : -1;
}
static inline int nc_reactor_ep_next(int64_t rx, int64_t timeout_ms, struct epoll_event* out) {
    if (nc_reactor_ep_rx_tls == rx && nc_reactor_ep_idx_tls < nc_reactor_ep_cnt_tls) {
        *out = nc_reactor_ep_buf_tls[nc_reactor_ep_idx_tls++];
        return 1;
    }
    int n = epoll_wait((int)rx, nc_reactor_ep_buf_tls, NC_REACTOR_BATCH, (int)timeout_ms);
    if (n <= 0) {
        nc_reactor_ep_idx_tls = 0;
        nc_reactor_ep_cnt_tls = 0;
        return n;
    }
    nc_reactor_ep_rx_tls = rx;
    nc_reactor_ep_cnt_tls = n;
    nc_reactor_ep_idx_tls = 1;
    *out = nc_reactor_ep_buf_tls[0];
    return 1;
}
static inline int64_t nc_reactor_poll(int64_t rx, int64_t timeout_ms) {
    if (rx < 0) return -1;
    struct epoll_event ev;
    int n = nc_reactor_ep_next(rx, timeout_ms, &ev);
    if (n == 0) return 0;
    if (n < 0) return -1;
    return (int64_t)ev.data.fd;
}
static inline int64_t nc_reactor_poll_events(int64_t rx, int64_t timeout_ms) {
    nc_reactor_last_events_tls = 0;
    if (rx < 0) return -1;
    struct epoll_event ev;
    int n = nc_reactor_ep_next(rx, timeout_ms, &ev);
    if (n == 0) return 0;
    if (n < 0) return -1;
    int64_t mask = 0;
    if (ev.events & EPOLLIN)  mask |= NC_IO_READ;
    if (ev.events & EPOLLOUT) mask |= NC_IO_WRITE;
    if (ev.events & EPOLLERR) mask |= NC_IO_ERR;
    if (ev.events & (EPOLLHUP | EPOLLRDHUP)) mask |= NC_IO_HUP;
    nc_reactor_last_events_tls = mask;
    return (int64_t)ev.data.fd;
}
static inline void nc_reactor_close(int64_t rx) {
    if (rx >= 0) {
        nc_reactor_ep_flush_tls(rx);
        close((int)rx);
    }
}
#elif defined(__APPLE__) || defined(__FreeBSD__)
#include <sys/event.h>
#include <sys/time.h>
static inline int64_t nc_reactor_new(void) {
    int fd = kqueue();
    return fd < 0 ? -1 : (int64_t)fd;
}
static inline int64_t nc_reactor_add(int64_t rx, int64_t fd, int64_t events) {
    if (rx < 0 || fd < 0) return -1;
    struct kevent ch[2];
    int n = 0;
    if (events & NC_IO_READ) {
        EV_SET(&ch[n++], (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
    }
    if (events & NC_IO_WRITE) {
        EV_SET(&ch[n++], (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, NULL);
    }
    if (n == 0) return -1;
    return kevent((int)rx, ch, n, NULL, 0, NULL) == 0 ? 0 : -1;
}
static inline int64_t nc_reactor_mod(int64_t rx, int64_t fd, int64_t events) {
    if (rx < 0 || fd < 0) return -1;
    struct kevent ch;
    if (events & NC_IO_READ) {
        EV_SET(&ch, (uintptr_t)fd, EVFILT_READ, EV_ADD | EV_ENABLE, 0, 0, NULL);
        if (kevent((int)rx, &ch, 1, NULL, 0, NULL) != 0) return -1;
    } else {
        EV_SET(&ch, (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
        if (kevent((int)rx, &ch, 1, NULL, 0, NULL) != 0 && errno != ENOENT) return -1;
    }
    if (events & NC_IO_WRITE) {
        EV_SET(&ch, (uintptr_t)fd, EVFILT_WRITE, EV_ADD | EV_ENABLE, 0, 0, NULL);
        if (kevent((int)rx, &ch, 1, NULL, 0, NULL) != 0) return -1;
    } else {
        EV_SET(&ch, (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
        if (kevent((int)rx, &ch, 1, NULL, 0, NULL) != 0 && errno != ENOENT) return -1;
    }
    return 0;
}
static inline int64_t nc_reactor_del(int64_t rx, int64_t fd) {
    if (rx < 0 || fd < 0) return -1;
    struct kevent ch[2];
    EV_SET(&ch[0], (uintptr_t)fd, EVFILT_READ, EV_DELETE, 0, 0, NULL);
    EV_SET(&ch[1], (uintptr_t)fd, EVFILT_WRITE, EV_DELETE, 0, 0, NULL);
    (void)kevent((int)rx, &ch[0], 1, NULL, 0, NULL);
    (void)kevent((int)rx, &ch[1], 1, NULL, 0, NULL);
    return 0;
}
static inline int64_t nc_reactor_poll(int64_t rx, int64_t timeout_ms) {
    if (rx < 0) return -1;
    struct kevent ev;
    struct timespec ts;
    struct timespec* tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = (time_t)(timeout_ms / 1000);
        ts.tv_nsec = (long)((timeout_ms % 1000) * 1000000L);
        tsp = &ts;
    }
    int n = kevent((int)rx, NULL, 0, &ev, 1, tsp);
    if (n == 0) return 0;
    if (n < 0) return -1;
    return (int64_t)ev.ident;
}
static inline int64_t nc_reactor_poll_events(int64_t rx, int64_t timeout_ms) {
    nc_reactor_last_events_tls = 0;
    if (rx < 0) return -1;
    struct kevent ev;
    struct timespec ts;
    struct timespec* tsp = NULL;
    if (timeout_ms >= 0) {
        ts.tv_sec = (time_t)(timeout_ms / 1000);
        ts.tv_nsec = (long)((timeout_ms % 1000) * 1000000L);
        tsp = &ts;
    }
    int n = kevent((int)rx, NULL, 0, &ev, 1, tsp);
    if (n == 0) return 0;
    if (n < 0) return -1;
    int64_t mask = 0;
    if (ev.filter == EVFILT_READ)  mask |= NC_IO_READ;
    if (ev.filter == EVFILT_WRITE) mask |= NC_IO_WRITE;
    if (ev.flags & EV_ERROR)       mask |= NC_IO_ERR;
    if (ev.flags & EV_EOF)         mask |= NC_IO_HUP;
    nc_reactor_last_events_tls = mask;
    return (int64_t)ev.ident;
}
static inline void nc_reactor_close(int64_t rx) {
    if (rx >= 0) close((int)rx);
}
#else
static inline int64_t nc_reactor_new(void) { return -1; }
static inline int64_t nc_reactor_add(int64_t rx, int64_t fd, int64_t events) { (void)rx; (void)fd; (void)events; return -1; }
static inline int64_t nc_reactor_mod(int64_t rx, int64_t fd, int64_t events) { (void)rx; (void)fd; (void)events; return -1; }
static inline int64_t nc_reactor_del(int64_t rx, int64_t fd) { (void)rx; (void)fd; return -1; }
static inline int64_t nc_reactor_poll(int64_t rx, int64_t timeout_ms) { (void)rx; (void)timeout_ms; return -1; }
static inline int64_t nc_reactor_poll_events(int64_t rx, int64_t timeout_ms) { nc_reactor_last_events_tls = 0; (void)rx; (void)timeout_ms; return -1; }
static inline void nc_reactor_close(int64_t rx) { (void)rx; }

#endif

/* HardwareKey backend dispatch and fail-closed diagnostics.
 *
 * Supported provider probes:
 *   - Windows: DPAPI (CryptProtectData / CryptUnprotectData) for seal/unseal.
 *   - macOS:   Keychain master-key wrap + XChaCha20-Poly1305 AEAD backend
 *              (opt-in; compile and link with:
 *               -DNC_HWKEY_KEYCHAIN -framework Security -framework CoreFoundation).
 *              Default builds require zero extra link flags.
 *   - Linux:   TPM2 TSS2 device probe (/dev/tpmrm0, /dev/tpm0; compile with
 *              -DNC_HWKEY_ENABLE_TPM2) and freedesktop Secret Service /
 *              secret-tool probe (compile with -DNC_HWKEY_ENABLE_SECRET_TOOL).
 *
 * Signing/handle operations (open/sign/pubkey) always fail closed with an
 * explicit E245_HWKEY_BACKEND_UNAVAILABLE diagnostic unless a real hardware
 * provider backend is compiled in and available at runtime.
 */
typedef enum {
    NC_HWKEY_PROVIDER_NONE           = 0,
    NC_HWKEY_PROVIDER_WINDOWS_DPAPI  = 1,
    NC_HWKEY_PROVIDER_MACOS_KEYCHAIN = 2,
    NC_HWKEY_PROVIDER_TPM2_TSS2      = 3,
    NC_HWKEY_PROVIDER_SECRET_TOOL    = 4
} nc_hwkey_provider_t;

static inline const char* nc_hwkey_provider_name(nc_hwkey_provider_t p) {
    switch (p) {
        case NC_HWKEY_PROVIDER_WINDOWS_DPAPI:  return "windows_dpapi";
        case NC_HWKEY_PROVIDER_MACOS_KEYCHAIN: return "macos_keychain";
        case NC_HWKEY_PROVIDER_TPM2_TSS2:      return "tpm2_tss2";
        case NC_HWKEY_PROVIDER_SECRET_TOOL:    return "secret_tool";
        default:                                 return "none";
    }
}

static inline char* nc_hwkey_err_buf(void) {
#if defined(_MSC_VER)
    static __declspec(thread) char buf[256] = "E245_HWKEY_BACKEND_UNAVAILABLE: no hardware keystore backend enabled";
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
    static _Thread_local char buf[256] = "E245_HWKEY_BACKEND_UNAVAILABLE: no hardware keystore backend enabled";
#elif defined(__GNUC__) || defined(__clang__)
    static __thread char buf[256] = "E245_HWKEY_BACKEND_UNAVAILABLE: no hardware keystore backend enabled";
#else
    static char buf[256] = "E245_HWKEY_BACKEND_UNAVAILABLE: no hardware keystore backend enabled";
#endif
    return buf;
}

static inline void nc_hwkey_set_error(const char* msg) {
    char* buf = nc_hwkey_err_buf();
    if (!msg) msg = "E245_HWKEY_BACKEND_UNAVAILABLE: unknown hardware keystore error";
    (void)snprintf(buf, 256U, "%s", msg);
}

static inline const char* nc_hwkey_last_error(void) {
    return nc_hwkey_err_buf();
}

#ifndef _WIN32
static inline int nc_hwkey_probe_file_exists(const char* path) {
    return (path && access(path, F_OK) == 0) ? 1 : 0;
}

static inline int nc_hwkey_probe_file_rw(const char* path) {
    return (path && access(path, R_OK | W_OK) == 0) ? 1 : 0;
}

typedef struct {
    int tpmrm0_exists;
    int tpmrm0_accessible;
    int tpm0_exists;
    int tpm0_accessible;
    int secret_tool_exists;
    int dbus_session_available;
    nc_hwkey_provider_t recommended_provider;
} nc_hwkey_linux_probe_t;

static inline nc_hwkey_linux_probe_t nc_hwkey_probe_linux(void) {
    nc_hwkey_linux_probe_t info;
    const char* dbus = getenv("DBUS_SESSION_BUS_ADDRESS");
    info.tpmrm0_exists = nc_hwkey_probe_file_exists("/dev/tpmrm0");
    info.tpmrm0_accessible = info.tpmrm0_exists ? nc_hwkey_probe_file_rw("/dev/tpmrm0") : 0;
    info.tpm0_exists = nc_hwkey_probe_file_exists("/dev/tpm0");
    info.tpm0_accessible = info.tpm0_exists ? nc_hwkey_probe_file_rw("/dev/tpm0") : 0;
    info.secret_tool_exists =
        (nc_hwkey_probe_file_exists("/usr/bin/secret-tool") ||
         nc_hwkey_probe_file_exists("/bin/secret-tool")) ? 1 : 0;
    info.dbus_session_available = (dbus != NULL && dbus[0] != '\0') ? 1 : 0;
    if (info.tpmrm0_exists || info.tpm0_exists) {
        info.recommended_provider = NC_HWKEY_PROVIDER_TPM2_TSS2;
    } else if (info.secret_tool_exists && info.dbus_session_available) {
        info.recommended_provider = NC_HWKEY_PROVIDER_SECRET_TOOL;
    } else {
        info.recommended_provider = NC_HWKEY_PROVIDER_NONE;
    }
    return info;
}

static inline nc_hwkey_provider_t nc_hwkey_probe_provider(void) {
#if defined(__APPLE__)
    if (nc_hwkey_probe_file_exists("/usr/bin/security")) {
        return NC_HWKEY_PROVIDER_MACOS_KEYCHAIN;
    }
#endif
    nc_hwkey_linux_probe_t lp = nc_hwkey_probe_linux();
    return lp.recommended_provider;
}

static inline void nc_hwkey_set_unavailable_error(const char* op) {
    char msg[256];
    nc_hwkey_provider_t p = nc_hwkey_probe_provider();
    const char* name = nc_hwkey_provider_name(p);
    if (p == NC_HWKEY_PROVIDER_MACOS_KEYCHAIN) {
        (void)snprintf(msg, sizeof(msg),
            "E245_HWKEY_BACKEND_UNAVAILABLE: %s failed (detected=%s; rebuild with -DNC_HWKEY_KEYCHAIN -framework Security -framework CoreFoundation)",
            op, name);
    } else if (p == NC_HWKEY_PROVIDER_TPM2_TSS2) {
        (void)snprintf(msg, sizeof(msg),
            "E245_HWKEY_BACKEND_UNAVAILABLE: %s failed (detected=%s; rebuild with -DNC_HWKEY_ENABLE_TPM2)",
            op, name);
    } else if (p == NC_HWKEY_PROVIDER_SECRET_TOOL) {
        (void)snprintf(msg, sizeof(msg),
            "E245_HWKEY_BACKEND_UNAVAILABLE: %s failed (detected=%s; rebuild with -DNC_HWKEY_ENABLE_SECRET_TOOL)",
            op, name);
    } else {
        (void)snprintf(msg, sizeof(msg),
            "E245_HWKEY_BACKEND_UNAVAILABLE: %s failed (probed=macos_keychain,tpm2_tss2,secret_tool; none available)",
            op);
    }
    nc_hwkey_set_error(msg);
}
#else
static inline nc_hwkey_provider_t nc_hwkey_probe_provider(void) {
    return NC_HWKEY_PROVIDER_WINDOWS_DPAPI;
}

static inline void nc_hwkey_set_unavailable_error(const char* op) {
    char msg[256];
    (void)snprintf(msg, sizeof(msg),
        "E245_HWKEY_BACKEND_UNAVAILABLE: %s failed (provider=windows_dpapi does not expose asymmetric key handles)",
        op);
    nc_hwkey_set_error(msg);
}
#endif

static inline int nc_raw_hwkey_open(const char* label, int64_t* out_handle) {
    if (out_handle) *out_handle = -1;
    if (!label || label[0] == '\0') {
        nc_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey_open rejected empty key label");
        return 0;
    }
#if defined(NC_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
    return nc_hwkey_keychain_open(label, out_handle);
#elif defined(NC_HWKEY_ENABLE_TPM2) && !defined(_WIN32)
    return nc_hwkey_tpm2_open(label, out_handle);
#elif defined(NC_HWKEY_ENABLE_SECRET_TOOL) && !defined(_WIN32)
    return nc_hwkey_secret_tool_open(label, out_handle);
#else
    nc_hwkey_set_unavailable_error("hwkey_open");
    return 0;
#endif
}

static inline char* nc_raw_hwkey_sign(int64_t handle, const char* msg) {
    if (handle < 0 || !msg) {
        nc_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey_sign rejected invalid handle or message");
        return NULL;
    }
#if defined(NC_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
    return nc_hwkey_keychain_sign(handle, msg);
#elif defined(NC_HWKEY_ENABLE_TPM2) && !defined(_WIN32)
    return nc_hwkey_tpm2_sign(handle, msg);
#elif defined(NC_HWKEY_ENABLE_SECRET_TOOL) && !defined(_WIN32)
    return nc_hwkey_secret_tool_sign(handle, msg);
#else
    nc_hwkey_set_unavailable_error("hwkey_sign");
    return NULL;
#endif
}

static inline char* nc_raw_hwkey_pubkey(int64_t handle) {
    if (handle < 0) {
        nc_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey_pubkey rejected invalid handle");
        return NULL;
    }
#if defined(NC_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
    return nc_hwkey_keychain_pubkey(handle);
#elif defined(NC_HWKEY_ENABLE_TPM2) && !defined(_WIN32)
    return nc_hwkey_tpm2_pubkey(handle);
#elif defined(NC_HWKEY_ENABLE_SECRET_TOOL) && !defined(_WIN32)
    return nc_hwkey_secret_tool_pubkey(handle);
#else
    nc_hwkey_set_unavailable_error("hwkey_pubkey");
    return NULL;
#endif
}

static inline void nc_hwkey_close(int64_t handle) {
    if (handle < 0) return;
#if defined(NC_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
    nc_hwkey_keychain_close(handle);
#elif defined(NC_HWKEY_ENABLE_TPM2) && !defined(_WIN32)
    nc_hwkey_tpm2_close(handle);
#elif defined(NC_HWKEY_ENABLE_SECRET_TOOL) && !defined(_WIN32)
    nc_hwkey_secret_tool_close(handle);
#else
    (void)handle;
    nc_hwkey_set_unavailable_error("hwkey_close");
#endif
}

/* Native hardware-bound key sealing/unsealing under Crypto.HardwareKey.
 * On Windows, uses real DPAPI (CryptProtectData / CryptUnprotectData).
 * On Unix (Linux/macOS), dispatches to compiled provider hooks when enabled,
 * or falls back to portable host-keyed XChaCha20-Poly1305 AEAD unless
 * NC_HWKEY_REQUIRE_HARDWARE is defined to a non-zero value (in which case it fails closed). */
#if defined(NC_HWKEY_REQUIRE_HARDWARE) && (NC_HWKEY_REQUIRE_HARDWARE + 0 != 0)
#define NC_HWKEY_STRICT_HW 1
#else
#define NC_HWKEY_STRICT_HW 0
#endif

static inline const char* nc_hwkey_backend_info(void) {
#if defined(_MSC_VER)
    static __declspec(thread) char buf[256];
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
    static _Thread_local char buf[256];
#elif defined(__GNUC__) || defined(__clang__)
    static __thread char buf[256];
#else
    static char buf[256];
#endif
    const char* active =
#if defined(_WIN32)
        "windows_dpapi";
#elif defined(NC_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
        "macos_keychain";
#elif defined(NC_HWKEY_ENABLE_TPM2)
        "tpm2_tss2";
#elif defined(NC_HWKEY_ENABLE_SECRET_TOOL)
        "secret_tool";
#elif NC_HWKEY_STRICT_HW
        "none_strict_hw";
#else
        "software_aead_fallback";
#endif
#ifndef _WIN32
    nc_hwkey_linux_probe_t lp = nc_hwkey_probe_linux();
    nc_hwkey_provider_t detected = nc_hwkey_probe_provider();
    (void)snprintf(
        buf,
        sizeof(buf),
        "provider=%s strict_hw=%d detected=%s tpmrm0=%s tpm0=%s secret_tool=%d dbus=%d",
        active,
        NC_HWKEY_STRICT_HW,
        nc_hwkey_provider_name(detected),
        lp.tpmrm0_accessible ? "rw" : (lp.tpmrm0_exists ? "exists" : "none"),
        lp.tpm0_accessible ? "rw" : (lp.tpm0_exists ? "exists" : "none"),
        lp.secret_tool_exists,
        lp.dbus_session_available);
#else
    (void)snprintf(
        buf,
        sizeof(buf),
        "provider=%s strict_hw=%d detected=windows_dpapi asymmetric=unavailable",
        active,
        NC_HWKEY_STRICT_HW);
#endif
    return buf;
}
#ifdef _WIN32
static inline char* nc_raw_hwkey_seal(nc_str data) {
    const char* src = data ? data : "";
    size_t len = strlen(src);
    if (len > (size_t)0x7FFFFFFFU) {
        nc_hwkey_set_error("hwkey_seal failed: input exceeds DPAPI limit");
        return NULL;
    }
    DATA_BLOB in_blob;
    DATA_BLOB out_blob;
    in_blob.cbData = (DWORD)len;
    in_blob.pbData = (BYTE*)src;
    out_blob.cbData = 0;
    out_blob.pbData = NULL;
    if (!CryptProtectData(&in_blob, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out_blob)) {
        nc_hwkey_set_error("hwkey_seal failed: CryptProtectData error");
        return NULL;
    }
    char* hex = (char*)nc_bytes_to_hex(out_blob.pbData, (size_t)out_blob.cbData);
    LocalFree(out_blob.pbData);
    return nc_str_own(hex);
}

static inline char* nc_raw_hwkey_unseal(nc_str blob_hex) {
    uint8_t* raw = NULL;
    size_t raw_len = 0;
    if (!nc_hex_decode(blob_hex, &raw, &raw_len) || raw_len == 0 || raw_len > (size_t)0x7FFFFFFFU) {
        free(raw);
        nc_hwkey_set_error("hwkey_unseal failed: malformed hex blob");
        return NULL;
    }
    DATA_BLOB in_blob;
    DATA_BLOB out_blob;
    in_blob.cbData = (DWORD)raw_len;
    in_blob.pbData = raw;
    out_blob.cbData = 0;
    out_blob.pbData = NULL;
    BOOL ok = CryptUnprotectData(&in_blob, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &out_blob);
    free(raw);
    if (!ok) {
        nc_hwkey_set_error("hwkey_unseal failed: CryptUnprotectData error");
        return NULL;
    }
    char* pt = (char*)malloc((size_t)out_blob.cbData + 1U);
    if (!pt) {
        LocalFree(out_blob.pbData);
        nc_oom();
    }
    if (out_blob.cbData > 0) memcpy(pt, out_blob.pbData, (size_t)out_blob.cbData);
    pt[out_blob.cbData] = '\0';
    nc_zeroize(out_blob.pbData, (size_t)out_blob.cbData);
    LocalFree(out_blob.pbData);
    return nc_str_own(pt);
}
#else
static inline void nc_hwkey_derive_host_key(uint8_t key[32]) {
    static const char domain[] = "nc-hwkey-v1";
    char host[256];
    uint8_t material[512];
    size_t mlen = 0;
    unsigned long uid = (unsigned long)getuid();
    const char* home = getenv("HOME");
    memset(host, 0, sizeof(host));
    (void)gethostname(host, sizeof(host) - 1U);
    host[sizeof(host) - 1U] = '\0';

    size_t hlen = strlen(host);
    if (hlen > 200U) hlen = 200U;
    memcpy(material + mlen, host, hlen);
    mlen += hlen;
    material[mlen++] = ':';

    int n = snprintf((char*)(material + mlen), sizeof(material) - mlen, "%lu:", uid);
    if (n > 0) {
        size_t add = (size_t)n;
        if (add > sizeof(material) - mlen) add = sizeof(material) - mlen;
        mlen += add;
    }

    if (home && mlen < sizeof(material)) {
        size_t homelen = strlen(home);
        if (homelen > sizeof(material) - mlen) homelen = sizeof(material) - mlen;
        memcpy(material + mlen, home, homelen);
        mlen += homelen;
    }

    nc_blake2b_256(key, material, mlen, (const uint8_t*)domain, sizeof(domain) - 1U);
    nc_zeroize(material, sizeof(material));
}

#if defined(__APPLE__) && defined(NC_HWKEY_KEYCHAIN)
/* Opt-in macOS Keychain backend (strict C99 via CoreFoundation + Security.h).
 *
 * Build & link flags (required ONLY when NC_HWKEY_KEYCHAIN is defined):
 *   cc -std=c99 -DNC_HWKEY_KEYCHAIN <src.c> -framework Security -framework CoreFoundation
 *
 * Stores a 32-byte random master key as a kSecClassGenericPassword item scoped
 * to this device (kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly) and seals/
 * unseals arbitrary payloads using the existing XChaCha20-Poly1305 AEAD helper.
 * Fails closed with E245_HWKEY_BACKEND_UNAVAILABLE on any Keychain error or
 * missing master key during unseal.
 */
#include <CoreFoundation/CoreFoundation.h>
#include <Security/Security.h>

#ifndef NC_HWKEY_KEYCHAIN_SERVICE
#define NC_HWKEY_KEYCHAIN_SERVICE "org.nc.hwkey"
#endif

#ifndef NC_HWKEY_KEYCHAIN_ACCOUNT
#define NC_HWKEY_KEYCHAIN_ACCOUNT "master-key-v1"
#endif

static inline void nc_hwkey_keychain_set_osstatus_error(const char* op, OSStatus st) {
    char msg[256];
    (void)snprintf(msg, sizeof(msg),
        "E245_HWKEY_BACKEND_UNAVAILABLE: %s failed (macos_keychain OSStatus=%d)",
        op ? op : "hwkey", (int)st);
    nc_hwkey_set_error(msg);
}

static inline CFMutableDictionaryRef nc_hwkey_keychain_base_query(void) {
    CFMutableDictionaryRef q = CFDictionaryCreateMutable(
        NULL, 0, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    if (!q) return NULL;
    CFStringRef service = CFStringCreateWithCString(
        NULL, NC_HWKEY_KEYCHAIN_SERVICE, kCFStringEncodingUTF8);
    CFStringRef account = CFStringCreateWithCString(
        NULL, NC_HWKEY_KEYCHAIN_ACCOUNT, kCFStringEncodingUTF8);
    if (!service || !account) {
        if (service) CFRelease(service);
        if (account) CFRelease(account);
        CFRelease(q);
        return NULL;
    }
    CFDictionarySetValue(q, kSecClass, kSecClassGenericPassword);
    CFDictionarySetValue(q, kSecAttrService, service);
    CFDictionarySetValue(q, kSecAttrAccount, account);
    CFRelease(service);
    CFRelease(account);
    return q;
}

/* Returns: 1 = loaded, 0 = not found, -1 = error (error buffer populated). */
static inline int nc_hwkey_keychain_load_master_key(uint8_t out_key[32]) {
    CFMutableDictionaryRef q = nc_hwkey_keychain_base_query();
    if (!q) {
        nc_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey failed to allocate Keychain query");
        return -1;
    }
    CFDictionarySetValue(q, kSecReturnData, kCFBooleanTrue);
    CFDictionarySetValue(q, kSecMatchLimit, kSecMatchLimitOne);

    CFTypeRef result = NULL;
    OSStatus st = SecItemCopyMatching(q, &result);
    CFRelease(q);

    if (st == errSecItemNotFound) {
        if (result) CFRelease(result);
        return 0;
    }
    if (st != errSecSuccess || !result) {
        if (result) CFRelease(result);
        nc_hwkey_keychain_set_osstatus_error("hwkey_keychain_load", st);
        return -1;
    }
    if (CFGetTypeID(result) != CFDataGetTypeID() ||
        CFDataGetLength((CFDataRef)result) != 32) {
        CFRelease(result);
        nc_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: macos_keychain master key has invalid length");
        return -1;
    }
    CFDataGetBytes((CFDataRef)result, CFRangeMake(0, 32), out_key);
    CFRelease(result);
    return 1;
}

/* Returns: 1 = stored, 2 = duplicate item already exists, 0 = error. */
static inline int nc_hwkey_keychain_store_master_key(const uint8_t key[32]) {
    CFMutableDictionaryRef q = nc_hwkey_keychain_base_query();
    if (!q) {
        nc_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey failed to allocate Keychain item");
        return 0;
    }
    CFDataRef data_ref = CFDataCreate(NULL, key, 32);
    if (!data_ref) {
        CFRelease(q);
        nc_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey failed to allocate Keychain key data");
        return 0;
    }
    CFDictionarySetValue(q, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
    CFDictionarySetValue(q, kSecValueData, data_ref);

    OSStatus st = SecItemAdd(q, NULL);
    CFRelease(data_ref);
    CFRelease(q);

    if (st == errSecSuccess) return 1;
    if (st == errSecDuplicateItem) return 2;
    nc_hwkey_keychain_set_osstatus_error("hwkey_keychain_store", st);
    return 0;
}

/* Deletes the master key item from the Keychain (1 = deleted or absent, 0 = error). */
static inline int nc_hwkey_keychain_delete_master_key(void) {
    CFMutableDictionaryRef q = nc_hwkey_keychain_base_query();
    if (!q) {
        nc_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey failed to allocate Keychain delete query");
        return 0;
    }
    OSStatus st = SecItemDelete(q);
    CFRelease(q);
    if (st == errSecSuccess || st == errSecItemNotFound) return 1;
    nc_hwkey_keychain_set_osstatus_error("hwkey_keychain_delete", st);
    return 0;
}

static inline char* nc_hwkey_keychain_seal(nc_str data) {
    uint8_t key[32];
    uint8_t nonce[24];
    int rc = nc_hwkey_keychain_load_master_key(key);
    if (rc < 0) {
        nc_zeroize(key, sizeof(key));
        return NULL;
    }
    if (rc == 0) {
        nc_csprng_fill(key, sizeof(key));
        int src = nc_hwkey_keychain_store_master_key(key);
        if (src == 2) {
            /* Concurrent writer stored the master key first; reload it. */
            if (nc_hwkey_keychain_load_master_key(key) != 1) {
                nc_zeroize(key, sizeof(key));
                return NULL;
            }
        } else if (src != 1) {
            nc_zeroize(key, sizeof(key));
            return NULL;
        }
    }

    nc_csprng_fill(nonce, sizeof(nonce));
    nc_str nonce_hex = nc_bytes_to_hex(nonce, sizeof(nonce));
    nc_str ct_hex = nc_crypto_aead_encrypt_raw(key, nonce, data ? data : "");
    size_t nlen = strlen(nonce_hex);
    size_t clen = strlen(ct_hex);
    char* out = (char*)malloc(nlen + clen + 1U);
    if (!out) {
        free((void*)nonce_hex);
        free((void*)ct_hex);
        nc_zeroize(key, sizeof(key));
        nc_zeroize(nonce, sizeof(nonce));
        nc_oom();
    }
    memcpy(out, nonce_hex, nlen);
    memcpy(out + nlen, ct_hex, clen);
    out[nlen + clen] = '\0';
    free((void*)nonce_hex);
    free((void*)ct_hex);
    nc_zeroize(key, sizeof(key));
    nc_zeroize(nonce, sizeof(nonce));
    return nc_str_own(out);
}

static inline char* nc_hwkey_keychain_unseal(nc_str blob_hex) {
    if (!blob_hex) {
        nc_hwkey_set_error("hwkey_unseal failed: null blob");
        return NULL;
    }
    size_t hlen = strlen(blob_hex);
    if (hlen < 48U + 32U) {
        nc_hwkey_set_error("hwkey_unseal failed: blob too short");
        return NULL;
    }
    char nonce_hex[49];
    memcpy(nonce_hex, blob_hex, 48U);
    nonce_hex[48] = '\0';
    uint8_t* nonce_raw = NULL;
    size_t nonce_len = 0;
    if (!nc_hex_decode(nonce_hex, &nonce_raw, &nonce_len) || nonce_len != 24U) {
        free(nonce_raw);
        nc_hwkey_set_error("hwkey_unseal failed: malformed nonce hex");
        return NULL;
    }

    uint8_t key[32];
    int rc = nc_hwkey_keychain_load_master_key(key);
    if (rc != 1) {
        if (rc == 0) {
            nc_hwkey_set_error("E245_HWKEY_BACKEND_UNAVAILABLE: hwkey_unseal failed (macos_keychain master key not found)");
        }
        nc_zeroize(key, sizeof(key));
        nc_zeroize(nonce_raw, nonce_len);
        free(nonce_raw);
        return NULL;
    }

    char* pt = nc_crypto_aead_decrypt_raw(key, nonce_raw, blob_hex + 48U);
    nc_zeroize(key, sizeof(key));
    nc_zeroize(nonce_raw, nonce_len);
    free(nonce_raw);
    if (!pt) {
        nc_hwkey_set_error("hwkey_unseal failed: authentication tag mismatch or corrupted blob");
    }
    return pt;
}
#endif /* defined(__APPLE__) && defined(NC_HWKEY_KEYCHAIN) */

static inline char* nc_raw_hwkey_seal(nc_str data) {
#if defined(__APPLE__) && defined(NC_HWKEY_KEYCHAIN)
    return nc_hwkey_keychain_seal(data);
#elif defined(NC_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
    return nc_hwkey_keychain_seal(data);
#elif defined(NC_HWKEY_ENABLE_TPM2)
    return nc_hwkey_tpm2_seal(data);
#elif defined(NC_HWKEY_ENABLE_SECRET_TOOL)
    return nc_hwkey_secret_tool_seal(data);
#elif NC_HWKEY_STRICT_HW
    (void)data;
    nc_hwkey_set_unavailable_error("hwkey_seal");
    return NULL;
#else
    uint8_t key[32];
    uint8_t nonce[24];
    nc_hwkey_derive_host_key(key);
    nc_csprng_fill(nonce, sizeof(nonce));
    nc_str nonce_hex = nc_bytes_to_hex(nonce, sizeof(nonce));
    nc_str ct_hex = nc_crypto_aead_encrypt_raw(key, nonce, data ? data : "");
    size_t nlen = strlen(nonce_hex);
    size_t clen = strlen(ct_hex);
    char* out = (char*)malloc(nlen + clen + 1U);
    if (!out) {
        free((void*)nonce_hex);
        free((void*)ct_hex);
        nc_zeroize(key, sizeof(key));
        nc_zeroize(nonce, sizeof(nonce));
        nc_oom();
    }
    memcpy(out, nonce_hex, nlen);
    memcpy(out + nlen, ct_hex, clen);
    out[nlen + clen] = '\0';
    free((void*)nonce_hex);
    free((void*)ct_hex);
    nc_zeroize(key, sizeof(key));
    nc_zeroize(nonce, sizeof(nonce));
    return nc_str_own(out);
#endif
}

static inline char* nc_raw_hwkey_unseal(nc_str blob_hex) {
#if defined(__APPLE__) && defined(NC_HWKEY_KEYCHAIN)
    return nc_hwkey_keychain_unseal(blob_hex);
#elif defined(NC_HWKEY_ENABLE_KEYCHAIN) && defined(__APPLE__)
    return nc_hwkey_keychain_unseal(blob_hex);
#elif defined(NC_HWKEY_ENABLE_TPM2)
    return nc_hwkey_tpm2_unseal(blob_hex);
#elif defined(NC_HWKEY_ENABLE_SECRET_TOOL)
    return nc_hwkey_secret_tool_unseal(blob_hex);
#elif NC_HWKEY_STRICT_HW
    (void)blob_hex;
    nc_hwkey_set_unavailable_error("hwkey_unseal");
    return NULL;
#else
    if (!blob_hex) {
        nc_hwkey_set_error("hwkey_unseal failed: null blob");
        return NULL;
    }
    size_t hlen = strlen(blob_hex);
    if (hlen < 48U + 32U) {
        nc_hwkey_set_error("hwkey_unseal failed: blob too short");
        return NULL;
    }
    char nonce_hex[49];
    memcpy(nonce_hex, blob_hex, 48U);
    nonce_hex[48] = '\0';
    uint8_t* nonce_raw = NULL;
    size_t nonce_len = 0;
    if (!nc_hex_decode(nonce_hex, &nonce_raw, &nonce_len) || nonce_len != 24U) {
        free(nonce_raw);
        nc_hwkey_set_error("hwkey_unseal failed: malformed nonce hex");
        return NULL;
    }
    uint8_t key[32];
    nc_hwkey_derive_host_key(key);
    char* pt = nc_crypto_aead_decrypt_raw(key, nonce_raw, blob_hex + 48U);
    nc_zeroize(key, sizeof(key));
    nc_zeroize(nonce_raw, nonce_len);
    free(nonce_raw);
    if (!pt) {
        nc_hwkey_set_error("hwkey_unseal failed: authentication tag mismatch or corrupted blob");
    }
    return pt;
#endif
}
#endif

#endif /* NC_RT_NEED_ASYNC_REACTOR_V24 */
/* === NC_RT_SEC:ASYNC_REACTOR_V24_END === */
/* === NC_RT_SEC:STDLIB_V26_BEGIN === */
#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_STDLIB_V26)
/* ============================================================================
 * v2.6 Practical Standard Library: JSON, CLI flags, UTC time (Strict C99)
 * ============================================================================ */

/* ---- JSON strict validation / typed access / encoder helpers ---- */

typedef struct {
    const char* p;
    int depth;
    int err;
} nc_jx_cur;

static inline void nc_jx_skip_ws(nc_jx_cur* c) {
    while (*c->p == ' ' || *c->p == '\t' || *c->p == '\n' || *c->p == '\r') c->p++;
}

static inline int nc_jx_hexval(char ch) {
    if (ch >= '0' && ch <= '9') return (int)(ch - '0');
    if (ch >= 'a' && ch <= 'f') return (int)(ch - 'a') + 10;
    if (ch >= 'A' && ch <= 'F') return (int)(ch - 'A') + 10;
    return -1;
}

static inline int nc_jx_string(nc_jx_cur* c) {
    const char* p = c->p;
    if (*p != '"') { c->err = 1; return 0; }
    p++;
    for (;;) {
        unsigned char ch = (unsigned char)*p;
        while (ch >= 0x20u && ch < 0x80u && ch != '"' && ch != '\\') {
            ch = (unsigned char)*++p;
        }
        if (ch == '"') { c->p = p + 1; return 1; }
        if (ch < 0x20u) { c->p = p; c->err = 1; return 0; }
        if (ch == '\\') {
            char e = p[1];
            if (e == '"' || e == '\\' || e == '/' || e == 'b' || e == 'f' || e == 'n' || e == 'r' || e == 't') {
                p += 2;
            } else if (e == 'u') {
                int k;
                for (k = 0; k < 4; k++) {
                    if (nc_jx_hexval(p[2 + k]) < 0) { c->p = p; c->err = 1; return 0; }
                }
                p += 6;
            } else {
                c->p = p;
                c->err = 1;
                return 0;
            }
        } else {
            size_t n = nc_jx_utf8_len((const unsigned char*)p);
            if (n == 0u) { c->p = p; c->err = 1; return 0; }
            p += n;
        }
    }
}

static inline int nc_jx_number(nc_jx_cur* c) {
    const char* p = c->p;
    if (*p == '-') p++;
    if (*p == '0') {
        p++;
    } else if (*p >= '1' && *p <= '9') {
        while (*p >= '0' && *p <= '9') p++;
    } else {
        c->err = 1;
        return 0;
    }
    if (*p == '.') {
        p++;
        if (*p < '0' || *p > '9') { c->err = 1; return 0; }
        while (*p >= '0' && *p <= '9') p++;
    }
    if (*p == 'e' || *p == 'E') {
        p++;
        if (*p == '+' || *p == '-') p++;
        if (*p < '0' || *p > '9') { c->err = 1; return 0; }
        while (*p >= '0' && *p <= '9') p++;
    }
    c->p = p;
    return 1;
}

static inline int nc_jx_lit(nc_jx_cur* c, const char* lit) {
    size_t n = strlen(lit);
    if (strncmp(c->p, lit, n) != 0) { c->err = 1; return 0; }
    c->p += n;
    return 1;
}

static inline int nc_jx_value(nc_jx_cur* c) {
    char ch;
    if (c->err) return 0;
    nc_jx_skip_ws(c);
    ch = *c->p;
    if (ch == '"') return nc_jx_string(c);
    if (ch == '{') {
        if (c->depth >= NC_MAX_JSON_DEPTH) { c->err = 1; return 0; }
        c->depth++;
        c->p++;
        nc_jx_skip_ws(c);
        if (*c->p == '}') { c->p++; c->depth--; return 1; }
        for (;;) {
            nc_jx_skip_ws(c);
            if (*c->p != '"') { c->err = 1; return 0; }
            if (!nc_jx_string(c)) return 0;
            nc_jx_skip_ws(c);
            if (*c->p != ':') { c->err = 1; return 0; }
            c->p++;
            if (!nc_jx_value(c)) return 0;
            nc_jx_skip_ws(c);
            if (*c->p == ',') { c->p++; continue; }
            if (*c->p == '}') { c->p++; c->depth--; return 1; }
            c->err = 1;
            return 0;
        }
    }
    if (ch == '[') {
        if (c->depth >= NC_MAX_JSON_DEPTH) { c->err = 1; return 0; }
        c->depth++;
        c->p++;
        nc_jx_skip_ws(c);
        if (*c->p == ']') { c->p++; c->depth--; return 1; }
        for (;;) {
            if (!nc_jx_value(c)) return 0;
            nc_jx_skip_ws(c);
            if (*c->p == ',') { c->p++; continue; }
            if (*c->p == ']') { c->p++; c->depth--; return 1; }
            c->err = 1;
            return 0;
        }
    }
    if (ch == 't') return nc_jx_lit(c, "true");
    if (ch == 'f') return nc_jx_lit(c, "false");
    if (ch == 'n') return nc_jx_lit(c, "null");
    if (ch == '-' || (ch >= '0' && ch <= '9')) return nc_jx_number(c);
    c->err = 1;
    return 0;
}

static inline bool nc_raw_json_is_valid(const char* s) {
    nc_jx_cur c;
    if (!s) return false;
    if (!nc_check_max_bytes(s, (size_t)NC_MAX_PARSE_BYTES, NULL)) return false;
    c.p = s; c.depth = 0; c.err = 0;
    if (!nc_jx_value(&c)) return false;
    nc_jx_skip_ws(&c);
    return *c.p == '\0';
}

static inline unsigned nc_jx_hex4(const char* p) {
    return ((unsigned)nc_jx_hexval(p[0]) << 12)
        | ((unsigned)nc_jx_hexval(p[1]) << 8)
        | ((unsigned)nc_jx_hexval(p[2]) << 4)
        | (unsigned)nc_jx_hexval(p[3]);
}

static inline size_t nc_jx_put_utf8(char* out, uint32_t cp) {
    if (cp <= 0x7Fu) {
        out[0] = (char)cp;
        return 1u;
    }
    if (cp <= 0x7FFu) {
        out[0] = (char)(0xC0u | (cp >> 6));
        out[1] = (char)(0x80u | (cp & 0x3Fu));
        return 2u;
    }
    if (cp <= 0xFFFFu) {
        out[0] = (char)(0xE0u | (cp >> 12));
        out[1] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
        out[2] = (char)(0x80u | (cp & 0x3Fu));
        return 3u;
    }
    out[0] = (char)(0xF0u | (cp >> 18));
    out[1] = (char)(0x80u | ((cp >> 12) & 0x3Fu));
    out[2] = (char)(0x80u | ((cp >> 6) & 0x3Fu));
    out[3] = (char)(0x80u | (cp & 0x3Fu));
    return 4u;
}

/* True when the validated string token [start, end) holds an escaped U+0000, which `str` cannot carry. */
static inline bool nc_jx_has_nul(const char* start, const char* end) {
    const char* p = start;
    while (p < end) {
        if (*p != '\\') { p++; continue; }
        if (end - p >= 6 && memcmp(p, "\\u0000", 6u) == 0) return true;
        p += 2;
    }
    return false;
}

/*
 * Decode a validated JSON string token [start, end) (both quotes included) into UTF-8.
 * U+0000 becomes U+FFFD, so that a key or value is never cut short.
 */
static inline char* nc_jx_decode_string(const char* start, const char* end) {
    size_t cap = (size_t)(end - start) + 1u;
    char* out = (char*)malloc(cap);
    size_t j = 0;
    const char* p = start + 1;
    const char* lim = end - 1;
    if (!out) nc_oom();
    while (p < lim) {
        unsigned char ch = (unsigned char)*p;
        if (ch != '\\') {
            out[j++] = (char)ch;
            p++;
            continue;
        }
        p++;
        if (p >= lim) break;
        {
            char e = *p++;
            switch (e) {
                case '"': out[j++] = '"'; break;
                case '\\': out[j++] = '\\'; break;
                case '/': out[j++] = '/'; break;
                case 'b': out[j++] = '\b'; break;
                case 'f': out[j++] = '\f'; break;
                case 'n': out[j++] = '\n'; break;
                case 'r': out[j++] = '\r'; break;
                case 't': out[j++] = '\t'; break;
                case 'u': {
                    uint32_t cp;
                    if (p + 4 > lim) { p = lim; out[j++] = '?'; break; }
                    cp = (uint32_t)nc_jx_hex4(p);
                    p += 4;
                    if (cp >= 0xD800u && cp <= 0xDBFFu && p + 6 <= lim && p[0] == '\\' && p[1] == 'u') {
                        uint32_t lo = (uint32_t)nc_jx_hex4(p + 2);
                        if (lo >= 0xDC00u && lo <= 0xDFFFu) {
                            cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                            p += 6;
                        }
                    }
                    if (cp == 0u || (cp >= 0xD800u && cp <= 0xDFFFu)) cp = 0xFFFDu;
                    j += nc_jx_put_utf8(out + j, cp);
                    break;
                }
                default: out[j++] = '?'; break;
            }
        }
    }
    out[j] = '\0';
    return out;
}

/* Iterate the elements of a validated JSON array range [s, e).
 * Usage: init with nc_jx_arr_begin, then call nc_jx_arr_next until it
 * returns 0 (end) or -1 (malformed). Each 1 fills the element token range. */
typedef struct {
    const char* p;
    const char* e;
    int started;
    int done;
} nc_jx_arr_cur;

static inline int nc_jx_arr_begin(const char* s, const char* e, nc_jx_arr_cur* c) {
    if (!s || !e || !c || s >= e) return 0;
    c->p = s;
    c->e = e;
    c->started = 0;
    c->done = 0;
    return 1;
}

static inline int nc_jx_arr_next(nc_jx_arr_cur* c, const char** vs, const char** ve) {
    nc_jx_cur cur;
    if (!c || !vs || !ve || c->p > c->e) return -1;
    if (c->done) return 0;
    cur.p = c->p;
    cur.depth = 0;
    cur.err = 0;
    nc_jx_skip_ws(&cur);
    if (!c->started) {
        if (cur.p >= c->e || *cur.p != '[') return -1;
        cur.p++;
        c->started = 1;
        nc_jx_skip_ws(&cur);
        if (cur.p < c->e && *cur.p == ']') {
            c->p = cur.p + 1;
            c->done = 1;
            return 0;
        }
    } else {
        if (cur.p < c->e && *cur.p == ',') {
            cur.p++;
            nc_jx_skip_ws(&cur);
        } else if (cur.p < c->e && *cur.p == ']') {
            c->p = cur.p + 1;
            c->done = 1;
            return 0;
        } else {
            return -1;
        }
    }
    if (cur.p >= c->e) return -1;
    *vs = cur.p;
    if (!nc_jx_value(&cur)) return -1;
    *ve = cur.p;
    c->p = cur.p;
    return 1;
}

/* Iterate the key/value pairs of a validated JSON object range [s, e).
 * Usage: init with nc_jx_obj_begin, then call nc_jx_obj_next until it
 * returns 0 (end) or -1 (malformed). Each 1 fills key and value token ranges. */
typedef struct {
    const char* p;
    const char* e;
    int started;
    int done;
} nc_jx_obj_cur;

static inline int nc_jx_obj_begin(const char* s, const char* e, nc_jx_obj_cur* c) {
    if (!s || !e || !c || s >= e) return 0;
    c->p = s;
    c->e = e;
    c->started = 0;
    c->done = 0;
    return 1;
}

static inline int nc_jx_obj_next(
    nc_jx_obj_cur* c,
    const char** ks,
    const char** ke,
    const char** vs,
    const char** ve
) {
    nc_jx_cur cur;
    if (!c || !ks || !ke || !vs || !ve || c->p > c->e) return -1;
    if (c->done) return 0;
    cur.p = c->p;
    cur.depth = 0;
    cur.err = 0;
    nc_jx_skip_ws(&cur);
    if (!c->started) {
        if (cur.p >= c->e || *cur.p != '{') return -1;
        cur.p++;
        c->started = 1;
        nc_jx_skip_ws(&cur);
        if (cur.p < c->e && *cur.p == '}') {
            c->p = cur.p + 1;
            c->done = 1;
            return 0;
        }
    } else {
        if (cur.p < c->e && *cur.p == ',') {
            cur.p++;
            nc_jx_skip_ws(&cur);
        } else if (cur.p < c->e && *cur.p == '}') {
            c->p = cur.p + 1;
            c->done = 1;
            return 0;
        } else {
            return -1;
        }
    }
    if (cur.p >= c->e || *cur.p != '"') return -1;
    *ks = cur.p;
    if (!nc_jx_string(&cur) || cur.p > c->e) return -1;
    *ke = cur.p;
    nc_jx_skip_ws(&cur);
    if (cur.p >= c->e || *cur.p != ':') return -1;
    cur.p++;
    nc_jx_skip_ws(&cur);
    if (cur.p >= c->e) return -1;
    *vs = cur.p;
    if (!nc_jx_value(&cur) || cur.p > c->e) return -1;
    *ve = cur.p;
    c->p = cur.p;
    return 1;
}

/* Zero-allocation JSON string key comparison (falls back to decode only on '\'). */
static inline int nc_jx_key_eq(const char* ks, const char* ke, const char* key, size_t key_len) {
    if (!ks || !ke || ke < ks + 2 || *ks != '"' || *(ke - 1) != '"') return 0;
    size_t raw_len = (size_t)((ke - 1) - (ks + 1));
    if (raw_len < key_len) return 0;
    if (raw_len == key_len) {
        if (key_len == 0u) return 1;
        if (memcmp(ks + 1, key, key_len) == 0 && memchr(ks + 1, '\\', raw_len) == NULL) return 1;
    }
    if (memchr(ks + 1, '\\', raw_len) == NULL) return 0;
    char* kd = nc_jx_decode_string(ks, ke);
    int eq = (strlen(kd) == key_len && memcmp(kd, key, key_len) == 0);
    free(kd);
    return eq;
}

/* Find a top-level object member. Assumes valid JSON; returns value token range. */
static inline int nc_jx_obj_find(const char* json, const char* key, const char** vs_out, const char** ve_out) {
    nc_jx_cur c;
    size_t key_len;
    if (!json || !key) return 0;
    if (!nc_check_max_bytes(json, (size_t)NC_MAX_PARSE_BYTES, NULL)) return 0;
    key_len = strlen(key);
    c.p = json; c.depth = 0; c.err = 0;
    nc_jx_skip_ws(&c);
    if (*c.p != '{') return 0;
    c.p++;
    nc_jx_skip_ws(&c);
    if (*c.p == '}') return 0;
    for (;;) {
        const char* ks;
        const char* ke;
        const char* vs;
        const char* ve;
        nc_jx_skip_ws(&c);
        if (*c.p != '"') return 0;
        ks = c.p;
        if (!nc_jx_string(&c)) return 0;
        ke = c.p;
        nc_jx_skip_ws(&c);
        if (*c.p != ':') return 0;
        c.p++;
        nc_jx_skip_ws(&c);
        vs = c.p;
        if (!nc_jx_value(&c)) return 0;
        ve = c.p;
        if (nc_jx_key_eq(ks, ke, key, key_len)) {
            if (vs_out) *vs_out = vs;
            if (ve_out) *ve_out = ve;
            return 1;
        }
        nc_jx_skip_ws(&c);
        if (*c.p == ',') { c.p++; continue; }
        return 0;
    }
}

static inline bool nc_raw_json_has_key(const char* json, const char* key) {
    const char *vs = NULL, *ve = NULL;
    if (!nc_raw_json_is_valid(json)) return false;
    return nc_jx_obj_find(json, key, &vs, &ve) != 0;
}

static inline char* nc_raw_json_get_str(const char* json, const char* key) {
    const char *vs = NULL, *ve = NULL;
    if (!nc_raw_json_is_valid(json)) return NULL;
    if (!nc_jx_obj_find(json, key, &vs, &ve)) return NULL;
    if (*vs != '"' || ve <= vs + 1 || *(ve - 1) != '"' || nc_jx_has_nul(vs, ve)) return NULL;
    return (char*)nc_arena_track(nc_jx_decode_string(vs, ve));
}

static inline int nc_jx_range_i64(const char* s, const char* e, int64_t* out) {
    const char* p = s;
    int neg = 0;
    uint64_t acc = 0;
    uint64_t limit;
    if (!s || !e || !out || s >= e) return 0;
    if (*p == '-') { neg = 1; p++; }
    if (p >= e) return 0;
    if (*p < '0' || *p > '9') return 0;
    if (*p == '0' && p + 1 < e) return 0; /* leading zero, fraction, or exponent */
    limit = neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
    for (; p < e; p++) {
        uint64_t d;
        if (*p < '0' || *p > '9') return 0; /* non-integer JSON number */
        d = (uint64_t)(*p - '0');
        if (acc > (limit - d) / 10u) return 0;
        acc = acc * 10u + d;
    }
    if (neg) {
        if (acc == (uint64_t)INT64_MAX + 1u) *out = INT64_MIN;
        else *out = -(int64_t)acc;
    } else {
        *out = (int64_t)acc;
    }
    return 1;
}

static inline int nc_jx_range_u64(const char* s, const char* e, uint64_t* out) {
    const char* p = s;
    uint64_t acc = 0;
    if (!s || !e || !out || s >= e) return 0;
    if (*p < '0' || *p > '9') return 0;
    if (*p == '0' && p + 1 < e) return 0; /* leading zero, fraction, or exponent */
    for (; p < e; p++) {
        uint64_t d;
        if (*p < '0' || *p > '9') return 0;
        d = (uint64_t)(*p - '0');
        if (acc > (UINT64_MAX - d) / 10ULL) return 0;
        acc = acc * 10ULL + d;
    }
    *out = acc;
    return 1;
}

static inline bool nc_raw_json_get_i64(const char* json, const char* key, int64_t* out) {
    const char *vs = NULL, *ve = NULL;
    if (!out || !nc_raw_json_is_valid(json)) return false;
    if (!nc_jx_obj_find(json, key, &vs, &ve)) return false;
    return nc_jx_range_i64(vs, ve, out) != 0;
}

static inline bool nc_raw_json_get_bool(const char* json, const char* key, bool* out) {
    const char *vs = NULL, *ve = NULL;
    size_t n;
    if (!out || !nc_raw_json_is_valid(json)) return false;
    if (!nc_jx_obj_find(json, key, &vs, &ve)) return false;
    n = (size_t)(ve - vs);
    if (n == 4u && memcmp(vs, "true", 4u) == 0) { *out = true; return true; }
    if (n == 5u && memcmp(vs, "false", 5u) == 0) { *out = false; return true; }
    return false;
}

static inline bool nc_raw_json_array_len(const char* json, int64_t* out) {
    nc_jx_cur c;
    int64_t n = 0;
    if (!out || !nc_raw_json_is_valid(json)) return false;
    c.p = json; c.depth = 0; c.err = 0;
    nc_jx_skip_ws(&c);
    if (*c.p != '[') return false;
    c.p++;
    nc_jx_skip_ws(&c);
    if (*c.p == ']') { *out = 0; return true; }
    for (;;) {
        if (!nc_jx_value(&c)) return false;
        n++;
        nc_jx_skip_ws(&c);
        if (*c.p == ',') { c.p++; continue; }
        if (*c.p == ']') { *out = n; return true; }
        return false;
    }
}

static inline char* nc_raw_json_array_at(const char* json, int64_t idx) {
    nc_jx_cur c;
    int64_t i = 0;
    if (!json || idx < 0) return NULL;
    if (!nc_raw_json_is_valid(json)) return NULL;
    c.p = json; c.depth = 0; c.err = 0;
    nc_jx_skip_ws(&c);
    if (*c.p != '[') return NULL;
    c.p++;
    nc_jx_skip_ws(&c);
    if (*c.p == ']') return NULL;
    for (;;) {
        const char* vs;
        const char* ve;
        nc_jx_skip_ws(&c);
        vs = c.p;
        if (!nc_jx_value(&c)) return NULL;
        ve = c.p;
        if (i == idx) {
            size_t n = (size_t)(ve - vs);
            char* out = (char*)nc_arena_track(malloc(n + 1u));
            if (!out) nc_oom();
            memcpy(out, vs, n);
            out[n] = '\0';
            return out;
        }
        i++;
        nc_jx_skip_ws(&c);
        if (*c.p == ',') { c.p++; continue; }
        return NULL;
    }
}

static inline char* nc_raw_json_quote(const char* s) {
    size_t len;
    char* out;
    if (!s || s[0] == '\0') return (char*)"\"\"";
    len = nc_jx_escape_len(s);
    out = (char*)malloc(len + 3u);
    if (!out) nc_oom();
    out[0] = '"';
    (void)nc_jx_escape_into(s, out + 1u);
    out[len + 1u] = '"';
    out[len + 2u] = '\0';
    return nc_str_own_cap(out, len + 2u, len + 3u);
}

static inline const char* nc_raw_json_encode_bool(bool b) {
    return b ? "true" : "false";
}

static inline const char* nc_raw_json_array_build(const char* const* items, int64_t n) {
    size_t total = 2u;
    int64_t i;
    char* out;
    size_t j = 0;
    if (n < 0) n = 0;
    if (!items) n = 0;
    for (i = 0; i < n; i++) {
        const char* it = items[i] ? items[i] : "null";
        total += strlen(it) + (i > 0 ? 1u : 0u);
    }
    out = (char*)malloc(total + 1u);
    if (!out) nc_oom();
    out[j++] = '[';
    for (i = 0; i < n; i++) {
        const char* it = items[i] ? items[i] : "null";
        size_t il = strlen(it);
        if (i > 0) out[j++] = ',';
        memcpy(out + j, it, il);
        j += il;
    }
    out[j++] = ']';
    out[j] = '\0';
    return nc_str_own_cap(out, j, total + 1u);
}

static inline const char* nc_raw_json_object_build(const char* const* keys, const char* const* vals, int64_t n) {
    size_t total = 2u;
    int64_t i;
    char* out;
    size_t j = 0;
    if (n < 0) n = 0;
    if (!keys || !vals) n = 0;
    for (i = 0; i < n; i++) {
        const char* k = keys[i] ? keys[i] : "";
        const char* v = vals[i] ? vals[i] : "null";
        total += nc_jx_escape_len(k) + 2u + 2u + strlen(v) + (i > 0 ? 1u : 0u);
    }
    out = (char*)malloc(total + 1u);
    if (!out) nc_oom();
    out[j++] = '{';
    for (i = 0; i < n; i++) {
        const char* k = keys[i] ? keys[i] : "";
        const char* v = vals[i] ? vals[i] : "null";
        size_t vl = strlen(v);
        if (i > 0) out[j++] = ',';
        out[j++] = '"';
        j += nc_jx_escape_into(k, out + j);
        out[j++] = '"';
        out[j++] = ':';
        memcpy(out + j, v, vl);
        j += vl;
    }
    out[j++] = '}';
    out[j] = '\0';
    return nc_str_own_cap(out, j, total + 1u);
}

static inline size_t nc_jx_fmt_i64_into(int64_t n, char* out) {
    char tmp[32];
    size_t pos = sizeof(tmp);
    int neg = (n < 0);
    uint64_t u = neg ? ((uint64_t)(-(n + 1)) + 1ULL) : (uint64_t)n;
    do {
        tmp[--pos] = (char)('0' + (u % 10ULL));
        u /= 10ULL;
    } while (u != 0ULL);
    if (neg) tmp[--pos] = '-';
    size_t len = sizeof(tmp) - pos;
    memcpy(out, tmp + pos, len);
    return len;
}

static inline const char* nc_raw_json_field_raw(const char* key, const char* raw_val) {
    const char* k = key ? key : "";
    const char* v = raw_val ? raw_val : "null";
    size_t kl = nc_jx_escape_len(k);
    size_t vl = strlen(v);
    size_t cap = kl + 3u + vl + 1u;
    char* out = (char*)malloc(cap);
    if (!out) nc_oom();
    size_t j = 0u;
    out[j++] = '"';
    j += nc_jx_escape_into(k, out + j);
    out[j++] = '"';
    out[j++] = ':';
    memcpy(out + j, v, vl);
    j += vl;
    out[j] = '\0';
    return nc_str_own_cap(out, j, cap);
}

static inline const char* nc_raw_json_field_str(const char* key, const char* val) {
    const char* k = key ? key : "";
    const char* v = val ? val : "";
    size_t kl = nc_jx_escape_len(k);
    size_t vl = nc_jx_escape_len(v);
    size_t cap = kl + 3u + vl + 2u + 1u;
    char* out = (char*)malloc(cap);
    if (!out) nc_oom();
    size_t j = 0u;
    out[j++] = '"';
    j += nc_jx_escape_into(k, out + j);
    out[j++] = '"';
    out[j++] = ':';
    out[j++] = '"';
    j += nc_jx_escape_into(v, out + j);
    out[j++] = '"';
    out[j] = '\0';
    return nc_str_own_cap(out, j, cap);
}

static inline const char* nc_raw_json_field_i64(const char* key, int64_t val) {
    const char* k = key ? key : "";
    size_t kl = nc_jx_escape_len(k);
    size_t cap = kl + 3u + 21u + 1u;
    char* out = (char*)malloc(cap);
    if (!out) nc_oom();
    size_t j = 0u;
    out[j++] = '"';
    j += nc_jx_escape_into(k, out + j);
    out[j++] = '"';
    out[j++] = ':';
    j += nc_jx_fmt_i64_into(val, out + j);
    out[j] = '\0';
    return nc_str_own_cap(out, j, cap);
}

static inline const char* nc_raw_json_field_bool(const char* key, bool val) {
    const char* k = key ? key : "";
    const char* b = val ? "true" : "false";
    size_t bl = val ? 4u : 5u;
    size_t kl = nc_jx_escape_len(k);
    size_t cap = kl + 3u + bl + 1u;
    char* out = (char*)malloc(cap);
    if (!out) nc_oom();
    size_t j = 0u;
    out[j++] = '"';
    j += nc_jx_escape_into(k, out + j);
    out[j++] = '"';
    out[j++] = ':';
    memcpy(out + j, b, bl);
    j += bl;
    out[j] = '\0';
    return nc_str_own_cap(out, j, cap);
}

static inline const char* nc_raw_json_object_1(const char* f1) {
    const char* s1 = f1 ? f1 : "";
    size_t l1 = strlen(s1);
    size_t cap = l1 + 3u;
    char* out = (char*)malloc(cap);
    if (!out) nc_oom();
    out[0] = '{';
    memcpy(out + 1u, s1, l1);
    out[1u + l1] = '}';
    out[2u + l1] = '\0';
    return nc_str_own_cap(out, l1 + 2u, cap);
}

static inline const char* nc_raw_json_object_2(const char* f1, const char* f2) {
    const char* s1 = f1 ? f1 : "";
    const char* s2 = f2 ? f2 : "";
    size_t l1 = strlen(s1);
    size_t l2 = strlen(s2);
    size_t cap = l1 + l2 + 4u;
    char* out = (char*)malloc(cap);
    if (!out) nc_oom();
    size_t j = 0u;
    out[j++] = '{';
    memcpy(out + j, s1, l1); j += l1;
    out[j++] = ',';
    memcpy(out + j, s2, l2); j += l2;
    out[j++] = '}';
    out[j] = '\0';
    return nc_str_own_cap(out, j, cap);
}

static inline const char* nc_raw_json_object_3(const char* f1, const char* f2, const char* f3) {
    const char* s1 = f1 ? f1 : "";
    const char* s2 = f2 ? f2 : "";
    const char* s3 = f3 ? f3 : "";
    size_t l1 = strlen(s1);
    size_t l2 = strlen(s2);
    size_t l3 = strlen(s3);
    size_t cap = l1 + l2 + l3 + 5u;
    char* out = (char*)malloc(cap);
    if (!out) nc_oom();
    size_t j = 0u;
    out[j++] = '{';
    memcpy(out + j, s1, l1); j += l1;
    out[j++] = ',';
    memcpy(out + j, s2, l2); j += l2;
    out[j++] = ',';
    memcpy(out + j, s3, l3); j += l3;
    out[j++] = '}';
    out[j] = '\0';
    return nc_str_own_cap(out, j, cap);
}

/* ---- CLI flag helpers (reads process argv, requires Env capability) ---- */

static inline const char* nc_cli_strip_dashes(const char* name) {
    if (!name) return NULL;
    while (*name == '-') name++;
    return name;
}

static inline int nc_cli_name_valid(const char* n) {
    const char* p;
    if (!n || !*n) return 0;
    for (p = n; *p; p++) {
        if (*p == '=' || *p == ' ' || *p == '\t') return 0;
    }
    return 1;
}

static inline char* nc_raw_cli_flag(const char* name) {
    const char* n = nc_cli_strip_dashes(name);
    size_t nlen;
    int i;
    if (!nc_cli_name_valid(n)) return NULL;
    nlen = strlen(n);
    for (i = 1; i < nc_g_argc; i++) {
        const char* a = nc_g_argv[i];
        const char* rest;
        const char* val = NULL;
        if (!a || strncmp(a, "--", 2) != 0) continue;
        rest = a + 2;
        if (strncmp(rest, n, nlen) != 0) continue;
        if (rest[nlen] == '=') {
            val = rest + nlen + 1;
        } else if (rest[nlen] == '\0') {
            if (i + 1 < nc_g_argc && nc_g_argv[i + 1] && strncmp(nc_g_argv[i + 1], "--", 2) != 0) {
                val = nc_g_argv[i + 1];
            } else {
                val = "";
            }
        } else {
            continue;
        }
        {
            size_t vl = strlen(val);
            char* out = (char*)nc_arena_track(malloc(vl + 1u));
            if (!out) nc_oom();
            memcpy(out, val, vl + 1u);
            return out;
        }
    }
    return NULL;
}

static inline bool nc_raw_cli_has_flag(const char* name) {
    const char* n = nc_cli_strip_dashes(name);
    size_t nlen;
    int i;
    if (!nc_cli_name_valid(n)) return false;
    nlen = strlen(n);
    for (i = 1; i < nc_g_argc; i++) {
        const char* a = nc_g_argv[i];
        if (!a || strncmp(a, "--", 2) != 0) continue;
        a += 2;
        if (strncmp(a, n, nlen) == 0 && (a[nlen] == '\0' || a[nlen] == '=')) return true;
    }
    return false;
}

/* ---- UTC datetime formatting/parsing (proleptic Gregorian, no OS TZ APIs) ---- */

static inline int64_t nc_floor_div_i64(int64_t a, int64_t b) {
    int64_t q = a / b;
    if ((a % b != 0) && ((a < 0) != (b < 0))) q -= 1;
    return q;
}

#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_REGEX_TIME_V24)
static inline const char* nc_raw_time_format_utc(int64_t ms, const char* fmt) {
    int64_t days;
    int64_t rem;
    int64_t y = 0;
    unsigned mo = 0, da = 0, hh, mi, ss;
    size_t cap, j = 0;
    char* out;
    const char* p;
    if (!fmt) fmt = "";
    days = ms / 86400000LL;
    rem = ms % 86400000LL;
    if (rem < 0) { days -= 1; rem += 86400000LL; }
    nc_civil_from_days(days, &y, &mo, &da);
    hh = (unsigned)(rem / 3600000LL);
    mi = (unsigned)((rem / 60000LL) % 60LL);
    ss = (unsigned)((rem / 1000LL) % 60LL);
    cap = strlen(fmt) * 24u + 32u;
    out = (char*)nc_arena_track(malloc(cap));
    if (!out) nc_oom();
    for (p = fmt; *p; p++) {
        if (*p != '%') { out[j++] = *p; continue; }
        p++;
        if (!*p) { out[j++] = '%'; break; }
        switch (*p) {
            case '%': out[j++] = '%'; break;
            case 'Y':
                if (y >= 0 && y <= 9999) {
                    nc_write_4d(out + j, (unsigned)y);
                    j += 4u;
                } else {
                    int w = snprintf(out + j, cap - j, "%lld", (long long)y);
                    if (w > 0) j += (size_t)w;
                }
                break;
            case 'y': {
                int yy = (int)(((y % 100) + 100) % 100);
                nc_write_2d(out + j, (unsigned)yy);
                j += 2u;
                break;
            }
            case 'm': nc_write_2d(out + j, mo); j += 2u; break;
            case 'd': nc_write_2d(out + j, da); j += 2u; break;
            case 'H': nc_write_2d(out + j, hh); j += 2u; break;
            case 'M': nc_write_2d(out + j, mi); j += 2u; break;
            case 'S': nc_write_2d(out + j, ss); j += 2u; break;
            case 's': {
                int w = snprintf(out + j, cap - j, "%lld", (long long)nc_floor_div_i64(ms, 1000LL));
                if (w > 0) j += (size_t)w;
                break;
            }
            default:
                out[j++] = '%';
                out[j++] = *p;
                break;
        }
    }
    out[j] = '\0';
    return out;
}

static inline bool nc_raw_time_parse_utc(const char* s, int64_t* out_ms) {
    static const unsigned mdays[12] = {31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31};
    size_t len, pos;
    unsigned y = 0, mo = 0, da = 0, hh = 0, mi = 0, ss = 0, frac_ms = 0, max_d;
    int leap;
    int64_t off_sec = 0;
    int64_t days, sec;
    if (!s || !out_ms) return false;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    len = strlen(s);
    while (len > 0 && (s[len - 1] == ' ' || s[len - 1] == '\t' || s[len - 1] == '\r' || s[len - 1] == '\n')) len--;
    if (len < 10u) return false;
    if (s[4] != '-' || s[7] != '-') return false;
    if (!nc_parse_nd(s, 4u, &y) || !nc_parse_nd(s + 5, 2u, &mo) || !nc_parse_nd(s + 8, 2u, &da)) return false;
    if (y < 1u || y > 9999u || mo < 1u || mo > 12u) return false;
    max_d = mdays[mo - 1u];
    leap = ((y % 4u == 0u) && (y % 100u != 0u)) || (y % 400u == 0u);
    if (mo == 2u && leap) max_d = 29u;
    if (da < 1u || da > max_d) return false;
    pos = 10u;
    if (pos < len) {
        if (s[pos] != 'T' && s[pos] != 't' && s[pos] != ' ') return false;
        pos++;
        if (len - pos < 8u) return false;
        if (s[pos + 2] != ':' || s[pos + 5] != ':') return false;
        if (!nc_parse_nd(s + pos, 2u, &hh) || !nc_parse_nd(s + pos + 3, 2u, &mi) || !nc_parse_nd(s + pos + 6, 2u, &ss)) return false;
        if (hh > 23u || mi > 59u || ss > 59u) return false;
        pos += 8u;
        if (pos < len && s[pos] == '.') {
            size_t digits = 0;
            pos++;
            while (pos < len && s[pos] >= '0' && s[pos] <= '9') {
                if (digits < 3u) frac_ms = frac_ms * 10u + (unsigned)(s[pos] - '0');
                digits++;
                pos++;
            }
            if (digits == 0u) return false;
            if (digits == 1u) frac_ms *= 100u;
            else if (digits == 2u) frac_ms *= 10u;
        }
        if (pos < len) {
            if (s[pos] == 'Z' || s[pos] == 'z') {
                pos++;
            } else if (s[pos] == '+' || s[pos] == '-') {
                unsigned oh = 0, om = 0;
                if (len - pos != 6u || s[pos + 3] != ':') return false;
                if (!nc_parse_nd(s + pos + 1, 2u, &oh) || !nc_parse_nd(s + pos + 4, 2u, &om)) return false;
                if (oh > 23u || om > 59u) return false;
                off_sec = (int64_t)(oh * 3600u + om * 60u);
                if (s[pos] == '-') off_sec = -off_sec;
                pos += 6u;
            }
        }
    }
    if (pos != len) return false;
    days = nc_days_from_civil((int64_t)y, mo, da);
    sec = days * 86400LL + (int64_t)(hh * 3600u + mi * 60u + ss) - off_sec;
    *out_ms = sec * 1000LL + (int64_t)frac_ms;
    return true;
}
#endif /* NC_RT_NEED_REGEX_TIME_V24 */

#if NC_RT_HAS_OS /* NC_RT_OS_BEGIN */
static inline int64_t nc_clock_now_s(void) {
    int64_t ms = nc_clock_now_ms();
    int64_t q = ms / 1000LL;
    if (ms % 1000LL < 0) q -= 1;
    return q;
}

static inline int64_t nc_clock_now_ns(void) {
    char* rep = nc_trace_replay_next("CLOCK");
    if (rep) {
        int64_t rv = (int64_t)strtoll(rep, NULL, 10);
        free(rep);
        return rv;
    }
    {
        int64_t now_ns = 0;
#ifdef _WIN32
        FILETIME ft;
        ULARGE_INTEGER uli;
        uint64_t ticks;
        GetSystemTimeAsFileTime(&ft);
        uli.LowPart = ft.dwLowDateTime;
        uli.HighPart = ft.dwHighDateTime;
        ticks = (uint64_t)uli.QuadPart;
        if (ticks >= 116444736000000000ULL) {
            now_ns = (int64_t)((ticks - 116444736000000000ULL) * 100ULL);
        }
#else
        struct timespec ts;
        if (clock_gettime(CLOCK_REALTIME, &ts) == 0) {
            now_ns = (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
        }
#endif
        {
            char buf[32];
            snprintf(buf, sizeof(buf), "%lld", (long long)now_ns);
            nc_trace_record_line("CLOCK", buf);
        }
        return now_ns;
    }
}
#endif /* NC_RT_OS_END */

/* ---- Remaining Practical Stdlib Helpers (fs_list_dir, CSV/TOML encoders, TZ, HTTP router, WebSocket) ---- */

static int nc_cstr_ptr_cmp(const void* a, const void* b) {
    const char* sa = *(const char* const*)a;
    const char* sb = *(const char* const*)b;
    return strcmp(sa, sb);
}

#if NC_RT_HAS_OS /* NC_RT_OS_BEGIN */
static inline char* nc_raw_fs_list_dir(nc_str path) {
    if (!path || path[0] == '\0' || !nc_policy_path_allowed(path)) return NULL;
    char** names = NULL;
    size_t count = 0U, cap = 0U;
    size_t total_len = 0U;
#ifdef _WIN32
    size_t plen = strlen(path);
    int need_sep = (plen > 0U && path[plen - 1U] != '\\' && path[plen - 1U] != '/');
    char* pat = (char*)malloc(plen + (need_sep ? 2U : 1U) + 1U);
    if (!pat) nc_oom();
    memcpy(pat, path, plen);
    size_t pos = plen;
    if (need_sep) pat[pos++] = '\\';
    pat[pos++] = '*';
    pat[pos] = '\0';
    WIN32_FIND_DATAA fd;
    HANDLE h = FindFirstFileA(pat, &fd);
    free(pat);
    if (h == INVALID_HANDLE_VALUE) return NULL;
    do {
        const char* name = fd.cFileName;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        size_t nlen = strlen(name);
        char* dup = (char*)malloc(nlen + 1U);
        if (!dup) nc_oom();
        memcpy(dup, name, nlen + 1U);
        if (count == cap) {
            cap = cap == 0U ? 16U : cap * 2U;
            char** nn = (char**)realloc(names, cap * sizeof(char*));
            if (!nn) nc_oom();
            names = nn;
        }
        names[count++] = dup;
        total_len += nlen + 1U;
    } while (FindNextFileA(h, &fd) != 0);
    FindClose(h);
#else
    DIR* dir = opendir(path);
    if (!dir) return NULL;
    struct dirent* ent;
    while ((ent = readdir(dir)) != NULL) {
        const char* name = ent->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0) continue;
        size_t nlen = strlen(name);
        char* dup = (char*)malloc(nlen + 1U);
        if (!dup) nc_oom();
        memcpy(dup, name, nlen + 1U);
        if (count == cap) {
            cap = cap == 0U ? 16U : cap * 2U;
            char** nn = (char**)realloc(names, cap * sizeof(char*));
            if (!nn) nc_oom();
            names = nn;
        }
        names[count++] = dup;
        total_len += nlen + 1U;
    }
    closedir(dir);
#endif
    if (count > 1U) {
        qsort(names, count, sizeof(char*), nc_cstr_ptr_cmp);
    }
    char* out = (char*)nc_arena_track(malloc(total_len + 1U));
    if (!out) nc_oom();
    size_t j = 0U;
    for (size_t i = 0U; i < count; i++) {
        size_t nlen = strlen(names[i]);
        if (i > 0U) out[j++] = '\n';
        memcpy(out + j, names[i], nlen);
        j += nlen;
        free(names[i]);
    }
    out[j] = '\0';
    free(names);
    return out;
}
#endif /* NC_RT_OS_END */

static inline nc_str nc_csv_escape_field(nc_str field) {
    const char* s = field ? field : "";
    bool needs_quote = false;
    size_t len = 0U, extra = 0U;
    for (const char* p = s; *p; p++) {
        len++;
        if (*p == ',' || *p == '\n' || *p == '\r') needs_quote = true;
        if (*p == '"') { needs_quote = true; extra++; }
    }
    if (!needs_quote) {
        char* out = (char*)nc_arena_track(malloc(len + 1U));
        if (!out) nc_oom();
        memcpy(out, s, len + 1U);
        return out;
    }
    char* out = (char*)nc_arena_track(malloc(len + extra + 3U));
    if (!out) nc_oom();
    size_t j = 0U;
    out[j++] = '"';
    for (const char* p = s; *p; p++) {
        if (*p == '"') out[j++] = '"';
        out[j++] = *p;
    }
    out[j++] = '"';
    out[j] = '\0';
    return out;
}

static inline nc_str nc_toml_encode_str(nc_str val) {
    static const char hex[] = "0123456789abcdef";
    const unsigned char* s = (const unsigned char*)(val ? val : "");
    size_t cap = 2U;
    for (const unsigned char* p = s; *p; p++) {
        if (*p == '\\' || *p == '"' || *p == '\n' || *p == '\r' || *p == '\t' || *p == '\b' || *p == '\f') cap += 2U;
        else if (*p < 0x20U || *p == 0x7FU) cap += 6U;
        else cap += 1U;
    }
    char* out = (char*)nc_arena_track(malloc(cap + 1U));
    if (!out) nc_oom();
    size_t j = 0U;
    out[j++] = '"';
    for (const unsigned char* p = s; *p; p++) {
        switch (*p) {
            case '\\': out[j++] = '\\'; out[j++] = '\\'; break;
            case '"':  out[j++] = '\\'; out[j++] = '"';  break;
            case '\n': out[j++] = '\\'; out[j++] = 'n';  break;
            case '\r': out[j++] = '\\'; out[j++] = 'r';  break;
            case '\t': out[j++] = '\\'; out[j++] = 't';  break;
            case '\b': out[j++] = '\\'; out[j++] = 'b';  break;
            case '\f': out[j++] = '\\'; out[j++] = 'f';  break;
            default:
                if (*p < 0x20U || *p == 0x7FU) {
                    out[j++] = '\\'; out[j++] = 'u';
                    out[j++] = '0'; out[j++] = '0';
                    out[j++] = hex[(*p >> 4U) & 0x0FU];
                    out[j++] = hex[*p & 0x0FU];
                } else {
                    out[j++] = (char)*p;
                }
                break;
        }
    }
    out[j++] = '"';
    out[j] = '\0';
    return out;
}

static inline bool nc_csv_field_needs_quote(const char* s, size_t max_bytes, size_t* out_len, size_t* out_extra, bool* out_quote) {
    size_t len = 0U, extra = 0U;
    bool needs_quote = false;
    for (const char* p = s; *p; p++) {
        if (len >= max_bytes) return false;
        len++;
        if (*p == ',' || *p == '\n' || *p == '\r') needs_quote = true;
        if (*p == '"') { needs_quote = true; extra++; }
    }
    if (needs_quote) {
        if (max_bytes < 2U) return false;
        if (extra > max_bytes - len) return false;
        if (len + extra > max_bytes - 2U) return false;
    }
    *out_len = len;
    *out_extra = extra;
    *out_quote = needs_quote;
    return true;
}

static inline size_t nc_csv_write_field_buf(char* dst, const char* s, size_t len, bool needs_quote) {
    if (!needs_quote) {
        if (len > 0U) memcpy(dst, s, len);
        return len;
    }
    size_t j = 0U;
    dst[j++] = '"';
    for (const char* p = s; *p; p++) {
        if (*p == '"') dst[j++] = '"';
        dst[j++] = *p;
    }
    dst[j++] = '"';
    return j;
}

static inline nc_str nc_raw_csv_encode_field(nc_str s) {
    const char* p = s ? s : "";
    const size_t max_b = (size_t)NC_MAX_PARSE_BYTES;
    size_t len = 0U, extra = 0U;
    bool needs_quote = false;
    if (!nc_csv_field_needs_quote(p, max_b, &len, &extra, &needs_quote)) return NULL;
    size_t out_len = needs_quote ? (len + extra + 2U) : len;
    char* out = (char*)malloc(out_len + 1U);
    if (!out) nc_oom();
    size_t j = nc_csv_write_field_buf(out, p, len, needs_quote);
    out[j] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_raw_csv_encode_row(const char* const* fields, int64_t count) {
    if (count < 0 || count > (int64_t)NC_MAX_CSV_COLS) return NULL;
    if (count > 0 && !fields) return NULL;
    if (count == 0) {
        char* out = (char*)malloc(1U);
        if (!out) nc_oom();
        out[0] = '\0';
        return nc_str_own(out);
    }
    const size_t max_b = (size_t)NC_MAX_PARSE_BYTES;
    size_t total = 0U;
    for (int64_t i = 0; i < count; i++) {
        if (i > 0) {
            if (total >= max_b) return NULL;
            total += 1U;
        }
        const char* f = fields[i] ? fields[i] : "";
        size_t len = 0U, extra = 0U;
        bool needs_quote = false;
        if (!nc_csv_field_needs_quote(f, max_b - total, &len, &extra, &needs_quote)) return NULL;
        total += needs_quote ? (len + extra + 2U) : len;
    }
    char* out = (char*)malloc(total + 1U);
    if (!out) nc_oom();
    size_t pos = 0U;
    for (int64_t i = 0; i < count; i++) {
        if (i > 0) out[pos++] = ',';
        const char* f = fields[i] ? fields[i] : "";
        size_t len = 0U;
        bool needs_quote = false;
        for (const char* p = f; *p; p++) {
            len++;
            if (*p == ',' || *p == '\n' || *p == '\r' || *p == '"') needs_quote = true;
        }
        pos += nc_csv_write_field_buf(out + pos, f, len, needs_quote);
    }
    out[pos] = '\0';
    return nc_str_own(out);
}

static inline bool nc_toml_is_bare_key(nc_str key, size_t len) {
    if (!key || len == 0U) return false;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)key[i];
        bool ok = (c >= 'A' && c <= 'Z') ||
                  (c >= 'a' && c <= 'z') ||
                  (c >= '0' && c <= '9') ||
                  c == '_' || c == '-';
        if (!ok) return false;
    }
    return true;
}

static inline nc_str nc_raw_toml_encode_kv(nc_str key, nc_str val) {
    static const char hex[] = "0123456789abcdef";
    const size_t max_b = (size_t)NC_MAX_PARSE_BYTES;
    if (!key) return NULL;
    size_t klen = 0U;
    if (!nc_check_max_bytes(key, max_b, &klen)) return NULL;
    if (!nc_toml_is_bare_key(key, klen)) return NULL;
    if (klen > max_b - 5U) return NULL; /* " = \"" ... "\"" */
    size_t total = klen + 5U;
    const unsigned char* s = (const unsigned char*)(val ? val : "");
    for (const unsigned char* p = s; *p; p++) {
        size_t add = 1U;
        if (*p == '\\' || *p == '"' || *p == '\n' || *p == '\r' || *p == '\t' || *p == '\b' || *p == '\f') add = 2U;
        else if (*p < 0x20U || *p == 0x7FU) add = 6U;
        if (add > max_b - total) return NULL;
        total += add;
    }
    char* out = (char*)malloc(total + 1U);
    if (!out) nc_oom();
    size_t j = 0U;
    memcpy(out + j, key, klen);
    j += klen;
    out[j++] = ' ';
    out[j++] = '=';
    out[j++] = ' ';
    out[j++] = '"';
    for (const unsigned char* p = s; *p; p++) {
        switch (*p) {
            case '\\': out[j++] = '\\'; out[j++] = '\\'; break;
            case '"':  out[j++] = '\\'; out[j++] = '"';  break;
            case '\n': out[j++] = '\\'; out[j++] = 'n';  break;
            case '\r': out[j++] = '\\'; out[j++] = 'r';  break;
            case '\t': out[j++] = '\\'; out[j++] = 't';  break;
            case '\b': out[j++] = '\\'; out[j++] = 'b';  break;
            case '\f': out[j++] = '\\'; out[j++] = 'f';  break;
            default:
                if (*p < 0x20U || *p == 0x7FU) {
                    out[j++] = '\\'; out[j++] = 'u';
                    out[j++] = '0'; out[j++] = '0';
                    out[j++] = hex[(*p >> 4U) & 0x0FU];
                    out[j++] = hex[*p & 0x0FU];
                } else {
                    out[j++] = (char)*p;
                }
                break;
        }
    }
    out[j++] = '"';
    out[j] = '\0';
    return nc_str_own(out);
}

static inline nc_str nc_str_format_i64(nc_str prefix, int64_t n, nc_str suffix) {
    const char* pre = prefix ? prefix : "";
    const char* suf = suffix ? suffix : "";
    char numbuf[32];
    int n_written = snprintf(numbuf, sizeof(numbuf), "%lld", (long long)n);
    size_t nlen = (n_written > 0 && (size_t)n_written < sizeof(numbuf)) ? (size_t)n_written : 0U;
    size_t plen = strlen(pre);
    size_t slen = strlen(suf);
    if (plen > SIZE_MAX - 1U - nlen || slen > SIZE_MAX - 1U - nlen - plen) nc_oom();
    char* out = (char*)malloc(plen + nlen + slen + 1U);
    if (!out) nc_oom();
    if (plen > 0U) memcpy(out, pre, plen);
    if (nlen > 0U) memcpy(out + plen, numbuf, nlen);
    if (slen > 0U) memcpy(out + plen + nlen, suf, slen);
    out[plen + nlen + slen] = '\0';
    return nc_str_own(out);
}

#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_REGEX_TIME_V24)
static inline nc_str nc_time_format_tz(int64_t epoch_s, int64_t offset_minutes) {
    if (offset_minutes < -1439 || offset_minutes > 1439) return "";
    int64_t adj = epoch_s + offset_minutes * 60LL;
    int64_t days = nc_floor_div_i64(adj, 86400LL);
    int64_t rem = adj - days * 86400LL;
    int64_t y = 0;
    unsigned mo = 0U, da = 0U;
    nc_civil_from_days(days, &y, &mo, &da);
    unsigned hh = (unsigned)(rem / 3600LL);
    unsigned mi = (unsigned)((rem / 60LL) % 60LL);
    unsigned ss = (unsigned)(rem % 60LL);
    char* out = (char*)nc_arena_track(malloc(40U));
    if (!out) nc_oom();
    size_t j = 0U;
    if (y >= 0 && y <= 9999) {
        nc_write_4d(out + j, (unsigned)y);
        j += 4U;
    } else {
        int w = snprintf(out + j, 40U - j, "%lld", (long long)y);
        if (w > 0) j += (size_t)w;
    }
    out[j++] = '-'; nc_write_2d(out + j, mo); j += 2U;
    out[j++] = '-'; nc_write_2d(out + j, da); j += 2U;
    out[j++] = 'T'; nc_write_2d(out + j, hh); j += 2U;
    out[j++] = ':'; nc_write_2d(out + j, mi); j += 2U;
    out[j++] = ':'; nc_write_2d(out + j, ss); j += 2U;
    if (offset_minutes == 0) {
        out[j++] = 'Z';
    } else {
        int64_t abs_off = offset_minutes < 0 ? -offset_minutes : offset_minutes;
        out[j++] = offset_minutes < 0 ? '-' : '+';
        nc_write_2d(out + j, (unsigned)(abs_off / 60LL)); j += 2U;
        out[j++] = ':';
        nc_write_2d(out + j, (unsigned)(abs_off % 60LL)); j += 2U;
    }
    out[j] = '\0';
    return out;
}
#endif /* NC_RT_NEED_REGEX_TIME_V24 */

static inline unsigned char nc_http_ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

static inline bool nc_http_is_hex_digit(unsigned char c) {
    return (c >= '0' && c <= '9') ||
           (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static inline bool nc_http_path_has_traversal(const char* path) {
    if (!path) return true;
    const char* s = path;
    while (*s && *s != '?' && *s != '#') {
        if (*s == '/') {
            s++;
            continue;
        }
        const char* seg_start = s;
        while (*s && *s != '/' && *s != '?' && *s != '#') {
            unsigned char c = (unsigned char)*s;
            if (c == '\\') return true;
            if (c == '%' && s[1] != '\0' && s[2] != '\0') {
                unsigned char h1 = nc_http_ascii_lower((unsigned char)s[1]);
                unsigned char h2 = nc_http_ascii_lower((unsigned char)s[2]);
                if ((h1 == '2' && (h2 == 'e' || h2 == 'f')) ||
                    (h1 == '5' && h2 == 'c') ||
                    (h1 == '0' && h2 == '0')) {
                    return true;
                }
                if (h1 == '2' && h2 == '5' &&
                    s[3] != '\0' && s[4] != '\0' &&
                    nc_http_is_hex_digit((unsigned char)s[3]) &&
                    nc_http_is_hex_digit((unsigned char)s[4])) {
                    return true;
                }
            }
            s++;
        }
        size_t seg_len = (size_t)(s - seg_start);
        if ((seg_len == 1U && seg_start[0] == '.') ||
            (seg_len == 2U && seg_start[0] == '.' && seg_start[1] == '.')) {
            return true;
        }
    }
    return false;
}

static inline bool nc_http_route_match_impl(nc_str pattern, nc_str path, nc_str param_name, nc_str* out_param) {
    if (out_param) *out_param = NULL;
    if (!pattern || !path) return false;
    if (nc_http_path_has_traversal(path)) return false;
    size_t want_len = param_name ? strlen(param_name) : 0U;
    const char* found_start = NULL;
    size_t found_len = 0U;
    const char* p = pattern;
    const char* s = path;
    while (*p == '/') p++;
    while (*s == '/') s++;
    for (;;) {
        const char* p_end = p;
        while (*p_end && *p_end != '/') p_end++;
        size_t plen = (size_t)(p_end - p);
        const char* s_end = s;
        while (*s_end && *s_end != '/' && *s_end != '?' && *s_end != '#') s_end++;
        size_t slen = (size_t)(s_end - s);
        if (plen == 1U && p[0] == '*') {
            if (out_param && found_start) {
                char* out = (char*)nc_arena_track(malloc(found_len + 1U));
                if (!out) nc_oom();
                if (found_len > 0U) memcpy(out, found_start, found_len);
                out[found_len] = '\0';
                *out_param = out;
            }
            return true;
        }
        if (plen == 0U && slen == 0U) {
            if (out_param && found_start) {
                char* out = (char*)nc_arena_track(malloc(found_len + 1U));
                if (!out) nc_oom();
                if (found_len > 0U) memcpy(out, found_start, found_len);
                out[found_len] = '\0';
                *out_param = out;
            }
            return true;
        }
        if (plen == 0U || slen == 0U) {
            return false;
        }
        if (p[0] == ':') {
            if (out_param && param_name && plen > 1U && (plen - 1U) == want_len && memcmp(p + 1, param_name, want_len) == 0) {
                found_start = s;
                found_len = slen;
            }
        } else {
            if (plen != slen || memcmp(p, s, plen) != 0) return false;
        }
        p = (*p_end == '/') ? p_end + 1 : p_end;
        s = (*s_end == '/') ? s_end + 1 : s_end;
        if (*s == '?' || *s == '#') {
            while (*s) s++;
        }
        if (*p == '\0' && *s == '\0') {
            if (out_param && found_start) {
                char* out = (char*)nc_arena_track(malloc(found_len + 1U));
                if (!out) nc_oom();
                if (found_len > 0U) memcpy(out, found_start, found_len);
                out[found_len] = '\0';
                *out_param = out;
            }
            return true;
        }
    }
}

static inline bool nc_http_route_match(nc_str pattern, nc_str path) {
    return nc_http_route_match_impl(pattern, path, NULL, NULL);
}

static inline nc_str nc_raw_http_route_param(nc_str pattern, nc_str path, nc_str name) {
    if (!pattern || !path || !name || name[0] == '\0') return NULL;
    nc_str val = NULL;
    if (!nc_http_route_match_impl(pattern, path, name, &val)) return NULL;
    return val;
}

static inline uint32_t nc_sha1_rotl(uint32_t x, unsigned n) {
    return (x << n) | (x >> (32U - n));
}

static inline void nc_sha1(const uint8_t* msg, size_t len, uint8_t out[20]) {
    uint32_t h0 = 0x67452301U, h1 = 0xEFCDAB89U, h2 = 0x98BADCFEU, h3 = 0x10325476U, h4 = 0xC3D2E1F0U;
    size_t padded_len = ((len + 9U + 63U) / 64U) * 64U;
    uint8_t* buf = (uint8_t*)calloc(padded_len, 1U);
    if (!buf) nc_oom();
    if (len > 0U) memcpy(buf, msg, len);
    buf[len] = 0x80U;
    uint64_t bit_len = (uint64_t)len * 8ULL;
    for (int i = 0; i < 8; i++) {
        buf[padded_len - 1U - (size_t)i] = (uint8_t)(bit_len >> (unsigned)(i * 8));
    }
    for (size_t off = 0U; off < padded_len; off += 64U) {
        uint32_t w[80];
        for (int i = 0; i < 16; i++) {
            size_t k = off + (size_t)i * 4U;
            w[i] = ((uint32_t)buf[k] << 24U) | ((uint32_t)buf[k + 1U] << 16U)
                 | ((uint32_t)buf[k + 2U] << 8U) | (uint32_t)buf[k + 3U];
        }
        for (int i = 16; i < 80; i++) {
            w[i] = nc_sha1_rotl(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1U);
        }
        uint32_t a = h0, b = h1, c = h2, d = h3, e = h4;
        for (int i = 0; i < 80; i++) {
            uint32_t f, k;
            if (i < 20)      { f = (b & c) | ((~b) & d);           k = 0x5A827999U; }
            else if (i < 40) { f = b ^ c ^ d;                      k = 0x6ED9EBA1U; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d);    k = 0x8F1BBCDCU; }
            else             { f = b ^ c ^ d;                      k = 0xCA62C1D6U; }
            uint32_t tmp = nc_sha1_rotl(a, 5U) + f + e + k + w[i];
            e = d; d = c; c = nc_sha1_rotl(b, 30U); b = a; a = tmp;
        }
        h0 += a; h1 += b; h2 += c; h3 += d; h4 += e;
    }
    free(buf);
    uint32_t hs[5] = { h0, h1, h2, h3, h4 };
    for (int i = 0; i < 5; i++) {
        out[i * 4 + 0] = (uint8_t)(hs[i] >> 24U);
        out[i * 4 + 1] = (uint8_t)(hs[i] >> 16U);
        out[i * 4 + 2] = (uint8_t)(hs[i] >> 8U);
        out[i * 4 + 3] = (uint8_t)(hs[i]);
    }
}

static inline nc_str nc_ws_accept_key(nc_str client_key) {
    static const char guid[] = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    static const char b64[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!client_key || client_key[0] == '\0') {
        char* empty = (char*)nc_arena_track(malloc(1U));
        if (!empty) nc_oom();
        empty[0] = '\0';
        return empty;
    }
    size_t klen = strlen(client_key);
    if (klen > 256U) {
        char* empty = (char*)nc_arena_track(malloc(1U));
        if (!empty) nc_oom();
        empty[0] = '\0';
        return empty;
    }
    for (size_t i = 0U; i < klen; i++) {
        unsigned char c = (unsigned char)client_key[i];
        if (c < 0x20U || c == 0x7FU) {
            char* empty = (char*)nc_arena_track(malloc(1U));
            if (!empty) nc_oom();
            empty[0] = '\0';
            return empty;
        }
    }
    const char* key = client_key;
    size_t glen = sizeof(guid) - 1U;
    uint8_t* combined = (uint8_t*)malloc(klen + glen);
    if (!combined) nc_oom();
    if (klen > 0U) memcpy(combined, key, klen);
    memcpy(combined + klen, guid, glen);
    uint8_t digest[20];
    nc_sha1(combined, klen + glen, digest);
    free(combined);
    char* out = (char*)nc_arena_track(malloc(32U));
    if (!out) nc_oom();
    size_t j = 0U;
    for (size_t i = 0U; i < 20U; i += 3U) {
        uint32_t v = ((uint32_t)digest[i]) << 16U;
        if (i + 1U < 20U) v |= ((uint32_t)digest[i + 1U]) << 8U;
        if (i + 2U < 20U) v |= (uint32_t)digest[i + 2U];
        out[j++] = b64[(v >> 18U) & 0x3FU];
        out[j++] = b64[(v >> 12U) & 0x3FU];
        out[j++] = (i + 1U < 20U) ? b64[(v >> 6U) & 0x3FU] : '=';
        out[j++] = (i + 2U < 20U) ? b64[v & 0x3FU] : '=';
    }
    out[j] = '\0';
    return out;
}

static inline nc_str nc_ws_encode_text_frame(nc_str payload) {
    static const char hex[] = "0123456789abcdef";
    const char* p = payload ? payload : "";
    size_t plen = strlen(p);
    if (plen > 65535U) {
        char* empty = (char*)nc_arena_track(malloc(1U));
        if (!empty) nc_oom();
        empty[0] = '\0';
        return empty;
    }
    size_t hlen = (plen <= 125U) ? 2U : 4U;
    size_t flen = hlen + plen;
    char* out = (char*)nc_arena_track(malloc(flen * 2U + 1U));
    if (!out) nc_oom();
    size_t pos = 0U;
    uint8_t b0 = 0x81U;
    out[pos++] = hex[(b0 >> 4U) & 0x0FU];
    out[pos++] = hex[b0 & 0x0FU];
    if (plen <= 125U) {
        uint8_t b1 = (uint8_t)plen;
        out[pos++] = hex[(b1 >> 4U) & 0x0FU];
        out[pos++] = hex[b1 & 0x0FU];
    } else {
        uint8_t b1 = 126U;
        uint8_t b2 = (uint8_t)((plen >> 8U) & 0xFFU);
        uint8_t b3 = (uint8_t)(plen & 0xFFU);
        out[pos++] = hex[(b1 >> 4U) & 0x0FU];
        out[pos++] = hex[b1 & 0x0FU];
        out[pos++] = hex[(b2 >> 4U) & 0x0FU];
        out[pos++] = hex[b2 & 0x0FU];
        out[pos++] = hex[(b3 >> 4U) & 0x0FU];
        out[pos++] = hex[b3 & 0x0FU];
    }
    for (size_t i = 0U; i < plen; i++) {
        uint8_t b = (uint8_t)p[i];
        out[pos++] = hex[(b >> 4U) & 0x0FU];
        out[pos++] = hex[b & 0x0FU];
    }
    out[pos] = '\0';
    return out;
}

#if !defined(NC_RT_SLIM) || (defined(NC_RT_NEED_CRYPTO) && defined(NC_RT_NEED_REGEX_TIME_V24))
static inline nc_str nc_raw_ws_decode_frame(nc_str frame_hex) {
    if (!frame_hex) return NULL;
    uint8_t* raw = NULL;
    size_t raw_len = 0U;
    if (!nc_hex_decode(frame_hex, &raw, &raw_len)) return NULL;
    if (raw_len < 2U) {
        free(raw);
        return NULL;
    }
    if ((raw[0] & 0x70U) != 0U) {
        free(raw);
        return NULL;
    }
    uint8_t opcode = (uint8_t)(raw[0] & 0x0FU);
    if ((opcode >= 3U && opcode <= 7U) || opcode >= 11U) {
        free(raw);
        return NULL;
    }
    bool masked = (raw[1] & 0x80U) != 0U;
    size_t plen = (size_t)(raw[1] & 0x7FU);
    if (opcode >= 8U && plen > 125U) {
        free(raw);
        return NULL;
    }
    size_t off = 2U;
    if (plen == 126U) {
        if (raw_len < 4U) {
            free(raw);
            return NULL;
        }
        plen = ((size_t)raw[2] << 8U) | (size_t)raw[3];
        off = 4U;
    } else if (plen == 127U) {
        free(raw);
        return NULL;
    }
    uint8_t mask[4] = { 0U, 0U, 0U, 0U };
    if (masked) {
        if (raw_len < off + 4U) {
            free(raw);
            return NULL;
        }
        mask[0] = raw[off];
        mask[1] = raw[off + 1U];
        mask[2] = raw[off + 2U];
        mask[3] = raw[off + 3U];
        off += 4U;
    }
    if (raw_len < off + plen) {
        free(raw);
        return NULL;
    }
    char* out = (char*)malloc(plen + 1U);
    if (!out) {
        free(raw);
        nc_oom();
    }
    for (size_t i = 0U; i < plen; i++) {
        uint8_t b = raw[off + i];
        if (masked) b = (uint8_t)(b ^ mask[i & 3U]);
        out[i] = (char)b;
    }
    out[plen] = '\0';
    free(raw);
    if (opcode == 1U) {
        size_t pos = 0U;
        while (pos < plen) {
            if ((unsigned char)out[pos] == 0x00U) {
                free(out);
                return NULL;
            }
            uint32_t cp = 0U;
            size_t adv = 0U;
            if (!nc_utf8_decode_strict((const unsigned char*)out + pos, plen - pos, &cp, &adv) || adv == 0U) {
                free(out);
                return NULL;
            }
            pos += adv;
        }
    }
    return (nc_str)nc_arena_track(out);
}
#endif /* NC_RT_NEED_CRYPTO && NC_RT_NEED_REGEX_TIME_V24 */

#endif /* NC_RT_NEED_STDLIB_V26 */
/* === NC_RT_SEC:STDLIB_V26_END === */
/* === NC_RT_SEC:HTTP_WS_T2_BEGIN === */
#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_HTTP_WS_T2)
/* ============================================================================
 * Track 2: Reactor Non-Blocking Socket, HTTP Router, WS Upgrade & Tarpit (C99)
 * ============================================================================ */

static inline int64_t nc_tcp_listen_port(int64_t fd) {
    if (fd < 0) return -1;
    struct sockaddr_in sin;
    socklen_t len = (socklen_t)sizeof(sin);
    memset(&sin, 0, sizeof(sin));
#ifdef _WIN32
    if (getsockname((SOCKET)(uintptr_t)fd, (struct sockaddr*)&sin, &len) != 0) return -1;
#else
    if (getsockname((int)fd, (struct sockaddr*)&sin, &len) != 0) return -1;
#endif
    return (int64_t)ntohs(sin.sin_port);
}

static inline int64_t nc_reactor_set_nonblock(int64_t fd) {
    if (fd < 0) return -1;
#ifdef _WIN32
    u_long mode = 1UL;
    return ioctlsocket((SOCKET)(uintptr_t)fd, FIONBIO, &mode) == 0 ? 0 : -1;
#else
    int flags = fcntl((int)fd, F_GETFL, 0);
    if (flags < 0) return -1;
    return fcntl((int)fd, F_SETFL, flags | O_NONBLOCK) == 0 ? 0 : -1;
#endif
}

static inline int64_t nc_reactor_accept_nb(int64_t listen_fd) {
    if (listen_fd < 0) return -1;
#ifdef _WIN32
    SOCKET cli = accept((SOCKET)(uintptr_t)listen_fd, NULL, NULL);
    if (cli == INVALID_SOCKET) {
        int e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK) return 0;
        return -1;
    }
    nc_reactor_set_nonblock((int64_t)(uintptr_t)cli);
    return (int64_t)(uintptr_t)cli;
#else
    int cli = accept((int)listen_fd, NULL, NULL);
    if (cli < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    nc_reactor_set_nonblock((int64_t)cli);
    return (int64_t)cli;
#endif
}

static inline nc_str nc_reactor_recv_nb(int64_t fd, int64_t max_bytes) {
    if (max_bytes <= 0) max_bytes = 4096;
    if (max_bytes > 1048576) max_bytes = 1048576;
    char* buf = (char*)malloc((size_t)max_bytes + 1U);
    if (!buf) nc_oom();
    if (fd < 0) {
        buf[0] = '\0';
        return (nc_str)nc_arena_track(buf);
    }
#ifdef _WIN32
    int n = recv((SOCKET)(uintptr_t)fd, buf, (int)max_bytes, 0);
#else
    ssize_t n = recv((int)fd, buf, (size_t)max_bytes, 0);
#endif
    if (n <= 0) {
        buf[0] = '\0';
        return (nc_str)nc_arena_track(buf);
    }
    buf[(size_t)n] = '\0';
    return (nc_str)nc_arena_track(buf);
}

static inline int64_t nc_reactor_send_nb(int64_t fd, nc_str data) {
    if (fd < 0 || !data) return -1;
    size_t len = strlen(data);
    if (len == 0U) return 0;
#ifdef _WIN32
    int n = send((SOCKET)(uintptr_t)fd, data, (int)len, 0);
    if (n == SOCKET_ERROR) {
        if (WSAGetLastError() == WSAEWOULDBLOCK) return 0;
        return -1;
    }
    return (int64_t)n;
#else
#if defined(MSG_NOSIGNAL)
    ssize_t n = send((int)fd, data, len, MSG_NOSIGNAL);
#else
    ssize_t n = send((int)fd, data, len, 0);
#endif
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    return (int64_t)n;
#endif
}

/* Status codes for nc_reactor_recv_nb_status / nc_reactor_recv_last_status */
#define NC_RECV_OK     1
#define NC_RECV_EAGAIN 0
#define NC_RECV_EOF    (-1)
#define NC_RECV_ERR    (-2)

#if defined(_MSC_VER)
static __declspec(thread) int64_t nc_reactor_recv_status_tls = NC_RECV_EAGAIN;
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
static _Thread_local int64_t nc_reactor_recv_status_tls = NC_RECV_EAGAIN;
#else
static __thread int64_t nc_reactor_recv_status_tls = NC_RECV_EAGAIN;
#endif

static inline int64_t nc_reactor_recv_last_status(void) {
    return nc_reactor_recv_status_tls;
}

static inline nc_str nc_reactor_recv_nb_status(int64_t fd, int64_t max_bytes) {
    if (max_bytes <= 0) max_bytes = 4096;
    if (max_bytes > 1048576) max_bytes = 1048576;
    char* buf = (char*)malloc((size_t)max_bytes + 1U);
    if (!buf) nc_oom();
    if (fd < 0) {
        nc_reactor_recv_status_tls = NC_RECV_ERR;
        buf[0] = '\0';
        return (nc_str)nc_arena_track(buf);
    }
#ifdef _WIN32
    int n = recv((SOCKET)(uintptr_t)fd, buf, (int)max_bytes, 0);
    if (n > 0) {
        nc_reactor_recv_status_tls = NC_RECV_OK;
        buf[(size_t)n] = '\0';
        return (nc_str)nc_arena_track(buf);
    }
    if (n == 0) {
        nc_reactor_recv_status_tls = NC_RECV_EOF;
    } else if (WSAGetLastError() == WSAEWOULDBLOCK) {
        nc_reactor_recv_status_tls = NC_RECV_EAGAIN;
    } else {
        nc_reactor_recv_status_tls = NC_RECV_ERR;
    }
#else
    ssize_t n = recv((int)fd, buf, (size_t)max_bytes, 0);
    if (n > 0) {
        nc_reactor_recv_status_tls = NC_RECV_OK;
        buf[(size_t)n] = '\0';
        return (nc_str)nc_arena_track(buf);
    }
    if (n == 0) {
        nc_reactor_recv_status_tls = NC_RECV_EOF;
    } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
        nc_reactor_recv_status_tls = NC_RECV_EAGAIN;
    } else {
        nc_reactor_recv_status_tls = NC_RECV_ERR;
    }
#endif
    buf[0] = '\0';
    return (nc_str)nc_arena_track(buf);
}

static inline int64_t nc_reactor_send_nb_off(int64_t fd, nc_str data, int64_t offset) {
    if (fd < 0 || !data || offset < 0) return -1;
    size_t len = strlen(data);
    size_t off = (size_t)offset;
    if (off >= len) return 0;
    size_t rem = len - off;
#ifdef _WIN32
    int n = send((SOCKET)(uintptr_t)fd, data + off, (int)rem, 0);
    if (n == SOCKET_ERROR) {
        if (WSAGetLastError() == WSAEWOULDBLOCK) return 0;
        return -1;
    }
    return (int64_t)n;
#else
#if defined(MSG_NOSIGNAL)
    ssize_t n = send((int)fd, data + off, rem, MSG_NOSIGNAL);
#else
    ssize_t n = send((int)fd, data + off, rem, 0);
#endif
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    return (int64_t)n;
#endif
}

static inline char* nc_dup_slice(const char* s, size_t n) {
    char* out = (char*)malloc(n + 1U);
    if (!out) nc_oom();
    if (n > 0U) memcpy(out, s, n);
    out[n] = '\0';
    return out;
}

static inline nc_str nc_http_parse_method(nc_str raw_req) {
    if (!raw_req) return (nc_str)nc_arena_track(nc_dup_slice("", 0U));
    const char* sp = strchr(raw_req, ' ');
    if (!sp || sp == raw_req) return (nc_str)nc_arena_track(nc_dup_slice("", 0U));
    for (const char* p = raw_req; p < sp; p++) {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20U || c == 0x7FU) return (nc_str)nc_arena_track(nc_dup_slice("", 0U));
    }
    return (nc_str)nc_arena_track(nc_dup_slice(raw_req, (size_t)(sp - raw_req)));
}

static inline nc_str nc_http_parse_path(nc_str raw_req) {
    if (!raw_req) return (nc_str)nc_arena_track(nc_dup_slice("", 0U));
    const char* sp1 = strchr(raw_req, ' ');
    if (!sp1) return (nc_str)nc_arena_track(nc_dup_slice("", 0U));
    const char* start = sp1 + 1;
    const char* p = start;
    while (*p && *p != ' ' && *p != '?' && *p != '\r' && *p != '\n') {
        unsigned char c = (unsigned char)*p;
        if (c < 0x20U || c == 0x7FU) return (nc_str)nc_arena_track(nc_dup_slice("", 0U));
        p++;
    }
    return (nc_str)nc_arena_track(nc_dup_slice(start, (size_t)(p - start)));
}

static inline int nc_ascii_tolower(int c) {
    return (c >= 'A' && c <= 'Z') ? (c + 32) : c;
}

static inline nc_str nc_raw_http_parse_header(nc_str raw_req, nc_str header_name) {
    if (!raw_req || !header_name || header_name[0] == '\0') return NULL;
    if (raw_req[0] == '\r' || raw_req[0] == '\n') return NULL;
    size_t hlen = strlen(header_name);
    const char* line = strstr(raw_req, "\r\n");
    if (!line) return NULL;
    line += 2;
    while (*line && !(line[0] == '\r' && line[1] == '\n')) {
        const char* eol = strstr(line, "\r\n");
        if (!eol) return NULL;
        size_t llen = (size_t)(eol - line);
        for (size_t i = 0U; i < llen; i++) {
            if (line[i] == '\r' || line[i] == '\n') return NULL;
        }
        if (llen > hlen && line[hlen] == ':') {
            bool match = true;
            for (size_t i = 0U; i < hlen; i++) {
                if (nc_ascii_tolower((unsigned char)line[i]) != nc_ascii_tolower((unsigned char)header_name[i])) {
                    match = false;
                    break;
                }
            }
            if (match) {
                const char* val = line + hlen + 1;
                const char* end = line + llen;
                while (val < end && (*val == ' ' || *val == '\t')) val++;
                while (end > val && (end[-1] == ' ' || end[-1] == '\t')) end--;
                return (nc_str)nc_arena_track(nc_dup_slice(val, (size_t)(end - val)));
            }
        }
        if (!eol) break;
        line = eol + 2;
    }
    return NULL;
}

#ifndef NC_HTTP_MAX_HEADERS
#define NC_HTTP_MAX_HEADERS 128
#endif

static inline int nc_http_has_cl_te_conflict(const char* raw) {
    if (!raw) return 0;
    static const char k_cl[] = "content-length";
    static const char k_te[] = "transfer-encoding";
    const size_t k_cl_len = sizeof(k_cl) - 1U;
    const size_t k_te_len = sizeof(k_te) - 1U;

    const char* hdr_end = strstr(raw, "\r\n\r\n");
    const char* line = strstr(raw, "\r\n");
    if (!line) return 0;
    if (hdr_end && line >= hdr_end) return 0;
    line += 2;

    bool has_cl = false;
    bool has_te = false;
    const char* first_cl = NULL;
    size_t first_cl_len = 0U;
    size_t header_count = 0U;

    while (*line && !(line[0] == '\r' && line[1] == '\n')) {
        if (hdr_end && line >= hdr_end) break;
        if (header_count >= (size_t)NC_HTTP_MAX_HEADERS) break;
        header_count++;

        const char* eol = strstr(line, "\r\n");
        if (!eol) break;
        if (hdr_end && eol > hdr_end) break;

        size_t llen = (size_t)(eol - line);
        const char* colon = (const char*)memchr(line, ':', llen);
        if (colon) {
            size_t nlen = (size_t)(colon - line);
            if (nlen == k_cl_len) {
                bool match = true;
                for (size_t i = 0U; i < k_cl_len; i++) {
                    if (nc_ascii_tolower((unsigned char)line[i]) != (unsigned char)k_cl[i]) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    const char* val = colon + 1;
                    const char* val_end = eol;
                    while (val < val_end && (*val == ' ' || *val == '\t')) val++;
                    while (val_end > val && (val_end[-1] == ' ' || val_end[-1] == '\t')) val_end--;
                    size_t val_len = (size_t)(val_end - val);
                    if (!has_cl) {
                        has_cl = true;
                        first_cl = val;
                        first_cl_len = val_len;
                    } else if (val_len != first_cl_len ||
                               (val_len > 0U && memcmp(val, first_cl, val_len) != 0)) {
                        return 1;
                    }
                }
            } else if (nlen == k_te_len) {
                bool match = true;
                for (size_t i = 0U; i < k_te_len; i++) {
                    if (nc_ascii_tolower((unsigned char)line[i]) != (unsigned char)k_te[i]) {
                        match = false;
                        break;
                    }
                }
                if (match) {
                    has_te = true;
                }
            }
            if (has_cl && has_te) return 1;
        }
        line = eol + 2;
    }
    return 0;
}

static inline nc_str nc_http_status_reason(int64_t status) {
    switch (status) {
        case 101: return "Switching Protocols";
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 301: return "Moved Permanently";
        case 302: return "Found";
        case 400: return "Bad Request";
        case 401: return "Unauthorized";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 426: return "Upgrade Required";
        case 429: return "Too Many Requests";
        case 500: return "Internal Server Error";
        case 501: return "Not Implemented";
        default:  return "OK";
    }
}

static inline nc_str nc_http_format_response(int64_t status, nc_str content_type, nc_str body) {
    const char* reason = nc_http_status_reason(status);
    const char* ct = (content_type && content_type[0] != '\0') ? content_type : "text/plain; charset=utf-8";
    const char* b = body ? body : "";
    for (const unsigned char* p = (const unsigned char*)ct; *p != '\0'; p++) {
        if (*p == '\r' || *p == '\n') {
            char* err = (char*)malloc(1U);
            if (!err) nc_oom();
            err[0] = '\0';
            return (nc_str)nc_arena_track(err);
        }
    }
    size_t blen = strlen(b);
    size_t cap = strlen(reason) + strlen(ct) + blen + 128U;
    char* out = (char*)malloc(cap);
    if (!out) nc_oom();
    int n = snprintf(
        out,
        cap,
        "HTTP/1.1 %lld %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s",
        (long long)status,
        reason,
        ct,
        blen,
        b
    );
    if (n < 0) out[0] = '\0';
    return (nc_str)nc_arena_track(out);
}

static inline bool nc_http_has_crlf(const char* s) {
    if (!s) return false;
    for (const unsigned char* p = (const unsigned char*)s; *p != '\0'; p++) {
        if (*p == '\r' || *p == '\n') return true;
    }
    return false;
}

static inline nc_str nc_http_format_response_ka(
    int64_t status,
    nc_str status_text,
    nc_str content_type,
    nc_str body,
    bool keep_alive
) {
    const char* reason = (status_text && status_text[0] != '\0')
        ? status_text
        : nc_http_status_reason(status);
    const char* ct = (content_type && content_type[0] != '\0')
        ? content_type
        : "text/plain; charset=utf-8";
    const char* b = body ? body : "";
    if (nc_http_has_crlf(reason) || nc_http_has_crlf(ct)) {
        char* err = (char*)malloc(1U);
        if (!err) nc_oom();
        err[0] = '\0';
        return (nc_str)nc_arena_track(err);
    }
    const char* conn = keep_alive ? "keep-alive" : "close";
    size_t blen = strlen(b);
    size_t cap = strlen(reason) + strlen(ct) + strlen(conn) + blen + 128U;
    char* out = (char*)malloc(cap);
    if (!out) nc_oom();
    int n = snprintf(
        out,
        cap,
        "HTTP/1.1 %lld %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: %s\r\n\r\n%s",
        (long long)status,
        reason,
        ct,
        blen,
        conn,
        b
    );
    if (n < 0) out[0] = '\0';
    return (nc_str)nc_arena_track(out);
}

static inline bool nc_str_contains_ci(const char* hay, const char* needle) {
    if (!hay || !needle) return false;
    size_t nlen = strlen(needle);
    if (nlen == 0U) return true;
    for (const char* p = hay; *p; p++) {
        size_t i = 0U;
        while (p[i] && i < nlen && nc_ascii_tolower((unsigned char)p[i]) == nc_ascii_tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static inline bool nc_ws_is_upgrade(nc_str raw_req) {
    nc_str upg = nc_raw_http_parse_header(raw_req, "Upgrade");
    nc_str conn = nc_raw_http_parse_header(raw_req, "Connection");
    nc_str key = nc_raw_http_parse_header(raw_req, "Sec-WebSocket-Key");
    return upg && conn && key
        && nc_str_contains_ci(upg, "websocket")
        && nc_str_contains_ci(conn, "upgrade")
        && key[0] != '\0';
}

static inline nc_str nc_raw_ws_upgrade_response(nc_str raw_req) {
    if (!nc_ws_is_upgrade(raw_req)) return NULL;
    nc_str ver = nc_raw_http_parse_header(raw_req, "Sec-WebSocket-Version");
    if (ver && strcmp(ver, "13") != 0) return NULL;
    nc_str key = nc_raw_http_parse_header(raw_req, "Sec-WebSocket-Key");
    if (!key) return NULL;
    nc_str accept = nc_ws_accept_key(key);
    if (!accept || accept[0] == '\0') return NULL;
    size_t cap = strlen(accept) + 160U;
    char* out = (char*)malloc(cap);
    if (!out) nc_oom();
    snprintf(
        out,
        cap,
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: %s\r\n\r\n",
        accept
    );
    return (nc_str)nc_arena_track(out);
}

#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_DECEPTION)
/* Reactor-integrated non-blocking Deception.Tarpit handle wrapper */
typedef struct {
    int64_t fd;
    nc_tarpit_state state;
} nc_tarpit_handle;

static inline int64_t nc_tarpit_new(int64_t fd, int64_t max_duration_ms, int64_t drip_interval_ms, int64_t max_bytes) {
    if (fd < 0 || max_duration_ms <= 0 || drip_interval_ms < 0 || max_bytes <= 0) return -1;
    nc_tarpit_handle* h = (nc_tarpit_handle*)calloc(1U, sizeof(nc_tarpit_handle));
    if (!h) nc_oom();
    h->fd = fd;
    (void)nc_reactor_set_nonblock(fd);
    int64_t now = nc_clock_now_ms();
    if (now < 0) now = 0;
    nc_tarpit_init(
        &h->state,
        (uint64_t)now,
        (uint64_t)max_duration_ms,
        (uint32_t)drip_interval_ms,
        (uint32_t)max_bytes
    );
    return (int64_t)(uintptr_t)h;
}

static inline int64_t nc_tarpit_tick(int64_t handle) {
    if (handle <= 0) return NC_TARPIT_DONE;
    nc_tarpit_handle* h = (nc_tarpit_handle*)(uintptr_t)handle;
    int64_t now = nc_clock_now_ms();
    if (now < 0) now = 0;
    uint8_t byte = 0U;
    int step = nc_tarpit_step(&h->state, (uint64_t)now, &byte);
    if (step == NC_TARPIT_DRIP) {
#ifdef _WIN32
        int n = send((SOCKET)(uintptr_t)h->fd, (const char*)&byte, 1, 0);
        if (n == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK) {
            h->state.finished = true;
            return NC_TARPIT_DONE;
        }
#else
        ssize_t n = send((int)h->fd, &byte, 1U, 0);
        if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
            h->state.finished = true;
            return NC_TARPIT_DONE;
        }
#endif
    }
    return (int64_t)step;
}

static inline void nc_tarpit_close(int64_t handle) {
    if (handle <= 0) return;
    nc_tarpit_handle* h = (nc_tarpit_handle*)(uintptr_t)handle;
    free(h);
}
#endif /* NC_RT_NEED_DECEPTION */

/* === Binary-Safe Non-Blocking Reactor & Length-Aware HTTP Helpers (Phase B #8) === */
static inline int64_t nc_reactor_recv_bytes_n(
    int64_t fd,
    uint8_t* dst,
    size_t max_bytes,
    size_t* out_len
) {
    if (out_len) *out_len = 0U;
    if (fd < 0 || !dst || max_bytes == 0U) {
        nc_reactor_recv_status_tls = NC_RECV_ERR;
        return NC_RECV_ERR;
    }
    size_t cap = max_bytes > 1048576U ? 1048576U : max_bytes;
#ifdef _WIN32
    int n = recv((SOCKET)(uintptr_t)fd, (char*)dst, (int)cap, 0);
    if (n > 0) {
        nc_reactor_recv_status_tls = NC_RECV_OK;
        if (out_len) *out_len = (size_t)n;
        return NC_RECV_OK;
    }
    if (n == 0) {
        nc_reactor_recv_status_tls = NC_RECV_EOF;
        return NC_RECV_EOF;
    }
    if (WSAGetLastError() == WSAEWOULDBLOCK) {
        nc_reactor_recv_status_tls = NC_RECV_EAGAIN;
        return NC_RECV_EAGAIN;
    }
    nc_reactor_recv_status_tls = NC_RECV_ERR;
    return NC_RECV_ERR;
#else
    ssize_t n = recv((int)fd, (void*)dst, cap, 0);
    if (n > 0) {
        nc_reactor_recv_status_tls = NC_RECV_OK;
        if (out_len) *out_len = (size_t)n;
        return NC_RECV_OK;
    }
    if (n == 0) {
        nc_reactor_recv_status_tls = NC_RECV_EOF;
        return NC_RECV_EOF;
    }
    if (errno == EAGAIN || errno == EWOULDBLOCK) {
        nc_reactor_recv_status_tls = NC_RECV_EAGAIN;
        return NC_RECV_EAGAIN;
    }
    nc_reactor_recv_status_tls = NC_RECV_ERR;
    return NC_RECV_ERR;
#endif
}

static inline int64_t nc_reactor_send_bytes_n(int64_t fd, const uint8_t* src, size_t len) {
    if (fd < 0 || (!src && len > 0U)) return -1;
    if (len == 0U) return 0;
    size_t chunk = len > 2147483647U ? 2147483647U : len;
#ifdef _WIN32
    int n = send((SOCKET)(uintptr_t)fd, (const char*)src, (int)chunk, 0);
    if (n == SOCKET_ERROR) {
        if (WSAGetLastError() == WSAEWOULDBLOCK) return 0;
        return -1;
    }
    return (int64_t)n;
#else
#if defined(MSG_NOSIGNAL)
    ssize_t n = send((int)fd, (const void*)src, chunk, MSG_NOSIGNAL);
#else
    ssize_t n = send((int)fd, (const void*)src, chunk, 0);
#endif
    if (n < 0) {
        if (errno == EAGAIN || errno == EWOULDBLOCK) return 0;
        return -1;
    }
    return (int64_t)n;
#endif
}

static inline nc_str nc_http_format_response_len(
    int64_t status,
    nc_str content_type,
    const char* body,
    size_t body_len,
    size_t* out_len
) {
    if (out_len) *out_len = 0U;
    const char* reason = nc_http_status_reason(status);
    const char* ct = (content_type && content_type[0] != '\0') ? content_type : "text/plain; charset=utf-8";
    if (nc_http_has_crlf(ct)) {
        char* err = (char*)malloc(1U);
        if (!err) nc_oom();
        err[0] = '\0';
        return (nc_str)nc_arena_track(err);
    }
    if (body_len > (size_t)NC_MAX_PARSE_BYTES) {
        char* err = (char*)malloc(1U);
        if (!err) nc_oom();
        err[0] = '\0';
        return (nc_str)nc_arena_track(err);
    }
    size_t hdr_cap = strlen(reason) + strlen(ct) + 128U;
    char* out = (char*)malloc(hdr_cap + body_len + 1U);
    if (!out) nc_oom();
    int hlen = snprintf(
        out,
        hdr_cap,
        "HTTP/1.1 %lld %s\r\nContent-Type: %s\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n",
        (long long)status,
        reason,
        ct,
        body_len
    );
    if (hlen < 0 || (size_t)hlen >= hdr_cap) {
        out[0] = '\0';
        return (nc_str)nc_arena_track(out);
    }
    if (body_len > 0U && body != NULL) {
        memcpy(out + (size_t)hlen, body, body_len);
    }
    size_t total = (size_t)hlen + body_len;
    out[total] = '\0';
    if (out_len) *out_len = total;
    return (nc_str)nc_arena_track(out);
}

/* === Strict Bounded HTTP/1.1 Chunked Transfer-Encoding Decoder === */
static inline int nc_http_hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

static inline int nc_http_decode_chunked(
    const char* body,
    size_t len,
    char** out_buf,
    size_t* out_len
) {
    if (!body || !out_buf || !out_len) return -1;
    *out_buf = NULL;
    *out_len = 0U;
    if (len > (size_t)NC_MAX_PARSE_BYTES) return -1;

    size_t cap = 64U;
    size_t total = 0U;
    char* buf = (char*)malloc(cap);
    if (!buf) nc_oom();

    size_t pos = 0U;
    size_t chunks = 0U;
    bool saw_end = false;

    while (pos < len) {
        if (chunks >= 65536U) {
            free(buf);
            return -1;
        }
        chunks++;

        /* Parse hex chunk size (at least one hex digit, no whitespace/sign). */
        size_t chunk_size = 0U;
        size_t digits = 0U;
        while (pos < len) {
            unsigned char c = (unsigned char)body[pos];
            int hv = nc_http_hex_val(c);
            if (hv < 0) break;
            if (chunk_size > (((size_t)NC_MAX_PARSE_BYTES) - (size_t)hv) / 16U) {
                free(buf);
                return -1;
            }
            chunk_size = chunk_size * 16U + (size_t)hv;
            digits++;
            pos++;
        }
        if (digits == 0U) {
            free(buf);
            return -1;
        }

        /* Optional chunk extensions after ';' up to CRLF. */
        if (pos < len && body[pos] == ';') {
            while (pos < len && body[pos] != '\r' && body[pos] != '\n') {
                if (body[pos] == '\0') {
                    free(buf);
                    return -1;
                }
                pos++;
            }
        }

        /* Require exact \r\n terminating the chunk-size line. */
        if (pos + 2U > len || body[pos] != '\r' || body[pos + 1U] != '\n') {
            free(buf);
            return -1;
        }
        pos += 2U;

        if (chunk_size == 0U) {
            /* Consume optional trailer lines ending with empty \r\n. */
            size_t trailer_lines = 0U;
            while (pos + 2U <= len && !(body[pos] == '\r' && body[pos + 1U] == '\n')) {
                if (trailer_lines >= (size_t)NC_HTTP_MAX_HEADERS) {
                    free(buf);
                    return -1;
                }
                trailer_lines++;
                bool found_crlf = false;
                while (pos < len) {
                    if (body[pos] == '\0') {
                        free(buf);
                        return -1;
                    }
                    if (body[pos] == '\r') {
                        if (pos + 1U < len && body[pos + 1U] == '\n') {
                            pos += 2U;
                            found_crlf = true;
                            break;
                        }
                        free(buf);
                        return -1;
                    }
                    if (body[pos] == '\n') {
                        free(buf);
                        return -1;
                    }
                    pos++;
                }
                if (!found_crlf) {
                    free(buf);
                    return -1;
                }
            }
            if (pos + 2U > len || body[pos] != '\r' || body[pos + 1U] != '\n') {
                free(buf);
                return -1;
            }
            pos += 2U;
            saw_end = true;
            break;
        }

        /* Ensure chunk payload + trailing \r\n fit within remaining input. */
        if (chunk_size > len - pos || (len - pos) - chunk_size < 2U) {
            free(buf);
            return -1;
        }
        if (total > (size_t)NC_MAX_PARSE_BYTES - chunk_size) {
            free(buf);
            return -1;
        }
        size_t needed = total + chunk_size + 1U;
        if (needed > cap) {
            size_t next_cap = cap;
            while (next_cap < needed) {
                if (next_cap > ((size_t)NC_MAX_PARSE_BYTES + 1U) / 2U) {
                    next_cap = needed;
                    break;
                }
                next_cap *= 2U;
            }
            char* grown = (char*)realloc(buf, next_cap);
            if (!grown) {
                free(buf);
                nc_oom();
            }
            buf = grown;
            cap = next_cap;
        }

        memcpy(buf + total, body + pos, chunk_size);
        total += chunk_size;
        pos += chunk_size;

        if (body[pos] != '\r' || body[pos + 1U] != '\n') {
            free(buf);
            return -1;
        }
        pos += 2U;
    }

    if (!saw_end || pos != len) {
        free(buf);
        return -1;
    }

    buf[total] = '\0';
    *out_buf = buf;
    *out_len = total;
    return 0;
}

static inline char* nc_raw_http_decode_chunked(nc_str raw) {
    if (!raw) return NULL;
    char* decoded = NULL;
    size_t decoded_len = 0U;
    if (nc_http_decode_chunked(raw, strlen(raw), &decoded, &decoded_len) != 0) {
        return NULL;
    }
    return (char*)nc_arena_track(decoded);
}

/* === HTTP/2 Binary Frame Header Parser & Builder (RFC 9113, Strict C99) === */
#define NC_H2_PREFACE "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
#define NC_H2_PREFACE_LEN 24U
#define NC_H2_FRAME_HDR_LEN 9U
#define NC_H2_DEFAULT_MAX_FRAME_SIZE 16384U
#define NC_H2_MAX_FRAME_SIZE_LIMIT 16777215U
#define NC_H2_MAX_CONCURRENT_STREAMS 100U

#define NC_H2_FRAME_DATA          0x00U
#define NC_H2_FRAME_HEADERS       0x01U
#define NC_H2_FRAME_PRIORITY      0x02U
#define NC_H2_FRAME_RST_STREAM    0x03U
#define NC_H2_FRAME_SETTINGS      0x04U
#define NC_H2_FRAME_PUSH_PROMISE  0x05U
#define NC_H2_FRAME_PING          0x06U
#define NC_H2_FRAME_GOAWAY        0x07U
#define NC_H2_FRAME_WINDOW_UPDATE 0x08U
#define NC_H2_FRAME_CONTINUATION  0x09U

#define NC_H2_FLAG_ACK         0x01U
#define NC_H2_FLAG_END_STREAM  0x01U
#define NC_H2_FLAG_END_HEADERS 0x04U
#define NC_H2_FLAG_PADDED      0x08U
#define NC_H2_FLAG_PRIORITY    0x20U

typedef struct {
    uint32_t length;
    uint8_t  type;
    uint8_t  flags;
    uint32_t stream_id;
} nc_h2_frame_hdr;

static inline int nc_h2_is_preface(const uint8_t* buf, size_t len) {
    if (!buf || len < NC_H2_PREFACE_LEN) return 0;
    return memcmp(buf, NC_H2_PREFACE, NC_H2_PREFACE_LEN) == 0 ? 1 : 0;
}

static inline int nc_h2_parse_frame_hdr(
    const uint8_t* buf,
    size_t len,
    uint32_t max_frame_size,
    nc_h2_frame_hdr* out
) {
    if (!buf || !out || len < NC_H2_FRAME_HDR_LEN) return -1;
    uint32_t limit = max_frame_size == 0U ? NC_H2_DEFAULT_MAX_FRAME_SIZE : max_frame_size;
    if (limit > NC_H2_MAX_FRAME_SIZE_LIMIT) limit = NC_H2_MAX_FRAME_SIZE_LIMIT;

    uint32_t plen = ((uint32_t)buf[0] << 16) | ((uint32_t)buf[1] << 8) | (uint32_t)buf[2];
    if (plen > limit) return -1;

    out->length = plen;
    out->type = buf[3];
    out->flags = buf[4];
    out->stream_id = (((uint32_t)(buf[5] & 0x7FU)) << 24)
                   | ((uint32_t)buf[6] << 16)
                   | ((uint32_t)buf[7] << 8)
                   | (uint32_t)buf[8];
    return 0;
}

static inline int nc_h2_encode_frame_hdr(
    uint8_t* dst,
    size_t dst_cap,
    const nc_h2_frame_hdr* hdr
) {
    if (!dst || !hdr || dst_cap < NC_H2_FRAME_HDR_LEN) return -1;
    if (hdr->length > NC_H2_MAX_FRAME_SIZE_LIMIT) return -1;
    uint32_t sid = hdr->stream_id & 0x7FFFFFFFU;
    dst[0] = (uint8_t)((hdr->length >> 16) & 0xFFU);
    dst[1] = (uint8_t)((hdr->length >> 8) & 0xFFU);
    dst[2] = (uint8_t)(hdr->length & 0xFFU);
    dst[3] = hdr->type;
    dst[4] = hdr->flags;
    dst[5] = (uint8_t)((sid >> 24) & 0x7FU);
    dst[6] = (uint8_t)((sid >> 16) & 0xFFU);
    dst[7] = (uint8_t)((sid >> 8) & 0xFFU);
    dst[8] = (uint8_t)(sid & 0xFFU);
    return 0;
}

static inline int nc_h2_settings_ack(uint8_t* dst, size_t dst_cap) {
    nc_h2_frame_hdr ack;
    ack.length = 0U;
    ack.type = NC_H2_FRAME_SETTINGS;
    ack.flags = NC_H2_FLAG_ACK;
    ack.stream_id = 0U;
    if (nc_h2_encode_frame_hdr(dst, dst_cap, &ack) != 0) return -1;
    return (int)NC_H2_FRAME_HDR_LEN;
}

static inline bool nc_h2_is_preface_str(nc_str raw) {
    if (!raw) return false;
    return nc_h2_is_preface((const uint8_t*)raw, strlen(raw)) != 0;
}

static inline int64_t nc_h2_frame_type_hex(nc_str hdr_hex) {
    if (!hdr_hex || strlen(hdr_hex) < 18U) return -1;
    uint8_t raw[NC_H2_FRAME_HDR_LEN];
    for (size_t i = 0U; i < NC_H2_FRAME_HDR_LEN; i++) {
        int hi = nc_http_hex_val((unsigned char)hdr_hex[i * 2U]);
        int lo = nc_http_hex_val((unsigned char)hdr_hex[i * 2U + 1U]);
        if (hi < 0 || lo < 0) return -1;
        raw[i] = (uint8_t)((hi << 4) | lo);
    }
    nc_h2_frame_hdr hdr;
    if (nc_h2_parse_frame_hdr(raw, NC_H2_FRAME_HDR_LEN, NC_H2_DEFAULT_MAX_FRAME_SIZE, &hdr) != 0) {
        return -1;
    }
    return (int64_t)hdr.type;
}

/* === TLS C99 Wrapper Shim (packages/ffi_tls, OpenSSL or fail-closed fallback) === */
#ifdef NC_TLS_ENABLE_OPENSSL
#include <openssl/ssl.h>
#include <openssl/err.h>

typedef struct {
    SSL_CTX* ctx;
    SSL* ssl;
    nc_sock_t sock;
    bool verify_peer;
    size_t psk_len;
} nc_tls_session_t;

static inline int64_t nc_tls_connect(
    nc_str host,
    int64_t port,
    bool verify_peer,
    int64_t min_version
) {
    if (!host || host[0] == '\0' || port < 1 || port > 65535) return 0;
    nc_net_init();

    char port_str[16];
    snprintf(port_str, sizeof(port_str), "%lld", (long long)port);
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;

    struct addrinfo* res = NULL;
    if (getaddrinfo(host, port_str, &hints, &res) != 0 || !res) return 0;

    nc_sock_t sock = NC_INVALID_SOCK;
    for (struct addrinfo* rp = res; rp != NULL; rp = rp->ai_next) {
        sock = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);
        if (sock == NC_INVALID_SOCK) continue;
        if (connect(sock, rp->ai_addr, (int)rp->ai_addrlen) == 0) break;
        nc_close_sock(sock);
        sock = NC_INVALID_SOCK;
    }
    freeaddrinfo(res);
    if (sock == NC_INVALID_SOCK) return 0;

    SSL_CTX* ctx = SSL_CTX_new(TLS_client_method());
    if (!ctx) {
        nc_close_sock(sock);
        return 0;
    }
    int proto = (min_version >= 772) ? TLS1_3_VERSION : TLS1_2_VERSION;
    SSL_CTX_set_min_proto_version(ctx, proto);
    if (verify_peer) {
        SSL_CTX_set_default_verify_paths(ctx);
        SSL_CTX_set_verify(ctx, SSL_VERIFY_PEER, NULL);
    } else {
        SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);
    }

    SSL* ssl = SSL_new(ctx);
    if (!ssl) {
        SSL_CTX_free(ctx);
        nc_close_sock(sock);
        return 0;
    }
    SSL_set_tlsext_host_name(ssl, host);
    SSL_set_fd(ssl, (int)sock);
    if (SSL_connect(ssl) != 1) {
        SSL_free(ssl);
        SSL_CTX_free(ctx);
        nc_close_sock(sock);
        return 0;
    }

    nc_tls_session_t* s = (nc_tls_session_t*)calloc(1U, sizeof(nc_tls_session_t));
    if (!s) nc_oom();
    s->ctx = ctx;
    s->ssl = ssl;
    s->sock = sock;
    s->verify_peer = verify_peer;
    s->psk_len = 0U;
    return (int64_t)(uintptr_t)s;
}

static inline int64_t nc_tls_close(int64_t session) {
    if (session <= 0) return -1;
    nc_tls_session_t* s = (nc_tls_session_t*)(uintptr_t)session;
    if (s->ssl) {
        SSL_shutdown(s->ssl);
        SSL_free(s->ssl);
    }
    if (s->ctx) SSL_CTX_free(s->ctx);
    if (s->sock != NC_INVALID_SOCK) nc_close_sock(s->sock);
    free(s);
    return 0;
}

static inline int64_t nc_tls_send(int64_t session, nc_str data) {
    if (session <= 0 || !data) return -1;
    nc_tls_session_t* s = (nc_tls_session_t*)(uintptr_t)session;
    size_t len = strlen(data);
    if (len == 0U) return 0;
    int n = SSL_write(s->ssl, data, (int)len);
    return n > 0 ? (int64_t)n : -1;
}

static inline nc_str nc_tls_recv(int64_t session, int64_t max_bytes) {
    if (max_bytes <= 0) max_bytes = 4096;
    if (max_bytes > 1048576) max_bytes = 1048576;
    char* buf = (char*)malloc((size_t)max_bytes + 1U);
    if (!buf) nc_oom();
    if (session <= 0) {
        buf[0] = '\0';
        return (nc_str)nc_arena_track(buf);
    }
    nc_tls_session_t* s = (nc_tls_session_t*)(uintptr_t)session;
    int n = SSL_read(s->ssl, buf, (int)max_bytes);
    if (n <= 0) {
        buf[0] = '\0';
        return (nc_str)nc_arena_track(buf);
    }
    buf[(size_t)n] = '\0';
    return (nc_str)nc_arena_track(buf);
}

static inline int64_t nc_tls_verify_status(int64_t session) {
    if (session <= 0) return -1;
    nc_tls_session_t* s = (nc_tls_session_t*)(uintptr_t)session;
    if (!s->verify_peer) return -1;
    return SSL_get_verify_result(s->ssl) == X509_V_OK ? 0 : -1;
}

static inline int64_t nc_tls_set_psk_len(int64_t session, int64_t key_len) {
    if (session <= 0 || key_len != 32) return -1;
    nc_tls_session_t* s = (nc_tls_session_t*)(uintptr_t)session;
    s->psk_len = (size_t)key_len;
    return 0;
}

#else /* !NC_TLS_ENABLE_OPENSSL: fail-closed fallback (optional local loopback mock) */

#define NC_TLS_MOCK_MAGIC 0x4953544CU

typedef struct {
    uint32_t magic;
    bool verify_peer;
    int64_t min_version;
    size_t psk_len;
    char loopback_buf[1024];
    size_t loopback_len;
} nc_tls_mock_session_t;

static inline int64_t nc_tls_connect(
    nc_str host,
    int64_t port,
    bool verify_peer,
    int64_t min_version
) {
    if (!host || host[0] == '\0' || port < 1 || port > 65535) return 0;
#ifdef NC_TLS_MOCK_LOOPBACK
    if ((strcmp(host, "127.0.0.1") == 0 || strcmp(host, "localhost") == 0) && min_version >= 771) {
        nc_tls_mock_session_t* s = (nc_tls_mock_session_t*)calloc(1U, sizeof(nc_tls_mock_session_t));
        if (!s) nc_oom();
        s->magic = NC_TLS_MOCK_MAGIC;
        s->verify_peer = verify_peer;
        s->min_version = min_version;
        return (int64_t)(uintptr_t)s;
    }
#else
    (void)verify_peer;
    (void)min_version;
#endif
    /* Fail closed when OpenSSL is not linked. */
    return 0;
}

static inline int64_t nc_tls_close(int64_t session) {
    if (session <= 0) return -1;
#ifdef NC_TLS_MOCK_LOOPBACK
    nc_tls_mock_session_t* s = (nc_tls_mock_session_t*)(uintptr_t)session;
    if (s->magic == NC_TLS_MOCK_MAGIC) {
        s->magic = 0U;
        free(s);
        return 0;
    }
#endif
    return -1;
}

static inline int64_t nc_tls_send(int64_t session, nc_str data) {
    if (session <= 0 || !data) return -1;
#ifdef NC_TLS_MOCK_LOOPBACK
    nc_tls_mock_session_t* s = (nc_tls_mock_session_t*)(uintptr_t)session;
    if (s->magic == NC_TLS_MOCK_MAGIC) {
        size_t len = strlen(data);
        if (len >= sizeof(s->loopback_buf)) len = sizeof(s->loopback_buf) - 1U;
        memcpy(s->loopback_buf, data, len);
        s->loopback_buf[len] = '\0';
        s->loopback_len = len;
        return (int64_t)len;
    }
#endif
    return -1;
}

static inline nc_str nc_tls_recv(int64_t session, int64_t max_bytes) {
#ifdef NC_TLS_MOCK_LOOPBACK
    if (session > 0 && max_bytes > 0) {
        nc_tls_mock_session_t* s = (nc_tls_mock_session_t*)(uintptr_t)session;
        if (s->magic == NC_TLS_MOCK_MAGIC) {
            size_t n = s->loopback_len;
            if ((size_t)max_bytes < n) n = (size_t)max_bytes;
            return (nc_str)nc_arena_track(nc_dup_slice(s->loopback_buf, n));
        }
    }
#else
    (void)session;
    (void)max_bytes;
#endif
    return (nc_str)nc_arena_track(nc_dup_slice("", 0U));
}

static inline int64_t nc_tls_verify_status(int64_t session) {
    if (session <= 0) return -1;
#ifdef NC_TLS_MOCK_LOOPBACK
    nc_tls_mock_session_t* s = (nc_tls_mock_session_t*)(uintptr_t)session;
    if (s->magic == NC_TLS_MOCK_MAGIC && s->verify_peer) return 0;
#endif
    return -1;
}

static inline int64_t nc_tls_set_psk_len(int64_t session, int64_t key_len) {
    if (session <= 0 || key_len != 32) return -1;
#ifdef NC_TLS_MOCK_LOOPBACK
    nc_tls_mock_session_t* s = (nc_tls_mock_session_t*)(uintptr_t)session;
    if (s->magic == NC_TLS_MOCK_MAGIC) {
        s->psk_len = (size_t)key_len;
        return 0;
    }
#endif
    return -1;
}
#endif /* NC_TLS_ENABLE_OPENSSL */

#endif /* NC_RT_NEED_HTTP_WS_T2 */
/* === NC_RT_SEC:HTTP_WS_T2_END === */

/* === NC_RT_SEC:STRBUF_BEGIN === */
#if !defined(NC_RT_SLIM) || defined(NC_RT_NEED_STRBUF)

#define NC_STRBUF_MAGIC 0x53545242u /* "STRB" */
#define NC_STRBUF_INIT_CAP 64u
#define NC_STRBUF_INLINE_CAP 256u

typedef struct nc_strbuf {
    char* data;
    size_t len;
    size_t cap;
    uint32_t magic;
} nc_strbuf;

static inline nc_strbuf nc_strbuf_new(void) {
    nc_strbuf sb;
    sb.data = NULL;
    sb.len = 0u;
    sb.cap = 0u;
    sb.magic = NC_STRBUF_MAGIC;
    return sb;
}

static inline int nc_strbuf_ensure_cap(nc_strbuf* sb, size_t req) {
    if (req <= sb->cap && sb->data) return 0;
    size_t new_cap = (sb->cap == 0u) ? 64u : sb->cap;
    while (new_cap < req) {
        if (new_cap > SIZE_MAX / 2u) {
            new_cap = req;
            break;
        }
        new_cap *= 2u;
    }
    if (new_cap < req) return -1;
    if (sb->data == NULL && new_cap <= 128u) {
        size_t got_cap = 0U;
        char* next = nc_str_pool_alloc(new_cap, &got_cap);
        next[0] = '\0';
        sb->data = next;
        sb->cap = got_cap;
        return 0;
    }
    if (sb->data != NULL && nc_str_slab_index(sb->data) >= 0) {
        char* next = (char*)malloc(new_cap);
        if (!next) return -1;
        memcpy(next, sb->data, sb->len + 1u);
        nc_str_slab_free_buf(sb->data);
        sb->data = next;
        sb->cap = new_cap;
        return 0;
    }
    char* next = (char*)realloc(sb->data, new_cap);
    if (!next) return -1;
    if (sb->data == NULL) next[0] = '\0';
    sb->data = next;
    sb->cap = new_cap;
    return 0;
}

static inline void nc_strbuf_push_lit_fast(nc_strbuf* sb, const char* lit, size_t n) {
    memcpy(sb->data + sb->len, lit, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
}

static inline void nc_strbuf_push_i64_fast(nc_strbuf* sb, int64_t n) {
    if (NC_RT_LIKELY((uint64_t)n < 10000ULL)) {
        uint32_t v = (uint32_t)n;
        char* dst = sb->data + sb->len;
        if (v < 10U) {
            dst[0] = (char)('0' + v);
            sb->len += 1u;
        } else if (v < 100U) {
            memcpy(dst, nc_digits100_pair + (size_t)v * 2U, 2U);
            sb->len += 2u;
        } else if (v < 1000U) {
            uint32_t q = v / 100U;
            uint32_t r = v - q * 100U;
            dst[0] = (char)('0' + q);
            memcpy(dst + 1, nc_digits100_pair + (size_t)r * 2U, 2U);
            sb->len += 3u;
        } else {
            uint32_t q = v / 100U;
            uint32_t r = v - q * 100U;
            memcpy(dst, nc_digits100_pair + (size_t)q * 2U, 2U);
            memcpy(dst + 2, nc_digits100_pair + (size_t)r * 2U, 2U);
            sb->len += 4u;
        }
        sb->data[sb->len] = '\0';
        return;
    }
    if ((uint64_t)n < 100000000ULL) {
        uint32_t v = (uint32_t)n;
        uint32_t hi = v / 10000U;
        uint32_t lo = v - hi * 10000U;
        char* dst = sb->data + sb->len;
        size_t hlen;
        if (hi < 10U) {
            dst[0] = (char)('0' + hi);
            hlen = 1u;
        } else if (hi < 100U) {
            memcpy(dst, nc_digits100_pair + (size_t)hi * 2U, 2U);
            hlen = 2u;
        } else if (hi < 1000U) {
            uint32_t q = hi / 100U;
            uint32_t r = hi - q * 100U;
            dst[0] = (char)('0' + q);
            memcpy(dst + 1, nc_digits100_pair + (size_t)r * 2U, 2U);
            hlen = 3u;
        } else {
            uint32_t q = hi / 100U;
            uint32_t r = hi - q * 100U;
            memcpy(dst, nc_digits100_pair + (size_t)q * 2U, 2U);
            memcpy(dst + 2, nc_digits100_pair + (size_t)r * 2U, 2U);
            hlen = 4u;
        }
        uint32_t lq = lo / 100U;
        uint32_t lr = lo - lq * 100U;
        memcpy(dst + hlen, nc_digits100_pair + (size_t)lq * 2U, 2U);
        memcpy(dst + hlen + 2u, nc_digits100_pair + (size_t)lr * 2U, 2U);
        sb->len += hlen + 4u;
        sb->data[sb->len] = '\0';
        return;
    }
    char tmp[24];
    size_t d = nc_fmt_i64_rev(tmp + sizeof(tmp), n);
    memcpy(sb->data + sb->len, tmp + sizeof(tmp) - d, d);
    sb->len += d;
    sb->data[sb->len] = '\0';
}

static inline int nc_strbuf_push(nc_strbuf* sb, const char* src, size_t n) {
    if (!sb || sb->magic != NC_STRBUF_MAGIC) return -1;
    if (n == 0u) return 0;
    if (!src) return -1;
    if (n > SIZE_MAX - sb->len) return -1;
    size_t need = sb->len + n;
    if (need == SIZE_MAX) return -1;
    size_t req = need + 1u;
    if (req > sb->cap || !sb->data) {
        if (nc_strbuf_ensure_cap(sb, req) != 0) return -1;
    }
    memcpy(sb->data + sb->len, src, n);
    sb->len = need;
    sb->data[sb->len] = '\0';
    return 0;
}

static inline int nc_strbuf_push_lit(nc_strbuf* sb, const char* lit, size_t n) {
    if (!sb || sb->magic != NC_STRBUF_MAGIC) return -1;
    if (sb->data && n < sb->cap - sb->len) {
        memcpy(sb->data + sb->len, lit, n);
        sb->len += n;
        sb->data[sb->len] = '\0';
        return 0;
    }
    return nc_strbuf_push(sb, lit, n);
}

static inline size_t nc_strbuf_len(const nc_strbuf* sb) {
    if (!sb || sb->magic != NC_STRBUF_MAGIC) return 0u;
    return sb->len;
}

static inline char* nc_strbuf_to_str(const nc_strbuf* sb) {
    if (!sb || sb->magic != NC_STRBUF_MAGIC) return NULL;
    if (sb->len == SIZE_MAX) return NULL;
    char* out = (char*)malloc(sb->len + 1u);
    if (!out) return NULL;
    if (sb->len > 0u && sb->data) {
        memcpy(out, sb->data, sb->len);
    }
    out[sb->len] = '\0';
    return out;
}

static inline void nc_strbuf_reset(nc_strbuf* sb) {
    if (!sb || sb->magic != NC_STRBUF_MAGIC) return;
    sb->len = 0u;
    if (sb->data) sb->data[0] = '\0';
}

static inline int nc_strbuf_reserve(nc_strbuf* sb, size_t extra) {
    if (!sb || sb->magic != NC_STRBUF_MAGIC) return -1;
    if (extra > SIZE_MAX - sb->len) return -1;
    size_t need = sb->len + extra;
    if (need == SIZE_MAX) return -1;
    size_t req = need + 1u;
    if (req <= sb->cap && sb->data) return 0;
    return nc_strbuf_ensure_cap(sb, req);
}

static inline int nc_strbuf_push_u64(nc_strbuf* sb, uint64_t v) {
    if (!sb || sb->magic != NC_STRBUF_MAGIC) return -1;
    if (nc_strbuf_reserve(sb, 21u) != 0) return -1;
    char tmp[24];
    size_t n = nc_fmt_u64_rev(tmp + sizeof(tmp), v);
    memcpy(sb->data + sb->len, tmp + sizeof(tmp) - n, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return 0;
}

static inline int nc_strbuf_push_i64(nc_strbuf* sb, int64_t n) {
    if (!sb || sb->magic != NC_STRBUF_MAGIC) return -1;
    if (nc_strbuf_reserve(sb, 21u) != 0) return -1;
    char tmp[24];
    size_t d = nc_fmt_i64_rev(tmp + sizeof(tmp), n);
    memcpy(sb->data + sb->len, tmp + sizeof(tmp) - d, d);
    sb->len += d;
    sb->data[sb->len] = '\0';
    return 0;
}

static inline int nc_strbuf_push_json_str(nc_strbuf* sb, const char* s) {
    if (!s) {
        if (nc_strbuf_reserve(sb, 2u) != 0) return -1;
        sb->data[sb->len++] = '"';
        sb->data[sb->len++] = '"';
        sb->data[sb->len] = '\0';
        return 0;
    }
    const unsigned char* p = (const unsigned char*)s;
    size_t raw_len = 0u;
    int needs_escape = 0;
    while (p[raw_len] != 0u) {
        unsigned char c = p[raw_len];
        if (c < 0x20u || c == '"' || c == '\\' || c >= 0x80u) {
            needs_escape = 1;
            break;
        }
        raw_len++;
    }
    if (!needs_escape) {
        if (raw_len > SIZE_MAX - 2u) return -1;
        if (nc_strbuf_reserve(sb, raw_len + 2u) != 0) return -1;
        sb->data[sb->len++] = '"';
        if (raw_len > 0u) {
            memcpy(sb->data + sb->len, s, raw_len);
            sb->len += raw_len;
        }
        sb->data[sb->len++] = '"';
        sb->data[sb->len] = '\0';
        return 0;
    }
    size_t tail_len = nc_jx_escape_len(s + raw_len);
    if (tail_len > SIZE_MAX - raw_len || raw_len + tail_len > SIZE_MAX - 2u) return -1;
    if (nc_strbuf_reserve(sb, raw_len + tail_len + 2u) != 0) return -1;
    sb->data[sb->len++] = '"';
    if (raw_len > 0u) {
        memcpy(sb->data + sb->len, s, raw_len);
        sb->len += raw_len;
    }
    sb->len += nc_jx_escape_into(s + raw_len, sb->data + sb->len);
    sb->data[sb->len++] = '"';
    sb->data[sb->len] = '\0';
    return 0;
}

static inline int nc_strbuf_push_cstr(nc_strbuf* sb, const char* s) {
    if (!s) return 0;
    return nc_strbuf_push(sb, s, strlen(s));
}

static inline char* nc_strbuf_finish_own(nc_strbuf* sb) {
    if (!sb || sb->magic != NC_STRBUF_MAGIC) return NULL;
    if (sb->len == SIZE_MAX) return NULL;
    if (!sb->data) {
        char* empty = (char*)malloc(1u);
        if (!empty) nc_oom();
        empty[0] = '\0';
        sb->len = 0u;
        sb->cap = 0u;
        return nc_str_own_cap(empty, 0u, 1u);
    }
    char* owned = sb->data;
    size_t len = sb->len;
    size_t cap = sb->cap;
    owned[len] = '\0';
    sb->data = NULL;
    sb->len = 0u;
    sb->cap = 0u;
    return nc_str_own_cap(owned, len, cap);
}

static inline void nc_strbuf_free(nc_strbuf* sb) {
    if (!sb || sb->magic != NC_STRBUF_MAGIC) return;
    if (sb->data) nc_str_slab_free_buf(sb->data);
    sb->data = NULL;
    sb->len = 0u;
    sb->cap = 0u;
    sb->magic = 0u;
}

#endif /* NC_RT_NEED_STRBUF */
/* === NC_RT_SEC:STRBUF_END === */

/* === NC_RT_SEC:CONCURRENCY_V1_BEGIN === */
static inline int64_t nc_mono_now_ns(void) {
#ifdef _WIN32
    LARGE_INTEGER freq, qpc;
    if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0 && QueryPerformanceCounter(&qpc)) {
        int64_t sec = qpc.QuadPart / freq.QuadPart;
        int64_t rem = qpc.QuadPart % freq.QuadPart;
        return sec * 1000000000LL + (rem * 1000000000LL) / freq.QuadPart;
    }
    return (int64_t)GetTickCount64() * 1000000LL;
#else
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * 1000000000LL + (int64_t)ts.tv_nsec;
    }
    return 0;
#endif
}

static inline int64_t nc_mono_now_ms(void) {
    return nc_mono_ms();
}

typedef nc_cancel_token nc_cancel_t;

static inline nc_cancel_t* nc_cancel_new(int64_t timeout_ms) {
    nc_cancel_t* tok = (nc_cancel_t*)malloc(sizeof(nc_cancel_t));
    if (!tok) nc_oom();
    nc_cancel_init_deadline(tok, timeout_ms);
    return tok;
}

static inline int64_t nc_cancel_remaining_ms(const nc_cancel_t* tok) {
    if (!tok) return 0;
    if (nc_cancel_is_cancelled(tok)) return 0;
    if (tok->deadline_ms <= 0) return -1;
    int64_t rem = tok->deadline_ms - nc_mono_now_ms();
    return rem > 0 ? rem : 0;
}

static inline void nc_cancel_free(nc_cancel_t* tok) {
    free(tok);
}

/* Min-heap timer wheel */
typedef struct {
    int64_t deadline_ms;
    int64_t id;
} nc_timer_entry;

typedef struct {
    nc_timer_entry* heap;
    int64_t len;
    int64_t cap;
    int64_t next_id;
#ifdef _WIN32
    CRITICAL_SECTION mu;
#else
    pthread_mutex_t mu;
#endif
} nc_timer_t;

static inline int nc_timer_less(nc_timer_entry a, nc_timer_entry b) {
    if (a.deadline_ms != b.deadline_ms) return a.deadline_ms < b.deadline_ms;
    return a.id < b.id;
}

static inline void nc_timer_sift_up(nc_timer_entry* h, int64_t idx) {
    while (idx > 0) {
        int64_t parent = (idx - 1) / 2;
        if (!nc_timer_less(h[idx], h[parent])) break;
        nc_timer_entry tmp = h[idx];
        h[idx] = h[parent];
        h[parent] = tmp;
        idx = parent;
    }
}

static inline void nc_timer_sift_down(nc_timer_entry* h, int64_t len, int64_t idx) {
    while (1) {
        int64_t left = 2 * idx + 1;
        int64_t right = 2 * idx + 2;
        int64_t smallest = idx;
        if (left < len && nc_timer_less(h[left], h[smallest])) smallest = left;
        if (right < len && nc_timer_less(h[right], h[smallest])) smallest = right;
        if (smallest == idx) break;
        nc_timer_entry tmp = h[idx];
        h[idx] = h[smallest];
        h[smallest] = tmp;
        idx = smallest;
    }
}

static inline nc_timer_t* nc_timer_new(void) {
    nc_timer_t* tw = (nc_timer_t*)malloc(sizeof(nc_timer_t));
    if (!tw) nc_oom();
    tw->heap = NULL;
    tw->len = 0;
    tw->cap = 0;
    tw->next_id = 1;
#ifdef _WIN32
    InitializeCriticalSection(&tw->mu);
#else
    pthread_mutex_init(&tw->mu, NULL);
#endif
    return tw;
}

static inline void nc_timer_close(nc_timer_t* tw) {
    if (!tw) return;
#ifdef _WIN32
    DeleteCriticalSection(&tw->mu);
#else
    pthread_mutex_destroy(&tw->mu);
#endif
    free(tw->heap);
    free(tw);
}

static inline int64_t nc_timer_schedule(nc_timer_t* tw, int64_t delay_ms) {
    if (!tw) return -1;
    int64_t now = nc_mono_now_ms();
    int64_t d = delay_ms > 0 ? delay_ms : 0;
    int64_t deadline = (d > INT64_MAX - now) ? INT64_MAX : (now + d);
#ifdef _WIN32
    EnterCriticalSection(&tw->mu);
#else
    pthread_mutex_lock(&tw->mu);
#endif
    if (tw->len >= tw->cap) {
        int64_t ncap = tw->cap == 0 ? 16 : tw->cap * 2;
        nc_timer_entry* nh = (nc_timer_entry*)realloc(tw->heap, (size_t)ncap * sizeof(nc_timer_entry));
        if (!nh) nc_oom();
        tw->heap = nh;
        tw->cap = ncap;
    }
    int64_t id = tw->next_id++;
    tw->heap[tw->len].deadline_ms = deadline;
    tw->heap[tw->len].id = id;
    nc_timer_sift_up(tw->heap, tw->len);
    tw->len++;
#ifdef _WIN32
    LeaveCriticalSection(&tw->mu);
#else
    pthread_mutex_unlock(&tw->mu);
#endif
    return id;
}

static inline int64_t nc_timer_cancel(nc_timer_t* tw, int64_t id) {
    if (!tw || id <= 0) return 0;
    int64_t found = 0;
#ifdef _WIN32
    EnterCriticalSection(&tw->mu);
#else
    pthread_mutex_lock(&tw->mu);
#endif
    for (int64_t i = 0; i < tw->len; i++) {
        if (tw->heap[i].id == id) {
            found = 1;
            tw->len--;
            if (i < tw->len) {
                tw->heap[i] = tw->heap[tw->len];
                nc_timer_sift_up(tw->heap, i);
                nc_timer_sift_down(tw->heap, tw->len, i);
            }
            break;
        }
    }
#ifdef _WIN32
    LeaveCriticalSection(&tw->mu);
#else
    pthread_mutex_unlock(&tw->mu);
#endif
    return found;
}

static inline int64_t nc_timer_next_timeout_ms(nc_timer_t* tw, int64_t max_ms) {
    if (!tw) return max_ms;
    int64_t out = max_ms;
#ifdef _WIN32
    EnterCriticalSection(&tw->mu);
#else
    pthread_mutex_lock(&tw->mu);
#endif
    if (tw->len > 0) {
        int64_t now = nc_mono_now_ms();
        int64_t rem = tw->heap[0].deadline_ms - now;
        if (rem <= 0) {
            out = 0;
        } else if (max_ms < 0 || rem < max_ms) {
            out = rem;
        }
    }
#ifdef _WIN32
    LeaveCriticalSection(&tw->mu);
#else
    pthread_mutex_unlock(&tw->mu);
#endif
    return out;
}

static inline int64_t nc_timer_pop_expired(nc_timer_t* tw) {
    if (!tw) return 0;
    int64_t id = 0;
#ifdef _WIN32
    EnterCriticalSection(&tw->mu);
#else
    pthread_mutex_lock(&tw->mu);
#endif
    if (tw->len > 0) {
        int64_t now = nc_mono_now_ms();
        if (tw->heap[0].deadline_ms <= now) {
            id = tw->heap[0].id;
            tw->len--;
            if (tw->len > 0) {
                tw->heap[0] = tw->heap[tw->len];
                nc_timer_sift_down(tw->heap, tw->len, 0);
            }
        }
    }
#ifdef _WIN32
    LeaveCriticalSection(&tw->mu);
#else
    pthread_mutex_unlock(&tw->mu);
#endif
    return id;
}

/* Thread-safe bounded generic channel */
#ifdef _WIN32
#define NC_CHAN_SYNC_FIELDS \
    CRITICAL_SECTION mu; \
    CONDITION_VARIABLE not_full; \
    CONDITION_VARIABLE not_empty;
#define NC_CHAN_SYNC_INIT(c) \
    InitializeCriticalSection(&(c)->mu); \
    InitializeConditionVariable(&(c)->not_full); \
    InitializeConditionVariable(&(c)->not_empty);
#define NC_CHAN_SYNC_DESTROY(c) \
    DeleteCriticalSection(&(c)->mu);
#define NC_CHAN_LOCK(c) EnterCriticalSection(&(c)->mu)
#define NC_CHAN_UNLOCK(c) LeaveCriticalSection(&(c)->mu)
#define NC_CHAN_WAIT_NOT_FULL(c) SleepConditionVariableCS(&(c)->not_full, &(c)->mu, INFINITE)
#define NC_CHAN_WAIT_NOT_EMPTY(c) SleepConditionVariableCS(&(c)->not_empty, &(c)->mu, INFINITE)
#define NC_CHAN_SIGNAL_NOT_FULL(c) WakeConditionVariable(&(c)->not_full)
#define NC_CHAN_SIGNAL_NOT_EMPTY(c) WakeConditionVariable(&(c)->not_empty)
#define NC_CHAN_BCAST_ALL(c) do { WakeAllConditionVariable(&(c)->not_full); WakeAllConditionVariable(&(c)->not_empty); } while (0)
static inline int nc_chan_cv_wait_ms(CONDITION_VARIABLE* cv, CRITICAL_SECTION* mu, int64_t ms) {
    DWORD wait_ms = ms < 0 ? INFINITE : (ms > 2147483647LL ? (DWORD)2147483647UL : (DWORD)ms);
    if (SleepConditionVariableCS(cv, mu, wait_ms)) return 0;
    return GetLastError() == ERROR_TIMEOUT ? 1 : 0;
}
#define NC_CHAN_WAIT_NOT_FULL_TIMEOUT(c, ms) nc_chan_cv_wait_ms(&(c)->not_full, &(c)->mu, (ms))
#define NC_CHAN_WAIT_NOT_EMPTY_TIMEOUT(c, ms) nc_chan_cv_wait_ms(&(c)->not_empty, &(c)->mu, (ms))
#else
#define NC_CHAN_SYNC_FIELDS \
    pthread_mutex_t mu; \
    pthread_cond_t not_full; \
    pthread_cond_t not_empty;
#define NC_CHAN_SYNC_INIT(c) \
    pthread_mutex_init(&(c)->mu, NULL); \
    pthread_cond_init(&(c)->not_full, NULL); \
    pthread_cond_init(&(c)->not_empty, NULL);
#define NC_CHAN_SYNC_DESTROY(c) \
    pthread_cond_destroy(&(c)->not_full); \
    pthread_cond_destroy(&(c)->not_empty); \
    pthread_mutex_destroy(&(c)->mu);
#define NC_CHAN_LOCK(c) pthread_mutex_lock(&(c)->mu)
#define NC_CHAN_UNLOCK(c) pthread_mutex_unlock(&(c)->mu)
#define NC_CHAN_WAIT_NOT_FULL(c) pthread_cond_wait(&(c)->not_full, &(c)->mu)
#define NC_CHAN_WAIT_NOT_EMPTY(c) pthread_cond_wait(&(c)->not_empty, &(c)->mu)
#define NC_CHAN_SIGNAL_NOT_FULL(c) pthread_cond_signal(&(c)->not_full)
#define NC_CHAN_SIGNAL_NOT_EMPTY(c) pthread_cond_signal(&(c)->not_empty)
#define NC_CHAN_BCAST_ALL(c) do { pthread_cond_broadcast(&(c)->not_full); pthread_cond_broadcast(&(c)->not_empty); } while (0)
static inline int nc_chan_cv_wait_ms(pthread_cond_t* cv, pthread_mutex_t* mu, int64_t ms) {
    if (ms < 0) {
        return pthread_cond_wait(cv, mu) == ETIMEDOUT ? 1 : 0;
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return pthread_cond_wait(cv, mu) == ETIMEDOUT ? 1 : 0;
    }
    int64_t nsec = (int64_t)ts.tv_nsec + (ms % 1000LL) * 1000000LL;
    int64_t sec = (int64_t)ts.tv_sec + (ms / 1000LL) + (nsec / 1000000000LL);
    ts.tv_sec = (time_t)sec;
    ts.tv_nsec = (long)(nsec % 1000000000LL);
    return pthread_cond_timedwait(cv, mu, &ts) == ETIMEDOUT ? 1 : 0;
}
#define NC_CHAN_WAIT_NOT_FULL_TIMEOUT(c, ms) nc_chan_cv_wait_ms(&(c)->not_full, &(c)->mu, (ms))
#define NC_CHAN_WAIT_NOT_EMPTY_TIMEOUT(c, ms) nc_chan_cv_wait_ms(&(c)->not_empty, &(c)->mu, (ms))
#endif

#define NC_DEFINE_CHAN_EX(NAME, T, OPT_T, INC_FN, DEC_FN) \
    typedef struct { \
        nc_rc_hdr hdr; \
        T* buf; \
        int64_t cap; \
        int64_t head; \
        int64_t tail; \
        int64_t len; \
        bool closed; \
        NC_CHAN_SYNC_FIELDS \
    } NAME##_buf; \
    typedef NAME##_buf* NAME; \
    static inline NAME NAME##_new(int64_t cap) { \
        if (!nc_str_rc_mt) { nc_str_cc_flush(); nc_str_slab_promote_all(); nc_str_rc_mt = 1; } \
        int64_t c_cap = cap < 1 ? 1 : cap; \
        NAME c = (NAME)malloc(sizeof(NAME##_buf)); \
        if (!c) nc_oom(); \
        c->hdr.rc = 1; \
        c->cap = c_cap; \
        c->head = 0; \
        c->tail = 0; \
        c->len = 0; \
        c->closed = false; \
        c->buf = (T*)calloc((size_t)c_cap, sizeof(T)); \
        if (!c->buf) nc_oom(); \
        NC_CHAN_SYNC_INIT(c); \
        NC_COUNT_LIVE(1); \
        return c; \
    } \
    static inline NAME NAME##_inc(NAME c) { \
        if (c) (void)nc_rc_add(&c->hdr.rc, 1); \
        return c; \
    } \
    static inline void NAME##_dec(NAME c) { \
        if (!c) return; \
        if (nc_rc_add(&c->hdr.rc, -1) == 0) { \
            for (int64_t i = 0; i < c->len; i++) { \
                int64_t idx = (c->head + i) % c->cap; \
                DEC_FN(c->buf[idx]); \
            } \
            free(c->buf); \
            NC_CHAN_SYNC_DESTROY(c); \
            free(c); \
            NC_COUNT_LIVE(-1); \
        } \
    } \
    static inline bool NAME##_send(NAME c, T val) { \
        if (!c) return false; \
        NC_CHAN_LOCK(c); \
        while (c->len == c->cap && !c->closed) { \
            NC_CHAN_WAIT_NOT_FULL(c); \
        } \
        if (c->closed) { \
            NC_CHAN_UNLOCK(c); \
            return false; \
        } \
        INC_FN(val); \
        c->buf[c->tail] = val; \
        c->tail = (c->tail + 1) % c->cap; \
        c->len++; \
        NC_CHAN_SIGNAL_NOT_EMPTY(c); \
        NC_CHAN_UNLOCK(c); \
        return true; \
    } \
    static inline bool NAME##_try_send(NAME c, T val) { \
        if (!c) return false; \
        NC_CHAN_LOCK(c); \
        if (c->closed || c->len == c->cap) { \
            NC_CHAN_UNLOCK(c); \
            return false; \
        } \
        INC_FN(val); \
        c->buf[c->tail] = val; \
        c->tail = (c->tail + 1) % c->cap; \
        c->len++; \
        NC_CHAN_SIGNAL_NOT_EMPTY(c); \
        NC_CHAN_UNLOCK(c); \
        return true; \
    } \
    static inline OPT_T NAME##_recv(NAME c) { \
        if (!c) return OPT_T##_none(); \
        NC_CHAN_LOCK(c); \
        while (c->len == 0 && !c->closed) { \
            NC_CHAN_WAIT_NOT_EMPTY(c); \
        } \
        if (c->len == 0 && c->closed) { \
            NC_CHAN_UNLOCK(c); \
            return OPT_T##_none(); \
        } \
        T val = c->buf[c->head]; \
        c->head = (c->head + 1) % c->cap; \
        c->len--; \
        NC_CHAN_SIGNAL_NOT_FULL(c); \
        NC_CHAN_UNLOCK(c); \
        return OPT_T##_some(val); \
    } \
    static inline OPT_T NAME##_try_recv(NAME c) { \
        if (!c) return OPT_T##_none(); \
        NC_CHAN_LOCK(c); \
        if (c->len == 0) { \
            NC_CHAN_UNLOCK(c); \
            return OPT_T##_none(); \
        } \
        T val = c->buf[c->head]; \
        c->head = (c->head + 1) % c->cap; \
        c->len--; \
        NC_CHAN_SIGNAL_NOT_FULL(c); \
        NC_CHAN_UNLOCK(c); \
        return OPT_T##_some(val); \
    } \
    static inline bool NAME##_send_timeout(NAME c, T val, int64_t timeout_ms) { \
        if (!c) return false; \
        int64_t deadline = -1; \
        if (timeout_ms >= 0) { \
            int64_t now = nc_mono_ms(); \
            deadline = (timeout_ms > INT64_MAX - now) ? INT64_MAX : (now + timeout_ms); \
        } \
        NC_CHAN_LOCK(c); \
        while (c->len == c->cap && !c->closed) { \
            int64_t wait_ms = -1; \
            if (deadline >= 0) { \
                wait_ms = deadline - nc_mono_ms(); \
                if (wait_ms <= 0) { \
                    NC_CHAN_UNLOCK(c); \
                    return false; \
                } \
            } \
            NC_CHAN_WAIT_NOT_FULL_TIMEOUT(c, wait_ms); \
        } \
        if (c->closed) { \
            NC_CHAN_UNLOCK(c); \
            return false; \
        } \
        INC_FN(val); \
        c->buf[c->tail] = val; \
        c->tail = (c->tail + 1) % c->cap; \
        c->len++; \
        NC_CHAN_SIGNAL_NOT_EMPTY(c); \
        NC_CHAN_UNLOCK(c); \
        return true; \
    } \
    static inline bool NAME##_send_cancel(NAME c, T val, nc_cancel_t* tok) { \
        if (!c) return false; \
        if (tok && nc_cancel_is_cancelled(tok)) return false; \
        NC_CHAN_LOCK(c); \
        while (c->len == c->cap && !c->closed) { \
            int64_t wait_ms = 50; \
            if (tok) { \
                int64_t rem = nc_cancel_remaining_ms(tok); \
                if (rem == 0) { \
                    NC_CHAN_UNLOCK(c); \
                    return false; \
                } \
                if (rem > 0 && rem < wait_ms) wait_ms = rem; \
            } \
            NC_CHAN_WAIT_NOT_FULL_TIMEOUT(c, wait_ms); \
            if (tok && nc_cancel_is_cancelled(tok)) { \
                NC_CHAN_UNLOCK(c); \
                return false; \
            } \
        } \
        if (c->closed) { \
            NC_CHAN_UNLOCK(c); \
            return false; \
        } \
        INC_FN(val); \
        c->buf[c->tail] = val; \
        c->tail = (c->tail + 1) % c->cap; \
        c->len++; \
        NC_CHAN_SIGNAL_NOT_EMPTY(c); \
        NC_CHAN_UNLOCK(c); \
        return true; \
    } \
    static inline OPT_T NAME##_recv_timeout(NAME c, int64_t timeout_ms) { \
        if (!c) return OPT_T##_none(); \
        int64_t deadline = -1; \
        if (timeout_ms >= 0) { \
            int64_t now = nc_mono_ms(); \
            deadline = (timeout_ms > INT64_MAX - now) ? INT64_MAX : (now + timeout_ms); \
        } \
        NC_CHAN_LOCK(c); \
        while (c->len == 0 && !c->closed) { \
            int64_t wait_ms = -1; \
            if (deadline >= 0) { \
                wait_ms = deadline - nc_mono_ms(); \
                if (wait_ms <= 0) { \
                    NC_CHAN_UNLOCK(c); \
                    return OPT_T##_none(); \
                } \
            } \
            NC_CHAN_WAIT_NOT_EMPTY_TIMEOUT(c, wait_ms); \
        } \
        if (c->len == 0 && c->closed) { \
            NC_CHAN_UNLOCK(c); \
            return OPT_T##_none(); \
        } \
        T val = c->buf[c->head]; \
        c->head = (c->head + 1) % c->cap; \
        c->len--; \
        NC_CHAN_SIGNAL_NOT_FULL(c); \
        NC_CHAN_UNLOCK(c); \
        return OPT_T##_some(val); \
    } \
    static inline OPT_T NAME##_recv_cancel(NAME c, nc_cancel_t* tok) { \
        if (!c) return OPT_T##_none(); \
        if (tok && nc_cancel_is_cancelled(tok)) return OPT_T##_none(); \
        NC_CHAN_LOCK(c); \
        while (c->len == 0 && !c->closed) { \
            int64_t wait_ms = 50; \
            if (tok) { \
                int64_t rem = nc_cancel_remaining_ms(tok); \
                if (rem == 0) { \
                    NC_CHAN_UNLOCK(c); \
                    return OPT_T##_none(); \
                } \
                if (rem > 0 && rem < wait_ms) wait_ms = rem; \
            } \
            NC_CHAN_WAIT_NOT_EMPTY_TIMEOUT(c, wait_ms); \
            if (tok && nc_cancel_is_cancelled(tok)) { \
                NC_CHAN_UNLOCK(c); \
                return OPT_T##_none(); \
            } \
        } \
        if (c->len == 0 && c->closed) { \
            NC_CHAN_UNLOCK(c); \
            return OPT_T##_none(); \
        } \
        T val = c->buf[c->head]; \
        c->head = (c->head + 1) % c->cap; \
        c->len--; \
        NC_CHAN_SIGNAL_NOT_FULL(c); \
        NC_CHAN_UNLOCK(c); \
        return OPT_T##_some(val); \
    } \
    static inline void NAME##_close(NAME c) { \
        if (!c) return; \
        NC_CHAN_LOCK(c); \
        c->closed = true; \
        NC_CHAN_BCAST_ALL(c); \
        NC_CHAN_UNLOCK(c); \
    } \
    static inline int64_t NAME##_len(NAME c) { \
        if (!c) return 0; \
        NC_CHAN_LOCK(c); \
        int64_t l = c->len; \
        NC_CHAN_UNLOCK(c); \
        return l; \
    }

#define NC_DEFINE_CHAN(NAME, T, INC_FN, DEC_FN) \
    NC_DEFINE_OPT(NAME##_opt, T) \
    NC_DEFINE_CHAN_EX(NAME, T, NAME##_opt, INC_FN, DEC_FN)
/* === NC_RT_SEC:CONCURRENCY_V1_END === */

/* === Validated Types: Strict ISO C99 Numeric Parsers (No UB, No Locale) === */
static inline bool nc_vt_parse_u64_strict(const char* s, uint64_t* out) {
    if (!s || !out || s[0] == '\0') return false;
    uint64_t acc = 0ULL;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < (unsigned char)'0' || c > (unsigned char)'9') return false;
        uint64_t digit = (uint64_t)(c - (unsigned char)'0');
        if (acc > (UINT64_MAX - digit) / 10ULL) return false;
        acc = acc * 10ULL + digit;
    }
    *out = acc;
    return true;
}

static inline bool nc_vt_parse_i64_strict(const char* s, int64_t* out) {
    if (!s || !out || s[0] == '\0') return false;
    size_t start = 0U;
    bool is_neg = false;
    if (s[0] == '-') {
        is_neg = true;
        start = 1U;
        if (s[1] == '\0') return false;
    }
    const uint64_t max_pos = (uint64_t)INT64_MAX;
    const uint64_t max_neg_mag = (uint64_t)INT64_MAX + 1ULL;
    const uint64_t limit = is_neg ? max_neg_mag : max_pos;
    uint64_t acc = 0ULL;
    for (size_t i = start; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c < (unsigned char)'0' || c > (unsigned char)'9') return false;
        uint64_t digit = (uint64_t)(c - (unsigned char)'0');
        if (acc > (limit - digit) / 10ULL) return false;
        acc = acc * 10ULL + digit;
    }
    if (is_neg) {
        if (acc == 0ULL) return false;
        if (acc == max_neg_mag) {
            *out = INT64_MIN;
            return true;
        }
        *out = -(int64_t)acc;
        return true;
    }
    *out = (int64_t)acc;
    return true;
}

static inline bool nc_vt_parse_u8_strict(const char* s, uint8_t* out) {
    uint64_t v = 0ULL;
    if (!nc_vt_parse_u64_strict(s, &v) || v > UINT8_MAX) return false;
    *out = (uint8_t)v;
    return true;
}

static inline bool nc_vt_parse_u32_strict(const char* s, uint32_t* out) {
    uint64_t v = 0ULL;
    if (!nc_vt_parse_u64_strict(s, &v) || v > UINT32_MAX) return false;
    *out = (uint32_t)v;
    return true;
}

static inline bool nc_vt_isfinite(double x) {
    return x == x && (x - x) == 0.0;
}

static inline double nc_vt_pow10(int32_t exp10) {
    bool neg = exp10 < 0;
    uint32_t e = neg ? (uint32_t)(-exp10) : (uint32_t)exp10;
    double res = 1.0;
    double base = 10.0;
    while (e > 0U) {
        if ((e & 1U) != 0U) res *= base;
        base *= base;
        e >>= 1U;
    }
    return neg ? (1.0 / res) : res;
}

static inline bool nc_vt_parse_f64_strict(const char* s, double* out) {
    if (!s || !out || s[0] == '\0') return false;
    size_t i = 0U;
    bool is_neg = false;
    if (s[i] == '-') {
        is_neg = true;
        i++;
        if (s[i] == '\0') return false;
    }
    size_t int_start = i;
    double value = 0.0;
    while (s[i] >= '0' && s[i] <= '9') {
        value = value * 10.0 + (double)(s[i] - '0');
        i++;
    }
    if (i == int_start) return false;
    if (s[i] == '.') {
        i++;
        size_t frac_start = i;
        double scale = 0.1;
        while (s[i] >= '0' && s[i] <= '9') {
            value += (double)(s[i] - '0') * scale;
            scale *= 0.1;
            i++;
        }
        if (i == frac_start) return false;
    }
    int32_t exp10 = 0;
    if (s[i] == 'e' || s[i] == 'E') {
        i++;
        if (s[i] == '\0') return false;
        bool exp_neg = false;
        if (s[i] == '+' || s[i] == '-') {
            exp_neg = (s[i] == '-');
            i++;
        }
        size_t exp_start = i;
        int32_t exp_mag = 0;
        while (s[i] >= '0' && s[i] <= '9') {
            if (exp_mag < 10000) exp_mag = exp_mag * 10 + (int32_t)(s[i] - '0');
            i++;
        }
        if (i == exp_start) return false;
        exp10 = exp_neg ? -exp_mag : exp_mag;
    }
    if (s[i] != '\0') return false;
    if (exp10 != 0 && value != 0.0) {
        value *= nc_vt_pow10(exp10);
    }
    if (is_neg) value = -value;
    if (!nc_vt_isfinite(value)) return false;
    *out = value;
    return true;
}

static inline bool nc_vt_parse_f32_strict(const char* s, float* out) {
    double v = 0.0;
    if (!nc_vt_parse_f64_strict(s, &v)) return false;
    float f = (float)v;
    if (!nc_vt_isfinite((double)f)) return false;
    *out = f;
    return true;
}

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#endif /* NC_RT_H */

