#ifndef NC_CROSS_COMPAT_H
#define NC_CROSS_COMPAT_H

/*
 * Nomancry Wave 16 — Cross-Compilation Portability Header (runtime/nc_cross_compat.h)
 *
 * Strict ISO C99, zero -lm dependency, header-only static inline helpers.
 * Targets: Linux (glibc / musl), macOS (x86_64 / arm64), Windows (MinGW / MSVC),
 *          and WebAssembly (wasm32/wasi).
 *
 * Include this header before platform-specific runtime headers when you need
 * unified OS/arch/libc/endianness macros, overflow-safe monotonic timing,
 * unaligned-safe byte-order codecs, portable int64_t format specifiers, or
 * signed-char/unsigned-char invariant ASCII helpers.
 */

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <inttypes.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <time.h>

/* ============================================================================
 * 1. Compiler-portable static inline & static assertion macros
 * ============================================================================ */

#if defined(_MSC_VER) && !defined(__clang__)
#define NC_CROSS_INLINE static __inline
#else
#define NC_CROSS_INLINE static inline
#endif

#if defined(__clang__)
#define NC_CC_CLANG 1
#else
#define NC_CC_CLANG 0
#endif

#if defined(__GNUC__) && !defined(__clang__)
#define NC_CC_GCC 1
#else
#define NC_CC_GCC 0
#endif

#if defined(_MSC_VER)
#define NC_CC_MSVC 1
#else
#define NC_CC_MSVC 0
#endif

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#define NC_STATIC_ASSERT(cond, msg) _Static_assert((cond), msg)
#elif defined(__cplusplus) && __cplusplus >= 201103L
#define NC_STATIC_ASSERT(cond, msg) static_assert((cond), msg)
#else
#define NC_CROSS_PASTE_IMPL_(a, b) a##b
#define NC_CROSS_PASTE_(a, b) NC_CROSS_PASTE_IMPL_(a, b)
#define NC_STATIC_ASSERT(cond, msg) \
    typedef char NC_CROSS_PASTE_(nc_static_assert_line_, __LINE__)[(cond) ? 1 : -1]
#endif

/* Suppress -Wunused-function for header-only static inline helpers on GCC/Clang */
#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

/* ============================================================================
 * 2. OS, Architecture, Libc, Data-Model, Char-Signedness & Endianness Detection
 * ============================================================================ */

/* --- OS --- */
#if defined(_WIN32) || defined(_WIN64) || defined(__WIN32__) || defined(__MINGW32__) || defined(__MINGW64__)
#define NC_OS_WINDOWS 1
#else
#define NC_OS_WINDOWS 0
#endif

#if defined(__linux__) && !defined(__ANDROID__)
#define NC_OS_LINUX 1
#else
#define NC_OS_LINUX 0
#endif

#if defined(__APPLE__) && defined(__MACH__)
#define NC_OS_MACOS 1
#else
#define NC_OS_MACOS 0
#endif

#if defined(__wasm__) || defined(__wasm32__) || defined(__wasm64__) || defined(__EMSCRIPTEN__) || defined(__wasi__)
#define NC_OS_WASM 1
#else
#define NC_OS_WASM 0
#endif

#if !NC_OS_WINDOWS && !NC_OS_WASM && (defined(__unix__) || defined(__unix) || NC_OS_LINUX || NC_OS_MACOS || defined(__ANDROID__))
#define NC_OS_POSIX 1
#else
#define NC_OS_POSIX 0
#endif

/* --- Architecture --- */
#if defined(__x86_64__) || defined(_M_X64) || defined(__amd64__)
#define NC_ARCH_X86_64 1
#else
#define NC_ARCH_X86_64 0
#endif

#if defined(__aarch64__) || defined(_M_ARM64) || defined(__arm64__)
#define NC_ARCH_ARM64 1
#else
#define NC_ARCH_ARM64 0
#endif

#if defined(__i386__) || defined(_M_IX86)
#define NC_ARCH_X86_32 1
#else
#define NC_ARCH_X86_32 0
#endif

#if defined(__arm__) || defined(_M_ARM)
#define NC_ARCH_ARM32 1
#else
#define NC_ARCH_ARM32 0
#endif

#if defined(__wasm32__)
#define NC_ARCH_WASM32 1
#else
#define NC_ARCH_WASM32 0
#endif

/* --- Libc --- */
#ifndef NC_LIBC_GLIBC
#if defined(__GLIBC__) || defined(__GNU_LIBRARY__)
#define NC_LIBC_GLIBC 1
#else
#define NC_LIBC_GLIBC 0
#endif
#endif

#ifndef NC_LIBC_MUSL
/* Note: musl intentionally omits a __MUSL__ macro.
 * Treat Linux without glibc/bionic/uclibc as musl unless explicitly overridden. */
#if NC_OS_LINUX && !NC_LIBC_GLIBC && !defined(__ANDROID__) && !defined(__BIONIC__) && !defined(__UCLIBC__)
#define NC_LIBC_MUSL 1
#else
#define NC_LIBC_MUSL 0
#endif
#endif

#if defined(__MINGW32__) || defined(__MINGW64__)
#define NC_LIBC_MINGW 1
#else
#define NC_LIBC_MINGW 0
#endif

#if defined(_MSC_VER) && !NC_LIBC_MINGW
#define NC_LIBC_MSVC 1
#else
#define NC_LIBC_MSVC 0
#endif

/* --- Endianness --- */
#if defined(__BYTE_ORDER__) && defined(__ORDER_LITTLE_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_LITTLE_ENDIAN__)
#define NC_ENDIAN_LITTLE 1
#define NC_ENDIAN_BIG    0
#elif defined(__BYTE_ORDER__) && defined(__ORDER_BIG_ENDIAN__) && (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__)
#define NC_ENDIAN_LITTLE 0
#define NC_ENDIAN_BIG    1
#elif defined(_WIN32) || NC_ARCH_X86_64 || NC_ARCH_X86_32 || NC_ARCH_ARM64 || NC_OS_WASM
#define NC_ENDIAN_LITTLE 1
#define NC_ENDIAN_BIG    0
#else
#define NC_ENDIAN_LITTLE 0
#define NC_ENDIAN_BIG    0
#endif

/* --- Data Model & char signedness --- */
#if CHAR_MIN == 0
#define NC_CHAR_IS_UNSIGNED 1
#else
#define NC_CHAR_IS_UNSIGNED 0
#endif

#if NC_OS_WINDOWS && (NC_ARCH_X86_64 || NC_ARCH_ARM64)
#define NC_LLP64 1
#define NC_LP64  0
#elif !NC_OS_WINDOWS && (NC_ARCH_X86_64 || NC_ARCH_ARM64)
#define NC_LLP64 0
#define NC_LP64  1
#else
#define NC_LLP64 0
#define NC_LP64  0
#endif

/* --- Target summary string --- */
#if NC_OS_LINUX && NC_ARCH_X86_64 && NC_LIBC_MUSL
#define NC_TARGET_SUMMARY "linux-x86_64-musl"
#elif NC_OS_LINUX && NC_ARCH_X86_64 && NC_LIBC_GLIBC
#define NC_TARGET_SUMMARY "linux-x86_64-glibc"
#elif NC_OS_LINUX && NC_ARCH_ARM64 && NC_LIBC_MUSL
#define NC_TARGET_SUMMARY "linux-arm64-musl"
#elif NC_OS_LINUX && NC_ARCH_ARM64 && NC_LIBC_GLIBC
#define NC_TARGET_SUMMARY "linux-arm64-glibc"
#elif NC_OS_LINUX && NC_ARCH_X86_64
#define NC_TARGET_SUMMARY "linux-x86_64"
#elif NC_OS_LINUX && NC_ARCH_ARM64
#define NC_TARGET_SUMMARY "linux-arm64"
#elif NC_OS_MACOS && NC_ARCH_ARM64
#define NC_TARGET_SUMMARY "macos-arm64"
#elif NC_OS_MACOS && NC_ARCH_X86_64
#define NC_TARGET_SUMMARY "macos-x86_64"
#elif NC_OS_WINDOWS && NC_ARCH_X86_64 && NC_LIBC_MINGW
#define NC_TARGET_SUMMARY "windows-x86_64-mingw"
#elif NC_OS_WINDOWS && NC_ARCH_X86_64 && NC_LIBC_MSVC
#define NC_TARGET_SUMMARY "windows-x86_64-msvc"
#elif NC_OS_WINDOWS && NC_ARCH_ARM64
#define NC_TARGET_SUMMARY "windows-arm64"
#elif NC_OS_WINDOWS
#define NC_TARGET_SUMMARY "windows-x86"
#elif NC_OS_WASM
#define NC_TARGET_SUMMARY "wasm32-wasi"
#else
#define NC_TARGET_SUMMARY "unknown-c99"
#endif

/* ============================================================================
 * 3. Compile-time Integer Width & Two's-Complement Invariants
 * ============================================================================ */

NC_STATIC_ASSERT(CHAR_BIT == 8, "Nomancry requires 8-bit bytes (CHAR_BIT == 8)");
NC_STATIC_ASSERT(sizeof(int8_t) == 1 && sizeof(uint8_t) == 1, "int8_t/uint8_t must be 1 byte");
NC_STATIC_ASSERT(sizeof(int16_t) == 2 && sizeof(uint16_t) == 2, "int16_t/uint16_t must be 2 bytes");
NC_STATIC_ASSERT(sizeof(int32_t) == 4 && sizeof(uint32_t) == 4, "int32_t/uint32_t must be 4 bytes");
NC_STATIC_ASSERT(sizeof(int64_t) == 8 && sizeof(uint64_t) == 8, "int64_t/uint64_t must be 8 bytes");
NC_STATIC_ASSERT(sizeof(uintptr_t) >= sizeof(void *), "uintptr_t must hold any object pointer");
NC_STATIC_ASSERT(INT32_MIN == (-INT32_MAX - 1), "int32_t must be two's complement");
NC_STATIC_ASSERT(INT64_MIN == (-INT64_MAX - 1), "int64_t must be two's complement");
NC_STATIC_ASSERT(((uint64_t)INT64_MAX + UINT64_C(1)) == (UINT64_C(1) << 63),
                     "int64_t range must be [-2^63, 2^63-1]");
NC_STATIC_ASSERT((~(uint64_t)0) == UINT64_MAX, "uint64_t must be exact 64-bit unsigned");

/* ============================================================================
 * 4. Portable 64-bit & size_t Printf Format Macros (MinGW/MSVC safe)
 * ============================================================================ */

#if (NC_LIBC_MINGW && (!defined(__USE_MINGW_ANSI_STDIO) || __USE_MINGW_ANSI_STDIO == 0)) || \
    (NC_LIBC_MSVC && _MSC_VER < 1900)
#define NC_PRId64 "I64d"
#define NC_PRIu64 "I64u"
#define NC_PRIx64 "I64x"
#define NC_PRIX64 "I64X"
#else
#define NC_PRId64 PRId64
#define NC_PRIu64 PRIu64
#define NC_PRIx64 PRIx64
#define NC_PRIX64 PRIX64
#endif

#if NC_LIBC_MSVC && _MSC_VER < 1900
#define NC_PRIsz "Iu"
#else
#define NC_PRIsz "zu"
#endif

NC_CROSS_INLINE int nc_cross_fmt_i64(char *buf, size_t cap, int64_t val) {
    if (!buf || cap == 0) return -1;
    return snprintf(buf, cap, "%" NC_PRId64, val);
}

NC_CROSS_INLINE int nc_cross_fmt_u64(char *buf, size_t cap, uint64_t val) {
    if (!buf || cap == 0) return -1;
    return snprintf(buf, cap, "%" NC_PRIu64, val);
}

/* ============================================================================
 * 5. Platform Headers for OS Primitives
 * ============================================================================ */

#if NC_OS_WINDOWS
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#elif NC_OS_POSIX
#include <errno.h>
#include <unistd.h>
#if NC_OS_MACOS
#include <mach/mach_time.h>
#endif
#endif

/* ============================================================================
 * 6. Portable OS Primitives
 * ============================================================================ */

NC_CROSS_INLINE int nc_cross_is_little_endian(void) {
    const uint16_t v = UINT16_C(0x0102);
    unsigned char b[2];
    memcpy(b, &v, sizeof(b));
    return (b[0] == 0x02U) ? 1 : 0;
}

NC_CROSS_INLINE int64_t nc_cross_monotonic_ns(void) {
#if NC_OS_WINDOWS
    LARGE_INTEGER freq, qpc;
    if (QueryPerformanceFrequency(&freq) && freq.QuadPart > 0 && QueryPerformanceCounter(&qpc)) {
        int64_t sec = (int64_t)(qpc.QuadPart / freq.QuadPart);
        int64_t rem = (int64_t)(qpc.QuadPart % freq.QuadPart);
        return sec * INT64_C(1000000000) + (rem * INT64_C(1000000000)) / (int64_t)freq.QuadPart;
    }
    return (int64_t)GetTickCount64() * INT64_C(1000000);
#elif NC_OS_POSIX
#if defined(CLOCK_MONOTONIC)
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (int64_t)ts.tv_sec * INT64_C(1000000000) + (int64_t)ts.tv_nsec;
    }
#endif
#if NC_OS_MACOS
    mach_timebase_info_data_t info;
    if (mach_timebase_info(&info) == KERN_SUCCESS && info.denom != 0) {
        uint64_t ticks = mach_absolute_time();
        uint64_t q = ticks / info.denom;
        uint64_t r = ticks % info.denom;
        return (int64_t)(q * info.numer + (r * info.numer) / info.denom);
    }
#endif
    return 0;
#else
    return 0;
#endif
}

NC_CROSS_INLINE void nc_cross_sleep_ms(uint32_t ms) {
#if NC_OS_WINDOWS
    Sleep((DWORD)ms);
#elif NC_OS_POSIX
    struct timespec req;
    struct timespec rem;
    req.tv_sec = (time_t)(ms / 1000U);
    req.tv_nsec = (long)((ms % 1000U) * 1000000UL);
    while (nanosleep(&req, &rem) == -1 && errno == EINTR) {
        req = rem;
    }
#else
    (void)ms;
#endif
}

NC_CROSS_INLINE int nc_cross_cpu_count(void) {
#if NC_OS_WINDOWS
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    return (si.dwNumberOfProcessors > 0) ? (int)si.dwNumberOfProcessors : 1;
#elif NC_OS_POSIX && defined(_SC_NPROCESSORS_ONLN)
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return (n > 0) ? (int)n : 1;
#else
    return 1;
#endif
}

NC_CROSS_INLINE char nc_cross_path_sep(void) {
#if NC_OS_WINDOWS
    return '\\';
#else
    return '/';
#endif
}

NC_CROSS_INLINE int nc_cross_is_path_sep(char c) {
#if NC_OS_WINDOWS
    return (c == '/' || c == '\\') ? 1 : 0;
#else
    return (c == '/') ? 1 : 0;
#endif
}

/* ============================================================================
 * 7. Unaligned-Safe Portable Byte-Order Codecs (ARM64 & wire-protocol safe)
 * ============================================================================ */

NC_CROSS_INLINE uint16_t nc_cross_le16_read(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return (uint16_t)((uint16_t)b[0] | ((uint16_t)b[1] << 8));
}

NC_CROSS_INLINE void nc_cross_le16_write(void *p, uint16_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)(v & 0xFFU);
    b[1] = (unsigned char)((v >> 8) & 0xFFU);
}

NC_CROSS_INLINE uint32_t nc_cross_le32_read(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return ((uint32_t)b[0]) |
           ((uint32_t)b[1] << 8) |
           ((uint32_t)b[2] << 16) |
           ((uint32_t)b[3] << 24);
}

NC_CROSS_INLINE void nc_cross_le32_write(void *p, uint32_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)(v & 0xFFU);
    b[1] = (unsigned char)((v >> 8) & 0xFFU);
    b[2] = (unsigned char)((v >> 16) & 0xFFU);
    b[3] = (unsigned char)((v >> 24) & 0xFFU);
}

NC_CROSS_INLINE uint64_t nc_cross_le64_read(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return ((uint64_t)b[0]) |
           ((uint64_t)b[1] << 8) |
           ((uint64_t)b[2] << 16) |
           ((uint64_t)b[3] << 24) |
           ((uint64_t)b[4] << 32) |
           ((uint64_t)b[5] << 40) |
           ((uint64_t)b[6] << 48) |
           ((uint64_t)b[7] << 56);
}

NC_CROSS_INLINE void nc_cross_le64_write(void *p, uint64_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)(v & 0xFFU);
    b[1] = (unsigned char)((v >> 8) & 0xFFU);
    b[2] = (unsigned char)((v >> 16) & 0xFFU);
    b[3] = (unsigned char)((v >> 24) & 0xFFU);
    b[4] = (unsigned char)((v >> 32) & 0xFFU);
    b[5] = (unsigned char)((v >> 40) & 0xFFU);
    b[6] = (unsigned char)((v >> 48) & 0xFFU);
    b[7] = (unsigned char)((v >> 56) & 0xFFU);
}

NC_CROSS_INLINE uint16_t nc_cross_be16_read(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return (uint16_t)(((uint16_t)b[0] << 8) | (uint16_t)b[1]);
}

NC_CROSS_INLINE void nc_cross_be16_write(void *p, uint16_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)((v >> 8) & 0xFFU);
    b[1] = (unsigned char)(v & 0xFFU);
}

NC_CROSS_INLINE uint32_t nc_cross_be32_read(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return ((uint32_t)b[0] << 24) |
           ((uint32_t)b[1] << 16) |
           ((uint32_t)b[2] << 8) |
           ((uint32_t)b[3]);
}

NC_CROSS_INLINE void nc_cross_be32_write(void *p, uint32_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)((v >> 24) & 0xFFU);
    b[1] = (unsigned char)((v >> 16) & 0xFFU);
    b[2] = (unsigned char)((v >> 8) & 0xFFU);
    b[3] = (unsigned char)(v & 0xFFU);
}

NC_CROSS_INLINE uint64_t nc_cross_be64_read(const void *p) {
    const unsigned char *b = (const unsigned char *)p;
    return ((uint64_t)b[0] << 56) |
           ((uint64_t)b[1] << 48) |
           ((uint64_t)b[2] << 40) |
           ((uint64_t)b[3] << 32) |
           ((uint64_t)b[4] << 24) |
           ((uint64_t)b[5] << 16) |
           ((uint64_t)b[6] << 8) |
           ((uint64_t)b[7]);
}

NC_CROSS_INLINE void nc_cross_be64_write(void *p, uint64_t v) {
    unsigned char *b = (unsigned char *)p;
    b[0] = (unsigned char)((v >> 56) & 0xFFU);
    b[1] = (unsigned char)((v >> 48) & 0xFFU);
    b[2] = (unsigned char)((v >> 40) & 0xFFU);
    b[3] = (unsigned char)((v >> 32) & 0xFFU);
    b[4] = (unsigned char)((v >> 24) & 0xFFU);
    b[5] = (unsigned char)((v >> 16) & 0xFFU);
    b[6] = (unsigned char)((v >> 8) & 0xFFU);
    b[7] = (unsigned char)(v & 0xFFU);
}

/* Short aliases matching common wire-protocol naming */
NC_CROSS_INLINE uint16_t nc_cross_le16(const void *p) { return nc_cross_le16_read(p); }
NC_CROSS_INLINE uint32_t nc_cross_le32(const void *p) { return nc_cross_le32_read(p); }
NC_CROSS_INLINE uint64_t nc_cross_le64(const void *p) { return nc_cross_le64_read(p); }
NC_CROSS_INLINE uint32_t nc_cross_be32(const void *p) { return nc_cross_be32_read(p); }
NC_CROSS_INLINE uint64_t nc_cross_be64(const void *p) { return nc_cross_be64_read(p); }

/* ============================================================================
 * 8. Signed-Char / Unsigned-Char Invariant ASCII Helpers
 *    (Identical behavior under x86_64 -fsigned-char and ARM64 -funsigned-char)
 * ============================================================================ */

NC_CROSS_INLINE unsigned char nc_cross_signed_char_safe_u8(char c) {
    return (unsigned char)c;
}

NC_CROSS_INLINE int nc_cross_signed_char_safe_is_ascii(char c) {
    return ((unsigned char)c <= 0x7FU) ? 1 : 0;
}

NC_CROSS_INLINE int nc_cross_signed_char_safe_isspace(char c) {
    unsigned char u = (unsigned char)c;
    return (u == ' ' || u == '\t' || u == '\n' || u == '\r' || u == '\v' || u == '\f') ? 1 : 0;
}

NC_CROSS_INLINE int nc_cross_signed_char_safe_isdigit(char c) {
    unsigned char u = (unsigned char)c;
    return (u >= '0' && u <= '9') ? 1 : 0;
}

NC_CROSS_INLINE int nc_cross_signed_char_safe_isalpha(char c) {
    unsigned char u = (unsigned char)c;
    return ((u >= 'A' && u <= 'Z') || (u >= 'a' && u <= 'z')) ? 1 : 0;
}

NC_CROSS_INLINE unsigned char nc_cross_signed_char_safe_tolower(char c) {
    unsigned char u = (unsigned char)c;
    if (u >= 'A' && u <= 'Z') return (unsigned char)(u + ('a' - 'A'));
    return u;
}

NC_CROSS_INLINE unsigned char nc_cross_signed_char_safe_toupper(char c) {
    unsigned char u = (unsigned char)c;
    if (u >= 'a' && u <= 'z') return (unsigned char)(u - ('a' - 'A'));
    return u;
}

NC_CROSS_INLINE int nc_cross_signed_char_safe_ieq_n(const char *a, const char *b, size_t n) {
    size_t i;
    if (!a || !b) return 0;
    for (i = 0; i < n; i++) {
        unsigned char ca = nc_cross_signed_char_safe_tolower(a[i]);
        unsigned char cb = nc_cross_signed_char_safe_tolower(b[i]);
        if (ca != cb) return 0;
        if (ca == 0U) return 1;
    }
    return 1;
}

NC_CROSS_INLINE int8_t nc_cross_signed_char_safe_to_i8(char c) {
    int8_t v;
    memcpy(&v, &c, 1);
    return v;
}

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#endif /* NC_CROSS_COMPAT_H */
