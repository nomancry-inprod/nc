#ifndef NC_SIMD_H
#define NC_SIMD_H

/*
 * Nomancry v3.1 Portable C99 SIMD Header (Track 1: Peak Performance)
 * Zero external dependencies (ISO C99 headers only, no -lm required).
 *
 * Fast path: GCC/Clang __attribute__((vector_size(...))) extensions.
 * Fallback:  Strict ISO C99 struct-based scalar implementation
 *            (also selectable via -DNC_SIMD_SCALAR).
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#if (defined(__GNUC__) || defined(__clang__)) && !defined(NC_SIMD_SCALAR)
#define NC_SIMD_VECTOR 1
#else
#define NC_SIMD_VECTOR 0
#endif

#if defined(_MSC_VER)
#define NC_SIMD_INLINE static __inline
#else
#define NC_SIMD_INLINE static inline
#endif

#if NC_SIMD_VECTOR
#if (defined(__x86_64__) || defined(__i386__)) && !defined(__AVX__)
#define NC_SIMD_VEC8_NATIVE 0
#else
#define NC_SIMD_VEC8_NATIVE 1
#endif
#else
#define NC_SIMD_VEC8_NATIVE 0
#endif

/* ============================================================================
 * Type definitions
 * ============================================================================ */

#if NC_SIMD_VECTOR

typedef float   nc_vec4f __attribute__((vector_size(16), aligned(16)));
typedef int32_t  nc_vec4i __attribute__((vector_size(16), aligned(16)));
typedef uint32_t nc_vec4u __attribute__((vector_size(16), aligned(16)));

#if NC_SIMD_VEC8_NATIVE
typedef float   nc_vec8f __attribute__((vector_size(32), aligned(32)));
#else
/* Avoid -Wpsabi ABI warning on x86 without -mavx while keeping SSE2 fast path */
typedef struct nc_vec8f {
    nc_vec4f lo;
    nc_vec4f hi;
} nc_vec8f;
#endif

#else /* Strict ISO C99 scalar fallback */

typedef struct nc_vec4f {
    float v[4];
} nc_vec4f;

typedef struct nc_vec8f {
    float v[8];
} nc_vec8f;

typedef struct nc_vec4i {
    int32_t v[4];
} nc_vec4i;

#endif /* NC_SIMD_VECTOR */

/* ============================================================================
 * nc_vec4f (4 x float, 128-bit)
 * ============================================================================ */

NC_SIMD_INLINE nc_vec4f nc_vec4f_splat(float x) {
#if NC_SIMD_VECTOR
    nc_vec4f r = { x, x, x, x };
    return r;
#else
    nc_vec4f r;
    r.v[0] = x; r.v[1] = x; r.v[2] = x; r.v[3] = x;
    return r;
#endif
}

NC_SIMD_INLINE nc_vec4f nc_vec4f_load(const float *ptr) {
    nc_vec4f r;
    memcpy(&r, ptr, sizeof(r));
    return r;
}

NC_SIMD_INLINE void nc_vec4f_store(float *ptr, nc_vec4f a) {
    memcpy(ptr, &a, sizeof(a));
}

NC_SIMD_INLINE nc_vec4f nc_vec4f_add(nc_vec4f a, nc_vec4f b) {
#if NC_SIMD_VECTOR
    return a + b;
#else
    nc_vec4f r;
    r.v[0] = a.v[0] + b.v[0];
    r.v[1] = a.v[1] + b.v[1];
    r.v[2] = a.v[2] + b.v[2];
    r.v[3] = a.v[3] + b.v[3];
    return r;
#endif
}

NC_SIMD_INLINE nc_vec4f nc_vec4f_sub(nc_vec4f a, nc_vec4f b) {
#if NC_SIMD_VECTOR
    return a - b;
#else
    nc_vec4f r;
    r.v[0] = a.v[0] - b.v[0];
    r.v[1] = a.v[1] - b.v[1];
    r.v[2] = a.v[2] - b.v[2];
    r.v[3] = a.v[3] - b.v[3];
    return r;
#endif
}

NC_SIMD_INLINE nc_vec4f nc_vec4f_mul(nc_vec4f a, nc_vec4f b) {
#if NC_SIMD_VECTOR
    return a * b;
#else
    nc_vec4f r;
    r.v[0] = a.v[0] * b.v[0];
    r.v[1] = a.v[1] * b.v[1];
    r.v[2] = a.v[2] * b.v[2];
    r.v[3] = a.v[3] * b.v[3];
    return r;
#endif
}

NC_SIMD_INLINE nc_vec4f nc_vec4f_fma(nc_vec4f a, nc_vec4f b, nc_vec4f c) {
#if NC_SIMD_VECTOR
    return a * b + c;
#else
    nc_vec4f r;
    r.v[0] = a.v[0] * b.v[0] + c.v[0];
    r.v[1] = a.v[1] * b.v[1] + c.v[1];
    r.v[2] = a.v[2] * b.v[2] + c.v[2];
    r.v[3] = a.v[3] * b.v[3] + c.v[3];
    return r;
#endif
}

NC_SIMD_INLINE float nc_vec4f_hsum(nc_vec4f a) {
#if NC_SIMD_VECTOR
    return (a[0] + a[1]) + (a[2] + a[3]);
#else
    return (a.v[0] + a.v[1]) + (a.v[2] + a.v[3]);
#endif
}

NC_SIMD_INLINE float nc_vec4f_dot(nc_vec4f a, nc_vec4f b) {
    return nc_vec4f_hsum(nc_vec4f_mul(a, b));
}

/* ============================================================================
 * nc_vec8f (8 x float, 256-bit)
 * ============================================================================ */

NC_SIMD_INLINE nc_vec8f nc_vec8f_splat(float x) {
#if NC_SIMD_VEC8_NATIVE
    nc_vec8f r = { x, x, x, x, x, x, x, x };
    return r;
#elif NC_SIMD_VECTOR
    nc_vec8f r;
    r.lo = nc_vec4f_splat(x);
    r.hi = nc_vec4f_splat(x);
    return r;
#else
    nc_vec8f r;
    size_t i;
    for (i = 0; i < 8; i++) r.v[i] = x;
    return r;
#endif
}

NC_SIMD_INLINE nc_vec8f nc_vec8f_load(const float *ptr) {
    nc_vec8f r;
    memcpy(&r, ptr, sizeof(r));
    return r;
}

NC_SIMD_INLINE void nc_vec8f_store(float *ptr, nc_vec8f a) {
    memcpy(ptr, &a, sizeof(a));
}

NC_SIMD_INLINE nc_vec8f nc_vec8f_add(nc_vec8f a, nc_vec8f b) {
#if NC_SIMD_VEC8_NATIVE
    return a + b;
#elif NC_SIMD_VECTOR
    nc_vec8f r;
    r.lo = nc_vec4f_add(a.lo, b.lo);
    r.hi = nc_vec4f_add(a.hi, b.hi);
    return r;
#else
    nc_vec8f r;
    size_t i;
    for (i = 0; i < 8; i++) r.v[i] = a.v[i] + b.v[i];
    return r;
#endif
}

NC_SIMD_INLINE nc_vec8f nc_vec8f_sub(nc_vec8f a, nc_vec8f b) {
#if NC_SIMD_VEC8_NATIVE
    return a - b;
#elif NC_SIMD_VECTOR
    nc_vec8f r;
    r.lo = nc_vec4f_sub(a.lo, b.lo);
    r.hi = nc_vec4f_sub(a.hi, b.hi);
    return r;
#else
    nc_vec8f r;
    size_t i;
    for (i = 0; i < 8; i++) r.v[i] = a.v[i] - b.v[i];
    return r;
#endif
}

NC_SIMD_INLINE nc_vec8f nc_vec8f_mul(nc_vec8f a, nc_vec8f b) {
#if NC_SIMD_VEC8_NATIVE
    return a * b;
#elif NC_SIMD_VECTOR
    nc_vec8f r;
    r.lo = nc_vec4f_mul(a.lo, b.lo);
    r.hi = nc_vec4f_mul(a.hi, b.hi);
    return r;
#else
    nc_vec8f r;
    size_t i;
    for (i = 0; i < 8; i++) r.v[i] = a.v[i] * b.v[i];
    return r;
#endif
}

NC_SIMD_INLINE nc_vec8f nc_vec8f_fma(nc_vec8f a, nc_vec8f b, nc_vec8f c) {
#if NC_SIMD_VEC8_NATIVE
    return a * b + c;
#elif NC_SIMD_VECTOR
    nc_vec8f r;
    r.lo = nc_vec4f_fma(a.lo, b.lo, c.lo);
    r.hi = nc_vec4f_fma(a.hi, b.hi, c.hi);
    return r;
#else
    nc_vec8f r;
    size_t i;
    for (i = 0; i < 8; i++) r.v[i] = a.v[i] * b.v[i] + c.v[i];
    return r;
#endif
}

NC_SIMD_INLINE float nc_vec8f_hsum(nc_vec8f a) {
#if NC_SIMD_VEC8_NATIVE
    float lo = (a[0] + a[1]) + (a[2] + a[3]);
    float hi = (a[4] + a[5]) + (a[6] + a[7]);
    return lo + hi;
#elif NC_SIMD_VECTOR
    return nc_vec4f_hsum(nc_vec4f_add(a.lo, a.hi));
#else
    float lo = (a.v[0] + a.v[1]) + (a.v[2] + a.v[3]);
    float hi = (a.v[4] + a.v[5]) + (a.v[6] + a.v[7]);
    return lo + hi;
#endif
}

NC_SIMD_INLINE float nc_vec8f_dot(nc_vec8f a, nc_vec8f b) {
    return nc_vec8f_hsum(nc_vec8f_mul(a, b));
}

/* ============================================================================
 * nc_vec4i (4 x int32_t, 128-bit)
 * ============================================================================ */

NC_SIMD_INLINE nc_vec4i nc_vec4i_splat(int32_t x) {
#if NC_SIMD_VECTOR
    nc_vec4i r = { x, x, x, x };
    return r;
#else
    nc_vec4i r;
    r.v[0] = x; r.v[1] = x; r.v[2] = x; r.v[3] = x;
    return r;
#endif
}

NC_SIMD_INLINE nc_vec4i nc_vec4i_load(const int32_t *ptr) {
    nc_vec4i r;
    memcpy(&r, ptr, sizeof(r));
    return r;
}

NC_SIMD_INLINE void nc_vec4i_store(int32_t *ptr, nc_vec4i a) {
    memcpy(ptr, &a, sizeof(a));
}

NC_SIMD_INLINE nc_vec4i nc_vec4i_add(nc_vec4i a, nc_vec4i b) {
#if NC_SIMD_VECTOR
    nc_vec4u ua, ub, ur;
    memcpy(&ua, &a, sizeof(ua));
    memcpy(&ub, &b, sizeof(ub));
    ur = ua + ub;
    memcpy(&a, &ur, sizeof(a));
    return a;
#else
    nc_vec4i r;
    size_t i;
    for (i = 0; i < 4; i++) {
        r.v[i] = (int32_t)((uint32_t)a.v[i] + (uint32_t)b.v[i]);
    }
    return r;
#endif
}

NC_SIMD_INLINE nc_vec4i nc_vec4i_sub(nc_vec4i a, nc_vec4i b) {
#if NC_SIMD_VECTOR
    nc_vec4u ua, ub, ur;
    memcpy(&ua, &a, sizeof(ua));
    memcpy(&ub, &b, sizeof(ub));
    ur = ua - ub;
    memcpy(&a, &ur, sizeof(a));
    return a;
#else
    nc_vec4i r;
    size_t i;
    for (i = 0; i < 4; i++) {
        r.v[i] = (int32_t)((uint32_t)a.v[i] - (uint32_t)b.v[i]);
    }
    return r;
#endif
}

NC_SIMD_INLINE nc_vec4i nc_vec4i_mul(nc_vec4i a, nc_vec4i b) {
#if NC_SIMD_VECTOR
    nc_vec4u ua, ub, ur;
    memcpy(&ua, &a, sizeof(ua));
    memcpy(&ub, &b, sizeof(ub));
    ur = ua * ub;
    memcpy(&a, &ur, sizeof(a));
    return a;
#else
    nc_vec4i r;
    size_t i;
    for (i = 0; i < 4; i++) {
        r.v[i] = (int32_t)((uint32_t)a.v[i] * (uint32_t)b.v[i]);
    }
    return r;
#endif
}

NC_SIMD_INLINE nc_vec4i nc_vec4i_fma(nc_vec4i a, nc_vec4i b, nc_vec4i c) {
#if NC_SIMD_VECTOR
    nc_vec4u ua, ub, uc, ur;
    memcpy(&ua, &a, sizeof(ua));
    memcpy(&ub, &b, sizeof(ub));
    memcpy(&uc, &c, sizeof(uc));
    ur = ua * ub + uc;
    memcpy(&a, &ur, sizeof(a));
    return a;
#else
    nc_vec4i r;
    size_t i;
    for (i = 0; i < 4; i++) {
        uint32_t prod = (uint32_t)a.v[i] * (uint32_t)b.v[i];
        r.v[i] = (int32_t)(prod + (uint32_t)c.v[i]);
    }
    return r;
#endif
}

NC_SIMD_INLINE int32_t nc_vec4i_hsum(nc_vec4i a) {
#if NC_SIMD_VECTOR
    uint32_t lo = (uint32_t)a[0] + (uint32_t)a[1];
    uint32_t hi = (uint32_t)a[2] + (uint32_t)a[3];
    return (int32_t)(lo + hi);
#else
    uint32_t lo = (uint32_t)a.v[0] + (uint32_t)a.v[1];
    uint32_t hi = (uint32_t)a.v[2] + (uint32_t)a.v[3];
    return (int32_t)(lo + hi);
#endif
}

NC_SIMD_INLINE int32_t nc_vec4i_dot(nc_vec4i a, nc_vec4i b) {
    return nc_vec4i_hsum(nc_vec4i_mul(a, b));
}

#endif /* NC_SIMD_H */
