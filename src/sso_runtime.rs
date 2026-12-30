//! Small String Optimization (SSO) foundation for Nomancry's C99 runtime.
//!
//! Provides a 24-byte `nc_sso_str_t` representation storing strings up to
//! [`SSO_INLINE_CAP`] (23) bytes inline with zero heap allocation.
//!
//! Layout (24 bytes on 64-bit targets):
//! - Inline branch: `char data[23]` + `uint8_t meta` (high bit `0x80` set,
//!   lower 7 bits = byte length `0..=23`).
//! - Heap branch: `char* ptr`, `size_t len`, `uint8_t _pad[6]`,
//!   `uint8_t cap_or_rc`, `uint8_t meta` (high bit `0x80` clear).

/// Maximum byte length stored inline in a 24-byte `nc_sso_str_t`.
pub const SSO_INLINE_CAP: usize = 23;

/// Configuration for Small String Optimization emission and analysis.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SsoConfig {
    /// Maximum byte length eligible for inline storage.
    pub inline_cap: usize,
    /// Target struct alignment in bytes.
    pub alignment: usize,
}

impl Default for SsoConfig {
    fn default() -> Self {
        Self {
            inline_cap: SSO_INLINE_CAP,
            alignment: 8,
        }
    }
}

/// Returns `true` if a string of `byte_len` bytes fits inline without heap allocation.
#[inline]
pub fn is_sso_eligible(byte_len: usize) -> bool {
    byte_len <= SSO_INLINE_CAP
}

/// Estimates how many keys in `key_lengths` stay inline vs. spill to the heap.
///
/// Returns `(inline_count, heap_count)`.
pub fn estimate_heap_savings(key_lengths: &[usize]) -> (usize, usize) {
    let mut inline_count = 0usize;
    let mut heap_count = 0usize;
    for &len in key_lengths {
        if is_sso_eligible(len) {
            inline_count += 1;
        } else {
            heap_count += 1;
        }
    }
    (inline_count, heap_count)
}

/// Emits a strict ISO C99 (`-std=c99 -Wall -Wextra -Werror`) header defining
/// the 24-byte `nc_sso_str_t` type and its inline/heap string helpers.
pub fn emit_sso_runtime_c() -> String {
    let mut out = String::with_capacity(4096);
    out.push_str(
        r#"#ifndef NC_SSO_RUNTIME_H
#define NC_SSO_RUNTIME_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NC_SSO_INLINE_CAP  23u
#define NC_SSO_INLINE_FLAG 0x80u
#define NC_SSO_LEN_MASK    0x7Fu

/*
 * 24-byte Small String Optimization (SSO) value on 64-bit targets.
 * Both union members place `meta` at byte offset 23:
 *   - inline: (meta & 0x80) != 0, length = (meta & 0x7F) in 0..=23.
 *   - heap:   (meta & 0x80) == 0, owned heap buffer in `ptr` of length `len`.
 */
typedef struct nc_sso_inline_s {
    char data[NC_SSO_INLINE_CAP];
    uint8_t meta;
} nc_sso_inline_t;

typedef struct nc_sso_heap_s {
    char *ptr;
    size_t len;
    uint8_t _pad[6];
    uint8_t cap_or_rc;
    uint8_t meta;
} nc_sso_heap_t;

typedef union nc_sso_str_u {
    nc_sso_inline_t inln;
    nc_sso_heap_t heap;
} nc_sso_str_t;

/* Compile-time size check compatible with strict ISO C99. */
typedef char nc_sso_size_check_24_[(sizeof(nc_sso_str_t) == 24u) ? 1 : -1];

static inline int nc_sso_is_inline(const nc_sso_str_t *s) {
    return (s->inln.meta & NC_SSO_INLINE_FLAG) != 0u;
}

static inline nc_sso_str_t nc_sso_empty(void) {
    nc_sso_str_t s;
    memset(&s, 0, sizeof(s));
    s.inln.meta = NC_SSO_INLINE_FLAG;
    return s;
}

static inline nc_sso_str_t nc_sso_from_parts(const char *data, size_t len) {
    nc_sso_str_t s;
    memset(&s, 0, sizeof(s));
    if (len == 0u) {
        s.inln.meta = NC_SSO_INLINE_FLAG;
        return s;
    }
    if (len <= NC_SSO_INLINE_CAP) {
        if (data != NULL) {
            memcpy(s.inln.data, data, len);
        }
        if (len < NC_SSO_INLINE_CAP) {
            s.inln.data[len] = '\0';
        }
        s.inln.meta = (uint8_t)(NC_SSO_INLINE_FLAG | (uint8_t)len);
        return s;
    }
    s.heap.ptr = (char *)malloc(len + 1u);
    if (s.heap.ptr == NULL) {
        s.inln.meta = NC_SSO_INLINE_FLAG;
        return s;
    }
    if (data != NULL) {
        memcpy(s.heap.ptr, data, len);
    }
    s.heap.ptr[len] = '\0';
    s.heap.len = len;
    s.heap.cap_or_rc = 1u;
    s.heap.meta = 0u;
    return s;
}

static inline nc_sso_str_t nc_sso_from_cstr(const char *cstr) {
    if (cstr == NULL) {
        return nc_sso_empty();
    }
    return nc_sso_from_parts(cstr, strlen(cstr));
}

static inline const char *nc_sso_data(const nc_sso_str_t *s) {
    if (nc_sso_is_inline(s)) {
        return s->inln.data;
    }
    return (s->heap.ptr != NULL) ? s->heap.ptr : "";
}

static inline size_t nc_sso_len(const nc_sso_str_t *s) {
    if (nc_sso_is_inline(s)) {
        return (size_t)(s->inln.meta & NC_SSO_LEN_MASK);
    }
    return s->heap.len;
}

static inline int nc_sso_eq(const nc_sso_str_t *a, const nc_sso_str_t *b) {
    size_t la = nc_sso_len(a);
    size_t lb = nc_sso_len(b);
    if (la != lb) {
        return 0;
    }
    if (la == 0u) {
        return 1;
    }
    return memcmp(nc_sso_data(a), nc_sso_data(b), la) == 0;
}

static inline void nc_sso_drop(nc_sso_str_t *s) {
    if (s == NULL) {
        return;
    }
    if (!nc_sso_is_inline(s) && s->heap.ptr != NULL) {
        free(s->heap.ptr);
    }
    *s = nc_sso_empty();
}

/*
 * Concatenates a string literal/prefix with a signed 64-bit integer using a
 * stack 2-digit reverse conversion loop. Zero heap allocations when the total
 * byte length is <= 23. INT64_MIN is handled without signed overflow UB.
 */
static inline nc_sso_str_t nc_sso_concat_lit_i64(
    const char *prefix,
    size_t prefix_len,
    int64_t val
) {
    static const char nc_sso_digits2[201] =
        "0001020304050607080910111213141516171819"
        "2021222324252627282930313233343536373839"
        "4041424344454647484950515253545556575859"
        "6061626364656667686970717273747576777879"
        "8081828384858687888990919293949596979899";

    char num_buf[24];
    size_t pos = sizeof(num_buf);
    uint64_t mag;
    int neg = 0;
    size_t num_len;
    size_t total_len;

    if (val < 0) {
        neg = 1;
        /* Avoid UB on INT64_MIN: -(val + 1) is always in [0, INT64_MAX]. */
        mag = (uint64_t)(-(val + 1)) + 1u;
    } else {
        mag = (uint64_t)val;
    }

    while (mag >= 100u) {
        unsigned idx = (unsigned)(mag % 100u) * 2u;
        mag /= 100u;
        pos -= 2u;
        num_buf[pos] = nc_sso_digits2[idx];
        num_buf[pos + 1u] = nc_sso_digits2[idx + 1u];
    }
    if (mag >= 10u) {
        unsigned idx = (unsigned)mag * 2u;
        pos -= 2u;
        num_buf[pos] = nc_sso_digits2[idx];
        num_buf[pos + 1u] = nc_sso_digits2[idx + 1u];
    } else {
        pos -= 1u;
        num_buf[pos] = (char)('0' + (char)mag);
    }
    if (neg) {
        pos -= 1u;
        num_buf[pos] = '-';
    }

    num_len = sizeof(num_buf) - pos;
    total_len = prefix_len + num_len;

    if (total_len <= NC_SSO_INLINE_CAP) {
        nc_sso_str_t s;
        memset(&s, 0, sizeof(s));
        if (prefix != NULL && prefix_len > 0u) {
            memcpy(s.inln.data, prefix, prefix_len);
        }
        memcpy(s.inln.data + prefix_len, num_buf + pos, num_len);
        if (total_len < NC_SSO_INLINE_CAP) {
            s.inln.data[total_len] = '\0';
        }
        s.inln.meta = (uint8_t)(NC_SSO_INLINE_FLAG | (uint8_t)total_len);
        return s;
    }

    {
        nc_sso_str_t s;
        memset(&s, 0, sizeof(s));
        s.heap.ptr = (char *)malloc(total_len + 1u);
        if (s.heap.ptr == NULL) {
            s.inln.meta = NC_SSO_INLINE_FLAG;
            return s;
        }
        if (prefix != NULL && prefix_len > 0u) {
            memcpy(s.heap.ptr, prefix, prefix_len);
        }
        memcpy(s.heap.ptr + prefix_len, num_buf + pos, num_len);
        s.heap.ptr[total_len] = '\0';
        s.heap.len = total_len;
        s.heap.cap_or_rc = 1u;
        s.heap.meta = 0u;
        return s;
    }
}

#ifdef __cplusplus
}
#endif

#endif /* NC_SSO_RUNTIME_H */
"#,
    );
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_cap_is_23() {
        assert_eq!(SSO_INLINE_CAP, 23);
    }

    #[test]
    fn default_config_matches_24_byte_layout() {
        let cfg = SsoConfig::default();
        assert_eq!(cfg.inline_cap, 23);
        assert_eq!(cfg.alignment, 8);
    }

    #[test]
    fn eligibility_boundaries() {
        assert!(is_sso_eligible(0));
        assert!(is_sso_eligible(1));
        assert!(is_sso_eligible(22));
        assert!(is_sso_eligible(23));
        assert!(!is_sso_eligible(24));
        assert!(!is_sso_eligible(128));
    }

    #[test]
    fn estimate_savings_counts_inline_and_heap() {
        assert_eq!(estimate_heap_savings(&[]), (0, 0));
        assert_eq!(estimate_heap_savings(&[0, 5, 23, 24, 100]), (3, 2));
        assert_eq!(estimate_heap_savings(&[1, 10, 23]), (3, 0));
        assert_eq!(estimate_heap_savings(&[24, 25, 64]), (0, 3));
    }

    #[test]
    fn emitted_c99_contains_guards_layout_and_helpers() {
        let c = emit_sso_runtime_c();

        // Include guards & C99 headers
        assert!(c.contains("#ifndef NC_SSO_RUNTIME_H"));
        assert!(c.contains("#define NC_SSO_RUNTIME_H"));
        assert!(c.contains("#endif /* NC_SSO_RUNTIME_H */"));
        assert!(c.contains("#include <stddef.h>"));
        assert!(c.contains("#include <stdint.h>"));
        assert!(c.contains("#include <stdlib.h>"));
        assert!(c.contains("#include <string.h>"));

        // 24-byte layout & flags
        assert!(c.contains("NC_SSO_INLINE_CAP  23u"));
        assert!(c.contains("NC_SSO_INLINE_FLAG 0x80u"));
        assert!(c.contains("char data[NC_SSO_INLINE_CAP];"));
        assert!(c.contains("char *ptr;"));
        assert!(c.contains("size_t len;"));
        assert!(c.contains("uint8_t cap_or_rc;"));
        assert!(c.contains("uint8_t meta;"));
        assert!(c.contains("sizeof(nc_sso_str_t) == 24u"));

        // Required helper functions
        for sym in [
            "nc_sso_empty",
            "nc_sso_from_parts",
            "nc_sso_from_cstr",
            "nc_sso_concat_lit_i64",
            "nc_sso_data",
            "nc_sso_len",
            "nc_sso_eq",
            "nc_sso_drop",
        ] {
            assert!(c.contains(sym), "missing symbol: {sym}");
        }

        // UB-free INT64_MIN handling & 2-digit reverse loop
        assert!(c.contains("-(val + 1)"));
        assert!(c.contains("nc_sso_digits2"));
        assert!(c.contains("mag >= 100u"));
    }
}
