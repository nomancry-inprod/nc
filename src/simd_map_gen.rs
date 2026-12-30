//! P2: SIMD HashMap Control Bytes (SwissTable-style) generator.
//!
//! Zero-dependency (`std`-only) module providing portable reference helpers
//! and an ISO C99 code emitter with SSE2, ARM NEON, and 64-bit SWAR fallback
//! paths for 16-slot SwissTable control-byte groups.
//!
//! Control-byte encoding:
//! - `0x00..=0x7F`: occupied slot holding 7-bit H2 fingerprint (MSB = 0)
//! - `0x80`: [`CTRL_EMPTY`] (never occupied)
//! - `0xFE`: [`CTRL_DELETED`] (tombstone)
//! - `0xFF`: sentinel (reserved in C header for probe-end markers)
//!
//! Existing SipHash-1-3 hashing is left completely untouched.

/// Control byte marking a slot that has never been occupied.
pub const CTRL_EMPTY: u8 = 0x80;

/// Control byte marking a deleted (tombstone) slot.
pub const CTRL_DELETED: u8 = 0xFE;

/// Number of control bytes scanned in parallel per group.
pub const CTRL_GROUP_WIDTH: usize = 16;

/// Extracts the 7-bit SwissTable H2 fingerprint from the top bits of a 64-bit hash.
///
/// The MSB is always masked to 0 (`0..=127`), so an H2 tag can never collide
/// with [`CTRL_EMPTY`] (`0x80`), [`CTRL_DELETED`] (`0xFE`), or sentinel (`0xFF`).
#[inline]
pub fn h2_tag(hash: u64) -> u8 {
    ((hash >> 57) as u8) & 0x7F
}

/// Portable 16-lane group matcher returning a bitmask where bit `i` is set iff
/// `ctrl[i] == tag`.
#[inline]
pub fn match_group_portable(ctrl: &[u8; CTRL_GROUP_WIDTH], tag: u8) -> u16 {
    let mut mask: u16 = 0;
    let mut i = 0;
    while i < CTRL_GROUP_WIDTH {
        if ctrl[i] == tag {
            mask |= 1u16 << i;
        }
        i += 1;
    }
    mask
}

/// Emits strict ISO C99 SwissTable control-byte helpers with compile-time
/// dispatch for SSE2 (`__SSE2__`), ARM NEON (`__ARM_NEON`), and a portable
/// 64-bit SWAR fallback.
///
/// Emitted symbols:
/// - `nc_ctrl_t`
/// - `NC_CTRL_EMPTY`, `NC_CTRL_DELETED`, `NC_CTRL_GROUP_WIDTH`
/// - `nc_h2_tag`
/// - `nc_ctrl_match_mask`
/// - `nc_ctrl_empty_mask`
///
/// SipHash-1-3 is intentionally untouched and continues to supply the 64-bit hash.
pub fn emit_swisstable_ctrl_c() -> String {
    r#"/* === Nomancry P2: SwissTable-style SIMD Control Bytes (ISO C99) === */
/* Note: SipHash-1-3 hashing is intentionally left untouched. */
#ifndef NC_SWISSTABLE_CTRL_H
#define NC_SWISSTABLE_CTRL_H

#include <stdint.h>

#if defined(__SSE2__)
#include <emmintrin.h>
#elif defined(__ARM_NEON)
#include <arm_neon.h>
#endif

typedef uint8_t nc_ctrl_t;

#define NC_CTRL_EMPTY       ((nc_ctrl_t)0x80u)
#define NC_CTRL_DELETED     ((nc_ctrl_t)0xFEu)
#define NC_CTRL_GROUP_WIDTH 16u

/* Extract top 7 bits of a 64-bit hash (MSB always 0; never collides with EMPTY/DELETED). */
static inline nc_ctrl_t nc_h2_tag(uint64_t hash) {
    return (nc_ctrl_t)((hash >> 57) & 0x7Fu);
}

#if defined(__SSE2__)

static inline uint16_t nc_ctrl_match_mask(const nc_ctrl_t ctrl[NC_CTRL_GROUP_WIDTH], nc_ctrl_t tag) {
    __m128i group = _mm_loadu_si128((const __m128i *)(const void *)ctrl);
    __m128i needle = _mm_set1_epi8((char)tag);
    return (uint16_t)_mm_movemask_epi8(_mm_cmpeq_epi8(group, needle));
}

#elif defined(__ARM_NEON)

static inline uint16_t nc_ctrl_match_mask(const nc_ctrl_t ctrl[NC_CTRL_GROUP_WIDTH], nc_ctrl_t tag) {
    static const uint8_t weights[8] = {1u, 2u, 4u, 8u, 16u, 32u, 64u, 128u};
    uint8x16_t group = vld1q_u8(ctrl);
    uint8x16_t needle = vdupq_n_u8(tag);
    uint8x16_t cmp = vceqq_u8(group, needle);
    uint8x8_t w = vld1_u8(weights);
    uint8x8_t lo = vand_u8(vget_low_u8(cmp), w);
    uint8x8_t hi = vand_u8(vget_high_u8(cmp), w);
    uint8x8_t p_lo = vpadd_u8(lo, lo);
    uint8x8_t p_hi = vpadd_u8(hi, hi);
    p_lo = vpadd_u8(p_lo, p_lo);
    p_hi = vpadd_u8(p_hi, p_hi);
    p_lo = vpadd_u8(p_lo, p_lo);
    p_hi = vpadd_u8(p_hi, p_hi);
    return (uint16_t)vget_lane_u8(p_lo, 0) | ((uint16_t)vget_lane_u8(p_hi, 0) << 8);
}

#else /* Portable 64-bit SWAR fallback */

static inline uint64_t nc_ctrl_load_le64(const nc_ctrl_t *p) {
    return ((uint64_t)p[0])
         | ((uint64_t)p[1] << 8)
         | ((uint64_t)p[2] << 16)
         | ((uint64_t)p[3] << 24)
         | ((uint64_t)p[4] << 32)
         | ((uint64_t)p[5] << 40)
         | ((uint64_t)p[6] << 48)
         | ((uint64_t)p[7] << 56);
}

static inline uint16_t nc_ctrl_swar_match_u64(uint64_t word, nc_ctrl_t tag) {
    uint64_t broadcast = UINT64_C(0x0101010101010101) * (uint64_t)tag;
    uint64_t x = word ^ broadcast;
    uint64_t msb = ((x - UINT64_C(0x0101010101010101)) & ~x) & UINT64_C(0x8080808080808080);
    uint64_t packed = ((msb >> 7) * UINT64_C(0x0102040810204080)) >> 56;
    return (uint16_t)(packed & 0xFFu);
}

static inline uint16_t nc_ctrl_match_mask(const nc_ctrl_t ctrl[NC_CTRL_GROUP_WIDTH], nc_ctrl_t tag) {
    uint16_t lo = nc_ctrl_swar_match_u64(nc_ctrl_load_le64(ctrl), tag);
    uint16_t hi = nc_ctrl_swar_match_u64(nc_ctrl_load_le64(ctrl + 8), tag);
    return (uint16_t)(lo | (uint16_t)(hi << 8));
}

#endif

static inline uint16_t nc_ctrl_empty_mask(const nc_ctrl_t ctrl[NC_CTRL_GROUP_WIDTH]) {
    return nc_ctrl_match_mask(ctrl, NC_CTRL_EMPTY);
}

#endif /* NC_SWISSTABLE_CTRL_H */
"#
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constants_match_spec() {
        assert_eq!(CTRL_EMPTY, 0x80);
        assert_eq!(CTRL_DELETED, 0xFE);
        assert_eq!(CTRL_GROUP_WIDTH, 16);
    }

    #[test]
    fn h2_tag_is_always_in_7bit_range() {
        let samples = [
            0u64,
            1u64,
            0x01FF_FFFF_FFFF_FFFFu64,
            0x0200_0000_0000_0000u64,
            0x7FFF_FFFF_FFFF_FFFFu64,
            0x8000_0000_0000_0000u64,
            0xFE00_0000_0000_0000u64,
            u64::MAX,
        ];
        for h in samples {
            let tag = h2_tag(h);
            assert!(tag <= 0x7F, "tag {} out of 0..=127 for hash {:#x}", tag, h);
            assert_eq!(tag & 0x80, 0);
            assert_ne!(tag, CTRL_EMPTY);
            assert_ne!(tag, CTRL_DELETED);
        }
        assert_eq!(h2_tag(0), 0);
        assert_eq!(h2_tag(u64::MAX), 0x7F);
        assert_eq!(h2_tag(0x55u64 << 57), 0x55);
    }

    #[test]
    fn match_group_portable_exact_bitmasks() {
        let ctrl = [
            0x01, CTRL_EMPTY, 0x01, CTRL_DELETED,
            0x7F, 0x00, 0x01, CTRL_EMPTY,
            0x42, CTRL_DELETED, 0x7F, 0x02,
            0x00, 0x01, CTRL_EMPTY, 0x7F,
        ];

        assert_eq!(match_group_portable(&ctrl, 0x01), (1 << 0) | (1 << 2) | (1 << 6) | (1 << 13));
        assert_eq!(match_group_portable(&ctrl, 0x7F), (1 << 4) | (1 << 10) | (1 << 15));
        assert_eq!(match_group_portable(&ctrl, 0x00), (1 << 5) | (1 << 12));
        assert_eq!(match_group_portable(&ctrl, 0x42), 1 << 8);
        assert_eq!(match_group_portable(&ctrl, 0x33), 0);
    }

    #[test]
    fn match_group_portable_separates_empty_and_deleted() {
        let ctrl = [
            CTRL_EMPTY, CTRL_DELETED, 0x00, 0x7F,
            CTRL_EMPTY, CTRL_EMPTY, CTRL_DELETED, 0x7E,
            0x01, CTRL_DELETED, CTRL_EMPTY, 0x02,
            CTRL_DELETED, 0x7F, CTRL_EMPTY, CTRL_DELETED,
        ];

        let empty = match_group_portable(&ctrl, CTRL_EMPTY);
        let deleted = match_group_portable(&ctrl, CTRL_DELETED);

        assert_eq!(empty, (1 << 0) | (1 << 4) | (1 << 5) | (1 << 10) | (1 << 14));
        assert_eq!(deleted, (1 << 1) | (1 << 6) | (1 << 9) | (1 << 12) | (1 << 15));
        assert_eq!(empty & deleted, 0);

        for tag in 0u8..=0x7F {
            let m = match_group_portable(&ctrl, tag);
            assert_eq!(m & empty, 0);
            assert_eq!(m & deleted, 0);
        }
    }

    #[test]
    fn match_group_portable_all_same() {
        let all_empty = [CTRL_EMPTY; CTRL_GROUP_WIDTH];
        assert_eq!(match_group_portable(&all_empty, CTRL_EMPTY), 0xFFFF);
        assert_eq!(match_group_portable(&all_empty, CTRL_DELETED), 0x0000);
        assert_eq!(match_group_portable(&all_empty, 0x00), 0x0000);
    }

    #[test]
    fn emit_swisstable_ctrl_c_contains_required_symbols_and_guards() {
        let code = emit_swisstable_ctrl_c();

        for sym in [
            "nc_ctrl_t",
            "NC_CTRL_EMPTY",
            "NC_CTRL_DELETED",
            "NC_CTRL_GROUP_WIDTH",
            "nc_h2_tag",
            "nc_ctrl_match_mask",
            "nc_ctrl_empty_mask",
        ] {
            assert!(code.contains(sym), "missing symbol: {sym}");
        }

        for guard in [
            "defined(__SSE2__)",
            "defined(__ARM_NEON)",
            "<emmintrin.h>",
            "<arm_neon.h>",
            "_mm_cmpeq_epi8",
            "_mm_movemask_epi8",
            "vceqq_u8",
            "0x0101010101010101",
            "0x8080808080808080",
            "0x0102040810204080",
        ] {
            assert!(code.contains(guard), "missing guard/intrinsic: {guard}");
        }

        assert!(code.contains("0x80u"));
        assert!(code.contains("0xFEu"));
        assert!(code.contains("0x7Fu"));
    }
}
