/* Native Time-Series Storage & Gorilla Compression Engine for Nomancry (strict ISO C99).
 *
 * Features:
 *   - Bounds-checked MSB-first bit-level reader/writer (nc_tsdb_bitbuf_t)
 *   - Facebook Gorilla-style chunk encoder & decoder:
 *       * Timestamp delta-of-delta coding:
 *           0      : DoD == 0
 *           10 +7b : -63 <= DoD <= 64
 *           110+9b : -255 <= DoD <= 256
 *           1110+12b: -2047 <= DoD <= 2048
 *           11110+32b: signed 32-bit DoD
 *           11111+64b: full 64-bit DoD
 *       * IEEE-754 double XOR compression via memcpy to uint64_t
 *         (strict-aliasing safe, lossless for negatives/subnormals/-0.0/Inf/NaN)
 *         with leading/trailing zero bit window reuse
 *   - Multi-chunk series store (nc_tsdb_series_t):
 *       * Out-of-order timestamp rejection (NC_TSDB_ERR_OOO)
 *       * Time-range query [start_ts, end_ts] with chunk pruning
 *       * Rollup downsampling aggregations: MIN, MAX, SUM, AVG, COUNT, RATE
 *   - Header-only, ALL functions static inline, zero external deps, NO -lm
 *   - Co-includable with nc_rt.h; compiles cleanly under -std=c99 -Wall -Wextra -Werror
 */

#ifndef NC_TSDB_H
#define NC_TSDB_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#if defined(__clang__)
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wunused-function"
#elif defined(__GNUC__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#define NC_TSDB_OK           0
#define NC_TSDB_EOF          1
#define NC_TSDB_ERR_ARG      (-1)
#define NC_TSDB_ERR_NOMEM    (-2)
#define NC_TSDB_ERR_OOO      (-3)
#define NC_TSDB_ERR_TRUNC    (-4)
#define NC_TSDB_ERR_FULL     (-5)
#define NC_TSDB_ERR_CORRUPT  (-6)

#define NC_TSDB_DEFAULT_CHUNK_CAP 1024u

typedef struct {
    int64_t ts;
    double value;
} nc_tsdb_sample_t;

typedef enum {
    NC_TSDB_AGG_MIN   = 0,
    NC_TSDB_AGG_MAX   = 1,
    NC_TSDB_AGG_SUM   = 2,
    NC_TSDB_AGG_AVG   = 3,
    NC_TSDB_AGG_COUNT = 4,
    NC_TSDB_AGG_RATE  = 5
} nc_tsdb_agg_t;

typedef struct {
    int64_t bucket_start;
    int64_t bucket_end;
    size_t count;
    double value;
} nc_tsdb_bucket_t;

/* ---- Portable pure-C99 bit & strict-aliasing helpers ---- */

static inline uint64_t nc_tsdb_double_to_u64_(double d) {
    uint64_t u = 0;
    memcpy(&u, &d, sizeof(u));
    return u;
}

static inline double nc_tsdb_u64_to_double_(uint64_t u) {
    double d = 0.0;
    memcpy(&d, &u, sizeof(d));
    return d;
}

/* Precondition: x != 0 */
static inline uint8_t nc_tsdb_clz64_(uint64_t x) {
    uint8_t n = 0;
    if ((x & 0xFFFFFFFF00000000ULL) == 0) { n += 32; x <<= 32; }
    if ((x & 0xFFFF000000000000ULL) == 0) { n += 16; x <<= 16; }
    if ((x & 0xFF00000000000000ULL) == 0) { n += 8;  x <<= 8;  }
    if ((x & 0xF000000000000000ULL) == 0) { n += 4;  x <<= 4;  }
    if ((x & 0xC000000000000000ULL) == 0) { n += 2;  x <<= 2;  }
    if ((x & 0x8000000000000000ULL) == 0) { n += 1; }
    return n;
}

/* Precondition: x != 0 */
static inline uint8_t nc_tsdb_ctz64_(uint64_t x) {
    uint8_t n = 0;
    if ((x & 0x00000000FFFFFFFFULL) == 0) { n += 32; x >>= 32; }
    if ((x & 0x000000000000FFFFULL) == 0) { n += 16; x >>= 16; }
    if ((x & 0x00000000000000FFULL) == 0) { n += 8;  x >>= 8;  }
    if ((x & 0x000000000000000FULL) == 0) { n += 4;  x >>= 4;  }
    if ((x & 0x0000000000000003ULL) == 0) { n += 2;  x >>= 2;  }
    if ((x & 0x0000000000000001ULL) == 0) { n += 1; }
    return n;
}

/* ---- 1. Bounds-checked bit-level buffer (nc_tsdb_bitbuf_t) ---- */

typedef struct {
    uint8_t* data;
    size_t cap_bytes;
    size_t bit_pos;
    size_t bit_len;
    int owns_buf;
} nc_tsdb_bitbuf_t;

static inline int nc_tsdb_bitbuf_init(nc_tsdb_bitbuf_t* bb,
                                          size_t initial_bytes) {
    size_t cap = initial_bytes ? initial_bytes : 64u;
    if (!bb) {
        return NC_TSDB_ERR_ARG;
    }
    bb->data = (uint8_t*)calloc(cap, 1u);
    if (!bb->data) {
        bb->cap_bytes = 0;
        bb->bit_pos = 0;
        bb->bit_len = 0;
        bb->owns_buf = 0;
        return NC_TSDB_ERR_NOMEM;
    }
    bb->cap_bytes = cap;
    bb->bit_pos = 0;
    bb->bit_len = 0;
    bb->owns_buf = 1;
    return NC_TSDB_OK;
}

static inline int nc_tsdb_bitbuf_init_fixed(nc_tsdb_bitbuf_t* bb,
                                                uint8_t* buf,
                                                size_t cap_bytes) {
    if (!bb || (!buf && cap_bytes > 0)) {
        return NC_TSDB_ERR_ARG;
    }
    bb->data = buf;
    bb->cap_bytes = cap_bytes;
    bb->bit_pos = 0;
    bb->bit_len = 0;
    bb->owns_buf = 0;
    if (buf && cap_bytes > 0) {
        memset(buf, 0, cap_bytes);
    }
    return NC_TSDB_OK;
}

static inline int nc_tsdb_bitbuf_init_reader(nc_tsdb_bitbuf_t* bb,
                                                 const uint8_t* buf,
                                                 size_t byte_len,
                                                 size_t valid_bits) {
    size_t max_bits;
    if (!bb || (!buf && byte_len > 0)) {
        return NC_TSDB_ERR_ARG;
    }
    if (byte_len > (size_t)(-1) / 8u) {
        return NC_TSDB_ERR_ARG;
    }
    max_bits = byte_len * 8u;
    if (valid_bits > max_bits) {
        return NC_TSDB_ERR_ARG;
    }
    /* Read-only view: never mutates data. */
    bb->data = (uint8_t*)(uintptr_t)buf;
    bb->cap_bytes = byte_len;
    bb->bit_pos = 0;
    bb->bit_len = valid_bits;
    bb->owns_buf = 0;
    return NC_TSDB_OK;
}

static inline void nc_tsdb_bitbuf_destroy(nc_tsdb_bitbuf_t* bb) {
    if (!bb) {
        return;
    }
    if (bb->owns_buf && bb->data) {
        free(bb->data);
    }
    bb->data = NULL;
    bb->cap_bytes = 0;
    bb->bit_pos = 0;
    bb->bit_len = 0;
    bb->owns_buf = 0;
}

static inline void nc_tsdb_bitbuf_reset_read(nc_tsdb_bitbuf_t* bb) {
    if (bb) {
        bb->bit_pos = 0;
    }
}

static inline void nc_tsdb_bitbuf_clear(nc_tsdb_bitbuf_t* bb) {
    if (!bb) {
        return;
    }
    if (bb->data && bb->cap_bytes > 0) {
        memset(bb->data, 0, bb->cap_bytes);
    }
    bb->bit_pos = 0;
    bb->bit_len = 0;
}

static inline size_t nc_tsdb_bitbuf_bytes_used(const nc_tsdb_bitbuf_t* bb) {
    if (!bb || bb->bit_len == 0) {
        return 0;
    }
    return (bb->bit_len + 7u) / 8u;
}

static inline int nc_tsdb_bitbuf_ensure_(nc_tsdb_bitbuf_t* bb,
                                             size_t extra_bits) {
    size_t needed_bits;
    size_t needed_bytes;
    size_t new_cap;
    uint8_t* grown;

    if (extra_bits > (size_t)(-1) - bb->bit_len) {
        return NC_TSDB_ERR_FULL;
    }
    needed_bits = bb->bit_len + extra_bits;
    needed_bytes = (needed_bits + 7u) / 8u;
    if (needed_bytes <= bb->cap_bytes) {
        return NC_TSDB_OK;
    }
    if (!bb->owns_buf) {
        return NC_TSDB_ERR_FULL;
    }
    new_cap = bb->cap_bytes ? bb->cap_bytes : 64u;
    while (new_cap < needed_bytes) {
        if (new_cap > (size_t)(-1) / 2u) {
            new_cap = needed_bytes;
            break;
        }
        new_cap *= 2u;
    }
    grown = (uint8_t*)realloc(bb->data, new_cap);
    if (!grown) {
        return NC_TSDB_ERR_NOMEM;
    }
    memset(grown + bb->cap_bytes, 0, new_cap - bb->cap_bytes);
    bb->data = grown;
    bb->cap_bytes = new_cap;
    return NC_TSDB_OK;
}

static inline int nc_tsdb_bitbuf_write_bit(nc_tsdb_bitbuf_t* bb,
                                               uint8_t bit) {
    int rc;
    size_t byte_idx;
    unsigned shift;

    if (!bb) {
        return NC_TSDB_ERR_ARG;
    }
    rc = nc_tsdb_bitbuf_ensure_(bb, 1u);
    if (rc != NC_TSDB_OK) {
        return rc;
    }
    byte_idx = bb->bit_len >> 3;
    shift = (unsigned)(7u - (bb->bit_len & 7u));
    if (bit & 1u) {
        bb->data[byte_idx] |= (uint8_t)(1u << shift);
    } else {
        bb->data[byte_idx] &= (uint8_t)(~(1u << shift));
    }
    bb->bit_len += 1u;
    return NC_TSDB_OK;
}

static inline int nc_tsdb_bitbuf_write_bits(nc_tsdb_bitbuf_t* bb,
                                                uint64_t val,
                                                unsigned nbits) {
    int rc;
    unsigned remaining;
    uint64_t masked;

    if (!bb || nbits > 64u) {
        return NC_TSDB_ERR_ARG;
    }
    if (nbits == 0u) {
        return NC_TSDB_OK;
    }
    rc = nc_tsdb_bitbuf_ensure_(bb, (size_t)nbits);
    if (rc != NC_TSDB_OK) {
        return rc;
    }
    if (nbits < 64u) {
        masked = val & ((1ULL << nbits) - 1ULL);
    } else {
        masked = val;
    }
    remaining = nbits;
    while (remaining > 0u) {
        size_t byte_idx = bb->bit_len >> 3;
        unsigned bit_off = (unsigned)(bb->bit_len & 7u);
        unsigned avail = 8u - bit_off;
        unsigned take = (remaining < avail) ? remaining : avail;
        unsigned shift_src = remaining - take;
        unsigned shift_dst = avail - take;
        uint8_t chunk;
        uint8_t mask;

        if (take == 8u) {
            mask = 0xFFu;
        } else {
            mask = (uint8_t)((1u << take) - 1u);
        }
        chunk = (uint8_t)((masked >> shift_src) & (uint64_t)mask);
        bb->data[byte_idx] &= (uint8_t)(~(unsigned)(mask << shift_dst));
        bb->data[byte_idx] |= (uint8_t)(chunk << shift_dst);
        bb->bit_len += (size_t)take;
        remaining -= take;
    }
    return NC_TSDB_OK;
}

static inline int nc_tsdb_bitbuf_read_bit(nc_tsdb_bitbuf_t* bb,
                                              uint8_t* bit_out) {
    size_t byte_idx;
    unsigned shift;

    if (!bb || !bit_out) {
        return NC_TSDB_ERR_ARG;
    }
    if (bb->bit_pos >= bb->bit_len || !bb->data) {
        return NC_TSDB_ERR_TRUNC;
    }
    byte_idx = bb->bit_pos >> 3;
    shift = (unsigned)(7u - (bb->bit_pos & 7u));
    *bit_out = (uint8_t)((bb->data[byte_idx] >> shift) & 1u);
    bb->bit_pos += 1u;
    return NC_TSDB_OK;
}

static inline int nc_tsdb_bitbuf_read_bits(nc_tsdb_bitbuf_t* bb,
                                               unsigned nbits,
                                               uint64_t* out) {
    uint64_t acc = 0;
    unsigned remaining;

    if (!bb || !out || nbits > 64u) {
        return NC_TSDB_ERR_ARG;
    }
    if (nbits == 0u) {
        *out = 0;
        return NC_TSDB_OK;
    }
    if (!bb->data || (size_t)nbits > bb->bit_len - bb->bit_pos) {
        return NC_TSDB_ERR_TRUNC;
    }
    remaining = nbits;
    while (remaining > 0u) {
        size_t byte_idx = bb->bit_pos >> 3;
        unsigned bit_off = (unsigned)(bb->bit_pos & 7u);
        unsigned avail = 8u - bit_off;
        unsigned take = (remaining < avail) ? remaining : avail;
        unsigned shift_src = avail - take;
        uint8_t mask = (take == 8u) ? 0xFFu : (uint8_t)((1u << take) - 1u);
        uint8_t chunk = (uint8_t)((bb->data[byte_idx] >> shift_src) & mask);

        acc = (acc << take) | (uint64_t)chunk;
        bb->bit_pos += (size_t)take;
        remaining -= take;
    }
    *out = acc;
    return NC_TSDB_OK;
}

/* ---- 2. Gorilla-style Chunk Encoder & Decoder ---- */

typedef struct {
    nc_tsdb_bitbuf_t bits;
    size_t count;
    int64_t first_ts;
    int64_t last_ts;
    int64_t prev_ts;
    int64_t prev_delta;
    uint64_t prev_val_bits;
    uint8_t prev_leading;
    uint8_t prev_trailing;
    int has_prev_xor;
} nc_tsdb_chunk_t;

static inline int nc_tsdb_chunk_init(nc_tsdb_chunk_t* chunk,
                                         size_t initial_bytes) {
    int rc;
    if (!chunk) {
        return NC_TSDB_ERR_ARG;
    }
    memset(chunk, 0, sizeof(*chunk));
    rc = nc_tsdb_bitbuf_init(&chunk->bits, initial_bytes ? initial_bytes : 128u);
    return rc;
}

static inline void nc_tsdb_chunk_destroy(nc_tsdb_chunk_t* chunk) {
    if (!chunk) {
        return;
    }
    nc_tsdb_bitbuf_destroy(&chunk->bits);
    memset(chunk, 0, sizeof(*chunk));
}

static inline void nc_tsdb_chunk_reset(nc_tsdb_chunk_t* chunk) {
    if (!chunk) {
        return;
    }
    nc_tsdb_bitbuf_clear(&chunk->bits);
    chunk->count = 0;
    chunk->first_ts = 0;
    chunk->last_ts = 0;
    chunk->prev_ts = 0;
    chunk->prev_delta = 0;
    chunk->prev_val_bits = 0;
    chunk->prev_leading = 0;
    chunk->prev_trailing = 0;
    chunk->has_prev_xor = 0;
}

static inline size_t nc_tsdb_chunk_raw_bytes(const nc_tsdb_chunk_t* chunk) {
    if (!chunk) {
        return 0;
    }
    return chunk->count * (sizeof(int64_t) + sizeof(double));
}

static inline size_t nc_tsdb_chunk_compressed_bytes(const nc_tsdb_chunk_t* chunk) {
    if (!chunk) {
        return 0;
    }
    return nc_tsdb_bitbuf_bytes_used(&chunk->bits);
}

static inline double nc_tsdb_chunk_compression_ratio(const nc_tsdb_chunk_t* chunk) {
    size_t raw;
    if (!chunk || chunk->count == 0) {
        return 0.0;
    }
    raw = nc_tsdb_chunk_raw_bytes(chunk);
    if (raw == 0) {
        return 0.0;
    }
    return (double)nc_tsdb_chunk_compressed_bytes(chunk) / (double)raw;
}

static inline int nc_tsdb_encode_dod_(nc_tsdb_bitbuf_t* bb,
                                          int64_t dod) {
    int rc;
    if (dod == 0) {
        return nc_tsdb_bitbuf_write_bit(bb, 0u);
    }
    if (dod >= -63 && dod <= 64) {
        rc = nc_tsdb_bitbuf_write_bits(bb, 0x2ULL, 2u); /* 10 */
        if (rc != NC_TSDB_OK) return rc;
        return nc_tsdb_bitbuf_write_bits(bb, (uint64_t)(dod + 63), 7u);
    }
    if (dod >= -255 && dod <= 256) {
        rc = nc_tsdb_bitbuf_write_bits(bb, 0x6ULL, 3u); /* 110 */
        if (rc != NC_TSDB_OK) return rc;
        return nc_tsdb_bitbuf_write_bits(bb, (uint64_t)(dod + 255), 9u);
    }
    if (dod >= -2047 && dod <= 2048) {
        rc = nc_tsdb_bitbuf_write_bits(bb, 0xEULL, 4u); /* 1110 */
        if (rc != NC_TSDB_OK) return rc;
        return nc_tsdb_bitbuf_write_bits(bb, (uint64_t)(dod + 2047), 12u);
    }
    if (dod >= (-2147483647LL - 1LL) && dod <= 2147483647LL) {
        uint32_t u32 = (uint32_t)(int32_t)dod;
        rc = nc_tsdb_bitbuf_write_bits(bb, 0x1EULL, 5u); /* 11110 */
        if (rc != NC_TSDB_OK) return rc;
        return nc_tsdb_bitbuf_write_bits(bb, (uint64_t)u32, 32u);
    }
    rc = nc_tsdb_bitbuf_write_bits(bb, 0x1FULL, 5u); /* 11111 */
    if (rc != NC_TSDB_OK) return rc;
    return nc_tsdb_bitbuf_write_bits(bb, (uint64_t)dod, 64u);
}

static inline int nc_tsdb_decode_dod_(nc_tsdb_bitbuf_t* bb,
                                          int64_t* dod_out) {
    uint8_t b = 0;
    uint64_t v = 0;
    int rc;

    rc = nc_tsdb_bitbuf_read_bit(bb, &b);
    if (rc != NC_TSDB_OK) return rc;
    if (b == 0u) {
        *dod_out = 0;
        return NC_TSDB_OK;
    }

    rc = nc_tsdb_bitbuf_read_bit(bb, &b);
    if (rc != NC_TSDB_OK) return rc;
    if (b == 0u) {
        /* 10 + 7b */
        rc = nc_tsdb_bitbuf_read_bits(bb, 7u, &v);
        if (rc != NC_TSDB_OK) return rc;
        *dod_out = (int64_t)v - 63;
        return NC_TSDB_OK;
    }

    rc = nc_tsdb_bitbuf_read_bit(bb, &b);
    if (rc != NC_TSDB_OK) return rc;
    if (b == 0u) {
        /* 110 + 9b */
        rc = nc_tsdb_bitbuf_read_bits(bb, 9u, &v);
        if (rc != NC_TSDB_OK) return rc;
        *dod_out = (int64_t)v - 255;
        return NC_TSDB_OK;
    }

    rc = nc_tsdb_bitbuf_read_bit(bb, &b);
    if (rc != NC_TSDB_OK) return rc;
    if (b == 0u) {
        /* 1110 + 12b */
        rc = nc_tsdb_bitbuf_read_bits(bb, 12u, &v);
        if (rc != NC_TSDB_OK) return rc;
        *dod_out = (int64_t)v - 2047;
        return NC_TSDB_OK;
    }

    rc = nc_tsdb_bitbuf_read_bit(bb, &b);
    if (rc != NC_TSDB_OK) return rc;
    if (b == 0u) {
        /* 11110 + 32b signed */
        uint32_t u32;
        rc = nc_tsdb_bitbuf_read_bits(bb, 32u, &v);
        if (rc != NC_TSDB_OK) return rc;
        u32 = (uint32_t)v;
        *dod_out = (int64_t)(int32_t)u32;
        return NC_TSDB_OK;
    }

    /* 11111 + 64b signed */
    rc = nc_tsdb_bitbuf_read_bits(bb, 64u, &v);
    if (rc != NC_TSDB_OK) return rc;
    *dod_out = (int64_t)v;
    return NC_TSDB_OK;
}

static inline int nc_tsdb_encode_xor_value_(nc_tsdb_chunk_t* chunk,
                                                uint64_t curr_bits) {
    uint64_t xor_val = curr_bits ^ chunk->prev_val_bits;
    uint8_t leading;
    uint8_t trailing;
    unsigned sig_bits;
    int rc;

    if (xor_val == 0ULL) {
        return nc_tsdb_bitbuf_write_bit(&chunk->bits, 0u);
    }

    rc = nc_tsdb_bitbuf_write_bit(&chunk->bits, 1u);
    if (rc != NC_TSDB_OK) return rc;

    leading = nc_tsdb_clz64_(xor_val);
    trailing = nc_tsdb_ctz64_(xor_val);
    if (leading > 31u) {
        leading = 31u;
    }

    if (chunk->has_prev_xor &&
        leading >= chunk->prev_leading &&
        trailing >= chunk->prev_trailing) {
        /* Reuse previous leading/trailing window: control bit 0 */
        rc = nc_tsdb_bitbuf_write_bit(&chunk->bits, 0u);
        if (rc != NC_TSDB_OK) return rc;
        sig_bits = (unsigned)(64u - chunk->prev_leading - chunk->prev_trailing);
        return nc_tsdb_bitbuf_write_bits(&chunk->bits,
                                             xor_val >> chunk->prev_trailing,
                                             sig_bits);
    }

    /* New window: control bit 1 + 5b leading + 6b (sig_bits - 1) + sig_bits */
    sig_bits = (unsigned)(64u - leading - trailing);
    rc = nc_tsdb_bitbuf_write_bit(&chunk->bits, 1u);
    if (rc != NC_TSDB_OK) return rc;
    rc = nc_tsdb_bitbuf_write_bits(&chunk->bits, (uint64_t)leading, 5u);
    if (rc != NC_TSDB_OK) return rc;
    rc = nc_tsdb_bitbuf_write_bits(&chunk->bits, (uint64_t)(sig_bits - 1u), 6u);
    if (rc != NC_TSDB_OK) return rc;
    rc = nc_tsdb_bitbuf_write_bits(&chunk->bits, xor_val >> trailing, sig_bits);
    if (rc != NC_TSDB_OK) return rc;

    chunk->prev_leading = leading;
    chunk->prev_trailing = trailing;
    chunk->has_prev_xor = 1;
    return NC_TSDB_OK;
}

static inline int nc_tsdb_chunk_append(nc_tsdb_chunk_t* chunk,
                                           int64_t ts,
                                           double value) {
    uint64_t val_bits = nc_tsdb_double_to_u64_(value);
    size_t saved_bit_len;
    int rc;

    if (!chunk) {
        return NC_TSDB_ERR_ARG;
    }
    if (chunk->count > 0 && ts < chunk->last_ts) {
        return NC_TSDB_ERR_OOO;
    }

    saved_bit_len = chunk->bits.bit_len;

    if (chunk->count == 0) {
        rc = nc_tsdb_bitbuf_write_bits(&chunk->bits, (uint64_t)ts, 64u);
        if (rc != NC_TSDB_OK) { chunk->bits.bit_len = saved_bit_len; return rc; }
        rc = nc_tsdb_bitbuf_write_bits(&chunk->bits, val_bits, 64u);
        if (rc != NC_TSDB_OK) { chunk->bits.bit_len = saved_bit_len; return rc; }
        chunk->first_ts = ts;
        chunk->last_ts = ts;
        chunk->prev_ts = ts;
        chunk->prev_delta = 0;
        chunk->prev_val_bits = val_bits;
        chunk->count = 1u;
        return NC_TSDB_OK;
    }

    if (chunk->count == 1u) {
        int64_t delta = (int64_t)((uint64_t)ts - (uint64_t)chunk->prev_ts);
        rc = nc_tsdb_bitbuf_write_bits(&chunk->bits, (uint64_t)delta, 64u);
        if (rc != NC_TSDB_OK) { chunk->bits.bit_len = saved_bit_len; return rc; }
        rc = nc_tsdb_encode_xor_value_(chunk, val_bits);
        if (rc != NC_TSDB_OK) { chunk->bits.bit_len = saved_bit_len; return rc; }
        chunk->last_ts = ts;
        chunk->prev_ts = ts;
        chunk->prev_delta = delta;
        chunk->prev_val_bits = val_bits;
        chunk->count = 2u;
        return NC_TSDB_OK;
    }

    {
        int64_t delta = (int64_t)((uint64_t)ts - (uint64_t)chunk->prev_ts);
        int64_t dod = (int64_t)((uint64_t)delta - (uint64_t)chunk->prev_delta);
        uint8_t saved_lead = chunk->prev_leading;
        uint8_t saved_trail = chunk->prev_trailing;
        int saved_has_xor = chunk->has_prev_xor;

        rc = nc_tsdb_encode_dod_(&chunk->bits, dod);
        if (rc != NC_TSDB_OK) { chunk->bits.bit_len = saved_bit_len; return rc; }
        rc = nc_tsdb_encode_xor_value_(chunk, val_bits);
        if (rc != NC_TSDB_OK) {
            chunk->bits.bit_len = saved_bit_len;
            chunk->prev_leading = saved_lead;
            chunk->prev_trailing = saved_trail;
            chunk->has_prev_xor = saved_has_xor;
            return rc;
        }
        chunk->last_ts = ts;
        chunk->prev_ts = ts;
        chunk->prev_delta = delta;
        chunk->prev_val_bits = val_bits;
        chunk->count += 1u;
    }
    return NC_TSDB_OK;
}

typedef struct {
    nc_tsdb_bitbuf_t bits;
    size_t total;
    size_t index;
    int64_t prev_ts;
    int64_t prev_delta;
    uint64_t prev_val_bits;
    uint8_t prev_leading;
    uint8_t prev_trailing;
    int has_prev_xor;
} nc_tsdb_decoder_t;

static inline int nc_tsdb_decoder_init_raw(nc_tsdb_decoder_t* dec,
                                               const uint8_t* data,
                                               size_t byte_len,
                                               size_t valid_bits,
                                               size_t sample_count) {
    int rc;
    if (!dec) {
        return NC_TSDB_ERR_ARG;
    }
    memset(dec, 0, sizeof(*dec));
    rc = nc_tsdb_bitbuf_init_reader(&dec->bits, data, byte_len, valid_bits);
    if (rc != NC_TSDB_OK) {
        return rc;
    }
    dec->total = sample_count;
    return NC_TSDB_OK;
}

static inline int nc_tsdb_decoder_init(nc_tsdb_decoder_t* dec,
                                           const nc_tsdb_chunk_t* chunk) {
    if (!dec || !chunk) {
        return NC_TSDB_ERR_ARG;
    }
    return nc_tsdb_decoder_init_raw(dec,
                                        chunk->bits.data,
                                        nc_tsdb_chunk_compressed_bytes(chunk),
                                        chunk->bits.bit_len,
                                        chunk->count);
}

static inline int nc_tsdb_decode_xor_value_(nc_tsdb_decoder_t* dec,
                                                uint64_t* val_bits_out) {
    uint8_t b = 0;
    uint64_t leading = 0;
    uint64_t sig_minus_1 = 0;
    unsigned sig_bits;
    uint64_t xor_part = 0;
    uint64_t xor_val;
    int rc;

    rc = nc_tsdb_bitbuf_read_bit(&dec->bits, &b);
    if (rc != NC_TSDB_OK) return rc;
    if (b == 0u) {
        *val_bits_out = dec->prev_val_bits;
        return NC_TSDB_OK;
    }

    rc = nc_tsdb_bitbuf_read_bit(&dec->bits, &b);
    if (rc != NC_TSDB_OK) return rc;
    if (b == 0u) {
        /* Reuse previous window */
        if (!dec->has_prev_xor) {
            return NC_TSDB_ERR_CORRUPT;
        }
        sig_bits = (unsigned)(64u - dec->prev_leading - dec->prev_trailing);
    } else {
        rc = nc_tsdb_bitbuf_read_bits(&dec->bits, 5u, &leading);
        if (rc != NC_TSDB_OK) return rc;
        rc = nc_tsdb_bitbuf_read_bits(&dec->bits, 6u, &sig_minus_1);
        if (rc != NC_TSDB_OK) return rc;
        sig_bits = (unsigned)(sig_minus_1 + 1u);
        if (leading + sig_bits > 64u) {
            return NC_TSDB_ERR_CORRUPT;
        }
        dec->prev_leading = (uint8_t)leading;
        dec->prev_trailing = (uint8_t)(64u - leading - sig_bits);
        dec->has_prev_xor = 1;
    }

    rc = nc_tsdb_bitbuf_read_bits(&dec->bits, sig_bits, &xor_part);
    if (rc != NC_TSDB_OK) return rc;
    xor_val = xor_part << dec->prev_trailing;
    *val_bits_out = dec->prev_val_bits ^ xor_val;
    return NC_TSDB_OK;
}

static inline int nc_tsdb_decoder_next(nc_tsdb_decoder_t* dec,
                                           int64_t* ts_out,
                                           double* val_out) {
    uint64_t raw_ts = 0;
    uint64_t val_bits = 0;
    int64_t ts;
    int rc;

    if (!dec || !ts_out || !val_out) {
        return NC_TSDB_ERR_ARG;
    }
    if (dec->index >= dec->total) {
        return NC_TSDB_EOF;
    }

    if (dec->index == 0) {
        rc = nc_tsdb_bitbuf_read_bits(&dec->bits, 64u, &raw_ts);
        if (rc != NC_TSDB_OK) return rc;
        rc = nc_tsdb_bitbuf_read_bits(&dec->bits, 64u, &val_bits);
        if (rc != NC_TSDB_OK) return rc;
        ts = (int64_t)raw_ts;
        dec->prev_ts = ts;
        dec->prev_delta = 0;
        dec->prev_val_bits = val_bits;
        dec->index = 1u;
        *ts_out = ts;
        *val_out = nc_tsdb_u64_to_double_(val_bits);
        return NC_TSDB_OK;
    }

    if (dec->index == 1u) {
        int64_t delta;
        rc = nc_tsdb_bitbuf_read_bits(&dec->bits, 64u, &raw_ts);
        if (rc != NC_TSDB_OK) return rc;
        delta = (int64_t)raw_ts;
        rc = nc_tsdb_decode_xor_value_(dec, &val_bits);
        if (rc != NC_TSDB_OK) return rc;
        ts = (int64_t)((uint64_t)dec->prev_ts + (uint64_t)delta);
        dec->prev_ts = ts;
        dec->prev_delta = delta;
        dec->prev_val_bits = val_bits;
        dec->index = 2u;
        *ts_out = ts;
        *val_out = nc_tsdb_u64_to_double_(val_bits);
        return NC_TSDB_OK;
    }

    {
        int64_t dod = 0;
        int64_t delta;
        rc = nc_tsdb_decode_dod_(&dec->bits, &dod);
        if (rc != NC_TSDB_OK) return rc;
        rc = nc_tsdb_decode_xor_value_(dec, &val_bits);
        if (rc != NC_TSDB_OK) return rc;
        delta = (int64_t)((uint64_t)dec->prev_delta + (uint64_t)dod);
        ts = (int64_t)((uint64_t)dec->prev_ts + (uint64_t)delta);
        dec->prev_ts = ts;
        dec->prev_delta = delta;
        dec->prev_val_bits = val_bits;
        dec->index += 1u;
        *ts_out = ts;
        *val_out = nc_tsdb_u64_to_double_(val_bits);
        return NC_TSDB_OK;
    }
}

/* ---- 3. Multi-chunk Series Store & Rollup Aggregations ---- */

typedef struct {
    nc_tsdb_chunk_t* chunks;
    size_t num_chunks;
    size_t cap_chunks;
    size_t chunk_capacity;
    size_t total_samples;
    int64_t last_ts;
    int has_samples;
} nc_tsdb_series_t;

static inline int nc_tsdb_series_init(nc_tsdb_series_t* s,
                                          size_t chunk_capacity) {
    if (!s) {
        return NC_TSDB_ERR_ARG;
    }
    memset(s, 0, sizeof(*s));
    s->chunk_capacity = chunk_capacity ? chunk_capacity : NC_TSDB_DEFAULT_CHUNK_CAP;
    return NC_TSDB_OK;
}

static inline void nc_tsdb_series_destroy(nc_tsdb_series_t* s) {
    size_t i;
    if (!s) {
        return;
    }
    for (i = 0; i < s->num_chunks; i++) {
        nc_tsdb_chunk_destroy(&s->chunks[i]);
    }
    free(s->chunks);
    memset(s, 0, sizeof(*s));
}

static inline size_t nc_tsdb_series_raw_bytes(const nc_tsdb_series_t* s) {
    if (!s) {
        return 0;
    }
    return s->total_samples * (sizeof(int64_t) + sizeof(double));
}

static inline size_t nc_tsdb_series_compressed_bytes(const nc_tsdb_series_t* s) {
    size_t total = 0;
    size_t i;
    if (!s) {
        return 0;
    }
    for (i = 0; i < s->num_chunks; i++) {
        total += nc_tsdb_chunk_compressed_bytes(&s->chunks[i]);
    }
    return total;
}

static inline int nc_tsdb_series_grow_chunks_(nc_tsdb_series_t* s) {
    size_t new_cap = s->cap_chunks ? s->cap_chunks * 2u : 4u;
    nc_tsdb_chunk_t* grown;
    int rc;

    grown = (nc_tsdb_chunk_t*)realloc(s->chunks,
                                          new_cap * sizeof(nc_tsdb_chunk_t));
    if (!grown) {
        return NC_TSDB_ERR_NOMEM;
    }
    s->chunks = grown;
    s->cap_chunks = new_cap;
    rc = nc_tsdb_chunk_init(&s->chunks[s->num_chunks], 128u);
    if (rc != NC_TSDB_OK) {
        return rc;
    }
    s->num_chunks += 1u;
    return NC_TSDB_OK;
}

static inline int nc_tsdb_series_append(nc_tsdb_series_t* s,
                                            int64_t ts,
                                            double value) {
    nc_tsdb_chunk_t* cur;
    int rc;

    if (!s) {
        return NC_TSDB_ERR_ARG;
    }
    if (s->has_samples && ts < s->last_ts) {
        return NC_TSDB_ERR_OOO;
    }
    if (s->num_chunks == 0 ||
        s->chunks[s->num_chunks - 1u].count >= s->chunk_capacity) {
        if (s->num_chunks == s->cap_chunks) {
            rc = nc_tsdb_series_grow_chunks_(s);
            if (rc != NC_TSDB_OK) {
                return rc;
            }
        } else {
            rc = nc_tsdb_chunk_init(&s->chunks[s->num_chunks], 128u);
            if (rc != NC_TSDB_OK) {
                return rc;
            }
            s->num_chunks += 1u;
        }
    }

    cur = &s->chunks[s->num_chunks - 1u];
    rc = nc_tsdb_chunk_append(cur, ts, value);
    if (rc != NC_TSDB_OK) {
        return rc;
    }
    s->total_samples += 1u;
    s->last_ts = ts;
    s->has_samples = 1;
    return NC_TSDB_OK;
}

static inline int nc_tsdb_series_query(const nc_tsdb_series_t* s,
                                           int64_t start_ts,
                                           int64_t end_ts,
                                           nc_tsdb_sample_t* out_samples,
                                           size_t max_out,
                                           size_t* out_count) {
    size_t i;
    size_t written = 0;

    if (!s || !out_count || end_ts < start_ts) {
        return NC_TSDB_ERR_ARG;
    }
    if (!out_samples && max_out > 0) {
        return NC_TSDB_ERR_ARG;
    }
    *out_count = 0;

    for (i = 0; i < s->num_chunks; i++) {
        const nc_tsdb_chunk_t* ch = &s->chunks[i];
        nc_tsdb_decoder_t dec;
        int rc;
        int64_t ts = 0;
        double val = 0.0;

        if (ch->count == 0) {
            continue;
        }
        /* Chunk pruning */
        if (ch->last_ts < start_ts) {
            continue;
        }
        if (ch->first_ts > end_ts) {
            break;
        }

        rc = nc_tsdb_decoder_init(&dec, ch);
        if (rc != NC_TSDB_OK) {
            return rc;
        }
        while ((rc = nc_tsdb_decoder_next(&dec, &ts, &val)) == NC_TSDB_OK) {
            if (ts < start_ts) {
                continue;
            }
            if (ts > end_ts) {
                break;
            }
            if (written >= max_out) {
                *out_count = written;
                return NC_TSDB_ERR_FULL;
            }
            out_samples[written].ts = ts;
            out_samples[written].value = val;
            written += 1u;
        }
        if (rc != NC_TSDB_OK && rc != NC_TSDB_EOF) {
            return rc;
        }
    }

    *out_count = written;
    return NC_TSDB_OK;
}

typedef struct {
    int64_t b_start;
    int64_t b_end;
    int64_t first_ts;
    int64_t last_ts;
    double first_val;
    double last_val;
    double min_val;
    double max_val;
    double sum_val;
    size_t count;
    int active;
} nc_tsdb_bucket_acc_t;

static inline double nc_tsdb_finalize_bucket_(
    const nc_tsdb_bucket_acc_t* acc,
    nc_tsdb_agg_t agg) {
    switch (agg) {
        case NC_TSDB_AGG_MIN:
            return acc->min_val;
        case NC_TSDB_AGG_MAX:
            return acc->max_val;
        case NC_TSDB_AGG_SUM:
            return acc->sum_val;
        case NC_TSDB_AGG_AVG:
            return acc->count ? (acc->sum_val / (double)acc->count) : 0.0;
        case NC_TSDB_AGG_COUNT:
            return (double)acc->count;
        case NC_TSDB_AGG_RATE:
            if (acc->count >= 2u && acc->last_ts > acc->first_ts) {
                double dt = (double)((uint64_t)acc->last_ts - (uint64_t)acc->first_ts);
                return (acc->last_val - acc->first_val) / dt;
            }
            return 0.0;
        default:
            return 0.0;
    }
}

static inline int nc_tsdb_series_rollup(const nc_tsdb_series_t* s,
                                            int64_t start_ts,
                                            int64_t end_ts,
                                            int64_t bucket_width,
                                            nc_tsdb_agg_t agg,
                                            nc_tsdb_bucket_t* out_buckets,
                                            size_t max_buckets,
                                            size_t* out_bucket_count) {
    nc_tsdb_bucket_acc_t acc;
    uint64_t cur_idx = 0;
    size_t i;
    size_t written = 0;

    if (!s || !out_bucket_count || end_ts < start_ts || bucket_width <= 0) {
        return NC_TSDB_ERR_ARG;
    }
    if (!out_buckets && max_buckets > 0) {
        return NC_TSDB_ERR_ARG;
    }
    *out_bucket_count = 0;
    memset(&acc, 0, sizeof(acc));

    for (i = 0; i < s->num_chunks; i++) {
        const nc_tsdb_chunk_t* ch = &s->chunks[i];
        nc_tsdb_decoder_t dec;
        int rc;
        int64_t ts = 0;
        double val = 0.0;

        if (ch->count == 0) {
            continue;
        }
        if (ch->last_ts < start_ts) {
            continue;
        }
        if (ch->first_ts > end_ts) {
            break;
        }

        rc = nc_tsdb_decoder_init(&dec, ch);
        if (rc != NC_TSDB_OK) {
            return rc;
        }
        while ((rc = nc_tsdb_decoder_next(&dec, &ts, &val)) == NC_TSDB_OK) {
            uint64_t idx;
            if (ts < start_ts) {
                continue;
            }
            if (ts > end_ts) {
                break;
            }
            idx = ((uint64_t)ts - (uint64_t)start_ts) / (uint64_t)bucket_width;
            if (!acc.active || idx != cur_idx) {
                if (acc.active) {
                    if (written >= max_buckets) {
                        *out_bucket_count = written;
                        return NC_TSDB_ERR_FULL;
                    }
                    out_buckets[written].bucket_start = acc.b_start;
                    out_buckets[written].bucket_end = acc.b_end;
                    out_buckets[written].count = acc.count;
                    out_buckets[written].value = nc_tsdb_finalize_bucket_(&acc, agg);
                    written += 1u;
                }
                cur_idx = idx;
                acc.b_start = (int64_t)((uint64_t)start_ts + idx * (uint64_t)bucket_width);
                acc.b_end = (int64_t)((uint64_t)acc.b_start + (uint64_t)bucket_width);
                acc.first_ts = ts;
                acc.last_ts = ts;
                acc.first_val = val;
                acc.last_val = val;
                acc.min_val = val;
                acc.max_val = val;
                acc.sum_val = val;
                acc.count = 1u;
                acc.active = 1;
            } else {
                acc.last_ts = ts;
                acc.last_val = val;
                if (val < acc.min_val) acc.min_val = val;
                if (val > acc.max_val) acc.max_val = val;
                acc.sum_val += val;
                acc.count += 1u;
            }
        }
        if (rc != NC_TSDB_OK && rc != NC_TSDB_EOF) {
            return rc;
        }
    }

    if (acc.active) {
        if (written >= max_buckets) {
            *out_bucket_count = written;
            return NC_TSDB_ERR_FULL;
        }
        out_buckets[written].bucket_start = acc.b_start;
        out_buckets[written].bucket_end = acc.b_end;
        out_buckets[written].count = acc.count;
        out_buckets[written].value = nc_tsdb_finalize_bucket_(&acc, agg);
        written += 1u;
    }

    *out_bucket_count = written;
    return NC_TSDB_OK;
}

#if defined(__clang__)
#pragma clang diagnostic pop
#elif defined(__GNUC__)
#pragma GCC diagnostic pop
#endif

#ifdef __cplusplus
}
#endif

#endif /* NC_TSDB_H */
