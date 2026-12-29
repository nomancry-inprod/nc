#ifndef NC_QUIC_H3_H
#define NC_QUIC_H3_H

/*
 * nc_quic_h3.h - Self-contained QUIC v1 (RFC 9000), HTTP/3 (RFC 9114),
 * and QPACK Static Table Codec (RFC 9204) in strict ISO C99.
 *
 * Zero external dependencies. Co-includable with nc_rt.h,
 * nc_h2_proto.h, and nc_h2_mux.h.
 * Cross-platform safe (Linux, macOS, Windows).
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* === Status Codes === */
#define NC_QUIC_OK                         0
#define NC_QUIC_ERR_ARG                   (-1)
#define NC_QUIC_ERR_BUFFER                (-2)
#define NC_QUIC_ERR_TRUNCATED             (-3)
#define NC_QUIC_ERR_OVERFLOW              (-4)
#define NC_QUIC_ERR_VERSION               (-5)
#define NC_QUIC_ERR_HEADER                (-6)
#define NC_QUIC_ERR_FRAME                 (-7)
#define NC_QUIC_ERR_FRAME_UNEXPECTED      (-8)
#define NC_QUIC_ERR_INVALID_IDX           (-9)
#define NC_QUIC_ERR_DYNAMIC_UNSUPPORTED   (-10)
#define NC_QUIC_ERR_HUFFMAN_UNSUPPORTED   (-11)

/* === RFC 9000 Constants === */
#define NC_QUIC_VERSION_1        0x00000001U
#define NC_QUIC_VARINT_MAX       0x3fffffffffffffffULL /* 2^62 - 1 */
#define NC_QUIC_MAX_CID_LEN      20U
#define NC_QUIC_RETRY_TAG_LEN    16U

/* RFC 9000 Section 19 Frame Types */
#define NC_QUIC_FRAME_PADDING              0x00ULL
#define NC_QUIC_FRAME_PING                 0x01ULL
#define NC_QUIC_FRAME_ACK                  0x02ULL
#define NC_QUIC_FRAME_ACK_ECN              0x03ULL
#define NC_QUIC_FRAME_STREAM_BASE          0x08ULL
#define NC_QUIC_FRAME_STREAM_LAST          0x0fULL
#define NC_QUIC_FRAME_STREAM_FLAG_FIN      0x01U
#define NC_QUIC_FRAME_STREAM_FLAG_LEN      0x02U
#define NC_QUIC_FRAME_STREAM_FLAG_OFF      0x04U
#define NC_QUIC_FRAME_MAX_DATA             0x10ULL
#define NC_QUIC_FRAME_CONNECTION_CLOSE     0x1cULL
#define NC_QUIC_FRAME_CONNECTION_CLOSE_APP 0x1dULL

/* RFC 9114 Section 7.2 HTTP/3 Frame Types */
#define NC_H3_FRAME_DATA          0x00ULL
#define NC_H3_FRAME_HEADERS       0x01ULL
#define NC_H3_FRAME_CANCEL_PUSH   0x03ULL
#define NC_H3_FRAME_SETTINGS      0x04ULL
#define NC_H3_FRAME_PUSH_PROMISE  0x05ULL
#define NC_H3_FRAME_GOAWAY        0x07ULL
#define NC_H3_FRAME_MAX_PUSH_ID   0x0dULL

/* Reserved HTTP/2 frame types forbidden in HTTP/3 (RFC 9114 Section 7.2.8) */
#define NC_H3_RESERVED_H2_PRIORITY      0x02ULL
#define NC_H3_RESERVED_H2_PING          0x06ULL
#define NC_H3_RESERVED_H2_WINDOW_UPDATE 0x08ULL
#define NC_H3_RESERVED_H2_CONTINUATION  0x09ULL

/* RFC 9114 Section 8.1 Error Codes */
typedef enum {
    NC_H3_NO_ERROR                = 0x0100U,
    NC_H3_GENERAL_PROTOCOL_ERROR  = 0x0101U,
    NC_H3_INTERNAL_ERROR          = 0x0102U,
    NC_H3_STREAM_CREATION_ERROR   = 0x0103U,
    NC_H3_CLOSED_CRITICAL_STREAM  = 0x0104U,
    NC_H3_FRAME_UNEXPECTED        = 0x0105U,
    NC_H3_FRAME_ERROR             = 0x0106U,
    NC_H3_EXCESSIVE_LOAD          = 0x0107U,
    NC_H3_ID_ERROR                = 0x0108U,
    NC_H3_SETTINGS_ERROR          = 0x0109U,
    NC_H3_MISSING_SETTINGS        = 0x010aU,
    NC_H3_REQUEST_REJECTED        = 0x010bU,
    NC_H3_REQUEST_CANCELLED       = 0x010cU,
    NC_H3_REQUEST_INCOMPLETE      = 0x010dU,
    NC_H3_MESSAGE_ERROR           = 0x010eU,
    NC_H3_CONNECT_ERROR           = 0x010fU,
    NC_H3_VERSION_FALLBACK        = 0x0110U
} nc_h3_error;

/* RFC 9204 Appendix A: 99-entry QPACK Static Table */
#define NC_QPACK_STATIC_COUNT 99U

/* === Internal Big-Endian Helpers === */
static inline uint32_t nc_quic_read_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           ((uint32_t)p[3]);
}

/* =========================================================================
 * 1. RFC 9000 Section 16: Variable-Length Integer Codec
 * ========================================================================= */

static inline size_t nc_quic_varint_len(uint64_t val) {
    if (val <= 0x3fULL) {
        return 1U;
    }
    if (val <= 0x3fffULL) {
        return 2U;
    }
    if (val <= 0x3fffffffULL) {
        return 4U;
    }
    if (val <= NC_QUIC_VARINT_MAX) {
        return 8U;
    }
    return 0U; /* overflow (> 2^62 - 1) */
}

static inline int nc_quic_varint_encode(
    uint64_t val,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    size_t n;
    if (out == NULL || out_len == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    n = nc_quic_varint_len(val);
    if (n == 0U) {
        return NC_QUIC_ERR_OVERFLOW;
    }
    if (out_cap < n) {
        return NC_QUIC_ERR_BUFFER;
    }
    if (n == 1U) {
        out[0] = (uint8_t)(val & 0x3fULL);
    } else if (n == 2U) {
        out[0] = (uint8_t)(0x40U | ((val >> 8) & 0x3fULL));
        out[1] = (uint8_t)(val & 0xffULL);
    } else if (n == 4U) {
        out[0] = (uint8_t)(0x80U | ((val >> 24) & 0x3fULL));
        out[1] = (uint8_t)((val >> 16) & 0xffULL);
        out[2] = (uint8_t)((val >> 8)  & 0xffULL);
        out[3] = (uint8_t)(val & 0xffULL);
    } else {
        out[0] = (uint8_t)(0xc0U | ((val >> 56) & 0x3fULL));
        out[1] = (uint8_t)((val >> 48) & 0xffULL);
        out[2] = (uint8_t)((val >> 40) & 0xffULL);
        out[3] = (uint8_t)((val >> 32) & 0xffULL);
        out[4] = (uint8_t)((val >> 24) & 0xffULL);
        out[5] = (uint8_t)((val >> 16) & 0xffULL);
        out[6] = (uint8_t)((val >> 8)  & 0xffULL);
        out[7] = (uint8_t)(val & 0xffULL);
    }
    *out_len = n;
    return NC_QUIC_OK;
}

static inline int nc_quic_varint_decode(
    const uint8_t *buf,
    size_t buf_len,
    uint64_t *out_val,
    size_t *out_consumed
) {
    uint8_t prefix;
    size_t n;
    uint64_t v;
    size_t i;

    if (buf == NULL || out_val == NULL || out_consumed == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    if (buf_len == 0U) {
        return NC_QUIC_ERR_TRUNCATED;
    }
    prefix = (uint8_t)(buf[0] >> 6);
    n = (size_t)1U << prefix; /* 1, 2, 4, or 8 */
    if (buf_len < n) {
        return NC_QUIC_ERR_TRUNCATED;
    }
    v = (uint64_t)(buf[0] & 0x3fU);
    for (i = 1U; i < n; ++i) {
        v = (v << 8) | (uint64_t)buf[i];
    }
    *out_val = v;
    *out_consumed = n;
    return NC_QUIC_OK;
}

/* =========================================================================
 * 2. RFC 9000 Section 17: QUIC v1 Packet Header Parser
 * ========================================================================= */

typedef enum {
    NC_QUIC_PKT_INITIAL     = 0,
    NC_QUIC_PKT_0RTT        = 1,
    NC_QUIC_PKT_HANDSHAKE   = 2,
    NC_QUIC_PKT_RETRY       = 3,
    NC_QUIC_PKT_VERSION_NEG = 4,
    NC_QUIC_PKT_1RTT        = 5
} nc_quic_pkt_type;

typedef struct {
    bool                 is_long;
    bool                 fixed_bit;
    bool                 spin_bit;        /* Short header only */
    nc_quic_pkt_type type;
    uint32_t             version;         /* Long header only */
    const uint8_t       *dcid;
    uint8_t              dcid_len;
    const uint8_t       *scid;
    uint8_t              scid_len;
    const uint8_t       *token;           /* Initial packet token */
    size_t               token_len;
    const uint8_t       *retry_token;     /* Retry packet token */
    size_t               retry_token_len;
    const uint8_t       *retry_tag;       /* 16-byte Retry integrity tag */
    uint64_t             length;          /* Initial/0-RTT/Handshake Length field */
    size_t               header_len;      /* Bytes consumed up to PN/payload */
    uint8_t              first_byte;
} nc_quic_header;

static inline int nc_quic_header_parse(
    const uint8_t *buf,
    size_t buf_len,
    uint8_t short_dcid_len,
    nc_quic_header *out
) {
    size_t off = 0U;
    uint8_t b0;

    if (buf == NULL || out == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    if (buf_len == 0U) {
        return NC_QUIC_ERR_TRUNCATED;
    }

    memset(out, 0, sizeof(*out));
    b0 = buf[0];
    out->first_byte = b0;
    out->is_long = (b0 & 0x80U) != 0U;
    out->fixed_bit = (b0 & 0x40U) != 0U;

    if (!out->is_long) {
        /* Short header (1-RTT) */
        if (short_dcid_len > NC_QUIC_MAX_CID_LEN) {
            return NC_QUIC_ERR_HEADER;
        }
        if (buf_len < 1U + (size_t)short_dcid_len) {
            return NC_QUIC_ERR_TRUNCATED;
        }
        out->type = NC_QUIC_PKT_1RTT;
        out->spin_bit = (b0 & 0x20U) != 0U;
        out->dcid = (short_dcid_len > 0U) ? (buf + 1U) : NULL;
        out->dcid_len = short_dcid_len;
        out->header_len = 1U + (size_t)short_dcid_len;
        return NC_QUIC_OK;
    }

    /* Long header: first byte + 4-byte version + 1-byte dcid_len */
    if (buf_len < 6U) {
        return NC_QUIC_ERR_TRUNCATED;
    }
    out->version = nc_quic_read_be32(buf + 1U);
    off = 5U;

    out->dcid_len = buf[off++];
    if (out->version == NC_QUIC_VERSION_1 && out->dcid_len > NC_QUIC_MAX_CID_LEN) {
        return NC_QUIC_ERR_HEADER;
    }
    if (buf_len - off < (size_t)out->dcid_len + 1U) {
        return NC_QUIC_ERR_TRUNCATED;
    }
    out->dcid = (out->dcid_len > 0U) ? (buf + off) : NULL;
    off += (size_t)out->dcid_len;

    out->scid_len = buf[off++];
    if (out->version == NC_QUIC_VERSION_1 && out->scid_len > NC_QUIC_MAX_CID_LEN) {
        return NC_QUIC_ERR_HEADER;
    }
    if (buf_len - off < (size_t)out->scid_len) {
        return NC_QUIC_ERR_TRUNCATED;
    }
    out->scid = (out->scid_len > 0U) ? (buf + off) : NULL;
    off += (size_t)out->scid_len;

    if (out->version == 0U) {
        /* Version Negotiation packet */
        out->type = NC_QUIC_PKT_VERSION_NEG;
        out->header_len = off;
        return NC_QUIC_OK;
    }
    if (out->version != NC_QUIC_VERSION_1) {
        return NC_QUIC_ERR_VERSION;
    }
    if (!out->fixed_bit) {
        return NC_QUIC_ERR_HEADER;
    }

    switch ((b0 >> 4) & 0x03U) {
    case 0x00U: {
        uint64_t tok_len = 0U;
        uint64_t pkt_len = 0U;
        size_t consumed = 0U;
        int rc;

        out->type = NC_QUIC_PKT_INITIAL;
        rc = nc_quic_varint_decode(buf + off, buf_len - off, &tok_len, &consumed);
        if (rc != NC_QUIC_OK) {
            return rc;
        }
        off += consumed;
        if (tok_len > (uint64_t)(buf_len - off)) {
            return NC_QUIC_ERR_TRUNCATED;
        }
        out->token = (tok_len > 0U) ? (buf + off) : NULL;
        out->token_len = (size_t)tok_len;
        off += (size_t)tok_len;

        rc = nc_quic_varint_decode(buf + off, buf_len - off, &pkt_len, &consumed);
        if (rc != NC_QUIC_OK) {
            return rc;
        }
        off += consumed;
        out->length = pkt_len;
        out->header_len = off;
        return NC_QUIC_OK;
    }
    case 0x01U:
    case 0x02U: {
        uint64_t pkt_len = 0U;
        size_t consumed = 0U;
        int rc;

        out->type = (((b0 >> 4) & 0x03U) == 0x01U)
            ? NC_QUIC_PKT_0RTT
            : NC_QUIC_PKT_HANDSHAKE;
        rc = nc_quic_varint_decode(buf + off, buf_len - off, &pkt_len, &consumed);
        if (rc != NC_QUIC_OK) {
            return rc;
        }
        off += consumed;
        out->length = pkt_len;
        out->header_len = off;
        return NC_QUIC_OK;
    }
    case 0x03U:
        out->type = NC_QUIC_PKT_RETRY;
        if (buf_len - off < NC_QUIC_RETRY_TAG_LEN) {
            return NC_QUIC_ERR_TRUNCATED;
        }
        out->retry_token_len = (buf_len - off) - NC_QUIC_RETRY_TAG_LEN;
        out->retry_token = (out->retry_token_len > 0U) ? (buf + off) : NULL;
        out->retry_tag = buf + buf_len - NC_QUIC_RETRY_TAG_LEN;
        out->header_len = off;
        return NC_QUIC_OK;
    default:
        return NC_QUIC_ERR_HEADER;
    }
}

/* =========================================================================
 * 3. RFC 9000 Section 19: Core Frame Encoders & Decoders
 * ========================================================================= */

typedef enum {
    NC_QUIC_FRAME_KIND_PING             = 0,
    NC_QUIC_FRAME_KIND_ACK              = 1,
    NC_QUIC_FRAME_KIND_STREAM           = 2,
    NC_QUIC_FRAME_KIND_MAX_DATA         = 3,
    NC_QUIC_FRAME_KIND_CONNECTION_CLOSE = 4
} nc_quic_frame_kind;

typedef struct {
    uint64_t largest_acked;
    uint64_t ack_delay;
    uint64_t ack_range_count;
    uint64_t first_ack_range;
    bool     has_ecn;
    uint64_t ecn_ect0;
    uint64_t ecn_ect1;
    uint64_t ecn_ce;
} nc_quic_frame_ack;

typedef struct {
    uint64_t       stream_id;
    uint64_t       offset;
    bool           has_offset;
    bool           has_length;
    bool           fin;
    const uint8_t *data;
    size_t         data_len;
} nc_quic_frame_stream;

typedef struct {
    uint64_t max_data;
} nc_quic_frame_max_data;

typedef struct {
    bool           is_app;
    uint64_t       error_code;
    uint64_t       frame_type; /* Transport close only */
    const uint8_t *reason;
    size_t         reason_len;
} nc_quic_frame_conn_close;

typedef struct {
    nc_quic_frame_kind kind;
    union {
        nc_quic_frame_ack        ack;
        nc_quic_frame_stream     stream;
        nc_quic_frame_max_data   max_data;
        nc_quic_frame_conn_close conn_close;
    } as;
} nc_quic_frame;

static inline int nc_quic_encode_varint_into(
    uint64_t val,
    uint8_t *out,
    size_t out_cap,
    size_t *off
) {
    size_t n = 0U;
    int rc = nc_quic_varint_encode(val, out + *off, out_cap - *off, &n);
    if (rc != NC_QUIC_OK) {
        return rc;
    }
    *off += n;
    return NC_QUIC_OK;
}

static inline int nc_quic_frame_ping_encode(uint8_t *out, size_t out_cap, size_t *out_len) {
    if (out == NULL || out_len == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    if (out_cap < 1U) {
        return NC_QUIC_ERR_BUFFER;
    }
    out[0] = (uint8_t)NC_QUIC_FRAME_PING;
    *out_len = 1U;
    return NC_QUIC_OK;
}

static inline int nc_quic_frame_ack_encode(
    const nc_quic_frame_ack *ack,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    size_t off = 0U;
    int rc;

    if (ack == NULL || out == NULL || out_len == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    if (ack->ack_range_count != 0U) {
        return NC_QUIC_ERR_FRAME; /* Single-range helper */
    }
    rc = nc_quic_encode_varint_into(
        ack->has_ecn ? NC_QUIC_FRAME_ACK_ECN : NC_QUIC_FRAME_ACK,
        out, out_cap, &off
    );
    if (rc != NC_QUIC_OK) { return rc; }
    rc = nc_quic_encode_varint_into(ack->largest_acked, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    rc = nc_quic_encode_varint_into(ack->ack_delay, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    rc = nc_quic_encode_varint_into(0U, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    rc = nc_quic_encode_varint_into(ack->first_ack_range, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    if (ack->has_ecn) {
        rc = nc_quic_encode_varint_into(ack->ecn_ect0, out, out_cap, &off);
        if (rc != NC_QUIC_OK) { return rc; }
        rc = nc_quic_encode_varint_into(ack->ecn_ect1, out, out_cap, &off);
        if (rc != NC_QUIC_OK) { return rc; }
        rc = nc_quic_encode_varint_into(ack->ecn_ce, out, out_cap, &off);
        if (rc != NC_QUIC_OK) { return rc; }
    }
    *out_len = off;
    return NC_QUIC_OK;
}

static inline int nc_quic_frame_stream_encode(
    const nc_quic_frame_stream *s,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    uint64_t ftype = NC_QUIC_FRAME_STREAM_BASE;
    size_t off = 0U;
    int rc;

    if (s == NULL || out == NULL || out_len == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    if (s->data_len > 0U && s->data == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    if (s->has_offset || s->offset > 0U) {
        ftype |= NC_QUIC_FRAME_STREAM_FLAG_OFF;
    }
    if (s->has_length) {
        ftype |= NC_QUIC_FRAME_STREAM_FLAG_LEN;
    }
    if (s->fin) {
        ftype |= NC_QUIC_FRAME_STREAM_FLAG_FIN;
    }
    rc = nc_quic_encode_varint_into(ftype, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    rc = nc_quic_encode_varint_into(s->stream_id, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    if ((ftype & NC_QUIC_FRAME_STREAM_FLAG_OFF) != 0U) {
        rc = nc_quic_encode_varint_into(s->offset, out, out_cap, &off);
        if (rc != NC_QUIC_OK) { return rc; }
    }
    if ((ftype & NC_QUIC_FRAME_STREAM_FLAG_LEN) != 0U) {
        rc = nc_quic_encode_varint_into((uint64_t)s->data_len, out, out_cap, &off);
        if (rc != NC_QUIC_OK) { return rc; }
    }
    if (out_cap - off < s->data_len) {
        return NC_QUIC_ERR_BUFFER;
    }
    if (s->data_len > 0U) {
        memcpy(out + off, s->data, s->data_len);
        off += s->data_len;
    }
    *out_len = off;
    return NC_QUIC_OK;
}

static inline int nc_quic_frame_max_data_encode(
    uint64_t max_data,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    size_t off = 0U;
    int rc;

    if (out == NULL || out_len == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    rc = nc_quic_encode_varint_into(NC_QUIC_FRAME_MAX_DATA, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    rc = nc_quic_encode_varint_into(max_data, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    *out_len = off;
    return NC_QUIC_OK;
}

static inline int nc_quic_frame_conn_close_encode(
    const nc_quic_frame_conn_close *cc,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    size_t off = 0U;
    int rc;

    if (cc == NULL || out == NULL || out_len == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    if (cc->reason_len > 0U && cc->reason == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    rc = nc_quic_encode_varint_into(
        cc->is_app ? NC_QUIC_FRAME_CONNECTION_CLOSE_APP : NC_QUIC_FRAME_CONNECTION_CLOSE,
        out, out_cap, &off
    );
    if (rc != NC_QUIC_OK) { return rc; }
    rc = nc_quic_encode_varint_into(cc->error_code, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    if (!cc->is_app) {
        rc = nc_quic_encode_varint_into(cc->frame_type, out, out_cap, &off);
        if (rc != NC_QUIC_OK) { return rc; }
    }
    rc = nc_quic_encode_varint_into((uint64_t)cc->reason_len, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    if (out_cap - off < cc->reason_len) {
        return NC_QUIC_ERR_BUFFER;
    }
    if (cc->reason_len > 0U) {
        memcpy(out + off, cc->reason, cc->reason_len);
        off += cc->reason_len;
    }
    *out_len = off;
    return NC_QUIC_OK;
}

static inline int nc_quic_frame_decode(
    const uint8_t *buf,
    size_t buf_len,
    nc_quic_frame *out,
    size_t *out_consumed
) {
    uint64_t ftype = 0U;
    size_t off = 0U;
    size_t consumed = 0U;
    int rc;

    if (buf == NULL || out == NULL || out_consumed == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));

    rc = nc_quic_varint_decode(buf, buf_len, &ftype, &consumed);
    if (rc != NC_QUIC_OK) {
        return rc;
    }
    off += consumed;

    if (ftype == NC_QUIC_FRAME_PING) {
        out->kind = NC_QUIC_FRAME_KIND_PING;
        *out_consumed = off;
        return NC_QUIC_OK;
    }

    if (ftype == NC_QUIC_FRAME_ACK || ftype == NC_QUIC_FRAME_ACK_ECN) {
        uint64_t i;
        out->kind = NC_QUIC_FRAME_KIND_ACK;
        out->as.ack.has_ecn = (ftype == NC_QUIC_FRAME_ACK_ECN);

        rc = nc_quic_varint_decode(buf + off, buf_len - off, &out->as.ack.largest_acked, &consumed);
        if (rc != NC_QUIC_OK) { return rc; }
        off += consumed;
        rc = nc_quic_varint_decode(buf + off, buf_len - off, &out->as.ack.ack_delay, &consumed);
        if (rc != NC_QUIC_OK) { return rc; }
        off += consumed;
        rc = nc_quic_varint_decode(buf + off, buf_len - off, &out->as.ack.ack_range_count, &consumed);
        if (rc != NC_QUIC_OK) { return rc; }
        off += consumed;
        rc = nc_quic_varint_decode(buf + off, buf_len - off, &out->as.ack.first_ack_range, &consumed);
        if (rc != NC_QUIC_OK) { return rc; }
        off += consumed;

        /* Skip additional ACK range (gap, length) pairs if present */
        for (i = 0U; i < out->as.ack.ack_range_count; ++i) {
            uint64_t gap = 0U;
            uint64_t range_len = 0U;
            rc = nc_quic_varint_decode(buf + off, buf_len - off, &gap, &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
            rc = nc_quic_varint_decode(buf + off, buf_len - off, &range_len, &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
        }
        if (out->as.ack.has_ecn) {
            rc = nc_quic_varint_decode(buf + off, buf_len - off, &out->as.ack.ecn_ect0, &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
            rc = nc_quic_varint_decode(buf + off, buf_len - off, &out->as.ack.ecn_ect1, &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
            rc = nc_quic_varint_decode(buf + off, buf_len - off, &out->as.ack.ecn_ce, &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
        }
        *out_consumed = off;
        return NC_QUIC_OK;
    }

    if (ftype >= NC_QUIC_FRAME_STREAM_BASE && ftype <= NC_QUIC_FRAME_STREAM_LAST) {
        out->kind = NC_QUIC_FRAME_KIND_STREAM;
        out->as.stream.fin = (ftype & NC_QUIC_FRAME_STREAM_FLAG_FIN) != 0U;
        out->as.stream.has_length = (ftype & NC_QUIC_FRAME_STREAM_FLAG_LEN) != 0U;
        out->as.stream.has_offset = (ftype & NC_QUIC_FRAME_STREAM_FLAG_OFF) != 0U;

        rc = nc_quic_varint_decode(buf + off, buf_len - off, &out->as.stream.stream_id, &consumed);
        if (rc != NC_QUIC_OK) { return rc; }
        off += consumed;

        if (out->as.stream.has_offset) {
            rc = nc_quic_varint_decode(buf + off, buf_len - off, &out->as.stream.offset, &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
        }
        if (out->as.stream.has_length) {
            uint64_t dlen = 0U;
            rc = nc_quic_varint_decode(buf + off, buf_len - off, &dlen, &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
            if (dlen > (uint64_t)(buf_len - off)) {
                return NC_QUIC_ERR_TRUNCATED;
            }
            out->as.stream.data_len = (size_t)dlen;
        } else {
            out->as.stream.data_len = buf_len - off;
        }
        out->as.stream.data = (out->as.stream.data_len > 0U) ? (buf + off) : NULL;
        off += out->as.stream.data_len;
        *out_consumed = off;
        return NC_QUIC_OK;
    }

    if (ftype == NC_QUIC_FRAME_MAX_DATA) {
        out->kind = NC_QUIC_FRAME_KIND_MAX_DATA;
        rc = nc_quic_varint_decode(buf + off, buf_len - off, &out->as.max_data.max_data, &consumed);
        if (rc != NC_QUIC_OK) { return rc; }
        off += consumed;
        *out_consumed = off;
        return NC_QUIC_OK;
    }

    if (ftype == NC_QUIC_FRAME_CONNECTION_CLOSE ||
        ftype == NC_QUIC_FRAME_CONNECTION_CLOSE_APP) {
        uint64_t rlen = 0U;
        out->kind = NC_QUIC_FRAME_KIND_CONNECTION_CLOSE;
        out->as.conn_close.is_app = (ftype == NC_QUIC_FRAME_CONNECTION_CLOSE_APP);

        rc = nc_quic_varint_decode(buf + off, buf_len - off, &out->as.conn_close.error_code, &consumed);
        if (rc != NC_QUIC_OK) { return rc; }
        off += consumed;
        if (!out->as.conn_close.is_app) {
            rc = nc_quic_varint_decode(buf + off, buf_len - off, &out->as.conn_close.frame_type, &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
        }
        rc = nc_quic_varint_decode(buf + off, buf_len - off, &rlen, &consumed);
        if (rc != NC_QUIC_OK) { return rc; }
        off += consumed;
        if (rlen > (uint64_t)(buf_len - off)) {
            return NC_QUIC_ERR_TRUNCATED;
        }
        out->as.conn_close.reason = (rlen > 0U) ? (buf + off) : NULL;
        out->as.conn_close.reason_len = (size_t)rlen;
        off += (size_t)rlen;
        *out_consumed = off;
        return NC_QUIC_OK;
    }

    return NC_QUIC_ERR_FRAME;
}

/* =========================================================================
 * 4. RFC 9114 Section 7.2: HTTP/3 Frame Encoder & Decoder
 * ========================================================================= */

typedef struct {
    uint64_t       type;
    const uint8_t *payload;
    size_t         payload_len;
} nc_h3_frame;

typedef struct {
    uint64_t id;
    uint64_t value;
} nc_h3_setting;

static inline bool nc_h3_is_reserved_h2_frame(uint64_t frame_type) {
    return frame_type == NC_H3_RESERVED_H2_PRIORITY ||
           frame_type == NC_H3_RESERVED_H2_PING ||
           frame_type == NC_H3_RESERVED_H2_WINDOW_UPDATE ||
           frame_type == NC_H3_RESERVED_H2_CONTINUATION;
}

static inline int nc_h3_frame_encode(
    uint64_t frame_type,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    size_t off = 0U;
    int rc;

    if (out == NULL || out_len == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    if (payload_len > 0U && payload == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    if (nc_h3_is_reserved_h2_frame(frame_type)) {
        return NC_QUIC_ERR_FRAME_UNEXPECTED;
    }
    rc = nc_quic_encode_varint_into(frame_type, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    rc = nc_quic_encode_varint_into((uint64_t)payload_len, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    if (out_cap - off < payload_len) {
        return NC_QUIC_ERR_BUFFER;
    }
    if (payload_len > 0U) {
        memcpy(out + off, payload, payload_len);
        off += payload_len;
    }
    *out_len = off;
    return NC_QUIC_OK;
}

static inline int nc_h3_frame_decode(
    const uint8_t *buf,
    size_t buf_len,
    nc_h3_frame *out,
    size_t *out_consumed
) {
    uint64_t ftype = 0U;
    uint64_t flen = 0U;
    size_t off = 0U;
    size_t consumed = 0U;
    int rc;

    if (buf == NULL || out == NULL || out_consumed == NULL) {
        return NC_QUIC_ERR_ARG;
    }
    memset(out, 0, sizeof(*out));

    rc = nc_quic_varint_decode(buf, buf_len, &ftype, &consumed);
    if (rc != NC_QUIC_OK) { return rc; }
    off += consumed;

    if (nc_h3_is_reserved_h2_frame(ftype)) {
        return NC_QUIC_ERR_FRAME_UNEXPECTED;
    }

    rc = nc_quic_varint_decode(buf + off, buf_len - off, &flen, &consumed);
    if (rc != NC_QUIC_OK) { return rc; }
    off += consumed;

    if (flen > (uint64_t)(buf_len - off)) {
        return NC_QUIC_ERR_TRUNCATED;
    }
    out->type = ftype;
    out->payload = (flen > 0U) ? (buf + off) : NULL;
    out->payload_len = (size_t)flen;
    off += (size_t)flen;
    *out_consumed = off;
    return NC_QUIC_OK;
}

static inline int nc_h3_encode_varint_frame(
    uint64_t frame_type,
    uint64_t val,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    uint8_t payload[8];
    size_t plen = 0U;
    int rc = nc_quic_varint_encode(val, payload, sizeof(payload), &plen);
    if (rc != NC_QUIC_OK) {
        return rc;
    }
    return nc_h3_frame_encode(frame_type, payload, plen, out, out_cap, out_len);
}

static inline int nc_h3_frame_cancel_push_encode(
    uint64_t push_id,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    return nc_h3_encode_varint_frame(NC_H3_FRAME_CANCEL_PUSH, push_id, out, out_cap, out_len);
}

static inline int nc_h3_frame_goaway_encode(
    uint64_t id,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    return nc_h3_encode_varint_frame(NC_H3_FRAME_GOAWAY, id, out, out_cap, out_len);
}

static inline int nc_h3_frame_settings_encode(
    const nc_h3_setting *settings,
    size_t count,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    size_t payload_len = 0U;
    size_t i;
    size_t off = 0U;
    int rc;

    if (out == NULL || out_len == NULL || (count > 0U && settings == NULL)) {
        return NC_QUIC_ERR_ARG;
    }
    for (i = 0U; i < count; ++i) {
        size_t id_len = nc_quic_varint_len(settings[i].id);
        size_t val_len = nc_quic_varint_len(settings[i].value);
        if (id_len == 0U || val_len == 0U) {
            return NC_QUIC_ERR_OVERFLOW;
        }
        payload_len += id_len + val_len;
    }
    rc = nc_quic_encode_varint_into(NC_H3_FRAME_SETTINGS, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    rc = nc_quic_encode_varint_into((uint64_t)payload_len, out, out_cap, &off);
    if (rc != NC_QUIC_OK) { return rc; }
    if (out_cap - off < payload_len) {
        return NC_QUIC_ERR_BUFFER;
    }
    for (i = 0U; i < count; ++i) {
        rc = nc_quic_encode_varint_into(settings[i].id, out, out_cap, &off);
        if (rc != NC_QUIC_OK) { return rc; }
        rc = nc_quic_encode_varint_into(settings[i].value, out, out_cap, &off);
        if (rc != NC_QUIC_OK) { return rc; }
    }
    *out_len = off;
    return NC_QUIC_OK;
}

static inline int nc_h3_settings_decode(
    const uint8_t *payload,
    size_t payload_len,
    nc_h3_setting *out_settings,
    size_t max_settings,
    size_t *out_count
) {
    size_t off = 0U;
    size_t count = 0U;

    if (out_count == NULL || (payload_len > 0U && payload == NULL) ||
        (max_settings > 0U && out_settings == NULL)) {
        return NC_QUIC_ERR_ARG;
    }
    while (off < payload_len) {
        uint64_t id = 0U;
        uint64_t val = 0U;
        size_t consumed = 0U;
        int rc;

        if (count >= max_settings) {
            return NC_QUIC_ERR_BUFFER;
        }
        rc = nc_quic_varint_decode(payload + off, payload_len - off, &id, &consumed);
        if (rc != NC_QUIC_OK) { return rc; }
        off += consumed;
        rc = nc_quic_varint_decode(payload + off, payload_len - off, &val, &consumed);
        if (rc != NC_QUIC_OK) { return rc; }
        off += consumed;

        out_settings[count].id = id;
        out_settings[count].value = val;
        count++;
    }
    *out_count = count;
    return NC_QUIC_OK;
}

/* =========================================================================
 * 5. RFC 9204 Appendix A: QPACK Static Table (all 99 entries, 0-indexed)
 *    & Static-Only Field Section Encoder / Decoder
 * ========================================================================= */

typedef struct {
    const char *name;
    size_t      name_len;
    const char *value;
    size_t      value_len;
} nc_qpack_static_entry;

#define NC_QS_(n, v) { (n), sizeof(n) - 1U, (v), sizeof(v) - 1U }

static const nc_qpack_static_entry NC_QPACK_STATIC_TABLE[NC_QPACK_STATIC_COUNT] = {
    NC_QS_(":authority", ""),                                                         /*  0 */
    NC_QS_(":path", "/"),                                                             /*  1 */
    NC_QS_("age", "0"),                                                               /*  2 */
    NC_QS_("content-disposition", ""),                                                /*  3 */
    NC_QS_("content-length", "0"),                                                    /*  4 */
    NC_QS_("cookie", ""),                                                             /*  5 */
    NC_QS_("date", ""),                                                               /*  6 */
    NC_QS_("etag", ""),                                                               /*  7 */
    NC_QS_("if-modified-since", ""),                                                  /*  8 */
    NC_QS_("if-none-match", ""),                                                      /*  9 */
    NC_QS_("last-modified", ""),                                                      /* 10 */
    NC_QS_("link", ""),                                                               /* 11 */
    NC_QS_("location", ""),                                                           /* 12 */
    NC_QS_("referer", ""),                                                            /* 13 */
    NC_QS_("set-cookie", ""),                                                         /* 14 */
    NC_QS_(":method", "CONNECT"),                                                     /* 15 */
    NC_QS_(":method", "DELETE"),                                                      /* 16 */
    NC_QS_(":method", "GET"),                                                         /* 17 */
    NC_QS_(":method", "HEAD"),                                                        /* 18 */
    NC_QS_(":method", "OPTIONS"),                                                     /* 19 */
    NC_QS_(":method", "POST"),                                                        /* 20 */
    NC_QS_(":method", "PUT"),                                                         /* 21 */
    NC_QS_(":scheme", "http"),                                                        /* 22 */
    NC_QS_(":scheme", "https"),                                                       /* 23 */
    NC_QS_(":status", "103"),                                                         /* 24 */
    NC_QS_(":status", "200"),                                                         /* 25 */
    NC_QS_(":status", "304"),                                                         /* 26 */
    NC_QS_(":status", "404"),                                                         /* 27 */
    NC_QS_(":status", "503"),                                                         /* 28 */
    NC_QS_("accept", "*/*"),                                                          /* 29 */
    NC_QS_("accept", "application/dns-message"),                                      /* 30 */
    NC_QS_("accept-encoding", "gzip, deflate, br"),                                   /* 31 */
    NC_QS_("accept-ranges", "bytes"),                                                 /* 32 */
    NC_QS_("access-control-allow-headers", "cache-control"),                          /* 33 */
    NC_QS_("access-control-allow-headers", "content-type"),                           /* 34 */
    NC_QS_("access-control-allow-origin", "*"),                                       /* 35 */
    NC_QS_("cache-control", "max-age=0"),                                             /* 36 */
    NC_QS_("cache-control", "max-age=2592000"),                                       /* 37 */
    NC_QS_("cache-control", "max-age=604800"),                                        /* 38 */
    NC_QS_("cache-control", "no-cache"),                                              /* 39 */
    NC_QS_("cache-control", "no-store"),                                              /* 40 */
    NC_QS_("cache-control", "public, max-age=31536000"),                              /* 41 */
    NC_QS_("content-encoding", "br"),                                                 /* 42 */
    NC_QS_("content-encoding", "gzip"),                                               /* 43 */
    NC_QS_("content-type", "application/dns-message"),                                /* 44 */
    NC_QS_("content-type", "application/javascript"),                                 /* 45 */
    NC_QS_("content-type", "application/json"),                                       /* 46 */
    NC_QS_("content-type", "application/x-www-form-urlencoded"),                      /* 47 */
    NC_QS_("content-type", "image/gif"),                                              /* 48 */
    NC_QS_("content-type", "image/jpeg"),                                             /* 49 */
    NC_QS_("content-type", "image/png"),                                              /* 50 */
    NC_QS_("content-type", "text/css"),                                               /* 51 */
    NC_QS_("content-type", "text/html; charset=utf-8"),                               /* 52 */
    NC_QS_("content-type", "text/plain"),                                             /* 53 */
    NC_QS_("content-type", "text/plain;charset=utf-8"),                               /* 54 */
    NC_QS_("range", "bytes=0-"),                                                      /* 55 */
    NC_QS_("strict-transport-security", "max-age=31536000"),                          /* 56 */
    NC_QS_("strict-transport-security", "max-age=31536000; includesubdomains"),       /* 57 */
    NC_QS_("strict-transport-security", "max-age=31536000; includesubdomains; preload"), /* 58 */
    NC_QS_("vary", "accept-encoding"),                                                /* 59 */
    NC_QS_("vary", "origin"),                                                         /* 60 */
    NC_QS_("x-content-type-options", "nosniff"),                                      /* 61 */
    NC_QS_("x-xss-protection", "1; mode=block"),                                      /* 62 */
    NC_QS_(":status", "100"),                                                         /* 63 */
    NC_QS_(":status", "204"),                                                         /* 64 */
    NC_QS_(":status", "206"),                                                         /* 65 */
    NC_QS_(":status", "302"),                                                         /* 66 */
    NC_QS_(":status", "400"),                                                         /* 67 */
    NC_QS_(":status", "403"),                                                         /* 68 */
    NC_QS_(":status", "421"),                                                         /* 69 */
    NC_QS_(":status", "425"),                                                         /* 70 */
    NC_QS_(":status", "500"),                                                         /* 71 */
    NC_QS_("accept-language", ""),                                                    /* 72 */
    NC_QS_("access-control-allow-credentials", "FALSE"),                              /* 73 */
    NC_QS_("access-control-allow-credentials", "TRUE"),                               /* 74 */
    NC_QS_("access-control-allow-headers", "*"),                                      /* 75 */
    NC_QS_("access-control-allow-methods", "get"),                                    /* 76 */
    NC_QS_("access-control-allow-methods", "get, post, options"),                     /* 77 */
    NC_QS_("access-control-allow-methods", "options"),                                /* 78 */
    NC_QS_("access-control-expose-headers", "content-length"),                        /* 79 */
    NC_QS_("access-control-request-headers", "content-type"),                         /* 80 */
    NC_QS_("access-control-request-method", "get"),                                   /* 81 */
    NC_QS_("access-control-request-method", "post"),                                  /* 82 */
    NC_QS_("alt-svc", "clear"),                                                       /* 83 */
    NC_QS_("authorization", ""),                                                      /* 84 */
    NC_QS_("content-security-policy", "script-src 'none'; object-src 'none'; base-uri 'none'"), /* 85 */
    NC_QS_("early-data", "1"),                                                        /* 86 */
    NC_QS_("expect-ct", ""),                                                          /* 87 */
    NC_QS_("forwarded", ""),                                                          /* 88 */
    NC_QS_("if-range", ""),                                                           /* 89 */
    NC_QS_("origin", ""),                                                             /* 90 */
    NC_QS_("purpose", "prefetch"),                                                    /* 91 */
    NC_QS_("server", ""),                                                             /* 92 */
    NC_QS_("timing-allow-origin", "*"),                                               /* 93 */
    NC_QS_("upgrade-insecure-requests", "1"),                                         /* 94 */
    NC_QS_("user-agent", ""),                                                         /* 95 */
    NC_QS_("x-forwarded-for", ""),                                                    /* 96 */
    NC_QS_("x-frame-options", "deny"),                                                /* 97 */
    NC_QS_("x-frame-options", "sameorigin")                                           /* 98 */
};

#undef NC_QS_

typedef struct {
    const uint8_t *name;
    size_t         name_len;
    const uint8_t *value;
    size_t         value_len;
} nc_qpack_field;

static const nc_qpack_static_entry *nc_qpack_static_get(size_t index) {
    if (index >= NC_QPACK_STATIC_COUNT) {
        return NULL;
    }
    return &NC_QPACK_STATIC_TABLE[index];
}

/* Returns 2 for exact (name+value) match, 1 for name-only match, 0 for no match */
static inline int nc_qpack_static_find(
    const uint8_t *name,
    size_t name_len,
    const uint8_t *value,
    size_t value_len,
    size_t *out_index
) {
    size_t i;
    int name_match = 0;
    size_t name_idx = 0U;

    if (out_index == NULL || (name_len > 0U && name == NULL) || (value_len > 0U && value == NULL)) {
        return 0;
    }
    for (i = 0U; i < NC_QPACK_STATIC_COUNT; ++i) {
        const nc_qpack_static_entry *e = &NC_QPACK_STATIC_TABLE[i];
        if (e->name_len == name_len && (name_len == 0U || memcmp(e->name, name, name_len) == 0)) {
            if (e->value_len == value_len &&
                (value_len == 0U || memcmp(e->value, value, value_len) == 0)) {
                *out_index = i;
                return 2;
            }
            if (!name_match) {
                name_match = 1;
                name_idx = i;
            }
        }
    }
    if (name_match) {
        *out_index = name_idx;
        return 1;
    }
    return 0;
}

/* Prefix integer codec (RFC 7541 Section 5.1 / RFC 9204 Section 4.1.1) */
static inline int nc_qpack_prefix_int_encode(
    uint64_t val,
    uint8_t prefix_bits,
    uint8_t prefix_mask,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    uint64_t max_prefix;
    size_t off = 0U;

    if (out == NULL || out_len == NULL || prefix_bits == 0U || prefix_bits > 8U) {
        return NC_QUIC_ERR_ARG;
    }
    if (out_cap == 0U) {
        return NC_QUIC_ERR_BUFFER;
    }
    max_prefix = ((uint64_t)1U << prefix_bits) - 1U;
    if (val < max_prefix) {
        out[0] = (uint8_t)(prefix_mask | (uint8_t)val);
        *out_len = 1U;
        return NC_QUIC_OK;
    }
    out[off++] = (uint8_t)(prefix_mask | (uint8_t)max_prefix);
    val -= max_prefix;
    while (val >= 128ULL) {
        if (off >= out_cap) {
            return NC_QUIC_ERR_BUFFER;
        }
        out[off++] = (uint8_t)((val & 0x7fULL) | 0x80ULL);
        val >>= 7;
    }
    if (off >= out_cap) {
        return NC_QUIC_ERR_BUFFER;
    }
    out[off++] = (uint8_t)val;
    *out_len = off;
    return NC_QUIC_OK;
}

static inline int nc_qpack_prefix_int_decode(
    const uint8_t *buf,
    size_t buf_len,
    uint8_t prefix_bits,
    uint64_t *out_val,
    size_t *out_consumed
) {
    uint64_t max_prefix;
    uint64_t val;
    unsigned shift = 0U;
    size_t off = 0U;

    if (buf == NULL || out_val == NULL || out_consumed == NULL ||
        prefix_bits == 0U || prefix_bits > 8U) {
        return NC_QUIC_ERR_ARG;
    }
    if (buf_len == 0U) {
        return NC_QUIC_ERR_TRUNCATED;
    }
    max_prefix = ((uint64_t)1U << prefix_bits) - 1U;
    val = (uint64_t)(buf[off++] & max_prefix);
    if (val < max_prefix) {
        *out_val = val;
        *out_consumed = off;
        return NC_QUIC_OK;
    }
    for (;;) {
        uint8_t b;
        uint64_t add;
        if (off >= buf_len) {
            return NC_QUIC_ERR_TRUNCATED;
        }
        b = buf[off++];
        if (shift >= 64U) {
            return NC_QUIC_ERR_OVERFLOW;
        }
        add = (uint64_t)(b & 0x7fU);
        if (shift >= 57U && add > (UINT64_MAX >> shift)) {
            return NC_QUIC_ERR_OVERFLOW;
        }
        add <<= shift;
        if (UINT64_MAX - val < add) {
            return NC_QUIC_ERR_OVERFLOW;
        }
        val += add;
        shift += 7U;
        if ((b & 0x80U) == 0U) {
            break;
        }
    }
    *out_val = val;
    *out_consumed = off;
    return NC_QUIC_OK;
}

static inline int nc_qpack_encode_raw_str(
    uint8_t prefix_bits,
    uint8_t prefix_mask,
    const uint8_t *s,
    size_t s_len,
    uint8_t *out,
    size_t out_cap,
    size_t *off
) {
    size_t n = 0U;
    int rc = nc_qpack_prefix_int_encode((uint64_t)s_len, prefix_bits, prefix_mask,
                                            out + *off, out_cap - *off, &n);
    if (rc != NC_QUIC_OK) {
        return rc;
    }
    *off += n;
    if (out_cap - *off < s_len) {
        return NC_QUIC_ERR_BUFFER;
    }
    if (s_len > 0U) {
        memcpy(out + *off, s, s_len);
        *off += s_len;
    }
    return NC_QUIC_OK;
}

static inline int nc_qpack_decode_raw_str(
    const uint8_t *buf,
    size_t buf_len,
    uint8_t prefix_bits,
    const uint8_t **out_str,
    size_t *out_len,
    size_t *out_consumed
) {
    uint8_t h_mask;
    uint64_t slen = 0U;
    size_t consumed = 0U;
    int rc;

    if (buf_len == 0U) {
        return NC_QUIC_ERR_TRUNCATED;
    }
    h_mask = (uint8_t)(1U << prefix_bits);
    if ((buf[0] & h_mask) != 0U) {
        return NC_QUIC_ERR_HUFFMAN_UNSUPPORTED;
    }
    rc = nc_qpack_prefix_int_decode(buf, buf_len, prefix_bits, &slen, &consumed);
    if (rc != NC_QUIC_OK) {
        return rc;
    }
    if (slen > (uint64_t)(buf_len - consumed)) {
        return NC_QUIC_ERR_TRUNCATED;
    }
    *out_str = (slen > 0U) ? (buf + consumed) : NULL;
    *out_len = (size_t)slen;
    *out_consumed = consumed + (size_t)slen;
    return NC_QUIC_OK;
}

/* Encodes a static-only QPACK field section (RIC=0, Base=0 prefix + field lines). */
static inline int nc_qpack_encode_static_section(
    const nc_qpack_field *fields,
    size_t field_count,
    uint8_t *out,
    size_t out_cap,
    size_t *out_len
) {
    size_t off = 0U;
    size_t i;

    if (out == NULL || out_len == NULL || (field_count > 0U && fields == NULL)) {
        return NC_QUIC_ERR_ARG;
    }
    /* Field Section Prefix: Required Insert Count = 0, Delta Base = 0 (S=0) */
    if (out_cap < 2U) {
        return NC_QUIC_ERR_BUFFER;
    }
    out[off++] = 0x00U;
    out[off++] = 0x00U;

    for (i = 0U; i < field_count; ++i) {
        size_t idx = 0U;
        int match = nc_qpack_static_find(
            fields[i].name, fields[i].name_len,
            fields[i].value, fields[i].value_len,
            &idx
        );
        size_t n = 0U;
        int rc;

        if (match == 2) {
            /* RFC 9204 §4.5.2: Indexed Field Line (1 T=1 Index(6+)) -> 0xC0 */
            rc = nc_qpack_prefix_int_encode((uint64_t)idx, 6U, 0xc0U,
                                                out + off, out_cap - off, &n);
            if (rc != NC_QUIC_OK) { return rc; }
            off += n;
        } else if (match == 1) {
            /* RFC 9204 §4.5.4: Literal Field Line with Name Reference (01 N=0 T=1 NameIndex(4+)) -> 0x50 */
            rc = nc_qpack_prefix_int_encode((uint64_t)idx, 4U, 0x50U,
                                                out + off, out_cap - off, &n);
            if (rc != NC_QUIC_OK) { return rc; }
            off += n;
            rc = nc_qpack_encode_raw_str(7U, 0x00U,
                                             fields[i].value, fields[i].value_len,
                                             out, out_cap, &off);
            if (rc != NC_QUIC_OK) { return rc; }
        } else {
            /* RFC 9204 §4.5.6: Literal Field Line with Literal Name (001 N=0 H=0 NameLen(3+)) -> 0x20 */
            rc = nc_qpack_encode_raw_str(3U, 0x20U,
                                             fields[i].name, fields[i].name_len,
                                             out, out_cap, &off);
            if (rc != NC_QUIC_OK) { return rc; }
            rc = nc_qpack_encode_raw_str(7U, 0x00U,
                                             fields[i].value, fields[i].value_len,
                                             out, out_cap, &off);
            if (rc != NC_QUIC_OK) { return rc; }
        }
    }

    *out_len = off;
    return NC_QUIC_OK;
}

/* Decodes a static-only QPACK field section (slices point into buf or static table). */
static inline int nc_qpack_decode_static_section(
    const uint8_t *buf,
    size_t buf_len,
    nc_qpack_field *out_fields,
    size_t max_fields,
    size_t *out_count
) {
    size_t off = 0U;
    size_t count = 0U;
    uint64_t ric = 0U;
    uint64_t delta_base = 0U;
    size_t consumed = 0U;
    int rc;

    if (buf == NULL || out_count == NULL || (max_fields > 0U && out_fields == NULL)) {
        return NC_QUIC_ERR_ARG;
    }
    rc = nc_qpack_prefix_int_decode(buf, buf_len, 8U, &ric, &consumed);
    if (rc != NC_QUIC_OK) { return rc; }
    off += consumed;

    rc = nc_qpack_prefix_int_decode(buf + off, buf_len - off, 7U, &delta_base, &consumed);
    if (rc != NC_QUIC_OK) { return rc; }
    off += consumed;

    if (ric != 0U) {
        return NC_QUIC_ERR_DYNAMIC_UNSUPPORTED;
    }

    while (off < buf_len) {
        uint8_t b0 = buf[off];
        if (count >= max_fields) {
            return NC_QUIC_ERR_BUFFER;
        }

        if ((b0 & 0x80U) != 0U) {
            /* Indexed Field Line: 1 T Index(6+) */
            uint64_t idx = 0U;
            const nc_qpack_static_entry *e;
            if ((b0 & 0x40U) == 0U) {
                return NC_QUIC_ERR_DYNAMIC_UNSUPPORTED;
            }
            rc = nc_qpack_prefix_int_decode(buf + off, buf_len - off, 6U, &idx, &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
            e = nc_qpack_static_get((size_t)idx);
            if (e == NULL) {
                return NC_QUIC_ERR_INVALID_IDX;
            }
            out_fields[count].name = (const uint8_t *)e->name;
            out_fields[count].name_len = e->name_len;
            out_fields[count].value = (const uint8_t *)e->value;
            out_fields[count].value_len = e->value_len;
            count++;
        } else if ((b0 & 0xc0U) == 0x40U) {
            /* Literal Field Line with Name Reference: 01 N T NameIndex(4+) */
            uint64_t idx = 0U;
            const nc_qpack_static_entry *e;
            if ((b0 & 0x10U) == 0U) {
                return NC_QUIC_ERR_DYNAMIC_UNSUPPORTED;
            }
            rc = nc_qpack_prefix_int_decode(buf + off, buf_len - off, 4U, &idx, &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
            e = nc_qpack_static_get((size_t)idx);
            if (e == NULL) {
                return NC_QUIC_ERR_INVALID_IDX;
            }
            out_fields[count].name = (const uint8_t *)e->name;
            out_fields[count].name_len = e->name_len;
            rc = nc_qpack_decode_raw_str(buf + off, buf_len - off, 7U,
                                             &out_fields[count].value,
                                             &out_fields[count].value_len,
                                             &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
            count++;
        } else if ((b0 & 0xe0U) == 0x20U) {
            /* Literal Field Line with Literal Name: 001 N H NameLen(3+) */
            rc = nc_qpack_decode_raw_str(buf + off, buf_len - off, 3U,
                                             &out_fields[count].name,
                                             &out_fields[count].name_len,
                                             &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
            rc = nc_qpack_decode_raw_str(buf + off, buf_len - off, 7U,
                                             &out_fields[count].value,
                                             &out_fields[count].value_len,
                                             &consumed);
            if (rc != NC_QUIC_OK) { return rc; }
            off += consumed;
            count++;
        } else {
            /* Dynamic table post-base references (0x10..0x1f, 0x00..0x0f) */
            return NC_QUIC_ERR_DYNAMIC_UNSUPPORTED;
        }
    }

    *out_count = count;
    return NC_QUIC_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_QUIC_H3_H */
