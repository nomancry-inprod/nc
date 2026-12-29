#ifndef NC_AMQP_WIRE_H
#define NC_AMQP_WIRE_H

/*
 * nc_amqp_wire.h - Self-contained AMQP 0-9-1 (RabbitMQ) binary wire
 * protocol codec in strict ISO C99.
 *
 * Implements:
 *   - AMQP 0-9-1 protocol header ("AMQP\x00\x00\x09\x01")
 *   - Frame codec (type 1=Method, 2=Header, 3=Body, 8=Heartbeat; channel u16 BE;
 *     size u32 BE; payload; mandatory trailing 0xCE frame-end validation)
 *   - Big-endian primitive readers/writers
 *   - Short strings, long strings, and AMQP field-tables
 *     ('t' bool, 'I' i32, 'l' i64, 'S' longstr, 'V' void)
 *   - Core method encoders & decoders:
 *       Connection.StartOk (10,11), Connection.TuneOk (10,31),
 *       Connection.Open (10,40), Channel.Open (20,10),
 *       Exchange.Declare (40,10), Queue.Declare (50,10),
 *       Basic.Publish (60,40), Basic.Deliver (60,60),
 *       Basic.Ack (60,80), Basic.Nack (60,120)
 *   - Content Header (class 60 basic properties: content_type, delivery_mode,
 *     correlation_id, message_id) and Content Body frames
 *
 * Zero external dependencies. Cross-platform safe (Linux, macOS, Windows).
 */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* === Error Codes === */
#define NC_AMQP_OK                    0
#define NC_AMQP_ERR_ARG             (-1)
#define NC_AMQP_ERR_BUFFER          (-2)
#define NC_AMQP_ERR_TRUNCATED       (-3)
#define NC_AMQP_ERR_OVERFLOW        (-4)
#define NC_AMQP_ERR_INVALID_LEN     (-5)
#define NC_AMQP_ERR_FRAME_TOO_LARGE (-6)
#define NC_AMQP_ERR_BAD_HEADER      (-7)
#define NC_AMQP_ERR_BAD_FRAME_END   (-8)
#define NC_AMQP_ERR_BAD_FRAME_TYPE  (-9)
#define NC_AMQP_ERR_BAD_METHOD      (-10)
#define NC_AMQP_ERR_BAD_CLASS       (-11)
#define NC_AMQP_ERR_INVALID_TYPE    (-12)
#define NC_AMQP_ERR_UNSUPPORTED     (-13)
#define NC_AMQP_ERR_MALFORMED       (-14)

/* === Protocol Constants === */
#define NC_AMQP_PROTOCOL_HDR_LEN      8U
#define NC_AMQP_FRAME_HDR_LEN         7U
#define NC_AMQP_FRAME_MIN_LEN         8U
#define NC_AMQP_FRAME_END             0xCEU
#define NC_AMQP_DEFAULT_MAX_FRAME_SZ  (16U * 1024U * 1024U) /* 16 MiB */

/* Frame types */
#define NC_AMQP_FRAME_METHOD          1U
#define NC_AMQP_FRAME_HEADER          2U
#define NC_AMQP_FRAME_BODY            3U
#define NC_AMQP_FRAME_HEARTBEAT       8U

/* Field-table value type tags */
#define NC_AMQP_FT_BOOL               ((uint8_t)'t')
#define NC_AMQP_FT_I32                ((uint8_t)'I')
#define NC_AMQP_FT_I64                ((uint8_t)'l')
#define NC_AMQP_FT_LONGSTR            ((uint8_t)'S')
#define NC_AMQP_FT_VOID               ((uint8_t)'V')

/* AMQP 0-9-1 class IDs */
#define NC_AMQP_CLASS_CONNECTION      10U
#define NC_AMQP_CLASS_CHANNEL         20U
#define NC_AMQP_CLASS_EXCHANGE        40U
#define NC_AMQP_CLASS_QUEUE           50U
#define NC_AMQP_CLASS_BASIC           60U

/* AMQP 0-9-1 method IDs */
#define NC_AMQP_METHOD_CONN_START_OK      11U
#define NC_AMQP_METHOD_CONN_TUNE_OK       31U
#define NC_AMQP_METHOD_CONN_OPEN          40U
#define NC_AMQP_METHOD_CHAN_OPEN          10U
#define NC_AMQP_METHOD_EXCHANGE_DECLARE   10U
#define NC_AMQP_METHOD_QUEUE_DECLARE      10U
#define NC_AMQP_METHOD_BASIC_PUBLISH      40U
#define NC_AMQP_METHOD_BASIC_DELIVER      60U
#define NC_AMQP_METHOD_BASIC_ACK          80U
#define NC_AMQP_METHOD_BASIC_NACK         120U

/* Basic content property flag bits (AMQP 0-9-1 spec, MSB-first in u16) */
#define NC_AMQP_PROP_CONTENT_TYPE     0x8000U
#define NC_AMQP_PROP_DELIVERY_MODE    0x1000U
#define NC_AMQP_PROP_CORRELATION_ID   0x0400U
#define NC_AMQP_PROP_MESSAGE_ID       0x0080U
#define NC_AMQP_PROP_SUPPORTED_MASK   \
    (NC_AMQP_PROP_CONTENT_TYPE | NC_AMQP_PROP_DELIVERY_MODE | \
     NC_AMQP_PROP_CORRELATION_ID | NC_AMQP_PROP_MESSAGE_ID)

/* === Portable Integer Conversion Helpers === */
static inline int32_t nc_amqp_u32_to_i32(uint32_t u) {
    if (u <= (uint32_t)INT32_MAX) {
        return (int32_t)u;
    }
    return -(int32_t)(UINT32_MAX - u) - 1;
}

static inline int64_t nc_amqp_u64_to_i64(uint64_t u) {
    if (u <= (uint64_t)INT64_MAX) {
        return (int64_t)u;
    }
    return -(int64_t)(UINT64_MAX - u) - 1;
}

/* === Buffer Writer & Reader === */
typedef struct {
    uint8_t* data;
    size_t   cap;
    size_t   pos;
} nc_amqp_writer_t;

typedef struct {
    const uint8_t* data;
    size_t         len;
    size_t         pos;
} nc_amqp_reader_t;

typedef struct {
    const uint8_t* data;
    size_t         len;
} nc_amqp_str_t;

static inline void nc_amqp_writer_init(nc_amqp_writer_t* w, uint8_t* buf, size_t cap) {
    w->data = buf;
    w->cap = cap;
    w->pos = 0U;
}

static inline void nc_amqp_reader_init(nc_amqp_reader_t* r, const uint8_t* buf, size_t len) {
    r->data = buf;
    r->len = len;
    r->pos = 0U;
}

static inline bool nc_amqp_writer_valid(const nc_amqp_writer_t* w) {
    return w != NULL && !(w->data == NULL && w->cap > 0U) && w->pos <= w->cap;
}

static inline bool nc_amqp_reader_valid(const nc_amqp_reader_t* r) {
    return r != NULL && !(r->data == NULL && r->len > 0U) && r->pos <= r->len;
}

static inline size_t nc_amqp_reader_remaining(const nc_amqp_reader_t* r) {
    if (r == NULL || r->pos > r->len) {
        return 0U;
    }
    return r->len - r->pos;
}

static inline nc_amqp_str_t nc_amqp_str_from_cstr(const char* s) {
    nc_amqp_str_t out;
    if (s == NULL) {
        out.data = NULL;
        out.len = 0U;
    } else {
        out.data = (const uint8_t*)s;
        out.len = strlen(s);
    }
    return out;
}

/* === Big-Endian Primitive Writers === */
static inline int nc_amqp_write_u8(nc_amqp_writer_t* w, uint8_t v) {
    if (!nc_amqp_writer_valid(w)) {
        return NC_AMQP_ERR_ARG;
    }
    if (w->cap - w->pos < 1U) {
        return NC_AMQP_ERR_BUFFER;
    }
    w->data[w->pos++] = v;
    return NC_AMQP_OK;
}

static inline int nc_amqp_write_bool(nc_amqp_writer_t* w, bool v) {
    return nc_amqp_write_u8(w, v ? 1U : 0U);
}

static inline int nc_amqp_write_u16(nc_amqp_writer_t* w, uint16_t v) {
    if (!nc_amqp_writer_valid(w)) {
        return NC_AMQP_ERR_ARG;
    }
    if (w->cap - w->pos < 2U) {
        return NC_AMQP_ERR_BUFFER;
    }
    w->data[w->pos++] = (uint8_t)((v >> 8U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)(v & 0xFFU);
    return NC_AMQP_OK;
}

static inline int nc_amqp_write_u32(nc_amqp_writer_t* w, uint32_t v) {
    if (!nc_amqp_writer_valid(w)) {
        return NC_AMQP_ERR_ARG;
    }
    if (w->cap - w->pos < 4U) {
        return NC_AMQP_ERR_BUFFER;
    }
    w->data[w->pos++] = (uint8_t)((v >> 24U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 16U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 8U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)(v & 0xFFU);
    return NC_AMQP_OK;
}

static inline int nc_amqp_write_i32(nc_amqp_writer_t* w, int32_t v) {
    return nc_amqp_write_u32(w, (uint32_t)v);
}

static inline int nc_amqp_write_u64(nc_amqp_writer_t* w, uint64_t v) {
    if (!nc_amqp_writer_valid(w)) {
        return NC_AMQP_ERR_ARG;
    }
    if (w->cap - w->pos < 8U) {
        return NC_AMQP_ERR_BUFFER;
    }
    w->data[w->pos++] = (uint8_t)((v >> 56U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 48U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 40U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 32U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 24U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 16U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((v >> 8U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)(v & 0xFFU);
    return NC_AMQP_OK;
}

static inline int nc_amqp_write_i64(nc_amqp_writer_t* w, int64_t v) {
    return nc_amqp_write_u64(w, (uint64_t)v);
}

static inline int nc_amqp_write_bytes(nc_amqp_writer_t* w, const uint8_t* data, size_t len) {
    if (!nc_amqp_writer_valid(w)) {
        return NC_AMQP_ERR_ARG;
    }
    if (len > 0U && data == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    if (w->cap - w->pos < len) {
        return NC_AMQP_ERR_BUFFER;
    }
    if (len > 0U) {
        memcpy(w->data + w->pos, data, len);
        w->pos += len;
    }
    return NC_AMQP_OK;
}

static inline void nc_amqp_put_u32_be(uint8_t* dst, uint32_t v) {
    dst[0] = (uint8_t)((v >> 24U) & 0xFFU);
    dst[1] = (uint8_t)((v >> 16U) & 0xFFU);
    dst[2] = (uint8_t)((v >> 8U) & 0xFFU);
    dst[3] = (uint8_t)(v & 0xFFU);
}

/* === Big-Endian Primitive Readers === */
static inline int nc_amqp_read_u8(nc_amqp_reader_t* r, uint8_t* out) {
    if (!nc_amqp_reader_valid(r) || out == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    if (r->len - r->pos < 1U) {
        return NC_AMQP_ERR_TRUNCATED;
    }
    *out = r->data[r->pos++];
    return NC_AMQP_OK;
}

static inline int nc_amqp_read_bool(nc_amqp_reader_t* r, bool* out) {
    uint8_t v = 0U;
    int rc;
    if (out == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    rc = nc_amqp_read_u8(r, &v);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    *out = (v != 0U);
    return NC_AMQP_OK;
}

static inline int nc_amqp_read_u16(nc_amqp_reader_t* r, uint16_t* out) {
    if (!nc_amqp_reader_valid(r) || out == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    if (r->len - r->pos < 2U) {
        return NC_AMQP_ERR_TRUNCATED;
    }
    *out = (uint16_t)(((uint16_t)r->data[r->pos] << 8U) |
                      ((uint16_t)r->data[r->pos + 1U]));
    r->pos += 2U;
    return NC_AMQP_OK;
}

static inline int nc_amqp_read_u32(nc_amqp_reader_t* r, uint32_t* out) {
    if (!nc_amqp_reader_valid(r) || out == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    if (r->len - r->pos < 4U) {
        return NC_AMQP_ERR_TRUNCATED;
    }
    *out = ((uint32_t)r->data[r->pos] << 24U) |
           ((uint32_t)r->data[r->pos + 1U] << 16U) |
           ((uint32_t)r->data[r->pos + 2U] << 8U) |
           ((uint32_t)r->data[r->pos + 3U]);
    r->pos += 4U;
    return NC_AMQP_OK;
}

static inline int nc_amqp_read_i32(nc_amqp_reader_t* r, int32_t* out) {
    uint32_t u = 0U;
    int rc;
    if (out == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    rc = nc_amqp_read_u32(r, &u);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    *out = nc_amqp_u32_to_i32(u);
    return NC_AMQP_OK;
}

static inline int nc_amqp_read_u64(nc_amqp_reader_t* r, uint64_t* out) {
    if (!nc_amqp_reader_valid(r) || out == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    if (r->len - r->pos < 8U) {
        return NC_AMQP_ERR_TRUNCATED;
    }
    *out = ((uint64_t)r->data[r->pos] << 56U) |
           ((uint64_t)r->data[r->pos + 1U] << 48U) |
           ((uint64_t)r->data[r->pos + 2U] << 40U) |
           ((uint64_t)r->data[r->pos + 3U] << 32U) |
           ((uint64_t)r->data[r->pos + 4U] << 24U) |
           ((uint64_t)r->data[r->pos + 5U] << 16U) |
           ((uint64_t)r->data[r->pos + 6U] << 8U) |
           ((uint64_t)r->data[r->pos + 7U]);
    r->pos += 8U;
    return NC_AMQP_OK;
}

static inline int nc_amqp_read_i64(nc_amqp_reader_t* r, int64_t* out) {
    uint64_t u = 0ULL;
    int rc;
    if (out == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    rc = nc_amqp_read_u64(r, &u);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    *out = nc_amqp_u64_to_i64(u);
    return NC_AMQP_OK;
}

static inline int nc_amqp_read_bytes(nc_amqp_reader_t* r, size_t n, const uint8_t** out) {
    if (!nc_amqp_reader_valid(r) || out == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    if (r->len - r->pos < n) {
        return NC_AMQP_ERR_TRUNCATED;
    }
    *out = (n > 0U) ? (r->data + r->pos) : NULL;
    r->pos += n;
    return NC_AMQP_OK;
}

/* === Short Strings & Long Strings === */
static inline int nc_amqp_write_shortstr(nc_amqp_writer_t* w, const uint8_t* data, size_t len) {
    int rc;
    if (len > 255U) {
        return NC_AMQP_ERR_INVALID_LEN;
    }
    if (len > 0U && data == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    rc = nc_amqp_write_u8(w, (uint8_t)len);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    return nc_amqp_write_bytes(w, data, len);
}

static inline int nc_amqp_read_shortstr(nc_amqp_reader_t* r, nc_amqp_str_t* out) {
    uint8_t len = 0U;
    int rc;
    if (out == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    rc = nc_amqp_read_u8(r, &len);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    rc = nc_amqp_read_bytes(r, (size_t)len, &out->data);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    out->len = (size_t)len;
    return NC_AMQP_OK;
}

static inline int nc_amqp_write_longstr(nc_amqp_writer_t* w, const uint8_t* data, size_t len) {
    int rc;
    if (len > (size_t)UINT32_MAX) {
        return NC_AMQP_ERR_INVALID_LEN;
    }
    if (len > 0U && data == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    rc = nc_amqp_write_u32(w, (uint32_t)len);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    return nc_amqp_write_bytes(w, data, len);
}

static inline int nc_amqp_read_longstr(nc_amqp_reader_t* r, nc_amqp_str_t* out) {
    uint32_t len = 0U;
    int rc;
    if (out == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    rc = nc_amqp_read_u32(r, &len);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    rc = nc_amqp_read_bytes(r, (size_t)len, &out->data);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    out->len = (size_t)len;
    return NC_AMQP_OK;
}

/* === Field-Table Codec ('t', 'I', 'l', 'S', 'V') === */
typedef struct {
    nc_amqp_str_t key;
    uint8_t           type;
    union {
        bool              b;
        int32_t           i32;
        int64_t           i64;
        nc_amqp_str_t str;
    } val;
} nc_amqp_field_t;

static inline int nc_amqp_write_field_table(
    nc_amqp_writer_t* w,
    const nc_amqp_field_t* fields,
    size_t count
) {
    size_t len_pos;
    size_t start_pos;
    size_t body_len;
    size_t i;
    int rc;

    if (!nc_amqp_writer_valid(w)) {
        return NC_AMQP_ERR_ARG;
    }
    if (count > 0U && fields == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    len_pos = w->pos;
    rc = nc_amqp_write_u32(w, 0U);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    start_pos = w->pos;
    for (i = 0U; i < count; i++) {
        rc = nc_amqp_write_shortstr(w, fields[i].key.data, fields[i].key.len);
        if (rc != NC_AMQP_OK) {
            return rc;
        }
        rc = nc_amqp_write_u8(w, fields[i].type);
        if (rc != NC_AMQP_OK) {
            return rc;
        }
        switch (fields[i].type) {
            case NC_AMQP_FT_BOOL:
                rc = nc_amqp_write_bool(w, fields[i].val.b);
                break;
            case NC_AMQP_FT_I32:
                rc = nc_amqp_write_i32(w, fields[i].val.i32);
                break;
            case NC_AMQP_FT_I64:
                rc = nc_amqp_write_i64(w, fields[i].val.i64);
                break;
            case NC_AMQP_FT_LONGSTR:
                rc = nc_amqp_write_longstr(w, fields[i].val.str.data, fields[i].val.str.len);
                break;
            case NC_AMQP_FT_VOID:
                rc = NC_AMQP_OK;
                break;
            default:
                return NC_AMQP_ERR_INVALID_TYPE;
        }
        if (rc != NC_AMQP_OK) {
            return rc;
        }
    }
    body_len = w->pos - start_pos;
    if (body_len > (size_t)UINT32_MAX) {
        return NC_AMQP_ERR_OVERFLOW;
    }
    nc_amqp_put_u32_be(w->data + len_pos, (uint32_t)body_len);
    return NC_AMQP_OK;
}

static inline int nc_amqp_read_field_table_raw(nc_amqp_reader_t* r, nc_amqp_str_t* out) {
    return nc_amqp_read_longstr(r, out);
}

static inline int nc_amqp_decode_field_table(
    const uint8_t* data,
    size_t len,
    nc_amqp_field_t* out_fields,
    size_t max_fields,
    size_t* out_count
) {
    nc_amqp_reader_t r;
    size_t count = 0U;

    if (out_count == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    if (len > 0U && data == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    if (max_fields > 0U && out_fields == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    nc_amqp_reader_init(&r, data, len);
    while (nc_amqp_reader_remaining(&r) > 0U) {
        nc_amqp_field_t f;
        int rc;
        if (count >= max_fields) {
            return NC_AMQP_ERR_OVERFLOW;
        }
        memset(&f, 0, sizeof(f));
        rc = nc_amqp_read_shortstr(&r, &f.key);
        if (rc != NC_AMQP_OK) {
            return rc;
        }
        rc = nc_amqp_read_u8(&r, &f.type);
        if (rc != NC_AMQP_OK) {
            return rc;
        }
        switch (f.type) {
            case NC_AMQP_FT_BOOL:
                rc = nc_amqp_read_bool(&r, &f.val.b);
                break;
            case NC_AMQP_FT_I32:
                rc = nc_amqp_read_i32(&r, &f.val.i32);
                break;
            case NC_AMQP_FT_I64:
                rc = nc_amqp_read_i64(&r, &f.val.i64);
                break;
            case NC_AMQP_FT_LONGSTR:
                rc = nc_amqp_read_longstr(&r, &f.val.str);
                break;
            case NC_AMQP_FT_VOID:
                rc = NC_AMQP_OK;
                break;
            default:
                return NC_AMQP_ERR_INVALID_TYPE;
        }
        if (rc != NC_AMQP_OK) {
            return rc;
        }
        out_fields[count++] = f;
    }
    *out_count = count;
    return NC_AMQP_OK;
}

static inline int nc_amqp_read_field_table(
    nc_amqp_reader_t* r,
    nc_amqp_field_t* out_fields,
    size_t max_fields,
    size_t* out_count
) {
    nc_amqp_str_t raw;
    int rc = nc_amqp_read_field_table_raw(r, &raw);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    return nc_amqp_decode_field_table(raw.data, raw.len, out_fields, max_fields, out_count);
}

/* === Protocol Header === */
static inline int nc_amqp_write_protocol_header(nc_amqp_writer_t* w) {
    static const uint8_t hdr[NC_AMQP_PROTOCOL_HDR_LEN] = {
        'A', 'M', 'Q', 'P', 0x00U, 0x00U, 0x09U, 0x01U
    };
    return nc_amqp_write_bytes(w, hdr, sizeof(hdr));
}

static inline int nc_amqp_read_protocol_header(nc_amqp_reader_t* r) {
    static const uint8_t expected[NC_AMQP_PROTOCOL_HDR_LEN] = {
        'A', 'M', 'Q', 'P', 0x00U, 0x00U, 0x09U, 0x01U
    };
    const uint8_t* ptr = NULL;
    int rc = nc_amqp_read_bytes(r, sizeof(expected), &ptr);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    if (memcmp(ptr, expected, sizeof(expected)) != 0) {
        return NC_AMQP_ERR_BAD_HEADER;
    }
    return NC_AMQP_OK;
}

/* === Frame Codec === */
typedef struct {
    uint8_t        type;
    uint16_t       channel;
    uint32_t       size;
    const uint8_t* payload;
} nc_amqp_frame_t;

static inline bool nc_amqp_frame_type_valid(uint8_t type) {
    return type == NC_AMQP_FRAME_METHOD ||
           type == NC_AMQP_FRAME_HEADER ||
           type == NC_AMQP_FRAME_BODY ||
           type == NC_AMQP_FRAME_HEARTBEAT;
}

static inline int nc_amqp_write_frame(
    nc_amqp_writer_t* w,
    uint8_t type,
    uint16_t channel,
    const uint8_t* payload,
    uint32_t size,
    uint32_t max_frame_size
) {
    uint32_t limit = (max_frame_size > 0U) ? max_frame_size : NC_AMQP_DEFAULT_MAX_FRAME_SZ;
    int rc;

    if (!nc_amqp_frame_type_valid(type)) {
        return NC_AMQP_ERR_BAD_FRAME_TYPE;
    }
    if (type == NC_AMQP_FRAME_HEARTBEAT && (channel != 0U || size != 0U)) {
        return NC_AMQP_ERR_MALFORMED;
    }
    if (size > limit) {
        return NC_AMQP_ERR_FRAME_TOO_LARGE;
    }
    if (size > 0U && payload == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    rc = nc_amqp_write_u8(w, type);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    rc = nc_amqp_write_u16(w, channel);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    rc = nc_amqp_write_u32(w, size);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    rc = nc_amqp_write_bytes(w, payload, (size_t)size);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    return nc_amqp_write_u8(w, (uint8_t)NC_AMQP_FRAME_END);
}

static inline int nc_amqp_read_frame(
    nc_amqp_reader_t* r,
    nc_amqp_frame_t* out,
    uint32_t max_frame_size
) {
    uint32_t limit = (max_frame_size > 0U) ? max_frame_size : NC_AMQP_DEFAULT_MAX_FRAME_SZ;
    uint8_t type = 0U;
    uint16_t channel = 0U;
    uint32_t size = 0U;
    const uint8_t* payload = NULL;
    uint8_t frame_end = 0U;
    int rc;

    if (out == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    rc = nc_amqp_read_u8(r, &type);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    rc = nc_amqp_read_u16(r, &channel);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    rc = nc_amqp_read_u32(r, &size);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    if (!nc_amqp_frame_type_valid(type)) {
        return NC_AMQP_ERR_BAD_FRAME_TYPE;
    }
    if (size > limit) {
        return NC_AMQP_ERR_FRAME_TOO_LARGE;
    }
    if (type == NC_AMQP_FRAME_HEARTBEAT && (channel != 0U || size != 0U)) {
        return NC_AMQP_ERR_MALFORMED;
    }
    rc = nc_amqp_read_bytes(r, (size_t)size, &payload);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    rc = nc_amqp_read_u8(r, &frame_end);
    if (rc != NC_AMQP_OK) {
        return rc;
    }
    if (frame_end != NC_AMQP_FRAME_END) {
        return NC_AMQP_ERR_BAD_FRAME_END;
    }
    out->type = type;
    out->channel = channel;
    out->size = size;
    out->payload = payload;
    return NC_AMQP_OK;
}

static inline int nc_amqp_write_heartbeat_frame(nc_amqp_writer_t* w) {
    return nc_amqp_write_frame(w, NC_AMQP_FRAME_HEARTBEAT, 0U, NULL, 0U, 0U);
}

static inline int nc_amqp_write_content_body_frame(
    nc_amqp_writer_t* w,
    uint16_t channel,
    const uint8_t* body,
    uint32_t body_len,
    uint32_t max_frame_size
) {
    return nc_amqp_write_frame(w, NC_AMQP_FRAME_BODY, channel, body, body_len, max_frame_size);
}

/* Internal helper: wrap a method payload into a frame by backpatching size. */
static inline int nc_amqp_begin_method_frame(
    nc_amqp_writer_t* w,
    uint16_t channel,
    uint16_t class_id,
    uint16_t method_id,
    size_t* out_size_pos
) {
    int rc;
    if (!nc_amqp_writer_valid(w) || out_size_pos == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    rc = nc_amqp_write_u8(w, (uint8_t)NC_AMQP_FRAME_METHOD);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u16(w, channel);
    if (rc != NC_AMQP_OK) return rc;
    *out_size_pos = w->pos;
    rc = nc_amqp_write_u32(w, 0U);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u16(w, class_id);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_write_u16(w, method_id);
}

static inline int nc_amqp_end_frame(
    nc_amqp_writer_t* w,
    size_t size_pos,
    uint32_t max_frame_size
) {
    uint32_t limit = (max_frame_size > 0U) ? max_frame_size : NC_AMQP_DEFAULT_MAX_FRAME_SZ;
    size_t payload_len;
    if (!nc_amqp_writer_valid(w) || size_pos + 4U > w->pos) {
        return NC_AMQP_ERR_ARG;
    }
    payload_len = w->pos - (size_pos + 4U);
    if (payload_len > (size_t)UINT32_MAX || (uint32_t)payload_len > limit) {
        return NC_AMQP_ERR_FRAME_TOO_LARGE;
    }
    nc_amqp_put_u32_be(w->data + size_pos, (uint32_t)payload_len);
    return nc_amqp_write_u8(w, (uint8_t)NC_AMQP_FRAME_END);
}

static inline int nc_amqp_read_method_header(
    nc_amqp_reader_t* r,
    uint16_t* out_class_id,
    uint16_t* out_method_id
) {
    int rc;
    if (out_class_id == NULL || out_method_id == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    rc = nc_amqp_read_u16(r, out_class_id);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_read_u16(r, out_method_id);
}

static inline int nc_amqp_expect_method(
    nc_amqp_reader_t* r,
    uint16_t expected_class,
    uint16_t expected_method
) {
    uint16_t cid = 0U;
    uint16_t mid = 0U;
    int rc = nc_amqp_read_method_header(r, &cid, &mid);
    if (rc != NC_AMQP_OK) return rc;
    if (cid != expected_class) return NC_AMQP_ERR_BAD_CLASS;
    if (mid != expected_method) return NC_AMQP_ERR_BAD_METHOD;
    return NC_AMQP_OK;
}

/* === Core Methods === */

/* Connection.StartOk (10, 11) */
typedef struct {
    const nc_amqp_field_t* client_props;
    size_t                     client_props_count;
    nc_amqp_str_t          client_props_raw; /* populated on decode */
    nc_amqp_str_t          mechanism;
    nc_amqp_str_t          response;
    nc_amqp_str_t          locale;
} nc_amqp_conn_start_ok_t;

static inline int nc_amqp_encode_conn_start_ok(
    nc_amqp_writer_t* w,
    const nc_amqp_conn_start_ok_t* msg
) {
    size_t sz = 0U;
    int rc;
    if (msg == NULL) return NC_AMQP_ERR_ARG;
    rc = nc_amqp_begin_method_frame(w, 0U, NC_AMQP_CLASS_CONNECTION, NC_AMQP_METHOD_CONN_START_OK, &sz);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_field_table(w, msg->client_props, msg->client_props_count);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->mechanism.data, msg->mechanism.len);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_longstr(w, msg->response.data, msg->response.len);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->locale.data, msg->locale.len);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_end_frame(w, sz, 0U);
}

static inline int nc_amqp_decode_conn_start_ok(
    const uint8_t* payload,
    size_t len,
    nc_amqp_conn_start_ok_t* out
) {
    nc_amqp_reader_t r;
    int rc;
    if (out == NULL) return NC_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    nc_amqp_reader_init(&r, payload, len);
    rc = nc_amqp_expect_method(&r, NC_AMQP_CLASS_CONNECTION, NC_AMQP_METHOD_CONN_START_OK);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_field_table_raw(&r, &out->client_props_raw);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_shortstr(&r, &out->mechanism);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_longstr(&r, &out->response);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_read_shortstr(&r, &out->locale);
}

/* Connection.TuneOk (10, 31) */
typedef struct {
    uint16_t channel_max;
    uint32_t frame_max;
    uint16_t heartbeat;
} nc_amqp_conn_tune_ok_t;

static inline int nc_amqp_encode_conn_tune_ok(
    nc_amqp_writer_t* w,
    const nc_amqp_conn_tune_ok_t* msg
) {
    size_t sz = 0U;
    int rc;
    if (msg == NULL) return NC_AMQP_ERR_ARG;
    rc = nc_amqp_begin_method_frame(w, 0U, NC_AMQP_CLASS_CONNECTION, NC_AMQP_METHOD_CONN_TUNE_OK, &sz);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u16(w, msg->channel_max);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u32(w, msg->frame_max);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u16(w, msg->heartbeat);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_end_frame(w, sz, 0U);
}

static inline int nc_amqp_decode_conn_tune_ok(
    const uint8_t* payload,
    size_t len,
    nc_amqp_conn_tune_ok_t* out
) {
    nc_amqp_reader_t r;
    int rc;
    if (out == NULL) return NC_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    nc_amqp_reader_init(&r, payload, len);
    rc = nc_amqp_expect_method(&r, NC_AMQP_CLASS_CONNECTION, NC_AMQP_METHOD_CONN_TUNE_OK);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u16(&r, &out->channel_max);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u32(&r, &out->frame_max);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_read_u16(&r, &out->heartbeat);
}

/* Connection.Open (10, 40) */
typedef struct {
    nc_amqp_str_t virtual_host;
    nc_amqp_str_t capabilities;
    bool              insist;
} nc_amqp_conn_open_t;

static inline int nc_amqp_encode_conn_open(
    nc_amqp_writer_t* w,
    const nc_amqp_conn_open_t* msg
) {
    size_t sz = 0U;
    int rc;
    if (msg == NULL) return NC_AMQP_ERR_ARG;
    rc = nc_amqp_begin_method_frame(w, 0U, NC_AMQP_CLASS_CONNECTION, NC_AMQP_METHOD_CONN_OPEN, &sz);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->virtual_host.data, msg->virtual_host.len);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->capabilities.data, msg->capabilities.len);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_bool(w, msg->insist);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_end_frame(w, sz, 0U);
}

static inline int nc_amqp_decode_conn_open(
    const uint8_t* payload,
    size_t len,
    nc_amqp_conn_open_t* out
) {
    nc_amqp_reader_t r;
    int rc;
    if (out == NULL) return NC_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    nc_amqp_reader_init(&r, payload, len);
    rc = nc_amqp_expect_method(&r, NC_AMQP_CLASS_CONNECTION, NC_AMQP_METHOD_CONN_OPEN);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_shortstr(&r, &out->virtual_host);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_shortstr(&r, &out->capabilities);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_read_bool(&r, &out->insist);
}

/* Channel.Open (20, 10) */
typedef struct {
    nc_amqp_str_t out_of_band;
} nc_amqp_chan_open_t;

static inline int nc_amqp_encode_chan_open(
    nc_amqp_writer_t* w,
    uint16_t channel,
    const nc_amqp_chan_open_t* msg
) {
    size_t sz = 0U;
    int rc;
    if (msg == NULL) return NC_AMQP_ERR_ARG;
    rc = nc_amqp_begin_method_frame(w, channel, NC_AMQP_CLASS_CHANNEL, NC_AMQP_METHOD_CHAN_OPEN, &sz);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->out_of_band.data, msg->out_of_band.len);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_end_frame(w, sz, 0U);
}

static inline int nc_amqp_decode_chan_open(
    const uint8_t* payload,
    size_t len,
    nc_amqp_chan_open_t* out
) {
    nc_amqp_reader_t r;
    int rc;
    if (out == NULL) return NC_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    nc_amqp_reader_init(&r, payload, len);
    rc = nc_amqp_expect_method(&r, NC_AMQP_CLASS_CHANNEL, NC_AMQP_METHOD_CHAN_OPEN);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_read_shortstr(&r, &out->out_of_band);
}

/* Exchange.Declare (40, 10) */
typedef struct {
    uint16_t                   ticket;
    nc_amqp_str_t          exchange;
    nc_amqp_str_t          type;
    bool                       passive;
    bool                       durable;
    bool                       auto_delete;
    bool                       internal;
    bool                       nowait;
    const nc_amqp_field_t* arguments;
    size_t                     arguments_count;
    nc_amqp_str_t          arguments_raw; /* populated on decode */
} nc_amqp_exchange_declare_t;

static inline int nc_amqp_encode_exchange_declare(
    nc_amqp_writer_t* w,
    uint16_t channel,
    const nc_amqp_exchange_declare_t* msg
) {
    size_t sz = 0U;
    uint8_t flags = 0U;
    int rc;
    if (msg == NULL) return NC_AMQP_ERR_ARG;
    if (msg->passive)     flags |= 0x01U;
    if (msg->durable)     flags |= 0x02U;
    if (msg->auto_delete) flags |= 0x04U;
    if (msg->internal)    flags |= 0x08U;
    if (msg->nowait)      flags |= 0x10U;
    rc = nc_amqp_begin_method_frame(w, channel, NC_AMQP_CLASS_EXCHANGE, NC_AMQP_METHOD_EXCHANGE_DECLARE, &sz);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u16(w, msg->ticket);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->exchange.data, msg->exchange.len);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->type.data, msg->type.len);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u8(w, flags);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_field_table(w, msg->arguments, msg->arguments_count);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_end_frame(w, sz, 0U);
}

static inline int nc_amqp_decode_exchange_declare(
    const uint8_t* payload,
    size_t len,
    nc_amqp_exchange_declare_t* out
) {
    nc_amqp_reader_t r;
    uint8_t flags = 0U;
    int rc;
    if (out == NULL) return NC_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    nc_amqp_reader_init(&r, payload, len);
    rc = nc_amqp_expect_method(&r, NC_AMQP_CLASS_EXCHANGE, NC_AMQP_METHOD_EXCHANGE_DECLARE);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u16(&r, &out->ticket);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_shortstr(&r, &out->exchange);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_shortstr(&r, &out->type);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u8(&r, &flags);
    if (rc != NC_AMQP_OK) return rc;
    out->passive     = (flags & 0x01U) != 0U;
    out->durable     = (flags & 0x02U) != 0U;
    out->auto_delete = (flags & 0x04U) != 0U;
    out->internal    = (flags & 0x08U) != 0U;
    out->nowait      = (flags & 0x10U) != 0U;
    return nc_amqp_read_field_table_raw(&r, &out->arguments_raw);
}

/* Queue.Declare (50, 10) */
typedef struct {
    uint16_t                   ticket;
    nc_amqp_str_t          queue;
    bool                       passive;
    bool                       durable;
    bool                       exclusive;
    bool                       auto_delete;
    bool                       nowait;
    const nc_amqp_field_t* arguments;
    size_t                     arguments_count;
    nc_amqp_str_t          arguments_raw; /* populated on decode */
} nc_amqp_queue_declare_t;

static inline int nc_amqp_encode_queue_declare(
    nc_amqp_writer_t* w,
    uint16_t channel,
    const nc_amqp_queue_declare_t* msg
) {
    size_t sz = 0U;
    uint8_t flags = 0U;
    int rc;
    if (msg == NULL) return NC_AMQP_ERR_ARG;
    if (msg->passive)     flags |= 0x01U;
    if (msg->durable)     flags |= 0x02U;
    if (msg->exclusive)   flags |= 0x04U;
    if (msg->auto_delete) flags |= 0x08U;
    if (msg->nowait)      flags |= 0x10U;
    rc = nc_amqp_begin_method_frame(w, channel, NC_AMQP_CLASS_QUEUE, NC_AMQP_METHOD_QUEUE_DECLARE, &sz);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u16(w, msg->ticket);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->queue.data, msg->queue.len);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u8(w, flags);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_field_table(w, msg->arguments, msg->arguments_count);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_end_frame(w, sz, 0U);
}

static inline int nc_amqp_decode_queue_declare(
    const uint8_t* payload,
    size_t len,
    nc_amqp_queue_declare_t* out
) {
    nc_amqp_reader_t r;
    uint8_t flags = 0U;
    int rc;
    if (out == NULL) return NC_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    nc_amqp_reader_init(&r, payload, len);
    rc = nc_amqp_expect_method(&r, NC_AMQP_CLASS_QUEUE, NC_AMQP_METHOD_QUEUE_DECLARE);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u16(&r, &out->ticket);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_shortstr(&r, &out->queue);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u8(&r, &flags);
    if (rc != NC_AMQP_OK) return rc;
    out->passive     = (flags & 0x01U) != 0U;
    out->durable     = (flags & 0x02U) != 0U;
    out->exclusive   = (flags & 0x04U) != 0U;
    out->auto_delete = (flags & 0x08U) != 0U;
    out->nowait      = (flags & 0x10U) != 0U;
    return nc_amqp_read_field_table_raw(&r, &out->arguments_raw);
}

/* Basic.Publish (60, 40) */
typedef struct {
    uint16_t          ticket;
    nc_amqp_str_t exchange;
    nc_amqp_str_t routing_key;
    bool              mandatory;
    bool              immediate;
} nc_amqp_basic_publish_t;

static inline int nc_amqp_encode_basic_publish(
    nc_amqp_writer_t* w,
    uint16_t channel,
    const nc_amqp_basic_publish_t* msg
) {
    size_t sz = 0U;
    uint8_t flags = 0U;
    int rc;
    if (msg == NULL) return NC_AMQP_ERR_ARG;
    if (msg->mandatory) flags |= 0x01U;
    if (msg->immediate) flags |= 0x02U;
    rc = nc_amqp_begin_method_frame(w, channel, NC_AMQP_CLASS_BASIC, NC_AMQP_METHOD_BASIC_PUBLISH, &sz);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u16(w, msg->ticket);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->exchange.data, msg->exchange.len);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->routing_key.data, msg->routing_key.len);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u8(w, flags);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_end_frame(w, sz, 0U);
}

static inline int nc_amqp_decode_basic_publish(
    const uint8_t* payload,
    size_t len,
    nc_amqp_basic_publish_t* out
) {
    nc_amqp_reader_t r;
    uint8_t flags = 0U;
    int rc;
    if (out == NULL) return NC_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    nc_amqp_reader_init(&r, payload, len);
    rc = nc_amqp_expect_method(&r, NC_AMQP_CLASS_BASIC, NC_AMQP_METHOD_BASIC_PUBLISH);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u16(&r, &out->ticket);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_shortstr(&r, &out->exchange);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_shortstr(&r, &out->routing_key);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u8(&r, &flags);
    if (rc != NC_AMQP_OK) return rc;
    out->mandatory = (flags & 0x01U) != 0U;
    out->immediate = (flags & 0x02U) != 0U;
    return NC_AMQP_OK;
}

/* Basic.Deliver (60, 60) */
typedef struct {
    nc_amqp_str_t consumer_tag;
    uint64_t          delivery_tag;
    bool              redelivered;
    nc_amqp_str_t exchange;
    nc_amqp_str_t routing_key;
} nc_amqp_basic_deliver_t;

static inline int nc_amqp_encode_basic_deliver(
    nc_amqp_writer_t* w,
    uint16_t channel,
    const nc_amqp_basic_deliver_t* msg
) {
    size_t sz = 0U;
    int rc;
    if (msg == NULL) return NC_AMQP_ERR_ARG;
    rc = nc_amqp_begin_method_frame(w, channel, NC_AMQP_CLASS_BASIC, NC_AMQP_METHOD_BASIC_DELIVER, &sz);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->consumer_tag.data, msg->consumer_tag.len);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u64(w, msg->delivery_tag);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_bool(w, msg->redelivered);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->exchange.data, msg->exchange.len);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_shortstr(w, msg->routing_key.data, msg->routing_key.len);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_end_frame(w, sz, 0U);
}

static inline int nc_amqp_decode_basic_deliver(
    const uint8_t* payload,
    size_t len,
    nc_amqp_basic_deliver_t* out
) {
    nc_amqp_reader_t r;
    int rc;
    if (out == NULL) return NC_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    nc_amqp_reader_init(&r, payload, len);
    rc = nc_amqp_expect_method(&r, NC_AMQP_CLASS_BASIC, NC_AMQP_METHOD_BASIC_DELIVER);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_shortstr(&r, &out->consumer_tag);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u64(&r, &out->delivery_tag);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_bool(&r, &out->redelivered);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_shortstr(&r, &out->exchange);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_read_shortstr(&r, &out->routing_key);
}

/* Basic.Ack (60, 80) */
typedef struct {
    uint64_t delivery_tag;
    bool     multiple;
} nc_amqp_basic_ack_t;

static inline int nc_amqp_encode_basic_ack(
    nc_amqp_writer_t* w,
    uint16_t channel,
    const nc_amqp_basic_ack_t* msg
) {
    size_t sz = 0U;
    int rc;
    if (msg == NULL) return NC_AMQP_ERR_ARG;
    rc = nc_amqp_begin_method_frame(w, channel, NC_AMQP_CLASS_BASIC, NC_AMQP_METHOD_BASIC_ACK, &sz);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u64(w, msg->delivery_tag);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_bool(w, msg->multiple);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_end_frame(w, sz, 0U);
}

static inline int nc_amqp_decode_basic_ack(
    const uint8_t* payload,
    size_t len,
    nc_amqp_basic_ack_t* out
) {
    nc_amqp_reader_t r;
    int rc;
    if (out == NULL) return NC_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    nc_amqp_reader_init(&r, payload, len);
    rc = nc_amqp_expect_method(&r, NC_AMQP_CLASS_BASIC, NC_AMQP_METHOD_BASIC_ACK);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u64(&r, &out->delivery_tag);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_read_bool(&r, &out->multiple);
}

/* Basic.Nack (60, 120) */
typedef struct {
    uint64_t delivery_tag;
    bool     multiple;
    bool     requeue;
} nc_amqp_basic_nack_t;

static inline int nc_amqp_encode_basic_nack(
    nc_amqp_writer_t* w,
    uint16_t channel,
    const nc_amqp_basic_nack_t* msg
) {
    size_t sz = 0U;
    uint8_t flags = 0U;
    int rc;
    if (msg == NULL) return NC_AMQP_ERR_ARG;
    if (msg->multiple) flags |= 0x01U;
    if (msg->requeue)  flags |= 0x02U;
    rc = nc_amqp_begin_method_frame(w, channel, NC_AMQP_CLASS_BASIC, NC_AMQP_METHOD_BASIC_NACK, &sz);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u64(w, msg->delivery_tag);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u8(w, flags);
    if (rc != NC_AMQP_OK) return rc;
    return nc_amqp_end_frame(w, sz, 0U);
}

static inline int nc_amqp_decode_basic_nack(
    const uint8_t* payload,
    size_t len,
    nc_amqp_basic_nack_t* out
) {
    nc_amqp_reader_t r;
    uint8_t flags = 0U;
    int rc;
    if (out == NULL) return NC_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    nc_amqp_reader_init(&r, payload, len);
    rc = nc_amqp_expect_method(&r, NC_AMQP_CLASS_BASIC, NC_AMQP_METHOD_BASIC_NACK);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u64(&r, &out->delivery_tag);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u8(&r, &flags);
    if (rc != NC_AMQP_OK) return rc;
    out->multiple = (flags & 0x01U) != 0U;
    out->requeue  = (flags & 0x02U) != 0U;
    return NC_AMQP_OK;
}

/* === Content Header (class 60 basic properties) === */
typedef struct {
    uint64_t          body_size;
    bool              has_content_type;
    nc_amqp_str_t content_type;
    bool              has_delivery_mode;
    uint8_t           delivery_mode;
    bool              has_correlation_id;
    nc_amqp_str_t correlation_id;
    bool              has_message_id;
    nc_amqp_str_t message_id;
} nc_amqp_content_header_t;

static inline int nc_amqp_encode_content_header_frame(
    nc_amqp_writer_t* w,
    uint16_t channel,
    const nc_amqp_content_header_t* hdr
) {
    size_t sz = 0U;
    uint16_t flags = 0U;
    int rc;

    if (!nc_amqp_writer_valid(w) || hdr == NULL) {
        return NC_AMQP_ERR_ARG;
    }
    if (hdr->has_content_type)   flags |= NC_AMQP_PROP_CONTENT_TYPE;
    if (hdr->has_delivery_mode)  flags |= NC_AMQP_PROP_DELIVERY_MODE;
    if (hdr->has_correlation_id) flags |= NC_AMQP_PROP_CORRELATION_ID;
    if (hdr->has_message_id)     flags |= NC_AMQP_PROP_MESSAGE_ID;

    rc = nc_amqp_write_u8(w, (uint8_t)NC_AMQP_FRAME_HEADER);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u16(w, channel);
    if (rc != NC_AMQP_OK) return rc;
    sz = w->pos;
    rc = nc_amqp_write_u32(w, 0U);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u16(w, NC_AMQP_CLASS_BASIC);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u16(w, 0U); /* weight = 0 */
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u64(w, hdr->body_size);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_write_u16(w, flags);
    if (rc != NC_AMQP_OK) return rc;

    if (hdr->has_content_type) {
        rc = nc_amqp_write_shortstr(w, hdr->content_type.data, hdr->content_type.len);
        if (rc != NC_AMQP_OK) return rc;
    }
    if (hdr->has_delivery_mode) {
        rc = nc_amqp_write_u8(w, hdr->delivery_mode);
        if (rc != NC_AMQP_OK) return rc;
    }
    if (hdr->has_correlation_id) {
        rc = nc_amqp_write_shortstr(w, hdr->correlation_id.data, hdr->correlation_id.len);
        if (rc != NC_AMQP_OK) return rc;
    }
    if (hdr->has_message_id) {
        rc = nc_amqp_write_shortstr(w, hdr->message_id.data, hdr->message_id.len);
        if (rc != NC_AMQP_OK) return rc;
    }
    return nc_amqp_end_frame(w, sz, 0U);
}

static inline int nc_amqp_decode_content_header(
    const uint8_t* payload,
    size_t len,
    nc_amqp_content_header_t* out
) {
    nc_amqp_reader_t r;
    uint16_t class_id = 0U;
    uint16_t weight = 0U;
    uint16_t flags = 0U;
    int rc;

    if (out == NULL) return NC_AMQP_ERR_ARG;
    memset(out, 0, sizeof(*out));
    nc_amqp_reader_init(&r, payload, len);
    rc = nc_amqp_read_u16(&r, &class_id);
    if (rc != NC_AMQP_OK) return rc;
    if (class_id != NC_AMQP_CLASS_BASIC) return NC_AMQP_ERR_BAD_CLASS;
    rc = nc_amqp_read_u16(&r, &weight);
    if (rc != NC_AMQP_OK) return rc;
    if (weight != 0U) return NC_AMQP_ERR_MALFORMED;
    rc = nc_amqp_read_u64(&r, &out->body_size);
    if (rc != NC_AMQP_OK) return rc;
    rc = nc_amqp_read_u16(&r, &flags);
    if (rc != NC_AMQP_OK) return rc;
    if ((flags & (uint16_t)(~NC_AMQP_PROP_SUPPORTED_MASK)) != 0U) {
        return NC_AMQP_ERR_UNSUPPORTED;
    }
    if ((flags & NC_AMQP_PROP_CONTENT_TYPE) != 0U) {
        out->has_content_type = true;
        rc = nc_amqp_read_shortstr(&r, &out->content_type);
        if (rc != NC_AMQP_OK) return rc;
    }
    if ((flags & NC_AMQP_PROP_DELIVERY_MODE) != 0U) {
        out->has_delivery_mode = true;
        rc = nc_amqp_read_u8(&r, &out->delivery_mode);
        if (rc != NC_AMQP_OK) return rc;
    }
    if ((flags & NC_AMQP_PROP_CORRELATION_ID) != 0U) {
        out->has_correlation_id = true;
        rc = nc_amqp_read_shortstr(&r, &out->correlation_id);
        if (rc != NC_AMQP_OK) return rc;
    }
    if ((flags & NC_AMQP_PROP_MESSAGE_ID) != 0U) {
        out->has_message_id = true;
        rc = nc_amqp_read_shortstr(&r, &out->message_id);
        if (rc != NC_AMQP_OK) return rc;
    }
    return NC_AMQP_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_AMQP_WIRE_H */
