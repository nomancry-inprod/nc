#ifndef NC_GRPC_H
#define NC_GRPC_H

/*
 * nc_grpc.h - Self-contained Protobuf wire format codec and gRPC over
 * HTTP/2 framing utilities in strict ISO C99.
 *
 * Zero external dependencies. Cross-platform safe (Linux, macOS, Windows).
 */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef _WIN32
/* No platform-specific headers required; ISO C99 only. */
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* === Error Codes === */
#define NC_GRPC_OK                    0
#define NC_GRPC_ERR_ARG             (-1)
#define NC_GRPC_ERR_BUFFER          (-2)
#define NC_GRPC_ERR_TRUNCATED       (-3)
#define NC_GRPC_ERR_OVERFLOW        (-4)
#define NC_GRPC_ERR_INVALID_FIELD   (-5)
#define NC_GRPC_ERR_INVALID_WIRE    (-6)
#define NC_GRPC_ERR_MAX_DEPTH       (-7)
#define NC_GRPC_ERR_INVALID_FLAG    (-8)
#define NC_GRPC_ERR_MSG_TOO_LARGE   (-9)
#define NC_GRPC_ERR_INVALID_TIMEOUT (-10)

/* === Protobuf Wire Constants === */
#define NC_PB_WIRE_VARINT           0U
#define NC_PB_WIRE_I64              1U
#define NC_PB_WIRE_LEN              2U
#define NC_PB_WIRE_SGROUP           3U
#define NC_PB_WIRE_EGROUP           4U
#define NC_PB_WIRE_I32              5U

#define NC_PB_MAX_VARINT_BYTES      10U
#define NC_PB_MAX_FIELD_NUMBER      0x1FFFFFFFU /* 2^29 - 1 */
#define NC_PB_DEFAULT_MAX_DEPTH     64U

/* === gRPC Framing Constants === */
#define NC_GRPC_FRAME_HDR_LEN       5U
#define NC_GRPC_DEFAULT_MAX_MSG_SZ  (4U * 1024U * 1024U) /* 4 MiB */

/* === Canonical gRPC Status Codes (0..16) === */
typedef enum {
    NC_GRPC_STATUS_OK                  = 0,
    NC_GRPC_STATUS_CANCELLED           = 1,
    NC_GRPC_STATUS_UNKNOWN             = 2,
    NC_GRPC_STATUS_INVALID_ARGUMENT    = 3,
    NC_GRPC_STATUS_DEADLINE_EXCEEDED   = 4,
    NC_GRPC_STATUS_NOT_FOUND           = 5,
    NC_GRPC_STATUS_ALREADY_EXISTS      = 6,
    NC_GRPC_STATUS_PERMISSION_DENIED   = 7,
    NC_GRPC_STATUS_RESOURCE_EXHAUSTED  = 8,
    NC_GRPC_STATUS_FAILED_PRECONDITION = 9,
    NC_GRPC_STATUS_ABORTED             = 10,
    NC_GRPC_STATUS_OUT_OF_RANGE        = 11,
    NC_GRPC_STATUS_UNIMPLEMENTED       = 12,
    NC_GRPC_STATUS_INTERNAL            = 13,
    NC_GRPC_STATUS_UNAVAILABLE         = 14,
    NC_GRPC_STATUS_DATA_LOSS           = 15,
    NC_GRPC_STATUS_UNAUTHENTICATED     = 16
} nc_grpc_status_code;

#define NC_GRPC_STATUS_COUNT 17

static inline bool nc_grpc_status_valid(int code) {
    return code >= 0 && code < NC_GRPC_STATUS_COUNT;
}

static inline const char* nc_grpc_status_name(int code) {
    static const char* const names[NC_GRPC_STATUS_COUNT] = {
        "OK",
        "CANCELLED",
        "UNKNOWN",
        "INVALID_ARGUMENT",
        "DEADLINE_EXCEEDED",
        "NOT_FOUND",
        "ALREADY_EXISTS",
        "PERMISSION_DENIED",
        "RESOURCE_EXHAUSTED",
        "FAILED_PRECONDITION",
        "ABORTED",
        "OUT_OF_RANGE",
        "UNIMPLEMENTED",
        "INTERNAL",
        "UNAVAILABLE",
        "DATA_LOSS",
        "UNAUTHENTICATED"
    };
    if (!nc_grpc_status_valid(code)) {
        return NULL;
    }
    return names[code];
}

/* === Portable Integer Conversion Helpers === */
static inline int64_t nc_pb_u64_to_i64(uint64_t u) {
    if (u <= (uint64_t)INT64_MAX) {
        return (int64_t)u;
    }
    return -(int64_t)(UINT64_MAX - u) - 1;
}

static inline int32_t nc_pb_u32_to_i32(uint32_t u) {
    if (u <= (uint32_t)INT32_MAX) {
        return (int32_t)u;
    }
    return -(int32_t)(UINT32_MAX - u) - 1;
}

/* === ZigZag Codec === */
static inline uint32_t nc_pb_zigzag_encode32(int32_t v) {
    uint32_t u = (uint32_t)v;
    return (u << 1U) ^ (0U - (u >> 31U));
}

static inline int32_t nc_pb_zigzag_decode32(uint32_t z) {
    uint32_t u = (z >> 1U) ^ (0U - (z & 1U));
    return nc_pb_u32_to_i32(u);
}

static inline uint64_t nc_pb_zigzag_encode64(int64_t v) {
    uint64_t u = (uint64_t)v;
    return (u << 1U) ^ (0ULL - (u >> 63U));
}

static inline int64_t nc_pb_zigzag_decode64(uint64_t z) {
    uint64_t u = (z >> 1U) ^ (0ULL - (z & 1U));
    return nc_pb_u64_to_i64(u);
}

/* === Protobuf Buffer Writer & Reader === */
typedef struct {
    uint8_t* data;
    size_t   cap;
    size_t   pos;
} nc_pb_writer;

typedef struct {
    const uint8_t* data;
    size_t         len;
    size_t         pos;
} nc_pb_reader;

static inline void nc_pb_writer_init(nc_pb_writer* w, uint8_t* buf, size_t cap) {
    w->data = buf;
    w->cap = cap;
    w->pos = 0U;
}

static inline void nc_pb_reader_init(nc_pb_reader* r, const uint8_t* buf, size_t len) {
    r->data = buf;
    r->len = len;
    r->pos = 0U;
}

static inline size_t nc_pb_reader_remaining(const nc_pb_reader* r) {
    if (r == NULL || r->pos > r->len) {
        return 0U;
    }
    return r->len - r->pos;
}

/* === Protobuf Wire Encoder === */
static inline int nc_pb_write_varint(nc_pb_writer* w, uint64_t value) {
    if (w == NULL || (w->data == NULL && w->cap > 0U)) {
        return NC_GRPC_ERR_ARG;
    }
    do {
        if (w->pos >= w->cap) {
            return NC_GRPC_ERR_BUFFER;
        }
        uint8_t byte = (uint8_t)(value & 0x7FU);
        value >>= 7U;
        if (value != 0U) {
            byte |= 0x80U;
        }
        w->data[w->pos++] = byte;
    } while (value != 0U);
    return NC_GRPC_OK;
}

static inline int nc_pb_write_int64(nc_pb_writer* w, int64_t value) {
    return nc_pb_write_varint(w, (uint64_t)value);
}

static inline int nc_pb_write_sint32(nc_pb_writer* w, int32_t value) {
    return nc_pb_write_varint(w, (uint64_t)nc_pb_zigzag_encode32(value));
}

static inline int nc_pb_write_sint64(nc_pb_writer* w, int64_t value) {
    return nc_pb_write_varint(w, nc_pb_zigzag_encode64(value));
}

static inline int nc_pb_write_fixed32(nc_pb_writer* w, uint32_t value) {
    if (w == NULL || (w->data == NULL && w->cap > 0U)) {
        return NC_GRPC_ERR_ARG;
    }
    if (w->cap - w->pos < 4U) {
        return NC_GRPC_ERR_BUFFER;
    }
    w->data[w->pos++] = (uint8_t)(value & 0xFFU);
    w->data[w->pos++] = (uint8_t)((value >> 8U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((value >> 16U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((value >> 24U) & 0xFFU);
    return NC_GRPC_OK;
}

static inline int nc_pb_write_fixed64(nc_pb_writer* w, uint64_t value) {
    if (w == NULL || (w->data == NULL && w->cap > 0U)) {
        return NC_GRPC_ERR_ARG;
    }
    if (w->cap - w->pos < 8U) {
        return NC_GRPC_ERR_BUFFER;
    }
    w->data[w->pos++] = (uint8_t)(value & 0xFFU);
    w->data[w->pos++] = (uint8_t)((value >> 8U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((value >> 16U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((value >> 24U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((value >> 32U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((value >> 40U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((value >> 48U) & 0xFFU);
    w->data[w->pos++] = (uint8_t)((value >> 56U) & 0xFFU);
    return NC_GRPC_OK;
}

static inline int nc_pb_write_double(nc_pb_writer* w, double value) {
    uint64_t bits = 0U;
    memcpy(&bits, &value, sizeof(bits));
    return nc_pb_write_fixed64(w, bits);
}

static inline int nc_pb_write_tag(nc_pb_writer* w, uint32_t field_number, uint8_t wire_type) {
    uint64_t tag;
    if (field_number == 0U || field_number > NC_PB_MAX_FIELD_NUMBER) {
        return NC_GRPC_ERR_INVALID_FIELD;
    }
    if (wire_type > NC_PB_WIRE_I32) {
        return NC_GRPC_ERR_INVALID_WIRE;
    }
    tag = ((uint64_t)field_number << 3U) | (uint64_t)wire_type;
    return nc_pb_write_varint(w, tag);
}

static inline int nc_pb_write_bytes(nc_pb_writer* w, const uint8_t* bytes, size_t len) {
    int rc;
    if (w == NULL || (w->data == NULL && w->cap > 0U)) {
        return NC_GRPC_ERR_ARG;
    }
    if (len > 0U && bytes == NULL) {
        return NC_GRPC_ERR_ARG;
    }
    rc = nc_pb_write_varint(w, (uint64_t)len);
    if (rc != NC_GRPC_OK) {
        return rc;
    }
    if (w->cap - w->pos < len) {
        return NC_GRPC_ERR_BUFFER;
    }
    if (len > 0U) {
        memcpy(w->data + w->pos, bytes, len);
        w->pos += len;
    }
    return NC_GRPC_OK;
}

static inline int nc_pb_write_string(nc_pb_writer* w, const char* s, size_t len) {
    return nc_pb_write_bytes(w, (const uint8_t*)s, len);
}

static inline int nc_pb_write_field_varint(nc_pb_writer* w, uint32_t field_number, uint64_t value) {
    int rc = nc_pb_write_tag(w, field_number, NC_PB_WIRE_VARINT);
    if (rc != NC_GRPC_OK) {
        return rc;
    }
    return nc_pb_write_varint(w, value);
}

static inline int nc_pb_write_field_bytes(nc_pb_writer* w, uint32_t field_number,
                                              const uint8_t* bytes, size_t len) {
    int rc = nc_pb_write_tag(w, field_number, NC_PB_WIRE_LEN);
    if (rc != NC_GRPC_OK) {
        return rc;
    }
    return nc_pb_write_bytes(w, bytes, len);
}

static inline int nc_pb_write_field_submessage(nc_pb_writer* w, uint32_t field_number,
                                                   const uint8_t* msg, size_t msg_len) {
    return nc_pb_write_field_bytes(w, field_number, msg, msg_len);
}

/* === Protobuf Wire Decoder === */
static inline int nc_pb_read_varint(nc_pb_reader* r, uint64_t* out) {
    uint64_t result = 0U;
    unsigned int i;
    if (r == NULL || out == NULL || (r->data == NULL && r->len > 0U)) {
        return NC_GRPC_ERR_ARG;
    }
    for (i = 0U; i < NC_PB_MAX_VARINT_BYTES; i++) {
        uint8_t byte;
        if (r->pos >= r->len) {
            return NC_GRPC_ERR_TRUNCATED;
        }
        byte = r->data[r->pos++];
        if (i == (NC_PB_MAX_VARINT_BYTES - 1U) && byte > 0x01U) {
            return NC_GRPC_ERR_OVERFLOW;
        }
        result |= ((uint64_t)(byte & 0x7FU)) << (i * 7U);
        if ((byte & 0x80U) == 0U) {
            *out = result;
            return NC_GRPC_OK;
        }
    }
    return NC_GRPC_ERR_OVERFLOW;
}

static inline int nc_pb_read_int64(nc_pb_reader* r, int64_t* out) {
    uint64_t u = 0U;
    int rc;
    if (out == NULL) {
        return NC_GRPC_ERR_ARG;
    }
    rc = nc_pb_read_varint(r, &u);
    if (rc != NC_GRPC_OK) {
        return rc;
    }
    *out = nc_pb_u64_to_i64(u);
    return NC_GRPC_OK;
}

static inline int nc_pb_read_sint32(nc_pb_reader* r, int32_t* out) {
    uint64_t u = 0U;
    int rc;
    if (out == NULL) {
        return NC_GRPC_ERR_ARG;
    }
    rc = nc_pb_read_varint(r, &u);
    if (rc != NC_GRPC_OK) {
        return rc;
    }
    if (u > (uint64_t)UINT32_MAX) {
        return NC_GRPC_ERR_OVERFLOW;
    }
    *out = nc_pb_zigzag_decode32((uint32_t)u);
    return NC_GRPC_OK;
}

static inline int nc_pb_read_sint64(nc_pb_reader* r, int64_t* out) {
    uint64_t u = 0U;
    int rc;
    if (out == NULL) {
        return NC_GRPC_ERR_ARG;
    }
    rc = nc_pb_read_varint(r, &u);
    if (rc != NC_GRPC_OK) {
        return rc;
    }
    *out = nc_pb_zigzag_decode64(u);
    return NC_GRPC_OK;
}

static inline int nc_pb_read_fixed32(nc_pb_reader* r, uint32_t* out) {
    uint32_t v;
    if (r == NULL || out == NULL || (r->data == NULL && r->len > 0U)) {
        return NC_GRPC_ERR_ARG;
    }
    if (nc_pb_reader_remaining(r) < 4U) {
        return NC_GRPC_ERR_TRUNCATED;
    }
    v = (uint32_t)r->data[r->pos]
      | ((uint32_t)r->data[r->pos + 1U] << 8U)
      | ((uint32_t)r->data[r->pos + 2U] << 16U)
      | ((uint32_t)r->data[r->pos + 3U] << 24U);
    r->pos += 4U;
    *out = v;
    return NC_GRPC_OK;
}

static inline int nc_pb_read_fixed64(nc_pb_reader* r, uint64_t* out) {
    uint64_t v;
    if (r == NULL || out == NULL || (r->data == NULL && r->len > 0U)) {
        return NC_GRPC_ERR_ARG;
    }
    if (nc_pb_reader_remaining(r) < 8U) {
        return NC_GRPC_ERR_TRUNCATED;
    }
    v = (uint64_t)r->data[r->pos]
      | ((uint64_t)r->data[r->pos + 1U] << 8U)
      | ((uint64_t)r->data[r->pos + 2U] << 16U)
      | ((uint64_t)r->data[r->pos + 3U] << 24U)
      | ((uint64_t)r->data[r->pos + 4U] << 32U)
      | ((uint64_t)r->data[r->pos + 5U] << 40U)
      | ((uint64_t)r->data[r->pos + 6U] << 48U)
      | ((uint64_t)r->data[r->pos + 7U] << 56U);
    r->pos += 8U;
    *out = v;
    return NC_GRPC_OK;
}

static inline int nc_pb_read_double(nc_pb_reader* r, double* out) {
    uint64_t bits = 0U;
    int rc;
    if (out == NULL) {
        return NC_GRPC_ERR_ARG;
    }
    rc = nc_pb_read_fixed64(r, &bits);
    if (rc != NC_GRPC_OK) {
        return rc;
    }
    memcpy(out, &bits, sizeof(*out));
    return NC_GRPC_OK;
}

static inline int nc_pb_read_tag(nc_pb_reader* r, uint32_t* field_number, uint8_t* wire_type) {
    uint64_t tag = 0U;
    uint32_t fn;
    uint8_t wt;
    int rc;
    if (field_number == NULL || wire_type == NULL) {
        return NC_GRPC_ERR_ARG;
    }
    rc = nc_pb_read_varint(r, &tag);
    if (rc != NC_GRPC_OK) {
        return rc;
    }
    if (tag > (uint64_t)UINT32_MAX) {
        return NC_GRPC_ERR_INVALID_FIELD;
    }
    wt = (uint8_t)(tag & 0x07U);
    fn = (uint32_t)(tag >> 3U);
    if (fn == 0U || fn > NC_PB_MAX_FIELD_NUMBER) {
        return NC_GRPC_ERR_INVALID_FIELD;
    }
    if (wt > NC_PB_WIRE_I32) {
        return NC_GRPC_ERR_INVALID_WIRE;
    }
    *field_number = fn;
    *wire_type = wt;
    return NC_GRPC_OK;
}

static inline int nc_pb_read_bytes(nc_pb_reader* r, const uint8_t** out_data, size_t* out_len) {
    uint64_t slen = 0U;
    int rc;
    if (r == NULL || out_data == NULL || out_len == NULL || (r->data == NULL && r->len > 0U)) {
        return NC_GRPC_ERR_ARG;
    }
    rc = nc_pb_read_varint(r, &slen);
    if (rc != NC_GRPC_OK) {
        return rc;
    }
    if (slen > (uint64_t)nc_pb_reader_remaining(r)) {
        return NC_GRPC_ERR_TRUNCATED;
    }
    *out_data = r->data + r->pos;
    *out_len = (size_t)slen;
    r->pos += (size_t)slen;
    return NC_GRPC_OK;
}

static inline int nc_pb_read_string(nc_pb_reader* r, const char** out_str, size_t* out_len) {
    const uint8_t* ptr = NULL;
    int rc;
    if (out_str == NULL || out_len == NULL) {
        return NC_GRPC_ERR_ARG;
    }
    rc = nc_pb_read_bytes(r, &ptr, out_len);
    if (rc != NC_GRPC_OK) {
        return rc;
    }
    *out_str = (const char*)ptr;
    return NC_GRPC_OK;
}

static inline int nc_pb_read_submessage(nc_pb_reader* r, nc_pb_reader* sub) {
    const uint8_t* ptr = NULL;
    size_t slen = 0U;
    int rc;
    if (sub == NULL) {
        return NC_GRPC_ERR_ARG;
    }
    rc = nc_pb_read_bytes(r, &ptr, &slen);
    if (rc != NC_GRPC_OK) {
        return rc;
    }
    nc_pb_reader_init(sub, ptr, slen);
    return NC_GRPC_OK;
}

static inline int nc_pb_skip_field_depth(nc_pb_reader* r, uint32_t field_number,
                                             uint8_t wire_type, unsigned int depth,
                                             unsigned int max_depth) {
    if (r == NULL) {
        return NC_GRPC_ERR_ARG;
    }
    if (depth > max_depth) {
        return NC_GRPC_ERR_MAX_DEPTH;
    }
    switch (wire_type) {
        case NC_PB_WIRE_VARINT: {
            uint64_t tmp = 0U;
            return nc_pb_read_varint(r, &tmp);
        }
        case NC_PB_WIRE_I64: {
            if (nc_pb_reader_remaining(r) < 8U) {
                return NC_GRPC_ERR_TRUNCATED;
            }
            r->pos += 8U;
            return NC_GRPC_OK;
        }
        case NC_PB_WIRE_LEN: {
            const uint8_t* ptr = NULL;
            size_t slen = 0U;
            return nc_pb_read_bytes(r, &ptr, &slen);
        }
        case NC_PB_WIRE_SGROUP: {
            if (depth >= max_depth) {
                return NC_GRPC_ERR_MAX_DEPTH;
            }
            for (;;) {
                uint32_t inner_fn = 0U;
                uint8_t inner_wt = 0U;
                int rc;
                if (nc_pb_reader_remaining(r) == 0U) {
                    return NC_GRPC_ERR_TRUNCATED;
                }
                rc = nc_pb_read_tag(r, &inner_fn, &inner_wt);
                if (rc != NC_GRPC_OK) {
                    return rc;
                }
                if (inner_wt == NC_PB_WIRE_EGROUP) {
                    if (inner_fn == field_number) {
                        return NC_GRPC_OK;
                    }
                    return NC_GRPC_ERR_INVALID_WIRE;
                }
                rc = nc_pb_skip_field_depth(r, inner_fn, inner_wt, depth + 1U, max_depth);
                if (rc != NC_GRPC_OK) {
                    return rc;
                }
            }
        }
        case NC_PB_WIRE_EGROUP:
            return NC_GRPC_ERR_INVALID_WIRE;
        case NC_PB_WIRE_I32: {
            if (nc_pb_reader_remaining(r) < 4U) {
                return NC_GRPC_ERR_TRUNCATED;
            }
            r->pos += 4U;
            return NC_GRPC_OK;
        }
        default:
            return NC_GRPC_ERR_INVALID_WIRE;
    }
}

static inline int nc_pb_skip_field(nc_pb_reader* r, uint32_t field_number,
                                       uint8_t wire_type, unsigned int max_depth) {
    return nc_pb_skip_field_depth(r, field_number, wire_type, 0U, max_depth);
}

/* === gRPC Length-Prefixed Message Framing === */
typedef struct {
    uint8_t        compressed; /* 0 = uncompressed, 1 = compressed */
    uint32_t       length;
    const uint8_t* payload;
} nc_grpc_frame;

static inline int nc_grpc_encode_frame(uint8_t compressed, const uint8_t* payload,
                                           uint32_t payload_len, uint32_t max_msg_size,
                                           uint8_t* out, size_t out_cap, size_t* out_len) {
    if (out == NULL || out_len == NULL) {
        return NC_GRPC_ERR_ARG;
    }
    if (compressed > 1U) {
        return NC_GRPC_ERR_INVALID_FLAG;
    }
    if (payload_len > 0U && payload == NULL) {
        return NC_GRPC_ERR_ARG;
    }
    if (max_msg_size > 0U && payload_len > max_msg_size) {
        return NC_GRPC_ERR_MSG_TOO_LARGE;
    }
    if (out_cap < NC_GRPC_FRAME_HDR_LEN ||
        out_cap - NC_GRPC_FRAME_HDR_LEN < (size_t)payload_len) {
        return NC_GRPC_ERR_BUFFER;
    }
    out[0] = compressed;
    out[1] = (uint8_t)((payload_len >> 24U) & 0xFFU);
    out[2] = (uint8_t)((payload_len >> 16U) & 0xFFU);
    out[3] = (uint8_t)((payload_len >> 8U) & 0xFFU);
    out[4] = (uint8_t)(payload_len & 0xFFU);
    if (payload_len > 0U) {
        memcpy(out + NC_GRPC_FRAME_HDR_LEN, payload, payload_len);
    }
    *out_len = NC_GRPC_FRAME_HDR_LEN + (size_t)payload_len;
    return NC_GRPC_OK;
}

static inline int nc_grpc_decode_frame(const uint8_t* buf, size_t buf_len,
                                           uint32_t max_msg_size, nc_grpc_frame* out,
                                           size_t* consumed) {
    uint8_t flag;
    uint32_t msg_len;
    if (buf == NULL || out == NULL || consumed == NULL) {
        return NC_GRPC_ERR_ARG;
    }
    if (buf_len < NC_GRPC_FRAME_HDR_LEN) {
        return NC_GRPC_ERR_TRUNCATED;
    }
    flag = buf[0];
    if (flag > 1U) {
        return NC_GRPC_ERR_INVALID_FLAG;
    }
    msg_len = ((uint32_t)buf[1] << 24U)
            | ((uint32_t)buf[2] << 16U)
            | ((uint32_t)buf[3] << 8U)
            | (uint32_t)buf[4];
    if (max_msg_size > 0U && msg_len > max_msg_size) {
        return NC_GRPC_ERR_MSG_TOO_LARGE;
    }
    if ((size_t)msg_len > buf_len - NC_GRPC_FRAME_HDR_LEN) {
        return NC_GRPC_ERR_TRUNCATED;
    }
    out->compressed = flag;
    out->length = msg_len;
    out->payload = buf + NC_GRPC_FRAME_HDR_LEN;
    *consumed = NC_GRPC_FRAME_HDR_LEN + (size_t)msg_len;
    return NC_GRPC_OK;
}

/* === gRPC Timeout Header Parser ===
 * Format per gRPC over HTTP/2 spec: 1..8 ASCII digits followed by unit:
 *   'H' (hours), 'M' (minutes), 'S' (seconds),
 *   'm' (milliseconds), 'u' (microseconds), 'n' (nanoseconds).
 * Converts to milliseconds (sub-millisecond values truncated toward 0).
 */
static inline int nc_grpc_parse_timeout(const char* hdr, size_t len, uint64_t* out_ms) {
    uint64_t value = 0U;
    size_t digits = 0U;
    size_t i;
    char unit;
    uint64_t mult;

    if (hdr == NULL || out_ms == NULL || len < 2U) {
        return NC_GRPC_ERR_INVALID_TIMEOUT;
    }
    unit = hdr[len - 1U];
    for (i = 0U; i < len - 1U; i++) {
        char c = hdr[i];
        if (c < '0' || c > '9') {
            return NC_GRPC_ERR_INVALID_TIMEOUT;
        }
        digits++;
        if (digits > 8U) {
            return NC_GRPC_ERR_INVALID_TIMEOUT;
        }
        if (value > (UINT64_MAX - (uint64_t)(c - '0')) / 10ULL) {
            return NC_GRPC_ERR_OVERFLOW;
        }
        value = value * 10ULL + (uint64_t)(c - '0');
    }
    if (digits == 0U) {
        return NC_GRPC_ERR_INVALID_TIMEOUT;
    }

    switch (unit) {
        case 'H': mult = 3600000ULL; break;
        case 'M': mult = 60000ULL;   break;
        case 'S': mult = 1000ULL;    break;
        case 'm': mult = 1ULL;       break;
        case 'u': *out_ms = value / 1000ULL;    return NC_GRPC_OK;
        case 'n': *out_ms = value / 1000000ULL; return NC_GRPC_OK;
        default:  return NC_GRPC_ERR_INVALID_TIMEOUT;
    }

    if (value > UINT64_MAX / mult) {
        return NC_GRPC_ERR_OVERFLOW;
    }
    *out_ms = value * mult;
    return NC_GRPC_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_GRPC_H */
