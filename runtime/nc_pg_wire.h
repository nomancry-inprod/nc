#ifndef NC_PG_WIRE_H
#define NC_PG_WIRE_H

#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif
#if !defined(_WIN32) && defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE
#endif

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* --- Protocol constants --- */
#define NC_PG_PROTOCOL_V30          0x00030000u
#define NC_PG_HEADER_SIZE           5u
#define NC_PG_DEFAULT_MAX_MSG_SIZE  (64u * 1024u * 1024u) /* 64 MiB */

/* Frontend message types */
#define NC_PG_FE_PASSWORD           'p'
#define NC_PG_FE_QUERY              'Q'
#define NC_PG_FE_PARSE              'P'
#define NC_PG_FE_BIND               'B'
#define NC_PG_FE_DESCRIBE           'D'
#define NC_PG_FE_EXECUTE            'E'
#define NC_PG_FE_SYNC               'S'
#define NC_PG_FE_TERMINATE          'X'

/* Backend message types */
#define NC_PG_BE_AUTH               'R'
#define NC_PG_BE_BACKEND_KEY_DATA   'K'
#define NC_PG_BE_COMMAND_COMPLETE   'C'
#define NC_PG_BE_DATA_ROW           'D'
#define NC_PG_BE_ERROR_RESPONSE     'E'
#define NC_PG_BE_NOTICE_RESPONSE    'N'
#define NC_PG_BE_PARAM_STATUS       'S'
#define NC_PG_BE_READY_FOR_QUERY    'Z'
#define NC_PG_BE_ROW_DESCRIPTION    'T'

/* Authentication codes */
#define NC_PG_AUTH_OK               0u
#define NC_PG_AUTH_CLEARTEXT        3u
#define NC_PG_AUTH_MD5              5u
#define NC_PG_AUTH_SASL             10u
#define NC_PG_AUTH_SASL_CONTINUE    11u
#define NC_PG_AUTH_SASL_FINAL       12u

/* Transaction status indicators in ReadyForQuery ('Z') */
#define NC_PG_TX_IDLE               'I'
#define NC_PG_TX_IN_BLOCK           'T'
#define NC_PG_TX_FAILED             'E'

/* Describe targets */
#define NC_PG_DESCRIBE_STATEMENT    'S'
#define NC_PG_DESCRIBE_PORTAL       'P'

/* Format codes */
#define NC_PG_FMT_TEXT              0
#define NC_PG_FMT_BINARY            1

/* --- Status codes --- */
typedef enum {
    NC_PG_OK              = 0,
    NC_PG_NEED_MORE       = 1,
    NC_PG_ERR_INVALID_ARG = -1,
    NC_PG_ERR_BUF_SMALL   = -2,
    NC_PG_ERR_OVERFLOW    = -3,
    NC_PG_ERR_INVALID_LEN = -4,
    NC_PG_ERR_MALFORMED   = -5,
    NC_PG_ERR_WRONG_TYPE  = -6
} nc_pg_status_t;

/* --- Common slice & structured message types --- */
typedef struct {
    const uint8_t* data;
    size_t         len;
    bool           is_null;
} nc_pg_bytes_t;

typedef struct {
    const char* key;
    const char* value;
} nc_pg_param_kv_t;

typedef struct {
    const uint8_t* data;   /* NULL means SQL NULL */
    size_t         len;
} nc_pg_bind_param_t;

typedef struct {
    uint8_t        type;        /* Backend message type byte */
    uint32_t       msg_len;     /* Wire length field (includes the 4 len bytes) */
    const uint8_t* payload;     /* Points to payload bytes after 5-byte header */
    size_t         payload_len; /* Equals msg_len - 4 */
    size_t         total_len;   /* Equals 1 + msg_len (full wire frame bytes) */
} nc_pg_frame_t;

typedef struct {
    uint32_t       auth_code;
    const uint8_t* data;        /* Remaining bytes after 4-byte auth_code */
    size_t         data_len;
    uint8_t        md5_salt[4]; /* Populated when auth_code == 5 */
} nc_pg_auth_t;

typedef struct {
    const uint8_t* cur;
    size_t         rem;
    bool           done;
} nc_pg_sasl_iter_t;

typedef struct {
    const char* name;
    size_t      name_len;
    const char* value;
    size_t      value_len;
} nc_pg_param_status_t;

typedef struct {
    uint32_t pid;
    uint32_t secret_key;
} nc_pg_backend_key_t;

typedef struct {
    char tx_status; /* 'I', 'T', or 'E' */
} nc_pg_ready_t;

typedef struct {
    const char* name;
    size_t      name_len;
    uint32_t    table_oid;
    int16_t     attr_num;
    uint32_t    type_oid;
    int16_t     type_size;
    int32_t     type_mod;
    int16_t     format_code;
} nc_pg_field_desc_t;

typedef struct {
    uint16_t       num_fields;
    uint16_t       index;
    const uint8_t* cur;
    size_t         rem;
} nc_pg_row_desc_iter_t;

typedef struct {
    uint16_t       num_cols;
    uint16_t       index;
    const uint8_t* cur;
    size_t         rem;
} nc_pg_data_row_iter_t;

typedef struct {
    const char* tag;
    size_t      tag_len;
} nc_pg_cmd_complete_t;

typedef struct {
    bool        is_error;        /* true for 'E', false for 'N' */
    const char* severity;        /* 'S' */
    size_t      severity_len;
    const char* severity_nonloc; /* 'V' */
    size_t      severity_nonloc_len;
    const char* code;            /* 'C' (SQLSTATE) */
    size_t      code_len;
    const char* message;         /* 'M' */
    size_t      message_len;
    const char* detail;          /* 'D' */
    size_t      detail_len;
    const char* hint;            /* 'H' */
    size_t      hint_len;
    const char* position;        /* 'P' */
    size_t      position_len;
} nc_pg_error_t;

/* --- Internal big-endian & buffer helpers --- */
static inline uint16_t nc_pg_read_u16_be(const uint8_t* p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline int16_t nc_pg_read_i16_be(const uint8_t* p) {
    uint16_t v = nc_pg_read_u16_be(p);
    return (v >= 0x8000u) ? (int16_t)((int32_t)v - 65536) : (int16_t)v;
}

static inline uint32_t nc_pg_read_u32_be(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static inline int32_t nc_pg_read_i32_be(const uint8_t* p) {
    uint32_t v = nc_pg_read_u32_be(p);
    if (v <= 0x7FFFFFFFu) {
        return (int32_t)v;
    }
    return (int32_t)((int64_t)v - 4294967296LL);
}

static inline void nc_pg_write_u16_be(uint8_t* p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static inline void nc_pg_write_i16_be(uint8_t* p, int16_t v) {
    nc_pg_write_u16_be(p, (uint16_t)v);
}

static inline void nc_pg_write_u32_be(uint8_t* p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline void nc_pg_write_i32_be(uint8_t* p, int32_t v) {
    nc_pg_write_u32_be(p, (uint32_t)v);
}

typedef struct {
    uint8_t* buf;
    size_t   cap;
    size_t   pos;
} nc_pg_writer_t;

static inline nc_pg_status_t nc_pg_w_bytes(nc_pg_writer_t* w, const void* src, size_t n) {
    if (n > w->cap - w->pos) {
        return NC_PG_ERR_BUF_SMALL;
    }
    if (n > 0) {
        memcpy(w->buf + w->pos, src, n);
        w->pos += n;
    }
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_w_u8(nc_pg_writer_t* w, uint8_t b) {
    if (w->cap - w->pos < 1u) {
        return NC_PG_ERR_BUF_SMALL;
    }
    w->buf[w->pos++] = b;
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_w_u16(nc_pg_writer_t* w, uint16_t v) {
    if (w->cap - w->pos < 2u) {
        return NC_PG_ERR_BUF_SMALL;
    }
    nc_pg_write_u16_be(w->buf + w->pos, v);
    w->pos += 2u;
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_w_i16(nc_pg_writer_t* w, int16_t v) {
    if (w->cap - w->pos < 2u) {
        return NC_PG_ERR_BUF_SMALL;
    }
    nc_pg_write_i16_be(w->buf + w->pos, v);
    w->pos += 2u;
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_w_u32(nc_pg_writer_t* w, uint32_t v) {
    if (w->cap - w->pos < 4u) {
        return NC_PG_ERR_BUF_SMALL;
    }
    nc_pg_write_u32_be(w->buf + w->pos, v);
    w->pos += 4u;
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_w_i32(nc_pg_writer_t* w, int32_t v) {
    if (w->cap - w->pos < 4u) {
        return NC_PG_ERR_BUF_SMALL;
    }
    nc_pg_write_i32_be(w->buf + w->pos, v);
    w->pos += 4u;
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_w_cstr(nc_pg_writer_t* w, const char* s) {
    size_t n = (s != NULL) ? strlen(s) : 0u;
    if (n >= w->cap - w->pos) {
        return NC_PG_ERR_BUF_SMALL;
    }
    if (n > 0) {
        memcpy(w->buf + w->pos, s, n);
        w->pos += n;
    }
    w->buf[w->pos++] = 0u;
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_w_begin_msg(nc_pg_writer_t* w, uint8_t type, size_t* len_off) {
    nc_pg_status_t st = nc_pg_w_u8(w, type);
    if (st != NC_PG_OK) {
        return st;
    }
    *len_off = w->pos;
    return nc_pg_w_u32(w, 0u);
}

static inline nc_pg_status_t nc_pg_w_finish_msg(nc_pg_writer_t* w, size_t len_off, size_t* out_len) {
    size_t msg_len = w->pos - len_off;
    if (msg_len < 4u || msg_len > (size_t)UINT32_MAX) {
        return NC_PG_ERR_OVERFLOW;
    }
    nc_pg_write_u32_be(w->buf + len_off, (uint32_t)msg_len);
    if (out_len != NULL) {
        *out_len = w->pos;
    }
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_read_cstr(
    const uint8_t** cur,
    size_t*         rem,
    const char**    out_str,
    size_t*         out_len
) {
    if (cur == NULL || *cur == NULL || rem == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    const void* nul = (*rem > 0u) ? memchr(*cur, 0, *rem) : NULL;
    if (nul == NULL) {
        return NC_PG_ERR_MALFORMED;
    }
    const uint8_t* p = (const uint8_t*)nul;
    size_t n = (size_t)(p - *cur);
    if (out_str != NULL) {
        *out_str = (const char*)(*cur);
    }
    if (out_len != NULL) {
        *out_len = n;
    }
    *cur = p + 1u;
    *rem -= (n + 1u);
    return NC_PG_OK;
}

/* =========================================================================
 * Frontend Encoders
 * ========================================================================= */

static inline nc_pg_status_t nc_pg_encode_startup(
    uint8_t*                    out,
    size_t                      cap,
    size_t*                     out_len,
    const char*                 user,
    const char*                 database,
    const char*                 application_name,
    const nc_pg_param_kv_t* extra_params,
    size_t                      extra_count
) {
    if (out == NULL || user == NULL || user[0] == '\0') {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (extra_count > 0u && extra_params == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }

    nc_pg_writer_t w = { out, cap, 0u };
    nc_pg_status_t st = nc_pg_w_u32(&w, 0u);
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_u32(&w, NC_PG_PROTOCOL_V30);
    if (st != NC_PG_OK) return st;

    st = nc_pg_w_cstr(&w, "user");
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_cstr(&w, user);
    if (st != NC_PG_OK) return st;

    if (database != NULL && database[0] != '\0') {
        st = nc_pg_w_cstr(&w, "database");
        if (st != NC_PG_OK) return st;
        st = nc_pg_w_cstr(&w, database);
        if (st != NC_PG_OK) return st;
    }
    if (application_name != NULL && application_name[0] != '\0') {
        st = nc_pg_w_cstr(&w, "application_name");
        if (st != NC_PG_OK) return st;
        st = nc_pg_w_cstr(&w, application_name);
        if (st != NC_PG_OK) return st;
    }
    for (size_t i = 0; i < extra_count; i++) {
        if (extra_params[i].key == NULL || extra_params[i].value == NULL) {
            return NC_PG_ERR_INVALID_ARG;
        }
        st = nc_pg_w_cstr(&w, extra_params[i].key);
        if (st != NC_PG_OK) return st;
        st = nc_pg_w_cstr(&w, extra_params[i].value);
        if (st != NC_PG_OK) return st;
    }

    st = nc_pg_w_u8(&w, 0u);
    if (st != NC_PG_OK) return st;

    if (w.pos > (size_t)UINT32_MAX) {
        return NC_PG_ERR_OVERFLOW;
    }
    nc_pg_write_u32_be(w.buf, (uint32_t)w.pos);
    if (out_len != NULL) {
        *out_len = w.pos;
    }
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_encode_password(
    uint8_t*    out,
    size_t      cap,
    size_t*     out_len,
    const char* password
) {
    if (out == NULL || password == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    nc_pg_writer_t w = { out, cap, 0u };
    size_t len_off = 0u;
    nc_pg_status_t st = nc_pg_w_begin_msg(&w, NC_PG_FE_PASSWORD, &len_off);
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_cstr(&w, password);
    if (st != NC_PG_OK) return st;
    return nc_pg_w_finish_msg(&w, len_off, out_len);
}

static inline nc_pg_status_t nc_pg_encode_password_bytes(
    uint8_t*       out,
    size_t         cap,
    size_t*        out_len,
    const uint8_t* data,
    size_t         data_len
) {
    if (out == NULL || (data_len > 0u && data == NULL)) {
        return NC_PG_ERR_INVALID_ARG;
    }
    nc_pg_writer_t w = { out, cap, 0u };
    size_t len_off = 0u;
    nc_pg_status_t st = nc_pg_w_begin_msg(&w, NC_PG_FE_PASSWORD, &len_off);
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_bytes(&w, data, data_len);
    if (st != NC_PG_OK) return st;
    return nc_pg_w_finish_msg(&w, len_off, out_len);
}

static inline nc_pg_status_t nc_pg_encode_query(
    uint8_t*    out,
    size_t      cap,
    size_t*     out_len,
    const char* query
) {
    if (out == NULL || query == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    nc_pg_writer_t w = { out, cap, 0u };
    size_t len_off = 0u;
    nc_pg_status_t st = nc_pg_w_begin_msg(&w, NC_PG_FE_QUERY, &len_off);
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_cstr(&w, query);
    if (st != NC_PG_OK) return st;
    return nc_pg_w_finish_msg(&w, len_off, out_len);
}

static inline nc_pg_status_t nc_pg_encode_parse(
    uint8_t*        out,
    size_t          cap,
    size_t*         out_len,
    const char*     stmt_name,
    const char*     query,
    const uint32_t* param_oids,
    uint16_t        num_param_oids
) {
    if (out == NULL || query == NULL || (num_param_oids > 0u && param_oids == NULL)) {
        return NC_PG_ERR_INVALID_ARG;
    }
    nc_pg_writer_t w = { out, cap, 0u };
    size_t len_off = 0u;
    nc_pg_status_t st = nc_pg_w_begin_msg(&w, NC_PG_FE_PARSE, &len_off);
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_cstr(&w, stmt_name != NULL ? stmt_name : "");
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_cstr(&w, query);
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_u16(&w, num_param_oids);
    if (st != NC_PG_OK) return st;
    for (uint16_t i = 0; i < num_param_oids; i++) {
        st = nc_pg_w_u32(&w, param_oids[i]);
        if (st != NC_PG_OK) return st;
    }
    return nc_pg_w_finish_msg(&w, len_off, out_len);
}

static inline nc_pg_status_t nc_pg_encode_bind(
    uint8_t*                      out,
    size_t                        cap,
    size_t*                       out_len,
    const char*                   portal_name,
    const char*                   stmt_name,
    const int16_t*                param_formats,
    uint16_t                      num_param_formats,
    const nc_pg_bind_param_t* params,
    uint16_t                      num_params,
    const int16_t*                result_formats,
    uint16_t                      num_result_formats
) {
    if (out == NULL ||
        (num_param_formats > 0u && param_formats == NULL) ||
        (num_params > 0u && params == NULL) ||
        (num_result_formats > 0u && result_formats == NULL)) {
        return NC_PG_ERR_INVALID_ARG;
    }
    nc_pg_writer_t w = { out, cap, 0u };
    size_t len_off = 0u;
    nc_pg_status_t st = nc_pg_w_begin_msg(&w, NC_PG_FE_BIND, &len_off);
    if (st != NC_PG_OK) return st;

    st = nc_pg_w_cstr(&w, portal_name != NULL ? portal_name : "");
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_cstr(&w, stmt_name != NULL ? stmt_name : "");
    if (st != NC_PG_OK) return st;

    st = nc_pg_w_u16(&w, num_param_formats);
    if (st != NC_PG_OK) return st;
    for (uint16_t i = 0; i < num_param_formats; i++) {
        st = nc_pg_w_i16(&w, param_formats[i]);
        if (st != NC_PG_OK) return st;
    }

    st = nc_pg_w_u16(&w, num_params);
    if (st != NC_PG_OK) return st;
    for (uint16_t i = 0; i < num_params; i++) {
        if (params[i].data == NULL) {
            st = nc_pg_w_i32(&w, -1);
            if (st != NC_PG_OK) return st;
        } else {
            if (params[i].len > (size_t)INT32_MAX) {
                return NC_PG_ERR_OVERFLOW;
            }
            st = nc_pg_w_i32(&w, (int32_t)params[i].len);
            if (st != NC_PG_OK) return st;
            st = nc_pg_w_bytes(&w, params[i].data, params[i].len);
            if (st != NC_PG_OK) return st;
        }
    }

    st = nc_pg_w_u16(&w, num_result_formats);
    if (st != NC_PG_OK) return st;
    for (uint16_t i = 0; i < num_result_formats; i++) {
        st = nc_pg_w_i16(&w, result_formats[i]);
        if (st != NC_PG_OK) return st;
    }

    return nc_pg_w_finish_msg(&w, len_off, out_len);
}

static inline nc_pg_status_t nc_pg_encode_describe(
    uint8_t*    out,
    size_t      cap,
    size_t*     out_len,
    char        target_type,
    const char* name
) {
    if (out == NULL || (target_type != NC_PG_DESCRIBE_STATEMENT &&
                        target_type != NC_PG_DESCRIBE_PORTAL)) {
        return NC_PG_ERR_INVALID_ARG;
    }
    nc_pg_writer_t w = { out, cap, 0u };
    size_t len_off = 0u;
    nc_pg_status_t st = nc_pg_w_begin_msg(&w, NC_PG_FE_DESCRIBE, &len_off);
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_u8(&w, (uint8_t)target_type);
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_cstr(&w, name != NULL ? name : "");
    if (st != NC_PG_OK) return st;
    return nc_pg_w_finish_msg(&w, len_off, out_len);
}

static inline nc_pg_status_t nc_pg_encode_execute(
    uint8_t*    out,
    size_t      cap,
    size_t*     out_len,
    const char* portal_name,
    uint32_t    max_rows
) {
    if (out == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    nc_pg_writer_t w = { out, cap, 0u };
    size_t len_off = 0u;
    nc_pg_status_t st = nc_pg_w_begin_msg(&w, NC_PG_FE_EXECUTE, &len_off);
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_cstr(&w, portal_name != NULL ? portal_name : "");
    if (st != NC_PG_OK) return st;
    st = nc_pg_w_u32(&w, max_rows);
    if (st != NC_PG_OK) return st;
    return nc_pg_w_finish_msg(&w, len_off, out_len);
}

static inline nc_pg_status_t nc_pg_encode_sync(
    uint8_t* out,
    size_t   cap,
    size_t*  out_len
) {
    if (out == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    nc_pg_writer_t w = { out, cap, 0u };
    size_t len_off = 0u;
    nc_pg_status_t st = nc_pg_w_begin_msg(&w, NC_PG_FE_SYNC, &len_off);
    if (st != NC_PG_OK) return st;
    return nc_pg_w_finish_msg(&w, len_off, out_len);
}

static inline nc_pg_status_t nc_pg_encode_terminate(
    uint8_t* out,
    size_t   cap,
    size_t*  out_len
) {
    if (out == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    nc_pg_writer_t w = { out, cap, 0u };
    size_t len_off = 0u;
    nc_pg_status_t st = nc_pg_w_begin_msg(&w, NC_PG_FE_TERMINATE, &len_off);
    if (st != NC_PG_OK) return st;
    return nc_pg_w_finish_msg(&w, len_off, out_len);
}

/* =========================================================================
 * Backend Streaming Frame Parser & Decoders
 * ========================================================================= */

static inline nc_pg_status_t nc_pg_parse_frame(
    const uint8_t*     buf,
    size_t             buf_len,
    uint32_t           max_msg_size,
    nc_pg_frame_t* out_frame
) {
    if (out_frame == NULL || (buf_len > 0u && buf == NULL)) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (max_msg_size == 0u) {
        max_msg_size = NC_PG_DEFAULT_MAX_MSG_SIZE;
    }
    if (buf_len < NC_PG_HEADER_SIZE) {
        return NC_PG_NEED_MORE;
    }
    uint8_t type = buf[0];
    uint32_t msg_len = nc_pg_read_u32_be(buf + 1u);
    if (msg_len < 4u || msg_len > max_msg_size) {
        return NC_PG_ERR_INVALID_LEN;
    }
    size_t total_len = 1u + (size_t)msg_len;
    if (total_len < (size_t)msg_len) {
        return NC_PG_ERR_OVERFLOW;
    }
    if (buf_len < total_len) {
        return NC_PG_NEED_MORE;
    }
    out_frame->type = type;
    out_frame->msg_len = msg_len;
    out_frame->payload = buf + NC_PG_HEADER_SIZE;
    out_frame->payload_len = (size_t)(msg_len - 4u);
    out_frame->total_len = total_len;
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_decode_auth(
    const nc_pg_frame_t* frame,
    nc_pg_auth_t*        out
) {
    if (frame == NULL || out == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (frame->type != NC_PG_BE_AUTH) {
        return NC_PG_ERR_WRONG_TYPE;
    }
    if (frame->payload_len < 4u) {
        return NC_PG_ERR_MALFORMED;
    }
    memset(out, 0, sizeof(*out));
    out->auth_code = nc_pg_read_u32_be(frame->payload);
    out->data = frame->payload + 4u;
    out->data_len = frame->payload_len - 4u;

    if (out->auth_code == NC_PG_AUTH_OK || out->auth_code == NC_PG_AUTH_CLEARTEXT) {
        if (out->data_len != 0u) {
            return NC_PG_ERR_MALFORMED;
        }
    } else if (out->auth_code == NC_PG_AUTH_MD5) {
        if (out->data_len != 4u) {
            return NC_PG_ERR_MALFORMED;
        }
        memcpy(out->md5_salt, out->data, 4u);
    }
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_sasl_iter_init(
    const nc_pg_auth_t* auth,
    nc_pg_sasl_iter_t*  it
) {
    if (auth == NULL || it == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (auth->auth_code != NC_PG_AUTH_SASL) {
        return NC_PG_ERR_WRONG_TYPE;
    }
    it->cur = auth->data;
    it->rem = auth->data_len;
    it->done = false;
    return NC_PG_OK;
}

/* Returns NC_PG_OK with mechanism string, NC_PG_NEED_MORE when list ends cleanly (empty string terminator), or error. */
static inline nc_pg_status_t nc_pg_sasl_iter_next(
    nc_pg_sasl_iter_t* it,
    const char**           out_mech,
    size_t*                out_len
) {
    if (it == NULL || out_mech == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (it->done) {
        return NC_PG_NEED_MORE;
    }
    const char* s = NULL;
    size_t n = 0u;
    nc_pg_status_t st = nc_pg_read_cstr(&it->cur, &it->rem, &s, &n);
    if (st != NC_PG_OK) {
        return st;
    }
    if (n == 0u) {
        it->done = true;
        return NC_PG_NEED_MORE;
    }
    *out_mech = s;
    if (out_len != NULL) {
        *out_len = n;
    }
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_decode_param_status(
    const nc_pg_frame_t*  frame,
    nc_pg_param_status_t* out
) {
    if (frame == NULL || out == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (frame->type != NC_PG_BE_PARAM_STATUS) {
        return NC_PG_ERR_WRONG_TYPE;
    }
    const uint8_t* cur = frame->payload;
    size_t rem = frame->payload_len;
    nc_pg_status_t st = nc_pg_read_cstr(&cur, &rem, &out->name, &out->name_len);
    if (st != NC_PG_OK) return st;
    st = nc_pg_read_cstr(&cur, &rem, &out->value, &out->value_len);
    if (st != NC_PG_OK) return st;
    if (rem != 0u) {
        return NC_PG_ERR_MALFORMED;
    }
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_decode_backend_key_data(
    const nc_pg_frame_t* frame,
    nc_pg_backend_key_t* out
) {
    if (frame == NULL || out == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (frame->type != NC_PG_BE_BACKEND_KEY_DATA) {
        return NC_PG_ERR_WRONG_TYPE;
    }
    if (frame->payload_len != 8u) {
        return NC_PG_ERR_MALFORMED;
    }
    out->pid = nc_pg_read_u32_be(frame->payload);
    out->secret_key = nc_pg_read_u32_be(frame->payload + 4u);
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_decode_ready_for_query(
    const nc_pg_frame_t* frame,
    nc_pg_ready_t*       out
) {
    if (frame == NULL || out == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (frame->type != NC_PG_BE_READY_FOR_QUERY) {
        return NC_PG_ERR_WRONG_TYPE;
    }
    if (frame->payload_len != 1u) {
        return NC_PG_ERR_MALFORMED;
    }
    char status = (char)frame->payload[0];
    if (status != NC_PG_TX_IDLE &&
        status != NC_PG_TX_IN_BLOCK &&
        status != NC_PG_TX_FAILED) {
        return NC_PG_ERR_MALFORMED;
    }
    out->tx_status = status;
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_row_desc_init(
    const nc_pg_frame_t*  frame,
    nc_pg_row_desc_iter_t* it
) {
    if (frame == NULL || it == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (frame->type != NC_PG_BE_ROW_DESCRIPTION) {
        return NC_PG_ERR_WRONG_TYPE;
    }
    if (frame->payload_len < 2u) {
        return NC_PG_ERR_MALFORMED;
    }
    it->num_fields = nc_pg_read_u16_be(frame->payload);
    it->index = 0u;
    it->cur = frame->payload + 2u;
    it->rem = frame->payload_len - 2u;
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_row_desc_next(
    nc_pg_row_desc_iter_t* it,
    nc_pg_field_desc_t*    out
) {
    if (it == NULL || out == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (it->index >= it->num_fields) {
        return NC_PG_NEED_MORE;
    }
    nc_pg_status_t st = nc_pg_read_cstr(&it->cur, &it->rem, &out->name, &out->name_len);
    if (st != NC_PG_OK) return st;
    if (it->rem < 18u) {
        return NC_PG_ERR_MALFORMED;
    }
    out->table_oid   = nc_pg_read_u32_be(it->cur);
    out->attr_num    = nc_pg_read_i16_be(it->cur + 4u);
    out->type_oid    = nc_pg_read_u32_be(it->cur + 6u);
    out->type_size   = nc_pg_read_i16_be(it->cur + 10u);
    out->type_mod    = nc_pg_read_i32_be(it->cur + 12u);
    out->format_code = nc_pg_read_i16_be(it->cur + 16u);
    it->cur += 18u;
    it->rem -= 18u;
    it->index++;
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_data_row_init(
    const nc_pg_frame_t*   frame,
    nc_pg_data_row_iter_t* it
) {
    if (frame == NULL || it == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (frame->type != NC_PG_BE_DATA_ROW) {
        return NC_PG_ERR_WRONG_TYPE;
    }
    if (frame->payload_len < 2u) {
        return NC_PG_ERR_MALFORMED;
    }
    it->num_cols = nc_pg_read_u16_be(frame->payload);
    it->index = 0u;
    it->cur = frame->payload + 2u;
    it->rem = frame->payload_len - 2u;
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_data_row_next(
    nc_pg_data_row_iter_t* it,
    nc_pg_bytes_t*         out
) {
    if (it == NULL || out == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (it->index >= it->num_cols) {
        return NC_PG_NEED_MORE;
    }
    if (it->rem < 4u) {
        return NC_PG_ERR_MALFORMED;
    }
    int32_t col_len = nc_pg_read_i32_be(it->cur);
    it->cur += 4u;
    it->rem -= 4u;
    if (col_len == -1) {
        out->data = NULL;
        out->len = 0u;
        out->is_null = true;
    } else if (col_len < -1) {
        return NC_PG_ERR_MALFORMED;
    } else {
        size_t n = (size_t)col_len;
        if (n > it->rem) {
            return NC_PG_ERR_MALFORMED;
        }
        out->data = it->cur;
        out->len = n;
        out->is_null = false;
        it->cur += n;
        it->rem -= n;
    }
    it->index++;
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_decode_cmd_complete(
    const nc_pg_frame_t*  frame,
    nc_pg_cmd_complete_t* out
) {
    if (frame == NULL || out == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (frame->type != NC_PG_BE_COMMAND_COMPLETE) {
        return NC_PG_ERR_WRONG_TYPE;
    }
    const uint8_t* cur = frame->payload;
    size_t rem = frame->payload_len;
    nc_pg_status_t st = nc_pg_read_cstr(&cur, &rem, &out->tag, &out->tag_len);
    if (st != NC_PG_OK) return st;
    if (rem != 0u) {
        return NC_PG_ERR_MALFORMED;
    }
    return NC_PG_OK;
}

static inline nc_pg_status_t nc_pg_decode_error_or_notice(
    const nc_pg_frame_t* frame,
    nc_pg_error_t*       out
) {
    if (frame == NULL || out == NULL) {
        return NC_PG_ERR_INVALID_ARG;
    }
    if (frame->type != NC_PG_BE_ERROR_RESPONSE &&
        frame->type != NC_PG_BE_NOTICE_RESPONSE) {
        return NC_PG_ERR_WRONG_TYPE;
    }
    memset(out, 0, sizeof(*out));
    out->is_error = (frame->type == NC_PG_BE_ERROR_RESPONSE);

    const uint8_t* cur = frame->payload;
    size_t rem = frame->payload_len;
    bool terminated = false;
    while (rem > 0u) {
        uint8_t field = cur[0];
        cur += 1u;
        rem -= 1u;
        if (field == 0u) {
            terminated = true;
            break;
        }
        const char* val = NULL;
        size_t val_len = 0u;
        nc_pg_status_t st = nc_pg_read_cstr(&cur, &rem, &val, &val_len);
        if (st != NC_PG_OK) {
            return st;
        }
        switch (field) {
            case 'S':
                out->severity = val;
                out->severity_len = val_len;
                break;
            case 'V':
                out->severity_nonloc = val;
                out->severity_nonloc_len = val_len;
                break;
            case 'C':
                out->code = val;
                out->code_len = val_len;
                break;
            case 'M':
                out->message = val;
                out->message_len = val_len;
                break;
            case 'D':
                out->detail = val;
                out->detail_len = val_len;
                break;
            case 'H':
                out->hint = val;
                out->hint_len = val_len;
                break;
            case 'P':
                out->position = val;
                out->position_len = val_len;
                break;
            default:
                break;
        }
    }
    if (!terminated || rem != 0u) {
        return NC_PG_ERR_MALFORMED;
    }
    return NC_PG_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_PG_WIRE_H */
