#ifndef NC_NATS_WIRE_H
#define NC_NATS_WIRE_H

/*
 * nc_nats_wire.h - Native NATS Messaging Wire Protocol Codec &
 * Wildcard Subject Matcher in strict ISO C99.
 *
 * Features:
 *   - Wire encoders: CONNECT, PUB, HPUB, SUB, UNSUB, PING, PONG
 *     with strict CRLF / whitespace / control-char injection rejection.
 *   - Streaming incremental server-frame parser handling arbitrary chunk
 *     boundaries (down to 1 byte at a time) for:
 *     INFO, MSG, HMSG (splitting NATS/1.0 header block vs payload),
 *     PING, PONG, +OK, -ERR
 *     with configurable max_payload_bytes and max_control_line_bytes limits.
 *   - NATS wildcard subject validator and matcher ('*' = single token,
 *     '>' = one or more tail tokens).
 *
 * Zero external dependencies. Cross-platform safe (Linux, macOS, Windows).
 * Co-includable with runtime/nc_rt.h.
 *
 * Compiles cleanly under:
 *   cc -std=c99 -Wall -Wextra -Werror -pthread -I runtime
 */

#ifndef _WIN32
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* =========================================================================
 * Status Codes & Default Limits
 * ========================================================================= */

#define NC_NATS_OK                  0
#define NC_NATS_NEED_MORE           1
#define NC_NATS_ERR_ARG            -1
#define NC_NATS_ERR_BUF_SMALL      -2
#define NC_NATS_ERR_INJECTION      -3
#define NC_NATS_ERR_SUBJECT        -4
#define NC_NATS_ERR_SYNTAX         -5
#define NC_NATS_ERR_PAYLOAD_LIMIT  -6
#define NC_NATS_ERR_LINE_LIMIT     -7
#define NC_NATS_ERR_NOMEM          -8
#define NC_NATS_ERR_HEADER         -9

#define NC_NATS_DEFAULT_MAX_PAYLOAD_BYTES  (1024U * 1024U) /* 1 MiB */
#define NC_NATS_DEFAULT_MAX_CONTROL_LINE   (64U * 1024U)   /* 64 KiB */

/* =========================================================================
 * 1. Internal Byte / Formatting Helpers
 * ========================================================================= */

static inline int nc_nats_is_ctl_or_ws(unsigned char c) {
    return (c <= 0x20U || c == 0x7FU);
}

static inline int nc_nats_has_injection(const char *s, size_t len) {
    size_t i;
    if (s == NULL) {
        return 1;
    }
    for (i = 0; i < len; i++) {
        if (nc_nats_is_ctl_or_ws((unsigned char)s[i])) {
            return 1;
        }
    }
    return 0;
}

static inline int nc_nats_has_crlf_or_nul(const char *s, size_t len) {
    size_t i;
    if (s == NULL) {
        return 1;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r' || c == '\n' || c == '\0') {
            return 1;
        }
    }
    return 0;
}

static inline int nc_nats_buf_append(
    uint8_t *out, size_t out_cap, size_t *pos, const void *src, size_t len) {
    if (len > out_cap - *pos) {
        return NC_NATS_ERR_BUF_SMALL;
    }
    if (len > 0) {
        memcpy(out + *pos, src, len);
        *pos += len;
    }
    return NC_NATS_OK;
}

static inline int nc_nats_format_u64(char out[32], uint64_t val, size_t *out_len) {
    char tmp[32];
    size_t n = 0;
    size_t i;
    if (val == 0) {
        out[0] = '0';
        *out_len = 1;
        return NC_NATS_OK;
    }
    while (val > 0) {
        tmp[n++] = (char)('0' + (val % 10U));
        val /= 10U;
    }
    for (i = 0; i < n; i++) {
        out[i] = tmp[n - 1U - i];
    }
    *out_len = n;
    return NC_NATS_OK;
}

static inline int nc_nats_parse_u64(const char *s, size_t len, uint64_t *out) {
    uint64_t val = 0;
    size_t i;
    if (s == NULL || out == NULL || len == 0) {
        return NC_NATS_ERR_SYNTAX;
    }
    for (i = 0; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        uint64_t digit;
        if (c < '0' || c > '9') {
            return NC_NATS_ERR_SYNTAX;
        }
        digit = (uint64_t)(c - '0');
        if (val > (UINT64_MAX - digit) / 10U) {
            return NC_NATS_ERR_PAYLOAD_LIMIT;
        }
        val = val * 10U + digit;
    }
    *out = val;
    return NC_NATS_OK;
}

static inline char *nc_nats_dup_bytes_cstr(const uint8_t *src, size_t len) {
    char *p = (char *)malloc(len + 1U);
    if (p == NULL) {
        return NULL;
    }
    if (len > 0 && src != NULL) {
        memcpy(p, src, len);
    }
    p[len] = '\0';
    return p;
}

static inline int nc_nats_validate_header_block(const uint8_t *hdr, size_t len) {
    /*
     * Minimum valid NATS/1.0 header block is "NATS/1.0\r\n\r\n" (12 bytes).
     * Status headers may look like "NATS/1.0 503 No Responders\r\n\r\n".
     */
    if (hdr == NULL || len < 12U) {
        return NC_NATS_ERR_HEADER;
    }
    if (memcmp(hdr, "NATS/1.0", 8U) != 0) {
        return NC_NATS_ERR_HEADER;
    }
    if (hdr[8] != '\r' && hdr[8] != ' ') {
        return NC_NATS_ERR_HEADER;
    }
    if (memcmp(hdr + len - 4U, "\r\n\r\n", 4U) != 0) {
        return NC_NATS_ERR_HEADER;
    }
    return NC_NATS_OK;
}

/* =========================================================================
 * 2. NATS Subject Validator & Wildcard Matcher
 * ========================================================================= */

static inline int nc_nats_validate_token(const char *tok, size_t len) {
    if (tok == NULL || len == 0) {
        return NC_NATS_ERR_INJECTION;
    }
    if (nc_nats_has_injection(tok, len)) {
        return NC_NATS_ERR_INJECTION;
    }
    return NC_NATS_OK;
}

static inline int nc_nats_validate_subject(
    const char *subj, size_t len, int allow_wildcards) {
    size_t i;
    size_t tok_start = 0;

    if (subj == NULL || len == 0) {
        return NC_NATS_ERR_SUBJECT;
    }
    if (subj[0] == '.' || subj[len - 1U] == '.') {
        return NC_NATS_ERR_SUBJECT;
    }

    for (i = 0; i <= len; i++) {
        if (i < len && nc_nats_is_ctl_or_ws((unsigned char)subj[i])) {
            return NC_NATS_ERR_SUBJECT;
        }
        if (i == len || subj[i] == '.') {
            size_t tok_len = i - tok_start;
            size_t j;
            if (tok_len == 0) {
                return NC_NATS_ERR_SUBJECT;
            }
            for (j = tok_start; j < i; j++) {
                if (subj[j] == '*') {
                    if (!allow_wildcards || tok_len != 1U) {
                        return NC_NATS_ERR_SUBJECT;
                    }
                } else if (subj[j] == '>') {
                    if (!allow_wildcards || tok_len != 1U || i != len) {
                        return NC_NATS_ERR_SUBJECT;
                    }
                }
            }
            tok_start = i + 1U;
        }
    }

    return NC_NATS_OK;
}

static inline int nc_nats_validate_subject_cstr(
    const char *subj, int allow_wildcards) {
    if (subj == NULL) {
        return NC_NATS_ERR_SUBJECT;
    }
    return nc_nats_validate_subject(subj, strlen(subj), allow_wildcards);
}

static inline int nc_nats_subject_matches(
    const char *pattern, size_t pat_len,
    const char *subject, size_t subj_len) {
    size_t pi = 0;
    size_t si = 0;

    if (nc_nats_validate_subject(pattern, pat_len, 1) != NC_NATS_OK) {
        return 0;
    }
    if (nc_nats_validate_subject(subject, subj_len, 0) != NC_NATS_OK) {
        return 0;
    }

    for (;;) {
        size_t p_start = pi;
        size_t s_start = si;
        size_t p_tok_len;
        size_t s_tok_len;

        while (pi < pat_len && pattern[pi] != '.') {
            pi++;
        }
        p_tok_len = pi - p_start;

        if (p_tok_len == 1U && pattern[p_start] == '>') {
            /* '>' matches one or more remaining tokens in subject. */
            return (si < subj_len) ? 1 : 0;
        }

        if (si >= subj_len) {
            return 0;
        }

        while (si < subj_len && subject[si] != '.') {
            si++;
        }
        s_tok_len = si - s_start;

        if (!(p_tok_len == 1U && pattern[p_start] == '*')) {
            if (p_tok_len != s_tok_len ||
                memcmp(pattern + p_start, subject + s_start, p_tok_len) != 0) {
                return 0;
            }
        }

        if (pi == pat_len && si == subj_len) {
            return 1;
        }
        if (pi == pat_len || si == subj_len) {
            return 0;
        }

        /* Skip '.' separator in both pattern and subject. */
        pi++;
        si++;
    }
}

static inline int nc_nats_subject_matches_cstr(
    const char *pattern, const char *subject) {
    if (pattern == NULL || subject == NULL) {
        return 0;
    }
    return nc_nats_subject_matches(
        pattern, strlen(pattern), subject, strlen(subject));
}

/* =========================================================================
 * 3. Wire Protocol Encoders
 * ========================================================================= */

static inline int nc_nats_encode_connect(
    const char *json, size_t json_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t pos = 0;
    int rc;

    if (json == NULL || out == NULL || out_len == NULL) {
        return NC_NATS_ERR_ARG;
    }
    if (json_len < 2U || json[0] != '{' || json[json_len - 1U] != '}') {
        return NC_NATS_ERR_SYNTAX;
    }
    if (nc_nats_has_crlf_or_nul(json, json_len)) {
        return NC_NATS_ERR_INJECTION;
    }

    rc = nc_nats_buf_append(out, out_cap, &pos, "CONNECT ", 8U);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, json, json_len);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, "\r\n", 2U);
    if (rc != NC_NATS_OK) return rc;

    *out_len = pos;
    return NC_NATS_OK;
}

static inline int nc_nats_encode_pub(
    const char *subject, size_t subj_len,
    const char *reply_to, size_t reply_len,
    const uint8_t *payload, size_t payload_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    char num[32];
    size_t num_len = 0;
    size_t pos = 0;
    int rc;

    if (subject == NULL || out == NULL || out_len == NULL) {
        return NC_NATS_ERR_ARG;
    }
    if (payload_len > 0 && payload == NULL) {
        return NC_NATS_ERR_ARG;
    }
    if (nc_nats_has_injection(subject, subj_len)) {
        return NC_NATS_ERR_INJECTION;
    }
    if (nc_nats_validate_subject(subject, subj_len, 0) != NC_NATS_OK) {
        return NC_NATS_ERR_SUBJECT;
    }
    if (reply_to != NULL && reply_len > 0) {
        if (nc_nats_has_injection(reply_to, reply_len)) {
            return NC_NATS_ERR_INJECTION;
        }
        if (nc_nats_validate_subject(reply_to, reply_len, 0) != NC_NATS_OK) {
            return NC_NATS_ERR_SUBJECT;
        }
    }

    (void)nc_nats_format_u64(num, (uint64_t)payload_len, &num_len);

    rc = nc_nats_buf_append(out, out_cap, &pos, "PUB ", 4U);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, subject, subj_len);
    if (rc != NC_NATS_OK) return rc;
    if (reply_to != NULL && reply_len > 0) {
        rc = nc_nats_buf_append(out, out_cap, &pos, " ", 1U);
        if (rc != NC_NATS_OK) return rc;
        rc = nc_nats_buf_append(out, out_cap, &pos, reply_to, reply_len);
        if (rc != NC_NATS_OK) return rc;
    }
    rc = nc_nats_buf_append(out, out_cap, &pos, " ", 1U);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, num, num_len);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, "\r\n", 2U);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, payload, payload_len);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, "\r\n", 2U);
    if (rc != NC_NATS_OK) return rc;

    *out_len = pos;
    return NC_NATS_OK;
}

static inline int nc_nats_encode_hpub(
    const char *subject, size_t subj_len,
    const char *reply_to, size_t reply_len,
    const uint8_t *headers, size_t headers_len,
    const uint8_t *payload, size_t payload_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    char hnum[32];
    char tnum[32];
    size_t hnum_len = 0;
    size_t tnum_len = 0;
    size_t total_len;
    size_t pos = 0;
    int rc;

    if (subject == NULL || headers == NULL || out == NULL || out_len == NULL) {
        return NC_NATS_ERR_ARG;
    }
    if (payload_len > 0 && payload == NULL) {
        return NC_NATS_ERR_ARG;
    }
    if (nc_nats_has_injection(subject, subj_len)) {
        return NC_NATS_ERR_INJECTION;
    }
    if (nc_nats_validate_subject(subject, subj_len, 0) != NC_NATS_OK) {
        return NC_NATS_ERR_SUBJECT;
    }
    if (reply_to != NULL && reply_len > 0) {
        if (nc_nats_has_injection(reply_to, reply_len)) {
            return NC_NATS_ERR_INJECTION;
        }
        if (nc_nats_validate_subject(reply_to, reply_len, 0) != NC_NATS_OK) {
            return NC_NATS_ERR_SUBJECT;
        }
    }
    rc = nc_nats_validate_header_block(headers, headers_len);
    if (rc != NC_NATS_OK) {
        return rc;
    }
    if (payload_len > SIZE_MAX - headers_len) {
        return NC_NATS_ERR_PAYLOAD_LIMIT;
    }
    total_len = headers_len + payload_len;

    (void)nc_nats_format_u64(hnum, (uint64_t)headers_len, &hnum_len);
    (void)nc_nats_format_u64(tnum, (uint64_t)total_len, &tnum_len);

    rc = nc_nats_buf_append(out, out_cap, &pos, "HPUB ", 5U);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, subject, subj_len);
    if (rc != NC_NATS_OK) return rc;
    if (reply_to != NULL && reply_len > 0) {
        rc = nc_nats_buf_append(out, out_cap, &pos, " ", 1U);
        if (rc != NC_NATS_OK) return rc;
        rc = nc_nats_buf_append(out, out_cap, &pos, reply_to, reply_len);
        if (rc != NC_NATS_OK) return rc;
    }
    rc = nc_nats_buf_append(out, out_cap, &pos, " ", 1U);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, hnum, hnum_len);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, " ", 1U);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, tnum, tnum_len);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, "\r\n", 2U);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, headers, headers_len);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, payload, payload_len);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, "\r\n", 2U);
    if (rc != NC_NATS_OK) return rc;

    *out_len = pos;
    return NC_NATS_OK;
}

static inline int nc_nats_encode_sub(
    const char *subject, size_t subj_len,
    const char *queue_group, size_t queue_len,
    const char *sid, size_t sid_len,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t pos = 0;
    int rc;

    if (subject == NULL || sid == NULL || out == NULL || out_len == NULL) {
        return NC_NATS_ERR_ARG;
    }
    if (nc_nats_has_injection(subject, subj_len)) {
        return NC_NATS_ERR_INJECTION;
    }
    if (nc_nats_validate_subject(subject, subj_len, 1) != NC_NATS_OK) {
        return NC_NATS_ERR_SUBJECT;
    }
    if (queue_group != NULL && queue_len > 0) {
        rc = nc_nats_validate_token(queue_group, queue_len);
        if (rc != NC_NATS_OK) return rc;
    }
    rc = nc_nats_validate_token(sid, sid_len);
    if (rc != NC_NATS_OK) return rc;

    rc = nc_nats_buf_append(out, out_cap, &pos, "SUB ", 4U);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, subject, subj_len);
    if (rc != NC_NATS_OK) return rc;
    if (queue_group != NULL && queue_len > 0) {
        rc = nc_nats_buf_append(out, out_cap, &pos, " ", 1U);
        if (rc != NC_NATS_OK) return rc;
        rc = nc_nats_buf_append(out, out_cap, &pos, queue_group, queue_len);
        if (rc != NC_NATS_OK) return rc;
    }
    rc = nc_nats_buf_append(out, out_cap, &pos, " ", 1U);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, sid, sid_len);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, "\r\n", 2U);
    if (rc != NC_NATS_OK) return rc;

    *out_len = pos;
    return NC_NATS_OK;
}

static inline int nc_nats_encode_unsub(
    const char *sid, size_t sid_len,
    uint64_t max_msgs, int has_max_msgs,
    uint8_t *out, size_t out_cap, size_t *out_len) {
    char num[32];
    size_t num_len = 0;
    size_t pos = 0;
    int rc;

    if (sid == NULL || out == NULL || out_len == NULL) {
        return NC_NATS_ERR_ARG;
    }
    rc = nc_nats_validate_token(sid, sid_len);
    if (rc != NC_NATS_OK) return rc;

    rc = nc_nats_buf_append(out, out_cap, &pos, "UNSUB ", 6U);
    if (rc != NC_NATS_OK) return rc;
    rc = nc_nats_buf_append(out, out_cap, &pos, sid, sid_len);
    if (rc != NC_NATS_OK) return rc;
    if (has_max_msgs) {
        (void)nc_nats_format_u64(num, max_msgs, &num_len);
        rc = nc_nats_buf_append(out, out_cap, &pos, " ", 1U);
        if (rc != NC_NATS_OK) return rc;
        rc = nc_nats_buf_append(out, out_cap, &pos, num, num_len);
        if (rc != NC_NATS_OK) return rc;
    }
    rc = nc_nats_buf_append(out, out_cap, &pos, "\r\n", 2U);
    if (rc != NC_NATS_OK) return rc;

    *out_len = pos;
    return NC_NATS_OK;
}

static inline int nc_nats_encode_ping(
    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t pos = 0;
    int rc;
    if (out == NULL || out_len == NULL) {
        return NC_NATS_ERR_ARG;
    }
    rc = nc_nats_buf_append(out, out_cap, &pos, "PING\r\n", 6U);
    if (rc != NC_NATS_OK) return rc;
    *out_len = pos;
    return NC_NATS_OK;
}

static inline int nc_nats_encode_pong(
    uint8_t *out, size_t out_cap, size_t *out_len) {
    size_t pos = 0;
    int rc;
    if (out == NULL || out_len == NULL) {
        return NC_NATS_ERR_ARG;
    }
    rc = nc_nats_buf_append(out, out_cap, &pos, "PONG\r\n", 6U);
    if (rc != NC_NATS_OK) return rc;
    *out_len = pos;
    return NC_NATS_OK;
}

/* =========================================================================
 * 4. Streaming Incremental Server-Frame Parser
 * ========================================================================= */

typedef enum {
    NC_NATS_FRAME_NONE = 0,
    NC_NATS_FRAME_INFO = 1,
    NC_NATS_FRAME_MSG  = 2,
    NC_NATS_FRAME_HMSG = 3,
    NC_NATS_FRAME_PING = 4,
    NC_NATS_FRAME_PONG = 5,
    NC_NATS_FRAME_OK   = 6,
    NC_NATS_FRAME_ERR  = 7
} nc_nats_frame_type_t;

typedef struct {
    nc_nats_frame_type_t type;
    char    *subject;
    size_t   subject_len;
    char    *sid;
    size_t   sid_len;
    char    *reply_to;
    size_t   reply_to_len;
    uint8_t *headers;
    size_t   headers_len;
    uint8_t *payload;
    size_t   payload_len;
    char    *info_json;
    size_t   info_json_len;
    char    *err_msg;
    size_t   err_msg_len;
} nc_nats_frame_t;

typedef enum {
    NC_NATS_STATE_LINE     = 0,
    NC_NATS_STATE_BODY     = 1,
    NC_NATS_STATE_TRAIL_CR = 2,
    NC_NATS_STATE_TRAIL_LF = 3
} nc_nats_parse_state_t;

typedef struct {
    size_t                    max_payload_bytes;
    size_t                    max_control_line_bytes;
    uint8_t                  *buf;
    size_t                    len;
    size_t                    cap;
    nc_nats_parse_state_t state;
    nc_nats_frame_t       pending;
    size_t                    expected_hdr_len;
    size_t                    expected_total_len;
} nc_nats_parser_t;

static inline void nc_nats_frame_free(nc_nats_frame_t *f) {
    if (f == NULL) {
        return;
    }
    free(f->subject);
    free(f->sid);
    free(f->reply_to);
    free(f->headers);
    free(f->payload);
    free(f->info_json);
    free(f->err_msg);
    memset(f, 0, sizeof(*f));
}

static inline void nc_nats_parser_init(
    nc_nats_parser_t *p,
    size_t max_payload_bytes,
    size_t max_control_line_bytes) {
    if (p == NULL) {
        return;
    }
    memset(p, 0, sizeof(*p));
    p->max_payload_bytes = (max_payload_bytes > 0)
        ? max_payload_bytes
        : NC_NATS_DEFAULT_MAX_PAYLOAD_BYTES;
    p->max_control_line_bytes = (max_control_line_bytes > 0)
        ? max_control_line_bytes
        : NC_NATS_DEFAULT_MAX_CONTROL_LINE;
    p->state = NC_NATS_STATE_LINE;
}

static inline void nc_nats_parser_reset(nc_nats_parser_t *p) {
    if (p == NULL) {
        return;
    }
    nc_nats_frame_free(&p->pending);
    p->len = 0;
    p->expected_hdr_len = 0;
    p->expected_total_len = 0;
    p->state = NC_NATS_STATE_LINE;
}

static inline void nc_nats_parser_destroy(nc_nats_parser_t *p) {
    if (p == NULL) {
        return;
    }
    nc_nats_parser_reset(p);
    free(p->buf);
    p->buf = NULL;
    p->cap = 0;
}

static inline int nc_nats_parser_reserve(nc_nats_parser_t *p, size_t need) {
    size_t new_cap;
    uint8_t *nb;
    if (need <= p->cap) {
        return NC_NATS_OK;
    }
    new_cap = (p->cap > 0) ? p->cap : 128U;
    while (new_cap < need) {
        if (new_cap > SIZE_MAX / 2U) {
            new_cap = need;
            break;
        }
        new_cap *= 2U;
    }
    nb = (uint8_t *)realloc(p->buf, new_cap);
    if (nb == NULL) {
        return NC_NATS_ERR_NOMEM;
    }
    p->buf = nb;
    p->cap = new_cap;
    return NC_NATS_OK;
}

static inline size_t nc_nats_split_tokens(
    const char *line, size_t line_len,
    const char *toks[8], size_t tok_lens[8], size_t max_toks) {
    size_t count = 0;
    size_t i = 0;

    while (i < line_len) {
        while (i < line_len && (line[i] == ' ' || line[i] == '\t')) {
            i++;
        }
        if (i >= line_len) {
            break;
        }
        if (count >= max_toks) {
            return max_toks + 1U;
        }
        toks[count] = line + i;
        while (i < line_len && line[i] != ' ' && line[i] != '\t') {
            i++;
        }
        tok_lens[count] = (size_t)((line + i) - toks[count]);
        count++;
    }
    return count;
}

static inline int nc_nats_parse_control_line(
    nc_nats_parser_t *p,
    const char *line, size_t line_len,
    nc_nats_frame_t *out_frame,
    int *frame_ready) {
    *frame_ready = 0;

    if (line_len == 4U && memcmp(line, "PING", 4U) == 0) {
        out_frame->type = NC_NATS_FRAME_PING;
        *frame_ready = 1;
        return NC_NATS_OK;
    }
    if (line_len == 4U && memcmp(line, "PONG", 4U) == 0) {
        out_frame->type = NC_NATS_FRAME_PONG;
        *frame_ready = 1;
        return NC_NATS_OK;
    }
    if (line_len == 3U && memcmp(line, "+OK", 3U) == 0) {
        out_frame->type = NC_NATS_FRAME_OK;
        *frame_ready = 1;
        return NC_NATS_OK;
    }
    if (line_len >= 5U && memcmp(line, "-ERR", 4U) == 0 &&
        (line[4] == ' ' || line[4] == '\t')) {
        size_t s = 4U;
        size_t e = line_len;
        while (s < e && (line[s] == ' ' || line[s] == '\t')) {
            s++;
        }
        while (e > s && (line[e - 1U] == ' ' || line[e - 1U] == '\t')) {
            e--;
        }
        if (e - s >= 2U && line[s] == '\'' && line[e - 1U] == '\'') {
            s++;
            e--;
        }
        out_frame->err_msg = nc_nats_dup_bytes_cstr(
            (const uint8_t *)(line + s), e - s);
        if (out_frame->err_msg == NULL) {
            return NC_NATS_ERR_NOMEM;
        }
        out_frame->err_msg_len = e - s;
        out_frame->type = NC_NATS_FRAME_ERR;
        *frame_ready = 1;
        return NC_NATS_OK;
    }
    if (line_len >= 5U && memcmp(line, "INFO", 4U) == 0 &&
        (line[4] == ' ' || line[4] == '\t')) {
        size_t s = 4U;
        size_t e = line_len;
        while (s < e && (line[s] == ' ' || line[s] == '\t')) {
            s++;
        }
        while (e > s && (line[e - 1U] == ' ' || line[e - 1U] == '\t')) {
            e--;
        }
        if (e - s < 2U || line[s] != '{' || line[e - 1U] != '}') {
            return NC_NATS_ERR_SYNTAX;
        }
        out_frame->info_json = nc_nats_dup_bytes_cstr(
            (const uint8_t *)(line + s), e - s);
        if (out_frame->info_json == NULL) {
            return NC_NATS_ERR_NOMEM;
        }
        out_frame->info_json_len = e - s;
        out_frame->type = NC_NATS_FRAME_INFO;
        *frame_ready = 1;
        return NC_NATS_OK;
    }
    if (line_len >= 4U && memcmp(line, "MSG", 3U) == 0 &&
        (line[3] == ' ' || line[3] == '\t')) {
        const char *toks[8];
        size_t tok_lens[8];
        size_t nt = nc_nats_split_tokens(line + 3U, line_len - 3U, toks, tok_lens, 5U);
        const char *subj, *sid, *reply = NULL;
        size_t subj_len, sid_len, reply_len = 0;
        uint64_t nbytes = 0;
        int rc;

        if (nt == 3U) {
            subj = toks[0]; subj_len = tok_lens[0];
            sid = toks[1];  sid_len = tok_lens[1];
            rc = nc_nats_parse_u64(toks[2], tok_lens[2], &nbytes);
        } else if (nt == 4U) {
            subj = toks[0];  subj_len = tok_lens[0];
            sid = toks[1];   sid_len = tok_lens[1];
            reply = toks[2]; reply_len = tok_lens[2];
            rc = nc_nats_parse_u64(toks[3], tok_lens[3], &nbytes);
        } else {
            return NC_NATS_ERR_SYNTAX;
        }
        if (rc != NC_NATS_OK) {
            return rc;
        }
        if (nbytes > (uint64_t)p->max_payload_bytes) {
            return NC_NATS_ERR_PAYLOAD_LIMIT;
        }
        if (nc_nats_validate_subject(subj, subj_len, 0) != NC_NATS_OK) {
            return NC_NATS_ERR_SUBJECT;
        }
        if (reply != NULL &&
            nc_nats_validate_subject(reply, reply_len, 0) != NC_NATS_OK) {
            return NC_NATS_ERR_SUBJECT;
        }

        nc_nats_frame_free(&p->pending);
        p->pending.type = NC_NATS_FRAME_MSG;
        p->pending.subject = nc_nats_dup_bytes_cstr((const uint8_t *)subj, subj_len);
        p->pending.subject_len = subj_len;
        p->pending.sid = nc_nats_dup_bytes_cstr((const uint8_t *)sid, sid_len);
        p->pending.sid_len = sid_len;
        if (p->pending.subject == NULL || p->pending.sid == NULL) {
            nc_nats_frame_free(&p->pending);
            return NC_NATS_ERR_NOMEM;
        }
        if (reply != NULL) {
            p->pending.reply_to = nc_nats_dup_bytes_cstr((const uint8_t *)reply, reply_len);
            p->pending.reply_to_len = reply_len;
            if (p->pending.reply_to == NULL) {
                nc_nats_frame_free(&p->pending);
                return NC_NATS_ERR_NOMEM;
            }
        }
        p->expected_hdr_len = 0;
        p->expected_total_len = (size_t)nbytes;
        p->len = 0;
        if (p->expected_total_len == 0) {
            p->state = NC_NATS_STATE_TRAIL_CR;
        } else {
            p->state = NC_NATS_STATE_BODY;
        }
        return NC_NATS_OK;
    }
    if (line_len >= 5U && memcmp(line, "HMSG", 4U) == 0 &&
        (line[4] == ' ' || line[4] == '\t')) {
        const char *toks[8];
        size_t tok_lens[8];
        size_t nt = nc_nats_split_tokens(line + 4U, line_len - 4U, toks, tok_lens, 6U);
        const char *subj, *sid, *reply = NULL;
        size_t subj_len, sid_len, reply_len = 0;
        uint64_t nhdr = 0, ntotal = 0;
        int rc;

        if (nt == 4U) {
            subj = toks[0]; subj_len = tok_lens[0];
            sid = toks[1];  sid_len = tok_lens[1];
            rc = nc_nats_parse_u64(toks[2], tok_lens[2], &nhdr);
            if (rc == NC_NATS_OK) {
                rc = nc_nats_parse_u64(toks[3], tok_lens[3], &ntotal);
            }
        } else if (nt == 5U) {
            subj = toks[0];  subj_len = tok_lens[0];
            sid = toks[1];   sid_len = tok_lens[1];
            reply = toks[2]; reply_len = tok_lens[2];
            rc = nc_nats_parse_u64(toks[3], tok_lens[3], &nhdr);
            if (rc == NC_NATS_OK) {
                rc = nc_nats_parse_u64(toks[4], tok_lens[4], &ntotal);
            }
        } else {
            return NC_NATS_ERR_SYNTAX;
        }
        if (rc != NC_NATS_OK) {
            return rc;
        }
        if (ntotal > (uint64_t)p->max_payload_bytes) {
            return NC_NATS_ERR_PAYLOAD_LIMIT;
        }
        if (nhdr > ntotal || nhdr < 12U) {
            return NC_NATS_ERR_HEADER;
        }
        if (nc_nats_validate_subject(subj, subj_len, 0) != NC_NATS_OK) {
            return NC_NATS_ERR_SUBJECT;
        }
        if (reply != NULL &&
            nc_nats_validate_subject(reply, reply_len, 0) != NC_NATS_OK) {
            return NC_NATS_ERR_SUBJECT;
        }

        nc_nats_frame_free(&p->pending);
        p->pending.type = NC_NATS_FRAME_HMSG;
        p->pending.subject = nc_nats_dup_bytes_cstr((const uint8_t *)subj, subj_len);
        p->pending.subject_len = subj_len;
        p->pending.sid = nc_nats_dup_bytes_cstr((const uint8_t *)sid, sid_len);
        p->pending.sid_len = sid_len;
        if (p->pending.subject == NULL || p->pending.sid == NULL) {
            nc_nats_frame_free(&p->pending);
            return NC_NATS_ERR_NOMEM;
        }
        if (reply != NULL) {
            p->pending.reply_to = nc_nats_dup_bytes_cstr((const uint8_t *)reply, reply_len);
            p->pending.reply_to_len = reply_len;
            if (p->pending.reply_to == NULL) {
                nc_nats_frame_free(&p->pending);
                return NC_NATS_ERR_NOMEM;
            }
        }
        p->expected_hdr_len = (size_t)nhdr;
        p->expected_total_len = (size_t)ntotal;
        p->len = 0;
        p->state = NC_NATS_STATE_BODY;
        return NC_NATS_OK;
    }

    return NC_NATS_ERR_SYNTAX;
}

static inline int nc_nats_parser_feed(
    nc_nats_parser_t *p,
    const uint8_t *data, size_t data_len,
    size_t *consumed,
    nc_nats_frame_t *out_frame) {
    size_t pos = 0;

    if (p == NULL || consumed == NULL || out_frame == NULL ||
        (data_len > 0 && data == NULL)) {
        return NC_NATS_ERR_ARG;
    }
    *consumed = 0;
    memset(out_frame, 0, sizeof(*out_frame));

    while (pos < data_len) {
        if (p->state == NC_NATS_STATE_LINE) {
            uint8_t b = data[pos++];
            if (p->len >= p->max_control_line_bytes) {
                nc_nats_parser_reset(p);
                *consumed = pos;
                return NC_NATS_ERR_LINE_LIMIT;
            }
            if (b == '\n') {
                int frame_ready = 0;
                int rc;
                if (p->len == 0 || p->buf[p->len - 1U] != '\r') {
                    nc_nats_parser_reset(p);
                    *consumed = pos;
                    return NC_NATS_ERR_SYNTAX;
                }
                rc = nc_nats_parse_control_line(
                    p, (const char *)p->buf, p->len - 1U, out_frame, &frame_ready);
                if (rc != NC_NATS_OK) {
                    nc_nats_parser_reset(p);
                    *consumed = pos;
                    return rc;
                }
                p->len = 0;
                if (frame_ready) {
                    *consumed = pos;
                    return NC_NATS_OK;
                }
            } else {
                int rc = nc_nats_parser_reserve(p, p->len + 1U);
                if (rc != NC_NATS_OK) {
                    nc_nats_parser_reset(p);
                    *consumed = pos;
                    return rc;
                }
                p->buf[p->len++] = b;
            }
        } else if (p->state == NC_NATS_STATE_BODY) {
            size_t avail = data_len - pos;
            size_t rem = p->expected_total_len - p->len;
            size_t take = (avail < rem) ? avail : rem;
            int rc = nc_nats_parser_reserve(p, p->len + take);
            if (rc != NC_NATS_OK) {
                nc_nats_parser_reset(p);
                *consumed = pos;
                return rc;
            }
            if (take > 0) {
                memcpy(p->buf + p->len, data + pos, take);
                p->len += take;
                pos += take;
            }
            if (p->len == p->expected_total_len) {
                p->state = NC_NATS_STATE_TRAIL_CR;
            }
        } else if (p->state == NC_NATS_STATE_TRAIL_CR) {
            uint8_t b = data[pos++];
            if (b != '\r') {
                nc_nats_parser_reset(p);
                *consumed = pos;
                return NC_NATS_ERR_SYNTAX;
            }
            p->state = NC_NATS_STATE_TRAIL_LF;
        } else { /* NC_NATS_STATE_TRAIL_LF */
            uint8_t b = data[pos++];
            if (b != '\n') {
                nc_nats_parser_reset(p);
                *consumed = pos;
                return NC_NATS_ERR_SYNTAX;
            }
            if (p->pending.type == NC_NATS_FRAME_HMSG) {
                size_t hdr_len = p->expected_hdr_len;
                size_t pay_len = p->expected_total_len - hdr_len;
                int rc = nc_nats_validate_header_block(p->buf, hdr_len);
                if (rc != NC_NATS_OK) {
                    nc_nats_parser_reset(p);
                    *consumed = pos;
                    return rc;
                }
                p->pending.headers = (uint8_t *)nc_nats_dup_bytes_cstr(p->buf, hdr_len);
                p->pending.headers_len = hdr_len;
                p->pending.payload = (uint8_t *)nc_nats_dup_bytes_cstr(
                    p->buf + hdr_len, pay_len);
                p->pending.payload_len = pay_len;
                if (p->pending.headers == NULL || p->pending.payload == NULL) {
                    nc_nats_parser_reset(p);
                    *consumed = pos;
                    return NC_NATS_ERR_NOMEM;
                }
            } else {
                size_t pay_len = p->expected_total_len;
                p->pending.payload = (uint8_t *)nc_nats_dup_bytes_cstr(p->buf, pay_len);
                p->pending.payload_len = pay_len;
                if (p->pending.payload == NULL) {
                    nc_nats_parser_reset(p);
                    *consumed = pos;
                    return NC_NATS_ERR_NOMEM;
                }
            }
            *out_frame = p->pending;
            memset(&p->pending, 0, sizeof(p->pending));
            p->len = 0;
            p->expected_hdr_len = 0;
            p->expected_total_len = 0;
            p->state = NC_NATS_STATE_LINE;
            *consumed = pos;
            return NC_NATS_OK;
        }
    }

    *consumed = pos;
    return NC_NATS_NEED_MORE;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_NATS_WIRE_H */
