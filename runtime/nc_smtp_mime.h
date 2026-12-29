#ifndef NC_SMTP_MIME_H
#define NC_SMTP_MIME_H

/*
 * nc_smtp_mime.h - Self-contained native RFC 5321 SMTP client state
 * machine & RFC 5322/MIME email builder in strict ISO C99.
 *
 * Features:
 *   - RFC 5321 SMTP multi-line reply parser (continuation `250-` lines +
 *     final `250 ` line, bare 3-digit final replies, incremental chunk
 *     feeding, and EHLO capability extraction: STARTTLS, AUTH mechanisms,
 *     SIZE, 8BITMIME, PIPELINING, SMTPUTF8).
 *   - SMTP command encoders (EHLO, STARTTLS, AUTH PLAIN base64
 *     `\0user\0pass`, MAIL FROM:<...>, RCPT TO:<...>, DATA, RSET, QUIT)
 *     with strict CRLF / NUL / angle-bracket injection rejection.
 *   - RFC 5322 + MIME message builder supporting plain text,
 *     HTML, multipart/alternative (text/plain + text/html), and
 *     base64-encoded attachments with 76-character CRLF line wrapping.
 *   - RFC 5321 §4.5.2 dot-stuffing (`\r\n.` -> `\r\n..`, leading `.` ->
 *     `..`, terminating `\r\n.\r\n`) and exact dot-unstuffing.
 *   - Sans-I/O SMTP client state machine driving a full session from
 *     server greeting (220) through optional STARTTLS + re-EHLO,
 *     optional AUTH PLAIN, MAIL FROM, RCPT TO (one or more), DATA,
 *     dot-stuffed message body, and QUIT (221).
 *
 * Co-includable with runtime/nc_rt.h. Zero external dependencies.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define NC_SMTP_MAX_REPLY_TEXT  4096U
#define NC_SMTP_MAX_REPLY_LINE  1024U
#define NC_SMTP_MAX_ADDR_LEN    254U
#define NC_SMTP_MIME_WRAP       76U

#define NC_SMTP_DEFAULT_BOUNDARY_MIXED "nc_mixed_boundary_7f3a9c"
#define NC_SMTP_DEFAULT_BOUNDARY_ALT   "nc_alt_boundary_4e1b8d"

/* Return codes */
typedef enum {
    NC_SMTP_NEED_MORE        =  1,
    NC_SMTP_OK               =  0,
    NC_SMTP_ERR_BAD_ARG      = -1,
    NC_SMTP_ERR_BUF_TOO_SMALL = -2,
    NC_SMTP_ERR_INJECTION    = -3,
    NC_SMTP_ERR_MALFORMED    = -4,
    NC_SMTP_ERR_BAD_STATE    = -5,
    NC_SMTP_ERR_PROTOCOL     = -6,
    NC_SMTP_ERR_SIZE         = -7
} nc_smtp_err;

/* ---------- Low-level memory, validation, and writer helpers ---------- */

static inline void nc_smtp_zeroize(void* ptr, size_t len) {
    if (!ptr || len == 0U) return;
    volatile unsigned char* p = (volatile unsigned char*)ptr;
    for (size_t i = 0U; i < len; i++) {
        p[i] = 0U;
    }
}

static inline char nc_smtp_ascii_lower(char c) {
    if (c >= 'A' && c <= 'Z') return (char)(c + ('a' - 'A'));
    return c;
}

static inline bool nc_smtp_strncaseeq(const char* a, const char* b, size_t n) {
    for (size_t i = 0U; i < n; i++) {
        if (nc_smtp_ascii_lower(a[i]) != nc_smtp_ascii_lower(b[i])) {
            return false;
        }
    }
    return true;
}

static inline bool nc_smtp_has_crlf(const char* s, size_t len) {
    for (size_t i = 0U; i < len; i++) {
        if (s[i] == '\r' || s[i] == '\n' || s[i] == '\0') return true;
    }
    return false;
}

static inline bool nc_smtp_is_valid_header_value(const char* s) {
    if (!s) return false;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r' || c == '\n') return false;
    }
    return true;
}

static inline bool nc_smtp_is_valid_token_no_ctrl(const char* s, bool allow_space) {
    if (!s || s[0] == '\0') return false;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r' || c == '\n' || c == '<' || c == '>' || c < 0x20U || c == 0x7fU) {
            return false;
        }
        if (!allow_space && (c == ' ' || c == '\t')) return false;
    }
    return true;
}

static inline bool nc_smtp_is_valid_header_param(const char* s) {
    if (!s || s[0] == '\0') return false;
    for (size_t i = 0U; s[i] != '\0'; i++) {
        unsigned char c = (unsigned char)s[i];
        if (c == '\r' || c == '\n' || c == '"' || c == '\\' || c < 0x20U || c == 0x7fU) {
            return false;
        }
    }
    return true;
}

static inline bool nc_smtp_is_valid_address(const char* addr) {
    if (!addr || addr[0] == '\0') return false;
    size_t len = strlen(addr);
    if (len > NC_SMTP_MAX_ADDR_LEN) return false;
    size_t at_pos = len;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)addr[i];
        if (c == '\r' || c == '\n' || c == '<' || c == '>' ||
            c == ' '  || c == '\t' || c == '"' || c == ',' || c == ';' ||
            c < 0x21U || c > 0x7eU) {
            return false;
        }
        if (c == '@') {
            if (at_pos != len) return false; /* multiple '@' */
            at_pos = i;
        }
    }
    if (at_pos == 0U || at_pos >= len - 1U) return false;
    return true;
}

static inline bool nc_smtp_is_valid_ehlo_domain(const char* domain) {
    if (!domain || domain[0] == '\0') return false;
    size_t len = strlen(domain);
    if (len > 255U) return false;
    for (size_t i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)domain[i];
        if (c == '\r' || c == '\n' || c == '<' || c == '>' ||
            c == ' '  || c == '\t' || c < 0x21U || c > 0x7eU) {
            return false;
        }
    }
    return true;
}

typedef struct {
    char*  buf;
    size_t cap;
    size_t len;
} nc_smtp_writer;

static inline int nc_smtp_w_put(nc_smtp_writer* w, const char* data, size_t n) {
    if (n > 0U && !data) return NC_SMTP_ERR_BAD_ARG;
    if (n > w->cap - w->len) return NC_SMTP_ERR_BUF_TOO_SMALL;
    if (n > 0U) memcpy(w->buf + w->len, data, n);
    w->len += n;
    return NC_SMTP_OK;
}

static inline int nc_smtp_w_puts(nc_smtp_writer* w, const char* s) {
    if (!s) return NC_SMTP_ERR_BAD_ARG;
    return nc_smtp_w_put(w, s, strlen(s));
}

static inline int nc_smtp_w_putc(nc_smtp_writer* w, char c) {
    if (w->len >= w->cap) return NC_SMTP_ERR_BUF_TOO_SMALL;
    w->buf[w->len++] = c;
    return NC_SMTP_OK;
}

static inline int nc_smtp_w_finish(nc_smtp_writer* w, size_t* out_len) {
    if (w->len >= w->cap) return NC_SMTP_ERR_BUF_TOO_SMALL;
    w->buf[w->len] = '\0';
    if (out_len) *out_len = w->len;
    return NC_SMTP_OK;
}

static inline int nc_smtp_w_put_u64(nc_smtp_writer* w, uint64_t val) {
    char tmp[32];
    int n = snprintf(tmp, sizeof(tmp), "%llu", (unsigned long long)val);
    if (n < 0 || (size_t)n >= sizeof(tmp)) return NC_SMTP_ERR_BAD_ARG;
    return nc_smtp_w_put(w, tmp, (size_t)n);
}

/* ---------- RFC 4648 Base64 Codec ---------- */

static inline int nc_smtp_base64_encode(const uint8_t* src,
                                            size_t src_len,
                                            char* out,
                                            size_t out_cap,
                                            size_t* out_len,
                                            size_t line_wrap) {
    static const char tbl[65] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    if (!out || (src_len > 0U && !src)) return NC_SMTP_ERR_BAD_ARG;

    nc_smtp_writer w = { out, out_cap, 0U };
    size_t col = 0U;

    for (size_t i = 0U; i < src_len; i += 3U) {
        uint32_t a = src[i];
        uint32_t b = (i + 1U < src_len) ? src[i + 1U] : 0U;
        uint32_t c = (i + 2U < src_len) ? src[i + 2U] : 0U;
        uint32_t triple = (a << 16) | (b << 8) | c;

        char quad[4];
        quad[0] = tbl[(triple >> 18) & 0x3fU];
        quad[1] = tbl[(triple >> 12) & 0x3fU];
        quad[2] = (i + 1U < src_len) ? tbl[(triple >> 6) & 0x3fU] : '=';
        quad[3] = (i + 2U < src_len) ? tbl[triple & 0x3fU] : '=';

        for (size_t k = 0U; k < 4U; k++) {
            if (line_wrap > 0U && col == line_wrap) {
                int rc = nc_smtp_w_put(&w, "\r\n", 2U);
                if (rc != NC_SMTP_OK) return rc;
                col = 0U;
            }
            int rc = nc_smtp_w_putc(&w, quad[k]);
            if (rc != NC_SMTP_OK) return rc;
            col++;
        }
    }
    return nc_smtp_w_finish(&w, out_len);
}

static inline int nc_smtp_b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a' + 26);
    if (c >= '0' && c <= '9') return (int)(c - '0' + 52);
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static inline int nc_smtp_base64_decode(const char* src,
                                            size_t src_len,
                                            uint8_t* out,
                                            size_t out_cap,
                                            size_t* out_len) {
    if (!src || !out) return NC_SMTP_ERR_BAD_ARG;
    size_t o = 0U;
    int vals[4];
    int nvals = 0;
    int pads = 0;

    for (size_t i = 0U; i < src_len; i++) {
        unsigned char c = (unsigned char)src[i];
        if (c == '\r' || c == '\n' || c == ' ' || c == '\t') continue;
        if (c == '=') {
            vals[nvals++] = 0;
            pads++;
        } else {
            int v = nc_smtp_b64_val(c);
            if (v < 0 || pads > 0) return NC_SMTP_ERR_MALFORMED;
            vals[nvals++] = v;
        }
        if (nvals == 4) {
            if (pads > 2) return NC_SMTP_ERR_MALFORMED;
            uint32_t triple = ((uint32_t)vals[0] << 18) |
                              ((uint32_t)vals[1] << 12) |
                              ((uint32_t)vals[2] <<  6) |
                              ((uint32_t)vals[3]);
            size_t emit = (size_t)(3 - pads);
            if (o + emit > out_cap) return NC_SMTP_ERR_BUF_TOO_SMALL;
            if (emit >= 1U) out[o++] = (uint8_t)((triple >> 16) & 0xffU);
            if (emit >= 2U) out[o++] = (uint8_t)((triple >>  8) & 0xffU);
            if (emit >= 3U) out[o++] = (uint8_t)(triple & 0xffU);
            nvals = 0;
            if (pads > 0) break;
        }
    }
    if (nvals != 0) return NC_SMTP_ERR_MALFORMED;
    if (out_len) *out_len = o;
    return NC_SMTP_OK;
}

/* ---------- 1. RFC 5321 Multi-line SMTP Reply Parser & EHLO Caps ---------- */

typedef struct {
    bool     starttls;
    bool     auth;
    bool     auth_plain;
    bool     auth_login;
    bool     auth_xoauth2;
    bool     auth_cram_md5;
    bool     size;
    uint64_t max_size;
    bool     eightbitmime;
    bool     pipelining;
    bool     smtputf8;
} nc_smtp_caps;

typedef struct {
    int              code;
    bool             complete;
    size_t           line_count;
    size_t           text_len;
    char             text[NC_SMTP_MAX_REPLY_TEXT];
    nc_smtp_caps caps;
} nc_smtp_reply;

typedef struct {
    int              code;
    size_t           line_count;
    size_t           line_len;
    char             line_buf[NC_SMTP_MAX_REPLY_LINE];
    size_t           text_len;
    char             text[NC_SMTP_MAX_REPLY_TEXT];
    bool             saw_cr;
    bool             in_reply;
} nc_smtp_reply_parser;

static inline void nc_smtp_parse_ehlo_line(const char* line,
                                               size_t len,
                                               nc_smtp_caps* caps) {
    /* Skip leading spaces/tabs */
    size_t i = 0U;
    while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
    if (i >= len) return;

    /* Extract first keyword */
    size_t kw_start = i;
    while (i < len && line[i] != ' ' && line[i] != '\t') i++;
    size_t kw_len = i - kw_start;
    const char* kw = line + kw_start;

    if (kw_len == 8U && nc_smtp_strncaseeq(kw, "STARTTLS", 8U)) {
        caps->starttls = true;
    } else if (kw_len == 8U && nc_smtp_strncaseeq(kw, "8BITMIME", 8U)) {
        caps->eightbitmime = true;
    } else if (kw_len == 10U && nc_smtp_strncaseeq(kw, "PIPELINING", 10U)) {
        caps->pipelining = true;
    } else if (kw_len == 8U && nc_smtp_strncaseeq(kw, "SMTPUTF8", 8U)) {
        caps->smtputf8 = true;
    } else if (kw_len == 4U && nc_smtp_strncaseeq(kw, "SIZE", 4U)) {
        caps->size = true;
        while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
        uint64_t val = 0U;
        bool has_digits = false;
        while (i < len && line[i] >= '0' && line[i] <= '9') {
            uint64_t digit = (uint64_t)(line[i] - '0');
            if (val <= (UINT64_MAX - digit) / 10U) {
                val = val * 10U + digit;
            }
            has_digits = true;
            i++;
        }
        if (has_digits) caps->max_size = val;
    } else if (kw_len == 4U && nc_smtp_strncaseeq(kw, "AUTH", 4U)) {
        caps->auth = true;
        while (i < len) {
            while (i < len && (line[i] == ' ' || line[i] == '\t')) i++;
            size_t m_start = i;
            while (i < len && line[i] != ' ' && line[i] != '\t') i++;
            size_t m_len = i - m_start;
            const char* m = line + m_start;
            if (m_len == 5U && nc_smtp_strncaseeq(m, "PLAIN", 5U)) {
                caps->auth_plain = true;
            } else if (m_len == 5U && nc_smtp_strncaseeq(m, "LOGIN", 5U)) {
                caps->auth_login = true;
            } else if (m_len == 7U && nc_smtp_strncaseeq(m, "XOAUTH2", 7U)) {
                caps->auth_xoauth2 = true;
            } else if (m_len == 8U && nc_smtp_strncaseeq(m, "CRAM-MD5", 8U)) {
                caps->auth_cram_md5 = true;
            }
        }
    }
}

static inline void nc_smtp_parse_ehlo_caps(const nc_smtp_reply* reply,
                                               nc_smtp_caps* caps) {
    if (!reply || !caps) return;
    memset(caps, 0, sizeof(*caps));
    size_t i = 0U;
    size_t line_idx = 0U;
    while (i <= reply->text_len) {
        size_t start = i;
        while (i < reply->text_len && reply->text[i] != '\n') i++;
        size_t len = i - start;
        /* Skip line 0 (server greeting / domain banner), parse capability lines */
        if (line_idx > 0U && len > 0U) {
            nc_smtp_parse_ehlo_line(reply->text + start, len, caps);
        }
        line_idx++;
        if (i >= reply->text_len) break;
        i++; /* skip '\n' */
    }
}

static inline void nc_smtp_reply_parser_init(nc_smtp_reply_parser* p) {
    if (!p) return;
    memset(p, 0, sizeof(*p));
}

/*
 * Feeds bytes from the SMTP server into the streaming reply parser.
 * Returns:
 *   NC_SMTP_OK        - Complete reply parsed into `*out`.
 *   NC_SMTP_NEED_MORE - More bytes needed before reply completes.
 *   NC_SMTP_ERR_*     - Malformed reply or bad argument.
 */
static inline int nc_smtp_reply_parser_feed(nc_smtp_reply_parser* p,
                                                const char* data,
                                                size_t len,
                                                size_t* consumed,
                                                nc_smtp_reply* out) {
    if (!p || !out || (len > 0U && !data)) return NC_SMTP_ERR_BAD_ARG;
    size_t i = 0U;
    while (i < len) {
        char c = data[i++];
        if (p->saw_cr) {
            p->saw_cr = false;
            if (c != '\n') {
                return NC_SMTP_ERR_MALFORMED;
            }
            /* Complete line received in p->line_buf[0..p->line_len] */
            if (p->line_len < 3U) return NC_SMTP_ERR_MALFORMED;
            if (p->line_buf[0] < '0' || p->line_buf[0] > '9' ||
                p->line_buf[1] < '0' || p->line_buf[1] > '9' ||
                p->line_buf[2] < '0' || p->line_buf[2] > '9') {
                return NC_SMTP_ERR_MALFORMED;
            }
            int code = (p->line_buf[0] - '0') * 100 +
                       (p->line_buf[1] - '0') * 10 +
                       (p->line_buf[2] - '0');
            if (code < 100 || code > 599) return NC_SMTP_ERR_MALFORMED;

            if (p->in_reply && code != p->code) {
                return NC_SMTP_ERR_MALFORMED;
            }
            p->code = code;
            p->in_reply = true;

            bool is_final = false;
            const char* payload = "";
            size_t payload_len = 0U;
            if (p->line_len == 3U) {
                is_final = true;
            } else if (p->line_buf[3] == ' ') {
                is_final = true;
                payload = p->line_buf + 4U;
                payload_len = p->line_len - 4U;
            } else if (p->line_buf[3] == '-') {
                is_final = false;
                payload = p->line_buf + 4U;
                payload_len = p->line_len - 4U;
            } else {
                return NC_SMTP_ERR_MALFORMED;
            }

            if (p->line_count > 0U && p->text_len < NC_SMTP_MAX_REPLY_TEXT - 1U) {
                p->text[p->text_len++] = '\n';
            }
            if (payload_len > 0U && p->text_len < NC_SMTP_MAX_REPLY_TEXT - 1U) {
                size_t avail = (NC_SMTP_MAX_REPLY_TEXT - 1U) - p->text_len;
                size_t copy = payload_len < avail ? payload_len : avail;
                memcpy(p->text + p->text_len, payload, copy);
                p->text_len += copy;
            }
            p->text[p->text_len] = '\0';
            p->line_count++;
            p->line_len = 0U;

            if (is_final) {
                memset(out, 0, sizeof(*out));
                out->code = p->code;
                out->complete = true;
                out->line_count = p->line_count;
                out->text_len = p->text_len;
                memcpy(out->text, p->text, p->text_len + 1U);
                if (out->code == 250) {
                    nc_smtp_parse_ehlo_caps(out, &out->caps);
                }
                nc_smtp_reply_parser_init(p);
                if (consumed) *consumed = i;
                return NC_SMTP_OK;
            }
            continue;
        }
        if (c == '\r') {
            p->saw_cr = true;
            continue;
        }
        if (c == '\n') {
            /* Bare LF is rejected in strict RFC 5321 */
            return NC_SMTP_ERR_MALFORMED;
        }
        if (p->line_len >= NC_SMTP_MAX_REPLY_LINE - 1U) {
            return NC_SMTP_ERR_SIZE;
        }
        p->line_buf[p->line_len++] = c;
    }

    if (consumed) *consumed = i;
    return NC_SMTP_NEED_MORE;
}

static inline int nc_smtp_parse_reply(const char* data,
                                          size_t len,
                                          size_t* consumed,
                                          nc_smtp_reply* out) {
    nc_smtp_reply_parser p;
    nc_smtp_reply_parser_init(&p);
    return nc_smtp_reply_parser_feed(&p, data, len, consumed, out);
}

/* ---------- 2. SMTP Command Encoders ---------- */

static inline int nc_smtp_encode_ehlo(const char* domain,
                                          char* out,
                                          size_t out_cap,
                                          size_t* out_len) {
    if (!out) return NC_SMTP_ERR_BAD_ARG;
    if (!nc_smtp_is_valid_ehlo_domain(domain)) return NC_SMTP_ERR_INJECTION;
    nc_smtp_writer w = { out, out_cap, 0U };
    int rc = nc_smtp_w_puts(&w, "EHLO ");
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, domain);
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_put(&w, "\r\n", 2U);
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_finish(&w, out_len);
    return rc;
}

static inline int nc_smtp_encode_starttls(char* out,
                                              size_t out_cap,
                                              size_t* out_len) {
    if (!out) return NC_SMTP_ERR_BAD_ARG;
    nc_smtp_writer w = { out, out_cap, 0U };
    int rc = nc_smtp_w_puts(&w, "STARTTLS\r\n");
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_finish(&w, out_len);
    return rc;
}

static inline int nc_smtp_encode_auth_plain(const char* authzid,
                                                const char* authcid,
                                                const char* passwd,
                                                char* out,
                                                size_t out_cap,
                                                size_t* out_len) {
    if (!out || !authcid || !passwd) return NC_SMTP_ERR_BAD_ARG;
    const char* z = authzid ? authzid : "";
    if (!nc_smtp_is_valid_header_value(z) ||
        !nc_smtp_is_valid_header_value(authcid) ||
        !nc_smtp_is_valid_header_value(passwd)) {
        return NC_SMTP_ERR_INJECTION;
    }
    if (authcid[0] == '\0') return NC_SMTP_ERR_BAD_ARG;

    size_t zlen = strlen(z);
    size_t ulen = strlen(authcid);
    size_t plen = strlen(passwd);
    size_t raw_len = zlen + 1U + ulen + 1U + plen;
    uint8_t* raw = (uint8_t*)malloc(raw_len);
    if (!raw) return NC_SMTP_ERR_BUF_TOO_SMALL;

    size_t pos = 0U;
    if (zlen > 0U) { memcpy(raw + pos, z, zlen); pos += zlen; }
    raw[pos++] = 0U;
    memcpy(raw + pos, authcid, ulen);
    pos += ulen;
    raw[pos++] = 0U;
    if (plen > 0U) { memcpy(raw + pos, passwd, plen); pos += plen; }

    size_t b64_cap = ((raw_len + 2U) / 3U) * 4U + 1U;
    char* b64 = (char*)malloc(b64_cap);
    if (!b64) {
        nc_smtp_zeroize(raw, raw_len);
        free(raw);
        return NC_SMTP_ERR_BUF_TOO_SMALL;
    }

    size_t b64_len = 0U;
    int rc = nc_smtp_base64_encode(raw, raw_len, b64, b64_cap, &b64_len, 0U);
    nc_smtp_zeroize(raw, raw_len);
    free(raw);
    if (rc != NC_SMTP_OK) {
        nc_smtp_zeroize(b64, b64_cap);
        free(b64);
        return rc;
    }

    nc_smtp_writer w = { out, out_cap, 0U };
    rc = nc_smtp_w_puts(&w, "AUTH PLAIN ");
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_put(&w, b64, b64_len);
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_put(&w, "\r\n", 2U);
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_finish(&w, out_len);

    nc_smtp_zeroize(b64, b64_cap);
    free(b64);
    return rc;
}

static inline int nc_smtp_encode_mail_from(const char* from_addr,
                                               uint64_t size_hint,
                                               bool eightbitmime,
                                               char* out,
                                               size_t out_cap,
                                               size_t* out_len) {
    if (!out || !from_addr) return NC_SMTP_ERR_BAD_ARG;
    /* RFC 5321 allows null reverse-path <> for bounce messages */
    if (from_addr[0] != '\0' && !nc_smtp_is_valid_address(from_addr)) {
        return NC_SMTP_ERR_INJECTION;
    }
    nc_smtp_writer w = { out, out_cap, 0U };
    int rc = nc_smtp_w_puts(&w, "MAIL FROM:<");
    if (rc == NC_SMTP_OK && from_addr[0] != '\0') {
        rc = nc_smtp_w_puts(&w, from_addr);
    }
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_putc(&w, '>');
    if (rc == NC_SMTP_OK && size_hint > 0U) {
        rc = nc_smtp_w_puts(&w, " SIZE=");
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_put_u64(&w, size_hint);
    }
    if (rc == NC_SMTP_OK && eightbitmime) {
        rc = nc_smtp_w_puts(&w, " BODY=8BITMIME");
    }
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_put(&w, "\r\n", 2U);
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_finish(&w, out_len);
    return rc;
}

static inline int nc_smtp_encode_rcpt_to(const char* to_addr,
                                             char* out,
                                             size_t out_cap,
                                             size_t* out_len) {
    if (!out || !to_addr) return NC_SMTP_ERR_BAD_ARG;
    if (!nc_smtp_is_valid_address(to_addr)) return NC_SMTP_ERR_INJECTION;
    nc_smtp_writer w = { out, out_cap, 0U };
    int rc = nc_smtp_w_puts(&w, "RCPT TO:<");
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, to_addr);
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_put(&w, ">\r\n", 3U);
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_finish(&w, out_len);
    return rc;
}

static inline int nc_smtp_encode_data(char* out,
                                          size_t out_cap,
                                          size_t* out_len) {
    if (!out) return NC_SMTP_ERR_BAD_ARG;
    nc_smtp_writer w = { out, out_cap, 0U };
    int rc = nc_smtp_w_puts(&w, "DATA\r\n");
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_finish(&w, out_len);
    return rc;
}

static inline int nc_smtp_encode_rset(char* out,
                                          size_t out_cap,
                                          size_t* out_len) {
    if (!out) return NC_SMTP_ERR_BAD_ARG;
    nc_smtp_writer w = { out, out_cap, 0U };
    int rc = nc_smtp_w_puts(&w, "RSET\r\n");
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_finish(&w, out_len);
    return rc;
}

static inline int nc_smtp_encode_quit(char* out,
                                          size_t out_cap,
                                          size_t* out_len) {
    if (!out) return NC_SMTP_ERR_BAD_ARG;
    nc_smtp_writer w = { out, out_cap, 0U };
    int rc = nc_smtp_w_puts(&w, "QUIT\r\n");
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_finish(&w, out_len);
    return rc;
}

/* ---------- 3. RFC 5321 §4.5.2 Dot-Stuffing & Unstuffing ---------- */

/*
 * Applies SMTP transparency (RFC 5321 §4.5.2):
 *   - Doubles any '.' at the start of a line (index 0 or immediately after `\r\n`).
 *   - Ensures a trailing `\r\n` if the input does not already end with `\r\n`.
 *   - Appends the terminating `.\r\n` (so wire output always ends with `\r\n.\r\n`).
 */
static inline int nc_smtp_dot_stuff(const char* msg,
                                        size_t msg_len,
                                        char* out,
                                        size_t out_cap,
                                        size_t* out_len) {
    if (!out || (msg_len > 0U && !msg)) return NC_SMTP_ERR_BAD_ARG;
    nc_smtp_writer w = { out, out_cap, 0U };
    bool at_bol = true;
    int rc = NC_SMTP_OK;

    for (size_t i = 0U; i < msg_len; i++) {
        char c = msg[i];
        if (at_bol && c == '.') {
            rc = nc_smtp_w_putc(&w, '.');
            if (rc != NC_SMTP_OK) return rc;
        }
        rc = nc_smtp_w_putc(&w, c);
        if (rc != NC_SMTP_OK) return rc;
        if (c == '\n') {
            at_bol = true;
        } else {
            at_bol = false;
        }
    }

    if (msg_len == 0U || !at_bol) {
        rc = nc_smtp_w_put(&w, "\r\n", 2U);
        if (rc != NC_SMTP_OK) return rc;
    } else if (msg_len == 1U || msg[msg_len - 2U] != '\r') {
        /* Input ended with bare '\n'; emit CRLF before terminator */
        rc = nc_smtp_w_put(&w, "\r\n", 2U);
        if (rc != NC_SMTP_OK) return rc;
    }

    rc = nc_smtp_w_put(&w, ".\r\n", 3U);
    if (rc != NC_SMTP_OK) return rc;
    return nc_smtp_w_finish(&w, out_len);
}

/*
 * Reverses RFC 5321 §4.5.2 dot-stuffing and strips the terminating `\r\n.\r\n`.
 */
static inline int nc_smtp_dot_unstuff(const char* wire,
                                          size_t wire_len,
                                          char* out,
                                          size_t out_cap,
                                          size_t* out_len) {
    if (!wire || !out) return NC_SMTP_ERR_BAD_ARG;
    if (wire_len < 5U) return NC_SMTP_ERR_MALFORMED;
    if (memcmp(wire + wire_len - 5U, "\r\n.\r\n", 5U) != 0) {
        return NC_SMTP_ERR_MALFORMED;
    }
    /* Body up to and including the CRLF preceding `.\r\n` */
    size_t body_len = wire_len - 3U;
    nc_smtp_writer w = { out, out_cap, 0U };
    bool at_bol = true;

    for (size_t i = 0U; i < body_len; i++) {
        char c = wire[i];
        if (at_bol && c == '.') {
            if (i + 1U < body_len && wire[i + 1U] == '.') {
                /* Skip the stuffed dot, emit the real dot */
                i++;
                c = '.';
            }
        }
        int rc = nc_smtp_w_putc(&w, c);
        if (rc != NC_SMTP_OK) return rc;
        at_bol = (c == '\n');
    }
    return nc_smtp_w_finish(&w, out_len);
}

/* ---------- 4. RFC 5322 + MIME Message Builder ---------- */

typedef struct {
    const char*    filename;
    const char*    content_type;
    const uint8_t* data;
    size_t         data_len;
} nc_smtp_attachment;

typedef struct {
    const char*                   from;
    const char*                   from_name;
    const char* const*            to;
    size_t                        to_count;
    const char* const*            cc;
    size_t                        cc_count;
    const char*                   reply_to;
    const char*                   subject;
    const char*                   date;
    const char*                   message_id;
    const char*                   text_body;
    const char*                   html_body;
    const nc_smtp_attachment* attachments;
    size_t                        attachment_count;
    const char*                   boundary_mixed;
    const char*                   boundary_alt;
} nc_smtp_message;

static inline int nc_smtp_write_addr_list_hdr(nc_smtp_writer* w,
                                                  const char* name,
                                                  const char* const* addrs,
                                                  size_t count) {
    int rc = nc_smtp_w_puts(w, name);
    if (rc != NC_SMTP_OK) return rc;
    rc = nc_smtp_w_puts(w, ": ");
    if (rc != NC_SMTP_OK) return rc;
    for (size_t i = 0U; i < count; i++) {
        if (!nc_smtp_is_valid_address(addrs[i])) {
            return NC_SMTP_ERR_INJECTION;
        }
        if (i > 0U) {
            rc = nc_smtp_w_puts(w, ", ");
            if (rc != NC_SMTP_OK) return rc;
        }
        rc = nc_smtp_w_putc(w, '<');
        if (rc != NC_SMTP_OK) return rc;
        rc = nc_smtp_w_puts(w, addrs[i]);
        if (rc != NC_SMTP_OK) return rc;
        rc = nc_smtp_w_putc(w, '>');
        if (rc != NC_SMTP_OK) return rc;
    }
    return nc_smtp_w_put(w, "\r\n", 2U);
}

static inline int nc_smtp_write_text_part(nc_smtp_writer* w,
                                              const char* content_type,
                                              const char* body) {
    int rc = nc_smtp_w_puts(w, "Content-Type: ");
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(w, content_type);
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(w, "; charset=UTF-8\r\n");
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(w, "Content-Transfer-Encoding: 8bit\r\n\r\n");
    if (rc == NC_SMTP_OK && body) {
        size_t blen = strlen(body);
        rc = nc_smtp_w_put(w, body, blen);
        if (rc == NC_SMTP_OK && (blen < 2U || body[blen - 2U] != '\r' || body[blen - 1U] != '\n')) {
            rc = nc_smtp_w_put(w, "\r\n", 2U);
        }
    }
    return rc;
}

static inline int nc_smtp_build_message(const nc_smtp_message* msg,
                                            char* out,
                                            size_t out_cap,
                                            size_t* out_len) {
    if (!msg || !out || !msg->from || !msg->to || msg->to_count == 0U) {
        return NC_SMTP_ERR_BAD_ARG;
    }
    if (!nc_smtp_is_valid_address(msg->from)) {
        return NC_SMTP_ERR_INJECTION;
    }
    if (msg->from_name && !nc_smtp_is_valid_header_param(msg->from_name)) {
        return NC_SMTP_ERR_INJECTION;
    }
    if (msg->reply_to && !nc_smtp_is_valid_address(msg->reply_to)) {
        return NC_SMTP_ERR_INJECTION;
    }
    if (msg->subject && !nc_smtp_is_valid_header_value(msg->subject)) {
        return NC_SMTP_ERR_INJECTION;
    }
    if (msg->date && !nc_smtp_is_valid_header_value(msg->date)) {
        return NC_SMTP_ERR_INJECTION;
    }
    if (msg->message_id && !nc_smtp_is_valid_header_value(msg->message_id)) {
        return NC_SMTP_ERR_INJECTION;
    }

    const char* b_mixed = msg->boundary_mixed ? msg->boundary_mixed : NC_SMTP_DEFAULT_BOUNDARY_MIXED;
    const char* b_alt   = msg->boundary_alt   ? msg->boundary_alt   : NC_SMTP_DEFAULT_BOUNDARY_ALT;
    if (!nc_smtp_is_valid_header_param(b_mixed) || !nc_smtp_is_valid_header_param(b_alt)) {
        return NC_SMTP_ERR_INJECTION;
    }

    nc_smtp_writer w = { out, out_cap, 0U };
    int rc = NC_SMTP_OK;

    /* From */
    rc = nc_smtp_w_puts(&w, "From: ");
    if (rc == NC_SMTP_OK && msg->from_name && msg->from_name[0] != '\0') {
        rc = nc_smtp_w_putc(&w, '"');
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, msg->from_name);
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "\" ");
    }
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_putc(&w, '<');
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, msg->from);
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, ">\r\n");
    if (rc != NC_SMTP_OK) return rc;

    /* To */
    rc = nc_smtp_write_addr_list_hdr(&w, "To", msg->to, msg->to_count);
    if (rc != NC_SMTP_OK) return rc;

    /* Cc */
    if (msg->cc && msg->cc_count > 0U) {
        rc = nc_smtp_write_addr_list_hdr(&w, "Cc", msg->cc, msg->cc_count);
        if (rc != NC_SMTP_OK) return rc;
    }

    /* Reply-To */
    if (msg->reply_to) {
        rc = nc_smtp_w_puts(&w, "Reply-To: <");
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, msg->reply_to);
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, ">\r\n");
        if (rc != NC_SMTP_OK) return rc;
    }

    /* Subject */
    if (msg->subject) {
        rc = nc_smtp_w_puts(&w, "Subject: ");
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, msg->subject);
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_put(&w, "\r\n", 2U);
        if (rc != NC_SMTP_OK) return rc;
    }

    /* Date */
    if (msg->date) {
        rc = nc_smtp_w_puts(&w, "Date: ");
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, msg->date);
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_put(&w, "\r\n", 2U);
        if (rc != NC_SMTP_OK) return rc;
    }

    /* Message-ID */
    if (msg->message_id) {
        rc = nc_smtp_w_puts(&w, "Message-ID: ");
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, msg->message_id);
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_put(&w, "\r\n", 2U);
        if (rc != NC_SMTP_OK) return rc;
    }

    /* MIME-Version */
    rc = nc_smtp_w_puts(&w, "MIME-Version: 1.0\r\n");
    if (rc != NC_SMTP_OK) return rc;

    bool has_text = (msg->text_body != NULL);
    bool has_html = (msg->html_body != NULL);
    bool has_alt  = (has_text && has_html);
    bool has_att  = (msg->attachments != NULL && msg->attachment_count > 0U);

    if (!has_att) {
        if (has_alt) {
            rc = nc_smtp_w_puts(&w, "Content-Type: multipart/alternative; boundary=\"");
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, b_alt);
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "\"\r\n\r\n");
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "--");
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, b_alt);
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "\r\n");
            if (rc == NC_SMTP_OK) rc = nc_smtp_write_text_part(&w, "text/plain", msg->text_body);
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "--");
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, b_alt);
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "\r\n");
            if (rc == NC_SMTP_OK) rc = nc_smtp_write_text_part(&w, "text/html", msg->html_body);
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "--");
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, b_alt);
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "--\r\n");
        } else if (has_html) {
            rc = nc_smtp_write_text_part(&w, "text/html", msg->html_body);
        } else {
            rc = nc_smtp_write_text_part(&w, "text/plain", msg->text_body ? msg->text_body : "");
        }
        if (rc != NC_SMTP_OK) return rc;
        return nc_smtp_w_finish(&w, out_len);
    }

    /* multipart/mixed wrapper for attachments */
    rc = nc_smtp_w_puts(&w, "Content-Type: multipart/mixed; boundary=\"");
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, b_mixed);
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "\"\r\n\r\n");
    if (rc != NC_SMTP_OK) return rc;

    /* Body part inside multipart/mixed */
    if (has_alt || has_text || has_html) {
        rc = nc_smtp_w_puts(&w, "--");
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, b_mixed);
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "\r\n");
        if (rc != NC_SMTP_OK) return rc;

        if (has_alt) {
            rc = nc_smtp_w_puts(&w, "Content-Type: multipart/alternative; boundary=\"");
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, b_alt);
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "\"\r\n\r\n");
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "--");
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, b_alt);
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "\r\n");
            if (rc == NC_SMTP_OK) rc = nc_smtp_write_text_part(&w, "text/plain", msg->text_body);
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "--");
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, b_alt);
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "\r\n");
            if (rc == NC_SMTP_OK) rc = nc_smtp_write_text_part(&w, "text/html", msg->html_body);
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "--");
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, b_alt);
            if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "--\r\n");
        } else if (has_html) {
            rc = nc_smtp_write_text_part(&w, "text/html", msg->html_body);
        } else {
            rc = nc_smtp_write_text_part(&w, "text/plain", msg->text_body);
        }
        if (rc != NC_SMTP_OK) return rc;
    }

    /* Attachment parts */
    for (size_t i = 0U; i < msg->attachment_count; i++) {
        const nc_smtp_attachment* att = &msg->attachments[i];
        const char* ct = att->content_type ? att->content_type : "application/octet-stream";
        const char* fn = att->filename ? att->filename : "attachment.bin";
        if (!nc_smtp_is_valid_header_param(fn) ||
            !nc_smtp_is_valid_header_value(ct)) {
            return NC_SMTP_ERR_INJECTION;
        }
        if (att->data_len > 0U && !att->data) return NC_SMTP_ERR_BAD_ARG;

        rc = nc_smtp_w_puts(&w, "--");
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, b_mixed);
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "\r\nContent-Type: ");
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, ct);
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "; name=\"");
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, fn);
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "\"\r\nContent-Disposition: attachment; filename=\"");
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, fn);
        if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "\"\r\nContent-Transfer-Encoding: base64\r\n\r\n");
        if (rc != NC_SMTP_OK) return rc;

        size_t b64_written = 0U;
        if (att->data_len > 0U) {
            rc = nc_smtp_base64_encode(att->data,
                                           att->data_len,
                                           w.buf + w.len,
                                           w.cap - w.len,
                                           &b64_written,
                                           NC_SMTP_MIME_WRAP);
            if (rc != NC_SMTP_OK) return rc;
            w.len += b64_written;
            rc = nc_smtp_w_put(&w, "\r\n", 2U);
            if (rc != NC_SMTP_OK) return rc;
        }
    }

    rc = nc_smtp_w_puts(&w, "--");
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, b_mixed);
    if (rc == NC_SMTP_OK) rc = nc_smtp_w_puts(&w, "--\r\n");
    if (rc != NC_SMTP_OK) return rc;

    return nc_smtp_w_finish(&w, out_len);
}

/* ---------- 5. Sans-I/O SMTP Client State Machine ---------- */

typedef enum {
    NC_SMTP_ST_WAIT_GREETING = 0,
    NC_SMTP_ST_SEND_EHLO,
    NC_SMTP_ST_WAIT_EHLO,
    NC_SMTP_ST_SEND_STARTTLS,
    NC_SMTP_ST_WAIT_STARTTLS,
    NC_SMTP_ST_TLS_HANDSHAKE,
    NC_SMTP_ST_SEND_EHLO_TLS,
    NC_SMTP_ST_WAIT_EHLO_TLS,
    NC_SMTP_ST_SEND_AUTH_PLAIN,
    NC_SMTP_ST_WAIT_AUTH_PLAIN,
    NC_SMTP_ST_SEND_MAIL_FROM,
    NC_SMTP_ST_WAIT_MAIL_FROM,
    NC_SMTP_ST_SEND_RCPT_TO,
    NC_SMTP_ST_WAIT_RCPT_TO,
    NC_SMTP_ST_SEND_DATA_CMD,
    NC_SMTP_ST_WAIT_DATA_READY,
    NC_SMTP_ST_SEND_DATA_BODY,
    NC_SMTP_ST_WAIT_DATA_ACCEPT,
    NC_SMTP_ST_SEND_QUIT,
    NC_SMTP_ST_WAIT_QUIT,
    NC_SMTP_ST_DONE,
    NC_SMTP_ST_ERROR
} nc_smtp_state;

static inline const char* nc_smtp_state_name(nc_smtp_state st) {
    switch (st) {
        case NC_SMTP_ST_WAIT_GREETING:   return "WAIT_GREETING";
        case NC_SMTP_ST_SEND_EHLO:       return "SEND_EHLO";
        case NC_SMTP_ST_WAIT_EHLO:       return "WAIT_EHLO";
        case NC_SMTP_ST_SEND_STARTTLS:   return "SEND_STARTTLS";
        case NC_SMTP_ST_WAIT_STARTTLS:   return "WAIT_STARTTLS";
        case NC_SMTP_ST_TLS_HANDSHAKE:   return "TLS_HANDSHAKE";
        case NC_SMTP_ST_SEND_EHLO_TLS:   return "SEND_EHLO_TLS";
        case NC_SMTP_ST_WAIT_EHLO_TLS:   return "WAIT_EHLO_TLS";
        case NC_SMTP_ST_SEND_AUTH_PLAIN: return "SEND_AUTH_PLAIN";
        case NC_SMTP_ST_WAIT_AUTH_PLAIN: return "WAIT_AUTH_PLAIN";
        case NC_SMTP_ST_SEND_MAIL_FROM:  return "SEND_MAIL_FROM";
        case NC_SMTP_ST_WAIT_MAIL_FROM:  return "WAIT_MAIL_FROM";
        case NC_SMTP_ST_SEND_RCPT_TO:    return "SEND_RCPT_TO";
        case NC_SMTP_ST_WAIT_RCPT_TO:    return "WAIT_RCPT_TO";
        case NC_SMTP_ST_SEND_DATA_CMD:   return "SEND_DATA_CMD";
        case NC_SMTP_ST_WAIT_DATA_READY: return "WAIT_DATA_READY";
        case NC_SMTP_ST_SEND_DATA_BODY:  return "SEND_DATA_BODY";
        case NC_SMTP_ST_WAIT_DATA_ACCEPT:return "WAIT_DATA_ACCEPT";
        case NC_SMTP_ST_SEND_QUIT:       return "SEND_QUIT";
        case NC_SMTP_ST_WAIT_QUIT:       return "WAIT_QUIT";
        case NC_SMTP_ST_DONE:            return "DONE";
        case NC_SMTP_ST_ERROR:           return "ERROR";
    }
    return "UNKNOWN";
}

typedef struct {
    const char*        ehlo_domain;
    bool               use_starttls;
    bool               require_starttls;
    const char*        auth_user;
    const char*        auth_pass;
    const char*        mail_from;
    const char* const* rcpt_to;
    size_t             rcpt_count;
    const char*        message_bytes;
    size_t             message_len;
} nc_smtp_client_config;

typedef struct {
    nc_smtp_state        state;
    nc_smtp_client_config cfg;
    nc_smtp_reply_parser parser;
    nc_smtp_caps         caps;
    size_t                   rcpt_index;
    bool                     tls_active;
    int                      last_code;
    int                      last_error;
} nc_smtp_client;

static inline int nc_smtp_client_init(nc_smtp_client* c,
                                          const nc_smtp_client_config* cfg) {
    if (!c || !cfg || !cfg->ehlo_domain || !cfg->mail_from ||
        !cfg->rcpt_to || cfg->rcpt_count == 0U ||
        (cfg->message_len > 0U && !cfg->message_bytes)) {
        return NC_SMTP_ERR_BAD_ARG;
    }
    if (!nc_smtp_is_valid_ehlo_domain(cfg->ehlo_domain)) {
        return NC_SMTP_ERR_INJECTION;
    }
    if (cfg->mail_from[0] != '\0' && !nc_smtp_is_valid_address(cfg->mail_from)) {
        return NC_SMTP_ERR_INJECTION;
    }
    for (size_t i = 0U; i < cfg->rcpt_count; i++) {
        if (!nc_smtp_is_valid_address(cfg->rcpt_to[i])) {
            return NC_SMTP_ERR_INJECTION;
        }
    }
    memset(c, 0, sizeof(*c));
    c->state = NC_SMTP_ST_WAIT_GREETING;
    c->cfg = *cfg;
    nc_smtp_reply_parser_init(&c->parser);
    return NC_SMTP_OK;
}

static inline bool nc_smtp_client_is_done(const nc_smtp_client* c) {
    return c && c->state == NC_SMTP_ST_DONE;
}

static inline bool nc_smtp_client_is_error(const nc_smtp_client* c) {
    return c && c->state == NC_SMTP_ST_ERROR;
}

static inline int nc_smtp_client_next_output(nc_smtp_client* c,
                                                 char* out,
                                                 size_t out_cap,
                                                 size_t* out_len) {
    if (!c || !out || !out_len) return NC_SMTP_ERR_BAD_ARG;
    *out_len = 0U;
    int rc = NC_SMTP_OK;

    switch (c->state) {
        case NC_SMTP_ST_SEND_EHLO:
            rc = nc_smtp_encode_ehlo(c->cfg.ehlo_domain, out, out_cap, out_len);
            if (rc == NC_SMTP_OK) c->state = NC_SMTP_ST_WAIT_EHLO;
            return rc;

        case NC_SMTP_ST_SEND_STARTTLS:
            rc = nc_smtp_encode_starttls(out, out_cap, out_len);
            if (rc == NC_SMTP_OK) c->state = NC_SMTP_ST_WAIT_STARTTLS;
            return rc;

        case NC_SMTP_ST_SEND_EHLO_TLS:
            rc = nc_smtp_encode_ehlo(c->cfg.ehlo_domain, out, out_cap, out_len);
            if (rc == NC_SMTP_OK) c->state = NC_SMTP_ST_WAIT_EHLO_TLS;
            return rc;

        case NC_SMTP_ST_SEND_AUTH_PLAIN:
            rc = nc_smtp_encode_auth_plain(NULL,
                                               c->cfg.auth_user,
                                               c->cfg.auth_pass,
                                               out,
                                               out_cap,
                                               out_len);
            if (rc == NC_SMTP_OK) c->state = NC_SMTP_ST_WAIT_AUTH_PLAIN;
            return rc;

        case NC_SMTP_ST_SEND_MAIL_FROM:
            rc = nc_smtp_encode_mail_from(c->cfg.mail_from,
                                              c->caps.size ? (uint64_t)c->cfg.message_len : 0U,
                                              c->caps.eightbitmime,
                                              out,
                                              out_cap,
                                              out_len);
            if (rc == NC_SMTP_OK) c->state = NC_SMTP_ST_WAIT_MAIL_FROM;
            return rc;

        case NC_SMTP_ST_SEND_RCPT_TO:
            rc = nc_smtp_encode_rcpt_to(c->cfg.rcpt_to[c->rcpt_index],
                                            out,
                                            out_cap,
                                            out_len);
            if (rc == NC_SMTP_OK) c->state = NC_SMTP_ST_WAIT_RCPT_TO;
            return rc;

        case NC_SMTP_ST_SEND_DATA_CMD:
            rc = nc_smtp_encode_data(out, out_cap, out_len);
            if (rc == NC_SMTP_OK) c->state = NC_SMTP_ST_WAIT_DATA_READY;
            return rc;

        case NC_SMTP_ST_SEND_DATA_BODY:
            rc = nc_smtp_dot_stuff(c->cfg.message_bytes,
                                       c->cfg.message_len,
                                       out,
                                       out_cap,
                                       out_len);
            if (rc == NC_SMTP_OK) c->state = NC_SMTP_ST_WAIT_DATA_ACCEPT;
            return rc;

        case NC_SMTP_ST_SEND_QUIT:
            rc = nc_smtp_encode_quit(out, out_cap, out_len);
            if (rc == NC_SMTP_OK) c->state = NC_SMTP_ST_WAIT_QUIT;
            return rc;

        default:
            /* Waiting for server input, TLS handshake, done, or error */
            return NC_SMTP_OK;
    }
}

static inline int nc_smtp_client_tls_ready(nc_smtp_client* c) {
    if (!c || c->state != NC_SMTP_ST_TLS_HANDSHAKE) {
        return NC_SMTP_ERR_BAD_STATE;
    }
    c->tls_active = true;
    memset(&c->caps, 0, sizeof(c->caps));
    nc_smtp_reply_parser_init(&c->parser);
    c->state = NC_SMTP_ST_SEND_EHLO_TLS;
    return NC_SMTP_OK;
}

static inline int nc_smtp_client_fail(nc_smtp_client* c, int err) {
    c->last_error = err;
    c->state = NC_SMTP_ST_ERROR;
    return err;
}

static inline int nc_smtp_client_after_ehlo(nc_smtp_client* c) {
    if (!c->tls_active && c->cfg.use_starttls) {
        if (c->caps.starttls) {
            c->state = NC_SMTP_ST_SEND_STARTTLS;
            return NC_SMTP_OK;
        }
        if (c->cfg.require_starttls) {
            return nc_smtp_client_fail(c, NC_SMTP_ERR_PROTOCOL);
        }
    }
    if (c->caps.size && c->caps.max_size > 0U &&
        (uint64_t)c->cfg.message_len > c->caps.max_size) {
        return nc_smtp_client_fail(c, NC_SMTP_ERR_SIZE);
    }
    if (c->cfg.auth_user && c->cfg.auth_pass) {
        if (!c->caps.auth_plain) {
            return nc_smtp_client_fail(c, NC_SMTP_ERR_PROTOCOL);
        }
        c->state = NC_SMTP_ST_SEND_AUTH_PLAIN;
        return NC_SMTP_OK;
    }
    c->state = NC_SMTP_ST_SEND_MAIL_FROM;
    return NC_SMTP_OK;
}

static inline int nc_smtp_client_feed_input(nc_smtp_client* c,
                                                const char* data,
                                                size_t len,
                                                size_t* consumed) {
    if (!c || (len > 0U && !data)) return NC_SMTP_ERR_BAD_ARG;
    if (consumed) *consumed = 0U;

    nc_smtp_reply reply;
    int rc = nc_smtp_reply_parser_feed(&c->parser, data, len, consumed, &reply);
    if (rc == NC_SMTP_NEED_MORE) return NC_SMTP_NEED_MORE;
    if (rc != NC_SMTP_OK) return nc_smtp_client_fail(c, rc);

    c->last_code = reply.code;

    switch (c->state) {
        case NC_SMTP_ST_WAIT_GREETING:
            if (reply.code != 220) return nc_smtp_client_fail(c, NC_SMTP_ERR_PROTOCOL);
            c->state = NC_SMTP_ST_SEND_EHLO;
            return NC_SMTP_OK;

        case NC_SMTP_ST_WAIT_EHLO:
        case NC_SMTP_ST_WAIT_EHLO_TLS:
            if (reply.code != 250) return nc_smtp_client_fail(c, NC_SMTP_ERR_PROTOCOL);
            c->caps = reply.caps;
            return nc_smtp_client_after_ehlo(c);

        case NC_SMTP_ST_WAIT_STARTTLS:
            if (reply.code != 220) return nc_smtp_client_fail(c, NC_SMTP_ERR_PROTOCOL);
            c->state = NC_SMTP_ST_TLS_HANDSHAKE;
            return NC_SMTP_OK;

        case NC_SMTP_ST_WAIT_AUTH_PLAIN:
            if (reply.code != 235) return nc_smtp_client_fail(c, NC_SMTP_ERR_PROTOCOL);
            c->state = NC_SMTP_ST_SEND_MAIL_FROM;
            return NC_SMTP_OK;

        case NC_SMTP_ST_WAIT_MAIL_FROM:
            if (reply.code != 250) return nc_smtp_client_fail(c, NC_SMTP_ERR_PROTOCOL);
            c->rcpt_index = 0U;
            c->state = NC_SMTP_ST_SEND_RCPT_TO;
            return NC_SMTP_OK;

        case NC_SMTP_ST_WAIT_RCPT_TO:
            if (reply.code != 250 && reply.code != 251) {
                return nc_smtp_client_fail(c, NC_SMTP_ERR_PROTOCOL);
            }
            c->rcpt_index++;
            if (c->rcpt_index < c->cfg.rcpt_count) {
                c->state = NC_SMTP_ST_SEND_RCPT_TO;
            } else {
                c->state = NC_SMTP_ST_SEND_DATA_CMD;
            }
            return NC_SMTP_OK;

        case NC_SMTP_ST_WAIT_DATA_READY:
            if (reply.code != 354) return nc_smtp_client_fail(c, NC_SMTP_ERR_PROTOCOL);
            c->state = NC_SMTP_ST_SEND_DATA_BODY;
            return NC_SMTP_OK;

        case NC_SMTP_ST_WAIT_DATA_ACCEPT:
            if (reply.code != 250) return nc_smtp_client_fail(c, NC_SMTP_ERR_PROTOCOL);
            c->state = NC_SMTP_ST_SEND_QUIT;
            return NC_SMTP_OK;

        case NC_SMTP_ST_WAIT_QUIT:
            if (reply.code != 221) return nc_smtp_client_fail(c, NC_SMTP_ERR_PROTOCOL);
            c->state = NC_SMTP_ST_DONE;
            return NC_SMTP_OK;

        default:
            return nc_smtp_client_fail(c, NC_SMTP_ERR_BAD_STATE);
    }
}

#ifdef __cplusplus
}
#endif

#endif /* NC_SMTP_MIME_H */
