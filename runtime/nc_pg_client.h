#ifndef NC_PG_CLIENT_H
#define NC_PG_CLIENT_H

/*
 * Nomancry Wave 11 #101 — Live TCP PostgreSQL v3.0 Wire Client (Zero-Dep ISO C99)
 * Supports StartupMessage, AuthenticationOk/Cleartext, SimpleQuery ('Q'),
 * Extended Query Parse/Bind/Execute/Sync ('P'/'B'/'E'/'S'), RowDescription ('T'),
 * DataRow ('D'), CommandComplete ('C'), ReadyForQuery ('Z'), ErrorResponse ('E'),
 * and Terminate ('X'). Cross-OS POSIX/Win32 guards, zero -lm, all static inline.
 */

#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

#ifdef _WIN32
  #include <winsock2.h>
  #include <ws2tcpip.h>
  typedef SOCKET nc_pg_sock_t;
  #define NC_PG_INVALID_SOCK INVALID_SOCKET
  static inline void nc_pg_close_sock(nc_pg_sock_t s) { closesocket(s); }
#else
  #include <unistd.h>
  #include <errno.h>
  #include <sys/types.h>
  #include <sys/socket.h>
  #include <sys/time.h>
  #include <netinet/in.h>
  #include <arpa/inet.h>
  #include <netdb.h>
  typedef int nc_pg_sock_t;
  #define NC_PG_INVALID_SOCK (-1)
  static inline void nc_pg_close_sock(nc_pg_sock_t s) { close(s); }
#endif

#define NC_PG_MAX_COLS 16
#define NC_PG_MAX_ROWS 64
#define NC_PG_MAX_CELL 128

typedef struct {
    char name[64];
} nc_pg_col_t;

typedef struct {
    char cells[NC_PG_MAX_COLS][NC_PG_MAX_CELL];
    int  is_null[NC_PG_MAX_COLS];
} nc_pg_row_t;

typedef struct {
    int col_count;
    int row_count;
    nc_pg_col_t cols[NC_PG_MAX_COLS];
    nc_pg_row_t rows[NC_PG_MAX_ROWS];
    char command_tag[64];
    char error_msg[256];
    char tx_status;
} nc_pg_result_t;

typedef struct {
    nc_pg_sock_t fd;
    int connected;
    char tx_status;
    char last_error[256];
} nc_pg_conn_t;

static inline void nc_pg_put_be32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFFu);
    p[1] = (uint8_t)((v >> 16) & 0xFFu);
    p[2] = (uint8_t)((v >> 8) & 0xFFu);
    p[3] = (uint8_t)(v & 0xFFu);
}

static inline void nc_pg_put_be16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFFu);
    p[1] = (uint8_t)(v & 0xFFu);
}

static inline uint32_t nc_pg_get_be32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  | (uint32_t)p[3];
}

static inline uint16_t nc_pg_get_be16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static inline int nc_pg_send_all(nc_pg_sock_t fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        int n = (int)send(fd, (const char *)(buf + sent), (int)(len - sent), 0);
        if (n <= 0) return -1;
        sent += (size_t)n;
    }
    return 0;
}

static inline int nc_pg_recv_exact(nc_pg_sock_t fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        int n = (int)recv(fd, (char *)(buf + got), (int)(len - got), 0);
        if (n <= 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static inline int nc_pg_read_msg(nc_pg_sock_t fd, char *out_type, uint8_t *payload, size_t cap, size_t *out_len) {
    uint8_t hdr[5];
    if (nc_pg_recv_exact(fd, hdr, 5) != 0) return -1;
    *out_type = (char)hdr[0];
    uint32_t mlen = nc_pg_get_be32(hdr + 1);
    if (mlen < 4) return -1;
    size_t plen = (size_t)(mlen - 4u);
    if (plen > cap) return -1;
    if (plen > 0 && nc_pg_recv_exact(fd, payload, plen) != 0) return -1;
    *out_len = plen;
    return 0;
}

static inline void nc_pg_parse_error(const uint8_t *payload, size_t plen, char *out, size_t out_cap) {
    size_t pos = 0;
    out[0] = '\0';
    while (pos < plen && payload[pos] != 0) {
        char code = (char)payload[pos++];
        size_t start = pos;
        while (pos < plen && payload[pos] != 0) pos++;
        size_t slen = pos - start;
        if (pos < plen) pos++;
        if (code == 'M') {
            if (slen >= out_cap) slen = out_cap - 1;
            memcpy(out, payload + start, slen);
            out[slen] = '\0';
            return;
        }
    }
}

static inline int nc_pg_connect(nc_pg_conn_t *conn, const char *host, uint16_t port,
                                    const char *user, const char *database, const char *password,
                                    int timeout_ms) {
    if (!conn || !host || !user || !database) return -1;
    memset(conn, 0, sizeof(*conn));
    conn->fd = NC_PG_INVALID_SOCK;
    conn->tx_status = 'I';

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (inet_pton(AF_INET, host, &addr.sin_addr) != 1) {
        snprintf(conn->last_error, sizeof(conn->last_error), "invalid IPv4 host");
        return -1;
    }

    nc_pg_sock_t fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd == NC_PG_INVALID_SOCK) return -1;

#ifndef _WIN32
    if (timeout_ms > 0) {
        struct timeval tv;
        tv.tv_sec = timeout_ms / 1000;
        tv.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    }
#else
    (void)timeout_ms;
#endif

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        nc_pg_close_sock(fd);
        snprintf(conn->last_error, sizeof(conn->last_error), "tcp connect failed");
        return -1;
    }

    uint8_t buf[512];
    size_t pos = 8;
    size_t ulen = strlen(user), dlen = strlen(database);
    if (pos + 5 + ulen + 1 + 9 + dlen + 2 > sizeof(buf)) {
        nc_pg_close_sock(fd);
        return -1;
    }
    memcpy(buf + pos, "user", 5); pos += 5;
    memcpy(buf + pos, user, ulen + 1); pos += ulen + 1;
    memcpy(buf + pos, "database", 9); pos += 9;
    memcpy(buf + pos, database, dlen + 1); pos += dlen + 1;
    buf[pos++] = 0;
    nc_pg_put_be32(buf, (uint32_t)pos);
    nc_pg_put_be32(buf + 4, 196608u); /* Protocol 3.0 */

    if (nc_pg_send_all(fd, buf, pos) != 0) {
        nc_pg_close_sock(fd);
        return -1;
    }

    uint8_t payload[2048];
    for (;;) {
        char mtype = 0;
        size_t plen = 0;
        if (nc_pg_read_msg(fd, &mtype, payload, sizeof(payload), &plen) != 0) {
            nc_pg_close_sock(fd);
            return -1;
        }
        if (mtype == 'R' && plen >= 4) {
            uint32_t auth_kind = nc_pg_get_be32(payload);
            if (auth_kind == 0) {
                /* AuthenticationOk */
            } else if (auth_kind == 3 && password) {
                /* AuthenticationCleartextPassword */
                size_t pwlen = strlen(password) + 1;
                uint8_t pwmsg[256];
                if (5 + pwlen > sizeof(pwmsg)) { nc_pg_close_sock(fd); return -1; }
                pwmsg[0] = 'p';
                nc_pg_put_be32(pwmsg + 1, (uint32_t)(4 + pwlen));
                memcpy(pwmsg + 5, password, pwlen);
                if (nc_pg_send_all(fd, pwmsg, 5 + pwlen) != 0) {
                    nc_pg_close_sock(fd);
                    return -1;
                }
            } else {
                nc_pg_close_sock(fd);
                snprintf(conn->last_error, sizeof(conn->last_error), "unsupported auth kind %u", auth_kind);
                return -1;
            }
        } else if (mtype == 'Z' && plen >= 1) {
            conn->tx_status = (char)payload[0];
            conn->fd = fd;
            conn->connected = 1;
            return 0;
        } else if (mtype == 'E') {
            nc_pg_parse_error(payload, plen, conn->last_error, sizeof(conn->last_error));
            nc_pg_close_sock(fd);
            return -1;
        }
        /* Ignore ParameterStatus ('S'), BackendKeyData ('K'), Notice ('N') */
    }
}

static inline int nc_pg_collect_response(nc_pg_conn_t *conn, nc_pg_result_t *res) {
    uint8_t payload[8192];
    int got_error = 0;
    memset(res, 0, sizeof(*res));
    for (;;) {
        char mtype = 0;
        size_t plen = 0;
        if (nc_pg_read_msg(conn->fd, &mtype, payload, sizeof(payload), &plen) != 0) return -1;
        if (mtype == 'T' && plen >= 2) {
            uint16_t ncols = nc_pg_get_be16(payload);
            size_t p = 2;
            res->col_count = (int)(ncols > NC_PG_MAX_COLS ? NC_PG_MAX_COLS : ncols);
            for (uint16_t i = 0; i < ncols && p < plen; i++) {
                size_t start = p;
                while (p < plen && payload[p] != 0) p++;
                size_t nlen = p - start;
                if (p < plen) p++;
                if (i < NC_PG_MAX_COLS) {
                    if (nlen >= sizeof(res->cols[i].name)) nlen = sizeof(res->cols[i].name) - 1;
                    memcpy(res->cols[i].name, payload + start, nlen);
                    res->cols[i].name[nlen] = '\0';
                }
                p += 18; /* table OID + attr + type OID + size + mod + fmt */
            }
        } else if (mtype == 'D' && plen >= 2) {
            uint16_t ncols = nc_pg_get_be16(payload);
            size_t p = 2;
            if (res->row_count < NC_PG_MAX_ROWS) {
                nc_pg_row_t *row = &res->rows[res->row_count++];
                for (uint16_t i = 0; i < ncols && p + 4 <= plen; i++) {
                    int32_t flen = (int32_t)nc_pg_get_be32(payload + p);
                    p += 4;
                    if (flen < 0) {
                        if (i < NC_PG_MAX_COLS) row->is_null[i] = 1;
                    } else {
                        if (p + (size_t)flen > plen) break;
                        if (i < NC_PG_MAX_COLS) {
                            size_t cpy = (size_t)flen;
                            if (cpy >= NC_PG_MAX_CELL) cpy = NC_PG_MAX_CELL - 1;
                            memcpy(row->cells[i], payload + p, cpy);
                            row->cells[i][cpy] = '\0';
                            row->is_null[i] = 0;
                        }
                        p += (size_t)flen;
                    }
                }
            }
        } else if (mtype == 'C') {
            size_t cpy = plen;
            if (cpy >= sizeof(res->command_tag)) cpy = sizeof(res->command_tag) - 1;
            memcpy(res->command_tag, payload, cpy);
            res->command_tag[cpy] = '\0';
        } else if (mtype == 'E') {
            nc_pg_parse_error(payload, plen, res->error_msg, sizeof(res->error_msg));
            got_error = 1;
        } else if (mtype == 'Z' && plen >= 1) {
            res->tx_status = (char)payload[0];
            conn->tx_status = res->tx_status;
            return got_error ? -1 : 0;
        }
    }
}

static inline int nc_pg_query(nc_pg_conn_t *conn, const char *sql, nc_pg_result_t *res) {
    if (!conn || !conn->connected || !sql || !res) return -1;
    size_t slen = strlen(sql) + 1;
    uint8_t *msg = (uint8_t *)malloc(5 + slen);
    if (!msg) return -1;
    msg[0] = 'Q';
    nc_pg_put_be32(msg + 1, (uint32_t)(4 + slen));
    memcpy(msg + 5, sql, slen);
    int rc = nc_pg_send_all(conn->fd, msg, 5 + slen);
    free(msg);
    if (rc != 0) return -1;
    return nc_pg_collect_response(conn, res);
}

static inline int nc_pg_exec_params(nc_pg_conn_t *conn, const char *sql,
                                        int nparams, const char **params,
                                        nc_pg_result_t *res) {
    if (!conn || !conn->connected || !sql || !res || nparams < 0 || nparams > 16) return -1;
    uint8_t buf[4096];
    size_t pos = 0;
    size_t slen = strlen(sql) + 1;

    /* Parse ('P') */
    size_t p_body = 1 + slen + 2;
    if (pos + 5 + p_body > sizeof(buf)) return -1;
    buf[pos++] = 'P';
    nc_pg_put_be32(buf + pos, (uint32_t)(4 + p_body)); pos += 4;
    buf[pos++] = 0; /* unnamed stmt */
    memcpy(buf + pos, sql, slen); pos += slen;
    nc_pg_put_be16(buf + pos, 0); pos += 2;

    /* Bind ('B') */
    size_t b_start = pos;
    buf[pos++] = 'B';
    pos += 4; /* length placeholder */
    buf[pos++] = 0; /* portal */
    buf[pos++] = 0; /* stmt */
    nc_pg_put_be16(buf + pos, 0); pos += 2; /* param format codes */
    nc_pg_put_be16(buf + pos, (uint16_t)nparams); pos += 2;
    for (int i = 0; i < nparams; i++) {
        if (!params || !params[i]) {
            nc_pg_put_be32(buf + pos, 0xFFFFFFFFu); pos += 4;
        } else {
            size_t vl = strlen(params[i]);
            if (pos + 4 + vl + 32 > sizeof(buf)) return -1;
            nc_pg_put_be32(buf + pos, (uint32_t)vl); pos += 4;
            memcpy(buf + pos, params[i], vl); pos += vl;
        }
    }
    nc_pg_put_be16(buf + pos, 0); pos += 2; /* result format codes */
    nc_pg_put_be32(buf + b_start + 1, (uint32_t)(pos - b_start - 1));

    /* Execute ('E') + Sync ('S') */
    buf[pos++] = 'E';
    nc_pg_put_be32(buf + pos, 9u); pos += 4;
    buf[pos++] = 0;
    nc_pg_put_be32(buf + pos, 0u); pos += 4;
    buf[pos++] = 'S';
    nc_pg_put_be32(buf + pos, 4u); pos += 4;

    if (nc_pg_send_all(conn->fd, buf, pos) != 0) return -1;
    return nc_pg_collect_response(conn, res);
}

static inline void nc_pg_close(nc_pg_conn_t *conn) {
    if (!conn || !conn->connected) return;
    uint8_t term[5];
    term[0] = 'X';
    nc_pg_put_be32(term + 1, 4u);
    (void)nc_pg_send_all(conn->fd, term, 5);
    nc_pg_close_sock(conn->fd);
    conn->fd = NC_PG_INVALID_SOCK;
    conn->connected = 0;
}

#endif /* NC_PG_CLIENT_H */
