/*
 * tests/test_tls_server.c
 *
 * Verifies runtime/nc_tls_server.h end-to-end on a real loopback TLS 1.3
 * handshake:
 *   - Ephemeral self-signed EC P-256 certificate/key generation via OpenSSL EVP/X509
 *   - Custom CA bundle verification (passes on matching CA, fails on wrong CA)
 *   - ALPN negotiation ("h2" and "http/1.1", server preference, and no-ALPN)
 *   - Full read/write echo, graceful shutdown, and zero-leak cleanup
 *
 * Build & run (with OpenSSL):
 *   cc -std=c99 -Wall -Wextra -Werror -fsanitize=address,undefined -pthread \
 *      -DNC_TLS_ENABLE_OPENSSL -I runtime tests/test_tls_server.c -lssl -lcrypto
 */

#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif

#include "nc_tls_server.h"

#include <assert.h>
#include <errno.h>
#include <netinet/in.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#ifdef NC_TLS_ENABLE_OPENSSL
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static int add_x509_ext(X509* cert, X509* issuer, int nid, const char* value) {
    X509V3_CTX ctx;
    X509_EXTENSION* ext;
    X509V3_set_ctx_nodb(&ctx);
    X509V3_set_ctx(&ctx, issuer, cert, NULL, NULL, 0);
    ext = X509V3_EXT_conf_nid(NULL, &ctx, nid, (char*)value);
    if (!ext) return -1;
    if (X509_add_ext(cert, ext, -1) != 1) {
        X509_EXTENSION_free(ext);
        return -1;
    }
    X509_EXTENSION_free(ext);
    return 0;
}

static int generate_self_signed_pem(
    const char* cert_path,
    const char* key_path,
    const char* common_name
) {
    EVP_PKEY* pkey = NULL;
    X509* x509 = NULL;
    X509_NAME* name = NULL;
    FILE* f_key = NULL;
    FILE* f_cert = NULL;
    int rc = -1;

    pkey = EVP_PKEY_Q_keygen(NULL, NULL, "EC", "P-256");
    if (!pkey) goto done;

    x509 = X509_new();
    if (!x509) goto done;

    if (X509_set_version(x509, 2L) != 1) goto done; /* X.509 v3 */
    if (ASN1_INTEGER_set(X509_get_serialNumber(x509), 1L) != 1) goto done;
    if (!X509_gmtime_adj(X509_getm_notBefore(x509), -60L)) goto done;
    if (!X509_gmtime_adj(X509_getm_notAfter(x509), 3600L)) goto done;
    if (X509_set_pubkey(x509, pkey) != 1) goto done;

    name = X509_get_subject_name(x509);
    if (!name) goto done;
    if (X509_NAME_add_entry_by_txt(
            name, "CN", MBSTRING_ASC,
            (const unsigned char*)common_name, -1, -1, 0) != 1) {
        goto done;
    }
    if (X509_set_issuer_name(x509, name) != 1) goto done;

    if (add_x509_ext(x509, x509, NID_basic_constraints, "critical,CA:TRUE") != 0) goto done;
    if (add_x509_ext(x509, x509, NID_subject_alt_name, "DNS:localhost,IP:127.0.0.1") != 0) goto done;

    if (X509_sign(x509, pkey, EVP_sha256()) <= 0) goto done;

    f_cert = fopen(cert_path, "wb");
    if (!f_cert) goto done;
    if (PEM_write_X509(f_cert, x509) != 1) goto done;
    if (fclose(f_cert) != 0) {
        f_cert = NULL;
        goto done;
    }
    f_cert = NULL;

    if (key_path) {
        f_key = fopen(key_path, "wb");
        if (!f_key) goto done;
        if (PEM_write_PrivateKey(f_key, pkey, NULL, NULL, 0, NULL, NULL) != 1) goto done;
        if (fclose(f_key) != 0) {
            f_key = NULL;
            goto done;
        }
        f_key = NULL;
    }

    rc = 0;

done:
    if (f_cert) (void)fclose(f_cert);
    if (f_key) (void)fclose(f_key);
    if (x509) X509_free(x509);
    if (pkey) EVP_PKEY_free(pkey);
    return rc;
}

typedef struct {
    nc_tls_sock_t listen_sock;
    nc_tls_server_ctx_t* srv_ctx;
    int expected_conns;
    int handshakes_ok;
    int handshakes_failed;
    char last_alpn[32];
    int last_proto;
} server_args_t;

static void* server_thread_fn(void* arg) {
    server_args_t* sa = (server_args_t*)arg;
    for (int i = 0; i < sa->expected_conns; i++) {
        struct sockaddr_in peer_addr;
        socklen_t peer_len = sizeof(peer_addr);
        nc_tls_sock_t csock = accept(sa->listen_sock, (struct sockaddr*)&peer_addr, &peer_len);
        nc_tls_conn_t* conn = NULL;
        int rc;

        if (csock == NC_TLS_INVALID_SOCK) {
            sa->handshakes_failed++;
            continue;
        }

        rc = nc_tls_server_accept(sa->srv_ctx, csock, &conn);
        if (rc != NC_TLS_OK || !conn) {
            sa->handshakes_failed++;
            nc_tls_close_sock(csock);
            continue;
        }

        sa->last_proto = nc_tls_protocol_version(conn);
        sa->last_alpn[0] = '\0';
        (void)nc_tls_negotiated_alpn(conn, sa->last_alpn, sizeof(sa->last_alpn));

        {
            char req[256];
            int64_t n = nc_tls_read(conn, req, sizeof(req) - 1U);
            if (n > 0) {
                char resp[320];
                int rlen;
                req[n] = '\0';
                rlen = snprintf(resp, sizeof(resp), "%s|%s",
                                sa->last_alpn[0] ? sa->last_alpn : "none", req);
                if (rlen > 0) {
                    (void)nc_tls_write(conn, resp, (size_t)rlen);
                }
            }
        }

        (void)nc_tls_shutdown(conn);
        nc_tls_conn_free(conn);
        nc_tls_close_sock(csock);
        sa->handshakes_ok++;
    }
    return NULL;
}

static int create_loopback_listener(int* out_port) {
    int fd;
    int opt = 1;
    struct sockaddr_in addr;
    socklen_t len = sizeof(addr);

    fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;

    if (bind(fd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
        (void)close(fd);
        return -1;
    }
    if (listen(fd, 8) != 0) {
        (void)close(fd);
        return -1;
    }
    if (getsockname(fd, (struct sockaddr*)&addr, &len) != 0) {
        (void)close(fd);
        return -1;
    }
    *out_port = (int)ntohs(addr.sin_port);
    return fd;
}

static int run_single_client_case(
    int port,
    const char* ca_path,
    const char* const* alpn_protos,
    size_t alpn_count,
    const char* expected_alpn,
    const char* payload
) {
    nc_tls_conn_t* conn = NULL;
    char alpn[32];
    char buf[320];
    char expected_reply[320];
    int alpn_len;
    int64_t wn;
    int64_t rn;
    int rc;

    rc = nc_tls_client_connect_ca(
        "127.0.0.1",
        port,
        ca_path,
        alpn_protos,
        alpn_count,
        1,
        NC_TLS_PROTO_TLS1_3,
        &conn
    );
    assert(rc == NC_TLS_OK);
    assert(conn != NULL);
    assert(nc_tls_protocol_version(conn) == NC_TLS_PROTO_TLS1_3);
    assert(nc_tls_verify_result(conn) == NC_TLS_OK);

    alpn[0] = '\0';
    alpn_len = nc_tls_negotiated_alpn(conn, alpn, sizeof(alpn));
    assert(alpn_len == (int)strlen(expected_alpn));
    assert(strcmp(alpn, expected_alpn) == 0);

    wn = nc_tls_write(conn, payload, strlen(payload));
    assert(wn == (int64_t)strlen(payload));

    rn = nc_tls_read(conn, buf, sizeof(buf) - 1U);
    assert(rn > 0);
    buf[rn] = '\0';

    snprintf(expected_reply, sizeof(expected_reply), "%s|%s",
             expected_alpn[0] ? expected_alpn : "none", payload);
    assert(strcmp(buf, expected_reply) == 0);

    (void)nc_tls_shutdown(conn);
    nc_tls_conn_free(conn);
    return 0;
}

static void test_alpn_encode_and_invalid_args(void) {
    unsigned char wire[32];
    size_t wire_len = 0U;
    const char* protos[] = { "h2", "http/1.1" };
    const unsigned char expected[] = { 2, 'h', '2', 8, 'h', 't', 't', 'p', '/', '1', '.', '1' };
    nc_tls_server_ctx_t* srv = NULL;
    nc_tls_conn_t* conn = NULL;

    assert(nc_tls_alpn_encode_list(protos, 2U, wire, sizeof(wire), &wire_len) == NC_TLS_OK);
    assert(wire_len == sizeof(expected));
    assert(memcmp(wire, expected, sizeof(expected)) == 0);

    /* Buffer too small */
    assert(nc_tls_alpn_encode_list(protos, 2U, wire, 4U, &wire_len) == NC_TLS_ERR_BAD_ARG);
    /* NULL outputs */
    assert(nc_tls_server_ctx_new(NULL, NULL, NC_TLS_PROTO_TLS1_3, 1, &srv) == NC_TLS_ERR_BAD_ARG);
    assert(nc_tls_server_accept(NULL, NC_TLS_INVALID_SOCK, &conn) == NC_TLS_ERR_BAD_ARG);
    assert(nc_tls_client_connect_ca(NULL, 443, NULL, NULL, 0U, 1, NC_TLS_PROTO_TLS1_3, &conn) == NC_TLS_ERR_BAD_ARG);
    assert(nc_tls_negotiated_alpn(NULL, NULL, 0U) == NC_TLS_ERR_BAD_ARG);
    assert(nc_tls_protocol_version(NULL) == 0);
    nc_tls_server_ctx_free(NULL);
    nc_tls_conn_free(NULL);
}

int main(void) {
    const char* tmp_root = getenv("TMPDIR");
    char tmpdir[256];
    char cert_path[512];
    char key_path[512];
    char wrong_ca_path[512];
    int listen_fd = -1;
    int port = 0;
    nc_tls_server_ctx_t* srv_ctx = NULL;
    pthread_t th;
    server_args_t sa;
    int rc;

    test_alpn_encode_and_invalid_args();

    if (!tmp_root || tmp_root[0] == '\0') tmp_root = "/tmp";
    snprintf(tmpdir, sizeof(tmpdir), "%s/nc_tls_test_XXXXXX", tmp_root);
    if (!mkdtemp(tmpdir)) {
        perror("mkdtemp");
        return 1;
    }
    snprintf(cert_path, sizeof(cert_path), "%s/server_cert.pem", tmpdir);
    snprintf(key_path, sizeof(key_path), "%s/server_key.pem", tmpdir);
    snprintf(wrong_ca_path, sizeof(wrong_ca_path), "%s/wrong_ca.pem", tmpdir);

    assert(generate_self_signed_pem(cert_path, key_path, "localhost") == 0);
    assert(generate_self_signed_pem(wrong_ca_path, NULL, "untrusted-ca") == 0);

    listen_fd = create_loopback_listener(&port);
    assert(listen_fd >= 0);

    rc = nc_tls_server_ctx_new(cert_path, key_path, NC_TLS_PROTO_TLS1_3, 1, &srv_ctx);
    assert(rc == NC_TLS_OK);
    assert(srv_ctx != NULL);

    /* Phase 1: server prefers h2 (3 conns: h2, http/1.1, wrong CA failure, no ALPN -> 4 total) */
    memset(&sa, 0, sizeof(sa));
    sa.listen_sock = listen_fd;
    sa.srv_ctx = srv_ctx;
    sa.expected_conns = 4;
    assert(pthread_create(&th, NULL, server_thread_fn, &sa) == 0);

    /* Case 1: Matching CA + ALPN ["h2", "http/1.1"] -> h2 */
    {
        const char* alpn[] = { "h2", "http/1.1" };
        assert(run_single_client_case(port, cert_path, alpn, 2U, "h2", "ping-h2") == 0);
    }

    /* Case 2: Matching CA + ALPN ["http/1.1"] -> http/1.1 */
    {
        const char* alpn[] = { "http/1.1" };
        assert(run_single_client_case(port, cert_path, alpn, 1U, "http/1.1", "ping-h1") == 0);
    }

    /* Case 3: Wrong CA bundle -> must fail verification */
    {
        const char* alpn[] = { "h2", "http/1.1" };
        nc_tls_conn_t* bad_conn = NULL;
        rc = nc_tls_client_connect_ca(
            "127.0.0.1",
            port,
            wrong_ca_path,
            alpn,
            2U,
            1,
            NC_TLS_PROTO_TLS1_3,
            &bad_conn
        );
        assert(rc == NC_TLS_ERR_HANDSHAKE);
        assert(bad_conn == NULL);
    }

    /* Case 4: Matching CA + no ALPN offered -> "" */
    {
        assert(run_single_client_case(port, cert_path, NULL, 0U, "", "ping-noalpn") == 0);
    }

    assert(pthread_join(th, NULL) == 0);
    assert(sa.handshakes_ok == 3);
    assert(sa.handshakes_failed == 1);
    assert(sa.last_proto == NC_TLS_PROTO_TLS1_3);

    /* Phase 2: server prefers http/1.1 */
    assert(nc_tls_server_ctx_set_alpn(srv_ctx, NC_TLS_ALPN_DEFAULT, 0) == NC_TLS_OK);
    memset(&sa, 0, sizeof(sa));
    sa.listen_sock = listen_fd;
    sa.srv_ctx = srv_ctx;
    sa.expected_conns = 1;
    assert(pthread_create(&th, NULL, server_thread_fn, &sa) == 0);
    {
        const char* alpn[] = { "h2", "http/1.1" };
        assert(run_single_client_case(port, cert_path, alpn, 2U, "http/1.1", "ping-prefer-h1") == 0);
    }
    assert(pthread_join(th, NULL) == 0);
    assert(sa.handshakes_ok == 1);
    assert(sa.handshakes_failed == 0);

    nc_tls_server_ctx_free(srv_ctx);
    (void)close(listen_fd);
    (void)unlink(cert_path);
    (void)unlink(key_path);
    (void)unlink(wrong_ca_path);
    (void)rmdir(tmpdir);

    printf("test_tls_server: PASS (TLS 1.3, custom CA pass/fail, ALPN h2/http/1.1/none, server pref)\n");
    return 0;
}

#else /* !NC_TLS_ENABLE_OPENSSL */

int main(void) {
    nc_tls_server_ctx_t* srv = NULL;
    nc_tls_conn_t* conn = NULL;
    char alpn[16];
    assert(nc_tls_server_ctx_new("a", "b", NC_TLS_PROTO_TLS1_3, 1, &srv) == NC_TLS_ERR_DISABLED);
    assert(srv == NULL);
    assert(nc_tls_server_accept(NULL, NC_TLS_INVALID_SOCK, &conn) == NC_TLS_ERR_DISABLED);
    assert(nc_tls_client_connect_ca("127.0.0.1", 443, NULL, NULL, 0U, 1, NC_TLS_PROTO_TLS1_3, &conn) == NC_TLS_ERR_DISABLED);
    assert(nc_tls_negotiated_alpn(NULL, alpn, sizeof(alpn)) == NC_TLS_ERR_DISABLED);
    assert(nc_tls_read(NULL, NULL, 0U) == NC_TLS_ERR_DISABLED);
    assert(nc_tls_write(NULL, NULL, 0U) == NC_TLS_ERR_DISABLED);
    assert(nc_tls_shutdown(NULL) == NC_TLS_ERR_DISABLED);
    nc_tls_server_ctx_free(NULL);
    nc_tls_conn_free(NULL);
    printf("test_tls_server: PASS (stub fallback, OpenSSL disabled)\n");
    return 0;
}

#endif /* NC_TLS_ENABLE_OPENSSL */
