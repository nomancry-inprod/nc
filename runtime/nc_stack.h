#ifndef ISURUS_STACK_H
#define ISURUS_STACK_H

/*
 * Isurus Unified Single-Include Runtime SDK (Wave 8 #78)
 *
 * Strict ISO C99, header-only, all functions static inline, zero external
 * dependencies, no -lm required.
 *
 * Bundles nc_rt.h plus all 53 standalone production runtime headers
 * (54 headers total). Codegen-only PQC wrapper headers that depend on
 * generated typedefs (nc_hybrid_sig.h, nc_hybrid_sig_core.h,
 * nc_mldsa.h, nc_mlkem.h, nc_xwing.h, nc_xwing_core.h)
 * are intentionally excluded.
 *
 * Opt-out subsystem macros (define before including this header):
 *   ISURUS_STACK_NO_NETWORK
 *   ISURUS_STACK_NO_STORAGE
 *   ISURUS_STACK_NO_AUTH
 *   ISURUS_STACK_NO_MESSAGING
 *   ISURUS_STACK_NO_OBSERVABILITY
 *   ISURUS_STACK_NO_FINTECH
 */

/* Always include core runtime first (sets POSIX/Darwin/Win32 feature guards). */
#include "nc_rt.h"

/* Core / always-on standalone modules (16 headers). */
#include "nc_config.h"
#include "nc_compress.h"
#include "nc_consistent_hash.h"
#include "nc_crdt.h"
#include "nc_crypto_audited.h"
#include "nc_dlock_lease.h"
#include "nc_feature_flags.h"
#include "nc_geo.h"
#include "nc_jobs.h"
#include "nc_json_schema_patch.h"
#include "nc_raft_core.h"
#include "nc_ratelimit_cb.h"
#include "nc_scheduler.h"
#include "nc_shutdown.h"
#include "nc_simd.h"
#include "nc_sketches.h"

/* Network subsystem (11 headers). */
#ifndef ISURUS_STACK_NO_NETWORK
#define ISURUS_STACK_HAS_NETWORK 1
#include "nc_dns_wire.h"
#include "nc_graphql.h"
#include "nc_grpc.h"
#include "nc_h2_mux.h"
#include "nc_h2_proto.h"
#include "nc_multipart.h"
#include "nc_quic_h3.h"
#include "nc_reactor_net.h"
#include "nc_sse.h"
#include "nc_tls_server.h"
#include "nc_ws_full.h"
#else
#define ISURUS_STACK_HAS_NETWORK 0
#endif

/* Storage subsystem (9 headers). */
#ifndef ISURUS_STACK_NO_STORAGE
#define ISURUS_STACK_HAS_STORAGE 1
#include "nc_bm25_search.h"
#include "nc_cache_resp.h"
#include "nc_db_pool.h"
#include "nc_lsm_kv.h"
#include "nc_migrate.h"
#include "nc_mysql_wire.h"
#include "nc_pg_wire.h"
#include "nc_s3_sigv4.h"
#include "nc_tsdb.h"
#else
#define ISURUS_STACK_HAS_STORAGE 0
#endif

/* Auth subsystem (7 headers). */
#ifndef ISURUS_STACK_NO_AUTH
#define ISURUS_STACK_HAS_AUTH 1
#include "nc_ed25519.h"
#include "nc_jwt_jwks.h"
#include "nc_oauth2_oidc.h"
#include "nc_rbac_abac.h"
#include "nc_webauthn.h"
#include "nc_webhook_sec.h"
#include "nc_x509_der.h"
#else
#define ISURUS_STACK_HAS_AUTH 0
#endif

/* Messaging subsystem (5 headers). */
#ifndef ISURUS_STACK_NO_MESSAGING
#define ISURUS_STACK_HAS_MESSAGING 1
#include "nc_amqp_wire.h"
#include "nc_kafka_wire.h"
#include "nc_mqtt_wire.h"
#include "nc_nats_wire.h"
#include "nc_smtp_mime.h"
#else
#define ISURUS_STACK_HAS_MESSAGING 0
#endif

/* Observability subsystem (3 headers). */
#ifndef ISURUS_STACK_NO_OBSERVABILITY
#define ISURUS_STACK_HAS_OBSERVABILITY 1
#include "nc_heap_prof.h"
#include "nc_log_otel.h"
#include "nc_metrics.h"
#else
#define ISURUS_STACK_HAS_OBSERVABILITY 0
#endif

/* Fintech subsystem (2 headers). */
#ifndef ISURUS_STACK_NO_FINTECH
#define ISURUS_STACK_HAS_FINTECH 1
#include "nc_ledger.h"
#include "nc_saga_outbox.h"
#else
#define ISURUS_STACK_HAS_FINTECH 0
#endif

#define ISURUS_STACK_VERSION_STR "isurus-stack-1.1.0"

/* Total enabled runtime headers (1 nc_rt.h + 16 core + enabled subsystems). */
#define ISURUS_STACK_MODULE_COUNT \
    (1 + 16 \
     + (ISURUS_STACK_HAS_NETWORK ? 11 : 0) \
     + (ISURUS_STACK_HAS_STORAGE ? 9 : 0) \
     + (ISURUS_STACK_HAS_AUTH ? 7 : 0) \
     + (ISURUS_STACK_HAS_MESSAGING ? 5 : 0) \
     + (ISURUS_STACK_HAS_OBSERVABILITY ? 3 : 0) \
     + (ISURUS_STACK_HAS_FINTECH ? 2 : 0))

static inline const char *isurus_stack_version(void) {
    return ISURUS_STACK_VERSION_STR;
}

static inline int isurus_stack_module_count(void) {
    return ISURUS_STACK_MODULE_COUNT;
}

static inline int isurus_stack_capabilities_json(char *buf, size_t cap) {
    int n;
    if (!buf || cap == 0u) {
        return -1;
    }
    n = snprintf(
        buf,
        cap,
        "{\"version\":\"%s\",\"modules\":%d,\"subsystems\":{"
        "\"core\":true,"
        "\"network\":%s,"
        "\"storage\":%s,"
        "\"auth\":%s,"
        "\"messaging\":%s,"
        "\"observability\":%s,"
        "\"fintech\":%s"
        "}}",
        ISURUS_STACK_VERSION_STR,
        ISURUS_STACK_MODULE_COUNT,
        ISURUS_STACK_HAS_NETWORK ? "true" : "false",
        ISURUS_STACK_HAS_STORAGE ? "true" : "false",
        ISURUS_STACK_HAS_AUTH ? "true" : "false",
        ISURUS_STACK_HAS_MESSAGING ? "true" : "false",
        ISURUS_STACK_HAS_OBSERVABILITY ? "true" : "false",
        ISURUS_STACK_HAS_FINTECH ? "true" : "false"
    );
    if (n < 0 || (size_t)n >= cap) {
        return -1;
    }
    return n;
}

#endif /* ISURUS_STACK_H */
