# Isurus Stability & Compatibility Policy (`STABILITY.md`)

> **Status:** Package tier policy for **ROADMAP Phase D #18** (Formal language spec & stability guarantee).
> **Repository baseline:** `isurus` crate version `3.5.0` (`Cargo.toml`, `102 stable, 13 experimental; 18 runtime/product surfaces`).

This document defines Isurus's stability tiers, Semantic Versioning (SemVer 2.0.0) rules, breaking-change boundaries, error-code compatibility, and deprecation policy.

---

## 1. Stability Tiers

For the six Cranelift backend promotion gates, see [`docs/backend-promotion.md`](docs/backend-promotion.md), and for the supplemental tier overview, see [`docs/package-tiers.md`](docs/package-tiers.md).

The terms in this section apply to individual packages as well as selected runtime and product surfaces. **Stable** means the listed package passed every promotion gate below; it does not certify deployments, operational readiness, or security beyond the tested scope. **Experimental** is the default and means no compatibility promise is made. `packages/TIERS.toml` is the machine-readable source of truth; package manifests are deliberately unchanged because manifest contents contribute to package tree checksums and registry signatures.

### Checkable package promotion gates

A package is `stable` only when all of these are true:

1. Its named Isurus test file exists and is invoked by the required Linux CI workflow. The test must exercise public behavior and pass in CI.
2. Its `README.md` documents the public API and declared capabilities (including an explicit zero-capability statement where applicable).
3. The package is used by a checked-in example or another package, with that file recorded in the index.
4. A maintainer has checked the repository's open defect reports and known failing CI results and recorded `defects = "none-known"`. A newly known defect returns the package to experimental until resolved and the gates are reviewed again.
5. The package directory has one explicit tier entry. Missing, duplicate, stale, malformed, or incomplete entries fail `scripts/check_package_tiers.py`.

The generated lists below are checked in CI against `packages/TIERS.toml`. To refresh the human-readable list after a deliberate index change, run `python scripts/check_package_tiers.py --write-docs`, then run it without arguments to verify. A new package starts experimental.

An `isurus` CLI warning for experimental dependencies could make these tiers easier to discover; that is a follow-up and is not part of this policy change.

### Runtime and product surfaces

The index also records selected non-package surfaces. Raft, Kafka, and QUIC/HTTP3 are experimental by maintainer decision, regardless of where their code is stored. AMQP, MQTT, NATS, CRDT, LSM, the listed scheduler, job, and rate-limiter runtime headers, and all listed `products/isurus-*` applications are also experimental because the package-level promotion gates do not establish a production support commitment for those systems. Other runtime APIs inherit no package tier from this list.

<!-- package-tiers:start -->
## Package tiers

This list is generated from [`packages/TIERS.toml`](packages/TIERS.toml).

### Stable (112)

- `api_key_policy` — test `packages/api_key_policy/test_api_key_policy.nc`; documented in `packages/api_key_policy/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `audit_event` — test `packages/audit_event/test_audit_event.nc`; documented in `packages/audit_event/README.md`; used by `examples/defense_in_depth_kit/isurus.toml`; defects: none-known.
- `auth_claims` — test `packages/auth_claims/test_auth_claims.nc`; documented in `packages/auth_claims/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `circuit_breaker` — test `packages/circuit_breaker/test_circuit_breaker.nc`; documented in `packages/circuit_breaker/README.md`; used by `examples/zero_trust_edge_kit/isurus.toml`; defects: none-known.
- `cli_args` — test `packages/cli_args/test_cli_args.nc`; documented in `packages/cli_args/README.md`; used by `examples/agent_tools/isurus.toml`; defects: none-known.
- `content_negotiation` — test `packages/content_negotiation/test_content_negotiation.nc`; documented in `packages/content_negotiation/README.md`; used by `examples/http_conditional_kit/isurus.toml`; defects: none-known.
- `cookie_policy` — test `packages/cookie_policy/test_cookie_policy.nc`; documented in `packages/cookie_policy/README.md`; used by `examples/api_web_edge_kit/isurus.toml`; defects: none-known.
- `cors_policy` — test `packages/cors_policy/test_cors_policy.nc`; documented in `packages/cors_policy/README.md`; used by `examples/security_gateway_kit/isurus.toml`; defects: none-known.
- `csp_headers` — test `packages/csp_headers/test_csp_headers.nc`; documented in `packages/csp_headers/README.md`; used by `examples/security_gateway_kit/isurus.toml`; defects: none-known.
- `csrf_policy` — test `packages/csrf_policy/test_csrf_policy.nc`; documented in `packages/csrf_policy/README.md`; used by `examples/zero_trust_edge_kit/isurus.toml`; defects: none-known.
- `daemon_lifecycle` — test `packages/daemon_lifecycle/src/main.nc`; documented in `packages/daemon_lifecycle/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `db_async` — test `packages/db_async/test_db_async.nc`; documented in `packages/db_async/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `db_health` — test `packages/db_health/test_db_health.nc`; documented in `packages/db_health/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `db_migrate` — test `packages/db_migrate/test_db_migrate.nc`; documented in `packages/db_migrate/README.md`; used by `examples/backend_stack_kit/isurus.toml`; defects: none-known.
- `db_pool` — test `packages/db_pool/test_db_pool.nc`; documented in `packages/db_pool/README.md`; used by `examples/backend_stack_kit/isurus.toml`; defects: none-known.
- `db_retry` — test `packages/db_retry/test_db_retry.nc`; documented in `packages/db_retry/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `db_tx` — test `packages/db_tx/test_db_tx.nc`; documented in `packages/db_tx/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `diff` — test `packages/diff/test_diff.nc`; documented in `packages/diff/README.md`; used by `examples/agent_tools/isurus.toml`; defects: none-known.
- `email_header_guard` — test `packages/email_header_guard/test_email_header_guard.nc`; documented in `packages/email_header_guard/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `env_config` — test `packages/env_config/test_env_config.nc`; documented in `packages/env_config/README.md`; used by `examples/api_service_kit/isurus.toml`; defects: none-known.
- `feature_flags` — test `packages/feature_flags/test_feature_flags.nc`; documented in `packages/feature_flags/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `ffi_postgres` — test `packages/ffi_postgres/test_postgres_e2e.nc`; documented in `packages/ffi_postgres/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `ffi_sqlite` — test `packages/ffi_sqlite/test_sqlite_e2e.nc`; documented in `packages/ffi_sqlite/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `ffi_tls` — test `packages/ffi_tls/test_ffi_tls.nc`; documented in `packages/ffi_tls/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `graphql_guard` — test `packages/graphql_guard/test_graphql_guard.nc`; documented in `packages/graphql_guard/README.md`; used by `examples/defense_in_depth_kit/isurus.toml`; defects: none-known.
- `health_probe` — test `packages/health_probe/test_health_probe.nc`; documented in `packages/health_probe/README.md`; used by `examples/prod_mcp_gateway/isurus.toml`; defects: none-known.
- `html_safe` — test `packages/html_safe/test_html_safe.nc`; documented in `packages/html_safe/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `http_basic_auth` — test `packages/http_basic_auth/test_http_basic_auth.nc`; documented in `packages/http_basic_auth/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `http_cache_control` — test `packages/http_cache_control/test_http_cache_control.nc`; documented in `packages/http_cache_control/README.md`; used by `examples/http_conditional_kit/isurus.toml`; defects: none-known.
- `http_client` — test `packages/http_client/test_http_client.nc`; documented in `packages/http_client/README.md`; used by `examples/api_service_kit/isurus.toml`; defects: none-known.
- `http_date` — test `packages/http_date/test_http_date.nc`; documented in `packages/http_date/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `http_etag` — test `packages/http_etag/test_http_etag.nc`; documented in `packages/http_etag/README.md`; used by `examples/http_conditional_kit/isurus.toml`; defects: none-known.
- `http_forwarded` — test `packages/http_forwarded/test_http_forwarded.nc`; documented in `packages/http_forwarded/README.md`; used by `examples/zero_trust_edge_kit/isurus.toml`; defects: none-known.
- `http_guard` — test `packages/http_guard/test_http_guard.nc`; documented in `packages/http_guard/README.md`; used by `examples/api_service_kit/isurus.toml`; defects: none-known.
- `http_method_override` — test `packages/http_method_override/test_http_method_override.nc`; documented in `packages/http_method_override/README.md`; used by `examples/zero_trust_edge_kit/isurus.toml`; defects: none-known.
- `http_problem` — test `packages/http_problem/test_http_problem.nc`; documented in `packages/http_problem/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `http_range` — test `packages/http_range/test_http_range.nc`; documented in `packages/http_range/README.md`; used by `examples/http_conditional_kit/isurus.toml`; defects: none-known.
- `http_redirect_guard` — test `packages/http_redirect_guard/test_http_redirect_guard.nc`; documented in `packages/http_redirect_guard/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `http_router` — test `packages/http_router/test_http_router.nc`; documented in `packages/http_router/README.md`; used by `examples/api_service_kit/isurus.toml`; defects: none-known.
- `http_security_headers` — test `packages/http_security_headers/test_http_security_headers.nc`; documented in `packages/http_security_headers/README.md`; used by `examples/zero_trust_edge_kit/isurus.toml`; defects: none-known.
- `http_server` — test `packages/http_server/test_http_server.nc`; documented in `packages/http_server/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `idempotency_store` — test `packages/idempotency_store/test_idempotency_store.nc`; documented in `packages/idempotency_store/README.md`; used by `examples/security_gateway_kit/isurus.toml`; defects: none-known.
- `ip_cidr` — test `packages/ip_cidr/test_ip_cidr.nc`; documented in `packages/ip_cidr/README.md`; used by `examples/defense_in_depth_kit/isurus.toml`; defects: none-known.
- `isurus_async_std` — test `packages/isurus_async_std/tests/async_std_test.nc`; documented in `packages/isurus_async_std/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_async_structured` — test `packages/isurus_async_structured/src/test_isurus_async_structured.nc`; documented in `packages/isurus_async_structured/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_concurrency` — test `packages/isurus_concurrency/src/test_isurus_concurrency.nc`; documented in `packages/isurus_concurrency/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_config_12factor` — test `packages/isurus_config_12factor/src/test_isurus_config_12factor.nc`; documented in `packages/isurus_config_12factor/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_errors` — test `packages/isurus_errors/src/test_isurus_errors.nc`; documented in `packages/isurus_errors/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_ffi` — test `packages/isurus_ffi/src/test_isurus_ffi.nc`; documented in `packages/isurus_ffi/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_grpc` — test `packages/isurus_grpc/test_grpc.nc`; documented in `packages/isurus_grpc/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_h2_tls` — test `packages/isurus_h2_tls/src/test_isurus_h2_tls.nc`; documented in `packages/isurus_h2_tls/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_http_resilient` — test `packages/isurus_http_resilient/src/test_isurus_http_resilient.nc`; documented in `packages/isurus_http_resilient/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_iter` — test `packages/isurus_iter/src/test_isurus_iter.nc`; documented in `packages/isurus_iter/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_net_server` — test `packages/isurus_net_server/src/test_isurus_net_server.nc`; documented in `packages/isurus_net_server/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_oauth2_oidc` — test `packages/isurus_oauth2_oidc/test_oauth2_oidc.nc`; documented in `packages/isurus_oauth2_oidc/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_observability` — test `packages/isurus_observability/src/test_isurus_observability.nc`; documented in `packages/isurus_observability/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_orm` — test `packages/isurus_orm/src/test_isurus_orm.nc`; documented in `packages/isurus_orm/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_otel_otlp` — test `packages/isurus_otel_otlp/test_otel_otlp.nc`; documented in `packages/isurus_otel_otlp/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `isurus_pqc_fips` — test `packages/isurus_pqc_fips/src/test_isurus_pqc_fips.nc`; documented in `packages/isurus_pqc_fips/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_protobuf` — test `packages/isurus_protobuf/test_protobuf.nc`; documented in `packages/isurus_protobuf/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_sql_migrate` — test `packages/isurus_sql_migrate/test_migrate.nc`; documented in `packages/isurus_sql_migrate/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_sql_query` — test `packages/isurus_sql_query/test_query.nc`; documented in `packages/isurus_sql_query/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_stack_auth` — test `packages/isurus_stack_auth/src/test_isurus_stack_auth.nc`; documented in `packages/isurus_stack_auth/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_stack_kv` — test `packages/isurus_stack_kv/src/test_isurus_stack_kv.nc`; documented in `packages/isurus_stack_kv/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_stack_web` — test `packages/isurus_stack_web/src/test_isurus_stack_web.nc`; documented in `packages/isurus_stack_web/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_std_stack` — test `packages/isurus_std_stack/src/test_isurus_std_stack.nc`; documented in `packages/isurus_std_stack/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `isurus_zlib` — test `packages/isurus_zlib/src/test_isurus_zlib.nc`; documented in `packages/isurus_zlib/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `json_codec` — test `packages/json_codec/test_json_codec.nc`; documented in `packages/json_codec/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `json_patch_guard` — test `packages/json_patch_guard/test_json_patch_guard.nc`; documented in `packages/json_patch_guard/README.md`; used by `examples/defense_in_depth_kit/isurus.toml`; defects: none-known.
- `json_snapshot` — test `packages/json_snapshot/test_json_snapshot.nc`; documented in `packages/json_snapshot/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `jsonrpc` — test `packages/jsonrpc/test_jsonrpc.nc`; documented in `packages/jsonrpc/README.md`; used by `examples/agent_tools/isurus.toml`; defects: none-known.
- `jwt_policy` — test `packages/jwt_policy/test_jwt_policy.nc`; documented in `packages/jwt_policy/README.md`; used by `examples/prod_mcp_gateway/isurus.toml`; defects: none-known.
- `kv_wal` — test `packages/kv_wal/test_kv_wal.nc`; documented in `packages/kv_wal/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `log_redaction` — test `packages/log_redaction/test_log_redaction.nc`; documented in `packages/log_redaction/README.md`; used by `examples/zero_trust_edge_kit/isurus.toml`; defects: none-known.
- `md` — test `packages/md/test_md.nc`; documented in `packages/md/README.md`; used by `examples/agent_tools/isurus.toml`; defects: none-known.
- `micro_mind` — test `packages/micro_mind/test_micro_mind.nc`; documented in `packages/micro_mind/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `mime_sniff` — test `packages/mime_sniff/test_mime_sniff.nc`; documented in `packages/mime_sniff/README.md`; used by `examples/zero_trust_edge_kit/isurus.toml`; defects: none-known.
- `multipart` — test `packages/multipart/test_multipart.nc`; documented in `packages/multipart/README.md`; used by `examples/zero_trust_edge_kit/isurus.toml`; defects: none-known.
- `nats_client` — test `packages/nats_client/test_nats_client.nc`; documented in `packages/nats_client/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `oauth_scope` — test `packages/oauth_scope/test_oauth_scope.nc`; documented in `packages/oauth_scope/README.md`; used by `examples/defense_in_depth_kit/isurus.toml`; defects: none-known.
- `obs_log` — test `packages/obs_log/test_obs_log.nc`; documented in `packages/obs_log/README.md`; used by `examples/api_service_kit/isurus.toml`; defects: none-known.
- `openapi` — test `packages/openapi/test_openapi.nc`; documented in `packages/openapi/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `openapi_spec` — test `packages/openapi_spec/test_openapi_spec.nc`; documented in `packages/openapi_spec/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `ops_telemetry` — test `packages/ops_telemetry/src/main.nc`; documented in `packages/ops_telemetry/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `otel_exporter` — test `packages/otel_exporter/test_otel_exporter.nc`; documented in `packages/otel_exporter/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `otel_trace` — test `packages/otel_trace/test_otel_trace.nc`; documented in `packages/otel_trace/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `pagination` — test `packages/pagination/test_pagination.nc`; documented in `packages/pagination/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `password_policy` — test `packages/password_policy/test_password_policy.nc`; documented in `packages/password_policy/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `path_traversal_guard` — test `packages/path_traversal_guard/test_path_traversal_guard.nc`; documented in `packages/path_traversal_guard/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `rate_limit` — test `packages/rate_limit/test_rate_limit.nc`; documented in `packages/rate_limit/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `rate_limit_key` — test `packages/rate_limit_key/test_rate_limit_key.nc`; documented in `packages/rate_limit_key/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `redis_cache` — test `packages/redis_cache/test_redis_cache.nc`; documented in `packages/redis_cache/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `redis_client` — test `packages/redis_client/test_redis_client.nc`; documented in `packages/redis_client/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `redis_resp3` — test `packages/redis_resp3/test_redis_resp3.nc`; documented in `packages/redis_resp3/README.md`; used by `examples/api_gateway_kit/isurus.toml`; defects: none-known.
- `retry_budget` — test `packages/retry_budget/test_retry_budget.nc`; documented in `packages/retry_budget/README.md`; used by `examples/api_web_edge_kit/isurus.toml`; defects: none-known.
- `s3_client` — test `packages/s3_client/test_s3_client.nc`; documented in `packages/s3_client/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `sbom_manifest` — test `packages/sbom_manifest/test_sbom_manifest.nc`; documented in `packages/sbom_manifest/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `secrets_env_guard` — test `packages/secrets_env_guard/test_secrets_env_guard.nc`; documented in `packages/secrets_env_guard/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `session_manage` — test `packages/session_manage/test_session_manage.nc`; documented in `packages/session_manage/README.md`; used by `examples/zero_trust_edge_kit/isurus.toml`; defects: none-known.
- `sql_builder` — test `packages/sql_builder/test_sql_builder.nc`; documented in `packages/sql_builder/README.md`; used by `examples/backend_stack_kit/isurus.toml`; defects: none-known.
- `sql_guard` — test `packages/sql_guard/test_sql_guard.nc`; documented in `packages/sql_guard/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `sse` — test `packages/sse/test_sse.nc`; documented in `packages/sse/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `stream_guard` — test `packages/stream_guard/src/main.nc`; documented in `packages/stream_guard/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `structured_log` — test `packages/structured_log/test_structured_log.nc`; documented in `packages/structured_log/README.md`; used by `examples/prod_mcp_gateway/isurus.toml`; defects: none-known.
- `tenant_isolation` — test `packages/tenant_isolation/test_tenant_isolation.nc`; documented in `packages/tenant_isolation/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `url_query` — test `packages/url_query/test_url_query.nc`; documented in `packages/url_query/README.md`; used by `examples/api_web_edge_kit/isurus.toml`; defects: none-known.
- `url_ssrf_guard` — test `packages/url_ssrf_guard/test_url_ssrf_guard.nc`; documented in `packages/url_ssrf_guard/README.md`; used by `examples/defense_in_depth_kit/isurus.toml`; defects: none-known.
- `web_health` — test `packages/web_health/test_web_health.nc`; documented in `packages/web_health/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `webhook_hmac_policy` — test `packages/webhook_hmac_policy/test_webhook_hmac_policy.nc`; documented in `packages/webhook_hmac_policy/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `webhook_sig` — test `packages/webhook_sig/test_webhook_sig.nc`; documented in `packages/webhook_sig/README.md`; used by `examples/security_gateway_kit/isurus.toml`; defects: none-known.
- `worker_scheduler` — test `packages/worker_scheduler/test_worker_scheduler.nc`; documented in `packages/worker_scheduler/README.md`; used by `examples/appsec_pipeline_kit/isurus.toml`; defects: none-known.
- `yaml` — test `packages/yaml/test_yaml.nc`; documented in `packages/yaml/README.md`; used by `examples/agent_tools/isurus.toml`; defects: none-known.

### Experimental (4)

- `ffi_zstd` — experimental; promotion evidence is incomplete.
- `isurus_backend_kit` — experimental; promotion evidence is incomplete.
- `isurus_libsodium` — experimental; promotion evidence is incomplete.
- `isurus_sqlite3` — experimental; promotion evidence is incomplete.
<!-- package-tiers:end -->

---

## 2. Semantic Versioning (`SemVer 2.0.0`) Policy

Isurus uses **SemVer 2.0.0** for both the compiler crate (`Cargo.toml`) and registry dependency resolution (`src/semver.rs`, `SPEC.md`):

- **`MAJOR` (`X.0.0`)**: Breaking changes to Tier 1 surfaces (core syntax, type/capability semantics, frozen stdlib signatures, CLI/MCP/LSP/manifest schemas, or removal of deprecated features).
- **`MINOR` (`x.Y.0`)**: Backward-compatible additions (new syntax, builtins, stdlib functions, optional flags, new MCP tools, new diagnostic codes, new additive JSON fields, or experimental Tier 3 updates).
- **`PATCH` (`x.y.Z`)**: Bug fixes, performance improvements, documentation updates, security fixes, and internal compiler/runtime refactors with no intended breaking change to Tier 1 contracts.
- **Pre-`1.0.0` packages (`0.y.z`)**: Minor bumps (`0.y.0`) may contain breaking changes; patch bumps (`0.y.z`) should remain compatible. Isurus's SemVer resolver enforces standard `^0.y.z` and `^0.0.z` caret semantics and requires explicit opt-in for prerelease versions (`-alpha`, `-rc`, etc.).

---

## 3. Breaking-Change Rules

### Considered Breaking (Require `MAJOR` for Tier 1)
1. **Language & Grammar**: Rejecting previously valid `.nc` syntax, changing operator precedence, or altering default integer/float literal typing rules.
2. **Capabilities & Effects**: Requiring a *new* capability in `uses [...]` for an existing builtin or stdlib function, or widening the implicit capability footprint of a package (caught by `isurus cap-diff` / `E214_DEPENDENCY_CAP_EXCEEDED`).
3. **Stdlib & Types**: Removing or renaming a public builtin/type, changing parameter/return types, or altering `secret[T]` / `untrusted[T]` / `canary[T]` / `linear` / `uncertain[T]` semantics in a way that breaks valid Tier 1 programs.
4. **Error Codes & Schemas**: Removing, renaming, or repurposing a documented `E2xx_*` diagnostic code; removing or changing the type of existing fields in `--ai` JSON, SARIF 2.1.0, `isurus.toml`, `isurus.lock` (legacy lockfiles without `checksum` remain readable per `SPEC.md`), or the 16 `isurus mcp` tool contracts.
5. **Runtime Exit Codes**: Changing the meaning of documented exit codes (`101`ΓÇô`107`).
6. **Security Weakening**: Relaxing default capability, taint, `Send`, or checked-arithmetic guarantees without an explicit opt-in escape hatch (e.g., `wrapping_*`, `declassify`, `trust`).

### Generally Non-Breaking (`MINOR` or `PATCH`)
1. Adding new optional syntax, keywords (when non-conflicting), builtins, stdlib helpers, or CLI flags.
2. Adding new `E2xx_*` / `W2xx_*` diagnostic codes for previously undefined or invalid code.
3. Adding new optional fields to `--ai` JSON, SARIF, `isurus.toml`, `isurus.lock`, or registry records (preserving existing `schema = 1` / `schema = 2` readers).
4. Adding new tools to `isurus mcp` without altering the 16 existing tool schemas.
5. Tightening static analysis to fix a proven compiler soundness or security bug (e.g., a missed `secret[T]` leak, capability bypass, or memory-safety bug). Such fixes are called out explicitly in release notes.
6. Changes to **Tier 3 (Experimental)** features (`--target wgsl`, Cranelift/YDIR v1).

---

## 4. Error-Code & Runtime Exit-Code Compatibility

### Compiler Diagnostics (`E2xx` / `W2xx`)
- **Stable identifier format**: `E<digits>_<UPPER_SNAKE_CASE>` for errors and `W<digits>_<UPPER_SNAKE_CASE>` for warnings (e.g., `E204_MISSING_CAPABILITY`, `E221_CAPABILITY_SCOPE_EXCEEDED`, `E249_PKG_CHECKSUM_MISMATCH`, `W252_PKG_YANKED`).
- **Immutability**: Once documented in `SPEC.md`, a diagnostic code is never silently repurposed for an unrelated condition. If a check is retired, its code is reserved (tombstoned) rather than reused.
- **Current allocation & note**: `SPEC.md` documents implemented codes through `E263_SYMBOL_CONFLICT` (with `E262_NO_HEAP_VIOLATION` in `src/no_heap.rs` and `E263_SYMBOL_CONFLICT` in `src/loader.rs`). Note that `ROADMAP.md` still references `E260` as the last existing code and proposes `E261`ΓÇô`E270` for v3.1/WGSL work; new codes should verify uniqueness against `src/` and be recorded in `SPEC.md` before release.
- **Short vs. full form**: Tooling and callers should match on the full code string where available; any documented prefix aliases (e.g., `E204`, `E210`) must remain stable.

### Runtime Exit Codes (Frozen)
Per `SPEC.md`, generated binaries reserve the following deterministic trap exit codes:

| Exit Code | Meaning |
| :--- | :--- |
| `101` | Contract failure (`pre` / `post` violation) |
| `102` | Bounds / shift-range / tensor-shape runtime failure |
| `103` | Out-of-memory (OOM) |
| `104` | Concurrency runtime failure |
| `105` | Built-in `assert*` failure |
| `106` | Checked integer arithmetic failure (overflow, underflow, div/mod by zero) |
| `107` | Deterministic replay mismatch (`isurus replay`) |

In addition, `tools/isurus-cranelift/` uses exit code `75` to signal fallback to the C99 backend (`ROADMAP.md`).

---

## 5. Deprecation Policy & Window

> **Policy Status:** The repository currently implements package revocation (`isurus yank` + `W252_PKG_YANKED`) but has no prior written deprecation timeline for language/CLI features. The window below is the **proposed standard policy** for Phase D #18 and requires maintainer sign-off before taking effect as a binding commitment.

### Lifecycle
1. **Announce & Warn**: Mark the feature deprecated in `SPEC.md`, `CHANGELOG.md`, and release notes, naming the replacement and earliest removal version. Emit a compiler/audit warning (non-fatal under default checks; surfaced in `--ai` JSON and SARIF `"level":"warning"`).
2. **Deprecation Window (Proposed)**:
   - **Tier 1 (Core Language, Stdlib, CLI/MCP/Manifest schemas)**: Minimum **2 minor releases** *or* **6 months** (whichever is longer), and removal only in the next **`MAJOR`** release (`X.0.0`).
   - **Tier 2 (0-cap Packages / FFI Shims)**: Deprecated via release notes and, for published registry versions with critical bugs or security issues, via signed **`isurus yank`** (`<version>.yank`, ML-DSA-65 signed, triggering `W252_PKG_YANKED` in `isurus audit`). Removed only on a package `MAJOR` bump (or `0.x` minor bump).
   - **Tier 3 (Experimental)**: No mandatory window; best-effort notice of **1 minor release** when practical.
3. **Security Exceptions**: Active security vulnerabilities, soundness holes, or memory-safety bugs may bypass the standard deprecation window and be fixed or yanked immediately, with migration guidance in the release notes.

### Package Revocation & Lockfile Stability
- Registry records (`packages/<name>/<version>.toml`) are **immutable** once published.
- Deprecated/unsafe versions are marked with a signed sibling `<version>.yank` record (`isurus yank`) bound to `record_sha256` and the original schema-2+ publisher key (`CHANGELOG.md`).
- Existing `isurus.lock` files continue to build offline with warnings (`W252_PKG_YANKED`) unless a checksum fails (`E249_PKG_CHECKSUM_MISMATCH` / legacy `E241_PKG_CHECKSUM_MISMATCH`) or a policy explicitly blocks yanked dependencies.
- Manifest migrations that alter dependency capabilities are auditable via `isurus cap-diff` (including `--old-record` / `--new-record`).
