/*
 * test_rbac_abac.c — Tests for runtime/nc_rbac_abac.h
 *
 * Covers:
 *   - Co-inclusion with runtime/nc_rt.h
 *   - Multi-level & diamond role inheritance
 *   - DFS cycle rejection (self, 2-node, 3-node transitive)
 *   - Wildcard resource:action matching (*:*, orders:*, *:read, orders:read)
 *   - Explicit DENY overriding ALLOW (RBAC & ABAC combinations)
 *   - Strict tenant isolation (NC_AUTHZ_DENY_TENANT_MISMATCH & is_super_tenant)
 *   - ABAC predicates (EQ, NEQ, PREFIX, IN_CSV, OWNER_MATCH)
 *   - Default-deny fallback and invalid input fail-closed handling
 *   - Audit trace verification
 */

#include "nc_rt.h"
#include "nc_rbac_abac.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void test_role_inheritance_and_cycles(void) {
    nc_authz_store_t *store = (nc_authz_store_t *)calloc(1u, sizeof(*store));
    nc_authz_subject_t subj;
    nc_authz_resource_t res;
    nc_authz_decision_t dec;

    assert(store != NULL);
    nc_authz_store_init(store);

    /* Multi-level hierarchy: admin -> editor -> viewer */
    assert(nc_authz_role_inherits(store, "acme", "editor", "viewer") == NC_AUTHZ_OK);
    assert(nc_authz_role_inherits(store, "acme", "admin", "editor") == NC_AUTHZ_OK);

    /* Idempotent duplicate edge */
    assert(nc_authz_role_inherits(store, "acme", "admin", "editor") == NC_AUTHZ_OK);

    /* Diamond inheritance: lead -> dev_a -> base, lead -> dev_b -> base */
    assert(nc_authz_role_inherits(store, "acme", "dev_a", "base") == NC_AUTHZ_OK);
    assert(nc_authz_role_inherits(store, "acme", "dev_b", "base") == NC_AUTHZ_OK);
    assert(nc_authz_role_inherits(store, "acme", "lead", "dev_a") == NC_AUTHZ_OK);
    assert(nc_authz_role_inherits(store, "acme", "lead", "dev_b") == NC_AUTHZ_OK);

    /* Self-cycle rejection */
    assert(nc_authz_role_inherits(store, "acme", "viewer", "viewer") == NC_AUTHZ_ERR_CYCLE);
    /* Direct 2-node cycle rejection */
    assert(nc_authz_role_inherits(store, "acme", "viewer", "editor") == NC_AUTHZ_ERR_CYCLE);
    /* Transitive 3-node cycle rejection */
    assert(nc_authz_role_inherits(store, "acme", "viewer", "admin") == NC_AUTHZ_ERR_CYCLE);

    /* Same role names in another tenant are independent */
    assert(nc_authz_role_inherits(store, "beta", "viewer", "admin") == NC_AUTHZ_OK);

    /* Grant permission on viewer, verify admin inherits transitively */
    assert(nc_authz_grant_role_perm(store, "acme", "viewer",
                                        "docs:read", NC_AUTHZ_EFFECT_ALLOW) == NC_AUTHZ_OK);
    assert(nc_authz_grant_role_perm(store, "acme", "base",
                                        "repo:clone", NC_AUTHZ_EFFECT_ALLOW) == NC_AUTHZ_OK);

    nc_authz_subject_init(&subj, "acme", "alice", false);
    assert(nc_authz_subject_add_role(&subj, "admin") == NC_AUTHZ_OK);
    nc_authz_resource_init(&res, "acme", "docs", "bob");

    dec = nc_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(dec.allowed);
    assert(dec.reason_code == NC_AUTHZ_ALLOW_RBAC);
    assert(strcmp(dec.matched_role, "viewer") == 0);
    assert(strstr(dec.audit_trace, "ALLOW_RBAC") != NULL);

    /* Verify diamond inheritance */
    nc_authz_subject_init(&subj, "acme", "carol", false);
    assert(nc_authz_subject_add_role(&subj, "lead") == NC_AUTHZ_OK);
    nc_authz_resource_init(&res, "acme", "repo", "org");

    dec = nc_authz_evaluate(store, &subj, &res, "clone", NULL);
    assert(dec.allowed);
    assert(dec.reason_code == NC_AUTHZ_ALLOW_RBAC);
    assert(strcmp(dec.matched_role, "base") == 0);

    free(store);
    printf("  [PASS] test_role_inheritance_and_cycles\n");
}

static void test_wildcard_permissions(void) {
    nc_authz_store_t *store = (nc_authz_store_t *)calloc(1u, sizeof(*store));
    nc_authz_subject_t subj;
    nc_authz_resource_t res;
    nc_authz_decision_t dec;

    assert(store != NULL);
    nc_authz_store_init(store);

    /* Malformed patterns rejected */
    assert(nc_authz_grant_role_perm(store, "t1", "r", "no_colon",
                                        NC_AUTHZ_EFFECT_ALLOW) == NC_AUTHZ_ERR_BAD_PATTERN);
    assert(nc_authz_grant_role_perm(store, "t1", "r", ":read",
                                        NC_AUTHZ_EFFECT_ALLOW) == NC_AUTHZ_ERR_BAD_PATTERN);
    assert(nc_authz_grant_role_perm(store, "t1", "r", "orders:",
                                        NC_AUTHZ_EFFECT_ALLOW) == NC_AUTHZ_ERR_BAD_PATTERN);

    /* Wildcard grants */
    assert(nc_authz_grant_role_perm(store, "t1", "root", "*:*",
                                        NC_AUTHZ_EFFECT_ALLOW) == NC_AUTHZ_OK);
    assert(nc_authz_grant_role_perm(store, "t1", "order_mgr", "orders:*",
                                        NC_AUTHZ_EFFECT_ALLOW) == NC_AUTHZ_OK);
    assert(nc_authz_grant_role_perm(store, "t1", "auditor", "*:read",
                                        NC_AUTHZ_EFFECT_ALLOW) == NC_AUTHZ_OK);
    assert(nc_authz_grant_role_perm(store, "t1", "order_reader", "orders:read",
                                        NC_AUTHZ_EFFECT_ALLOW) == NC_AUTHZ_OK);

    /* orders:* matches orders:create and orders:delete, but not invoices:read */
    nc_authz_subject_init(&subj, "t1", "u1", false);
    assert(nc_authz_subject_add_role(&subj, "order_mgr") == NC_AUTHZ_OK);
    nc_authz_resource_init(&res, "t1", "orders", "u2");

    dec = nc_authz_evaluate(store, &subj, &res, "create", NULL);
    assert(dec.allowed && dec.reason_code == NC_AUTHZ_ALLOW_RBAC);
    dec = nc_authz_evaluate(store, &subj, &res, "delete", NULL);
    assert(dec.allowed && dec.reason_code == NC_AUTHZ_ALLOW_RBAC);

    nc_authz_resource_init(&res, "t1", "invoices", "u2");
    dec = nc_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(!dec.allowed && dec.reason_code == NC_AUTHZ_DENY_DEFAULT);

    /* *:read matches invoices:read but not invoices:write */
    nc_authz_subject_init(&subj, "t1", "u3", false);
    assert(nc_authz_subject_add_role(&subj, "auditor") == NC_AUTHZ_OK);
    dec = nc_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(dec.allowed && dec.reason_code == NC_AUTHZ_ALLOW_RBAC);
    dec = nc_authz_evaluate(store, &subj, &res, "write", NULL);
    assert(!dec.allowed && dec.reason_code == NC_AUTHZ_DENY_DEFAULT);

    /* *:* matches anything in tenant */
    nc_authz_subject_init(&subj, "t1", "sys", false);
    assert(nc_authz_subject_add_role(&subj, "root") == NC_AUTHZ_OK);
    dec = nc_authz_evaluate(store, &subj, &res, "purge", NULL);
    assert(dec.allowed && dec.reason_code == NC_AUTHZ_ALLOW_RBAC);

    /* Exact match orders:read does not match orders:read_all */
    nc_authz_subject_init(&subj, "t1", "u4", false);
    assert(nc_authz_subject_add_role(&subj, "order_reader") == NC_AUTHZ_OK);
    nc_authz_resource_init(&res, "t1", "orders", "u2");
    dec = nc_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(dec.allowed);
    dec = nc_authz_evaluate(store, &subj, &res, "read_all", NULL);
    assert(!dec.allowed && dec.reason_code == NC_AUTHZ_DENY_DEFAULT);

    free(store);
    printf("  [PASS] test_wildcard_permissions\n");
}

static void test_deny_overrides_allow(void) {
    nc_authz_store_t *store = (nc_authz_store_t *)calloc(1u, sizeof(*store));
    nc_authz_subject_t subj;
    nc_authz_resource_t res;
    nc_authz_decision_t dec;
    size_t rule_idx = 0u;

    assert(store != NULL);
    nc_authz_store_init(store);

    /* RBAC child allows orders:*, parent explicitly denies orders:delete */
    assert(nc_authz_role_inherits(store, "acme", "ops", "restricted") == NC_AUTHZ_OK);
    assert(nc_authz_grant_role_perm(store, "acme", "ops",
                                        "orders:*", NC_AUTHZ_EFFECT_ALLOW) == NC_AUTHZ_OK);
    assert(nc_authz_grant_role_perm(store, "acme", "restricted",
                                        "orders:delete", NC_AUTHZ_EFFECT_DENY) == NC_AUTHZ_OK);

    nc_authz_subject_init(&subj, "acme", "u1", false);
    assert(nc_authz_subject_add_role(&subj, "ops") == NC_AUTHZ_OK);
    nc_authz_resource_init(&res, "acme", "orders", "u2");

    dec = nc_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(dec.allowed && dec.reason_code == NC_AUTHZ_ALLOW_RBAC);

    dec = nc_authz_evaluate(store, &subj, &res, "delete", NULL);
    assert(!dec.allowed);
    assert(dec.reason_code == NC_AUTHZ_DENY_EXPLICIT_RBAC);
    assert(strcmp(dec.matched_role, "restricted") == 0);
    assert(strstr(dec.audit_trace, "DENY_EXPLICIT_RBAC") != NULL);

    /* ABAC DENY overrides RBAC ALLOW */
    assert(nc_authz_add_abac_rule(store, "deny-frozen-orders", "acme",
                                      NC_AUTHZ_EFFECT_DENY,
                                      "orders", "*", &rule_idx) == NC_AUTHZ_OK);
    assert(nc_authz_rule_add_pred(store, rule_idx, NC_ATTR_SRC_RESOURCE,
                                      NC_ABAC_OP_EQ, "status", "frozen") == NC_AUTHZ_OK);
    assert(nc_authz_resource_set_attr(&res, "status", "frozen") == NC_AUTHZ_OK);

    dec = nc_authz_evaluate(store, &subj, &res, "update", NULL);
    assert(!dec.allowed);
    assert(dec.reason_code == NC_AUTHZ_DENY_EXPLICIT_ABAC);
    assert(strcmp(dec.matched_rule_id, "deny-frozen-orders") == 0);
    assert(strstr(dec.audit_trace, "deny-frozen-orders") != NULL);

    /* RBAC DENY overrides ABAC ALLOW */
    assert(nc_authz_add_abac_rule(store, "allow-owner-delete", "acme",
                                      NC_AUTHZ_EFFECT_ALLOW,
                                      "orders", "delete", &rule_idx) == NC_AUTHZ_OK);
    assert(nc_authz_rule_add_pred(store, rule_idx, NC_ATTR_SRC_SUBJECT,
                                      NC_ABAC_OP_OWNER_MATCH, "", "") == NC_AUTHZ_OK);
    assert(nc_authz_resource_set_attr(&res, "status", "open") == NC_AUTHZ_OK);
    nc_authz_str_copy(res.owner_id, sizeof(res.owner_id), "u1");

    dec = nc_authz_evaluate(store, &subj, &res, "delete", NULL);
    assert(!dec.allowed);
    assert(dec.reason_code == NC_AUTHZ_DENY_EXPLICIT_RBAC);

    free(store);
    printf("  [PASS] test_deny_overrides_allow\n");
}

static void test_tenant_isolation(void) {
    nc_authz_store_t *store = (nc_authz_store_t *)calloc(1u, sizeof(*store));
    nc_authz_subject_t subj;
    nc_authz_resource_t res;
    nc_authz_decision_t dec;

    assert(store != NULL);
    nc_authz_store_init(store);

    assert(nc_authz_grant_role_perm(store, "tenant_a", "admin",
                                        "*:*", NC_AUTHZ_EFFECT_ALLOW) == NC_AUTHZ_OK);
    assert(nc_authz_grant_role_perm(store, "tenant_b", "support_ro",
                                        "tickets:read", NC_AUTHZ_EFFECT_ALLOW) == NC_AUTHZ_OK);

    /* Cross-tenant non-super subject MUST fail closed with DENY_TENANT_MISMATCH */
    nc_authz_subject_init(&subj, "tenant_a", "alice", false);
    assert(nc_authz_subject_add_role(&subj, "admin") == NC_AUTHZ_OK);
    nc_authz_resource_init(&res, "tenant_b", "tickets", "bob");

    dec = nc_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(!dec.allowed);
    assert(dec.reason_code == NC_AUTHZ_DENY_TENANT_MISMATCH);
    assert(strstr(dec.audit_trace, "DENY_TENANT_MISMATCH") != NULL);

    /* Super-tenant bypasses tenant boundary check, still requires grant in target tenant */
    nc_authz_subject_init(&subj, "system", "sre_bot", true);
    assert(nc_authz_subject_add_role(&subj, "support_ro") == NC_AUTHZ_OK);

    dec = nc_authz_evaluate(store, &subj, &res, "read", NULL);
    assert(dec.allowed);
    assert(dec.reason_code == NC_AUTHZ_ALLOW_RBAC);

    dec = nc_authz_evaluate(store, &subj, &res, "delete", NULL);
    assert(!dec.allowed);
    assert(dec.reason_code == NC_AUTHZ_DENY_DEFAULT);

    /* Same-tenant access for tenant_a works */
    nc_authz_subject_init(&subj, "tenant_a", "alice", false);
    assert(nc_authz_subject_add_role(&subj, "admin") == NC_AUTHZ_OK);
    nc_authz_resource_init(&res, "tenant_a", "tickets", "charlie");
    dec = nc_authz_evaluate(store, &subj, &res, "delete", NULL);
    assert(dec.allowed && dec.reason_code == NC_AUTHZ_ALLOW_RBAC);

    free(store);
    printf("  [PASS] test_tenant_isolation\n");
}

static void test_abac_predicates(void) {
    nc_authz_store_t *store = (nc_authz_store_t *)calloc(1u, sizeof(*store));
    nc_authz_subject_t subj;
    nc_authz_resource_t res;
    nc_authz_env_t env;
    nc_authz_decision_t dec;
    size_t r_owner = 0u;
    size_t r_region = 0u;
    size_t r_deny_ext = 0u;

    assert(store != NULL);
    nc_authz_store_init(store);

    /* Rule 1: OWNER_MATCH allows editing own documents */
    assert(nc_authz_add_abac_rule(store, "owner-edit", "acme",
                                      NC_AUTHZ_EFFECT_ALLOW,
                                      "documents", "edit", &r_owner) == NC_AUTHZ_OK);
    assert(nc_authz_rule_add_pred(store, r_owner, NC_ATTR_SRC_SUBJECT,
                                      NC_ABAC_OP_OWNER_MATCH, "", "") == NC_AUTHZ_OK);

    /* Rule 2: Multi-predicate EQ + IN_CSV + PREFIX + NEQ */
    assert(nc_authz_add_abac_rule(store, "regional-export", "acme",
                                      NC_AUTHZ_EFFECT_ALLOW,
                                      "reports", "export", &r_region) == NC_AUTHZ_OK);
    assert(nc_authz_rule_add_pred(store, r_region, NC_ATTR_SRC_SUBJECT,
                                      NC_ABAC_OP_EQ, "dept", "finance") == NC_AUTHZ_OK);
    assert(nc_authz_rule_add_pred(store, r_region, NC_ATTR_SRC_SUBJECT,
                                      NC_ABAC_OP_IN_CSV, "region", "apac, emea , us") == NC_AUTHZ_OK);
    assert(nc_authz_rule_add_pred(store, r_region, NC_ATTR_SRC_RESOURCE,
                                      NC_ABAC_OP_PREFIX, "path", "/finance/") == NC_AUTHZ_OK);
    assert(nc_authz_rule_add_pred(store, r_region, NC_ATTR_SRC_RESOURCE,
                                      NC_ABAC_OP_NEQ, "classification", "top_secret") == NC_AUTHZ_OK);

    /* Rule 3: Global DENY if env network is untrusted */
    assert(nc_authz_add_abac_rule(store, "deny-untrusted-net", "*",
                                      NC_AUTHZ_EFFECT_DENY,
                                      "*", "export", &r_deny_ext) == NC_AUTHZ_OK);
    assert(nc_authz_rule_add_pred(store, r_deny_ext, NC_ATTR_SRC_ENV,
                                      NC_ABAC_OP_EQ, "network", "public") == NC_AUTHZ_OK);

    /* OWNER_MATCH true vs false vs empty owner */
    nc_authz_subject_init(&subj, "acme", "owner_1", false);
    nc_authz_resource_init(&res, "acme", "documents", "owner_1");
    dec = nc_authz_evaluate(store, &subj, &res, "edit", NULL);
    assert(dec.allowed && dec.reason_code == NC_AUTHZ_ALLOW_ABAC);
    assert(strcmp(dec.matched_rule_id, "owner-edit") == 0);

    nc_authz_resource_init(&res, "acme", "documents", "other_user");
    dec = nc_authz_evaluate(store, &subj, &res, "edit", NULL);
    assert(!dec.allowed && dec.reason_code == NC_AUTHZ_DENY_DEFAULT);

    nc_authz_resource_init(&res, "acme", "documents", "");
    dec = nc_authz_evaluate(store, &subj, &res, "edit", NULL);
    assert(!dec.allowed && dec.reason_code == NC_AUTHZ_DENY_DEFAULT);

    /* Multi-predicate match with corporate env */
    nc_authz_subject_init(&subj, "acme", "fin_analyst", false);
    assert(nc_authz_subject_set_attr(&subj, "dept", "finance") == NC_AUTHZ_OK);
    assert(nc_authz_subject_set_attr(&subj, "region", "emea") == NC_AUTHZ_OK);
    nc_authz_resource_init(&res, "acme", "reports", "cfo");
    assert(nc_authz_resource_set_attr(&res, "path", "/finance/q4.csv") == NC_AUTHZ_OK);
    assert(nc_authz_resource_set_attr(&res, "classification", "internal") == NC_AUTHZ_OK);
    nc_authz_env_init(&env);
    assert(nc_authz_env_set_attr(&env, "network", "corp_vpn") == NC_AUTHZ_OK);

    dec = nc_authz_evaluate(store, &subj, &res, "export", &env);
    assert(dec.allowed && dec.reason_code == NC_AUTHZ_ALLOW_ABAC);
    assert(strcmp(dec.matched_rule_id, "regional-export") == 0);

    /* Switch env network to public -> global ABAC DENY fires */
    assert(nc_authz_env_set_attr(&env, "network", "public") == NC_AUTHZ_OK);
    dec = nc_authz_evaluate(store, &subj, &res, "export", &env);
    assert(!dec.allowed && dec.reason_code == NC_AUTHZ_DENY_EXPLICIT_ABAC);
    assert(strcmp(dec.matched_rule_id, "deny-untrusted-net") == 0);

    /* Switch back to corp_vpn, flip classification to top_secret -> NEQ fails -> default deny */
    assert(nc_authz_env_set_attr(&env, "network", "corp_vpn") == NC_AUTHZ_OK);
    assert(nc_authz_resource_set_attr(&res, "classification", "top_secret") == NC_AUTHZ_OK);
    dec = nc_authz_evaluate(store, &subj, &res, "export", &env);
    assert(!dec.allowed && dec.reason_code == NC_AUTHZ_DENY_DEFAULT);

    /* Invalid inputs fail closed */
    dec = nc_authz_evaluate(NULL, &subj, &res, "export", &env);
    assert(!dec.allowed && dec.reason_code == NC_AUTHZ_DENY_INVALID_INPUT);

    free(store);
    printf("  [PASS] test_abac_predicates\n");
}

int main(void) {
    printf("Running nc_rbac_abac tests...\n");
    /* Touch nc_rt.h symbol to verify co-inclusion cleanly. */
    nc_print("nc_rt co-inclusion OK");
    test_role_inheritance_and_cycles();
    test_wildcard_permissions();
    test_deny_overrides_allow();
    test_tenant_isolation();
    test_abac_predicates();
    printf("All nc_rbac_abac tests passed!\n");
    return 0;
}
