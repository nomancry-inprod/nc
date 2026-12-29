#ifndef NC_RBAC_ABAC_H
#define NC_RBAC_ABAC_H

/*
 * nc_rbac_abac.h — Multi-Tenant RBAC + ABAC Policy Decision Engine for Nomancry.
 *
 * Strict ISO C99, header-only, zero external dependencies, co-includable
 * with runtime/nc_rt.h.
 *
 * Features:
 *   - Multi-tenant hierarchical RBAC with DFS cycle detection on role inheritance.
 *   - Wildcard resource:action matching (*:*, orders:*, *:read, orders:read).
 *   - Strict fail-closed tenant isolation (NC_AUTHZ_DENY_TENANT_MISMATCH)
 *     unless subject explicitly carries is_super_tenant = true.
 *   - ABAC policy rules with EQ, NEQ, PREFIX, IN_CSV, and OWNER_MATCH predicates.
 *   - Explicit deny-overrides-allow precedence across RBAC and ABAC (default deny).
 *   - Structured nc_authz_decision with reason code, matched rule/role,
 *     and human-readable audit trace.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ------------------------------------------------------------------------- */
/* Configuration limits (overridable before #include)                        */
/* ------------------------------------------------------------------------- */

#ifndef NC_AUTHZ_MAX_ROLES
#define NC_AUTHZ_MAX_ROLES 64u
#endif

#ifndef NC_AUTHZ_MAX_PARENTS
#define NC_AUTHZ_MAX_PARENTS 16u
#endif

#ifndef NC_AUTHZ_MAX_PERMS
#define NC_AUTHZ_MAX_PERMS 256u
#endif

#ifndef NC_AUTHZ_MAX_RULES
#define NC_AUTHZ_MAX_RULES 64u
#endif

#ifndef NC_AUTHZ_MAX_PREDS
#define NC_AUTHZ_MAX_PREDS 8u
#endif

#ifndef NC_AUTHZ_MAX_ATTRS
#define NC_AUTHZ_MAX_ATTRS 16u
#endif

#ifndef NC_AUTHZ_MAX_SUBJECT_ROLES
#define NC_AUTHZ_MAX_SUBJECT_ROLES 16u
#endif

#ifndef NC_AUTHZ_MAX_ID
#define NC_AUTHZ_MAX_ID 64u
#endif

#ifndef NC_AUTHZ_MAX_NAME
#define NC_AUTHZ_MAX_NAME 64u
#endif

#ifndef NC_AUTHZ_MAX_VAL
#define NC_AUTHZ_MAX_VAL 128u
#endif

#ifndef NC_AUTHZ_MAX_PATTERN
#define NC_AUTHZ_MAX_PATTERN 128u
#endif

#ifndef NC_AUTHZ_MAX_TRACE
#define NC_AUTHZ_MAX_TRACE 512u
#endif

/* ------------------------------------------------------------------------- */
/* Enumerations                                                              */
/* ------------------------------------------------------------------------- */

typedef enum {
    NC_AUTHZ_OK              = 0,
    NC_AUTHZ_ERR_INVALID_ARG = -1,
    NC_AUTHZ_ERR_FULL        = -2,
    NC_AUTHZ_ERR_CYCLE       = -3,
    NC_AUTHZ_ERR_NOT_FOUND   = -4,
    NC_AUTHZ_ERR_BAD_PATTERN = -5
} nc_authz_err_t;

typedef enum {
    NC_AUTHZ_EFFECT_ALLOW = 0,
    NC_AUTHZ_EFFECT_DENY  = 1
} nc_authz_effect_t;

typedef enum {
    NC_AUTHZ_DENY_DEFAULT         = 0,
    NC_AUTHZ_ALLOW_RBAC           = 1,
    NC_AUTHZ_ALLOW_ABAC           = 2,
    NC_AUTHZ_DENY_TENANT_MISMATCH = 3,
    NC_AUTHZ_DENY_EXPLICIT_RBAC   = 4,
    NC_AUTHZ_DENY_EXPLICIT_ABAC   = 5,
    NC_AUTHZ_DENY_INVALID_INPUT   = 6
} nc_authz_reason_t;

typedef enum {
    NC_ABAC_OP_EQ          = 0,
    NC_ABAC_OP_NEQ         = 1,
    NC_ABAC_OP_PREFIX      = 2,
    NC_ABAC_OP_IN_CSV      = 3,
    NC_ABAC_OP_OWNER_MATCH = 4
} nc_abac_op_t;

typedef enum {
    NC_ATTR_SRC_SUBJECT  = 0,
    NC_ATTR_SRC_RESOURCE = 1,
    NC_ATTR_SRC_ENV      = 2
} nc_attr_src_t;

/* ------------------------------------------------------------------------- */
/* Core data structures                                                      */
/* ------------------------------------------------------------------------- */

typedef struct {
    char key[NC_AUTHZ_MAX_NAME];
    char value[NC_AUTHZ_MAX_VAL];
} nc_authz_attr_t;

typedef struct {
    char tenant_id[NC_AUTHZ_MAX_ID];
    char user_id[NC_AUTHZ_MAX_ID];
    bool is_super_tenant;
    char roles[NC_AUTHZ_MAX_SUBJECT_ROLES][NC_AUTHZ_MAX_NAME];
    size_t role_count;
    nc_authz_attr_t attrs[NC_AUTHZ_MAX_ATTRS];
    size_t attr_count;
} nc_authz_subject_t;

typedef struct {
    char tenant_id[NC_AUTHZ_MAX_ID];
    char resource_name[NC_AUTHZ_MAX_NAME];
    char owner_id[NC_AUTHZ_MAX_ID];
    nc_authz_attr_t attrs[NC_AUTHZ_MAX_ATTRS];
    size_t attr_count;
} nc_authz_resource_t;

typedef struct {
    nc_authz_attr_t attrs[NC_AUTHZ_MAX_ATTRS];
    size_t attr_count;
} nc_authz_env_t;

typedef struct {
    char tenant_id[NC_AUTHZ_MAX_ID];
    char name[NC_AUTHZ_MAX_NAME];
    size_t parent_indices[NC_AUTHZ_MAX_PARENTS];
    size_t parent_count;
} nc_authz_role_t;

typedef struct {
    char tenant_id[NC_AUTHZ_MAX_ID];
    char role_name[NC_AUTHZ_MAX_NAME];
    char resource_pattern[NC_AUTHZ_MAX_NAME];
    char action_pattern[NC_AUTHZ_MAX_NAME];
    nc_authz_effect_t effect;
} nc_authz_perm_t;

typedef struct {
    nc_attr_src_t source;
    nc_abac_op_t op;
    char attr_key[NC_AUTHZ_MAX_NAME];
    char expected[NC_AUTHZ_MAX_VAL];
} nc_abac_pred_t;

typedef struct {
    char rule_id[NC_AUTHZ_MAX_ID];
    char tenant_id[NC_AUTHZ_MAX_ID]; /* exact tenant_id or "*" for global */
    nc_authz_effect_t effect;
    char resource_pattern[NC_AUTHZ_MAX_NAME];
    char action_pattern[NC_AUTHZ_MAX_NAME];
    nc_abac_pred_t preds[NC_AUTHZ_MAX_PREDS];
    size_t pred_count;
    bool enabled;
} nc_abac_rule_t;

typedef struct {
    nc_authz_role_t roles[NC_AUTHZ_MAX_ROLES];
    size_t role_count;
    nc_authz_perm_t perms[NC_AUTHZ_MAX_PERMS];
    size_t perm_count;
    nc_abac_rule_t rules[NC_AUTHZ_MAX_RULES];
    size_t rule_count;
} nc_authz_store_t;

typedef struct {
    bool allowed;
    nc_authz_reason_t reason_code;
    char matched_rule_id[NC_AUTHZ_MAX_ID];
    char matched_role[NC_AUTHZ_MAX_NAME];
    char audit_trace[NC_AUTHZ_MAX_TRACE];
} nc_authz_decision_t;

/* ------------------------------------------------------------------------- */
/* Internal string, wildcard & trace helpers                                 */
/* ------------------------------------------------------------------------- */

static inline bool nc_authz_str_empty(const char *s) {
    return (s == NULL || s[0] == '\0');
}

static inline void nc_authz_str_copy(char *dst, size_t dst_cap, const char *src) {
    size_t n;
    if (dst == NULL || dst_cap == 0u) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    n = strlen(src);
    if (n >= dst_cap) {
        n = dst_cap - 1u;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static inline void nc_authz_trace_append(nc_authz_decision_t *dec,
                                             const char *text) {
    size_t cur;
    size_t rem;
    size_t add;
    if (dec == NULL || text == NULL) {
        return;
    }
    cur = strlen(dec->audit_trace);
    if (cur + 1u >= sizeof(dec->audit_trace)) {
        return;
    }
    rem = sizeof(dec->audit_trace) - cur - 1u;
    add = strlen(text);
    if (add > rem) {
        add = rem;
    }
    memcpy(dec->audit_trace + cur, text, add);
    dec->audit_trace[cur + add] = '\0';
}

/* Linear-time glob matcher supporting '*' wildcard (no backtracking blowup). */
static inline bool nc_authz_glob_match(const char *pat, const char *val) {
    const char *p = pat;
    const char *v = val;
    const char *star_p = NULL;
    const char *star_v = NULL;

    if (pat == NULL || val == NULL) {
        return false;
    }

    while (*v != '\0') {
        if (*p == '*') {
            star_p = p++;
            star_v = v;
        } else if (*p == *v) {
            p++;
            v++;
        } else if (star_p != NULL) {
            p = star_p + 1;
            v = ++star_v;
        } else {
            return false;
        }
    }

    while (*p == '*') {
        p++;
    }
    return (*p == '\0');
}

/* Splits a "resource:action" pattern into separate components. */
static inline nc_authz_err_t nc_authz_split_perm(const char *perm_pattern,
                                                         char *res_out,
                                                         size_t res_cap,
                                                         char *act_out,
                                                         size_t act_cap) {
    const char *colon;
    size_t res_len;
    size_t act_len;

    if (nc_authz_str_empty(perm_pattern)) {
        return NC_AUTHZ_ERR_BAD_PATTERN;
    }

    if (strcmp(perm_pattern, "*") == 0) {
        nc_authz_str_copy(res_out, res_cap, "*");
        nc_authz_str_copy(act_out, act_cap, "*");
        return NC_AUTHZ_OK;
    }

    colon = strchr(perm_pattern, ':');
    if (colon == NULL) {
        return NC_AUTHZ_ERR_BAD_PATTERN;
    }

    res_len = (size_t)(colon - perm_pattern);
    act_len = strlen(colon + 1);
    if (res_len == 0u || act_len == 0u ||
        res_len >= res_cap || act_len >= act_cap) {
        return NC_AUTHZ_ERR_BAD_PATTERN;
    }

    memcpy(res_out, perm_pattern, res_len);
    res_out[res_len] = '\0';
    memcpy(act_out, colon + 1, act_len);
    act_out[act_len] = '\0';
    return NC_AUTHZ_OK;
}

static inline bool nc_authz_csv_contains(const char *csv, const char *target) {
    const char *p = csv;
    size_t target_len;

    if (csv == NULL || target == NULL) {
        return false;
    }
    target_len = strlen(target);

    for (;;) {
        const char *start;
        const char *end;
        const char *comma;

        while (*p == ' ' || *p == '\t') {
            p++;
        }
        start = p;
        comma = strchr(p, ',');
        end = (comma != NULL) ? comma : (p + strlen(p));
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) {
            end--;
        }
        if ((size_t)(end - start) == target_len &&
            memcmp(start, target, target_len) == 0) {
            return true;
        }
        if (comma == NULL) {
            break;
        }
        p = comma + 1;
    }

    return false;
}

static inline const char *nc_authz_find_attr(const nc_authz_attr_t *attrs,
                                                 size_t count,
                                                 const char *key) {
    size_t i;
    if (attrs == NULL || key == NULL) {
        return NULL;
    }
    for (i = 0u; i < count; i++) {
        if (strcmp(attrs[i].key, key) == 0) {
            return attrs[i].value;
        }
    }
    return NULL;
}

static inline const char *nc_authz_reason_name(nc_authz_reason_t reason) {
    switch (reason) {
        case NC_AUTHZ_DENY_DEFAULT:         return "DENY_DEFAULT";
        case NC_AUTHZ_ALLOW_RBAC:           return "ALLOW_RBAC";
        case NC_AUTHZ_ALLOW_ABAC:           return "ALLOW_ABAC";
        case NC_AUTHZ_DENY_TENANT_MISMATCH: return "DENY_TENANT_MISMATCH";
        case NC_AUTHZ_DENY_EXPLICIT_RBAC:   return "DENY_EXPLICIT_RBAC";
        case NC_AUTHZ_DENY_EXPLICIT_ABAC:   return "DENY_EXPLICIT_ABAC";
        case NC_AUTHZ_DENY_INVALID_INPUT:   return "DENY_INVALID_INPUT";
        default:                                return "UNKNOWN";
    }
}

/* ------------------------------------------------------------------------- */
/* Store initialization & entity builders                                    */
/* ------------------------------------------------------------------------- */

static inline void nc_authz_store_init(nc_authz_store_t *store) {
    if (store == NULL) {
        return;
    }
    memset(store, 0, sizeof(*store));
}

static inline void nc_authz_subject_init(nc_authz_subject_t *subject,
                                             const char *tenant_id,
                                             const char *user_id,
                                             bool is_super_tenant) {
    if (subject == NULL) {
        return;
    }
    memset(subject, 0, sizeof(*subject));
    nc_authz_str_copy(subject->tenant_id, sizeof(subject->tenant_id), tenant_id);
    nc_authz_str_copy(subject->user_id, sizeof(subject->user_id), user_id);
    subject->is_super_tenant = is_super_tenant;
}

static inline nc_authz_err_t nc_authz_subject_add_role(
    nc_authz_subject_t *subject,
    const char *role_name) {
    size_t i;
    if (subject == NULL || nc_authz_str_empty(role_name)) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }
    for (i = 0u; i < subject->role_count; i++) {
        if (strcmp(subject->roles[i], role_name) == 0) {
            return NC_AUTHZ_OK;
        }
    }
    if (subject->role_count >= NC_AUTHZ_MAX_SUBJECT_ROLES) {
        return NC_AUTHZ_ERR_FULL;
    }
    nc_authz_str_copy(subject->roles[subject->role_count],
                          sizeof(subject->roles[0]), role_name);
    subject->role_count++;
    return NC_AUTHZ_OK;
}

static inline nc_authz_err_t nc_authz_set_attr(nc_authz_attr_t *attrs,
                                                       size_t *count,
                                                       size_t max_count,
                                                       const char *key,
                                                       const char *value) {
    size_t i;
    if (attrs == NULL || count == NULL || nc_authz_str_empty(key) || value == NULL) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }
    for (i = 0u; i < *count; i++) {
        if (strcmp(attrs[i].key, key) == 0) {
            nc_authz_str_copy(attrs[i].value, sizeof(attrs[i].value), value);
            return NC_AUTHZ_OK;
        }
    }
    if (*count >= max_count) {
        return NC_AUTHZ_ERR_FULL;
    }
    nc_authz_str_copy(attrs[*count].key, sizeof(attrs[0].key), key);
    nc_authz_str_copy(attrs[*count].value, sizeof(attrs[0].value), value);
    (*count)++;
    return NC_AUTHZ_OK;
}

static inline nc_authz_err_t nc_authz_subject_set_attr(
    nc_authz_subject_t *subject,
    const char *key,
    const char *value) {
    if (subject == NULL) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }
    return nc_authz_set_attr(subject->attrs, &subject->attr_count,
                                 NC_AUTHZ_MAX_ATTRS, key, value);
}

static inline void nc_authz_resource_init(nc_authz_resource_t *resource,
                                              const char *tenant_id,
                                              const char *resource_name,
                                              const char *owner_id) {
    if (resource == NULL) {
        return;
    }
    memset(resource, 0, sizeof(*resource));
    nc_authz_str_copy(resource->tenant_id, sizeof(resource->tenant_id), tenant_id);
    nc_authz_str_copy(resource->resource_name,
                          sizeof(resource->resource_name), resource_name);
    nc_authz_str_copy(resource->owner_id, sizeof(resource->owner_id), owner_id);
}

static inline nc_authz_err_t nc_authz_resource_set_attr(
    nc_authz_resource_t *resource,
    const char *key,
    const char *value) {
    if (resource == NULL) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }
    return nc_authz_set_attr(resource->attrs, &resource->attr_count,
                                 NC_AUTHZ_MAX_ATTRS, key, value);
}

static inline void nc_authz_env_init(nc_authz_env_t *env) {
    if (env == NULL) {
        return;
    }
    memset(env, 0, sizeof(*env));
}

static inline nc_authz_err_t nc_authz_env_set_attr(
    nc_authz_env_t *env,
    const char *key,
    const char *value) {
    if (env == NULL) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }
    return nc_authz_set_attr(env->attrs, &env->attr_count,
                                 NC_AUTHZ_MAX_ATTRS, key, value);
}

/* ------------------------------------------------------------------------- */
/* RBAC: role registry, inheritance (DFS cycle check), and permissions       */
/* ------------------------------------------------------------------------- */

static inline int nc_authz_find_role(const nc_authz_store_t *store,
                                         const char *tenant_id,
                                         const char *role_name) {
    size_t i;
    if (store == NULL || nc_authz_str_empty(tenant_id) ||
        nc_authz_str_empty(role_name)) {
        return -1;
    }
    for (i = 0u; i < store->role_count; i++) {
        if (strcmp(store->roles[i].tenant_id, tenant_id) == 0 &&
            strcmp(store->roles[i].name, role_name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static inline int nc_authz_ensure_role(nc_authz_store_t *store,
                                           const char *tenant_id,
                                           const char *role_name) {
    int idx;
    if (store == NULL || nc_authz_str_empty(tenant_id) ||
        nc_authz_str_empty(role_name)) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }
    idx = nc_authz_find_role(store, tenant_id, role_name);
    if (idx >= 0) {
        return idx;
    }
    if (store->role_count >= NC_AUTHZ_MAX_ROLES) {
        return NC_AUTHZ_ERR_FULL;
    }
    idx = (int)store->role_count;
    nc_authz_str_copy(store->roles[idx].tenant_id,
                          sizeof(store->roles[idx].tenant_id), tenant_id);
    nc_authz_str_copy(store->roles[idx].name,
                          sizeof(store->roles[idx].name), role_name);
    store->roles[idx].parent_count = 0u;
    store->role_count++;
    return idx;
}

static inline nc_authz_err_t nc_authz_add_role(nc_authz_store_t *store,
                                                       const char *tenant_id,
                                                       const char *role_name) {
    int idx = nc_authz_ensure_role(store, tenant_id, role_name);
    return (idx >= 0) ? NC_AUTHZ_OK : (nc_authz_err_t)idx;
}

/* DFS reachability check: returns true if `target_idx` is reachable from `cur_idx`. */
static inline bool nc_authz_dfs_reaches(const nc_authz_store_t *store,
                                            size_t cur_idx,
                                            size_t target_idx,
                                            uint8_t visited[NC_AUTHZ_MAX_ROLES]) {
    size_t i;
    if (cur_idx == target_idx) {
        return true;
    }
    if (visited[cur_idx]) {
        return false;
    }
    visited[cur_idx] = 1u;

    for (i = 0u; i < store->roles[cur_idx].parent_count; i++) {
        size_t next_idx = store->roles[cur_idx].parent_indices[i];
        if (next_idx < store->role_count &&
            nc_authz_dfs_reaches(store, next_idx, target_idx, visited)) {
            return true;
        }
    }
    return false;
}

/*
 * Declares `child_role` inherits permissions from `parent_role` inside `tenant_id`.
 * Rejects self-inheritance and any direct or transitive cycle via DFS.
 */
static inline nc_authz_err_t nc_authz_role_inherits(
    nc_authz_store_t *store,
    const char *tenant_id,
    const char *child_role,
    const char *parent_role) {
    int child_idx;
    int parent_idx;
    size_t i;
    uint8_t visited[NC_AUTHZ_MAX_ROLES];

    if (store == NULL || nc_authz_str_empty(tenant_id) ||
        nc_authz_str_empty(child_role) ||
        nc_authz_str_empty(parent_role)) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }
    if (strcmp(child_role, parent_role) == 0) {
        return NC_AUTHZ_ERR_CYCLE;
    }

    child_idx = nc_authz_ensure_role(store, tenant_id, child_role);
    if (child_idx < 0) {
        return (nc_authz_err_t)child_idx;
    }
    parent_idx = nc_authz_ensure_role(store, tenant_id, parent_role);
    if (parent_idx < 0) {
        return (nc_authz_err_t)parent_idx;
    }

    /* Idempotent if edge already exists. */
    for (i = 0u; i < store->roles[child_idx].parent_count; i++) {
        if (store->roles[child_idx].parent_indices[i] == (size_t)parent_idx) {
            return NC_AUTHZ_OK;
        }
    }

    /* Adding child -> parent creates a cycle iff parent can already reach child. */
    memset(visited, 0, sizeof(visited));
    if (nc_authz_dfs_reaches(store, (size_t)parent_idx, (size_t)child_idx, visited)) {
        return NC_AUTHZ_ERR_CYCLE;
    }

    if (store->roles[child_idx].parent_count >= NC_AUTHZ_MAX_PARENTS) {
        return NC_AUTHZ_ERR_FULL;
    }

    store->roles[child_idx].parent_indices[store->roles[child_idx].parent_count] =
        (size_t)parent_idx;
    store->roles[child_idx].parent_count++;
    return NC_AUTHZ_OK;
}

static inline nc_authz_err_t nc_authz_grant_role_perm(
    nc_authz_store_t *store,
    const char *tenant_id,
    const char *role_name,
    const char *perm_pattern,
    nc_authz_effect_t effect) {
    char res_pat[NC_AUTHZ_MAX_NAME];
    char act_pat[NC_AUTHZ_MAX_NAME];
    nc_authz_err_t err;
    int role_idx;
    nc_authz_perm_t *perm;

    if (store == NULL || nc_authz_str_empty(tenant_id) ||
        nc_authz_str_empty(role_name)) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }
    if (effect != NC_AUTHZ_EFFECT_ALLOW && effect != NC_AUTHZ_EFFECT_DENY) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }

    err = nc_authz_split_perm(perm_pattern, res_pat, sizeof(res_pat),
                                  act_pat, sizeof(act_pat));
    if (err != NC_AUTHZ_OK) {
        return err;
    }

    role_idx = nc_authz_ensure_role(store, tenant_id, role_name);
    if (role_idx < 0) {
        return (nc_authz_err_t)role_idx;
    }

    if (store->perm_count >= NC_AUTHZ_MAX_PERMS) {
        return NC_AUTHZ_ERR_FULL;
    }

    perm = &store->perms[store->perm_count++];
    nc_authz_str_copy(perm->tenant_id, sizeof(perm->tenant_id), tenant_id);
    nc_authz_str_copy(perm->role_name, sizeof(perm->role_name), role_name);
    nc_authz_str_copy(perm->resource_pattern,
                          sizeof(perm->resource_pattern), res_pat);
    nc_authz_str_copy(perm->action_pattern,
                          sizeof(perm->action_pattern), act_pat);
    perm->effect = effect;
    return NC_AUTHZ_OK;
}

/* ------------------------------------------------------------------------- */
/* ABAC: rule registration and predicate evaluation                          */
/* ------------------------------------------------------------------------- */

static inline nc_authz_err_t nc_authz_add_abac_rule(
    nc_authz_store_t *store,
    const char *rule_id,
    const char *tenant_id,
    nc_authz_effect_t effect,
    const char *resource_pattern,
    const char *action_pattern,
    size_t *out_rule_idx) {
    nc_abac_rule_t *rule;
    size_t idx;

    if (store == NULL || nc_authz_str_empty(rule_id) ||
        nc_authz_str_empty(tenant_id) ||
        nc_authz_str_empty(resource_pattern) ||
        nc_authz_str_empty(action_pattern)) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }
    if (effect != NC_AUTHZ_EFFECT_ALLOW && effect != NC_AUTHZ_EFFECT_DENY) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }
    if (store->rule_count >= NC_AUTHZ_MAX_RULES) {
        return NC_AUTHZ_ERR_FULL;
    }

    idx = store->rule_count++;
    rule = &store->rules[idx];
    memset(rule, 0, sizeof(*rule));
    nc_authz_str_copy(rule->rule_id, sizeof(rule->rule_id), rule_id);
    nc_authz_str_copy(rule->tenant_id, sizeof(rule->tenant_id), tenant_id);
    rule->effect = effect;
    nc_authz_str_copy(rule->resource_pattern,
                          sizeof(rule->resource_pattern), resource_pattern);
    nc_authz_str_copy(rule->action_pattern,
                          sizeof(rule->action_pattern), action_pattern);
    rule->enabled = true;

    if (out_rule_idx != NULL) {
        *out_rule_idx = idx;
    }
    return NC_AUTHZ_OK;
}

static inline nc_authz_err_t nc_authz_rule_add_pred(
    nc_authz_store_t *store,
    size_t rule_idx,
    nc_attr_src_t source,
    nc_abac_op_t op,
    const char *attr_key,
    const char *expected) {
    nc_abac_rule_t *rule;
    nc_abac_pred_t *pred;

    if (store == NULL || rule_idx >= store->rule_count) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }
    if (op != NC_ABAC_OP_OWNER_MATCH &&
        (nc_authz_str_empty(attr_key) || expected == NULL)) {
        return NC_AUTHZ_ERR_INVALID_ARG;
    }

    rule = &store->rules[rule_idx];
    if (rule->pred_count >= NC_AUTHZ_MAX_PREDS) {
        return NC_AUTHZ_ERR_FULL;
    }

    pred = &rule->preds[rule->pred_count++];
    pred->source = source;
    pred->op = op;
    nc_authz_str_copy(pred->attr_key, sizeof(pred->attr_key), attr_key);
    nc_authz_str_copy(pred->expected, sizeof(pred->expected), expected);
    return NC_AUTHZ_OK;
}

static inline bool nc_authz_eval_pred(const nc_abac_pred_t *pred,
                                          const nc_authz_subject_t *subject,
                                          const nc_authz_resource_t *resource,
                                          const nc_authz_env_t *env) {
    const char *actual = NULL;

    if (pred->op == NC_ABAC_OP_OWNER_MATCH) {
        if (nc_authz_str_empty(subject->user_id) ||
            nc_authz_str_empty(resource->owner_id)) {
            return false;
        }
        return (strcmp(subject->user_id, resource->owner_id) == 0);
    }

    switch (pred->source) {
        case NC_ATTR_SRC_SUBJECT:
            actual = nc_authz_find_attr(subject->attrs,
                                            subject->attr_count,
                                            pred->attr_key);
            break;
        case NC_ATTR_SRC_RESOURCE:
            actual = nc_authz_find_attr(resource->attrs,
                                            resource->attr_count,
                                            pred->attr_key);
            break;
        case NC_ATTR_SRC_ENV:
            if (env != NULL) {
                actual = nc_authz_find_attr(env->attrs,
                                                env->attr_count,
                                                pred->attr_key);
            }
            break;
        default:
            return false;
    }

    if (actual == NULL) {
        return false;
    }

    switch (pred->op) {
        case NC_ABAC_OP_EQ:
            return (strcmp(actual, pred->expected) == 0);
        case NC_ABAC_OP_NEQ:
            return (strcmp(actual, pred->expected) != 0);
        case NC_ABAC_OP_PREFIX:
            return (strncmp(actual, pred->expected, strlen(pred->expected)) == 0);
        case NC_ABAC_OP_IN_CSV:
            return nc_authz_csv_contains(pred->expected, actual);
        case NC_ABAC_OP_OWNER_MATCH:
        default:
            return false;
    }
}

/* ------------------------------------------------------------------------- */
/* Policy Decision Point (PDP)                                               */
/* ------------------------------------------------------------------------- */

static inline void nc_authz_collect_role_closure(
    const nc_authz_store_t *store,
    size_t role_idx,
    uint8_t active_roles[NC_AUTHZ_MAX_ROLES]) {
    size_t i;
    if (role_idx >= store->role_count || active_roles[role_idx]) {
        return;
    }
    active_roles[role_idx] = 1u;
    for (i = 0u; i < store->roles[role_idx].parent_count; i++) {
        nc_authz_collect_role_closure(store,
                                          store->roles[role_idx].parent_indices[i],
                                          active_roles);
    }
}

static inline nc_authz_decision_t nc_authz_evaluate(
    const nc_authz_store_t *store,
    const nc_authz_subject_t *subject,
    const nc_authz_resource_t *resource,
    const char *action,
    const nc_authz_env_t *env) {
    nc_authz_decision_t dec;
    uint8_t active_roles[NC_AUTHZ_MAX_ROLES];
    bool rbac_allow = false;
    bool rbac_deny = false;
    bool abac_allow = false;
    bool abac_deny = false;
    char rbac_allow_role[NC_AUTHZ_MAX_NAME];
    char rbac_deny_role[NC_AUTHZ_MAX_NAME];
    char abac_allow_rule[NC_AUTHZ_MAX_ID];
    char abac_deny_rule[NC_AUTHZ_MAX_ID];
    char buf[256];
    const char *eval_tenant;
    size_t i;
    size_t j;

    memset(&dec, 0, sizeof(dec));
    rbac_allow_role[0] = '\0';
    rbac_deny_role[0] = '\0';
    abac_allow_rule[0] = '\0';
    abac_deny_rule[0] = '\0';

    if (store == NULL || subject == NULL || resource == NULL ||
        nc_authz_str_empty(action) ||
        nc_authz_str_empty(resource->resource_name) ||
        nc_authz_str_empty(resource->tenant_id) ||
        (!subject->is_super_tenant && nc_authz_str_empty(subject->tenant_id))) {
        dec.allowed = false;
        dec.reason_code = NC_AUTHZ_DENY_INVALID_INPUT;
        nc_authz_str_copy(dec.audit_trace, sizeof(dec.audit_trace),
                              "input=invalid -> DENY_INVALID_INPUT");
        return dec;
    }

    /* Step 1: Strict fail-closed tenant isolation boundary. */
    if (!subject->is_super_tenant &&
        strcmp(subject->tenant_id, resource->tenant_id) != 0) {
        dec.allowed = false;
        dec.reason_code = NC_AUTHZ_DENY_TENANT_MISMATCH;
        snprintf(dec.audit_trace, sizeof(dec.audit_trace),
                 "tenant_check=FAIL(subj=%s,res=%s) -> DENY_TENANT_MISMATCH",
                 subject->tenant_id, resource->tenant_id);
        return dec;
    }

    eval_tenant = resource->tenant_id;
    snprintf(buf, sizeof(buf),
             "tenant_check=OK(subj=%s,res=%s,super=%d); ",
             subject->tenant_id[0] ? subject->tenant_id : "-",
             resource->tenant_id,
             subject->is_super_tenant ? 1 : 0);
    nc_authz_trace_append(&dec, buf);

    /* Step 2: Expand RBAC role hierarchy within target tenant. */
    memset(active_roles, 0, sizeof(active_roles));
    for (i = 0u; i < subject->role_count; i++) {
        int role_idx = nc_authz_find_role(store, eval_tenant, subject->roles[i]);
        if (role_idx >= 0) {
            nc_authz_collect_role_closure(store, (size_t)role_idx, active_roles);
        }
    }

    /* Evaluate all RBAC permission grants for active roles. */
    for (i = 0u; i < store->perm_count; i++) {
        const nc_authz_perm_t *perm = &store->perms[i];
        int role_idx;

        if (strcmp(perm->tenant_id, eval_tenant) != 0) {
            continue;
        }
        role_idx = nc_authz_find_role(store, eval_tenant, perm->role_name);
        if (role_idx < 0 || !active_roles[role_idx]) {
            continue;
        }
        if (!nc_authz_glob_match(perm->resource_pattern, resource->resource_name) ||
            !nc_authz_glob_match(perm->action_pattern, action)) {
            continue;
        }

        if (perm->effect == NC_AUTHZ_EFFECT_DENY && !rbac_deny) {
            rbac_deny = true;
            nc_authz_str_copy(rbac_deny_role, sizeof(rbac_deny_role),
                                  perm->role_name);
        } else if (perm->effect == NC_AUTHZ_EFFECT_ALLOW && !rbac_allow) {
            rbac_allow = true;
            nc_authz_str_copy(rbac_allow_role, sizeof(rbac_allow_role),
                                  perm->role_name);
        }
    }

    /* Step 3: Evaluate ABAC policy rules (matching tenant or global "*"). */
    for (i = 0u; i < store->rule_count; i++) {
        const nc_abac_rule_t *rule = &store->rules[i];
        bool all_match = true;

        if (!rule->enabled) {
            continue;
        }
        if (strcmp(rule->tenant_id, eval_tenant) != 0 &&
            strcmp(rule->tenant_id, "*") != 0) {
            continue;
        }
        if (!nc_authz_glob_match(rule->resource_pattern, resource->resource_name) ||
            !nc_authz_glob_match(rule->action_pattern, action)) {
            continue;
        }

        for (j = 0u; j < rule->pred_count; j++) {
            if (!nc_authz_eval_pred(&rule->preds[j], subject, resource, env)) {
                all_match = false;
                break;
            }
        }
        if (!all_match) {
            continue;
        }

        if (rule->effect == NC_AUTHZ_EFFECT_DENY && !abac_deny) {
            abac_deny = true;
            nc_authz_str_copy(abac_deny_rule, sizeof(abac_deny_rule),
                                  rule->rule_id);
        } else if (rule->effect == NC_AUTHZ_EFFECT_ALLOW && !abac_allow) {
            abac_allow = true;
            nc_authz_str_copy(abac_allow_rule, sizeof(abac_allow_rule),
                                  rule->rule_id);
        }
    }

    /* Step 4: Deny-overrides-allow precedence (default deny). */
    if (abac_deny) {
        dec.allowed = false;
        dec.reason_code = NC_AUTHZ_DENY_EXPLICIT_ABAC;
        nc_authz_str_copy(dec.matched_rule_id, sizeof(dec.matched_rule_id),
                              abac_deny_rule);
        snprintf(buf, sizeof(buf), "rbac=%s abac=DENY(%s) -> %s",
                 rbac_deny ? "DENY" : (rbac_allow ? "ALLOW" : "NONE"),
                 abac_deny_rule,
                 nc_authz_reason_name(dec.reason_code));
    } else if (rbac_deny) {
        dec.allowed = false;
        dec.reason_code = NC_AUTHZ_DENY_EXPLICIT_RBAC;
        nc_authz_str_copy(dec.matched_role, sizeof(dec.matched_role),
                              rbac_deny_role);
        snprintf(buf, sizeof(buf), "rbac=DENY(%s) abac=%s -> %s",
                 rbac_deny_role,
                 abac_allow ? "ALLOW" : "NONE",
                 nc_authz_reason_name(dec.reason_code));
    } else if (abac_allow) {
        dec.allowed = true;
        dec.reason_code = NC_AUTHZ_ALLOW_ABAC;
        nc_authz_str_copy(dec.matched_rule_id, sizeof(dec.matched_rule_id),
                              abac_allow_rule);
        snprintf(buf, sizeof(buf), "rbac=%s abac=ALLOW(%s) -> %s",
                 rbac_allow ? "ALLOW" : "NONE",
                 abac_allow_rule,
                 nc_authz_reason_name(dec.reason_code));
    } else if (rbac_allow) {
        dec.allowed = true;
        dec.reason_code = NC_AUTHZ_ALLOW_RBAC;
        nc_authz_str_copy(dec.matched_role, sizeof(dec.matched_role),
                              rbac_allow_role);
        snprintf(buf, sizeof(buf), "rbac=ALLOW(%s) abac=NONE -> %s",
                 rbac_allow_role,
                 nc_authz_reason_name(dec.reason_code));
    } else {
        dec.allowed = false;
        dec.reason_code = NC_AUTHZ_DENY_DEFAULT;
        snprintf(buf, sizeof(buf), "rbac=NONE abac=NONE -> %s",
                 nc_authz_reason_name(dec.reason_code));
    }

    nc_authz_trace_append(&dec, buf);
    return dec;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_RBAC_ABAC_H */
