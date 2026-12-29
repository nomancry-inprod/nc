#ifndef NC_CRDT_H
#define NC_CRDT_H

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

/* --- Compile-time bounded capacities (caller may override before include) --- */
#ifndef NC_CRDT_MAX_NODES
#define NC_CRDT_MAX_NODES 16u
#endif

#ifndef NC_CRDT_MAX_VAL_SIZE
#define NC_CRDT_MAX_VAL_SIZE 128u
#endif

#ifndef NC_CRDT_MAX_ELEM_SIZE
#define NC_CRDT_MAX_ELEM_SIZE 64u
#endif

#ifndef NC_CRDT_ORSET_MAX_TAGS
#define NC_CRDT_ORSET_MAX_TAGS 64u
#endif

/* --- Status codes --- */
typedef enum {
    NC_CRDT_OK              = 0,
    NC_CRDT_ERR_INVALID_ARG = -1,
    NC_CRDT_ERR_NODE_ID     = -2,
    NC_CRDT_ERR_TOO_BIG     = -3,
    NC_CRDT_ERR_FULL        = -4,
    NC_CRDT_ERR_OVERFLOW    = -5,
    NC_CRDT_ERR_EMPTY       = -6
} nc_crdt_status_t;

/* ============================================================================
 * 1. Hybrid Logical Clock (HLC) — Kulkarni et al. (2014)
 *    Total order: (physical_ms, logical, node_id)
 * ============================================================================ */
typedef struct {
    uint64_t physical_ms;
    uint32_t logical;
    uint32_t node_id;
} nc_hlc_t;

static inline nc_crdt_status_t nc_hlc_init(
    nc_hlc_t* hlc,
    uint64_t      physical_ms,
    uint32_t      node_id
) {
    if (!hlc) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    hlc->physical_ms = physical_ms;
    hlc->logical     = 0u;
    hlc->node_id     = node_id;
    return NC_CRDT_OK;
}

static inline int nc_hlc_compare(
    const nc_hlc_t* a,
    const nc_hlc_t* b
) {
    if (a->physical_ms != b->physical_ms) {
        return (a->physical_ms < b->physical_ms) ? -1 : 1;
    }
    if (a->logical != b->logical) {
        return (a->logical < b->logical) ? -1 : 1;
    }
    if (a->node_id != b->node_id) {
        return (a->node_id < b->node_id) ? -1 : 1;
    }
    return 0;
}

static inline nc_crdt_status_t nc_hlc_tick(
    nc_hlc_t* hlc,
    uint64_t      wall_ms
) {
    uint64_t l_old;
    uint64_t l_new;

    if (!hlc) {
        return NC_CRDT_ERR_INVALID_ARG;
    }

    l_old = hlc->physical_ms;
    l_new = (wall_ms > l_old) ? wall_ms : l_old;
    if (l_new == l_old) {
        if (hlc->logical == UINT32_MAX) {
            return NC_CRDT_ERR_OVERFLOW;
        }
        hlc->logical++;
    } else {
        hlc->logical = 0u;
    }
    hlc->physical_ms = l_new;
    return NC_CRDT_OK;
}

static inline nc_crdt_status_t nc_hlc_receive(
    nc_hlc_t*       hlc,
    const nc_hlc_t* remote,
    uint64_t            wall_ms
) {
    uint64_t l_old;
    uint64_t l_msg;
    uint64_t l_new;
    uint32_t c_new;

    if (!hlc || !remote) {
        return NC_CRDT_ERR_INVALID_ARG;
    }

    l_old = hlc->physical_ms;
    l_msg = remote->physical_ms;
    l_new = l_old;
    if (l_msg > l_new) {
        l_new = l_msg;
    }
    if (wall_ms > l_new) {
        l_new = wall_ms;
    }

    if (l_new == l_old && l_new == l_msg) {
        uint32_t c_max = (hlc->logical > remote->logical) ? hlc->logical : remote->logical;
        if (c_max == UINT32_MAX) {
            return NC_CRDT_ERR_OVERFLOW;
        }
        c_new = c_max + 1u;
    } else if (l_new == l_old) {
        if (hlc->logical == UINT32_MAX) {
            return NC_CRDT_ERR_OVERFLOW;
        }
        c_new = hlc->logical + 1u;
    } else if (l_new == l_msg) {
        if (remote->logical == UINT32_MAX) {
            return NC_CRDT_ERR_OVERFLOW;
        }
        c_new = remote->logical + 1u;
    } else {
        c_new = 0u;
    }

    hlc->physical_ms = l_new;
    hlc->logical     = c_new;
    return NC_CRDT_OK;
}

/* ============================================================================
 * 2. G-Counter (Grow-only distributed counter)
 *    Join-semilattice: component-wise max
 * ============================================================================ */
typedef struct {
    uint64_t counts[NC_CRDT_MAX_NODES];
} nc_gcounter_t;

static inline nc_crdt_status_t nc_gcounter_init(nc_gcounter_t* c) {
    if (!c) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    memset(c, 0, sizeof(*c));
    return NC_CRDT_OK;
}

static inline nc_crdt_status_t nc_gcounter_inc(
    nc_gcounter_t* c,
    uint32_t           node_id,
    uint64_t           delta
) {
    if (!c) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    if (node_id >= NC_CRDT_MAX_NODES) {
        return NC_CRDT_ERR_NODE_ID;
    }
    if (c->counts[node_id] > UINT64_MAX - delta) {
        return NC_CRDT_ERR_OVERFLOW;
    }
    c->counts[node_id] += delta;
    return NC_CRDT_OK;
}

static inline uint64_t nc_gcounter_value(const nc_gcounter_t* c) {
    uint64_t sum = 0u;
    uint32_t i;
    if (!c) {
        return 0u;
    }
    for (i = 0u; i < NC_CRDT_MAX_NODES; i++) {
        sum += c->counts[i];
    }
    return sum;
}

static inline nc_crdt_status_t nc_gcounter_merge(
    nc_gcounter_t*       dst,
    const nc_gcounter_t* src
) {
    uint32_t i;
    if (!dst || !src) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    for (i = 0u; i < NC_CRDT_MAX_NODES; i++) {
        if (src->counts[i] > dst->counts[i]) {
            dst->counts[i] = src->counts[i];
        }
    }
    return NC_CRDT_OK;
}

static inline bool nc_gcounter_equal(
    const nc_gcounter_t* a,
    const nc_gcounter_t* b
) {
    uint32_t i;
    if (!a || !b) {
        return false;
    }
    for (i = 0u; i < NC_CRDT_MAX_NODES; i++) {
        if (a->counts[i] != b->counts[i]) {
            return false;
        }
    }
    return true;
}

/* ============================================================================
 * 3. PN-Counter (Positive-Negative distributed counter)
 *    Join-semilattice: product of two G-Counters (p, n)
 * ============================================================================ */
typedef struct {
    nc_gcounter_t p;
    nc_gcounter_t n;
} nc_pncounter_t;

static inline nc_crdt_status_t nc_pncounter_init(nc_pncounter_t* c) {
    if (!c) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    memset(c, 0, sizeof(*c));
    return NC_CRDT_OK;
}

static inline nc_crdt_status_t nc_pncounter_inc(
    nc_pncounter_t* c,
    uint32_t            node_id,
    uint64_t            delta
) {
    if (!c) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    return nc_gcounter_inc(&c->p, node_id, delta);
}

static inline nc_crdt_status_t nc_pncounter_dec(
    nc_pncounter_t* c,
    uint32_t            node_id,
    uint64_t            delta
) {
    if (!c) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    return nc_gcounter_inc(&c->n, node_id, delta);
}

static inline int64_t nc_pncounter_value(const nc_pncounter_t* c) {
    uint64_t pv;
    uint64_t nv;
    if (!c) {
        return 0;
    }
    pv = nc_gcounter_value(&c->p);
    nv = nc_gcounter_value(&c->n);
    if (pv >= nv) {
        return (int64_t)(pv - nv);
    }
    return -(int64_t)(nv - pv);
}

static inline nc_crdt_status_t nc_pncounter_merge(
    nc_pncounter_t*       dst,
    const nc_pncounter_t* src
) {
    if (!dst || !src) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    (void)nc_gcounter_merge(&dst->p, &src->p);
    (void)nc_gcounter_merge(&dst->n, &src->n);
    return NC_CRDT_OK;
}

static inline bool nc_pncounter_equal(
    const nc_pncounter_t* a,
    const nc_pncounter_t* b
) {
    if (!a || !b) {
        return false;
    }
    return nc_gcounter_equal(&a->p, &b->p) &&
           nc_gcounter_equal(&a->n, &b->n);
}

/* ============================================================================
 * 4. LWW-Register (Last-Write-Wins Register ordered by HLC total order)
 *    Payload tie-breaker guarantees strict commutativity even if two writes
 *    illegitimately share the exact same (physical_ms, logical, node_id).
 * ============================================================================ */
typedef struct {
    bool         has_value;
    nc_hlc_t ts;
    uint32_t     val_len;
    uint8_t      val[NC_CRDT_MAX_VAL_SIZE];
} nc_lww_reg_t;

static inline nc_crdt_status_t nc_lww_init(nc_lww_reg_t* r) {
    if (!r) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    memset(r, 0, sizeof(*r));
    return NC_CRDT_OK;
}

static inline int nc_lww_bytes_compare(
    const uint8_t* a,
    uint32_t       a_len,
    const uint8_t* b,
    uint32_t       b_len
) {
    uint32_t min_len = (a_len < b_len) ? a_len : b_len;
    if (min_len > 0u) {
        int cmp = memcmp(a, b, min_len);
        if (cmp != 0) {
            return (cmp < 0) ? -1 : 1;
        }
    }
    if (a_len != b_len) {
        return (a_len < b_len) ? -1 : 1;
    }
    return 0;
}

static inline nc_crdt_status_t nc_lww_set(
    nc_lww_reg_t*   r,
    const uint8_t*      data,
    uint32_t            len,
    const nc_hlc_t* ts
) {
    bool replace = false;

    if (!r || !ts) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    if (len > 0u && !data) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    if (len > NC_CRDT_MAX_VAL_SIZE) {
        return NC_CRDT_ERR_TOO_BIG;
    }

    if (!r->has_value) {
        replace = true;
    } else {
        int cmp = nc_hlc_compare(ts, &r->ts);
        if (cmp > 0) {
            replace = true;
        } else if (cmp == 0) {
            if (nc_lww_bytes_compare(data, len, r->val, r->val_len) > 0) {
                replace = true;
            }
        }
    }

    if (replace) {
        r->has_value = true;
        r->ts        = *ts;
        r->val_len   = len;
        memset(r->val, 0, sizeof(r->val));
        if (len > 0u) {
            memcpy(r->val, data, len);
        }
    }
    return NC_CRDT_OK;
}

static inline nc_crdt_status_t nc_lww_get(
    const nc_lww_reg_t* r,
    uint8_t*                out_data,
    uint32_t                out_cap,
    uint32_t*               out_len
) {
    if (!r) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    if (!r->has_value) {
        if (out_len) {
            *out_len = 0u;
        }
        return NC_CRDT_ERR_EMPTY;
    }
    if (out_len) {
        *out_len = r->val_len;
    }
    if (out_data) {
        if (out_cap < r->val_len) {
            return NC_CRDT_ERR_TOO_BIG;
        }
        if (r->val_len > 0u) {
            memcpy(out_data, r->val, r->val_len);
        }
    }
    return NC_CRDT_OK;
}

static inline nc_crdt_status_t nc_lww_merge(
    nc_lww_reg_t*       dst,
    const nc_lww_reg_t* src
) {
    if (!dst || !src) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    if (!src->has_value) {
        return NC_CRDT_OK;
    }
    return nc_lww_set(dst, src->val, src->val_len, &src->ts);
}

static inline bool nc_lww_equal(
    const nc_lww_reg_t* a,
    const nc_lww_reg_t* b
) {
    if (!a || !b) {
        return false;
    }
    if (a->has_value != b->has_value) {
        return false;
    }
    if (!a->has_value) {
        return true;
    }
    if (nc_hlc_compare(&a->ts, &b->ts) != 0) {
        return false;
    }
    if (a->val_len != b->val_len) {
        return false;
    }
    if (a->val_len > 0u && memcmp(a->val, b->val, a->val_len) != 0) {
        return false;
    }
    return true;
}

/* ============================================================================
 * 5. OR-Set (Observed-Remove Set, add-wins over concurrent remove)
 *    State: (adds: sorted set of (tag, elem), removes: sorted set of tag)
 *    Join:  (A1 U A2, R1 U R2), next_seq[i] = max(next_seq1[i], next_seq2[i])
 * ============================================================================ */
typedef struct {
    uint32_t node_id;
    uint64_t seq;
} nc_crdt_tag_t;

typedef struct {
    nc_crdt_tag_t tag;
    uint32_t          elem_len;
    uint8_t           elem[NC_CRDT_MAX_ELEM_SIZE];
} nc_orset_entry_t;

typedef struct {
    uint64_t             next_seq[NC_CRDT_MAX_NODES];
    uint32_t             add_count;
    nc_orset_entry_t adds[NC_CRDT_ORSET_MAX_TAGS];
    uint32_t             remove_count;
    nc_crdt_tag_t    removes[NC_CRDT_ORSET_MAX_TAGS];
} nc_orset_t;

static inline int nc_crdt_tag_compare(
    const nc_crdt_tag_t* a,
    const nc_crdt_tag_t* b
) {
    if (a->node_id != b->node_id) {
        return (a->node_id < b->node_id) ? -1 : 1;
    }
    if (a->seq != b->seq) {
        return (a->seq < b->seq) ? -1 : 1;
    }
    return 0;
}

static inline int nc_orset_entry_compare(
    const nc_orset_entry_t* a,
    const nc_orset_entry_t* b
) {
    int cmp = nc_crdt_tag_compare(&a->tag, &b->tag);
    if (cmp != 0) {
        return cmp;
    }
    return nc_lww_bytes_compare(a->elem, a->elem_len, b->elem, b->elem_len);
}

static inline nc_crdt_status_t nc_orset_init(nc_orset_t* s) {
    if (!s) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    memset(s, 0, sizeof(*s));
    return NC_CRDT_OK;
}

static inline nc_crdt_status_t nc_orset_insert_add(
    nc_orset_t*             s,
    const nc_orset_entry_t* entry
) {
    uint32_t pos = 0u;
    uint32_t i;

    while (pos < s->add_count) {
        int cmp = nc_orset_entry_compare(&s->adds[pos], entry);
        if (cmp == 0) {
            return NC_CRDT_OK; /* Already present (idempotent) */
        }
        if (cmp > 0) {
            break;
        }
        pos++;
    }
    if (s->add_count >= NC_CRDT_ORSET_MAX_TAGS) {
        return NC_CRDT_ERR_FULL;
    }
    for (i = s->add_count; i > pos; i--) {
        s->adds[i] = s->adds[i - 1u];
    }
    s->adds[pos] = *entry;
    s->add_count++;
    return NC_CRDT_OK;
}

static inline nc_crdt_status_t nc_orset_insert_remove(
    nc_orset_t*          s,
    const nc_crdt_tag_t* tag
) {
    uint32_t pos = 0u;
    uint32_t i;

    while (pos < s->remove_count) {
        int cmp = nc_crdt_tag_compare(&s->removes[pos], tag);
        if (cmp == 0) {
            return NC_CRDT_OK; /* Already tombstoned (idempotent) */
        }
        if (cmp > 0) {
            break;
        }
        pos++;
    }
    if (s->remove_count >= NC_CRDT_ORSET_MAX_TAGS) {
        return NC_CRDT_ERR_FULL;
    }
    for (i = s->remove_count; i > pos; i--) {
        s->removes[i] = s->removes[i - 1u];
    }
    s->removes[pos] = *tag;
    s->remove_count++;
    return NC_CRDT_OK;
}

static inline bool nc_orset_tag_is_removed(
    const nc_orset_t*    s,
    const nc_crdt_tag_t* tag
) {
    uint32_t i;
    for (i = 0u; i < s->remove_count; i++) {
        int cmp = nc_crdt_tag_compare(&s->removes[i], tag);
        if (cmp == 0) {
            return true;
        }
        if (cmp > 0) {
            break;
        }
    }
    return false;
}

static inline nc_crdt_status_t nc_orset_add_with_tag(
    nc_orset_t*   s,
    nc_crdt_tag_t tag,
    const uint8_t*    elem,
    uint32_t          len
) {
    nc_orset_entry_t entry;
    nc_crdt_status_t st;

    if (!s) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    if (tag.node_id >= NC_CRDT_MAX_NODES) {
        return NC_CRDT_ERR_NODE_ID;
    }
    if (len > 0u && !elem) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    if (len > NC_CRDT_MAX_ELEM_SIZE) {
        return NC_CRDT_ERR_TOO_BIG;
    }

    memset(&entry, 0, sizeof(entry));
    entry.tag      = tag;
    entry.elem_len = len;
    if (len > 0u) {
        memcpy(entry.elem, elem, len);
    }

    st = nc_orset_insert_add(s, &entry);
    if (st != NC_CRDT_OK) {
        return st;
    }
    if (tag.seq > s->next_seq[tag.node_id]) {
        s->next_seq[tag.node_id] = tag.seq;
    }
    return NC_CRDT_OK;
}

static inline nc_crdt_status_t nc_orset_add(
    nc_orset_t*    s,
    uint32_t           node_id,
    const uint8_t*     elem,
    uint32_t           len,
    nc_crdt_tag_t* out_tag
) {
    nc_crdt_tag_t tag;
    nc_crdt_status_t st;

    if (!s) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    if (node_id >= NC_CRDT_MAX_NODES) {
        return NC_CRDT_ERR_NODE_ID;
    }
    if (s->next_seq[node_id] == UINT64_MAX) {
        return NC_CRDT_ERR_OVERFLOW;
    }

    tag.node_id = node_id;
    tag.seq     = s->next_seq[node_id] + 1u;

    st = nc_orset_add_with_tag(s, tag, elem, len);
    if (st == NC_CRDT_OK && out_tag) {
        *out_tag = tag;
    }
    return st;
}

static inline nc_crdt_status_t nc_orset_remove(
    nc_orset_t* s,
    const uint8_t*  elem,
    uint32_t        len
) {
    uint32_t i;
    if (!s) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    if (len > 0u && !elem) {
        return NC_CRDT_ERR_INVALID_ARG;
    }
    if (len > NC_CRDT_MAX_ELEM_SIZE) {
        return NC_CRDT_ERR_TOO_BIG;
    }

    for (i = 0u; i < s->add_count; i++) {
        if (s->adds[i].elem_len == len &&
            (len == 0u || memcmp(s->adds[i].elem, elem, len) == 0)) {
            nc_crdt_status_t st = nc_orset_insert_remove(s, &s->adds[i].tag);
            if (st != NC_CRDT_OK) {
                return st;
            }
        }
    }
    return NC_CRDT_OK;
}

static inline bool nc_orset_contains(
    const nc_orset_t* s,
    const uint8_t*        elem,
    uint32_t              len
) {
    uint32_t i;
    if (!s) {
        return false;
    }
    if (len > 0u && !elem) {
        return false;
    }
    for (i = 0u; i < s->add_count; i++) {
        if (s->adds[i].elem_len == len &&
            (len == 0u || memcmp(s->adds[i].elem, elem, len) == 0)) {
            if (!nc_orset_tag_is_removed(s, &s->adds[i].tag)) {
                return true;
            }
        }
    }
    return false;
}

static inline nc_crdt_status_t nc_orset_merge(
    nc_orset_t*       dst,
    const nc_orset_t* src
) {
    nc_orset_t merged;
    uint32_t i;
    uint32_t j;
    nc_crdt_status_t st;

    if (!dst || !src) {
        return NC_CRDT_ERR_INVALID_ARG;
    }

    memset(&merged, 0, sizeof(merged));

    for (i = 0u; i < NC_CRDT_MAX_NODES; i++) {
        merged.next_seq[i] = (dst->next_seq[i] > src->next_seq[i])
                                 ? dst->next_seq[i]
                                 : src->next_seq[i];
    }

    /* Sorted set union of adds */
    i = 0u;
    j = 0u;
    while (i < dst->add_count && j < src->add_count) {
        int cmp = nc_orset_entry_compare(&dst->adds[i], &src->adds[j]);
        if (merged.add_count >= NC_CRDT_ORSET_MAX_TAGS) {
            return NC_CRDT_ERR_FULL;
        }
        if (cmp < 0) {
            merged.adds[merged.add_count++] = dst->adds[i++];
        } else if (cmp > 0) {
            merged.adds[merged.add_count++] = src->adds[j++];
        } else {
            merged.adds[merged.add_count++] = dst->adds[i++];
            j++;
        }
    }
    while (i < dst->add_count) {
        if (merged.add_count >= NC_CRDT_ORSET_MAX_TAGS) {
            return NC_CRDT_ERR_FULL;
        }
        merged.adds[merged.add_count++] = dst->adds[i++];
    }
    while (j < src->add_count) {
        if (merged.add_count >= NC_CRDT_ORSET_MAX_TAGS) {
            return NC_CRDT_ERR_FULL;
        }
        merged.adds[merged.add_count++] = src->adds[j++];
    }

    /* Sorted set union of removes */
    i = 0u;
    j = 0u;
    while (i < dst->remove_count && j < src->remove_count) {
        int cmp = nc_crdt_tag_compare(&dst->removes[i], &src->removes[j]);
        if (merged.remove_count >= NC_CRDT_ORSET_MAX_TAGS) {
            return NC_CRDT_ERR_FULL;
        }
        if (cmp < 0) {
            merged.removes[merged.remove_count++] = dst->removes[i++];
        } else if (cmp > 0) {
            merged.removes[merged.remove_count++] = src->removes[j++];
        } else {
            merged.removes[merged.remove_count++] = dst->removes[i++];
            j++;
        }
    }
    while (i < dst->remove_count) {
        if (merged.remove_count >= NC_CRDT_ORSET_MAX_TAGS) {
            return NC_CRDT_ERR_FULL;
        }
        merged.removes[merged.remove_count++] = dst->removes[i++];
    }
    while (j < src->remove_count) {
        if (merged.remove_count >= NC_CRDT_ORSET_MAX_TAGS) {
            return NC_CRDT_ERR_FULL;
        }
        merged.removes[merged.remove_count++] = src->removes[j++];
    }

    /* Avoid unused warning if helper isn't called directly in some TUs */
    st = NC_CRDT_OK;
    *dst = merged;
    return st;
}

static inline bool nc_orset_equal(
    const nc_orset_t* a,
    const nc_orset_t* b
) {
    uint32_t i;
    if (!a || !b) {
        return false;
    }
    for (i = 0u; i < NC_CRDT_MAX_NODES; i++) {
        if (a->next_seq[i] != b->next_seq[i]) {
            return false;
        }
    }
    if (a->add_count != b->add_count || a->remove_count != b->remove_count) {
        return false;
    }
    for (i = 0u; i < a->add_count; i++) {
        if (nc_orset_entry_compare(&a->adds[i], &b->adds[i]) != 0) {
            return false;
        }
    }
    for (i = 0u; i < a->remove_count; i++) {
        if (nc_crdt_tag_compare(&a->removes[i], &b->removes[i]) != 0) {
            return false;
        }
    }
    return true;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_CRDT_H */
