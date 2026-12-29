#ifndef NC_JSON_SCHEMA_PATCH_H
#define NC_JSON_SCHEMA_PATCH_H

/*
 * nc_json_schema_patch.h - Self-contained strict JSON DOM parser/serializer,
 * RFC 6901 JSON Pointer resolver, RFC 6902 JSON Patch executor with atomic
 * rollback, JSON Schema validator, and RFC 9457 Problem Details serializer in
 * strict ISO C99.
 *
 * Zero external dependencies. No -lm. All functions are static inline.
 * Cross-platform safe (Linux, macOS, Windows). Co-includable with nc_rt.h.
 */

#include <errno.h>
#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* === Compile-Time Defaults & Bounds === */

#ifndef NC_JSP_MAX_DEPTH
#define NC_JSP_MAX_DEPTH 32U
#endif

#ifndef NC_JSP_MAX_VALIDATION_ERRORS
#define NC_JSP_MAX_VALIDATION_ERRORS 32U
#endif

#ifndef NC_JSP_MAX_PATH_LEN
#define NC_JSP_MAX_PATH_LEN 256U
#endif

#ifndef NC_JSP_MAX_MSG_LEN
#define NC_JSP_MAX_MSG_LEN 256U
#endif

#define NC_JSP_PROBLEM_MEDIA_TYPE "application/problem+json"

/* === Status Codes === */

typedef enum nc_jsp_status {
    NC_JSP_OK = 0,
    NC_JSP_ERR_NULL_ARG = 1,
    NC_JSP_ERR_OOM = 2,
    NC_JSP_ERR_SYNTAX = 3,
    NC_JSP_ERR_DEPTH_LIMIT = 4,
    NC_JSP_ERR_TRAILING_DATA = 5,
    NC_JSP_ERR_INVALID_ESCAPE = 6,
    NC_JSP_ERR_INVALID_NUMBER = 7,
    NC_JSP_ERR_BUFFER_TOO_SMALL = 8,
    NC_JSP_ERR_INVALID_POINTER = 9,
    NC_JSP_ERR_NOT_FOUND = 10,
    NC_JSP_ERR_TYPE_MISMATCH = 11,
    NC_JSP_ERR_PATCH_INVALID_OP = 12,
    NC_JSP_ERR_PATCH_MISSING_FIELD = 13,
    NC_JSP_ERR_PATCH_TEST_FAILED = 14,
    NC_JSP_ERR_INVALID_SCHEMA = 15,
    NC_JSP_ERR_VALIDATION_FAILED = 16
} nc_jsp_status_t;

/* === JSON DOM Types === */

typedef enum nc_jsp_type {
    NC_JSP_NULL = 0,
    NC_JSP_BOOL = 1,
    NC_JSP_NUMBER = 2,
    NC_JSP_STRING = 3,
    NC_JSP_ARRAY = 4,
    NC_JSP_OBJECT = 5
} nc_jsp_type_t;

typedef struct nc_jsp_value nc_jsp_value_t;

typedef struct nc_jsp_member {
    char *key;
    size_t key_len;
    nc_jsp_value_t *value;
} nc_jsp_member_t;

struct nc_jsp_value {
    nc_jsp_type_t type;
    union {
        bool boolean;
        struct {
            double value;
            bool is_int_repr;
            int64_t int_value;
        } number;
        struct {
            char *data;
            size_t len;
        } string;
        struct {
            nc_jsp_value_t **items;
            size_t count;
            size_t cap;
        } array;
        struct {
            nc_jsp_member_t *members;
            size_t count;
            size_t cap;
        } object;
    } as;
};

typedef struct nc_jsp_parse_error {
    nc_jsp_status_t code;
    size_t offset;
    char message[NC_JSP_MAX_MSG_LEN];
} nc_jsp_parse_error_t;

typedef struct nc_jsp_patch_error {
    nc_jsp_status_t code;
    size_t op_index;
    char path[NC_JSP_MAX_PATH_LEN];
    char message[NC_JSP_MAX_MSG_LEN];
} nc_jsp_patch_error_t;

typedef struct nc_jsp_validation_error {
    char path[NC_JSP_MAX_PATH_LEN];
    char message[NC_JSP_MAX_MSG_LEN];
} nc_jsp_validation_error_t;

typedef struct nc_jsp_validation {
    bool valid;
    bool truncated;
    size_t error_count;
    nc_jsp_validation_error_t errors[NC_JSP_MAX_VALIDATION_ERRORS];
} nc_jsp_validation_t;

typedef struct nc_jsp_problem {
    const char *type;
    const char *title;
    int status;
    const char *detail;
    const char *instance;
    const nc_jsp_validation_t *validation;
} nc_jsp_problem_t;

/* === Internal Helpers === */

static inline void nc_jsp__copy_str(char *dst, size_t dst_cap, const char *src) {
    size_t len;
    if (dst == NULL || dst_cap == 0U) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    len = strlen(src);
    if (len >= dst_cap) {
        len = dst_cap - 1U;
    }
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static inline char *nc_jsp__dup_bytes(const char *src, size_t len) {
    char *copy = (char *)malloc(len + 1U);
    if (copy == NULL) {
        return NULL;
    }
    if (len > 0U && src != NULL) {
        memcpy(copy, src, len);
    }
    copy[len] = '\0';
    return copy;
}

static inline bool nc_jsp__is_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static inline int nc_jsp__hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') {
        return (int)(c - '0');
    }
    if (c >= 'a' && c <= 'f') {
        return 10 + (int)(c - 'a');
    }
    if (c >= 'A' && c <= 'F') {
        return 10 + (int)(c - 'A');
    }
    return -1;
}

static inline void nc_jsp__set_parse_err(
    nc_jsp_parse_error_t *err,
    nc_jsp_status_t code,
    size_t offset,
    const char *msg
) {
    if (err != NULL) {
        err->code = code;
        err->offset = offset;
        nc_jsp__copy_str(err->message, sizeof(err->message), msg);
    }
}

static inline void nc_jsp__set_patch_err(
    nc_jsp_patch_error_t *err,
    nc_jsp_status_t code,
    size_t op_index,
    const char *path,
    const char *msg
) {
    if (err != NULL) {
        err->code = code;
        err->op_index = op_index;
        nc_jsp__copy_str(err->path, sizeof(err->path), path ? path : "");
        nc_jsp__copy_str(err->message, sizeof(err->message), msg);
    }
}

static inline bool nc_jsp__is_integer_value(const nc_jsp_value_t *v) {
    double d;
    if (v == NULL || v->type != NC_JSP_NUMBER) {
        return false;
    }
    if (v->as.number.is_int_repr) {
        return true;
    }
    d = v->as.number.value;
    if (d != d) {
        return false;
    }
    /* Safe exact integer range for IEEE-754 binary64: [-2^53, 2^53]. */
    if (d >= -9007199254740992.0 && d <= 9007199254740992.0) {
        return ((double)(int64_t)d) == d;
    }
    return false;
}

static inline size_t nc_jsp__utf8_codepoint_len(const char *s, size_t byte_len) {
    size_t i = 0U;
    size_t count = 0U;
    while (i < byte_len) {
        unsigned char c = (unsigned char)s[i];
        if ((c & 0xC0U) != 0x80U) {
            count++;
        }
        i++;
    }
    return count;
}

/* === DOM Lifecycle === */

static inline nc_jsp_value_t *nc_jsp_value_new(nc_jsp_type_t type) {
    nc_jsp_value_t *v = (nc_jsp_value_t *)calloc(1U, sizeof(nc_jsp_value_t));
    if (v == NULL) {
        return NULL;
    }
    v->type = type;
    return v;
}

static inline void nc_jsp_value_free(nc_jsp_value_t *v) {
    size_t i;
    if (v == NULL) {
        return;
    }
    switch (v->type) {
    case NC_JSP_STRING:
        free(v->as.string.data);
        break;
    case NC_JSP_ARRAY:
        for (i = 0U; i < v->as.array.count; i++) {
            nc_jsp_value_free(v->as.array.items[i]);
        }
        free(v->as.array.items);
        break;
    case NC_JSP_OBJECT:
        for (i = 0U; i < v->as.object.count; i++) {
            free(v->as.object.members[i].key);
            nc_jsp_value_free(v->as.object.members[i].value);
        }
        free(v->as.object.members);
        break;
    case NC_JSP_NULL:
    case NC_JSP_BOOL:
    case NC_JSP_NUMBER:
    default:
        break;
    }
    free(v);
}

static inline nc_jsp_status_t nc_jsp_array_push(
    nc_jsp_value_t *arr,
    nc_jsp_value_t *item
) {
    size_t new_cap;
    nc_jsp_value_t **new_items;
    if (arr == NULL || item == NULL || arr->type != NC_JSP_ARRAY) {
        return NC_JSP_ERR_TYPE_MISMATCH;
    }
    if (arr->as.array.count == arr->as.array.cap) {
        new_cap = (arr->as.array.cap == 0U) ? 8U : arr->as.array.cap * 2U;
        if (new_cap < arr->as.array.cap) {
            return NC_JSP_ERR_OOM;
        }
        new_items = (nc_jsp_value_t **)realloc(
            arr->as.array.items,
            new_cap * sizeof(nc_jsp_value_t *)
        );
        if (new_items == NULL) {
            return NC_JSP_ERR_OOM;
        }
        arr->as.array.items = new_items;
        arr->as.array.cap = new_cap;
    }
    arr->as.array.items[arr->as.array.count++] = item;
    return NC_JSP_OK;
}

static inline nc_jsp_status_t nc_jsp_array_insert(
    nc_jsp_value_t *arr,
    size_t index,
    nc_jsp_value_t *item
) {
    nc_jsp_status_t st;
    if (arr == NULL || item == NULL || arr->type != NC_JSP_ARRAY) {
        return NC_JSP_ERR_TYPE_MISMATCH;
    }
    if (index > arr->as.array.count) {
        return NC_JSP_ERR_NOT_FOUND;
    }
    st = nc_jsp_array_push(arr, item);
    if (st != NC_JSP_OK) {
        return st;
    }
    if (index < arr->as.array.count - 1U) {
        memmove(
            &arr->as.array.items[index + 1U],
            &arr->as.array.items[index],
            (arr->as.array.count - 1U - index) * sizeof(nc_jsp_value_t *)
        );
        arr->as.array.items[index] = item;
    }
    return NC_JSP_OK;
}

static inline nc_jsp_value_t *nc_jsp_object_get_n(
    const nc_jsp_value_t *obj,
    const char *key,
    size_t key_len
) {
    size_t i;
    if (obj == NULL || obj->type != NC_JSP_OBJECT || key == NULL) {
        return NULL;
    }
    for (i = 0U; i < obj->as.object.count; i++) {
        if (obj->as.object.members[i].key_len == key_len &&
            memcmp(obj->as.object.members[i].key, key, key_len) == 0) {
            return obj->as.object.members[i].value;
        }
    }
    return NULL;
}

static inline nc_jsp_value_t *nc_jsp_object_get(
    const nc_jsp_value_t *obj,
    const char *key
) {
    if (key == NULL) {
        return NULL;
    }
    return nc_jsp_object_get_n(obj, key, strlen(key));
}

static inline nc_jsp_status_t nc_jsp_object_set_n(
    nc_jsp_value_t *obj,
    const char *key,
    size_t key_len,
    nc_jsp_value_t *val
) {
    size_t i;
    size_t new_cap;
    nc_jsp_member_t *new_members;
    char *key_copy;
    if (obj == NULL || obj->type != NC_JSP_OBJECT || key == NULL || val == NULL) {
        return NC_JSP_ERR_NULL_ARG;
    }
    for (i = 0U; i < obj->as.object.count; i++) {
        if (obj->as.object.members[i].key_len == key_len &&
            memcmp(obj->as.object.members[i].key, key, key_len) == 0) {
            nc_jsp_value_free(obj->as.object.members[i].value);
            obj->as.object.members[i].value = val;
            return NC_JSP_OK;
        }
    }
    if (obj->as.object.count == obj->as.object.cap) {
        new_cap = (obj->as.object.cap == 0U) ? 8U : obj->as.object.cap * 2U;
        if (new_cap < obj->as.object.cap) {
            return NC_JSP_ERR_OOM;
        }
        new_members = (nc_jsp_member_t *)realloc(
            obj->as.object.members,
            new_cap * sizeof(nc_jsp_member_t)
        );
        if (new_members == NULL) {
            return NC_JSP_ERR_OOM;
        }
        obj->as.object.members = new_members;
        obj->as.object.cap = new_cap;
    }
    key_copy = nc_jsp__dup_bytes(key, key_len);
    if (key_copy == NULL) {
        return NC_JSP_ERR_OOM;
    }
    obj->as.object.members[obj->as.object.count].key = key_copy;
    obj->as.object.members[obj->as.object.count].key_len = key_len;
    obj->as.object.members[obj->as.object.count].value = val;
    obj->as.object.count++;
    return NC_JSP_OK;
}

static inline nc_jsp_value_t *nc_jsp_clone(const nc_jsp_value_t *src) {
    nc_jsp_value_t *copy;
    size_t i;
    if (src == NULL) {
        return NULL;
    }
    copy = nc_jsp_value_new(src->type);
    if (copy == NULL) {
        return NULL;
    }
    switch (src->type) {
    case NC_JSP_NULL:
        break;
    case NC_JSP_BOOL:
        copy->as.boolean = src->as.boolean;
        break;
    case NC_JSP_NUMBER:
        copy->as.number = src->as.number;
        break;
    case NC_JSP_STRING:
        copy->as.string.data = nc_jsp__dup_bytes(src->as.string.data, src->as.string.len);
        if (copy->as.string.data == NULL) {
            nc_jsp_value_free(copy);
            return NULL;
        }
        copy->as.string.len = src->as.string.len;
        break;
    case NC_JSP_ARRAY:
        for (i = 0U; i < src->as.array.count; i++) {
            nc_jsp_value_t *item = nc_jsp_clone(src->as.array.items[i]);
            if (item == NULL || nc_jsp_array_push(copy, item) != NC_JSP_OK) {
                nc_jsp_value_free(item);
                nc_jsp_value_free(copy);
                return NULL;
            }
        }
        break;
    case NC_JSP_OBJECT:
        for (i = 0U; i < src->as.object.count; i++) {
            nc_jsp_value_t *val = nc_jsp_clone(src->as.object.members[i].value);
            if (val == NULL ||
                nc_jsp_object_set_n(
                    copy,
                    src->as.object.members[i].key,
                    src->as.object.members[i].key_len,
                    val
                ) != NC_JSP_OK) {
                nc_jsp_value_free(val);
                nc_jsp_value_free(copy);
                return NULL;
            }
        }
        break;
    }
    return copy;
}

static inline bool nc_jsp_equal(
    const nc_jsp_value_t *a,
    const nc_jsp_value_t *b
) {
    size_t i;
    if (a == b) {
        return true;
    }
    if (a == NULL || b == NULL || a->type != b->type) {
        return false;
    }
    switch (a->type) {
    case NC_JSP_NULL:
        return true;
    case NC_JSP_BOOL:
        return a->as.boolean == b->as.boolean;
    case NC_JSP_NUMBER:
        if (a->as.number.is_int_repr && b->as.number.is_int_repr) {
            return a->as.number.int_value == b->as.number.int_value;
        }
        return a->as.number.value == b->as.number.value;
    case NC_JSP_STRING:
        return a->as.string.len == b->as.string.len &&
               (a->as.string.len == 0U ||
                memcmp(a->as.string.data, b->as.string.data, a->as.string.len) == 0);
    case NC_JSP_ARRAY:
        if (a->as.array.count != b->as.array.count) {
            return false;
        }
        for (i = 0U; i < a->as.array.count; i++) {
            if (!nc_jsp_equal(a->as.array.items[i], b->as.array.items[i])) {
                return false;
            }
        }
        return true;
    case NC_JSP_OBJECT:
        if (a->as.object.count != b->as.object.count) {
            return false;
        }
        for (i = 0U; i < a->as.object.count; i++) {
            const nc_jsp_member_t *m = &a->as.object.members[i];
            const nc_jsp_value_t *bv = nc_jsp_object_get_n(b, m->key, m->key_len);
            if (bv == NULL || !nc_jsp_equal(m->value, bv)) {
                return false;
            }
        }
        return true;
    }
    return false;
}

/* === Strict JSON Parser === */

typedef struct nc_jsp__parser {
    const char *src;
    size_t len;
    size_t pos;
    size_t max_depth;
    nc_jsp_parse_error_t *err;
} nc_jsp__parser_t;

static inline void nc_jsp__skip_ws(nc_jsp__parser_t *p) {
    while (p->pos < p->len && nc_jsp__is_ws((unsigned char)p->src[p->pos])) {
        p->pos++;
    }
}

static inline bool nc_jsp__buf_append(
    char **buf,
    size_t *len,
    size_t *cap,
    char c
) {
    size_t new_cap;
    char *tmp;
    if (*len + 1U >= *cap) {
        new_cap = (*cap == 0U) ? 32U : (*cap * 2U);
        if (new_cap <= *cap) {
            return false;
        }
        tmp = (char *)realloc(*buf, new_cap);
        if (tmp == NULL) {
            return false;
        }
        *buf = tmp;
        *cap = new_cap;
    }
    (*buf)[(*len)++] = c;
    (*buf)[*len] = '\0';
    return true;
}

static inline bool nc_jsp__append_utf8(
    char **buf,
    size_t *len,
    size_t *cap,
    uint32_t cp
) {
    if (cp <= 0x7FU) {
        return nc_jsp__buf_append(buf, len, cap, (char)cp);
    }
    if (cp <= 0x7FFU) {
        return nc_jsp__buf_append(buf, len, cap, (char)(0xC0U | (cp >> 6))) &&
               nc_jsp__buf_append(buf, len, cap, (char)(0x80U | (cp & 0x3FU)));
    }
    if (cp <= 0xFFFFU) {
        return nc_jsp__buf_append(buf, len, cap, (char)(0xE0U | (cp >> 12))) &&
               nc_jsp__buf_append(buf, len, cap, (char)(0x80U | ((cp >> 6) & 0x3FU))) &&
               nc_jsp__buf_append(buf, len, cap, (char)(0x80U | (cp & 0x3FU)));
    }
    if (cp <= 0x10FFFFU) {
        return nc_jsp__buf_append(buf, len, cap, (char)(0xF0U | (cp >> 18))) &&
               nc_jsp__buf_append(buf, len, cap, (char)(0x80U | ((cp >> 12) & 0x3FU))) &&
               nc_jsp__buf_append(buf, len, cap, (char)(0x80U | ((cp >> 6) & 0x3FU))) &&
               nc_jsp__buf_append(buf, len, cap, (char)(0x80U | (cp & 0x3FU)));
    }
    return false;
}

static inline bool nc_jsp__parse_hex4(nc_jsp__parser_t *p, uint32_t *out) {
    uint32_t val = 0U;
    size_t i;
    if (p->pos + 4U > p->len) {
        return false;
    }
    for (i = 0U; i < 4U; i++) {
        int d = nc_jsp__hex_val((unsigned char)p->src[p->pos + i]);
        if (d < 0) {
            return false;
        }
        val = (val << 4) | (uint32_t)d;
    }
    p->pos += 4U;
    *out = val;
    return true;
}

static inline nc_jsp_status_t nc_jsp__parse_string_raw(
    nc_jsp__parser_t *p,
    char **out_str,
    size_t *out_len
) {
    char *buf = NULL;
    size_t len = 0U;
    size_t cap = 0U;
    if (p->pos >= p->len || p->src[p->pos] != '"') {
        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_SYNTAX, p->pos, "expected '\"'");
        return NC_JSP_ERR_SYNTAX;
    }
    p->pos++;
    buf = nc_jsp__dup_bytes("", 0U);
    if (buf == NULL) {
        return NC_JSP_ERR_OOM;
    }
    cap = 1U;
    while (p->pos < p->len) {
        unsigned char c = (unsigned char)p->src[p->pos++];
        if (c == '"') {
            *out_str = buf;
            *out_len = len;
            return NC_JSP_OK;
        }
        if (c < 0x20U) {
            free(buf);
            nc_jsp__set_parse_err(
                p->err,
                NC_JSP_ERR_INVALID_ESCAPE,
                p->pos - 1U,
                "unescaped control character in string"
            );
            return NC_JSP_ERR_INVALID_ESCAPE;
        }
        if (c == '\\') {
            unsigned char esc;
            if (p->pos >= p->len) {
                free(buf);
                nc_jsp__set_parse_err(p->err, NC_JSP_ERR_INVALID_ESCAPE, p->pos, "truncated escape");
                return NC_JSP_ERR_INVALID_ESCAPE;
            }
            esc = (unsigned char)p->src[p->pos++];
            switch (esc) {
            case '"':  if (!nc_jsp__buf_append(&buf, &len, &cap, '"'))  { free(buf); return NC_JSP_ERR_OOM; } break;
            case '\\': if (!nc_jsp__buf_append(&buf, &len, &cap, '\\')) { free(buf); return NC_JSP_ERR_OOM; } break;
            case '/':  if (!nc_jsp__buf_append(&buf, &len, &cap, '/'))  { free(buf); return NC_JSP_ERR_OOM; } break;
            case 'b':  if (!nc_jsp__buf_append(&buf, &len, &cap, '\b')) { free(buf); return NC_JSP_ERR_OOM; } break;
            case 'f':  if (!nc_jsp__buf_append(&buf, &len, &cap, '\f')) { free(buf); return NC_JSP_ERR_OOM; } break;
            case 'n':  if (!nc_jsp__buf_append(&buf, &len, &cap, '\n')) { free(buf); return NC_JSP_ERR_OOM; } break;
            case 'r':  if (!nc_jsp__buf_append(&buf, &len, &cap, '\r')) { free(buf); return NC_JSP_ERR_OOM; } break;
            case 't':  if (!nc_jsp__buf_append(&buf, &len, &cap, '\t')) { free(buf); return NC_JSP_ERR_OOM; } break;
            case 'u': {
                uint32_t cp = 0U;
                if (!nc_jsp__parse_hex4(p, &cp)) {
                    free(buf);
                    nc_jsp__set_parse_err(p->err, NC_JSP_ERR_INVALID_ESCAPE, p->pos, "invalid \\uXXXX escape");
                    return NC_JSP_ERR_INVALID_ESCAPE;
                }
                if (cp >= 0xD800U && cp <= 0xDBFFU) {
                    uint32_t low = 0U;
                    if (p->pos + 2U > p->len || p->src[p->pos] != '\\' || p->src[p->pos + 1U] != 'u') {
                        free(buf);
                        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_INVALID_ESCAPE, p->pos, "missing low surrogate");
                        return NC_JSP_ERR_INVALID_ESCAPE;
                    }
                    p->pos += 2U;
                    if (!nc_jsp__parse_hex4(p, &low) || low < 0xDC00U || low > 0xDFFFU) {
                        free(buf);
                        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_INVALID_ESCAPE, p->pos, "invalid low surrogate");
                        return NC_JSP_ERR_INVALID_ESCAPE;
                    }
                    cp = 0x10000U + (((cp - 0xD800U) << 10) | (low - 0xDC00U));
                } else if (cp >= 0xDC00U && cp <= 0xDFFFU) {
                    free(buf);
                    nc_jsp__set_parse_err(p->err, NC_JSP_ERR_INVALID_ESCAPE, p->pos, "unexpected low surrogate");
                    return NC_JSP_ERR_INVALID_ESCAPE;
                }
                if (!nc_jsp__append_utf8(&buf, &len, &cap, cp)) {
                    free(buf);
                    return NC_JSP_ERR_OOM;
                }
                break;
            }
            default:
                free(buf);
                nc_jsp__set_parse_err(p->err, NC_JSP_ERR_INVALID_ESCAPE, p->pos - 1U, "invalid escape sequence");
                return NC_JSP_ERR_INVALID_ESCAPE;
            }
        } else {
            if (!nc_jsp__buf_append(&buf, &len, &cap, (char)c)) {
                free(buf);
                return NC_JSP_ERR_OOM;
            }
        }
    }
    free(buf);
    nc_jsp__set_parse_err(p->err, NC_JSP_ERR_SYNTAX, p->pos, "unterminated string");
    return NC_JSP_ERR_SYNTAX;
}

static inline nc_jsp_value_t *nc_jsp__parse_number(nc_jsp__parser_t *p) {
    size_t start = p->pos;
    bool has_frac = false;
    bool has_exp = false;
    char tmp_buf[128];
    char *num_str = tmp_buf;
    size_t num_len;
    char *endptr = NULL;
    double val;
    nc_jsp_value_t *v;

    if (p->pos < p->len && p->src[p->pos] == '-') {
        p->pos++;
    }
    if (p->pos >= p->len) {
        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_INVALID_NUMBER, start, "incomplete number");
        return NULL;
    }
    if (p->src[p->pos] == '0') {
        p->pos++;
        if (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            nc_jsp__set_parse_err(p->err, NC_JSP_ERR_INVALID_NUMBER, start, "leading zero in number");
            return NULL;
        }
    } else if (p->src[p->pos] >= '1' && p->src[p->pos] <= '9') {
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    } else {
        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_INVALID_NUMBER, start, "invalid number");
        return NULL;
    }

    if (p->pos < p->len && p->src[p->pos] == '.') {
        has_frac = true;
        p->pos++;
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
            nc_jsp__set_parse_err(p->err, NC_JSP_ERR_INVALID_NUMBER, p->pos, "expected digit after '.'");
            return NULL;
        }
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    }

    if (p->pos < p->len && (p->src[p->pos] == 'e' || p->src[p->pos] == 'E')) {
        has_exp = true;
        p->pos++;
        if (p->pos < p->len && (p->src[p->pos] == '+' || p->src[p->pos] == '-')) {
            p->pos++;
        }
        if (p->pos >= p->len || p->src[p->pos] < '0' || p->src[p->pos] > '9') {
            nc_jsp__set_parse_err(p->err, NC_JSP_ERR_INVALID_NUMBER, p->pos, "expected digit in exponent");
            return NULL;
        }
        while (p->pos < p->len && p->src[p->pos] >= '0' && p->src[p->pos] <= '9') {
            p->pos++;
        }
    }

    num_len = p->pos - start;
    if (num_len >= sizeof(tmp_buf)) {
        num_str = nc_jsp__dup_bytes(p->src + start, num_len);
        if (num_str == NULL) {
            nc_jsp__set_parse_err(p->err, NC_JSP_ERR_OOM, start, "out of memory");
            return NULL;
        }
    } else {
        memcpy(tmp_buf, p->src + start, num_len);
        tmp_buf[num_len] = '\0';
    }

    errno = 0;
    val = strtod(num_str, &endptr);
    if (endptr != num_str + num_len || errno == ERANGE) {
        if (num_str != tmp_buf) {
            free(num_str);
        }
        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_INVALID_NUMBER, start, "number out of range");
        return NULL;
    }

    v = nc_jsp_value_new(NC_JSP_NUMBER);
    if (v != NULL) {
        v->as.number.value = val;
        v->as.number.is_int_repr = false;
        v->as.number.int_value = 0;
        if (!has_frac && !has_exp) {
            long long iv;
            errno = 0;
            endptr = NULL;
            iv = strtoll(num_str, &endptr, 10);
            if (errno == 0 && endptr == num_str + num_len) {
                v->as.number.is_int_repr = true;
                v->as.number.int_value = (int64_t)iv;
            }
        }
    } else {
        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_OOM, start, "out of memory");
    }

    if (num_str != tmp_buf) {
        free(num_str);
    }
    return v;
}

static inline nc_jsp_value_t *nc_jsp__parse_value(
    nc_jsp__parser_t *p,
    size_t depth
);

static inline nc_jsp_value_t *nc_jsp__parse_array(
    nc_jsp__parser_t *p,
    size_t depth
) {
    nc_jsp_value_t *arr;
    if (depth >= p->max_depth) {
        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_DEPTH_LIMIT, p->pos, "maximum JSON nesting depth exceeded");
        return NULL;
    }
    p->pos++; /* '[' */
    arr = nc_jsp_value_new(NC_JSP_ARRAY);
    if (arr == NULL) {
        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_OOM, p->pos, "out of memory");
        return NULL;
    }
    nc_jsp__skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == ']') {
        p->pos++;
        return arr;
    }
    for (;;) {
        nc_jsp_value_t *item;
        nc_jsp__skip_ws(p);
        item = nc_jsp__parse_value(p, depth + 1U);
        if (item == NULL) {
            nc_jsp_value_free(arr);
            return NULL;
        }
        if (nc_jsp_array_push(arr, item) != NC_JSP_OK) {
            nc_jsp_value_free(item);
            nc_jsp_value_free(arr);
            nc_jsp__set_parse_err(p->err, NC_JSP_ERR_OOM, p->pos, "out of memory");
            return NULL;
        }
        nc_jsp__skip_ws(p);
        if (p->pos >= p->len) {
            nc_jsp_value_free(arr);
            nc_jsp__set_parse_err(p->err, NC_JSP_ERR_SYNTAX, p->pos, "unterminated array");
            return NULL;
        }
        if (p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->src[p->pos] == ']') {
            p->pos++;
            return arr;
        }
        nc_jsp_value_free(arr);
        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_SYNTAX, p->pos, "expected ',' or ']' in array");
        return NULL;
    }
}

static inline nc_jsp_value_t *nc_jsp__parse_object(
    nc_jsp__parser_t *p,
    size_t depth
) {
    nc_jsp_value_t *obj;
    if (depth >= p->max_depth) {
        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_DEPTH_LIMIT, p->pos, "maximum JSON nesting depth exceeded");
        return NULL;
    }
    p->pos++; /* '{' */
    obj = nc_jsp_value_new(NC_JSP_OBJECT);
    if (obj == NULL) {
        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_OOM, p->pos, "out of memory");
        return NULL;
    }
    nc_jsp__skip_ws(p);
    if (p->pos < p->len && p->src[p->pos] == '}') {
        p->pos++;
        return obj;
    }
    for (;;) {
        char *key = NULL;
        size_t key_len = 0U;
        nc_jsp_value_t *val;
        nc_jsp_status_t st;
        nc_jsp__skip_ws(p);
        st = nc_jsp__parse_string_raw(p, &key, &key_len);
        if (st != NC_JSP_OK) {
            nc_jsp_value_free(obj);
            return NULL;
        }
        nc_jsp__skip_ws(p);
        if (p->pos >= p->len || p->src[p->pos] != ':') {
            free(key);
            nc_jsp_value_free(obj);
            nc_jsp__set_parse_err(p->err, NC_JSP_ERR_SYNTAX, p->pos, "expected ':' after object key");
            return NULL;
        }
        p->pos++;
        nc_jsp__skip_ws(p);
        val = nc_jsp__parse_value(p, depth + 1U);
        if (val == NULL) {
            free(key);
            nc_jsp_value_free(obj);
            return NULL;
        }
        st = nc_jsp_object_set_n(obj, key, key_len, val);
        free(key);
        if (st != NC_JSP_OK) {
            nc_jsp_value_free(val);
            nc_jsp_value_free(obj);
            nc_jsp__set_parse_err(p->err, NC_JSP_ERR_OOM, p->pos, "out of memory");
            return NULL;
        }
        nc_jsp__skip_ws(p);
        if (p->pos >= p->len) {
            nc_jsp_value_free(obj);
            nc_jsp__set_parse_err(p->err, NC_JSP_ERR_SYNTAX, p->pos, "unterminated object");
            return NULL;
        }
        if (p->src[p->pos] == ',') {
            p->pos++;
            continue;
        }
        if (p->src[p->pos] == '}') {
            p->pos++;
            return obj;
        }
        nc_jsp_value_free(obj);
        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_SYNTAX, p->pos, "expected ',' or '}' in object");
        return NULL;
    }
}

static inline nc_jsp_value_t *nc_jsp__parse_value(
    nc_jsp__parser_t *p,
    size_t depth
) {
    unsigned char c;
    nc_jsp__skip_ws(p);
    if (p->pos >= p->len) {
        nc_jsp__set_parse_err(p->err, NC_JSP_ERR_SYNTAX, p->pos, "unexpected end of input");
        return NULL;
    }
    c = (unsigned char)p->src[p->pos];
    if (c == '{') {
        return nc_jsp__parse_object(p, depth);
    }
    if (c == '[') {
        return nc_jsp__parse_array(p, depth);
    }
    if (c == '"') {
        char *s = NULL;
        size_t slen = 0U;
        nc_jsp_value_t *v;
        if (nc_jsp__parse_string_raw(p, &s, &slen) != NC_JSP_OK) {
            return NULL;
        }
        v = nc_jsp_value_new(NC_JSP_STRING);
        if (v == NULL) {
            free(s);
            nc_jsp__set_parse_err(p->err, NC_JSP_ERR_OOM, p->pos, "out of memory");
            return NULL;
        }
        v->as.string.data = s;
        v->as.string.len = slen;
        return v;
    }
    if (c == 't' && p->pos + 4U <= p->len && memcmp(p->src + p->pos, "true", 4U) == 0) {
        nc_jsp_value_t *v = nc_jsp_value_new(NC_JSP_BOOL);
        if (v != NULL) {
            v->as.boolean = true;
            p->pos += 4U;
        }
        return v;
    }
    if (c == 'f' && p->pos + 5U <= p->len && memcmp(p->src + p->pos, "false", 5U) == 0) {
        nc_jsp_value_t *v = nc_jsp_value_new(NC_JSP_BOOL);
        if (v != NULL) {
            v->as.boolean = false;
            p->pos += 5U;
        }
        return v;
    }
    if (c == 'n' && p->pos + 4U <= p->len && memcmp(p->src + p->pos, "null", 4U) == 0) {
        nc_jsp_value_t *v = nc_jsp_value_new(NC_JSP_NULL);
        if (v != NULL) {
            p->pos += 4U;
        }
        return v;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        return nc_jsp__parse_number(p);
    }
    nc_jsp__set_parse_err(p->err, NC_JSP_ERR_SYNTAX, p->pos, "unexpected token");
    return NULL;
}

static inline nc_jsp_status_t nc_jsp_parse_n(
    const char *json,
    size_t len,
    nc_jsp_value_t **out,
    nc_jsp_parse_error_t *err
) {
    nc_jsp__parser_t p;
    nc_jsp_value_t *root;
    if (err != NULL) {
        err->code = NC_JSP_OK;
        err->offset = 0U;
        err->message[0] = '\0';
    }
    if (json == NULL || out == NULL) {
        nc_jsp__set_parse_err(err, NC_JSP_ERR_NULL_ARG, 0U, "null argument");
        return NC_JSP_ERR_NULL_ARG;
    }
    *out = NULL;
    p.src = json;
    p.len = len;
    p.pos = 0U;
    p.max_depth = NC_JSP_MAX_DEPTH;
    p.err = err;
    root = nc_jsp__parse_value(&p, 0U);
    if (root == NULL) {
        return (err != NULL && err->code != NC_JSP_OK) ? err->code : NC_JSP_ERR_SYNTAX;
    }
    nc_jsp__skip_ws(&p);
    if (p.pos != p.len) {
        nc_jsp_value_free(root);
        nc_jsp__set_parse_err(err, NC_JSP_ERR_TRAILING_DATA, p.pos, "trailing data after JSON value");
        return NC_JSP_ERR_TRAILING_DATA;
    }
    *out = root;
    return NC_JSP_OK;
}

static inline nc_jsp_status_t nc_jsp_parse(
    const char *json,
    nc_jsp_value_t **out,
    nc_jsp_parse_error_t *err
) {
    if (json == NULL) {
        nc_jsp__set_parse_err(err, NC_JSP_ERR_NULL_ARG, 0U, "null argument");
        return NC_JSP_ERR_NULL_ARG;
    }
    return nc_jsp_parse_n(json, strlen(json), out, err);
}

/* === JSON Serializer === */

typedef struct nc_jsp__writer {
    char *buf;
    size_t cap;
    size_t pos;
    bool overflow;
} nc_jsp__writer_t;

static inline void nc_jsp__w_char(nc_jsp__writer_t *w, char c) {
    if (w->pos + 1U < w->cap && w->buf != NULL) {
        w->buf[w->pos] = c;
        w->buf[w->pos + 1U] = '\0';
    } else {
        w->overflow = true;
    }
    w->pos++;
}

static inline void nc_jsp__w_raw(nc_jsp__writer_t *w, const char *s, size_t len) {
    size_t i;
    for (i = 0U; i < len; i++) {
        nc_jsp__w_char(w, s[i]);
    }
}

static inline void nc_jsp__w_str_escaped(
    nc_jsp__writer_t *w,
    const char *s,
    size_t len
) {
    static const char hex[] = "0123456789abcdef";
    size_t i;
    nc_jsp__w_char(w, '"');
    for (i = 0U; i < len; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"':  nc_jsp__w_raw(w, "\\\"", 2U); break;
        case '\\': nc_jsp__w_raw(w, "\\\\", 2U); break;
        case '\b': nc_jsp__w_raw(w, "\\b", 2U); break;
        case '\f': nc_jsp__w_raw(w, "\\f", 2U); break;
        case '\n': nc_jsp__w_raw(w, "\\n", 2U); break;
        case '\r': nc_jsp__w_raw(w, "\\r", 2U); break;
        case '\t': nc_jsp__w_raw(w, "\\t", 2U); break;
        default:
            if (c < 0x20U) {
                char esc[6];
                esc[0] = '\\';
                esc[1] = 'u';
                esc[2] = '0';
                esc[3] = '0';
                esc[4] = hex[(c >> 4) & 0xFU];
                esc[5] = hex[c & 0xFU];
                nc_jsp__w_raw(w, esc, 6U);
            } else {
                nc_jsp__w_char(w, (char)c);
            }
            break;
        }
    }
    nc_jsp__w_char(w, '"');
}

static inline void nc_jsp__w_value(
    nc_jsp__writer_t *w,
    const nc_jsp_value_t *v
) {
    char num_buf[64];
    size_t i;
    int n;
    if (v == NULL) {
        nc_jsp__w_raw(w, "null", 4U);
        return;
    }
    switch (v->type) {
    case NC_JSP_NULL:
        nc_jsp__w_raw(w, "null", 4U);
        break;
    case NC_JSP_BOOL:
        if (v->as.boolean) {
            nc_jsp__w_raw(w, "true", 4U);
        } else {
            nc_jsp__w_raw(w, "false", 5U);
        }
        break;
    case NC_JSP_NUMBER:
        if (v->as.number.is_int_repr) {
            n = snprintf(num_buf, sizeof(num_buf), "%lld", (long long)v->as.number.int_value);
        } else {
            n = snprintf(num_buf, sizeof(num_buf), "%.15g", v->as.number.value);
        }
        if (n > 0) {
            nc_jsp__w_raw(w, num_buf, (size_t)n);
        } else {
            nc_jsp__w_raw(w, "0", 1U);
        }
        break;
    case NC_JSP_STRING:
        nc_jsp__w_str_escaped(w, v->as.string.data, v->as.string.len);
        break;
    case NC_JSP_ARRAY:
        nc_jsp__w_char(w, '[');
        for (i = 0U; i < v->as.array.count; i++) {
            if (i > 0U) {
                nc_jsp__w_char(w, ',');
            }
            nc_jsp__w_value(w, v->as.array.items[i]);
        }
        nc_jsp__w_char(w, ']');
        break;
    case NC_JSP_OBJECT:
        nc_jsp__w_char(w, '{');
        for (i = 0U; i < v->as.object.count; i++) {
            if (i > 0U) {
                nc_jsp__w_char(w, ',');
            }
            nc_jsp__w_str_escaped(
                w,
                v->as.object.members[i].key,
                v->as.object.members[i].key_len
            );
            nc_jsp__w_char(w, ':');
            nc_jsp__w_value(w, v->as.object.members[i].value);
        }
        nc_jsp__w_char(w, '}');
        break;
    }
}

static inline nc_jsp_status_t nc_jsp_serialize(
    const nc_jsp_value_t *v,
    char *out,
    size_t out_cap,
    size_t *out_len
) {
    nc_jsp__writer_t w;
    if (v == NULL || (out == NULL && out_cap > 0U)) {
        return NC_JSP_ERR_NULL_ARG;
    }
    if (out != NULL && out_cap > 0U) {
        out[0] = '\0';
    }
    w.buf = out;
    w.cap = out_cap;
    w.pos = 0U;
    w.overflow = false;
    nc_jsp__w_value(&w, v);
    if (out_len != NULL) {
        *out_len = w.pos;
    }
    if (w.overflow) {
        return NC_JSP_ERR_BUFFER_TOO_SMALL;
    }
    return NC_JSP_OK;
}

/* === RFC 6901 JSON Pointer === */

static inline nc_jsp_status_t nc_jsp_pointer_unescape(
    const char *tok,
    size_t tok_len,
    char *out,
    size_t out_cap,
    size_t *out_len
) {
    size_t i = 0U;
    size_t o = 0U;
    if (out == NULL || out_cap == 0U) {
        return NC_JSP_ERR_NULL_ARG;
    }
    while (i < tok_len) {
        char c = tok[i];
        if (c == '~') {
            if (i + 1U >= tok_len) {
                return NC_JSP_ERR_INVALID_POINTER;
            }
            if (tok[i + 1U] == '0') {
                c = '~';
            } else if (tok[i + 1U] == '1') {
                c = '/';
            } else {
                return NC_JSP_ERR_INVALID_POINTER;
            }
            i += 2U;
        } else {
            i += 1U;
        }
        if (o + 1U >= out_cap) {
            return NC_JSP_ERR_BUFFER_TOO_SMALL;
        }
        out[o++] = c;
    }
    out[o] = '\0';
    if (out_len != NULL) {
        *out_len = o;
    }
    return NC_JSP_OK;
}

static inline bool nc_jsp__parse_array_index(
    const char *tok,
    size_t tok_len,
    size_t *out_index
) {
    size_t i;
    size_t val = 0U;
    if (tok_len == 0U) {
        return false;
    }
    if (tok_len == 1U && tok[0] == '0') {
        *out_index = 0U;
        return true;
    }
    if (tok[0] < '1' || tok[0] > '9') {
        return false;
    }
    for (i = 0U; i < tok_len; i++) {
        size_t digit;
        if (tok[i] < '0' || tok[i] > '9') {
            return false;
        }
        digit = (size_t)(tok[i] - '0');
        if (val > (SIZE_MAX - digit) / 10U) {
            return false;
        }
        val = val * 10U + digit;
    }
    *out_index = val;
    return true;
}

static inline nc_jsp_status_t nc_jsp_pointer_get_mut(
    nc_jsp_value_t *root,
    const char *pointer,
    nc_jsp_value_t **out
) {
    const char *p;
    nc_jsp_value_t *cur;
    char tok_buf[NC_JSP_MAX_PATH_LEN];
    if (root == NULL || pointer == NULL || out == NULL) {
        return NC_JSP_ERR_NULL_ARG;
    }
    *out = NULL;
    if (pointer[0] == '\0') {
        *out = root;
        return NC_JSP_OK;
    }
    if (pointer[0] != '/') {
        return NC_JSP_ERR_INVALID_POINTER;
    }
    cur = root;
    p = pointer;
    while (*p == '/') {
        const char *start = p + 1;
        const char *end = start;
        size_t tok_len = 0U;
        nc_jsp_status_t st;
        while (*end != '\0' && *end != '/') {
            end++;
        }
        st = nc_jsp_pointer_unescape(start, (size_t)(end - start), tok_buf, sizeof(tok_buf), &tok_len);
        if (st != NC_JSP_OK) {
            return st;
        }
        if (cur->type == NC_JSP_OBJECT) {
            cur = nc_jsp_object_get_n(cur, tok_buf, tok_len);
            if (cur == NULL) {
                return NC_JSP_ERR_NOT_FOUND;
            }
        } else if (cur->type == NC_JSP_ARRAY) {
            size_t idx = 0U;
            if (!nc_jsp__parse_array_index(tok_buf, tok_len, &idx) || idx >= cur->as.array.count) {
                return NC_JSP_ERR_NOT_FOUND;
            }
            cur = cur->as.array.items[idx];
        } else {
            return NC_JSP_ERR_NOT_FOUND;
        }
        p = end;
    }
    *out = cur;
    return NC_JSP_OK;
}

static inline nc_jsp_status_t nc_jsp_pointer_get(
    const nc_jsp_value_t *root,
    const char *pointer,
    const nc_jsp_value_t **out
) {
    nc_jsp_value_t *found = NULL;
    nc_jsp_status_t st = nc_jsp_pointer_get_mut((nc_jsp_value_t *)root, pointer, &found);
    if (out != NULL) {
        *out = found;
    }
    return st;
}

static inline nc_jsp_status_t nc_jsp__pointer_resolve_parent(
    nc_jsp_value_t *root,
    const char *pointer,
    nc_jsp_value_t **out_parent,
    char *out_tok,
    size_t out_tok_cap,
    size_t *out_tok_len
) {
    const char *last_slash;
    const char *p;
    nc_jsp_value_t *cur;
    char tok_buf[NC_JSP_MAX_PATH_LEN];
    if (root == NULL || pointer == NULL || pointer[0] != '/') {
        return NC_JSP_ERR_INVALID_POINTER;
    }
    last_slash = strrchr(pointer, '/');
    cur = root;
    p = pointer;
    while (p < last_slash) {
        const char *start = p + 1;
        const char *end = start;
        size_t tok_len = 0U;
        nc_jsp_status_t st;
        while (end < last_slash && *end != '/') {
            end++;
        }
        st = nc_jsp_pointer_unescape(start, (size_t)(end - start), tok_buf, sizeof(tok_buf), &tok_len);
        if (st != NC_JSP_OK) {
            return st;
        }
        if (cur->type == NC_JSP_OBJECT) {
            cur = nc_jsp_object_get_n(cur, tok_buf, tok_len);
            if (cur == NULL) {
                return NC_JSP_ERR_NOT_FOUND;
            }
        } else if (cur->type == NC_JSP_ARRAY) {
            size_t idx = 0U;
            if (!nc_jsp__parse_array_index(tok_buf, tok_len, &idx) || idx >= cur->as.array.count) {
                return NC_JSP_ERR_NOT_FOUND;
            }
            cur = cur->as.array.items[idx];
        } else {
            return NC_JSP_ERR_NOT_FOUND;
        }
        p = end;
    }
    *out_parent = cur;
    return nc_jsp_pointer_unescape(last_slash + 1, strlen(last_slash + 1), out_tok, out_tok_cap, out_tok_len);
}

/* === RFC 6902 JSON Patch (add, remove, replace, test) with Atomic Rollback === */

static inline nc_jsp_status_t nc_jsp__patch_apply_one(
    nc_jsp_value_t **doc_ptr,
    const nc_jsp_value_t *op_obj,
    size_t op_index,
    nc_jsp_patch_error_t *err
) {
    const nc_jsp_value_t *op_v;
    const nc_jsp_value_t *path_v;
    const char *op;
    const char *path;
    char tok[NC_JSP_MAX_PATH_LEN];
    size_t tok_len = 0U;
    nc_jsp_value_t *parent = NULL;
    nc_jsp_status_t st;

    if (op_obj == NULL || op_obj->type != NC_JSP_OBJECT) {
        nc_jsp__set_patch_err(err, NC_JSP_ERR_PATCH_INVALID_OP, op_index, "", "patch operation must be an object");
        return NC_JSP_ERR_PATCH_INVALID_OP;
    }
    op_v = nc_jsp_object_get(op_obj, "op");
    path_v = nc_jsp_object_get(op_obj, "path");
    if (op_v == NULL || op_v->type != NC_JSP_STRING) {
        nc_jsp__set_patch_err(err, NC_JSP_ERR_PATCH_MISSING_FIELD, op_index, "", "patch operation missing string 'op'");
        return NC_JSP_ERR_PATCH_MISSING_FIELD;
    }
    if (path_v == NULL || path_v->type != NC_JSP_STRING) {
        nc_jsp__set_patch_err(err, NC_JSP_ERR_PATCH_MISSING_FIELD, op_index, "", "patch operation missing string 'path'");
        return NC_JSP_ERR_PATCH_MISSING_FIELD;
    }
    op = op_v->as.string.data;
    path = path_v->as.string.data;

    if (strcmp(op, "test") == 0) {
        const nc_jsp_value_t *val_v = nc_jsp_object_get(op_obj, "value");
        const nc_jsp_value_t *target = NULL;
        if (val_v == NULL) {
            nc_jsp__set_patch_err(err, NC_JSP_ERR_PATCH_MISSING_FIELD, op_index, path, "'test' operation missing 'value'");
            return NC_JSP_ERR_PATCH_MISSING_FIELD;
        }
        st = nc_jsp_pointer_get(*doc_ptr, path, &target);
        if (st != NC_JSP_OK) {
            nc_jsp__set_patch_err(err, st, op_index, path, "'test' target path not found");
            return st;
        }
        if (!nc_jsp_equal(target, val_v)) {
            nc_jsp__set_patch_err(err, NC_JSP_ERR_PATCH_TEST_FAILED, op_index, path, "'test' assertion failed");
            return NC_JSP_ERR_PATCH_TEST_FAILED;
        }
        return NC_JSP_OK;
    }

    if (strcmp(op, "add") == 0) {
        const nc_jsp_value_t *val_v = nc_jsp_object_get(op_obj, "value");
        nc_jsp_value_t *cloned;
        if (val_v == NULL) {
            nc_jsp__set_patch_err(err, NC_JSP_ERR_PATCH_MISSING_FIELD, op_index, path, "'add' operation missing 'value'");
            return NC_JSP_ERR_PATCH_MISSING_FIELD;
        }
        cloned = nc_jsp_clone(val_v);
        if (cloned == NULL) {
            nc_jsp__set_patch_err(err, NC_JSP_ERR_OOM, op_index, path, "out of memory");
            return NC_JSP_ERR_OOM;
        }
        if (path[0] == '\0') {
            nc_jsp_value_free(*doc_ptr);
            *doc_ptr = cloned;
            return NC_JSP_OK;
        }
        st = nc_jsp__pointer_resolve_parent(*doc_ptr, path, &parent, tok, sizeof(tok), &tok_len);
        if (st != NC_JSP_OK) {
            nc_jsp_value_free(cloned);
            nc_jsp__set_patch_err(err, st, op_index, path, "'add' parent path not found");
            return st;
        }
        if (parent->type == NC_JSP_OBJECT) {
            st = nc_jsp_object_set_n(parent, tok, tok_len, cloned);
            if (st != NC_JSP_OK) {
                nc_jsp_value_free(cloned);
                nc_jsp__set_patch_err(err, st, op_index, path, "'add' failed on object");
            }
            return st;
        }
        if (parent->type == NC_JSP_ARRAY) {
            size_t idx = 0U;
            if (tok_len == 1U && tok[0] == '-') {
                st = nc_jsp_array_push(parent, cloned);
            } else if (nc_jsp__parse_array_index(tok, tok_len, &idx) && idx <= parent->as.array.count) {
                st = nc_jsp_array_insert(parent, idx, cloned);
            } else {
                st = NC_JSP_ERR_INVALID_POINTER;
            }
            if (st != NC_JSP_OK) {
                nc_jsp_value_free(cloned);
                nc_jsp__set_patch_err(err, st, op_index, path, "'add' invalid array index");
            }
            return st;
        }
        nc_jsp_value_free(cloned);
        nc_jsp__set_patch_err(err, NC_JSP_ERR_TYPE_MISMATCH, op_index, path, "'add' parent is not an object or array");
        return NC_JSP_ERR_TYPE_MISMATCH;
    }

    if (strcmp(op, "remove") == 0) {
        size_t i;
        if (path[0] == '\0') {
            nc_jsp__set_patch_err(err, NC_JSP_ERR_INVALID_POINTER, op_index, path, "cannot remove root document");
            return NC_JSP_ERR_INVALID_POINTER;
        }
        st = nc_jsp__pointer_resolve_parent(*doc_ptr, path, &parent, tok, sizeof(tok), &tok_len);
        if (st != NC_JSP_OK) {
            nc_jsp__set_patch_err(err, st, op_index, path, "'remove' parent path not found");
            return st;
        }
        if (parent->type == NC_JSP_OBJECT) {
            for (i = 0U; i < parent->as.object.count; i++) {
                if (parent->as.object.members[i].key_len == tok_len &&
                    memcmp(parent->as.object.members[i].key, tok, tok_len) == 0) {
                    free(parent->as.object.members[i].key);
                    nc_jsp_value_free(parent->as.object.members[i].value);
                    if (i + 1U < parent->as.object.count) {
                        memmove(
                            &parent->as.object.members[i],
                            &parent->as.object.members[i + 1U],
                            (parent->as.object.count - 1U - i) * sizeof(nc_jsp_member_t)
                        );
                    }
                    parent->as.object.count--;
                    return NC_JSP_OK;
                }
            }
            nc_jsp__set_patch_err(err, NC_JSP_ERR_NOT_FOUND, op_index, path, "'remove' key not found");
            return NC_JSP_ERR_NOT_FOUND;
        }
        if (parent->type == NC_JSP_ARRAY) {
            size_t idx = 0U;
            if (!nc_jsp__parse_array_index(tok, tok_len, &idx) || idx >= parent->as.array.count) {
                nc_jsp__set_patch_err(err, NC_JSP_ERR_NOT_FOUND, op_index, path, "'remove' array index out of bounds");
                return NC_JSP_ERR_NOT_FOUND;
            }
            nc_jsp_value_free(parent->as.array.items[idx]);
            if (idx + 1U < parent->as.array.count) {
                memmove(
                    &parent->as.array.items[idx],
                    &parent->as.array.items[idx + 1U],
                    (parent->as.array.count - 1U - idx) * sizeof(nc_jsp_value_t *)
                );
            }
            parent->as.array.count--;
            return NC_JSP_OK;
        }
        nc_jsp__set_patch_err(err, NC_JSP_ERR_TYPE_MISMATCH, op_index, path, "'remove' parent is not an object or array");
        return NC_JSP_ERR_TYPE_MISMATCH;
    }

    if (strcmp(op, "replace") == 0) {
        const nc_jsp_value_t *val_v = nc_jsp_object_get(op_obj, "value");
        nc_jsp_value_t *cloned;
        size_t i;
        if (val_v == NULL) {
            nc_jsp__set_patch_err(err, NC_JSP_ERR_PATCH_MISSING_FIELD, op_index, path, "'replace' operation missing 'value'");
            return NC_JSP_ERR_PATCH_MISSING_FIELD;
        }
        cloned = nc_jsp_clone(val_v);
        if (cloned == NULL) {
            nc_jsp__set_patch_err(err, NC_JSP_ERR_OOM, op_index, path, "out of memory");
            return NC_JSP_ERR_OOM;
        }
        if (path[0] == '\0') {
            nc_jsp_value_free(*doc_ptr);
            *doc_ptr = cloned;
            return NC_JSP_OK;
        }
        st = nc_jsp__pointer_resolve_parent(*doc_ptr, path, &parent, tok, sizeof(tok), &tok_len);
        if (st != NC_JSP_OK) {
            nc_jsp_value_free(cloned);
            nc_jsp__set_patch_err(err, st, op_index, path, "'replace' parent path not found");
            return st;
        }
        if (parent->type == NC_JSP_OBJECT) {
            for (i = 0U; i < parent->as.object.count; i++) {
                if (parent->as.object.members[i].key_len == tok_len &&
                    memcmp(parent->as.object.members[i].key, tok, tok_len) == 0) {
                    nc_jsp_value_free(parent->as.object.members[i].value);
                    parent->as.object.members[i].value = cloned;
                    return NC_JSP_OK;
                }
            }
            nc_jsp_value_free(cloned);
            nc_jsp__set_patch_err(err, NC_JSP_ERR_NOT_FOUND, op_index, path, "'replace' key not found");
            return NC_JSP_ERR_NOT_FOUND;
        }
        if (parent->type == NC_JSP_ARRAY) {
            size_t idx = 0U;
            if (!nc_jsp__parse_array_index(tok, tok_len, &idx) || idx >= parent->as.array.count) {
                nc_jsp_value_free(cloned);
                nc_jsp__set_patch_err(err, NC_JSP_ERR_NOT_FOUND, op_index, path, "'replace' array index out of bounds");
                return NC_JSP_ERR_NOT_FOUND;
            }
            nc_jsp_value_free(parent->as.array.items[idx]);
            parent->as.array.items[idx] = cloned;
            return NC_JSP_OK;
        }
        nc_jsp_value_free(cloned);
        nc_jsp__set_patch_err(err, NC_JSP_ERR_TYPE_MISMATCH, op_index, path, "'replace' parent is not an object or array");
        return NC_JSP_ERR_TYPE_MISMATCH;
    }

    nc_jsp__set_patch_err(err, NC_JSP_ERR_PATCH_INVALID_OP, op_index, path, "unsupported patch op");
    return NC_JSP_ERR_PATCH_INVALID_OP;
}

static inline nc_jsp_status_t nc_jsp_patch_apply(
    nc_jsp_value_t **doc_ptr,
    const nc_jsp_value_t *patch_doc,
    nc_jsp_patch_error_t *err
) {
    nc_jsp_value_t *working;
    size_t i;
    if (err != NULL) {
        err->code = NC_JSP_OK;
        err->op_index = 0U;
        err->path[0] = '\0';
        err->message[0] = '\0';
    }
    if (doc_ptr == NULL || *doc_ptr == NULL || patch_doc == NULL) {
        nc_jsp__set_patch_err(err, NC_JSP_ERR_NULL_ARG, 0U, "", "null argument");
        return NC_JSP_ERR_NULL_ARG;
    }
    if (patch_doc->type != NC_JSP_ARRAY) {
        nc_jsp__set_patch_err(err, NC_JSP_ERR_PATCH_INVALID_OP, 0U, "", "patch document must be a JSON array");
        return NC_JSP_ERR_PATCH_INVALID_OP;
    }
    working = nc_jsp_clone(*doc_ptr);
    if (working == NULL) {
        nc_jsp__set_patch_err(err, NC_JSP_ERR_OOM, 0U, "", "out of memory cloning document for atomic patch");
        return NC_JSP_ERR_OOM;
    }
    for (i = 0U; i < patch_doc->as.array.count; i++) {
        nc_jsp_status_t st = nc_jsp__patch_apply_one(
            &working,
            patch_doc->as.array.items[i],
            i,
            err
        );
        if (st != NC_JSP_OK) {
            /* Atomic rollback: discard working copy, leave *doc_ptr untouched. */
            nc_jsp_value_free(working);
            return st;
        }
    }
    nc_jsp_value_free(*doc_ptr);
    *doc_ptr = working;
    return NC_JSP_OK;
}

/* === JSON Schema Validator === */

static inline void nc_jsp__add_val_err(
    nc_jsp_validation_t *res,
    const char *path,
    const char *msg
) {
    res->valid = false;
    if (res->error_count >= NC_JSP_MAX_VALIDATION_ERRORS) {
        res->truncated = true;
        return;
    }
    nc_jsp__copy_str(
        res->errors[res->error_count].path,
        sizeof(res->errors[res->error_count].path),
        path ? path : ""
    );
    nc_jsp__copy_str(
        res->errors[res->error_count].message,
        sizeof(res->errors[res->error_count].message),
        msg
    );
    res->error_count++;
}

static inline void nc_jsp__join_path(
    char *dst,
    size_t dst_cap,
    const char *base,
    const char *seg,
    size_t seg_len
) {
    size_t pos = 0U;
    size_t base_len = (base != NULL) ? strlen(base) : 0U;
    size_t i;
    if (dst_cap == 0U) {
        return;
    }
    if (base_len >= dst_cap) {
        base_len = dst_cap - 1U;
    }
    if (base_len > 0U) {
        memcpy(dst, base, base_len);
        pos = base_len;
    }
    if (pos + 1U < dst_cap) {
        dst[pos++] = '/';
    }
    for (i = 0U; i < seg_len && pos + 1U < dst_cap; i++) {
        char c = seg[i];
        if (c == '~') {
            if (pos + 2U < dst_cap) {
                dst[pos++] = '~';
                dst[pos++] = '0';
            } else {
                break;
            }
        } else if (c == '/') {
            if (pos + 2U < dst_cap) {
                dst[pos++] = '~';
                dst[pos++] = '1';
            } else {
                break;
            }
        } else {
            dst[pos++] = c;
        }
    }
    dst[pos] = '\0';
}

static inline bool nc_jsp__matches_type_name(
    const nc_jsp_value_t *instance,
    const char *type_name
) {
    if (strcmp(type_name, "null") == 0)    return instance->type == NC_JSP_NULL;
    if (strcmp(type_name, "boolean") == 0) return instance->type == NC_JSP_BOOL;
    if (strcmp(type_name, "number") == 0)  return instance->type == NC_JSP_NUMBER;
    if (strcmp(type_name, "integer") == 0) return nc_jsp__is_integer_value(instance);
    if (strcmp(type_name, "string") == 0)  return instance->type == NC_JSP_STRING;
    if (strcmp(type_name, "array") == 0)   return instance->type == NC_JSP_ARRAY;
    if (strcmp(type_name, "object") == 0)  return instance->type == NC_JSP_OBJECT;
    return false;
}

static inline void nc_jsp__validate_node(
    const nc_jsp_value_t *schema,
    const nc_jsp_value_t *instance,
    const char *path,
    size_t depth,
    nc_jsp_validation_t *res
) {
    const nc_jsp_value_t *kw;
    size_t i;
    char child_path[NC_JSP_MAX_PATH_LEN];
    char msg[NC_JSP_MAX_MSG_LEN];

    if (depth >= NC_JSP_MAX_DEPTH) {
        nc_jsp__add_val_err(res, path, "maximum schema validation depth exceeded");
        return;
    }
    if (schema == NULL || schema->type != NC_JSP_OBJECT || instance == NULL) {
        nc_jsp__add_val_err(res, path, "schema must be a JSON object");
        return;
    }

    /* type */
    kw = nc_jsp_object_get(schema, "type");
    if (kw != NULL) {
        bool ok = false;
        if (kw->type == NC_JSP_STRING) {
            ok = nc_jsp__matches_type_name(instance, kw->as.string.data);
            if (!ok) {
                snprintf(msg, sizeof(msg), "expected type '%s'", kw->as.string.data);
                nc_jsp__add_val_err(res, path, msg);
            }
        } else if (kw->type == NC_JSP_ARRAY) {
            for (i = 0U; i < kw->as.array.count; i++) {
                const nc_jsp_value_t *ti = kw->as.array.items[i];
                if (ti->type == NC_JSP_STRING && nc_jsp__matches_type_name(instance, ti->as.string.data)) {
                    ok = true;
                    break;
                }
            }
            if (!ok) {
                nc_jsp__add_val_err(res, path, "value does not match any allowed type");
            }
        }
    }

    /* enum */
    kw = nc_jsp_object_get(schema, "enum");
    if (kw != NULL && kw->type == NC_JSP_ARRAY) {
        bool matched = false;
        for (i = 0U; i < kw->as.array.count; i++) {
            if (nc_jsp_equal(instance, kw->as.array.items[i])) {
                matched = true;
                break;
            }
        }
        if (!matched) {
            nc_jsp__add_val_err(res, path, "value is not in allowed enum set");
        }
    }

    /* String checks: minLength / maxLength */
    if (instance->type == NC_JSP_STRING) {
        size_t slen = nc_jsp__utf8_codepoint_len(instance->as.string.data, instance->as.string.len);
        kw = nc_jsp_object_get(schema, "minLength");
        if (kw != NULL && kw->type == NC_JSP_NUMBER && (double)slen < kw->as.number.value) {
            snprintf(msg, sizeof(msg), "string length %lu is less than minLength %.0f", (unsigned long)slen, kw->as.number.value);
            nc_jsp__add_val_err(res, path, msg);
        }
        kw = nc_jsp_object_get(schema, "maxLength");
        if (kw != NULL && kw->type == NC_JSP_NUMBER && (double)slen > kw->as.number.value) {
            snprintf(msg, sizeof(msg), "string length %lu exceeds maxLength %.0f", (unsigned long)slen, kw->as.number.value);
            nc_jsp__add_val_err(res, path, msg);
        }
    }

    /* Number checks: minimum / maximum */
    if (instance->type == NC_JSP_NUMBER) {
        double val = instance->as.number.value;
        kw = nc_jsp_object_get(schema, "minimum");
        if (kw != NULL && kw->type == NC_JSP_NUMBER && val < kw->as.number.value) {
            snprintf(msg, sizeof(msg), "value %.15g is less than minimum %.15g", val, kw->as.number.value);
            nc_jsp__add_val_err(res, path, msg);
        }
        kw = nc_jsp_object_get(schema, "maximum");
        if (kw != NULL && kw->type == NC_JSP_NUMBER && val > kw->as.number.value) {
            snprintf(msg, sizeof(msg), "value %.15g exceeds maximum %.15g", val, kw->as.number.value);
            nc_jsp__add_val_err(res, path, msg);
        }
    }

    /* Array checks: minItems / maxItems / items */
    if (instance->type == NC_JSP_ARRAY) {
        size_t cnt = instance->as.array.count;
        kw = nc_jsp_object_get(schema, "minItems");
        if (kw != NULL && kw->type == NC_JSP_NUMBER && (double)cnt < kw->as.number.value) {
            snprintf(msg, sizeof(msg), "array length %lu is less than minItems %.0f", (unsigned long)cnt, kw->as.number.value);
            nc_jsp__add_val_err(res, path, msg);
        }
        kw = nc_jsp_object_get(schema, "maxItems");
        if (kw != NULL && kw->type == NC_JSP_NUMBER && (double)cnt > kw->as.number.value) {
            snprintf(msg, sizeof(msg), "array length %lu exceeds maxItems %.0f", (unsigned long)cnt, kw->as.number.value);
            nc_jsp__add_val_err(res, path, msg);
        }
        kw = nc_jsp_object_get(schema, "items");
        if (kw != NULL && kw->type == NC_JSP_OBJECT) {
            char idx_buf[32];
            for (i = 0U; i < cnt; i++) {
                int ilen = snprintf(idx_buf, sizeof(idx_buf), "%lu", (unsigned long)i);
                if (ilen > 0) {
                    nc_jsp__join_path(child_path, sizeof(child_path), path, idx_buf, (size_t)ilen);
                    nc_jsp__validate_node(kw, instance->as.array.items[i], child_path, depth + 1U, res);
                }
            }
        }
    }

    /* Object checks: required / properties / additionalProperties: false */
    if (instance->type == NC_JSP_OBJECT) {
        const nc_jsp_value_t *props = nc_jsp_object_get(schema, "properties");
        const nc_jsp_value_t *addl = nc_jsp_object_get(schema, "additionalProperties");
        kw = nc_jsp_object_get(schema, "required");
        if (kw != NULL && kw->type == NC_JSP_ARRAY) {
            for (i = 0U; i < kw->as.array.count; i++) {
                const nc_jsp_value_t *req_key = kw->as.array.items[i];
                if (req_key->type == NC_JSP_STRING) {
                    if (nc_jsp_object_get_n(instance, req_key->as.string.data, req_key->as.string.len) == NULL) {
                        nc_jsp__join_path(child_path, sizeof(child_path), path, req_key->as.string.data, req_key->as.string.len);
                        snprintf(msg, sizeof(msg), "required property '%s' is missing", req_key->as.string.data);
                        nc_jsp__add_val_err(res, child_path, msg);
                    }
                }
            }
        }
        if (props != NULL && props->type == NC_JSP_OBJECT) {
            for (i = 0U; i < props->as.object.count; i++) {
                const nc_jsp_member_t *pm = &props->as.object.members[i];
                const nc_jsp_value_t *inst_val = nc_jsp_object_get_n(instance, pm->key, pm->key_len);
                if (inst_val != NULL) {
                    nc_jsp__join_path(child_path, sizeof(child_path), path, pm->key, pm->key_len);
                    nc_jsp__validate_node(pm->value, inst_val, child_path, depth + 1U, res);
                }
            }
        }
        if (addl != NULL && addl->type == NC_JSP_BOOL && !addl->as.boolean) {
            for (i = 0U; i < instance->as.object.count; i++) {
                const nc_jsp_member_t *im = &instance->as.object.members[i];
                bool declared = (props != NULL && props->type == NC_JSP_OBJECT &&
                                 nc_jsp_object_get_n(props, im->key, im->key_len) != NULL);
                if (!declared) {
                    nc_jsp__join_path(child_path, sizeof(child_path), path, im->key, im->key_len);
                    snprintf(msg, sizeof(msg), "additional property '%s' is not allowed", im->key);
                    nc_jsp__add_val_err(res, child_path, msg);
                }
            }
        }
    }
}

static inline nc_jsp_status_t nc_jsp_validate(
    const nc_jsp_value_t *schema,
    const nc_jsp_value_t *instance,
    nc_jsp_validation_t *out
) {
    if (out == NULL) {
        return NC_JSP_ERR_NULL_ARG;
    }
    memset(out, 0, sizeof(*out));
    out->valid = true;
    if (schema == NULL || instance == NULL) {
        out->valid = false;
        nc_jsp__add_val_err(out, "", "schema or instance is null");
        return NC_JSP_ERR_NULL_ARG;
    }
    if (schema->type != NC_JSP_OBJECT) {
        out->valid = false;
        nc_jsp__add_val_err(out, "", "schema must be a JSON object");
        return NC_JSP_ERR_INVALID_SCHEMA;
    }
    nc_jsp__validate_node(schema, instance, "", 0U, out);
    return out->valid ? NC_JSP_OK : NC_JSP_ERR_VALIDATION_FAILED;
}

/* === RFC 9457 Problem Details (application/problem+json) Serializer === */

static inline void nc_jsp__w_problem_field(
    nc_jsp__writer_t *w,
    bool *first,
    const char *key,
    const char *val
) {
    if (val == NULL) {
        return;
    }
    if (!(*first)) {
        nc_jsp__w_char(w, ',');
    }
    *first = false;
    nc_jsp__w_str_escaped(w, key, strlen(key));
    nc_jsp__w_char(w, ':');
    nc_jsp__w_str_escaped(w, val, strlen(val));
}

static inline nc_jsp_status_t nc_jsp_problem_serialize(
    const nc_jsp_problem_t *problem,
    char *out,
    size_t out_cap,
    size_t *out_len
) {
    nc_jsp__writer_t w;
    bool first = true;
    char num_buf[32];
    int n;
    size_t i;

    if (problem == NULL || (out == NULL && out_cap > 0U)) {
        return NC_JSP_ERR_NULL_ARG;
    }
    if (out != NULL && out_cap > 0U) {
        out[0] = '\0';
    }
    w.buf = out;
    w.cap = out_cap;
    w.pos = 0U;
    w.overflow = false;

    nc_jsp__w_char(&w, '{');
    nc_jsp__w_problem_field(&w, &first, "type", problem->type ? problem->type : "about:blank");
    nc_jsp__w_problem_field(&w, &first, "title", problem->title);
    if (problem->status > 0) {
        if (!first) {
            nc_jsp__w_char(&w, ',');
        }
        first = false;
        nc_jsp__w_str_escaped(&w, "status", 6U);
        nc_jsp__w_char(&w, ':');
        n = snprintf(num_buf, sizeof(num_buf), "%d", problem->status);
        if (n > 0) {
            nc_jsp__w_raw(&w, num_buf, (size_t)n);
        }
    }
    nc_jsp__w_problem_field(&w, &first, "detail", problem->detail);
    nc_jsp__w_problem_field(&w, &first, "instance", problem->instance);

    if (problem->validation != NULL && problem->validation->error_count > 0U) {
        if (!first) {
            nc_jsp__w_char(&w, ',');
        }
        first = false;
        nc_jsp__w_str_escaped(&w, "errors", 6U);
        nc_jsp__w_char(&w, ':');
        nc_jsp__w_char(&w, '[');
        for (i = 0U; i < problem->validation->error_count; i++) {
            const nc_jsp_validation_error_t *ve = &problem->validation->errors[i];
            if (i > 0U) {
                nc_jsp__w_char(&w, ',');
            }
            nc_jsp__w_char(&w, '{');
            nc_jsp__w_str_escaped(&w, "path", 4U);
            nc_jsp__w_char(&w, ':');
            nc_jsp__w_str_escaped(&w, ve->path, strlen(ve->path));
            nc_jsp__w_char(&w, ',');
            nc_jsp__w_str_escaped(&w, "message", 7U);
            nc_jsp__w_char(&w, ':');
            nc_jsp__w_str_escaped(&w, ve->message, strlen(ve->message));
            nc_jsp__w_char(&w, '}');
        }
        nc_jsp__w_char(&w, ']');
    }

    nc_jsp__w_char(&w, '}');
    if (out_len != NULL) {
        *out_len = w.pos;
    }
    return w.overflow ? NC_JSP_ERR_BUFFER_TOO_SMALL : NC_JSP_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_JSON_SCHEMA_PATCH_H */
