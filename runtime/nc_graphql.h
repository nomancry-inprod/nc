#ifndef NC_GRAPHQL_H
#define NC_GRAPHQL_H

/*
 * nc_graphql.h - Self-contained GraphQL lexer, bounded recursive-descent
 * executable-document parser, and security/DoS complexity guard in strict
 * ISO C99.
 *
 * Zero external dependencies. No heap allocations. Cross-platform safe
 * (Linux, macOS, Windows). Co-includable with nc_rt.h.
 */

#include <limits.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/* === Compile-Time Bounds === */
#ifndef NC_GQL_MAX_FRAGMENTS
#define NC_GQL_MAX_FRAGMENTS 64U
#endif

#ifndef NC_GQL_MAX_TOTAL_SPREADS
#define NC_GQL_MAX_TOTAL_SPREADS 256U
#endif

#ifndef NC_GQL_MAX_OPERATIONS
#define NC_GQL_MAX_OPERATIONS 32U
#endif

#ifndef NC_GQL_MAX_NAME_LEN
#define NC_GQL_MAX_NAME_LEN 128U
#endif

#ifndef NC_GQL_DEFAULT_MAX_DEPTH
#define NC_GQL_DEFAULT_MAX_DEPTH 16U
#endif

#ifndef NC_GQL_DEFAULT_MAX_ALIASES
#define NC_GQL_DEFAULT_MAX_ALIASES 15U
#endif

#ifndef NC_GQL_DEFAULT_MAX_FIELDS
#define NC_GQL_DEFAULT_MAX_FIELDS 100U
#endif

#ifndef NC_GQL_DEFAULT_MAX_COMPLEXITY
#define NC_GQL_DEFAULT_MAX_COMPLEXITY 500U
#endif

#ifndef NC_GQL_DEFAULT_MAX_VALUE_DEPTH
#define NC_GQL_DEFAULT_MAX_VALUE_DEPTH 16U
#endif

#ifndef NC_GQL_DEFAULT_MAX_TOKENS
#define NC_GQL_DEFAULT_MAX_TOKENS 16384U
#endif

/* === Error Codes === */
typedef enum {
    NC_GQL_OK = 0,
    NC_GQL_ERR_ARG = -1,
    NC_GQL_ERR_LEX = -2,
    NC_GQL_ERR_SYNTAX = -3,
    NC_GQL_ERR_MAX_DEPTH = -4,
    NC_GQL_ERR_MAX_ALIASES = -5,
    NC_GQL_ERR_MAX_FIELDS = -6,
    NC_GQL_ERR_MAX_COMPLEXITY = -7,
    NC_GQL_ERR_INTROSPECTION = -8,
    NC_GQL_ERR_FRAGMENT_CYCLE = -9,
    NC_GQL_ERR_UNKNOWN_FRAGMENT = -10,
    NC_GQL_ERR_DUPLICATE_FRAGMENT = -11,
    NC_GQL_ERR_LIMIT_EXCEEDED = -12
} nc_gql_error_code;

static inline const char *nc_gql_error_name(int code) {
    switch (code) {
    case NC_GQL_OK:
        return "OK";
    case NC_GQL_ERR_ARG:
        return "ERR_ARG";
    case NC_GQL_ERR_LEX:
        return "ERR_LEX";
    case NC_GQL_ERR_SYNTAX:
        return "ERR_SYNTAX";
    case NC_GQL_ERR_MAX_DEPTH:
        return "ERR_MAX_DEPTH";
    case NC_GQL_ERR_MAX_ALIASES:
        return "ERR_MAX_ALIASES";
    case NC_GQL_ERR_MAX_FIELDS:
        return "ERR_MAX_FIELDS";
    case NC_GQL_ERR_MAX_COMPLEXITY:
        return "ERR_MAX_COMPLEXITY";
    case NC_GQL_ERR_INTROSPECTION:
        return "ERR_INTROSPECTION";
    case NC_GQL_ERR_FRAGMENT_CYCLE:
        return "ERR_FRAGMENT_CYCLE";
    case NC_GQL_ERR_UNKNOWN_FRAGMENT:
        return "ERR_UNKNOWN_FRAGMENT";
    case NC_GQL_ERR_DUPLICATE_FRAGMENT:
        return "ERR_DUPLICATE_FRAGMENT";
    case NC_GQL_ERR_LIMIT_EXCEEDED:
        return "ERR_LIMIT_EXCEEDED";
    default:
        return "ERR_UNKNOWN";
    }
}

/* === Token Types === */
typedef enum {
    NC_GQL_TOK_EOF = 0,
    NC_GQL_TOK_ERROR,
    NC_GQL_TOK_NAME,
    NC_GQL_TOK_INT,
    NC_GQL_TOK_FLOAT,
    NC_GQL_TOK_STRING,
    NC_GQL_TOK_TRUE,
    NC_GQL_TOK_FALSE,
    NC_GQL_TOK_NULL,
    NC_GQL_TOK_LBRACE,    /* { */
    NC_GQL_TOK_RBRACE,    /* } */
    NC_GQL_TOK_LPAREN,    /* ( */
    NC_GQL_TOK_RPAREN,    /* ) */
    NC_GQL_TOK_LBRACKET,  /* [ */
    NC_GQL_TOK_RBRACKET,  /* ] */
    NC_GQL_TOK_COLON,     /* : */
    NC_GQL_TOK_EQUALS,    /* = */
    NC_GQL_TOK_AT,        /* @ */
    NC_GQL_TOK_SPREAD,    /* ... */
    NC_GQL_TOK_BANG,      /* ! */
    NC_GQL_TOK_DOLLAR     /* $ */
} nc_gql_token_kind;

typedef struct {
    nc_gql_token_kind kind;
    const char *start;
    size_t len;
    size_t offset;
    size_t line; /* 1-based */
    size_t col;  /* 1-based */
} nc_gql_token;

/* === Error Reporting === */
typedef struct {
    int code;
    size_t line;   /* 1-based */
    size_t col;    /* 1-based */
    size_t offset; /* 0-based byte offset */
    char message[128];
} nc_gql_error;

/* === Security / DoS Guard Policy === */
typedef struct {
    size_t max_depth;
    size_t max_aliases;
    size_t max_fields;
    size_t max_complexity;
    size_t max_value_depth;
    size_t max_tokens;
    bool allow_introspection;
} nc_gql_policy;

static inline nc_gql_policy nc_gql_default_policy(void) {
    nc_gql_policy p;
    p.max_depth = NC_GQL_DEFAULT_MAX_DEPTH;
    p.max_aliases = NC_GQL_DEFAULT_MAX_ALIASES;
    p.max_fields = NC_GQL_DEFAULT_MAX_FIELDS;
    p.max_complexity = NC_GQL_DEFAULT_MAX_COMPLEXITY;
    p.max_value_depth = NC_GQL_DEFAULT_MAX_VALUE_DEPTH;
    p.max_tokens = NC_GQL_DEFAULT_MAX_TOKENS;
    p.allow_introspection = false;
    return p;
}

/* === Validation Statistics === */
typedef struct {
    size_t operation_count;
    size_t query_count;
    size_t mutation_count;
    size_t subscription_count;
    size_t fragment_count;
    size_t max_depth;
    size_t field_count;
    size_t alias_count;
    size_t complexity;
    bool has_introspection;
    bool has_variables;
} nc_gql_stats;

/* === Internal Character Helpers === */
static inline bool nc_gql_is_name_start(unsigned char c) {
    return (c == '_') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z');
}

static inline bool nc_gql_is_name_continue(unsigned char c) {
    return nc_gql_is_name_start(c) || (c >= '0' && c <= '9');
}

static inline bool nc_gql_is_digit(unsigned char c) {
    return (c >= '0' && c <= '9');
}

static inline bool nc_gql_is_hex(unsigned char c) {
    return nc_gql_is_digit(c) || (c >= 'a' && c <= 'f') ||
           (c >= 'A' && c <= 'F');
}

static inline bool nc_gql_tok_eq(const nc_gql_token *tok,
                                     const char *lit) {
    size_t lit_len = strlen(lit);
    return tok->len == lit_len && memcmp(tok->start, lit, lit_len) == 0;
}

static inline bool nc_gql_tok_is_name(const nc_gql_token *tok) {
    return tok->kind == NC_GQL_TOK_NAME ||
           tok->kind == NC_GQL_TOK_TRUE ||
           tok->kind == NC_GQL_TOK_FALSE ||
           tok->kind == NC_GQL_TOK_NULL;
}

static inline size_t nc_gql_sat_add(size_t a, size_t b) {
    if (a > SIZE_MAX - b) {
        return SIZE_MAX;
    }
    return a + b;
}

static inline void nc_gql_set_error(nc_gql_error *err, int code,
                                        size_t line, size_t col, size_t offset,
                                        const char *msg) {
    size_t n;
    if (!err) {
        return;
    }
    err->code = code;
    err->line = line;
    err->col = col;
    err->offset = offset;
    if (!msg) {
        err->message[0] = '\0';
        return;
    }
    n = strlen(msg);
    if (n >= sizeof(err->message)) {
        n = sizeof(err->message) - 1U;
    }
    memcpy(err->message, msg, n);
    err->message[n] = '\0';
}

/* === Lexer === */
typedef struct {
    const char *src;
    size_t len;
    size_t pos;
    size_t line; /* 1-based */
    size_t col;  /* 1-based */
    nc_gql_error *err;
} nc_gql_lexer;

static inline void nc_gql_lexer_init(nc_gql_lexer *lex,
                                         const char *src, size_t len,
                                         nc_gql_error *err) {
    lex->src = src ? src : "";
    lex->len = src ? len : 0U;
    lex->pos = 0U;
    lex->line = 1U;
    lex->col = 1U;
    lex->err = err;
    /* Skip optional UTF-8 BOM at start of document. */
    if (lex->len >= 3U && (unsigned char)lex->src[0] == 0xEFU &&
        (unsigned char)lex->src[1] == 0xBBU &&
        (unsigned char)lex->src[2] == 0xBFU) {
        lex->pos = 3U;
    }
}

static inline void nc_gql_lexer_advance_char(nc_gql_lexer *lex) {
    unsigned char c;
    if (lex->pos >= lex->len) {
        return;
    }
    c = (unsigned char)lex->src[lex->pos];
    lex->pos++;
    if (c == '\r') {
        if (lex->pos < lex->len && lex->src[lex->pos] == '\n') {
            lex->pos++;
        }
        lex->line++;
        lex->col = 1U;
    } else if (c == '\n') {
        lex->line++;
        lex->col = 1U;
    } else {
        lex->col++;
    }
}

static inline void nc_gql_lexer_skip_ignored(nc_gql_lexer *lex) {
    while (lex->pos < lex->len) {
        unsigned char c = (unsigned char)lex->src[lex->pos];
        if (c == ' ' || c == '\t' || c == ',' || c == '\r' || c == '\n') {
            nc_gql_lexer_advance_char(lex);
        } else if (c == '#') {
            while (lex->pos < lex->len) {
                unsigned char cc = (unsigned char)lex->src[lex->pos];
                if (cc == '\r' || cc == '\n') {
                    break;
                }
                lex->pos++;
                lex->col++;
            }
        } else {
            break;
        }
    }
}

static inline nc_gql_token nc_gql_lexer_err(nc_gql_lexer *lex,
                                                    size_t offset, size_t line,
                                                    size_t col,
                                                    const char *msg) {
    nc_gql_token tok;
    tok.kind = NC_GQL_TOK_ERROR;
    tok.start = lex->src + offset;
    tok.len = (lex->pos >= offset) ? (lex->pos - offset) : 0U;
    tok.offset = offset;
    tok.line = line;
    tok.col = col;
    nc_gql_set_error(lex->err, NC_GQL_ERR_LEX, line, col, offset, msg);
    return tok;
}

static inline nc_gql_token nc_gql_lexer_scan_string(
    nc_gql_lexer *lex, size_t start_pos, size_t start_line,
    size_t start_col) {
    nc_gql_token tok;
    /* Opening quote already confirmed at start_pos. */
    if (lex->pos + 2U < lex->len && lex->src[lex->pos + 1U] == '"' &&
        lex->src[lex->pos + 2U] == '"') {
        /* Block string: """ ... """ */
        lex->pos += 3U;
        lex->col += 3U;
        while (lex->pos < lex->len) {
            if (lex->src[lex->pos] == '\\' && lex->pos + 3U < lex->len &&
                lex->src[lex->pos + 1U] == '"' &&
                lex->src[lex->pos + 2U] == '"' &&
                lex->src[lex->pos + 3U] == '"') {
                lex->pos += 4U;
                lex->col += 4U;
                continue;
            }
            if (lex->pos + 2U < lex->len && lex->src[lex->pos] == '"' &&
                lex->src[lex->pos + 1U] == '"' &&
                lex->src[lex->pos + 2U] == '"') {
                lex->pos += 3U;
                lex->col += 3U;
                tok.kind = NC_GQL_TOK_STRING;
                tok.start = lex->src + start_pos;
                tok.len = lex->pos - start_pos;
                tok.offset = start_pos;
                tok.line = start_line;
                tok.col = start_col;
                return tok;
            }
            nc_gql_lexer_advance_char(lex);
        }
        return nc_gql_lexer_err(lex, start_pos, start_line, start_col,
                                    "unterminated block string");
    }

    /* Single-line string: "..." */
    lex->pos++;
    lex->col++;
    while (lex->pos < lex->len) {
        unsigned char c = (unsigned char)lex->src[lex->pos];
        if (c == '"') {
            lex->pos++;
            lex->col++;
            tok.kind = NC_GQL_TOK_STRING;
            tok.start = lex->src + start_pos;
            tok.len = lex->pos - start_pos;
            tok.offset = start_pos;
            tok.line = start_line;
            tok.col = start_col;
            return tok;
        }
        if (c == '\r' || c == '\n') {
            return nc_gql_lexer_err(lex, lex->pos, lex->line, lex->col,
                                        "unescaped newline in string");
        }
        if (c == '\\') {
            unsigned char esc;
            size_t esc_line = lex->line;
            size_t esc_col = lex->col;
            size_t esc_pos = lex->pos;
            lex->pos++;
            lex->col++;
            if (lex->pos >= lex->len) {
                return nc_gql_lexer_err(lex, esc_pos, esc_line, esc_col,
                                            "unterminated escape sequence");
            }
            esc = (unsigned char)lex->src[lex->pos];
            if (esc == '"' || esc == '\\' || esc == '/' || esc == 'b' ||
                esc == 'f' || esc == 'n' || esc == 'r' || esc == 't') {
                lex->pos++;
                lex->col++;
            } else if (esc == 'u') {
                size_t k;
                lex->pos++;
                lex->col++;
                if (lex->pos + 4U > lex->len) {
                    return nc_gql_lexer_err(lex, esc_pos, esc_line,
                                                esc_col,
                                                "invalid unicode escape");
                }
                for (k = 0U; k < 4U; k++) {
                    if (!nc_gql_is_hex((unsigned char)lex->src[lex->pos])) {
                        return nc_gql_lexer_err(
                            lex, lex->pos, lex->line, lex->col,
                            "invalid hex digit in unicode escape");
                    }
                    lex->pos++;
                    lex->col++;
                }
            } else {
                return nc_gql_lexer_err(lex, esc_pos, esc_line, esc_col,
                                            "invalid string escape sequence");
            }
            continue;
        }
        if (c < 0x20U && c != '\t') {
            return nc_gql_lexer_err(lex, lex->pos, lex->line, lex->col,
                                        "invalid control character in string");
        }
        lex->pos++;
        lex->col++;
    }
    return nc_gql_lexer_err(lex, start_pos, start_line, start_col,
                                "unterminated string literal");
}

static inline nc_gql_token nc_gql_lexer_scan_number(
    nc_gql_lexer *lex, size_t start_pos, size_t start_line,
    size_t start_col) {
    nc_gql_token tok;
    bool is_float = false;

    if (lex->src[lex->pos] == '-') {
        lex->pos++;
        lex->col++;
    }
    if (lex->pos >= lex->len ||
        !nc_gql_is_digit((unsigned char)lex->src[lex->pos])) {
        return nc_gql_lexer_err(lex, start_pos, start_line, start_col,
                                    "invalid number literal");
    }
    if (lex->src[lex->pos] == '0') {
        lex->pos++;
        lex->col++;
        if (lex->pos < lex->len &&
            nc_gql_is_digit((unsigned char)lex->src[lex->pos])) {
            return nc_gql_lexer_err(lex, start_pos, start_line, start_col,
                                        "leading zero in number literal");
        }
    } else {
        while (lex->pos < lex->len &&
               nc_gql_is_digit((unsigned char)lex->src[lex->pos])) {
            lex->pos++;
            lex->col++;
        }
    }
    if (lex->pos < lex->len && lex->src[lex->pos] == '.') {
        is_float = true;
        lex->pos++;
        lex->col++;
        if (lex->pos >= lex->len ||
            !nc_gql_is_digit((unsigned char)lex->src[lex->pos])) {
            return nc_gql_lexer_err(lex, start_pos, start_line, start_col,
                                        "missing fractional digits");
        }
        while (lex->pos < lex->len &&
               nc_gql_is_digit((unsigned char)lex->src[lex->pos])) {
            lex->pos++;
            lex->col++;
        }
    }
    if (lex->pos < lex->len &&
        (lex->src[lex->pos] == 'e' || lex->src[lex->pos] == 'E')) {
        is_float = true;
        lex->pos++;
        lex->col++;
        if (lex->pos < lex->len &&
            (lex->src[lex->pos] == '+' || lex->src[lex->pos] == '-')) {
            lex->pos++;
            lex->col++;
        }
        if (lex->pos >= lex->len ||
            !nc_gql_is_digit((unsigned char)lex->src[lex->pos])) {
            return nc_gql_lexer_err(lex, start_pos, start_line, start_col,
                                        "missing exponent digits");
        }
        while (lex->pos < lex->len &&
               nc_gql_is_digit((unsigned char)lex->src[lex->pos])) {
            lex->pos++;
            lex->col++;
        }
    }
    if (lex->pos < lex->len &&
        (nc_gql_is_name_start((unsigned char)lex->src[lex->pos]) ||
         lex->src[lex->pos] == '.')) {
        return nc_gql_lexer_err(lex, lex->pos, lex->line, lex->col,
                                    "invalid character after number");
    }

    tok.kind = is_float ? NC_GQL_TOK_FLOAT : NC_GQL_TOK_INT;
    tok.start = lex->src + start_pos;
    tok.len = lex->pos - start_pos;
    tok.offset = start_pos;
    tok.line = start_line;
    tok.col = start_col;
    return tok;
}

static inline nc_gql_token nc_gql_lexer_next(nc_gql_lexer *lex) {
    nc_gql_token tok;
    unsigned char c;
    size_t start_pos, start_line, start_col;

    nc_gql_lexer_skip_ignored(lex);
    start_pos = lex->pos;
    start_line = lex->line;
    start_col = lex->col;

    if (lex->pos >= lex->len) {
        tok.kind = NC_GQL_TOK_EOF;
        tok.start = lex->src + lex->pos;
        tok.len = 0U;
        tok.offset = start_pos;
        tok.line = start_line;
        tok.col = start_col;
        return tok;
    }

    c = (unsigned char)lex->src[lex->pos];
    switch (c) {
    case '{':
        tok.kind = NC_GQL_TOK_LBRACE;
        lex->pos++;
        lex->col++;
        goto single;
    case '}':
        tok.kind = NC_GQL_TOK_RBRACE;
        lex->pos++;
        lex->col++;
        goto single;
    case '(':
        tok.kind = NC_GQL_TOK_LPAREN;
        lex->pos++;
        lex->col++;
        goto single;
    case ')':
        tok.kind = NC_GQL_TOK_RPAREN;
        lex->pos++;
        lex->col++;
        goto single;
    case '[':
        tok.kind = NC_GQL_TOK_LBRACKET;
        lex->pos++;
        lex->col++;
        goto single;
    case ']':
        tok.kind = NC_GQL_TOK_RBRACKET;
        lex->pos++;
        lex->col++;
        goto single;
    case ':':
        tok.kind = NC_GQL_TOK_COLON;
        lex->pos++;
        lex->col++;
        goto single;
    case '=':
        tok.kind = NC_GQL_TOK_EQUALS;
        lex->pos++;
        lex->col++;
        goto single;
    case '@':
        tok.kind = NC_GQL_TOK_AT;
        lex->pos++;
        lex->col++;
        goto single;
    case '!':
        tok.kind = NC_GQL_TOK_BANG;
        lex->pos++;
        lex->col++;
        goto single;
    case '$':
        tok.kind = NC_GQL_TOK_DOLLAR;
        lex->pos++;
        lex->col++;
        goto single;
    case '.':
        if (lex->pos + 2U < lex->len && lex->src[lex->pos + 1U] == '.' &&
            lex->src[lex->pos + 2U] == '.') {
            tok.kind = NC_GQL_TOK_SPREAD;
            lex->pos += 3U;
            lex->col += 3U;
            goto single;
        }
        return nc_gql_lexer_err(lex, start_pos, start_line, start_col,
                                    "unexpected '.' (expected '...')");
    case '"':
        return nc_gql_lexer_scan_string(lex, start_pos, start_line,
                                            start_col);
    default:
        break;
    }

    if (c == '-' || nc_gql_is_digit(c)) {
        return nc_gql_lexer_scan_number(lex, start_pos, start_line,
                                            start_col);
    }

    if (nc_gql_is_name_start(c)) {
        while (lex->pos < lex->len &&
               nc_gql_is_name_continue((unsigned char)lex->src[lex->pos])) {
            lex->pos++;
            lex->col++;
        }
        tok.start = lex->src + start_pos;
        tok.len = lex->pos - start_pos;
        tok.offset = start_pos;
        tok.line = start_line;
        tok.col = start_col;
        if (tok.len == 4U && memcmp(tok.start, "true", 4U) == 0) {
            tok.kind = NC_GQL_TOK_TRUE;
        } else if (tok.len == 5U && memcmp(tok.start, "false", 5U) == 0) {
            tok.kind = NC_GQL_TOK_FALSE;
        } else if (tok.len == 4U && memcmp(tok.start, "null", 4U) == 0) {
            tok.kind = NC_GQL_TOK_NULL;
        } else {
            tok.kind = NC_GQL_TOK_NAME;
        }
        return tok;
    }

    return nc_gql_lexer_err(lex, start_pos, start_line, start_col,
                                "unexpected character");

single:
    tok.start = lex->src + start_pos;
    tok.len = lex->pos - start_pos;
    tok.offset = start_pos;
    tok.line = start_line;
    tok.col = start_col;
    return tok;
}

/* === Internal Fragment / Operation Graph === */
typedef struct {
    char name[NC_GQL_MAX_NAME_LEN];
    size_t rel_depth; /* relative depth of the spread within enclosing node */
    size_t line;
    size_t col;
    size_t offset;
} nc_gql_spread_ref;

typedef struct {
    char name[NC_GQL_MAX_NAME_LEN];
    size_t def_line;
    size_t def_col;
    size_t def_offset;
    size_t local_max_depth;
    size_t local_fields;
    size_t local_aliases;
    size_t local_complexity;
    bool has_introspection;
    size_t intro_line;
    size_t intro_col;
    size_t intro_offset;
    size_t spread_start;
    size_t spread_count;
    /* Resolution memoization (0=unvisited, 1=visiting, 2=done) */
    uint8_t state;
    size_t resolved_depth;
    size_t resolved_fields;
    size_t resolved_aliases;
    size_t resolved_complexity;
} nc_gql_node_info;

typedef struct {
    nc_gql_lexer lex;
    nc_gql_token cur;
    const nc_gql_policy *policy;
    nc_gql_error *err;
    nc_gql_stats *stats;
    size_t token_count;
    bool failed;
    nc_gql_spread_ref spreads[NC_GQL_MAX_TOTAL_SPREADS];
    size_t spread_count;
    nc_gql_node_info frags[NC_GQL_MAX_FRAGMENTS];
    size_t frag_count;
    nc_gql_node_info ops[NC_GQL_MAX_OPERATIONS];
    size_t op_count;
} nc_gql_parser;

static inline bool nc_gql_copy_name(char dst[NC_GQL_MAX_NAME_LEN],
                                        const nc_gql_token *tok) {
    if (tok->len >= NC_GQL_MAX_NAME_LEN) {
        return false;
    }
    memcpy(dst, tok->start, tok->len);
    dst[tok->len] = '\0';
    return true;
}

static inline void nc_gql_fail(nc_gql_parser *p, int code,
                                   const nc_gql_token *tok,
                                   const char *msg) {
    if (p->failed) {
        return;
    }
    p->failed = true;
    nc_gql_set_error(p->err, code, tok->line, tok->col, tok->offset, msg);
}

static inline void nc_gql_advance(nc_gql_parser *p) {
    if (p->failed) {
        return;
    }
    if (p->policy->max_tokens > 0U &&
        p->token_count >= p->policy->max_tokens) {
        nc_gql_fail(p, NC_GQL_ERR_LIMIT_EXCEEDED, &p->cur,
                        "token limit exceeded");
        return;
    }
    p->cur = nc_gql_lexer_next(&p->lex);
    p->token_count++;
    if (p->cur.kind == NC_GQL_TOK_ERROR) {
        p->failed = true;
    }
}

static inline bool nc_gql_expect(nc_gql_parser *p,
                                     nc_gql_token_kind kind,
                                     const char *msg) {
    if (p->failed) {
        return false;
    }
    if (p->cur.kind != kind) {
        nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur, msg);
        return false;
    }
    nc_gql_advance(p);
    return !p->failed;
}

static inline bool nc_gql_parse_value(nc_gql_parser *p,
                                          bool allow_vars, size_t val_depth);

static inline bool nc_gql_parse_arguments(nc_gql_parser *p,
                                              bool allow_vars,
                                              size_t val_depth) {
    size_t count = 0U;
    if (p->cur.kind != NC_GQL_TOK_LPAREN) {
        return true;
    }
    nc_gql_advance(p);
    while (!p->failed && p->cur.kind != NC_GQL_TOK_RPAREN &&
           p->cur.kind != NC_GQL_TOK_EOF) {
        if (!nc_gql_tok_is_name(&p->cur)) {
            nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                            "expected argument name");
            return false;
        }
        nc_gql_advance(p);
        if (!nc_gql_expect(p, NC_GQL_TOK_COLON,
                               "expected ':' after argument name")) {
            return false;
        }
        if (!nc_gql_parse_value(p, allow_vars, val_depth + 1U)) {
            return false;
        }
        count++;
    }
    if (p->failed) {
        return false;
    }
    if (count == 0U) {
        nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                        "empty argument list");
        return false;
    }
    return nc_gql_expect(p, NC_GQL_TOK_RPAREN,
                             "expected ')' closing arguments");
}

static inline bool nc_gql_parse_value(nc_gql_parser *p,
                                          bool allow_vars, size_t val_depth) {
    if (p->failed) {
        return false;
    }
    if (p->policy->max_value_depth > 0U &&
        val_depth > p->policy->max_value_depth) {
        nc_gql_fail(p, NC_GQL_ERR_MAX_DEPTH, &p->cur,
                        "value nesting depth limit exceeded");
        return false;
    }
    switch (p->cur.kind) {
    case NC_GQL_TOK_DOLLAR:
        if (!allow_vars) {
            nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                            "variable not allowed in constant value");
            return false;
        }
        nc_gql_advance(p);
        if (!nc_gql_tok_is_name(&p->cur)) {
            nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                            "expected variable name after '$'");
            return false;
        }
        p->stats->has_variables = true;
        nc_gql_advance(p);
        return !p->failed;

    case NC_GQL_TOK_INT:
    case NC_GQL_TOK_FLOAT:
    case NC_GQL_TOK_STRING:
    case NC_GQL_TOK_TRUE:
    case NC_GQL_TOK_FALSE:
    case NC_GQL_TOK_NULL:
    case NC_GQL_TOK_NAME: /* Enum value */
        nc_gql_advance(p);
        return !p->failed;

    case NC_GQL_TOK_LBRACKET:
        nc_gql_advance(p);
        while (!p->failed && p->cur.kind != NC_GQL_TOK_RBRACKET &&
               p->cur.kind != NC_GQL_TOK_EOF) {
            if (!nc_gql_parse_value(p, allow_vars, val_depth + 1U)) {
                return false;
            }
        }
        return nc_gql_expect(p, NC_GQL_TOK_RBRACKET,
                                 "expected ']' closing list value");

    case NC_GQL_TOK_LBRACE:
        nc_gql_advance(p);
        while (!p->failed && p->cur.kind != NC_GQL_TOK_RBRACE &&
               p->cur.kind != NC_GQL_TOK_EOF) {
            if (!nc_gql_tok_is_name(&p->cur)) {
                nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                                "expected input object field name");
                return false;
            }
            nc_gql_advance(p);
            if (!nc_gql_expect(p, NC_GQL_TOK_COLON,
                                   "expected ':' after input object field")) {
                return false;
            }
            if (!nc_gql_parse_value(p, allow_vars, val_depth + 1U)) {
                return false;
            }
        }
        return nc_gql_expect(p, NC_GQL_TOK_RBRACE,
                                 "expected '}' closing input object");

    default:
        nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur, "expected value");
        return false;
    }
}

static inline bool nc_gql_parse_directives(nc_gql_parser *p,
                                               bool allow_vars) {
    while (!p->failed && p->cur.kind == NC_GQL_TOK_AT) {
        nc_gql_advance(p);
        if (!nc_gql_tok_is_name(&p->cur)) {
            nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                            "expected directive name after '@'");
            return false;
        }
        nc_gql_advance(p);
        if (!nc_gql_parse_arguments(p, allow_vars, 0U)) {
            return false;
        }
    }
    return !p->failed;
}

static inline bool nc_gql_parse_type(nc_gql_parser *p,
                                         size_t type_depth) {
    if (p->failed) {
        return false;
    }
    if (p->policy->max_value_depth > 0U &&
        type_depth > p->policy->max_value_depth) {
        nc_gql_fail(p, NC_GQL_ERR_MAX_DEPTH, &p->cur,
                        "type nesting depth limit exceeded");
        return false;
    }
    if (p->cur.kind == NC_GQL_TOK_LBRACKET) {
        nc_gql_advance(p);
        if (!nc_gql_parse_type(p, type_depth + 1U)) {
            return false;
        }
        if (!nc_gql_expect(p, NC_GQL_TOK_RBRACKET,
                               "expected ']' closing list type")) {
            return false;
        }
    } else if (nc_gql_tok_is_name(&p->cur)) {
        nc_gql_advance(p);
    } else {
        nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                        "expected type name");
        return false;
    }
    if (!p->failed && p->cur.kind == NC_GQL_TOK_BANG) {
        nc_gql_advance(p);
    }
    return !p->failed;
}

static inline bool nc_gql_parse_var_defs(nc_gql_parser *p) {
    size_t count = 0U;
    if (p->cur.kind != NC_GQL_TOK_LPAREN) {
        return true;
    }
    nc_gql_advance(p);
    while (!p->failed && p->cur.kind != NC_GQL_TOK_RPAREN &&
           p->cur.kind != NC_GQL_TOK_EOF) {
        if (!nc_gql_expect(p, NC_GQL_TOK_DOLLAR,
                               "expected '$' starting variable definition")) {
            return false;
        }
        if (!nc_gql_tok_is_name(&p->cur)) {
            nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                            "expected variable name");
            return false;
        }
        nc_gql_advance(p);
        if (!nc_gql_expect(p, NC_GQL_TOK_COLON,
                               "expected ':' after variable name")) {
            return false;
        }
        if (!nc_gql_parse_type(p, 0U)) {
            return false;
        }
        if (!p->failed && p->cur.kind == NC_GQL_TOK_EQUALS) {
            nc_gql_advance(p);
            if (!nc_gql_parse_value(p, false, 0U)) {
                return false;
            }
        }
        if (!nc_gql_parse_directives(p, false)) {
            return false;
        }
        p->stats->has_variables = true;
        count++;
    }
    if (p->failed) {
        return false;
    }
    if (count == 0U) {
        nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                        "empty variable definition list");
        return false;
    }
    return nc_gql_expect(p, NC_GQL_TOK_RPAREN,
                             "expected ')' closing variable definitions");
}

static inline bool nc_gql_parse_selection_set(nc_gql_parser *p,
                                                  nc_gql_node_info *node,
                                                  size_t depth) {
    size_t count = 0U;
    if (p->failed) {
        return false;
    }
    if (p->policy->max_depth > 0U && depth > p->policy->max_depth) {
        nc_gql_fail(p, NC_GQL_ERR_MAX_DEPTH, &p->cur,
                        "query nesting depth exceeds max_depth");
        return false;
    }
    if (!nc_gql_expect(p, NC_GQL_TOK_LBRACE,
                           "expected '{' starting selection set")) {
        return false;
    }

    while (!p->failed && p->cur.kind != NC_GQL_TOK_RBRACE &&
           p->cur.kind != NC_GQL_TOK_EOF) {
        if (p->cur.kind == NC_GQL_TOK_SPREAD) {
            nc_gql_token spread_tok = p->cur;
            nc_gql_advance(p);
            if (p->failed) {
                return false;
            }
            if (p->cur.kind == NC_GQL_TOK_NAME &&
                nc_gql_tok_eq(&p->cur, "on")) {
                /* Inline fragment with type condition: ... on Type { ... } */
                nc_gql_advance(p);
                if (!nc_gql_tok_is_name(&p->cur)) {
                    nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                                    "expected type condition after 'on'");
                    return false;
                }
                nc_gql_advance(p);
                if (!nc_gql_parse_directives(p, true)) {
                    return false;
                }
                if (!nc_gql_parse_selection_set(p, node, depth)) {
                    return false;
                }
            } else if (p->cur.kind == NC_GQL_TOK_AT ||
                       p->cur.kind == NC_GQL_TOK_LBRACE) {
                /* Inline fragment without type condition: ... @dir { ... } */
                if (!nc_gql_parse_directives(p, true)) {
                    return false;
                }
                if (!nc_gql_parse_selection_set(p, node, depth)) {
                    return false;
                }
            } else if (nc_gql_tok_is_name(&p->cur)) {
                /* Named fragment spread: ...FragmentName [Directives] */
                nc_gql_token name_tok = p->cur;
                nc_gql_spread_ref *sp;
                if (p->spread_count >= NC_GQL_MAX_TOTAL_SPREADS) {
                    nc_gql_fail(p, NC_GQL_ERR_LIMIT_EXCEEDED,
                                    &name_tok, "fragment spread limit exceeded");
                    return false;
                }
                sp = &p->spreads[p->spread_count];
                if (!nc_gql_copy_name(sp->name, &name_tok)) {
                    nc_gql_fail(p, NC_GQL_ERR_LIMIT_EXCEEDED,
                                    &name_tok, "fragment name too long");
                    return false;
                }
                sp->rel_depth = depth;
                sp->line = spread_tok.line;
                sp->col = spread_tok.col;
                sp->offset = spread_tok.offset;
                p->spread_count++;
                node->spread_count++;

                nc_gql_advance(p);
                if (!nc_gql_parse_directives(p, true)) {
                    return false;
                }
            } else {
                nc_gql_fail(
                    p, NC_GQL_ERR_SYNTAX, &p->cur,
                    "expected fragment name, 'on', or '{' after '...'");
                return false;
            }
            count++;
        } else if (nc_gql_tok_is_name(&p->cur)) {
            /* Field: [Alias :] Name [Arguments] [Directives] [SelectionSet] */
            nc_gql_token first_tok = p->cur;
            nc_gql_token field_tok = first_tok;
            size_t field_depth = depth + 1U;
            bool is_alias = false;

            if (p->policy->max_depth > 0U &&
                field_depth > p->policy->max_depth) {
                nc_gql_fail(p, NC_GQL_ERR_MAX_DEPTH, &field_tok,
                                "query nesting depth exceeds max_depth");
                return false;
            }

            nc_gql_advance(p);
            if (!p->failed && p->cur.kind == NC_GQL_TOK_COLON) {
                is_alias = true;
                node->local_aliases =
                    nc_gql_sat_add(node->local_aliases, 1U);
                if (p->policy->max_aliases > 0U &&
                    node->local_aliases > p->policy->max_aliases) {
                    nc_gql_fail(p, NC_GQL_ERR_MAX_ALIASES, &first_tok,
                                    "alias count exceeds max_aliases");
                    return false;
                }
                nc_gql_advance(p);
                if (!nc_gql_tok_is_name(&p->cur)) {
                    nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                                    "expected field name after alias ':'");
                    return false;
                }
                field_tok = p->cur;
                nc_gql_advance(p);
            }

            if (nc_gql_tok_eq(&field_tok, "__schema") ||
                nc_gql_tok_eq(&field_tok, "__type")) {
                p->stats->has_introspection = true;
                if (!node->has_introspection) {
                    node->has_introspection = true;
                    node->intro_line = field_tok.line;
                    node->intro_col = field_tok.col;
                    node->intro_offset = field_tok.offset;
                }
                if (!p->policy->allow_introspection) {
                    nc_gql_fail(p, NC_GQL_ERR_INTROSPECTION, &field_tok,
                                    "introspection query is disabled");
                    return false;
                }
            }

            node->local_fields = nc_gql_sat_add(node->local_fields, 1U);
            if (p->policy->max_fields > 0U &&
                node->local_fields > p->policy->max_fields) {
                nc_gql_fail(p, NC_GQL_ERR_MAX_FIELDS, &field_tok,
                                "field count exceeds max_fields");
                return false;
            }

            if (field_depth > node->local_max_depth) {
                node->local_max_depth = field_depth;
            }
            /* Complexity estimator: depth-weighted field cost + alias surcharge. */
            node->local_complexity = nc_gql_sat_add(
                node->local_complexity, field_depth + (is_alias ? 1U : 0U));

            if (!nc_gql_parse_arguments(p, true, 0U)) {
                return false;
            }
            if (!nc_gql_parse_directives(p, true)) {
                return false;
            }
            if (!p->failed && p->cur.kind == NC_GQL_TOK_LBRACE) {
                if (!nc_gql_parse_selection_set(p, node, field_depth)) {
                    return false;
                }
            }
            count++;
        } else {
            nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                            "expected field name or '...' in selection set");
            return false;
        }
    }

    if (p->failed) {
        return false;
    }
    if (count == 0U) {
        nc_gql_fail(p, NC_GQL_ERR_SYNTAX, &p->cur,
                        "empty selection set");
        return false;
    }
    return nc_gql_expect(p, NC_GQL_TOK_RBRACE,
                             "expected '}' closing selection set");
}

static inline int nc_gql_find_fragment(const nc_gql_parser *p,
                                           const char *name) {
    size_t i;
    for (i = 0U; i < p->frag_count; i++) {
        if (strcmp(p->frags[i].name, name) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static inline bool nc_gql_resolve_fragment(nc_gql_parser *p,
                                               size_t frag_idx) {
    nc_gql_node_info *f = &p->frags[frag_idx];
    size_t i;
    size_t max_d;
    size_t total_f;
    size_t total_a;
    size_t total_c;

    if (f->state == 2U) {
        return true;
    }
    if (f->state == 1U) {
        nc_gql_set_error(p->err, NC_GQL_ERR_FRAGMENT_CYCLE, f->def_line,
                             f->def_col, f->def_offset,
                             "cyclic fragment spread detected");
        p->failed = true;
        return false;
    }

    f->state = 1U;
    max_d = f->local_max_depth;
    total_f = f->local_fields;
    total_a = f->local_aliases;
    total_c = f->local_complexity;

    for (i = 0U; i < f->spread_count; i++) {
        const nc_gql_spread_ref *sp = &p->spreads[f->spread_start + i];
        int target_idx = nc_gql_find_fragment(p, sp->name);
        nc_gql_node_info *t;
        size_t spread_depth;

        if (target_idx < 0) {
            nc_gql_set_error(p->err, NC_GQL_ERR_UNKNOWN_FRAGMENT,
                                 sp->line, sp->col, sp->offset,
                                 "spread references undefined fragment");
            p->failed = true;
            return false;
        }
        t = &p->frags[(size_t)target_idx];
        if (t->state == 1U) {
            nc_gql_set_error(p->err, NC_GQL_ERR_FRAGMENT_CYCLE,
                                 sp->line, sp->col, sp->offset,
                                 "cyclic fragment spread detected");
            p->failed = true;
            return false;
        }
        if (!nc_gql_resolve_fragment(p, (size_t)target_idx)) {
            return false;
        }
        spread_depth = nc_gql_sat_add(sp->rel_depth, t->resolved_depth);
        if (spread_depth > max_d) {
            max_d = spread_depth;
        }
        if (p->policy->max_depth > 0U && max_d > p->policy->max_depth) {
            nc_gql_set_error(p->err, NC_GQL_ERR_MAX_DEPTH, sp->line,
                                 sp->col, sp->offset,
                                 "expanded fragment depth exceeds max_depth");
            p->failed = true;
            return false;
        }
        total_f = nc_gql_sat_add(total_f, t->resolved_fields);
        total_a = nc_gql_sat_add(total_a, t->resolved_aliases);
        total_c = nc_gql_sat_add(
            total_c, nc_gql_sat_add(t->resolved_complexity,
                                        sp->rel_depth * t->resolved_fields));
    }

    f->resolved_depth = max_d;
    f->resolved_fields = total_f;
    f->resolved_aliases = total_a;
    f->resolved_complexity = total_c;
    f->state = 2U;
    return true;
}

static inline bool nc_gql_validate_graph(nc_gql_parser *p) {
    size_t i, j;
    size_t total_fields = 0U;
    size_t total_aliases = 0U;
    size_t total_complexity = 0U;
    size_t global_max_depth = 0U;

    /* Resolve all named fragments first to catch unused cycles too. */
    for (i = 0U; i < p->frag_count; i++) {
        if (!nc_gql_resolve_fragment(p, i)) {
            return false;
        }
    }

    for (i = 0U; i < p->op_count; i++) {
        const nc_gql_node_info *op = &p->ops[i];
        size_t op_depth = op->local_max_depth;
        size_t op_fields = op->local_fields;
        size_t op_aliases = op->local_aliases;
        size_t op_complexity = op->local_complexity;

        for (j = 0U; j < op->spread_count; j++) {
            const nc_gql_spread_ref *sp = &p->spreads[op->spread_start + j];
            int target_idx = nc_gql_find_fragment(p, sp->name);
            const nc_gql_node_info *t;
            size_t spread_depth;

            if (target_idx < 0) {
                nc_gql_set_error(p->err, NC_GQL_ERR_UNKNOWN_FRAGMENT,
                                     sp->line, sp->col, sp->offset,
                                     "spread references undefined fragment");
                p->failed = true;
                return false;
            }
            t = &p->frags[(size_t)target_idx];
            spread_depth = nc_gql_sat_add(sp->rel_depth, t->resolved_depth);
            if (spread_depth > op_depth) {
                op_depth = spread_depth;
            }
            if (p->policy->max_depth > 0U && op_depth > p->policy->max_depth) {
                nc_gql_set_error(
                    p->err, NC_GQL_ERR_MAX_DEPTH, sp->line, sp->col,
                    sp->offset, "expanded query depth exceeds max_depth");
                p->failed = true;
                return false;
            }
            op_fields = nc_gql_sat_add(op_fields, t->resolved_fields);
            op_aliases = nc_gql_sat_add(op_aliases, t->resolved_aliases);
            op_complexity = nc_gql_sat_add(
                op_complexity,
                nc_gql_sat_add(t->resolved_complexity,
                                   sp->rel_depth * t->resolved_fields));
        }

        if (op_depth > global_max_depth) {
            global_max_depth = op_depth;
        }
        total_fields = nc_gql_sat_add(total_fields, op_fields);
        total_aliases = nc_gql_sat_add(total_aliases, op_aliases);
        total_complexity = nc_gql_sat_add(total_complexity, op_complexity);

        if (p->policy->max_aliases > 0U &&
            total_aliases > p->policy->max_aliases) {
            nc_gql_set_error(p->err, NC_GQL_ERR_MAX_ALIASES,
                                 op->def_line, op->def_col, op->def_offset,
                                 "total alias count exceeds max_aliases");
            p->failed = true;
            return false;
        }
        if (p->policy->max_fields > 0U &&
            total_fields > p->policy->max_fields) {
            nc_gql_set_error(p->err, NC_GQL_ERR_MAX_FIELDS,
                                 op->def_line, op->def_col, op->def_offset,
                                 "total field count exceeds max_fields");
            p->failed = true;
            return false;
        }
        if (p->policy->max_complexity > 0U &&
            total_complexity > p->policy->max_complexity) {
            nc_gql_set_error(p->err, NC_GQL_ERR_MAX_COMPLEXITY,
                                 op->def_line, op->def_col, op->def_offset,
                                 "query complexity exceeds max_complexity");
            p->failed = true;
            return false;
        }
    }

    p->stats->max_depth = global_max_depth;
    p->stats->field_count = total_fields;
    p->stats->alias_count = total_aliases;
    p->stats->complexity = total_complexity;
    return true;
}

/* === Public API: Parse & Validate Executable GraphQL Document === */
static inline int nc_gql_parse_and_validate(const char *src, size_t len,
                                                const nc_gql_policy *policy,
                                                nc_gql_stats *out_stats,
                                                nc_gql_error *out_err) {
    nc_gql_policy def_policy;
    nc_gql_stats local_stats;
    nc_gql_parser p;

    if (out_err) {
        memset(out_err, 0, sizeof(*out_err));
    }
    if (out_stats) {
        memset(out_stats, 0, sizeof(*out_stats));
    }
    if (!src) {
        nc_gql_set_error(out_err, NC_GQL_ERR_ARG, 1U, 1U, 0U,
                             "null GraphQL input");
        return NC_GQL_ERR_ARG;
    }

    def_policy = nc_gql_default_policy();
    memset(&local_stats, 0, sizeof(local_stats));
    memset(&p, 0, sizeof(p));

    p.policy = policy ? policy : &def_policy;
    p.err = out_err;
    p.stats = out_stats ? out_stats : &local_stats;
    nc_gql_lexer_init(&p.lex, src, len, out_err);

    nc_gql_advance(&p);
    if (p.failed) {
        return out_err ? out_err->code : NC_GQL_ERR_LEX;
    }
    if (p.cur.kind == NC_GQL_TOK_EOF) {
        nc_gql_fail(&p, NC_GQL_ERR_SYNTAX, &p.cur,
                        "empty GraphQL document");
        return out_err ? out_err->code : NC_GQL_ERR_SYNTAX;
    }

    while (!p.failed && p.cur.kind != NC_GQL_TOK_EOF) {
        if (p.cur.kind == NC_GQL_TOK_LBRACE) {
            /* Shorthand anonymous query: { ... } */
            nc_gql_node_info *op;
            if (p.op_count >= NC_GQL_MAX_OPERATIONS) {
                nc_gql_fail(&p, NC_GQL_ERR_LIMIT_EXCEEDED, &p.cur,
                                "operation limit exceeded");
                break;
            }
            op = &p.ops[p.op_count++];
            op->def_line = p.cur.line;
            op->def_col = p.cur.col;
            op->def_offset = p.cur.offset;
            op->spread_start = p.spread_count;
            p.stats->operation_count++;
            p.stats->query_count++;
            if (!nc_gql_parse_selection_set(&p, op, 0U)) {
                break;
            }
        } else if (p.cur.kind == NC_GQL_TOK_NAME &&
                   (nc_gql_tok_eq(&p.cur, "query") ||
                    nc_gql_tok_eq(&p.cur, "mutation") ||
                    nc_gql_tok_eq(&p.cur, "subscription"))) {
            nc_gql_token kw = p.cur;
            nc_gql_node_info *op;
            if (p.op_count >= NC_GQL_MAX_OPERATIONS) {
                nc_gql_fail(&p, NC_GQL_ERR_LIMIT_EXCEEDED, &kw,
                                "operation limit exceeded");
                break;
            }
            op = &p.ops[p.op_count++];
            op->def_line = kw.line;
            op->def_col = kw.col;
            op->def_offset = kw.offset;
            op->spread_start = p.spread_count;
            p.stats->operation_count++;
            if (nc_gql_tok_eq(&kw, "query")) {
                p.stats->query_count++;
            } else if (nc_gql_tok_eq(&kw, "mutation")) {
                p.stats->mutation_count++;
            } else {
                p.stats->subscription_count++;
            }
            nc_gql_advance(&p);
            if (!p.failed && nc_gql_tok_is_name(&p.cur)) {
                if (!nc_gql_copy_name(op->name, &p.cur)) {
                    nc_gql_fail(&p, NC_GQL_ERR_LIMIT_EXCEEDED, &p.cur,
                                    "operation name too long");
                    break;
                }
                nc_gql_advance(&p);
            }
            if (!nc_gql_parse_var_defs(&p)) {
                break;
            }
            if (!nc_gql_parse_directives(&p, false)) {
                break;
            }
            if (!nc_gql_parse_selection_set(&p, op, 0U)) {
                break;
            }
        } else if (p.cur.kind == NC_GQL_TOK_NAME &&
                   nc_gql_tok_eq(&p.cur, "fragment")) {
            nc_gql_token kw = p.cur;
            nc_gql_node_info *frag;
            char fname[NC_GQL_MAX_NAME_LEN];

            if (p.frag_count >= NC_GQL_MAX_FRAGMENTS) {
                nc_gql_fail(&p, NC_GQL_ERR_LIMIT_EXCEEDED, &kw,
                                "fragment definition limit exceeded");
                break;
            }
            nc_gql_advance(&p);
            if (!nc_gql_tok_is_name(&p.cur) ||
                nc_gql_tok_eq(&p.cur, "on")) {
                nc_gql_fail(&p, NC_GQL_ERR_SYNTAX, &p.cur,
                                "expected valid fragment name");
                break;
            }
            if (!nc_gql_copy_name(fname, &p.cur)) {
                nc_gql_fail(&p, NC_GQL_ERR_LIMIT_EXCEEDED, &p.cur,
                                "fragment name too long");
                break;
            }
            if (nc_gql_find_fragment(&p, fname) >= 0) {
                nc_gql_fail(&p, NC_GQL_ERR_DUPLICATE_FRAGMENT, &p.cur,
                                "duplicate fragment definition");
                break;
            }
            frag = &p.frags[p.frag_count++];
            memcpy(frag->name, fname, strlen(fname) + 1U);
            frag->def_line = kw.line;
            frag->def_col = kw.col;
            frag->def_offset = kw.offset;
            frag->spread_start = p.spread_count;
            p.stats->fragment_count++;

            nc_gql_advance(&p);
            if (!(p.cur.kind == NC_GQL_TOK_NAME &&
                  nc_gql_tok_eq(&p.cur, "on"))) {
                nc_gql_fail(&p, NC_GQL_ERR_SYNTAX, &p.cur,
                                "expected 'on' in fragment definition");
                break;
            }
            nc_gql_advance(&p);
            if (!nc_gql_tok_is_name(&p.cur)) {
                nc_gql_fail(&p, NC_GQL_ERR_SYNTAX, &p.cur,
                                "expected type condition after 'on'");
                break;
            }
            nc_gql_advance(&p);
            if (!nc_gql_parse_directives(&p, false)) {
                break;
            }
            if (!nc_gql_parse_selection_set(&p, frag, 0U)) {
                break;
            }
        } else {
            nc_gql_fail(
                &p, NC_GQL_ERR_SYNTAX, &p.cur,
                "expected 'query', 'mutation', 'subscription', 'fragment', or '{'");
            break;
        }
    }

    if (!p.failed && p.stats->operation_count == 0U) {
        nc_gql_fail(&p, NC_GQL_ERR_SYNTAX, &p.cur,
                        "document contains no executable operations");
    }

    if (!p.failed) {
        nc_gql_validate_graph(&p);
    }

    if (p.failed) {
        return (out_err && out_err->code != NC_GQL_OK)
                   ? out_err->code
                   : NC_GQL_ERR_SYNTAX;
    }
    return NC_GQL_OK;
}

static inline int nc_gql_validate_cstr(const char *src,
                                           const nc_gql_policy *policy,
                                           nc_gql_stats *out_stats,
                                           nc_gql_error *out_err) {
    if (!src) {
        nc_gql_set_error(out_err, NC_GQL_ERR_ARG, 1U, 1U, 0U,
                             "null GraphQL input");
        return NC_GQL_ERR_ARG;
    }
    return nc_gql_parse_and_validate(src, strlen(src), policy, out_stats,
                                         out_err);
}

#ifdef __cplusplus
}
#endif

#endif /* NC_GRAPHQL_H */
