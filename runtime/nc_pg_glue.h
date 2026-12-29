/*
 * Converts between the PostgreSQL driver and Nomancry values. The compiler pastes
 * this into the generated C after the PgParam, PgRow and PgRows types and the
 * res/vec/opt types that use them are defined. It does not compile on its own.
 */

static inline nc_str nc_pg_own(const char* s) {
    char* copy = nc_pgd_dup(s, strlen(s));
    if (!copy) nc_oom();
    return nc_str_own(copy);
}

static inline nc_res_i64_str nc_pg_res_handle(int64_t h, const char* err) {
    return h ? nc_res_i64_str_ok(h) : nc_res_i64_str_err(nc_pg_own(err));
}

static inline nc_res_i64_str nc_stdlib_pg_pool(nc_str host, int64_t port, nc_str user,
                                                       nc_str db, nc_secret_str password,
                                                       nc_str options) {
    char err[NC_PGD_ERR_CAP] = "";
    int64_t h = nc_pgd_pool_open(host, port, user, db, password.value, options, err);
    return nc_pg_res_handle(h, err);
}

static inline bool nc_stdlib_pg_pool_close(int64_t pool) {
    return nc_pgd_pool_close(pool);
}

static inline nc_res_i64_str nc_stdlib_pg_acquire(int64_t pool) {
    char err[NC_PGD_ERR_CAP] = "";
    int64_t h = nc_pgd_acquire(pool, err);
    return nc_pg_res_handle(h, err);
}

static inline bool nc_stdlib_pg_release(int64_t conn) {
    return nc_pgd_release(conn);
}

static inline nc_res_bool_str nc_pg_tx(int64_t conn, int op, const char* sql) {
    char err[NC_PGD_ERR_CAP] = "";
    nc_pgd_result r;
    bool ok = nc_pgd_exec(conn, op, sql, 0, NULL, &r, err);
    nc_pgd_result_free(&r);
    return ok ? nc_res_bool_str_ok(true) : nc_res_bool_str_err(nc_pg_own(err));
}

static inline nc_res_bool_str nc_stdlib_pg_begin(int64_t conn) {
    return nc_pg_tx(conn, NC_PGD_BEGIN, "BEGIN");
}

static inline nc_res_bool_str nc_stdlib_pg_commit(int64_t conn) {
    return nc_pg_tx(conn, NC_PGD_COMMIT, "COMMIT");
}

static inline nc_res_bool_str nc_stdlib_pg_rollback(int64_t conn) {
    return nc_pg_tx(conn, NC_PGD_ROLLBACK, "ROLLBACK");
}

/* The driver's strings move into the reference counted values. */
static inline nc_struct_PgRows nc_pg_take_rows(nc_pgd_result* r) {
    nc_struct_PgRows out;
    size_t i, j;
    out.columns = nc_vec_str_new();
    out.rows = nc_vec_PgRow_new();
    out.affected = r->affected;
    for (i = 0; i < r->ncols; i++) {
        nc_str name = nc_str_own(r->columns[i]);
        r->columns[i] = NULL;
        out.columns = nc_vec_str_push(out.columns, name);
        nc_str_dec(name);
    }
    for (j = 0; j < r->nrows; j++) {
        nc_struct_PgRow row;
        row.columns = nc_vec_str_inc(out.columns);
        row.values = nc_vec_opt_str_new();
        for (i = 0; i < r->ncols; i++) {
            char* cell = r->cells[j * r->ncols + i];
            if (cell) {
                nc_str value = nc_str_own(cell);
                r->cells[j * r->ncols + i] = NULL;
                row.values = nc_vec_opt_str_push(row.values, nc_opt_str_some(value));
                nc_str_dec(value);
            } else {
                row.values = nc_vec_opt_str_push(row.values, nc_opt_str_none());
            }
        }
        out.rows = nc_vec_PgRow_push(out.rows, row);
        nc_struct_PgRow_dec(row);
    }
    return out;
}

static inline nc_res_PgRows_str nc_stdlib_pg_exec(int64_t handle, nc_str sql, nc_vec_PgParam params) {
    char err[NC_PGD_ERR_CAP] = "";
    nc_pgd_result r;
    size_t n = params ? (size_t)params->len : 0u;
    size_t i;
    bool ok;
    const char** values = (const char**)calloc(n ? n : 1u, sizeof(*values));
    if (!values) nc_oom();
    for (i = 0; i < n; i++) {
        nc_struct_PgParam p = params->data[i];
        values[i] = p.is_null ? NULL : (p.value.value ? p.value.value : "");
    }
    ok = nc_pgd_exec(handle, NC_PGD_EXEC, sql ? sql : "", n, values, &r, err);
    free(values);
    if (!ok) return nc_res_PgRows_str_err(nc_pg_own(err));
    {
        nc_struct_PgRows rows = nc_pg_take_rows(&r);
        nc_pgd_result_free(&r);
        return nc_res_PgRows_str_ok(rows);
    }
}

/* Parameters are sent in text format. */

static inline nc_struct_PgParam nc_pg_param(nc_str s, bool is_null) {
    nc_struct_PgParam p;
    p.value.value = s;
    p.is_null = is_null;
    return p;
}

static inline nc_struct_PgParam nc_stdlib_pg_text(nc_str v) {
    return nc_pg_param(nc_str_inc(v), false);
}

static inline nc_struct_PgParam nc_stdlib_pg_int(int64_t v) {
    char buf[32];
    snprintf(buf, sizeof(buf), "%lld", (long long)v);
    return nc_pg_param(nc_pg_own(buf), false);
}

static inline nc_struct_PgParam nc_stdlib_pg_float(double v) {
    char buf[40];
    if (v != v) return nc_pg_param(nc_pg_own("NaN"), false);
    if (v - v != 0.0) return nc_pg_param(nc_pg_own(v > 0 ? "Infinity" : "-Infinity"), false);
    snprintf(buf, sizeof(buf), "%.17g", v);
    return nc_pg_param(nc_pg_own(buf), false);
}

static inline nc_struct_PgParam nc_stdlib_pg_bool(bool v) {
    return nc_pg_param(v ? "t" : "f", false);
}

static inline nc_struct_PgParam nc_stdlib_pg_null(void) {
    return nc_pg_param("", true);
}

/* #[derive(Row)] support. 0 found, 1 missing, 2 more than one column of that name. */
static inline int nc_pg_row_cell(nc_struct_PgRow row, const char* name, nc_opt_str* out) {
    int64_t n = row.columns ? row.columns->len : 0;
    int64_t i, found = -1;
    for (i = 0; i < n; i++) {
        if (row.columns->data[i] && strcmp(row.columns->data[i], name) == 0) {
            if (found >= 0) return 2;
            found = i;
        }
    }
    if (found < 0 || !row.values || found >= row.values->len) return 1;
    *out = row.values->data[found];
    return 0;
}

static inline bool nc_pg_parse_i64(const char* s, int64_t lo, int64_t hi, int64_t* out) {
    char* end = NULL;
    long long v;
    if (!s || !(s[0] == '-' || (s[0] >= '0' && s[0] <= '9'))) return false;
    errno = 0;
    v = strtoll(s, &end, 10);
    if (errno != 0 || end == s || *end != '\0' || v < lo || v > hi) return false;
    *out = (int64_t)v;
    return true;
}

static inline bool nc_pg_parse_u64(const char* s, uint64_t* out) {
    char* end = NULL;
    unsigned long long v;
    if (!s || s[0] < '0' || s[0] > '9') return false;
    errno = 0;
    v = strtoull(s, &end, 10);
    if (errno != 0 || *end != '\0') return false;
    *out = (uint64_t)v;
    return true;
}

static inline bool nc_pg_parse_f64(const char* s, double* out) {
    char* end = NULL;
    if (!s || !s[0] || s[0] == ' ') return false;
    *out = strtod(s, &end);
    return end != s && *end == '\0';
}

static inline bool nc_pg_parse_bool(const char* s, bool* out) {
    if (s && (strcmp(s, "t") == 0 || strcmp(s, "true") == 0)) { *out = true; return true; }
    if (s && (strcmp(s, "f") == 0 || strcmp(s, "false") == 0)) { *out = false; return true; }
    return false;
}
