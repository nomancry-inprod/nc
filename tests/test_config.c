#if !defined(_WIN32) && !defined(_POSIX_C_SOURCE) && !defined(_GNU_SOURCE)
#define _POSIX_C_SOURCE 200809L
#endif

#include "nc_rt.h"
#include "nc_config.h"

#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0;

#define CHECK(cond)                                                               \
    do {                                                                          \
        if (!(cond)) {                                                            \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);       \
            exit(1);                                                              \
        }                                                                         \
    } while (0)

#define RUN_TEST(fn)                                                              \
    do {                                                                          \
        fn();                                                                     \
        g_pass++;                                                                 \
        printf("PASS: %s\n", #fn);                                                \
    } while (0)

/* Zeroization hook state */
static int g_zeroize_calls = 0;
static int g_saw_secret_before_wipe = 0;
static int g_all_zero_after_wipe = 0;

static void test_zeroize_hook(void* ptr, size_t len) {
    const unsigned char* bytes = (const unsigned char*)ptr;
    const char* target = "super-secret-api-key-9876";
    size_t tlen = strlen(target);
    g_zeroize_calls++;
    if (len == tlen && memcmp(bytes, target, tlen) == 0) {
        g_saw_secret_before_wipe = 1;
        nc_cfg_zeroize(ptr, len);
        int all_zero = 1;
        for (size_t i = 0; i < len; i++) {
            if (bytes[i] != 0) {
                all_zero = 0;
                break;
            }
        }
        g_all_zero_after_wipe = all_zero;
    }
}

static void test_env_parsing_valid(void) {
    nc_cfg_t cfg;
    nc_cfg_error_t err;
    nc_cfg_init(&cfg);

    const char* dotenv =
        "# Leading comment\r\n"
        "\r\n"
        "PLAIN=hello world   # inline comment\r\n"
        "export EXPORTED=yes\n"
        "EMPTY=\n"
        "DQUOTE=\"line1\\nline2\\r\\n\\t\\\"quoted\\\"\\\\ # not comment\" # trailing\n"
        "SQUOTE='raw\\n#notcomment'\n"
        "SQUOTE_ESC='it\\'s\\\\ok'\n"
        "DUP=first\n"
        "DUP=second\n"
        "  INDENTED  =  trimmed  \n";

    nc_cfg_status_t st = nc_cfg_load_env_str(&cfg, dotenv, strlen(dotenv), &err);
    CHECK(st == NC_CFG_OK);

    const char* v = NULL;
    CHECK(nc_cfg_get_str(&cfg, "PLAIN", &v) == NC_CFG_OK);
    CHECK(strcmp(v, "hello world") == 0);

    CHECK(nc_cfg_get_str(&cfg, "EXPORTED", &v) == NC_CFG_OK);
    CHECK(strcmp(v, "yes") == 0);

    CHECK(nc_cfg_get_str(&cfg, "EMPTY", &v) == NC_CFG_OK);
    CHECK(strcmp(v, "") == 0);

    CHECK(nc_cfg_get_str(&cfg, "DQUOTE", &v) == NC_CFG_OK);
    CHECK(strcmp(v, "line1\nline2\r\n\t\"quoted\"\\ # not comment") == 0);

    CHECK(nc_cfg_get_str(&cfg, "SQUOTE", &v) == NC_CFG_OK);
    CHECK(strcmp(v, "raw\\n#notcomment") == 0);

    CHECK(nc_cfg_get_str(&cfg, "SQUOTE_ESC", &v) == NC_CFG_OK);
    CHECK(strcmp(v, "it's\\ok") == 0);

    CHECK(nc_cfg_get_str(&cfg, "DUP", &v) == NC_CFG_OK);
    CHECK(strcmp(v, "second") == 0);

    CHECK(nc_cfg_get_str(&cfg, "INDENTED", &v) == NC_CFG_OK);
    CHECK(strcmp(v, "trimmed") == 0);

    nc_cfg_destroy(&cfg);
}

static void test_env_parsing_errors(void) {
    nc_cfg_t cfg;
    nc_cfg_error_t err;

    /* Missing '=' on line 3 */
    nc_cfg_init(&cfg);
    const char* bad1 = "# ok\n\nNO_EQUALS\n";
    CHECK(nc_cfg_load_env_str(&cfg, bad1, strlen(bad1), &err) == NC_CFG_ERR_SYNTAX);
    CHECK(err.line == 3);
    nc_cfg_destroy(&cfg);

    /* Unterminated double quote on line 2 */
    nc_cfg_init(&cfg);
    const char* bad2 = "A=1\nB=\"unterminated\n";
    CHECK(nc_cfg_load_env_str(&cfg, bad2, strlen(bad2), &err) == NC_CFG_ERR_SYNTAX);
    CHECK(err.line == 2);
    nc_cfg_destroy(&cfg);

    /* Unexpected characters after closing quote on line 2 */
    nc_cfg_init(&cfg);
    const char* bad3 = "A=1\nB=\"ok\" garbage\n";
    CHECK(nc_cfg_load_env_str(&cfg, bad3, strlen(bad3), &err) == NC_CFG_ERR_SYNTAX);
    CHECK(err.line == 2);
    nc_cfg_destroy(&cfg);

    /* Invalid key starting with digit on line 1 */
    nc_cfg_init(&cfg);
    const char* bad4 = "1BAD=value\n";
    CHECK(nc_cfg_load_env_str(&cfg, bad4, strlen(bad4), &err) == NC_CFG_ERR_SYNTAX);
    CHECK(err.line == 1);
    nc_cfg_destroy(&cfg);

    /* Unsupported escape in double quotes on line 2 */
    nc_cfg_init(&cfg);
    const char* bad5 = "OK=1\nBAD=\"\\x41\"\n";
    CHECK(nc_cfg_load_env_str(&cfg, bad5, strlen(bad5), &err) == NC_CFG_ERR_SYNTAX);
    CHECK(err.line == 2);
    nc_cfg_destroy(&cfg);

    /* Bare export on line 1 */
    nc_cfg_init(&cfg);
    const char* bad6 = "export   \n";
    CHECK(nc_cfg_load_env_str(&cfg, bad6, strlen(bad6), &err) == NC_CFG_ERR_SYNTAX);
    CHECK(err.line == 1);
    nc_cfg_destroy(&cfg);
}

static void test_env_file_loading(void) {
    const char* path = "nc_test_config.env";
    FILE* fp = fopen(path, "wb");
    CHECK(fp != NULL);
    fputs("PORT=9090\nexport HOST=\"127.0.0.1\"\n", fp);
    fclose(fp);

    nc_cfg_t cfg;
    nc_cfg_error_t err;
    nc_cfg_init(&cfg);
    CHECK(nc_cfg_load_env_file(&cfg, path, &err) == NC_CFG_OK);

    int64_t port = 0;
    const char* host = NULL;
    CHECK(nc_cfg_get_i64(&cfg, "PORT", 1, 65535, &port) == NC_CFG_OK);
    CHECK(port == 9090);
    CHECK(nc_cfg_get_str(&cfg, "HOST", &host) == NC_CFG_OK);
    CHECK(strcmp(host, "127.0.0.1") == 0);

    CHECK(nc_cfg_load_env_file(&cfg, "does_not_exist_nc.env", &err) == NC_CFG_ERR_IO);
    remove(path);
    nc_cfg_destroy(&cfg);
}

static void test_layered_precedence(void) {
    nc_cfg_t cfg;
    nc_cfg_error_t err;
    nc_cfg_init(&cfg);

    /* defaults < .env < environment */
    CHECK(nc_cfg_set_default(&cfg, "ONLY_DEFAULT", "def") == NC_CFG_OK);
    CHECK(nc_cfg_set_default(&cfg, "IN_FILE", "def") == NC_CFG_OK);
    CHECK(nc_cfg_set_default(&cfg, "IN_ENV", "def") == NC_CFG_OK);

    const char* dotenv = "IN_FILE=from_file\nIN_ENV=from_file\n";
    CHECK(nc_cfg_load_env_str(&cfg, dotenv, strlen(dotenv), &err) == NC_CFG_OK);

#ifndef _WIN32
    CHECK(setenv("IN_ENV", "from_env", 1) == 0);
#endif
    CHECK(nc_cfg_load_env_var(&cfg, "IN_ENV") == NC_CFG_OK);

    /* Re-applying lower-precedence layers must not clobber higher ones. */
    CHECK(nc_cfg_set_default(&cfg, "IN_FILE", "late_def") == NC_CFG_OK);
    CHECK(nc_cfg_set_default(&cfg, "IN_ENV", "late_def") == NC_CFG_OK);
    CHECK(nc_cfg_load_env_str(&cfg, "IN_ENV=late_file\n", strlen("IN_ENV=late_file\n"), &err) == NC_CFG_OK);

    const char* v = NULL;
    bool found = false;

    CHECK(nc_cfg_get_str(&cfg, "ONLY_DEFAULT", &v) == NC_CFG_OK);
    CHECK(strcmp(v, "def") == 0);
    CHECK(nc_cfg_get_source(&cfg, "ONLY_DEFAULT", &found) == NC_CFG_SRC_DEFAULT && found);

    CHECK(nc_cfg_get_str(&cfg, "IN_FILE", &v) == NC_CFG_OK);
    CHECK(strcmp(v, "from_file") == 0);
    CHECK(nc_cfg_get_source(&cfg, "IN_FILE", &found) == NC_CFG_SRC_ENV_FILE && found);

#ifndef _WIN32
    CHECK(nc_cfg_get_str(&cfg, "IN_ENV", &v) == NC_CFG_OK);
    CHECK(strcmp(v, "from_env") == 0);
    CHECK(nc_cfg_get_source(&cfg, "IN_ENV", &found) == NC_CFG_SRC_ENV_VAR && found);
    unsetenv("IN_ENV");
#endif

    nc_cfg_destroy(&cfg);
}

static void test_typed_getters_and_durations(void) {
    nc_cfg_t cfg;
    nc_cfg_error_t err;
    nc_cfg_init(&cfg);

    const char* dotenv =
        "I_OK=42\n"
        "I_NEG=-100\n"
        "I_RANGE=999\n"
        "I_BAD=42abc\n"
        "I_OVF=999999999999999999999999999\n"
        "B_T1=true\n"
        "B_T2=YES\n"
        "B_T3=1\n"
        "B_F1=false\n"
        "B_F2=No\n"
        "B_F3=0\n"
        "B_BAD=maybe\n"
        "D_MS=500ms\n"
        "D_S=30s\n"
        "D_M=5m\n"
        "D_H=2h\n"
        "D_ZERO=0ms\n"
        "D_NEG=-5s\n"
        "D_BAD=10d\n"
        "D_NOUNIT=123\n"
        "D_OVF=9999999999999999h\n";

    CHECK(nc_cfg_load_env_str(&cfg, dotenv, strlen(dotenv), &err) == NC_CFG_OK);

    int64_t i = 0;
    CHECK(nc_cfg_get_i64(&cfg, "I_OK", 0, 100, &i) == NC_CFG_OK && i == 42);
    CHECK(nc_cfg_get_i64(&cfg, "I_NEG", -200, 0, &i) == NC_CFG_OK && i == -100);
    CHECK(nc_cfg_get_i64(&cfg, "I_RANGE", 0, 100, &i) == NC_CFG_ERR_RANGE);
    CHECK(nc_cfg_get_i64(&cfg, "I_BAD", 0, 100, &i) == NC_CFG_ERR_TYPE);
    CHECK(nc_cfg_get_i64(&cfg, "I_OVF", INT64_MIN, INT64_MAX, &i) == NC_CFG_ERR_RANGE);
    CHECK(nc_cfg_get_i64(&cfg, "I_MISSING", 0, 100, &i) == NC_CFG_ERR_MISSING);

    bool b = false;
    CHECK(nc_cfg_get_bool(&cfg, "B_T1", &b) == NC_CFG_OK && b == true);
    CHECK(nc_cfg_get_bool(&cfg, "B_T2", &b) == NC_CFG_OK && b == true);
    CHECK(nc_cfg_get_bool(&cfg, "B_T3", &b) == NC_CFG_OK && b == true);
    CHECK(nc_cfg_get_bool(&cfg, "B_F1", &b) == NC_CFG_OK && b == false);
    CHECK(nc_cfg_get_bool(&cfg, "B_F2", &b) == NC_CFG_OK && b == false);
    CHECK(nc_cfg_get_bool(&cfg, "B_F3", &b) == NC_CFG_OK && b == false);
    CHECK(nc_cfg_get_bool(&cfg, "B_BAD", &b) == NC_CFG_ERR_TYPE);

    int64_t ms = 0;
    CHECK(nc_cfg_get_duration_ms(&cfg, "D_MS", &ms) == NC_CFG_OK && ms == 500);
    CHECK(nc_cfg_get_duration_ms(&cfg, "D_S", &ms) == NC_CFG_OK && ms == 30000);
    CHECK(nc_cfg_get_duration_ms(&cfg, "D_M", &ms) == NC_CFG_OK && ms == 300000);
    CHECK(nc_cfg_get_duration_ms(&cfg, "D_H", &ms) == NC_CFG_OK && ms == 7200000);
    CHECK(nc_cfg_get_duration_ms(&cfg, "D_ZERO", &ms) == NC_CFG_OK && ms == 0);
    CHECK(nc_cfg_get_duration_ms(&cfg, "D_NEG", &ms) == NC_CFG_ERR_TYPE);
    CHECK(nc_cfg_get_duration_ms(&cfg, "D_BAD", &ms) == NC_CFG_ERR_TYPE);
    CHECK(nc_cfg_get_duration_ms(&cfg, "D_NOUNIT", &ms) == NC_CFG_ERR_TYPE);
    CHECK(nc_cfg_get_duration_ms(&cfg, "D_OVF", &ms) == NC_CFG_ERR_RANGE);

    nc_cfg_destroy(&cfg);
}

static void test_schema_validation_no_secret_leak(void) {
    nc_cfg_t cfg;
    nc_cfg_error_t err;
    nc_cfg_diags_t diags;
    nc_cfg_init(&cfg);
    nc_cfg_diags_init(&diags);

    const char* secret_val = "TOP_SECRET_VALUE_SHOULD_NEVER_LEAK";
    const char* dotenv =
        "APP_PORT=70000\n"
        "DEBUG=not_a_bool\n"
        "TIMEOUT=10w\n"
        "API_TOKEN=TOP_SECRET_VALUE_SHOULD_NEVER_LEAK\n"
        "SECRET_NUM=TOP_SECRET_VALUE_SHOULD_NEVER_LEAK\n";
    CHECK(nc_cfg_load_env_str(&cfg, dotenv, strlen(dotenv), &err) == NC_CFG_OK);

    const nc_cfg_schema_field_t schema[] = {
        { "APP_PORT",   NC_CFG_TYPE_I64,         true,  false, true, 1, 65535 },
        { "DEBUG",      NC_CFG_TYPE_BOOL,        true,  false, false, 0, 0 },
        { "TIMEOUT",    NC_CFG_TYPE_DURATION_MS, true,  false, false, 0, 0 },
        { "REQUIRED_X", NC_CFG_TYPE_STR,         true,  false, false, 0, 0 },
        { "OPTIONAL_Y", NC_CFG_TYPE_STR,         false, false, false, 0, 0 },
        { "API_TOKEN",  NC_CFG_TYPE_STR,         true,  true,  false, 0, 0 },
        { "SECRET_NUM", NC_CFG_TYPE_I64,         true,  true,  false, 0, 0 }
    };

    nc_cfg_status_t st = nc_cfg_validate(&cfg, schema, sizeof(schema) / sizeof(schema[0]), &diags);
    CHECK(st != NC_CFG_OK);
    CHECK(diags.count == 5); /* APP_PORT, DEBUG, TIMEOUT, REQUIRED_X, SECRET_NUM */

    for (size_t i = 0; i < diags.count; i++) {
        CHECK(strstr(diags.items[i].message, secret_val) == NULL);
    }

    char dump[1024];
    size_t written = 0;
    CHECK(nc_cfg_dump_redacted(&cfg, dump, sizeof(dump), &written) == NC_CFG_OK);
    CHECK(strstr(dump, secret_val) == NULL);
    CHECK(strstr(dump, "API_TOKEN=[REDACTED]\n") != NULL);
    CHECK(strstr(dump, "SECRET_NUM=[REDACTED]\n") != NULL);
    CHECK(strstr(dump, "APP_PORT=70000\n") != NULL);

    nc_cfg_diags_destroy(&diags);
    nc_cfg_destroy(&cfg);
}

static void test_secret_redaction_and_zeroization(void) {
    nc_cfg_t cfg;
    nc_cfg_error_t err;
    nc_cfg_init(&cfg);
    cfg.on_zeroize = test_zeroize_hook;
    g_zeroize_calls = 0;
    g_saw_secret_before_wipe = 0;
    g_all_zero_after_wipe = 0;

    CHECK(nc_cfg_mark_secret(&cfg, "API_KEY") == NC_CFG_OK);
    CHECK(nc_cfg_set_default(&cfg, "SERVICE", "nc-api") == NC_CFG_OK);
    const char* dotenv = "API_KEY=super-secret-api-key-9876\n";
    CHECK(nc_cfg_load_env_str(&cfg, dotenv, strlen(dotenv), &err) == NC_CFG_OK);

    char dump[512];
    size_t written = 0;
    CHECK(nc_cfg_dump_redacted(&cfg, dump, sizeof(dump), &written) == NC_CFG_OK);
    CHECK(strstr(dump, "SERVICE=nc-api\n") != NULL);
    CHECK(strstr(dump, "API_KEY=[REDACTED]\n") != NULL);
    CHECK(strstr(dump, "super-secret-api-key-9876") == NULL);

    nc_cfg_destroy(&cfg);
    CHECK(g_zeroize_calls >= 1);
    CHECK(g_saw_secret_before_wipe == 1);
    CHECK(g_all_zero_after_wipe == 1);
}

static void test_co_inclusion_with_nc_rt(void) {
    nc_cfg_t cfg;
    nc_cfg_init(&cfg);
    CHECK(nc_cfg_set_default(&cfg, "APP", "co-include-ok") == NC_CFG_OK);
    const char* app = NULL;
    CHECK(nc_cfg_get_str(&cfg, "APP", &app) == NC_CFG_OK);
    CHECK(nc_str_eq(app, "co-include-ok"));
    nc_cfg_destroy(&cfg);
}

int main(void) {
    RUN_TEST(test_env_parsing_valid);
    RUN_TEST(test_env_parsing_errors);
    RUN_TEST(test_env_file_loading);
    RUN_TEST(test_layered_precedence);
    RUN_TEST(test_typed_getters_and_durations);
    RUN_TEST(test_schema_validation_no_secret_leak);
    RUN_TEST(test_secret_redaction_and_zeroization);
    RUN_TEST(test_co_inclusion_with_nc_rt);
    printf("ALL %d TESTS PASSED\n", g_pass);
    return 0;
}
