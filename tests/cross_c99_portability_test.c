#include "nc_cross_compat.h"
#include "nc_rt.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL: %s (line %d)\n", (msg), __LINE__); \
        g_failures++; \
    } \
} while (0)

static void test_detection_macros(void) {
    CHECK(NC_OS_LINUX == 0 || NC_OS_LINUX == 1, "NC_OS_LINUX boolean");
    CHECK(NC_OS_MACOS == 0 || NC_OS_MACOS == 1, "NC_OS_MACOS boolean");
    CHECK(NC_OS_WINDOWS == 0 || NC_OS_WINDOWS == 1, "NC_OS_WINDOWS boolean");
    CHECK(NC_OS_WASM == 0 || NC_OS_WASM == 1, "NC_OS_WASM boolean");
    CHECK((NC_OS_LINUX + NC_OS_MACOS + NC_OS_WINDOWS + NC_OS_WASM) <= 1,
          "at most one primary OS active");
    CHECK(NC_ARCH_X86_64 == 0 || NC_ARCH_X86_64 == 1, "NC_ARCH_X86_64 boolean");
    CHECK(NC_ARCH_ARM64 == 0 || NC_ARCH_ARM64 == 1, "NC_ARCH_ARM64 boolean");
    CHECK(NC_LIBC_MUSL == 0 || NC_LIBC_MUSL == 1, "NC_LIBC_MUSL boolean");
    CHECK(NC_LIBC_GLIBC == 0 || NC_LIBC_GLIBC == 1, "NC_LIBC_GLIBC boolean");
    CHECK(!(NC_LIBC_MUSL && NC_LIBC_GLIBC), "musl and glibc mutually exclusive");
    CHECK(NC_TARGET_SUMMARY != NULL && strlen(NC_TARGET_SUMMARY) > 0,
          "NC_TARGET_SUMMARY non-empty");
    CHECK(nc_cross_is_little_endian() == NC_ENDIAN_LITTLE ||
          (NC_ENDIAN_LITTLE == 0 && NC_ENDIAN_BIG == 0),
          "endianness macro matches runtime check");
}

static void test_time_sleep_cpu_path(void) {
    int64_t t0 = nc_cross_monotonic_ns();
    nc_cross_sleep_ms(10U);
    int64_t t1 = nc_cross_monotonic_ns();

    CHECK(t0 > 0, "monotonic_ns t0 > 0");
    CHECK(t1 >= t0, "monotonic_ns is non-decreasing");
    CHECK((t1 - t0) >= INT64_C(5000000), "sleep_ms(10) elapsed >= 5ms");

    int cpus = nc_cross_cpu_count();
    CHECK(cpus >= 1, "cpu_count >= 1");

    char sep = nc_cross_path_sep();
    CHECK(sep == '/' || sep == '\\', "path_sep is valid separator");
    CHECK(nc_cross_is_path_sep(sep) == 1, "is_path_sep matches path_sep");
    CHECK(nc_cross_is_path_sep('a') == 0, "is_path_sep rejects 'a'");
}

static void test_unaligned_endian_codecs(void) {
    unsigned char raw[32];
    size_t off;
    memset(raw, 0xAA, sizeof(raw));

    /* Test at odd/unaligned offsets to catch strict-aliasing or alignment bugs */
    for (off = 0; off < 4; off++) {
        uint16_t v16 = UINT16_C(0xBEEF);
        uint32_t v32 = UINT32_C(0x01020304);
        uint64_t v64 = UINT64_C(0x0102030405060708);

        nc_cross_le16_write(raw + off, v16);
        CHECK(raw[off] == 0xEFU && raw[off + 1] == 0xBEU, "le16 wire bytes");
        CHECK(nc_cross_le16(raw + off) == v16, "le16 roundtrip");

        nc_cross_be16_write(raw + off, v16);
        CHECK(raw[off] == 0xBEU && raw[off + 1] == 0xEFU, "be16 wire bytes");
        CHECK(nc_cross_be16_read(raw + off) == v16, "be16 roundtrip");

        nc_cross_le32_write(raw + off, v32);
        CHECK(raw[off] == 0x04U && raw[off + 3] == 0x01U, "le32 wire bytes");
        CHECK(nc_cross_le32(raw + off) == v32, "le32 roundtrip");

        nc_cross_be32_write(raw + off, v32);
        CHECK(raw[off] == 0x01U && raw[off + 3] == 0x04U, "be32 wire bytes");
        CHECK(nc_cross_be32(raw + off) == v32, "be32 roundtrip");

        nc_cross_le64_write(raw + off, v64);
        CHECK(raw[off] == 0x08U && raw[off + 7] == 0x01U, "le64 wire bytes");
        CHECK(nc_cross_le64(raw + off) == v64, "le64 roundtrip");

        nc_cross_be64_write(raw + off, v64);
        CHECK(raw[off] == 0x01U && raw[off + 7] == 0x08U, "be64 wire bytes");
        CHECK(nc_cross_be64(raw + off) == v64, "be64 roundtrip");
    }
}

static void test_signed_char_and_format(void) {
    char buf[64];
    unsigned int byte_val;

    /* Verify invariant behavior for all 256 byte values regardless of -fsigned-char / -funsigned-char */
    for (byte_val = 0U; byte_val < 256U; byte_val++) {
        char c = (char)(unsigned char)byte_val;
        CHECK(nc_cross_signed_char_safe_u8(c) == (unsigned char)byte_val, "safe_u8 exact");
        CHECK(nc_cross_signed_char_safe_is_ascii(c) == (byte_val <= 0x7FU ? 1 : 0), "safe_is_ascii exact");
        if (byte_val >= 0x80U) {
            CHECK(nc_cross_signed_char_safe_isspace(c) == 0, "high-bit not isspace");
            CHECK(nc_cross_signed_char_safe_isdigit(c) == 0, "high-bit not isdigit");
            CHECK(nc_cross_signed_char_safe_isalpha(c) == 0, "high-bit not isalpha");
            CHECK(nc_cross_signed_char_safe_tolower(c) == (unsigned char)byte_val, "high-bit tolower identity");
            CHECK(nc_cross_signed_char_safe_toupper(c) == (unsigned char)byte_val, "high-bit toupper identity");
            CHECK(nc_cross_signed_char_safe_to_i8(c) == (int8_t)(byte_val - 256U), "safe_to_i8 negative");
        }
    }

    CHECK(nc_cross_signed_char_safe_isspace(' ') == 1, "space isspace");
    CHECK(nc_cross_signed_char_safe_isdigit('7') == 1, "7 isdigit");
    CHECK(nc_cross_signed_char_safe_isalpha('Z') == 1, "Z isalpha");
    CHECK(nc_cross_signed_char_safe_tolower('A') == 'a', "A->a");
    CHECK(nc_cross_signed_char_safe_toupper('z') == 'Z', "z->Z");
    CHECK(nc_cross_signed_char_safe_ieq_n("Content-Type", "content-type", 12U) == 1, "ieq_n match");
    CHECK(nc_cross_signed_char_safe_ieq_n("Content-Type", "content-length", 12U) == 0, "ieq_n mismatch");

    CHECK(nc_cross_fmt_i64(buf, sizeof(buf), INT64_MIN) > 0, "fmt INT64_MIN rc");
    CHECK(strcmp(buf, "-9223372036854775808") == 0, "fmt INT64_MIN exact");
    CHECK(nc_cross_fmt_i64(buf, sizeof(buf), INT64_MAX) > 0, "fmt INT64_MAX rc");
    CHECK(strcmp(buf, "9223372036854775807") == 0, "fmt INT64_MAX exact");
    CHECK(nc_cross_fmt_u64(buf, sizeof(buf), UINT64_MAX) > 0, "fmt UINT64_MAX rc");
    CHECK(strcmp(buf, "18446744073709551615") == 0, "fmt UINT64_MAX exact");
    CHECK(snprintf(buf, sizeof(buf), "sz=%" NC_PRIsz, (size_t)42U) > 0 && strcmp(buf, "sz=42") == 0,
          "NC_PRIsz exact");
}

static void test_nc_rt_interop(void) {
    int64_t r = nc_i64_add(INT64_C(1000000000000), INT64_C(234567890123));
    CHECK(r == INT64_C(1234567890123), "nc_rt nc_i64_add interop");
    CHECK(nc_mono_now_ns() > 0, "nc_rt nc_mono_now_ns > 0");
    CHECK(nc_mono_ms() > 0, "nc_rt nc_mono_ms > 0");
}

int main(void) {
    test_detection_macros();
    test_time_sleep_cpu_path();
    test_unaligned_endian_codecs();
    test_signed_char_and_format();
    test_nc_rt_interop();

    if (g_failures != 0) {
        fprintf(stderr, "CROSS C99 PORTABILITY TEST FAILED (%d failures)\n", g_failures);
        return 1;
    }

    printf("PASS target=%s char_unsigned=%d endian_little=%d lp64=%d llp64=%d cpus=%d\n",
           NC_TARGET_SUMMARY,
           NC_CHAR_IS_UNSIGNED,
           NC_ENDIAN_LITTLE,
           NC_LP64,
           NC_LLP64,
           nc_cross_cpu_count());
    return 0;
}
