/* Full RFC 7519 JWT + JWKS Key-Ring Validator for Nomancry.
 *
 * Strict ISO C99, header-only, zero external dependencies, co-includable
 * with runtime/nc_rt.h without symbol collisions (all symbols namespaced
 * with nc_jwt_* / nc_jwks_*).
 *
 * Primitives included inline:
 *   - Strict paddingless RFC 4648 section 5 base64url encoder/decoder
 *   - FIPS 180-4 SHA-256 + RFC 2104 HMAC-SHA256
 *   - FIPS 180-4 SHA-512 + RFC 8032 Ed25519 sign/verify (self-contained, or
 *     define NC_JWT_USE_NC_ED25519 to delegate to runtime/nc_ed25519.h)
 *   - Constant-time comparison & memory zeroization
 *   - Minimal strict JSON parser for JWT header & payload claims
 *   - JWKS key-ring store (HS256 symmetric + EdDSA Ed25519 public keys) with
 *     kid-indexed rotation and revocation
 */

#ifndef NC_JWT_JWKS_H
#define NC_JWT_JWKS_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#ifdef NC_JWT_USE_NC_ED25519
#include "nc_ed25519.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* ---- Error codes ---- */

typedef enum {
    NC_JWT_OK                =   0,
    NC_JWT_ERR_NULL          =  -1,
    NC_JWT_ERR_FORMAT        =  -2,
    NC_JWT_ERR_BASE64URL     =  -3,
    NC_JWT_ERR_JSON          =  -4,
    NC_JWT_ERR_ALG_NONE      =  -5,
    NC_JWT_ERR_ALG_MISSING   =  -6,
    NC_JWT_ERR_ALG_DISALLOWED=  -7,
    NC_JWT_ERR_ALG_MISMATCH  =  -8,
    NC_JWT_ERR_KEY_NOT_FOUND =  -9,
    NC_JWT_ERR_KEY_REVOKED   = -10,
    NC_JWT_ERR_KEY_INVALID   = -11,
    NC_JWT_ERR_SIG_LEN       = -12,
    NC_JWT_ERR_SIG           = -13,
    NC_JWT_ERR_EXPIRED       = -14,
    NC_JWT_ERR_NOT_BEFORE    = -15,
    NC_JWT_ERR_IAT_FUTURE    = -16,
    NC_JWT_ERR_ISS           = -17,
    NC_JWT_ERR_AUD           = -18,
    NC_JWT_ERR_BUF_TOO_SMALL = -19,
    NC_JWT_ERR_KEYRING_FULL  = -20,
    NC_JWT_ERR_KID_TOO_LONG  = -21
} nc_jwt_err;

static inline const char *nc_jwt_strerror(int err) {
    switch (err) {
    case NC_JWT_OK:                 return "ok";
    case NC_JWT_ERR_NULL:           return "null argument";
    case NC_JWT_ERR_FORMAT:         return "malformed JWT format";
    case NC_JWT_ERR_BASE64URL:      return "invalid base64url encoding";
    case NC_JWT_ERR_JSON:           return "malformed JSON";
    case NC_JWT_ERR_ALG_NONE:       return "alg none rejected";
    case NC_JWT_ERR_ALG_MISSING:    return "missing alg header";
    case NC_JWT_ERR_ALG_DISALLOWED: return "algorithm not allowed";
    case NC_JWT_ERR_ALG_MISMATCH:   return "algorithm/key type mismatch";
    case NC_JWT_ERR_KEY_NOT_FOUND:  return "key not found";
    case NC_JWT_ERR_KEY_REVOKED:    return "key revoked";
    case NC_JWT_ERR_KEY_INVALID:    return "invalid key";
    case NC_JWT_ERR_SIG_LEN:        return "invalid signature length";
    case NC_JWT_ERR_SIG:            return "invalid signature";
    case NC_JWT_ERR_EXPIRED:        return "token expired";
    case NC_JWT_ERR_NOT_BEFORE:     return "token not yet valid (nbf)";
    case NC_JWT_ERR_IAT_FUTURE:     return "token issued in the future (iat)";
    case NC_JWT_ERR_ISS:            return "issuer mismatch";
    case NC_JWT_ERR_AUD:            return "audience mismatch";
    case NC_JWT_ERR_BUF_TOO_SMALL:  return "output buffer too small";
    case NC_JWT_ERR_KEYRING_FULL:   return "keyring full";
    case NC_JWT_ERR_KID_TOO_LONG:   return "kid too long";
    default:                            return "unknown jwt error";
    }
}

/* ---- Algorithms & masks ---- */

typedef enum {
    NC_JWT_ALG_UNKNOWN = 0,
    NC_JWT_ALG_NONE    = 1,
    NC_JWT_ALG_HS256   = 2,
    NC_JWT_ALG_EDDSA   = 3
} nc_jwt_alg;

#define NC_JWT_ALG_MASK_HS256 (1u << NC_JWT_ALG_HS256)
#define NC_JWT_ALG_MASK_EDDSA (1u << NC_JWT_ALG_EDDSA)
#define NC_JWT_ALG_MASK_ALL   (NC_JWT_ALG_MASK_HS256 | NC_JWT_ALG_MASK_EDDSA)

/* ---- Constant-time helpers ---- */

static inline void nc_jwt_wipe(void *p, size_t n) {
    volatile uint8_t *vp = (volatile uint8_t *)p;
    while (n > 0u) {
        *vp++ = 0u;
        n--;
    }
}

static inline int nc_jwt_ct_eq(const uint8_t *a, const uint8_t *b, size_t n) {
    uint8_t diff = 0u;
    size_t i;
    for (i = 0u; i < n; i++) {
        diff |= (uint8_t)(a[i] ^ b[i]);
    }
    return diff == 0u;
}

static inline int nc_jwt_ascii_ieq(const char *a, const char *b) {
    size_t i = 0u;
    while (a[i] != '\0' && b[i] != '\0') {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca + ('a' - 'A'));
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb + ('a' - 'A'));
        if (ca != cb) return 0;
        i++;
    }
    return a[i] == '\0' && b[i] == '\0';
}

/* ---- Strict paddingless RFC 4648 section 5 Base64url ---- */

static inline size_t nc_jwt_base64url_encoded_len(size_t in_len) {
    size_t full = (in_len / 3u) * 4u;
    size_t rem  = in_len % 3u;
    if (rem == 1u) return full + 2u;
    if (rem == 2u) return full + 3u;
    return full;
}

static inline int nc_jwt_base64url_encode(const uint8_t *in, size_t in_len,
                                              char *out, size_t out_cap,
                                              size_t *out_len) {
    static const char B64URL[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    size_t needed;
    size_t i = 0u;
    size_t o = 0u;

    if (!out || (!in && in_len > 0u)) return NC_JWT_ERR_NULL;
    needed = nc_jwt_base64url_encoded_len(in_len);
    if (out_cap < needed + 1u) return NC_JWT_ERR_BUF_TOO_SMALL;

    while (i + 3u <= in_len) {
        uint32_t v = ((uint32_t)in[i] << 16) |
                     ((uint32_t)in[i + 1u] << 8) |
                      (uint32_t)in[i + 2u];
        out[o++] = B64URL[(v >> 18) & 0x3fu];
        out[o++] = B64URL[(v >> 12) & 0x3fu];
        out[o++] = B64URL[(v >>  6) & 0x3fu];
        out[o++] = B64URL[ v        & 0x3fu];
        i += 3u;
    }
    if (in_len - i == 1u) {
        uint32_t v = (uint32_t)in[i] << 16;
        out[o++] = B64URL[(v >> 18) & 0x3fu];
        out[o++] = B64URL[(v >> 12) & 0x3fu];
    } else if (in_len - i == 2u) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1u] << 8);
        out[o++] = B64URL[(v >> 18) & 0x3fu];
        out[o++] = B64URL[(v >> 12) & 0x3fu];
        out[o++] = B64URL[(v >>  6) & 0x3fu];
    }
    out[o] = '\0';
    if (out_len) *out_len = o;
    return NC_JWT_OK;
}

static inline int nc_jwt_b64url_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return (int)(c - 'A');
    if (c >= 'a' && c <= 'z') return (int)(c - 'a') + 26;
    if (c >= '0' && c <= '9') return (int)(c - '0') + 52;
    if (c == '-') return 62;
    if (c == '_') return 63;
    return -1;
}

static inline int nc_jwt_base64url_decode(const char *in, size_t in_len,
                                              uint8_t *out, size_t out_cap,
                                              size_t *out_len) {
    size_t rem;
    size_t needed;
    size_t i = 0u;
    size_t o = 0u;

    if (!in || (!out && in_len > 0u)) return NC_JWT_ERR_NULL;
    rem = in_len % 4u;
    if (rem == 1u) return NC_JWT_ERR_BASE64URL;

    needed = (in_len / 4u) * 3u + (rem == 2u ? 1u : (rem == 3u ? 2u : 0u));
    if (out_cap < needed) return NC_JWT_ERR_BUF_TOO_SMALL;

    while (i + 4u <= in_len) {
        int a = nc_jwt_b64url_val((unsigned char)in[i]);
        int b = nc_jwt_b64url_val((unsigned char)in[i + 1u]);
        int c = nc_jwt_b64url_val((unsigned char)in[i + 2u]);
        int d = nc_jwt_b64url_val((unsigned char)in[i + 3u]);
        uint32_t v;
        if (a < 0 || b < 0 || c < 0 || d < 0) return NC_JWT_ERR_BASE64URL;
        v = ((uint32_t)a << 18) | ((uint32_t)b << 12) |
            ((uint32_t)c <<  6) |  (uint32_t)d;
        out[o++] = (uint8_t)((v >> 16) & 0xffu);
        out[o++] = (uint8_t)((v >>  8) & 0xffu);
        out[o++] = (uint8_t)( v        & 0xffu);
        i += 4u;
    }
    if (rem == 2u) {
        int a = nc_jwt_b64url_val((unsigned char)in[i]);
        int b = nc_jwt_b64url_val((unsigned char)in[i + 1u]);
        if (a < 0 || b < 0) return NC_JWT_ERR_BASE64URL;
        /* Canonical check: trailing 4 unused bits must be zero. */
        if ((b & 0x0f) != 0) return NC_JWT_ERR_BASE64URL;
        out[o++] = (uint8_t)(((uint32_t)a << 2) | ((uint32_t)b >> 4));
    } else if (rem == 3u) {
        int a = nc_jwt_b64url_val((unsigned char)in[i]);
        int b = nc_jwt_b64url_val((unsigned char)in[i + 1u]);
        int c = nc_jwt_b64url_val((unsigned char)in[i + 2u]);
        if (a < 0 || b < 0 || c < 0) return NC_JWT_ERR_BASE64URL;
        /* Canonical check: trailing 2 unused bits must be zero. */
        if ((c & 0x03) != 0) return NC_JWT_ERR_BASE64URL;
        out[o++] = (uint8_t)(((uint32_t)a << 2) | ((uint32_t)b >> 4));
        out[o++] = (uint8_t)((((uint32_t)b & 0x0fu) << 4) | ((uint32_t)c >> 2));
    }
    if (out_len) *out_len = o;
    return NC_JWT_OK;
}

/* ---- FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256 ---- */

typedef struct {
    uint32_t h[8];
    uint64_t bit_len;
    uint8_t buf[64];
    size_t buf_len;
} nc_jwt_sha256_ctx;

static inline uint32_t nc_jwt_rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static inline void nc_jwt_sha256_compress(nc_jwt_sha256_ctx *ctx,
                                              const uint8_t block[64]) {
    static const uint32_t K[64] = {
        0x428a2f98u, 0x71374491u, 0xb5c0fbcfu, 0xe9b5dba5u, 0x3956c25bu, 0x59f111f1u, 0x923f82a4u, 0xab1c5ed5u,
        0xd807aa98u, 0x12835b01u, 0x243185beu, 0x550c7dc3u, 0x72be5d74u, 0x80deb1feu, 0x9bdc06a7u, 0xc19bf174u,
        0xe49b69c1u, 0xefbe4786u, 0x0fc19dc6u, 0x240ca1ccu, 0x2de92c6fu, 0x4a7484aau, 0x5cb0a9dcu, 0x76f988dau,
        0x983e5152u, 0xa831c66du, 0xb00327c8u, 0xbf597fc7u, 0xc6e00bf3u, 0xd5a79147u, 0x06ca6351u, 0x14292967u,
        0x27b70a85u, 0x2e1b2138u, 0x4d2c6dfcu, 0x53380d13u, 0x650a7354u, 0x766a0abbu, 0x81c2c92eu, 0x92722c85u,
        0xa2bfe8a1u, 0xa81a664bu, 0xc24b8b70u, 0xc76c51a3u, 0xd192e819u, 0xd6990624u, 0xf40e3585u, 0x106aa070u,
        0x19a4c116u, 0x1e376c08u, 0x2748774cu, 0x34b0bcb5u, 0x391c0cb3u, 0x4ed8aa4au, 0x5b9cca4fu, 0x682e6ff3u,
        0x748f82eeu, 0x78a5636fu, 0x84c87814u, 0x8cc70208u, 0x90befffau, 0xa4506cebu, 0xbef9a3f7u, 0xc67178f2u
    };
    uint32_t w[64];
    uint32_t a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0u; i < 16u; i++) {
        w[i] = ((uint32_t)block[i * 4u] << 24) |
               ((uint32_t)block[i * 4u + 1u] << 16) |
               ((uint32_t)block[i * 4u + 2u] << 8) |
                (uint32_t)block[i * 4u + 3u];
    }
    for (i = 16u; i < 64u; i++) {
        uint32_t s0 = nc_jwt_rotr32(w[i - 15u], 7u) ^
                      nc_jwt_rotr32(w[i - 15u], 18u) ^ (w[i - 15u] >> 3u);
        uint32_t s1 = nc_jwt_rotr32(w[i - 2u], 17u) ^
                      nc_jwt_rotr32(w[i - 2u], 19u) ^ (w[i - 2u] >> 10u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    a = ctx->h[0]; b = ctx->h[1]; c = ctx->h[2]; d = ctx->h[3];
    e = ctx->h[4]; f = ctx->h[5]; g = ctx->h[6]; h = ctx->h[7];
    for (i = 0u; i < 64u; i++) {
        uint32_t S1 = nc_jwt_rotr32(e, 6u) ^ nc_jwt_rotr32(e, 11u) ^ nc_jwt_rotr32(e, 25u);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + K[i] + w[i];
        uint32_t S0 = nc_jwt_rotr32(a, 2u) ^ nc_jwt_rotr32(a, 13u) ^ nc_jwt_rotr32(a, 22u);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static inline void nc_jwt_sha256_init(nc_jwt_sha256_ctx *ctx) {
    ctx->h[0] = 0x6a09e667u; ctx->h[1] = 0xbb67ae85u;
    ctx->h[2] = 0x3c6ef372u; ctx->h[3] = 0xa54ff53au;
    ctx->h[4] = 0x510e527fu; ctx->h[5] = 0x9b05688cu;
    ctx->h[6] = 0x1f83d9abu; ctx->h[7] = 0x5be0cd19u;
    ctx->bit_len = 0u;
    ctx->buf_len = 0u;
}

static inline void nc_jwt_sha256_update(nc_jwt_sha256_ctx *ctx,
                                            const uint8_t *data, size_t len) {
    if (!data || len == 0u) return;
    ctx->bit_len += (uint64_t)len * 8u;
    while (len > 0u) {
        size_t take = 64u - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 64u) {
            nc_jwt_sha256_compress(ctx, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
}

static inline void nc_jwt_sha256_final(nc_jwt_sha256_ctx *ctx, uint8_t out[32]) {
    size_t i;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 56u) {
        while (ctx->buf_len < 64u) ctx->buf[ctx->buf_len++] = 0u;
        nc_jwt_sha256_compress(ctx, ctx->buf);
        ctx->buf_len = 0u;
    }
    while (ctx->buf_len < 56u) ctx->buf[ctx->buf_len++] = 0u;
    for (i = 0u; i < 8u; i++) {
        ctx->buf[56u + i] = (uint8_t)(ctx->bit_len >> (56u - i * 8u));
    }
    nc_jwt_sha256_compress(ctx, ctx->buf);
    for (i = 0u; i < 8u; i++) {
        out[i * 4u]      = (uint8_t)(ctx->h[i] >> 24);
        out[i * 4u + 1u] = (uint8_t)(ctx->h[i] >> 16);
        out[i * 4u + 2u] = (uint8_t)(ctx->h[i] >>  8);
        out[i * 4u + 3u] = (uint8_t)(ctx->h[i]);
    }
    nc_jwt_wipe(ctx, sizeof(*ctx));
}

static inline void nc_jwt_sha256(const uint8_t *data, size_t len, uint8_t out[32]) {
    nc_jwt_sha256_ctx ctx;
    nc_jwt_sha256_init(&ctx);
    nc_jwt_sha256_update(&ctx, data, len);
    nc_jwt_sha256_final(&ctx, out);
}

static inline void nc_jwt_hmac_sha256(const uint8_t *key, size_t key_len,
                                          const uint8_t *msg, size_t msg_len,
                                          uint8_t out[32]) {
    uint8_t k_pad[64];
    uint8_t i_pad[64];
    uint8_t o_pad[64];
    uint8_t inner[32];
    nc_jwt_sha256_ctx ctx;
    size_t i;

    memset(k_pad, 0, sizeof(k_pad));
    if (key && key_len > 0u) {
        if (key_len > 64u) {
            nc_jwt_sha256(key, key_len, k_pad);
        } else {
            memcpy(k_pad, key, key_len);
        }
    }
    for (i = 0u; i < 64u; i++) {
        i_pad[i] = (uint8_t)(k_pad[i] ^ 0x36u);
        o_pad[i] = (uint8_t)(k_pad[i] ^ 0x5cu);
    }

    nc_jwt_sha256_init(&ctx);
    nc_jwt_sha256_update(&ctx, i_pad, 64u);
    nc_jwt_sha256_update(&ctx, msg, msg_len);
    nc_jwt_sha256_final(&ctx, inner);

    nc_jwt_sha256_init(&ctx);
    nc_jwt_sha256_update(&ctx, o_pad, 64u);
    nc_jwt_sha256_update(&ctx, inner, 32u);
    nc_jwt_sha256_final(&ctx, out);

    nc_jwt_wipe(k_pad, sizeof(k_pad));
    nc_jwt_wipe(i_pad, sizeof(i_pad));
    nc_jwt_wipe(o_pad, sizeof(o_pad));
    nc_jwt_wipe(inner, sizeof(inner));
}

/* ---- Ed25519 (RFC 8032) ---- */

#ifdef NC_JWT_USE_NC_ED25519

static inline void nc_jwt_ed25519_keypair(uint8_t pk[32], uint8_t seed_out[32],
                                              const uint8_t seed[32]) {
    nc_ed25519_keypair(pk, seed_out, seed);
}

static inline void nc_jwt_ed25519_sign(uint8_t sig[64], const uint8_t seed[32],
                                           const uint8_t *msg, size_t mlen) {
    nc_ed25519_sign(sig, seed, msg, mlen);
}

static inline int nc_jwt_ed25519_verify(const uint8_t sig[64], const uint8_t pk[32],
                                            const uint8_t *msg, size_t mlen) {
    return nc_ed25519_verify(sig, pk, msg, mlen);
}

#else /* Self-contained RFC 8032 Ed25519 (SHA-512 + GF(2^255-19)) */

typedef struct {
    uint64_t h[8];
    uint64_t bit_len_lo;
    uint64_t bit_len_hi;
    uint8_t buf[128];
    size_t buf_len;
} nc_jwt_sha512_ctx;

static inline uint64_t nc_jwt_rotr64(uint64_t x, unsigned n) {
    return (x >> n) | (x << (64u - n));
}

static inline uint64_t nc_jwt_load_be64(const uint8_t *p) {
    return ((uint64_t)p[0] << 56) | ((uint64_t)p[1] << 48) |
           ((uint64_t)p[2] << 40) | ((uint64_t)p[3] << 32) |
           ((uint64_t)p[4] << 24) | ((uint64_t)p[5] << 16) |
           ((uint64_t)p[6] <<  8) |  (uint64_t)p[7];
}

static inline void nc_jwt_store_be64(uint8_t *p, uint64_t v) {
    p[0] = (uint8_t)(v >> 56); p[1] = (uint8_t)(v >> 48);
    p[2] = (uint8_t)(v >> 40); p[3] = (uint8_t)(v >> 32);
    p[4] = (uint8_t)(v >> 24); p[5] = (uint8_t)(v >> 16);
    p[6] = (uint8_t)(v >>  8); p[7] = (uint8_t)(v);
}

static inline void nc_jwt_sha512_compress(nc_jwt_sha512_ctx *ctx,
                                              const uint8_t block[128]) {
    static const uint64_t K[80] = {
        0x428a2f98d728ae22ULL, 0x7137449123ef65cdULL, 0xb5c0fbcfec4d3b2fULL, 0xe9b5dba58189dbbcULL,
        0x3956c25bf348b538ULL, 0x59f111f1b605d019ULL, 0x923f82a4af194f9bULL, 0xab1c5ed5da6d8118ULL,
        0xd807aa98a3030242ULL, 0x12835b0145706fbeULL, 0x243185be4ee4b28cULL, 0x550c7dc3d5ffb4e2ULL,
        0x72be5d74f27b896fULL, 0x80deb1fe3b1696b1ULL, 0x9bdc06a725c71235ULL, 0xc19bf174cf692694ULL,
        0xe49b69c19ef14ad2ULL, 0xefbe4786384f25e3ULL, 0x0fc19dc68b8cd5b5ULL, 0x240ca1cc77ac9c65ULL,
        0x2de92c6f592b0275ULL, 0x4a7484aa6ea6e483ULL, 0x5cb0a9dcbd41fbd4ULL, 0x76f988da831153b5ULL,
        0x983e5152ee66dfabULL, 0xa831c66d2db43210ULL, 0xb00327c898fb213fULL, 0xbf597fc7beef0ee4ULL,
        0xc6e00bf33da88fc2ULL, 0xd5a79147930aa725ULL, 0x06ca6351e003826fULL, 0x142929670a0e6e70ULL,
        0x27b70a8546d22ffcULL, 0x2e1b21385c26c926ULL, 0x4d2c6dfc5ac42aedULL, 0x53380d139d95b3dfULL,
        0x650a73548baf63deULL, 0x766a0abb3c77b2a8ULL, 0x81c2c92e47edaee6ULL, 0x92722c851482353bULL,
        0xa2bfe8a14cf10364ULL, 0xa81a664bbc423001ULL, 0xc24b8b70d0f89791ULL, 0xc76c51a30654be30ULL,
        0xd192e819d6ef5218ULL, 0xd69906245565a910ULL, 0xf40e35855771202aULL, 0x106aa07032bbd1b8ULL,
        0x19a4c116b8d2d0c8ULL, 0x1e376c085141ab53ULL, 0x2748774cdf8eeb99ULL, 0x34b0bcb5e19b48a8ULL,
        0x391c0cb3c5c95a63ULL, 0x4ed8aa4ae3418acbULL, 0x5b9cca4f7763e373ULL, 0x682e6ff3d6b2b8a3ULL,
        0x748f82ee5defb2fcULL, 0x78a5636f43172f60ULL, 0x84c87814a1f0ab72ULL, 0x8cc702081a6439ecULL,
        0x90befffa23631e28ULL, 0xa4506cebde82bde9ULL, 0xbef9a3f7b2c67915ULL, 0xc67178f2e372532bULL,
        0xca273eceea26619cULL, 0xd186b8c721c0c207ULL, 0xeada7dd6cde0eb1eULL, 0xf57d4f7fee6ed178ULL,
        0x06f067aa72176fbaULL, 0x0a637dc5a2c898a6ULL, 0x113f9804bef90daeULL, 0x1b710b35131c471bULL,
        0x28db77f523047d84ULL, 0x32caab7b40c72493ULL, 0x3c9ebe0a15c9bebcULL, 0x431d67c49c100d4cULL,
        0x4cc5d4becb3e42b6ULL, 0x597f299cfc657e2aULL, 0x5fcb6fab3ad6faecULL, 0x6c44198c4a475817ULL
    };
    uint64_t w[80];
    uint64_t a, b, c, d, e, f, g, h;
    size_t i;

    for (i = 0u; i < 16u; i++) w[i] = nc_jwt_load_be64(block + i * 8u);
    for (i = 16u; i < 80u; i++) {
        uint64_t s0 = nc_jwt_rotr64(w[i - 15u], 1u) ^ nc_jwt_rotr64(w[i - 15u], 8u) ^ (w[i - 15u] >> 7u);
        uint64_t s1 = nc_jwt_rotr64(w[i - 2u], 19u) ^ nc_jwt_rotr64(w[i - 2u], 61u) ^ (w[i - 2u] >> 6u);
        w[i] = w[i - 16u] + s0 + w[i - 7u] + s1;
    }
    a = ctx->h[0]; b = ctx->h[1]; c = ctx->h[2]; d = ctx->h[3];
    e = ctx->h[4]; f = ctx->h[5]; g = ctx->h[6]; h = ctx->h[7];
    for (i = 0u; i < 80u; i++) {
        uint64_t S1 = nc_jwt_rotr64(e, 14u) ^ nc_jwt_rotr64(e, 18u) ^ nc_jwt_rotr64(e, 41u);
        uint64_t ch = (e & f) ^ ((~e) & g);
        uint64_t t1 = h + S1 + ch + K[i] + w[i];
        uint64_t S0 = nc_jwt_rotr64(a, 28u) ^ nc_jwt_rotr64(a, 34u) ^ nc_jwt_rotr64(a, 39u);
        uint64_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint64_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->h[0] += a; ctx->h[1] += b; ctx->h[2] += c; ctx->h[3] += d;
    ctx->h[4] += e; ctx->h[5] += f; ctx->h[6] += g; ctx->h[7] += h;
}

static inline void nc_jwt_sha512_init(nc_jwt_sha512_ctx *ctx) {
    ctx->h[0] = 0x6a09e667f3bcc908ULL; ctx->h[1] = 0xbb67ae8584caa73bULL;
    ctx->h[2] = 0x3c6ef372fe94f82bULL; ctx->h[3] = 0xa54ff53a5f1d36f1ULL;
    ctx->h[4] = 0x510e527fade682d1ULL; ctx->h[5] = 0x9b05688c2b3e6c1fULL;
    ctx->h[6] = 0x1f83d9abfb41bd6bULL; ctx->h[7] = 0x5be0cd19137e2179ULL;
    ctx->bit_len_lo = 0u;
    ctx->bit_len_hi = 0u;
    ctx->buf_len = 0u;
}

static inline void nc_jwt_sha512_update(nc_jwt_sha512_ctx *ctx,
                                            const uint8_t *data, size_t len) {
    uint64_t add_lo, add_hi, prev_lo;
    if (!data || len == 0u) return;
    add_lo = (uint64_t)len << 3;
    add_hi = (uint64_t)len >> 61;
    prev_lo = ctx->bit_len_lo;
    ctx->bit_len_lo += add_lo;
    ctx->bit_len_hi += add_hi + (ctx->bit_len_lo < prev_lo ? 1ULL : 0ULL);
    while (len > 0u) {
        size_t take = 128u - ctx->buf_len;
        if (take > len) take = len;
        memcpy(ctx->buf + ctx->buf_len, data, take);
        ctx->buf_len += take;
        data += take;
        len -= take;
        if (ctx->buf_len == 128u) {
            nc_jwt_sha512_compress(ctx, ctx->buf);
            ctx->buf_len = 0u;
        }
    }
}

static inline void nc_jwt_sha512_final(nc_jwt_sha512_ctx *ctx, uint8_t out[64]) {
    size_t i;
    ctx->buf[ctx->buf_len++] = 0x80u;
    if (ctx->buf_len > 112u) {
        while (ctx->buf_len < 128u) ctx->buf[ctx->buf_len++] = 0u;
        nc_jwt_sha512_compress(ctx, ctx->buf);
        ctx->buf_len = 0u;
    }
    while (ctx->buf_len < 112u) ctx->buf[ctx->buf_len++] = 0u;
    nc_jwt_store_be64(ctx->buf + 112u, ctx->bit_len_hi);
    nc_jwt_store_be64(ctx->buf + 120u, ctx->bit_len_lo);
    nc_jwt_sha512_compress(ctx, ctx->buf);
    for (i = 0u; i < 8u; i++) nc_jwt_store_be64(out + i * 8u, ctx->h[i]);
    nc_jwt_wipe(ctx, sizeof(*ctx));
}

static inline void nc_jwt_sha512(uint8_t out[64], const uint8_t *data, size_t len) {
    nc_jwt_sha512_ctx ctx;
    nc_jwt_sha512_init(&ctx);
    nc_jwt_sha512_update(&ctx, data, len);
    nc_jwt_sha512_final(&ctx, out);
}

/* Compact Ed25519 field arithmetic over GF(2^255 - 19) using 16 x int64_t limbs. */
typedef int64_t nc_jwt_fe[16];

static inline int64_t nc_jwt_fdiv65536(int64_t x) {
    /* Floor division by 65536 without signed shifts (strict C99 + UBSan-clean). */
    if (x >= 0) return x / 65536;
    return -(((-x) - 1) / 65536 + 1);
}

static inline void nc_jwt_fe_set(nc_jwt_fe o, const nc_jwt_fe a) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i];
}

static inline void nc_jwt_fe_0(nc_jwt_fe o) {
    int i;
    for (i = 0; i < 16; i++) o[i] = 0;
}

static inline void nc_jwt_fe_1(nc_jwt_fe o) {
    nc_jwt_fe_0(o);
    o[0] = 1;
}

static inline void nc_jwt_fe_car(nc_jwt_fe o) {
    int i;
    for (i = 0; i < 16; i++) {
        int64_t c;
        o[i] += 65536;
        c = nc_jwt_fdiv65536(o[i]);
        o[(i + 1) * (i < 15)] += (c - 1) + 37 * (c - 1) * (i == 15);
        o[i] -= c * 65536;
    }
}

static inline void nc_jwt_fe_sel(nc_jwt_fe p, nc_jwt_fe q, int b) {
    int i;
    uint64_t mask = (uint64_t)0 - (uint64_t)(b & 1);
    for (i = 0; i < 16; i++) {
        uint64_t t = mask & ((uint64_t)p[i] ^ (uint64_t)q[i]);
        p[i] = (int64_t)((uint64_t)p[i] ^ t);
        q[i] = (int64_t)((uint64_t)q[i] ^ t);
    }
}

static inline void nc_jwt_fe_add(nc_jwt_fe o, const nc_jwt_fe a, const nc_jwt_fe b) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i] + b[i];
}

static inline void nc_jwt_fe_sub(nc_jwt_fe o, const nc_jwt_fe a, const nc_jwt_fe b) {
    int i;
    for (i = 0; i < 16; i++) o[i] = a[i] - b[i];
}

static inline void nc_jwt_fe_mul(nc_jwt_fe o, const nc_jwt_fe a, const nc_jwt_fe b) {
    int64_t t[31];
    int i, j;
    for (i = 0; i < 31; i++) t[i] = 0;
    for (i = 0; i < 16; i++) {
        for (j = 0; j < 16; j++) {
            t[i + j] += a[i] * b[j];
        }
    }
    for (i = 0; i < 15; i++) t[i] += 38 * t[i + 16];
    for (i = 0; i < 16; i++) o[i] = t[i];
    nc_jwt_fe_car(o);
    nc_jwt_fe_car(o);
}

static inline void nc_jwt_fe_sq(nc_jwt_fe o, const nc_jwt_fe a) {
    nc_jwt_fe_mul(o, a, a);
}

static inline void nc_jwt_fe_inv(nc_jwt_fe o, const nc_jwt_fe i_in) {
    nc_jwt_fe c;
    int a;
    nc_jwt_fe_set(c, i_in);
    for (a = 253; a >= 0; a--) {
        nc_jwt_fe_sq(c, c);
        if (a != 2 && a != 4) nc_jwt_fe_mul(c, c, i_in);
    }
    nc_jwt_fe_set(o, c);
}

static inline void nc_jwt_fe_pow2523(nc_jwt_fe o, const nc_jwt_fe i_in) {
    nc_jwt_fe c;
    int a;
    nc_jwt_fe_set(c, i_in);
    for (a = 250; a >= 0; a--) {
        nc_jwt_fe_sq(c, c);
        if (a != 1) nc_jwt_fe_mul(c, c, i_in);
    }
    nc_jwt_fe_set(o, c);
}

static inline void nc_jwt_fe_pack(uint8_t o[32], const nc_jwt_fe n) {
    nc_jwt_fe t, m;
    int i, j, b;
    nc_jwt_fe_set(t, n);
    nc_jwt_fe_car(t);
    nc_jwt_fe_car(t);
    nc_jwt_fe_car(t);
    for (j = 0; j < 2; j++) {
        m[0] = t[0] - 0xffed;
        for (i = 1; i < 15; i++) {
            m[i] = t[i] - 0xffff - ((m[i - 1] < 0) ? 1 : 0);
            m[i - 1] &= 0xffff;
        }
        m[15] = t[15] - 0x7fff - ((m[14] < 0) ? 1 : 0);
        b = (m[15] < 0) ? 1 : 0;
        m[14] &= 0xffff;
        nc_jwt_fe_sel(t, m, 1 - b);
    }
    for (i = 0; i < 16; i++) {
        o[2 * i]     = (uint8_t)(t[i] & 0xff);
        o[2 * i + 1] = (uint8_t)((t[i] >> 8) & 0xff);
    }
}

static inline int nc_jwt_fe_neq(const nc_jwt_fe a, const nc_jwt_fe b) {
    uint8_t c[32], d[32];
    nc_jwt_fe_pack(c, a);
    nc_jwt_fe_pack(d, b);
    return !nc_jwt_ct_eq(c, d, 32u);
}

static inline int nc_jwt_fe_par(const nc_jwt_fe a) {
    uint8_t d[32];
    nc_jwt_fe_pack(d, a);
    return d[0] & 1;
}

static inline void nc_jwt_fe_unpack(nc_jwt_fe o, const uint8_t n[32]) {
    int i;
    for (i = 0; i < 16; i++) {
        o[i] = (int64_t)n[2 * i] + ((int64_t)n[2 * i + 1] * 256);
    }
    o[15] &= 0x7fff;
}

static inline void nc_jwt_ed_add(nc_jwt_fe p[4], const nc_jwt_fe q[4]) {
    static const nc_jwt_fe D2 = {
        0xf159, 0x26b2, 0x9b94, 0xebd6, 0xb156, 0x8283, 0x149a, 0x00e0,
        0xd130, 0xeef3, 0x80f2, 0x198e, 0xfce7, 0x56df, 0xd9dc, 0x2406
    };
    nc_jwt_fe a, b, c, d, t, e, f, g, h;
    nc_jwt_fe_sub(a, p[1], p[0]);
    nc_jwt_fe_sub(t, q[1], q[0]);
    nc_jwt_fe_mul(a, a, t);
    nc_jwt_fe_add(b, p[0], p[1]);
    nc_jwt_fe_add(t, q[0], q[1]);
    nc_jwt_fe_mul(b, b, t);
    nc_jwt_fe_mul(c, p[3], q[3]);
    nc_jwt_fe_mul(c, c, D2);
    nc_jwt_fe_mul(d, p[2], q[2]);
    nc_jwt_fe_add(d, d, d);
    nc_jwt_fe_sub(e, b, a);
    nc_jwt_fe_sub(f, d, c);
    nc_jwt_fe_add(g, d, c);
    nc_jwt_fe_add(h, b, a);
    nc_jwt_fe_mul(p[0], e, f);
    nc_jwt_fe_mul(p[1], h, g);
    nc_jwt_fe_mul(p[2], g, f);
    nc_jwt_fe_mul(p[3], e, h);
}

static inline void nc_jwt_ed_cswap(nc_jwt_fe p[4], nc_jwt_fe q[4], int b) {
    int i;
    for (i = 0; i < 4; i++) nc_jwt_fe_sel(p[i], q[i], b);
}

static inline void nc_jwt_ed_pack(uint8_t r[32], nc_jwt_fe p[4]) {
    nc_jwt_fe tx, ty, zi;
    nc_jwt_fe_inv(zi, p[2]);
    nc_jwt_fe_mul(tx, p[0], zi);
    nc_jwt_fe_mul(ty, p[1], zi);
    nc_jwt_fe_pack(r, ty);
    r[31] ^= (uint8_t)(nc_jwt_fe_par(tx) << 7);
}

static inline void nc_jwt_ed_scalarmult(nc_jwt_fe p[4], nc_jwt_fe q[4],
                                            const uint8_t s[32]) {
    int i;
    nc_jwt_fe_0(p[0]);
    nc_jwt_fe_1(p[1]);
    nc_jwt_fe_1(p[2]);
    nc_jwt_fe_0(p[3]);
    for (i = 255; i >= 0; i--) {
        int b = (s[i / 8] >> (i & 7)) & 1;
        nc_jwt_ed_cswap(p, q, b);
        nc_jwt_ed_add(q, p);
        nc_jwt_ed_add(p, p);
        nc_jwt_ed_cswap(p, q, b);
    }
}

static inline void nc_jwt_ed_scalarbase(nc_jwt_fe p[4], const uint8_t s[32]) {
    static const nc_jwt_fe X = {
        0xd51a, 0x8f25, 0x2d60, 0xc956, 0xa7b2, 0x9525, 0xc760, 0x692c,
        0xdc5c, 0xfdd6, 0xe231, 0xc0a4, 0x53fe, 0xcd6e, 0x36d3, 0x2169
    };
    static const nc_jwt_fe Y = {
        0x6658, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666,
        0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666, 0x6666
    };
    nc_jwt_fe q[4];
    nc_jwt_fe_set(q[0], X);
    nc_jwt_fe_set(q[1], Y);
    nc_jwt_fe_1(q[2]);
    nc_jwt_fe_mul(q[3], X, Y);
    nc_jwt_ed_scalarmult(p, q, s);
}

static inline void nc_jwt_ed_modL(uint8_t r[32], int64_t x[64]) {
    static const uint64_t L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0x10
    };
    int64_t carry, i, j;
    for (i = 63; i >= 32; i--) {
        carry = 0;
        for (j = i - 32; j < i - 12; j++) {
            x[j] += carry - 16 * x[i] * (int64_t)L[j - (i - 32)];
            carry = nc_jwt_fdiv65536((x[j] + 128) * 256);
            x[j] -= carry * 256;
        }
        x[j] += carry;
        x[i] = 0;
    }
    carry = 0;
    for (j = 0; j < 32; j++) {
        x[j] += carry - (x[31] >> 4) * (int64_t)L[j];
        carry = x[j] >> 8;
        x[j] &= 255;
    }
    for (j = 0; j < 32; j++) x[j] -= carry * (int64_t)L[j];
    for (i = 0; i < 32; i++) {
        x[i + 1] += nc_jwt_fdiv65536(x[i] * 256);
        r[i] = (uint8_t)(x[i] & 255);
    }
}

static inline void nc_jwt_ed_reduce(uint8_t r[64]) {
    int64_t x[64];
    int i;
    for (i = 0; i < 64; i++) x[i] = (int64_t)r[i];
    for (i = 0; i < 64; i++) r[i] = 0;
    nc_jwt_ed_modL(r, x);
}

static inline int nc_jwt_ed_scalar_lt_L(const uint8_t s[32]) {
    static const uint8_t L[32] = {
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58,
        0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0, 0, 0, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0, 0, 0, 0x10
    };
    int i;
    for (i = 31; i >= 0; i--) {
        if (s[i] < L[i]) return 1;
        if (s[i] > L[i]) return 0;
    }
    return 0;
}

static inline int nc_jwt_ed_unpackneg(nc_jwt_fe r[4], const uint8_t p[32]) {
    static const nc_jwt_fe D = {
        0x78a3, 0x1359, 0x4dca, 0x75eb, 0xd8ab, 0x4141, 0x0a4d, 0x0070,
        0xe898, 0x7779, 0x4079, 0x8cc7, 0xfe73, 0x2b6f, 0x6cee, 0x5203
    };
    static const nc_jwt_fe I = {
        0xa0b0, 0x4a0e, 0x1b27, 0xc4ee, 0xe478, 0xad2f, 0x1806, 0x2f43,
        0xd7a7, 0x3dfb, 0x0099, 0x2b4d, 0xdf0b, 0x4fc1, 0x2480, 0x2b83
    };
    nc_jwt_fe t, chk, num, den, den2, den4, den6;
    nc_jwt_fe_1(r[2]);
    nc_jwt_fe_unpack(r[1], p);
    nc_jwt_fe_sq(num, r[1]);
    nc_jwt_fe_mul(den, num, D);
    nc_jwt_fe_sub(num, num, r[2]);
    nc_jwt_fe_add(den, r[2], den);

    nc_jwt_fe_sq(den2, den);
    nc_jwt_fe_sq(den4, den2);
    nc_jwt_fe_mul(den6, den4, den2);
    nc_jwt_fe_mul(t, den6, num);
    nc_jwt_fe_mul(t, t, den);

    nc_jwt_fe_pow2523(t, t);
    nc_jwt_fe_mul(t, t, num);
    nc_jwt_fe_mul(t, t, den);
    nc_jwt_fe_mul(t, t, den);
    nc_jwt_fe_mul(r[0], t, den);

    nc_jwt_fe_sq(chk, r[0]);
    nc_jwt_fe_mul(chk, chk, den);
    if (nc_jwt_fe_neq(chk, num)) nc_jwt_fe_mul(r[0], r[0], I);

    nc_jwt_fe_sq(chk, r[0]);
    nc_jwt_fe_mul(chk, chk, den);
    if (nc_jwt_fe_neq(chk, num)) return -1;

    if (nc_jwt_fe_par(r[0]) == ((p[31] >> 7) & 1)) {
        nc_jwt_fe zero;
        nc_jwt_fe_0(zero);
        nc_jwt_fe_sub(r[0], zero, r[0]);
    }
    nc_jwt_fe_mul(r[3], r[0], r[1]);
    return 0;
}

static inline void nc_jwt_ed25519_keypair(uint8_t pk[32], uint8_t seed_out[32],
                                              const uint8_t seed[32]) {
    uint8_t az[64];
    nc_jwt_fe p[4];
    nc_jwt_sha512(az, seed, 32u);
    az[0]  &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;
    nc_jwt_ed_scalarbase(p, az);
    nc_jwt_ed_pack(pk, p);
    if (seed_out && seed_out != seed) memcpy(seed_out, seed, 32u);
    nc_jwt_wipe(az, sizeof(az));
}

static inline void nc_jwt_ed25519_sign(uint8_t sig[64], const uint8_t seed[32],
                                           const uint8_t *msg, size_t mlen) {
    uint8_t az[64];
    uint8_t pk[32];
    uint8_t r[64];
    uint8_t hram[64];
    int64_t x[64];
    nc_jwt_fe p[4];
    nc_jwt_sha512_ctx ctx;
    size_t i, j;

    nc_jwt_sha512(az, seed, 32u);
    az[0]  &= 248u;
    az[31] &= 127u;
    az[31] |= 64u;

    nc_jwt_ed_scalarbase(p, az);
    nc_jwt_ed_pack(pk, p);

    nc_jwt_sha512_init(&ctx);
    nc_jwt_sha512_update(&ctx, az + 32u, 32u);
    nc_jwt_sha512_update(&ctx, msg, mlen);
    nc_jwt_sha512_final(&ctx, r);
    nc_jwt_ed_reduce(r);

    nc_jwt_ed_scalarbase(p, r);
    nc_jwt_ed_pack(sig, p);

    nc_jwt_sha512_init(&ctx);
    nc_jwt_sha512_update(&ctx, sig, 32u);
    nc_jwt_sha512_update(&ctx, pk, 32u);
    nc_jwt_sha512_update(&ctx, msg, mlen);
    nc_jwt_sha512_final(&ctx, hram);
    nc_jwt_ed_reduce(hram);

    for (i = 0u; i < 64u; i++) x[i] = 0;
    for (i = 0u; i < 32u; i++) x[i] = (int64_t)r[i];
    for (i = 0u; i < 32u; i++) {
        for (j = 0u; j < 32u; j++) {
            x[i + j] += (int64_t)hram[i] * (int64_t)az[j];
        }
    }
    nc_jwt_ed_modL(sig + 32u, x);

    nc_jwt_wipe(az, sizeof(az));
    nc_jwt_wipe(r, sizeof(r));
    nc_jwt_wipe(x, sizeof(x));
}

static inline int nc_jwt_ed25519_verify(const uint8_t sig[64], const uint8_t pk[32],
                                            const uint8_t *msg, size_t mlen) {
    uint8_t t[32];
    uint8_t h[64];
    nc_jwt_fe p[4], q[4];
    nc_jwt_sha512_ctx ctx;

    /* Reject non-canonical S >= L (prevents Ed25519 signature malleability). */
    if (!nc_jwt_ed_scalar_lt_L(sig + 32u)) return -1;
    if (nc_jwt_ed_unpackneg(q, pk) != 0) return -1;

    nc_jwt_sha512_init(&ctx);
    nc_jwt_sha512_update(&ctx, sig, 32u);
    nc_jwt_sha512_update(&ctx, pk, 32u);
    nc_jwt_sha512_update(&ctx, msg, mlen);
    nc_jwt_sha512_final(&ctx, h);
    nc_jwt_ed_reduce(h);

    nc_jwt_ed_scalarmult(p, q, h);
    nc_jwt_ed_scalarbase(q, sig + 32u);
    nc_jwt_ed_add(p, q);
    nc_jwt_ed_pack(t, p);

    return nc_jwt_ct_eq(t, sig, 32u) ? 0 : -1;
}

#endif /* NC_JWT_USE_NC_ED25519 */

/* ---- JWKS Key-Ring Store ---- */

#define NC_JWKS_MAX_KEYS    32u
#define NC_JWKS_MAX_KID_LEN 64u
#define NC_JWKS_MAX_HS_LEN  128u

typedef enum {
    NC_JWKS_KTY_NONE        = 0,
    NC_JWKS_KTY_OCT         = 1, /* Symmetric octet key (HS256) */
    NC_JWKS_KTY_OKP_ED25519 = 2  /* Ed25519 32-byte public key (EdDSA) */
} nc_jwks_kty;

typedef struct {
    int active;
    int revoked;
    char kid[NC_JWKS_MAX_KID_LEN + 1u];
    nc_jwks_kty kty;
    nc_jwt_alg alg;
    uint8_t key_bytes[NC_JWKS_MAX_HS_LEN];
    size_t key_len;
} nc_jwks_key;

typedef struct {
    nc_jwks_key keys[NC_JWKS_MAX_KEYS];
    size_t count;
} nc_jwks_keyring;

static inline void nc_jwks_init(nc_jwks_keyring *ring) {
    if (!ring) return;
    memset(ring, 0, sizeof(*ring));
}

static inline void nc_jwks_wipe(nc_jwks_keyring *ring) {
    if (!ring) return;
    nc_jwt_wipe(ring, sizeof(*ring));
}

static inline const nc_jwks_key *nc_jwks_lookup(const nc_jwks_keyring *ring,
                                                        const char *kid) {
    size_t i;
    if (!ring || !kid) return NULL;
    for (i = 0u; i < NC_JWKS_MAX_KEYS; i++) {
        if (ring->keys[i].active && strcmp(ring->keys[i].kid, kid) == 0) {
            return &ring->keys[i];
        }
    }
    return NULL;
}

static inline int nc_jwks_find_free_slot(const nc_jwks_keyring *ring) {
    size_t i;
    for (i = 0u; i < NC_JWKS_MAX_KEYS; i++) {
        if (!ring->keys[i].active) return (int)i;
    }
    return -1;
}

static inline int nc_jwks_add_hs256(nc_jwks_keyring *ring, const char *kid,
                                        const uint8_t *secret, size_t secret_len) {
    size_t kid_len;
    int slot;
    nc_jwks_key *k;

    if (!ring || !kid || !secret) return NC_JWT_ERR_NULL;
    if (secret_len == 0u || secret_len > NC_JWKS_MAX_HS_LEN) return NC_JWT_ERR_KEY_INVALID;
    kid_len = strlen(kid);
    if (kid_len == 0u || kid_len > NC_JWKS_MAX_KID_LEN) return NC_JWT_ERR_KID_TOO_LONG;
    if (nc_jwks_lookup(ring, kid) != NULL) return NC_JWT_ERR_KEY_INVALID;

    slot = nc_jwks_find_free_slot(ring);
    if (slot < 0) return NC_JWT_ERR_KEYRING_FULL;

    k = &ring->keys[slot];
    memset(k, 0, sizeof(*k));
    k->active = 1;
    k->revoked = 0;
    memcpy(k->kid, kid, kid_len + 1u);
    k->kty = NC_JWKS_KTY_OCT;
    k->alg = NC_JWT_ALG_HS256;
    memcpy(k->key_bytes, secret, secret_len);
    k->key_len = secret_len;
    ring->count++;
    return NC_JWT_OK;
}

static inline int nc_jwks_add_ed25519(nc_jwks_keyring *ring, const char *kid,
                                          const uint8_t pubkey[32]) {
    size_t kid_len;
    int slot;
    nc_jwks_key *k;

    if (!ring || !kid || !pubkey) return NC_JWT_ERR_NULL;
    kid_len = strlen(kid);
    if (kid_len == 0u || kid_len > NC_JWKS_MAX_KID_LEN) return NC_JWT_ERR_KID_TOO_LONG;
    if (nc_jwks_lookup(ring, kid) != NULL) return NC_JWT_ERR_KEY_INVALID;

    slot = nc_jwks_find_free_slot(ring);
    if (slot < 0) return NC_JWT_ERR_KEYRING_FULL;

    k = &ring->keys[slot];
    memset(k, 0, sizeof(*k));
    k->active = 1;
    k->revoked = 0;
    memcpy(k->kid, kid, kid_len + 1u);
    k->kty = NC_JWKS_KTY_OKP_ED25519;
    k->alg = NC_JWT_ALG_EDDSA;
    memcpy(k->key_bytes, pubkey, 32u);
    k->key_len = 32u;
    ring->count++;
    return NC_JWT_OK;
}

static inline int nc_jwks_revoke(nc_jwks_keyring *ring, const char *kid) {
    size_t i;
    if (!ring || !kid) return NC_JWT_ERR_NULL;
    for (i = 0u; i < NC_JWKS_MAX_KEYS; i++) {
        if (ring->keys[i].active && strcmp(ring->keys[i].kid, kid) == 0) {
            ring->keys[i].revoked = 1;
            return NC_JWT_OK;
        }
    }
    return NC_JWT_ERR_KEY_NOT_FOUND;
}

/* ---- Minimal strict JSON parser for JWT header & claims ---- */

#define NC_JWT_MAX_CLAIM_STR 128u
#define NC_JWT_MAX_AUD_COUNT 8u

typedef struct {
    char alg_str[32];
    nc_jwt_alg alg;
    int has_alg;
    char kid[NC_JWKS_MAX_KID_LEN + 1u];
    int has_kid;
    char typ[32];
    int has_typ;
} nc_jwt_header;

typedef struct {
    char iss[NC_JWT_MAX_CLAIM_STR + 1u];
    int has_iss;
    char sub[NC_JWT_MAX_CLAIM_STR + 1u];
    int has_sub;
    char aud[NC_JWT_MAX_AUD_COUNT][NC_JWT_MAX_CLAIM_STR + 1u];
    size_t aud_count;
    int has_aud;
    char jti[NC_JWT_MAX_CLAIM_STR + 1u];
    int has_jti;
    int64_t exp;
    int has_exp;
    int64_t nbf;
    int has_nbf;
    int64_t iat;
    int has_iat;
} nc_jwt_claims;

static inline int nc_jwt_is_ws(unsigned char c) {
    return c == ' ' || c == '\t' || c == '\r' || c == '\n';
}

static inline void nc_jwt_skip_ws(const char *s, size_t len, size_t *pos) {
    while (*pos < len && nc_jwt_is_ws((unsigned char)s[*pos])) (*pos)++;
}

static inline int nc_jwt_hex_val(unsigned char c) {
    if (c >= '0' && c <= '9') return (int)(c - '0');
    if (c >= 'a' && c <= 'f') return (int)(c - 'a') + 10;
    if (c >= 'A' && c <= 'F') return (int)(c - 'A') + 10;
    return -1;
}

static inline int nc_jwks_parse_json_string(const char *s, size_t len, size_t *pos,
                                               char *out, size_t out_cap, size_t *out_len) {
    size_t n = 0u;
    if (*pos >= len || s[*pos] != '"') return NC_JWT_ERR_JSON;
    (*pos)++;
    while (*pos < len) {
        unsigned char c = (unsigned char)s[*pos];
        (*pos)++;
        if (c == '"') {
            if (out && out_cap > 0u) {
                if (n >= out_cap) return NC_JWT_ERR_JSON;
                out[n] = '\0';
            }
            if (out_len) *out_len = n;
            return NC_JWT_OK;
        }
        if (c < 0x20u) return NC_JWT_ERR_JSON;
        if (c == '\\') {
            unsigned char esc;
            if (*pos >= len) return NC_JWT_ERR_JSON;
            esc = (unsigned char)s[*pos];
            (*pos)++;
            switch (esc) {
            case '"':  c = '"';  break;
            case '\\': c = '\\'; break;
            case '/':  c = '/';  break;
            case 'b':  c = '\b'; break;
            case 'f':  c = '\f'; break;
            case 'n':  c = '\n'; break;
            case 'r':  c = '\r'; break;
            case 't':  c = '\t'; break;
            case 'u': {
                int h0, h1, h2, h3;
                uint32_t cp;
                if (*pos + 4u > len) return NC_JWT_ERR_JSON;
                h0 = nc_jwt_hex_val((unsigned char)s[*pos]);
                h1 = nc_jwt_hex_val((unsigned char)s[*pos + 1u]);
                h2 = nc_jwt_hex_val((unsigned char)s[*pos + 2u]);
                h3 = nc_jwt_hex_val((unsigned char)s[*pos + 3u]);
                if (h0 < 0 || h1 < 0 || h2 < 0 || h3 < 0) return NC_JWT_ERR_JSON;
                *pos += 4u;
                cp = ((uint32_t)h0 << 12) | ((uint32_t)h1 << 8) | ((uint32_t)h2 << 4) | (uint32_t)h3;
                if (cp >= 0x80u) {
                    /* Encode basic BMP UTF-8 if output buffer present. */
                    if (cp < 0x800u) {
                        if (out && out_cap > 0u) {
                            if (n + 2u >= out_cap) return NC_JWT_ERR_JSON;
                            out[n++] = (char)(0xc0u | (cp >> 6));
                            out[n++] = (char)(0x80u | (cp & 0x3fu));
                        } else {
                            n += 2u;
                        }
                    } else {
                        if (out && out_cap > 0u) {
                            if (n + 3u >= out_cap) return NC_JWT_ERR_JSON;
                            out[n++] = (char)(0xe0u | (cp >> 12));
                            out[n++] = (char)(0x80u | ((cp >> 6) & 0x3fu));
                            out[n++] = (char)(0x80u | (cp & 0x3fu));
                        } else {
                            n += 3u;
                        }
                    }
                    continue;
                }
                c = (unsigned char)cp;
                break;
            }
            default:
                return NC_JWT_ERR_JSON;
            }
        }
        if (out && out_cap > 0u) {
            if (n + 1u >= out_cap) return NC_JWT_ERR_JSON;
            out[n] = (char)c;
        }
        n++;
    }
    return NC_JWT_ERR_JSON;
}

static inline int nc_jwt_parse_json_i64(const char *s, size_t len, size_t *pos, int64_t *out) {
    int neg = 0;
    uint64_t acc = 0u;
    size_t digits = 0u;
    uint64_t limit;

    if (*pos >= len) return NC_JWT_ERR_JSON;
    if (s[*pos] == '-') {
        neg = 1;
        (*pos)++;
    }
    limit = neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
    while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') {
        uint64_t d = (uint64_t)(s[*pos] - '0');
        if (acc > (limit - d) / 10u) return NC_JWT_ERR_JSON;
        acc = acc * 10u + d;
        (*pos)++;
        digits++;
    }
    if (digits == 0u) return NC_JWT_ERR_JSON;
    /* Reject fractional/scientific notation for numeric date claims. */
    if (*pos < len && (s[*pos] == '.' || s[*pos] == 'e' || s[*pos] == 'E')) {
        return NC_JWT_ERR_JSON;
    }
    if (neg) {
        if (acc == (uint64_t)INT64_MAX + 1u) {
            *out = INT64_MIN;
        } else {
            *out = -(int64_t)acc;
        }
    } else {
        *out = (int64_t)acc;
    }
    return NC_JWT_OK;
}

static inline int nc_jwks_skip_json_value(const char *s, size_t len, size_t *pos, int depth) {
    char c;
    if (depth > 16) return NC_JWT_ERR_JSON;
    nc_jwt_skip_ws(s, len, pos);
    if (*pos >= len) return NC_JWT_ERR_JSON;
    c = s[*pos];
    if (c == '"') {
        return nc_jwks_parse_json_string(s, len, pos, NULL, 0u, NULL);
    }
    if (c == '{') {
        (*pos)++;
        nc_jwt_skip_ws(s, len, pos);
        if (*pos < len && s[*pos] == '}') { (*pos)++; return NC_JWT_OK; }
        for (;;) {
            if (nc_jwks_parse_json_string(s, len, pos, NULL, 0u, NULL) != NC_JWT_OK)
                return NC_JWT_ERR_JSON;
            nc_jwt_skip_ws(s, len, pos);
            if (*pos >= len || s[*pos] != ':') return NC_JWT_ERR_JSON;
            (*pos)++;
            if (nc_jwks_skip_json_value(s, len, pos, depth + 1) != NC_JWT_OK)
                return NC_JWT_ERR_JSON;
            nc_jwt_skip_ws(s, len, pos);
            if (*pos >= len) return NC_JWT_ERR_JSON;
            if (s[*pos] == '}') { (*pos)++; return NC_JWT_OK; }
            if (s[*pos] != ',') return NC_JWT_ERR_JSON;
            (*pos)++;
            nc_jwt_skip_ws(s, len, pos);
        }
    }
    if (c == '[') {
        (*pos)++;
        nc_jwt_skip_ws(s, len, pos);
        if (*pos < len && s[*pos] == ']') { (*pos)++; return NC_JWT_OK; }
        for (;;) {
            if (nc_jwks_skip_json_value(s, len, pos, depth + 1) != NC_JWT_OK)
                return NC_JWT_ERR_JSON;
            nc_jwt_skip_ws(s, len, pos);
            if (*pos >= len) return NC_JWT_ERR_JSON;
            if (s[*pos] == ']') { (*pos)++; return NC_JWT_OK; }
            if (s[*pos] != ',') return NC_JWT_ERR_JSON;
            (*pos)++;
            nc_jwt_skip_ws(s, len, pos);
        }
    }
    if (c == 't' && *pos + 4u <= len && memcmp(s + *pos, "true", 4u) == 0) {
        *pos += 4u; return NC_JWT_OK;
    }
    if (c == 'f' && *pos + 5u <= len && memcmp(s + *pos, "false", 5u) == 0) {
        *pos += 5u; return NC_JWT_OK;
    }
    if (c == 'n' && *pos + 4u <= len && memcmp(s + *pos, "null", 4u) == 0) {
        *pos += 4u; return NC_JWT_OK;
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        if (c == '-') (*pos)++;
        if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') return NC_JWT_ERR_JSON;
        while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
        if (*pos < len && s[*pos] == '.') {
            (*pos)++;
            if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') return NC_JWT_ERR_JSON;
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
        }
        if (*pos < len && (s[*pos] == 'e' || s[*pos] == 'E')) {
            (*pos)++;
            if (*pos < len && (s[*pos] == '+' || s[*pos] == '-')) (*pos)++;
            if (*pos >= len || s[*pos] < '0' || s[*pos] > '9') return NC_JWT_ERR_JSON;
            while (*pos < len && s[*pos] >= '0' && s[*pos] <= '9') (*pos)++;
        }
        return NC_JWT_OK;
    }
    return NC_JWT_ERR_JSON;
}

static inline nc_jwt_alg nc_jwt_parse_alg_name(const char *alg_str) {
    if (nc_jwt_ascii_ieq(alg_str, "none")) return NC_JWT_ALG_NONE;
    if (strcmp(alg_str, "HS256") == 0) return NC_JWT_ALG_HS256;
    if (strcmp(alg_str, "EdDSA") == 0) return NC_JWT_ALG_EDDSA;
    return NC_JWT_ALG_UNKNOWN;
}

static inline int nc_jwt_parse_header(const char *json, size_t len, nc_jwt_header *hdr) {
    size_t pos = 0u;
    memset(hdr, 0, sizeof(*hdr));
    nc_jwt_skip_ws(json, len, &pos);
    if (pos >= len || json[pos] != '{') return NC_JWT_ERR_JSON;
    pos++;
    nc_jwt_skip_ws(json, len, &pos);
    if (pos < len && json[pos] == '}') {
        pos++;
        nc_jwt_skip_ws(json, len, &pos);
        return (pos == len) ? NC_JWT_OK : NC_JWT_ERR_JSON;
    }
    for (;;) {
        char key[64];
        int rc;
        nc_jwt_skip_ws(json, len, &pos);
        rc = nc_jwks_parse_json_string(json, len, &pos, key, sizeof(key), NULL);
        if (rc != NC_JWT_OK) return rc;
        nc_jwt_skip_ws(json, len, &pos);
        if (pos >= len || json[pos] != ':') return NC_JWT_ERR_JSON;
        pos++;
        nc_jwt_skip_ws(json, len, &pos);

        if (strcmp(key, "alg") == 0) {
            if (hdr->has_alg) return NC_JWT_ERR_JSON; /* reject duplicate alg */
            rc = nc_jwks_parse_json_string(json, len, &pos, hdr->alg_str, sizeof(hdr->alg_str), NULL);
            if (rc != NC_JWT_OK) return rc;
            hdr->alg = nc_jwt_parse_alg_name(hdr->alg_str);
            hdr->has_alg = 1;
        } else if (strcmp(key, "kid") == 0) {
            if (hdr->has_kid) return NC_JWT_ERR_JSON; /* reject duplicate kid */
            rc = nc_jwks_parse_json_string(json, len, &pos, hdr->kid, sizeof(hdr->kid), NULL);
            if (rc != NC_JWT_OK) return rc;
            hdr->has_kid = 1;
        } else if (strcmp(key, "typ") == 0) {
            if (hdr->has_typ) return NC_JWT_ERR_JSON;
            rc = nc_jwks_parse_json_string(json, len, &pos, hdr->typ, sizeof(hdr->typ), NULL);
            if (rc != NC_JWT_OK) return rc;
            hdr->has_typ = 1;
        } else {
            rc = nc_jwks_skip_json_value(json, len, &pos, 0);
            if (rc != NC_JWT_OK) return rc;
        }

        nc_jwt_skip_ws(json, len, &pos);
        if (pos >= len) return NC_JWT_ERR_JSON;
        if (json[pos] == '}') { pos++; break; }
        if (json[pos] != ',') return NC_JWT_ERR_JSON;
        pos++;
    }
    nc_jwt_skip_ws(json, len, &pos);
    return (pos == len) ? NC_JWT_OK : NC_JWT_ERR_JSON;
}

static inline int nc_jwt_parse_claims(const char *json, size_t len, nc_jwt_claims *cl) {
    size_t pos = 0u;
    memset(cl, 0, sizeof(*cl));
    nc_jwt_skip_ws(json, len, &pos);
    if (pos >= len || json[pos] != '{') return NC_JWT_ERR_JSON;
    pos++;
    nc_jwt_skip_ws(json, len, &pos);
    if (pos < len && json[pos] == '}') {
        pos++;
        nc_jwt_skip_ws(json, len, &pos);
        return (pos == len) ? NC_JWT_OK : NC_JWT_ERR_JSON;
    }
    for (;;) {
        char key[64];
        int rc;
        nc_jwt_skip_ws(json, len, &pos);
        rc = nc_jwks_parse_json_string(json, len, &pos, key, sizeof(key), NULL);
        if (rc != NC_JWT_OK) return rc;
        nc_jwt_skip_ws(json, len, &pos);
        if (pos >= len || json[pos] != ':') return NC_JWT_ERR_JSON;
        pos++;
        nc_jwt_skip_ws(json, len, &pos);

        if (strcmp(key, "iss") == 0) {
            if (cl->has_iss) return NC_JWT_ERR_JSON;
            rc = nc_jwks_parse_json_string(json, len, &pos, cl->iss, sizeof(cl->iss), NULL);
            if (rc != NC_JWT_OK) return rc;
            cl->has_iss = 1;
        } else if (strcmp(key, "sub") == 0) {
            if (cl->has_sub) return NC_JWT_ERR_JSON;
            rc = nc_jwks_parse_json_string(json, len, &pos, cl->sub, sizeof(cl->sub), NULL);
            if (rc != NC_JWT_OK) return rc;
            cl->has_sub = 1;
        } else if (strcmp(key, "jti") == 0) {
            if (cl->has_jti) return NC_JWT_ERR_JSON;
            rc = nc_jwks_parse_json_string(json, len, &pos, cl->jti, sizeof(cl->jti), NULL);
            if (rc != NC_JWT_OK) return rc;
            cl->has_jti = 1;
        } else if (strcmp(key, "aud") == 0) {
            if (cl->has_aud) return NC_JWT_ERR_JSON;
            if (pos >= len) return NC_JWT_ERR_JSON;
            if (json[pos] == '"') {
                rc = nc_jwks_parse_json_string(json, len, &pos,
                                                  cl->aud[0], sizeof(cl->aud[0]), NULL);
                if (rc != NC_JWT_OK) return rc;
                cl->aud_count = 1u;
                cl->has_aud = 1;
            } else if (json[pos] == '[') {
                pos++;
                nc_jwt_skip_ws(json, len, &pos);
                if (pos < len && json[pos] == ']') {
                    pos++;
                } else {
                    for (;;) {
                        nc_jwt_skip_ws(json, len, &pos);
                        if (cl->aud_count >= NC_JWT_MAX_AUD_COUNT) return NC_JWT_ERR_JSON;
                        rc = nc_jwks_parse_json_string(json, len, &pos,
                                                          cl->aud[cl->aud_count],
                                                          sizeof(cl->aud[0]), NULL);
                        if (rc != NC_JWT_OK) return rc;
                        cl->aud_count++;
                        nc_jwt_skip_ws(json, len, &pos);
                        if (pos >= len) return NC_JWT_ERR_JSON;
                        if (json[pos] == ']') { pos++; break; }
                        if (json[pos] != ',') return NC_JWT_ERR_JSON;
                        pos++;
                    }
                }
                cl->has_aud = 1;
            } else {
                return NC_JWT_ERR_JSON;
            }
        } else if (strcmp(key, "exp") == 0) {
            if (cl->has_exp) return NC_JWT_ERR_JSON;
            rc = nc_jwt_parse_json_i64(json, len, &pos, &cl->exp);
            if (rc != NC_JWT_OK) return rc;
            cl->has_exp = 1;
        } else if (strcmp(key, "nbf") == 0) {
            if (cl->has_nbf) return NC_JWT_ERR_JSON;
            rc = nc_jwt_parse_json_i64(json, len, &pos, &cl->nbf);
            if (rc != NC_JWT_OK) return rc;
            cl->has_nbf = 1;
        } else if (strcmp(key, "iat") == 0) {
            if (cl->has_iat) return NC_JWT_ERR_JSON;
            rc = nc_jwt_parse_json_i64(json, len, &pos, &cl->iat);
            if (rc != NC_JWT_OK) return rc;
            cl->has_iat = 1;
        } else {
            rc = nc_jwks_skip_json_value(json, len, &pos, 0);
            if (rc != NC_JWT_OK) return rc;
        }

        nc_jwt_skip_ws(json, len, &pos);
        if (pos >= len) return NC_JWT_ERR_JSON;
        if (json[pos] == '}') { pos++; break; }
        if (json[pos] != ',') return NC_JWT_ERR_JSON;
        pos++;
    }
    nc_jwt_skip_ws(json, len, &pos);
    return (pos == len) ? NC_JWT_OK : NC_JWT_ERR_JSON;
}

/* ---- JWT Validation Options & Validator ---- */

typedef struct {
    int64_t now_sec;
    int64_t clock_skew_sec;
    const char *required_iss;
    const char *required_aud;
    uint32_t allowed_alg_mask;
    int require_exp;
    int require_nbf;
    int require_iat;
    int require_kid;
    int (*ed25519_verify_fn)(const uint8_t sig[64], const uint8_t pk[32],
                             const uint8_t *msg, size_t mlen);
} nc_jwt_validate_opts;

static inline int nc_jwt_validate(const char *token,
                                      size_t token_len,
                                      const nc_jwks_keyring *ring,
                                      const nc_jwt_validate_opts *opts,
                                      nc_jwt_header *hdr_out,
                                      nc_jwt_claims *claims_out) {
    const char *dot1 = NULL;
    const char *dot2 = NULL;
    size_t i;
    size_t h_b64_len, p_b64_len, s_b64_len, signing_len;
    uint8_t h_buf[512];
    size_t h_len = 0u;
    uint8_t p_buf[4096];
    size_t p_len = 0u;
    uint8_t s_buf[128];
    size_t s_len = 0u;
    nc_jwt_header hdr;
    nc_jwt_claims cl;
    uint32_t allowed_mask;
    const nc_jwks_key *key = NULL;
    int64_t skew = 0;
    int rc;

    if (!token || !ring || !opts) return NC_JWT_ERR_NULL;
    if (token_len == 0u) return NC_JWT_ERR_FORMAT;

    /* Split into strictly 3 non-empty dot-separated parts. */
    for (i = 0u; i < token_len; i++) {
        if (token[i] == '.') {
            if (!dot1) {
                dot1 = token + i;
            } else if (!dot2) {
                dot2 = token + i;
            } else {
                return NC_JWT_ERR_FORMAT; /* >2 dots */
            }
        }
    }
    if (!dot1 || !dot2) return NC_JWT_ERR_FORMAT;
    h_b64_len = (size_t)(dot1 - token);
    p_b64_len = (size_t)(dot2 - (dot1 + 1));
    s_b64_len = (size_t)((token + token_len) - (dot2 + 1));
    if (h_b64_len == 0u || p_b64_len == 0u || s_b64_len == 0u) {
        return NC_JWT_ERR_FORMAT;
    }
    signing_len = (size_t)(dot2 - token);

    /* Decode & parse header JSON. */
    rc = nc_jwt_base64url_decode(token, h_b64_len, h_buf, sizeof(h_buf) - 1u, &h_len);
    if (rc != NC_JWT_OK) return rc;
    h_buf[h_len] = '\0';

    rc = nc_jwt_parse_header((const char *)h_buf, h_len, &hdr);
    if (rc != NC_JWT_OK) return rc;

    if (!hdr.has_alg || hdr.alg_str[0] == '\0') return NC_JWT_ERR_ALG_MISSING;
    if (hdr.alg == NC_JWT_ALG_NONE) return NC_JWT_ERR_ALG_NONE;

    allowed_mask = opts->allowed_alg_mask ? opts->allowed_alg_mask : NC_JWT_ALG_MASK_ALL;
    if (hdr.alg == NC_JWT_ALG_UNKNOWN || (allowed_mask & (1u << (unsigned)hdr.alg)) == 0u) {
        return NC_JWT_ERR_ALG_DISALLOWED;
    }

    /* Key lookup by kid (or unique matching key when kid is optional). */
    if (hdr.has_kid && hdr.kid[0] != '\0') {
        key = nc_jwks_lookup(ring, hdr.kid);
        if (!key) return NC_JWT_ERR_KEY_NOT_FOUND;
    } else {
        size_t match_count = 0u;
        if (opts->require_kid) return NC_JWT_ERR_KEY_NOT_FOUND;
        for (i = 0u; i < NC_JWKS_MAX_KEYS; i++) {
            if (ring->keys[i].active && !ring->keys[i].revoked && ring->keys[i].alg == hdr.alg) {
                key = &ring->keys[i];
                match_count++;
            }
        }
        if (match_count != 1u) return NC_JWT_ERR_KEY_NOT_FOUND;
    }

    if (key->revoked) return NC_JWT_ERR_KEY_REVOKED;

    /* Strict algorithm-confusion defense: key type MUST match header alg. */
    if (key->alg != hdr.alg) return NC_JWT_ERR_ALG_MISMATCH;
    if (hdr.alg == NC_JWT_ALG_HS256 && key->kty != NC_JWKS_KTY_OCT) {
        return NC_JWT_ERR_ALG_MISMATCH;
    }
    if (hdr.alg == NC_JWT_ALG_EDDSA &&
        (key->kty != NC_JWKS_KTY_OKP_ED25519 || key->key_len != 32u)) {
        return NC_JWT_ERR_ALG_MISMATCH;
    }

    /* Decode signature and verify cryptographically. */
    rc = nc_jwt_base64url_decode(dot2 + 1, s_b64_len, s_buf, sizeof(s_buf), &s_len);
    if (rc != NC_JWT_OK) return rc;

    if (hdr.alg == NC_JWT_ALG_HS256) {
        uint8_t expected[32];
        if (s_len != 32u) return NC_JWT_ERR_SIG_LEN;
        nc_jwt_hmac_sha256(key->key_bytes, key->key_len,
                               (const uint8_t *)token, signing_len, expected);
        if (!nc_jwt_ct_eq(expected, s_buf, 32u)) {
            nc_jwt_wipe(expected, sizeof(expected));
            return NC_JWT_ERR_SIG;
        }
        nc_jwt_wipe(expected, sizeof(expected));
    } else if (hdr.alg == NC_JWT_ALG_EDDSA) {
        int (*vfn)(const uint8_t sig[64], const uint8_t pk[32],
                   const uint8_t *msg, size_t mlen);
        if (s_len != 64u) return NC_JWT_ERR_SIG_LEN;
        vfn = opts->ed25519_verify_fn ? opts->ed25519_verify_fn : nc_jwt_ed25519_verify;
        if (vfn(s_buf, key->key_bytes, (const uint8_t *)token, signing_len) != 0) {
            return NC_JWT_ERR_SIG;
        }
    } else {
        return NC_JWT_ERR_ALG_DISALLOWED;
    }

    /* Decode & parse payload JSON claims. */
    rc = nc_jwt_base64url_decode(dot1 + 1, p_b64_len, p_buf, sizeof(p_buf) - 1u, &p_len);
    if (rc != NC_JWT_OK) return rc;
    p_buf[p_len] = '\0';

    rc = nc_jwt_parse_claims((const char *)p_buf, p_len, &cl);
    if (rc != NC_JWT_OK) return rc;

    /* Enforce time-based claims with configurable clock skew. */
    skew = (opts->clock_skew_sec > 0) ? opts->clock_skew_sec : 0;

    if (opts->require_exp && !cl.has_exp) return NC_JWT_ERR_EXPIRED;
    if (cl.has_exp && (opts->now_sec - skew) >= cl.exp) return NC_JWT_ERR_EXPIRED;

    if (opts->require_nbf && !cl.has_nbf) return NC_JWT_ERR_NOT_BEFORE;
    if (cl.has_nbf && (opts->now_sec + skew) < cl.nbf) return NC_JWT_ERR_NOT_BEFORE;

    if (opts->require_iat && !cl.has_iat) return NC_JWT_ERR_IAT_FUTURE;
    if (cl.has_iat && (opts->now_sec + skew) < cl.iat) return NC_JWT_ERR_IAT_FUTURE;

    /* Enforce required iss / aud. */
    if (opts->required_iss) {
        if (!cl.has_iss || strcmp(cl.iss, opts->required_iss) != 0) {
            return NC_JWT_ERR_ISS;
        }
    }
    if (opts->required_aud) {
        int matched = 0;
        if (!cl.has_aud) return NC_JWT_ERR_AUD;
        for (i = 0u; i < cl.aud_count; i++) {
            if (strcmp(cl.aud[i], opts->required_aud) == 0) {
                matched = 1;
                break;
            }
        }
        if (!matched) return NC_JWT_ERR_AUD;
    }

    if (hdr_out) *hdr_out = hdr;
    if (claims_out) *claims_out = cl;
    return NC_JWT_OK;
}

/* ---- JWT Signers (HS256 & EdDSA) ---- */

static inline int nc_jwt_build_header_json(const char *alg, const char *kid,
                                               char *out, size_t out_cap, size_t *out_len) {
    int n;
    if (kid && kid[0] != '\0') {
        n = snprintf(out, out_cap, "{\"alg\":\"%s\",\"typ\":\"JWT\",\"kid\":\"%s\"}", alg, kid);
    } else {
        n = snprintf(out, out_cap, "{\"alg\":\"%s\",\"typ\":\"JWT\"}", alg);
    }
    if (n < 0 || (size_t)n >= out_cap) return NC_JWT_ERR_BUF_TOO_SMALL;
    if (out_len) *out_len = (size_t)n;
    return NC_JWT_OK;
}

static inline int nc_jwt_sign_hs256(const char *kid,
                                        const uint8_t *secret, size_t secret_len,
                                        const char *payload_json,
                                        char *out, size_t out_cap, size_t *out_len) {
    char hdr_json[160];
    size_t hdr_json_len = 0u;
    size_t h_len = 0u, p_len = 0u, s_len = 0u;
    size_t payload_len;
    uint8_t mac[32];
    int rc;

    if (!secret || secret_len == 0u || !payload_json || !out) return NC_JWT_ERR_NULL;
    rc = nc_jwt_build_header_json("HS256", kid, hdr_json, sizeof(hdr_json), &hdr_json_len);
    if (rc != NC_JWT_OK) return rc;

    rc = nc_jwt_base64url_encode((const uint8_t *)hdr_json, hdr_json_len, out, out_cap, &h_len);
    if (rc != NC_JWT_OK) return rc;
    if (h_len + 1u >= out_cap) return NC_JWT_ERR_BUF_TOO_SMALL;
    out[h_len] = '.';

    payload_len = strlen(payload_json);
    rc = nc_jwt_base64url_encode((const uint8_t *)payload_json, payload_len,
                                     out + h_len + 1u, out_cap - (h_len + 1u), &p_len);
    if (rc != NC_JWT_OK) return rc;

    nc_jwt_hmac_sha256(secret, secret_len, (const uint8_t *)out, h_len + 1u + p_len, mac);
    if (h_len + 1u + p_len + 1u >= out_cap) {
        nc_jwt_wipe(mac, sizeof(mac));
        return NC_JWT_ERR_BUF_TOO_SMALL;
    }
    out[h_len + 1u + p_len] = '.';
    rc = nc_jwt_base64url_encode(mac, sizeof(mac),
                                     out + h_len + 1u + p_len + 1u,
                                     out_cap - (h_len + 1u + p_len + 1u), &s_len);
    nc_jwt_wipe(mac, sizeof(mac));
    if (rc != NC_JWT_OK) return rc;
    if (out_len) *out_len = h_len + 1u + p_len + 1u + s_len;
    return NC_JWT_OK;
}

static inline int nc_jwt_sign_eddsa(const char *kid,
                                        const uint8_t seed[32],
                                        const char *payload_json,
                                        char *out, size_t out_cap, size_t *out_len) {
    char hdr_json[160];
    size_t hdr_json_len = 0u;
    size_t h_len = 0u, p_len = 0u, s_len = 0u;
    size_t payload_len;
    uint8_t sig[64];
    int rc;

    if (!seed || !payload_json || !out) return NC_JWT_ERR_NULL;
    rc = nc_jwt_build_header_json("EdDSA", kid, hdr_json, sizeof(hdr_json), &hdr_json_len);
    if (rc != NC_JWT_OK) return rc;

    rc = nc_jwt_base64url_encode((const uint8_t *)hdr_json, hdr_json_len, out, out_cap, &h_len);
    if (rc != NC_JWT_OK) return rc;
    if (h_len + 1u >= out_cap) return NC_JWT_ERR_BUF_TOO_SMALL;
    out[h_len] = '.';

    payload_len = strlen(payload_json);
    rc = nc_jwt_base64url_encode((const uint8_t *)payload_json, payload_len,
                                     out + h_len + 1u, out_cap - (h_len + 1u), &p_len);
    if (rc != NC_JWT_OK) return rc;

    nc_jwt_ed25519_sign(sig, seed, (const uint8_t *)out, h_len + 1u + p_len);
    if (h_len + 1u + p_len + 1u >= out_cap) {
        nc_jwt_wipe(sig, sizeof(sig));
        return NC_JWT_ERR_BUF_TOO_SMALL;
    }
    out[h_len + 1u + p_len] = '.';
    rc = nc_jwt_base64url_encode(sig, sizeof(sig),
                                     out + h_len + 1u + p_len + 1u,
                                     out_cap - (h_len + 1u + p_len + 1u), &s_len);
    nc_jwt_wipe(sig, sizeof(sig));
    if (rc != NC_JWT_OK) return rc;
    if (out_len) *out_len = h_len + 1u + p_len + 1u + s_len;
    return NC_JWT_OK;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_JWT_JWKS_H */
