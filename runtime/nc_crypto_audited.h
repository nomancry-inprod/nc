/* Audited C99 cryptography layer for Nomancry.
 *
 * Routes BLAKE2b (RFC 7693), XChaCha20-Poly1305 AEAD (draft-irtf-cfrg-xchacha),
 * Argon2 password KDF (RFC 9106), constant-time verification, and secret
 * memory zeroization through vendored Monocypher 4.0.2
 * (runtime/vendor/monocypher.h, commit 0d85f98c9d9b0227e42cf795cb527dff372b40a4).
 *
 * Optional libsodium Argon2id backend:
 *   Compile with -DNC_USE_LIBSODIUM=1 and link -lsodium to delegate
 *   NC_ARGON2_ID to libsodium's crypto_pwhash().
 *
 * Strict ISO C99: compiles cleanly under -std=c99 -Wall -Wextra -Werror.
 * Note: requires linking runtime/vendor/monocypher.c into the binary.
 */

#ifndef NC_CRYPTO_AUDITED_H
#define NC_CRYPTO_AUDITED_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "vendor/monocypher.h"

#ifdef NC_USE_LIBSODIUM
#include <sodium.h>
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define NC_BLAKE2B_MAX_OUT   64U
#define NC_BLAKE2B_MAX_KEY   64U
#define NC_BLAKE2B_256_LEN   32U

#define NC_AEAD_KEY_LEN      32U
#define NC_AEAD_NONCE_LEN    24U
#define NC_AEAD_TAG_LEN      16U

#define NC_ARGON2_D          CRYPTO_ARGON2_D
#define NC_ARGON2_I          CRYPTO_ARGON2_I
#define NC_ARGON2_ID         CRYPTO_ARGON2_ID

/* OWASP / RFC 9106 baseline parameters for interactive password hashing:
 * 64 MiB memory, 3 passes, 1 lane (Monocypher is single-threaded). */
#define NC_ARGON2_DEFAULT_ALG    NC_ARGON2_ID
#define NC_ARGON2_DEFAULT_BLOCKS 65536U
#define NC_ARGON2_DEFAULT_PASSES 3U
#define NC_ARGON2_DEFAULT_LANES  1U

#define NC_ARGON2_MIN_HASH_LEN   4U
#define NC_ARGON2_MIN_SALT_LEN   8U

#define NC_CRYPTO_OK             0
#define NC_CRYPTO_ERR_ARGS      (-1)
#define NC_CRYPTO_ERR_AUTH      (-2)
#define NC_CRYPTO_ERR_OOM       (-3)
#define NC_CRYPTO_ERR_OVERFLOW  (-4)

/* ---- Constant-time comparison & secure zeroization ---- */

static inline void nc_audited_zeroize(void *secret, size_t len) {
    if (!secret || len == 0U) {
        return;
    }
    crypto_wipe(secret, len);
}

/* Returns 0 if equal, -1 otherwise. Uses Monocypher's audited fixed-size
 * comparators for 16, 32, and 64 byte buffers and a branch-free loop
 * for arbitrary lengths. */
static inline int nc_audited_ct_eq(const void *a, const void *b, size_t len) {
    if (len == 0U) {
        return 0;
    }
    if (!a || !b) {
        return -1;
    }
    if (len == 16U) {
        return crypto_verify16((const uint8_t *)a, (const uint8_t *)b);
    }
    if (len == 32U) {
        return crypto_verify32((const uint8_t *)a, (const uint8_t *)b);
    }
    if (len == 64U) {
        return crypto_verify64((const uint8_t *)a, (const uint8_t *)b);
    }
    const uint8_t *pa = (const uint8_t *)a;
    const uint8_t *pb = (const uint8_t *)b;
    uint8_t diff = 0U;
    for (size_t i = 0; i < len; i++) {
        diff |= (uint8_t)(pa[i] ^ pb[i]);
    }
    return diff == 0U ? 0 : -1;
}

/* ---- BLAKE2b (RFC 7693) via Monocypher ---- */

static inline int nc_audited_blake2b(uint8_t *out, size_t out_len,
                                         const uint8_t *msg, size_t msg_len) {
    if (!out || out_len == 0U || out_len > NC_BLAKE2B_MAX_OUT) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (!msg && msg_len > 0U) {
        return NC_CRYPTO_ERR_ARGS;
    }
    crypto_blake2b(out, out_len, msg, msg_len);
    return NC_CRYPTO_OK;
}

static inline int nc_audited_blake2b_keyed(uint8_t *out, size_t out_len,
                                               const uint8_t *key, size_t key_len,
                                               const uint8_t *msg, size_t msg_len) {
    if (!out || out_len == 0U || out_len > NC_BLAKE2B_MAX_OUT) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (key_len > NC_BLAKE2B_MAX_KEY) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (!key && key_len > 0U) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (!msg && msg_len > 0U) {
        return NC_CRYPTO_ERR_ARGS;
    }
    crypto_blake2b_keyed(out, out_len, key, key_len, msg, msg_len);
    return NC_CRYPTO_OK;
}

static inline void nc_audited_blake2b_256(uint8_t out[NC_BLAKE2B_256_LEN],
                                              const uint8_t *msg, size_t msg_len,
                                              const uint8_t *key, size_t key_len) {
    if (key && key_len > 0U) {
        size_t klen = key_len > NC_BLAKE2B_MAX_KEY ? NC_BLAKE2B_MAX_KEY : key_len;
        crypto_blake2b_keyed(out, NC_BLAKE2B_256_LEN, key, klen, msg, msg_len);
    } else {
        crypto_blake2b(out, NC_BLAKE2B_256_LEN, msg, msg_len);
    }
}

typedef crypto_blake2b_ctx nc_audited_blake2b_ctx;

static inline int nc_audited_blake2b_init(nc_audited_blake2b_ctx *ctx,
                                              size_t out_len) {
    if (!ctx || out_len == 0U || out_len > NC_BLAKE2B_MAX_OUT) {
        return NC_CRYPTO_ERR_ARGS;
    }
    crypto_blake2b_init(ctx, out_len);
    return NC_CRYPTO_OK;
}

static inline int nc_audited_blake2b_keyed_init(nc_audited_blake2b_ctx *ctx,
                                                    size_t out_len,
                                                    const uint8_t *key, size_t key_len) {
    if (!ctx || out_len == 0U || out_len > NC_BLAKE2B_MAX_OUT) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (key_len > NC_BLAKE2B_MAX_KEY || (!key && key_len > 0U)) {
        return NC_CRYPTO_ERR_ARGS;
    }
    crypto_blake2b_keyed_init(ctx, out_len, key, key_len);
    return NC_CRYPTO_OK;
}

static inline void nc_audited_blake2b_update(nc_audited_blake2b_ctx *ctx,
                                                 const uint8_t *msg, size_t msg_len) {
    if (!ctx || (!msg && msg_len > 0U)) {
        return;
    }
    crypto_blake2b_update(ctx, msg, msg_len);
}

static inline void nc_audited_blake2b_final(nc_audited_blake2b_ctx *ctx,
                                                uint8_t *out) {
    if (!ctx || !out) {
        return;
    }
    crypto_blake2b_final(ctx, out);
    crypto_wipe(ctx, sizeof(*ctx));
}

/* ---- XChaCha20-Poly1305 AEAD via Monocypher ---- */

static inline int nc_audited_aead_encrypt(
    uint8_t *cipher_text,
    uint8_t mac[NC_AEAD_TAG_LEN],
    const uint8_t key[NC_AEAD_KEY_LEN],
    const uint8_t nonce[NC_AEAD_NONCE_LEN],
    const uint8_t *ad, size_t ad_len,
    const uint8_t *plain_text, size_t text_size) {
    if (!mac || !key || !nonce) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (text_size > 0U && (!cipher_text || !plain_text)) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (ad_len > 0U && !ad) {
        return NC_CRYPTO_ERR_ARGS;
    }
    crypto_aead_lock(cipher_text, mac, key, nonce, ad, ad_len, plain_text, text_size);
    return NC_CRYPTO_OK;
}

/* Decrypts and verifies XChaCha20-Poly1305 ciphertext.
 * On authentication failure, wipes plain_text (if non-empty) and returns
 * NC_CRYPTO_ERR_AUTH so unauthenticated data never escapes. */
static inline int nc_audited_aead_decrypt(
    uint8_t *plain_text,
    const uint8_t mac[NC_AEAD_TAG_LEN],
    const uint8_t key[NC_AEAD_KEY_LEN],
    const uint8_t nonce[NC_AEAD_NONCE_LEN],
    const uint8_t *ad, size_t ad_len,
    const uint8_t *cipher_text, size_t text_size) {
    if (!mac || !key || !nonce) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (text_size > 0U && (!plain_text || !cipher_text)) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (ad_len > 0U && !ad) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (crypto_aead_unlock(plain_text, mac, key, nonce, ad, ad_len,
                           cipher_text, text_size) != 0) {
        if (plain_text && text_size > 0U) {
            crypto_wipe(plain_text, text_size);
        }
        return NC_CRYPTO_ERR_AUTH;
    }
    return NC_CRYPTO_OK;
}

/* ---- Memory-hard password KDF (Argon2) via Monocypher ---- */

typedef struct {
    uint32_t algorithm; /* NC_ARGON2_D, NC_ARGON2_I, or NC_ARGON2_ID */
    uint32_t nb_blocks; /* memory size in KiB, >= 8 * nb_lanes */
    uint32_t nb_passes; /* iteration count, >= 1 */
    uint32_t nb_lanes;  /* parallelism degree, >= 1 */
} nc_crypto_kdf_argon2_params;

static inline nc_crypto_kdf_argon2_params nc_crypto_kdf_argon2_default_params(void) {
    nc_crypto_kdf_argon2_params p;
    p.algorithm = NC_ARGON2_DEFAULT_ALG;
    p.nb_blocks = NC_ARGON2_DEFAULT_BLOCKS;
    p.nb_passes = NC_ARGON2_DEFAULT_PASSES;
    p.nb_lanes  = NC_ARGON2_DEFAULT_LANES;
    return p;
}

static inline int nc_crypto_kdf_argon2_ex(
    uint8_t *out, uint32_t out_len,
    const uint8_t *password, uint32_t password_len,
    const uint8_t *salt, uint32_t salt_len,
    const uint8_t *key, uint32_t key_len,
    const uint8_t *ad, uint32_t ad_len,
    const nc_crypto_kdf_argon2_params *params) {
    if (!out || out_len < NC_ARGON2_MIN_HASH_LEN) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (!password && password_len > 0U) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (!salt || salt_len < NC_ARGON2_MIN_SALT_LEN) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if ((!key && key_len > 0U) || (!ad && ad_len > 0U)) {
        return NC_CRYPTO_ERR_ARGS;
    }

    nc_crypto_kdf_argon2_params p = params ? *params : nc_crypto_kdf_argon2_default_params();
    if (p.algorithm != NC_ARGON2_D &&
        p.algorithm != NC_ARGON2_I &&
        p.algorithm != NC_ARGON2_ID) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (p.nb_lanes == 0U || p.nb_passes == 0U) {
        return NC_CRYPTO_ERR_ARGS;
    }
    if (p.nb_lanes > UINT32_MAX / 8U || p.nb_blocks < 8U * p.nb_lanes) {
        return NC_CRYPTO_ERR_ARGS;
    }
    /* Bound work_area to < 4 GiB so nb_blocks * 1024 never overflows uint32_t or size_t. */
    if (p.nb_blocks > UINT32_MAX / 1024U) {
        return NC_CRYPTO_ERR_OVERFLOW;
    }

#ifdef NC_USE_LIBSODIUM
    /* Optional libsodium Argon2id fast path (no key/ad extras; requires crypto_pwhash_SALTBYTES). */
    if (p.algorithm == NC_ARGON2_ID && key_len == 0U && ad_len == 0U &&
        salt_len == crypto_pwhash_SALTBYTES) {
        size_t memlimit = (size_t)p.nb_blocks * 1024U;
        if (crypto_pwhash(out, (unsigned long long)out_len,
                          (const char *)(password ? password : (const uint8_t *)""),
                          (unsigned long long)password_len,
                          salt,
                          (unsigned long long)p.nb_passes,
                          memlimit,
                          crypto_pwhash_ALG_ARGON2ID13) == 0) {
            return NC_CRYPTO_OK;
        }
        return NC_CRYPTO_ERR_OOM;
    }
#endif

    size_t work_bytes = (size_t)p.nb_blocks * 1024U;
    void *work_area = malloc(work_bytes);
    if (!work_area) {
        return NC_CRYPTO_ERR_OOM;
    }

    crypto_argon2_config cfg;
    cfg.algorithm = p.algorithm;
    cfg.nb_blocks = p.nb_blocks;
    cfg.nb_passes = p.nb_passes;
    cfg.nb_lanes  = p.nb_lanes;

    crypto_argon2_inputs inputs;
    inputs.pass      = password ? password : (const uint8_t *)"";
    inputs.salt      = salt;
    inputs.pass_size = password_len;
    inputs.salt_size = salt_len;

    crypto_argon2_extras extras;
    extras.key      = key;
    extras.ad       = ad;
    extras.key_size = key_len;
    extras.ad_size  = ad_len;

    crypto_argon2(out, out_len, work_area, cfg, inputs, extras);

    crypto_wipe(work_area, work_bytes);
    free(work_area);
    return NC_CRYPTO_OK;
}

static inline int nc_crypto_kdf_argon2(
    uint8_t *out, uint32_t out_len,
    const uint8_t *password, uint32_t password_len,
    const uint8_t *salt, uint32_t salt_len,
    const nc_crypto_kdf_argon2_params *params) {
    return nc_crypto_kdf_argon2_ex(out, out_len,
                                       password, password_len,
                                       salt, salt_len,
                                       NULL, 0U, NULL, 0U,
                                       params);
}

/* Constant-time password verification against an expected Argon2 hash.
 * Always wipes the derived candidate buffer before returning.
 * Returns NC_CRYPTO_OK (0) on match, NC_CRYPTO_ERR_AUTH (-2) on mismatch. */
static inline int nc_crypto_kdf_argon2_verify(
    const uint8_t *expected_hash, uint32_t hash_len,
    const uint8_t *password, uint32_t password_len,
    const uint8_t *salt, uint32_t salt_len,
    const nc_crypto_kdf_argon2_params *params) {
    if (!expected_hash || hash_len < NC_ARGON2_MIN_HASH_LEN) {
        return NC_CRYPTO_ERR_ARGS;
    }
    uint8_t *candidate = (uint8_t *)malloc((size_t)hash_len);
    if (!candidate) {
        return NC_CRYPTO_ERR_OOM;
    }
    int rc = nc_crypto_kdf_argon2(candidate, hash_len,
                                      password, password_len,
                                      salt, salt_len, params);
    if (rc == NC_CRYPTO_OK) {
        rc = (nc_audited_ct_eq(candidate, expected_hash, (size_t)hash_len) == 0)
                 ? NC_CRYPTO_OK
                 : NC_CRYPTO_ERR_AUTH;
    }
    crypto_wipe(candidate, (size_t)hash_len);
    free(candidate);
    return rc;
}

#ifdef __cplusplus
}
#endif

#endif /* NC_CRYPTO_AUDITED_H */
