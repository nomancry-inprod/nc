/* X-Wing, draft-connolly-cfrg-xwing-kem-11, section 5.
 * The portable primitives come from mlkem-native and Monocypher.
 */

enum {
    NC_XWING_MLKEM_PK = 1184,
    NC_XWING_MLKEM_SK = 2400,
    NC_XWING_MLKEM_CT = 1088
};

static inline void nc_xwing_expand(const uint8_t seed[32], uint8_t pk[1216],
                                    uint8_t mlkem_sk[2400], uint8_t x25519_sk[32]) {
    uint8_t expanded[96];
    nc_mlkem_native_shake256(expanded, sizeof(expanded), seed, 32);
    int status = nc_mlkem_native_keypair_derand(pk, mlkem_sk, expanded);
    memcpy(x25519_sk, expanded + 64, 32);
    nc_zeroize(expanded, sizeof(expanded));
    if (status != 0) {
        nc_zeroize(mlkem_sk, NC_XWING_MLKEM_SK);
        nc_zeroize(x25519_sk, 32);
        fputs("NC X-WING KEY EXPANSION FAILED\n", stderr);
        exit(108);
    }
    crypto_x25519_public_key(pk + NC_XWING_MLKEM_PK, x25519_sk);
}

static inline void nc_xwing_keygen_derand(uint8_t pk[1216], const uint8_t seed[32]) {
    uint8_t mlkem_sk[NC_XWING_MLKEM_SK];
    uint8_t x25519_sk[32];
    nc_xwing_expand(seed, pk, mlkem_sk, x25519_sk);
    nc_zeroize(mlkem_sk, sizeof(mlkem_sk));
    nc_zeroize(x25519_sk, sizeof(x25519_sk));
}

static inline void nc_xwing_combine(uint8_t ss[32], const uint8_t ss_m[32],
                                     const uint8_t ss_x[32], const uint8_t ct_x[32],
                                     const uint8_t pk_x[32]) {
    static const uint8_t label[6] = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};
    uint8_t input[4 * 32 + sizeof(label)];
    memcpy(input, ss_m, 32);
    memcpy(input + 32, ss_x, 32);
    memcpy(input + 64, ct_x, 32);
    memcpy(input + 96, pk_x, 32);
    memcpy(input + 128, label, sizeof(label));
    nc_mlkem_native_sha3_256(ss, input, sizeof(input));
    nc_zeroize(input, sizeof(input));
}

static inline int nc_xwing_encaps_derand(uint8_t ct[1120], uint8_t ss[32],
                                         const uint8_t pk[1216], const uint8_t seed[64]) {
    uint8_t ss_m[32];
    int status = nc_mlkem_native_enc_derand(ct, ss_m, pk, seed);
    if (status == 0) {
        uint8_t ss_x[32];
        uint8_t *ct_x = ct + NC_XWING_MLKEM_CT;
        const uint8_t *pk_x = pk + NC_XWING_MLKEM_PK;
        crypto_x25519_public_key(ct_x, seed + 32);
        crypto_x25519(ss_x, seed + 32, pk_x);
        nc_xwing_combine(ss, ss_m, ss_x, ct_x, pk_x);
        nc_zeroize(ss_x, sizeof(ss_x));
    }
    nc_zeroize(ss_m, sizeof(ss_m));
    return status;
}

static inline void nc_xwing_decaps(uint8_t ss[32], const uint8_t ct[1120],
                                   const uint8_t seed[32]) {
    uint8_t pk[1216];
    uint8_t mlkem_sk[NC_XWING_MLKEM_SK];
    uint8_t x25519_sk[32];
    uint8_t ss_m[32];
    uint8_t ss_x[32];
    nc_xwing_expand(seed, pk, mlkem_sk, x25519_sk);
    int status = nc_mlkem_native_dec(ss_m, ct, mlkem_sk);
    nc_zeroize(mlkem_sk, sizeof(mlkem_sk));
    if (status != 0) {
        nc_zeroize(x25519_sk, sizeof(x25519_sk));
        nc_zeroize(ss_m, sizeof(ss_m));
        fputs("NC X-WING DECAPSULATION FAILED\n", stderr);
        exit(108);
    }
    const uint8_t *ct_x = ct + NC_XWING_MLKEM_CT;
    crypto_x25519(ss_x, x25519_sk, ct_x);
    nc_zeroize(x25519_sk, sizeof(x25519_sk));
    nc_xwing_combine(ss, ss_m, ss_x, ct_x, pk + NC_XWING_MLKEM_PK);
    nc_zeroize(ss_m, sizeof(ss_m));
    nc_zeroize(ss_x, sizeof(ss_x));
}
