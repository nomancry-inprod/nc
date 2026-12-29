/* Included after nc_hybrid_sig_core.h and codegen's fixed-width types. */

static inline nc_struct_HybridSigKeyPair nc_crypto_hybrid_sig_keygen(void) {
    uint8_t ed_seed[32];
    uint8_t ml_seed[32];
    nc_struct_HybridSigKeyPair result;
    nc_csprng_fill(ed_seed, sizeof(ed_seed));
    nc_csprng_fill(ml_seed, sizeof(ml_seed));
    int status = nc_hybrid_sig_keypair_derand(
        result.public_key.data, result.private_key.value.data, ed_seed, ml_seed);
    nc_zeroize(ed_seed, sizeof(ed_seed));
    nc_zeroize(ml_seed, sizeof(ml_seed));
    if (status != NC_HYBRID_SIG_OK) {
        nc_zeroize(&result, sizeof(result));
        fputs("NC HYBRID ED25519+ML-DSA-65 KEY GENERATION FAILED\n", stderr);
        exit(108);
    }
    return result;
}

static inline nc_res_bytes_3381_str nc_crypto_hybrid_sig_sign(
    nc_secret_bytes_4064 private_key, const char *msg) {
    uint8_t rnd[32];
    nc_res_bytes_3381_str result = {0};
    const uint8_t *m = (const uint8_t *)(msg ? msg : "");
    size_t mlen = msg ? strlen(msg) : 0;
    nc_csprng_fill(rnd, sizeof(rnd));
    int status = nc_hybrid_sig_sign_internal(
        result.data.ok.data, m, mlen, private_key.value.data, rnd);
    nc_zeroize(rnd, sizeof(rnd));
    nc_zeroize(&private_key, sizeof(private_key));
    if (status != NC_HYBRID_SIG_OK) {
        nc_zeroize(&result, sizeof(result));
        result.data.err = "hybrid Ed25519+ML-DSA-65 signing failed";
    } else {
        result.is_ok = true;
    }
    return result;
}

static inline bool nc_crypto_hybrid_sig_verify(
    nc_bytes_1984 public_key, const char *msg, nc_bytes_3381 sig) {
    const uint8_t *m = (const uint8_t *)(msg ? msg : "");
    size_t mlen = msg ? strlen(msg) : 0;
    return nc_hybrid_sig_verify_bytes(
               sig.data, sizeof(sig.data), m, mlen,
               public_key.data, sizeof(public_key.data)) == NC_HYBRID_SIG_OK;
}
