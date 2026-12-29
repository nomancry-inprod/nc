/* Included after the X-Wing primitives and codegen's fixed-width types. */

static inline nc_struct_XWingKeyPair nc_crypto_xwing_keygen(void) {
    nc_struct_XWingKeyPair result;
    nc_csprng_fill(result.private_key.value.data, sizeof(result.private_key.value.data));
    nc_xwing_keygen_derand(result.public_key.data, result.private_key.value.data);
    return result;
}

static inline nc_res_XWingEncapsulation_str
nc_crypto_xwing_encapsulate(nc_bytes_1216 public_key) {
    uint8_t seed[64];
    nc_res_XWingEncapsulation_str result = {0};
    nc_csprng_fill(seed, sizeof(seed));
    int status = nc_xwing_encaps_derand(
        result.data.ok.ciphertext.data, result.data.ok.shared_secret.value.data,
        public_key.data, seed);
    nc_zeroize(seed, sizeof(seed));
    if (status != 0) {
        nc_zeroize(&result, sizeof(result));
        result.data.err = "invalid X-Wing encapsulation key";
    } else {
        result.is_ok = true;
    }
    return result;
}

static inline nc_secret_bytes_32 nc_crypto_xwing_decapsulate(
    nc_secret_bytes_32 key, nc_bytes_1120 ciphertext) {
    nc_secret_bytes_32 result;
    nc_xwing_decaps(result.value.data, ciphertext.data, key.value.data);
    nc_zeroize(&key, sizeof(key));
    return result;
}
