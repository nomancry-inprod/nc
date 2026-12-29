/* Included after codegen's fixed-width bytes, secret, and result types. */

static inline nc_struct_MlKem768KeyPair nc_crypto_mlkem768_keygen(void) {
    uint8_t coins[64];
    nc_struct_MlKem768KeyPair result;
    nc_csprng_fill(coins, sizeof(coins));
    int status = nc_mlkem_native_keypair_derand(
        result.public_key.data, result.private_key.value.data, coins);
    nc_zeroize(coins, sizeof(coins));
    if (status != 0) {
        nc_zeroize(&result, sizeof(result));
        fputs("NC ML-KEM KEY GENERATION FAILED\n", stderr);
        exit(108);
    }
    return result;
}

static inline nc_res_MlKem768Encapsulation_str
nc_crypto_mlkem768_encapsulate(nc_bytes_1184 public_key) {
    uint8_t coins[32];
    nc_res_MlKem768Encapsulation_str result = {0};
    nc_csprng_fill(coins, sizeof(coins));
    int status = nc_mlkem_native_enc_derand(
        result.data.ok.ciphertext.data, result.data.ok.shared_secret.value.data,
        public_key.data, coins);
    nc_zeroize(coins, sizeof(coins));
    if (status != 0) {
        nc_zeroize(&result, sizeof(result));
        result.data.err = "invalid ML-KEM encapsulation key";
    } else {
        result.is_ok = true;
    }
    return result;
}

static inline nc_res_secret_bytes_32_str nc_crypto_mlkem768_decapsulate(
    nc_secret_bytes_2400 private_key, nc_bytes_1088 ciphertext) {
    nc_res_secret_bytes_32_str result = {0};
    int status = nc_mlkem_native_dec(
        result.data.ok.value.data, ciphertext.data, private_key.value.data);
    nc_zeroize(&private_key, sizeof(private_key));
    if (status != 0) {
        nc_zeroize(&result, sizeof(result));
        result.data.err = "invalid ML-KEM decapsulation key";
    } else {
        result.is_ok = true;
    }
    return result;
}
