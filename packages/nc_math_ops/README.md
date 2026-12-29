# nc_math_ops

Zero-dependency, pure (`allow = []`), deterministic applied-math primitives for adaptive Nomancry (`nc`) infrastructure services.

## Primitives

- **Core Pure Math:** `math_sqrt`, `math_log2`, `math_abs_f64`, `math_clamp_f64`, `math_clamp_i64` (no libm, bit-identical across OSes)
- **Online Stats & Drift (`pulse`):** `WelfordState` (`welford_new`, `welford_update`, `welford_mean`, `welford_variance`, `welford_std`, `welford_z_score`), `EwmaState` (`ewma_new`, `ewma_update`), `CusumState` (`cusum_new`, `cusum_update`, `cusum_is_alarm`)
- **Information Theory (`aegis`, `thorn`):** `shannon_entropy_bits` (detects high-entropy secrets, tokens, randomized scanners)
- **Control Theory (`conduit`):** `AimdState` (`aimd_new`, `aimd_on_success`, `aimd_on_congestion`), `backoff_full_jitter_ms`
- **Probabilistic Sketches (`aegis`, `strata`):** `CountMinSketch` (salted hash frequency sketch), `BloomFilter` (compact set membership filter)
- **Similarity Hashing (`thorn`):** `simhash_bits` (64-bit fingerprint string), `hamming_distance_bits` (near-duplicate detection)
- **Bandit Routing (`vein`):** `BanditArm` (`bandit_new`, `bandit_update`, `bandit_ucb1_score`)

## Run Tests

```bash
nc test packages/nc_math_ops/test_nc_math_ops.nc
```
