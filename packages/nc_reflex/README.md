# nc_reflex

Zero-dependency, pure (`allow = []`), deterministic adaptive reflex primitives for adaptive Nomancry (`nc`) infrastructure services.

## API

- **Core Pure Math:** `math_abs_f64`, `math_clamp_f64`, `math_clamp_i64`, `math_sqrt`, `math_log2`
- **Online Stats & Drift:** `WelfordState` (`welford_new`, `welford_update`, `welford_mean`, `welford_variance`, `welford_std`, `welford_z_score`), `EwmaState` (`ewma_new`, `ewma_update`), `CusumState` (`cusum_new`, `cusum_update`, `cusum_is_alarm`)
- **Information Theory:** `shannon_entropy_bits`
- **Control Theory:** `AimdState` (`aimd_new`, `aimd_on_success`, `aimd_on_congestion`), `backoff_full_jitter_ms`
- **Probabilistic Sketches:** `BloomFilter` (`bloom_new`, `bloom_add`, `bloom_might_contain`)
- **Similarity Hashing:** `simhash32_bits`, `hamming_distance_bits`
- **Bandit Routing:** `BanditArm` (`bandit_new`, `bandit_update`, `bandit_ucb1_score`)

## Capabilities

None (`allow = []`). Pure deterministic math with no I/O, network, or libm dependency.

## Run Tests

```bash
nc test packages/nc_reflex/test_nc_reflex.nc
```
