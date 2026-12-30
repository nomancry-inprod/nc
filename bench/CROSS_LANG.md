# Cross-Language Benchmark: Nomancry 4.0.0 vs C99 vs Rust vs Go vs C++ (O2)

- **Date (UTC):** 2026-12-30T01:45:24Z
- **Host:** Windows-11-10.0.26300-SP0 | CPU: Intel64 Family 6 Model 186 Stepping 3, GenuineIntel (12 logical cores)
- **Config:** opt=`O2`, 1 warmup + 5 timed runs per workload
- **All Outputs Verified Identical:** PASS

- **Nomancry:** `nc 4.0.0 (cf81d95 2026-12-30)` (`nc build --no-manifest --no-cache`)
- **C99:** `clang version 22.1.8` (`zig cc -std=c99 -O2 -Wall -Wextra -mcpu=baseline`)
- **Rust:** `rustc 1.96.1 (31fca3adb 2026-06-26)` (`rustc -C opt-level=2`)
- **Rust (overflow checks):** `rustc 1.96.1 (31fca3adb 2026-06-26)` (`rustc -C opt-level=2 -C overflow-checks=on`)
- **Go:** `go version go1.24.1 windows/amd64` (`go build`)
- **C++:** `clang version 22.1.8` (`zig c++ -std=c++17 -O2 -Wall -Wextra -mcpu=baseline`)
- **Nomancry C backend:** `zig cc -mcpu=baseline`

## Runtime Comparison (Median Wall-Clock, ms)

| Workload | Output | Match | Nomancry (ms) | C99 (ms) | Rust (ms) | Rust (overflow checks) (ms) | Go (ms) | C++ (ms) | Nomancry / C99 | Nomancry / Rust | Nomancry / Rust (overflow checks) | Nomancry / Go | Nomancry / C++ |
| --- | --- | :---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `hello` | `hello battle bench` | PASS | 9.290 | 9.042 | 8.686 | 8.348 | 11.283 | 9.117 | 1.03x | 1.07x | 1.11x | 0.82x | 1.02x |
| `collatz` | `740438133` | PASS | 887.775 | 729.457 | 870.342 | 1298.418 | 1193.663 | 728.781 | 1.22x | 1.02x | 0.68x | 0.74x | 1.22x |
| `dot2d` | `684288148900` | PASS | 516.951 | 481.234 | 501.329 | 643.793 | 535.179 | 591.503 | 1.07x | 1.03x | 0.80x | 0.97x | 0.87x |
| `str_concat` | `1334513400` | PASS | 1439.241 | 379.442 | 445.452 | 478.205 | 1575.519 | 2193.103 | 3.79x | 3.23x | 3.01x | 0.91x | 0.66x |
| `str_search` | `160000` | PASS | 74.822 | 7.359 | 51.065 | 55.396 | 1912.160 | 943.299 | 10.17x | 1.47x | 1.35x | 0.04x | 0.08x |

## Peak Memory, Compile Time & Binary Size

| Workload | Nomancry peak | C99 peak | Rust peak | Rust (overflow checks) peak | Go peak | C++ peak | Nomancry compile (ms) | C99 compile (ms) | Rust compile (ms) | Rust (overflow checks) compile (ms) | Go compile (ms) | C++ compile (ms) | Nomancry size | C99 size | Rust size | Rust (overflow checks) size | Go size | C++ size |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `hello` | 4712.0 KiB | 4160.0 KiB | 4292.0 KiB | 4292.0 KiB | 5504.0 KiB | 4320.0 KiB | 9527.296 | 227.989 | 360.099 | 164.944 | 22176.514 | 6190.335 | 215.5 KiB | 215.0 KiB | 122.5 KiB | 122.5 KiB | 2249.0 KiB | 864.5 KiB |
| `collatz` | 4720.0 KiB | 4180.0 KiB | 4316.0 KiB | 4308.0 KiB | 5628.0 KiB | 4352.0 KiB | 704.439 | 238.463 | 189.010 | 169.668 | 782.849 | 909.528 | 217.5 KiB | 215.0 KiB | 123.0 KiB | 123.5 KiB | 2249.5 KiB | 864.5 KiB |
| `dot2d` | 4720.0 KiB | 4184.0 KiB | 4308.0 KiB | 4292.0 KiB | 5492.0 KiB | 4348.0 KiB | 660.853 | 259.409 | 226.213 | 196.954 | 1266.543 | 965.109 | 217.5 KiB | 215.0 KiB | 123.0 KiB | 123.5 KiB | 2249.5 KiB | 865.0 KiB |
| `str_concat` | 6548.0 KiB | 5316.0 KiB | 5396.0 KiB | 5420.0 KiB | 123052.0 KiB | 6228.0 KiB | 1164.841 | 189.819 | 296.801 | 292.362 | 1637.442 | 249.669 | 220.0 KiB | 215.0 KiB | 124.0 KiB | 124.0 KiB | 2251.5 KiB | 865.0 KiB |
| `str_search` | 4884.0 KiB | 4332.0 KiB | 4448.0 KiB | 4452.0 KiB | 6228.0 KiB | 4352.0 KiB | 963.989 | 160.315 | 428.097 | 378.982 | 1093.164 | 254.853 | 220.5 KiB | 215.0 KiB | 124.5 KiB | 124.5 KiB | 2258.5 KiB | 865.0 KiB |

## Spread (Min / Median / Max / Stdev, ms)

| Workload | Language | Min | Median | Mean | Max | Stdev |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `hello` | Nomancry | 8.417 | 9.290 | 9.495 | 10.915 | 1.019 |
| `hello` | C99 | 7.728 | 9.042 | 8.931 | 10.288 | 1.177 |
| `hello` | Rust | 7.041 | 8.686 | 8.682 | 10.117 | 1.124 |
| `hello` | Rust (overflow checks) | 7.083 | 8.348 | 8.279 | 9.498 | 1.144 |
| `hello` | Go | 9.556 | 11.283 | 10.844 | 12.317 | 1.174 |
| `hello` | C++ | 7.683 | 9.117 | 8.862 | 9.576 | 0.740 |
| `collatz` | Nomancry | 859.215 | 887.775 | 978.336 | 1303.990 | 187.397 |
| `collatz` | C99 | 718.116 | 729.457 | 738.239 | 764.948 | 19.185 |
| `collatz` | Rust | 741.618 | 870.342 | 840.597 | 960.206 | 95.952 |
| `collatz` | Rust (overflow checks) | 1222.533 | 1298.418 | 1401.019 | 1896.059 | 280.857 |
| `collatz` | Go | 1108.651 | 1193.663 | 1269.929 | 1599.871 | 192.154 |
| `collatz` | C++ | 702.809 | 728.781 | 797.159 | 1088.559 | 163.544 |
| `dot2d` | Nomancry | 477.941 | 516.951 | 592.339 | 756.369 | 125.031 |
| `dot2d` | C99 | 428.955 | 481.234 | 481.500 | 522.761 | 36.636 |
| `dot2d` | Rust | 486.918 | 501.329 | 528.233 | 643.593 | 65.068 |
| `dot2d` | Rust (overflow checks) | 523.964 | 643.793 | 671.920 | 855.043 | 127.681 |
| `dot2d` | Go | 499.843 | 535.179 | 549.245 | 645.316 | 56.484 |
| `dot2d` | C++ | 476.823 | 591.503 | 563.706 | 627.829 | 69.938 |
| `str_concat` | Nomancry | 1200.637 | 1439.241 | 1420.729 | 1593.123 | 166.775 |
| `str_concat` | C99 | 354.040 | 379.442 | 397.398 | 439.401 | 39.070 |
| `str_concat` | Rust | 421.491 | 445.452 | 468.218 | 566.326 | 57.615 |
| `str_concat` | Rust (overflow checks) | 432.622 | 478.205 | 496.233 | 574.972 | 65.390 |
| `str_concat` | Go | 1507.532 | 1575.519 | 1645.706 | 1933.778 | 173.498 |
| `str_concat` | C++ | 1917.914 | 2193.103 | 2222.460 | 2608.247 | 256.463 |
| `str_search` | Nomancry | 63.026 | 74.822 | 84.441 | 109.206 | 21.547 |
| `str_search` | C99 | 6.083 | 7.359 | 7.582 | 8.901 | 1.241 |
| `str_search` | Rust | 45.464 | 51.065 | 60.760 | 83.513 | 17.405 |
| `str_search` | Rust (overflow checks) | 48.948 | 55.396 | 55.887 | 63.886 | 5.641 |
| `str_search` | Go | 1872.390 | 1912.160 | 1984.980 | 2248.366 | 155.247 |
| `str_search` | C++ | 891.286 | 943.299 | 945.837 | 1004.887 | 40.239 |

## Notes

- Below 1.00x means Nomancry was faster. Differences smaller than the spread below are noise.
- Nomancry traps on integer overflow. C, C++, Go and default Rust do not check it, so `Rust (overflow checks)` is the like-for-like Rust column for integer loops.
- Every language uses its own idiomatic growable string for `str_concat` (`strings.Builder` in Go, `std::string` in C++, a doubling buffer in C) and its standard substring search for `str_search`; `str_search` builds its haystack once before timing only repeated searches.
- `hello` measures process startup only. It is not a language speed result.
- Times are whole-process wall-clock. Languages run in rotation within each round, so machine drift affects all of them.
- Peak memory comes from a separate untimed run: `VmHWM` on Linux, `PeakWorkingSetSize` on Windows, `n/a` elsewhere.
- This is one machine under normal desktop or server conditions. Rerun it on yours before relying on small differences.
- Compile time is one sample per workload. Nomancry uses `--no-manifest --no-cache`, but Go, Zig and the Nomancry runtime object keep their own caches, so do not rank compilers by it.

## Reproduce

```sh
python3 bench/cross_lang_bench.py --cc 'zig cc' --cxx 'zig c++' --nc '.\target\release\nc.exe' --md 'bench\CROSS_LANG.md' --json 'bench\out\cross_lang_v400.json'
```
