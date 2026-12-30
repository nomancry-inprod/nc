# Cross-Language Benchmark: Nomancry 4.0.0 vs C99 vs Rust vs Go vs C++ (O2)

- **Date (UTC):** 2026-12-30T02:10:25Z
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
| `hello` | `hello battle bench` | PASS | 20.011 | 18.432 | 18.589 | 19.103 | 23.125 | 19.827 | 1.09x | 1.08x | 1.05x | 0.87x | 1.01x |
| `collatz` | `740438133` | PASS | 1898.543 | 1387.317 | 1446.748 | 2551.663 | 2382.513 | 1390.100 | 1.37x | 1.31x | 0.74x | 0.80x | 1.37x |
| `dot2d` | `684288148900` | PASS | 583.423 | 558.812 | 522.755 | 791.193 | 728.091 | 525.566 | 1.04x | 1.12x | 0.74x | 0.80x | 1.11x |
| `str_concat` | `1334513400` | PASS | 892.118 | 530.674 | 661.472 | 612.697 | 2190.604 | 2602.072 | 1.68x | 1.35x | 1.46x | 0.41x | 0.34x |
| `str_search` | `160000` | PASS | 80.251 | 745.303 | 64.188 | 61.711 | 2246.025 | 1094.754 | 0.11x | 1.25x | 1.30x | 0.04x | 0.07x |

## Peak Memory, Compile Time & Binary Size

| Workload | Nomancry peak | C99 peak | Rust peak | Rust (overflow checks) peak | Go peak | C++ peak | Nomancry compile (ms) | C99 compile (ms) | Rust compile (ms) | Rust (overflow checks) compile (ms) | Go compile (ms) | C++ compile (ms) | Nomancry size | C99 size | Rust size | Rust (overflow checks) size | Go size | C++ size |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `hello` | 4708.0 KiB | 4164.0 KiB | 4296.0 KiB | 4296.0 KiB | 5520.0 KiB | 4324.0 KiB | 3471.669 | 301.735 | 449.950 | 459.236 | 2097.841 | 620.884 | 215.5 KiB | 215.0 KiB | 122.5 KiB | 122.5 KiB | 2249.0 KiB | 864.5 KiB |
| `collatz` | 4716.0 KiB | 4180.0 KiB | 4308.0 KiB | 4312.0 KiB | 5624.0 KiB | 4352.0 KiB | 2271.909 | 289.235 | 441.822 | 517.030 | 1702.229 | 521.679 | 217.5 KiB | 215.0 KiB | 123.0 KiB | 123.5 KiB | 2249.5 KiB | 864.5 KiB |
| `dot2d` | 4724.0 KiB | 4180.0 KiB | 4308.0 KiB | 4300.0 KiB | 5496.0 KiB | 4352.0 KiB | 1899.745 | 298.927 | 504.025 | 507.479 | 2048.618 | 575.329 | 217.5 KiB | 215.0 KiB | 123.0 KiB | 123.5 KiB | 2249.5 KiB | 865.0 KiB |
| `str_concat` | 5788.0 KiB | 5312.0 KiB | 5412.0 KiB | 5404.0 KiB | 95900.0 KiB | 6228.0 KiB | 1157.654 | 247.253 | 424.699 | 369.698 | 1442.528 | 361.076 | 218.5 KiB | 215.0 KiB | 124.0 KiB | 124.0 KiB | 2251.5 KiB | 865.0 KiB |
| `str_search` | 4868.0 KiB | 4344.0 KiB | 4440.0 KiB | 4452.0 KiB | 6304.0 KiB | 4352.0 KiB | 1091.249 | 528.650 | 473.921 | 502.508 | 1403.169 | 1839.646 | 219.0 KiB | 215.0 KiB | 126.0 KiB | 127.0 KiB | 2259.5 KiB | 865.0 KiB |

## Spread (Min / Median / Max / Stdev, ms)

| Workload | Language | Min | Median | Mean | Max | Stdev |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| `hello` | Nomancry | 19.429 | 20.011 | 20.658 | 22.756 | 1.385 |
| `hello` | C99 | 13.222 | 18.432 | 17.202 | 19.939 | 2.721 |
| `hello` | Rust | 14.875 | 18.589 | 17.803 | 20.956 | 2.662 |
| `hello` | Rust (overflow checks) | 16.958 | 19.103 | 19.207 | 21.088 | 1.761 |
| `hello` | Go | 17.039 | 23.125 | 21.439 | 24.436 | 3.128 |
| `hello` | C++ | 18.407 | 19.827 | 33.147 | 87.996 | 30.680 |
| `collatz` | Nomancry | 1832.476 | 1898.543 | 1917.228 | 2020.090 | 86.677 |
| `collatz` | C99 | 1318.919 | 1387.317 | 1375.846 | 1407.035 | 34.272 |
| `collatz` | Rust | 1350.690 | 1446.748 | 1448.173 | 1513.996 | 62.047 |
| `collatz` | Rust (overflow checks) | 2477.942 | 2551.663 | 2561.062 | 2618.407 | 56.412 |
| `collatz` | Go | 2325.325 | 2382.513 | 2397.020 | 2460.074 | 60.807 |
| `collatz` | C++ | 1358.695 | 1390.100 | 1430.543 | 1554.701 | 78.926 |
| `dot2d` | Nomancry | 568.982 | 583.423 | 667.349 | 824.069 | 127.237 |
| `dot2d` | C99 | 515.072 | 558.812 | 861.680 | 1994.164 | 636.196 |
| `dot2d` | Rust | 502.821 | 522.755 | 921.258 | 2078.705 | 677.697 |
| `dot2d` | Rust (overflow checks) | 598.091 | 791.193 | 1113.374 | 2711.024 | 900.825 |
| `dot2d` | Go | 575.074 | 728.091 | 697.549 | 848.271 | 116.501 |
| `dot2d` | C++ | 492.543 | 525.566 | 643.275 | 871.510 | 183.221 |
| `str_concat` | Nomancry | 835.185 | 892.118 | 912.722 | 1046.110 | 84.595 |
| `str_concat` | C99 | 517.191 | 530.674 | 536.406 | 567.867 | 18.942 |
| `str_concat` | Rust | 617.872 | 661.472 | 680.800 | 834.255 | 88.792 |
| `str_concat` | Rust (overflow checks) | 605.182 | 612.697 | 655.009 | 824.366 | 94.977 |
| `str_concat` | Go | 2158.290 | 2190.604 | 2200.809 | 2283.195 | 48.984 |
| `str_concat` | C++ | 2412.137 | 2602.072 | 2620.144 | 2855.765 | 164.521 |
| `str_search` | Nomancry | 71.704 | 80.251 | 83.021 | 106.363 | 13.978 |
| `str_search` | C99 | 717.339 | 745.303 | 777.653 | 914.984 | 81.097 |
| `str_search` | Rust | 50.907 | 64.188 | 63.988 | 72.069 | 8.473 |
| `str_search` | Rust (overflow checks) | 58.240 | 61.711 | 65.526 | 80.847 | 9.217 |
| `str_search` | Go | 2155.823 | 2246.025 | 2250.854 | 2372.937 | 79.158 |
| `str_search` | C++ | 1028.766 | 1094.754 | 1104.446 | 1228.708 | 75.271 |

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
python3 bench/cross_lang_bench.py --cc 'zig cc' --cxx 'zig c++' --nc '.\target\release\nc.exe' --md 'bench\CROSS_LANG.md' --json 'bench\out\cross_lang_v400_opt.json'
```
