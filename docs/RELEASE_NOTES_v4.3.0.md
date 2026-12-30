# Nomancry (`nc`) `v4.3.0` Release Notes

> **Security notice:** NC's cryptographic primitives have **not** yet undergone an independent third-party audit. See [Known limits](../README.md#known-limits) before using them for high-assurance production secrets.

## What's New in `v4.3.0` (since `v4.0.0`)

### Language & Type Safety (`v4.1.0`)
- **Validated Types** (PR #52, `16e3466`): nominal numeric newtypes (`type UserId = i64 where self > 0`) with an interval solver (`src/validated.rs`), compile-time literal & subset widening checks (`E4101`–`E4106`), and taint-discharging `T.parse()` / `T.new()` constructors that replace manual `trust(...)` calls (`examples/production_service/server.nc`).

### AI-Native Diagnostics & Self-Repair (`v4.2.0`)
- **Deterministic Zero-Escalation `nc fix`** (PR #53, `4967e03`): `nc fix --preview [--ai]` and `nc fix --safe [--ai]` (`src/repair.rs`) automatically repair safe diagnostics (`let mut`, redundant `trust(...)` inside Validated Types, missing stdlib `import`, missing `mod <name>`), re-check after patching, and strictly refuse capability or taint escalations (`E204`, `E223`, `E216`).
- **`nc explain <CODE|--list> [--ai]`** (PR #53): machine-readable diagnostic explanations, bad/good examples, and AI repair guidance for `E102`–`E270` and `E4101`–`E4106`.

### Compiler & Runtime Performance (`v4.3.0`)
- **O(1) HTTP Server Reactor (`epoll`/`kqueue`)** (PR #55, `5af3ee2`): upgraded `runtime/nc_http_serve.h` from O(N) `poll()` to `epoll_create1(EPOLL_CLOEXEC)` on Linux and `kqueue`/`kevent` on macOS/BSD (keeping `poll()`/`WSAPoll()` fallback on Windows/other OS), with lazy-disarm for `NC_HSV_BUSY` connections (0 `epoll_ctl` syscalls per keep-alive request) and `next_deadline` + `dead_count` gating.
  - At 2,000 idle keep-alive connections + 16 active workers: **`53,706.7 req/s`** vs `15,879.3 req/s` (**3.38x faster**), p95 latency **`0.538 ms`** vs `1.423 ms` (**-62.2%**).
- **Batched Reactor Polling** (PR #55): upgraded Linux `nc_reactor_poll` / `nc_reactor_poll_events` in `runtime/nc_rt.h` from 1 event/syscall to a 64-event TLS batch buffer (flushed on `mod`/`del`/`close`).
- **Zero-Hop Direct `await`** (PR #55): direct `await foo(args)` (when `foo` does not return `Task[T]`) executes on the current thread without heap arg struct allocation, thread-pool enqueue, or condvar wait — **`0.66 ms`** vs `350.09 ms` on 20,000 calls (**530x faster**), while preserving work-stealing pool concurrency for `spawn`/`await` and fixing `await fn_returning_task()`.
- **Bounded-Trip-Count Loop Analysis & Branchless Select** (PR #54, `04042bb`): `src/range_opt.rs` elides redundant overflow checks on proven-bounded accumulators (`dot2d` **1.13x faster**), and `nc_i64_select_fast` lowers Collatz-style conditional updates to hardware `cmovne`/`csel` (`collatz` **1.22x faster**).
- **2.7x–5.4x Faster Dev Builds** (PR #54): `nc build` and `nc run` default to `-O0` (pass `--release` for `-O2`), and precompiled runtime object caches honor `NC_CACHE_DIR`.

### Reliability Fixes (since `v4.0.0`)
- **Cross-module string append cache** (PR #51, `1081469`): shared append cache across module objects in `runtime/nc_rt.h`.
- **Cross-module LSP & Windows cold build** (PR #50, `0f68d37`): cross-module hover/references/auto-import and skipping `<windows.h>` when unused.
- **Counted loop hoisting** (PR #49, `1b39789`): check counted loop bounds once before loop entry.

### Ecosystem Updates
- **[`nomancry-inprod/ncp-skills`](https://github.com/nomancry-inprod/ncp-skills)** (PRs #1–#3): documented Validated Types, `nc fix`/`nc explain`, zero-hop direct `await`, O(1) `epoll`/`kqueue` `http_server`, and `-O0` dev builds across 5 validated skills + `llms.txt`.
- **[`nomancry-inprod/ncp-benchmark`](https://github.com/nomancry-inprod/ncp-benchmark)** (PRs #1–#3): added Validated Types compile-time security probes (`6/6` blocked), live AI Self-Repair benchmark (`5/5` in 1 round), and v4.3 Async I/O & dev build benchmark (`async_io_bench.py`).
