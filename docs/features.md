---
layout: portal
nav: features
title: Features (v4.0.0)
description: Static capabilities, defer, provide handlers, linear types, AVX2 performance, and AI-native tooling in Nomancry v4.0.0.
---

<div class="box">
  <div class="box-head green">
    <span>Key Features — Nomancry v4.0.0</span>
    <span style="font-size:11px;font-weight:normal;">Zero GC &bull; Zero External Rust Crates</span>
  </div>
  <div class="box-body">
    <p>Nomancry compiles directly to portable <strong>ISO C99</strong>, <strong>WebAssembly (WASM/WASI)</strong>, and <strong>WGSL</strong> without a garbage collector or external Rust crate dependencies.</p>
    <div class="feat-grid">
      <div class="feat-item">
        <h3>1. Static Capabilities (<code>uses [...]</code>)</h3>
        <p>Scoped permissions such as <code>FS.Read("./public/*")</code> and <code>Net.Https("...")</code> verified at compile time and diff-audited with <code>nc audit --diff</code>.</p>
      </div>
      <div class="feat-item">
        <h3>2. <code>defer</code> &amp; <code>provide { ... }</code></h3>
        <p>LIFO <code>defer</code> cleanup on scope exit, early <code>return</code>, <code>break</code>, <code>continue</code>, and <code>?</code>. Swap side effects with <code>MemFs</code>, <code>FakeClock</code>, and <code>MemEnv</code>.</p>
      </div>
      <div class="feat-item">
        <h3>3. Secrets, Taint &amp; Linear Types</h3>
        <p><code>secret[T]</code> (<code>ct_eq</code> + zeroize), <code>untrusted[T]</code> sink guards, <code>canary[T]</code> honeytokens, and single-use <code>linear struct</code> resources.</p>
      </div>
      <div class="feat-item">
        <h3>4. Performance &amp; <code>#[no_heap]</code></h3>
        <p>Perceus RC, AVX2 substring search, <code>nc_strbuf_t</code> zero-hash builder (2.08x faster on 100k appends), and opt-in <code>-DNC_NO_HEAP=1</code> link guard.</p>
      </div>
      <div class="feat-item">
        <h3>5. Native Process &amp; OS Sandbox</h3>
        <p>Direct argv spawning via <code>CreateProcessW</code> / <code>posix_spawnp</code> (no shell injection), plus <code>--os-sandbox</code> (seccomp/Landlock, Seatbelt, Job Object).</p>
      </div>
      <div class="feat-item">
        <h3>6. AI-Native Toolchain</h3>
        <p>17-tool <code>nc mcp</code> server, Levenshtein typo hints, <code>nc verify</code> BFS model checker, global build cache, and default-on ML-DSA-65 <code>nc lock</code>.</p>
      </div>
    </div>
  </div>
</div>

<div class="box">
  <div class="box-head">Compilation Targets &amp; Runtime</div>
  <div class="box-body">
    <div class="table-scroll">
      <table class="data-table">
        <thead>
          <tr>
            <th>Component</th>
            <th>Details</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><strong>ISO C99 Backend</strong></td>
            <td class="wrap">Portable C99 + cached <code>nc_rt.o</code> + Perceus RC + overflow checks</td>
            <td class="ok-tag">[STABLE]</td>
          </tr>
          <tr>
            <td><strong>WebAssembly (WASM/WASI)</strong></td>
            <td class="wrap">Powers the in-browser Playground and sandboxed plugins</td>
            <td class="ok-tag">[STABLE]</td>
          </tr>
          <tr>
            <td><strong>WGSL Compute</strong></td>
            <td class="wrap">GPU compute shader emission for parallel workloads</td>
            <td>[EXPERIMENTAL]</td>
          </tr>
          <tr>
            <td><strong>Formal Verification</strong></td>
            <td class="wrap"><code>pre</code>/<code>post</code> contracts, <code>nc prove</code> (Z3/interval), <code>nc verify</code> (BFS)</td>
            <td class="ok-tag">[AVAILABLE]</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="cta-row" style="margin-top:12px;margin-bottom:0;">
      <a class="xp-btn" href="{{ '/playground' | relative_url }}">&raquo; Try in Playground</a>
      <a class="xp-btn-blue" href="{{ '/benchmarks' | relative_url }}">View Benchmarks &raquo;</a>
    </div>
  </div>
</div>
