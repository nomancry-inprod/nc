---
layout: portal
nav: security
title: Security Probes
description: Compile-time defense probes, capability enforcement, secret tracking, and honest security audit notes for Nomancry v4.0.0.
---

<div class="box">
  <div class="box-head orange">
    <span>Compile-Time Security Probes (4/4 Blocked)</span>
    <span style="font-size:11px;font-weight:normal;">security_bench.py</span>
  </div>
  <div class="box-body">
    <p>Each probe below is verified by <code>ncp-benchmark/security_bench.py</code> to confirm that <code>nc</code> rejects unsafe patterns before emitting C99 or running a binary.</p>
    <div class="table-scroll">
      <table class="data-table">
        <thead>
          <tr>
            <th>Attack / Footgun Probe</th>
            <th>Diagnostic Code</th>
            <th>Result</th>
            <th class="num">Latency</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td class="wrap">Missing capability (ambient file read)</td>
            <td><code>E204_MISSING_CAPABILITY</code></td>
            <td class="blk-tag">[BLOCKED]</td>
            <td class="num">48.50 ms</td>
          </tr>
          <tr>
            <td class="wrap">Secret leak to stdout (<code>secret[str]</code>)</td>
            <td><code>E216_SECRET_LEAK</code></td>
            <td class="blk-tag">[BLOCKED]</td>
            <td class="num">32.76 ms</td>
          </tr>
          <tr>
            <td class="wrap">Linear resource reuse / double-spend</td>
            <td><code>E219_USE_AFTER_MOVE</code></td>
            <td class="blk-tag">[BLOCKED]</td>
            <td class="num">46.66 ms</td>
          </tr>
          <tr>
            <td class="wrap">Heap allocation inside <code>#[no_heap]</code></td>
            <td><code>E262_NO_HEAP_VIOLATION</code></td>
            <td class="blk-tag">[BLOCKED]</td>
            <td class="num">75.93 ms</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="warn-box">
      <strong>Important Caveat:</strong> NC's cryptographic primitives have <strong>not</strong> yet undergone an independent third-party audit. Static capabilities apply strictly to <code>.nc</code> code; when calling external <code>FFI</code> or spawning <code>Proc</code> subprocesses, enable <code>--os-sandbox</code> (seccomp/Landlock on Linux, Seatbelt on macOS, Job Object on Windows).
    </div>
  </div>
</div>

<div class="box">
  <div class="box-head">Defense-in-Depth Layers</div>
  <div class="box-body">
    <ul class="side-list">
      <li><span>Supply-chain signing</span><strong>Default-on ML-DSA-65 <code>nc lock</code> (<code>E266_REGISTRY_SIGNATURE_REQUIRED</code>)</strong></li>
      <li><span>Taint &amp; sink guards</span><strong><code>untrusted[T]</code> &amp; <code>canary[T]</code> honeytokens</strong></li>
      <li><span>Secret handling</span><strong><code>secret[T]</code> with constant-time compare &amp; zeroize</strong></li>
      <li><span>PR capability gate</span><strong><code>setup-nc</code> with <code>audit-pr</code> &amp; <code>audit-base-ref</code></strong></li>
      <li><span>Process safety</span><strong>Direct argv spawning (no shell interpolation)</strong></li>
    </ul>
  </div>
</div>
