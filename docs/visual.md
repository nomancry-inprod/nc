---
layout: portal
nav: visual
title: Visual Guide
description: Understand Nomancry (nc) v4.0.0 through generated illustrations and diagrams instead of walls of text.
---

<div class="box">
  <div class="box-head green">
    <span>1. Compiler Pipeline (.nc &rarr; Static Checks &rarr; C99 / WASM / WGSL)</span>
    <span style="font-size:11px;font-weight:normal;">Zero GC &bull; Zero External Rust Crates</span>
  </div>
  <div class="box-body">
    <div class="svg-frame">
      <img src="{{ '/assets/visual/pipeline.jpg' | relative_url }}" alt="Nomancry Compiler Pipeline: .nc through Static Checks to C99, WASM, and WGSL">
    </div>
    <div class="svg-caption">Every unsafe pattern is caught at <strong>Static Checks</strong> (capabilities, <code>secret[T]</code>, linear types, <code>#[no_heap]</code>) before emitting C99, WASM, or WGSL.</div>
  </div>
</div>

<div class="box">
  <div class="box-head orange">
    <span>2. Capability Gate (Allowed vs Blocked)</span>
    <span style="font-size:11px;font-weight:normal;">uses [...]</span>
  </div>
  <div class="box-body">
    <div class="svg-frame">
      <img src="{{ '/assets/visual/capability-gate.jpg' | relative_url }}" alt="Capability Gate: uses [FS.Read] passes while secret[str] is blocked">
    </div>
    <div class="svg-caption"><strong>Top (PASS):</strong> declared <code>uses [FS.Read]</code> passes through the gate. <strong>Bottom (BLOCK):</strong> leaking <code>secret[str]</code> is stopped with <code>E216_SECRET_LEAK</code>.</div>
  </div>
</div>

<div class="box">
  <div class="box-head">
    <span>3. ncp-* Infrastructure Stack Architecture</span>
    <a href="{{ '/ecosystem' | relative_url }}" style="font-size:11px;font-weight:normal;">[Repo Directory]</a>
  </div>
  <div class="box-body">
    <div class="svg-frame">
      <img src="{{ '/assets/visual/ecosystem-stack.jpg' | relative_url }}" alt="Nomancry ncp-* Stack Architecture connected around nc Core">
    </div>
    <div class="svg-caption">Six pure-<code>.nc</code> backend services built on <strong>nc Core</strong>: <code>ncp-db</code> (<code>:7432</code>), <code>ncp-broker</code> (<code>:7433</code>), <code>ncp-vault</code> (<code>:7434</code>), <code>ncp-gateway</code> (<code>:7435</code>), <code>ncp-metrics</code> (<code>:7436</code>), <code>ncp-storage</code> (<code>:7437</code>).</div>
  </div>
</div>

<div class="box">
  <div class="box-head">
    <span>4. fib(38) Benchmark Chart (Lower Is Faster)</span>
    <a href="{{ '/benchmarks' | relative_url }}" style="font-size:11px;font-weight:normal;">[Full Table]</a>
  </div>
  <div class="box-body">
    <div class="svg-frame">
      <svg viewBox="0 0 640 195" width="640" height="195" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="fib 38 benchmark bar chart">
        <text x="112" y="25" text-anchor="end" font-family="Verdana, sans-serif" font-size="11" fill="#1f2937">Rust (-O2)</text>
        <rect x="120" y="12" width="144" height="18" fill="#64748b"/>
        <text x="272" y="25" font-family="Courier New, monospace" font-size="11" fill="#1f2937">102.60 ms</text>

        <text x="112" y="55" text-anchor="end" font-family="Verdana, sans-serif" font-size="11" fill="#1f2937">C99 (-O2)</text>
        <rect x="120" y="42" width="182" height="18" fill="#475569"/>
        <text x="310" y="55" font-family="Courier New, monospace" font-size="11" fill="#1f2937">129.88 ms</text>

        <text x="112" y="85" text-anchor="end" font-family="Verdana, sans-serif" font-size="11" font-weight="bold" fill="#14532d">nc (v4.0.0)</text>
        <rect x="120" y="72" width="183" height="18" fill="#2d8033"/>
        <text x="311" y="85" font-family="Courier New, monospace" font-size="11" font-weight="bold" fill="#14532d">130.81 ms</text>

        <text x="112" y="115" text-anchor="end" font-family="Verdana, sans-serif" font-size="11" fill="#1f2937">Rust (checked)</text>
        <rect x="120" y="102" width="197" height="18" fill="#94a3b8"/>
        <text x="325" y="115" font-family="Courier New, monospace" font-size="11" fill="#1f2937">140.76 ms</text>

        <text x="112" y="145" text-anchor="end" font-family="Verdana, sans-serif" font-size="11" fill="#1f2937">Go</text>
        <rect x="120" y="132" width="227" height="18" fill="#3b82f6"/>
        <text x="355" y="145" font-family="Courier New, monospace" font-size="11" fill="#1f2937">161.87 ms</text>

        <text x="112" y="175" text-anchor="end" font-family="Verdana, sans-serif" font-size="11" fill="#1f2937">Node.js</text>
        <rect x="120" y="162" width="440" height="18" fill="#d97706"/>
        <text x="568" y="175" font-family="Courier New, monospace" font-size="11" fill="#1f2937">313.66 ms</text>
      </svg>
    </div>
    <div class="svg-caption">Python 3 off-scale: <strong>3,729.09 ms</strong> (~28.5&times; slower than <code>nc</code>). Median wall-clock on Windows x86_64.</div>
  </div>
</div>

<div class="box">
  <div class="box-head">
    <span>5. Detailed SVG Reference Diagrams</span>
    <span style="font-size:11px;font-weight:normal;">docs/assets/diagrams/</span>
  </div>
  <div class="box-body">
    <div class="svg-frame">
      <img src="{{ '/assets/diagrams/architecture_pipeline.svg' | relative_url }}" alt="Nomancry architecture pipeline diagram">
      <div class="svg-caption"><code>architecture_pipeline.svg</code> — Detailed compilation &amp; audit flow</div>
    </div>
    <div class="svg-frame" style="margin-top:12px;">
      <img src="{{ '/assets/diagrams/security_stack.svg' | relative_url }}" alt="Nomancry security stack diagram">
      <div class="svg-caption"><code>security_stack.svg</code> — Defense-in-depth layers (capabilities, secrets, signing, OS sandbox)</div>
    </div>
  </div>
</div>
