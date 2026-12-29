---
layout: portal
nav: visual
title: Visual Guide
description: Understand Nomancry (nc) v4.0.0 through diagrams instead of walls of text.
---

<div class="box">
  <div class="box-head green">
    <span>1. Compiler Pipeline (From .nc to Native / WASM)</span>
    <span style="font-size:11px;font-weight:normal;">Zero GC &bull; Zero External Rust Crates</span>
  </div>
  <div class="box-body">
    <div class="svg-frame">
      <svg viewBox="0 0 640 120" width="640" height="120" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Nomancry compiler pipeline">
        <defs>
          <marker id="arr" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
            <path d="M 0 0 L 10 5 L 0 10 z" fill="#1e4e85"/>
          </marker>
        </defs>
        <rect x="8" y="30" width="110" height="60" rx="5" fill="#e6f0fa" stroke="#1e4e85" stroke-width="1.5"/>
        <text x="63" y="55" text-anchor="middle" font-family="Verdana, sans-serif" font-size="12" font-weight="bold" fill="#103257">app.nc</text>
        <text x="63" y="73" text-anchor="middle" font-family="Courier New, monospace" font-size="10" fill="#334155">uses [...] / pre</text>

        <line x1="118" y1="60" x2="152" y2="60" stroke="#1e4e85" stroke-width="2" marker-end="url(#arr)"/>

        <rect x="156" y="18" width="150" height="84" rx="5" fill="#fff9db" stroke="#d97706" stroke-width="1.5"/>
        <text x="231" y="40" text-anchor="middle" font-family="Verdana, sans-serif" font-size="12" font-weight="bold" fill="#78350f">Static Checks</text>
        <text x="231" y="57" text-anchor="middle" font-family="Verdana, sans-serif" font-size="10" fill="#4a3700">&bull; Capabilities &amp; Policy</text>
        <text x="231" y="72" text-anchor="middle" font-family="Verdana, sans-serif" font-size="10" fill="#4a3700">&bull; Linear &amp; secret[T]</text>
        <text x="231" y="87" text-anchor="middle" font-family="Verdana, sans-serif" font-size="10" fill="#4a3700">&bull; #[no_heap] / Prove</text>

        <line x1="306" y1="60" x2="340" y2="60" stroke="#1e4e85" stroke-width="2" marker-end="url(#arr)"/>

        <rect x="344" y="30" width="118" height="60" rx="5" fill="#e7f6ea" stroke="#2d8033" stroke-width="1.5"/>
        <text x="403" y="55" text-anchor="middle" font-family="Verdana, sans-serif" font-size="12" font-weight="bold" fill="#14532d">Codegen</text>
        <text x="403" y="73" text-anchor="middle" font-family="Courier New, monospace" font-size="10" fill="#14532d">Perceus RC</text>

        <line x1="462" y1="45" x2="500" y2="27" stroke="#1e4e85" stroke-width="1.8" marker-end="url(#arr)"/>
        <line x1="462" y1="60" x2="500" y2="60" stroke="#1e4e85" stroke-width="1.8" marker-end="url(#arr)"/>
        <line x1="462" y1="75" x2="500" y2="93" stroke="#1e4e85" stroke-width="1.8" marker-end="url(#arr)"/>

        <rect x="504" y="10" width="126" height="28" rx="4" fill="#10253f" stroke="#10253f"/>
        <text x="567" y="28" text-anchor="middle" font-family="Courier New, monospace" font-size="11" font-weight="bold" fill="#ffffff">ISO C99 Binary</text>

        <rect x="504" y="46" width="126" height="28" rx="4" fill="#1e4e85" stroke="#153c69"/>
        <text x="567" y="64" text-anchor="middle" font-family="Courier New, monospace" font-size="11" font-weight="bold" fill="#ffffff">WASM / WASI</text>

        <rect x="504" y="82" width="126" height="28" rx="4" fill="#475569" stroke="#334155"/>
        <text x="567" y="100" text-anchor="middle" font-family="Courier New, monospace" font-size="11" font-weight="bold" fill="#ffffff">WGSL (GPU)</text>
      </svg>
    </div>
    <div class="svg-caption">Every unsafe pattern is stopped at <strong>Static Checks</strong> before any C99, WASM, or WGSL code is emitted.</div>
  </div>
</div>

<div class="box">
  <div class="box-head orange">
    <span>2. Capability Gate (Allowed vs Blocked)</span>
    <span style="font-size:11px;font-weight:normal;">uses [...]</span>
  </div>
  <div class="box-body">
    <div class="svg-frame">
      <svg viewBox="0 0 640 165" width="640" height="165" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Capability boundary allowed vs blocked">
        <!-- Allowed row -->
        <rect x="12" y="14" width="180" height="58" rx="5" fill="#e7f6ea" stroke="#2d8033" stroke-width="1.5"/>
        <text x="102" y="38" text-anchor="middle" font-family="Courier New, monospace" font-size="11" font-weight="bold" fill="#14532d">uses [FS.Read("./public/*")]</text>
        <text x="102" y="56" text-anchor="middle" font-family="Verdana, sans-serif" font-size="10" fill="#14532d">Declared Permission</text>

        <polygon points="225,20 265,43 225,66" fill="#2d8033"/>
        <text x="295" y="47" font-family="Verdana, sans-serif" font-size="12" font-weight="bold" fill="#14532d">PASS</text>

        <rect x="350" y="14" width="278" height="58" rx="5" fill="#ffffff" stroke="#2d8033" stroke-width="1.5"/>
        <text x="489" y="39" text-anchor="middle" font-family="Courier New, monospace" font-size="11" fill="#14532d">fs_read("./public/index.html")</text>
        <text x="489" y="57" text-anchor="middle" font-family="Verdana, sans-serif" font-size="10" fill="#334155">Inside declared directory scope</text>

        <!-- Blocked row -->
        <rect x="12" y="92" width="180" height="58" rx="5" fill="#fee2e2" stroke="#b91c1c" stroke-width="1.5"/>
        <text x="102" y="116" text-anchor="middle" font-family="Courier New, monospace" font-size="11" font-weight="bold" fill="#991b1b">no FS.Read / secret[str]</text>
        <text x="102" y="134" text-anchor="middle" font-family="Verdana, sans-serif" font-size="10" fill="#991b1b">Undeclared / Sensitive</text>

        <line x1="228" y1="103" x2="262" y2="137" stroke="#b91c1c" stroke-width="5"/>
        <line x1="262" y1="103" x2="228" y2="137" stroke="#b91c1c" stroke-width="5"/>
        <text x="282" y="125" font-family="Verdana, sans-serif" font-size="12" font-weight="bold" fill="#b91c1c">BLOCK</text>

        <rect x="350" y="92" width="278" height="58" rx="5" fill="#fff5f5" stroke="#b91c1c" stroke-width="1.5"/>
        <text x="489" y="117" text-anchor="middle" font-family="Courier New, monospace" font-size="11" fill="#991b1b">print(secret_token) / fs_read("/etc/...")</text>
        <text x="489" y="135" text-anchor="middle" font-family="Verdana, sans-serif" font-size="10" fill="#7f1d1d">E204_MISSING_CAPABILITY / E216_SECRET_LEAK</text>
      </svg>
    </div>
  </div>
</div>

<div class="box">
  <div class="box-head">
    <span>3. fib(38) Benchmark Chart (Lower Is Faster)</span>
    <a href="{{ '/benchmarks' | relative_url }}" style="font-size:11px;font-weight:normal;">[Full Table]</a>
  </div>
  <div class="box-body">
    <div class="svg-frame">
      <svg viewBox="0 0 640 195" width="640" height="195" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="fib 38 benchmark bar chart">
        <!-- Scale max = 320 ms (Python noted separately as 3729.09 ms) -->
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
    <span>4. Architecture &amp; Security Diagrams</span>
    <span style="font-size:11px;font-weight:normal;">SVG Assets</span>
  </div>
  <div class="box-body">
    <div class="svg-frame">
      <img src="{{ '/assets/diagrams/architecture_pipeline.svg' | relative_url }}" alt="Nomancry architecture pipeline diagram">
      <div class="svg-caption"><code>architecture_pipeline.svg</code> — End-to-end compilation &amp; audit flow</div>
    </div>
    <div class="svg-frame" style="margin-top:12px;">
      <img src="{{ '/assets/diagrams/security_stack.svg' | relative_url }}" alt="Nomancry security stack diagram">
      <div class="svg-caption"><code>security_stack.svg</code> — Defense-in-depth layers (capabilities, secrets, signing, OS sandbox)</div>
    </div>
  </div>
</div>
