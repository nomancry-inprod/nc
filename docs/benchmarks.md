---
layout: portal
nav: benchmarks
title: Benchmarks
description: Cross-language wall-clock benchmarks comparing Nomancry (nc) v4.0.0 against C99, Rust, Go, Node.js, and Python 3.
---

<div class="box">
  <div class="box-head">
    <span>Cross-Language Benchmarks (Median Wall-Clock, ms)</span>
    <a href="https://github.com/nomancry-inprod/ncp-benchmark" style="font-size:11px;font-weight:normal;">[Source &amp; JSON]</a>
  </div>
  <div class="box-body">
    <p>Lower is better. All 7 targets were compiled and verified with identical stdout on Windows x86_64. <code>nc</code> checks integer overflow by default.</p>
    <div class="table-scroll">
      <table class="data-table">
        <thead>
          <tr>
            <th>Workload</th>
            <th>Output</th>
            <th class="num">nc</th>
            <th class="num">C99 (-O2)</th>
            <th class="num">Rust (-O2)</th>
            <th class="num">Rust (chk)</th>
            <th class="num">Go</th>
            <th class="num">Node.js</th>
            <th class="num">Python 3</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><strong>fib(38)</strong></td>
            <td><code>39088169</code></td>
            <td class="num nc-col">130.81</td>
            <td class="num">129.88</td>
            <td class="num">102.60</td>
            <td class="num">140.76</td>
            <td class="num">161.87</td>
            <td class="num">313.66</td>
            <td class="num">3729.09</td>
          </tr>
          <tr>
            <td><strong>primes (2..200k)</strong></td>
            <td><code>17984</code></td>
            <td class="num nc-col">16.70</td>
            <td class="num">16.57</td>
            <td class="num">16.29</td>
            <td class="num">17.60</td>
            <td class="num">24.93</td>
            <td class="num">47.89</td>
            <td class="num">380.65</td>
          </tr>
          <tr>
            <td><strong>collatz (1..200k)</strong></td>
            <td><code>22938602</code></td>
            <td class="num nc-col">31.98</td>
            <td class="num">26.78</td>
            <td class="num">28.86</td>
            <td class="num">42.19</td>
            <td class="num">42.54</td>
            <td class="num">164.44</td>
            <td class="num">1393.33</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="info-box">
      <strong>Highlights:</strong> On checked arithmetic, <code>nc</code> is faster than Rust (checked) on all 3 workloads above and matches C99 <code>-O2</code> within ~1 ms on <code>fib(38)</code> and <code>primes</code>. String builder <code>nc_strbuf_t</code> delivers a <strong>2.08x speedup</strong> on 100k appends.
    </div>
  </div>
</div>

<div class="box">
  <div class="box-head green">Related Benchmark Suites</div>
  <div class="box-body">
    <ul class="side-list">
      <li><a href="https://github.com/nomancry-inprod/ncp-benchmark">&raquo; <strong>ncp-benchmark</strong> repository (reproducible harness &amp; raw JSON)</a><span class="port">GitHub</span></li>
      <li><a href="https://github.com/nomancry-inprod/nomancry/blob/main/bench/CROSS_LANG.md">&raquo; <strong>Cross-Language Benchmark (`v4.0.0`)</strong> (<code>collatz</code>, <code>dot2d</code>, <code>str_concat</code>, <code>str_search</code> vs C99/Rust/Go/C++)</a><span class="port">CROSS_LANG.md</span></li>
      <li><a href="{{ '/security' | relative_url }}">&raquo; <strong>Compile-Time Security Probes</strong> (4/4 blocked)</a><span class="port">/security</span></li>
    </ul>
  </div>
</div>
