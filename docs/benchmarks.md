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
    <p>Lower is better. All 7 targets were compiled and verified with identical stdout on a GitHub-hosted Linux x86_64 runner (<a href="https://github.com/nomancry-inprod/ncp-benchmark/actions/runs/52673525351">run log</a>). <code>nc</code> checks integer overflow by default.</p>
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
            <td class="num nc-col">186.53</td>
            <td class="num">100.12</td>
            <td class="num">103.44</td>
            <td class="num">166.30</td>
            <td class="num">192.04</td>
            <td class="num">345.27</td>
            <td class="num">3283.40</td>
          </tr>
          <tr>
            <td><strong>primes (2..200k)</strong></td>
            <td><code>17984</code></td>
            <td class="num nc-col">13.58</td>
            <td class="num">13.32</td>
            <td class="num">13.47</td>
            <td class="num">13.39</td>
            <td class="num">22.30</td>
            <td class="num">39.07</td>
            <td class="num">268.74</td>
          </tr>
          <tr>
            <td><strong>collatz (1..200k)</strong></td>
            <td><code>22938602</code></td>
            <td class="num nc-col">33.72</td>
            <td class="num">27.21</td>
            <td class="num">27.40</td>
            <td class="num">47.30</td>
            <td class="num">46.30</td>
            <td class="num">165.04</td>
            <td class="num">1059.70</td>
          </tr>
          <tr>
            <td><strong>hashmap (200k ops)</strong></td>
            <td><code>24498425</code></td>
            <td class="num nc-col">21.56</td>
            <td class="num">14.28</td>
            <td class="num">16.81</td>
            <td class="num">16.61</td>
            <td class="num">16.56</td>
            <td class="num">44.60</td>
            <td class="num">52.11</td>
          </tr>
          <tr>
            <td><strong>json_rt (20k roundtrips)</strong></td>
            <td><code>300070000</code></td>
            <td class="num nc-col">10.76</td>
            <td class="num">3.46</td>
            <td class="num">6.28</td>
            <td class="num">5.90</td>
            <td class="num">27.70</td>
            <td class="num">37.59</td>
            <td class="num">81.24</td>
          </tr>
          <tr>
            <td><strong>mt_collatz (4 threads, 1M)</strong></td>
            <td><code>131434424</code></td>
            <td class="num nc-col">133.37</td>
            <td class="num">43.45</td>
            <td class="num">44.62</td>
            <td class="num">95.98</td>
            <td class="num">84.25</td>
            <td class="num">601.44</td>
            <td class="num">6008.53</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="info-box">
      <strong>Highlights:</strong> <code>nc</code> beats overflow-checked Rust on <code>collatz</code> (33.7 vs 47.3 ms) and Go's <code>encoding/json</code> on <code>json_rt</code> (10.8 vs 27.7 ms). It beats Node.js and Python on all six workloads. It is slower than Go and Rust on <code>hashmap</code> and on 4-thread <code>mt_collatz</code> (133.4 vs 84.2 ms for Go). C99 and Rust use hand-written parsers for <code>json_rt</code>.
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
