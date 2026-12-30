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
            <td class="num nc-col">127.72</td>
            <td class="num">101.06</td>
            <td class="num">84.49</td>
            <td class="num">126.53</td>
            <td class="num">159.57</td>
            <td class="num">307.21</td>
            <td class="num">4488.43</td>
          </tr>
          <tr>
            <td><strong>primes (2..200k)</strong></td>
            <td><code>17984</code></td>
            <td class="num nc-col">20.22</td>
            <td class="num">18.08</td>
            <td class="num">16.24</td>
            <td class="num">16.46</td>
            <td class="num">26.99</td>
            <td class="num">49.13</td>
            <td class="num">406.87</td>
          </tr>
          <tr>
            <td><strong>collatz (1..200k)</strong></td>
            <td><code>22938602</code></td>
            <td class="num nc-col">39.05</td>
            <td class="num">33.96</td>
            <td class="num">31.18</td>
            <td class="num">78.47</td>
            <td class="num">53.71</td>
            <td class="num">191.36</td>
            <td class="num">3265.16</td>
          </tr>
          <tr>
            <td><strong>hashmap (200k ops)</strong></td>
            <td><code>24498425</code></td>
            <td class="num nc-col">55.57</td>
            <td class="num">26.11</td>
            <td class="num">63.13</td>
            <td class="num">63.03</td>
            <td class="num">30.22</td>
            <td class="num">70.64</td>
            <td class="num">171.08</td>
          </tr>
          <tr>
            <td><strong>json_rt (20k roundtrips)</strong></td>
            <td><code>300070000</code></td>
            <td class="num nc-col">37.54</td>
            <td class="num">20.75</td>
            <td class="num">13.14</td>
            <td class="num">15.38</td>
            <td class="num">34.33</td>
            <td class="num">62.60</td>
            <td class="num">183.66</td>
          </tr>
          <tr>
            <td><strong>mt_collatz (4 threads, 1M)</strong></td>
            <td><code>131434424</code></td>
            <td class="num nc-col">120.77</td>
            <td class="num">65.87</td>
            <td class="num">66.52</td>
            <td class="num">122.11</td>
            <td class="num">84.67</td>
            <td class="num">1482.20</td>
            <td class="num">16103.98</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="info-box">
      <strong>Highlights:</strong> On <code>hashmap</code>, <code>nc</code> beats Rust <code>HashMap</code> (55.6 vs 63.1 ms) and Node.js. On <code>json_rt</code>, <code>#[derive(Json)]</code> nearly matches Go <code>encoding/json</code> and is 1.7x faster than Node.js. On 4-thread <code>mt_collatz</code>, <code>nc</code> matches checked Rust (120.8 vs 122.1 ms) and is 12.3x faster than Node.js / 133x faster than Python.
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
