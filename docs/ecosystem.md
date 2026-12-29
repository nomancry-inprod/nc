---
layout: portal
nav: ecosystem
title: Ecosystem
description: Core compiler, distribution tooling, AI agent skills, benchmarks, and the ncp-* pure .nc infrastructure stack.
---

<div class="box">
  <div class="box-head green">
    <span>Core Language &amp; Tooling Repositories</span>
    <span style="font-size:11px;font-weight:normal;">nomancry-inprod</span>
  </div>
  <div class="box-body">
    <div class="table-scroll">
      <table class="data-table">
        <thead>
          <tr>
            <th>Repository</th>
            <th>Category</th>
            <th>Purpose</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/nomancry"><strong>nomancry</strong></a></td>
            <td>Core</td>
            <td class="wrap">Pure Rust zero-dependency <code>nc</code> compiler, runtime, and 17-tool MCP server (<code>v4.0.0</code>)</td>
          </tr>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/registry"><strong>registry</strong></a></td>
            <td>Core</td>
            <td class="wrap">ML-DSA-65 signed package registry for 118 Nomancry libraries</td>
          </tr>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/setup-nc"><strong>setup-nc</strong></a></td>
            <td>Tooling</td>
            <td class="wrap">GitHub Action installer &amp; PR capability gate (<code>audit-pr</code> / <code>audit-base-ref</code>)</td>
          </tr>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/ncp-skills"><strong>ncp-skills</strong></a></td>
            <td>Tooling</td>
            <td class="wrap">5 <code>agentskills.io</code> SKILL.md packs + <code>llms.txt</code> for AI coding agents</td>
          </tr>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/ncp-benchmark"><strong>ncp-benchmark</strong></a></td>
            <td>Tooling</td>
            <td class="wrap">Cross-language performance harness &amp; compile-time security probes</td>
          </tr>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/homebrew-tap"><strong>homebrew-tap</strong></a></td>
            <td>Dist</td>
            <td class="wrap">Homebrew tap (<code>brew install nomancry-inprod/tap/nc</code>)</td>
          </tr>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/scoop-bucket"><strong>scoop-bucket</strong></a></td>
            <td>Dist</td>
            <td class="wrap">Scoop bucket for Windows developers</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</div>

<div class="box">
  <div class="box-head">
    <span>ncp-* Infrastructure Stack (Pure .nc)</span>
    <span style="font-size:11px;font-weight:normal;">Ports :7432 – :7437</span>
  </div>
  <div class="box-body">
    <p>Six modular backend services written in pure <code>.nc</code> under the <code>ncp-*</code> namespace:</p>
    <div class="table-scroll">
      <table class="data-table">
        <thead>
          <tr>
            <th>Service</th>
            <th class="num">Default Port</th>
            <th>Role</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/ncp-db"><strong>ncp-db</strong></a></td>
            <td class="num"><code>:7432</code></td>
            <td class="wrap">Structured database service</td>
          </tr>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/ncp-broker"><strong>ncp-broker</strong></a></td>
            <td class="num"><code>:7433</code></td>
            <td class="wrap">Message broker &amp; event queue</td>
          </tr>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/ncp-vault"><strong>ncp-vault</strong></a></td>
            <td class="num"><code>:7434</code></td>
            <td class="wrap">Secret &amp; key management service</td>
          </tr>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/ncp-gateway"><strong>ncp-gateway</strong></a></td>
            <td class="num"><code>:7435</code></td>
            <td class="wrap">API gateway &amp; reverse proxy</td>
          </tr>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/ncp-metrics"><strong>ncp-metrics</strong></a></td>
            <td class="num"><code>:7436</code></td>
            <td class="wrap">Telemetry &amp; metrics collector</td>
          </tr>
          <tr>
            <td><a href="https://github.com/nomancry-inprod/ncp-storage"><strong>ncp-storage</strong></a></td>
            <td class="num"><code>:7437</code></td>
            <td class="wrap">Object &amp; blob storage service</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>
</div>
