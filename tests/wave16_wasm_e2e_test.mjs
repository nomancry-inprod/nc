#!/usr/bin/env node
/**
 * Wave 16 Track 08 E2E test suite for `nc build --target wasm32-wasi|wasm32-browser`.
 *
 * Compiles the fixtures in ./wave16_wasm_programs/, validates every binary with
 * WebAssembly.validate(), executes via nc_wasi_host.mjs, and asserts exact outputs.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { runWasmBytes } from "../runtime/nc_wasi_host.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const PROGRAMS_DIR = path.join(__dirname, "wave16_wasm_programs");

const NC_BIN =
  process.env.NC_BIN ??
  (fs.existsSync("target/release/nc")
    ? "target/release/nc"
    : "/tmp/wave16/nc/target/release/nc");

const CASES = [
  {
    file: "str_membership.nc",
    expectedStdout: "12\n",
    browserCall: { name: "str_membership", args: [], expected: 12n },
  },
  {
    file: "membership.nc",
    expectedStdout: "7\n",
    browserCall: { name: "membership", args: [8], expected: 6n },
  },
  {
    file: "vec_extend.nc",
    expectedStdout: "1013\n",
    browserCall: { name: "joined", args: [9], expected: 1021n },
  },
  {
    file: "hello_wasi.nc",
    expectedStdout: "Hello from Nomancry WASM!\n42\n",
    browserCall: null,
  },
  {
    file: "fib_wasm.nc",
    expectedStdout: "55\n",
    browserCall: { name: "fib", args: [10], expected: 55n },
  },
  {
    file: "loops_math_wasm.nc",
    expectedStdout: "55\n5\n",
    browserCall: { name: "sum_range", args: [10], expected: 55n },
  },
  {
    file: "struct_edge_wasm.nc",
    expectedStdout: "42\n",
    browserCall: { name: "point_sum", args: [17, 25], expected: 42n },
  },
];

async function main() {
  if (!fs.existsSync(NC_BIN)) {
    console.error(`ERROR: nc binary not found at ${NC_BIN} (set NC_BIN)`);
    process.exit(2);
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "nc_w16_wasm_e2e_"));
  try {
    for (const tc of CASES) {
      const srcPath = path.join(PROGRAMS_DIR, tc.file);
      const stem = path.basename(tc.file, ".nc");

      // 1. WASI Preview 1 build + validate + execute
      const wasiOut = path.join(tmpDir, `${stem}.wasi.wasm`);
      execFileSync(NC_BIN, ["build", srcPath, "--target", "wasm32-wasi", "-o", wasiOut], {
        stdio: "pipe",
      });
      const wasiBytes = fs.readFileSync(wasiOut);
      assert.equal(WebAssembly.validate(wasiBytes), true, `${tc.file} (wasi) failed WebAssembly.validate()`);
      const wasiRes = await runWasmBytes(wasiBytes, { mode: "wasi" });
      assert.equal(wasiRes.exitCode, 0, `${tc.file} (wasi) exited with ${wasiRes.exitCode}`);
      assert.equal(wasiRes.stdout, tc.expectedStdout, `${tc.file} (wasi) stdout mismatch`);
      console.log(`PASS: ${tc.file} [wasm32-wasi]`);

      // 2. Browser build + validate + execute
      const browserOut = path.join(tmpDir, `${stem}.browser.wasm`);
      execFileSync(NC_BIN, ["build", srcPath, "--target", "wasm32-browser", "-o", browserOut], {
        stdio: "pipe",
      });
      const browserBytes = fs.readFileSync(browserOut);
      assert.equal(WebAssembly.validate(browserBytes), true, `${tc.file} (browser) failed WebAssembly.validate()`);
      if (tc.browserCall) {
        const res = await runWasmBytes(browserBytes, {
          mode: "browser",
          call: tc.browserCall.name,
          callArgs: tc.browserCall.args,
        });
        assert.equal(
          res.returnValue,
          tc.browserCall.expected,
          `${tc.file} (browser) ${tc.browserCall.name} return mismatch`
        );
      } else {
        const res = await runWasmBytes(browserBytes, { mode: "browser" });
        assert.equal(res.stdout, tc.expectedStdout, `${tc.file} (browser) stdout mismatch`);
      }
      console.log(`PASS: ${tc.file} [wasm32-browser]`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error("FAIL:", err);
  process.exit(1);
});
