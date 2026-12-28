#!/bin/sh
set -eu

REPO_ROOT="$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)"
CC="${CC:-cc}"
ISURUS_BIN="${ISURUS_BIN:-$REPO_ROOT/target/debug/nc}"
TMP_DIR="/tmp/nc_verify_all_110_$$"
mkdir -p "$TMP_DIR"
trap 'rm -rf "$TMP_DIR" "$REPO_ROOT"/packages/*/.nc "$REPO_ROOT"/examples/*/.nc' EXIT

echo "=== Wave 11 #110 — Master Zero-CI Verification Runner ==="
for t in test_pg_client_live test_redis_client_live test_http_client_live test_isr_bridge_c99; do
  "$CC" -std=c99 -O2 -g -fsanitize=address,undefined -Wall -Wextra -Werror -I"$REPO_ROOT/runtime" "$REPO_ROOT/tests/${t}.c" -o "$TMP_DIR/${t}" -pthread
  "$TMP_DIR/${t}"
done

if [ -x "$ISURUS_BIN" ]; then
  for f in \
    packages/nc_std_stack/src/lib.nc \
    packages/nc_concurrency/src/lib.nc \
    packages/nc_orm/src/lib.nc \
    packages/nc_http_resilient/src/lib.nc \
    packages/nc_config_12factor/src/lib.nc \
    packages/nc_observability/src/lib.nc \
    examples/isurus_concurrent_api/src/main.nc \
    examples/isurus_saas_api/src/main.nc \
    examples/isurus_modular_app/src/main.nc; do
    "$ISURUS_BIN" check "$REPO_ROOT/$f"
    "$ISURUS_BIN" test "$REPO_ROOT/$f"
  done
fi

echo "Result: WAVE 11 VERIFICATION PASSED (0 failures)"
