# Supply Chain Key Rotation, Revocation & Registry Re-signing Runbook

Covers ML-DSA-65 signing key lifecycle for Nomancry package registry records (`schema = 2`) and the external [`nomancry-inprod/registry`](https://github.com/nomancry-inprod/registry) repository (`ROADMAP.md` #9, #16).

## 1. Current Signing Architecture

- **Algorithm:** `ML-DSA-65` (`src/publish.rs::SIGNATURE_ALGORITHM`).
- **Default private key path:** `~/.nc/keys/mldsa65.key` (override with `ISURUS_SIGNING_KEY` or `--key <file>`).
- **Key generation:** `nc keygen [--out <file>] [--force]`.
- **Signed record format (`schema = 2`):** `packages/<name>/<version>.toml`.
  The signed payload is the exact UTF-8 byte sequence before the line containing only `[signature]` (including the blank line that precedes it).
- **Verification:** `nc registry verify [--registry <url-or-dir>] [--require-signature] [--check-sources]`.

## 2. Planned Key Rotation Procedure

1. **Generate the new ML-DSA-65 keypair** in a separate file (do not overwrite the old key until rotation completes):
   ```sh
   nc keygen --out ~/.nc/keys/mldsa65-2027.key
   ```
2. **Record the new public key fingerprint** (from `keygen` output or `publish --dry-run`) and publish it to the maintainer trust anchor / release notes out-of-band.
3. **Dual-trust window:**
   - Keep the old public key accepted by CI/verifiers for existing immutable records (`schema = 2` records signed under the old key remain valid and must not be mutated in place).
   - Switch CI and maintainer publishing to the new key via:
     ```sh
     export ISURUS_SIGNING_KEY=~/.nc/keys/mldsa65-2027.key
     ```
4. **Verify all new publishes** with the new key:
   ```sh
   nc publish --manifest nc.toml --registry ../registry --key ~/.nc/keys/mldsa65-2027.key --dry-run
   nc registry verify --registry ../registry --require-signature --check-sources
   ```
5. **Retire the old private key** once no new releases require it (move to offline archive or securely erase). Keep the old public key only as a historical verifier for previously published immutable versions.

## 3. Emergency Key Revocation Procedure

If a maintainer ML-DSA-65 private key is suspected or confirmed compromised:

1. **Generate a replacement keypair immediately** (do not reuse the compromised key):
   ```sh
   nc keygen --out ~/.nc/keys/mldsa65-recovery.key
   ```
2. **Audit registry commits** since the last known-good commit in `nomancry-inprod/registry` for unexpected `packages/<name>/<version>.toml` records or altered `rev`/`checksum` fields.
3. **Yank affected versions** using the recovery key and a clear reason:
   ```sh
   nc yank <name> <version> \
     --registry ../registry \
     --key ~/.nc/keys/mldsa65-recovery.key \
     --reason "signing key rotated after suspected compromise"
   ```
   *(Review `nc yank ... --dry-run` first to confirm the exact yank record before writing.)*
4. **Re-publish clean releases** at a new immutable SemVer version (never overwrite an existing `<version>.toml` record once consumers have locked it) using `--key ~/.nc/keys/mldsa65-recovery.key`.
5. **Verify index integrity** end-to-end:
   ```sh
   nc registry verify --registry ../registry --require-signature --check-sources
   ```
6. **Notify downstream consumers** to run `nc update --dry-run` / `nc lock --check` and review capability diffs via `nc cap-diff`.

## 4. Re-signing External `nomancry-inprod/registry` `0.3.0.toml` (`shoal` / `sonar`)

> Note: `nomancry-inprod/registry` is an external repository not vendored in this repo. Run these commands on a maintainer workstation that holds the ML-DSA-65 private key.

```sh
# 1. Verify signing key availability (default: ~/.nc/keys/mldsa65.key)
export ISURUS_SIGNING_KEY="${ISURUS_SIGNING_KEY:-$HOME/.nc/keys/mldsa65.key}"

# 2. Clone or update the external registry index
git clone https://github.com/nomancry-inprod/registry.git ../registry
# (or: git -C ../registry pull --ff-only)

# 3. For each package (shoal and sonar) in a clean checkout pinned to the v0.3.0 release commit:
cd ../shoal
nc publish --manifest nc.toml --registry ../registry --key "$ISURUS_SIGNING_KEY" --dry-run
nc publish --manifest nc.toml --registry ../registry --key "$ISURUS_SIGNING_KEY"

cd ../sonar
nc publish --manifest nc.toml --registry ../registry --key "$ISURUS_SIGNING_KEY" --dry-run
nc publish --manifest nc.toml --registry ../registry --key "$ISURUS_SIGNING_KEY"

# 4. Verify the signed 0.3.0.toml records and their source trees/checksums
nc registry verify --registry ../registry --require-signature --check-sources

# 5. Inspect capability changes vs legacy 0.2.0.toml before opening the PR
nc cap-diff \
  --old-record ../registry/packages/shoal/0.2.0.toml \
  --new-record ../registry/packages/shoal/0.3.0.toml \
  --fail-on-escalation

nc cap-diff \
  --old-record ../registry/packages/sonar/0.2.0.toml \
  --new-record ../registry/packages/sonar/0.3.0.toml \
  --fail-on-escalation

# 6. Commit packages/{shoal,sonar}/0.3.0.toml in ../registry on a branch and open a PR
```

### Guardrails
- `nc publish` refuses to overwrite an existing `<version>.toml` record by design (immutability invariant). If an unsigned or stale `0.3.0.toml` already exists in `nomancry-inprod/registry`, move/remove it on the branch before re-running `nc publish` or bump to `0.3.1`.
- Never commit private keys (`*.key`) to Git.
- Always run `nc registry verify --registry ../registry --require-signature --check-sources` after editing any record.
