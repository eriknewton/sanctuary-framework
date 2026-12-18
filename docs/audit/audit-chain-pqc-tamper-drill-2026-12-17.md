---
title: Hybrid Ed25519 + ML-DSA-87 audit-chain verification and tamper drill, 2026-12-17 (IC-05)
date: 2026-12-17
author: Erik Newton
status: drill-evidence
severity: audit-chain tamper-evidence drill
scope: end-to-end execution of built CLI verbs (`identity create --suite ed25519+ml-dsa-87-v1`, `identity show`, `audit-chain export`, `audit-chain verify`) and production `FilesystemStorage` + `AuditLog` verification across a clean hybrid checkpoint chain and five deliberate tamper fixtures on Apple Silicon macOS
---

# Hybrid `Ed25519 + ML-DSA-87` audit-chain verification and tamper drill, 2026-12-17 (`IC-05`)

**Purpose.** Record positive end-to-end execution and negative tamper refusal of Sanctuary's CNSA 2.0 / FIPS 204 hybrid `Ed25519 + ML-DSA-87` (`ed25519+ml-dsa-87-v1`) fortress identity and audit-checkpoint pipeline, together with chain-embedded `signed_checkpoint_high_water` verification (**IC-05**), using the built CLI (`server/dist/cli.js`) and built server runtime (`server/dist/index.js`) over `FilesystemStorage` on Apple Silicon macOS.

## Platform and built artifacts

| Item | Value |
|---|---|
| Host | Apple Silicon Mac (`darwin-arm64`), Node.js `v24.14.0` |
| Branch | `feat/pqc-hybrid-ic05-2026-12-17` |
| `server/dist/cli.js` SHA-256 | `667ea3564c39457d426b61a93565bdd71fbe99c77ec5a8a8599f1a66f73484db` |
| `server/dist/index.js` SHA-256 | `620b9b580dbd24dbcde0ae1a5657c39e87e46e8371487564316cd6b9c7371a36` |
| Post-quantum implementation | `@noble/post-quantum` `0.7.1` (`ml_dsa87`, FIPS 204 ML-DSA-87: `2592 B` public key, `4896 B` secret key, `4627 B` signature) |
| Primary hybrid identity ID | `a69cded9aa9b10b5daaf023d74046929` |
| Primary DID (`did:key`) | `did:key:z6Mkk59aXeZSkbaZ3SyfkkhQDS2sRa3HsUPSBgzQXYKstC4B` |
| Signature suite | `ed25519+ml-dsa-87-v1` (`Ed25519+ML-DSA-87`) |
| Pinned Ed25519 public key | `U3wILuLVBlWfrP-VlM5D9hE554oU01CH4FHei7rd01w` (`43` base64url chars, `32 B`) |
| Pinned ML-DSA-87 public key | `HNKXfx8FnMuB_lUJuRJqlygF6qapokV5PTG4hLAM...` (`3456` base64url chars, `2592 B`) |
| Captured timestamp | `2026-12-18T04:18:49.147Z` (`2026-12-17` Pacific) |

## Drill execution sequence

1. **Isolated custody setup and hybrid primary identity creation.** Initialized an isolated temporary fortress directory under `/private/tmp` via `node server/dist/cli.js init --no-confirm --no-pin --no-identity --no-provision-local-intelligence` (with a temporary `PATH` keychain shim so the operator's macOS login keychain remained untouched), minted the primary hybrid operator identity via `node server/dist/cli.js identity create --suite ed25519+ml-dsa-87-v1 --label drill-operator --fortress <dir> --json`, confirmed `signature_suite`, `public_key`, and `pq_public_key` via `node server/dist/cli.js identity show --fortress <dir> --json`, and reset the five pre-identity bootstrap records so operational sequence `1` began under the hybrid primary identity.
2. **Production server boot and multi-interval critical audit writes.** Booted `createSanctuaryServer` from `server/dist/index.js` against the filesystem fortress (`SANCTUARY_RECOVERY_KEY` unlock), verifying clean boot and `cleanup()` flush of hybrid checkpoint `2` (`audit-checkpoint-00000000000000000002`). Then instantiated bare production `new AuditLog(storage, masterKey)` (zero test signer or key-resolver overrides) over `FilesystemStorage` and appended:
   - `100` critical `state_write` entries (`seq 3..102`) followed by `flush()`, committing hybrid checkpoint `102` (`audit-checkpoint-00000000000000000102`) and snapshotting the MAC-authenticated `_audit_checkpoints/__signing_head` bytes at checkpoint `102`;
   - `100` additional critical `state_write` entries (`seq 103..202`, each stamped with `signed_checkpoint_high_water: 102`) followed by `flush()`, committing hybrid checkpoint `202` (`audit-checkpoint-00000000000000000202`, `signature` `86` chars, `pq_signature` `6170` chars);
   - `1` post-checkpoint entry (`seq 203`, `entry_hash: 1e0a9a8e74a3cea14ed1e24d997326b1897dde045b209ed13ca7bbe50f73efdc`, `signed_checkpoint_high_water: 202`).
3. **Export and dual-surface verification across clean and mutated fixtures.** Cloned the filesystem fortress into five isolated directories, applied one targeted on-disk storage mutation per directory, tested local reload via bare `new AuditLog(storage, masterKey).query({})`, exported each store via `node server/dist/cli.js audit-chain export --fortress <dir> --output <fixture>.jsonl`, and verified each JSONL file offline via `node server/dist/cli.js audit-chain verify --input <fixture>.jsonl --public-key <ed> --pq-public-key <pq>`.

## Summary of captured results

| Fixture | Exported JSONL SHA-256 | Local `AuditLog` reload | `audit-chain verify` exit / verdict | Recorded finding kinds (local / offline) |
|---|---|---|---|---|
| `0-clean` (`203` entries, `3` cp) | `74833f286539ff7092b7fade3149f7f48ed91a51b333991c683d188476abe78a` | `PASS` | `0` / `PASS` (`3/3` pinned) | None / None |
| `0-clean` (`--trust-embedded`) | `74833f286539ff7092b7fade3149f7f48ed91a51b333991c683d188476abe78a` | `PASS` | `0` / `PASS` (`3/3` embedded) | None / None |
| `0-clean` (`--public-key` only) | `74833f286539ff7092b7fade3149f7f48ed91a51b333991c683d188476abe78a` | N/A | `1` / `FAIL` (`0` verified) | N/A / `checkpoint_signature_missing_key` (`x3`), `checkpoint_high_water_mismatch` |
| `1-entry-ciphertext-tamper` | `0b37441eb9a65be6df81314db5da5a40667675bc3001711126e244b479cbd607` | `FAIL` | `1` / `FAIL` | `entry_hash_mismatch`, `entry_decrypt_failed`, `prev_hash_mismatch`, `checkpoint_root_mismatch` |
| `2-ed25519-half-tamper` | `732612111cbcb73ee73edd43a9b7bfc48a2acd4b814fc1fc0ae568325ec0da75` | `FAIL` | `1` / `FAIL` | `checkpoint_signature_mismatch` / `checkpoint_signature_invalid` |
| `3-mldsa87-half-tamper` | `7beafec0f5cf31c6e74f5b0dd7a69a5acef0e20356e8f183445ee7891eda0e3c` | `FAIL` | `1` / `FAIL` | `checkpoint_signature_mismatch` / `checkpoint_signature_invalid` |
| `4-pq-strip-downgrade` (all 3 modes) | `aaafe4fdbec1a4878dffff9fcdad91600ea8d4ac1d3b98cb56a219272538ac70` | `FAIL` | `1` / `FAIL` | `checkpoint_signature_mismatch` / `checkpoint_signature_invalid` |
| `5-signing-head-replay` | `a444b278fba86d051289a176f487ff74ac6c7438792e2bed0edc68d6063626da` | `FAIL` | `1` / `FAIL` | `checkpoint_signing_downgrade` (`x2`, veto) / `checkpoint_high_water_mismatch` |

## Representative verifier outputs

Clean hybrid chain (`0-clean.jsonl` verified with `--public-key` and `--pq-public-key`, exit `0`):

```json
{
  "verdict": "PASS",
  "entries_verified": 203,
  "checkpoints_verified": 3,
  "signature_basis": "pinned",
  "signatures_verified": 3,
  "signatures_skipped": 0,
  "legacy_anchors_verified": 0,
  "findings": []
}
```

PQ-strip downgrade refusal (`4-pq-strip-downgrade.jsonl`, exit `1`):

```json
{
  "kind": "checkpoint_signature_invalid",
  "seq": 102,
  "message": "Checkpoint at seq 102 has signature_algorithm Ed25519, expected Ed25519+ML-DSA-87 under pinned hybrid keys (downgrade rejected)"
}
```

Signing-head replay plus tail-checkpoint deletion refusal (`5-signing-head-replay.jsonl`, exit `1`):

```json
{
  "kind": "checkpoint_high_water_mismatch",
  "seq": 202,
  "expected": 202,
  "actual": 102,
  "message": "Entries commit signed_checkpoint_high_water 202 inside the hash chain, but highest exported signed checkpoint is 102 (tail checkpoint deleted)"
}
```

## Limits and bounds of this record

1. **On-host vs offline `signed_checkpoint_high_water` and control erasure.** On-host post-checkpoint V2 entries bind `signed_checkpoint_high_water` under MAC'd `__head_anchor` (`checkpoint_signing_downgrade` + veto); erasing `_audit` and `_audit_checkpoints` with `_meta` surviving fails closed (`tail_anchor_missing`, unit-tested), and erasing both signing control records over surviving signed evidence latches a recovery warning. Tail truncation prior to a post-checkpoint entry and uncheckpointed offline tails (no custody MAC) need off-host anchoring (**IC-05-DG**).
2. **Complete erasure and rollback.** Complete erasure of `_audit` plus both control records or whole-store rollback needs off-host anchoring (**IC-05-DG**).
3. **Pre-identity bootstrap checkpoints.** On a fortress initialized via `sanctuary init --no-identity` where `sanctuary identity create --suite ed25519+ml-dsa-87-v1` is run afterward without resetting bootstrap audit records, `init` flushes an `unsigned: true` checkpoint at `seq 5` prior to identity creation. In a separate control capture (`2026-12-18T01:36:02Z`, JSONL SHA-256 `5697370f6dd095e4422cc764f26cefccb01892695acf95cb5f49eb314ae4f689`), `sanctuary audit-chain verify` verified the three subsequent hybrid checkpoints (`7`, `107`, `207`) and exited `1` (`FAIL`) with `checkpoint_unsigned` on `seq 5`, preserving the documented pre-identity unsigned-checkpoint bound.
4. **Split daemon chain, multi-chain single-file export, and offline rotation-anchor MAC scope.** The root Castle Wall daemon's split audit store (`_audit-daemon`) continues writing `unsigned: true` checkpoints; single-file JSONL export covers one chain at a time; and standalone offline verification checks rotation-anchor shape and hash linkage while custody-key MAC verification remains local to the custody-holding host.
5. **Automated verification suites.** Deterministic CI test suites covering these same positive and negative vectors ship in `server/test/core/pqc-hybrid-mldsa87-identity.test.ts` and `server/test/audit/pqc-hybrid-checkpoint-ic05-drill.test.ts`.
