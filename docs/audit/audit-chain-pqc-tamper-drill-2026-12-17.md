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
| `server/dist/cli.js` SHA-256 | `a0b4e86be118275890a811faae5d9bcc582f48fd04fea7975ef7e755c76db6c3` |
| `server/dist/index.js` SHA-256 | `b6eaa51a5179eaa2647f6d6bbaba6ac30d26fe9410db8c5549f614a0554fb1ca` |
| Post-quantum implementation | `@noble/post-quantum` `0.7.1` (`ml_dsa87`, FIPS 204 ML-DSA-87: `2592 B` public key, `4896 B` secret key, `4627 B` signature) |
| Primary hybrid identity ID | `667b9fc27616914cbc808954ae16d39e` |
| Primary DID (`did:key`) | `did:key:z6MkvdzZkpXF9CNdASxJkDSRTGmJwcjnVEfdu9Cni3kJuLfr` |
| Signature suite | `ed25519+ml-dsa-87-v1` (`Ed25519+ML-DSA-87`) |
| Pinned Ed25519 public key | `8HrgZCnDUkpblRbu9433r_vjOFtOfhfwrc-mcwRt-Ik` (`43` base64url chars, `32 B`) |
| Pinned ML-DSA-87 public key | `gKo8ECcijJpFZu909QnK6LBuyISfL83oiUCC0ZbC...` (`3456` base64url chars, `2592 B`) |
| Captured timestamp | `2026-12-18T03:32:11.398Z` (`2026-12-17` Pacific) |

## Drill execution sequence

1. **Isolated custody setup and hybrid primary identity creation.** Initialized an isolated temporary fortress directory under `/private/tmp` via `node server/dist/cli.js init --no-confirm --no-pin --no-identity --no-provision-local-intelligence` (with a temporary `PATH` keychain shim so the operator's macOS login keychain remained untouched), minted the primary hybrid operator identity via `node server/dist/cli.js identity create --suite ed25519+ml-dsa-87-v1 --label drill-operator --fortress <dir> --json`, confirmed `signature_suite`, `public_key`, and `pq_public_key` via `node server/dist/cli.js identity show --fortress <dir> --json`, and reset the five pre-identity bootstrap records so operational sequence `1` began under the hybrid primary identity.
2. **Production server boot and multi-interval critical audit writes.** Booted `createSanctuaryServer` from `server/dist/index.js` against the filesystem fortress (`SANCTUARY_RECOVERY_KEY` unlock), verifying clean boot and `cleanup()` flush of hybrid checkpoint `2` (`audit-checkpoint-00000000000000000002`). Then instantiated bare production `new AuditLog(storage, masterKey)` (zero test signer or key-resolver overrides) over `FilesystemStorage` and appended:
   - `100` critical `state_write` entries (`seq 3..102`) followed by `flush()`, committing hybrid checkpoint `102` (`audit-checkpoint-00000000000000000102`) and snapshotting the MAC-authenticated `_audit_checkpoints/__signing_head` bytes at checkpoint `102`;
   - `100` additional critical `state_write` entries (`seq 103..202`, each stamped with `signed_checkpoint_high_water: 102`) followed by `flush()`, committing hybrid checkpoint `202` (`audit-checkpoint-00000000000000000202`, `signature` `86` chars, `pq_signature` `6170` chars);
   - `1` post-checkpoint entry (`seq 203`, `entry_hash: 6b097aad55baa578ff5ea30bd7d17983a9226b07b3f3b2e70663d8b5e824fcf4`, `signed_checkpoint_high_water: 202`).
3. **Export and dual-surface verification across clean and mutated fixtures.** Cloned the filesystem fortress into five isolated directories, applied one targeted on-disk storage mutation per directory, tested local reload via bare `new AuditLog(storage, masterKey).query({})`, exported each store via `node server/dist/cli.js audit-chain export --fortress <dir> --output <fixture>.jsonl`, and verified each JSONL file offline via `node server/dist/cli.js audit-chain verify --input <fixture>.jsonl --public-key <ed> --pq-public-key <pq>`.

## Summary of captured results

| Fixture | Exported JSONL SHA-256 | Local `AuditLog` reload | `audit-chain verify` exit / verdict | Recorded finding kinds (local / offline) |
|---|---|---|---|---|
| `0-clean` (`203` entries, `3` cp) | `86c722d669ce748ac23c3236b25df3fb8f536fda09fc80f787c6b9c90d8af181` | `PASS` | `0` / `PASS` (`3/3` pinned) | None / None |
| `0-clean` (`--trust-embedded`) | `86c722d669ce748ac23c3236b25df3fb8f536fda09fc80f787c6b9c90d8af181` | `PASS` | `0` / `PASS` (`3/3` embedded) | None / None |
| `0-clean` (`--public-key` only) | `86c722d669ce748ac23c3236b25df3fb8f536fda09fc80f787c6b9c90d8af181` | N/A | `1` / `FAIL` (`0` verified) | N/A / `checkpoint_signature_missing_key` (`x3`) |
| `1-entry-ciphertext-tamper` | `705f7c9bbdd1d953beae427190bfc385aff745780971acf408cc2daaf8aac2aa` | `FAIL` | `1` / `FAIL` | `entry_hash_mismatch`, `entry_decrypt_failed`, `prev_hash_mismatch`, `checkpoint_root_mismatch` |
| `2-ed25519-half-tamper` | `ecaf1d32a02d8d872e6c8a374e75344bcb0218d9a76d72b3d6d79d0d01c393f6` | `FAIL` | `1` / `FAIL` | `checkpoint_signature_mismatch` / `checkpoint_signature_invalid` |
| `3-mldsa87-half-tamper` | `5f9341c5274b0e901d711ead77686cb80b17385bfb5d74ca7ac8aeda946ad6a3` | `FAIL` | `1` / `FAIL` | `checkpoint_signature_mismatch` / `checkpoint_signature_invalid` |
| `4-pq-strip-downgrade` (all 3 modes) | `92d32bb6cf11ab059e4b572d62588142fddd70511b418364387e4f36cd0c7837` | `FAIL` | `1` / `FAIL` | `checkpoint_signature_mismatch` / `checkpoint_signature_invalid` |
| `5-signing-head-replay` | `575da557b25edb4d6f0bb183c9ac4185ea3edad9d1be0b90213fd25df6ad6b6c` | `FAIL` | `1` / `FAIL` | `checkpoint_signing_downgrade` (`x2`, veto) / `checkpoint_high_water_mismatch` |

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

1. **On-host vs offline `signed_checkpoint_high_water`.** On-host post-checkpoint V2 entries bind `signed_checkpoint_high_water` under MAC'd `__head_anchor`; pre-entry and full-evidence erasure are off-host (**IC-05-DG**). Offline `audit-chain verify` has no custody MAC, so uncheckpointed tails without an external head hash need off-host anchoring or a later checkpoint (**IC-05-DG**).
2. **Store rollback.** Store erasure or snapshot rollback needs off-host anchoring (**IC-05-DG**).
3. **Pre-identity bootstrap checkpoints.** On a fortress initialized via `sanctuary init --no-identity` where `sanctuary identity create --suite ed25519+ml-dsa-87-v1` is run afterward without resetting bootstrap audit records, `init` flushes an `unsigned: true` checkpoint at `seq 5` prior to identity creation. In a separate control capture (`2026-12-18T01:36:02Z`, JSONL SHA-256 `5697370f6dd095e4422cc764f26cefccb01892695acf95cb5f49eb314ae4f689`), `sanctuary audit-chain verify` verified the three subsequent hybrid checkpoints (`7`, `107`, `207`) and exited `1` (`FAIL`) with `checkpoint_unsigned` on `seq 5`, preserving the documented pre-identity unsigned-checkpoint bound.
4. **Split daemon chain, multi-chain single-file export, and offline rotation-anchor MAC scope.** The root Castle Wall daemon's split audit store (`_audit-daemon`) continues writing `unsigned: true` checkpoints; single-file JSONL export covers one chain at a time; and standalone offline verification checks rotation-anchor shape and hash linkage while custody-key MAC verification remains local to the custody-holding host.
5. **Automated verification suites.** Deterministic CI test suites covering these same positive and negative vectors ship in `server/test/core/pqc-hybrid-mldsa87-identity.test.ts` and `server/test/audit/pqc-hybrid-checkpoint-ic05-drill.test.ts`.
