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
| Branch | `feat/pqc-hybrid-identity-checkpoints-ic05-2026-12-17` |
| `server/dist/cli.js` SHA-256 | `e16c34cda1f74d6e0525d1cf1fc737e7b9b3d17b756b2d05bce7297c78e9a3f0` |
| `server/dist/index.js` SHA-256 | `b074a097508c4056d040eb48c841d3480db15114e44da223ac461fd056927f6d` |
| Post-quantum implementation | `@noble/post-quantum` `0.7.1` (`ml_dsa87`, FIPS 204 ML-DSA-87: `2592 B` public key, `4896 B` secret key, `4627 B` signature) |
| Primary hybrid identity ID | `67812fd26011a9a8941c98fdce482bae` |
| Primary DID (`did:key`) | `did:key:z6MkoLNHRPrFmP1eZpTZ5nUGJ8dnV2tn2qTk8yP46Be1D8yB` |
| Signature suite | `ed25519+ml-dsa-87-v1` (`Ed25519+ML-DSA-87`) |
| Pinned Ed25519 public key | `g_UrprMUyMXBW0-43XkqMuvuEktfZ8-6PtDbqJFDfLY` (`43` base64url chars, `32 B`) |
| Pinned ML-DSA-87 public key | `4zCiVagQ_ARCIF0HlLxWBraUxahFi4foBRTEUXp-...` (`3456` base64url chars, `2592 B`) |
| Captured timestamp | `2026-12-18T01:43:07.618Z` (`2026-12-17` Pacific) |

## Drill execution sequence

1. **Isolated custody setup and hybrid primary identity creation.** Initialized an isolated temporary fortress directory under `/private/tmp` via `node server/dist/cli.js init --no-confirm --no-pin --no-identity --no-provision-local-intelligence` (with a temporary `PATH` keychain shim so the operator's macOS login keychain remained untouched), minted the primary hybrid operator identity via `node server/dist/cli.js identity create --suite ed25519+ml-dsa-87-v1 --label drill-operator --fortress <dir> --json`, confirmed `signature_suite`, `public_key`, and `pq_public_key` via `node server/dist/cli.js identity show --fortress <dir> --json`, and reset the five pre-identity bootstrap records so operational sequence `1` began under the hybrid primary identity.
2. **Production server boot and multi-interval critical audit writes.** Booted `createSanctuaryServer` from `server/dist/index.js` against the filesystem fortress (`SANCTUARY_RECOVERY_KEY` unlock), verifying clean boot and `cleanup()` flush of hybrid checkpoint `2` (`audit-checkpoint-00000000000000000002`). Then instantiated bare production `new AuditLog(storage, masterKey)` (zero test signer or key-resolver overrides) over `FilesystemStorage` and appended:
   - `100` critical `state_write` entries (`seq 3..102`) followed by `flush()`, committing hybrid checkpoint `102` (`audit-checkpoint-00000000000000000102`) and snapshotting the MAC-authenticated `_audit_checkpoints/__signing_head` bytes at checkpoint `102`;
   - `100` additional critical `state_write` entries (`seq 103..202`, each stamped with `signed_checkpoint_high_water: 102`) followed by `flush()`, committing hybrid checkpoint `202` (`audit-checkpoint-00000000000000000202`, `signature` `86` chars, `pq_signature` `6170` chars);
   - `1` post-checkpoint critical `state_write` entry (`seq 203`, `entry_hash: 539e914881ff898540bd3be4bc89443c883f4c25b6a716f247ccfa604d3f285b`), durably persisted with `signed_checkpoint_high_water: 202` bound inside `computeAuditEntryHash` and anchored by `__head_anchor`.
3. **Export and dual-surface verification across clean and mutated fixtures.** Cloned the filesystem fortress into five isolated directories, applied one targeted on-disk storage mutation per directory, tested local reload via bare `new AuditLog(storage, masterKey).query({})`, exported each store via `node server/dist/cli.js audit-chain export --fortress <dir> --output <fixture>.jsonl`, and verified each JSONL file offline via `node server/dist/cli.js audit-chain verify --input <fixture>.jsonl --public-key <ed> --pq-public-key <pq>`.

## Summary of captured results

| Fixture | Exported JSONL SHA-256 | Local `AuditLog` reload | `audit-chain verify` exit / verdict | Recorded finding kinds (local / offline) |
|---|---|---|---|---|
| `0-clean` (`203` entries, `3` hybrid checkpoints at `2`, `102`, `202`) | `1d8ae3367dd9aa13c4075f03a47c5a760261477467fb56470afbb6d05fbcf783` | `PASS` (`0` findings) | Exit `0` / `PASS` (`3/3` pinned hybrid signatures verified) | None / None |
| `0-clean` (`--trust-embedded` check) | `1d8ae3367dd9aa13c4075f03a47c5a760261477467fb56470afbb6d05fbcf783` | `PASS` (`0` findings) | Exit `0` / `PASS` (`3/3` embedded hybrid signatures verified) | None / None |
| `0-clean` (`--public-key <ed>` only, `--pq-public-key` omitted) | `1d8ae3367dd9aa13c4075f03a47c5a760261477467fb56470afbb6d05fbcf783` | N/A (CLI key-policy check) | Exit `1` / `FAIL` | N/A / `checkpoint_signature_missing_key` (`x3`) |
| `1-entry-ciphertext-tamper` (1-bit flip in `encrypted_payload_bytes` at `seq 51`) | `3d57c56fbc6b53c4de60cbf803424b19bd3901b1c79434cc8b03800e1bf49805` | `FAIL` (`AuditIntegrityError`) | Exit `1` / `FAIL` | `entry_hash_mismatch`, `entry_decrypt_failed`, `prev_hash_mismatch`, `checkpoint_root_mismatch` / `entry_hash_mismatch`, `prev_hash_mismatch`, `checkpoint_root_mismatch` |
| `2-ed25519-half-tamper` (1-bit flip in `signature` on checkpoint `102`; `pq_signature` intact) | `58a5cc5d4d6930525b485ea77a8ffbb0acb1b3185b719acde3a80d3c8e35866a` | `FAIL` (`AuditIntegrityError`) | Exit `1` / `FAIL` | `checkpoint_signature_mismatch` / `checkpoint_signature_invalid` |
| `3-mldsa87-half-tamper` (1-bit flip in `pq_signature` on checkpoint `102`; `signature` intact) | `b16b20dc837dd079a599f5734e60b00385b9ab7ed23ef531a7b2617b17a9fae4` | `FAIL` (`AuditIntegrityError`) | Exit `1` / `FAIL` | `checkpoint_signature_mismatch` / `checkpoint_signature_invalid` |
| `4-pq-strip-downgrade` (checkpoint `102` rewritten to `signature_algorithm: "Ed25519"`, `pq_signature` removed) | `6af6c4f9de50e426ff130661df7812a1628e59309619c917051bba945a7661bc` | `FAIL` (`AuditIntegrityError`) | Exit `1` / `FAIL` | `checkpoint_signature_mismatch` / `checkpoint_signature_invalid` |
| `5-signing-head-replay` (tail checkpoint `202` deleted + authentic checkpoint-`102` `__signing_head` replayed; `seq 203` holds `signed_checkpoint_high_water: 202`) | `29336fc08ecc30583ddd9f1717eca06e0a62a44c7097bad7ce5d7e17faa4c2a0` | `FAIL` (`AuditIntegrityError`) | Exit `1` / `FAIL` | `checkpoint_signing_downgrade` (`x2`, coverage veto active) / `checkpoint_high_water_mismatch` (`expected: 202, actual: 102`) |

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

1. **Post-checkpoint entry commitment window (`signed_checkpoint_high_water`).** Local and offline detection of signing-head replay paired with tail-checkpoint deletion holds once at least one subsequent V2 audit entry has been persisted after that signed checkpoint, binding `signed_checkpoint_high_water` into `entry_hash` and `_audit_checkpoints/__head_anchor`. If a signed checkpoint is the final write before any subsequent audit entry is appended, replaying an earlier `__signing_head` while deleting that final checkpoint remains bounded by off-host export comparison.
2. **Whole-store erasure and complete-evidence rollback.** Deleting `_audit` and `_audit_checkpoints` while `_meta/audit-head-anchor-established-v1` survives fails closed locally with `tail_anchor_missing` (observed during drill setup). Erasing the entire fortress directory (including `_meta` and both signing control records) or rolling back the whole filesystem snapshot to an earlier point in time requires off-host export custody or external transparency-log anchoring.
3. **Pre-identity bootstrap checkpoints.** On a fortress initialized via `sanctuary init --no-identity` where `sanctuary identity create --suite ed25519+ml-dsa-87-v1` is run afterward without resetting bootstrap audit records, `init` flushes an `unsigned: true` checkpoint at `seq 5` prior to identity creation. In a separate control capture (`2026-12-18T01:36:02Z`, JSONL SHA-256 `5697370f6dd095e4422cc764f26cefccb01892695acf95cb5f49eb314ae4f689`), `sanctuary audit-chain verify` verified the three subsequent hybrid checkpoints (`7`, `107`, `207`) and exited `1` (`FAIL`) with `checkpoint_unsigned` on `seq 5`, preserving the documented pre-identity unsigned-checkpoint bound.
4. **Split daemon chain, multi-chain single-file export, and offline rotation-anchor MAC scope.** The root Castle Wall daemon's split audit store (`_audit-daemon`) continues writing `unsigned: true` checkpoints; single-file JSONL export covers one chain at a time; and standalone offline verification checks rotation-anchor shape and hash linkage while custody-key MAC verification remains local to the custody-holding host.
5. **Automated verification suites.** Deterministic CI test suites covering these same positive and negative vectors ship in `server/test/core/pqc-hybrid-mldsa87-identity.test.ts` and `server/test/audit/pqc-hybrid-checkpoint-ic05-drill.test.ts`.
