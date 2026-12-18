# Sanctuary Audit Chain Export Format

Version: 1.1
Produced by: `sanctuary audit-chain export`
Verified by: `sanctuary audit-chain verify`, with current bounds below.
Production call sites sign checkpoints when the fortress holds an identity (classical `Ed25519` or CNSA 2.0 / FIPS 204 hybrid `Ed25519+ML-DSA-87`); a fortress with no identity yet, and the root daemon's split audit store, write honestly unsigned checkpoints. Post-checkpoint entries commit `signed_checkpoint_high_water` inside the hash chain, closing signing-head replay locally and offline (**IC-05**).

## Overview

The audit chain export format is a JSONL (newline-delimited JSON) file where each line is one JSON object. The file is produced without requiring the master passphrase: it reads raw envelope bytes from storage and serializes the structural chain metadata. The `encrypted_payload_bytes` field within each entry record remains encrypted -- it is included because it is needed to recompute the `entry_hash`, not because it reveals audit content.

## Record Types

### `entry` -- Audit chain entry

Every append to the audit log produces one entry record.

```json
{
  "type": "entry",
  "seq": 1,
  "schema_version": 2,
  "prev_hash": "GENESIS",
  "entry_hash": "<64-char hex>",
  "timestamp": "2026-05-16T00:00:00.000Z",
  "encrypted_payload_bytes": "<base64url>"
}
```

| Field | Description |
|-------|-------------|
| `type` | Always `"entry"` |
| `seq` | Monotonically increasing sequence number starting at 1 (or after legacy anchor) |
| `schema_version` | Always `2` for v2 chain entries |
| `prev_hash` | `entry_hash` of the previous entry, or `"GENESIS"` for the first entry, or the legacy anchor `root_hash` after migration |
| `entry_hash` | SHA-256 of the canonical JSON of `{sequence, prev_hash, timestamp, encrypted_payload_bytes, schema_version, signed_checkpoint_high_water?}` (keys sorted, `undefined` omitted, no spaces) |
| `timestamp` | ISO 8601 timestamp of when the entry was written |
| `encrypted_payload_bytes` | Base64url-encoded encrypted audit payload. Sufficient to recompute `entry_hash`; content remains confidential without the master key |
| `signed_checkpoint_high_water` | Optional positive integer: highest committed signed checkpoint sequence known when the entry was persisted. Omitted before the first signed checkpoint; monotonically non-decreasing thereafter |

**Hash recomputation:** An external verifier recomputes `entry_hash` as:

```
entry_hash = SHA-256(canonical_json({
  "encrypted_payload_bytes": <value>,
  "prev_hash": <value>,
  "schema_version": 2,
  "sequence": <value>,
  "timestamp": <value>
}))
```

where `canonical_json` sorts object keys lexicographically at every level and uses no whitespace.

### `checkpoint` -- Periodic audit checkpoint

A checkpoint is written after every `checkpointInterval` critical appends (default: 100). It covers a span of consecutive entries and optionally carries an Ed25519 signature over the span root hash.

```json
{
  "type": "checkpoint",
  "checkpoint_kind": "audit-checkpoint",
  "checkpoint_sequence": 100,
  "from_sequence": 1,
  "root_hash": "<64-char hex>",
  "previous_checkpoint_sequence": 0,
  "signed_at": "2026-05-16T00:00:00.000Z",
  "signer_kid": "<identity-id or null>",
  "signature": "<base64url or null>",
  "public_key": "<base64url>",
  "unsigned": false
}
```

| Field | Description |
|-------|-------------|
| `type` | Always `"checkpoint"` |
| `checkpoint_kind` | Always `"audit-checkpoint"` |
| `checkpoint_sequence` | The `seq` of the last entry covered by this checkpoint |
| `from_sequence` | The `seq` of the first entry covered by this checkpoint |
| `root_hash` | SHA-256 of `canonical_json({"leaf_hashes": [entry_hash_N, ...]})` where the array covers `[from_sequence, checkpoint_sequence]` |
| `previous_checkpoint_sequence` | `checkpoint_sequence` of the preceding checkpoint, or `0` if this is the first |
| `signed_at` | ISO 8601 timestamp |
| `signer_kid` | Identity ID of the signing key, or `null` if unsigned |
| `signature` | Base64url-encoded Ed25519 signature (64 bytes), or `null` if unsigned |
| `signature_algorithm` | `"Ed25519"`, `"Ed25519+ML-DSA-87"`, or `null` when unsigned |
| `signature_suite` | Optional suite tag (`"ed25519+ml-dsa-87-v1"` on hybrid checkpoints) |
| `pq_signature` | Optional canonical base64url ML-DSA-87 signature (4627 bytes), required when `signature_algorithm` is `"Ed25519+ML-DSA-87"` |
| `public_key` | Base64url-encoded Ed25519 public key (embedded for verifier convenience), present when signed |
| `pq_public_key` | Optional canonical base64url ML-DSA-87 public key (2592 bytes), present on hybrid signed checkpoints |
| `unsigned` | Required boolean: `true` means no signing identity was available at checkpoint time; this `type: "checkpoint"` record produces `checkpoint_unsigned` and the export does not PASS. A missing or non-boolean value produces `schema_error`. |

**Signature verification:** The signed bytes are:

```
message = "sanctuary.audit-checkpoint.v1\n" + canonical_json({
  "checkpoint_kind": "audit-checkpoint",
  "checkpoint_sequence": <value>,
  "from_sequence": <value>,
  "previous_checkpoint_sequence": <value>,
  "root_hash": <value>,
  "signature_suite": "ed25519+ml-dsa-87-v1", // hybrid only
  "signed_at": <value>
})
```

The signature is an Ed25519 signature over `message` using the key identified by `signer_kid`. The `public_key` field in the export contains the signing public key in base64url format; a verifier may also supply a trusted key via `--public-key <base64url>` to override the embedded key.

### `legacy_anchor` -- Migration anchor for pre-v2 entries

If a fortress was originally created before v2 chain tracking was introduced, the pre-v2 entries are anchored into the chain at load time. The legacy anchor captures this anchor point.

```json
{
  "type": "legacy_anchor",
  "checkpoint_sequence": 5,
  "from_sequence": 1,
  "root_hash": "<64-char hex>",
  "previous_checkpoint_sequence": 0,
  "signed_at": "2026-05-16T00:00:00.000Z",
  "signer_kid": null,
  "signature": null,
  "unsigned": true
}
```

The `root_hash` is the SHA-256 of the canonical JSON of the legacy entry digests. V2 entries begin at `checkpoint_sequence + 1` and their `prev_hash` is this `root_hash`.

## File Layout

Records appear in this order:
1. All `entry` records, sorted by `seq` ascending
2. All `checkpoint` and `legacy_anchor` records, sorted by `checkpoint_sequence` ascending

An empty export does not PASS verification. An export with entries but no `type: "checkpoint"` records may PASS without a key policy, with `signature_basis: "none"` and no signature evidence (short-lived logs may not yet have checkpoints). With `--public-key` or `--trust-embedded`, zero checkpoint records produces `checkpoint_coverage_absent` and FAIL. An export whose only records are rotation or legacy anchors has no checkpoint to verify and PASSes its other checks when no key is supplied, and FAILs with `checkpoint_coverage_absent` under a key.

## Verification Algorithm

A verifier reading a JSONL export MUST:

1. **Parse** each line as JSON; reject any line that is not valid JSON.
2. **Sort** entries by `seq`, checkpoints/anchors by `checkpoint_sequence`.
3. **Sequence walk:** Starting from `seq = 1` (or `anchor.checkpoint_sequence + 1` if a legacy anchor is present), assert that each entry's `seq` equals the expected sequence and that there are no gaps.
4. **prev_hash walk:** Assert that each entry's `prev_hash` equals the `entry_hash` of the previous entry (or `"GENESIS"` for the first, or the legacy anchor `root_hash` after migration).
5. **Hash recomputation:** For each entry, recompute `entry_hash` from the envelope fields and compare to the stored value.
6. **Checkpoint root:** For each checkpoint, collect the `entry_hash` values for `[from_sequence, checkpoint_sequence]` and recompute the root hash; compare to `root_hash`.
7. **Checkpoint signature & high-water coverage:** Each `type: "checkpoint"` record must carry a boolean `unsigned` field, otherwise report `schema_error`. An `unsigned: true` checkpoint yields `checkpoint_unsigned` under every key policy and the export does not PASS. For a signed checkpoint, verify the classical `Ed25519` signature (or BOTH `Ed25519` and `ML-DSA-87` signatures when `--public-key` + `--pq-public-key` are supplied or on hybrid `"Ed25519+ML-DSA-87"` records under `--trust-embedded`) over the domain-separated signing payload. Passing `--public-key` alone on a hybrid checkpoint, or `--pq-public-key` without `--public-key`, fails closed with `checkpoint_signature_missing_key`. Under `--public-key` + `--pq-public-key`, any non-hybrid checkpoint fails closed with `checkpoint_signature_invalid` (anti-downgrade). Across `entry` records, `signed_checkpoint_high_water` must be monotonically non-decreasing and covered by at least one signed checkpoint with `checkpoint_sequence >= max(signed_checkpoint_high_water)`, otherwise report `checkpoint_high_water_mismatch`.
8. **Legacy anchor:** Assert that `root_hash` is a valid 64-character hex string. Legacy-anchor signatures are outside this verifier's checks; `checkpoint_unsigned` covers only `type: "checkpoint"` records.

In strict mode (default), any single failure causes the verdict to be `FAIL` and the process exits 1. With `--no-strict`, verification still reports `FAIL` with findings and exits 10 after completing the full scan. A clean verification exits 0.

## Verification Report Schema

<!-- The finding kind list must match RecordFindingKind in server/src/cli/audit-chain-verify.ts. -->

```json
{
  "verdict": "PASS | FAIL",
  "entries_verified": 100,
  "checkpoints_verified": 1,
  "signature_basis": "pinned | embedded | none",
  "signatures_verified": 1,
  "signatures_skipped": 0,
  "legacy_anchors_verified": 0,
  "rotation_anchor_scope": "Human-readable bound on what standalone rotation-anchor verification proves",
  "signature_coverage_scope": "Human-readable bound on checkpoint signature policy, coverage, and legacy anchors",
  "findings": [
    {
      "kind": "empty_input | malformed_input | entry_hash_mismatch | prev_hash_mismatch | sequence_gap | checkpoint_root_mismatch | checkpoint_unsigned | checkpoint_coverage_absent | checkpoint_signature_invalid | checkpoint_signature_missing_key | checkpoint_high_water_mismatch | legacy_anchor_mismatch | rotation_anchor_mismatch | schema_error",
      "seq": 5,
      "message": "Human-readable description",
      "expected": "<value>",
      "actual": "<value>"
    }
  ]
}
```

`signature_basis` names the caller's requested policy, not verified signer evidence. `checkpoints_verified` counts checkpoint records examined; `signatures_verified` counts signatures successfully checked. `signatures_skipped` is retained for compatibility and equals the number of `checkpoint_unsigned` findings. The fixed `signature_coverage_scope` field states the keyed zero-checkpoint bound and excludes legacy-anchor signatures.

## Running the Verifier

```bash
# Export from a live fortress
sanctuary audit-chain export --output chain.jsonl

# Verify the export (strict mode, exits non-zero on any finding)
sanctuary audit-chain verify --input chain.jsonl

# Verify with explicit trusted hybrid Ed25519 + ML-DSA-87 public keys
sanctuary audit-chain verify --input chain.jsonl --public-key <ed25519_b64url> --pq-public-key <mldsa87_b64url>

# Non-strict mode is diagnostic: findings still report FAIL and exit 10.
sanctuary audit-chain verify --input chain.jsonl --no-strict
```

## Standalone Use

The verifier (`server/src/cli/audit-chain-verify.ts`) imports only:
- `@noble/curves/ed25519` -- Ed25519 signature verification
- `@noble/hashes/sha256` -- SHA-256 hashing
- `node:fs` -- reading the JSONL file

It does not import from the Sanctuary server runtime (no storage backend, no encryption key, no audit log class). A security reviewer can copy `audit-chain-verify.ts`, install `@noble/curves` and `@noble/hashes`, and run it against an exported chain file without a Sanctuary installation. Current bound: production call sites sign checkpoints when the fortress holds an identity, while identity-less fortresses and the root daemon split audit store write honest unsigned checkpoints; the audit-chain row stays partial pending the external-verifier drill (**IC-05**).
