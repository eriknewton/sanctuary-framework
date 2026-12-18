/**
 * sanctuary audit-chain verify
 *
 * Standalone external verifier for exported Sanctuary audit chains:
 *   1. Entry hash recomputation (including `signed_checkpoint_high_water`)
 *   2. Chain monotonicity (`seq`, `prev_hash`, and `signed_checkpoint_high_water`)
 *   3. Checkpoint root hash recomputation
 *   4. Classical Ed25519 and hybrid Ed25519+ML-DSA-87 signature verification
 *   5. Legacy-anchor soundness and rotation-anchor linkage/shape
 *
 * STANDALONE PROPERTY: nothing on this module's transitive import graph
 * requires a running server, fortress storage, or master key material.
 */

import { readFileSync } from "node:fs";
import { lockdownBanner, readLockdownStatus } from "../lockdown/status.js";
import { flagValue } from "./argv.js";
import {
  AUDIT_CHAIN_GENESIS,
  AUDIT_CHAIN_SCHEMA_VERSION,
  AUDIT_CHECKPOINT_DOMAIN_PREFIX,
} from "../audit/checkpoint-shape.js";
import {
  sha256Hex,
  verifyExportedCheckpointSignature,
} from "./audit-chain-verify-crypto.js";

// ---- Minimal canonical-JSON implementation (no server imports) ---------------

function canonicalJson(value: unknown): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  }
  const record = value as Record<string, unknown>;
  return `{${Object.keys(record)
    .sort()
    // Invariant: `undefined` means "field absent," never signable data. Without
    // this filter the hand-built object path would emit `"key":undefined`,
    // while JSON object serialization drops the same field entirely; the
    // standalone verifier carries this exact rule and the structure gate keeps
    // the two bodies byte-equivalent.
    .filter((key) => record[key] !== undefined)
    .map((key) => `${JSON.stringify(key)}:${canonicalJson(record[key])}`)
    .join(",")}}`;
}

// These three are IMPORTED from `audit/checkpoint-shape.js` at the top of this
// file, not re-typed, so they cannot drift. `canonicalJson`,
// `computeAuditEntryHash`, `computeAuditRoot`, and `checkpointSigningBytes`
// below are hand-duplicated from `audit/chain.ts` and pinned by
// `server/test/structure/cross-file-contract-pins.test.ts`.

interface AuditEntryHashInput {
  sequence: number;
  prev_hash: string;
  timestamp: string;
  encrypted_payload_bytes: string;
  schema_version: number;
  signed_checkpoint_high_water?: number;
}

function computeAuditEntryHash(input: AuditEntryHashInput): string {
  return sha256Hex(canonicalJson(input));
}

function computeAuditRoot(hashes: string[]): string {
  return sha256Hex(canonicalJson({ leaf_hashes: hashes }));
}

interface CheckpointSigningPayload {
  checkpoint_kind: "audit-checkpoint" | "legacy-anchor";
  checkpoint_sequence: number;
  from_sequence: number;
  root_hash: string;
  previous_checkpoint_sequence: number;
  signed_at: string;
  signature_suite?: "ed25519+ml-dsa-87-v1";
}

function checkpointSigningBytes(payload: CheckpointSigningPayload): Uint8Array {
  return new TextEncoder().encode(
    `${AUDIT_CHECKPOINT_DOMAIN_PREFIX}${canonicalJson(payload)}`
  );
}

// ---- Export record types (duplicated from export module for standalone use) --

export interface EntryExportRecord {
  type: "entry";
  seq: number;
  schema_version: number;
  prev_hash: string;
  entry_hash: string;
  timestamp: string;
  encrypted_payload_bytes: string;
  signed_checkpoint_high_water?: number;
}

export interface CheckpointExportRecord {
  type: "checkpoint";
  checkpoint_kind: "audit-checkpoint";
  checkpoint_sequence: number;
  from_sequence: number;
  root_hash: string;
  previous_checkpoint_sequence: number;
  signed_at: string;
  signer_kid: string | null;
  signature: string | null;
  signature_algorithm?: "Ed25519" | "Ed25519+ML-DSA-87" | null;
  signature_suite?: "ed25519-v1" | "ed25519+ml-dsa-87-v1";
  pq_signature?: string;
  public_key?: string;
  pq_public_key?: string;
  unsigned: boolean;
}

export interface LegacyAnchorExportRecord {
  type: "legacy_anchor";
  checkpoint_sequence: number;
  from_sequence: number;
  root_hash: string;
  previous_checkpoint_sequence: number;
  signed_at: string;
  signer_kid: string | null;
  signature: string | null;
  signature_algorithm?: "Ed25519" | "Ed25519+ML-DSA-87" | null;
  signature_suite?: "ed25519-v1" | "ed25519+ml-dsa-87-v1";
  pq_signature?: string;
  public_key?: string;
  pq_public_key?: string;
  unsigned: boolean;
}

export interface RotationAnchorExportRecord {
  type: "rotation_anchor";
  base_sequence: number;
  base_prev_hash: string;
  /**
   * The anchor's custody-keyed MAC (canonical 43-char unpadded base64url of
   * the 32-byte HMAC-SHA256), present in exports
   * from re-gate round 3 on; optional so pre-existing export files still
   * parse. This verifier does NOT check it (no custody key); it is carried
   * for a key-holding verifier (the fortress runtime).
   */
  mac?: string;
}

export type ExportRecord =
  | EntryExportRecord
  | CheckpointExportRecord
  | LegacyAnchorExportRecord
  | RotationAnchorExportRecord;

// ---- Verification report types ----------------------------------------------

// Must match the finding kind list in server/docs/audit-chain-export-format.md.
export type RecordFindingKind =
  | "empty_input"
  | "malformed_input"
  | "entry_hash_mismatch"
  | "prev_hash_mismatch"
  | "sequence_gap"
  | "checkpoint_root_mismatch"
  | "checkpoint_unsigned"
  | "checkpoint_coverage_absent"
  | "checkpoint_signature_invalid"
  | "checkpoint_signature_missing_key"
  | "checkpoint_high_water_mismatch"
  | "legacy_anchor_mismatch"
  | "rotation_anchor_mismatch"
  | "schema_error";

export interface RecordFinding {
  kind: RecordFindingKind;
  seq?: number;
  message: string;
  expected?: string | number;
  actual?: string | number;
}

export type VerifyVerdict = "PASS" | "FAIL";
/** The checkpoint key policy requested by the caller, not evidence of coverage. */
export type SignatureBasis = "pinned" | "embedded" | "none";
export const AUDIT_CHAIN_VERIFY_EXIT_OK = 0;
export const AUDIT_CHAIN_VERIFY_EXIT_STRICT_FINDINGS = 1;
export const AUDIT_CHAIN_VERIFY_EXIT_RELAXED_FINDINGS = 10;

export interface VerifyReport {
  verdict: VerifyVerdict;
  entries_verified: number;
  checkpoints_verified: number;
  /** Policy applied; checkpoints_verified and signatures_verified name what was actually checked. */
  signature_basis: SignatureBasis;
  signatures_verified: number;
  signatures_skipped: number;
  legacy_anchors_verified: number;
  findings: RecordFinding[];
  /**
   * Re-gate round 3 (honesty): the fixed statement of what this tool does and
   * does not prove about rotation anchors, printed in every report so a PASS
   * can never be read as proof of anchor authenticity.
   */
  rotation_anchor_scope: string;
  /** Fixed bound on checkpoint signature policy, coverage, and legacy anchors. */
  signature_coverage_scope: string;
}

/**
 * The honest bound on what a PASS means for rotation anchors, stamped into
 * every report (see {@link VerifyReport.rotation_anchor_scope}).
 */
export const ROTATION_ANCHOR_SCOPE =
  "Rotation anchors are checked for shape and chain linkage ONLY. An anchor's " +
  "authenticity MAC is keyed from the fortress custody key, which this " +
  "standalone tool does not hold, so a PASS does not prove the anchor is " +
  "authentic; MAC verification requires the fortress runtime (the exported " +
  "anchor carries its mac field for that purpose).";

/** Signature coverage bounds printed in every report for relying callers. */
export const SIGNATURE_COVERAGE_SCOPE =
  'signature_basis names the requested key policy, while checkpoints_verified and ' +
  'signatures_verified count what was checked; unsigned findings cover type: "checkpoint" ' +
  'records, keyed verification with zero such records reports checkpoint_coverage_absent, ' +
  'no-key verification with zero checkpoints may PASS without signature evidence, and ' +
  'legacy-anchor signatures are outside this verifier\'s checks.';

// ---- Core verification logic (pure, no I/O) ---------------------------------

/**
 * Verify an array of ExportRecords parsed from a JSONL export.
 *
 * @param records - Parsed records from the export file (entries + checkpoints in any order)
 * @param opts.publicKey - Optional base64url-encoded public key override for checkpoint verification.
 *   If omitted, signed checkpoints are not verified unless trustEmbedded is explicitly true.
 * @param opts.trustEmbedded - Explicit opt-in to verify against checkpoint-embedded keys.
 *   Embedded-key verification proves internal consistency, not signer identity.
 * @param opts.strict - Backwards-compatible no-op. Exit strictness is applied
 *   by the CLI layer after report generation, never by this verifier.
 */
export function verifyAuditChainRecords(
  records: ExportRecord[],
  opts: {
    publicKey?: string;
    pqPublicKey?: string;
    strict?: boolean;
    trustEmbedded?: boolean;
  } = {}
): VerifyReport {
  const findings: RecordFinding[] = [];
  let signaturesVerified = 0;
  let signaturesSkipped = 0;

  // Partition records
  const entries = records
    .filter((r): r is EntryExportRecord => r.type === "entry")
    .sort((a, b) => a.seq - b.seq);
  const checkpoints = records
    .filter((r): r is CheckpointExportRecord => r.type === "checkpoint")
    .sort((a, b) => a.checkpoint_sequence - b.checkpoint_sequence);
  const signatureBasis: SignatureBasis =
    opts.publicKey || opts.pqPublicKey
      ? "pinned"
      : opts.trustEmbedded
        ? "embedded"
        : "none";
  if (opts.pqPublicKey && !opts.publicKey) {
    findings.push({
      kind: "checkpoint_signature_missing_key",
      message:
        "--pq-public-key requires --public-key so both classical Ed25519 and post-quantum ML-DSA-87 signatures are verified",
    });
  }
  // A requested key policy requires a checkpoint witness; counters alone cannot satisfy it.
  if (signatureBasis !== "none" && checkpoints.length === 0) {
    findings.push({
      kind: "checkpoint_coverage_absent",
      message: "no checkpoint record was present to verify against the supplied key",
    });
  }
  const legacyAnchors = records
    .filter((r): r is LegacyAnchorExportRecord => r.type === "legacy_anchor")
    .sort((a, b) => a.checkpoint_sequence - b.checkpoint_sequence);
  const rotationAnchors = records
    .filter((r): r is RotationAnchorExportRecord => r.type === "rotation_anchor")
    .sort((a, b) => a.base_sequence - b.base_sequence);

  if (
    entries.length === 0 &&
    checkpoints.length === 0 &&
    legacyAnchors.length === 0 &&
    rotationAnchors.length === 0
  ) {
    return {
      verdict: "FAIL",
      entries_verified: 0,
      checkpoints_verified: 0,
      signature_basis: signatureBasis,
      signatures_verified: 0,
      signatures_skipped: 0,
      legacy_anchors_verified: 0,
      rotation_anchor_scope: ROTATION_ANCHOR_SCOPE,
      signature_coverage_scope: SIGNATURE_COVERAGE_SCOPE,
      findings: [
        ...findings,
        {
          kind: "empty_input",
          message:
            "audit chain export is empty (0 bytes); chain must contain at least one entry or checkpoint",
        },
      ],
    };
  }

  // Step 1 + 2: Verify entry hashes and chain linkage
  let expectedSeq = 1;
  let expectedPrevHash = AUDIT_CHAIN_GENESIS;

  // Account for legacy anchor: if there is a legacy anchor, entries start after it
  const legacyAnchor = legacyAnchors[0];
  if (legacyAnchor) {
    // Legacy entries would have been migrated; v2 entries start at legacy_count+1
    expectedSeq = legacyAnchor.checkpoint_sequence + 1;
    expectedPrevHash = legacyAnchor.root_hash;
  }
  const rotationAnchor = rotationAnchors.at(-1);
  if (rotationAnchor && entries.length > 0) {
    const firstSeq = entries[0]!.seq;
    if (rotationAnchor.base_sequence !== firstSeq) {
      findings.push({
        kind: "rotation_anchor_mismatch",
        seq: firstSeq,
        expected: rotationAnchor.base_sequence,
        actual: firstSeq,
        message: `Rotation anchor base_sequence ${rotationAnchor.base_sequence} does not match first exported entry ${firstSeq}`,
      });
    } else {
      expectedSeq = rotationAnchor.base_sequence;
      expectedPrevHash = rotationAnchor.base_prev_hash;
    }
  }

  const entryHashBySeq = new Map<number, string>();
  let prevHighWater = 0;
  let maxChainHighWater = 0;

  for (const entry of entries) {
    // Sequence monotonicity
    if (entry.seq !== expectedSeq) {
      findings.push({
        kind: "sequence_gap",
        seq: entry.seq,
        expected: expectedSeq,
        actual: entry.seq,
        message: `Sequence break: expected ${expectedSeq}, found ${entry.seq}`,
      });
      // Advance expected to next to continue detecting further issues
      expectedSeq = entry.seq + 1;
      expectedPrevHash = entry.entry_hash;
      entryHashBySeq.set(entry.seq, entry.entry_hash);
      continue;
    }

    // prev_hash linkage
    if (entry.prev_hash !== expectedPrevHash) {
      findings.push({
        kind: "prev_hash_mismatch",
        seq: entry.seq,
        expected: expectedPrevHash,
        actual: entry.prev_hash,
        message: `prev_hash mismatch at seq ${entry.seq}`,
      });
    }

    if (
      entry.signed_checkpoint_high_water !== undefined &&
      (typeof entry.signed_checkpoint_high_water !== "number" ||
        !Number.isSafeInteger(entry.signed_checkpoint_high_water) ||
        entry.signed_checkpoint_high_water <= 0)
    ) {
      findings.push({
        kind: "schema_error",
        seq: entry.seq,
        message: `Entry at seq ${entry.seq} has invalid signed_checkpoint_high_water`,
      });
    } else {
      const hw = entry.signed_checkpoint_high_water ?? 0;
      if (hw < prevHighWater) {
        findings.push({
          kind: "checkpoint_high_water_mismatch",
          seq: entry.seq,
          expected: prevHighWater,
          actual: entry.signed_checkpoint_high_water ?? 0,
          message: `signed_checkpoint_high_water regressed at seq ${entry.seq}: expected >= ${prevHighWater}, found ${entry.signed_checkpoint_high_water ?? "absent"}`,
        });
      } else {
        prevHighWater = hw;
        if (hw > maxChainHighWater) maxChainHighWater = hw;
      }
    }

    // entry_hash recomputation
    const recomputed = computeAuditEntryHash({
      sequence: entry.seq,
      prev_hash: entry.prev_hash,
      timestamp: entry.timestamp,
      encrypted_payload_bytes: entry.encrypted_payload_bytes,
      schema_version: entry.schema_version ?? AUDIT_CHAIN_SCHEMA_VERSION,
      ...(entry.signed_checkpoint_high_water !== undefined
        ? { signed_checkpoint_high_water: entry.signed_checkpoint_high_water }
        : {}),
    });
    if (recomputed !== entry.entry_hash) {
      findings.push({
        kind: "entry_hash_mismatch",
        seq: entry.seq,
        expected: recomputed,
        actual: entry.entry_hash,
        message: `entry_hash mismatch at seq ${entry.seq}`,
      });
    }

    // Use the recomputed hash for chain propagation so that a tampered entry
    // causes downstream prev_hash failures, surfacing the full chain break.
    entryHashBySeq.set(entry.seq, recomputed);
    expectedSeq = entry.seq + 1;
    expectedPrevHash = recomputed;
  }

  // Step 3 + 4: Verify checkpoints
  const failedSignatureSeqs = new Set<number>();
  for (const cp of checkpoints) {
    // Collect hashes for this checkpoint span
    const spansRotatedEntries =
      rotationAnchor !== undefined && cp.from_sequence < rotationAnchor.base_sequence;
    if (!spansRotatedEntries) {
      const hashes: string[] = [];
      let rootOk = true;
      for (let seq = cp.from_sequence; seq <= cp.checkpoint_sequence; seq++) {
        const h = entryHashBySeq.get(seq);
        if (h == null) {
          findings.push({
            kind: "checkpoint_root_mismatch",
            seq: cp.checkpoint_sequence,
            message: `Checkpoint at seq ${cp.checkpoint_sequence} references missing entry seq ${seq}`,
          });
          rootOk = false;
          break;
        }
        hashes.push(h);
      }
      if (rootOk) {
        const expectedRoot = computeAuditRoot(hashes);
        if (expectedRoot !== cp.root_hash) {
          findings.push({
            kind: "checkpoint_root_mismatch",
            seq: cp.checkpoint_sequence,
            expected: expectedRoot,
            actual: cp.root_hash,
            message: `Checkpoint root mismatch at seq ${cp.checkpoint_sequence}`,
          });
        }
      }
    }

    // The unsigned discriminator describes this checkpoint's signature state;
    // only a boolean can select a verification branch for the relying caller.
    if (typeof cp.unsigned !== "boolean") {
      findings.push({
        kind: "schema_error",
        seq: cp.checkpoint_sequence,
        message: `Checkpoint at seq ${cp.checkpoint_sequence} must have a boolean unsigned field`,
      });
      continue;
    }
    if (cp.unsigned === true) {
      // A PASS requires signature verification for every type: "checkpoint"
      // record; an unsigned record supplies no evidence of its producer.
      // Legacy-anchor signatures remain outside this verifier's checks.
      findings.push({
        kind: "checkpoint_unsigned",
        seq: cp.checkpoint_sequence,
        message: `Checkpoint at seq ${cp.checkpoint_sequence} is marked unsigned (unsigned: true); no signature was verified for it`,
      });
      signaturesSkipped += 1;
    } else {
      const payload: CheckpointSigningPayload = {
        checkpoint_kind: cp.checkpoint_kind,
        checkpoint_sequence: cp.checkpoint_sequence,
        from_sequence: cp.from_sequence,
        root_hash: cp.root_hash,
        previous_checkpoint_sequence: cp.previous_checkpoint_sequence,
        signed_at: cp.signed_at,
        ...(cp.signature_suite === "ed25519+ml-dsa-87-v1"
          ? { signature_suite: "ed25519+ml-dsa-87-v1" }
          : {}),
      };
      const sigBytes = checkpointSigningBytes(payload);
      const sigCheck = verifyExportedCheckpointSignature(cp, sigBytes, {
        publicKey: opts.publicKey,
        pqPublicKey: opts.pqPublicKey,
        trustEmbedded: opts.trustEmbedded,
      });
      if (sigCheck.status === "verified") {
        signaturesVerified += 1;
      } else if (sigCheck.status === "missing_key") {
        if (opts.publicKey || opts.pqPublicKey || opts.trustEmbedded) {
          failedSignatureSeqs.add(cp.checkpoint_sequence);
        }
        if (!(opts.pqPublicKey && !opts.publicKey)) {
          findings.push({
            kind: "checkpoint_signature_missing_key",
            seq: cp.checkpoint_sequence,
            message: sigCheck.message,
          });
        }
      } else {
        failedSignatureSeqs.add(cp.checkpoint_sequence);
        findings.push({
          kind: "checkpoint_signature_invalid",
          seq: cp.checkpoint_sequence,
          message: sigCheck.message,
        });
      }
    }
  }

  if (maxChainHighWater > 0) {
    const highestSignedCheckpointSeq = checkpoints.reduce(
      (acc, cp) =>
        cp.unsigned === false &&
        Boolean(cp.signature) &&
        !failedSignatureSeqs.has(cp.checkpoint_sequence) &&
        cp.checkpoint_sequence > acc
          ? cp.checkpoint_sequence
          : acc,
      0
    );
    if (highestSignedCheckpointSeq < maxChainHighWater) {
      findings.push({
        kind: "checkpoint_high_water_mismatch",
        seq: maxChainHighWater,
        expected: maxChainHighWater,
        actual: highestSignedCheckpointSeq,
        message:
          `Entries commit signed_checkpoint_high_water ${maxChainHighWater} inside the hash chain, ` +
          `but highest exported signed checkpoint is ${highestSignedCheckpointSeq} (tail checkpoint deleted)`,
      });
    }
  }

  // Step 5: Legacy anchor soundness
  for (const anchor of legacyAnchors) {
    // Legacy anchors have their own root_hash; we can only verify it's present
    // (we don't have the raw legacy v1 entries in the export - they pre-date v2)
    if (
      typeof anchor.root_hash !== "string" ||
      !/^[0-9a-f]{64}$/.test(anchor.root_hash)
    ) {
      findings.push({
        kind: "legacy_anchor_mismatch",
        message: `Legacy anchor has invalid root_hash: ${String(anchor.root_hash)}`,
      });
    }
  }

  const verdict: VerifyVerdict = findings.length > 0 ? "FAIL" : "PASS";

  return {
    verdict,
    entries_verified: entries.length,
    checkpoints_verified: checkpoints.length,
    signature_basis: signatureBasis,
    signatures_verified: signaturesVerified,
    // Compatibility counter: exactly the number of checkpoint_unsigned findings.
    // Missing-key and invalid-signature findings do not increment this counter.
    signatures_skipped: signaturesSkipped,
    legacy_anchors_verified: legacyAnchors.length,
    rotation_anchor_scope: ROTATION_ANCHOR_SCOPE,
    signature_coverage_scope: SIGNATURE_COVERAGE_SCOPE,
    findings,
  };
}

// ---- JSONL parsing ----------------------------------------------------------

export function parseJsonl(content: string): ExportRecord[] {
  return content
    .split("\n")
    .filter((line) => line.trim().length > 0)
    .map((line, index) => {
      try {
        return JSON.parse(line) as ExportRecord;
      } catch (err) {
        throw new Error(`JSONL parse error on line ${index + 1}: ${String(err)}`, {
          cause: err,
        });
      }
    });
}

export function emptyInputReport(
  opts: { publicKey?: string; pqPublicKey?: string; trustEmbedded?: boolean } = {}
): VerifyReport {
  return verifyAuditChainRecords([], opts);
}

export function malformedInputReport(
  err: unknown,
  opts: { publicKey?: string; pqPublicKey?: string; trustEmbedded?: boolean } = {}
): VerifyReport {
  return {
    // Malformed bytes cannot erase the relying caller's requested key policy.
    ...emptyInputReport(opts),
    findings: [
      {
        kind: "malformed_input",
        message: `audit chain export is not valid JSONL: ${String(err)}`,
      },
    ],
  };
}

export function verifyAuditChainContent(
  content: string,
  opts: {
    publicKey?: string;
    pqPublicKey?: string;
    strict?: boolean;
    trustEmbedded?: boolean;
  } = {}
): VerifyReport {
  if (content.length === 0) {
    return emptyInputReport(opts);
  }

  let records: ExportRecord[];
  try {
    records = parseJsonl(content);
  } catch (err) {
    return malformedInputReport(err, opts);
  }

  return verifyAuditChainRecords(records, opts);
}

export function auditChainVerifyExitCode(
  report: VerifyReport,
  strict: boolean,
): number {
  if (report.verdict === "PASS") return AUDIT_CHAIN_VERIFY_EXIT_OK;
  return strict
    ? AUDIT_CHAIN_VERIFY_EXIT_STRICT_FINDINGS
    : AUDIT_CHAIN_VERIFY_EXIT_RELAXED_FINDINGS;
}

// ---- CLI entry point --------------------------------------------------------

export interface VerifyArgs {
  input: string;
  strict: boolean;
  publicKey?: string;
  pqPublicKey?: string;
  trustEmbedded: boolean;
  storagePath?: string;
}

export function parseVerifyArgs(argv: string[], env?: NodeJS.ProcessEnv): VerifyArgs {
  const input = flagValue(argv, "--input") ?? flagValue(argv, "-i") ?? "";
  const strict = !argv.includes("--no-strict");
  const publicKey = flagValue(argv, "--public-key");
  const pqPublicKey = flagValue(argv, "--pq-public-key");
  const trustEmbedded = argv.includes("--trust-embedded");
  const storagePath =
    flagValue(argv, "--storage-path") ??
    env?.SANCTUARY_STORAGE_PATH ??
    env?.SANCTUARY_FORTRESS_PATH;
  return { input, strict, publicKey, pqPublicKey, trustEmbedded, storagePath };
}

export async function runVerify(args: VerifyArgs): Promise<number> {
  if (!args.input) {
    process.stderr.write("Error: --input <path> is required\n");
    return 1;
  }

  let content: string;
  try {
    content = readFileSync(args.input, "utf8");
  } catch (err) {
    process.stderr.write(`Error reading ${args.input}: ${String(err)}\n`);
    return 1;
  }

  const report = verifyAuditChainContent(content, {
    publicKey: args.publicKey,
    pqPublicKey: args.pqPublicKey,
    strict: args.strict,
    trustEmbedded: args.trustEmbedded,
  });

  const banner = lockdownBanner(await readLockdownStatus(args.storagePath));
  if (banner) process.stderr.write(banner);
  process.stdout.write(JSON.stringify(report, null, 2) + "\n");

  return auditChainVerifyExitCode(report, args.strict);
}
