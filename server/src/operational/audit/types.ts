/**
 * Sanctuary MCP Server — Operational Audit Log Shared Types, Constants, and Envelope Guards
 *
 * Pure data definitions, namespace/key grammars, and constant-time comparison helpers
 * shared across the operational audit-log runtime and its submodules.
 */

import type { open } from "node:fs/promises";
import type { FilesystemStorageCapabilities, StorageBackend } from "../../storage/interface.js";
import {
  AUDIT_CHAIN_SCHEMA_VERSION,
  type AuditCheckpointRecord,
  type AuditCheckpointSigningPayload,
} from "../../audit/chain.js";
import type { PluginContribution } from "../../substrate/attribution.js";

// Shared runaway ceiling for namespace repair and absent-root authority walks.
// Sixteen hops exceed the deepest known three-level audit namespace.
export const MAX_NAMESPACE_ANCESTOR_WALK = 16;

export interface AuditEntry {
  timestamp: string;
  layer: "l1" | "l2" | "l3" | "l4";
  operation: string;
  identity_id: string;
  result: "success" | "failure";
  details?: Record<string, unknown>;
  contributors?: PluginContribution[];
  /** The call this row was appended in (16 lowercase hex characters); set only by the call scope, never by a caller. */
  call_ref?: string;
}

/** One chained, decrypted, verified entry handed to a streaming consumer. */
export interface VerifiedChainItem {
  sequence: number;
  entry_hash: string;
  entry: AuditEntry;
}

/**
 * Streaming consumer of the verified hash chain (the daemon-OOM-on-a-large-log
 * bound). `reset()` fires before a torn-read retry re-runs the pass so the
 * consumer drops partial state from the abandoned pass.
 */
export interface VerifiedChainConsumer {
  onEntry: (item: VerifiedChainItem) => void;
  reset?: () => void;
}

export type AuditEntryInput = Omit<AuditEntry, "timestamp" | "call_ref"> & {
  timestamp?: string;
};

export interface PersistedAuditEnvelopeV2 {
  schema_version: typeof AUDIT_CHAIN_SCHEMA_VERSION;
  sequence: number;
  prev_hash: string;
  entry_hash: string;
  timestamp: string;
  encrypted_payload_bytes: string;
  signed_checkpoint_high_water?: number;
}

export type AuditIntegrityFindingKind =
  | "storage_unavailable"
  | "entry_unreadable"
  | "entry_malformed"
  | "entry_hash_mismatch"
  | "entry_decrypt_failed"
  | "sequence_gap_or_reorder"
  | "prev_hash_mismatch"
  | "legacy_anchor_missing"
  | "legacy_anchor_mismatch"
  | "rotation_anchor_missing"
  | "rotation_anchor_invalid"
  | "tail_anchor_missing"
  | "tail_anchor_invalid"
  | "checkpoint_malformed"
  | "checkpoint_root_mismatch"
  | "checkpoint_signature_mismatch"
  | "checkpoint_signature_unverifiable"
  | "checkpoint_signature_embedded_key_untrusted"
  | "split_boundary_invalid"
  | "split_boundary_missing"
  | "sealed_prefix_incomplete"
  | "checkpoint_signing_downgrade"
  | "checkpoint_signing_error"
  | "checkpoint_signing_state_indeterminate"
  | "checkpoint_signing_head_recovered"
  | "checkpoint_signing_floor_recovered";

export interface AuditIntegrityFinding {
  kind: AuditIntegrityFindingKind;
  message: string;
  key?: string;
  sequence?: number;
  expected?: string | number;
  actual?: string | number;
  /** IC-05-DG severity grade; absent means hard (strict-mode fatal). */
  severity?: "warn";
  /** IC-05-DG downgrade/malformed variant detail (diagnostic only). */
  variant?: string;
}

/** True iff strict mode must fail closed on this finding (everything except warn-grade latched recovery). */
export function isHardIntegrityFinding(finding: AuditIntegrityFinding): boolean {
  return finding.severity !== "warn";
}

export interface AuditCreateOwner {
  uid: number;
  gid: number;
}

export type AuditLockFileHandle = Awaited<ReturnType<typeof open>>;

export interface ResolvedCheckpointPublicKeyGeneration {
  readonly publicKey: string | Uint8Array;
  readonly pqPublicKey?: string | Uint8Array;
}

export type AuditCheckpointKeyCandidate =
  | string
  | Uint8Array
  | ResolvedCheckpointPublicKeyGeneration;

export type AuditCheckpointKeyResolution =
  | AuditCheckpointKeyCandidate
  | ReadonlyArray<AuditCheckpointKeyCandidate>
  | undefined;

/** A daemon fence identifies the exact unsettled lifecycle state. */
export type AuditProcessExitFenceEvent =
  | { fence: "fence_HOLD_DEADLINE_LAPSED"; lockPath: string; deadlineMs: number }
  | { fence: "fence_FIRST_LOAD_UNSETTLED"; deadlineMs: number };

/** Supply only when the composition root can terminate the entire writer synchronously. */
export interface AuditProcessExitFence {
  firstLoadDeadlineMs: number;
  exit(event: AuditProcessExitFenceEvent): void;
}

export interface AuditIntegrityAnomalyEvent {
  type: "audit_integrity_finding";
  severity: "P1";
  finding_count: number;
  findings: AuditIntegrityFinding[];
  observed_at: string;
}

export type AuditIntegrityAnomalySubscriber = (
  event: AuditIntegrityAnomalyEvent
) => void | Promise<void>;

export type AuditWriteLockRecoveryReason =
  | "write_lock_hold_deadline_exceeded"
  | "self_held_stale_forced_release";

export interface AuditWriteLockRecoveryEvent {
  reason: AuditWriteLockRecoveryReason;
  lockPath: string;
}

export type AuditWriteLockRecoveryListener = (
  event: AuditWriteLockRecoveryEvent
) => void;

export interface AuditWriteLockAbortSignal {
  aborted: boolean;
  checkpointReadAbort: AbortSignal;
}

export const DEFAULT_MAX_TOTAL_SIZE_BYTES = 100 * 1024 * 1024; // 100 MB
export const DEFAULT_MAX_ENTRIES = 100_000;
export const AUDIT_ROTATION_MARGIN_FRACTION = 1 / 100;
export const AUDIT_ROTATION_HYSTERESIS = Math.max(
  1,
  Math.floor(DEFAULT_MAX_ENTRIES * AUDIT_ROTATION_MARGIN_FRACTION),
);

export const AUDIT_RECOUNT_DIAGNOSTIC_PREFIX = "[audit-log] AUDIT-RECOUNT";
export const AUDIT_CHECKPOINT_RANGE_DIAGNOSTIC_PREFIX = "[audit-log] AUDIT-CHECKPOINT-RANGE";

// Must match the oracle support in audit-log-checkpoint-read-schedule.test.ts.
export function compareAuditKeys(a: string, b: string): number {
  return a.localeCompare(b) || (a < b ? -1 : a > b ? 1 : 0);
}

export const DEFAULT_CHECKPOINT_INTERVAL = 100;
/** Maximum age of an own uncheckpointed entry at a durable flush. */
export const AUDIT_TAIL_CHECKPOINT_MAX_AGE_MS = 10 * 60_000;
export const MIN_IN_MEMORY_ENTRY_FLOOR = 256;

// Must match sourceKind in audit/split-evidence-registry.ts.
export const AUDIT_NAMESPACE = "_audit";
export const AUDIT_CHECKPOINT_NAMESPACE = "_audit_checkpoints";
export const AUDIT_META_NAMESPACE = "_meta";
export const AUDIT_ROTATION_ANCHOR_KEY = "__rotation_anchor";
export const AUDIT_HEAD_ANCHOR_ESTABLISHED_KEY = "audit-head-anchor-established-v1";
export const AUDIT_POST_SPLIT_SUFFIX_ESTABLISHED_KEY = "audit-post-split-suffix-established-v1";
export const AUDIT_HEAD_ANCHOR_MARKER = "__sanctuary_audit_head_anchor_v1";
export const AUDIT_ROTATION_ANCHOR_MAC_DOMAIN = "sanctuary.audit-rotation-anchor.v1\n";
export const AUDIT_HEAD_ANCHOR_MAC_DOMAIN = "sanctuary.audit-head-anchor.v1\n";

export const AUDIT_INTEGRITY_ALERT_NAMESPACE = "_audit_integrity_alert";
export const AUDIT_INTEGRITY_ALERT_KEY = "audit-integrity-alert.log";
export const AUDIT_LOCK_NONCE_BYTES = 12;

// Must match excludedRawSourceName and SOURCE_RAW_NAME_PRODUCERS in audit/split-evidence-registry.ts.
export const AUDIT_RAW_NAME_GRAMMARS = {
  auditWrite: { name: ".audit-write.lock", scope: "audit", disposition: "excluded", pattern: /^\.audit-write\.lock$/ },
  auditAcquire: {
    scope: "audit",
    disposition: "excluded",
    infix: ".acquire.",
    suffix: ".tmp",
    nonceBytes: AUDIT_LOCK_NONCE_BYTES,
    pattern: new RegExp(String.raw`^\.audit-write\.lock\.acquire\.([1-9]\d*)\.[a-z0-9]+\.[a-f0-9]{${AUDIT_LOCK_NONCE_BYTES * 2}}\.tmp$`),
  },
  auditClaim: {
    scope: "audit",
    disposition: "excluded",
    infix: ".claim.",
    suffix: ".tomb",
    nonceBytes: AUDIT_LOCK_NONCE_BYTES,
    pattern: new RegExp(String.raw`^\.audit-write\.lock\.claim\.([1-9]\d*)\.[a-f0-9]{${AUDIT_LOCK_NONCE_BYTES * 2}}\.tomb$`),
  },
  auditEvidence: {
    scope: "audit",
    disposition: "incident",
    infix: ".evidence.",
    suffix: ".tomb",
    nonceBytes: AUDIT_LOCK_NONCE_BYTES,
    pattern: new RegExp(String.raw`^\.audit-write\.lock\.evidence\.([1-9]\d*)\.[a-f0-9]{${AUDIT_LOCK_NONCE_BYTES * 2}}\.tomb$`),
  },
} as const;

export const AUDIT_WRITE_LOCK_FILE = AUDIT_RAW_NAME_GRAMMARS.auditWrite.name;
// Cross-file pin: core/bounded-map.ts ON_EVICT_AUDIT_TIMEOUT_MS derives from these two constants.
export const AUDIT_WRITE_LOCK_TIMEOUT_MS = 5_000;
export const AUDIT_WRITE_LOCK_RETRY_MS = 100;
export const DEFAULT_AUDIT_WRITE_LOCK_HOLD_DEADLINE_MS = 30_000;
export const AUDIT_PRUNE_EPISODE_BUDGET_MS = Math.floor(DEFAULT_AUDIT_WRITE_LOCK_HOLD_DEADLINE_MS / 3);
export const DEFAULT_AUDIT_SELF_HELD_STALE_LOCK_MS = 60_000;
export const AUDIT_WRITE_LOCK_IDLESS_STALE_MS = 10 * 60 * 1_000;
export const AUDIT_LOCK_MONO_UPTIME_TOLERANCE_MS = 1_000;
export const AUDIT_LOCK_ACQUIRE_TEMP_INFIX = AUDIT_RAW_NAME_GRAMMARS.auditAcquire.infix;
export const AUDIT_LOCK_ACQUIRE_TEMP_SUFFIX = AUDIT_RAW_NAME_GRAMMARS.auditAcquire.suffix;

export const AUDIT_READ_CONSISTENCY_MAX_MS = 2_000;
export const AUDIT_READ_CONSISTENCY_RETRY_MS = 10;

export type HeadAnchorReadResult =
  | { status: "valid"; highest_sequence: number; head_hash: string }
  | { status: "absent" }
  | { status: "invalid"; cause?: unknown }
  | { status: "unreadable_sealed"; cause?: unknown };

export type AuditDiscoveryOutcome = { keys: string[] } & (
  | { status: "found"; sequence: number; hash: string; sealedFloor: number }
  | { status: "candidates_unusable" | "baseline"; sealedFloor: number }
  | { status: "empty_suffix"; sequence: number; hash: string; sealedFloor: number }
  | { status: "unknown"; cause?: unknown }
);

export type AuditMarkerReadResult =
  | { status: "present" | "absent" }
  | { status: "unreadable"; cause: unknown };

export type AuditEstablishmentEvidence = { established: boolean; unreadable: boolean; cause?: unknown };

export const DEFAULT_AUDIT_EAGER_REVERIFY_INTERVAL_MS = 30_000;
// Must match POSTURE_PANEL_REUSE_MS in principal-policy/panel-producer.ts.
export const AUDIT_EAGER_SENTINEL_INTERVAL_MS = 2_000;
export const AUDIT_VERIFY_CACHE_MAX_ENTRIES = DEFAULT_MAX_ENTRIES;

/** Retain only the newest summaries from an ascending-sequence verification pass. */
export class BoundedVerificationEntries<T> {
  readonly entries = new Map<string, T>();
  evicted = 0;
  constructor(private readonly cap: number) {}
  get size(): number { return this.entries.size; }
  retain(key: string, value: T): this {
    if (!this.entries.has(key) && this.size >= this.cap) {
      this.entries.delete(this.entries.keys().next().value!);
      this.evicted++;
    }
    this.entries.set(key, value);
    return this;
  }
}

export type VerifiedEntrySummary = Pick<
  PersistedAuditEnvelopeV2,
  | "sequence"
  | "prev_hash"
  | "entry_hash"
  | "timestamp"
  | "schema_version"
  | "signed_checkpoint_high_water"
> & { entry: AuditEntry };

export const BROKER_OPS = {
  SECRET_ADDED: "broker_secret_added",
  SECRET_ROTATED: "broker_secret_rotated",
  SECRET_DELETED: "broker_secret_deleted",
  SECRET_GRANTED: "broker_secret_granted",
  SECRET_REVOKED: "broker_secret_revoked",
  SECRET_READ: "broker_secret_read",
  TOKEN_ISSUED: "broker_token_issued",
  TOKEN_DENIED: "broker_token_denied",
  BACKEND_UNLOCKED: "broker_backend_unlocked",
  SURROGATE_UNLOCKED: "broker_surrogate_unlocked",
  SURROGATE_TOKEN_REFUSED: "broker_surrogate_token_refused",
  SURROGATE_BOUND: "broker_surrogate_bound",
  SURROGATE_REMOVED: "broker_surrogate_removed",
  POLICY_LOAD_FAILED: "broker_policy_load_failed",
} as const;

export type BrokerOp = (typeof BROKER_OPS)[keyof typeof BROKER_OPS];

export const AUDIT_ENTRY_KEY_PREFIX = "entry-";
export const AUDIT_CHECKPOINT_KEY_PREFIXES = {
  "audit-checkpoint": "audit-checkpoint-",
  "legacy-anchor": "legacy-anchor-",
} as const;

export function parseEntryKeySequence(key: string): number | null {
  const match = /^entry-(\d{20})-/.exec(key);
  if (!match) return null;
  const seq = Number(match[1]);
  return Number.isSafeInteger(seq) ? seq : null;
}

export function parseCheckpointKeySequence(key: string): number | null {
  const match = /-(\d{20})$/.exec(key);
  if (!match) return null;
  const seq = Number(match[1]);
  return Number.isSafeInteger(seq) ? seq : null;
}

export function isPermissionError(err: unknown): boolean {
  const code =
    err instanceof Error && "code" in err
      ? String((err as NodeJS.ErrnoException).code)
      : "";
  return code === "EACCES" || code === "EPERM";
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) return false;
  for (let i = 0; i < a.byteLength; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/** Constant-time byte comparison for MAC verification (avoids timing leaks). */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export function asFilesystemCapabilities(
  storage: StorageBackend,
): FilesystemStorageCapabilities | undefined {
  const candidate = storage as Partial<FilesystemStorageCapabilities>;
  if (
    typeof candidate.namespacePath === "function" &&
    typeof candidate.writeDurable === "function"
  ) {
    return candidate as FilesystemStorageCapabilities;
  }
  return undefined;
}

export function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

export function isPersistedAuditEnvelopeV2(
  value: unknown,
): value is PersistedAuditEnvelopeV2 {
  return (
    isRecord(value) &&
    value.schema_version === AUDIT_CHAIN_SCHEMA_VERSION &&
    typeof value.sequence === "number" &&
    Number.isSafeInteger(value.sequence) &&
    value.sequence > 0 &&
    typeof value.prev_hash === "string" &&
    typeof value.entry_hash === "string" &&
    /^[0-9a-f]{64}$/.test(value.entry_hash) &&
    typeof value.timestamp === "string" &&
    typeof value.encrypted_payload_bytes === "string" &&
    (value.signed_checkpoint_high_water === undefined ||
      (typeof value.signed_checkpoint_high_water === "number" &&
        Number.isSafeInteger(value.signed_checkpoint_high_water) &&
        value.signed_checkpoint_high_water > 0))
  );
}

export function checkpointPayload(
  checkpoint: AuditCheckpointRecord,
): AuditCheckpointSigningPayload {
  return {
    checkpoint_kind: checkpoint.checkpoint_kind,
    checkpoint_sequence: checkpoint.checkpoint_sequence,
    from_sequence: checkpoint.from_sequence,
    root_hash: checkpoint.root_hash,
    previous_checkpoint_sequence: checkpoint.previous_checkpoint_sequence,
    signed_at: checkpoint.signed_at,
    ...(checkpoint.signature_suite === "ed25519+ml-dsa-87-v1"
      ? { signature_suite: "ed25519+ml-dsa-87-v1" }
      : {}),
  };
}
