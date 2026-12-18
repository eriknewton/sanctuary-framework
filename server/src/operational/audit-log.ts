/**
 * Sanctuary MCP Server — L2 Operational Isolation: Audit Log
 *
 * Append-only log of all sovereignty-relevant operations.
 * Stored encrypted under L1 sovereignty.
 *
 * Every tool invocation that modifies state, generates proofs,
 * or records reputation produces an audit entry. The human principal
 * can inspect what their agent has done.
 */

import { lstat, mkdir, open, readFile, readdir, rm, link, stat, unlink, rename } from "node:fs/promises";
import { constants, type Stats } from "node:fs";
import { randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import { AsyncLocalStorage } from "node:async_hooks";
import type {
  FilesystemStorageCapabilities,
  StorageBackend,
  StorageEntryMeta,
} from "../storage/interface.js";
import * as custodyLocks from "../storage/cross-process-lock.js";
import { isProcessStartToken, ownProcessStartToken, readProcessStartToken } from "./process-start-token.js";
import { chownCreatedDirChain, writeFileCustody } from "../storage/custody-fs.js";
import { encrypt, decrypt, type EncryptedPayload } from "../core/encryption.js";
import { derivePurposeKey } from "../core/key-derivation.js";
import { hmacSha256 } from "../core/hashing.js";
import { stringToBytes, bytesToString, toBase64url, fromBase64url } from "../core/encoding.js";
import {
  AUDIT_CHAIN_GENESIS,
  AUDIT_CHAIN_SCHEMA_VERSION,
  AUDIT_CHECKPOINT_SCHEMA_VERSION,
  AUDIT_HEAD_ANCHOR_KEY,
  AUDIT_SIGNING_LATCH_V2_KEY,
  AUDIT_SIGNING_HEAD_KEY,
  AUDIT_ROTATION_ANCHOR_MARKER,
  type AuditCheckpointRecord,
  type AuditCheckpointSignature,
  type AuditCheckpointSigningPayload,
  canonicalJson,
  computeAuditEntryHash,
  computeAuditRoot,
  isAuditCheckpointRecord,
  sha256Hex,
} from "../audit/chain.js";
import {
  createFortressCheckpointIdentityBinding,
  CheckpointSignerUnavailableError,
  isStructuralNamespaceRefusal,
  type CheckpointSignerFailureReasonClass,
} from "../audit/checkpoint-identity.js";
import { operatorChange, filesystemOperator, isPrivilegedFilesystemParent } from "../storage/operator-fs.js";
import { CheckpointVerificationCache, computeCheckpointTrustBasisKey, readCheckpointBodies } from "./checkpoint-verify-cache.js";
import {
  MAX_NAMESPACE_ANCESTOR_WALK,
  DEFAULT_MAX_TOTAL_SIZE_BYTES,
  DEFAULT_MAX_ENTRIES,
  AUDIT_ROTATION_MARGIN_FRACTION,
  AUDIT_ROTATION_HYSTERESIS,
  AUDIT_RECOUNT_DIAGNOSTIC_PREFIX,
  AUDIT_CHECKPOINT_RANGE_DIAGNOSTIC_PREFIX,
  compareAuditKeys,
  DEFAULT_CHECKPOINT_INTERVAL,
  AUDIT_TAIL_CHECKPOINT_MAX_AGE_MS,
  MIN_IN_MEMORY_ENTRY_FLOOR,
  AUDIT_NAMESPACE,
  AUDIT_CHECKPOINT_NAMESPACE,
  AUDIT_META_NAMESPACE,
  AUDIT_ROTATION_ANCHOR_KEY,
  AUDIT_HEAD_ANCHOR_ESTABLISHED_KEY,
  AUDIT_POST_SPLIT_SUFFIX_ESTABLISHED_KEY,
  AUDIT_HEAD_ANCHOR_MARKER,
  AUDIT_HEAD_ANCHOR_MAC_DOMAIN,
  AUDIT_INTEGRITY_ALERT_NAMESPACE,
  AUDIT_INTEGRITY_ALERT_KEY,
  AUDIT_RAW_NAME_GRAMMARS,
  AUDIT_WRITE_LOCK_FILE,
  AUDIT_WRITE_LOCK_TIMEOUT_MS,
  AUDIT_WRITE_LOCK_RETRY_MS,
  DEFAULT_AUDIT_WRITE_LOCK_HOLD_DEADLINE_MS,
  AUDIT_PRUNE_EPISODE_BUDGET_MS,
  AUDIT_LOCK_MONO_UPTIME_TOLERANCE_MS,
  AUDIT_LOCK_ACQUIRE_TEMP_INFIX,
  AUDIT_LOCK_ACQUIRE_TEMP_SUFFIX,
  AUDIT_READ_CONSISTENCY_MAX_MS,
  AUDIT_READ_CONSISTENCY_RETRY_MS,
  AUDIT_EAGER_SENTINEL_INTERVAL_MS,
  AUDIT_VERIFY_CACHE_MAX_ENTRIES,
  BoundedVerificationEntries,
  BROKER_OPS,
  AUDIT_ENTRY_KEY_PREFIX,
  AUDIT_CHECKPOINT_KEY_PREFIXES,
  parseEntryKeySequence,
  parseCheckpointKeySequence,
  isPermissionError,
  constantTimeEqual,
  sleep,
  asFilesystemCapabilities,
  isRecord,
  isPersistedAuditEnvelopeV2,
  isHardIntegrityFinding,
  type AuditEntry,
  type VerifiedChainItem,
  type VerifiedChainConsumer,
  type AuditEntryInput,
  type PersistedAuditEnvelopeV2,
  type AuditIntegrityFindingKind,
  type AuditIntegrityFinding,
  type AuditCreateOwner,
  type AuditLockFileHandle,
  type AuditCheckpointKeyResolution,
  type AuditProcessExitFenceEvent,
  type AuditProcessExitFence,
  type AuditIntegrityAnomalyEvent,
  type AuditIntegrityAnomalySubscriber,
  type AuditWriteLockRecoveryReason,
  type AuditWriteLockRecoveryEvent,
  type AuditWriteLockRecoveryListener,
  type AuditWriteLockAbortSignal,
  type HeadAnchorReadResult,
  type AuditDiscoveryOutcome,
  type AuditMarkerReadResult,
  type AuditEstablishmentEvidence,
  type VerifiedEntrySummary,
  type BrokerOp,
} from "./audit/types.js";
import {
  MARKER_FAILURE_COUNT_MAX,
  AuditPersistenceError,
  AuditChainStateUnknownError,
  AuditWriterAuthorityError,
  AuditLockContentionError,
  AuditLockRecoveryUnavailableError,
  AuditLockHoldDeadlineError,
  AuditLogPersistenceError,
  AuditIntegrityError,
  ConsumerRejectedEntryError,
  failureMessage,
  toAuditPersistenceError,
  resolveIdlessStaleLockMs,
  resolveWriteLockHoldDeadlineMs,
  resolveSelfHeldStaleLockMs,
  resolveEagerReverifyIntervalMs,
  probePidLiveness,
  auditBootIdentityKind,
  auditGuardExpectedDirOwnerUid,
  currentBootId,
  currentBootTimeMs,
  currentUptimeMs,
  currentProcessStartMs,
  type AuditPersistenceFailureClassification,
  type AuditStaleLockDecision,
} from "./audit/errors-and-config.js";
import {
  evaluateChainCheckpointHighWater,
  evaluateHighWaterCoverage,
  normalizeResolvedCheckpointKeys,
  resolveEmbeddedCheckpointKeyCandidate,
  verifyCheckpointAgainstCandidates,
} from "./audit/checkpoint-signing.js";
import {
  AUDIT_CHECKPOINT_READ_CONCURRENCY,
  AUDIT_ENTRY_READ_CONCURRENCY,
  AUDIT_ENTRY_READ_WINDOW_BYTES,
  OrderedAuditBodyReads,
  streamPersistedEntryBodies,
  type AuditBodyReadOutcome,
  type PersistedEntryHashCollection,
} from "./audit/read-scheduler.js";
import {
  AUDIT_EPOCH_KEYS_KEY,
  AUDIT_SPLIT_BOUNDARY_DIRNAME,
  AUDIT_SPLIT_BOUNDARY_FILENAME,
  AUDIT_DAEMON_MIGRATION_MARKER_NAMESPACES,
  AUDIT_STORE_SPLIT_ESTABLISHED_META_KEY,
  readAuditEpochKeys,
  readCustodyEpochCount,
  readAuditEpochEntries,
  writeAuditEpochRecord,
  deriveAuditEpochKeys,
  auditStoreSplitBoundaryPath,
  deriveAuditStoreSplitBoundaryMacKey,
  buildAuditStoreSplitBoundaryEnvelope,
  validateAuditStoreSplitBoundaryBytes,
  writeAuditStoreSplitEstablishedMarker,
  readAuditStoreSplitEstablishedMarker,
  checkSealedPrefixCompleteness,
  computeRotationAnchorMac,
  loadRotationAnchorRecord,
  computeHeadAnchorMac,
  loadHeadAnchorRecord,
  type AuditEpochEntry,
  type AuditStoreSplitBoundary,
  type AuditStoreSplitBoundaryLoadResult,
} from "./audit/epoch-and-split-records.js";
import {
  CALL_OUTCOME_SUCCESS_OPERATION,
  CALL_REF_BYTES,
  ReservedAuditOperationError,
  visibleCallRefs,
  isAgentVisibleEntry,
  agentVisibleEntries,
  filterAndPageAuditEntries,
  type CallScopeState,
  type CallScopeOutcome,
  type CallScopeNote,
  type CursorKey,
  type CallScopeHandle,
} from "./audit/query-and-anchors.js";
import {
  SIGNING_HEAD_MAX_SERIALIZED_BYTES,
  trimInMemoryRetentionWindow,
  normalizeAuditEntry,
  verifyPersistedAuditBytes,
  computeRotationDeleteCount,
  isAboveSealedFloor,
  computeRetentionSignature,
  parseSigningHeadData,
  mergeSigningHeadFields,
  type SigningHeadIncident,
  type SigningHeadLatchedMarker,
  type SigningHeadData,
  type SigningControlRead,
} from "./audit/retention-helpers.js";

export {
  AUDIT_ROTATION_MARGIN_FRACTION,
  AUDIT_ROTATION_HYSTERESIS,
  AUDIT_RECOUNT_DIAGNOSTIC_PREFIX,
  AUDIT_CHECKPOINT_RANGE_DIAGNOSTIC_PREFIX,
  AUDIT_CHECKPOINT_READ_CONCURRENCY,
  AUDIT_ENTRY_READ_CONCURRENCY,
  AUDIT_ENTRY_READ_WINDOW_BYTES,
  AUDIT_TAIL_CHECKPOINT_MAX_AGE_MS,
  AUDIT_NAMESPACE,
  AUDIT_CHECKPOINT_NAMESPACE,
  AUDIT_META_NAMESPACE,
  AUDIT_ROTATION_ANCHOR_KEY,
  AUDIT_HEAD_ANCHOR_ESTABLISHED_KEY,
  AUDIT_POST_SPLIT_SUFFIX_ESTABLISHED_KEY,
  AUDIT_INTEGRITY_ALERT_NAMESPACE,
  AUDIT_RAW_NAME_GRAMMARS,
  AUDIT_WRITE_LOCK_FILE,
  AUDIT_WRITE_LOCK_TIMEOUT_MS,
  DEFAULT_AUDIT_WRITE_LOCK_HOLD_DEADLINE_MS,
  AUDIT_PRUNE_EPISODE_BUDGET_MS,
  AUDIT_EAGER_SENTINEL_INTERVAL_MS,
  AUDIT_VERIFY_CACHE_MAX_ENTRIES,
  BoundedVerificationEntries,
  BROKER_OPS,
  AUDIT_ENTRY_KEY_PREFIX,
  AUDIT_CHECKPOINT_KEY_PREFIXES,
  parseEntryKeySequence,
  parseCheckpointKeySequence,
  isPersistedAuditEnvelopeV2,
  isHardIntegrityFinding,
  AuditPersistenceError,
  AuditChainStateUnknownError,
  AuditWriterAuthorityError,
  AuditLockContentionError,
  AuditLockRecoveryUnavailableError,
  AuditLockHoldDeadlineError,
  AuditLogPersistenceError,
  AuditIntegrityError,
  probePidLiveness,
  auditGuardExpectedDirOwnerUid,
  AUDIT_EPOCH_KEYS_KEY,
  AUDIT_SPLIT_BOUNDARY_DIRNAME,
  AUDIT_SPLIT_BOUNDARY_FILENAME,
  AUDIT_STORE_SPLIT_ESTABLISHED_META_KEY,
  readAuditEpochKeys,
  readCustodyEpochCount,
  readAuditEpochEntries,
  writeAuditEpochRecord,
  deriveAuditEpochKeys,
  auditStoreSplitBoundaryPath,
  deriveAuditStoreSplitBoundaryMacKey,
  validateAuditStoreSplitBoundaryBytes,
  writeAuditStoreSplitEstablishedMarker,
  readAuditStoreSplitEstablishedMarker,
  CALL_OUTCOME_SUCCESS_OPERATION,
  CALL_REF_BYTES,
  ReservedAuditOperationError,
  visibleCallRefs,
  isAgentVisibleEntry,
  agentVisibleEntries,
  type AuditEntry,
  type VerifiedChainItem,
  type VerifiedChainConsumer,
  type AuditEntryInput,
  type PersistedAuditEnvelopeV2,
  type AuditIntegrityFindingKind,
  type AuditIntegrityFinding,
  type AuditCreateOwner,
  type AuditCheckpointKeyResolution,
  type AuditProcessExitFenceEvent,
  type AuditProcessExitFence,
  type AuditIntegrityAnomalyEvent,
  type AuditIntegrityAnomalySubscriber,
  type AuditWriteLockRecoveryReason,
  type AuditWriteLockRecoveryEvent,
  type AuditWriteLockRecoveryListener,
  type BrokerOp,
  type AuditPersistenceFailureClassification,
  type AuditEpochEntry,
  type AuditStoreSplitBoundary,
  type AuditStoreSplitBoundaryLoadResult,
  type CallScopeState,
  type CallScopeOutcome,
  type CallScopeNote,
  type CursorKey,
  type CallScopeHandle,
};

export interface AuditLogConfig {
  /** Maximum total size of stored audit entries in bytes. Default: 100 MB. */
  maxTotalSizeBytes?: number;
  /** Maximum number of stored audit entry files to retain. Default: 100_000. */
  maxEntries?: number;
  /**
   * Upper bound on the number of decrypted entries the instance holds in memory
   * (the recent-entry window in `this.entries` / `this.chainEntries`). This is
   * DECOUPLED from `maxEntries` (the on-disk retention cap): the persisted log
   * and every full re-read stay complete regardless of this value, which only
   * bounds RAM growth on a long-running process. Defaults to `maxEntries` (never
   * below {@link MIN_IN_MEMORY_ENTRY_FLOOR}) so behavior is unchanged unless set.
   * Exposed primarily so the daemon can cap steady-state RAM below the (large)
   * disk cap, and so tests can drive the in-memory trim independently of on-disk
   * rotation.
   */
  // Must match the constructor verifyCacheMaxEntries clamp: the verification cache shares this RAM bound.
  maxInMemoryEntries?: number;
  /** Verify chain failures by throwing (strict) or surfacing findings (lenient). */
  integrityMode?: "strict" | "lenient";
  /**
   * Declared-read-only instance (a diagnostic reader, never a writer). Two
   * effects, both subtractions: (1) the signing-state recovery/self-heal
   * write batch that the LOAD path can trigger on a damaged store is
   * suppressed entirely — the recovery CONDITION is still surfaced as
   * findings, worded so they never claim a write happened; (2)
   * {@link withAuditWriteLock} REFUSES (throws) instead of running its
   * raw-filesystem preamble (namespace mkdir, stale-temp sweep, lock
   * create/unlink) — those writes go through the filesystem, not the
   * StorageBackend, so a read-only storage decorator cannot see them, and a
   * declared read-only load has no business on any write path at all
   * (MUST-NEVER #5: refuse loudly, never proceed quietly). Production
   * writers (the server, the daemon) never set this; recovery/self-heal
   * behavior there is unchanged. Set by the offline audit-chain repair-plan
   * verb, whose no-mutation contract covers the whole fortress directory.
   */
  readOnly?: boolean;
  /** Trusted construction-time writer principal; custody options do not grant authority. */
  chainWriterRole?: "operator" | "root_daemon" | "boot_token";
  /** Test-only authority identity; never changes the master barrier identity. */
  __testAuditAuthorityUid?: () => number;
  /** Test-only runtime rendezvous, validated exactly like the real root. */
  __testAuditGuardLockRoot?: string;
  /** Test-only monotonic clock for acquisition and tail age; must match __testMonotonicNow in storage/cross-process-lock.ts. */
  __testMonotonicNow?: () => number;
  /**
   * F2 Option A (fortress audit store split by writer): whether this
   * instance's load path should consult the on-disk "split boundary" record
   * (see the module doc comment near {@link AUDIT_SPLIT_BOUNDARY_DIRNAME})
   * written by {@link migrateFortressAuditStoreSplit} et al.
   *
   * Defaults to `true` so every EXISTING call site gets the fix for free:
   * on a fortress that never had a boundary written (the overwhelming
   * majority, meaning anything that never ran a root Castle Wall daemon),
   * the check is a single cheap file read that comes back "absent" and
   * changes NOTHING about today's behavior.
   *
   * Set to `false` for an `AuditLog` instance that is itself the boundary's
   * *target* namespace re-mapped onto a DIFFERENT physical store (the
   * daemon's own `_audit-daemon` chain via `createDaemonAuditLog`): that
   * instance's local sequence numbers start fresh at 1 and must never be
   * compared against the legacy `_audit` chain's sealed tip sequence.
   */
  consultSplitBoundary?: boolean;
  /** Checkpoint cadence for critical appends and all appends at durable flush. Default: 100; <= 0 disables the interval trigger. */
  checkpointInterval?: number;
  /**
   * Typed identity signing bridge for checkpoint records. Optional in the
   * CONFIG only as an injection seam (tests, embedders with their own key
   * custody): when omitted, the constructor derives the production fortress
   * signer from its own required arguments (IC-05), so no call site can
   * silently opt out of checkpoint signing by forgetting a config field.
   */
  checkpointSigner?: (
    payload: AuditCheckpointSigningPayload
  ) => Promise<AuditCheckpointSignature | null>;
  /**
   * Resolve known checkpoint signing keys by signer_kid. May return a single
   * key or the signer's full authenticated key set (current key plus
   * rotation-chain predecessors), synchronously or as a promise. Same
   * injection-seam contract as `checkpointSigner`: omitted means the
   * constructor-derived fortress resolver, not "no resolution".
   */
  checkpointPublicKeyResolver?: (
    signerKid: string
  ) =>
    | AuditCheckpointKeyResolution
    | Promise<AuditCheckpointKeyResolution>;
  /**
   * Explicit self-check opt-in for checkpoint-embedded public keys.
   * Embedded keys prove record self-consistency only, not signer identity.
   */
  trustEmbeddedCheckpointPublicKeys?: boolean;
  /**
   * IC-05-DG construction-mode discriminant for the silent-downgrade
   * detector. OMITTED means "fortress" — the LOUD mode — so no call site can
   * silently opt out by forgetting a field (rule 3: absence yields the
   * secure behavior). "non-fortress" is declared ONLY by composition roots
   * whose instance is structurally not a fortress load (the Castle Wall
   * safe-mode boot store and the transitional master-rotation readers — the
   * #1249 fail-soft roster): on those, latch/head records legitimately fail
   * or mismatch this instance's keys mid-operation, so downgrade detection
   * is skipped rather than minting false TAMPERED verdicts.
   *
   * PROVENANCE INVARIANT (DELTA-4): this value is a construction-time fact
   * fixed by the composition root's static wiring. It must NEVER be derived
   * from any `storage.read`/`storage.list` result — an attacker with storage
   * write access could otherwise push a real fortress into the soft mode.
   * Enforced by `test/structure/signing-detection-mode-provenance.test.ts`
   * (every occurrence is a literal at a construction site) and by the §f-8
   * counter-probe (a real fortress with corrupted storage still raises the
   * full loud set).
   */
  signingDetectionMode?: "fortress" | "non-fortress";
  /** Optional in-process subscribers notified when audit-chain integrity fails. */
  integrityAnomalySubscribers?: AuditIntegrityAnomalySubscriber[];
  /**
   * Create-with-fchown owner for filesystem artifacts this AuditLog creates
   * outside the StorageBackend contract. Today that is the cross-process
   * `.audit-write.lock` file: when set, the owner is applied on the open temp
   * descriptor before the lock is linked into visibility, mirroring
   * `writeFileCustody`'s descriptor-first owner discipline.
   */
  createOwner?: AuditCreateOwner;
  /**
   * Test seam for the descriptor owner operation. Production defaults to
   * `FileHandle.chown`; callers should set only `createOwner`.
   */
  createOwnerChown?: (
    handle: AuditLockFileHandle,
    owner: AuditCreateOwner,
  ) => Promise<void>;
  /**
   * Test seam ONLY for the namespace-directory create-with-fchown chain;
   * production uses `chownCreatedDirChain` (storage/custody-fs.ts); callers
   * should set only `createOwner`.
   */
  createOwnerChownDirChain?: (
    firstCreated: string,
    leafDir: string,
    owner: { uid: number; gid: number },
  ) => Promise<void>;
  /**
   * Test seam ONLY for the pre-existing-namespace-chain ownership check
   * (PR #1084 gate F2); production uses `fs.lstat`. Lets tests simulate a
   * root-owned or foreign-owned chain without privileges; callers should set
   * only `createOwner`.
   */
  namespaceDirLstat?: (path: string) => Promise<{
    uid: number;
    gid: number;
    isSymbolicLink(): boolean;
    isDirectory(): boolean;
  }>;
  /**
   * Backstop interval (ms) between full on-disk re-verifications on the eager
   * read path. Defaults to {@link DEFAULT_AUDIT_EAGER_REVERIFY_INTERVAL_MS}
   * (30s); also overridable via the `AUDIT_EAGER_REVERIFY_INTERVAL_MS` env var.
   * Exposed primarily so tests can drive the backstop deterministically. The
   * sentinel fingerprint check (event-driven out-of-band detection) is NOT
   * gated by this interval; this is only the residual same-length+mtime backstop.
   */
  eagerReverifyIntervalMs?: number;
  /** Test-only lower byte-pass interval, positive and at most the production cadence. */
  eagerBytePassIntervalMs?: number;
  /** Test-only smaller cache, a positive integer at most the production cap. */
  verifyCacheMaxEntries?: number;
  /**
   * Age bound (ms) for an id-less (0-byte) stale audit-write lock.
   * Defaults to {@link AUDIT_WRITE_LOCK_IDLESS_STALE_MS} (10 min); also
   * overridable via the `AUDIT_WRITE_LOCK_IDLESS_STALE_MS` env var. Exposed so
   * tests can drive the empty-lock age branch on a freshly booted host.
   * Never breaks a content-bearing lock. Acquire-temp sweeping instead requires
   * a proven dead pid and does not consult this age bound.
   */
  idlessStaleLockMs?: number;
  /**
   * Maximum time (ms) this process may hold the cross-process audit-write lock
   * around one critical section. Defaults to 30s. Must be a positive finite
   * number; invalid values fail construction rather than silently weakening the
   * recovery bound.
   */
  writeLockHoldDeadlineMs?: number;
  /** Opt-in process boundary for daemon audit stalls; absent preserves ordinary recovery. */
  processExitFence?: AuditProcessExitFence;
  /**
   * Same-process, same-boot lock age (ms) after which a later acquire may force
   * release of its own stale lock. Defaults to 60s and must be strictly greater
   * than the resolved write-lock hold deadline, so a legitimate holder has a
   * chance to abandon and release before this recovery edge fires.
   */
  selfHeldStaleLockMs?: number;
}

// ── IC-05-DG: silent-downgrade detection control records ───────────────────
// Full-set parity across all six sites is asserted by test/structure/signing-control-record-parity.test.ts.
const AUDIT_SIGNING_LATCH_V2_MARKER = "__sanctuary_audit_signing_latch_v2";
const AUDIT_SIGNING_LATCH_V2_MAC_DOMAIN = "sanctuary.audit-signing-latch.v2\n";
const AUDIT_SIGNING_LATCH_V2_MAC_PURPOSE = "audit-signing-latch-v2";
const AUDIT_SIGNING_HEAD_MARKER = "__sanctuary_audit_signing_head_v1";
const AUDIT_SIGNING_HEAD_MAC_DOMAIN = "sanctuary.audit-signing-head.v1\n";
const AUDIT_SIGNING_HEAD_MAC_PURPOSE = "audit-signing-head";

const AUDIT_UNSIGNED_REASON_NO_IDENTITY =
  "no signing identity available at checkpoint time";
const AUDIT_UNSIGNED_REASON_SIGNER_ERROR =
  "checkpoint signer failed: identity material unreadable or signing error";

const SIGNING_INCIDENT_REASON_CLASSES = [
  "identity_unreadable",
  "identity_undecryptable",
  "signing_failed",
] as const satisfies readonly CheckpointSignerFailureReasonClass[];

/**
 * Anti-rollback Stage 1 SPLICE witness: probe the audit head anchor under a
 * candidate master.
 */
export async function probeAuditHeadAnchor(
  storage: StorageBackend,
  masterKey: Uint8Array
): Promise<
  | { status: "absent" }
  | { status: "valid"; highest_sequence: number }
  | { status: "tampered" }
> {
  // Was a head anchor EVER established? Two independent signals, OR'd so that
  // deleting either does NOT erase the detector's memory (codex r3 HIGH):
  //  (1) the plaintext `audit-head-anchor-established-v1` marker in _meta, and
  //  (2) the presence of ANY audit entries / checkpoint records — a head anchor
  //      is written once the chain reaches its checkpoint interval, so surviving
  //      `_audit` or `_audit_checkpoints` content is itself evidence the
  //      fortress did audited work and SHOULD have a head anchor.
  // To make a deleted/stripped head anchor read as "absent" (neutral), an
  // attacker must delete the marker AND wipe the entire audit chain + all
  // checkpoint records — i.e. destroy the audit trail wholesale, which is the
  // glaring, separately-detectable full-wipe residual, not a quiet splice.
  let established = false;
  try {
    if ((await storage.read(AUDIT_META_NAMESPACE, AUDIT_HEAD_ANCHOR_ESTABLISHED_KEY)) !== null) {
      established = true;
    }
  } catch {
    // Cannot read the marker → cannot prove it absent → lean suspect.
    established = true;
  }
  if (!established) {
    try {
      if ((await storage.list(AUDIT_NAMESPACE)).length > 0) established = true;
    } catch {
      established = true; // cannot enumerate → lean suspect
    }
  }
  if (!established) {
    try {
      // Any checkpoint/anchor/epoch record beyond a clean empty store.
      if ((await storage.list(AUDIT_CHECKPOINT_NAMESPACE)).length > 0) {
        established = true;
      }
    } catch {
      established = true;
    }
  }

  let raw: Uint8Array | null;
  try {
    raw = await storage.read(AUDIT_CHECKPOINT_NAMESPACE, AUDIT_HEAD_ANCHOR_KEY);
  } catch {
    // Cannot read it → cannot prove absence → treat as suspect (tampered).
    return { status: "tampered" };
  }
  // Absent head anchor: suspect IFF it was once established (deletion), else a
  // genuine never-audited fortress (neutral — no first-boot false positive).
  if (!raw) return established ? { status: "tampered" } : { status: "absent" };
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytesToString(raw));
  } catch {
    return { status: "tampered" };
  }
  if (!isRecord(parsed) || parsed[AUDIT_HEAD_ANCHOR_MARKER] !== true) {
    // Marker-stripped record: suspect IFF a head anchor was once established
    // (an attacker stripping the marker to look "absent"), else neutral.
    return established ? { status: "tampered" } : { status: "absent" };
  }
  const data = parsed.data;
  const mac = parsed.mac;
  if (
    !isRecord(data) ||
    typeof mac !== "string" ||
    typeof data.highest_sequence !== "number" ||
    !Number.isSafeInteger(data.highest_sequence) ||
    data.highest_sequence <= 0 ||
    typeof data.head_hash !== "string" ||
    !/^[0-9a-f]{64}$/.test(data.head_hash)
  ) {
    return { status: "tampered" };
  }
  const macKey = derivePurposeKey(masterKey, "audit-head-anchor");
  try {
    const expected = hmacSha256(
      macKey,
      stringToBytes(
        AUDIT_HEAD_ANCHOR_MAC_DOMAIN +
          canonicalJson({
            highest_sequence: data.highest_sequence,
            head_hash: data.head_hash,
          })
      )
    );
    let provided: Uint8Array;
    try {
      provided = fromBase64url(mac);
    } catch {
      return { status: "tampered" };
    }
    if (!constantTimeEqual(provided, expected)) {
      return { status: "tampered" };
    }
    return { status: "valid", highest_sequence: data.highest_sequence };
  } finally {
    macKey.fill(0);
  }
}

let auditLockTempCounter = 0;
const heldAuditLockInodes = new Map<string, string>();
const auditLockInode = (stats: Stats): string => `${stats.dev}:${stats.ino}`;
const AUDIT_LOCK_TEMP_SWEEP_MAX_ATTEMPTS = 64;
let auditLockTempSweepAttempts = 0;
let auditLockTempSweepCapReported = false;
/** Reset the process sweep quota only in isolated tests. */
export function __testResetAuditLockTempSweepBudget(): void {
  auditLockTempSweepAttempts = 0;
  auditLockTempSweepCapReported = false;
}

type AuditWriterRole = NonNullable<AuditLogConfig["chainWriterRole"]>;
const auditWriterRoleTestUids = new Map<"root_daemon" | "boot_token", number>();

/** Simulate a privileged chain writer in fixtures; the operator role cannot be overridden here. */
export function __testSetAuditWriterUidForRole(role: "root_daemon" | "boot_token", uid: number | undefined): void {
  if (uid === undefined) auditWriterRoleTestUids.delete(role);
  else auditWriterRoleTestUids.set(role, uid);
}

const auditIntegrityContext = new AsyncLocalStorage<{
  allowIntegrityFindings: boolean;
}>();

const auditWriteSettlementContext = new AsyncLocalStorage<Set<Promise<unknown>>>();

export async function withAuditWriteSettlement<T>(operation: () => Promise<T>): Promise<T> {
  const pending = new Set<Promise<unknown>>();
  return auditWriteSettlementContext.run(pending, async () => {
    try {
      return await operation();
    } finally {
      while (pending.size > 0) await Promise.allSettled([...pending]);
    }
  });
}

const auditEagerReadContext = new AsyncLocalStorage<{ eager: boolean }>();

interface CallScopeRecord {
  readonly call_ref: string;
  state: CallScopeState;
  readonly stamped: Map<AuditLog, number>;
  readonly marked: Set<AuditLog>;
  readonly admittedOverFindings: Set<AuditLog>;
  note?: CallScopeNote;
}

const callScopeContext = new AsyncLocalStorage<CallScopeRecord>();
const callScopeRecords = new WeakMap<CallScopeHandle, CallScopeRecord>();
const enqueueCallOutcomeMarker = Symbol("enqueueCallOutcomeMarker");

/** Run `fn` as one call: every audit row appended inside it carries the call's reference. */
export function runInCallScope<T>(fn: (scope: CallScopeHandle) => Promise<T>): Promise<T> {
  const record: CallScopeRecord = {
    call_ref: randomBytes(CALL_REF_BYTES).toString("hex"),
    state: "scope_OPEN",
    stamped: new Map(),
    marked: new Set(),
    admittedOverFindings: new Set(),
  };
  const handle: CallScopeHandle = Object.freeze({
    call_ref: record.call_ref,
    get state(): CallScopeState {
      return record.state;
    },
  });
  callScopeRecords.set(handle, record);
  return callScopeContext.run(record, () => fn(handle));
}

function callScopeRecord(scope: CallScopeHandle): CallScopeRecord {
  const record = callScopeRecords.get(scope);
  if (!record) throw new Error("not a call scope handle");
  return record;
}

/** Settle the call's outcome and return the terminal one. */
export function settleCallOutcome(scope: CallScopeHandle, outcome: CallScopeOutcome): CallScopeOutcome {
  const record = callScopeRecord(scope);
  // A call's outcome is set once; a later settlement, including a handler success after cancellation, never changes it.
  if (record.state === "scope_OPEN") {
    switch (outcome) {
      case "succeeded":
        record.state = "scope_SUCCEEDED";
        break;
      case "refused":
        record.state = "scope_REFUSED";
        break;
      default:
        throw new Error(`unknown call outcome: ${String(outcome satisfies never)}`);
    }
  }
  switch (record.state) {
    case "scope_SUCCEEDED":
      return "succeeded";
    case "scope_REFUSED":
      return "refused";
    default:
      throw new Error(`unknown call scope state: ${String(record.state satisfies never)}`);
  }
}

/** Enqueue one success marker per audit log that stamped a row while the call was open; never awaited. */
export function writeCallOutcomeMarkers(scope: CallScopeHandle): void {
  const record = callScopeRecord(scope);
  // A call's rows become agent-visible only through a success marker written after the outcome is success; a refused call never gets one.
  if (record.state !== "scope_SUCCEEDED") return;
  for (const [log, count] of record.stamped) {
    if (count <= 0 || record.marked.has(log)) continue;
    record.marked.add(log);
    // A marker is admitted under the integrity context its call's rows were admitted under, so a read call on a chain
    // with findings marks the rows it was allowed to write; a marker can only make already-written rows visible.
    if (record.admittedOverFindings.has(log)) {
      auditIntegrityContext.run({ allowIntegrityFindings: true }, () => log[enqueueCallOutcomeMarker](record.call_ref));
    } else {
      log[enqueueCallOutcomeMarker](record.call_ref);
    }
  }
}

/** Store the first cause noted inside an open call; returns whether this note was stored. */
export function noteCallScopeCause(note: CallScopeNote): boolean {
  const record = callScopeContext.getStore();
  if (!record || record.state !== "scope_OPEN" || record.note !== undefined) return false;
  record.note = Object.freeze({
    cause: note.cause,
    ...(note.linked_ref !== undefined ? { linked_ref: note.linked_ref } : {}),
  });
  return true;
}

export function readCallScopeNote(scope: CallScopeHandle): CallScopeNote | undefined {
  return callScopeRecord(scope).note;
}

export async function writeAuditStoreSplitBoundary(
  fortressStatePath: string,
  macKey: Uint8Array,
  boundary: {
    sealed_tip_sequence: number;
    sealed_base_sequence: number;
    sealed_tip_entry_hash: string;
    daemon_namespace: string;
    sealed_at?: string;
  },
): Promise<void> {
  await writeFileCustody(
    auditStoreSplitBoundaryPath(fortressStatePath),
    buildAuditStoreSplitBoundaryEnvelope(macKey, boundary),
    { mode: 0o644, parentMode: 0o755 },
  );
}

export async function readAuditStoreSplitBoundary(
  fortressStatePath: string,
  macKey: Uint8Array,
): Promise<AuditStoreSplitBoundaryLoadResult> {
  let raw: Buffer;
  try {
    raw = await readFile(auditStoreSplitBoundaryPath(fortressStatePath));
  } catch {
    return { status: "absent" };
  }
  return validateAuditStoreSplitBoundaryBytes(raw, macKey);
}

// ── F2 sealed-region verifier (chokepoint core) ────────────────────────────
//
// BLOCKER-1 (adversarial re-gate round 3, 2026-07-14): the routine load SKIPS
// the sealed legacy region by design, so `getIntegrityFindings()` never
// reflects sealed CONTENT integrity. This crypto walk is the one place that
// re-verifies the sealed region's content (reading envelope bytes, recomputing
// entry hashes, chaining base->tip, matching the MAC'd tip hash; NO decrypt,
// so it works whenever the caller can READ the files). It lives here (not in
// audit-store-split.ts) so `AuditLog` can call it directly with its own stored
// `splitBoundaryMacKey` + `storage`, WITHOUT the raw master key; which is what
// makes the single `AuditLog.getAuditChainVerdict()` chokepoint reachable from
// every clean-claiming surface (they all hold only an `AuditLog` handle).
// `verifySealedLegacyPrefix(storage, masterKey)` in audit-store-split.ts is a
// thin wrapper over this that derives the MAC key from the master.
// Must match renderSealedRegion in server/src/dashboard/v1_1/client.ts, which words every status below;
// its test in test/dashboard/v1_1/shell-wired-consumers.test.ts reads this union.
export type SealedRegionVerdict =
  /** No VALID boundary present: nothing was sealed by a committed migration. */
  | { status: "not_present" }
  /** The migration sealed an empty chain (`sealed_tip_sequence === 0`). */
  | { status: "empty" }
  /** Every sealed V2 entry re-hashed, chained, and the tip matched the MAC'd
   * `sealed_tip_entry_hash`. */
  | { status: "verified"; entries_verified: number; sealed_tip_sequence: number }
  /** At least one sealed entry could not be read at this privilege (the F2
   * cross-uid case). Honest: NOT verified. Re-run as root. */
  | { status: "unreadable"; note: string }
  /** The sealed V2 entry files are not a gap-free run from the MAC'd base to the
   * MAC'd tip (a sealed entry was deleted / disappeared). */
  | { status: "incomplete"; expected_tip: number; highest_present: number }
  /** A sealed entry's content was tampered: a recomputed entry hash, a chain
   * link, or the tip hash did not match. */
  | { status: "hash_mismatch"; sequence: number; expected: string; actual: string };

interface SealedEnvelopeV2 {
  sequence: number;
  prev_hash: string;
  entry_hash: string;
  timestamp: string;
  encrypted_payload_bytes: string;
  schema_version: number;
  signed_checkpoint_high_water?: number;
}

function isSealedEnvelopeV2(value: unknown): value is SealedEnvelopeV2 {
  if (!isRecord(value)) return false;
  return (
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

/**
 * The sealed-region crypto walk. `storage` needs only `list`/`read` on the
 * `_audit` namespace; `statePath` is the fortress `state` dir (for the boundary
 * file); `macKey` is the split-boundary MAC key (from the master key, or an
 * `AuditLog`'s pre-derived `splitBoundaryMacKey`). Never decrypts.
 *
 * Deletion of the LOWEST sealed entry IS now caught (via the MAC'd
 * `sealed_base_sequence`). Pre-V2 (null-sequence) sealed keys are not walked
 * here; a chain mixing pre-V2 sealed entries gets `verified` over its V2 sealed
 * region only.
 */
export async function verifySealedRegionAt(opts: {
  storage: Pick<StorageBackend, "list" | "read">;
  statePath: string;
  macKey: Uint8Array;
}): Promise<SealedRegionVerdict> {
  const { storage, statePath, macKey } = opts;
  const boundary = await readAuditStoreSplitBoundary(statePath, macKey);
  if (boundary.status !== "valid") return { status: "not_present" };
  const tip = boundary.boundary.sealed_tip_sequence;
  const base = boundary.boundary.sealed_base_sequence;
  if (tip <= 0) return { status: "empty" };

  let metas;
  try {
    metas = await storage.list(AUDIT_NAMESPACE);
  } catch {
    return { status: "unreadable", note: "could not list the _audit namespace" };
  }

  const bySeq = new Map<number, SealedEnvelopeV2>();
  for (const meta of metas) {
    const seq = parseEntryKeySequence(meta.key);
    if (seq === null || seq > tip) continue;
    let raw: Uint8Array | null;
    try {
      raw = await storage.read(AUDIT_NAMESPACE, meta.key);
    } catch (err) {
      const code = (err as NodeJS.ErrnoException).code;
      if (code === "EACCES" || code === "EPERM") {
        return {
          status: "unreadable",
          note: `sealed entry ${meta.key} is not readable at this privilege (re-run as root)`,
        };
      }
      return {
        status: "unreadable",
        note: `sealed entry ${meta.key} could not be read: ${failureMessage(err)}`,
      };
    }
    if (!raw) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(bytesToString(raw));
    } catch {
      return { status: "hash_mismatch", sequence: seq, expected: "<valid V2 envelope>", actual: "<unparseable>" };
    }
    if (!isSealedEnvelopeV2(parsed)) {
      return { status: "hash_mismatch", sequence: seq, expected: "<valid V2 envelope>", actual: "<malformed envelope>" };
    }
    bySeq.set(parsed.sequence, parsed);
  }

  const presentSeqs = [...bySeq.keys()].sort((a, b) => a - b);
  const highest = presentSeqs.length > 0 ? presentSeqs[presentSeqs.length - 1]! : 0;
  const lowest = presentSeqs.length > 0 ? presentSeqs[0]! : 0;
  // Completeness: a gap-free run from the MAC'd base to the MAC'd tip. Checking
  // `lowest === base` closes the lowest-entry-deletion residual.
  if (presentSeqs.length === 0 || highest !== tip || (base > 0 && lowest !== base)) {
    return { status: "incomplete", expected_tip: tip, highest_present: highest };
  }
  for (let i = 1; i < presentSeqs.length; i++) {
    if (presentSeqs[i]! !== presentSeqs[i - 1]! + 1) {
      return { status: "incomplete", expected_tip: tip, highest_present: highest };
    }
  }

  // Crypto walk: recompute each entry hash, verify chain links among present
  // entries, and match the tip to the MAC'd sealed_tip_entry_hash.
  let prevHash: string | null = null;
  for (const seq of presentSeqs) {
    const env = bySeq.get(seq)!;
    const recomputed = computeAuditEntryHash({
      sequence: env.sequence,
      prev_hash: env.prev_hash,
      timestamp: env.timestamp,
      encrypted_payload_bytes: env.encrypted_payload_bytes,
      schema_version: env.schema_version,
      ...(env.signed_checkpoint_high_water !== undefined
        ? { signed_checkpoint_high_water: env.signed_checkpoint_high_water }
        : {}),
    });
    if (recomputed !== env.entry_hash) {
      return { status: "hash_mismatch", sequence: seq, expected: env.entry_hash, actual: recomputed };
    }
    if (prevHash !== null && env.prev_hash !== prevHash) {
      return { status: "hash_mismatch", sequence: seq, expected: prevHash, actual: env.prev_hash };
    }
    prevHash = env.entry_hash;
  }

  const tipEnv = bySeq.get(tip)!;
  if (tipEnv.entry_hash !== boundary.boundary.sealed_tip_entry_hash) {
    return {
      status: "hash_mismatch",
      sequence: tip,
      expected: boundary.boundary.sealed_tip_entry_hash,
      actual: tipEnv.entry_hash,
    };
  }
  return { status: "verified", entries_verified: presentSeqs.length, sealed_tip_sequence: tip };
}

/**
 * BLOCKER-1 (round 3): the SINGLE audit-chain verdict every clean-claiming
 * surface must consume. `verified` ONLY when routine suffix findings are empty
 * AND the sealed region is `verified`/`empty`/`not_present`. `verified_suffix_only`
 * when the suffix is clean but the sealed region is `unreadable` (e.g. an armed
 * box's operator uid). `findings` for any routine finding OR a sealed
 * `hash_mismatch`/`incomplete`. `key_unavailable` is for callers that have no
 * verifier at all (never produced by `AuditLog.getAuditChainVerdict`, which
 * always has its keys).
 *
 * Must match AUDIT_CHAIN_VERDICT_STATUSES in agent-native/protection-layers.ts
 * (the protection-evidence runtime schema); a new status extends that table too.
 */
export type AuditChainVerdictStatus =
  | "verified"
  | "verified_suffix_only"
  | "findings"
  | "key_unavailable";

export interface AuditChainVerdict {
  status: AuditChainVerdictStatus;
  routine_finding_count: number;
  sealed_region: SealedRegionVerdict;
}

/** Fold a routine-finding count + a sealed-region verdict into the single
 * clean-claim verdict. Shared so the derivation lives in exactly one place. */
export function foldAuditChainVerdict(
  routineFindingCount: number,
  sealed: SealedRegionVerdict
): AuditChainVerdict {
  const sealedIsProblem =
    sealed.status === "hash_mismatch" || sealed.status === "incomplete";
  let status: AuditChainVerdictStatus;
  if (routineFindingCount > 0 || sealedIsProblem) {
    status = "findings";
  } else if (sealed.status === "unreadable") {
    status = "verified_suffix_only";
  } else {
    status = "verified"; // sealed verified / empty / not_present
  }
  return { status, routine_finding_count: routineFindingCount, sealed_region: sealed };
}

/**
 * Collapse the verdict for a surface that makes an explicit "verified clean /
 * no tampering / verified_against_audit_chain" CLAIM. True ONLY for a fully
 * `verified` chain (routine clean AND sealed verified/empty/not_present). A
 * `verified_suffix_only` (sealed unreadable at this privilege) is NOT a clean
 * claim and returns false; the surface should render "suffix verified, sealed
 * region unverified at this privilege", never bare "verified".
 */
export function auditChainVerdictClaimsClean(v: AuditChainVerdict): boolean {
  return v.status === "verified";
}

/**
 * Collapse the verdict for a gate whose only job is "is the audit read TAINTED
 * (active tamper); must I fail closed?"; e.g. the Castle Wall arm-state gate
 * and the custody/recognition integrity gates. Untampered = anything that is
 * NOT `findings` (which covers routine findings AND sealed hash_mismatch /
 * incomplete). A `verified_suffix_only` (sealed unreadable) is UNTAMPERED: the
 * live/suffix evidence verified, and an armed box's operator-uid simply cannot
 * read the root-owned sealed history — that must NOT flip every armed box's
 * arm-state to "unknown". Root re-verification (audit-store-status) is where a
 * root-owned sealed tamper is caught.
 */
export function auditChainVerdictUntampered(v: AuditChainVerdict): boolean {
  return v.status !== "findings";
}

/**
 * F2 round-4 HIGH-1 (2026-07-15): the AMBER caveat companion to
 * {@link auditChainVerdictUntampered}. True when the chain is untampered at
 * this privilege BUT the sealed history could not be re-verified here
 * (`verified_suffix_only`, i.e. an armed box's operator uid cannot read the
 * root-owned sealed region). An operational/arm gate may treat this as non-red
 * (untampered), but an EVIDENCE surface must NOT render it as a fully-`verified`
 * green: it renders amber ("sealed history not re-verifiable at this privilege;
 * run as root for a full verify"). Distinct from `findings` (active tamper) and
 * from `verified` (fully clean). Callers pair this with `untampered` so the
 * green claim stays reserved for `auditChainVerdictClaimsClean`.
 */
export function auditChainVerdictSealedUnverifiedAtPrivilege(
  v: AuditChainVerdict
): boolean {
  return v.status === "verified_suffix_only";
}

export class AuditLog {
  private storage: StorageBackend;
  private encryptionKey: Uint8Array;
  private rotationAnchorMacKey: Uint8Array;
  private headAnchorMacKey: Uint8Array;
  /** IC-05-DG: MAC keys for the two signing control records; derived up front
   * so the raw master is never retained (same posture as every other purpose
   * key here). */
  private signingLatchMacKey: Uint8Array;
  private signingHeadMacKey: Uint8Array;
  /** IC-05-DG construction-mode discriminant; see AuditLogConfig. Fixed at
   * construction, never derived from storage (DELTA-4). */
  private readonly signingDetectionMode: "fortress" | "non-fortress";
  /**
   * IC-05-DG in-process memory that this instance has OBSERVED signing
   * evidence (a latch/head record in any non-absent state, or a
   * resolver-verified signed checkpoint) during a load, an arm, or an
   * incident write. Closes the TOCTOU between a load and the next signed
   * write: the write path arms (or creates the signing head) only on a store
   * with NO observed evidence, so an attacker who erases both control
   * records after the load cannot get them silently re-minted at a rolled
   * floor by the very next checkpoint — the erasure instead reaches the next
   * LOAD's recovery pass, which fails strict-closed and latches markers.
   */
  private signingEvidenceSeen = false;
  /**
   * IC-05-DG: true while the CURRENT top-level load call has performed a
   * live recovery over signing evidence. The recovery-class findings are
   * hard on the pass where the recovery occurs (§h Q6); without this flag
   * the read-consistency retry loop would re-enumerate the just-recovered
   * store, see only the warn-grade latched re-emission, and return clean —
   * absorbing the pinned strict-closure. Reset at the top of each top-level
   * load, NOT between retry passes.
   */
  private signingRecoveryThisLoad = false;
  private epochWrapKey: Uint8Array;
  private epochMacKey: Uint8Array;
  /** Lazily-loaded prior-epoch audit keys (master rotations); null = not yet loaded. */
  private epochKeysCache: Uint8Array[] | null = null;
  private verificationCache = new Map<string, VerifiedEntrySummary>();
  private readonly checkpointCache: CheckpointVerificationCache;
  private readonly verifyCacheMaxEntries: number;
  private readonly eagerBytePassIntervalMs: number;
  private verifiedUncachedLastPass = 0;
  private entries: AuditEntry[] = [];
  private chainEntries: Array<{ sequence: number; entry_hash: string }> = [];
  /** Storage keys of the unchained legacy prefix of `entries`, aligned 1:1 with it. */
  private legacyEntryKeys: string[] = [];
  private counter = 0;
  /**
   * Per-instance random suffix mixed into every persisted entry key. Two
   * DISTINCT writers (two processes, or two `AuditLog` instances in one process)
   * that momentarily both believe they hold the write lock could otherwise
   * persist the SAME `entry-<seq>-<ms>-<counter>` key in the same millisecond
   * with both counters at 0, and the atomic rename would silently OVERWRITE one
   * of the two forked writes at the same path, leaving no second file for the
   * chain verifier to flag as a fork (Codex re-gate, 2026-07-15). A per-instance
   * nonce makes their keys distinct, so a double-acquire always leaves TWO files
   * at the same sequence, which the contiguous-sequence walk detects as
   * `sequence_gap_or_reorder`/`prev_hash_mismatch` (fail closed, never a silent
   * fork). The key's `^entry-<20-digit-seq>-` prefix (the only part any reader
   * parses via `parseEntryKeySequence`) is unchanged, so this is parse- and
   * sort-compatible with existing fortresses. */
  private readonly instanceKeyNonce = randomBytes(6).toString("hex");
  /** F2 Finding 1: the sealed split-boundary tip observed on the last load (0
   * when no valid boundary). Cached so the append path can tell a post-split
   * SUFFIX entry (`sequence > cachedSealedTip`) from a sealed-region one without
   * re-reading the boundary per append. */
  private cachedSealedTip = 0;
  // Must match persistChainedEntry, freshenChainStateFromDisk and loadPersistedEntries history updates below.
  // Only actual V2 observations establish history; sealed floors and legacy counts cannot manufacture it.
  private knownV2HighWater = 0;
  private verifiedLegacyCount = 0;
  private verifiedLegacyRoot = AUDIT_CHAIN_GENESIS;
  /** F2 Finding 1: in-memory guard so the post-split-suffix-established marker is
   * written at most once per instance (it is idempotent, but this avoids a
   * `_meta` write on every suffix append). */
  private postSplitSuffixMarkerEnsured = false;
  private readonly maxTotalSizeBytes: number;
  private readonly maxEntries: number;
  /**
   * Upper bound on how many entries the instance keeps decrypted in memory
   * (`this.entries` / `this.chainEntries`). Mirrors the on-disk entry cap but
   * never drops below {@link MIN_IN_MEMORY_ENTRY_FLOOR}. Prevents the
   * append-only in-memory arrays from growing without bound on a long-running
   * daemon (the full-mode daemon OOM). The persisted log is unaffected; full
   * reads re-load from disk.
   */
  private readonly maxInMemoryEntries: number;
  private readonly integrityMode: "strict" | "lenient";
  /** See {@link AuditLogConfig.readOnly}. */
  private readonly readOnly: boolean;
  private readonly chainWriterRole: AuditWriterRole;
  private readonly testAuditAuthorityUid?: () => number;
  private readonly testAuditGuardLockRoot?: string;
  private readonly monotonicNow: () => number;
  private readonly checkpointInterval: number;
  private readonly checkpointSigner: (
    payload: AuditCheckpointSigningPayload
  ) => Promise<AuditCheckpointSignature | null>;
  private readonly checkpointPublicKeyResolver: (
    signerKid: string
  ) =>
    | AuditCheckpointKeyResolution
    | Promise<AuditCheckpointKeyResolution>;
  private readonly trustEmbeddedCheckpointPublicKeys: boolean;
  private readonly integrityAnomalySubscribers: AuditIntegrityAnomalySubscriber[];
  private readonly filesystemCapabilities?: FilesystemStorageCapabilities;
  private readonly auditWriteLockPath?: string;
  private lastIntegrityAlertSignature: string | null = null;
  private rotationInFlight = false;
  // The durable anchor lets any writer's next rotation hold repair a survivor
  // below the authenticated cut; this scalar also covers an anchor issued but
  // not yet confirmed by this instance.
  private unconfirmedPruneCutKey: string | null = null;
  private readonly pruneEpisodeBudgetMs: number;
  private retainedBytesEstimate = 0;
  private retainedCountExpected = 0;
  private retainedSignatureExpected = "0";
  private retainedLowestKey = "";
  private retainedHighestKey = "";
  private bytesProvenance: "seeded" | "unknown" = "unknown";
  private recountFaultLatched = false;
  private checkpointRangeFaultLatched = false;
  private readonly rotationHysteresis: number;
  // A load may publish its sized observation only while this mutation generation matches.
  private retentionGeneration = 0;
  private readonly pendingWrites = new Set<Promise<void>>();
  /**
   * The success-marker failures no drain has reported yet: the first error and a count, never a list. A marker has
   * no awaiting caller, so flush() is its only observer; the count saturates at MARKER_FAILURE_COUNT_MAX (bounded state).
   */
  private unreportedMarkerFailures: { readonly first: unknown; count: number } | undefined;
  private pendingVisibleEntries = 0;
  private appendQueue: Promise<void> = Promise.resolve();
  private loaded = false;
  private integrityFindings: AuditIntegrityFinding[] = [];
  private nextSequence = 1;
  // Only persistChainedEntry may advance this instance's own persisted high-water.
  private ownHighestPersistedSequence = 0;
  // Must only be raised where ownEntriesCoveredThrough held and checkpoint accounting was cleared.
  private ownCoveredThroughSequence = 0;
  private lastEntryHash = AUDIT_CHAIN_GENESIS;
  private hashesSinceCheckpoint: string[] = [];
  private lastCheckpointSequence = 0;
  private highestCommittedSignedCheckpointSequence = 0;
  private criticalAppendsSinceCheckpoint = 0;
  private oldestUncheckpointedOwnEntryAt: number | undefined;
  // The flag is a per-hold ownership token, not a process-wide latch: an
  // abandoned flight must not suppress its successor or clear it on late cleanup.
  private checkpointInFlight = false;
  private checkpointFlightGeneration = 0;
  private checkpointFlightSignal: AuditWriteLockAbortSignal | undefined;
  /**
   * Wall-clock of the most recent FULL on-disk re-verification (a complete
   * `loadPersistedEntries` pass that re-read, re-decrypted, re-hashed and
   * chain-walked every surviving entry). Drives the throttle on the eager read
   * path (`queryEager`): the in-memory verified view is maintained on EVERY
   * append (the server is the sole appender), so reads do not need a full disk
   * re-scan to be current for this-process writes; the periodic full re-scan
   * exists ONLY to catch OUT-OF-BAND on-disk tampering (a direct file edit that
   * bypasses the server). Initialized to 0 so the first eager read always pays a
   * full verify. See {@link queryEager}.
   */
  private lastFullVerifyAtMs = 0;
  /**
   * Single-flight guard for the eager-read full re-verify. A board paint fires
   * several eager reads concurrently (the `buildHome` `Promise.all`); without
   * this they could all trip the throttle and launch redundant full chain scans
   * at once (a thundering herd that mutates shared in-memory chain state in
   * parallel). They instead share ONE in-flight scan. Null when no eager full
   * verify is running.
   */
  private eagerReverifyInFlight: Promise<void> | null = null;
  /**
   * Cheap metadata fingerprint of the audit store (entry count + newest key +
   * per-entry size/mtime aggregate; see {@link auditStoreFingerprint}) as it
   * stood at the last completed full re-verification. Own writes clear this
   * optional hint; they never stand in for the eager byte pass.
   * On each eager read the sentinel recomputes the live fingerprint and
   * compares it to this expected value; a mismatch means an on-disk change NOT
   * attributable to this process (out-of-band tamper) and forces an IMMEDIATE full
   * re-verify regardless of the backstop throttle. Null until first computed.
   */
  private expectedStoreFingerprint: string | null = null;
  /** Wall-clock of the last sentinel fingerprint check, to self-throttle the
   * sentinel's own `storage.list()` to {@link AUDIT_EAGER_SENTINEL_INTERVAL_MS}
   * so the hot SSE path does not list the whole store on every read. */
  private lastSentinelCheckAtMs = 0;
  /** Backstop interval (ms) between full on-disk re-verifies on the eager path;
   * resolved once from config/env. See {@link resolveEagerReverifyIntervalMs}. */
  private readonly eagerReverifyIntervalMs: number;
  private readonly createOwner: AuditCreateOwner | undefined;
  private readonly createOwnerChown: (
    handle: AuditLockFileHandle,
    owner: AuditCreateOwner,
  ) => Promise<void>;
  private readonly createOwnerChownDirChain: (
    firstCreated: string,
    leafDir: string,
    owner: AuditCreateOwner,
  ) => Promise<void>;
  private readonly namespaceDirLstat: NonNullable<
    AuditLogConfig["namespaceDirLstat"]
  >;
  /** Age bound (ms) for the id-less 0-byte stale-lock fallback and the orphan
   * acquire-temp sweep; resolved once from config/env. See
   * {@link resolveIdlessStaleLockMs}. */
  private readonly idlessStaleLockMs: number;
  /** Bound shutdown waits by the same resolved deadline as each acquired audit write lock. */
  readonly writeLockHoldDeadlineMs: number;
  /** The exact opt-in object lets the daemon verify its production wiring. */
  readonly processExitFence: AuditProcessExitFence | undefined;
  /** Same-pid stale-lock breaker bound; must exceed {@link writeLockHoldDeadlineMs}. */
  private readonly selfHeldStaleLockMs: number;
  /** Process-local count of forced audit-write-lock recovery events. */
  private writeLockRecoveryCount = 0;
  /**
   * Process-local subscribers notified when the lock layer performs a forced
   * recovery. Listeners are observability hooks only: they are fire-and-forget
   * and can never veto or fail the append path.
   */
  private readonly writeLockRecoveryListeners: AuditWriteLockRecoveryListener[] = [];
  /** One-shot guard: the orphan `.acquire.*.tmp` sweep runs once per process on
   * the first write-lock acquire (crash-orphan temps can only predate this
   * process, so a single lazy startup sweep suffices to keep them from
   * accumulating across restarts). */
  private staleAcquireTempsSwept = false;
  /** F2 Option A: whether to consult the split-boundary record. See
   * {@link AuditLogConfig.consultSplitBoundary}. */
  private readonly consultSplitBoundary: boolean;
  /** F2 Option A: MAC key for the split-boundary record, derived up front
   * (mirrors every other purpose key on this class: the raw master is never
   * retained). */
  private readonly splitBoundaryMacKey: Uint8Array;
  /** BLOCKER-1 (round 3): memoized sealed-region verdict, keyed on the cheap
   * sealed-region fingerprint (see {@link verifySealedRegion}). The sealed
   * region is immutable post-migration, so a stable fingerprint means the
   * verdict is reusable; any tamper flips the fingerprint and forces a re-walk. */
  private cachedSealedVerdict: { fingerprint: string; verdict: SealedRegionVerdict } | null = null;

  /** Validate one immutable, bounded read set without locks, retries, recovery writes or live-path capabilities. */
  static async validateCapturedControls(input: {
    storage: StorageBackend;
    masterKey: Uint8Array;
    checkpointPublicKeyResolver: NonNullable<AuditLogConfig["checkpointPublicKeyResolver"]>;
    admit: () => void;
    signal: AbortSignal;
    validateChain: boolean;
    checkpoints: readonly AuditCheckpointRecord[];
  }): Promise<{ findings: AuditIntegrityFinding[]; genesis: VerifiedChainItem | null; invalidControl: boolean; unavailableControl: boolean }> {
    // Must match validateSplitSource in evidence-pack/split-statement-gather.ts: cheap controls precede admission to the bounded chain walk.
    if (input.signal.aborted || typeof input.checkpointPublicKeyResolver !== "function" ||
        "namespacePath" in input.storage || "filesystemCapabilities" in input.storage) throw new Error("captured audit input required");
    const log = new AuditLog(input.storage, input.masterKey, {
      // Captured validation reports findings directly; retain strict construction for every other audit operation.
      readOnly: true, consultSplitBoundary: false,
      checkpointPublicKeyResolver: input.checkpointPublicKeyResolver,
      trustEmbeddedCheckpointPublicKeys: false,
    });
    let genesis: VerifiedChainItem | null = null, invalidControl = false, unavailableControl = false;
    try {
      // Envelope validity remains required even when unavailable entries prevent chain linkage checks.
      const controlChecks = [
        [AUDIT_HEAD_ANCHOR_KEY, () => log.loadHeadAnchor([])],
        [AUDIT_ROTATION_ANCHOR_KEY, () => log.loadRotationAnchor([])],
        [AUDIT_SIGNING_LATCH_V2_KEY, () => log.readSigningLatchV2()],
        [AUDIT_SIGNING_HEAD_KEY, () => log.readSigningHead()],
      ] as const;
      for (const [key, check] of controlChecks) {
        let raw: Uint8Array | null;
        try { raw = await input.storage.read(AUDIT_CHECKPOINT_NAMESPACE, key); }
        catch { unavailableControl = true; continue; }
        if (raw !== null) invalidControl ||= (await check()).status !== "valid";
      }
      if(invalidControl)return {findings:[...log.integrityFindings],genesis,invalidControl,unavailableControl};
      input.admit();
      // Every readable original signature is evaluated even if another source scope is unavailable.
      for (const checkpoint of input.checkpoints) await log.verifyCheckpointRecordSignature(checkpoint, log.integrityFindings);
      const checkpointFindings = [...log.integrityFindings];
      // Exactly one existing load pass: immutable captured storage needs no torn-live-read retry.
      if (input.validateChain) await log.loadPersistedEntries({ onEntry: item => {
        if (input.signal.aborted) throw new Error("captured audit read cancelled");
        if (item.sequence === 1) genesis = item;
      }});
      if (input.signal.aborted) throw new Error("captured audit read cancelled");
      return {findings: [...checkpointFindings, ...log.integrityFindings], genesis, invalidControl, unavailableControl};
    } finally {
      for (const key of [log.encryptionKey, log.rotationAnchorMacKey, log.headAnchorMacKey,
        log.signingLatchMacKey, log.signingHeadMacKey, log.epochWrapKey, log.epochMacKey,
        log.splitBoundaryMacKey, ...(log.epochKeysCache ?? [])]) key.fill(0);
    }
  }

  /** Destroy this ephemeral reader's derived keys after its last awaited read. Do not reuse it. */
  zeroizeKeyMaterial(): void {
    for (const key of [this.encryptionKey, this.rotationAnchorMacKey, this.headAnchorMacKey,
      this.signingLatchMacKey, this.signingHeadMacKey, this.epochWrapKey, this.epochMacKey,
      this.splitBoundaryMacKey, ...(this.epochKeysCache ?? [])]) key.fill(0);
    this.epochKeysCache = null;
  }

  constructor(storage: StorageBackend, masterKey: Uint8Array, config?: AuditLogConfig) {
    this.processExitFence = config?.processExitFence;
    if (this.processExitFence && (!Number.isFinite(this.processExitFence.firstLoadDeadlineMs) || this.processExitFence.firstLoadDeadlineMs <= 0)) {
      throw new Error("AuditLogConfig.processExitFence.firstLoadDeadlineMs must be a positive finite number");
    }
    this.verifyCacheMaxEntries = config?.verifyCacheMaxEntries ?? AUDIT_VERIFY_CACHE_MAX_ENTRIES;
    this.checkpointCache = new CheckpointVerificationCache(this.verifyCacheMaxEntries);
    this.eagerBytePassIntervalMs = config?.eagerBytePassIntervalMs ?? AUDIT_EAGER_SENTINEL_INTERVAL_MS;
    // Test overrides may tighten bounds, never silently enlarge them.
    if (!Number.isInteger(this.verifyCacheMaxEntries) || this.verifyCacheMaxEntries <= 0 || this.verifyCacheMaxEntries > AUDIT_VERIFY_CACHE_MAX_ENTRIES) {
      throw new Error("invalid verification cache cap");
    }
    if (!Number.isFinite(this.eagerBytePassIntervalMs) || this.eagerBytePassIntervalMs <= 0 || this.eagerBytePassIntervalMs > AUDIT_EAGER_SENTINEL_INTERVAL_MS) {
      throw new Error("invalid eager byte pass interval");
    }
    this.storage = storage;
    this.encryptionKey = derivePurposeKey(masterKey, "audit-log");
    // F3: derive the rotation-anchor MAC key up front and never retain the raw
    // master key (mirrors how encryptionKey is derived here, per F1's pattern).
    this.rotationAnchorMacKey = derivePurposeKey(masterKey, "audit-rotation-anchor");
    this.headAnchorMacKey = derivePurposeKey(masterKey, "audit-head-anchor");
    // IC-05-DG: purpose labels must match the `__signing_latch_v2` /
    // `__signing_head` restamp entries in core/master-rotation.ts
    // (convertAuditAnchors) and their rows in the HKDF registry + at-rest
    // classification fixture.
    this.signingLatchMacKey = derivePurposeKey(
      masterKey,
      AUDIT_SIGNING_LATCH_V2_MAC_PURPOSE
    );
    this.signingHeadMacKey = derivePurposeKey(
      masterKey,
      AUDIT_SIGNING_HEAD_MAC_PURPOSE
    );
    this.signingDetectionMode = config?.signingDetectionMode ?? "fortress";
    // F7: keys for the custody-epoch record (pre-rotation entry decryption).
    // Derived up front so the raw master is never retained on the instance.
    const epochKeys = deriveAuditEpochKeys(masterKey);
    this.epochWrapKey = epochKeys.epochWrapKey;
    this.epochMacKey = epochKeys.epochMacKey;
    this.maxTotalSizeBytes = config?.maxTotalSizeBytes ?? DEFAULT_MAX_TOTAL_SIZE_BYTES;
    this.maxEntries = config?.maxEntries ?? DEFAULT_MAX_ENTRIES;
    this.rotationHysteresis = Math.max(1, Math.floor(this.maxEntries * AUDIT_ROTATION_MARGIN_FRACTION));
    // In-memory window cap, decoupled from the on-disk cap: defaults to
    // `maxEntries` so behavior is unchanged unless a caller sets it explicitly,
    // but is independently configurable so the daemon can keep less in RAM than
    // it retains on disk (and so trim behavior can be exercised in isolation
    // from on-disk rotation). Never below the floor, so a usable recent window
    // survives even under a tiny cap.
    this.maxInMemoryEntries = Math.max(
      config?.maxInMemoryEntries ?? this.maxEntries,
      MIN_IN_MEMORY_ENTRY_FLOOR
    );
    // Must match AuditLogConfig.maxInMemoryEntries: cache retention cannot defeat the daemon's RAM window.
    this.verifyCacheMaxEntries = Math.min(this.verifyCacheMaxEntries, this.maxInMemoryEntries);
    this.integrityMode = config?.integrityMode ?? "strict";
    // Absence yields the writer behavior (rule 3): only an explicit opt-in
    // makes an instance read-only, so no production composition root can be
    // silently demoted by a forgotten field.
    this.readOnly = config?.readOnly ?? false;
    // Role literals must match createDaemonAuditLog in audit-store-split.ts and the boot constructors in cli/castle-wall.ts, cli/castle-wall-boot.ts and cli/castle-wall-observe.ts.
    this.chainWriterRole = config?.chainWriterRole ?? "operator";
    this.testAuditAuthorityUid = config?.__testAuditAuthorityUid;
    this.testAuditGuardLockRoot = config?.__testAuditGuardLockRoot;
    this.monotonicNow = config?.__testMonotonicNow ?? (() => performance.now());
    this.checkpointInterval =
      config?.checkpointInterval ?? DEFAULT_CHECKPOINT_INTERVAL;
    // IC-05 enforcement site (AGENTS.md assurance rule 3): the checkpoint
    // signer/resolver pair used to be an optional dependency that every test
    // supplied and every production call site omitted, so shipped fortresses
    // wrote unsigned checkpoints and distrusted signed ones. Rule 3 offers
    // "make it required" or "fail closed on absence"; this site takes the
    // stronger third form: the production pair is DERIVED from the
    // constructor's own required arguments (storage + master key), so no call
    // site can omit it. Explicit config remains the injection seam and wins
    // per field. Fail-closed-on-absence was rejected one level down instead
    // of here: a fortress legitimately has zero identities until bootstrap,
    // and refusing audit appends then would make audit availability depend on
    // identity existence; that case degrades to the honest `unsigned`
    // checkpoint record, never to a silently trusted fallback key.
    const fortressCheckpointIdentity = createFortressCheckpointIdentityBinding(
      storage,
      derivePurposeKey(masterKey, "identity-encryption")
    );
    this.checkpointSigner =
      config?.checkpointSigner ?? fortressCheckpointIdentity.checkpointSigner;
    this.checkpointPublicKeyResolver =
      config?.checkpointPublicKeyResolver ??
      fortressCheckpointIdentity.checkpointPublicKeyResolver;
    this.trustEmbeddedCheckpointPublicKeys =
      config?.trustEmbeddedCheckpointPublicKeys ?? false;
    this.integrityAnomalySubscribers = config?.integrityAnomalySubscribers ?? [];
    this.eagerReverifyIntervalMs = resolveEagerReverifyIntervalMs(
      config?.eagerReverifyIntervalMs
    );
    this.createOwner = config?.createOwner;
    this.createOwnerChown =
      config?.createOwnerChown ??
      ((handle, owner) => handle.chown(owner.uid, owner.gid));
    this.createOwnerChownDirChain =
      config?.createOwnerChownDirChain ?? chownCreatedDirChain;
    this.namespaceDirLstat = config?.namespaceDirLstat ?? ((path) => lstat(path));
    this.idlessStaleLockMs = resolveIdlessStaleLockMs(config?.idlessStaleLockMs);
    this.writeLockHoldDeadlineMs = resolveWriteLockHoldDeadlineMs(
      config?.writeLockHoldDeadlineMs
    );
    this.pruneEpisodeBudgetMs = Math.floor(this.writeLockHoldDeadlineMs / 3);
    this.selfHeldStaleLockMs = resolveSelfHeldStaleLockMs(
      config?.selfHeldStaleLockMs,
      this.writeLockHoldDeadlineMs
    );
    this.consultSplitBoundary = config?.consultSplitBoundary ?? true;
    this.splitBoundaryMacKey = deriveAuditStoreSplitBoundaryMacKey(masterKey);
    this.filesystemCapabilities = asFilesystemCapabilities(storage);
    if (this.filesystemCapabilities) {
      this.auditWriteLockPath = join(
        this.filesystemCapabilities.namespacePath(AUDIT_NAMESPACE),
        AUDIT_WRITE_LOCK_FILE
      );
      // One-time startup announcement of the audit-write coordination
      // mechanism. It must NEVER touch stdout: on an MCP stdio boot stdout
      // is the JSON-RPC channel, and console.info writes to stdout in Node
      // (this line was empirically the first stdout byte, ahead of the
      // initialize response).
      //
      // F4 (Exit V2 D1 operator finding, 2026-08-23): gated on
      // SANCTUARY_VERBOSE, not printed by default. Every `sanctuary exit`
      // verb constructs an AuditLog, so this internal implementation detail
      // (a lock file path an operator never needs) previously landed on the
      // terminal of every invocation - drill transcript, Erik's own read of
      // several steps: "greek". Diagnosing a stuck write still needs the
      // path; set SANCTUARY_VERBOSE=1 to see it.
      if (process.env.SANCTUARY_VERBOSE === "1") {
        // SAFETY: operator explicitly opted in (SANCTUARY_VERBOSE=1);
        // routed to STDERR via console.error, never stdout - see the
        // stdio-purity note above.
        console.error(
          `[audit-log] cross-process file locking enabled: ${this.auditWriteLockPath}`
        );
      }
    }
  }

  /**
   * Subscribe to audit-write-lock recovery events. The hook is intentionally
   * process-local and observability-only: callbacks run fire-and-forget, and any
   * thrown/rejected listener failure is swallowed so recovery cannot become a new
   * audit append failure mode.
   */
  onWriteLockRecovery(listener: AuditWriteLockRecoveryListener): void {
    this.writeLockRecoveryListeners.push(listener);
  }

  /** Process-local count of forced audit-write-lock recovery events. */
  getWriteLockRecoveryCount(): number {
    return this.writeLockRecoveryCount;
  }

  private recordWriteLockRecoveryEvent(event: AuditWriteLockRecoveryEvent): void {
    this.writeLockRecoveryCount++;
    for (const listener of this.writeLockRecoveryListeners) {
      try {
        const maybePromise = listener(event) as unknown;
        if (
          maybePromise &&
          typeof (maybePromise as { then?: unknown }).then === "function"
        ) {
          void Promise.resolve(maybePromise).catch(() => undefined);
        }
      } catch {
        // Listener hooks must never throw into the append path.
      }
    }
  }

  /**
   * Append a best-effort audit entry for low-risk telemetry.
   *
   * The on-disk persist is async and tracked via `pendingWrites`, but callers
   * are allowed to proceed without awaiting it. Use this only for read-path
   * observations, health/heartbeat events, low-resolution metrics, and other
   * telemetry where losing the entry must not change the trust decision.
   *
   * Failure contract (both boundaries fail loud, neither silently degrades):
   *   - awaited: the returned promise rejects with `AuditPersistenceError`
   *     at the call site;
   *   - un-awaited (`void`): the failure stays tracked in `pendingWrites`
   *     and is rethrown by `flush()` as `AuditLogPersistenceError`.
   * An un-awaited call never produces an unhandled rejection (the tracking
   * handler below consumes it).
   *
   * Critical state changes, approval decisions, identity/key operations,
   * policy changes, egress denials, and export/exit operations MUST use
   * `appendCritical()` instead.
   */
  append(
    layer: AuditEntry["layer"],
    operation: string,
    identityId: string,
    details?: Record<string, unknown>,
    result: "success" | "failure" = "success"
  ): Promise<void> {
    // Only the marker writer may append the outcome-marker operation, so no other path can make a call's rows visible.
    if (operation === CALL_OUTCOME_SUCCESS_OPERATION) throw new ReservedAuditOperationError();
    this.pendingVisibleEntries++;
    const writePromise = this.enqueueAppend({
      layer,
      operation,
      identity_id: identityId,
      result,
      details,
    }, { verifyDurability: false, critical: false });
    this.trackPendingWrite(writePromise);
    return writePromise;
  }

  /**
   * Append a critical audit entry and resolve only after the storage backend
   * has accepted and round-trip verified the exact encrypted bytes.
   *
   * Filesystem durability depends on the configured StorageBackend. The
   * current backend contract exposes `write()` but not a portable fsync hook,
   * so this method treats a completed write plus exact read-after-write
   * verification as the backend-equivalent durability barrier. Storage
   * failures, disk-full conditions, permission failures, and partial/torn
   * writes throw `AuditPersistenceError` with a classification. Like
   * `append()`, the returned promise is tracked until it settles: an awaited
   * caller gets the rejection at the call site, and a fire-and-forget caller's
   * failure is rethrown by `flush()`.
   */
  appendCritical(entry: AuditEntryInput): Promise<void> {
    // Only the marker writer may append the outcome-marker operation, so no other path can make a call's rows visible.
    if (entry.operation === CALL_OUTCOME_SUCCESS_OPERATION) throw new ReservedAuditOperationError();
    const writePromise = this.enqueueAppend(entry, {
      verifyDurability: true,
      critical: true,
    });
    this.trackPendingWrite(writePromise);
    return writePromise;
  }

  async runAllowingIntegrityFindings<T>(fn: () => Promise<T>): Promise<T> {
    return auditIntegrityContext.run({ allowIntegrityFindings: true }, fn);
  }

  async getIntegrityFindings(): Promise<AuditIntegrityFinding[]> {
    await this.appendQueue;
    await this.ensureLoaded({ allowIntegrityFindings: true });
    return [...this.integrityFindings];
  }

  private trackPendingWrite(writePromise: Promise<void>): void {
    this.pendingWrites.add(writePromise);
    void writePromise.then(
      () => this.pendingWrites.delete(writePromise),
      () => this.pendingWrites.delete(writePromise)
    );
  }

  /**
   * F2 Option A: the current chain tip (sequence 0 / `AUDIT_CHAIN_GENESIS`
   * for an empty chain). Used by `migrateFortressAuditStoreSplit` to compute
   * the split-boundary record's sealed tip, and by any other caller that
   * needs the verified head without appending. Loads (and integrity-checks,
   * in whatever `integrityMode` this instance was constructed with) first.
   */
  async getChainHead(): Promise<{ sequence: number; entry_hash: string }> {
    await this.appendQueue;
    await this.ensureLoaded({ allowIntegrityFindings: true });
    return { sequence: this.nextSequence - 1, entry_hash: this.lastEntryHash };
  }

  /**
   * BLOCKER-1 (adversarial re-gate round 3, 2026-07-14; hardened round 5,
   * 2026-07-15): crypto-re-verify the sealed legacy region's CONTENT using this
   * instance's own `storage` + `splitBoundaryMacKey` (no master key needed; the
   * walk reads envelope bytes and recomputes hashes). Memoized on a
   * CONTENT-authenticated sealed-region fingerprint (see
   * {@link sealedRegionFingerprint}): the fingerprint reads the same stored
   * envelope bytes the verifier reads and folds them into a SHA-256, so any
   * in-place edit or deletion of a sealed entry flips it and forces a full
   * re-walk. A cache hit skips only the more expensive decrypt-free chain
   * recompute + tip-MAC match, not the tamper check itself. Returns
   * `not_present` for a non-filesystem backend or a daemon instance
   * (`consultSplitBoundary: false`).
   *
   * Round-5 note: the prior fingerprint keyed on count + size/mtime metadata,
   * which the exact in-place sealed-tamper adversary can forge (a same-length
   * ciphertext-byte flip preserves size; `utimes`/`touch -r` restores mtime),
   * so a long-lived process served a STALE `verified` over a real sealed tamper.
   * Metadata is NOT a tamper-detection guarantee; only reading the bytes is.
   */
  async verifySealedRegion(): Promise<SealedRegionVerdict> {
    if (!this.consultSplitBoundary || !this.filesystemCapabilities) {
      return { status: "not_present" };
    }
    const statePath = dirname(
      this.filesystemCapabilities.namespacePath(AUDIT_NAMESPACE)
    );
    // A fingerprint read failure yields NULL, never a shared sentinel string: a
    // sentinel key could collide with itself across calls (throw -> cache under
    // sentinel -> later throw -> stale hit on a non-content key). Null always
    // misses the cache AND is never cached, so every failed-fingerprint call
    // does a fresh walk (round-5 gate hardening).
    let fingerprint: string | null;
    try {
      fingerprint = await this.sealedRegionFingerprint();
    } catch {
      fingerprint = null; // force a fresh walk; result not cacheable
    }
    if (
      this.cachedSealedVerdict &&
      this.cachedSealedVerdict.fingerprint === fingerprint
    ) {
      return this.cachedSealedVerdict.verdict;
    }
    const verdict = await verifySealedRegionAt({
      storage: this.storage,
      statePath,
      macKey: this.splitBoundaryMacKey,
    });
    // Only cache a stable/terminal verdict under a REAL content fingerprint; an
    // `unreadable` may be transient (a race with a chmod), and a null
    // fingerprint (fingerprint read failed) must never be a cache key (null
    // would match null on the next failed read and serve a stale verdict).
    if (verdict.status !== "unreadable" && fingerprint !== null) {
      this.cachedSealedVerdict = { fingerprint, verdict };
    }
    return verdict;
  }

  /** CONTENT-authenticated fingerprint of ONLY the sealed region (entries at or
   * below the boundary tip). Reads the SAME stored envelope bytes the verifier
   * ({@link verifySealedRegionAt}) reads and folds each entry's key + raw bytes
   * into a SHA-256, so any in-place byte edit or deletion of a sealed entry
   * changes the digest and forces a re-walk. It deliberately does NOT use file
   * size/mtime: both are attacker-forgeable (a same-length ciphertext-byte flip
   * preserves size; mtime can be restored via `utimes`), so metadata can never
   * be the trust basis for reusing a cached `verified`. Returns "no-boundary"
   * when there is no valid boundary (nothing sealed) so the memo key is stable
   * for the common case; "empty" when the boundary sealed an empty chain.
   * Propagates a read error (e.g. EACCES on an armed box) to the caller, which
   * forces a walk that reports `unreadable` (and is not cached). */
  private async sealedRegionFingerprint(): Promise<string> {
    const boundary = await this.loadSplitBoundary();
    if (boundary.status !== "valid") return "no-boundary";
    const tip = boundary.boundary.sealed_tip_sequence;
    if (tip <= 0) return "empty";
    const metas = await this.storage.list(AUDIT_NAMESPACE, "entry-");
    const sealed = metas.filter((m) => {
      const seq = parseEntryKeySequence(m.key);
      return seq !== null && seq <= tip;
    });
    sealed.sort((a, b) => compareAuditKeys(a.key, b.key));
    // Fold the actual stored bytes of every sealed entry into the digest. Any
    // in-place tamper flips a per-entry hash; a deletion drops a key from the
    // run (marked "<absent>" if it vanishes between list and read). A read
    // failure throws out of here so the caller falls through to a fresh walk.
    const parts: string[] = [`tip=${tip}`, `count=${sealed.length}`];
    for (const m of sealed) {
      const raw = await this.storage.read(AUDIT_NAMESPACE, m.key);
      parts.push(`${m.key}:${raw ? sha256Hex(raw) : "<absent>"}`);
    }
    return sha256Hex(parts.join("\n"));
  }

  /**
   * BLOCKER-1 (round 3): the SINGLE audit-chain verdict every clean-claiming
   * surface must consume instead of deriving "clean" from
   * `query().integrity_findings.length === 0` (which skips the sealed region
   * and lies over in-place sealed tamper). Folds the routine suffix findings
   * with the sealed-region crypto verdict. `verified` ONLY when routine findings
   * are empty AND sealed is verified/empty/not_present.
   */
  async getAuditChainVerdict(): Promise<AuditChainVerdict> {
    const routine = await this.getIntegrityFindings();
    const sealed = await this.verifySealedRegion();
    return foldAuditChainVerdict(routine.length, sealed);
  }

  /** Drain pending persists and checkpoint the tail. Reject failed writes or success markers;
   * short-lived callers must await this before exit. Re-entrant calls drain everything queued. */
  async flush(): Promise<void> {
    await this.drainPendingWrites();
    await this.writeCheckpointIfNeeded("graceful-shutdown");
  }

  /**
   * Wait for pending writes using the same persistence-error contract as flush(),
   * checkpointing only the first nonempty tail or a tail due by count or age.
   * Long-running consumers use this barrier; shutdown callers keep flush().
   */
  async flushDurable(): Promise<void> {
    await this.drainPendingWrites();
    // A reload's older shared view must not hide this writer's persisted tail from the age barrier.
    const tailLength = Math.max(this.nextSequence - 1, this.ownHighestPersistedSequence) - this.lastCheckpointSequence;
    // A hot-path flush is a durability barrier; tamper-evidence checkpoints are amortized per the checkpoint interval and bounded by tail age, never per append.
    if (tailLength > 0 && (
      // The first seal must match the keyed zero-checkpoint rule in cli/audit-chain-verify.ts:350.
      this.lastCheckpointSequence === 0 ||
      (this.checkpointInterval > 0 && tailLength >= this.checkpointInterval) ||
      (this.oldestUncheckpointedOwnEntryAt !== undefined &&
        this.monotonicNow() - this.oldestUncheckpointedOwnEntryAt >= AUDIT_TAIL_CHECKPOINT_MAX_AGE_MS)
    )) {
      await this.writeCheckpointIfNeeded("durable-flush-due");
    }
  }

  private async drainPendingWrites(): Promise<void> {
    const failures: unknown[] = [];
    while (this.pendingWrites.size > 0) {
      const results = await Promise.allSettled([...this.pendingWrites]);
      for (const result of results) {
        if (result.status === "rejected") failures.push(result.reason);
      }
    }
    // Every failed success marker is reported like a failed append, even when it settled before this drain began.
    const markers = this.unreportedMarkerFailures;
    this.unreportedMarkerFailures = undefined;
    if (markers !== undefined) failures.push(markers.first);
    if (failures.length > 0) {
      throw new AuditLogPersistenceError(failures, markers?.count ?? 0);
    }
    await this.appendQueue;
  }

  /**
   * Append one success marker for `callRef`, as an ordinary append on this
   * log's queue, so it lands after every row of its call already enqueued.
   * Must match writeCallOutcomeMarkers, its only caller.
   */
  [enqueueCallOutcomeMarker](callRef: string): void {
    this.pendingVisibleEntries++;
    const writePromise = this.enqueueAppend({
      layer: "l2",
      operation: CALL_OUTCOME_SUCCESS_OPERATION,
      identity_id: "system",
      result: "success",
      details: { call_ref: callRef, outcome: "success" },
    }, { verifyDurability: false, critical: false, outcomeMarker: true });
    // A marker that never lands leaves its call's rows hidden from agent readers; the operator view is unaffected,
    // and the next flush() rejects, so a failed marker is never a silent success.
    this.trackPendingWrite(writePromise.catch((error: unknown) => {
      // A failure held unreported must not hide a later one, so each failure counts, saturating at the named maximum.
      if (this.unreportedMarkerFailures === undefined) this.unreportedMarkerFailures = { first: error, count: 1 };
      else this.unreportedMarkerFailures.count = Math.min(this.unreportedMarkerFailures.count + 1, MARKER_FAILURE_COUNT_MAX);
      // SAFETY: stderr names only the failed marker operation, without entry content or audit-backed logging.
      console.error(`[audit-log] ${CALL_OUTCOME_SUCCESS_OPERATION} append failed`);
    }));
  }

  private enqueueAppend(
    entry: AuditEntryInput,
    options: { verifyDurability: boolean; critical: boolean; outcomeMarker?: true }
  ): Promise<void> {
    // The call reference is taken when the caller appends, never when the queue drains, so a row belongs to the call
    // that wrote it, including a row that settles after the call returned.
    let callRef: string | undefined;
    if (options.outcomeMarker !== true) {
      const scope = callScopeContext.getStore();
      if (scope) {
        callRef = scope.call_ref;
        if (scope.state === "scope_OPEN") {
          scope.stamped.set(this, (scope.stamped.get(this) ?? 0) + 1);
          if (auditIntegrityContext.getStore()?.allowIntegrityFindings === true) scope.admittedOverFindings.add(this);
        }
      }
    }
    const task = this.appendQueue
      .catch(() => {
        // Keep later appends from inheriting a prior append failure.
      })
      .then(() => this.persistChainedEntry(entry, options, callRef));
    this.appendQueue = task.then(
      () => undefined,
      () => undefined
    );
    return task;
  }

  private async refreshSigningHighWaterUnderLock(signal: AuditWriteLockAbortSignal, keys: readonly string[]): Promise<void> {
    if (this.signingDetectionMode !== "non-fortress") {
      const head = await this.readSigningHead();
      this.assertAuditWriteLockActive(signal);
      if (head.status === "valid" && head.data.highest_signed_checkpoint_sequence > 0) {
        this.highestCommittedSignedCheckpointSequence = Math.max(this.highestCommittedSignedCheckpointSequence, head.data.highest_signed_checkpoint_sequence);
      }
    }
    const anchor = await this.loadHeadAnchor([]);
    this.assertAuditWriteLockActive(signal);
    if (anchor.status !== "valid") return;
    const parseHw = (raw: Uint8Array | null, minSeq: number, reqSeq?: number, reqHash?: string): number => {
      if (!raw) return 0;
      let p: unknown;
      try { p = JSON.parse(bytesToString(raw)); } catch { return 0; }
      if (!isPersistedAuditEnvelopeV2(p) || p.sequence <= minSeq || (reqSeq !== undefined && p.sequence !== reqSeq)) return 0;
      const h = computeAuditEntryHash({ sequence: p.sequence, prev_hash: p.prev_hash, timestamp: p.timestamp, encrypted_payload_bytes: p.encrypted_payload_bytes, schema_version: p.schema_version, ...(p.signed_checkpoint_high_water !== undefined ? { signed_checkpoint_high_water: p.signed_checkpoint_high_water } : {}) });
      return h === p.entry_hash && (reqHash === undefined || h === reqHash) ? (p.signed_checkpoint_high_water ?? 0) : 0;
    };
    if (anchor.highest_sequence > this.highestCommittedSignedCheckpointSequence) {
      const k = keys.find((key) => parseEntryKeySequence(key) === anchor.highest_sequence);
      const raw = k !== undefined ? await this.storage.read(AUDIT_NAMESPACE, k) : null;
      this.assertAuditWriteLockActive(signal);
      const authenticatedTailHighWater = parseHw(raw, 0, anchor.highest_sequence, anchor.head_hash);
      this.highestCommittedSignedCheckpointSequence = Math.max(this.highestCommittedSignedCheckpointSequence, authenticatedTailHighWater);
    }
    const tipKey = keys.at(-1), tipSeq = tipKey !== undefined ? parseEntryKeySequence(tipKey) : null;
    if (tipSeq !== null && tipSeq > anchor.highest_sequence) {
      const tipRaw = await this.storage.read(AUDIT_NAMESPACE, tipKey!);
      this.assertAuditWriteLockActive(signal);
      const uHw = parseHw(tipRaw, anchor.highest_sequence);
      if (uHw > this.highestCommittedSignedCheckpointSequence) {
        const cpRaw = await this.storage.read(AUDIT_CHECKPOINT_NAMESPACE, `audit-checkpoint-${String(uHw).padStart(20, "0")}`);
        this.assertAuditWriteLockActive(signal);
        let cp: unknown;
        try { cp = cpRaw ? JSON.parse(bytesToString(cpRaw)) : null; } catch { cp = null; }
        const ok = isAuditCheckpointRecord(cp) && !cp.unsigned && cp.checkpoint_sequence === uHw && (await this.verifyCheckpointRecordSignature(cp, [], undefined, false));
        this.assertAuditWriteLockActive(signal);
        if (ok) this.highestCommittedSignedCheckpointSequence = Math.max(this.highestCommittedSignedCheckpointSequence, uHw);
        else if (this.integrityMode === "strict") throw new AuditIntegrityError([{ kind: "checkpoint_signing_downgrade", variant: "high-water-tail-deleted", sequence: uHw, expected: uHw, actual: this.highestCommittedSignedCheckpointSequence, message: `unanchored audit tail claims signed_checkpoint_high_water ${uHw}` }]);
      }
    }
  }

  private async persistChainedEntry(
    entry: AuditEntryInput,
    options: { verifyDurability: boolean; critical: boolean },
    callRef: string | undefined
  ): Promise<void> {
    try {
      const normalized = this.normalizeEntry(entry, callRef);
      await this.reverifyCachedIntegrityFindingsBeforeAppend();
      // C9 (availability, register): resolve the mandatory first-load
      // read-consistency pass BEFORE requesting the cross-process write lock,
      // not inside it. `ensureLoaded()` is a no-op once `this.loaded` is true
      // (every append after this process's first), so this call is where the
      // multi-pass decrypt+retry cost — up to 2x a full chain verify, see
      // `loadPersistedEntriesWithReadConsistency` — actually lands: on the
      // FIRST append only, and now with no write lock held while it runs,
      // exactly mirroring how `reverifyCachedIntegrityFindingsBeforeAppend`
      // above already takes its own fresh look lock-free. If it throws
      // (strict mode, a store that never settled), the append never requests
      // the lock at all, so a torn read on this process's first load can no
      // longer hold other appenders in lock-contention for the retry's
      // duration. The retry loop itself — deadline, store-stability
      // discrimination — is UNCHANGED; only WHEN it runs relative to lock
      // acquisition has moved. See the (retired) KNOWN LATENCY EXPOSURE note
      // in `loadPersistedEntriesWithReadConsistency`. Not re-called inside
      // the lock below: appends are strictly serialized per-process through
      // `enqueueAppend`'s `appendQueue` chain (this is the only call site of
      // `persistChainedEntry`), so by the time the lock callback below runs,
      // `this.loaded` is already true (this call either set it or threw
      // before the lock was ever requested) and a repeat call would be a
      // guaranteed no-op purchased with real microtask-tick cost, not free
      // defense in depth.
      await this.ensureLoaded();
      const serialized = stringToBytes(JSON.stringify(normalized));
      const encrypted = encrypt(serialized, this.encryptionKey);
      const encryptedBytes = stringToBytes(JSON.stringify(encrypted));
      const encryptedPayloadBytes = toBase64url(encryptedBytes);
      let appendKeys: string[] = [];
      await this.withAuditWriteLock(async (signal) => {
        this.assertAuditWriteLockActive(signal);
        // Incremental re-check of only the unstable tail (O(1) backward walk;
        // see the Mini1-drill note on `readLatestPersistedChainState`), not a
        // full re-verify. This is what protects correctness against a write
        // that lands in the gap between the outside-lock `ensureLoaded()`
        // above and this process actually acquiring the lock: it refreshes
        // `nextSequence` / `lastEntryHash` to the true on-disk tip before they
        // are used below, so a concurrent legitimate append is never lost or
        // double-chained. It does not re-run the full decrypt+hash-chain
        // verify, and does not need to: every append after the first already
        // relies on this same freshen step today, never a per-append full
        // reload, so this is the existing steady-state guarantee, not a
        // weaker one.
        const position = await this.freshenChainStateFromDisk(signal);
        appendKeys = position.keys;
        this.assertAuditWriteLockActive(signal);
        const observed = appendKeys.filter((key) => this.aboveSealedFloor(key, this.cachedSealedTip));
        if (this.retentionSignature(observed) !== this.retainedSignatureExpected) {
          this.bytesProvenance = "unknown";
        }
        // Never re-read nextSequence / lastEntryHash here: a reload that finished since discovery can have moved them back.
        const { sequence, prevHash } = position;
        await this.refreshSigningHighWaterUnderLock(signal, appendKeys);
        const entryHighWater = this.highestCommittedSignedCheckpointSequence;
        // Hash-chain invariant: the entry hash covers the previous hash and the
        // encrypted payload bytes, so changing either content or position in the
        // append-only chain changes the digest checked on every reload.
        const entryHash = computeAuditEntryHash({
          sequence,
          prev_hash: prevHash,
          timestamp: normalized.timestamp,
          encrypted_payload_bytes: encryptedPayloadBytes,
          schema_version: AUDIT_CHAIN_SCHEMA_VERSION,
          ...(entryHighWater > 0 ? { signed_checkpoint_high_water: entryHighWater } : {}),
        });
        const envelope: PersistedAuditEnvelopeV2 = {
          schema_version: AUDIT_CHAIN_SCHEMA_VERSION,
          sequence,
          prev_hash: prevHash,
          entry_hash: entryHash,
          timestamp: normalized.timestamp,
          encrypted_payload_bytes: encryptedPayloadBytes,
          ...(entryHighWater > 0 ? { signed_checkpoint_high_water: entryHighWater } : {}),
        };
        const key = `${AUDIT_ENTRY_KEY_PREFIX}${String(sequence).padStart(20, "0")}-${Date.now()}-${this.counter++}-${this.instanceKeyNonce}`;
        const persistedBytes = stringToBytes(JSON.stringify(envelope));
        try {
          this.assertAuditWriteLockActive(signal);
          await this.writeAuditEntryBytes(key, persistedBytes);
          // An own write makes the metadata hint unknown, including failed-anchor
          // paths. sentinelDetectsDrift returns false on null; detection is the
          // byte pass on the first eager read after its interval, the 30 s
          // backstop, and unconditional load, which re-establishes the hint.
          this.expectedStoreFingerprint = null;
          this.retentionGeneration++;
          this.assertAuditWriteLockActive(signal);
          // Must match freshenChainStateFromDisk and loadPersistedEntries: record actual V2 evidence while active, before anchor failure.
          this.knownV2HighWater = Math.max(this.knownV2HighWater, sequence);
          // Publish the exact durable delta under the lock before any later
          // anchor or rotation failure; a failed continuation cannot lose it.
          this.retainedBytesEstimate += persistedBytes.length;
          this.retainedCountExpected++;
          // An own entry need not sort after a foreign non-entry key; keep the
          // actual extrema so an unchanged population does not force a recount.
          const empty = this.retainedSignatureExpected === "0";
          const lowest = empty || compareAuditKeys(key, this.retainedLowestKey) < 0
            ? key : this.retainedLowestKey;
          const highest = empty || compareAuditKeys(key, this.retainedHighestKey) > 0
            ? key : this.retainedHighestKey;
          this.retainedLowestKey = lowest;
          this.retainedHighestKey = highest;
          this.retainedSignatureExpected = `${this.retainedCountExpected}:${lowest}:${highest}`;
          appendKeys.push(key);

          if (options.verifyDurability) {
            this.assertAuditWriteLockActive(signal);
            await this.verifyPersistedBytes(key, persistedBytes);
            this.assertAuditWriteLockActive(signal);
          }
          this.assertAuditWriteLockActive(signal);
          // ORDERING INVARIANT (must match the anchor-before-listing read order
          // in `loadPersistedEntries`): the entry file is durably on disk BEFORE
          // the anchor claims its sequence, so a floor of N is only ever
          // published after entry N was written. A reader that samples the
          // anchor AFTER listing the entries loses that ordering (an append can
          // land in between) and reports a live append as tail truncation.
          // The converse is deliberately NOT claimed: a floor of N does not
          // prove entry N still exists at read time, and an N that has since
          // been deleted is precisely the truncation `verifyHeadAnchor` catches.
          await this.writeHeadAnchor(sequence, entryHash);
          this.assertAuditWriteLockActive(signal);
          // F2 Finding 1: the FIRST time this operator instance persists a
          // post-split SUFFIX entry (above the sealed tip) under boundary
          // consultation, record the operator-provenance "suffix established"
          // marker. Thereafter an unreadable/erased head anchor with the suffix
          // gone is proven tamper (fail closed), not a benign just-migrated box.
          // Best-effort + off the durability-critical path: a failure to stamp
          // it must never brick an append (worst case the next append retries);
          // the marker only tightens Finding 1's full-suffix-erasure case, which
          // the `sequence > tip` gate already covers for surviving suffixes.
          if (
            this.consultSplitBoundary &&
            !this.postSplitSuffixMarkerEnsured &&
            sequence > this.cachedSealedTip &&
            this.cachedSealedTip > 0
          ) {
            try {
              this.assertAuditWriteLockActive(signal);
              await this.storage.write(
                AUDIT_META_NAMESPACE,
                AUDIT_POST_SPLIT_SUFFIX_ESTABLISHED_KEY,
                stringToBytes("1")
              );
              this.assertAuditWriteLockActive(signal);
              this.postSplitSuffixMarkerEnsured = true;
            } catch {
              // Non-fatal; retried on the next suffix append.
            }
          }
          // In-memory append publication runs only while that append's write lease is still active.
          this.assertAuditWriteLockActive(signal);
        } catch (err) {
          // A timed-out durable write may finish after its lease: no stale
          // continuation can establish accounting for a later lock holder.
          if (signal?.aborted) this.bytesProvenance = "unknown";
          throw toAuditPersistenceError(err);
        }

        this.entries.push(normalized);
        this.chainEntries.push({ sequence, entry_hash: entryHash });
        this.nextSequence = sequence + 1;
        // Must match the ownHighestPersistedSequence field contract: only a persisted append under this lock advances it.
        this.ownHighestPersistedSequence = Math.max(this.ownHighestPersistedSequence, sequence);
        this.lastEntryHash = entryHash;
        this.hashesSinceCheckpoint.push(entryHash);
        this.oldestUncheckpointedOwnEntryAt ??= this.monotonicNow();
        // Bound the in-memory recent-entry window. Without this the arrays grow
        // one element per append forever (the long-running-daemon OOM); disk
        // rotation never touched them. Trimming here keeps the heap flat while
        // the persisted log (and every full re-read) stays complete.
        this.trimInMemoryRetention();
        if (options.critical) {
          this.criticalAppendsSinceCheckpoint++;
        }

        if (
          options.critical &&
          this.checkpointInterval > 0 &&
          this.criticalAppendsSinceCheckpoint >= this.checkpointInterval
        ) {
          // Reuse this lock's complete snapshot; a second lock would require
          // another discovery listing to include intervening writers.
          await this.writeCheckpointIfNeeded("critical-interval", { keys: appendKeys, signal });
        }
      });

      // A foreign entry landing after lock release is reflected at most one own
      // append late: the next append's names-only listing observes it.
      await this.maybeRotate(appendKeys).catch(() => {
        // Rotation remains non-fatal, but uncertain bytes force the next recount.
        this.bytesProvenance = "unknown";
      });
    } finally {
      if (!options.critical && this.pendingVisibleEntries > 0) {
        this.pendingVisibleEntries--;
      }
    }
  }

  /**
   * Cap the decrypted recent-entry window held in memory.
   *
   * `this.entries` is `[legacy..., chained...]`; the chained suffix aligns 1:1
   * with `this.chainEntries`. We trim the OLDEST entries from the front of both
   * arrays in lockstep so the alignment invariant
   * (`entries.length - chainEntries.length` === surviving legacy count) is
   * preserved: dropping `n` from the front of `entries` while dropping the same
   * count of the oldest aligned `chainEntries` removes legacy entries first (no
   * chained counterpart) and only then chained entries (each with its
   * `chainEntries` twin). `this.hashesSinceCheckpoint` is bounded the same way.
   *
   * SAFETY: this only drops the in-memory cache of OLD entries. The persisted
   * log is untouched, the verified chain HEAD is tracked by `nextSequence` /
   * `lastEntryHash` (not the array tail), checkpoint roots are computed from
   * disk (`collectPersistedEntryHashes`), and `verifiedChainView()` / `query()`
   * re-read the full chain from disk before serving. So trimming the in-memory
   * window changes no on-the-wire, on-disk, or verification behavior; it only
   * stops the heap from growing without bound on a long-running daemon.
   */
  private trimInMemoryRetention(): void {
    trimInMemoryRetentionWindow(
      this.maxInMemoryEntries,
      this.entries,
      this.chainEntries,
      this.legacyEntryKeys,
      this.hashesSinceCheckpoint,
    );
  }

  private normalizeEntry(entry: AuditEntryInput, callRef: string | undefined): AuditEntry {
    return normalizeAuditEntry(entry, callRef);
  }

  private async verifyPersistedBytes(key: string, expected: Uint8Array): Promise<void> {
    await verifyPersistedAuditBytes(this.storage, key, expected);
  }

  private rotationDeleteCount(metas: readonly { size_bytes: number }[]): number {
    return computeRotationDeleteCount(
      metas,
      this.maxEntries,
      this.maxTotalSizeBytes,
      this.rotationHysteresis,
    );
  }

  private aboveSealedFloor(key: string, sealedTipSequence: number): boolean {
    return isAboveSealedFloor(key, sealedTipSequence);
  }

  private retentionSignature(keys: readonly string[]): string {
    return computeRetentionSignature(keys);
  }

  /** Publish only an authoritative sized observation of the surviving population. */
  private seedRetention(metas: readonly { key: string; size_bytes: number }[]): void {
    this.retainedBytesEstimate = metas.reduce((sum, meta) => sum + meta.size_bytes, 0);
    this.retainedCountExpected = metas.length;
    this.retainedLowestKey = metas[0]?.key ?? "";
    this.retainedHighestKey = metas.at(-1)?.key ?? "";
    this.retainedSignatureExpected = this.retentionSignature(metas.map((meta) => meta.key));
    this.bytesProvenance = "seeded";
  }

  /**
   * Prune oldest audit entries when storage exceeds configured limits.
   * Entries are sorted by key (timestamp-based) so oldest are pruned first.
   */
  private async maybeRotate(appendKeys: readonly string[]): Promise<void> {
    if (this.rotationInFlight) return;
    this.rotationInFlight = true;
    let recountPending = false;
    try {
      // F2 Option A: a valid split boundary is an UNPRUNABLE floor. Rotation
      // sorts oldest-first and deletes from the bottom, so without this an
      // over-cap chain would eventually select sealed (possibly root-owned,
      // possibly unreadable) legacy entries as prune candidates, silently
      // destroying exactly the history the boundary promises to preserve
      // ("nothing before the boundary is deleted, repaired, or rewritten";
      // see the module doc comment). `storage.delete()` on most POSIX
      // filesystems only needs write permission on the DIRECTORY, not the
      // target file, so an unreadable sealed entry would otherwise still be
      // deletable: this filter is the actual enforcement of that promise,
      // not just a permission accident to route around.
      const splitBoundary = await this.loadSplitBoundary();
      const sealedTipSequence =
        splitBoundary.status === "valid" ? splitBoundary.boundary.sealed_tip_sequence : 0;
      // L-1 (adversarial gate 2026-07-14): when a valid boundary seals a region,
      // a pre-V2 (null-sequence) `entry` key CANNOT be proven to sit above the
      // sealed tip, and it may well belong to the sealed legacy region (a
      // fortress old enough to hold pre-V2 entries that later armed a root
      // daemon). Treat null-sequence keys as AT/BELOW the floor (protected,
      // unprunable) whenever a boundary is in force, matching the "nothing
      // before the boundary is deleted" promise. When there is no boundary
      // (sealedTipSequence === 0), preserve the pre-F2 behavior exactly: legacy
      // keys are prunable oldest-first as they always were.
      // Must match the load seed's aboveSealedFloor filter in loadPersistedEntries.
      const abovesSealedFloor = (meta: { key: string }): boolean =>
        this.aboveSealedFloor(meta.key, sealedTipSequence);
      const aboveFloorKeys = appendKeys.filter((key) => this.aboveSealedFloor(key, sealedTipSequence));
      const disagrees = this.retentionSignature(aboveFloorKeys) !== this.retainedSignatureExpected;
      // A same-key byte rewrite is out-of-band tamper, never a writer operation:
      // names cannot see it; detecting it belongs to the byte pass, not rotation.
      if (this.unconfirmedPruneCutKey === null && !disagrees && this.bytesProvenance === "seeded" &&
          aboveFloorKeys.length <= this.maxEntries &&
          this.retainedBytesEstimate <= this.maxTotalSizeBytes) return;

      // F3: serialize the anchor write + prune under the SAME cross-process lock
      // the append path uses. Without this, two AuditLog instances rotating the
      // same namespace race their cut points: a late finisher could write a
      // stale (lower) base_sequence after another process already pruned farther,
      // leaving a MAC-valid anchor pointing at a non-surviving entry — strict
      // readers would then throw on a legitimate concurrent rotation. The lock is
      // a no-op for non-filesystem backends. maybeRotate is called from
      // persistChainedEntry AFTER its own lock has been released, so this
      // re-acquisition cannot deadlock; interval checkpoints use the append lock.
      await this.withAuditWriteLock(async (signal) => {
        const episodeStarted = performance.now();
        // Re-list INSIDE the lock: another rotator may have pruned since the
        // pre-check, so recompute the cut against the authoritative state.
        this.assertAuditWriteLockActive(signal);
        // Unknown provenance and foreign activity share this one authoritative
        // in-lock recount with pruning; no second sized pre-check is needed.
        this.retentionGeneration++;
        this.bytesProvenance = "unknown";
        // Hold the raw sized array, assert the lease, check raw-empty against
        // the append hold's raw snapshot, then filter by the floor. Cooperating
        // pruning keeps one survivor; a boundary transition empties only the
        // filtered population. An empty recount reflects a missing directory,
        // a successful enumeration with no matching entries, or every listed
        // candidate vanishing during metadata reads; one vanished candidate
        // no longer discards the survivors.
        recountPending = true;
        const rawMetas = await this.storage.list(AUDIT_NAMESPACE);
        this.assertAuditWriteLockActive(signal);
        if (rawMetas.length === 0 && appendKeys.some((key) => key.startsWith("entry-"))) {
          throw new Error("audit recount returned an inconsistent empty listing");
        }
        recountPending = false;
        const metas = rawMetas.filter(abovesSealedFloor);
        if (this.recountFaultLatched) {
          // SAFETY: stderr reports recount recovery without entry content or audit-backed logging.
          console.error(`${AUDIT_RECOUNT_DIAGNOSTIC_PREFIX} recovered`);
          this.recountFaultLatched = false;
        }
        metas.sort((a, b) => compareAuditKeys(a.key, b.key));
        // The raise applies only when the entry named by the authenticated anchor
        // is present; the scalar also covers this instance's issued but unconfirmed
        // anchor. Invalid or absent anchors cannot raise the cut.
        const rotationAnchor = await this.loadRotationAnchor([]);
        this.assertAuditWriteLockActive(signal);
        const anchorIndex = rotationAnchor.status === "valid"
          ? metas.findIndex((meta) => {
            const sequence = parseEntryKeySequence(meta.key);
            return sequence !== null && sequence === rotationAnchor.base_sequence;
          }) : -1;
        // Always keep at least one entry as the surviving anchor base — even
        // under degenerate caps (maxEntries: 0, or maxTotalSizeBytes smaller than
        // a single entry, where rotationDeleteCount would otherwise return
        // metas.length). Capping rather than aborting lets rotation still make
        // progress (prune as much as possible) instead of growing without bound.
        const cutIndex = this.unconfirmedPruneCutKey === null ? -1
          : metas.findIndex((meta) => meta.key === this.unconfirmedPruneCutKey);
        // The authoritative hold confirms completion when the recorded base is
        // first, or when a foreign prune has moved past it; no lower survivor remains.
        if (cutIndex <= 0) this.unconfirmedPruneCutKey = null;
        const toDelete = Math.min(
          Math.max(this.rotationDeleteCount(metas), cutIndex > 0 ? cutIndex : 0, anchorIndex > 0 ? anchorIndex : 0),
          metas.length - 1
        );
        if (toDelete <= 0) this.seedRetention(metas);
        if (toDelete <= 0) return;

        let deletedCount = 0;
        // The anchor always names the lowest survivor after the next delete:
        // interruption leaves at most one entry below the cut, as at the base.
        // Never batch deletes behind one anchor.
        for (let k = 0; k < toDelete; k++) {
          this.assertAuditWriteLockActive(signal);
          if (k > 0 && performance.now() - episodeStarted >= this.pruneEpisodeBudgetMs) break;
          const newBaseRaw = await this.storage.read(AUDIT_NAMESPACE, metas[k + 1]!.key);
          if (!newBaseRaw) return;
          const parsed = JSON.parse(bytesToString(newBaseRaw));
          if (isPersistedAuditEnvelopeV2(parsed)) {
            // Check before publication: an expired hold cannot move the cut
            // past a survivor when its delete will never be issued.
            this.assertAuditWriteLockActive(signal);
            // Record before issuing I/O: an abandoned anchor write can still land.
            this.unconfirmedPruneCutKey = metas[k + 1]!.key;
            await this.writeRotationAnchor(parsed.sequence, parsed.prev_hash);
          }
          // Legacy/non-v2 cuts retain the base's no-chained-anchor rule.
          this.assertAuditWriteLockActive(signal);
          const deleted = await this.storage.delete(AUDIT_NAMESPACE, metas[k]!.key);
          this.assertAuditWriteLockActive(signal);
          // A refused delete leaves the surviving population uncertain.
          if (!deleted) return;
          this.unconfirmedPruneCutKey = null;
          deletedCount++;
        }
        // Budget exits happen between steps and seed only confirmed survivors.
        this.seedRetention(metas.slice(deletedCount));
      });
    } catch (err) {
      this.bytesProvenance = "unknown";
      // The rejecting hold owns this diagnostic, including a listing that never
      // settles; an abandoned callback must not re-latch after a successor recovers.
      // A recount failure has no integrity meaning. Raw stderr only: never an
      // audit-backed logger, signing incident, finding, subscriber or storage write.
      if (recountPending && !this.recountFaultLatched) {
        this.recountFaultLatched = true;
        // SAFETY: stderr reports recount failure without entry content or audit-backed logging.
        console.error(`${AUDIT_RECOUNT_DIAGNOSTIC_PREFIX} failed`);
      }
      throw err;
    } finally {
      this.rotationInFlight = false;
    }
  }

  /**
   * F3: persist the single MAC-authenticated rotation anchor, overwriting any
   * prior one as the cut moves forward. The MAC is keyed from the master key
   * (always available) — NOT the optional Ed25519 checkpoint signer — so the
   * cut is always authenticated.
   *
   * Uses the durable (fsync) write barrier on filesystem backends, mirroring
   * audit-entry persistence. The caller (maybeRotate) prunes entries immediately
   * after this resolves; without the fsync, a power loss after the deletes reach
   * disk but before the anchor flushes would leave a post-F3 rotation with no
   * authenticated cut, reloading through the anchor-absent TOFU path.
   */
  private async writeRotationAnchor(
    baseSequence: number,
    basePrevHash: string
  ): Promise<void> {
    const data = { base_sequence: baseSequence, base_prev_hash: basePrevHash };
    const envelope = {
      [AUDIT_ROTATION_ANCHOR_MARKER]: true,
      data,
      mac: toBase64url(this.rotationAnchorMacBytes(data)),
    };
    const bytes = stringToBytes(JSON.stringify(envelope));
    if (this.filesystemCapabilities) {
      await this.filesystemCapabilities.writeDurable(
        AUDIT_CHECKPOINT_NAMESPACE,
        AUDIT_ROTATION_ANCHOR_KEY,
        bytes
      );
      return;
    }
    await this.storage.write(
      AUDIT_CHECKPOINT_NAMESPACE,
      AUDIT_ROTATION_ANCHOR_KEY,
      bytes
    );
  }

  private rotationAnchorMacBytes(data: {
    base_sequence: number;
    base_prev_hash: string;
  }): Uint8Array {
    return computeRotationAnchorMac(this.rotationAnchorMacKey, data);
  }

  /**
   * F2 Option A: resolve this instance's own `_audit`-directory-adjacent
   * split-boundary path and load + MAC-verify the record there. Returns
   * `absent` (a pure no-op default, see the module doc comment) when
   * `consultSplitBoundary` is false, when there is no filesystem capability
   * (non-filesystem backend, mirroring the rotation anchor's own gating), or
   * when the record does not exist / cannot be read at this privilege.
   */
  private async loadSplitBoundary(): Promise<AuditStoreSplitBoundaryLoadResult> {
    if (!this.consultSplitBoundary || !this.filesystemCapabilities) {
      return { status: "absent" };
    }
    const auditDir = this.filesystemCapabilities.namespacePath(AUDIT_NAMESPACE);
    return readAuditStoreSplitBoundary(dirname(auditDir), this.splitBoundaryMacKey);
  }

  /**
   * F2 Option A + BLOCKER-2 (adversarial gate 2026-07-14): probe whether the
   * split migration has EVER run on this fortress, independent of the boundary
   * record itself. The daemon's own `_audit-daemon` namespace (its genesis
   * marker entry) is the durable proof the migration committed; its siblings
   * (`_audit-daemon_checkpoints`/`_audit-daemon_meta`) are secondary markers.
   * If any of them holds an entry, a MISSING boundary is a DELETION of the
   * boundary, not a never-migrated fortress, and must fail closed rather than
   * silently fall back to a full walk that a truncated-suffix attacker could
   * ride via rotation-anchor TOFU. Metadata-only (`list`), never decrypts, so
   * it is safe cross-uid.
   */
  private async daemonMigrationMarkerExists(): Promise<boolean> {
    // BLOCKER-R2 + HIGH-1 (round 3): the durable `_meta` established marker is
    // checked FIRST because it is NOT co-deletable with the daemon namespace
    // set. Both `present` (authentic) AND `invalid_or_unreadable` (corrupted /
    // unreadable record) count as migration evidence and fail closed; the
    // round-2 code only checked `=== "present"`, which let an attacker CORRUPT
    // the marker to collapse it to "absent" and re-open the TOFU fail-open.
    // Only a genuinely-`absent` marker (no record at all) is not evidence.
    if (
      (await readAuditStoreSplitEstablishedMarker(
        this.storage,
        this.splitBoundaryMacKey
      )) !== "absent"
    ) {
      return true;
    }
    for (const ns of AUDIT_DAEMON_MIGRATION_MARKER_NAMESPACES) {
      try {
        if ((await this.storage.list(ns)).length > 0) return true;
      } catch {
        // A listing error is itself suspicious (a marker dir we cannot
        // enumerate). Treat it as "marker may exist" so an absent boundary
        // fails closed rather than fails open.
        return true;
      }
    }
    return false;
  }

  /**
   * F2 Option A + BLOCKER-1/BLOCKER-2 (adversarial gate 2026-07-14): resolve
   * the split boundary for a LOAD, deriving integrity findings and the TOFU
   * suppression flag. This is the single chokepoint that decides how the load
   * treats the boundary:
   *
   *   - `valid`  : filter the sealed region (effectiveSealedTip = the MAC'd
   *     tip); no boundary-level finding; TOFU not suppressed (a later rotation
   *     of the POST-split chain is still a legitimate F3 cut). The sealed
   *     region's completeness is checked separately by
   *     {@link checkSealedPrefixCompleteness}.
   *   - `invalid`: a PRESENT boundary that fails MAC authentication. Surface a
   *     `split_boundary_invalid` finding (fail closed) and DO NOT filter
   *     (effectiveSealedTip = 0 → full walk, which re-throws F2 on an armed box
   *     = fail closed). Suppress TOFU so a boundary-loss + prefix-deletion
   *     cannot be laundered into an authenticated rotation cut.
   *   - `absent` + a durable migration marker exists: the boundary was DELETED
   *     after a real migration. Surface `split_boundary_missing`, do not filter,
   *     suppress TOFU. Same fail-closed posture as `invalid`.
   *   - `absent` + no marker: genuinely never migrated (the overwhelming
   *     majority). No finding, no filter, TOFU allowed exactly as pre-F2.
   */
  private async resolveSplitBoundaryForLoad(
    findings: AuditIntegrityFinding[]
  ): Promise<{
    boundary: AuditStoreSplitBoundaryLoadResult;
    effectiveSealedTip: number;
    suppressTofu: boolean;
  }> {
    // When boundary consultation is disabled (the DAEMON chain's own AuditLog,
    // constructed with `consultSplitBoundary: false`, i.e. it IS the daemon
    // store, not the operator store), do NOTHING: no boundary read, no marker probe
    // (its remap adapter does not even expose the marker namespaces), no
    // finding. Same for a non-filesystem backend. This mirrors
    // `loadSplitBoundary`'s own early return.
    if (!this.consultSplitBoundary || !this.filesystemCapabilities) {
      return { boundary: { status: "absent" }, effectiveSealedTip: 0, suppressTofu: false };
    }
    const boundary = await this.loadSplitBoundary();
    if (boundary.status === "valid") {
      return {
        boundary,
        effectiveSealedTip: boundary.boundary.sealed_tip_sequence,
        suppressTofu: false,
      };
    }
    if (boundary.status === "invalid") {
      findings.push({
        kind: "split_boundary_invalid",
        message:
          "audit store split-boundary record is present but failed authentication " +
          "(tampered, forged, or wrong key); refusing to trust the sealed tip and " +
          "not treating the surviving suffix as an authenticated rotation cut",
      });
      return { boundary, effectiveSealedTip: 0, suppressTofu: true };
    }
    // absent
    if (await this.daemonMigrationMarkerExists()) {
      findings.push({
        kind: "split_boundary_missing",
        message:
          "a daemon audit store exists (the writer-split migration ran) but the " +
          "split-boundary record is absent; it was deleted after migration, so the " +
          "sealed tip cannot be trusted and the surviving suffix is not an " +
          "authenticated rotation cut",
      });
      return { boundary, effectiveSealedTip: 0, suppressTofu: true };
    }
    return { boundary, effectiveSealedTip: 0, suppressTofu: false };
  }

  /**
   * F2 Option A + BLOCKER-1 (adversarial gate 2026-07-14): with a VALID
   * boundary, verify from the directory LISTING (no decrypt, so it works even
   * when the sealed entries are root-owned and unreadable at operator
   * privilege) that the sealed region's V2 `entry-*` files form a gap-free run
   * ending EXACTLY at `sealed_tip_sequence`. This catches deletion or
   * disappearance of a sealed entry (the evidence-suppression vector the gate
   * flagged: an attacker with directory write permission unlinking sealed
   * files), which the content-level chain walk cannot see because it never
   * reads those files.
   *
   * BLOCKER-R1 (adversarial re-gate 2026-07-14): the run must ALSO start
   * exactly at the MAC'd `sealed_base_sequence`, so deletion of the LOWEST
   * sealed entry (which the first fix round left as a documented residual) is
   * now caught here too, not just by the root crypto walk. Pre-V2 (null-seq)
   * legacy keys below the V2 base are not sequence-checkable here; they are
   * covered by the root crypto verifier, not this listing check.
   */
  private checkSealedPrefixCompleteness(
    storedEntriesRaw: readonly { key: string }[],
    sealedTipSequence: number,
    sealedBaseSequence: number,
    findings: AuditIntegrityFinding[],
  ): void {
    checkSealedPrefixCompleteness(storedEntriesRaw, sealedTipSequence, sealedBaseSequence, findings);
  }

  private async loadRotationAnchor(
    findings: AuditIntegrityFinding[],
  ): Promise<
    | { status: "valid"; base_sequence: number; base_prev_hash: string }
    | { status: "absent" }
    | { status: "invalid" }
  > {
    return loadRotationAnchorRecord(this.storage, this.rotationAnchorMacKey, findings);
  }

  private async writeHeadAnchor(
    highestSequence: number,
    headHash: string
  ): Promise<void> {
    const data = { highest_sequence: highestSequence, head_hash: headHash };
    const envelope = {
      [AUDIT_HEAD_ANCHOR_MARKER]: true,
      data,
      mac: toBase64url(this.headAnchorMacBytes(data)),
    };
    const bytes = stringToBytes(JSON.stringify(envelope));
    if (this.filesystemCapabilities) {
      await this.filesystemCapabilities.writeDurable(
        AUDIT_CHECKPOINT_NAMESPACE,
        AUDIT_HEAD_ANCHOR_KEY,
        bytes
      );
    } else {
      await this.storage.write(
        AUDIT_CHECKPOINT_NAMESPACE,
        AUDIT_HEAD_ANCHOR_KEY,
        bytes
      );
    }
    await this.storage.write(
      AUDIT_META_NAMESPACE,
      AUDIT_HEAD_ANCHOR_ESTABLISHED_KEY,
      stringToBytes("1")
    );
  }

  private headAnchorMacBytes(data: {
    highest_sequence: number;
    head_hash: string;
  }): Uint8Array {
    return computeHeadAnchorMac(this.headAnchorMacKey, data);
  }

  private async loadHeadAnchor(
    findings: AuditIntegrityFinding[],
    boundaryIsValid = false,
  ): Promise<HeadAnchorReadResult> {
    return loadHeadAnchorRecord(this.storage, this.headAnchorMacKey, findings, boundaryIsValid);
  }

  /**
   * Adjudicate the head anchor against the surviving chain.
   *
   * `anchor` is read by the CALLER, before it lists the entries, and handed in
   * here (it is never re-read at this point in the pass). State the property
   * that ordering buys exactly, because it is narrower than "the listing also
   * sees it": on the LEGITIMATE append path the entry file is written before the
   * anchor that names it (see `persistChainedEntry`), so an anchor sampled
   * before the listing can only name an entry that was already on disk. It does
   * NOT guarantee the later listing still contains that entry — an adversarial
   * delete or rollback between the two reads removes it — and that case must
   * fail closed: the surviving chain must reach the anchor's sequence, and the
   * verified source at that sequence must carry the anchored hash. A floor or
   * hash mismatch produces `tail_anchor_invalid`; an absent entry inside the
   * verified range is already a chain-gap finding.
   *
   * So the early sample removes only the FALSE verdict. Sampling AFTER the
   * listing instead admits an append that landed mid-pass, raising a floor the
   * already-taken listing could not have reached, and turns a live, healthy
   * writer into that same tamper verdict.
   */
  private async verifyHeadAnchor(
    anchor: HeadAnchorReadResult,
    highestChainedSeq: number,
    highestChainedHash: string,
    anchorEntryHash: string | undefined,
    hasLegacyEntries: boolean,
    hasChainedEntries: boolean,
    findings: AuditIntegrityFinding[],
    sealedTipSequence = 0
  ): Promise<void> {
    if (anchor.status === "valid") {
      if (highestChainedSeq < anchor.highest_sequence) {
        findings.push({
          kind: "tail_anchor_invalid",
          sequence: highestChainedSeq,
          expected: anchor.highest_sequence,
          actual: highestChainedSeq,
          message: `audit head anchor floor ${anchor.highest_sequence} exceeds highest surviving sequence ${highestChainedSeq} (tail truncation or replay detected)`,
        });
        return;
      }
      // A valid boundary authenticates the region below its sealed tip; no separate anchor finding belongs there.
      if (anchor.highest_sequence < sealedTipSequence) return;
      // The MAC binds its named entry, independent of later entries; the chain walk already reports in-range gaps.
      if (anchorEntryHash !== undefined && anchorEntryHash !== anchor.head_hash) {
        findings.push({
          kind: "tail_anchor_invalid",
          sequence: anchor.highest_sequence,
          expected: anchor.head_hash,
          actual: anchorEntryHash,
          message: `audit head anchor hash does not match the named entry at sequence ${anchor.highest_sequence}`,
        });
      }
      return;
    }

    if (anchor.status === "invalid") {
      findings.push({
        kind: "tail_anchor_invalid",
        message:
          "audit head anchor is present but failed authentication (tampered, forged, or wrong key)",
      });
      return;
    }

    if (anchor.status === "unreadable_sealed") {
      // F2 Option A: `__head_anchor` is unreadable at the operator uid while a
      // VALID MAC'd boundary exists. On a just-migrated armed box this is the
      // benign legacy state (a pre-split root daemon wrote a root-owned anchor
      // that only ever recorded the sealed region's head, <= the sealed tip,
      // which the boundary now anchors). But a bare "suppress" here would launder
      // a post-split tail truncation, so it is gated on TWO proofs (Finding 1,
      // adversarial gate 2026-07-15):
      //
      //   (a) No surviving post-split SUFFIX. If `highestChainedSeq >
      //       sealedTipSequence`, a suffix survives; the operator necessarily
      //       already wrote its OWN operator-owned, readable anchor at that
      //       higher floor, so an unreadable anchor now is tamper (someone made
      //       it unreadable to force a lower-floor heal). Fail closed.
      //   (b) The operator never established a suffix that has since been erased.
      //       Even with no surviving suffix, a fortress that ONCE had one (and
      //       whose suffix + suffix checkpoints were all deleted) is
      //       indistinguishable from a fresh box by surviving entries alone. The
      //       operator-provenance "suffix established" marker
      //       (AUDIT_POST_SPLIT_SUFFIX_ESTABLISHED_KEY) closes that: if it is
      //       present the suffix was erased -> fail closed.
      //
      // When both proofs pass (no surviving suffix AND never established one),
      // this is the genuine just-migrated state: suppress the finding. NO write
      // is done here (unlike the prior heal) -- the operator's next append
      // establishes its own readable anchor via the normal append path, so a
      // pure read never mutates the store.
      if (highestChainedSeq > sealedTipSequence) {
        findings.push({
          kind: "tail_anchor_invalid",
          sequence: highestChainedSeq,
          message:
            "audit head anchor is unreadable at this privilege but a post-split " +
            "suffix survives (the operator's own anchor must be readable); " +
            "refusing to heal to a lower floor (possible tail truncation)",
        });
        return;
      }
      if (await this.postSplitSuffixWasEstablished()) {
        findings.push({
          kind: "tail_anchor_invalid",
          message:
            "audit head anchor is unreadable and no post-split suffix survives, " +
            "but the operator previously established a post-split suffix " +
            "(possible full-suffix truncation with the anchor hidden)",
        });
        return;
      }
      return;
    }

    if (hasLegacyEntries && !hasChainedEntries && highestChainedSeq > 0) {
      // Only the chain's authorized writer may turn a legacy read into a durable head.
      if (await this.mayMutateAuditChain()) await this.writeHeadAnchor(highestChainedSeq, highestChainedHash);
      return;
    }

    const establishment = await this.isEstablishedAuditStore(hasLegacyEntries || hasChainedEntries);
    if (establishment.established) {
      // First boot is legitimately anchorless. Once audit bytes or the
      // audit-established marker exist, stripping the tail floor makes rollback
      // indistinguishable from an empty log and must fail closed.
      findings.push({
        kind: "tail_anchor_missing",
        message:
          "audit head anchor missing for established audit store (tail truncation or whole-log deletion may have occurred)",
      });
    } else if (establishment.unreadable) {
      // Unreadable evidence cannot certify a fresh store; positive proof above retains its stronger finding.
      findings.push({ kind: "storage_unavailable", message: "audit establishment evidence could not be read" });
    }
  }

  /**
   * F2 Finding 1: has this operator ever established a POST-SPLIT suffix (an
   * entry above the sealed tip)? Reads the operator-provenance marker
   * {@link AUDIT_POST_SPLIT_SUFFIX_ESTABLISHED_KEY}. Fail-safe: a present OR
   * unreadable/errored marker is treated as "established" (so an attacker cannot
   * clear the tamper signal by making the marker unreadable); only a definitely-
   * absent marker (`read` returns null) is "not established". `exists` is
   * stat-based and would report a root-owned marker present without proving we
   * can read its provenance, so this uses `read` and treats a permission error
   * conservatively as established.
   */
  private async postSplitSuffixWasEstablished(): Promise<boolean> {
    return (await this.readPostSplitSuffixMarker()).status !== "absent";
  }

  private async readPostSplitSuffixMarker(): Promise<AuditMarkerReadResult> {
    try {
      const raw = await this.storage.read(AUDIT_META_NAMESPACE, AUDIT_POST_SPLIT_SUFFIX_ESTABLISHED_KEY);
      return { status: raw === null ? "absent" : "present" };
    } catch (cause) {
      return { status: "unreadable", cause };
    }
  }

  private async isEstablishedAuditStore(hasAuditEntries: boolean): Promise<AuditEstablishmentEvidence> {
    if (hasAuditEntries) return { established: true, unreadable: false };
    const evidence: AuditEstablishmentEvidence = { established: false, unreadable: false };
    try {
      // Readability is evidence: stat-based existence cannot distinguish absence from access failure.
      evidence.established = await this.storage.read(AUDIT_META_NAMESPACE, AUDIT_HEAD_ANCHOR_ESTABLISHED_KEY) !== null;
    } catch (cause) {
      evidence.unreadable = true; evidence.cause = cause;
    }
    try {
      // Gather both sources independently: a marker failure must not discard positive checkpoint proof.
      const checkpoints = await this.storage.list(AUDIT_CHECKPOINT_NAMESPACE);
      evidence.established = checkpoints.length > 0 || evidence.established;
    } catch (cause) {
      evidence.unreadable = true; evidence.cause ??= cause;
    }
    return evidence;
  }

  /**
   * F3: resolve the seed (expected first sequence + prev_hash) for the chained
   * walk, accounting for rotation. Three regimes:
   *   - lowest chained == legacyCount+1 → no rotation in the chained region; seed
   *     genesis / legacy anchor as before (a stale anchor, if any, is ignored).
   *   - lowest chained  > legacyCount+1 → the head was pruned; REQUIRE a MAC-valid
   *     rotation anchor whose base_sequence == the lowest survivor. Absent /
   *     invalid / mismatched → finding (fail closed), unconditionally.
   *   - no chained entries → if an anchor still exists, the whole post-cut chain
   *     was truncated → finding.
   *
   * NO trust-on-first-use for an above-genesis suffix (F2 round 3, 2026-07-14):
   * the old pre-F3 accommodation, "an anchor-absent but internally-contiguous
   * surviving chain is accepted once and a fresh anchor is written", was removed
   * because an attacker who deletes the prefix AND every witness leaves exactly
   * that shape. An above-genesis suffix with no authenticated cut now ALWAYS
   * surfaces `rotation_anchor_missing` and writes NO anchor, regardless of
   * marker/boundary state. Only a legitimate future rotation writes an anchor
   * (via `maybeRotate`). A pre-F3 log that genuinely rotated before anchors
   * existed therefore reports the finding until re-anchored by a real rotation:
   * honest, fail-closed, and the accepted cost of closing the launder.
   *
   * F2 Option A: when a valid split-boundary record exists (`splitBoundary`),
   * it REPLACES `legacyCount+1`/genesis as the default seed. The sealed
   * legacy chain (V1-legacy region + everything chained up to the boundary)
   * is treated exactly like a rotation cut that already happened, except no
   * anchor file for it is required (the boundary record IS the anchor for
   * this purpose) and `chainedEntries.length === 0` at the boundary is the
   * EXPECTED steady state immediately after migration, not a truncation.
   * Everything below (rotation-anchor validation / mismatch / truncation handling)
   * is otherwise unchanged and layers on top of this new default correctly:
   * a LATER rotation of the post-split chain is still detected and
   * authenticated exactly as before.
   *
   * BLOCKER-2 (adversarial gate 2026-07-14): `suppressTofu` is set when the
   * split boundary is present-but-invalid or deleted-after-migration. In that
   * state the sealed tip is untrusted, so a surviving suffix that begins ABOVE
   * sequence 1 could be a boundary-loss + prefix-deletion truncation. TOFU must
   * NOT bless it as a rotation cut: with `suppressTofu`, the anchor-absent
   * contiguous-suffix branch surfaces a finding and writes NO fresh rotation
   * anchor (fail closed) instead of self-healing.
   */
  private async resolveChainSeed(
    chainedEntries: Array<{
      key: string;
      envelope: PersistedAuditEnvelopeV2;
    }>,
    legacyCount: number,
    legacyAnchorHash: string,
    splitBoundary: AuditStoreSplitBoundaryLoadResult,
    suppressTofu: boolean,
    findings: AuditIntegrityFinding[]
  ): Promise<{ expectedSequence: number; expectedPrevHash: string; authenticatedStart: boolean }> {
    const defaultSeedSequence =
      splitBoundary.status === "valid"
        ? splitBoundary.boundary.sealed_tip_sequence + 1
        : legacyCount + 1;
    const defaultSeedPrevHash =
      splitBoundary.status === "valid"
        ? splitBoundary.boundary.sealed_tip_entry_hash
        : legacyCount > 0
          ? legacyAnchorHash
          : AUDIT_CHAIN_GENESIS;
    const defaultSeed = {
      expectedSequence: defaultSeedSequence,
      expectedPrevHash: defaultSeedPrevHash,
      authenticatedStart: true,
    };

    if (chainedEntries.length === 0) {
      // No chained entries to walk. If a rotation anchor is present it references
      // a base entry that no longer survives — i.e. the entire post-cut chain was
      // removed. That is a truncation, not a legitimate empty/legacy-only log.
      const anchor = await this.loadRotationAnchor(findings);
      if (anchor.status !== "absent") {
        findings.push({
          kind: "rotation_anchor_invalid",
          message:
            "audit rotation anchor is present but no chained entries survive (the post-cut chain may have been truncated)",
        });
      }
      return defaultSeed;
    }

    const head = chainedEntries[0]!.envelope;
    const lowestChainedSeq = head.sequence;

    // No rotation in the chained region: the head sits exactly where the legacy
    // prefix (or genesis) leaves off. (lowestChainedSeq can only be < the default
    // when a legacy entry was pruned — a pre-existing, out-of-F3-scope edge; the
    // legacy-anchor path reports that separately. Seed as before either way.)
    if (lowestChainedSeq <= defaultSeedSequence) {
      return defaultSeed;
    }

    const anchor = await this.loadRotationAnchor(findings);

    if (anchor.status === "valid") {
      if (anchor.base_sequence === lowestChainedSeq) {
        // Seed from the AUTHENTICATED anchor; the forward walk verifies cleanly.
        return {
          expectedSequence: anchor.base_sequence,
          expectedPrevHash: anchor.base_prev_hash,
          authenticatedStart: true,
        };
      }
      // The authenticated base does not match the lowest survivor — the head was
      // truncated (deleted) or a lower entry was reintroduced. Fail closed with a
      // single clear finding; seed from the head so the walk does not pile on a
      // cascade of gap findings down to base_sequence.
      findings.push({
        kind: "rotation_anchor_invalid",
        sequence: lowestChainedSeq,
        expected: anchor.base_sequence,
        actual: lowestChainedSeq,
        message: `audit rotation anchor base_sequence ${anchor.base_sequence} does not match the lowest surviving sequence ${lowestChainedSeq} (entries may have been truncated)`,
      });
      return {
        expectedSequence: lowestChainedSeq,
        expectedPrevHash: head.prev_hash,
        authenticatedStart: false,
      };
    }

    if (anchor.status === "invalid") {
      findings.push({
        kind: "rotation_anchor_invalid",
        sequence: lowestChainedSeq,
        message:
          "audit rotation anchor is present but failed authentication (tampered, forged, or wrong key)",
      });
      return {
        expectedSequence: lowestChainedSeq,
        expectedPrevHash: head.prev_hash,
        authenticatedStart: false,
      };
    }

    // BLOCKER-2 (adversarial gate 2026-07-14): a missing/invalid split boundary
    // could explain this above-floor suffix as a boundary-loss + prefix-deletion
    // truncation. Refuse to TOFU-bless it (that would launder the truncation
    // into an authenticated rotation cut); surface a finding and write no
    // anchor. The `split_boundary_invalid` / `split_boundary_missing` finding is
    // already recorded by the resolver; this adds the localized sequence
    // context and keeps the walk from re-anchoring.
    if (suppressTofu) {
      findings.push({
        kind: "rotation_anchor_missing",
        sequence: lowestChainedSeq,
        message: `audit chain starts at sequence ${lowestChainedSeq} (above ${defaultSeedSequence}) with an untrusted (invalid/missing) split boundary and no rotation anchor; refusing to self-heal a possibly-truncated suffix`,
      });
      return {
        expectedSequence: lowestChainedSeq,
        expectedPrevHash: head.prev_hash,
        authenticatedStart: false,
      };
    }

    // HIGH-1 (adversarial re-gate round 3, 2026-07-14): the ROBUST,
    // key-independent invariant. We are here only when the surviving chained
    // region starts ABOVE the floor (`lowestChainedSeq > defaultSeedSequence`,
    // so always > genesis) with NO authenticated rotation anchor. Such a suffix
    // is itself evidence of a deleted prefix, and it must NEVER be TOFU-blessed
    // (self-healed into a fresh rotation anchor) regardless of marker state.
    // The round-2 code self-healed here whenever the suffix was internally
    // contiguous, which is exactly the fail-open an attacker who deletes every
    // migration witness (boundary + daemon namespaces + `_meta` marker + sealed
    // prefix) rides: the contiguous above-genesis suffix got re-anchored and
    // read clean. Now we fail closed unconditionally: surface a
    // `rotation_anchor_missing` finding and write NO anchor.
    //
    // Compatibility note (accepted): a genuinely legitimate PRE-F3
    // already-rotated log (rotated before F3 shipped 2026-06-06, no anchor, and
    // never loaded since) no longer silently self-heals; it now surfaces this
    // finding once and the operator re-establishes via `--accept-broken-chain`.
    // Any F3+ rotation writes an authenticated anchor (handled above), so only
    // that vanishing never-loaded-since population is affected, and for it the
    // outcome is fail-closed (a finding), never corruption.
    //
    // IRREDUCIBLE RESIDUAL (documented, NOT claimed closed): this invariant
    // relies on the SURVIVING entries. It cannot distinguish this from a
    // legitimate history on evidence alone; a floor that does not live in a
    // single deletable file (boot-anchored / externally attested) is required
    // to close the "delete every witness" case fully, same class as F1/F3's
    // documented boot-anchor residual (CLAUDE.md "Known Complexity" #6).
    findings.push({
      kind: "rotation_anchor_missing",
      sequence: lowestChainedSeq,
      message: `audit chain starts at sequence ${lowestChainedSeq} (above ${defaultSeedSequence}) with no authenticated rotation anchor; an above-genesis suffix without an authenticated cut is evidence of a deleted prefix and is NOT self-healed`,
    });
    return {
      expectedSequence: lowestChainedSeq,
      expectedPrevHash: head.prev_hash,
      authenticatedStart: false,
    };
  }

  // (`isChainInternallyContiguous` was removed in round 3: the anchor-absent
  // above-genesis suffix is now unconditionally fail-closed per HIGH-1, so the
  // contiguous-vs-not distinction no longer gates a TOFU self-heal. The forward
  // chain walk still localizes any internal break.)

  /**
   * Read-only verified view of the surviving hash chain, pairing each chained
   * envelope's (sequence, entry_hash) with its decrypted entry. Used by the
   * transparency emitter to compute the checkpoint Merkle root and the
   * per-rule enforcement counters over the SAME entry set.
   *
   * Strict-mode integrity applies: if the chain fails verification this
   * throws `AuditIntegrityError` — a transparency checkpoint must never be
   * minted over a log that does not verify (fail closed, never degrade).
   */
  async verifiedChainView(): Promise<Array<VerifiedChainItem>> {
    // Backward-compatible array view: materializes the full chain (so it is as
    // memory-heavy as a caller that genuinely needs the whole array), but is now
    // backed by the streaming verifier so it shares ONE verification path with
    // {@link streamVerifiedChain}. Long-running daemon hot paths (transparency
    // emit, against-log recount, workload replay) call streamVerifiedChain
    // directly so the whole decrypted chain is never resident at once; that is
    // the daemon-OOM-on-a-large-log fix. This array variant is retained for
    // tests and any caller that legitimately wants the materialized view.
    const view: Array<VerifiedChainItem> = [];
    await this.streamVerifiedChain({
      onEntry: (item) => view.push(item),
      // A torn-read retry restarts the pass: drop the partially-built array so
      // the returned view is exactly the single accepted verified pass.
      reset: () => {
        view.length = 0;
      },
    });
    return view;
  }

  /**
   * Streaming verified view of the surviving hash chain. Runs the SAME strict
   * chain verification as {@link verifiedChainView} (it throws
   * `AuditIntegrityError` in strict mode on a chain that does not verify, so a
   * transparency checkpoint is never minted over a tampered log), but hands each
   * chained entry to `consumer.onEntry` in ascending chain-sequence order and
   * then RELEASES it. The full decrypted chain is never simultaneously resident,
   * so a large on-disk log no longer allocates its whole multi-GB decrypted
   * payload set per call.
   *
   * Ordering / tamper-evidence (read carefully, the safety is in the await, not
   * a pre-stream gate): `onEntry` fires DURING the decrypt loop, so each entry is
   * decrypted + hash-checked before the consumer sees it, but the FULL-CHAIN
   * checks (the contiguous sequence/prev-hash walk, the legacy / rotation / head
   * anchors, the checkpoint roots) run AFTER the loop, on cheap envelope metadata.
   * The guarantee a consumer relies on is therefore the AWAIT boundary, not a
   * pre-stream verification: this method does not resolve until those full-chain
   * checks have run, and in strict mode it THROWS `AuditIntegrityError` if any
   * failed. So a consumer that commits its incremental fold only AFTER
   * `await streamVerifiedChain(...)` returns clean never commits a result over an
   * unverified or tampered chain (a mid-stream tamper makes the await reject, the
   * fold is discarded). The full-chain invariants are derived from envelope
   * metadata and on-disk reads, never from a materialized decrypted array, so
   * streaming changes WHEN payloads are released, not WHAT is verified. See
   * {@link VerifiedChainConsumer} for the `reset` (read-consistency) contract.
   */
  async streamVerifiedChain(consumer: VerifiedChainConsumer): Promise<void> {
    await this.appendQueue;
    await this.reloadPersistedEntries(consumer);
  }

  /**
   * Read-only, MAC-authenticated rotation floor (the #437 machinery), exposed
   * for host-mode transparency verification (`--against-log`).
   *
   * A legitimate rotation prunes a contiguous PREFIX and records a single
   * master-key-MAC'd anchor naming the lowest sequence that still survives.
   * The transparency host verifier uses this to distinguish "prefix pruned by
   * authentic rotation" from "prefix DELETED to dodge Merkle recomputation":
   * only an anchor whose `base_sequence` matches the live floor authenticates
   * the cut. Without the master key the anchor's MAC cannot be checked at all,
   * so the floor is unauthenticatable and the host check must fail closed.
   *
   *   - "valid"   : anchor present, MAC verifies → `base_sequence` is the
   *     authenticated lowest surviving sequence.
   *   - "absent"  : no anchor (a never-rotated log legitimately has none; the
   *     caller treats prefix loss as unauthenticated and fails closed).
   *   - "invalid" : anchor present but malformed / MAC mismatch / unreadable
   *     (tampered or wrong key) → fail closed.
   */
  async authenticatedRotationFloor(): Promise<
    | { status: "valid"; base_sequence: number; base_prev_hash: string }
    | { status: "absent" }
    | { status: "invalid" }
  > {
    // loadRotationAnchor only pushes findings on a storage read error, which it
    // already maps to status "invalid"; a throwaway sink keeps this read-only.
    return this.loadRotationAnchor([]);
  }

  /**
   * Query the audit log with filtering.
   *
   * `identity_id`, when supplied, is applied BEFORE the `limit` slice, so an
   * own-identity read gets up to `limit` of the CALLER'S OWN in-window entries
   * rather than a global page that may contain few/none of theirs. Without this
   * the agent-facing own-identity reads (monitor_audit_log, audit_export_siem,
   * the cooperative search/events surfaces, broker/audit_query) had to query a
   * fixed wider window and post-filter — a caller with many other-identity
   * entries ahead of theirs in that window saw an undercount (CISO LOW,
   * 2026-06-16; fail-closed — never a leak, but `count` was incomplete).
   * `total` reflects the post-filter population so callers can detect truncation.
   */
  async query(options: {
    since?: string;
    layer?: AuditEntry["layer"];
    operation_type?: string;
    identity_id?: string;
    /** Operator Evidence display filter; independent of the own-signed identity authorization filter. */
    evidence_agent?: string;
    /** Return call outcome markers too; integrity, export, verify and completeness paths that count stored rows set it. */
    include_outcome_markers?: boolean;
    /**
     * Return only rows an agent reader may see: a row written in a call only once its success marker is retained.
     * Must match agent_visible in FeatureHealthAuditReader (principal-policy/feature-health.ts).
     */
    agent_visible?: boolean;
    /** Return `sequences`, each returned row's key, parallel to `entries`. */
    with_sequences?: boolean;
    limit?: number;
  }): Promise<{
    entries: AuditEntry[];
    total: number;
    integrity_findings: AuditIntegrityFinding[];
    sequences?: CursorKey[];
  }> {
    // EAGER SCOPE (posture surface): serve from the eagerly-maintained verified
    // view with the throttled on-disk re-verify, so the high-frequency board
    // composition does not re-scan the whole chain per request (the #714 wedge).
    // OUTSIDE the scope (the agent-facing default): re-scan on EVERY call so
    // read-class operations fail loud as soon as corruption appears. Reads do NOT
    // take the cross-process write lock: stale reads are tolerable, and acquiring
    // the write lock here would create the audit namespace dir as a side effect
    // for fortresses that have never written, breaking non-recursive cleanup in
    // tests that only construct an AuditLog.
    if (auditEagerReadContext.getStore()?.eager === true) {
      await this.ensureFreshEagerView();
    } else {
      await this.appendQueue;
      await this.reloadPersistedEntries();
    }

    const paged = filterAndPageAuditEntries(
      this.entries,
      this.chainEntries,
      this.legacyEntryKeys,
      options,
    );
    return {
      ...paged,
      integrity_findings: [...this.integrityFindings],
    };
  }

  /**
   * Read-only view of the configured FIFO retention caps. Exposed for
   * calendar-period reporters (the law-firm evidence pack) that must disclose
   * a covered-window shortfall when size-based retention may have pruned
   * early-period entries. Returns configuration only; no entries, no keys.
   */
  getRetentionConfig(): { maxEntries: number; maxTotalSizeBytes: number } {
    return {
      maxEntries: this.maxEntries,
      maxTotalSizeBytes: this.maxTotalSizeBytes,
    };
  }

  /**
   * Read-only view of the CURRENT on-disk retention usage: the retained entry
   * count, the total on-disk size in bytes, and whether the log has ever pruned
   * (a rotation anchor exists). Exposed for calendar-period reporters (the
   * law-firm evidence pack) so a covered-window shortfall can distinguish
   * size-cap pruning from genuine inactivity (retention prunes on EITHER the
   * entry cap OR the size cap). Returns metadata sums only; no entries decrypted,
   * no keys touched. `everPruned` is best-effort: an unreadable anchor namespace
   * yields `null` so the caller does not over-claim "never pruned".
   */
  async getRetentionUsage(): Promise<{
    entryCount: number;
    totalSizeBytes: number;
    everPruned: boolean | null;
  }> {
    const metas = await this.storage.list(AUDIT_NAMESPACE);
    const totalSizeBytes = metas.reduce((sum, m) => sum + m.size_bytes, 0);
    let everPruned: boolean | null;
    try {
      const anchor = await this.storage.read(
        AUDIT_CHECKPOINT_NAMESPACE,
        AUDIT_ROTATION_ANCHOR_KEY
      );
      everPruned = anchor !== null;
    } catch {
      everPruned = null;
    }
    return { entryCount: metas.length, totalSizeBytes, everPruned };
  }

  /**
   * Eager, bounded-cost read for the always-on posture surface (the home board,
   * its per-panel endpoints, and the SSE live-refresh push).
   *
   * Identical filtering + result shape to {@link query}, but the per-request cost
   * does NOT scale with chain length. `query` re-reads, re-decrypts, re-hashes and
   * chain-walks every surviving entry from disk on EVERY call; at a real 10k-entry
   * / 40MB chain that is 11-30s and pegs the event loop (the #714 drill), and the
   * SSE cadence makes an open board recompute it continuously, wedging the server.
   *
   * This path serves from the EAGERLY-MAINTAINED in-memory verified view instead:
   *   - {@link persistChainedEntry} appends to `this.entries` / `this.chainEntries`
   *     and advances the verified head (`nextSequence` / `lastEntryHash`) on EVERY
   *     append, under the write lock, after chaining the new entry from the
   *     freshened-from-disk head (so an append is valid by construction). It does
   *     NOT touch `this.integrityFindings`: that array is the OUT-OF-BAND verdict
   *     and is (re)computed only by a full rescan: at load (`loadPersistedEntries`,
   *     which assigns `this.integrityFindings`), by the sentinel-forced rescan
   *     below, or by the throttled backstop rescan. So the in-memory ENTRY view is
   *     always current for everything THIS process wrote, with NO lag, and a
   *     just-appended entry is visible to the very next eager read.
   *   - We `await this.appendQueue` first, so all queued appends are reflected
   *     before we read (never-stale: an in-flight append is drained, not skipped).
   *   - SENTINEL (event-driven out-of-band detection): each eager read recomputes a
   *     CHEAP listing fingerprint of the store (count + newest key + per-entry
   *     size/mtime aggregate; metadata only, NO decrypt, NO full hash; see
   *     {@link auditStoreFingerprint}) and compares it to the expected fingerprint
   *     refreshed after each completed rescan AND after each of this process's own
   *     appends. A mismatch is an on-disk change NOT attributable to this process,
   *     so it forces an IMMEDIATE full re-scan regardless of the backstop throttle.
   *     The sentinel's own `list()` is self-throttled to
   *     `AUDIT_EAGER_SENTINEL_INTERVAL_MS` so the hot SSE path stays bounded at 10k.
   *   - BACKSTOP: a FULL on-disk re-scan (the expensive `loadPersistedEntries`) also
   *     runs when the view was never loaded OR more than the configured
   *     `eagerReverifyIntervalMs` has elapsed since the last full verify. This is
   *     the residual safety net for the ONE out-of-band shape the sentinel cannot
   *     see (a same-length, mtime-preserved byte edit), and the boot floor.
   *
   * NEVER-STALE-GREEN GUARANTEE: `integrity_findings` returned here is the EAGER
   * verdict. There is no window where a just-appended-but-unverified entry reads
   * green (appends chain from the verified head by construction), and a load-time /
   * sentinel-forced / backstop re-scan that detects a problem assigns the finding
   * to `this.integrityFindings`, which every subsequent eager read inherits. The
   * strict-mode contract is preserved: when integrity findings are present, this
   * throws `AuditIntegrityError` (unless the caller opted into
   * `runAllowingIntegrityFindings`), exactly as `query` does.
   *
   * OUT-OF-BAND TAMPER DETECTION BOUNDARY (documented, intentional): an on-disk
   * edit made by a non-server process is caught (a) unconditionally at load, (b)
   * on the NEXT eager read by the sentinel whenever it changes the listing
   * fingerprint (count / newest key / per-entry size or mtime), event-driven, not
   * up to the backstop interval, and (c) within at most `eagerReverifyIntervalMs`
   * by the backstop for the residual cases below. The
   * agent-facing audit query (`query`) is UNCHANGED and still re-verifies on every
   * call, so the inspectable audit surface keeps per-request on-disk tamper
   * detection; only the high-frequency posture composition is throttled. The
   * remaining stale-green windows on the eager path both fall to the backstop
   * (never beyond `eagerReverifyIntervalMs`, because a server append never advances
   * the backstop clock): (1) a fingerprint-PRESERVING out-of-band content edit
   * between backstop re-scans, and (2) a fingerprint-CHANGING out-of-band edit that
   * a subsequent legitimate server append re-baselines over before the next
   * sentinel check. Neither can EVER serve stale-green for anything the server
   * itself did, and the boundary is bounded + documented, never silent.
   */
  async queryEager(options: {
    since?: string;
    layer?: AuditEntry["layer"];
    operation_type?: string;
    identity_id?: string;
    include_outcome_markers?: boolean;
    limit?: number;
  }): Promise<{
    entries: AuditEntry[];
    total: number;
    integrity_findings: AuditIntegrityFinding[];
  }> {
    return this.runEagerReads(() => this.query(options));
  }

  /**
   * Run `fn` with the audit eager-read mode active: every `query` call inside it
   * serves from the eagerly-maintained verified view with the throttled on-disk
   * re-verify (see {@link queryEager}). Used by the posture route layer to wrap
   * the whole home-board composition (the digest, feature-health, castle-wall,
   * custody-exit, recognition and query-privacy reads, plus the SSE push) in ONE
   * bounded-cost scope WITHOUT plumbing a flag through every builder. Honesty is
   * unchanged: the eager view is current for every server-written entry and the
   * strict-mode integrity contract still applies inside the scope.
   */
  async runEagerReads<T>(fn: () => Promise<T>): Promise<T> {
    return auditEagerReadContext.run({ eager: true }, fn);
  }

  /** This instance's current in-memory state, not a fresh disk verification; reads no disk. */
  currentInMemorySequence(): number { return this.nextSequence - 1; }

  /** Read-only cache accounting from the last completed non-streaming verification pass. */
  verificationCacheStats(): { cached_entries: number; cache_cap: number; verified_uncached_last_pass: number } {
    return { cached_entries: this.verificationCache.size, cache_cap: this.verifyCacheMaxEntries,
      verified_uncached_last_pass: this.verifiedUncachedLastPass };
  }

  /** Read every surviving entry's bytes after one pass interval, regardless of metadata. */
  private async ensureFreshEagerView(): Promise<void> {
    await this.appendQueue;
    // Must match the Math.min pin in test/structure/audit-eager-byte-pass-backstop.test.ts:
    // clearing the optional metadata hint must never widen the byte-pass interval.
    const backstopDue =
      !this.loaded ||
      Date.now() - this.lastFullVerifyAtMs >= Math.min(this.eagerBytePassIntervalMs, this.eagerReverifyIntervalMs);
    // SENTINEL: only worth the metadata `list()` when we are NOT already going to
    // rescan, and at most once per the sentinel self-throttle so the hot SSE path
    // does not list the whole store on every read.
    const sentinelTripped = backstopDue ? false : await this.sentinelDetectsDrift();
    // Metadata may trigger an earlier pass, but can never skip the scheduled byte pass.
    if (backstopDue || sentinelTripped) {
      // Full disk re-scan (also stamps lastFullVerifyAtMs + refreshes findings +
      // the expected fingerprint), single-flighted so concurrent board reads share
      // ONE scan instead of racing redundant scans over the same shared chain state.
      if (this.eagerReverifyInFlight === null) {
        this.eagerReverifyInFlight = (async () => {
          try {
            await this.loadPersistedEntriesWithReadConsistency();
            this.loaded = true;
          } finally {
            this.eagerReverifyInFlight = null;
          }
        })();
      }
      await this.eagerReverifyInFlight;
    }
    await this.reportIntegrityFindingsIfAny();
    const contextAllowsIntegrityFindings =
      auditIntegrityContext.getStore()?.allowIntegrityFindings === true;
    if (
      this.integrityMode === "strict" &&
      // IC-05-DG: warn-grade latched-recovery re-emissions are strict-visible
      // but non-fatal; every other finding fails closed exactly as before.
      this.integrityFindings.some(isHardIntegrityFinding) &&
      !contextAllowsIntegrityFindings
    ) {
      throw new AuditIntegrityError(this.integrityFindings);
    }
  }

  /** Metadata drift is an optional early trigger, never evidence for skipping a byte pass. */
  private async sentinelDetectsDrift(): Promise<boolean> {
    const now = Date.now();
    if (now - this.lastSentinelCheckAtMs < AUDIT_EAGER_SENTINEL_INTERVAL_MS) {
      return false;
    }
    this.lastSentinelCheckAtMs = now;
    if (this.expectedStoreFingerprint === null) return false;
    const actual = await this.auditStoreFingerprint();
    return actual !== this.expectedStoreFingerprint;
  }

  /** Metadata hint only: an out-of-band byte change in any entry is caught on
   * the first eager read after one pass interval, even with identical metadata. */
  private async auditStoreFingerprint(): Promise<string> {
    let metas;
    try {
      metas = await this.storage.list(AUDIT_NAMESPACE);
    } catch {
      // A listing error is itself a drift signal: returning a sentinel distinct
      // from any real fingerprint makes the comparison unequal and forces a rescan.
      return "list-error";
    }
    if (metas.length === 0) return "0";
    metas.sort((a, b) => compareAuditKeys(a.key, b.key));
    const newestKey = metas[metas.length - 1]!.key;
    // Order-independent aggregate of per-entry size+mtime: catches an in-place
    // rewrite (size or mtime changes) without paying a per-read full sort/hash
    // beyond the cheap list above.
    let sizeSum = 0;
    let mtimeAgg = 0;
    for (const m of metas) {
      sizeSum += m.size_bytes;
      // Fold the mtime string into a small rolling integer; collisions only cost
      // a missed early trigger (the byte pass still covers it), never a false
      // green for a server-written entry.
      for (let i = 0; i < m.modified_at.length; i++) {
        mtimeAgg = (mtimeAgg * 31 + m.modified_at.charCodeAt(i)) >>> 0;
      }
    }
    return `${metas.length}:${newestKey}:${sizeSum}:${mtimeAgg}`;
  }

  /** Refresh the optional early-trigger hint; this never advances the byte-pass clock. */
  private async refreshExpectedStoreFingerprint(): Promise<void> {
    try {
      this.expectedStoreFingerprint = await this.auditStoreFingerprint();
    } catch {
      // Leave the prior fingerprint in place; do not mask drift with a stale-clear.
    }
  }

  private async reverifyCachedIntegrityFindingsBeforeAppend(): Promise<void> {
    if (
      this.integrityMode !== "strict" ||
      !this.loaded ||
      // IC-05-DG: warn-grade findings never block appends, so a store whose
      // only cached findings are warn-grade needs no fresh look; forcing one
      // would turn a permanent latched warn into a full reload per append.
      !this.integrityFindings.some(isHardIntegrityFinding)
    ) {
      return;
    }
    // C7: this instance already failed closed once. Before refusing the next
    // append with that cached verdict, take one fresh look WITHOUT holding the
    // append write lock. If the store is still dirty, strict reload throws here;
    // if a transient healed, the normal locked append path can proceed.
    await this.reloadPersistedEntries();
  }

  private async ensureLoaded(options?: { allowIntegrityFindings?: boolean }): Promise<void> {
    if (!this.loaded) {
      await this.loadPersistedEntriesWithReadConsistency();
      this.loaded = true;
    }
    await this.reportIntegrityFindingsIfAny();
    const contextAllowsIntegrityFindings =
      auditIntegrityContext.getStore()?.allowIntegrityFindings === true;
    if (
      this.integrityMode === "strict" &&
      // IC-05-DG: hard findings only; see isHardIntegrityFinding.
      this.integrityFindings.some(isHardIntegrityFinding) &&
      options?.allowIntegrityFindings !== true &&
      !contextAllowsIntegrityFindings
    ) {
      throw new AuditIntegrityError(this.integrityFindings);
    }
  }

  private async reloadPersistedEntries(
    consumer?: VerifiedChainConsumer
  ): Promise<void> {
    await this.loadPersistedEntriesWithReadConsistency(consumer);
    this.loaded = true;
    await this.reportIntegrityFindingsIfAny();
    const contextAllowsIntegrityFindings =
      auditIntegrityContext.getStore()?.allowIntegrityFindings === true;
    if (
      this.integrityMode === "strict" &&
      // IC-05-DG: hard findings only; see isHardIntegrityFinding.
      this.integrityFindings.some(isHardIntegrityFinding) &&
      !contextAllowsIntegrityFindings
    ) {
      throw new AuditIntegrityError(this.integrityFindings);
    }
  }

  private async loadPersistedEntriesWithReadConsistency(
    consumer?: VerifiedChainConsumer
  ): Promise<void> {
    let firstLoadTimer: ReturnType<typeof setTimeout> | undefined;
    if (!this.loaded && this.processExitFence) {
      const fence = this.processExitFence;
      // Every first-load entry shares this boundary; an unsettled load must not strand the daemon before it requests a lock.
      firstLoadTimer = setTimeout(() => {
        fence.exit({ fence: "fence_FIRST_LOAD_UNSETTLED", deadlineMs: fence.firstLoadDeadlineMs });
      }, fence.firstLoadDeadlineMs);
      firstLoadTimer.unref?.();
    }
    try {
      const deadline = Date.now() + AUDIT_READ_CONSISTENCY_MAX_MS;
      let lastSignature: string | null = null;
      let streamedThisLoop = false;
      // IC-05-DG: a fresh top-level load starts with no live recovery; the flag
      // survives retry passes within this call (see its field doc).
      this.signingRecoveryThisLoad = false;
      for (;;) {
        // A retry means the prior pass observed a transient mid-mutation state and
        // is being discarded. Tell the streaming consumer to drop everything it
        // accumulated from that abandoned pass BEFORE we re-decrypt, so the entries
        // it keeps are exactly those of the single accepted pass (the one we return
        // from). The first pass needs no reset (nothing accumulated yet).
        if (consumer && streamedThisLoop) consumer.reset?.();
        await this.loadPersistedEntries(consumer);
        streamedThisLoop = consumer !== undefined;
        // IC-05-DG: a warn-grade latched-recovery re-emission is a PERMANENT
        // property of the store, not a torn-read symptom, so it must not spend
        // the retry budget (it would cost one extra full pass on every load
        // forever). Hard findings keep the retry semantics unchanged.
        if (!this.integrityFindings.some(isHardIntegrityFinding)) {
          return; // clean read (warn-grade re-emissions are not torn-read signals)
        }
        // Give-up discriminator (attacker safety) is STORE STABILITY, not the
        // finding kind. Retry only while the store is DEMONSTRABLY mid-mutation:
        // a writer marker is currently held, OR the entry listing changed since the
        // previous attempt. The listing-changed signal is essential - a bursty
        // writer releases the cross-process marker between appends, so an
        // instantaneous marker check alone gives up mid-burst and surfaces a
        // legitimate rotation tear (the CI false-fail). A STATIC store with findings
        // is real tamper (truncation, byte edit, forged anchor) and falls through to
        // fail closed within a single retry - discriminating on stability rather
        // than on finding-kind means ALL torn-read shapes (anchor floor ahead of a
        // pruned listing, entries pruned out from under a scan, a half-updated
        // checkpoint root) are tolerated WITHOUT ever classifying a genuine tamper
        // signal as "transient". The first attempt with findings always retries once
        // to establish the listing baseline. The wall-clock deadline below bounds an
        // attacker who keeps the store permanently churning.
        const signature = await this.auditEntryListingSignature();
        const hadBaseline = lastSignature !== null;
        const listingChanged = hadBaseline && signature !== lastSignature;
        lastSignature = signature;
        const storeIsMutating =
          listingChanged || (await this.isAuditWriterInProgress());
        if (hadBaseline && !storeIsMutating) {
          return; // static store with findings → fail closed (no masking)
        }
        // The deadline is checked only AFTER a baseline exists, so the one
        // mandatory retry above is real work rather than a claim. Checking it
        // first (the pre-2026-08-05 order) silently deleted that retry on any
        // store where a SINGLE pass outlives the whole budget, which is the
        // normal case at scale: one full decrypt+verify pass costs 11-30s
        // on a 10k-entry chain (see the #714 note on the eager-read backstop) and
        // the budget is 2s. Every transient tear on a large log therefore became
        // a hard tamper verdict on the first look, with no second look at all.
        //
        // LATENCY NOTE (availability, not tamper weakening). In the case this
        // change is about - one pass outliving the 2s budget - making the retry
        // mandatory costs exactly ONE extra full pass: the second pass
        // establishes the baseline with the deadline already blown, so this
        // check ends the loop. (Further passes remain possible in general, but
        // only while the store is demonstrably mutating AND the whole loop is
        // still inside the budget, i.e. only when passes are cheap.)
        //
        // FORMERLY a KNOWN LATENCY EXPOSURE (accepted 2026-08-05, unmitigated
        // on purpose): `persistChainedEntry` used to call `ensureLoaded()`
        // INSIDE `withAuditWriteLock`, so on an appending process's FIRST load
        // that extra pass was paid while the cross-process write lock was
        // held. RESOLVED for C9 (register): `persistChainedEntry` now calls
        // `ensureLoaded()` BEFORE requesting the write lock, so this retry loop
        // (unchanged below) runs lock-free on the first load; the call inside
        // the lock is a cheap already-loaded no-op, and the lock instead gets a
        // narrow incremental re-check of just the tail (`freshenChainStateFromDisk`,
        // O(1) backward walk) for the write that may have landed in the gap
        // between the outside-lock load and the actual lock acquisition. This
        // narrows the LOCK-HOLD window; it does not shrink or skip a single
        // pass of the retry loop itself, so the read-consistency guarantee
        // (store-stability discrimination, the same 2s deadline, the same
        // fail-closed-on-a-static-store-with-findings behavior) is unchanged.
        //
        // The size of the extra pass this retry can still cost, measured rather
        // than assumed. A cold full pass is LINEAR in entry count, not
        // quadratic: timed on this branch (macOS, ~250-byte entries) at
        // 250/500/1000/2000 entries the pass took 28/50/95/193ms, a flat
        // ~0.1ms per entry. The per-entry constant, though, tracks PAYLOAD
        // size, so it is not one number: the #714 profile (10k entries at
        // ~40MB, so ~4KB each) measured 11-30s per pass, i.e. ~1.1-3ms per
        // entry, ~10-30x the small-entry constant above. At the ~166k entries
        // the register-C6 production host carries, the extra pass is therefore
        // ~16s of decrypt+verify with small entries and ~180-500s with
        // #714-sized ones. Before the C9 fix, the upper half of that range blew
        // `DEFAULT_AUDIT_WRITE_LOCK_HOLD_DEADLINE_MS` (30s) while the lock was
        // held, aborting the hold via `signal` and running lock recovery, while
        // concurrent appenders waiting to acquire gave up after
        // `AUDIT_WRITE_LOCK_TIMEOUT_MS` (5s) with `AuditLockContentionError`.
        // With the retry now running before lock acquisition, that same pass
        // still costs the appending process the same wall-clock time, but no
        // longer holds the lock (or blocks other appenders behind it) while it
        // runs; a caller that never reaches a stable store still fails the
        // append (strict-mode `AuditIntegrityError`, thrown before the lock is
        // ever requested), which is the correct outcome for a store that is
        // genuinely never becoming readable.
        if (hadBaseline && Date.now() >= deadline) {
          return; // bounded backstop; surfaced in strict mode by the caller
        }
        await sleep(AUDIT_READ_CONSISTENCY_RETRY_MS);
      }
    } finally {
      if (firstLoadTimer) clearTimeout(firstLoadTimer);
    }
  }

  /**
   * Cheap mutation fingerprint of the audit entry namespace: count + lowest +
   * highest key. A concurrent append (new highest key / higher count) or a prune
   * (new lowest key / lower count) changes it; a static store does not. Used only
   * on the read-consistency retry path to decide whether a present integrity
   * finding is worth retrying (active mutation) or should fail closed (static).
   */
  private async auditEntryListingSignature(): Promise<string> {
    try {
      const metas = await this.storage.list(AUDIT_NAMESPACE);
      if (metas.length === 0) return "0";
      metas.sort((a, b) => compareAuditKeys(a.key, b.key));
      return `${metas.length}:${metas[0]!.key}:${metas[metas.length - 1]!.key}`;
    } catch {
      // A listing error is itself a sign of concurrent mutation; return a
      // sentinel distinct from any real signature so the next attempt compares
      // unequal and retries (bounded by the deadline).
      return "list-error";
    }
  }

  private async isAuditWriterInProgress(): Promise<boolean> {
    if (!this.auditWriteLockPath) return false;
    try {
      await readFile(this.auditWriteLockPath, "utf8");
    } catch (err) {
      const code =
        err instanceof Error && "code" in err
          ? String((err as NodeJS.ErrnoException).code)
          : "";
      return code !== "ENOENT" && code !== "ENOTDIR";
    }
    const decision = await this.decideStaleAuditLock(this.auditWriteLockPath);
    if (decision.verdict === "absent") return false;
    if (decision.verdict !== "stale") return true;
    // Readers retain the identity check but never remove a writer's lock evidence.
    try {
      const current = await stat(this.auditWriteLockPath);
      return current.dev !== decision.proven.dev || current.ino !== decision.proven.ino;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return false;
      throw error;
    }
  }

  private auditLockHoldDeadlineError(): AuditLockHoldDeadlineError {
    return new AuditLockHoldDeadlineError(
      this.auditWriteLockPath ?? AUDIT_WRITE_LOCK_FILE,
      this.writeLockHoldDeadlineMs
    );
  }

  private assertAuditWriteLockActive(signal: AuditWriteLockAbortSignal): void {
    if (signal.aborted) {
      throw this.auditLockHoldDeadlineError();
    }
  }

  /**
   * Acquire the cross-process audit write lock for one deadline-bounded
   * operation.
   *
   * Mini2 freeze, 2026-08-02 (finding documented 2026-08-03): the previous
   * `try/finally` released the lock only after the awaited operation settled, so
   * a hung filesystem/storage write kept a live same-boot lock on disk forever
   * and every later append failed with contention. The operation now races a
   * hold deadline: on expiry the append fails loudly, listeners are notified,
   * and the existing inode-verified release path runs.
   *
   * Residual, documented by design: a hang INSIDE the storage write can still
   * land bytes after abandonment. Entry keys are unique, so nothing is
   * overwritten; the cooperative abort checks keep the abandoned operation from
   * writing later steps or mutating in-memory head state, and full-chain
   * verification surfaces any duplicate sequence as an integrity finding. Loud
   * and chain-visible degradation beats frozen-forever.
   */
  /**
   * PR #1084 gate F2: retry must not launder a failed ownership handback. If
   * the created-chain chown failed (or the process crashed between mkdir and
   * chown), the namespace directories exist ROOT-OWNED; the next append's
   * recursive mkdir then returns undefined, and without this check the write
   * would proceed silently, permanently reinstating the root-owned-chain
   * defect for the segment. When the chain already exists and `createOwner`
   * is set, this walks the FULL created-chain depth (re-gate F2-deep): a deep
   * first-ever namespace such as `boot-audit/<fp>/_audit` creates three levels
   * at once, so a crash mid-handback can leave `boot-audit` root-owned while a
   * two-level recheck repaired only the lower pair, leaving the operator
   * locked out one level up. The walk ascends the CONTIGUOUS run of
   * deviating directories (root-owned, or operator-owned with a drifted gid)
   * from the namespace dir upward and:
   *   - repairs that run through the SAME descriptor-verified
   *     `chownCreatedDirChain` path (#1051 safety contract: `O_NOFOLLOW |
   *     O_DIRECTORY` opens, chown through handles, created-only, symlinked
   *     component refused) — repair is correct here because these are the
   *     daemon's own audit-store directories, not arbitrary pre-existing dirs;
   *   - STOPS at the first healthy operator-owned ancestor, which under the
   *     intended ownership model is the fortress root itself: that is the
   *     ceiling, so the walk never ascends above the fortress/storage root
   *     (same non-ancestor-stop safety as `chownCreatedDirChain`);
   *   - REFUSES loudly on a symlinked/non-directory entry, a directory owned
   *     by any OTHER uid (never seize a third party's directory), or a
   *     deviating run that reaches the filesystem root or the runaway cap
   *     without a healthy boundary (never chase ownership toward `/`); the
   *     append fails with a diagnosable reason (hard constraint 5: no silent
   *     proceed on wrong ownership).
   * Cost: a handful of lstats per locked write in the healthy case (the walk
   * stops at the first healthy ancestor, i.e. after one lstat once the tree is
   * clean). Deliberately no caching, so an external ownership change mid-run
   * stays detected.
   */
  private async verifyOrRepairNamespaceDirOwnership(
    leafDir: string,
    owner: AuditCreateOwner,
  ): Promise<void> {
    // Runaway guard doubling as the fortress-root ceiling: the deepest known
    // audit-store namespace (`<fortress>/boot-audit/<fp>/_audit`) is three
    // created levels below the fortress, so a healthy boundary is always found
    // within a few hops. A deviating run that never reaches one is pathological
    // (e.g. a root-owned fortress, which is `repair-custody`'s job, not this
    // append path's) and is refused rather than chased toward `/`.
    let topmostRepair: string | undefined;
    let dir = leafDir;
    for (let depth = 0; ; depth++) {
      if (depth >= MAX_NAMESPACE_ANCESTOR_WALK) {
        throw new Error(
          `audit namespace directory ${leafDir} sits under an unbroken run of ${depth} non-operator-owned directories with no healthy ancestor; refusing to write audit entries (never chase ownership toward the filesystem root). Run 'sudo sanctuary castle-wall repair-custody' to repair operator custody.`
        );
      }
      const stats = await this.namespaceDirLstat(dir);
      if (stats.isSymbolicLink() || !stats.isDirectory()) {
        throw new Error(
          `audit namespace directory ${dir} is not a plain directory; refusing to write audit entries through it`
        );
      }
      if (stats.uid !== 0 && stats.uid !== owner.uid) {
        throw new Error(
          `audit namespace directory ${dir} is owned by uid ${stats.uid} (neither root nor the fortress owner uid ${owner.uid}); refusing to write audit entries through it. Run 'sudo sanctuary castle-wall repair-custody' to repair operator custody.`
        );
      }
      const needsRepair = stats.uid === 0 || stats.gid !== owner.gid;
      if (!needsRepair) {
        // First healthy operator-owned ancestor: the pre-existing tree (the
        // fortress root under the intended model). Stop here; never ascend
        // into or above it.
        break;
      }
      topmostRepair = dir;
      const parent = dirname(dir);
      if (parent === dir) {
        // Reached the filesystem root while still inside the deviating run:
        // no healthy boundary exists. Refuse rather than seize up to `/`.
        throw new Error(
          `audit namespace directory ${leafDir} has no operator-owned ancestor before the filesystem root; refusing to write audit entries. Run 'sudo sanctuary castle-wall repair-custody' to repair operator custody.`
        );
      }
      dir = parent;
    }
    if (topmostRepair !== undefined) {
      // Fail-closed: a repair failure propagates and fails the append. The
      // topmost deviating directory is an ancestor of (or equal to) leafDir,
      // so `chownCreatedDirChain` repairs the whole contiguous run in one pass.
      await this.createOwnerChownDirChain(topmostRepair, leafDir, owner);
    }
  }

  private auditAuthorityUid(): number | undefined {
    return this.testAuditAuthorityUid?.() ??
      (this.chainWriterRole !== "operator" ? auditWriterRoleTestUids.get(this.chainWriterRole) : undefined) ??
      process.getuid?.();
  }

  private async assertAuditWriterAuthority(): Promise<void> {
    const uid = this.auditAuthorityUid();
    let requiredOwnerUid: number | undefined = this.chainWriterRole === "operator" ? undefined : 0;
    const refuse = (reason: string): never => {
      throw new AuditWriterAuthorityError(this.chainWriterRole, uid, requiredOwnerUid, reason);
    };
    if (this.chainWriterRole !== "operator" && uid !== 0) refuse("this chain requires root");
    if (!this.filesystemCapabilities) return;
    const directory = async (path: string): Promise<Stats | undefined> => {
      let identity: Stats;
      try {
        // This exact pattern must match descriptorRoot and descriptorNamespace in storage/filesystem.ts; only an fd-pinned directory may be followed.
        identity = /^\/proc\/self\/fd\/\d+$/.test(path) ? await stat(path) : await lstat(path);
      } catch (error) {
        if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
        return refuse(`cannot establish directory identity at ${path}`);
      }
      if (identity.isSymbolicLink() || !identity.isDirectory()) refuse(`not a plain directory: ${path}`);
      return identity;
    };
    const storageRoot = dirname(this.filesystemCapabilities.namespacePath(AUDIT_NAMESPACE));
    if (storageRoot === "/proc/self/fd") refuse("the audit namespace cannot be the bound locked namespace");
    const rootIdentity = await directory(storageRoot);
    let metaIdentity: Stats | undefined;
    for (const namespace of [AUDIT_NAMESPACE, AUDIT_CHECKPOINT_NAMESPACE, AUDIT_META_NAMESPACE]) {
      const identity = await directory(this.filesystemCapabilities.namespacePath(namespace));
      if (namespace === AUDIT_META_NAMESPACE) metaIdentity = identity;
    }
    if (this.chainWriterRole !== "operator") return;
    // The owner-directory rule must match resolveMasterBarrierCoordinates in storage/cross-process-lock.ts: existing _meta owns the operator chain.
    const owner = metaIdentity ?? rootIdentity;
    if (owner) {
      requiredOwnerUid = owner.uid;
      if (uid !== requiredOwnerUid) refuse("operator chain owner does not match writer");
      return;
    }
    // Share the repair walk ceiling so absent-root admission never walks without a bound.
    let ancestor = dirname(storageRoot);
    for (let depth = 0; depth < MAX_NAMESPACE_ANCESTOR_WALK; depth++) {
      const identity = await directory(ancestor);
      if (identity) {
        requiredOwnerUid = uid === 0 ? 0 : uid;
        if (uid === undefined || (uid === 0 && identity.uid !== 0)) refuse("absent storage requires an authorized ancestor");
        return;
      }
      const parent = dirname(ancestor);
      if (parent === ancestor) break;
      ancestor = parent;
    }
    refuse("no directory identity within the ancestor bound");
  }

  private async mayMutateAuditChain(): Promise<boolean> {
    if (this.readOnly) return false;
    try {
      await this.assertAuditWriterAuthority();
      return true;
    } catch (error) {
      if (error instanceof AuditWriterAuthorityError) return false;
      throw error;
    }
  }

  private async withAuditWriteLock<T>(
    operation: (signal: AuditWriteLockAbortSignal) => Promise<T>
  ): Promise<T> {
    // A declared read-only instance refuses the whole write path here, BEFORE
    // the raw-filesystem preamble below (namespace mkdir, stale-temp sweep,
    // lock create/unlink). Those writes bypass the StorageBackend, so a
    // read-only storage decorator can never catch them; this is the one site
    // that can. Refusal, not a silent no-op (MUST-NEVER #5): a caller that
    // reaches a write path on a read-only load is a defect in that caller,
    // and running `operation` without the lock would let a writable backend
    // mutate unserialized.
    if (this.readOnly) {
      throw new Error(
        "audit-log: this instance was constructed read-only and refuses its " +
          "cross-process write path; a declared read-only load must not " +
          "reach any audit write"
      );
    }
    // AuditLog chain entry, anchor, checkpoint and lock writes admit one authorized writer principal per chain so per-uid guards can serialize breakers.
    // Namespace identity is checked at writer admission; this check does not by itself hold that identity through later writes.
    await this.assertAuditWriterAuthority();
    // Must match the checkpoint permit waiter's abort subscription above: a
    // released hold must wake queued readers even if no storage read settles.
    const checkpointReadAbort = new AbortController();
    const signal: AuditWriteLockAbortSignal = { aborted: false, checkpointReadAbort: checkpointReadAbort.signal };
    if (!this.auditWriteLockPath) return operation(signal);

    // A single append writes one chained entry, its durable head anchor, and
    // the durable "anchor established" marker. Owner-mode FilesystemStorage
    // deliberately refuses to create a missing parent as root, so ALL three
    // namespace directories must exist (and be handed back to the fortress
    // owner) before the append starts. Initializing only `_audit` made the
    // first safe-mode boot append fail successively on `_audit_checkpoints`
    // and `_meta` in a genuinely fresh fortress.
    for (const namespace of [
      AUDIT_NAMESPACE,
      AUDIT_CHECKPOINT_NAMESPACE,
      AUDIT_META_NAMESPACE,
    ]) {
      const namespaceDir =
        this.filesystemCapabilities!.namespacePath(namespace);
      const firstCreated = isPrivilegedFilesystemParent()
        ? (await operatorChange({ op: "mkdir", path: namespaceDir, base: dirname(namespaceDir), mode: 0o700 }, this.createOwner ?? filesystemOperator(namespaceDir)), undefined)
        : await mkdir(namespaceDir, { recursive: true, mode: 0o700 });
      if (this.createOwner !== undefined && !isPrivilegedFilesystemParent()) {
        if (firstCreated !== undefined) {
          /**
           * Fortress-ownership spec 2026-07-30: recursive mkdir as root creates
           * the missing namespace chain root-owned 0700; files inside are
           * operator-owned but the operator cannot traverse the directories.
           */
          await this.createOwnerChownDirChain(
            firstCreated,
            namespaceDir,
            this.createOwner,
          );
        } else {
          // PR #1084 gate F2: retry must not launder a failed handback. See
          // {@link verifyOrRepairNamespaceDirOwnership}.
          await this.verifyOrRepairNamespaceDirOwnership(
            namespaceDir,
            this.createOwner,
          );
        }
      }
    }
    // Once per instance, list crash residue and attempt deletion only for proven dead pids.
    // Attempts share a process quota; filesystem I/O and retained residue are not bounded.
    await this.sweepStaleAcquireTempsOnce(this.auditWriteLockPath);
    const deadline = this.monotonicNow() + AUDIT_WRITE_LOCK_TIMEOUT_MS;
    // Identity (dev+ino) of the lock file THIS acquire published, captured at
    // acquire time. The graceful release below unlinks ONLY if the path still
    // resolves to this exact inode, symmetric with the stale-break path: if the
    // lock was ever broken-and-republished under us (a fresh inode at the same
    // path), a bare `rm(path)` would delete the NEW holder's lock and let two
    // writers proceed. `unlinkIfSameInode` rejects that. See atomicAcquireAuditLock.
    let heldLockStats: Stats | undefined;
    let acquired = false;
    while (!acquired) {
      // Retry never admits an acquisition after the shared monotonic budget has expired.
      if (this.monotonicNow() >= deadline) throw new AuditLockContentionError(this.auditWriteLockPath, "live or unprovable lock");
      try {
        // Atomic acquire (drill-found fix, Leg 5, MBA 2026-07-15): stamp a fully
        // populated lock into a temp file (with `pid` + `acquired_at`), fsync it,
        // then `link()` it into place. `link` fails with EEXIST if the lock is
        // already held, giving the same mutual-exclusion guarantee as `open(wx)`,
        // but the visible lock file NEVER exists in a content-less state; there
        // is no create-then-stamp window in which a crash can strand a 0-byte
        // lock its own staleness-prover cannot clear. A crash before the `link`
        // leaves only the temp file (cleaned up below / ignored by the prover).
        heldLockStats = await this.atomicAcquireAuditLock(this.auditWriteLockPath);
        acquired = true;
      } catch (err) {
        const code =
          err instanceof Error && "code" in err
            ? String((err as NodeJS.ErrnoException).code)
            : "";
        if (code !== "EEXIST") throw err;
        // The lock file exists. A non-graceful exit (crash / kill -9 / reboot)
        // strands it with a dead holder — the graceful `rm` below never ran — so
        // the next daemon would block the full timeout and fail to (re)start.
        // Break a PROVABLY-stale lock and retry immediately; never break a lock
        // a live process holds.
        if (await this.breakStaleAuditLock(this.auditWriteLockPath, deadline)) {
          continue;
        }
        if (this.monotonicNow() >= deadline) {
          throw new AuditLockContentionError(this.auditWriteLockPath, "live or unprovable lock");
        }
        await sleep(AUDIT_WRITE_LOCK_RETRY_MS);
      }
    }

    try {
      // Successful link and temp cleanup can consume the budget; normal inode-checked release still owns this hold.
      if (this.monotonicNow() >= deadline) throw new AuditLockContentionError(this.auditWriteLockPath, "acquisition budget exhausted");
      let timer: ReturnType<typeof setTimeout> | undefined;
      const operationPromise = Promise.resolve().then(() => operation(signal));
      void operationPromise.catch(() => undefined);
      // Must match withAuditWriteSettlement: caller rejection cannot free an
      // ingress reservation while the underlying storage still owns its bytes.
      const pending = auditWriteSettlementContext.getStore();
      if (pending) {
        pending.add(operationPromise);
        void operationPromise.then(
          () => pending.delete(operationPromise),
          () => pending.delete(operationPromise),
        );
      }
      try {
        const deadlinePromise = new Promise<never>((_resolve, reject) => {
          timer = setTimeout(() => {
            // exit, not release: a dead process cannot publish; the successor breaks only a dead-pid lock and allocates from disk truth.
            if (this.processExitFence) {
              this.processExitFence.exit({
                fence: "fence_HOLD_DEADLINE_LAPSED",
                lockPath: this.auditWriteLockPath!,
                deadlineMs: this.writeLockHoldDeadlineMs,
              });
              return;
            }
            signal.aborted = true;
            checkpointReadAbort.abort(this.auditLockHoldDeadlineError());
            // Release this hold's checkpoint token on rejection, even if its
            // callback never settles. Generation guards its eventual cleanup.
            if (this.checkpointFlightSignal === signal) {
              this.checkpointInFlight = false;
              this.checkpointFlightSignal = undefined;
            }
            // SAFETY: forced lock recovery must be loud on operator-facing
            // stderr BEFORE any other handling (AGENTS.md constraint 5).
            console.error(
              `[audit-log] AUDIT-WRITE-LOCK-RECOVERY reason=write_lock_hold_deadline_exceeded ` +
                `lock=${this.auditWriteLockPath} deadline_ms=${this.writeLockHoldDeadlineMs} ` +
                `- abandoning the in-flight append and releasing the lock; ` +
                `the underlying operation may still be running`,
            );
            this.recordWriteLockRecoveryEvent({
              reason: "write_lock_hold_deadline_exceeded",
              lockPath: this.auditWriteLockPath!,
            });
            reject(this.auditLockHoldDeadlineError());
          }, this.writeLockHoldDeadlineMs);
          timer.unref?.();
        });
        return await Promise.race([operationPromise, deadlinePromise]);
      } finally {
        signal.aborted = true;
        checkpointReadAbort.abort(this.auditLockHoldDeadlineError());
        if (timer) clearTimeout(timer);
      }
    } finally {
      // Release entry retires the registry hold even if the subsequent unlink throws or hangs.
      if (heldLockStats) heldAuditLockInodes.delete(auditLockInode(heldLockStats));
      // Inode-verified release (symmetric with the stale-break path). Delete the
      // lock only if it is still the file WE published; if a broken-and-republished
      // lock now occupies the path with a different inode, leave it (never clobber
      // the new holder). The separate bare `rm` arm applies only when no
      // identity was captured; it is never a fallback after verified release fails.
      //
      // A REAL unlink failure (EIO/EPERM/EROFS) now PROPAGATES rather than being
      // swallowed: `unlinkIfSameInode` returns for the benign outcomes (the file
      // was ours and removed, was already gone, or a different inode now occupies
      // the path → not ours) and THROWS only on a genuine fs error. Swallowing
      // that error would leave our lock on disk still carrying our live same-boot
      // pid, which the next acquirer cannot prove stale → permanent self-brick.
      // Surfacing it is invariant 5 (never silently degrade to a leaked lock).
      if (heldLockStats) {
        await this.unlinkIfSameInode(this.auditWriteLockPath, heldLockStats);
      } else {
        await this.changeAuditPath("remove", this.auditWriteLockPath);
      }
    }
  }

  /** Sweep only dead-pid acquire temps and claim tombs in the authorized audit directory. */
  private async sweepStaleAcquireTempsOnce(lockPath: string): Promise<void> {
    if (this.staleAcquireTempsSwept) return;
    this.staleAcquireTempsSwept = true;
    // Examined entries: one readdir per instance, O(directory size), including entry files.
    // Attempts/deletions: 64 per process; bytes read: none. Live, failed and over-cap residue is NOT bounded.
    try {
      const dir = dirname(lockPath);
      for (const name of await readdir(dir)) {
        // Must match atomicAcquireAuditLock and state_CLAIMED names below: 24 hex = 12 random bytes. Evidence names from retainEvidence are excluded.
        const match = AUDIT_RAW_NAME_GRAMMARS.auditAcquire.pattern.exec(name) ?? AUDIT_RAW_NAME_GRAMMARS.auditClaim.pattern.exec(name);
        if (!match || probePidLiveness(Number(match[1])) !== "dead") continue;
        if (auditLockTempSweepAttempts >= AUDIT_LOCK_TEMP_SWEEP_MAX_ATTEMPTS) {
          if (!auditLockTempSweepCapReported) {
            auditLockTempSweepCapReported = true;
            // SAFETY: residue beyond the process quota requires operator visibility.
            console.error("[audit-log] audit lock temp sweep stopped at 64 unlink attempts; residue remains");
          }
          break;
        }
        // Failures consume quota too, so an unwritable directory cannot amplify attempts.
        auditLockTempSweepAttempts++;
        await this.changeAuditPath("unlink", join(dir, name)).catch(() => undefined);
      }
    } catch { /* Best-effort listing cannot grant lock recovery authority. */ }
  }

  /**
   * Atomically create the audit write lock already carrying its `{pid,
   * acquired_at, uptime_ms, boot_id}` stamp, or throw `EEXIST` if it is already
   * held. Returns the `Stats` (dev+ino) of the published lock so the caller's
   * graceful release can be inode-verified (symmetric with the stale-break path).
   *
   * Drill-found fix (Leg 5, MBA 2026-07-15): the prior acquire did
   * `open(path,"wx")` (which creates the file EMPTY) and only THEN wrote the
   * stamp. A crash / kill -9 / power-loss in that window stranded a 0-byte lock,
   * and `breakStaleAuditLock` (which proves staleness from `pid`/`acquired_at`)
   * cannot clear a content-less file, so the fortress was permanently bricked
   * with a misleading "another writer holds the lock". This closes the window:
   * the fully-stamped payload is written + fsync'd to a temp file first, then
   * `link()`-ed into place. `link` is atomic and fails with EEXIST when the lock
   * already exists (same mutual exclusion as `open(wx)`), so the visible lock
   * file only ever exists WITH its stamp. A crash before the `link` leaves at
   * most an orphan temp file, which is cleaned up here and never consulted by
   * the staleness prover.
   *
   * `boot_id` establishes boot identity; different known ids prove an orphan.
   * A readable `start_token` independently identifies a process instance, so
   * equal tokens protect a live holder even when boot identity is unavailable.
   * Both fields are omitted when their platform sources are unreadable.
   * `uptime_ms` is a monotonic magnitude used only within a proven-same boot
   * for own-pid and self-held age reasoning. Uptime resets on reboot and
   * cannot establish boot identity by itself. Token-less and unreadable-token
   * records retain the base wall-clock fallback when boot identity is unknown.
   */
  private async changeAuditPath(op: "unlink" | "remove", path: string): Promise<void> {
    if (isPrivilegedFilesystemParent()) {
      const change = op === "unlink"
        ? { op, path, base: dirname(path) } as const
        : { op, path, base: dirname(path), recursive: false, force: true } as const;
      await operatorChange(change, this.createOwner ?? filesystemOperator(path));
    } else if (op === "unlink") await unlink(path);
    else await rm(path, { force: true });
  }

  private async moveAuditPath(op: "rename" | "link", path: string, destination: string): Promise<void> {
    if (isPrivilegedFilesystemParent()) await operatorChange({ op, path, base: dirname(path), destination, destinationBase: dirname(destination) }, this.createOwner ?? filesystemOperator(path));
    else if (op === "rename") await rename(path, destination);
    else await link(path, destination);
  }

  private async atomicAcquireAuditLock(lockPath: string): Promise<Stats> {
    // The temp name uses a CRYPTO-RANDOM component (not just pid + time +
    // counter) so it is unpredictable: combined with the O_EXCL (`"wx"`) create
    // below and the operator-owned 0700 audit dir it lives in, an attacker
    // cannot pre-create a symlink at a guessable temp path to redirect the write
    // (CodeQL js/insecure-temporary-file). The pid + counter are retained only
    // for human-readable provenance in a crash-orphan.
    // Must match sweepStaleAcquireTempsOnce in operational/audit-log.ts: pid, base36 counter and 12 random bytes (24 hex).
    const tempPath =
      `${lockPath}${AUDIT_LOCK_ACQUIRE_TEMP_INFIX}${process.pid}.` +
      `${(auditLockTempCounter++).toString(36)}.` +
      `${randomBytes(AUDIT_RAW_NAME_GRAMMARS.auditAcquire.nonceBytes).toString("hex")}${AUDIT_LOCK_ACQUIRE_TEMP_SUFFIX}`;
    let tempCreated = false;
    // Inode identity of the file we publish. `link` is a hard link, so `lockPath`
    // shares the temp's inode: capturing it from the OPEN handle (before close,
    // hence before the link) is race-free: it is exactly the inode `lockPath`
    // will resolve to, with no window for another actor to swap it.
    let publishedStats: Stats | undefined;
    try {
      if (isPrivilegedFilesystemParent()) {
        const uptimeMs = currentUptimeMs();
        const bootId = currentBootId();
        const startToken = await ownProcessStartToken();
        const data = JSON.stringify({ pid: process.pid, acquired_at: new Date().toISOString(),
          ...(startToken !== undefined ? { start_token: startToken } : {}),
          ...(uptimeMs !== undefined ? { uptime_ms: Math.round(uptimeMs) } : {}),
          ...(bootId !== undefined ? { boot_id: bootId } : {}) });
        await operatorChange({ op: "exclusive", path: tempPath, base: dirname(tempPath), mode: 0o600, data }, this.createOwner ?? filesystemOperator(tempPath));
        tempCreated = true;
        const handle = await open(tempPath, constants.O_RDONLY | constants.O_NOFOLLOW);
        try { publishedStats = await handle.stat(); } finally { await handle.close(); }
      } else {
      const handle = await open(tempPath, "wx", 0o600);
      tempCreated = true;
      try {
        await this.applyAuditWriteLockCreateOwner(handle);
        const uptimeMs = currentUptimeMs();
        const bootId = currentBootId();
        const startToken = await ownProcessStartToken();
        await handle.writeFile(
          JSON.stringify({
            pid: process.pid,
            // start_token must match decideStaleAuditLock in operational/audit-log.ts.
            ...(startToken !== undefined ? { start_token: startToken } : {}),
            acquired_at: new Date().toISOString(),
            ...(uptimeMs !== undefined ? { uptime_ms: Math.round(uptimeMs) } : {}),
            ...(bootId !== undefined ? { boot_id: bootId } : {}),
          })
        );
        await handle.sync();
        publishedStats = await handle.stat();
      } finally {
        await handle.close();
      }
      }
      // Atomic publish: EEXIST here means the lock is already held; propagate it
      // so the caller's contention/break loop handles it exactly as before.
      await this.moveAuditPath("link", tempPath, lockPath);
      // Registry identity protects a live local hold even if its record is rewritten in place.
      heldAuditLockInodes.set(auditLockInode(publishedStats!), lockPath);
    } finally {
      if (tempCreated) {
        // The temp name is no longer needed whether the link succeeded, the link
        // threw, or the write/sync/close between them threw: `link` created a
        // second name for the same inode (so `lockPath` keeps it), and every
        // other path leaves only the orphan temp to reclaim. Cleaning up on the
        // whole post-create range (not just after a successful stamp) prevents
        // orphan-temp litter accumulating in the audit dir on partial failures.
        await this.changeAuditPath("unlink", tempPath).catch(() => undefined);
      }
    }
    // Reached only when the link succeeded (any failure above threw); the handle
    // stat always populated publishedStats before the link, so this is defined.
    return publishedStats!;
  }

  private async applyAuditWriteLockCreateOwner(
    handle: AuditLockFileHandle
  ): Promise<void> {
    if (this.createOwner === undefined) return;
    await this.createOwnerChown(handle, this.createOwner);
  }

  /**
   * Remove `lockPath` ONLY if it still resolves to the SAME inode
   * (`dev`+`ino`) captured when this holder acquired it, returning
   * true iff that held file was removed (or had already vanished).
   *
   * This is the holder's existing graceful-release path. Stale recovery uses
   * the separate guarded claim protocol. The holder checks device and inode
   * before unlinking, so an already-replaced lock is left alone. Its existing
   * check-to-unlink syscall window is unchanged by recovery hardening.
   */
  private async unlinkIfSameInode(
    lockPath: string,
    proven: Stats
  ): Promise<boolean> {
    let current: Stats;
    try {
      current = await stat(lockPath);
    } catch (err) {
      const code =
        err instanceof Error && "code" in err
          ? String((err as NodeJS.ErrnoException).code)
          : "";
      // Already gone: another writer removed the proven-stale lock; effectively
      // broken from our perspective. A REAL fs error (EACCES/EIO/…) is NOT
      // "already gone" and must NOT be laundered into a benign `false`: surface
      // it so a caller (esp. the graceful release) never silently treats a lock
      // it could not verify as released (invariant 5: never silently degrade).
      if (code === "ENOENT") return true;
      throw err;
    }
    if (current.dev !== proven.dev || current.ino !== proven.ino) {
      // A different file object now occupies the path (a racing acquirer already
      // broke the stale lock and published a fresh one). Do NOT remove it. This
      // is the one benign `false`: not an error, just "not ours to remove".
      return false;
    }
    // `rm(force)` swallows ENOENT (someone else removed it first → gone, fine)
    // but PROPAGATES a real removal error (EIO/EPERM/EROFS). That propagation is
    // intentional and must reach the caller: a swallowed release failure leaves
    // our lock on disk still carrying our live same-boot pid, which the next
    // acquirer cannot prove stale → permanent self-brick.
    await this.changeAuditPath("remove", lockPath);
    return true;
  }

  /** The boot source is injectable on test instances; process identity remains an independent proof. */
  private currentLockBootId(): string | undefined { return currentBootId(); }

  private async decideStaleAuditLock(lockPath: string, strict = false): Promise<AuditStaleLockDecision> {
    let proven: Stats;
    let bytes: Buffer;
    try {
      const handle = await open(lockPath, "r");
      try {
        // Metadata and bytes must describe one open inode, including the guarded re-read.
        proven = await handle.stat();
        bytes = await handle.readFile();
      } finally { await handle.close(); }
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ENOENT") return { verdict: "absent" };
      if (strict) throw error;
      return { verdict: "in_progress", reason: "unprovable lock" };
    }
    const live = { verdict: "in_progress" as const, reason: "live or unprovable lock" };
    const stale = (reason: string): AuditStaleLockDecision => ({ verdict: "stale", reason, proven, bytes });
    // Row 0: no age, boot, token or liveness proof may break a registered local hold.
    if (heldAuditLockInodes.has(auditLockInode(proven))) return live;
    let holderPid: number | undefined;
    let acquiredAtMs: number | undefined;
    let lockUptimeMs: number | undefined;
    let lockBootId: string | undefined;
    let lockStartToken: string | undefined;
    try {
      const parsed = JSON.parse(bytes.toString("utf8"));
      if (typeof parsed.pid === "number" && Number.isSafeInteger(parsed.pid) && parsed.pid > 0) holderPid = parsed.pid;
      if (typeof parsed.acquired_at === "string") {
        const stamp = Date.parse(parsed.acquired_at);
        if (Number.isFinite(stamp)) acquiredAtMs = stamp;
      }
      if (typeof parsed.uptime_ms === "number" && Number.isFinite(parsed.uptime_ms)) lockUptimeMs = parsed.uptime_ms;
      if (typeof parsed.boot_id === "string" && parsed.boot_id.length > 0) lockBootId = parsed.boot_id;
      // start_token must match atomicAcquireAuditLock in operational/audit-log.ts; compare exact bytes, never dates.
      // Shape must match isProcessStartToken in process-start-token.ts; an unknown encoding is not pid-reuse evidence.
      if (isProcessStartToken(parsed.start_token)) lockStartToken = parsed.start_token;
    } catch { /* Nonempty malformed records carry no additional staleness proof. */ }
    const currentBoot = this.currentLockBootId();
    // Equal identities of the same recognized kind prove one boot; only differing UUIDs prove a reboot.
    const holderBootKind = auditBootIdentityKind(lockBootId);
    const currentBootKind = auditBootIdentityKind(currentBoot);
    const knownBoot = holderBootKind === "uuid" && currentBootKind === "uuid";
    const sameBoot = holderBootKind !== "unknown" && holderBootKind === currentBootKind && lockBootId === currentBoot;
    // Row 1: a different known boot proves an orphan independently of reused pids.
    if (knownBoot && !sameBoot) return stale("different_boot");
    const currentUptime = currentUptimeMs();
    const ourStartUptime = currentUptime !== undefined ? currentUptime - process.uptime() * 1000 : undefined;
    const bootTimeMs = currentBootTimeMs();
    const predatesBoot = acquiredAtMs !== undefined && bootTimeMs !== undefined && acquiredAtMs < bootTimeMs;
    if (holderPid === process.pid) {
      const ownToken = lockStartToken !== undefined ? await ownProcessStartToken() : undefined;
      if (lockStartToken !== undefined && ownToken !== undefined) {
        // Row 2: exact identity wins over wall-clock proofs, even without a boot id.
        if (lockStartToken !== ownToken) return stale("reused_self_pid");
      } else if (sameBoot && lockUptimeMs !== undefined && ourStartUptime !== undefined) {
        // Row 3: uptime resets at reboot, so only proven same-boot uptime establishes our start.
        if (lockUptimeMs < ourStartUptime - AUDIT_LOCK_MONO_UPTIME_TOLERANCE_MS) return stale("reused_self_pid");
      } else {
        // Row 4 retains both base wall proofs when an exact identity is unavailable.
        const processStart = currentProcessStartMs();
        if (predatesBoot || (acquiredAtMs !== undefined && processStart !== undefined && acquiredAtMs < processStart)) return stale("proven_stale");
      }
      // Row 5: leaked-release recovery retains the base same-boot monotonic age bound.
      if (sameBoot && lockUptimeMs !== undefined && currentUptime !== undefined && ourStartUptime !== undefined) {
        const heldForMs = currentUptime - lockUptimeMs;
        if (heldForMs > this.selfHeldStaleLockMs + AUDIT_LOCK_MONO_UPTIME_TOLERANCE_MS) {
          return { verdict: "stale", reason: "self_held_stale_forced_release", proven, bytes, heldForMs: Math.max(0, Math.round(heldForMs)), holderPid };
        }
      }
      return live;
    }
    const liveness = holderPid !== undefined ? probePidLiveness(holderPid) : "unknown";
    // Row 6: only a definite ESRCH proves death.
    if (liveness === "dead") return stale("dead_holder");
    if (holderPid !== undefined && lockStartToken !== undefined) {
      const token = await readProcessStartToken(holderPid);
      if (token !== undefined) {
        // Row 7: readable identity decides before any clock-derived evidence.
        return lockStartToken !== token ? stale("start_token_differs") : live;
      }
    }
    // Row 8 protects a live same-boot foreign holder; unknown liveness adds no proof.
    if (sameBoot && holderPid !== undefined) return live;
    // Row 9 preserves the base reboot proof when either identity token is unavailable.
    if (predatesBoot) return stale("proven_stale");
    // Row 10 applies only to genuinely empty locks, never malformed content.
    if (proven.size === 0 && ((bootTimeMs !== undefined && proven.mtimeMs < bootTimeMs) || Date.now() - proven.mtimeMs > this.idlessStaleLockMs)) return stale("proven_stale");
    // Row 11: no evidence of staleness means an operator must resolve contention.
    return live;
  }

  private async breakStaleAuditLock(lockPath: string, deadline = this.monotonicNow() + AUDIT_WRITE_LOCK_TIMEOUT_MS): Promise<boolean> {
    const decision = await this.decideStaleAuditLock(lockPath);
    if (decision.verdict === "absent") return true;
    if (decision.verdict !== "stale") return false;
    let runtimeRoot = this.testAuditGuardLockRoot ?? "unresolved audit guard root";
    let rollbackTomb: string | undefined;
    let rollbackIdentity: Stats | undefined;
    let retainedEvidenceReported = false;
    const retainEvidence = async (tomb: string): Promise<string> => {
      // Must remain excluded by sweepStaleAcquireTempsOnce's strict claim pattern: evidence belongs to the operator even after this pid dies.
      const evidence = `${lockPath}${AUDIT_RAW_NAME_GRAMMARS.auditEvidence.infix}${tomb.slice(`${lockPath}${AUDIT_RAW_NAME_GRAMMARS.auditClaim.infix}`.length)}`;
      await this.moveAuditPath("rename", tomb, evidence);
      if (!retainedEvidenceReported) {
        retainedEvidenceReported = true;
        // SAFETY: restore refusal must be loud once, even when primary and rollback links both need retention.
        console.error(`[audit-log] audit lock claim restore refused; keeping ${evidence} and successor ${lockPath}`);
      }
      return evidence;
    };
    try {
      runtimeRoot = this.testAuditGuardLockRoot ?? custodyLocks.resolveAuditGuardRuntimeRoot(
        process.getuid!(), process.platform,
        process.platform === "darwin" ? await custodyLocks.auditGuardDarwinUserTempDir() : undefined,
      );
      // state_GUARDED: all removal reasons share this one serialized claim protocol.
      const removed = await custodyLocks.withPathLock(dirname(lockPath), ".audit-write.lock.guard", async lease => {
        lease.assertHeld();
        const guarded = await this.decideStaleAuditLock(lockPath, true);
        if (guarded.verdict === "absent") return true;
        if (guarded.verdict !== "stale") return false;
        // Must match sweepStaleAcquireTempsOnce: 24 hex = 12 random bytes, distinct from acquire temps.
        const tomb = `${lockPath}${AUDIT_RAW_NAME_GRAMMARS.auditClaim.infix}${process.pid}.${randomBytes(AUDIT_RAW_NAME_GRAMMARS.auditClaim.nonceBytes).toString("hex")}${AUDIT_RAW_NAME_GRAMMARS.auditClaim.suffix}`;
        lease.assertHeld();
        await this.moveAuditPath("rename", lockPath, tomb);
        const restoreClaim = async (): Promise<void> => {
          // Restore after a failed verification preserves custody; a mismatch is reachable only through an out-of-protocol actor (an old binary during rollout).
          try { await this.moveAuditPath("link", tomb, lockPath); }
          catch (error) {
            if ((error as NodeJS.ErrnoException).code === "EEXIST") {
              await retainEvidence(tomb);
            }
            throw error;
          }
          // state_RESTORED: the lock name is present before the tomb name is removed.
          await this.changeAuditPath("unlink", tomb);
        };
        let matches: boolean;
        try {
          // state_CLAIMED: the renamed inode AND exact bytes must still be the evidence we decided.
          const handle = await open(tomb, "r");
          try {
            const claimed = await handle.stat();
            const claimedBytes = await handle.readFile();
            matches = claimed.dev === guarded.proven.dev && claimed.ino === guarded.proven.ino && claimedBytes.equals(guarded.bytes);
          } finally { await handle.close(); }
          lease.assertHeld();
          if (matches) {
            // Keep the verified inode recoverable until guard release succeeds; must match the claim-tomb pattern in sweepStaleAcquireTempsOnce.
            const recovery = `${lockPath}${AUDIT_RAW_NAME_GRAMMARS.auditClaim.infix}${process.pid}.${randomBytes(AUDIT_RAW_NAME_GRAMMARS.auditClaim.nonceBytes).toString("hex")}${AUDIT_RAW_NAME_GRAMMARS.auditClaim.suffix}`;
            await this.moveAuditPath("link", tomb, recovery);
            rollbackTomb = recovery;
            rollbackIdentity = guarded.proven;
          }
        } catch (cause) {
          // A failed claim read or lost guard grants no removal authority; restore before propagating.
          await restoreClaim();
          throw cause;
        }
        if (!matches) {
          await restoreClaim();
          return false;
        }
        if (guarded.reason === "self_held_stale_forced_release") {
          // SAFETY: retain the base stderr line and event before forced removal.
          console.error(`[audit-log] AUDIT-WRITE-LOCK-RECOVERY reason=self_held_stale_forced_release lock=${lockPath} held_for_ms=${guarded.heldForMs} pid=${guarded.holderPid}`);
          this.recordWriteLockRecoveryEvent({ reason: "self_held_stale_forced_release", lockPath });
        }
        try { await this.changeAuditPath("unlink", tomb); }
        catch (cause) {
          // A failed unlink must leave the lock reachable at its original name.
          await restoreClaim();
          throw cause;
        }
        return true;
      }, {
        kernelBacked: true,
        // Must match runtimeRoot, expectedDirOwnerUid and monotonicDeadlineMs in storage/cross-process-lock.ts.
        // Guard name must match the rendezvous child in test/operational/audit-log-guard-rendezvous-child.ts.
        runtimeRoot, operator: this.createOwner, expectedDirOwnerUid: auditGuardExpectedDirOwnerUid(this.auditAuthorityUid()!, this.createOwner),
        scaffold: false, monotonicDeadlineMs: deadline, __testMonotonicNow: this.monotonicNow,
      });
      // state_COMMITTED: the guarded removal AND guard release succeeded; discard only the restoration link.
      if (rollbackTomb !== undefined) await this.changeAuditPath("unlink", rollbackTomb);
      rollbackTomb = undefined;
      return removed;
    } catch (caught) {
      let cause: unknown = caught;
      if (rollbackTomb !== undefined) {
        try {
          try { await this.moveAuditPath("link", rollbackTomb, lockPath); }
          catch (restoreError) {
            if ((restoreError as NodeJS.ErrnoException).code !== "EEXIST") throw restoreError;
            const current = await stat(lockPath);
            // A prior restoration may already have relinked this inode; a different successor must retain both names.
            if (current.dev !== rollbackIdentity!.dev || current.ino !== rollbackIdentity!.ino) {
              rollbackTomb = await retainEvidence(rollbackTomb);
              throw restoreError;
            }
          }
          // state_RESTORED after release failure: unlink only the redundant tomb, never a successor.
          await this.changeAuditPath("unlink", rollbackTomb);
        } catch (restoreError) {
          cause = new AggregateError([cause, restoreError], `audit lock recovery failed and restoration is obstructed at ${rollbackTomb}`, { cause });
        }
      }
      // One boundary normalizes probe, claim, holder-loss and release failures without hiding their obstruction.
      if ((cause instanceof custodyLocks.CrossProcessLockError && cause.kind === "contention") || this.monotonicNow() >= deadline) throw new AuditLockContentionError(lockPath, "guard acquisition budget exhausted");
      throw new AuditLockRecoveryUnavailableError(lockPath, runtimeRoot, process.getuid?.(), cause);
    }
  }

  /** Check the authenticated head against one body or an already verified starting point before adoption. */
  private async assertWriterHeadAnchorBinding(
    head: HeadAnchorReadResult,
    keys: string[],
    boundary: AuditStoreSplitBoundary | undefined,
    signal: AuditWriteLockAbortSignal,
  ): Promise<void> {
    if (head.status !== "valid") return;
    const sequence = head.highest_sequence;
    // A valid boundary authenticates the region below its sealed tip without reading sealed bodies.
    if (boundary && sequence < boundary.sealed_tip_sequence) return;
    let hash: string | undefined;
    // Must match loadPersistedEntries: the legacy root was recomputed by the successful load, never inferred from entry count alone.
    if (boundary && sequence === boundary.sealed_tip_sequence) {
      hash = boundary.sealed_tip_entry_hash;
    } else if (this.verifiedLegacyCount > 0 && sequence === this.verifiedLegacyCount) {
      hash = this.verifiedLegacyRoot;
    } else {
      const key = keys.find(key => parseEntryKeySequence(key) === sequence);
      if (key !== undefined) {
        // The head was already read by discovery; binding adds at most one entry-body read and no chain scan.
        const raw = await this.storage.read(AUDIT_NAMESPACE, key);
        this.assertAuditWriteLockActive(signal);
        let parsed: unknown;
        try { parsed = raw === null ? undefined : JSON.parse(bytesToString(raw)); } catch { /* Shape refusal below. */ }
        if (isPersistedAuditEnvelopeV2(parsed) && parsed.sequence === sequence) {
          hash = computeAuditEntryHash({
            sequence: parsed.sequence,
            prev_hash: parsed.prev_hash,
            timestamp: parsed.timestamp,
            encrypted_payload_bytes: parsed.encrypted_payload_bytes,
            schema_version: parsed.schema_version,
            ...(parsed.signed_checkpoint_high_water !== undefined
              ? { signed_checkpoint_high_water: parsed.signed_checkpoint_high_water }
              : {}),
          });
          // Discovery adopts the stored hash, so that field must agree with the digest bound to the head.
          if (hash !== parsed.entry_hash) {
            throw new AuditIntegrityError([{
              kind: "entry_hash_mismatch",
              sequence,
              expected: hash,
              actual: parsed.entry_hash,
              message: `audit named entry hash mismatch at sequence ${sequence}`,
            }]);
          }
        } else {
          throw new AuditIntegrityError([{
            kind: raw === null ? "entry_unreadable" : "entry_malformed",
            sequence,
            message: raw === null
              ? `audit head anchor named entry at sequence ${sequence} is absent`
              : `audit head anchor named entry at sequence ${sequence} is malformed`,
          }]);
        }
      } else {
        const rotation = await this.loadRotationAnchor([]);
        this.assertAuditWriteLockActive(signal);
        if (rotation.status === "valid" && sequence === rotation.base_sequence - 1) {
          hash = rotation.base_prev_hash;
        } else if (sequence > Math.max(
          boundary?.sealed_tip_sequence ?? 0,
          this.verifiedLegacyCount,
          rotation.status === "valid" ? rotation.base_sequence - 1 : 0,
        )) {
          // A missing named entry inside the walked region is a gap, matching verifyChainedEntries's refusal.
          throw new AuditIntegrityError([{
            kind: "sequence_gap_or_reorder",
            sequence,
            message: `audit head anchor named entry at sequence ${sequence} is absent`,
          }]);
        }
      }
    }
    // The entry the anchor names must carry the anchor's hash before any write that extends the chain.
    if (hash !== undefined && hash !== head.head_hash) {
      throw new AuditIntegrityError([{
        kind: "tail_anchor_invalid",
        sequence,
        expected: head.head_hash,
        actual: hash,
        message: `audit head anchor hash does not match the named entry at sequence ${sequence}`,
      }]);
    }
  }

  private async freshenChainStateFromDisk(signal: AuditWriteLockAbortSignal): Promise<{
    keys: string[]; sequence: number; prevHash: string;
  }> {
    const outcome = await this.readLatestPersistedChainState(signal);
    // A late evidence read has no authority to publish allocation, history or a sealed floor.
    this.assertAuditWriteLockActive(signal);
    switch (outcome.status) {
      case "unknown": throw new AuditChainStateUnknownError(outcome.cause);
      case "found":
        if (outcome.sequence + 1 >= this.nextSequence) {
          // Shared discovery must not write ownHighestPersistedSequence; it does not establish this instance's writes.
          this.nextSequence = outcome.sequence + 1;
          this.lastEntryHash = outcome.hash;
        }
        // Must match persistChainedEntry and loadPersistedEntries: only actual V2 observations raise this high-water mark.
        this.knownV2HighWater = Math.max(this.knownV2HighWater, outcome.sequence);
        break;
      case "empty_suffix":
        // The current authenticated boundary seeds the first suffix; the RAM window may retain a gap.
        // Shared discovery must not write ownHighestPersistedSequence; it does not establish this instance's writes.
        this.nextSequence = outcome.sequence + 1;
        this.lastEntryHash = outcome.hash;
        break;
      case "candidates_unusable":
      case "baseline":
        break;
      default: {
        const unreachable: never = outcome;
        throw new Error(`unhandled audit discovery outcome: ${unreachable}`);
      }
    }
    // Every continuing outcome preserves the lifetime trusted floor, including a usable tail.
    this.cachedSealedTip = Math.max(this.cachedSealedTip, outcome.sealedFloor);
    // Capture the position here, with no await after it is settled: a lock-free reload may publish an older one
    // before the caller resumes, and an entry must be chained from the tip this discovery established.
    return { keys: outcome.keys, sequence: this.nextSequence, prevHash: this.lastEntryHash };
  }

  /**
   * Drill-found lock-hold fix (Mini1 fortress drill, 2026-07-12): this used to
   * read-and-parse EVERY persisted entry to find the max sequence, on every
   * single append, HELD INSIDE the cross-process `withAuditWriteLock`. On a
   * non-trivial log that made each append's lock hold time O(n), and under
   * concurrent writers (egress-probe timer, heartbeats, reload, flow
   * decisions) the queue backed up past `AUDIT_WRITE_LOCK_TIMEOUT_MS` (5s),
   * exactly the contention window the drill observed, starving flow-decision
   * writes with `AuditLockContentionError`.
   *
   * The consumer sorts the complete names-only snapshot with compareAuditKeys,
   * preserving prior list order except for the total-order tie break on
   * noncanonical suffixes described at compareAuditKeys. Entry keys
   * embed fixed-width sequence prefixes; legacy keys are skipped in memory.
   * Walking backward from the tail and stopping at the first
   * entry that parses as a valid envelope makes the common case O(1) instead
   * of O(n); a run of malformed/torn trailing entries costs more, but never
   * more than the prior full scan (fail-safe: this can never see fewer
   * candidates than necessary to find a valid one, matching the previous
   * "scan until you find a real entry" behavior exactly).
   */
  private async readLatestPersistedChainState(signal: AuditWriteLockAbortSignal): Promise<AuditDiscoveryOutcome> {
    let keys: string[] = [];
    try {
      const splitBoundary = await this.loadSplitBoundary();
      this.assertAuditWriteLockActive(signal);
      const boundary = splitBoundary.status === "valid" ? splitBoundary.boundary : undefined;
      const sealedFloor = boundary?.sealed_tip_sequence ?? 0;
      // Must match loadPersistedEntries and persistChainedEntry: sample the head before listing entries.
      const head = await this.loadHeadAnchor([], boundary !== undefined);
      this.assertAuditWriteLockActive(signal);
      // Keep the names-only capability and exact entry-prefix fallback pinned by audit-listing-call-sites.test.ts.
      keys = typeof this.storage.listKeys === "function"
      ? await this.storage.listKeys(AUDIT_NAMESPACE)
      : (await this.storage.list(AUDIT_NAMESPACE, "entry-")).map((meta) => meta.key);
      this.assertAuditWriteLockActive(signal);
      keys.sort(compareAuditKeys);
      const bound = async (outcome: AuditDiscoveryOutcome): Promise<AuditDiscoveryOutcome> => {
        try {
          await this.assertWriterHeadAnchorBinding(head, keys, boundary, signal);
        } catch (cause) {
          // A completed binding read cannot authorize adoption after the write lease ends.
          this.assertAuditWriteLockActive(signal);
          // Lenient mode keeps base adoption so operator recovery commands and an operator-overridden daemon keep working.
          // Lenient logs are constructed only by operator commands and reporters; MCP and tool composition constructs strict logs.
          // The reviewed file set must match test/structure/audit-construction-sites.test.ts.
          if (this.integrityMode === "strict") throw cause;
          const findings: readonly AuditIntegrityFinding[] = cause instanceof AuditIntegrityError
            ? cause.findings
            : [{ kind: "storage_unavailable", message: "audit head anchor binding evidence could not be read" }];
          for (const finding of findings) {
            // Retain the first finding per kind so repeated recovery appends cannot grow the report without bound.
            if (!this.integrityFindings.some(existing => existing.kind === finding.kind)) {
              this.integrityFindings.push(finding);
            }
          }
        }
        return outcome;
      };
      let knownTipBodySurvives = false;
      for (let i = keys.length - 1; i >= 0; i--) {
        const key = keys[i]!;
        if (!key.startsWith("entry-")) continue;
        const sequence = parseEntryKeySequence(key);
        // Never read sealed bodies, even to manufacture evidence that the known tip survived.
        if (sequence !== null && sequence <= sealedFloor) break;
        const raw = await this.storage.read(AUDIT_NAMESPACE, key);
        this.assertAuditWriteLockActive(signal);
        if (raw === null) continue;
        if (sequence === this.knownV2HighWater) knownTipBodySurvives = true;
        let parsed: unknown;
        try { parsed = JSON.parse(bytesToString(raw)); } catch { continue; }
        if (!isPersistedAuditEnvelopeV2(parsed)) continue;
        // D0 keeps shape-based discovery, but a newer authenticated head cannot be overwritten by a lower adopted tip.
        const adoptedTip = Math.max(this.nextSequence - 1, parsed.sequence);
        if (head.status === "valid" && head.highest_sequence > adoptedTip) return { status: "unknown", keys };
        return await bound({ status: "found", keys, sequence: parsed.sequence, hash: parsed.entry_hash, sealedFloor });
      }
      const unknown = (cause?: unknown): AuditDiscoveryOutcome => ({ status: "unknown", keys, cause });
      const tip = this.nextSequence - 1;
      const known = this.knownV2HighWater;
      const candidates = keys.map(parseEntryKeySequence).filter((sequence): sequence is number => sequence !== null && sequence > sealedFloor);
      // D1: exhaustion-only evidence never defeats D0; disabled consultation never probes daemon namespaces.
      if (splitBoundary.status === "invalid") return unknown();
      if (head.status === "invalid") return unknown(head.cause);
      if (this.consultSplitBoundary && this.filesystemCapabilities && splitBoundary.status === "absent") {
        const migrated = await this.daemonMigrationMarkerExists();
        this.assertAuditWriteLockActive(signal);
        if (migrated) return unknown();
      }
      let suffix: AuditMarkerReadResult = { status: "absent" };
      if (boundary) {
        suffix = await this.readPostSplitSuffixMarker();
        this.assertAuditWriteLockActive(signal);
        if (suffix.status === "unreadable") return unknown(suffix.cause);
      }
      let establishment: AuditEstablishmentEvidence | undefined;
      // A boundary cannot explain a missing suffix head; at floor zero no sealed head can explain a permission denial either.
      const boundaryNeedsEstablishment = boundary !== undefined &&
        (head.status === "absent" || (sealedFloor === 0 && head.status === "unreadable_sealed"));
      if (boundaryNeedsEstablishment || (!boundary && candidates.length === 0 && known === 0)) {
        establishment = await this.isEstablishedAuditStore(false);
        this.assertAuditWriteLockActive(signal);
        if (establishment.unreadable) return unknown(establishment.cause); // D1
        // D12: retained establishment contradicts an empty suffix when its head cannot account for that history.
        if (boundaryNeedsEstablishment && establishment.established) return unknown();
      }
      // D2: the prior trusted floor cannot be erased; authenticated equal-tip fields must describe the cached chain.
      if (this.cachedSealedTip > sealedFloor || tip < known ||
          (boundary && sealedFloor === tip && boundary.sealed_tip_entry_hash !== this.lastEntryHash) ||
          (head.status === "valid" && head.highest_sequence === tip && head.head_hash !== this.lastEntryHash) ||
          (boundary && head.status === "valid" && head.highest_sequence === sealedFloor && head.head_hash !== boundary.sealed_tip_entry_hash) ||
          (boundary && known <= sealedFloor && tip > sealedFloor)) return unknown();
      // D3/D4: retained authenticated head and suffix proof outrank malformed candidates.
      if (head.status === "valid" && head.highest_sequence > Math.max(sealedFloor, tip)) return unknown();
      if (boundary && suffix.status === "present") return unknown();
      // D5/D6: names cannot explain unseen history or substitute for the body of a known tip.
      if (candidates.some(sequence => sequence > known)) return unknown();
      if (known > sealedFloor && !knownTipBodySurvives) return unknown();
      // D7: suppress a sealed anchor's permission error only for a demonstrably empty suffix.
      if (head.status === "unreadable_sealed" && !(boundary && suffix.status === "absent" && candidates.length === 0 && known <= sealedFloor)) return unknown(head.cause);
      // D8 retains the cached tip without adopting disk metadata; D2 already checked its equal-sequence head binding.
      if (candidates.length > 0) return { status: "candidates_unusable", keys, sealedFloor }; // D8
      if (boundary) return await bound({ status: "empty_suffix", keys, sealedFloor, sequence: sealedFloor, hash: boundary.sealed_tip_entry_hash }); // D9
      if (known === 0 && this.verifiedLegacyCount === 0 && tip === 0 && establishment?.established === false && this.lastEntryHash === AUDIT_CHAIN_GENESIS) {
        return { status: "baseline", keys, sealedFloor }; // D10
      }
      if (known === 0 && this.verifiedLegacyCount > 0 && tip === this.verifiedLegacyCount && this.lastEntryHash === this.verifiedLegacyRoot &&
          (head.status === "absent" || (head.status === "valid" && head.highest_sequence <= this.verifiedLegacyCount))) {
        return { status: "baseline", keys, sealedFloor }; // D11
      }
      return unknown(); // D12: unexplained establishment is never a clean baseline.
    } catch (cause) {
      // Acquisition and hold deadlines keep their own types even if an evidence read settles after abort.
      this.assertAuditWriteLockActive(signal);
      // Binding refusals retain the same class as strict load, including checkpoint-only adoption.
      if (cause instanceof AuditIntegrityError) throw cause;
      return { status: "unknown", keys, cause };
    }
  }

  private async writeAuditEntryBytes(
    key: string,
    persistedBytes: Uint8Array
  ): Promise<void> {
    if (this.filesystemCapabilities) {
      await this.filesystemCapabilities.writeDurable(
        AUDIT_NAMESPACE,
        key,
        persistedBytes
      );
      return;
    }
    await this.storage.write(AUDIT_NAMESPACE, key, persistedBytes);
  }

  /**
   * Decrypt an audit entry payload: current epoch key first, then prior
   * custody-epoch keys (master rotations, F7). GCM authentication decides;
   * the original failure propagates when nothing matches — never a weaker
   * path (#5). The epoch list is loaded at most once per instance; a
   * missing/invalid epoch record yields no keys, so prior-epoch entries
   * surface as `entry_decrypt_failed` findings (fail closed).
   */
  private async decryptEntryPayload(
    encrypted: EncryptedPayload
  ): Promise<Uint8Array> {
    try {
      return decrypt(encrypted, this.encryptionKey);
    } catch (primaryErr) {
      if (this.epochKeysCache === null) {
        // Source has one lazy key-set load and no reload; invalidate at that transition
        // so any future reload here cannot reuse summaries verified under older keys.
        this.verificationCache.clear();
        this.epochKeysCache = await readAuditEpochKeys(this.storage, {
          epochWrapKey: this.epochWrapKey,
          epochMacKey: this.epochMacKey,
        });
      }
      for (const epochKey of this.epochKeysCache) {
        try {
          return decrypt(encrypted, epochKey);
        } catch {
          // Try the next epoch; GCM authentication decides.
        }
      }
      throw primaryErr;
    }
  }

  private readPersistedEntryBodies(
    metas: readonly StorageEntryMeta[],
  ): AsyncGenerator<{ meta: StorageEntryMeta; outcome: AuditBodyReadOutcome }> {
    return streamPersistedEntryBodies(this.storage, AUDIT_NAMESPACE, metas);
  }

  /**
   * Decrypt + strict-verify the full surviving chain.
   *
   * Memory contract (the daemon-OOM-on-a-large-log fix): the full decrypted
   * chain is NEVER simultaneously resident. Each chained entry is decrypted to
   * (a) prove it decrypts (the `entry_decrypt_failed` integrity check) and
   * (b) be handed to the streaming `consumer` when one drives this pass, OR slid
   * into the bounded recent-entry window otherwise; either way the decrypted
   * payload is then released. The full-chain structures we retain
   * (`chainedEntries`, `legacyRawEntries`, `this.chainEntries`) carry only cheap
   * envelope / raw-byte metadata (sequence, entry_hash, prev_hash, key), so a
   * large on-disk log no longer allocates its whole multi-GB decrypted payload
   * set per reload. Verification coverage is unchanged: every entry is still
   * decrypted, hash-checked, chain-walked, and anchor/checkpoint-covered.
   *
   * When a `consumer` is supplied (transparency emitter / against-log recount /
   * workload replay) each decrypted chained entry streams to it in ascending
   * chain-sequence order (listing order is sequence order because keys carry a
   * zero-padded sequence, the same invariant the chain walk already relies on)
   * and the non-streaming window is left untouched for the other callers. The
   * chain is still verified AFTER the decrypt loop; in strict mode any tamper
   * finding makes the caller throw `AuditIntegrityError`, discarding whatever the
   * consumer accumulated (it folds incrementally, never persisting until the
   * verified pass returns clean), so a tampered log never yields a usable result.
   */
  private async loadPersistedEntries(
    consumer?: VerifiedChainConsumer
  ): Promise<void> {
    const findings: AuditIntegrityFinding[] = [];
    const cleanThisPass = new BoundedVerificationEntries<VerifiedEntrySummary>(this.verifyCacheMaxEntries);
    // Cheap full-chain metadata only; no decrypted payloads retained here.
    const legacyRawEntries: Array<{ key: string; raw: Uint8Array }> = [];
    const chainedEntries: Array<{
      key: string;
      envelope: PersistedAuditEnvelopeV2;
    }> = [];
    let highestObservedV2: Pick<PersistedAuditEnvelopeV2, "sequence" | "entry_hash"> | undefined;
    const observeV2 = (envelope: Pick<PersistedAuditEnvelopeV2, "sequence" | "entry_hash">): void => {
      // Listing order is not envelope order; every V2 observation constrains allocation even if payload verification fails.
      if (!highestObservedV2 || envelope.sequence >= highestObservedV2.sequence) {
        highestObservedV2 = { sequence: envelope.sequence, entry_hash: envelope.entry_hash };
      }
    };
    // Bounded recent-entry window built during the streaming decrypt for the
    // non-streaming callers (query / posture / append). Only the newest
    // `maxInMemoryEntries` decrypted entries are kept; older payloads are dropped
    // as the window slides, so a large chain never materializes its full
    // decrypted set. A streaming `consumer` keeps NO window; it already received
    // every chained entry in order.
    const windowCap = this.maxInMemoryEntries;
    const recentEntries: AuditEntry[] = [];
    const recentChained: Array<{ sequence: number; entry_hash: string }> = [];
    const recentLegacyKeys: string[] = [];
    const pushWindow = (
      entry: AuditEntry,
      chained: { sequence: number; entry_hash: string } | null,
      legacyKey?: string
    ): void => {
      if (consumer) return; // streaming consumer keeps no window
      recentEntries.push(entry);
      if (chained) recentChained.push(chained);
      else if (legacyKey !== undefined) recentLegacyKeys.push(legacyKey);
      // Trim the OLDEST entries from the front in lockstep with their aligned
      // chained twins (legacy entries, which have no chained twin, are dropped
      // first) so `recentEntries.length - recentChained.length` stays equal to
      // the surviving legacy count (the same alignment invariant the append
      // path's trimInMemoryRetention preserves).
      const overflow = recentEntries.length - windowCap;
      if (overflow > 0) {
        const legacyResident = recentEntries.length - recentChained.length;
        recentEntries.splice(0, overflow);
        recentLegacyKeys.splice(0, Math.min(overflow, legacyResident));
        const chainedDropped = Math.max(0, overflow - legacyResident);
        if (chainedDropped > 0) recentChained.splice(0, chainedDropped);
      }
    };

    try {
      // F2 Option A: resolve the split-boundary FIRST, before any read. The
      // resolver (BLOCKER-1/2 hardening, 2026-07-14) surfaces a
      // `split_boundary_invalid` / `split_boundary_missing` finding and sets
      // `suppressTofu` for a present-but-invalid or deleted-after-migration
      // boundary (fail closed), and yields the effective sealed tip (the MAC'd
      // tip only when the boundary is VALID; 0 otherwise, so an untrusted
      // boundary never filters the region). When valid, filter out every
      // `entry-*` key at or below the sealed tip (parsed from the unencrypted
      // key itself) so this never reads a legacy entry an armed box's operator
      // uid cannot open; a key with no parseable sequence (pre-V2 legacy) is
      // left to the existing legacy-entry path below.
      const {
        boundary: splitBoundary,
        effectiveSealedTip,
        suppressTofu,
      } = await this.resolveSplitBoundaryForLoad(findings);
      // F2 Finding 1: remember the trusted sealed tip so the append path can
      // classify a post-split suffix entry without re-reading the boundary.
      // Must match freshenChainStateFromDisk: a failed or lenient load cannot erase a previously trusted floor.
      this.cachedSealedTip = Math.max(this.cachedSealedTip, effectiveSealedTip);
      // ORDERING INVARIANT (must match the entry-then-anchor write order in
      // `persistChainedEntry`): sample the MAC'd head anchor BEFORE listing the
      // entries. The property this buys is narrow, so claim it precisely: a
      // LEGITIMATE append writes its entry file first and its anchor second, so
      // an anchor read here can only name an entry that was already on disk. It
      // does NOT promise the listing taken below still contains that entry — a
      // delete or rollback landing between the two reads removes it — and that
      // must fail closed: `verifyHeadAnchor` checks both the surviving sequence
      // floor and the hash supplied by the verified source at the named sequence.
      // Floor/hash mismatches produce `tail_anchor_invalid`; in-range absence
      // already produces a chain-gap finding.
      // What the early sample removes is only the FALSE verdict: reading the
      // anchor after the listing (the pre-2026-08-05 order) let an append that
      // landed mid-pass raise a floor the just-taken listing could not reach,
      // reporting a healthy concurrent writer as tail truncation. Sampling
      // EARLIER never weakens the guard, because an append after the sample only
      // makes the anchor a lower floor, and an older floor is still a floor.
      const headAnchor = await this.loadHeadAnchor(
        findings,
        splitBoundary.status === "valid"
      );
      const seedGeneration = this.retentionGeneration;
      const storedEntriesRaw = await this.storage.list(AUDIT_NAMESPACE);
      // BLOCKER-1: with a valid boundary, prove from the LISTING that the sealed
      // region is complete (gap-free run ending at the tip). This catches
      // deletion of sealed entries even when their contents are unreadable, so
      // `getIntegrityFindings()` (hence `audit-findings`) no longer reports a
      // deleted/truncated sealed prefix as clean.
      if (splitBoundary.status === "valid") {
        this.checkSealedPrefixCompleteness(
          storedEntriesRaw,
          effectiveSealedTip,
          splitBoundary.boundary.sealed_base_sequence,
          findings
        );
      }
      const storedEntries =
        effectiveSealedTip > 0
          ? storedEntriesRaw.filter((meta) => {
              const seq = parseEntryKeySequence(meta.key);
              return seq === null || seq > effectiveSealedTip;
            })
          : storedEntriesRaw;
      // Admission follows the head and listing samples so every captured body belongs to this pass.
      for await (const { meta, outcome } of this.readPersistedEntryBodies(storedEntries)) {
        let raw: Uint8Array | null;
        try {
          if (outcome.state === "faulted") throw outcome.error;
          raw = outcome.raw;
        } catch (err) {
          findings.push({
            kind: "entry_unreadable",
            key: meta.key,
            message: `audit entry ${meta.key} could not be read: ${failureMessage(err)}`,
          });
          continue;
        }
        if (!raw) {
          findings.push({
            kind: "entry_unreadable",
            key: meta.key,
            message: `audit entry ${meta.key} disappeared during load`,
          });
          continue;
        }

        // Exact read bytes are the only cache key; metadata never authenticates an entry.
        const byteKey = sha256Hex(raw);
        const cached = consumer ? undefined : this.verificationCache.get(byteKey);
        if (cached) {
          observeV2(cached);
          cleanThisPass.retain(byteKey, cached);
          // Must match verifyCheckpoints entries: cached envelopes have empty ciphertext and cannot be rehashed.
          // Chain metadata must not retain decrypted entries after the bounded window evicts them.
          const { entry: _entry, ...metadata } = cached;
          chainedEntries.push({ key: meta.key, envelope: { ...metadata, encrypted_payload_bytes: "" } });
          pushWindow(cached.entry, cached);
          continue;
        }
        let parsed: unknown;
        try {
          parsed = JSON.parse(bytesToString(raw));
        } catch {
          findings.push({
            kind: "entry_malformed",
            key: meta.key,
            message: `audit entry ${meta.key} is not valid JSON`,
          });
          continue;
        }

        if (isPersistedAuditEnvelopeV2(parsed)) {
          observeV2(parsed);
          const expectedHash = computeAuditEntryHash({
            sequence: parsed.sequence,
            prev_hash: parsed.prev_hash,
            timestamp: parsed.timestamp,
            encrypted_payload_bytes: parsed.encrypted_payload_bytes,
            schema_version: parsed.schema_version,
            ...(parsed.signed_checkpoint_high_water !== undefined
              ? { signed_checkpoint_high_water: parsed.signed_checkpoint_high_water }
              : {}),
          });
          if (expectedHash !== parsed.entry_hash) {
            findings.push({
              kind: "entry_hash_mismatch",
              key: meta.key,
              sequence: parsed.sequence,
              expected: expectedHash,
              actual: parsed.entry_hash,
              message: `audit entry ${meta.key} hash mismatch at sequence ${parsed.sequence}`,
            });
          }

          let entry: AuditEntry;
          try {
            const encryptedBytes = fromBase64url(parsed.encrypted_payload_bytes);
            const encrypted: EncryptedPayload = JSON.parse(bytesToString(encryptedBytes));
            const decrypted = await this.decryptEntryPayload(encrypted);
            entry = JSON.parse(bytesToString(decrypted));
          } catch {
            findings.push({
              kind: "entry_decrypt_failed",
              key: meta.key,
              sequence: parsed.sequence,
              message: `audit entry ${meta.key} could not be decrypted at sequence ${parsed.sequence}`,
            });
            continue;
          }
          // Failed hash/decrypt results are never cached: their findings must recur every pass.
          if (!consumer && expectedHash === parsed.entry_hash) {
            const { sequence, prev_hash, entry_hash, timestamp, schema_version, signed_checkpoint_high_water } = parsed;
            cleanThisPass.retain(byteKey, {
              sequence,
              prev_hash,
              entry_hash,
              timestamp,
              schema_version,
              ...(signed_checkpoint_high_water !== undefined ? { signed_checkpoint_high_water } : {}),
              entry,
            });
          }
          // Retain only cheap envelope metadata for the full-chain verify.
          chainedEntries.push({ key: meta.key, envelope: parsed });
          // Stream the decrypted entry to the consumer (Merkle/recount/replay) or
          // slide it into the bounded window; release it either way so a large
          // chain is never fully resident. Listing order is ascending sequence
          // order (zero-padded sequence in the key), so the consumer sees entries
          // in chain-sequence order. This is DELIBERATELY outside the decrypt
          // try/catch above: a consumer that throws (e.g. workload replay's
          // validateWorkloadLifecyclePayload rejecting a malformed lifecycle
          // entry) must propagate as ITSELF, not be miscategorized as
          // `entry_decrypt_failed` (decrypt already succeeded). Mislabeling it
          // would, under a future lenient pass, silently SKIP the entry: exactly
          // the #504 under-report the consumers forbid.
          if (consumer) {
            try {
              consumer.onEntry({
                sequence: parsed.sequence,
                entry_hash: parsed.entry_hash,
                entry,
              });
            } catch (consumerErr) {
              // The consumer rejected this (decrypted, hash-checked) entry, e.g.
              // workload replay's validateWorkloadLifecyclePayload on a malformed
              // lifecycle record. Propagate it AS ITSELF: tag it so the outer
              // catch re-throws verbatim instead of relabeling it
              // `storage_unavailable`. It is neither a decrypt failure nor a
              // storage failure, and must never be silently absorbed into the
              // findings list (the #504 under-report the consumers forbid).
              throw new ConsumerRejectedEntryError(consumerErr);
            }
          } else {
            pushWindow(entry, {
              sequence: parsed.sequence,
              entry_hash: parsed.entry_hash,
            });
          }
          continue;
        }

        let legacyEntry: AuditEntry;
        try {
          const encrypted = parsed as EncryptedPayload;
          const decrypted = await this.decryptEntryPayload(encrypted);
          legacyEntry = JSON.parse(bytesToString(decrypted));
        } catch {
          findings.push({
            kind: "entry_decrypt_failed",
            key: meta.key,
            message: `legacy audit entry ${meta.key} could not be decrypted`,
          });
          continue;
        }
        // Keep the raw bytes (needed for the legacy-anchor hash below); the
        // decrypted entry only slides into the bounded window. Legacy entries
        // carry no chained (sequence, entry_hash) pair and the streaming
        // consumers operate on the chained region only, so a legacy entry is
        // never streamed; the legacy region's coverage is attested by the legacy
        // anchor, not by these decrypted payloads. The window push is outside the
        // decrypt try/catch above for the same reason as the chained path: a
        // post-decrypt throw must not be miscategorized as a decrypt failure.
        legacyRawEntries.push({ key: meta.key, raw });
        pushWindow(legacyEntry, null, meta.key);
      }

      const legacyHashes = legacyRawEntries.map((legacy, index) =>
        sha256Hex(
          JSON.stringify({
            schema_version: 1,
            sequence: index + 1,
            key: legacy.key,
            encrypted_payload_bytes: toBase64url(legacy.raw),
          })
        )
      );
      const legacyAnchorHash =
        legacyHashes.length > 0 ? computeAuditRoot(legacyHashes) : AUDIT_CHAIN_GENESIS;

      await this.verifyAndMaybeWriteLegacyAnchor(
        legacyRawEntries.length,
        legacyAnchorHash,
        findings,
        effectiveSealedTip
      );

      // F3: derive the chain-walk seed, honoring an authenticated rotation cut
      // (async: it reads + MAC-verifies the rotation anchor). It no longer
      // self-heals an above-genesis suffix: an absent/invalid anchor there fails
      // closed (`rotation_anchor_missing`) rather than TOFU-writing a fresh one.
      const chainSeed = await this.resolveChainSeed(
        chainedEntries,
        legacyRawEntries.length,
        legacyAnchorHash,
        splitBoundary,
        suppressTofu,
        findings
      );
      this.verifyChainedEntries(
        chainedEntries,
        chainSeed.expectedSequence,
        chainSeed.expectedPrevHash,
        findings
      );

      await this.verifyCheckpoints(
        legacyRawEntries.length,
        legacyAnchorHash,
        chainedEntries.map((item) => item.envelope),
        splitBoundary,
        findings,
        !consumer
      );

      // Serve the bounded recent-entry window built during the streaming decrypt
      // above (NOT the full decrypted chain). When a streaming consumer drove
      // this pass, both window arrays are empty by design: the consumer already
      // received every chained entry in order, and the non-streaming window is
      // left to the query / posture / append callers. The full-chain integrity
      // invariants are unaffected: the chain head (`nextSequence` /
      // `lastEntryHash`), the legacy / rotation / head anchors, and the
      // checkpoint roots are all derived from the cheap envelope metadata and the
      // on-disk reads below, never from this window.
      if (!consumer) {
        this.entries = recentEntries;
        this.chainEntries = recentChained;
        this.legacyEntryKeys = recentLegacyKeys;
      }
      // F3: continue from the HIGHEST surviving sequence, not the entry count.
      // After rotation prunes a contiguous prefix, count != highest sequence, and
      // a count-based nextSequence would re-issue an already-used sequence and
      // break the chain. (Identical to count+1 when nothing was pruned.)
      // F2 Option A: when no chained entry survives (either genuinely nothing
      // was ever written, or everything at/below a valid split boundary was
      // filtered out above), the boundary's sealed tip is the correct floor,
      // not `legacyRawEntries.length`/`legacyAnchorHash`, which describe the
      // V1-legacy region and are 0/GENESIS on any fortress that never had one.
      // Getting this wrong would corrupt `nextSequence`/`lastEntryHash` below
      // (the state the NEXT append seeds from), not just the head-anchor check.
      const highestChainedSeq =
        highestObservedV2?.sequence ??
        (splitBoundary.status === "valid"
          ? splitBoundary.boundary.sealed_tip_sequence
          : legacyRawEntries.length);
      const highestChainedHash =
        highestObservedV2?.entry_hash ??
        (splitBoundary.status === "valid"
          ? splitBoundary.boundary.sealed_tip_entry_hash
          : legacyAnchorHash);
      // Must match assertWriterHeadAnchorBinding: entries and authenticated starting points name the same hashes.
      const anchorEntryHash = headAnchor.status === "valid"
        ? chainedEntries.find(({ envelope }) => envelope.sequence === headAnchor.highest_sequence)?.envelope.entry_hash
          ?? (splitBoundary.status === "valid" && headAnchor.highest_sequence === effectiveSealedTip
            ? splitBoundary.boundary.sealed_tip_entry_hash : undefined)
          ?? (chainSeed.authenticatedStart && headAnchor.highest_sequence === chainSeed.expectedSequence - 1
            ? chainSeed.expectedPrevHash : undefined)
          ?? (headAnchor.highest_sequence === legacyRawEntries.length ? legacyAnchorHash : undefined)
        : undefined;
      await this.verifyHeadAnchor(
        headAnchor,
        highestChainedSeq,
        highestChainedHash,
        anchorEntryHash,
        legacyRawEntries.length > 0,
        chainedEntries.length > 0,
        findings,
        effectiveSealedTip
      );
      // Must match persistChainedEntry and freshenChainStateFromDisk: actual V2 history never comes from a boundary or legacy count.
      this.knownV2HighWater = Math.max(this.knownV2HighWater, highestObservedV2?.sequence ?? 0);
      if (!findings.some(isHardIntegrityFinding)) {
        // Warn-grade signing posture does not invalidate the recomputed legacy start; hard findings never establish it.
        this.verifiedLegacyCount = legacyRawEntries.length;
        this.verifiedLegacyRoot = legacyAnchorHash;
      }
      // Query/reload publication must not write ownHighestPersistedSequence; its snapshot can predate an own append.
      this.nextSequence = highestChainedSeq + 1;
      this.lastEntryHash = highestChainedHash;
      this.hashesSinceCheckpoint = this.collectHashesSinceLastCheckpoint();
      this.integrityFindings = findings;
      // The reload now keeps only the bounded recent-entry WINDOW resident (the
      // splice in pushWindow slid it during the streaming decrypt), so a large
      // on-disk log no longer materializes its full multi-GB decrypted payload
      // set per reload; that was the daemon-OOM-on-a-large-log amplification.
      // `verifiedChainView()` / `streamVerifiedChain()` STREAM the full surviving
      // chain from disk one decrypted entry at a time, so the transparency Merkle
      // root, the against-log recount, and workload replay still cover the
      // complete chain without it ever being fully resident. #821's APPEND-path
      // bound (trimInMemoryRetention) and this RELOAD-path bound together keep the
      // heap flat on a long-running daemon.
      // A complete on-disk re-scan just ran: reset the eager-read backstop throttle
      // so the next eager read serves from this freshly-verified view without
      // re-paying, and re-baseline the sentinel fingerprint to this verified state
      // so subsequent out-of-band edits read as drift.
      if (!consumer) {
        // Evict everything absent or unclean this pass, keeping only the newest capped entries.
        this.verificationCache = cleanThisPass.entries;
        this.verifiedUncachedLastPass = cleanThisPass.evicted;
      }
      this.lastFullVerifyAtMs = Date.now();
      await this.refreshExpectedStoreFingerprint();
      // Must match maybeRotate's aboveSealedFloor population; discard a load
      // seed if an own append or rotation has advanced since its listing began.
      if (this.retentionGeneration === seedGeneration) {
        if (!consumer && findings.length === 0) {
          const surviving = storedEntriesRaw.filter((meta) => this.aboveSealedFloor(meta.key, effectiveSealedTip));
          surviving.sort((a, b) => compareAuditKeys(a.key, b.key));
          this.seedRetention(surviving);
        } else {
          this.bytesProvenance = "unknown";
        }
      }
    } catch (err) {
      this.bytesProvenance = "unknown";
      // An incomplete storage pass cannot establish the cache's clean-entry subset.
      this.verificationCache.clear();
      this.checkpointCache.clear();
      this.verifiedUncachedLastPass = 0;
      // A consumer that rejected a (successfully decrypted, hash-checked) entry
      // is NOT a storage failure: propagate its original error verbatim rather
      // than mislabeling it `storage_unavailable` and swallowing it into the
      // findings list. (The streaming consumers run in strict mode, where any
      // finding throws anyway, but a future lenient pass must surface the
      // consumer's real rejection, not a generic storage finding.)
      if (err instanceof ConsumerRejectedEntryError) {
        throw err.cause;
      }
      findings.push({
        kind: "storage_unavailable",
        message: `audit storage could not be listed: ${failureMessage(err)}`,
      });
      this.integrityFindings = findings;
      // Even a failed listing is a completed (failed) full pass; stamp it so the
      // throttle does not hot-loop full scans, but the findings above keep the
      // read honest (an eager read inherits these findings → never green). Re-baseline
      // the fingerprint best-effort; on a list failure it stays a sentinel value.
      this.lastFullVerifyAtMs = Date.now();
      await this.refreshExpectedStoreFingerprint();
    }
  }

  private async verifyAndMaybeWriteLegacyAnchor(
    legacyCount: number,
    legacyAnchorHash: string,
    findings: AuditIntegrityFinding[],
    sealedTipSequence = 0
  ): Promise<void> {
    if (legacyCount === 0) return;
    const existing = await this.readCheckpoints(
      "legacy-anchor",
      findings,
      sealedTipSequence
    );
    if (existing.length === 0) {
      // Observing legacy bytes does not grant authority to seed their trust anchor.
      if (!await this.mayMutateAuditChain()) return;
      await this.writeCheckpointRecord({
        checkpoint_kind: "legacy-anchor",
        checkpoint_sequence: legacyCount,
        from_sequence: 1,
        root_hash: legacyAnchorHash,
        previous_checkpoint_sequence: 0,
        signed_at: new Date().toISOString(),
      });
      return;
    }

    const anchor = existing.at(-1)!;
    await this.verifyCheckpointRecordSignature(anchor, findings);
    if (
      anchor.checkpoint_sequence !== legacyCount ||
      anchor.root_hash !== legacyAnchorHash
    ) {
      findings.push({
        kind: "legacy_anchor_mismatch",
        expected: anchor.root_hash,
        actual: legacyAnchorHash,
        message: "legacy audit anchor does not match the current legacy entries",
      });
    }
  }

  private verifyChainedEntries(
    entries: Array<{
      key: string;
      envelope: PersistedAuditEnvelopeV2;
    }>,
    expectedSequenceSeed: number,
    expectedPrevHashSeed: string,
    findings: AuditIntegrityFinding[]
  ): void {
    // Seed is resolved by resolveChainSeed (genesis, legacy anchor, or an
    // authenticated rotation anchor). The contiguous forward walk is unchanged.
    let expectedSequence = expectedSequenceSeed;
    let expectedPrevHash = expectedPrevHashSeed;

    for (const item of entries) {
      const envelope = item.envelope;
      if (envelope.sequence !== expectedSequence) {
        findings.push({
          kind: "sequence_gap_or_reorder",
          key: item.key,
          sequence: envelope.sequence,
          expected: expectedSequence,
          actual: envelope.sequence,
          message: `audit sequence break at ${item.key}: expected ${expectedSequence}, found ${envelope.sequence}`,
        });
      }
      if (envelope.prev_hash !== expectedPrevHash) {
        findings.push({
          kind: "prev_hash_mismatch",
          key: item.key,
          sequence: envelope.sequence,
          expected: expectedPrevHash,
          actual: envelope.prev_hash,
          message: `audit prev_hash mismatch at sequence ${envelope.sequence}`,
        });
      }
      expectedSequence++;
      expectedPrevHash = envelope.entry_hash;
    }
  }

  // ── IC-05-DG: signing control records (latch v2 + signing head) ──────────

  private signingLatchMacBytes(data: {
    armed_at_sequence: number;
    signer_kid: string;
    armed_at: string;
  }): Uint8Array {
    return hmacSha256(
      this.signingLatchMacKey,
      stringToBytes(AUDIT_SIGNING_LATCH_V2_MAC_DOMAIN + canonicalJson(data))
    );
  }

  private signingHeadMacBytes(data: SigningHeadData): Uint8Array {
    return hmacSha256(
      this.signingHeadMacKey,
      stringToBytes(
        AUDIT_SIGNING_HEAD_MAC_DOMAIN +
          canonicalJson(data as unknown as Record<string, unknown>)
      )
    );
  }

  /**
   * Read + authenticate the v2 signing latch. See {@link SigningControlRead}
   * for the four-state absence rule: only a successful null read is "absent",
   * a thrown read is "unreadable" (never absent, never TAMPERED), and READ
   * bytes that fail marker/shape/MAC authentication are "invalid".
   */
  private async readSigningLatchV2(): Promise<
    SigningControlRead<{ armed_at_sequence: number }>
  > {
    let raw: Uint8Array | null;
    try {
      raw = await this.storage.read(
        AUDIT_CHECKPOINT_NAMESPACE,
        AUDIT_SIGNING_LATCH_V2_KEY
      );
    } catch (err) {
      if (isStructuralNamespaceRefusal(err)) return { status: "unsupported" };
      // Absence rule (review finding 3): a read that THROWS proves nothing
      // about the bytes. Treat-error-as-absent would let an attacker chmod
      // the latch on a stripped store and drive state_UNARMED; calling it
      // TAMPERED would call an EACCES "proof of edit". It is indeterminate.
      return { status: "unreadable", detail: failureMessage(err) };
    }
    if (raw === null) return { status: "absent" };
    let parsed: unknown;
    try {
      parsed = JSON.parse(bytesToString(raw));
    } catch {
      return { status: "invalid" };
    }
    const record = parsed as Record<string, unknown>;
    if (
      !record ||
      typeof record !== "object" ||
      record[AUDIT_SIGNING_LATCH_V2_MARKER] !== true
    ) {
      return { status: "invalid" };
    }
    const data = record.data as
      | { armed_at_sequence?: unknown; signer_kid?: unknown; armed_at?: unknown }
      | undefined;
    if (
      !data ||
      typeof data !== "object" ||
      typeof data.armed_at_sequence !== "number" ||
      !Number.isSafeInteger(data.armed_at_sequence) ||
      data.armed_at_sequence <= 0 ||
      typeof data.signer_kid !== "string" ||
      typeof data.armed_at !== "string" ||
      typeof record.mac !== "string"
    ) {
      return { status: "invalid" };
    }
    let providedMac: Uint8Array;
    try {
      providedMac = fromBase64url(record.mac);
    } catch {
      return { status: "invalid" };
    }
    if (
      !constantTimeEqual(
        providedMac,
        this.signingLatchMacBytes({
          armed_at_sequence: data.armed_at_sequence,
          signer_kid: data.signer_kid,
          armed_at: data.armed_at,
        })
      )
    ) {
      return { status: "invalid" };
    }
    // `signer_kid` / `armed_at` are diagnostic only: no detection decision
    // consumes them (the signer may rotate or be deleted, and no verdict
    // consumes a timestamp), so only the armed floor is returned.
    return { status: "valid", data: { armed_at_sequence: data.armed_at_sequence } };
  }

  /** Read + authenticate the signing head. Same four-state absence rule as
   * the latch. */
  private async readSigningHead(): Promise<SigningControlRead<SigningHeadData>> {
    let raw: Uint8Array | null;
    try {
      raw = await this.storage.read(
        AUDIT_CHECKPOINT_NAMESPACE,
        AUDIT_SIGNING_HEAD_KEY
      );
    } catch (err) {
      if (isStructuralNamespaceRefusal(err)) return { status: "unsupported" };
      return { status: "unreadable", detail: failureMessage(err) };
    }
    if (raw === null) return { status: "absent" };
    let parsed: unknown;
    try {
      parsed = JSON.parse(bytesToString(raw));
    } catch {
      return { status: "invalid" };
    }
    const record = parsed as Record<string, unknown>;
    if (
      !record ||
      typeof record !== "object" ||
      record[AUDIT_SIGNING_HEAD_MARKER] !== true ||
      typeof record.mac !== "string"
    ) {
      return { status: "invalid" };
    }
    const data = parseSigningHeadData(record.data, SIGNING_INCIDENT_REASON_CLASSES);
    if (data === null) return { status: "invalid" };
    let providedMac: Uint8Array;
    try {
      providedMac = fromBase64url(record.mac);
    } catch {
      return { status: "invalid" };
    }
    if (!constantTimeEqual(providedMac, this.signingHeadMacBytes(data))) {
      return { status: "invalid" };
    }
    if (
      data.highest_signed_checkpoint_sequence > 0 &&
      data.lowest_signed_checkpoint_sequence === null
    ) {
      // DELTA-3 build invariant: a valid head with a non-zero committed tip
      // and a null (uncommitted) floor is impossible by construction — the
      // tip and floor commit together in one chokepoint write (the arm's
      // step-4 head commit, and the merge rule that back-fills the floor
      // from the tip candidate). If a future refactor ever split them into
      // two writes, the null-floor-quiet branch of the floor predicate would
      // silently reopen exactly re-gate NEW-1, so a head observed in this
      // shape reads as TAMPERED, never quiet.
      return { status: "invalid" };
    }
    return { status: "valid", data };
  }

  /**
   * THE chokepoint for every latch / signing-head write (the LD6
   * never-overwrite/never-regress primitive, review finding 4). Callable only
   * inside {@link withAuditWriteLock}: it (1) asserts the hold is live,
   * (2) RE-READS the current record from storage, never from memory,
   * (3) applies the per-record merge rule — latch: write-once, abort on any
   * existing record; head: monotone merge — and (4) re-asserts the hold
   * synchronously immediately before dispatching the durable write, so a
   * deadline-expired continuation THROWS here instead of writing (this stops
   * the rule-12 detached-late-completion schedule at the point of dispatch).
   * A write that was legitimately dispatched pre-expiry and completes late
   * can only land a payload that was itself computed by re-read-plus-
   * monotone-merge under a real hold, so even a stale landing can only move
   * every memory in its safe direction (§d's bounded transient).
   */
  private async writeSigningControlRecord(
    signal: AuditWriteLockAbortSignal,
    intent:
      | {
          record: "latch";
          armed_at_sequence: number;
          signer_kid: string;
          armed_at: string;
        }
      | {
          record: "head";
          /** Create a zeroed head when absent (arm step 1 / never-armed first
           * incident ONLY — steady-state writers never re-create a deleted
           * head; load-path recovery owns that, with markers). */
          ensure?: boolean;
          addIncidents?: SigningHeadIncident[];
          tipCandidate?: number;
          floorCandidate?: number | null;
          addMarkers?: SigningHeadLatchedMarker[];
        }
  ): Promise<"written" | "skipped"> {
    this.assertAuditWriteLockActive(signal);
    if (intent.record === "latch") {
      const existing = await this.readSigningLatchV2();
      if (existing.status === "valid") {
        // Write-once: a valid latch keeps its ORIGINAL floor forever.
        return "skipped";
      }
      if (existing.status === "unsupported") return "skipped";
      if (existing.status === "invalid" || existing.status === "unreadable") {
        // Never overwrite tamper evidence (an invalid latch is exactly what
        // the downgrade finding reports; re-stamping would erase it), and
        // never write over a record we could not read.
        // SAFETY: stderr diagnostic for a refused control-record write; must
        // reach the operator console even when the audit log is the failing
        // component, so it cannot route through any audit-backed logger.
        console.error(
          `[audit-log] refusing to (re)write the signing latch over a ${existing.status} record`
        );
        return "skipped";
      }
      const data = {
        armed_at_sequence: intent.armed_at_sequence,
        signer_kid: intent.signer_kid,
        armed_at: intent.armed_at,
      };
      const envelope = {
        [AUDIT_SIGNING_LATCH_V2_MARKER]: true,
        data,
        mac: toBase64url(this.signingLatchMacBytes(data)),
      };
      // Deadline re-check synchronously before dispatch (LD6 rule): an
      // expired hold must throw HERE, not land a write after a
      // break-and-republish.
      this.assertAuditWriteLockActive(signal);
      await this.writeSigningControlBytes(
        AUDIT_SIGNING_LATCH_V2_KEY,
        stringToBytes(JSON.stringify(envelope))
      );
      return "written";
    }

    const existing = await this.readSigningHead();
    if (existing.status === "unsupported") return "skipped";
    if (existing.status === "invalid" || existing.status === "unreadable") {
      // Restamping an invalid head would launder tamper evidence into
      // validity; an unreadable one cannot be proven absent. Both are loud
      // findings on the next load; this writer stays out of the way.
      // SAFETY: stderr diagnostic for a refused control-record write; never
      // stdout, never an audit-backed logger.
      console.error(
        `[audit-log] refusing to update the signing head over a ${existing.status} record`
      );
      return "skipped";
    }
    if (existing.status === "absent" && !intent.ensure) {
      // Post-arm head absence is deletion evidence (or a loudly-diagnosed
      // ensure failure), never an honest interleaving — the head is ensured
      // FIRST in the arm sequence precisely so this is true. Recreating it
      // here would silently absorb the deletion; the load path's recovery
      // recreates it WITH a latched head_recreated marker instead.
      // SAFETY: stderr diagnostic (operator-facing); the programmatic channel
      // is the next load's recovery finding, not this line.
      console.error(
        "[audit-log] signing head is absent on a store with signing evidence; leaving recovery to the next load pass"
      );
      return "skipped";
    }
    const base: SigningHeadData =
      existing.status === "valid"
        ? existing.data
        : {
            incident_count: 0,
            first_incident_sequence: null,
            last_incident_sequence: null,
            recent: [],
            highest_signed_checkpoint_sequence: 0,
            lowest_signed_checkpoint_sequence: null,
            latched: [],
            latched_evicted_count: 0,
            hard_downgrade_ever_latched: false,
          };
    const merged = mergeSigningHead(base, intent);
    const bytes = stringToBytes(
      JSON.stringify({
        [AUDIT_SIGNING_HEAD_MARKER]: true,
        data: merged,
        mac: toBase64url(this.signingHeadMacBytes(merged)),
      })
    );
    if (bytes.length > SIGNING_HEAD_MAX_SERIALIZED_BYTES) {
      // Rule-8 tripwire: the ring caps + detail clamp make this unreachable
      // by derivation; reaching it means the fixed-size argument broke, and
      // writing an unbounded head would hand an attacker a growth lever, so
      // fail the bookkeeping write loudly instead.
      throw new Error(
        `signing head serialized to ${bytes.length} bytes, over the ${SIGNING_HEAD_MAX_SERIALIZED_BYTES}-byte ceiling`
      );
    }
    this.assertAuditWriteLockActive(signal);
    await this.writeSigningControlBytes(AUDIT_SIGNING_HEAD_KEY, bytes);
    return "written";
  }

  /** Durable write where the backend supports it (same as the head anchor):
   * a torn control record reads as "invalid" — a LOUD tamper-shaped finding —
   * so a crash mid-write must not be able to plant permanent false tamper
   * evidence. On backends without the capability that residual is accepted
   * and stated: a torn record fails LOUD (an operator investigation), never
   * silent (an attacker bypass) — a crash can cost an operator an
   * investigation; it can never grant an attacker silence. */
  private async writeSigningControlBytes(
    key: string,
    bytes: Uint8Array
  ): Promise<void> {
    if (this.filesystemCapabilities) {
      await this.filesystemCapabilities.writeDurable(
        AUDIT_CHECKPOINT_NAMESPACE,
        key,
        bytes
      );
    } else {
      await this.storage.write(AUDIT_CHECKPOINT_NAMESPACE, key, bytes);
    }
  }

  /**
   * Loud non-finding diagnostic for control-record write failures: stderr
   * plus an integrity-anomaly subscriber event (subscribers are the
   * programmatic channel doctor/dashboard consume; stderr alone is not
   * loud enough for the arming-write-failure path, §d). Not appended to
   * `integrityFindings`: a write-path bookkeeping failure costs redundancy,
   * not detection — the in-store verified-signed memory stays the active
   * detector until re-arming succeeds — so it must not fail strict loads.
   */
  private notifySigningControlWriteFailure(context: string, err: unknown): void {
    const message = `[audit-log] ${context}: ${failureMessage(err)}`;
    // SAFETY: stderr diagnostic (operator-facing channel); never stdout.
    console.error(message);
    const event: AuditIntegrityAnomalyEvent = {
      type: "audit_integrity_finding",
      severity: "P1",
      finding_count: 1,
      findings: [
        {
          kind: "checkpoint_signing_state_indeterminate",
          variant: "control-record-write-failed",
          message,
        },
      ],
      observed_at: new Date().toISOString(),
    };
    for (const subscriber of this.integrityAnomalySubscribers) {
      try {
        void subscriber(event);
      } catch {
        // Subscribers must not mask the failure being reported.
      }
    }
  }

  /**
   * IC-05-DG: the silent-downgrade detection pass (design §c's state
   * machine). Runs on every load, after per-record signature verification.
   * The organizing rule, learned across three #1243 gate rounds: every datum
   * consumed here answers "who can write it, and what key authenticates it",
   * and any datum an attacker CAN write may only ever ADD findings, never
   * remove or reclassify them (the monotone-loudness invariant).
   *
   * The named states appear as labeled branches below:
   * state_UNARMED / state_ARMED / state_ARMED_PARTIAL / state_RECOVERABLE /
   * state_TAMPERED / state_INDETERMINATE.
   */
  private async detectCheckpointSigningState(
    checkpoints: readonly AuditCheckpointRecord[],
    entries: readonly PersistedAuditEnvelopeV2[],
    enumerationComplete: boolean,
    resolverVerifiedSequences: ReadonlySet<number>,
    sealedTipSequence: number,
    findings: AuditIntegrityFinding[]
  ): Promise<void> {
    if (this.signingDetectionMode === "non-fortress") {
      // Constructional carve-out, leg 2 (review finding 2): this instance
      // declared itself non-fortress AT CONSTRUCTION (safe-mode boot store,
      // transitional rotation reader) — a fact fixed by the composition
      // root's static wiring, which no storage state can manufacture. On
      // such instances latch/head records legitimately mismatch this
      // instance's keys mid-operation, so running detection would mint
      // false TAMPERED verdicts. On every OTHER instance (a real fortress
      // load), every runtime failure below is a FINDING, never a softening.
      return;
    }
    const latch = await this.readSigningLatchV2();
    const head = await this.readSigningHead();
    if (latch.status === "unsupported" || head.status === "unsupported") {
      // Constructional carve-out, leg 1: the STRUCTURAL namespace-refusal
      // code, set only by the daemon adapter's closed allowlist. Not
      // manufacturable by an operator-uid attacker (FilesystemStorage has no
      // code path that throws it), so — unlike any runtime read failure —
      // it may soften without opening the review's manufactured-composition
      // bypass.
      return;
    }
    const highWaterEval = evaluateChainCheckpointHighWater(entries, findings);
    if (highWaterEval.chainHighWater > 0 && findings.length === 0) {
      this.highestCommittedSignedCheckpointSequence = Math.max(
        this.highestCommittedSignedCheckpointSequence,
        highWaterEval.chainHighWater
      );
    }
    if (head.status === "valid" && head.data.highest_signed_checkpoint_sequence > 0) {
      this.highestCommittedSignedCheckpointSequence = Math.max(
        this.highestCommittedSignedCheckpointSequence,
        head.data.highest_signed_checkpoint_sequence
      );
    }

    // Scope guard (carried from #1243 round 3): the floor logic consumes
    // ONLY `audit-checkpoint` records; the legacy anchor's
    // `checkpoint_sequence` counts the LEGACY entry space and would poison
    // the floor.
    const auditCheckpoints = checkpoints.filter(
      (checkpoint) => checkpoint.checkpoint_kind === "audit-checkpoint"
    );

    if (
      latch.status !== "absent" ||
      head.status !== "absent" ||
      resolverVerifiedSequences.size > 0
    ) {
      this.signingEvidenceSeen = true;
    }

    // Duplicate-sequence tripwire (re-gate NEW-2, rule-5 full-set posture):
    // key uniqueness plus the bound-identity assert makes a bound duplicate
    // structurally impossible; this check is the tripwire that keeps that
    // argument true. A duplicate is loud, neither copy satisfies any
    // reference or moves any monotone memory, and durable stamping is
    // vetoed.
    const sequenceCounts = new Map<number, number>();
    for (const checkpoint of auditCheckpoints) {
      sequenceCounts.set(
        checkpoint.checkpoint_sequence,
        (sequenceCounts.get(checkpoint.checkpoint_sequence) ?? 0) + 1
      );
    }
    const duplicateSequences = [...sequenceCounts.entries()]
      .filter(([, count]) => count > 1)
      .map(([sequence]) => sequence);
    const verified = new Set(resolverVerifiedSequences);
    for (const sequence of duplicateSequences) {
      verified.delete(sequence);
      findings.push({
        kind: "checkpoint_malformed",
        variant: "duplicate-sequence",
        sequence,
        message:
          `two checkpoint records claim sequence ${sequence}; a writer-produced store ` +
          "cannot contain this (keys encode the sequence), so it is planted or corrupt; " +
          "neither copy witnesses anything and no durable state is stamped this pass",
      });
    }
    const duplicatesFound = duplicateSequences.length > 0;

    // Identity-bound enumerated sequences: under a complete enumeration
    // every record in this set was read, parsed, and key==record bound, so
    // the predicates below consume only bound identities (a junk or
    // mismatched substitution never reaches them — it already flipped the
    // pass to partial with its own loud finding).
    const boundSequences = new Set<number>();
    for (const checkpoint of auditCheckpoints) {
      if (!duplicateSequences.includes(checkpoint.checkpoint_sequence)) {
        boundSequences.add(checkpoint.checkpoint_sequence);
      }
    }

    const verifiedList = [...verified];
    const earliestVerified =
      verifiedList.length > 0 ? Math.min(...verifiedList) : null;
    const highestVerified =
      verifiedList.length > 0 ? Math.max(...verifiedList) : 0;

    // ── Control-record disposition (state_TAMPERED / state_INDETERMINATE) ──
    let indeterminate = false;
    if (latch.status === "unreadable") {
      // state_INDETERMINATE: detection cannot run, so it must surface
      // (MUST-NEVER #5). The finding carries the failing key and error class
      // so an operator can tell attacker starvation from a genuine disk
      // fault (fail-closed-must-be-diagnosable).
      indeterminate = true;
      findings.push({
        kind: "checkpoint_signing_state_indeterminate",
        key: AUDIT_SIGNING_LATCH_V2_KEY,
        message:
          `the signing latch could not be read (${latch.detail}); downgrade detection ` +
          "cannot run this pass; an unreadable control record is never absent and never clean",
      });
    }
    if (head.status === "unreadable") {
      indeterminate = true;
      findings.push({
        kind: "checkpoint_signing_state_indeterminate",
        key: AUDIT_SIGNING_HEAD_KEY,
        message:
          `the signing head could not be read (${head.detail}); downgrade detection ` +
          "cannot run this pass; an unreadable control record is never absent and never clean",
      });
    }
    if (latch.status === "invalid") {
      // state_TAMPERED: the latch was READ and failed authentication. The
      // invalid record is itself the tamper evidence the finding reports;
      // it is never re-stamped, and the floor falls back to the other two
      // memories for the rest of the pass — an invalid latch never silently
      // disables them.
      findings.push({
        kind: "checkpoint_signing_downgrade",
        variant: "latch-tamper",
        key: AUDIT_SIGNING_LATCH_V2_KEY,
        message:
          "the checkpoint-signing latch is present but does not authenticate under this " +
          "master (tampered or wrong-key edit)",
      });
    }
    if (head.status === "invalid") {
      findings.push({
        kind: "checkpoint_signing_downgrade",
        variant: "head-tamper",
        key: AUDIT_SIGNING_HEAD_KEY,
        message:
          "the checkpoint-signing head is present but does not authenticate under this " +
          "master (tampered, wrong-key edit, or an impossible-by-construction shape)",
      });
    }
    if (!enumerationComplete && !indeterminate) {
      // state_ARMED_PARTIAL (latch valid) or state_INDETERMINATE (latch
      // absent): either way, the coverage invariant is NOT evaluated (the
      // subset-consumer rule: a partial view may not assert a gap) and NO
      // durable state is written. The scoped finding makes strict mode fail
      // closed on the BLINDNESS rather than pass on the visible subset:
      // "read nothing" and "nothing exists" are different verdicts.
      indeterminate = true;
      findings.push({
        kind: "checkpoint_signing_state_indeterminate",
        message:
          "the checkpoint enumeration is partial (an unreadable, malformed, or " +
          "identity-mismatched record); deletion detection could not run this pass and " +
          "no durable signing state was stamped",
      });
    }

    // ── Latched-marker re-emission (NEW-3: the record of recovery never
    // heals to silence) ──
    if (head.status === "valid") {
      const latchedDowngrades = head.data.latched.filter(
        (marker) => marker.marker_kind === "downgrade_latched"
      );
      if (latchedDowngrades.length > 0 || head.data.hard_downgrade_ever_latched) {
        // Latched downgrade evidence is proven tamper: hard, every load,
        // never heals. The sticky flag keeps the grade even if the detail
        // markers were evicted (DELTA-1).
        findings.push({
          kind: "checkpoint_signing_downgrade",
          variant: "latched",
          message:
            "latched downgrade evidence in the signing head: " +
            (latchedDowngrades.map((marker) => marker.detail).join("; ") ||
              "detail evicted; the monotonic summary count witnesses the evidence"),
        });
      }
      const recoveryMarkers = head.data.latched.filter(
        (marker) => marker.marker_kind !== "downgrade_latched"
      );
      const evictedOnly =
        head.data.latched_evicted_count > 0 &&
        head.data.latched.length === 0 &&
        !head.data.hard_downgrade_ever_latched;
      if (recoveryMarkers.length > 0 || evictedOnly) {
        // Warn on later loads, hard on the load that performed a live
        // recovery (the signingRecoveryThisLoad flag keeps the pinned
        // strict-closure from being absorbed by the read-consistency retry).
        const severity = this.signingRecoveryThisLoad ? undefined : ("warn" as const);
        for (const marker of recoveryMarkers) {
          findings.push({
            kind:
              marker.marker_kind === "head_recreated"
                ? "checkpoint_signing_head_recovered"
                : "checkpoint_signing_floor_recovered",
            variant: "latched",
            ...(severity ? { severity } : {}),
            message:
              `a signing control record was recovered on an earlier load (${marker.detail}); ` +
              "recovery restores forward protection but cannot prove what the lost record " +
              "witnessed: an honest write failure and a deletion are locally " +
              "indistinguishable here, so this finding is permanent (re-bootstrap is the " +
              "only remedy; deleting control records mimics the attack and re-latches)",
          });
        }
        if (evictedOnly) {
          findings.push({
            kind: "checkpoint_signing_head_recovered",
            variant: "latched-evicted",
            ...(severity ? { severity } : {}),
            message:
              `${head.data.latched_evicted_count} latched recovery marker(s) were evicted ` +
              "from the detail ring; the monotonic count keeps this permanent finding firing",
          });
        }
      }
    }

    // ── Coverage invariant (complete enumeration only; closes D7) ──
    // Tracks whether any coverage finding fired: rolled-floor evidence and
    // its siblings VETO durable stamping exactly like the review's
    // re-arm-above-the-deleted-prefix kill shot requires.
    let coverageVeto = duplicatesFound || highWaterEval.nonMonotonic;
    if (enumerationComplete && !indeterminate) {
      if (
        evaluateHighWaterCoverage({
          chainHighWater: highWaterEval.chainHighWater,
          highestVerified,
          headHighestSigned:
            head.status === "valid"
              ? head.data.highest_signed_checkpoint_sequence
              : null,
          sealedTipSequence,
          findings,
        })
      ) {
        coverageVeto = true;
      }
      if (head.status === "valid") {
        // Tip predicate (deleted-tail variant): the committed tip is a
        // monotone lower bound on how far the signed history extends; a
        // planted record can never satisfy it dishonestly because H counts
        // only resolver-verified records.
        if (highestVerified < head.data.highest_signed_checkpoint_sequence) {
          coverageVeto = true;
          findings.push({
            kind: "checkpoint_signing_downgrade",
            variant: "deleted-tail",
            sequence: head.data.highest_signed_checkpoint_sequence,
            expected: head.data.highest_signed_checkpoint_sequence,
            actual: highestVerified,
            message:
              `the signing head committed a verified signed checkpoint at sequence ` +
              `${head.data.highest_signed_checkpoint_sequence}, but the highest surviving ` +
              `verified checkpoint is ${highestVerified}; a committed signed checkpoint is ` +
              "gone or no longer verifies (deleted tail)",
          });
        }
        // Floor predicate (rolled-floor variant, re-gate NEW-1): the
        // committed beginning of the signed history must survive as a
        // verified record at EXACTLY the witnessed sequence, and nothing
        // verified may begin later. E < lowest_signed is the benign
        // arm-crash shape (more surviving history than committed) and is
        // healed downward by the self-heal below.
        const lowest = head.data.lowest_signed_checkpoint_sequence;
        if (
          lowest !== null &&
          (!verified.has(lowest) ||
            (earliestVerified !== null && earliestVerified > lowest))
        ) {
          coverageVeto = true;
          findings.push({
            kind: "checkpoint_signing_downgrade",
            variant: "rolled-floor",
            sequence: lowest,
            expected: lowest,
            actual: earliestVerified ?? "none",
            message:
              `the signing head witnesses this fortress's signed history beginning at ` +
              `sequence ${lowest}, but ${
                verified.has(lowest)
                  ? `the earliest surviving verified checkpoint is ${String(earliestVerified)}`
                  : "no verified signed checkpoint survives there"
              }; the committed floor was erased, stripped, or rolled; recovery may never ` +
              "re-arm above this witness",
          });
        }
      }
      // Predecessor-existence predicate (deleted-prefix/interior variant):
      // set-based existence over signature-covered references, never a
      // pointer walk — `previous_checkpoint_sequence` is INSIDE the signed
      // payload, so on a verified checkpoint it is tamper-evident, while on
      // an unsigned record it is attacker-writable (a walk would be
      // steerable). Existence is satisfied ONLY by a BOUND record
      // (key-sequence === record-sequence === referenced sequence, NEW-2);
      // the predecessor may legitimately be UNSIGNED (the migration
      // boundary) — the predicate demands bound existence, never
      // signedness. A reference at/below the sealed tip is satisfied by the
      // boundary MAC (the F2 exemption).
      for (const checkpoint of auditCheckpoints) {
        if (!verified.has(checkpoint.checkpoint_sequence)) continue;
        const previous = checkpoint.previous_checkpoint_sequence;
        if (previous <= 0 || previous <= sealedTipSequence) continue;
        if (!boundSequences.has(previous)) {
          coverageVeto = true;
          findings.push({
            kind: "checkpoint_signing_downgrade",
            variant: "deleted-predecessor",
            sequence: previous,
            message:
              `verified checkpoint ${checkpoint.checkpoint_sequence} references its ` +
              `predecessor at sequence ${previous} inside its signed payload, but no ` +
              "record survives there; checkpoints have no pruning path, so this is " +
              "deletion or loss",
          });
        }
      }
    }

    // ── Verdict floor: the three-memory MIN (latch, head floor witness,
    // in-store earliest verified), so deleting any one memory alone never
    // disarms detection. Clock independence (rule 10 discharge): floors and
    // incidents are sequence-indexed; no verdict consumes a timestamp, so
    // there is no signer-chosen freshness window for a relying party to
    // constrain ──
    const latchFloor =
      latch.status === "valid"
        ? latch.data.armed_at_sequence
        : Number.POSITIVE_INFINITY;
    const headFloor =
      head.status === "valid" &&
      head.data.lowest_signed_checkpoint_sequence !== null
        ? head.data.lowest_signed_checkpoint_sequence
        : Number.POSITIVE_INFINITY;
    const storeFloor = earliestVerified ?? Number.POSITIVE_INFINITY;
    const verdictFloor = Math.min(latchFloor, headFloor, storeFloor);

    // ── Per-checkpoint verdicts ──
    const incidentRing =
      head.status === "valid"
        ? new Set(head.data.recent.map((incident) => incident.sequence))
        : new Set<number>();
    for (const checkpoint of auditCheckpoints) {
      if (!checkpoint.unsigned) continue;
      if (incidentRing.has(checkpoint.checkpoint_sequence)) {
        // UNSIGNED_INCIDENT: ring MEMBERSHIP is the predicate — never the
        // first/last range, which would classify unattested sequences into
        // the softer kind (review finding 9) — and it fires independent of
        // the armed state: the day-one-corruption window (identity corrupt
        // before the first interval ever signs) is visible ONLY through the
        // incident ring.
        findings.push({
          kind: "checkpoint_signing_error",
          sequence: checkpoint.checkpoint_sequence,
          message:
            `checkpoint ${checkpoint.checkpoint_sequence} was written unsigned because ` +
            "the signer FAILED (the signing head's authenticated incident ring attests " +
            "it), not because the fortress holds no identity",
        });
        continue;
      }
      if (checkpoint.checkpoint_sequence >= verdictFloor) {
        // UNSIGNED_DOWNGRADE. Below the floor is UNSIGNED_PREBOOT: honest
        // migration/pre-bootstrap, finding-free (the round-2 false-positive
        // guard).
        findings.push({
          kind: "checkpoint_signing_downgrade",
          variant: "strip",
          sequence: checkpoint.checkpoint_sequence,
          message:
            `checkpoint ${checkpoint.checkpoint_sequence} is unsigned, but this fortress ` +
            `provably signed checkpoints from sequence ${verdictFloor}; an unsigned ` +
            "checkpoint after signing was established is a downgrade, not a " +
            "pre-bootstrap state",
        });
      }
    }

    // ── Recovery (state_RECOVERABLE / head recovery) + self-heal stamps ──
    // Binding rule, verbatim (R3-e): a durable floor (latch establishment or
    // re-establishment) or head re-establishment/raise may be computed ONLY
    // from a complete enumeration that is also coverage-finding-free; a
    // partial enumeration may raise findings but may never stamp state.
    if (enumerationComplete && !indeterminate) {
      const mayMutate = await this.mayMutateAuditChain();
      const hasSignedEvidence = verified.size > 0;
      const latchRecoveryDue = latch.status === "absent" && hasSignedEvidence;
      const headRecoveryDue =
        head.status === "absent" && (latch.status === "valid" || hasSignedEvidence);

      if (latchRecoveryDue) {
        // state_RECOVERABLE: a missing latch on a signed store is itself
        // evidence of a swallowed write or a deletion — say so, hard on
        // THIS pass (strict-closed), warn thereafter via the latched marker.
        this.signingRecoveryThisLoad = true;
        findings.push({
          kind: "checkpoint_signing_floor_recovered",
          // The finding's message must describe what THIS instance actually
          // does: a read-only load observes the condition and writes nothing,
          // so it must not claim a marker was latched or a floor re-armed.
          message: !mayMutate
            ? "signed checkpoints exist but the signing latch is absent (a swallowed " +
              "first write, or a deletion); this read-only load records the " +
              "observation only and performs no recovery writes"
            : "signed checkpoints exist but the signing latch is absent (a swallowed " +
              "first write, or a deletion); this pass fails strict-closed, latches a " +
              "permanent recovery marker, and " +
              (coverageVeto
                ? "does NOT re-arm (coverage findings veto stamping)"
                : "re-arms at the observed floor"),
        });
      }
      if (headRecoveryDue) {
        this.signingRecoveryThisLoad = true;
        findings.push({
          kind: "checkpoint_signing_head_recovered",
          // Same truthfulness rule as the latch finding above.
          message: !mayMutate
            ? "the signing head is absent while signing evidence survives (deletion, or a " +
              "loudly-diagnosed ensure failure); this read-only load records the " +
              "observation only and performs no recovery writes"
            : "the signing head is absent while signing evidence survives (deletion, or a " +
              "loudly-diagnosed ensure failure); this pass fails strict-closed and " +
              "re-creates the head with a permanent latched marker",
        });
      }

      // Self-heal (change-guarded so a clean steady-state load writes
      // nothing): raise the tip to the observed highest, lower the floor to
      // the observed earliest, or commit a null floor — each only in its
      // safe direction, and only on a coverage-finding-free complete pass.
      const selfHealDue =
        !coverageVeto &&
        head.status === "valid" &&
        verified.size > 0 &&
        (highestVerified > head.data.highest_signed_checkpoint_sequence ||
          head.data.lowest_signed_checkpoint_sequence === null ||
          (earliestVerified !== null &&
            earliestVerified < head.data.lowest_signed_checkpoint_sequence));
      // Read-only suppression: the recovery/self-heal batch is the ONE write
      // path the LOAD itself can trigger, so a declared read-only reader must
      // stop it here — before `withAuditWriteLock`'s raw-filesystem preamble,
      // which no storage-level guard can see. The findings above still
      // surface the condition; only the writes are subtracted.
      if ((latchRecoveryDue || headRecoveryDue || selfHealDue) && mayMutate) {
        await this.performSigningRecoveryWrites({
          latchRecoveryDue,
          headRecoveryDue,
          coverageVeto,
          headValid: head.status === "valid" ? head.data : null,
          headFloor: Number.isFinite(headFloor) ? headFloor : null,
          earliestVerified,
          highestVerified,
          findings,
        });
      }
    }
  }

  /**
   * The recovery/self-heal write batch, all through the LD6 chokepoint under
   * one {@link withAuditWriteLock} hold. Recovery LATCHES BEFORE it
   * re-stamps (NEW-3): the first durable write appends the MAC'd marker(s),
   * so even if the value stamps below fail, the record of the recovery
   * survives; and downgrade evidence surfaced during a recovery pass latches
   * too, so a later "repair" of the store cannot silence it.
   */
  private async performSigningRecoveryWrites(args: {
    latchRecoveryDue: boolean;
    headRecoveryDue: boolean;
    coverageVeto: boolean;
    headValid: SigningHeadData | null;
    headFloor: number | null;
    earliestVerified: number | null;
    highestVerified: number;
    findings: AuditIntegrityFinding[];
  }): Promise<void> {
    const {
      latchRecoveryDue,
      headRecoveryDue,
      coverageVeto,
      headValid,
      headFloor,
      earliestVerified,
      highestVerified,
      findings,
    } = args;
    try {
      await this.withAuditWriteLock(async (signal) => {
        const markers: SigningHeadLatchedMarker[] = [];
        if (latchRecoveryDue) {
          markers.push({
            marker_kind: "latch_recovered",
            detail: `latch absent over signing evidence; earliest verified ${
              earliestVerified ?? "none"
            }`,
          });
        }
        if (headRecoveryDue) {
          markers.push({
            marker_kind: "head_recreated",
            detail: `head absent over signing evidence; observed verified range ${
              earliestVerified ?? "none"
            }..${highestVerified}`,
          });
        }
        if (coverageVeto) {
          // One marker per downgrade variant raised this pass, so the
          // latched record stays bounded while still naming what was seen.
          const variants = new Map<string, { min: number; max: number }>();
          for (const finding of findings) {
            if (finding.kind !== "checkpoint_signing_downgrade") continue;
            if (finding.variant === "latched") continue;
            const variant = finding.variant ?? "unspecified";
            const sequence =
              typeof finding.sequence === "number" ? finding.sequence : 0;
            const range = variants.get(variant);
            if (!range) variants.set(variant, { min: sequence, max: sequence });
            else {
              range.min = Math.min(range.min, sequence);
              range.max = Math.max(range.max, sequence);
            }
          }
          for (const [variant, range] of variants) {
            markers.push({
              marker_kind: "downgrade_latched",
              detail: `${variant}: sequences ${range.min}..${range.max}`,
            });
          }
        }

        const stampValues = !coverageVeto;
        if (markers.length > 0 || stampValues) {
          // Recovery may NEVER re-arm above `lowest_signed` (NEW-1); with a
          // clean pass the floor predicate's own equality already forces the
          // recovered floor to the committed one, and the MIN below is the
          // structural guarantee.
          const observedFloor =
            earliestVerified !== null && headFloor !== null
              ? Math.min(earliestVerified, headFloor)
              : (earliestVerified ?? headFloor);
          await this.writeSigningControlRecord(signal, {
            record: "head",
            ensure: headRecoveryDue || headValid === null,
            addMarkers: markers,
            ...(stampValues && observedFloor !== null && highestVerified > 0
              ? {
                  tipCandidate: highestVerified,
                  floorCandidate: observedFloor,
                }
              : {}),
          });
          if (latchRecoveryDue && stampValues && observedFloor !== null) {
            await this.writeSigningControlRecord(signal, {
              record: "latch",
              armed_at_sequence: observedFloor,
              signer_kid: "recovered",
              armed_at: new Date().toISOString(),
            });
          }
        }
      });
    } catch (err) {
      // Loud, never silent: a swallowed recovery-write failure is an
      // invisible hole in downgrade detection. Retried on every later load
      // that still sees the recovery condition; until then the in-store
      // verified-signed memory remains the active detector (the failure
      // costs redundancy, not detection).
      this.notifySigningControlWriteFailure(
        "signing-state recovery writes failed",
        err
      );
    }
  }

  private async verifyCheckpoints(
    legacyCount: number,
    legacyAnchorHash: string,
    // Must match loadPersistedEntries: a cache hit carries encrypted_payload_bytes: ""; no verifier may recompute a hash from chainedEntries.
    entries: PersistedAuditEnvelopeV2[],
    splitBoundary: AuditStoreSplitBoundaryLoadResult,
    findings: AuditIntegrityFinding[],
    useCache = false
  ): Promise<void> {
    // F2 Option A: a checkpoint entirely within the SEALED legacy region can never be root-recomputed from the current
    // in-memory entry set, since this instance never attempted to read those entries (`checkpoint_sequence <= sealedTipSequence`).
    // Resolve it BEFORE the read so `readCheckpoints` can also SKIP a sealed-region checkpoint file unreadable at this privilege.
    const sealedTipSequence = splitBoundary.status === "valid" ? splitBoundary.boundary.sealed_tip_sequence : 0;
    const { records: checkpoints, complete: enumerationComplete } =
      await this.readCheckpointsWithCompleteness("audit-checkpoint", findings, sealedTipSequence, useCache);
    const entryBySequence = new Map(entries.map((entry) => [entry.sequence, entry]));
    let highestCheckpoint = 0;
    // IC-05-DG: audit-checkpoint sequences whose Ed25519 signature verified against this instance's configured trust basis.
    const resolverVerifiedSequences = new Set<number>();
    const passSignerCache = new Map<string, Promise<AuditCheckpointKeyResolution>>();
    // F3: the lowest surviving chained sequence; checkpoints below it span rotated-out or sealed entries.
    const rotationFloor = entries[0]?.sequence ?? Math.max(sealedTipSequence, legacyCount) + 1;

    for (const checkpoint of checkpoints) {
      if (checkpoint.checkpoint_sequence > highestCheckpoint) {
        highestCheckpoint = checkpoint.checkpoint_sequence;
      }

      // A checkpoint whose range dips below the surviving floor spans
      // rotated-out entries, OR sits entirely within the sealed split-boundary
      // region. Skip the root re-derivation (it would always mismatch, since
      // the leaves are gone or were never loaded), but still verify its signature
      // below. The CURRENT chain's integrity is anchored by the MAC'd rotation
      // anchor (or the MAC'd split-boundary record) + the forward walk, not by
      // these historical checkpoints, so skipping the root recomputation here
      // is not a fail-open for the protected property.
      const spansRotatedEntries =
        checkpoint.checkpoint_sequence <= sealedTipSequence ||
        (checkpoint.from_sequence > legacyCount &&
          checkpoint.from_sequence < rotationFloor);

      if (!spansRotatedEntries) {
        const hashes: string[] = [];
        for (
          let sequence = checkpoint.from_sequence;
          sequence <= checkpoint.checkpoint_sequence;
          sequence++
        ) {
          if (sequence <= legacyCount) {
            if (
              checkpoint.from_sequence === 1 &&
              checkpoint.checkpoint_sequence === legacyCount
            ) {
              hashes.push(legacyAnchorHash);
              break;
            }
            findings.push({
              kind: "checkpoint_root_mismatch",
              sequence,
              message: `checkpoint includes legacy sequence ${sequence} outside the legacy anchor`,
            });
            continue;
          }
          const entry = entryBySequence.get(sequence);
          if (!entry) {
            findings.push({
              kind: "checkpoint_root_mismatch",
              sequence,
              message: `checkpoint references missing audit sequence ${sequence}`,
            });
            continue;
          }
          hashes.push(entry.entry_hash);
        }

        // Checkpoint root invariant: the persisted root is recomputed from the
        // verified entry hashes on load, so a checkpoint cannot bless a changed
        // span by carrying its own root_hash.
        const expectedRoot = computeAuditRoot(hashes);
        if (checkpoint.root_hash !== expectedRoot) {
          findings.push({
            kind: "checkpoint_root_mismatch",
            sequence: checkpoint.checkpoint_sequence,
            expected: expectedRoot,
            actual: checkpoint.root_hash,
            message: `checkpoint root mismatch at sequence ${checkpoint.checkpoint_sequence}`,
          });
        }
      }

      const resolverVerified = await this.verifyCheckpointRecordSignature(
        checkpoint,
        findings,
        passSignerCache,
        useCache
      );
      if (resolverVerified && checkpoint.checkpoint_kind === "audit-checkpoint") {
        resolverVerifiedSequences.add(checkpoint.checkpoint_sequence);
        this.highestCommittedSignedCheckpointSequence = Math.max(
          this.highestCommittedSignedCheckpointSequence,
          checkpoint.checkpoint_sequence
        );
      }
    }

    await this.detectCheckpointSigningState(
      checkpoints,
      entries,
      enumerationComplete,
      resolverVerifiedSequences,
      sealedTipSequence,
      findings
    );

    this.lastCheckpointSequence = highestCheckpoint;
  }

  /**
   * Verify one checkpoint record's signature, pushing findings for every
   * failure shape. Returns true iff the signature verified against this
   * instance's CONFIGURED trust basis: the signer's RESOLVED (authenticated)
   * keys, or — only under the explicit `trustEmbeddedCheckpointPublicKeys`
   * opt-in, and only when the resolver yields nothing — the record's
   * embedded key. The IC-05-DG coverage predicates consume exactly this
   * set, so their unforgeability argument ("a planted record can never
   * satisfy a witness dishonestly") is precisely as strong as the trust
   * basis the instance was constructed with: production never opts in (the
   * constructor derives the authenticated fortress resolver), so on a
   * fortress the set contains only records chaining to fortress-held
   * identity material; the opt-in seam (export tooling self-checks, tests)
   * already accepts self-consistency as its trust basis, and inherits the
   * same degradation here rather than a false TAMPERED verdict.
   */
  private async verifyCheckpointRecordSignature(
    checkpoint: AuditCheckpointRecord,
    findings: AuditIntegrityFinding[],
    passSignerCache?: Map<string, Promise<AuditCheckpointKeyResolution>>,
    useCache = false
  ): Promise<boolean> {
    if (checkpoint.unsigned) return false;
    if (!checkpoint.signer_kid || !checkpoint.signature) {
      findings.push({
        kind: "checkpoint_signature_mismatch",
        sequence: checkpoint.checkpoint_sequence,
        message: `checkpoint ${checkpoint.checkpoint_sequence} is marked signed but lacks signer data`,
      });
      return false;
    }

    let resolution: AuditCheckpointKeyResolution;
    try {
      let pending = passSignerCache?.get(checkpoint.signer_kid);
      if (!pending) {
        pending = Promise.resolve(this.checkpointPublicKeyResolver(checkpoint.signer_kid));
        passSignerCache?.set(checkpoint.signer_kid, pending);
      }
      resolution = await pending;
    } catch {
      // A resolver failure reads as "signer unknown" and surfaces as a finding below; never verified.
      resolution = undefined;
    }
    const resolvedPublicKeys = normalizeResolvedCheckpointKeys(resolution);
    // Checkpoint trust-basis invariant: an embedded public key is part of the
    // checkpoint being verified, so it is attacker-controlled unless the caller
    // explicitly asks for an internal-consistency check instead of signer trust.
    // When the resolver DID return authenticated keys, they are authoritative
    // for this signer_kid: a signature that fails against them is a mismatch,
    // never a reason to retry against the embedded copy.
    if (resolvedPublicKeys.length === 0) {
      const embedded = resolveEmbeddedCheckpointKeyCandidate(
        checkpoint,
        this.trustEmbeddedCheckpointPublicKeys
      );
      if (embedded.status !== "ok") {
        findings.push({
          kind:
            embedded.status === "embedded_untrusted"
              ? "checkpoint_signature_embedded_key_untrusted"
              : embedded.status === "mismatch"
                ? "checkpoint_signature_mismatch"
                : "checkpoint_signature_unverifiable",
          sequence: checkpoint.checkpoint_sequence,
          message:
            embedded.status === "embedded_untrusted"
              ? `checkpoint signer ${checkpoint.signer_kid} has only an embedded public key; ` +
                "configure checkpointPublicKeyResolver with an authenticated key, or explicitly opt in to embedded-key self-checks"
              : embedded.status === "mismatch"
                ? `checkpoint ${checkpoint.checkpoint_sequence} lacks required hybrid embedded public key material`
                : `checkpoint signer ${checkpoint.signer_kid} has no known public key`,
        });
        return false;
      }
      resolvedPublicKeys.push(embedded.candidate);
      const basisKey = computeCheckpointTrustBasisKey(resolvedPublicKeys, true);
      if (useCache && this.checkpointCache.isSignatureVerified(checkpoint, basisKey)) return true;
      const selfConsistent = verifyCheckpointAgainstCandidates(checkpoint, resolvedPublicKeys);
      if (!selfConsistent) {
        findings.push({
          kind: "checkpoint_signature_mismatch",
          sequence: checkpoint.checkpoint_sequence,
          message: `checkpoint signature mismatch at sequence ${checkpoint.checkpoint_sequence}`,
        });
      } else if (useCache) {
        this.checkpointCache.markSignatureVerified(checkpoint, basisKey);
      }
      return selfConsistent;
    }

    const basisKey = computeCheckpointTrustBasisKey(resolvedPublicKeys, false);
    if (useCache && this.checkpointCache.isSignatureVerified(checkpoint, basisKey)) return true;
    const valid = verifyCheckpointAgainstCandidates(checkpoint, resolvedPublicKeys);
    if (!valid) {
      findings.push({
        kind: "checkpoint_signature_mismatch",
        sequence: checkpoint.checkpoint_sequence,
        message: `checkpoint signature mismatch at sequence ${checkpoint.checkpoint_sequence}`,
      });
      return false;
    }
    if (useCache) this.checkpointCache.markSignatureVerified(checkpoint, basisKey);
    return true;
  }

  private async readCheckpoints(
    kind: "audit-checkpoint" | "legacy-anchor",
    findings: AuditIntegrityFinding[],
    // F2 Option A: the sealed split-boundary tip (0 when there is no VALID
    // boundary). A checkpoint whose key-sequence sits at or below this tip
    // anchors ONLY the sealed legacy region, whose integrity is carried by the
    // MAC'd boundary + the root-only sealed-region crypto walk, NOT by these
    // legacy checkpoints. On an armed box those files were written by a
    // pre-split ROOT daemon (root-owned 0600) and are unreadable at the operator
    // uid, so their read throws EACCES. Below, such a read is SKIPPED (never a
    // finding) exactly as the routine load already skips sealed ENTRIES; a
    // genuine tamper/IO fault, or any unreadable checkpoint ABOVE the tip, still
    // fails closed. This is the READ-side analogue of the sealed-region skip that
    // `verifyCheckpoints` already applies to the root RE-DERIVATION.
    sealedTipSequence = 0
  ): Promise<AuditCheckpointRecord[]> {
    const { records } = await this.readCheckpointsWithCompleteness(
      kind,
      findings,
      sealedTipSequence
    );
    return records;
  }

  /**
   * IC-05-DG: checkpoint enumeration with COMPLETENESS as a first-class
   * result. This wrapper is the single place the verdict is computed, so
   * consumers cannot re-derive it inconsistently (§h Q5).
   *
   * `complete` is true iff `storage.list` succeeded AND every listed record
   * was read, parsed, shape-checked, and IDENTITY-BOUND, or was skipped
   * under the one sanctioned exemption (a sealed-split-region record
   * unreadable with a PERMISSION error, whose integrity the boundary MAC
   * already carries). Anything else — the list itself, any read above the
   * sealed tip, any parse/shape/bound failure — makes the enumeration
   * PARTIAL. The binding rule, enforced at the detection pass: a durable
   * floor (latch establishment or re-establishment) or head
   * re-establishment/raise may be computed ONLY from a complete enumeration
   * that is also coverage-finding-free; a partial enumeration may raise
   * findings but may never stamp state. "Read nothing" and "nothing exists"
   * are different verdicts, and only the second is evidence (the R3-e
   * lesson: a self-heal stamped a floor from a partial read and permanently
   * legalized a stripped prefix).
   *
   * Honesty bound (review finding 1): completeness keys on read/parse
   * FAILURE and is structurally blind to DELETION — a deleted record lists
   * as nothing and errors as nothing. Completeness is only the PRECONDITION
   * for deletion detection (so "absent from the listed set" is meaningful);
   * the coverage invariant is what sees deletion.
   */
  private async readCheckpointsWithCompleteness(
    kind: "audit-checkpoint" | "legacy-anchor",
    findings: AuditIntegrityFinding[],
    sealedTipSequence = 0,
    useCache = false
  ): Promise<{ records: AuditCheckpointRecord[]; complete: boolean }> {
    const records: AuditCheckpointRecord[] = [];
    let complete = true;
    let metas;
    try {
      metas = await this.storage.list(AUDIT_CHECKPOINT_NAMESPACE, `${kind}-`);
    } catch (err) {
      findings.push({
        kind: "storage_unavailable",
        message: `audit checkpoints could not be listed: ${failureMessage(err)}`,
      });
      return { records, complete: false };
    }

    for await (const { meta, outcome } of readCheckpointBodies(
      this.storage,
      AUDIT_CHECKPOINT_NAMESPACE,
      metas,
      AUDIT_ENTRY_READ_CONCURRENCY
    )) {
      const keySeq = parseCheckpointKeySequence(meta.key);
      const inSealedRegion =
        sealedTipSequence > 0 && keySeq !== null && keySeq <= sealedTipSequence;
      let raw: Uint8Array | null;
      try {
        if (outcome.state === "faulted") throw outcome.error;
        raw = outcome.raw;
      } catch (err) {
        // F2: skip root-owned sealed-region checkpoints unreadable at operator uid without flipping completeness.
        if (inSealedRegion && isPermissionError(err)) {
          continue;
        }
        complete = false;
        findings.push({
          kind: "storage_unavailable",
          key: meta.key,
          message: `audit checkpoint ${meta.key} could not be read: ${failureMessage(err)}`,
        });
        continue;
      }
      if (!raw) {
        complete = false;
        findings.push({
          kind: "checkpoint_malformed",
          key: meta.key,
          message: `audit checkpoint ${meta.key} disappeared during load`,
        });
        continue;
      }
      const byteHash = useCache ? sha256Hex(raw) : undefined;
      if (useCache && byteHash) {
        const cachedRecord = this.checkpointCache.getParsed(meta.key, kind, byteHash);
        if (cachedRecord) {
          records.push(cachedRecord);
          continue;
        }
      }
      let parsed: unknown;
      try {
        parsed = JSON.parse(bytesToString(raw));
        if (!isAuditCheckpointRecord(parsed) || parsed.checkpoint_kind !== kind) {
          throw new Error("invalid checkpoint shape");
        }
      } catch {
        complete = false;
        findings.push({
          kind: "checkpoint_malformed",
          key: meta.key,
          message: `audit checkpoint ${meta.key} is malformed`,
        });
        continue;
      }
      const record = parsed as AuditCheckpointRecord;
      // Bound checkpoint identity (re-gate NEW-2): the record's internal
      // sequence MUST equal the sequence its storage key encodes. Nothing
      // bound them before, so a byte-copy of a validly signed record planted
      // at a deleted record's key parsed, verified, and satisfied a bare
      // key-set existence check as a second copy, masking the deletion. With
      // the binding, the plant is loud AND sterile: the mismatch is
      // malformed (bound-identity variant, carrying BOTH sequences per
      // DELTA-2 so an operator can tell a deliberate plant from generic
      // corruption), the enumeration flips PARTIAL (no stamping, scoped
      // indeterminate finding, strict fails closed), and no reference is
      // satisfied.
      if (keySeq === null || keySeq !== record.checkpoint_sequence) {
        complete = false;
        findings.push({
          kind: "checkpoint_malformed",
          variant: "bound-identity",
          key: meta.key,
          sequence: record.checkpoint_sequence,
          expected: keySeq ?? "unparseable-key",
          actual: record.checkpoint_sequence,
          message:
            `audit checkpoint ${meta.key} fails bound identity: its storage key encodes ` +
            `sequence ${keySeq ?? "(unparseable)"} but the record claims ` +
            `${record.checkpoint_sequence} (a planted or misfiled record, never a writer-produced state)`,
        });
        continue;
      }
      records.push(useCache && byteHash ? this.checkpointCache.putParsed(meta.key, kind, byteHash, record) : record);
    }

    return {
      records: records.sort((a, b) => a.checkpoint_sequence - b.checkpoint_sequence),
      complete,
    };
  }

  private collectHashesSinceLastCheckpoint(): string[] {
    if (this.lastCheckpointSequence <= 0) {
      return this.chainEntries.map((entry) => entry.entry_hash);
    }
    return this.chainEntries
      .filter((entry) => entry.sequence > this.lastCheckpointSequence)
      .map((entry) => entry.entry_hash);
  }

  private ownEntriesCoveredThrough(sequence: number): boolean {
    // Reload publication can move the shared tip without the lock; only this instance's own persisted high-water proves its entries are covered, so a stale tip can cause an early checkpoint, never a late one.
    // The guard is required: an own entry outside the captured target keeps its age and count, so the next barrier checkpoints it early, never late.
    return this.ownHighestPersistedSequence <= sequence;
  }

  private async writeCheckpointIfNeeded(
    _reason: string,
    held?: { keys: string[]; signal: AuditWriteLockAbortSignal },
  ): Promise<void> {
    // An older reload can empty the shared hash buffer while this writer still has persisted entries to seal.
    if (this.checkpointInFlight || (this.hashesSinceCheckpoint.length === 0 &&
      this.ownHighestPersistedSequence <= Math.max(this.lastCheckpointSequence, this.ownCoveredThroughSequence))) return;
    this.checkpointInFlight = true;
    const generation = ++this.checkpointFlightGeneration;
    try {
      const write = async (keys: string[], signal: AuditWriteLockAbortSignal): Promise<void> => {
        this.assertAuditWriteLockActive(signal);
        this.checkpointFlightSignal = signal;
        // F2 Option A: never ask for hashes at or below a valid split
        // boundary's sealed tip, since those entries are the legacy region
        // this instance's routine paths must never attempt to read. A checkpoint
        // whose natural `from_sequence` would dip into the sealed region
        // instead starts right after it, mirroring how `verifyCheckpoints`
        // already tolerates a checkpoint not covering a rotated/sealed
        // prefix on the READ side. Resolve it BEFORE scanning existing
        // checkpoints so the scan can also skip a sealed-region checkpoint file
        // that is unreadable at this privilege (a root-owned legacy file on an
        // armed box) instead of throwing EACCES out of the append/checkpoint path.
        const splitBoundary = await this.loadSplitBoundary();
        this.assertAuditWriteLockActive(signal);
        const sealedTipSequence =
          splitBoundary.status === "valid"
            ? splitBoundary.boundary.sealed_tip_sequence
            : 0;
        const previousCheckpointSequence =
          await this.readHighestAuditCheckpointSequence(sealedTipSequence, signal);
        this.assertAuditWriteLockActive(signal);
        // The target includes this writer's own persisted high-water, so a stale tip published by an unlocked reload cannot leave this writer's own entries outside the checkpoint.
        const checkpointSequence = Math.max(this.nextSequence - 1, this.ownHighestPersistedSequence);
        const rotationAnchor = await this.loadRotationAnchor([]);
        this.assertAuditWriteLockActive(signal);
        const fromSequence = Math.max(
          previousCheckpointSequence + 1,
          sealedTipSequence + 1,
          // Only the local master-key MAC verified by loadRotationAnchor authorizes this chain's retention cut; filenames cannot authorize omitted leaves.
          rotationAnchor.status === "valid" ? rotationAnchor.base_sequence : 0
        );
        const collected = await this.collectPersistedEntryHashes(
          fromSequence,
          checkpointSequence,
          sealedTipSequence,
          keys,
          signal,
        );
        this.assertAuditWriteLockActive(signal);
        // Only complete, unique occupancy can authorize signing control writes;
        // a nonempty prefix is not evidence for the declared complete range.
        if (collected.status === "incomplete") {
          // Range occupancy is not signing-control evidence: stderr only, once
          // per incomplete episode, with no subscriber, finding or durable write.
          if (!this.checkpointRangeFaultLatched) {
            this.checkpointRangeFaultLatched = true;
            // SAFETY: stderr reports range status without entry content or audit-backed logging.
            console.error(`${AUDIT_CHECKPOINT_RANGE_DIAGNOSTIC_PREFIX} incomplete (${collected.reason} at sequence ${collected.atSequence})`);
          }
          return;
        }
        if (this.checkpointRangeFaultLatched) {
          this.checkpointRangeFaultLatched = false;
          // SAFETY: stderr reports range recovery without entry content or audit-backed logging.
          console.error(`${AUDIT_CHECKPOINT_RANGE_DIAGNOSTIC_PREFIX} recovered`);
        }
        // Even an already-covered range must observe every above-floor body
        // fault before resolving, as the base's collector did.
        if (fromSequence > checkpointSequence) {
          // Reconcile only the discovered range; newer own entries can remain uncovered.
          // A sealed-region discovery can skip unreadable checkpoints, so it must not lower the known checkpoint floor.
          this.lastCheckpointSequence = Math.max(this.lastCheckpointSequence, previousCheckpointSequence);
          const coveredHashes = new Set(this.chainEntries
            .filter(entry => entry.sequence <= checkpointSequence)
            .map(entry => entry.entry_hash));
          this.hashesSinceCheckpoint = this.hashesSinceCheckpoint.filter(hash => !coveredHashes.has(hash));
          // ownEntriesCoveredThrough must authorize both the reset and the ownCoveredThroughSequence advance.
          if (this.ownEntriesCoveredThrough(checkpointSequence)) {
            this.criticalAppendsSinceCheckpoint = 0;
            this.oldestUncheckpointedOwnEntryAt = undefined;
            this.ownCoveredThroughSequence = Math.max(this.ownCoveredThroughSequence, checkpointSequence);
          }
          return;
        }
        const hashes = collected.hashes;
        await this.writeCheckpointRecord({
          checkpoint_kind: "audit-checkpoint",
          checkpoint_sequence: checkpointSequence,
          from_sequence: fromSequence,
          // Checkpoint write invariant: the root is derived from persisted entry
          // hashes collected while the write lock is held, not from mutable
          // in-memory payloads or caller-provided checkpoint material.
          root_hash: computeAuditRoot(hashes),
          previous_checkpoint_sequence: previousCheckpointSequence,
          signed_at: new Date().toISOString(),
        }, signal);
        this.assertAuditWriteLockActive(signal);
        this.lastCheckpointSequence = Math.max(this.lastCheckpointSequence, checkpointSequence);
        const coveredHashes = new Set(this.chainEntries
          .filter(entry => entry.sequence <= checkpointSequence)
          .map(entry => entry.entry_hash));
        this.hashesSinceCheckpoint = this.hashesSinceCheckpoint.filter(hash => !coveredHashes.has(hash));
        // ownEntriesCoveredThrough must authorize both the reset and the ownCoveredThroughSequence advance.
        if (this.ownEntriesCoveredThrough(checkpointSequence)) {
          this.criticalAppendsSinceCheckpoint = 0;
          this.oldestUncheckpointedOwnEntryAt = undefined;
          this.ownCoveredThroughSequence = Math.max(this.ownCoveredThroughSequence, checkpointSequence);
        }
      };
      if (held) {
        await write(held.keys, held.signal);
      } else {
        await this.withAuditWriteLock(async (signal) => {
          const { keys } = await this.freshenChainStateFromDisk(signal);
          await write(keys, signal);
        });
      }
    } finally {
      // An abandoned callback can settle during a newer hold's collection.
      if (this.checkpointFlightGeneration === generation) {
        this.checkpointInFlight = false;
        this.checkpointFlightSignal = undefined;
      }
    }
  }

  private async readHighestAuditCheckpointSequence(
    sealedTipSequence = 0,
    signal?: AuditWriteLockAbortSignal,
  ): Promise<number> {
    // DEBT(AUDIT-CHECKPOINT-LIFETIME-GROWTH): checkpoints are never pruned;
    // one record per checkpointInterval critical appends accumulates for the
    // fortress lifetime. Each checkpoint write retains O(checkpoints) names and
    // body reads, amortized over checkpointInterval critical appends; every
    // unsealed read fault must still refuse the append, including older records.
    const keys = typeof this.storage.listKeys === "function"
      ? await this.storage.listKeys(AUDIT_CHECKPOINT_NAMESPACE, "audit-checkpoint-")
      : (await this.storage.list(AUDIT_CHECKPOINT_NAMESPACE, "audit-checkpoint-")).map((meta) => meta.key);
    // Preserve all-record traversal in total key order: filenames neither
    // establish the parsed maximum nor excuse an earlier record's read fault.
    keys.sort(compareAuditKeys);
    let highest = 0;
    // Must match the f1a35781 predecessor oracle in audit-log-checkpoint-read-schedule.test.ts.
    const reads = new OrderedAuditBodyReads(this.storage, AUDIT_CHECKPOINT_NAMESPACE, keys, signal);
    try {
      while (true) {
        if (signal) this.assertAuditWriteLockActive(signal);
        const next = await reads.next();
        if (next.phase === "state_ABORTED") throw this.auditLockHoldDeadlineError();
        if (next.phase === "state_EXHAUSTED") break;
        const { key, outcome } = next;
        // F2 Option A: the operator's own checkpoints are always ABOVE the sealed
        // tip, so a sealed-region checkpoint the operator uid cannot open on an
        // armed box (root-owned legacy file) is never the highest and can be
        // skipped silently. A non-permission fault, or an unreadable checkpoint
        // above the tip, still surfaces (rethrown to the append/checkpoint caller,
        // which fails closed rather than under-counting the checkpoint floor).
        const keySeq = parseCheckpointKeySequence(key);
        const inSealedRegion =
          sealedTipSequence > 0 && keySeq !== null && keySeq <= sealedTipSequence;
        let raw: Uint8Array | null;
        try {
          if (outcome.state === "faulted") throw outcome.error;
          raw = outcome.raw;
        } catch (err) {
          if (inSealedRegion && isPermissionError(err)) continue;
          throw err;
        }
        if (!raw) continue;
        try {
          const parsed = JSON.parse(bytesToString(raw));
          if (
            isAuditCheckpointRecord(parsed) &&
            parsed.checkpoint_kind === "audit-checkpoint"
          ) {
            highest = Math.max(highest, parsed.checkpoint_sequence);
          }
        } catch {
          // Full verification reports malformed checkpoints.
        }
      }
    } finally { reads.stop(); }
    return highest;
  }

  private async collectPersistedEntryHashes(
    fromSequence: number,
    toSequence: number,
    sealedTipSequence: number,
    keys: readonly string[],
    signal?: AuditWriteLockAbortSignal,
  ): Promise<PersistedEntryHashCollection> {
    const bySequence = new Map<number, string>();
    let duplicate: number | undefined;
    // Accepted residual: filenames do not authenticate envelope sequences, so
    // every entry body above the sealed tip is read, as before. Reusing keys
    // saves one listing; body reads are unchanged, amortized over the checkpoint
    // interval. A cheaper collector needs authenticated key/envelope agreement.
    // DEBT(AUDIT-CHECKPOINT-LINEAR-READ): a due checkpoint still reads every entry body above the sealed tip under the write lock; reads overlap up to AUDIT_CHECKPOINT_READ_CONCURRENCY.
    // Filtering must precede admission so sealed and legacy names never enter storage.
    const orderedKeys = [...keys].sort(compareAuditKeys).filter((key) => {
      if (!key.startsWith("entry-")) return false;
      const seq = parseEntryKeySequence(key);
      return !(seq !== null && seq <= sealedTipSequence);
    });
    // Must match the f1a35781 collector oracle in audit-log-checkpoint-read-schedule.test.ts.
    const reads = new OrderedAuditBodyReads(this.storage, AUDIT_NAMESPACE, orderedKeys, signal);
    try {
      while (true) {
        if (signal) this.assertAuditWriteLockActive(signal);
        const next = await reads.next();
        if (next.phase === "state_ABORTED") throw this.auditLockHoldDeadlineError();
        if (next.phase === "state_EXHAUSTED") break;
        const { outcome } = next;
        if (outcome.state === "faulted") throw outcome.error;
        const raw = outcome.raw;
        if (!raw) continue;
        try {
          const parsed = JSON.parse(bytesToString(raw));
          if (isPersistedAuditEnvelopeV2(parsed)) {
            // Envelope sequence is authoritative, including identical copies
            // under out-of-range filenames; never collapse duplicate occupancy.
            if (bySequence.has(parsed.sequence) &&
                parsed.sequence >= fromSequence && parsed.sequence <= toSequence) {
              duplicate = duplicate === undefined ? parsed.sequence : Math.min(duplicate, parsed.sequence);
            }
            bySequence.set(parsed.sequence, parsed.entry_hash);
          }
        } catch {
          // Full verification reports malformed entries; missing occupancy is a gap.
        }
      }
    } finally { reads.stop(); }
    if (duplicate !== undefined) return { status: "incomplete", reason: "duplicate", atSequence: duplicate };
    const hashes: string[] = [];
    for (let sequence = fromSequence; sequence <= toSequence; sequence++) {
      const hash = bySequence.get(sequence);
      if (!hash) return { status: "incomplete", reason: "gap", atSequence: sequence };
      hashes.push(hash);
    }
    return { status: "complete", hashes };
  }

  private async writeCheckpointRecord(
    payload: AuditCheckpointSigningPayload,
    // IC-05-DG: the held audit-write-lock signal, required for every signing
    // control-record write (the LD6 chokepoint refuses to run without one).
    // The legacy-anchor writer passes none and touches no control record —
    // the floor logic is scoped to the "audit-checkpoint" kind because the
    // legacy anchor's `checkpoint_sequence` counts the LEGACY entry space
    // and would poison the chained-sequence floor.
    signal?: AuditWriteLockAbortSignal
  ): Promise<void> {
    let signed: AuditCheckpointSignature | null = null;
    let signerFailure: {
      reasonClass: CheckpointSignerFailureReasonClass;
      message: string;
    } | null = null;
    try {
      signed = (await this.checkpointSigner(payload)) ?? null;
    } catch (err) {
      // A signer that THROWS is a failure (unreadable identity material, a
      // failed signing op), not an identity-less fortress. The plaintext
      // `unsigned_reason` written below stays a diagnostic only — an at-rest
      // failure CLAIM an attacker can rewrite into the honest-absence shape
      // would be false assurance (the #1243 round-3 reason-spoof) — so the
      // authenticated failure EVIDENCE goes into the signing head's incident
      // ring instead (IC-05-DG binding constraint 1), and the load path
      // raises `checkpoint_signing_error` from ring membership.
      // SAFETY: raw stderr is the contract here: this diagnostic must reach
      // the operator console even when the audit log itself is the failing
      // component, so it cannot route through any audit-backed logger.
      signerFailure =
        err instanceof CheckpointSignerUnavailableError
          ? { reasonClass: err.reasonClass, message: err.message }
          : { reasonClass: "signing_failed", message: failureMessage(err) };
      // SAFETY: raw stderr is the contract here (see the comment above): the
      // diagnostic must reach the operator console even when the audit log
      // itself is the failing component.
      console.error(
        `[audit-log] checkpoint ${payload.checkpoint_sequence} written UNSIGNED because the signer FAILED (not identity absence): ${signerFailure.message}`
      );
    }

    const controlWritesEnabled =
      payload.checkpoint_kind === "audit-checkpoint" &&
      signal !== undefined &&
      this.signingDetectionMode === "fortress";
    let armedThisWrite = false;

    if (controlWritesEnabled && signerFailure) {
      // Incident ordering (§d): the head's authenticated incident update is
      // attempted BEFORE the unsigned checkpoint record itself is persisted;
      // if the head write fails, the unsigned checkpoint (at/above the
      // floor) reads as `checkpoint_signing_downgrade` on the next load —
      // louder than the accurate classification, the monotone direction.
      try {
        const latchRead = await this.readSigningLatchV2();
        // Head creation roster: the arm sequence, or the first signer
        // incident of a NEVER-ARMED store (the day-one-corruption window —
        // without it, a fortress whose identity rots before the first
        // interval never arms and every checkpoint is honest-unsigned-shaped
        // forever). Post-arm head absence is deletion evidence and is never
        // silently re-created here.
        const neverArmed =
          latchRead.status === "absent" && !this.signingEvidenceSeen;
        const result = await this.writeSigningControlRecord(signal, {
          record: "head",
          ensure: neverArmed,
          addIncidents: [
            {
              sequence: payload.checkpoint_sequence,
              reason_class: signerFailure.reasonClass,
            },
          ],
        });
        if (result === "written") this.signingEvidenceSeen = true;
      } catch (err) {
        this.notifySigningControlWriteFailure(
          `signing-incident record for checkpoint ${payload.checkpoint_sequence} failed`,
          err
        );
      }
    }

    if (controlWritesEnabled && signed) {
      // The arm sequence (§d), steps 1-2 of head-ensure → arm → sign →
      // tip+floor-commit, all inside the caller's single write-lock hold.
      // The head is ensured FIRST precisely so "armed with no head" cannot
      // be produced by an honest crash: post-arm, head-absence is always
      // evidence of deletion or a loudly-diagnosed ensure failure.
      try {
        const latchRead = await this.readSigningLatchV2();
        if (latchRead.status === "absent") {
          if (!this.signingEvidenceSeen) {
            await this.writeSigningControlRecord(signal, {
              record: "head",
              ensure: true,
            });
            const result = await this.writeSigningControlRecord(signal, {
              record: "latch",
              // v2 FORWARD commitment: "every audit-checkpoint at or above
              // this sequence is signed" — written exactly once, immediately
              // before the first signed checkpoint persists. Not the
              // round-2/3 historical claim, whose referent had to survive
              // (R2-c) and whose crash shapes were indistinguishable from
              // deletion.
              armed_at_sequence: payload.checkpoint_sequence,
              signer_kid: signed.signer_kid,
              armed_at: payload.signed_at,
            });
            armedThisWrite = result === "written";
            this.signingEvidenceSeen = true;
          } else {
            // TOCTOU guard: this process has OBSERVED signing evidence, so a
            // now-absent latch is an erasure, not a fresh fortress. Arming
            // here would silently re-mint the control records at a rolled
            // floor; the next LOAD's recovery pass owns this, strict-closed
            // and latched.
            // SAFETY: stderr diagnostic (operator-facing); the programmatic
            // channel is the next load's strict-closed recovery pass.
            console.error(
              "[audit-log] signing latch is absent on a store with observed signing evidence; leaving recovery to the next load pass"
            );
          }
        }
      } catch (err) {
        this.notifySigningControlWriteFailure(
          "signing-latch arm sequence failed (the signed checkpoint is still written; re-arming retries on later writes and loads)",
          err
        );
      }
    }

    // Production checkpoints are signed by the constructor-derived fortress
    // identity binding (IC-05); a checkpoint may still be unsigned when the
    // store provably holds no signable identity (fresh fortress before
    // bootstrap, a store whose adapter cannot reach identity records). That
    // honest bound is serialized as `unsigned` with the identity-absence
    // reason, instead of fabricating signer evidence or silently trusting a
    // fallback key. Both `unsigned_reason` strings are COSMETIC
    // operator-facing prose with zero trust weight: no load-time decision
    // consumes them (IC-05-DG binding constraint 1 — the authenticated
    // evidence is the signing head's incident ring).
    const record: AuditCheckpointRecord = {
      schema_version: AUDIT_CHECKPOINT_SCHEMA_VERSION,
      ...payload,
      signer_kid: signed?.signer_kid ?? null,
      signature: signed?.signature ?? null,
      signature_algorithm: signed ? (signed.signature_algorithm ?? "Ed25519") : null,
      ...(signed?.signature_suite ? { signature_suite: signed.signature_suite } : {}),
      ...(signed?.pq_signature ? { pq_signature: signed.pq_signature } : {}),
      ...(signed?.pq_public_key ? { pq_public_key: signed.pq_public_key } : {}),
      payload_encoding: "domain-separated-canonical-json-v1",
      unsigned: !signed,
      ...(signed?.public_key ? { public_key: signed.public_key } : {}),
      ...(!signed
        ? {
            unsigned_reason: signerFailure
              ? AUDIT_UNSIGNED_REASON_SIGNER_ERROR
              : AUDIT_UNSIGNED_REASON_NO_IDENTITY,
          }
        : {}),
    };
    const key = `${AUDIT_CHECKPOINT_KEY_PREFIXES[payload.checkpoint_kind]}${String(payload.checkpoint_sequence).padStart(20, "0")}`;
    // Signing can outlive the hold too: expiry before persistence is issued
    // must leave no checkpoint, even when the signer eventually returns.
    if (signal) this.assertAuditWriteLockActive(signal);
    await this.storage.write(
      AUDIT_CHECKPOINT_NAMESPACE,
      key,
      stringToBytes(JSON.stringify(record))
    );
    if (payload.checkpoint_kind === "audit-checkpoint" && signed) {
      this.highestCommittedSignedCheckpointSequence = Math.max(
        this.highestCommittedSignedCheckpointSequence,
        payload.checkpoint_sequence
      );
    }

    if (controlWritesEnabled && signed) {
      // Sign-then-commit ordering (§d): the tip advances AFTER the
      // checkpoint's persist, in the same lock hold — the rejected
      // commit-tip-then-persist ordering would mint a permanent hard
      // MISSING_TAIL finding from an honest crash between the two writes
      // (a self-brick for strict readers). The cost is the honestly-named
      // §g residual: a checkpoint deleted in the window before its tip
      // commit is unwitnessed (one lock-held write pair wide in the healthy
      // path; wider only while this advance keeps failing, which is loud
      // below every interval). At arm time this same write commits the tip
      // AND the floor together in ONE head write (step 4; DELTA-3: no
      // interleaving may ever persist a committed tip over an uncommitted
      // floor). A tip-advance failure never aborts the checkpoint write
      // itself — same audit-record-preservation principle as the
      // arming-write-failure rule.
      try {
        await this.writeSigningControlRecord(signal, {
          record: "head",
          tipCandidate: payload.checkpoint_sequence,
          ...(armedThisWrite
            ? { floorCandidate: payload.checkpoint_sequence }
            : {}),
        });
      } catch (err) {
        this.notifySigningControlWriteFailure(
          `signing-head tip advance for checkpoint ${payload.checkpoint_sequence} failed`,
          err
        );
      }
    }
  }

  private async reportIntegrityFindingsIfAny(): Promise<void> {
    if (this.integrityFindings.length === 0) return;
    const signature = JSON.stringify(
      this.integrityFindings.map((finding) => ({
        kind: finding.kind,
        key: finding.key,
        sequence: finding.sequence,
        expected: finding.expected,
        actual: finding.actual,
      }))
    );
    if (signature === this.lastIntegrityAlertSignature) return;
    this.lastIntegrityAlertSignature = signature;

    const event: AuditIntegrityAnomalyEvent = {
      type: "audit_integrity_finding",
      severity: "P1",
      finding_count: this.integrityFindings.length,
      findings: [...this.integrityFindings],
      observed_at: new Date().toISOString(),
    };

    for (const subscriber of this.integrityAnomalySubscribers) {
      try {
        await subscriber(event);
      } catch {
        // Alert subscribers must not mask the integrity failure itself.
      }
    }

    // Subscriber delivery is observational; persisting an alert requires chain authority.
    if (!await this.mayMutateAuditChain()) return;
    await this.writeIntegrityAlertLog(event).catch(() => {
      // The caller still gets AuditIntegrityError in strict mode.
    });
  }

  private async writeIntegrityAlertLog(
    event: AuditIntegrityAnomalyEvent
  ): Promise<void> {
    const line = `${JSON.stringify({
      observed_at: event.observed_at,
      severity: event.severity,
      finding_count: event.finding_count,
      findings: event.findings.map((finding) => ({
        kind: finding.kind,
        key: finding.key,
        sequence: finding.sequence,
      })),
    })}\n`;
    const existing = await this.storage.read(
      AUDIT_INTEGRITY_ALERT_NAMESPACE,
      AUDIT_INTEGRITY_ALERT_KEY
    );
    const next =
      (existing ? bytesToString(existing) : "") + line;
    if (this.filesystemCapabilities) {
      await this.filesystemCapabilities.writeDurable(
        AUDIT_INTEGRITY_ALERT_NAMESPACE,
        AUDIT_INTEGRITY_ALERT_KEY,
        stringToBytes(next)
      );
      return;
    }
    await this.storage.write(
      AUDIT_INTEGRITY_ALERT_NAMESPACE,
      AUDIT_INTEGRITY_ALERT_KEY,
      stringToBytes(next)
    );
  }

  /**
   * Get total number of entries.
   */
  get size(): number {
    return this.entries.length + this.pendingVisibleEntries;
  }
}

/**
 * The signing head's monotone merge rule (LD6): given the RE-READ current
 * record and a writer's intent, every memory moves only in its safe
 * direction, so even a logically stale writer landing last cannot regress
 * detection:
 *  - `incident_count` only grows (monotonic; exactness is diagnostic);
 *  - the incident ring is a union truncated to the K newest by sequence;
 *  - `highest_signed_checkpoint_sequence` is a MAX;
 *  - `lowest_signed_checkpoint_sequence` is a MIN over NON-NULL values —
 *    null is the not-yet-committed sentinel and never participates in the
 *    MIN (re-gate NEW-1: a null must never read as "floor 0", and no code
 *    path may RAISE a committed floor: raising it IS the attack, it
 *    legalizes an erased prefix — lowering only widens the defended range);
 *  - the `latched` ring is a union (dedup by kind+detail) truncated to K2,
 *    with evictions collapsing into the monotonic summary count and the
 *    sticky `hard_downgrade_ever_latched` flag computed over the FULL union
 *    before truncation (DELTA-1: the hard grade is independent of the ring's
 *    eviction policy, so the detail ring can evict freely).
 */
function mergeSigningHead(
  base: SigningHeadData,
  intent: {
    addIncidents?: SigningHeadIncident[];
    tipCandidate?: number;
    floorCandidate?: number | null;
    addMarkers?: SigningHeadLatchedMarker[];
  }
): SigningHeadData {
  return mergeSigningHeadFields(base, intent);
}
