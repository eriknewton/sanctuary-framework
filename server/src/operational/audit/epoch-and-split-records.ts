/**
 * Sanctuary MCP Server — Operational Audit Log Custody-Epoch, Store-Split, and Anchor Helpers
 */

import { join } from "node:path";
import type { StorageBackend } from "../../storage/interface.js";
import { decrypt, encrypt, type EncryptedPayload } from "../../core/encryption.js";
import { derivePurposeKey } from "../../core/key-derivation.js";
import { hmacSha256 } from "../../core/hashing.js";
import { bytesToString, fromBase64url, stringToBytes, toBase64url } from "../../core/encoding.js";
import {
  AUDIT_CHAIN_GENESIS,
  AUDIT_EPOCH_KEYS_KEY,
  AUDIT_HEAD_ANCHOR_KEY,
  AUDIT_ROTATION_ANCHOR_MARKER,
  canonicalJson,
  isAuditRotationAnchorEnvelope,
} from "../../audit/chain.js";
import {
  AUDIT_CHECKPOINT_NAMESPACE,
  AUDIT_HEAD_ANCHOR_MAC_DOMAIN,
  AUDIT_HEAD_ANCHOR_MARKER,
  AUDIT_META_NAMESPACE,
  AUDIT_ROTATION_ANCHOR_KEY,
  AUDIT_ROTATION_ANCHOR_MAC_DOMAIN,
  constantTimeEqual,
  isPermissionError,
  isRecord,
  parseEntryKeySequence,
  type AuditIntegrityFinding,
  type HeadAnchorReadResult,
} from "./types.js";
import { failureMessage } from "./errors-and-config.js";

export { AUDIT_EPOCH_KEYS_KEY };
const AUDIT_EPOCH_KEYS_MARKER = "__sanctuary_audit_epoch_keys_v1";
const AUDIT_EPOCH_MAC_DOMAIN = "sanctuary.audit-epoch-keys.v1\n";
const AUDIT_EPOCH_WRAP_PURPOSE = "audit-epoch-wrap";
const AUDIT_EPOCH_MAC_PURPOSE = "audit-epoch-record-mac";

export interface AuditEpochEntry {
  rotation_id: string;
  rotated_at: string;
  /** Retiring epoch's audit purpose key, AES-256-GCM wrapped under HKDF(master, "audit-epoch-wrap"). */
  wrapped_key: EncryptedPayload;
}

function epochRecordMacBytes(
  macKey: Uint8Array,
  data: { epochs: AuditEpochEntry[] },
): Uint8Array {
  return hmacSha256(
    macKey,
    stringToBytes(AUDIT_EPOCH_MAC_DOMAIN + canonicalJson(data)),
  );
}

export async function readAuditEpochKeys(
  storage: StorageBackend,
  keys: { epochWrapKey: Uint8Array; epochMacKey: Uint8Array },
): Promise<Uint8Array[]> {
  let raw: Uint8Array | null;
  try {
    raw = await storage.read(AUDIT_CHECKPOINT_NAMESPACE, AUDIT_EPOCH_KEYS_KEY);
  } catch {
    return [];
  }
  if (!raw) return [];
  try {
    const parsed = JSON.parse(bytesToString(raw)) as Record<string, unknown>;
    if (parsed?.[AUDIT_EPOCH_KEYS_MARKER] !== true) return [];
    const data = parsed.data as { epochs: AuditEpochEntry[] };
    const mac = parsed.mac;
    if (typeof mac !== "string" || !Array.isArray(data?.epochs)) return [];
    const provided = fromBase64url(mac);
    if (!constantTimeEqual(provided, epochRecordMacBytes(keys.epochMacKey, data))) {
      return [];
    }
    const out: Uint8Array[] = [];
    for (const epoch of data.epochs) {
      out.push(decrypt(epoch.wrapped_key, keys.epochWrapKey));
    }
    return out;
  } catch {
    return [];
  }
}

export async function readCustodyEpochCount(
  storage: StorageBackend,
  keys: { epochMacKey: Uint8Array },
): Promise<
  | { status: "absent" }
  | { status: "present"; count: number }
  | { status: "tampered" }
> {
  let raw: Uint8Array | null;
  try {
    raw = await storage.read(AUDIT_CHECKPOINT_NAMESPACE, AUDIT_EPOCH_KEYS_KEY);
  } catch {
    return { status: "tampered" };
  }
  if (!raw) return { status: "absent" };
  let parsed: Record<string, unknown>;
  try {
    parsed = JSON.parse(bytesToString(raw)) as Record<string, unknown>;
  } catch {
    return { status: "tampered" };
  }
  if (parsed?.[AUDIT_EPOCH_KEYS_MARKER] !== true) return { status: "tampered" };
  const data = parsed.data as { epochs?: AuditEpochEntry[] } | undefined;
  const mac = parsed.mac;
  if (typeof mac !== "string" || !Array.isArray(data?.epochs)) {
    return { status: "tampered" };
  }
  let provided: Uint8Array;
  try {
    provided = fromBase64url(mac);
  } catch {
    return { status: "tampered" };
  }
  if (
    !constantTimeEqual(
      provided,
      epochRecordMacBytes(keys.epochMacKey, { epochs: data.epochs }),
    )
  ) {
    return { status: "tampered" };
  }
  return { status: "present", count: data.epochs.length };
}

export async function readAuditEpochEntries(
  storage: StorageBackend,
  keys: { epochWrapKey: Uint8Array; epochMacKey: Uint8Array },
): Promise<Array<{ entry: AuditEpochEntry; key: Uint8Array }>> {
  const raw = await storage.read(AUDIT_CHECKPOINT_NAMESPACE, AUDIT_EPOCH_KEYS_KEY);
  if (!raw) return [];
  const parsed = JSON.parse(bytesToString(raw)) as Record<string, unknown>;
  if (parsed?.[AUDIT_EPOCH_KEYS_MARKER] !== true) {
    throw new Error("Sanctuary: audit custody-epoch record is malformed (marker missing).");
  }
  const data = parsed.data as { epochs: AuditEpochEntry[] };
  const mac = parsed.mac;
  if (
    typeof mac !== "string" ||
    !Array.isArray(data?.epochs) ||
    !constantTimeEqual(fromBase64url(mac), epochRecordMacBytes(keys.epochMacKey, data))
  ) {
    throw new Error(
      "Sanctuary: audit custody-epoch record failed authentication (tampered, forged, or wrong key). Refusing to rotate over it.",
    );
  }
  return data.epochs.map((entry) => ({
    entry,
    key: decrypt(entry.wrapped_key, keys.epochWrapKey),
  }));
}

export async function writeAuditEpochRecord(
  storage: StorageBackend,
  keys: { epochWrapKey: Uint8Array; epochMacKey: Uint8Array },
  epochs: Array<{ rotation_id: string; rotated_at: string; key: Uint8Array }>,
): Promise<void> {
  const data = {
    epochs: epochs.map((e) => ({
      rotation_id: e.rotation_id,
      rotated_at: e.rotated_at,
      wrapped_key: encrypt(e.key, keys.epochWrapKey),
    })),
  };
  const record = {
    [AUDIT_EPOCH_KEYS_MARKER]: true,
    data,
    mac: toBase64url(epochRecordMacBytes(keys.epochMacKey, data)),
  };
  await storage.write(
    AUDIT_CHECKPOINT_NAMESPACE,
    AUDIT_EPOCH_KEYS_KEY,
    stringToBytes(JSON.stringify(record)),
  );
}

export function deriveAuditEpochKeys(masterKey: Uint8Array): {
  epochWrapKey: Uint8Array;
  epochMacKey: Uint8Array;
} {
  return {
    epochWrapKey: derivePurposeKey(masterKey, AUDIT_EPOCH_WRAP_PURPOSE),
    epochMacKey: derivePurposeKey(masterKey, AUDIT_EPOCH_MAC_PURPOSE),
  };
}

// ── F2 Option A: fortress audit store split by writer ──────────────────────

export const AUDIT_SPLIT_BOUNDARY_DIRNAME = "_audit_migration";
export const AUDIT_SPLIT_BOUNDARY_FILENAME = "boundary-v1.json";
export const AUDIT_SPLIT_BOUNDARY_MARKER = "__sanctuary_audit_store_split_boundary_v1";
const AUDIT_SPLIT_BOUNDARY_MAC_DOMAIN = "sanctuary.audit-store-split-boundary.v1\n";

export const AUDIT_DAEMON_MIGRATION_MARKER_NAMESPACES = [
  "_audit-daemon",
  "_audit-daemon_checkpoints",
  "_audit-daemon_meta",
] as const;

export const AUDIT_STORE_SPLIT_ESTABLISHED_META_KEY = "audit-store-split-established-v1";
const AUDIT_STORE_SPLIT_ESTABLISHED_MARKER = "__sanctuary_audit_store_split_established_v1";
const AUDIT_STORE_SPLIT_ESTABLISHED_MAC_DOMAIN = "sanctuary.audit-store-split-established.v1\n";

export interface AuditStoreSplitBoundary {
  sealed_tip_sequence: number;
  sealed_base_sequence: number;
  sealed_tip_entry_hash: string;
  sealed_at: string;
  daemon_namespace: string;
}

export type AuditStoreSplitBoundaryLoadResult =
  | { status: "valid"; boundary: AuditStoreSplitBoundary }
  | { status: "absent" }
  | { status: "invalid" };

export function auditStoreSplitBoundaryPath(fortressStatePath: string): string {
  return join(fortressStatePath, AUDIT_SPLIT_BOUNDARY_DIRNAME, AUDIT_SPLIT_BOUNDARY_FILENAME);
}

export function deriveAuditStoreSplitBoundaryMacKey(masterKey: Uint8Array): Uint8Array {
  return derivePurposeKey(masterKey, "audit-store-split-boundary");
}

export function auditStoreSplitBoundaryMacBytes(
  macKey: Uint8Array,
  data: {
    sealed_tip_sequence: number;
    sealed_base_sequence: number;
    sealed_tip_entry_hash: string;
    daemon_namespace: string;
    sealed_at: string;
  },
): Uint8Array {
  return hmacSha256(
    macKey,
    stringToBytes(AUDIT_SPLIT_BOUNDARY_MAC_DOMAIN + canonicalJson(data)),
  );
}

export function buildAuditStoreSplitBoundaryEnvelope(
  macKey: Uint8Array,
  boundary: {
    sealed_tip_sequence: number;
    sealed_base_sequence: number;
    sealed_tip_entry_hash: string;
    daemon_namespace: string;
    sealed_at?: string;
  },
): string {
  const sealedAt = boundary.sealed_at ?? new Date().toISOString();
  const data = {
    sealed_tip_sequence: boundary.sealed_tip_sequence,
    sealed_base_sequence: boundary.sealed_base_sequence,
    sealed_tip_entry_hash: boundary.sealed_tip_entry_hash,
    daemon_namespace: boundary.daemon_namespace,
  };
  const envelope = {
    [AUDIT_SPLIT_BOUNDARY_MARKER]: true,
    data,
    sealed_at: sealedAt,
    mac: toBase64url(auditStoreSplitBoundaryMacBytes(macKey, { ...data, sealed_at: sealedAt })),
  };
  return JSON.stringify(envelope);
}

/** Validate an already captured boundary; callers distinguish a missing file from a present unrecognized record. */
export function validateAuditStoreSplitBoundaryBytes(
  raw: Uint8Array,
  macKey: Uint8Array,
): AuditStoreSplitBoundaryLoadResult {
  let parsed: unknown;
  try {
    parsed = JSON.parse(Buffer.from(raw).toString("utf8"));
  } catch {
    return { status: "invalid" };
  }
  if (!isRecord(parsed) || parsed[AUDIT_SPLIT_BOUNDARY_MARKER] !== true) {
    return { status: "absent" };
  }
  const data = parsed.data;
  const mac = parsed.mac;
  const sealedAt = parsed.sealed_at;
  if (
    !isRecord(data) ||
    typeof mac !== "string" ||
    typeof sealedAt !== "string" ||
    typeof data.sealed_tip_sequence !== "number" ||
    !Number.isSafeInteger(data.sealed_tip_sequence) ||
    data.sealed_tip_sequence < 0 ||
    typeof data.sealed_base_sequence !== "number" ||
    !Number.isSafeInteger(data.sealed_base_sequence) ||
    data.sealed_base_sequence < 0 ||
    data.sealed_base_sequence > data.sealed_tip_sequence ||
    (data.sealed_tip_sequence === 0
      ? data.sealed_base_sequence !== 0
      : data.sealed_base_sequence < 1) ||
    typeof data.sealed_tip_entry_hash !== "string" ||
    typeof data.daemon_namespace !== "string" ||
    data.daemon_namespace.length === 0 ||
    (data.sealed_tip_sequence === 0
      ? data.sealed_tip_entry_hash !== AUDIT_CHAIN_GENESIS
      : !/^[0-9a-f]{64}$/.test(data.sealed_tip_entry_hash))
  ) {
    return { status: "invalid" };
  }
  let providedMac: Uint8Array;
  try {
    providedMac = fromBase64url(mac);
  } catch {
    return { status: "invalid" };
  }
  const expected = auditStoreSplitBoundaryMacBytes(macKey, {
    sealed_tip_sequence: data.sealed_tip_sequence,
    sealed_base_sequence: data.sealed_base_sequence,
    sealed_tip_entry_hash: data.sealed_tip_entry_hash,
    daemon_namespace: data.daemon_namespace,
    sealed_at: sealedAt,
  });
  if (!constantTimeEqual(providedMac, expected)) {
    return { status: "invalid" };
  }
  return {
    status: "valid",
    boundary: {
      sealed_tip_sequence: data.sealed_tip_sequence,
      sealed_base_sequence: data.sealed_base_sequence,
      sealed_tip_entry_hash: data.sealed_tip_entry_hash,
      sealed_at: sealedAt,
      daemon_namespace: data.daemon_namespace,
    },
  };
}

function auditStoreSplitEstablishedMacBytes(macKey: Uint8Array): Uint8Array {
  return hmacSha256(macKey, stringToBytes(AUDIT_STORE_SPLIT_ESTABLISHED_MAC_DOMAIN));
}

export async function writeAuditStoreSplitEstablishedMarker(
  storage: StorageBackend,
  macKey: Uint8Array,
): Promise<void> {
  const envelope = {
    [AUDIT_STORE_SPLIT_ESTABLISHED_MARKER]: true,
    mac: toBase64url(auditStoreSplitEstablishedMacBytes(macKey)),
  };
  await storage.write(
    AUDIT_META_NAMESPACE,
    AUDIT_STORE_SPLIT_ESTABLISHED_META_KEY,
    stringToBytes(JSON.stringify(envelope)),
  );
}

export async function readAuditStoreSplitEstablishedMarker(
  storage: StorageBackend,
  macKey: Uint8Array,
): Promise<"present" | "absent" | "invalid_or_unreadable"> {
  let raw: Uint8Array | null;
  try {
    raw = await storage.read(AUDIT_META_NAMESPACE, AUDIT_STORE_SPLIT_ESTABLISHED_META_KEY);
  } catch {
    return "invalid_or_unreadable";
  }
  if (!raw) return "absent";
  let parsed: unknown;
  try {
    parsed = JSON.parse(bytesToString(raw));
  } catch {
    return "invalid_or_unreadable";
  }
  if (!isRecord(parsed) || parsed[AUDIT_STORE_SPLIT_ESTABLISHED_MARKER] !== true) {
    return "invalid_or_unreadable";
  }
  const mac = parsed.mac;
  if (typeof mac !== "string") return "invalid_or_unreadable";
  let providedMac: Uint8Array;
  try {
    providedMac = fromBase64url(mac);
  } catch {
    return "invalid_or_unreadable";
  }
  return constantTimeEqual(providedMac, auditStoreSplitEstablishedMacBytes(macKey))
    ? "present"
    : "invalid_or_unreadable";
}

export function checkSealedPrefixCompleteness(
  storedEntriesRaw: readonly { key: string }[],
  sealedTipSequence: number,
  sealedBaseSequence: number,
  findings: AuditIntegrityFinding[],
): void {
  if (sealedTipSequence <= 0) return;
  const sealedSeqs: number[] = [];
  for (const meta of storedEntriesRaw) {
    const seq = parseEntryKeySequence(meta.key);
    if (seq !== null && seq <= sealedTipSequence) sealedSeqs.push(seq);
  }
  sealedSeqs.sort((a, b) => a - b);
  const highest = sealedSeqs.length > 0 ? sealedSeqs[sealedSeqs.length - 1]! : 0;
  const lowest = sealedSeqs.length > 0 ? sealedSeqs[0]! : 0;
  let contiguous = true;
  for (let i = 1; i < sealedSeqs.length; i++) {
    if (sealedSeqs[i]! !== sealedSeqs[i - 1]! + 1) {
      contiguous = false;
      break;
    }
  }
  const baseOk = sealedBaseSequence <= 0 || lowest === sealedBaseSequence;
  if (sealedSeqs.length === 0 || highest !== sealedTipSequence || !baseOk || !contiguous) {
    findings.push({
      kind: "sealed_prefix_incomplete",
      sequence: sealedTipSequence,
      expected: sealedTipSequence,
      actual: highest,
      message:
        sealedSeqs.length === 0
          ? `the entire sealed legacy audit prefix (sequences <= ${sealedTipSequence}) is missing from disk (deletion or corruption)`
          : highest !== sealedTipSequence
            ? `the sealed legacy audit prefix's top entry (sequence ${sealedTipSequence}) is missing; highest surviving sealed sequence is ${highest} (truncation)`
            : !baseOk
              ? `the sealed legacy audit prefix's bottom entry (sequence ${sealedBaseSequence}) is missing; lowest surviving sealed sequence is ${lowest} (a sealed entry was deleted)`
              : `the sealed legacy audit prefix has a gap below sequence ${sealedTipSequence} (a sealed entry was deleted)`,
    });
  }
}

export function computeRotationAnchorMac(
  rotationAnchorMacKey: Uint8Array,
  data: { base_sequence: number; base_prev_hash: string },
): Uint8Array {
  return hmacSha256(
    rotationAnchorMacKey,
    stringToBytes(AUDIT_ROTATION_ANCHOR_MAC_DOMAIN + canonicalJson(data)),
  );
}

export async function loadRotationAnchorRecord(
  storage: StorageBackend,
  rotationAnchorMacKey: Uint8Array,
  findings: AuditIntegrityFinding[],
): Promise<
  | { status: "valid"; base_sequence: number; base_prev_hash: string }
  | { status: "absent" }
  | { status: "invalid" }
> {
  let raw: Uint8Array | null;
  try {
    raw = await storage.read(AUDIT_CHECKPOINT_NAMESPACE, AUDIT_ROTATION_ANCHOR_KEY);
  } catch (err) {
    findings.push({
      kind: "storage_unavailable",
      message: `audit rotation anchor could not be read: ${failureMessage(err)}`,
    });
    return { status: "invalid" };
  }
  if (!raw) return { status: "absent" };

  let parsed: unknown;
  try {
    parsed = JSON.parse(bytesToString(raw));
  } catch {
    return { status: "invalid" };
  }
  if (!isRecord(parsed) || parsed[AUDIT_ROTATION_ANCHOR_MARKER] !== true) {
    return { status: "absent" };
  }
  if (!isAuditRotationAnchorEnvelope(parsed)) {
    return { status: "invalid" };
  }
  const data = parsed.data;
  let providedMac: Uint8Array;
  try {
    providedMac = fromBase64url(parsed.mac);
  } catch {
    return { status: "invalid" };
  }
  if (
    !constantTimeEqual(
      providedMac,
      computeRotationAnchorMac(rotationAnchorMacKey, {
        base_sequence: data.base_sequence,
        base_prev_hash: data.base_prev_hash,
      }),
    )
  ) {
    return { status: "invalid" };
  }
  return {
    status: "valid",
    base_sequence: data.base_sequence,
    base_prev_hash: data.base_prev_hash,
  };
}

export function computeHeadAnchorMac(
  headAnchorMacKey: Uint8Array,
  data: { highest_sequence: number; head_hash: string },
): Uint8Array {
  return hmacSha256(
    headAnchorMacKey,
    stringToBytes(AUDIT_HEAD_ANCHOR_MAC_DOMAIN + canonicalJson(data)),
  );
}

export async function loadHeadAnchorRecord(
  storage: StorageBackend,
  headAnchorMacKey: Uint8Array,
  findings: AuditIntegrityFinding[],
  boundaryIsValid = false,
): Promise<HeadAnchorReadResult> {
  let raw: Uint8Array | null;
  try {
    raw = await storage.read(AUDIT_CHECKPOINT_NAMESPACE, AUDIT_HEAD_ANCHOR_KEY);
  } catch (err) {
    if (boundaryIsValid && isPermissionError(err)) {
      return { status: "unreadable_sealed", cause: err };
    }
    findings.push({
      kind: "storage_unavailable",
      message: `audit head anchor could not be read: ${failureMessage(err)}`,
    });
    return { status: "invalid", cause: err };
  }
  if (!raw) return { status: "absent" };

  let parsed: unknown;
  try {
    parsed = JSON.parse(bytesToString(raw));
  } catch {
    return { status: "invalid" };
  }
  if (!isRecord(parsed) || parsed[AUDIT_HEAD_ANCHOR_MARKER] !== true) {
    return { status: "absent" };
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
    return { status: "invalid" };
  }
  let providedMac: Uint8Array;
  try {
    providedMac = fromBase64url(mac);
  } catch {
    return { status: "invalid" };
  }
  if (
    !constantTimeEqual(
      providedMac,
      computeHeadAnchorMac(headAnchorMacKey, {
        highest_sequence: data.highest_sequence,
        head_hash: data.head_hash,
      }),
    )
  ) {
    return { status: "invalid" };
  }
  return {
    status: "valid",
    highest_sequence: data.highest_sequence,
    head_hash: data.head_hash,
  };
}
