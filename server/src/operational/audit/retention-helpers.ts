/**
 * Sanctuary MCP Server — Operational Audit Log Retention Math, Entry Normalization, and Signing-Head Parsing
 */

import type { StorageBackend } from "../../storage/interface.js";
import type { CheckpointSignerFailureReasonClass } from "../../audit/checkpoint-identity.js";
import {
  AUDIT_NAMESPACE,
  AUDIT_ROTATION_MARGIN_FRACTION,
  bytesEqual,
  compareAuditKeys,
  parseEntryKeySequence,
  type AuditEntry,
  type AuditEntryInput,
} from "./types.js";
import { AuditPersistenceError, classifyFailure, failureMessage } from "./errors-and-config.js";

export const SIGNING_HEAD_RECENT_RING_MAX = 32;
export const SIGNING_HEAD_LATCHED_RING_MAX = 32;
export const SIGNING_HEAD_MARKER_DETAIL_MAX_CHARS = 256;
export const SIGNING_HEAD_MAX_SERIALIZED_BYTES = 16384;

export interface SigningHeadIncident {
  sequence: number;
  reason_class: CheckpointSignerFailureReasonClass;
}

export interface SigningHeadLatchedMarker {
  marker_kind: "latch_recovered" | "head_recreated" | "downgrade_latched";
  detail: string;
}

export interface SigningHeadData {
  incident_count: number;
  first_incident_sequence: number | null;
  last_incident_sequence: number | null;
  recent: SigningHeadIncident[];
  highest_signed_checkpoint_sequence: number;
  lowest_signed_checkpoint_sequence: number | null;
  latched: SigningHeadLatchedMarker[];
  latched_evicted_count: number;
  hard_downgrade_ever_latched: boolean;
}

export type SigningControlRead<T> =
  | { status: "absent" }
  | { status: "valid"; data: T }
  | { status: "invalid" }
  | { status: "unreadable"; detail: string }
  | { status: "unsupported" };

export function trimInMemoryRetentionWindow(
  cap: number,
  entries: AuditEntry[],
  chainEntries: Array<{ sequence: number; entry_hash: string }>,
  legacyEntryKeys: string[],
  hashesSinceCheckpoint: string[],
): void {
  const overflow = entries.length - cap;
  if (overflow > 0) {
    const legacyCount = entries.length - chainEntries.length;
    entries.splice(0, overflow);
    legacyEntryKeys.splice(0, Math.min(overflow, legacyCount));
    const chainedDropped = Math.max(0, overflow - legacyCount);
    if (chainedDropped > 0) {
      chainEntries.splice(0, chainedDropped);
    }
  }
  if (hashesSinceCheckpoint.length > cap) {
    hashesSinceCheckpoint.splice(0, hashesSinceCheckpoint.length - cap);
  }
}

export function normalizeAuditEntry(
  entry: AuditEntryInput,
  callRef: string | undefined,
): AuditEntry {
  return {
    timestamp: entry.timestamp ?? new Date().toISOString(),
    layer: entry.layer,
    operation: entry.operation,
    identity_id: entry.identity_id,
    result: entry.result,
    details: entry.details,
    ...(entry.contributors !== undefined ? { contributors: entry.contributors } : {}),
    ...(callRef !== undefined ? { call_ref: callRef } : {}),
  };
}

export async function verifyPersistedAuditBytes(
  storage: StorageBackend,
  key: string,
  expected: Uint8Array,
): Promise<void> {
  let stored: Uint8Array | null;
  try {
    stored = await storage.read(AUDIT_NAMESPACE, key);
  } catch (err) {
    throw new AuditPersistenceError(failureMessage(err), classifyFailure(err), err);
  }
  if (!stored || !bytesEqual(stored, expected)) {
    throw new AuditPersistenceError(
      "audit persistence write failed: persisted bytes did not round-trip",
      "partial_write",
    );
  }
}

export function computeRotationDeleteCount(
  metas: readonly { size_bytes: number }[],
  maxEntries: number,
  maxTotalSizeBytes: number,
  rotationHysteresis: number,
): number {
  const totalSize = metas.reduce((sum, m) => sum + m.size_bytes, 0);
  if (metas.length <= maxEntries && totalSize <= maxTotalSizeBytes) return 0;
  const byteMargin = Math.max(1, Math.floor(maxTotalSizeBytes * AUDIT_ROTATION_MARGIN_FRACTION));
  const targetCount = Math.max(1, maxEntries - rotationHysteresis);
  const targetBytes = maxTotalSizeBytes - byteMargin;
  let toDelete = Math.max(0, metas.length - targetCount);
  let runningSize = totalSize;
  for (let i = 0; i < toDelete; i++) runningSize -= metas[i]!.size_bytes;
  while (toDelete < metas.length && runningSize > targetBytes) {
    runningSize -= metas[toDelete++]!.size_bytes;
  }
  return toDelete;
}

export function isAboveSealedFloor(key: string, sealedTipSequence: number): boolean {
  const seq = parseEntryKeySequence(key);
  return seq === null ? sealedTipSequence <= 0 : seq > sealedTipSequence;
}

export function computeRetentionSignature(keys: readonly string[]): string {
  if (keys.length === 0) return "0";
  const first = keys[0]!;
  const last = keys[keys.length - 1]!;
  const priorLast = keys.at(-2) ?? first;
  const lowest = compareAuditKeys(first, last) <= 0 ? first : last;
  const highest = compareAuditKeys(priorLast, last) > 0 ? priorLast : last;
  return `${keys.length}:${lowest}:${highest}`;
}

function isSigningHeadMarkerKind(
  value: unknown,
): value is SigningHeadLatchedMarker["marker_kind"] {
  return (
    value === "latch_recovered" ||
    value === "head_recreated" ||
    value === "downgrade_latched"
  );
}

/** Strict shape parse of the signing head's `data` half. Returns null on any deviation. */
export function parseSigningHeadData(
  value: unknown,
  allowedIncidentReasonClasses: readonly string[],
): SigningHeadData | null {
  if (!value || typeof value !== "object" || Array.isArray(value)) return null;
  const v = value as Record<string, unknown>;
  const nonNegativeInt = (x: unknown): x is number =>
    typeof x === "number" && Number.isSafeInteger(x) && x >= 0;
  const seqOrNull = (x: unknown): x is number | null =>
    x === null || (typeof x === "number" && Number.isSafeInteger(x) && x > 0);
  if (!nonNegativeInt(v.incident_count)) return null;
  if (!seqOrNull(v.first_incident_sequence)) return null;
  if (!seqOrNull(v.last_incident_sequence)) return null;
  if (!seqOrNull(v.lowest_signed_checkpoint_sequence)) return null;
  if (!nonNegativeInt(v.highest_signed_checkpoint_sequence)) return null;
  if (!nonNegativeInt(v.latched_evicted_count)) return null;
  if (typeof v.hard_downgrade_ever_latched !== "boolean") return null;
  if (!Array.isArray(v.recent) || v.recent.length > SIGNING_HEAD_RECENT_RING_MAX) {
    return null;
  }
  const recent: SigningHeadIncident[] = [];
  for (const item of v.recent) {
    const incident = item as Record<string, unknown>;
    if (
      !incident ||
      typeof incident !== "object" ||
      !nonNegativeInt(incident.sequence) ||
      typeof incident.reason_class !== "string" ||
      !allowedIncidentReasonClasses.includes(incident.reason_class)
    ) {
      return null;
    }
    recent.push({
      sequence: incident.sequence,
      reason_class: incident.reason_class as CheckpointSignerFailureReasonClass,
    });
  }
  if (!Array.isArray(v.latched) || v.latched.length > SIGNING_HEAD_LATCHED_RING_MAX) {
    return null;
  }
  const latched: SigningHeadLatchedMarker[] = [];
  for (const item of v.latched) {
    const marker = item as Record<string, unknown>;
    if (
      !marker ||
      typeof marker !== "object" ||
      !isSigningHeadMarkerKind(marker.marker_kind) ||
      typeof marker.detail !== "string" ||
      marker.detail.length > SIGNING_HEAD_MARKER_DETAIL_MAX_CHARS
    ) {
      return null;
    }
    latched.push({ marker_kind: marker.marker_kind, detail: marker.detail });
  }
  return {
    incident_count: v.incident_count,
    first_incident_sequence: v.first_incident_sequence,
    last_incident_sequence: v.last_incident_sequence,
    recent,
    highest_signed_checkpoint_sequence: v.highest_signed_checkpoint_sequence,
    lowest_signed_checkpoint_sequence: v.lowest_signed_checkpoint_sequence,
    latched,
    latched_evicted_count: v.latched_evicted_count,
    hard_downgrade_ever_latched: v.hard_downgrade_ever_latched,
  };
}

export function mergeSigningHeadFields(
  base: SigningHeadData,
  intent: {
    addIncidents?: SigningHeadIncident[];
    tipCandidate?: number;
    floorCandidate?: number | null;
    addMarkers?: SigningHeadLatchedMarker[];
  },
): SigningHeadData {
  const addIncidents = intent.addIncidents ?? [];
  const incidentUnion = [...base.recent];
  for (const incident of addIncidents) {
    if (
      !incidentUnion.some(
        (existing) =>
          existing.sequence === incident.sequence &&
          existing.reason_class === incident.reason_class
      )
    ) {
      incidentUnion.push(incident);
    }
  }
  incidentUnion.sort((a, b) => a.sequence - b.sequence);
  const recent = incidentUnion.slice(-SIGNING_HEAD_RECENT_RING_MAX);

  const incidentSequences = [
    base.first_incident_sequence,
    base.last_incident_sequence,
    ...addIncidents.map((incident) => incident.sequence),
  ].filter((sequence): sequence is number => sequence !== null);

  const addMarkers = (intent.addMarkers ?? []).map((marker) => ({
    marker_kind: marker.marker_kind,
    detail: marker.detail.slice(0, SIGNING_HEAD_MARKER_DETAIL_MAX_CHARS),
  }));
  const markerUnion = [...base.latched];
  for (const marker of addMarkers) {
    if (
      !markerUnion.some(
        (existing) =>
          existing.marker_kind === marker.marker_kind &&
          existing.detail === marker.detail
      )
    ) {
      markerUnion.push(marker);
    }
  }
  const hardEver =
    base.hard_downgrade_ever_latched ||
    markerUnion.some((marker) => marker.marker_kind === "downgrade_latched");
  const evicted = Math.max(0, markerUnion.length - SIGNING_HEAD_LATCHED_RING_MAX);
  const latched = markerUnion.slice(evicted);

  const nonNullFloors = [
    base.lowest_signed_checkpoint_sequence,
    intent.floorCandidate ?? null,
  ].filter((sequence): sequence is number => sequence !== null);
  let lowest = nonNullFloors.length > 0 ? Math.min(...nonNullFloors) : null;
  const highest = Math.max(
    base.highest_signed_checkpoint_sequence,
    intent.tipCandidate ?? 0
  );
  if (highest > 0 && lowest === null && intent.tipCandidate !== undefined) {
    lowest = intent.tipCandidate;
  }

  return {
    incident_count: base.incident_count + addIncidents.length,
    first_incident_sequence:
      incidentSequences.length > 0 ? Math.min(...incidentSequences) : null,
    last_incident_sequence:
      incidentSequences.length > 0 ? Math.max(...incidentSequences) : null,
    recent,
    highest_signed_checkpoint_sequence: highest,
    lowest_signed_checkpoint_sequence: lowest,
    latched,
    latched_evicted_count: base.latched_evicted_count + evicted,
    hard_downgrade_ever_latched: hardEver,
  };
}
