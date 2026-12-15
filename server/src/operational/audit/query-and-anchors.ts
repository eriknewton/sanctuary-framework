/**
 * Sanctuary MCP Server — Operational Audit Log Call-Scope Types, Visibility Filtering, and Query Pagination
 */

import { MEMORY_SAVE_AUDIT_OPERATIONS } from "../../principal-policy/types.js";
import type { AuditEntry } from "./types.js";

/** Must match the default exclusion and the visible-call set in AuditLog.query. */
export const CALL_OUTCOME_SUCCESS_OPERATION = "call_outcome_success";
/** 8 random bytes = 16 hex characters, matching TOOL_ERROR_REF_BYTES in router.ts. */
export const CALL_REF_BYTES = 8;

export type CallScopeState = "scope_OPEN" | "scope_SUCCEEDED" | "scope_REFUSED";
export type CallScopeOutcome = "succeeded" | "refused";

/** Must match noteRefusalCause in agent-native/denial-ledger.ts. */
export interface CallScopeNote<Cause extends string = string> {
  readonly cause: Cause;
  readonly linked_ref?: string;
}

/** A retained row's identity that survives reload and trim: its chain sequence, or a legacy row's storage key. */
export type CursorKey = { sequence: number } | { legacy_key: string };

export interface CallScopeHandle {
  readonly call_ref: string;
  readonly state: CallScopeState;
}

/** Public append paths refuse the outcome-marker operation. */
export class ReservedAuditOperationError extends Error {
  constructor() {
    super(`audit operation ${CALL_OUTCOME_SUCCESS_OPERATION} is reserved`);
    this.name = "ReservedAuditOperationError";
  }
}

/** The calls whose success marker is in `window`. One pass; bounded by window length. */
export function visibleCallRefs(window: readonly AuditEntry[]): Set<string> {
  const visible = new Set<string>();
  for (let i = 0; i < window.length; i++) {
    const entry = window[i]!;
    if (entry.operation !== CALL_OUTCOME_SUCCESS_OPERATION || entry.identity_id !== "system") continue;
    const callRef = entry.details?.call_ref;
    if (entry.details?.outcome === "success" && typeof callRef === "string") visible.add(callRef);
  }
  return visible;
}

/** An in-call row is agent-visible only when its call's success marker is in the set. */
export function isAgentVisibleEntry(entry: AuditEntry, visible: ReadonlySet<string>): boolean {
  return entry.call_ref === undefined || visible.has(entry.call_ref);
}

/** The agent-visible rows of `window`: one pass to build the visible-call set and one to filter. */
export function agentVisibleEntries(window: readonly AuditEntry[]): AuditEntry[] {
  const visible = visibleCallRefs(window);
  const kept: AuditEntry[] = [];
  for (let i = 0; i < window.length; i++) {
    const entry = window[i]!;
    if (isAgentVisibleEntry(entry, visible)) kept.push(entry);
  }
  return kept;
}

export interface AuditQueryFilterOptions {
  since?: string;
  layer?: AuditEntry["layer"];
  operation_type?: string;
  identity_id?: string;
  evidence_agent?: string;
  include_outcome_markers?: boolean;
  agent_visible?: boolean;
  with_sequences?: boolean;
  limit?: number;
}

/**
 * Apply the canonical query filter and pagination pipeline over `retained`:
 * field filters -> outcome-marker exclusion -> identity_id -> evidence_agent ->
 * agent_visible -> total & limit slice -> optional sequence cursor projection.
 */
export function filterAndPageAuditEntries(
  retained: readonly AuditEntry[],
  chainEntries: ReadonlyArray<{ sequence: number; entry_hash: string }>,
  legacyEntryKeys: readonly string[],
  options: AuditQueryFilterOptions,
): {
  entries: AuditEntry[];
  total: number;
  sequences?: CursorKey[];
} {
  let filtered: AuditEntry[] = [...retained];

  if (options.since) {
    const sinceDate = new Date(options.since);
    filtered = filtered.filter((e) => new Date(e.timestamp) >= sinceDate);
  }
  if (options.layer) {
    filtered = filtered.filter((e) => e.layer === options.layer);
  }
  if (options.operation_type) {
    filtered = filtered.filter((e) => e.operation === options.operation_type);
  }
  if (options.include_outcome_markers !== true) {
    filtered = filtered.filter((e) => e.operation !== CALL_OUTCOME_SUCCESS_OPERATION);
  }
  if (options.identity_id !== undefined) {
    filtered = filtered.filter((e) => e.identity_id === options.identity_id);
  }
  if (options.evidence_agent !== undefined) {
    filtered = filtered.filter(
      (e) =>
        e.identity_id === options.evidence_agent ||
        (MEMORY_SAVE_AUDIT_OPERATIONS.includes(e.operation) && e.details?.agent_id === options.evidence_agent),
    );
  }
  if (options.agent_visible === true) {
    const visible = visibleCallRefs(retained);
    filtered = filtered.filter((e) => isAgentVisibleEntry(e, visible));
  }

  const total = filtered.length;
  const limit = options.limit ?? 50;
  const entries = filtered.slice(-limit);

  if (options.with_sequences === true) {
    const legacyCount = retained.length - chainEntries.length;
    const keys = new Map<AuditEntry, CursorKey>();
    for (let i = 0; i < retained.length; i++) {
      const legacyKey = i < legacyCount ? legacyEntryKeys[i] : undefined;
      const chained = i >= legacyCount ? chainEntries[i - legacyCount] : undefined;
      if (chained) keys.set(retained[i]!, { sequence: chained.sequence });
      else if (legacyKey !== undefined) keys.set(retained[i]!, { legacy_key: legacyKey });
    }
    const keyed = entries.filter((entry) => keys.has(entry));
    return {
      entries: keyed,
      total,
      sequences: keyed.map((entry) => keys.get(entry)!),
    };
  }

  return { entries, total };
}
