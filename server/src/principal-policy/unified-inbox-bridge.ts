import { BlockedEgressAdmissions, blockedEgressIdentityKey } from "./blocked-egress-projection.js";
import { readConsumerMintedBlockedEgress, type ConsumerMintedBlockedEgress } from "../castle-wall/runtime/blocked-egress-attribution.js";
import { parseBlockedEgressMetadata, type BlockedEgressMetadata } from "../contracts/v1.1/index.js";

/**
 * Sanctuary WP-V1.3-4 Psi-1 Unified Approval Inbox Bridge.
 *
 * **Opens WP-V1.3-4.** Upsilon-1 shipped the ApprovalAggregator with
 * cross-harness approvals + sentinel findings flowing through the
 * aggregator's single stream. Psi-1 extends that bridge to cover the
 * FULL set of operator-attention surfaces: blocked egress, privacy
 * events, budget warnings, recovery prompts, agent errors. All flow
 * through one unified stream the operator already checks - no more
 * three views to know what needs attention.
 *
 * Architecture:
 *
 *   - The bridge is an in-memory aggregator scoped to one fortress.
 *     Multi-fortress isolation is enforced by per-fortress instances
 *     stamped with `fortress_id`.
 *
 *   - Source classes are ingested via typed `ingestX` methods. Each
 *     normalizes the source event into a stable `UnifiedInboxEntry`
 *     and dedupes by `(source_class, source_event_id)`.
 *
 *   - Audit emission fires three new ops:
 *       unified_inbox_entry_aggregated (every successful ingest)
 *       unified_inbox_entry_resolved   (operator marks an entry resolved)
 *       unified_inbox_entry_deduped    (duplicate ingest detected)
 *
 *   - Subscribers receive in-process notifications via `onEvent` for
 *     SSE streaming. v1.3 Psi-1 ships the subscription hook + the
 *     HTTP `/api/inbox/unified/stream` SSE route as a separate
 *     module; this module exposes the listener-side API only.
 *
 * Castle-walking discipline:
 *   - No new outbound surface. Ingest is from server-local audit log
 *     + Upsilon-1's existing in-memory aggregator + Phi-N's finding
 *     store. Dedup is in-memory. The bridge never opens a socket.
 *
 *   - Sentinel observability and Castle Layer 2 invariants preserved:
 *     each ingest is a passive observer of an event that has already
 *     fired through the existing pipeline.
 *
 * Wire-up to actual producers (gate, sentinel dispatcher, Castle Wall,
 * Rho-1 query-anonymity audit emitter, recovery service, etc.) is
 * additive and ships in subsequent Psi-N builds. Psi-1 establishes
 * the bridge surface + ingest contracts + audit contracts + HTTP
 * routes.
 */

import { randomUUID, createHash } from "node:crypto";

import type { AuditLog } from "../operational/audit-log.js";
import type {
  UnifiedInboxStore,
} from "./unified-inbox-store.js";

// ── Public types ─────────────────────────────────────────────────────

// Must match the shared entry types in blocked-egress-projection.ts; bridge exports remain source-compatible.
export type { UnifiedInboxSourceClass, UnifiedInboxSeverity, UnifiedInboxEntryState, UnifiedInboxEntry } from "./unified-inbox-shared.js";
import { parseBlockedEgressAdmissionRecord, type UnifiedInboxSourceClass, type UnifiedInboxSeverity, type UnifiedInboxEntryState, type UnifiedInboxEntry } from "./unified-inbox-shared.js";

/** Hard cap on summary text. */
export const UNIFIED_INBOX_SUMMARY_MAX_CHARS = 240;

/** Audit-op constants. Wire into AuditLog.append directly. */
export const UNIFIED_INBOX_AUDIT_OPS = {
  AGGREGATED: "unified_inbox_entry_aggregated",
  RESOLVED: "unified_inbox_entry_resolved",
  DEDUPED: "unified_inbox_entry_deduped",
  BLOCKED_EGRESS_REFUSED: "unified_inbox_blocked_egress_refused",
  BLOCKED_EGRESS_EVICTED: "unified_inbox_blocked_egress_evicted",
  ARCHIVED: "inbox_entry_archived",
  DISMISSED: "inbox_entry_dismissed",
  SNOOZED: "inbox_entry_snoozed",
  UNSNOOZED: "inbox_entry_unsnoozed",
  DELETED: "inbox_entry_deleted",
  BATCH_ACTION: "inbox_batch_action",
} as const;

export type UnifiedInboxAuditOp =
  (typeof UNIFIED_INBOX_AUDIT_OPS)[keyof typeof UNIFIED_INBOX_AUDIT_OPS];

// ── Subscriber interface ─────────────────────────────────────────────

export interface UnifiedInboxIngestEvent {
  type: "ingested";
  entry: UnifiedInboxEntry;
}

export interface UnifiedInboxResolveEvent {
  type: "resolved";
  entry: UnifiedInboxEntry;
}

export type UnifiedInboxBridgeEvent =
  | UnifiedInboxIngestEvent
  | UnifiedInboxResolveEvent;

export type UnifiedInboxUnsubscribe = () => void;

export interface InboxQuery {
  source_class?: UnifiedInboxSourceClass | UnifiedInboxSourceClass[];
  severity?: UnifiedInboxSeverity[];
  agent_id?: string | string[];
  time_range?: { from: string; to: string };
  state?: UnifiedInboxEntryState[];
  full_text?: string;
  limit?: number;
  offset?: number;
}

export interface BatchActionResult {
  batch_correlation_id: string;
  requested: number;
  affected: number;
  missing: string[];
  /** Refused blocked-egress ids only; omitted when none were refused. */
  // Must match sweepUnifiedInboxRetention in unified-inbox-retention-policy.ts: skipped ids were not deleted.
  skipped?: string[];
}

// ── Ingest payload shapes ────────────────────────────────────────────

/**
 * Each ingest method takes a normalized input shape. Callers map their
 * domain events into these shapes; the bridge never touches the source
 * domain types directly so it stays decoupled from upstream churn.
 */

export interface ApprovalIngest {
  source_event_id: string;
  agent_id?: string;
  severity: UnifiedInboxSeverity;
  summary: string;
  observed_at: string;
  aggregator_id?: string;
}

export interface SentinelFindingIngest {
  finding_id: string;
  agent_id?: string;
  severity: UnifiedInboxSeverity;
  summary: string;
  observed_at: string;
  sentinel_id: string;
}

export interface BlockedEgressIngest {
  /** Raw block evidence, parsed at admission and never accepted as verified. */
  blocked_egress?: BlockedEgressMetadata;
  source_event_id: string;
  agent_id?: string;
  destination_category: string;
  block_reason_class: string;
  observed_at: string;
}

export interface PrivacyEventIngest {
  source_event_id: string;
  /**
   * Per-call privacy events (Rho-1's `query_anonymity_headers_stripped`)
   * are too noisy for the inbox. Callers MUST aggregate per
   * (agent_id, day) window before ingest; `count` is the aggregated
   * call count.
   */
  count: number;
  agent_id?: string;
  privacy_event_kind:
    | "headers_stripped_summary"
    | "filter_denied"
    | "filter_rehydrated"
    | "filter_other";
  observed_at: string;
}

export interface BudgetWarningIngest {
  source_event_id: string;
  bucket: "daily" | "monthly" | "per_agent" | "custom";
  used_fraction: number;
  bucket_id?: string;
  agent_id?: string;
  observed_at: string;
}

export interface RecoveryPromptIngest {
  source_event_id: string;
  recovery_class:
    | "passphrase_reset"
    | "keychain_rebind"
    | "config_backup_restore"
    | "exit_drill"
    | "other";
  agent_id?: string;
  action_required?: boolean;
  deadline?: string;
  observed_at: string;
}

export interface AgentErrorIngest {
  source_event_id: string;
  agent_id: string;
  harness_name?: string;
  error_message?: string;
  error_class: string;
  agent_still_active: boolean;
  repeated_in_24h?: boolean;
  observed_at: string;
}

/**
 * A security-feature fault raised by the feature-health observability layer. The
 * caller (`feature-fault-raise.ts`) has already derived the fault, escaped and
 * length-bounded the body, and computed a stable per-fault `source_event_id` so
 * a persistent fault dedups to one notification per window. The bridge treats
 * this exactly like any other producer: dedup, audit, emit. It NEVER feeds
 * enforcement.
 */
export interface FeatureFaultIngest {
  /** Stable per-fault dedup key, e.g. `castle_wall_fault|castle_wall_egress`. */
  source_event_id: string;
  /** Pre-classified by the raise layer (critical for a wall fault / silent-off). */
  severity: UnifiedInboxSeverity;
  /** Inert, escaped, length-bounded body built by the raise layer. */
  summary: string;
  observed_at: string;
}

// ── Bridge implementation ────────────────────────────────────────────

export interface UnifiedInboxBridgeDeps {
  auditLog: AuditLog;
  identityId: string;
  fortressId: string;
  /** Wall-clock provider for deterministic tests. */
  now?: () => Date;
  /** Optional cap on retained non-blocked-egress entries (default 1000). */
  maxEntries?: number;
  /**
   * Optional details-URL base. Defaults to `/api/inbox/unified`; the
   * bridge appends `/{inbox_id}` per entry. Operators on a custom
   * dashboard root override this.
   */
  detailsUrlBase?: string;
  /** Optional encrypted durable layer. Psi-2 keeps the map as hot cache. */
  store?: UnifiedInboxStore;
}

type BlockedWorkflowOperation = "resolve" | "unsnooze" | "batch" | "resurface" | "sweep";
type BlockedWorkflowRefusal = "not_ready" | "oversize" | "capacity";

const DEFAULT_MAX_ENTRIES = 1000;
const DEFAULT_DETAILS_URL_BASE = "/api/inbox/unified";

export class UnifiedInboxBridge {
  private readonly auditLog: AuditLog;
  private readonly identityId: string;
  private readonly fortressId: string;
  private readonly now: () => Date;
  private readonly maxEntries: number;
  private readonly detailsUrlBase: string;
  private readonly store?: UnifiedInboxStore;
  /** Insertion-ordered entries; map key is the dedup key. */
  private readonly entriesByKey = new Map<string, UnifiedInboxEntry>();
  /** inbox_id -> dedup key lookup for resolve / get-by-id paths. */
  private readonly keyByInboxId = new Map<string, string>();
  private readonly listeners = new Set<
    (event: UnifiedInboxBridgeEvent) => void
  >();
  private readonly blockedAdmissions: BlockedEgressAdmissions;
  private reconciledBlockedGeneration = -1; // No generation has been reconciled at construction.
  private readonly blockedCacheKeys = new Map<string, string>();
  // Fixed operation classes bound this map; a READY commit ends each refusal episode.
  private readonly blockedRefusalGenerations = new Map<BlockedWorkflowOperation, number>();
  private readonly pendingStoreWrites = new Set<Promise<unknown>>();

  constructor(deps: UnifiedInboxBridgeDeps) {
    this.auditLog = deps.auditLog;
    this.identityId = deps.identityId;
    this.fortressId = deps.fortressId;
    this.now = deps.now ?? (() => new Date());
    this.maxEntries = deps.maxEntries ?? DEFAULT_MAX_ENTRIES;
    this.detailsUrlBase = deps.detailsUrlBase ?? DEFAULT_DETAILS_URL_BASE;
    this.store = deps.store;
    this.blockedAdmissions = new BlockedEgressAdmissions({ fortressId: this.fortressId, now: this.now, store: this.store, retentionDays: this.store?.retentionDays });
  }

  async rehydratePendingFromStore(limit = this.maxEntries): Promise<number> {
    this.reconcileBlockedCache();
    if (!this.store) return 0;
    const entries = await this.store.list({ status: "pending", limit, exclude_source_class: "blocked_egress" });
    let loaded = 0;
    for (const persisted of entries.reverse()) {
      this.cachePersistedEntry(persisted);
      loaded += 1;
    }
    try {
      await this.blockedAdmissions.restore();
    } catch {
      // Unknown blocked-egress presence must not prevent other inbox sources from rehydrating.
      return loaded;
    }
    this.reconcileBlockedCache();
    loaded += this.blockedAdmissions.retained().length;
    return loaded;
  }

  async flushPersistence(opts?: { signal?: AbortSignal }): Promise<void> {
    this.reconcileBlockedCache();
    const flush = async () => {
      while (this.pendingStoreWrites.size > 0) await Promise.allSettled([...this.pendingStoreWrites]);
      await this.blockedAdmissions.settled();
      this.reconcileBlockedCache();
    };
    if (!opts?.signal) return flush();
    const signal = opts.signal;
    if (signal.aborted) throw new Error("Inbox persistence wait aborted");
    let abort: () => void = () => {};
    try {
      await Promise.race([flush(), new Promise<never>((_resolve, reject) => {
        abort = () => reject(new Error("Inbox persistence wait aborted"));
        signal.addEventListener("abort", abort, { once: true });
      })]);
    } finally { signal.removeEventListener("abort", abort); }
  }

  /** Dormant memory projection for a future inbox source; complete presence includes retained records beyond the page. */
  blockedEgressSnapshot() {
    this.reconcileBlockedCache();
    const snapshot = this.blockedAdmissions.snapshot();
    this.reconcileBlockedCache();
    return snapshot;
  }

  private reconcileBlockedCache(): void {
    // The bridge never serves a blocked-egress entry the ledger's committed generation does not hold.
    // Must match committedGeneration in blocked-egress-projection.ts: unchanged generations need only this integer compare.
    const generation = this.blockedAdmissions.committedGeneration;
    if (generation === this.reconciledBlockedGeneration) return;
    const retained = this.blockedAdmissions.retained();
    const ids = new Set(retained.map(entry => entry.inbox_id));
    // Only blocked keys are visited, bounding reconciliation by retained counts without touching other sources.
    for (const [id, key] of this.blockedCacheKeys) {
      if (!ids.has(id)) {
        this.entriesByKey.delete(key);
        this.keyByInboxId.delete(id);
        this.blockedCacheKeys.delete(id);
      }
    }
    for (const entry of retained) {
      const key = this.keyByInboxId.get(entry.inbox_id);
      if (key) this.entriesByKey.set(key, entry);
      else this.cachePersistedEntry(entry);
    }
    this.reconciledBlockedGeneration = generation;
  }

  onEvent(
    listener: (event: UnifiedInboxBridgeEvent) => void,
  ): UnifiedInboxUnsubscribe {
    this.listeners.add(listener);
    return () => this.listeners.delete(listener);
  }

  // ── ingest methods ─────────────────────────────────────────────────

  ingestApproval(input: ApprovalIngest): UnifiedInboxEntry | null {
    return this.ingest({
      source_class: "approval",
      source_event_id: input.source_event_id,
      severity: input.severity,
      summary: input.summary,
      observed_at: input.observed_at,
      ...(input.agent_id !== undefined ? { agent_id: input.agent_id } : {}),
    });
  }

  ingestSentinelFinding(input: SentinelFindingIngest): UnifiedInboxEntry | null {
    return this.ingest({
      source_class: "sentinel_finding",
      source_event_id: input.finding_id,
      severity: input.severity,
      summary: input.summary,
      observed_at: input.observed_at,
      ...(input.agent_id !== undefined ? { agent_id: input.agent_id } : {}),
    });
  }

  ingestBlockedEgress(input: BlockedEgressIngest, minted?: ConsumerMintedBlockedEgress): UnifiedInboxEntry | null {
    this.reconcileBlockedCache();
    // Must match readConsumerMintedBlockedEgress in castle-wall/runtime/blocked-egress-attribution.ts: shape alone grants no producer credibility.
    const projection = readConsumerMintedBlockedEgress(minted);
    let metadata = parseBlockedEgressMetadata(projection?.metadata ?? input.blocked_egress);
    if (!projection && metadata.ok && metadata.value.attribution.state === "verified") {
      const { subject: _subject, ...unsigned } = metadata.value;
      metadata = parseBlockedEgressMetadata({ ...unsigned, attribution: { ...unsigned.attribution, state: "unverified" } });
    }
    if (projection?.signedFields) {
      // Display and dedup fields covered by verification come from the same signed snapshot as the metadata.
      input = { ...input, ...projection.signedFields, agent_id: projection.signedFields.agent_id,
        destination_category: projection.metadata.destination_host ?? projection.metadata.destination_ip ?? "unknown" };
    }
    const summary = truncateSummary(
      `Egress to ${input.destination_category} blocked: ${input.block_reason_class}${input.agent_id ? ` (agent ${input.agent_id})` : ""}`,
    );
    // Block-reason-class drives severity: hard policy denials are
    // `alert`; fail-closed is `critical` (operator must investigate
    // immediately).
    const severity: UnifiedInboxSeverity =
      input.block_reason_class === "privacy_fail_closed" ||
      input.block_reason_class === "lockdown_active"
        ? "critical"
        : "alert";
    const inboxId = randomUUID();
    const result = this.blockedAdmissions.admit({ entry: {
      inbox_id: inboxId,
      fortress_id: this.fortressId,
      details_url: `${this.detailsUrlBase}/${inboxId}`,
      state: "active",
      source_class: "blocked_egress",
      ...(metadata.ok ? { blocked_egress: metadata.value } : {}),
      source_event_id: input.source_event_id, severity, summary, observed_at: input.observed_at,
      ...(input.agent_id !== undefined ? { agent_id: input.agent_id } : {}),
    }, ...(projection?.signedFields ? { signedIdentity: {
      producer_key_digest: projection.signedFields.producer_key_digest,
      seq: projection.signedFields.seq, body_digest: projection.signedFields.body_digest,
    } } : {}) });
    if (result.kind === "refused") {
      void this.auditLog.append("l2", UNIFIED_INBOX_AUDIT_OPS.BLOCKED_EGRESS_REFUSED, this.identityId, { reason: result.reason });
      return null;
    }
    if (result.kind === "duplicate") {
      void this.auditLog.append("l2", UNIFIED_INBOX_AUDIT_OPS.DEDUPED, this.identityId, {
        source_class: "blocked_egress", source_event_id: input.source_event_id,
        existing_inbox_id: result.entry.inbox_id, fortress_id: this.fortressId,
      });
      return null;
    }
    for (const evicted of result.evicted) {
      const key = this.keyByInboxId.get(evicted.inbox_id);
      if (key) this.entriesByKey.delete(key);
      this.keyByInboxId.delete(evicted.inbox_id);
      this.blockedCacheKeys.delete(evicted.inbox_id);
      void this.auditLog.append("l2", UNIFIED_INBOX_AUDIT_OPS.BLOCKED_EGRESS_EVICTED, this.identityId, { reason: "capacity_or_expiry" });
    }
    this.cachePersistedEntry(result.entry);
    void this.auditLog.append("l2", UNIFIED_INBOX_AUDIT_OPS.AGGREGATED, this.identityId, {
      inbox_id: result.entry.inbox_id, source_class: result.entry.source_class,
      source_event_id: result.entry.source_event_id, severity: result.entry.severity, fortress_id: this.fortressId,
      ...(result.entry.agent_id !== undefined ? { agent_id: result.entry.agent_id } : {}),
    });
    this.emit({ type: "ingested", entry: result.entry });
    return result.entry;
  }

  ingestPrivacyEvent(input: PrivacyEventIngest): UnifiedInboxEntry | null {
    if (input.count <= 0) return null; // No-op for zero-aggregation windows.
    const summary = truncateSummary(
      input.privacy_event_kind === "headers_stripped_summary"
        ? `Privacy filter stripped ${input.count} fingerprintable header${input.count === 1 ? "" : "s"} from outbound calls in last 24h${input.agent_id ? ` (agent ${input.agent_id})` : ""}`
        : `Privacy filter ${input.privacy_event_kind}: ${input.count} event${input.count === 1 ? "" : "s"}`,
    );
    const severity: UnifiedInboxSeverity =
      input.privacy_event_kind === "filter_denied" ? "alert" : "info";
    return this.ingest({
      source_class: "privacy_event",
      source_event_id: input.source_event_id,
      severity,
      summary,
      observed_at: input.observed_at,
      ...(input.agent_id !== undefined ? { agent_id: input.agent_id } : {}),
    });
  }

  ingestBudgetWarning(input: BudgetWarningIngest): UnifiedInboxEntry | null {
    const pct = Math.round(input.used_fraction * 100);
    const severity: UnifiedInboxSeverity =
      input.used_fraction >= 1
        ? "critical"
        : input.used_fraction >= 0.9
          ? "alert"
          : "warn";
    const summary = truncateSummary(
      `Budget ${input.bucket}${input.bucket_id ? ` ${input.bucket_id}` : ""}: ${pct}% used${input.agent_id ? ` (agent ${input.agent_id})` : ""}`,
    );
    return this.ingest({
      source_class: "budget_warning",
      source_event_id: input.source_event_id,
      severity,
      summary,
      observed_at: input.observed_at,
      ...(input.agent_id !== undefined ? { agent_id: input.agent_id } : {}),
    });
  }

  ingestRecoveryPrompt(input: RecoveryPromptIngest): UnifiedInboxEntry | null {
    const summary = truncateSummary(
      `Recovery prompt: ${input.recovery_class.replace(/_/g, " ")}`,
    );
    const severity: UnifiedInboxSeverity = input.deadline
      ? "critical"
      : input.action_required === false
        ? "warn"
        : "alert";
    return this.ingest({
      source_class: "recovery_prompt",
      source_event_id: input.source_event_id,
      severity,
      summary,
      observed_at: input.observed_at,
      ...(input.agent_id !== undefined ? { agent_id: input.agent_id } : {}),
    });
  }

  ingestAgentError(input: AgentErrorIngest): UnifiedInboxEntry | null {
    const severity: UnifiedInboxSeverity = !input.agent_still_active
      ? "critical"
      : input.repeated_in_24h
        ? "alert"
        : "warn";
    const summary = truncateSummary(
      `Agent ${input.agent_id} reported error (${input.error_class})${input.agent_still_active ? "" : " - agent inactive"}`,
    );
    return this.ingest({
      source_class: "agent_error",
      source_event_id: input.source_event_id,
      severity,
      summary,
      observed_at: input.observed_at,
      agent_id: input.agent_id,
    });
  }

  /**
   * Ingest a security-feature fault from the feature-health observability layer.
   * The summary is already inert + length-bounded by the raise layer; the bridge
   * re-truncates to the inbox cap as defense-in-depth. Dedups on
   * `(feature_fault, source_event_id)` so a persistent fault raises one entry per
   * window, not one per evaluation cycle.
   */
  ingestFeatureFault(input: FeatureFaultIngest): UnifiedInboxEntry | null {
    return this.ingest({
      source_class: "feature_fault",
      source_event_id: input.source_event_id,
      severity: input.severity,
      summary: input.summary,
      observed_at: input.observed_at,
    });
  }

  // ── query API ──────────────────────────────────────────────────────

  list(opts?: {
    since?: string;
    sourceClass?: UnifiedInboxSourceClass;
    severity?: UnifiedInboxSeverity;
    includeResolved?: boolean;
    limit?: number;
  }): UnifiedInboxEntry[] {
    return this.queryInbox({
      ...(opts?.sourceClass !== undefined ? { source_class: opts.sourceClass } : {}),
      ...(opts?.severity !== undefined ? { severity: [opts.severity] } : {}),
      ...(opts?.since !== undefined
        ? {
            time_range: {
              from: opts.since,
              to: new Date(8_640_000_000_000_000).toISOString(),
            },
          }
        : {}),
      state: opts?.includeResolved === true
        ? ["active", "archived", "snoozed", "dismissed"]
        : ["active"],
      ...(opts?.limit !== undefined ? { limit: opts.limit } : {}),
    });
  }

  /**
   * Query reads the bridge hot cache and filters in memory. This is a
   * deliberate Psi-3 tradeoff for filesystem-backed encrypted KV storage:
   * it is simple and local-only, but should grow an index if operator
   * inboxes exceed roughly 10k entries or this path becomes hot.
   */
  queryInbox(query: InboxQuery = {}): UnifiedInboxEntry[] {
    this.reconcileBlockedCache();
    const sourceClasses = asSet(query.source_class);
    const severities = asSet(query.severity);
    const agentIds = asSet(query.agent_id);
    const states = new Set(query.state ?? ["active"]);
    const text = query.full_text?.trim().toLowerCase();
    const from = query.time_range ? Date.parse(query.time_range.from) : null;
    const to = query.time_range ? Date.parse(query.time_range.to) : null;
    const nowMs = this.now().getTime();
    const out: UnifiedInboxEntry[] = [];

    for (const entry of this.entriesByKey.values()) {
      const state = this.effectiveState(entry, nowMs);
      if (!states.has(state)) continue;
      if (sourceClasses && !sourceClasses.has(entry.source_class)) continue;
      if (severities && !severities.has(entry.severity)) continue;
      if (agentIds && !agentIds.has(entry.agent_id ?? "")) continue;
      if (from !== null || to !== null) {
        const observedMs = Date.parse(entry.observed_at);
        if (!Number.isFinite(observedMs)) continue;
        if (from !== null && Number.isFinite(from) && observedMs < from) continue;
        if (to !== null && Number.isFinite(to) && observedMs > to) continue;
      }
      if (text) {
        const haystack = [
          entry.summary,
          entry.details_url,
          entry.source_event_id,
          entry.agent_id ?? "",
        ].join(" ").toLowerCase();
        if (!haystack.includes(text)) continue;
      }
      out.push(this.withEffectiveState(entry, state));
    }

    out.sort((a, b) => (a.observed_at < b.observed_at ? 1 : -1));
    const offset = Math.max(0, query.offset ?? 0);
    const limit = query.limit !== undefined ? Math.max(0, query.limit) : out.length;
    return out.slice(offset, offset + limit);
  }

  countInbox(query: InboxQuery = {}): number {
    const { limit: _limit, offset: _offset, ...withoutPaging } = query;
    return this.queryInbox(withoutPaging).length;
  }

  get(inboxId: string): UnifiedInboxEntry | null {
    this.reconcileBlockedCache();
    const key = this.keyByInboxId.get(inboxId);
    if (key === undefined) return null;
    return this.entriesByKey.get(key) ?? null;
  }

  /**
   * Mark an entry resolved. Idempotent; resolving twice fires only
   * one audit event (the first time).
   */
  resolve(inboxId: string, resolvedBy: string): UnifiedInboxEntry | null {
    this.reconcileBlockedCache();
    const key = this.keyByInboxId.get(inboxId);
    if (key === undefined) return null;
    const entry = this.entriesByKey.get(key);
    if (entry === undefined) return null;
    if (entry.resolved_at !== undefined) return entry;
    const resolvedAt = this.now().toISOString();
    const updated: UnifiedInboxEntry = {
      ...entry,
      resolved_at: resolvedAt,
      resolved_by: resolvedBy,
    };
    if (updated.source_class === "blocked_egress" && !this.persistEntry(updated, "resolve")) return null;
    this.entriesByKey.set(key, updated);
    void this.auditLog.append(
      "l2",
      UNIFIED_INBOX_AUDIT_OPS.RESOLVED,
      this.identityId,
      {
        inbox_id: updated.inbox_id,
        source_class: updated.source_class,
        source_event_id: updated.source_event_id,
        resolved_by: resolvedBy,
        fortress_id: this.fortressId,
      },
    );
    if (updated.source_class !== "blocked_egress" && this.store) {
      this.trackStoreWrite(this.store.resolve(updated.inbox_id, resolvedBy));
    }
    this.emit({ type: "resolved", entry: updated });
    return updated;
  }

  archiveBatch(entryIds: string[]): BatchActionResult {
    return this.applyBatch("archive", entryIds);
  }

  dismissBatch(entryIds: string[]): BatchActionResult {
    return this.applyBatch("dismiss", entryIds);
  }

  snoozeBatch(entryIds: string[], until: string): BatchActionResult {
    if (!Number.isFinite(Date.parse(until))) {
      throw new Error("snooze until must be an ISO 8601 timestamp");
    }
    return this.applyBatch("snooze", entryIds, until);
  }

  /** Retention sweeps use their own bounded refusal episode. */
  // Must match sweepUnifiedInboxRetention in unified-inbox-retention-policy.ts: sweep supplies the sweep operation class.
  deleteBatch(entryIds: string[], operation: "batch" | "sweep" = "batch"): BatchActionResult {
    return this.applyBatch("delete", entryIds, undefined, operation);
  }

  unsnooze(entryId: string): UnifiedInboxEntry | null {
    this.reconcileBlockedCache();
    const located = this.locate(entryId);
    if (!located) return null;
    if (this.effectiveState(located.entry) !== "snoozed") {
      return this.withEffectiveState(located.entry);
    }
    const updated: UnifiedInboxEntry = {
      ...located.entry,
      state: "active",
      snoozed_until: undefined,
    };
    if (updated.source_class === "blocked_egress" && !this.persistEntry(updated, "unsnooze")) return null;
    this.entriesByKey.set(located.key, updated);
    if (updated.source_class !== "blocked_egress") this.persistEntry(updated);
    this.auditEntry(UNIFIED_INBOX_AUDIT_OPS.UNSNOOZED, updated, {
      batch_correlation_id: randomUUID(),
    });
    this.emit({ type: "resolved", entry: updated });
    return updated;
  }

  resurfaceDueSnoozes(now: Date = this.now()): number {
    this.reconcileBlockedCache();
    const nowMs = now.getTime();
    let resurfaced = 0;
    for (const [key, entry] of this.entriesByKey) {
      if (entry.state !== "snoozed") continue;
      const untilMs = Date.parse(entry.snoozed_until ?? "");
      if (!Number.isFinite(untilMs) || untilMs > nowMs) continue;
      const updated: UnifiedInboxEntry = {
        ...entry,
        state: "active",
        snoozed_until: undefined,
      };
      if (updated.source_class === "blocked_egress" && !this.persistEntry(updated, "resurface")) continue;
      this.entriesByKey.set(key, updated);
      if (updated.source_class !== "blocked_egress") this.persistEntry(updated);
      this.auditEntry(UNIFIED_INBOX_AUDIT_OPS.UNSNOOZED, updated, {
        auto_resurfaced: true,
      });
      this.emit({ type: "resolved", entry: updated });
      resurfaced += 1;
    }
    return resurfaced;
  }

  // ── helpers / private ──────────────────────────────────────────────

  /**
   * Visible for tests. Returns the current dedup-key set for
   * structural assertions.
   */
  size(): number {
    this.reconcileBlockedCache();
    return this.entriesByKey.size;
  }

  private applyBatch(
    action: "archive" | "dismiss" | "snooze" | "delete",
    entryIds: string[],
    until?: string,
    operation: "batch" | "sweep" = "batch",
  ): BatchActionResult {
    this.reconcileBlockedCache();
    const skipped: string[] = [];
    const batchCorrelationId = randomUUID();
    const missing: string[] = [];
    let affected = 0;
    void this.auditLog.append(
      "l2",
      UNIFIED_INBOX_AUDIT_OPS.BATCH_ACTION,
      this.identityId,
      {
        action,
        requested: entryIds.length,
        batch_correlation_id: batchCorrelationId,
        fortress_id: this.fortressId,
        ...(until !== undefined ? { until } : {}),
      },
    );

    for (const entryId of entryIds) {
      const located = this.locate(entryId);
      if (!located) {
        missing.push(entryId);
        continue;
      }
      if (action === "delete") {
        if (located.entry.source_class === "blocked_egress") {
          const result = this.blockedAdmissions.remove(entryId);
          if (result.kind !== "applied") {
            this.auditBlockedWorkflowRefusal(operation, result.kind === "not_ready" ? "not_ready" : result.reason);
            skipped.push(entryId);
            continue;
          }
          this.blockedCacheKeys.delete(entryId);
        }
        this.entriesByKey.delete(located.key);
        this.keyByInboxId.delete(entryId);
        if (located.entry.source_class !== "blocked_egress" && this.store) {
          this.trackStoreWrite(this.store.delete(entryId));
        }
        this.auditEntry(UNIFIED_INBOX_AUDIT_OPS.DELETED, located.entry, {
          batch_correlation_id: batchCorrelationId,
        });
        affected += 1;
        continue;
      }

      const timestamp = this.now().toISOString();
      const updated: UnifiedInboxEntry =
        action === "archive"
          ? {
              ...located.entry,
              state: "archived",
              archived_at: located.entry.archived_at ?? timestamp,
              snoozed_until: undefined,
            }
          : action === "dismiss"
            ? {
                ...located.entry,
                state: "dismissed",
                dismissed_at: located.entry.dismissed_at ?? timestamp,
                snoozed_until: undefined,
              }
            : {
                ...located.entry,
                state: "snoozed",
                snoozed_until: until,
              };
      if (updated.source_class === "blocked_egress" && !this.persistEntry(updated, operation)) {
        skipped.push(entryId);
        continue;
      }
      this.entriesByKey.set(located.key, updated);
      if (updated.source_class !== "blocked_egress") this.persistEntry(updated);
      this.auditEntry(
        action === "archive"
          ? UNIFIED_INBOX_AUDIT_OPS.ARCHIVED
          : action === "dismiss"
            ? UNIFIED_INBOX_AUDIT_OPS.DISMISSED
            : UNIFIED_INBOX_AUDIT_OPS.SNOOZED,
        updated,
        {
          batch_correlation_id: batchCorrelationId,
          ...(until !== undefined ? { until } : {}),
        },
      );
      this.emit({ type: "resolved", entry: updated });
      affected += 1;
    }

    return {
      batch_correlation_id: batchCorrelationId,
      requested: entryIds.length,
      affected,
      missing,
      ...(skipped.length ? { skipped } : {}),
    };
  }

  private locate(inboxId: string): { key: string; entry: UnifiedInboxEntry } | null {
    const key = this.keyByInboxId.get(inboxId);
    if (key === undefined) return null;
    const entry = this.entriesByKey.get(key);
    if (entry === undefined) return null;
    return { key, entry };
  }

  private auditBlockedWorkflowRefusal(operation: BlockedWorkflowOperation, reason: BlockedWorkflowRefusal): void {
    if (reason === "not_ready") {
      const generation = this.blockedAdmissions.committedGeneration;
      // Repeated ids and scheduler ticks share one refusal audit until the next READY commit.
      if (this.blockedRefusalGenerations.get(operation) === generation) return;
      this.blockedRefusalGenerations.set(operation, generation);
    }
    // Closed classes audit refusal without disclosing a subject, destination or text.
    void this.auditLog.append("l2", UNIFIED_INBOX_AUDIT_OPS.BLOCKED_EGRESS_REFUSED, this.identityId, { reason });
  }

  private persistEntry(entry: UnifiedInboxEntry, operation: BlockedWorkflowOperation = "batch"): boolean {
    if (entry.source_class === "blocked_egress") {
      const result = this.blockedAdmissions.update(entry);
      if (result.kind !== "applied") {
        this.auditBlockedWorkflowRefusal(operation, result.kind === "not_ready" ? "not_ready" : result.reason);
        return false;
      }
      return true;
    }
    if (this.store) {
      this.trackStoreWrite(this.store.upsert(entry));
    }
    return true;
  }

  private auditEntry(
    operation: UnifiedInboxAuditOp,
    entry: UnifiedInboxEntry,
    extra?: Record<string, unknown>,
  ): void {
    void this.auditLog.append("l2", operation, this.identityId, {
      inbox_id: entry.inbox_id,
      source_class: entry.source_class,
      source_event_id: entry.source_event_id,
      state: this.effectiveState(entry),
      fortress_id: this.fortressId,
      ...(entry.agent_id !== undefined ? { agent_id: entry.agent_id } : {}),
      ...extra,
    });
  }

  private effectiveState(
    entry: UnifiedInboxEntry,
    nowMs = this.now().getTime(),
  ): UnifiedInboxEntryState {
    const state = entry.resolved_at && (entry.state === undefined || entry.state === "active")
      ? "dismissed"
      : (entry.state ?? "active");
    if (state !== "snoozed") return state;
    const untilMs = Date.parse(entry.snoozed_until ?? "");
    if (!Number.isFinite(untilMs) || untilMs <= nowMs) return "active";
    return "snoozed";
  }

  private withEffectiveState(
    entry: UnifiedInboxEntry,
    state = this.effectiveState(entry),
  ): UnifiedInboxEntry {
    if (entry.state === state && (state !== "active" || entry.snoozed_until === undefined)) {
      return entry;
    }
    if (state === "active" && entry.state === "snoozed") {
      return { ...entry, state: "active", snoozed_until: undefined };
    }
    return { ...entry, state };
  }

  private ingest(input: {
    blocked_egress?: BlockedEgressMetadata;
    source_class: UnifiedInboxSourceClass;
    source_event_id: string;
    severity: UnifiedInboxSeverity;
    summary: string;
    observed_at: string;
    agent_id?: string;
  }): UnifiedInboxEntry | null {
    this.reconcileBlockedCache();
    const dedupKey = `${input.source_class}|${input.source_event_id}`;
    const existing = this.entriesByKey.get(dedupKey);
    if (existing !== undefined) {
      void this.auditLog.append(
        "l2",
        UNIFIED_INBOX_AUDIT_OPS.DEDUPED,
        this.identityId,
        {
          source_class: input.source_class,
          source_event_id: input.source_event_id,
          existing_inbox_id: existing.inbox_id,
          fortress_id: this.fortressId,
        },
      );
      return null;
    }

    // Evict the oldest entry when at cap. Map preserves insertion
    // order; the first key is the oldest.
    if ([...this.entriesByKey.values()].filter(e => e.source_class !== "blocked_egress").length >= this.maxEntries) {
      const oldestKey = [...this.entriesByKey].find(([, e]) => e.source_class !== "blocked_egress")?.[0];
      if (oldestKey !== undefined) {
        const evicted = this.entriesByKey.get(oldestKey);
        this.entriesByKey.delete(oldestKey);
        if (evicted) this.keyByInboxId.delete(evicted.inbox_id);
      }
    }

    const inboxId = randomUUID();
    const entry: UnifiedInboxEntry = {
      inbox_id: inboxId,
      ...(input.blocked_egress ? { blocked_egress: input.blocked_egress } : {}),
      source_class: input.source_class,
      source_event_id: input.source_event_id,
      severity: input.severity,
      summary: truncateSummary(input.summary),
      details_url: `${this.detailsUrlBase}/${inboxId}`,
      observed_at: input.observed_at,
      state: "active",
      fortress_id: this.fortressId,
      ...(input.agent_id !== undefined ? { agent_id: input.agent_id } : {}),
    };
    this.entriesByKey.set(dedupKey, entry);
    this.keyByInboxId.set(inboxId, dedupKey);
    if (this.store) {
      this.trackStoreWrite(this.store.upsert(entry));
    }
    void this.auditLog.append(
      "l2",
      UNIFIED_INBOX_AUDIT_OPS.AGGREGATED,
      this.identityId,
      {
        inbox_id: entry.inbox_id,
        source_class: entry.source_class,
        source_event_id: entry.source_event_id,
        severity: entry.severity,
        fortress_id: this.fortressId,
        ...(entry.agent_id !== undefined ? { agent_id: entry.agent_id } : {}),
      },
    );
    this.emit({ type: "ingested", entry });
    return entry;
  }

  private cachePersistedEntry(entry: UnifiedInboxEntry): void {
    // Must match UnifiedInboxStore.get in unified-inbox-store.ts: both consume parseBlockedEgressAdmissionRecord and omit wrong-source records.
    const admission = parseBlockedEgressAdmissionRecord(entry.source_class === "blocked_egress" ? entry.blocked_egress_admission : undefined);
    const dedupKey = admission.ok ? blockedEgressIdentityKey(this.fortressId, admission.value.identity) : `${entry.source_class}|${entry.source_event_id}`;
    if (this.entriesByKey.has(dedupKey)) return;
    if (entry.source_class !== "blocked_egress" && [...this.entriesByKey.values()].filter(e => e.source_class !== "blocked_egress").length >= this.maxEntries) {
      const oldestKey = [...this.entriesByKey].find(([, e]) => e.source_class !== "blocked_egress")?.[0];
      if (oldestKey !== undefined) {
        const evicted = this.entriesByKey.get(oldestKey);
        this.entriesByKey.delete(oldestKey);
        if (evicted) this.keyByInboxId.delete(evicted.inbox_id);
      }
    }
    // Must match UnifiedInboxStore.get in unified-inbox-store.ts: invalid or non-blocked-egress metadata reads as legacy.
    const metadata = parseBlockedEgressMetadata(entry.source_class === "blocked_egress" ? entry.blocked_egress : undefined);
    const cached: UnifiedInboxEntry = {
      ...(admission.ok ? { blocked_egress_admission: admission.value } : {}),
      ...(metadata.ok ? { blocked_egress: metadata.value } : {}),
      inbox_id: entry.inbox_id,
      source_class: entry.source_class,
      source_event_id: entry.source_event_id,
      severity: entry.severity,
      summary: entry.summary,
      details_url: entry.details_url,
      observed_at: entry.observed_at,
      fortress_id: entry.fortress_id,
      ...(entry.agent_id !== undefined ? { agent_id: entry.agent_id } : {}),
      ...(entry.resolved_at !== undefined ? { resolved_at: entry.resolved_at } : {}),
      ...(entry.resolved_by !== undefined ? { resolved_by: entry.resolved_by } : {}),
      ...(entry.state !== undefined ? { state: entry.state } : {}),
      ...(entry.snoozed_until !== undefined ? { snoozed_until: entry.snoozed_until } : {}),
      ...(entry.archived_at !== undefined ? { archived_at: entry.archived_at } : {}),
      ...(entry.dismissed_at !== undefined ? { dismissed_at: entry.dismissed_at } : {}),
    };
    this.entriesByKey.set(dedupKey, cached);
    this.keyByInboxId.set(cached.inbox_id, dedupKey);
    if (cached.source_class === "blocked_egress") this.blockedCacheKeys.set(cached.inbox_id, dedupKey);
  }

  private emit(event: UnifiedInboxBridgeEvent): void {
    for (const listener of this.listeners) {
      try {
        listener(event);
      } catch {
        // Listener exceptions never fail the bridge.
      }
    }
  }

  private trackStoreWrite(promise: Promise<unknown>): void {
    this.pendingStoreWrites.add(promise);
    void promise.finally(() => this.pendingStoreWrites.delete(promise));
  }
}

function truncateSummary(s: string): string {
  if (s.length <= UNIFIED_INBOX_SUMMARY_MAX_CHARS) return s;
  return s.slice(0, UNIFIED_INBOX_SUMMARY_MAX_CHARS - 3) + "...";
}

function asSet<T extends string>(value?: T | T[]): Set<T> | null {
  if (value === undefined) return null;
  return new Set(Array.isArray(value) ? value : [value]);
}

/**
 * Deterministic dedup-key helper, exported for downstream callers
 * that want to compute the source_event_id without coupling to
 * domain-specific hashing.
 */
export function unifiedInboxDedupKey(
  sourceClass: UnifiedInboxSourceClass,
  sourceEventId: string,
): string {
  return createHash("sha256")
    .update(`${sourceClass}|${sourceEventId}`)
    .digest("hex");
}
