import { HUB_BLOCKED_EGRESS_FORTRESS_MAX } from "./constants.js";
/**
 * Sanctuary v1.1. Hub inbox resolution store
 *
 * Tracks operator-side resolution state for inbox items, plus the small set
 * of Tier 1 control actions enqueued through the hub control endpoints.
 *
 * The aggregator pulls fresh items from source callbacks each list call;
 * this store overlays:
 *  (a) `resolved` / `resolved_at` on items the operator has acted on.
 *  (b) The pending Tier 1 control actions the hub itself created when an
 *      operator hit `POST /api/hub/agents/:id/{unwrap|lockdown|policy}`.
 *
 * No raw secret content ever transits this store. Items are header + typed
 * args; the contract type enforces that.
 */

import type {
  HubApprovalPendingItem,
  HubInboxItem,
} from "../contracts/v1.1/hub-events.js";
import { projectHubExportResult, type HubExportDeliveryReceiver } from "./types.js";
import { HubConflictError, HubNotFoundError, HubValidationError } from "./errors.js";
import { HUB_INBOX_SOURCE_RECONCILE_PREFIXES, hubInboxSourceIdPrefix } from "./inbox-sources.js";
// Must match `CHARTER_APPROVAL_ITEM_ID_PREFIX` in
// `server/src/hub/charter-approval-bridge.ts`, which mints the projected ids
// this store must never hold; `HubService.resolveInboxItem` routes on the same
// prefix.
import { isCharterApprovalItemId } from "./charter-approval-bridge.js";

/**
 * Refuse any item id under the reserved Charter-approval namespace.
 *
 * Called at every entry point that can create an entry, because the ONLY
 * legitimate holder of these ids is the live Charter queue, which is projected
 * read-through and never stored. An id under the prefix inside this store
 * would be a card whose `resolved` flag no approval queue ever agreed to: the
 * hub would answer approve/deny from its own overlay while the blocked tool
 * call sat untouched. Loud rather than skipped, per MUST-NEVER #5: a dropped
 * row would be a silent degrade to a store that quietly disagrees with its
 * source.
 */
function assertNotReservedItemId(itemId: string): void {
  if (isCharterApprovalItemId(itemId)) {
    throw new HubValidationError(
      `inbox item id ${itemId} is in the reserved Charter approval namespace`,
    );
  }
}

/**
 * Callback the store invokes when an enqueued Tier 1 inbox item is approved.
 * The hub-service registers a handler at enqueue time so the store stays
 * decoupled from the agent controller.
 *
 * The handler MAY return a `Tier1HandlerResult` carrying a
 * `resolution_payload` to attach to the inbox item before the store flips
 * `resolved`. Used by fortress-scope `exit_bundle_export` to surface
 * `bundle_dir` + `manifest_hash` to the dashboard exit-drill wizard.
 * Returning `void` is equivalent to no payload.
 */
export type Tier1ResolutionHandler = (
  item: HubApprovalPendingItem,
  decision: "approve" | "deny",
  receiver?: HubExportDeliveryReceiver,
  /** Mark actual execution so export failure is terminal; must match enqueueAuditedTier1 in hub-service.ts. */
  startEffect?: () => void,
) => Promise<Tier1HandlerResult | void>;

export interface Tier1HandlerResult {
  resolution_payload?: HubApprovalPendingItem["resolution_payload"];
}

interface StoredEntry {
  item: HubInboxItem;
  resolved: boolean;
  resolving?: symbol;
  resolved_at?: string;
  cleared?: boolean;
  /** Set when the entry is a hub-enqueued Tier 1 control action. */
  tier1Handler?: Tier1ResolutionHandler;
}

export class HubInboxStore {
  private entries: Map<string, StoredEntry> = new Map();
  private listener?: (item: HubInboxItem) => void;
  private listenerErrors = 0;

  /** Count failed notifications without retaining exceptions or item data. */
  get listenerErrorCount(): number { return this.listenerErrors; }

  /** Attach the sole stream observer; disposal releases its reference. */
  subscribe(listener: (item: HubInboxItem) => void): () => void {
    // One owner bounds retained callbacks and work per mutation independently of caller volume.
    if (this.listener) throw new HubConflictError("inbox observer already attached");
    this.listener = listener;
    return () => { if (this.listener === listener) this.listener = undefined; };
  }

  private notify(item: HubInboxItem): void {
    try { this.listener?.(item); }
    catch {
      // Saturation bounds accounting; delivery failure must never undo committed store state.
      this.listenerErrors = Math.min(Number.MAX_SAFE_INTEGER, this.listenerErrors + 1);
    }
  }

  /**
   * Record a fresh inbox item the aggregator pulled from a source. If the
   * item is continuously present, preserve resolution; a cleared condition
   * that reappears starts a fresh unresolved incident.
   */
  upsertFromSource(item: HubInboxItem): void {
    assertNotReservedItemId(item.item_id);
    const prior = this.entries.get(item.item_id);
    // Export completions belong to resolve below; a source refresh cannot replace their safe retained projection.
    if (prior?.item.kind === "approval_pending" && prior.item.operation_category === "exit_bundle_export") return;
    if (item.kind === "approval_pending" && item.operation_category === "exit_bundle_export") {
      throw new HubValidationError("Export items require the Tier 1 enqueue path.");
    }
    // Dismiss hides this incident while its condition holds; a condition that stops holding and holds again is a new incident.
    if (prior && !prior.cleared) {
      prior.item = {
        ...item,
        resolved: prior.resolved,
        ...(prior.resolved_at ? { resolved_at: prior.resolved_at } : {}),
      };
      // Refresh never notifies: inbox frames trigger refetch, whose aggregator re-upserts every item.
      return;
    }
    // Must match HUB_BLOCKED_EGRESS_FORTRESS_MAX in constants.ts and principal-policy/blocked-egress-projection.ts.
    if (!prior && item.item_id.startsWith(hubInboxSourceIdPrefix("blocked_egress"))) {
      const blocked = [...this.entries.values()].filter(e => e.item.item_id.startsWith(hubInboxSourceIdPrefix("blocked_egress")));
      if (blocked.length >= HUB_BLOCKED_EGRESS_FORTRESS_MAX) {
        const cleared = blocked.filter(e => e.cleared);
        const candidates = cleared.length ? cleared : blocked;
        candidates.sort((a, b) => (cleared.length ? (a.resolved_at ?? a.item.created_at).localeCompare(b.resolved_at ?? b.item.created_at) : a.item.created_at.localeCompare(b.item.created_at)) || a.item.item_id.localeCompare(b.item.item_id));
        this.entries.delete(candidates[0]!.item.item_id);
      }
    }
    const freshItem = { ...item, resolved: false };
    delete freshItem.resolved_at;
    this.entries.set(item.item_id, {
      item: freshItem,
      resolved: false,
      cleared: false,
    });
    this.notify(freshItem);
  }

  /** Resolve absent source conditions and allow their next emission to open fresh. */
  reconcileSourceItems(prefix: string, liveIds: ReadonlySet<string>, nowIso: string): number {
    // Must match HUB_INBOX_SOURCE_RECONCILE_PREFIXES in inbox-sources.ts: other namespaces retain their owners.
    if (!HUB_INBOX_SOURCE_RECONCILE_PREFIXES.has(prefix)) {
      throw new HubValidationError("inbox reconciliation requires a known source kind prefix");
    }
    let cleared = 0;
    for (const entry of this.entries.values()) {
      if (!entry.item.item_id.startsWith(prefix) || liveIds.has(entry.item.item_id) || entry.cleared) continue;
      // A source card inherits resolution only while continuously present; absence clears it and its next emission opens fresh.
      entry.cleared = true;
      if (!entry.resolved) {
        entry.resolved = true;
        entry.resolved_at = nowIso;
        entry.item = { ...entry.item, resolved: true, resolved_at: nowIso };
        this.notify(entry.item);
      }
      cleared++;
    }
    return cleared;
  }

  /**
   * Enqueue a hub-side Tier 1 inbox item. Used by the hub-service when the
   * operator triggers `unwrap`, `lockdown`, or `policy_change` from a
   * control endpoint. The handler is invoked when the item is resolved.
   */
  enqueueTier1(
    item: HubApprovalPendingItem,
    handler: Tier1ResolutionHandler,
  ): void {
    assertNotReservedItemId(item.item_id);
    if (this.entries.has(item.item_id)) {
      throw new HubConflictError(`inbox item ${item.item_id} already exists`);
    }
    // Export enqueue accepts only the existing approval contract; completion payloads enter through resolve.
    const pendingItem: HubApprovalPendingItem = item.operation_category === "exit_bundle_export" ? {
      version: "1.1", item_id: item.item_id, kind: "approval_pending",
      created_at: item.created_at, identity_id: item.identity_id,
      // Must match enqueueAuditedTier1 in hub-service.ts: export metadata projection retains only the non-secret decision identity.
      ...(item.approval_audit_id ? { approval_audit_id: item.approval_audit_id } : {}),
      display_template_id: "approval_pending.tier1.fortress_exit_bundle_export",
      display_template_args: [{ kind: "identity_id", value: item.identity_id }, { kind: "tier", value: "tier1" }],
      tier: "tier1", operation_category: "exit_bundle_export", resolved: false,
    } : { ...item, resolved: false };
    this.entries.set(item.item_id, {
      item: pendingItem,
      resolved: false,
      tier1Handler: handler,
    });
    this.notify(pendingItem);
  }

  /**
   * Snapshot every item the aggregator + hub know about.
   * The aggregator merges this with fresh source pulls each list call.
   */
  list(): HubInboxItem[] {
    return Array.from(this.entries.values()).map((e) => e.item);
  }

  get(itemId: string): HubInboxItem | null {
    return this.entries.get(itemId)?.item ?? null;
  }

  /** Update the current stored card by approval identity, then publish its ordinary change notification. */
  setDecisionRecording(approvalId: string, recording: NonNullable<HubApprovalPendingItem["decision_recording"]>): void {
    const entry = this.entries.get(approvalId);
    if (entry?.item.kind !== "approval_pending" || entry.item.approval_audit_id !== approvalId) return;
    entry.item.decision_recording = recording;
    // Before resolution its response carries the current value; only a later settlement needs another card frame.
    if (entry.resolved) this.notify(entry.item);
  }

  /** Release a cancelled pre-effect invocation so a refusal can run immediately. */
  interruptWaiting(itemId: string): void {
    const entry = this.entries.get(itemId);
    if (entry) entry.resolving = undefined;
  }

  /**
   * Mark an item resolved. For Tier 1 hub-enqueued items, invokes the
   * registered handler with the operator decision before flipping state.
   *
   * Returns the post-resolution item.
   */
  async resolve(
    itemId: string,
    decision: "approve" | "deny" | "dismiss",
    nowIso: string,
    receiver?: HubExportDeliveryReceiver,
  ): Promise<HubInboxItem> {
    const entry = this.entries.get(itemId);
    if (!entry) throw new HubNotFoundError(`inbox item ${itemId}`);
    if (entry.resolved || entry.resolving) {
      throw new HubConflictError(`inbox item ${itemId} already resolved`);
    }

    let handlerResult: Tier1HandlerResult | void = undefined;
    if (entry.tier1Handler && entry.item.kind === "approval_pending") {
      if (decision === "dismiss") {
        throw new HubConflictError(
          "tier 1 approval items cannot be dismissed; use approve or deny",
        );
      }
      const isExport = entry.item.operation_category === "exit_bundle_export";
      if (isExport && decision === "approve" && !receiver?.isLive()) {
        throw new HubConflictError("Export delivery unavailable.");
      }
      // Claim execution before awaiting so concurrent decisions cannot mint twice or share the winning response.
      const invocation = Symbol();
      entry.resolving = invocation;
      let effectStarted = !entry.item.approval_audit_id;
      try {
        // The delivery context is invocation-local, never stored in the item, handler closure, or a replayable promise.
        handlerResult = await entry.tier1Handler(entry.item, decision, receiver, () => { effectStarted = true; });
        if (isExport && handlerResult?.resolution_payload) {
          // Completion assignment uses the same metadata schema as the service in hub-service.ts.
          handlerResult = { resolution_payload: projectHubExportResult(handlerResult.resolution_payload as import("./types.js").HubFortressExportResult) };
        }
      } catch (error) {
        if (isExport && effectStarted) {
          // Once export execution starts, failure stays terminal because replay could mint again after uncertain delivery.
          entry.resolved = true;
          entry.resolved_at = nowIso;
          entry.item = { ...entry.item, resolved: true, resolved_at: nowIso, resolution_payload: { outcome: "failed" } };
          entry.tier1Handler = undefined;
          // A terminal failure is a resolution the stream must learn like any other; the frame is the header only.
          this.notify(entry.item);
          // eslint-disable-next-line preserve-caught-error -- intentional: the cause may carry the minted key; diagnostics are a disclosure channel
          throw new Error("Export approval failed.");
        }
        throw error;
      } finally {
        // A cancelled invocation must not release the newer refusal's execution claim.
        if (entry.resolving === invocation) entry.resolving = undefined;
      }
    }

    // The execution claim above makes a concurrent decision lose before the handler runs; this guard is the
    // backstop for a handler that resolved the entry itself, so a resolution never notifies twice.
    if (entry.resolved) return entry.item;
    entry.tier1Handler = undefined;
    entry.resolved = true;
    entry.resolved_at = nowIso;
    const resolutionPayload =
      handlerResult && handlerResult.resolution_payload
        ? handlerResult.resolution_payload
        : undefined;
    if (entry.item.kind === "approval_pending" && resolutionPayload) {
      entry.item = {
        ...(entry.item as HubApprovalPendingItem),
        resolved: true,
        resolved_at: nowIso,
        resolution_payload: resolutionPayload,
      };
    } else {
      entry.item = {
        ...entry.item,
        resolved: true,
        resolved_at: nowIso,
      };
    }
    this.notify(entry.item);
    return entry.item;
  }

  /**
   * Clear resolved history older than `maxAgeMs`, preserving dismissals of
   * source conditions that have not cleared. HubService.listInbox supplies
   * the default retention policy before aggregation.
   */
  pruneResolvedOlderThan(nowMs: number, maxAgeMs: number): number {
    let removed = 0;
    for (const [id, entry] of this.entries) {
      if (!entry.resolved || !entry.resolved_at) continue;
      // Must match the source namespaces in inbox-sources.ts: retention cannot reopen a continuously present dismissed incident.
      const sourcePrefix = hubInboxSourceIdPrefix(entry.item.kind);
      if (!entry.cleared && HUB_INBOX_SOURCE_RECONCILE_PREFIXES.has(sourcePrefix) &&
          entry.item.item_id.startsWith(sourcePrefix)) continue;
      const ageMs = nowMs - new Date(entry.resolved_at).getTime();
      if (ageMs > maxAgeMs) {
        this.entries.delete(id);
        removed++;
      }
    }
    return removed;
  }

  size(): number {
    return this.entries.size;
  }
}
