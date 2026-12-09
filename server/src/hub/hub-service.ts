import { parseIsoInstantWithOffset } from "../core/time.js";
/**
 * Sanctuary v1.1. Operator Hub Service
 *
 * Public API the router calls. Owns no domain logic: it composes the
 * agent registry source, the inbox aggregator + store, the activity feed
 * projection, and the agent controller.
 *
 * Tier 1 enforcement contract:
 * Hub control endpoints for `unwrap`, `lockdown`, and `policy_change` MUST
 * NOT execute synchronously. The hub enqueues an `approval_pending` inbox
 * item carrying the operation_category and binds the controller call to
 * the inbox-store resolution handler. Only operator approval through the
 * inbox path causes the controller call to fire. The dashboard never
 * auto-approves Tier 1 work.
 */

import { projectHubExportResult, type HubExportDeliveryReceiver } from "./types.js";
import { DecisionAudit, isProtectiveDecision } from "../principal-policy/decision-audit.js";
import { AUDIT_CHAIN_VERIFIED_MAX_AGE_MS } from "../principal-policy/posture-home-types.js";
import { randomUUID } from "node:crypto";
import { auditChainVerdictClaimsClean } from "../operational/audit-log.js";

import type {
  HubAgentStatusSnapshot,
  HubApprovalPendingItem,
  HubInboxItem,
  HubActivityFeedEntry,
} from "../contracts/v1.1/hub-events.js";
import type { HubAgentStatus } from "../contracts/v1.1/constants.js";
import type {
  LocalAgentRecord,
  LocalAgentRegistryFilter,
} from "../contracts/v1.1/local-agent-records.js";
import { effectiveLivenessStatus } from "../contracts/v1.1/liveness.js";
import type { ChannelTemplateId } from "../policy-engine/constants.js";
import { CHANNEL_TEMPLATE_IDS } from "../policy-engine/constants.js";
import { applyChannelTemplate } from "../policy-engine/channel-templates.js";

import {
  CHARTER_DECIDED_HISTORY_LIMIT,
  HUB_AGENT_CONTROL_ACTIONS,
  HUB_INBOX_RESOLVED_RETENTION_MS,
  HUB_INBOX_TEMPLATE_NAMESPACES,
  HUB_TIER_1_AGENT_CONTROL_ACTIONS,
  type HubAgentControlAction,
  type HubInboxAction,
  type HubTier1AgentControlAction,
} from "./constants.js";
import {
  HubCapabilityError,
  HubApprovalRefusalError,
  HubConflictError,
  HubLocalOnlyError,
  HubNotFoundError,
  HubValidationError,
} from "./errors.js";
import { aggregateInbox } from "./inbox-aggregator.js";
import { HubInboxStore } from "./inbox-store.js";
import {
  charterApprovalIdFromItemId,
  isCharterApprovalItemId,
  projectCharterApproval,
  type CharterApprovalBridge,
} from "./charter-approval-bridge.js";
import { writeLockdownStatus } from "../lockdown/status.js";
import { aggregateActivity } from "./activity-feed.js";
import type {
  HubAgentControlResult,
  HubAgentLockdownControllerResult,
  HubBudgetSummary,
  HubAgentInspectPanel,
  HubPolicySummary,
  HubServiceDeps,
  HubTier1ApprovalEnqueuedResult,
  HubTier1FortressApprovalEnqueuedResult,
  HubTemplateBindingApprovalEnqueuedResult,
} from "./types.js";
import type {
  ConciergeResponse,
  OperatorChatMessage,
} from "../chat/operator-chat-types.js";
import type {
  ConciergeAskRequest,
  ConciergeAskResponse,
  ConciergeService,
  ConciergeStatus,
} from "../concierge/index.js";
import type {
  ConciergeThreadSummary,
  ConciergeTurn,
  ListThreadsOptions,
  ReadThreadOptions,
} from "../chat/concierge-memory-store.js";
import {
  TaskNotFoundError,
  TaskService,
  TaskStateTransitionError,
  TaskValidationError,
  type AssignTaskInput,
  type CancelTaskInput,
  type CreateTaskInput,
  type ListTasksFilter,
  type Task,
  type UpdateTaskStatusInput,
} from "../operational/task-coordination/index.js";

type LockdownOutcomePayload = NonNullable<
  HubApprovalPendingItem["resolution_payload"]
>;

type HubServiceTaskDeps = HubServiceDeps & {
  taskService?: TaskService;
};

/** One entry per recorded attempt: attempts on one card share its approval id and can differ in whether they were applied.
 * Gate-owned holds are decided once and carry no attempt id, so their approval id and decision identify the row.
 */
function decisionKey(approvalId: string, decision: HubApprovalPendingItem["decision"], attempt: string | undefined): string {
  return JSON.stringify(attempt ? [approvalId, decision, attempt] : [approvalId, decision]);
}

function isTier1ControlAction(
  action: HubAgentControlAction,
): action is HubTier1AgentControlAction {
  return (HUB_TIER_1_AGENT_CONTROL_ACTIONS as readonly string[]).includes(
    action,
  );
}

function isLockdownControllerResult(
  value: unknown,
): value is HubAgentLockdownControllerResult {
  return (
    typeof value === "object" &&
    value !== null &&
    "outcome" in value &&
    ((value as { outcome?: unknown }).outcome === "engaged" ||
      (value as { outcome?: unknown }).outcome === "partial")
  );
}

function lockdownPayloadFromResult(
  result: HubAgentStatus | HubAgentLockdownControllerResult,
): LockdownOutcomePayload {
  if (!isLockdownControllerResult(result)) {
    return {
      outcome: "engaged",
      reload_confirmed: true,
      residual_allow_count: 0,
    };
  }
  return {
    outcome: result.outcome,
    ...(result.agent_uid !== undefined ? { agent_uid: result.agent_uid } : {}),
    ...(result.revoked_rule_ids !== undefined
      ? { revoked_rule_ids: result.revoked_rule_ids }
      : {}),
    ...(result.residual_allow_count !== undefined
      ? { residual_allow_count: result.residual_allow_count }
      : {}),
    ...(result.reload_confirmed !== undefined
      ? { reload_confirmed: result.reload_confirmed }
      : {}),
    ...(result.reason_code !== undefined ? { reason_code: result.reason_code } : {}),
  };
}

function lockdownStatusFromResult(
  result: HubAgentStatus | HubAgentLockdownControllerResult,
): HubAgentStatus | null {
  if (!isLockdownControllerResult(result)) return result;
  return result.new_status ?? null;
}

function checkChannelTemplateId(value: unknown): ChannelTemplateId {
  if (
    typeof value === "string" &&
    (CHANNEL_TEMPLATE_IDS as readonly string[]).includes(value)
  ) {
    return value as ChannelTemplateId;
  }
  throw new HubValidationError(
    `channel_template_id must be one of: ${CHANNEL_TEMPLATE_IDS.join(", ")}`,
  );
}

function snapshotForRecord(
  record: LocalAgentRecord,
  openInboxItemIds: string[],
): HubAgentStatusSnapshot {
  // Snapshot fields must match the change comparison in agent-registry.ts put and binding updates.
  // Liveness aging: the stored `active` status is the last value written and is
  // never aged, so a dead agent would keep reading "Running / protected /
  // verified". Age a stale `active` (last_activity_at past the window) down to
  // `unknown` in this read-projection. This is display/SSE only; control paths
  // read the raw record via getAgent, so liveness aging never affects them.
  const snap: HubAgentStatusSnapshot = {
    version: "1.1",
    agent_id: record.agent_id,
    status: effectiveLivenessStatus(record.status, record.last_activity_at),
    last_activity_at: record.last_activity_at,
    open_inbox_item_ids: openInboxItemIds,
  };
  if (record.status_reason_class) {
    snap.status_reason_class = record.status_reason_class;
  }
  return snap;
}

export class HubService {
  private deps: HubServiceDeps;
  private inboxStore: HubInboxStore;
  // At most one claim per admitted agent; completion or failure removes it without retaining card history.
  private readonly lockdownLiftsInFlight = new Set<string>();
  private taskService?: TaskService;
  private concierge?: ConciergeService;
  private charterApprovals: CharterApprovalBridge | null = null;
  /**
   * Charter holds this hub decided, newest first, so the Approvals "Decided"
   * view can list them after the queue has released them. Bounded by
   * CHARTER_DECIDED_HISTORY_LIMIT with oldest-first eviction; see
   * rememberCharterDecision.
   */
  private charterDecisions: HubApprovalPendingItem[] = [];

  constructor(deps: HubServiceTaskDeps) {
    this.deps = deps;
    this.inboxStore = new HubInboxStore();
    this.taskService = deps.taskService;
    this.concierge = deps.concierge;
    const publisher = deps.streamPublisher;
    if (publisher) {
      // One synchronous attempt per mutation, no queue or retries; publication never re-enters aggregation.
      this.inboxStore.subscribe(item => this.publishInboxChange(item));
      // The routes serve only this hub's identity (listAgents filters, getAgent refuses), so the stream never announces
      // a record the operator's own console cannot list. A removal carries no record, so it publishes only for an id
      // this hub has announced; the set is bounded by the registry size and seeded from the records present now.
      const announcedAgentIds = new Set(
        deps.agentRegistry.list({ identity_id: deps.identityId }).map((record) => record.agent_id),
      );
      deps.agentRegistry.subscribe?.((agentId, record) => this.publishStream(() => {
        if (record) {
          // A record that left the hub identity is dropped from the announced set so its later removal stays silent.
          if (record.identity_id !== deps.identityId) { announcedAgentIds.delete(agentId); return; }
          announcedAgentIds.add(agentId);
        } else if (!announcedAgentIds.delete(agentId)) {
          return;
        }
        // Open ids come from the store; Charter holds are route-only, so this list is a subset of the agents route's.
        const openIds = this.inboxStore.list()
          .filter((item) => !item.resolved && item.agent_id === agentId && item.identity_id === deps.identityId)
          .map((item) => item.item_id);
        // Removal invalidates the roster with unknown status; no record remains to attest activity, so last_activity_at
        // carries the invalidation time and the consumer refetches the roster rather than trusting this snapshot.
        publisher.publishAgentStatus(record ? snapshotForRecord(record, openIds) : {
          version: "1.1", agent_id: agentId, status: "unknown",
          last_activity_at: this.nowIso(), open_inbox_item_ids: openIds,
        });
      }));
    }
  }

  private publishInboxChange(item: HubInboxItem): void {
    const deps = this.deps;
    const publisher = deps.streamPublisher;
    if (publisher) this.publishStream(() => {
        // Header only: loopback stream clients may lack inbox admission; details belong to the filtered refetch route.
        // Must match dashboard/v1_1/client.ts inbox handler and extractStreamEventId in dashboard/v1_1/sse-events.ts:
        // item_id, resolved and emitted_at dedupe together, then /inbox, /activity and /agents are refetched.
        publisher.publishInbox({ item_id: item.item_id, kind: item.kind,
          identity_id: item.identity_id, fortress_id: deps.fortressId,
          emitted_at: this.nextInboxEmissionIso(), resolved: item.resolved });
    });
  }

  private streamPublishErrors = 0;
  private lastInboxEmissionMs = 0;

  /**
   * Strictly increasing per service: the client keys inbox frames on item, state and emission time (must match the
   * inbox handler in dashboard/v1_1/client.ts and extractStreamEventId in dashboard/v1_1/sse-events.ts), so two frames
   * for one item must never share a time even when the clock has not moved between a clear and a re-emission. Under a
   * same-millisecond burst the stamp runs ahead of the clock by one millisecond per frame.
   */
  private nextInboxEmissionIso(): string {
    const ms = Math.max(this.now().getTime(), this.lastInboxEmissionMs + 1);
    this.lastInboxEmissionMs = ms;
    return new Date(ms).toISOString();
  }

  /** Saturating count of failed best-effort stream attempts, with no retained payloads. */
  get streamPublishErrorCount(): number { return this.streamPublishErrors; }

  private publishStream(publish: () => void): void {
    try { publish(); }
    catch {
      // Publication is observational: a failed sink must not fail the already committed mutation.
      this.streamPublishErrors = Math.min(Number.MAX_SAFE_INTEGER, this.streamPublishErrors + 1);
    }
  }

  // ── Internal helpers ────────────────────────────────────────────────

  private now(): Date {
    return this.deps.now ? this.deps.now() : new Date();
  }

  private nowIso(): string {
    return this.now().toISOString();
  }

  private refreshPersistedLocalAgents(): void {
    const readPersistedLocalAgents = this.deps.readPersistedLocalAgents;
    if (!readPersistedLocalAgents) return;
    for (const record of readPersistedLocalAgents()) {
      this.deps.agentRegistry.put(record);
    }
  }

  // ── Inbox ───────────────────────────────────────────────────────────

  /**
   * Install (or detach with `null`) the live Charter approval queue.
   *
   * Without this the hub inbox can only show approvals the hub itself
   * enqueued, so a fortress that registers no named agent, which is every
   * generic `sanctuary protect`, has an inbox that reads empty while a tool
   * call is blocked on the operator. The bridge is read-through on every
   * list, never copied into the inbox store, so a hold that leaves the
   * Charter queue by any route leaves the inbox with it. See
   * `charter-approval-bridge.ts` for the ownership invariant.
   */
  setCharterApprovalBridge(bridge: CharterApprovalBridge | null): void {
    this.charterApprovals = bridge;
    // Decisions belong to the queue they were made against; a detached or
    // replaced queue takes its decided history with it.
    this.charterDecisions = [];
  }

  private readonly decisionAudit = new DecisionAudit();
  // One count for every accepted lockdown, whichever agent or the whole fortress: a waiting grant loses to any of them.
  // Naming the subject here would need every surface to spell it alike; a needless retry is the cheaper mistake.
  private lockdownsStarted = 0;

  /** Settle a hub-owned row on its current card, never on an obsolete resolution copy. */
  setDecisionRecording(approvalAuditId: string, recording: NonNullable<HubApprovalPendingItem["decision_recording"]>): void {
    this.inboxStore.setDecisionRecording(approvalAuditId, recording);
    const item = this.charterDecisions.find(card => card.approval_audit_id === approvalAuditId);
    if (!item) return;
    item.decision_recording = recording;
    this.publishInboxChange(item);
  }

  /** Share the same bounded decision writer and last-moment protective check with dashboard-owned holds. */
  async runOwnedDecision<T>(id: string, action: string,
    write: (attempt: string) => Promise<unknown>, effect: (check: () => void) => Promise<T>, recording?: (value: NonNullable<HubApprovalPendingItem["decision_recording"]>, attempt: string) => void,
    withinHold: () => boolean = () => true,
  ): Promise<{ value: T; recording: NonNullable<HubApprovalPendingItem["decision_recording"]>; attempt: string }> {
    const attempt = randomUUID();
    if (action === "deny" && this.decisionAudit.refuse(id)) this.inboxStore.interruptWaiting(id);
    // Only accepted protective actions advance the count; a status check cannot distinguish a newer lockdown.
    if (action === "lockdown") this.lockdownsStarted++;
    const seen = this.lockdownsStarted;
    const result = await this.decisionAudit.run(action, () => write(attempt), effect, { id,
      current: () => this.lockdownsStarted === seen && withinHold(),
      recording: value => { this.setDecisionRecording(id, value); recording?.(value, attempt); },
      // Must match activity.approval.approval_not_applied in dashboard/v1_1/client.ts and templates.ts.
      notApplied: () => this.deps.activitySources.auditLog.append("l2", "approval_not_applied", "system", { approval_audit_id: id, decision_attempt_id: attempt }),
    });
    return { ...result, attempt };
  }

  /**
   * Keep one decided Charter card for the "Decided" view.
   *
   * Rule 8: each entry is admitted only by an operator decision that the
   * queue accepted, never by agent call volume, and the list is still capped
   * with oldest-first eviction so it cannot grow without bound. This is a
   * session fallback for decisions made through this hub. listInboxWithHistory
   * merges it by decisionKey with verified durable rows, including
   * decisions made on other surfaces and by timeout.
   */
  private rememberCharterDecision(item: HubApprovalPendingItem): void {
    this.charterDecisions.unshift(item);
    if (this.charterDecisions.length > CHARTER_DECIDED_HISTORY_LIMIT) {
      this.charterDecisions.length = CHARTER_DECIDED_HISTORY_LIMIT;
    }
  }

  /**
   * Live Charter holds as inbox cards, at most `limit` of them. Read-through:
   * the Charter queue is asked on every call, so a decided or timed-out hold
   * is simply absent.
   *
   * The bound is passed down rather than applied here, so the queue stops
   * walking instead of handing over every live hold for this method to slice.
   * The queue's size is agent-driven (one entry per blocked tool call) and is
   * bounded only in TIME, by the approval channel's own timeout, never by a
   * count (register row `defect.approval-queue-admission-has-no-count-cap`),
   * so a projection with no bound would make one operator page cost O(live
   * holds) in allocations the caller then throws away.
   */
  private charterApprovalItems(limit: number): HubApprovalPendingItem[] {
    if (!this.charterApprovals || limit <= 0) return [];
    return this.charterApprovals
      .list(limit)
      .map((record) => projectCharterApproval(record, this.deps.identityId));
  }

  /**
   * The operator inbox.
   *
   * @param options.limit Upper bound on returned items, and the page size the
   *   caller will render. Omitting it yields the COMPLETE inventory, which is
   *   what internal readers need: `getAgentStatusSnapshot` and
   *   `openAgentInspectPanel` filter this list by agent after it returns, so
   *   any default page size here would hide one agent's pending item behind
   *   older items belonging to other agents. Page-rendering callers such as
   *   `api-router.ts` and the concierge context provider pass their own clamp
   *   down. `openOnly` filters resolved items before the page bound is applied.
   */
  listInbox(options?: { limit?: number; openOnly?: boolean }): HubInboxItem[] {
    // Wrap can persist agents after boot; refresh before aggregation so inbox visibility does not depend on an agents read.
    this.refreshPersistedLocalAgents();
    const nowIso = this.nowIso();
    const nowMs = new Date(nowIso).getTime();
    // Cleared source cards would otherwise accumulate across agent-id churn.
    this.inboxStore.pruneResolvedOlderThan(nowMs, HUB_INBOX_RESOLVED_RETENTION_MS);
    // Infinity, not a large number: it makes "no bound was asked for" a
    // distinct value from any real page size, so the slice below is a no-op
    // for internal readers instead of a cap that happens to be generous.
    const limit = options?.limit ?? Number.POSITIVE_INFINITY;
    // Charter holds lead: they are the only items with a caller blocked on
    // the operator right now, and the list is truncated at `limit`.
    // Decided Charter cards come last, after the live holds and every hub
    // inbox item, so this history never takes a page slot ahead of them.
    const items = [
      ...this.charterApprovalItems(limit),
      ...aggregateInbox(this.deps.inboxSources, this.inboxStore, nowIso),
      ...(options?.openOnly ? [] : this.charterDecisions),
    ];
    const scopedItems = items.filter((i) => i.identity_id === this.deps.identityId);
    // Open projections apply the resolved filter before the caller's page
    // bound; otherwise older resolved cards can spend the whole bound and make
    // the same inbox read calm-empty while newer open cards still exist.
    const projectedItems = options?.openOnly
      ? scopedItems.filter((i) => i.resolved !== true)
      : scopedItems;
    return projectedItems.slice(0, limit);
  }

  // One read includes the sealed-region verdict; completion replaces the only cached generation.
  private historyRead?: Promise<void>;
  private historyWait: Promise<void> = Promise.resolve();
  private historyResult?: { items: HubApprovalPendingItem[]; seen: Set<string>; checked_at: string };
  private historyState: "loading" | "verified" | "unverified" = "loading";
  private historyCheckedAt: string | null = null;
  private historyStartedAt: string | null = null;

  private startHistoryRead(): Promise<void> {
    if (this.historyRead) return this.historyWait;
    const checkedAt = this.nowIso();
    this.historyStartedAt = checkedAt;
    this.historyRead = this.readHistory(checkedAt).finally(() => { this.historyRead = undefined; this.historyStartedAt = null; });
    let timer: ReturnType<typeof setTimeout> | undefined;
    // Must match DASHBOARD_READ_DEADLINE_MS in dashboard/v1_1/client.ts: 5 seconds / 20 = 250 ms.
    const historyWaitMs = 5 * 1000 / 20;
    // One bounded wait per generation prevents repeated polls retaining callbacks on a stuck read.
    this.historyWait = Promise.race([this.historyRead, new Promise<void>(resolve => { timer = setTimeout(resolve, historyWaitMs); })])
      .finally(() => { clearTimeout(timer); });
    return this.historyWait;
  }

  private async readHistory(checkedAt: string): Promise<void> {
    try {
      const audit = this.deps.activitySources.auditLog;
      const rows = await audit.runEagerReads(async () => {
        const result = await audit.query({ limit: audit.getRetentionConfig().maxEntries, with_sequences: true });
        // Routine suffix findings cannot establish trust in the sealed region.
        if (!auditChainVerdictClaimsClean(await audit.getAuditChainVerdict())) throw new Error("Unverified history");
        return result;
      });
      // Partial reads never attest an empty or complete history.
      if (rows.integrity_findings.length || !rows.sequences || rows.entries.length !== rows.total) throw new Error("Unverified history");
      const people: HubApprovalPendingItem[] = [];
      const others: HubApprovalPendingItem[] = [];
      // At most the audit retention cap; replaced on completion and discarded on any failed read.
      const seen = new Set<string>();
      // Bounded by the same retained audit generation; only verified activity can attest non-application.
      const notApplied = new Set<string>();
      for (let i = rows.entries.length - 1; i >= 0; i--) {
        const row = rows.entries[i]!;
        // Must match the notApplied writers here and in principal-policy/dashboard.ts: only the server's own l2 row counts.
        if (row.operation === "approval_not_applied" && row.layer === "l2" && row.identity_id === "system" && typeof row.details?.decision_attempt_id === "string") {
          notApplied.add(row.details.decision_attempt_id);
          continue;
        }
        const decision = row.operation.startsWith("gate_approve:") ? "approve" : row.operation.startsWith("gate_deny:") ? "deny" : null;
        if (!decision) continue;
        const by = row.details?.decided_by;
        // These calls never reached a person or approval channel and cannot consume history places or omitted counts.
        if (by === "pre_gate" || row.details?.approval_proof === "invalid" || decision === "approve" && by === "auto") continue;
        const id = typeof row.details?.approval_audit_id === "string" ? row.details.approval_audit_id : undefined;
        const attempt = typeof row.details?.decision_attempt_id === "string" ? row.details.decision_attempt_id : undefined;
        const key = id ? decisionKey(id, decision, attempt) : `audit:${JSON.stringify(rows.sequences[i])}`;
        if (seen.has(key)) continue;
        seen.add(key);
        const unapplied = decision === "approve" && attempt !== undefined && notApplied.has(attempt);
        const group = by === "human" ? people : others;
        // Each group retains at most the entire display cap, allowing unused places to transfer to the other group.
        if (group.length >= CHARTER_DECIDED_HISTORY_LIMIT) continue;
        const decidedBy = by === "stderr:non-interactive" ? "auto" : by === "human" || by === "timeout" || by === "channel_failure" || by === "auto" ? by : "unknown";
        const tier = row.details?.tier === 1 || row.details?.tier === 2 ? row.details.tier : null;
        const card = projectCharterApproval({ id: `audit:${key}`, operation: row.operation.slice(`gate_${decision}:`.length),
          tier: tier === 2 ? 2 : 1, created_at: row.timestamp, approval_audit_id: id }, this.deps.identityId);
        group.push({ ...card, tier: tier === null ? "unknown" : card.tier, resolved: true, resolved_at: row.timestamp,
          decision, ...(attempt ? { decision_attempt_id: attempt } : {}), decision_history: { source: "verified", decided_by: decidedBy, tier, ...(unapplied ? { not_applied: true as const } : {}) } });
      }
      this.historyResult = { items: [...people, ...others], seen, checked_at: checkedAt };
      this.historyState = "verified";
    } catch {
      // A failed generation immediately revokes the previous verified projection.
      this.historyResult = undefined;
      this.historyState = "unverified";
    }
    this.historyCheckedAt = checkedAt;
  }

  /** Operator history is shared across readers; live controls wait at most a twentieth of the page read deadline.
   * Must match decision_history in hub/api-router.ts and dashboard/v1_1/client.ts.
   */
  async listInboxWithHistory(limit: number): Promise<{
    items: HubInboxItem[];
    decision_history: { state: "loading" | "verified" | "unverified"; checked_at: string | null; started_at: string | null; verified: boolean; omitted: number };
  }> {
    await this.startHistoryRead();
    // Must match AUDIT_CHAIN_VERIFIED_MAX_AGE_MS in principal-policy/posture-home-types.ts: old evidence cannot attest current history.
    if (this.historyResult && this.now().getTime() - (parseIsoInstantWithOffset(this.historyResult.checked_at) ?? 0) > AUDIT_CHAIN_VERIFIED_MAX_AGE_MS) {
      this.historyResult = undefined;
      this.historyState = "loading";
    }
    // Snapshot after the wait so holds created or decided during verification are reflected exactly once.
    const current = this.listInbox({ limit });
    const live = current.filter(item => item.kind !== "approval_pending" || !item.resolved);
    const session = [...this.charterDecisions, ...current.filter((item): item is HubApprovalPendingItem =>
      item.kind === "approval_pending" && item.resolved === true && !isCharterApprovalItemId(item.item_id))]
      // A session card gives way only to its own row: an older attempt on the same card proves nothing about this one.
      // Gate-owned holds are decided once, so their approval id and decision identify that row.
      .filter(item => !item.approval_audit_id || !this.historyResult?.seen.has(decisionKey(item.approval_audit_id, item.decision, item.decision_attempt_id)))
      .map(item => ({
        ...projectCharterApproval({ id: charterApprovalIdFromItemId(item.item_id) ?? item.item_id,
          operation: item.display_template_args.find(arg => arg.kind === "operation")?.value as string ?? item.operation_category,
          tier: item.tier === "tier1" ? 1 : 2, created_at: item.resolved_at!, approval_audit_id: item.approval_audit_id }, this.deps.identityId),
        item_id: item.item_id, resolved: true, resolved_at: item.resolved_at, decision: item.decision,
        decision_recording: item.decision_recording, decision_attempt_id: item.decision_attempt_id,
        decision_history: { source: "session" as const, decided_by: item.decision_history?.decided_by ?? "unknown" as const,
          tier: item.tier === "tier1" ? 1 : item.tier === "tier2" ? 2 : null },
      }));
    const decisions = [...(this.historyResult?.items ?? []), ...session].sort((a, b) =>
      (b.resolved_at ?? "").localeCompare(a.resolved_at ?? ""));
    const available = Math.min(CHARTER_DECIDED_HISTORY_LIMIT, Math.max(0, limit - live.length));
    const people = decisions.filter(item => item.decision_history?.decided_by === "human");
    const others = decisions.filter(item => item.decision_history?.decided_by !== "human");
    // Half of the existing twenty places is reserved for each group; unused places go to the newest remaining rows.
    const share = Math.floor(available / 2);
    const selected = [...people.slice(0, share), ...others.slice(0, share)];
    const selectedIds = new Set(selected.map(item => item.item_id));
    selected.push(...decisions.filter(item => !selectedIds.has(item.item_id)).slice(0, available - selected.length));
    selected.sort((a, b) => (b.resolved_at ?? "").localeCompare(a.resolved_at ?? ""));
    return { items: [...live, ...selected], decision_history: { state: this.historyState,
      checked_at: this.historyResult?.checked_at ?? this.historyCheckedAt, started_at: this.historyStartedAt, verified: this.historyState === "verified",
      omitted: Math.max(0, (this.historyResult?.seen.size ?? 0) + session.length - selected.length) } };
  }

  /** Resolve the selected item; a synchronous observer lets the router bind refusal disclosure to its stored category. */
  async resolveInboxItem(
    itemId: string,
    action: HubInboxAction,
    receiver?: HubExportDeliveryReceiver,
    observeApprovalCategory?: (category: HubApprovalPendingItem["operation_category"] | undefined) => void,
  ): Promise<HubInboxItem> {
    // A projected Charter hold is owned by the approval queue, not by the
    // inbox store, so its resolution must reach the blocked caller. Marking
    // the card without delegating would clear it from the operator's rail
    // while the agent's tool call stayed parked until its own timeout.
    //
    // The namespace is reserved whether or not a bridge is installed. With no
    // bridge the id resolves to nothing, so it must be a not-found here: left
    // to fall through, it would reach `HubInboxStore`, where a source-supplied
    // item wearing this id would answer approve/deny from the store's own
    // overlay and report `resolved: true` with no queue decision behind it.
    // `HubInboxStore` refuses to admit such an id at all; this is the second
    // half of the same reservation.
    if (isCharterApprovalItemId(itemId)) {
      const charterApprovalId = charterApprovalIdFromItemId(itemId);
      if (!charterApprovalId || !this.charterApprovals) {
        // Without a configured hold channel this is an ordinary missing resource, preserving the router's generic scrub.
        throw new HubNotFoundError(`inbox item ${itemId}`);
      }
      if (action === "dismiss") {
        throw new HubConflictError(
          "tier 1 approval items cannot be dismissed; use approve or deny",
        );
      }
      // By key, never by scanning the queue: the id IS the queue's key, and a
      // scan would make one operator click cost O(live holds).
      const record = this.charterApprovals.get(charterApprovalId);
      const missed = () => {
        // Shutdown is not a decision from a human surface; retries receive the restart-aware not-found explanation.
        const closed = this.charterApprovals?.closed?.(charterApprovalId);
        return new HubApprovalRefusalError(closed?.decided_by === "timeout"
          ? { public_code: "approval_expired", expired_after_seconds: closed.expired_after_seconds }
          : closed && closed.decided_by !== "shutdown" ? { public_code: "approval_already_decided", decided_at: closed.decided_at, decided_by: closed.decided_by }
          : { public_code: "approval_not_found" });
      };
      if (!record) throw missed();
      let recording: Pick<HubApprovalPendingItem, "decision_recording" | "decision_attempt_id"> = {};
      // runOwnedDecision updates the stored card itself; this callback only fills the answer built below.
      if (!await this.charterApprovals.resolve(charterApprovalId, action, (value, attempt) => { recording = { decision_recording: value, decision_attempt_id: attempt }; })) {
        // Lost a race with another surface or with the queue's own timeout.
        throw missed();
      }
      const resolvedAt = this.nowIso();
      const decided: HubApprovalPendingItem = {
        ...projectCharterApproval(record, this.deps.identityId),
        resolved: true,
        resolved_at: resolvedAt,
        // Rule 7: `decision` carries the operator's action that THIS hub
        // delivered and the queue accepted (resolve() returned true above);
        // it is the console's Allowed / Denied label, not a claim about what
        // the held call then did. The gate's decision audit row is the record.
        decision: action,
        ...recording,
        decision_history: { source: "session", decided_by: "human", tier: record.tier },
      };
      // Remembered only after resolve() returned true: a lost race or a
      // timed-out hold never enters the decided view as an operator decision.
      this.rememberCharterDecision(decided);
      return decided;
    }

    // Aggregate first so source-pulled items (egress, privacy, budget,
    // recovery, agent_error) are present in the store before we resolve.
    // Tier 1 hub-enqueued items already live in the store regardless.
    aggregateInbox(this.deps.inboxSources, this.inboxStore, this.nowIso());
    // The router trusts only the stored approval category; observation and selection must be synchronous so a refresh cannot change its subject.
    if (observeApprovalCategory) {
      const selected = this.inboxStore.get(itemId);
      observeApprovalCategory(selected?.kind === "approval_pending" ? selected.operation_category : undefined);
    }
    const selected = this.inboxStore.get(itemId);
    // Refusal can cancel a waiting grant immediately; a repeat grant cannot enqueue a second unsettled row.
    if (action === "deny" && this.decisionAudit.refuse(itemId)) this.inboxStore.interruptWaiting(itemId);
    if (action === "approve" && selected?.kind === "approval_pending" && !selected.resolved && !isProtectiveDecision(selected.operation_category)) this.decisionAudit.assertGrantAvailable(itemId);
    return this.inboxStore.resolve(itemId, action, this.nowIso(), receiver);
  }

  /** Admit a hub hold, retaining durable consent for grants and immediate protection for lockdown and refusal. */
  private enqueueAuditedTier1(...[item, handler]: Parameters<HubInboxStore["enqueueTier1"]>): void {
    // The store owns unique item ids; must match approval_audit_id preservation in inbox-store.ts.
    item.approval_audit_id = item.item_id;
    this.inboxStore.enqueueTier1(item, async (selected, decision, receiver, startEffect) => {
      const operation = selected.display_template_id.endsWith(".task.ready_for_review") ? "task_review" : selected.operation_category;
      const isExport = decision === "approve" && selected.operation_category === "exit_bundle_export";
      const close = (recording: HubApprovalPendingItem["decision_recording"], attempt: string) => {
        selected.decision = decision;
        selected.decision_recording = recording;
        selected.decision_attempt_id = attempt;
        selected.decision_history = { source: "session", decided_by: "human", tier: selected.tier === "tier1" ? 1 : 2 };
      };
      let closeFailedExport = () => {};
      // Must match recordOwnedApproval in principal-policy/dashboard.ts: grants require a critical row before their effect.
      const result = await this.runOwnedDecision(selected.item_id, decision === "deny" ? "deny" : selected.operation_category,
        async attempt => { await this.deps.activitySources.auditLog.appendCritical({
          layer: "l2", operation: `gate_${decision}:${operation}`, identity_id: "system",
          result: decision === "approve" ? "success" : "failure",
          details: { tier: selected.tier === "tier1" ? 1 : 2, decided_by: "human", approval_audit_id: selected.approval_audit_id,
            // Must match observationFromEntry in sentinel/sentinels/suspicious-tool-call-detector.ts: this is not a tool call.
            decision_source: "hub", decision_attempt_id: attempt },
        }); }, async check => {
          // A disconnected export receiver means the export itself never started, so the card stays open.
          if (isExport && !receiver?.isLive()) throw new HubConflictError("Export delivery unavailable.");
          // Must match startEffect in inbox-store.ts: only execution makes an export failure terminal.
          startEffect?.();
          try { return await handler(selected, decision, receiver, check); }
          catch (error) { closeFailedExport(); throw error; }
        }, (value, attempt) => { if (isExport) closeFailedExport = () => close(value, attempt); });
      // Only a closed card carries a decision: a completed handler, or a started export, whose failure is terminal in
      // inbox-store.ts and whose card must still match its own audit row. The row records intent, not outcome.
      close(result.recording, result.attempt);
      return result.value;
    });
  }

  /** Activity after an effect is observational and cannot change the response or skip subsequent steps. */
  private appendActivity(...args: Parameters<HubServiceDeps["activitySources"]["auditLog"]["append"]>): void {
    // Consume rejection immediately so an unavailable logger cannot replace the original refusal.
    void Promise.resolve().then(() => this.deps.activitySources.auditLog.append(...args)).catch(() => {});
  }

  // ── Tasks ──────────────────────────────────────────────────────────

  setTaskService(taskService: TaskService): void {
    this.taskService = taskService;
  }

  async createTask(input: CreateTaskInput): Promise<Task> {
    return this.withTaskErrors(() => this.requireTaskService().create(input));
  }

  async listTasks(filter?: ListTasksFilter): Promise<Task[]> {
    return this.withTaskErrors(() => this.requireTaskService().list(filter));
  }

  async getTask(taskId: string): Promise<Task> {
    return this.withTaskErrors(() => this.requireTaskService().get(taskId));
  }

  async updateTaskStatus(
    taskId: string,
    input: UpdateTaskStatusInput,
  ): Promise<Task> {
    return this.withTaskErrors(() =>
      this.requireTaskService().updateStatus(taskId, input),
    );
  }

  async assignTask(taskId: string, input: AssignTaskInput): Promise<Task> {
    return this.withTaskErrors(() =>
      this.requireTaskService().assign(taskId, input),
    );
  }

  async cancelTask(taskId: string, input: CancelTaskInput): Promise<Task> {
    return this.withTaskErrors(() =>
      this.requireTaskService().cancel(taskId, input),
    );
  }

  enqueueTaskReviewApproval(task: Task, actor: string): string {
    const itemId = `task.review.${task.id}.${randomUUID()}`;
    const item: HubApprovalPendingItem = {
      version: "1.1",
      item_id: itemId,
      kind: "approval_pending",
      created_at: this.nowIso(),
      identity_id: this.deps.identityId,
      ...(task.assignee ? { agent_id: task.assignee } : {}),
      display_template_id: `${HUB_INBOX_TEMPLATE_NAMESPACES.approval_pending}.task.ready_for_review`,
      display_template_args: [
        { kind: "operation", value: "task_review" },
        { kind: "identity_id", value: this.deps.identityId },
        { kind: "tier", value: "tier2" },
        ...(task.assignee
          ? [{ kind: "agent_id" as const, value: task.assignee }]
          : []),
      ],
      resolved: false,
      tier: "tier2",
      operation_category: "other",
    };

    this.enqueueAuditedTier1(item, async (_item, decision, _receiver, check) => {
      const taskService = this.requireTaskService();
      const matchingTask = (await taskService.list()).find(
        (candidate) => candidate.approval_request_id === item.item_id,
      );
      if (!matchingTask) {
        throw new HubNotFoundError(`task for inbox item ${item.item_id}`);
      }

      // Last point at which a newer lockdown or refusal can stop the review; a started transition completes.
      check?.();
      // A denied review means the task needs revision, so return it to work.
      const nextStatus = decision === "approve" ? "completed" : "in_progress";
      // Must match updateStatus in operational/task-coordination/task-service.ts: refusal cannot wait on its lifecycle row.
      await taskService.updateStatus(matchingTask.id, {
        status: nextStatus,
        actor: this.deps.identityId,
      }, decision === "deny" ? "deny" : undefined);

      // The decision row already follows the closed ordering table; this trailing activity cannot undo task status.
      void Promise.resolve().then(async () => {
        await this.deps.activitySources.auditLog.appendCritical({
        layer: "l2",
        operation: "task.review_approval_resolved",
        identity_id: this.deps.identityId,
        result: "success",
        details: {
          task_id: matchingTask.id,
          actor: this.deps.identityId,
          review_actor: actor,
          decision,
          new_status: nextStatus,
          approval_request_id: item.item_id,
        },
        });
      }).catch(() => {});
    });
    return itemId;
  }

  private requireTaskService(): TaskService {
    if (!this.taskService) {
      throw new HubCapabilityError("task_service_not_configured");
    }
    return this.taskService;
  }

  private async withTaskErrors<T>(fn: () => Promise<T>): Promise<T> {
    try {
      return await fn();
    } catch (err) {
      if (err instanceof TaskNotFoundError) {
        throw new HubNotFoundError(err.message);
      }
      if (err instanceof TaskStateTransitionError) {
        throw new HubConflictError(err.message);
      }
      if (err instanceof TaskValidationError) {
        throw new HubValidationError(err.message);
      }
      throw err;
    }
  }

  // ── Concierge ─────────────────────────────────────────────────────

  setConciergeService(concierge: ConciergeService): void {
    this.concierge = concierge;
  }

  async askConcierge(input: ConciergeAskRequest): Promise<ConciergeAskResponse> {
    if (!this.concierge) {
      throw new HubCapabilityError("concierge_service_not_configured");
    }
    return this.concierge.ask(input);
  }

  async getConciergeStatus(): Promise<ConciergeStatus> {
    if (!this.concierge) {
      throw new HubCapabilityError("concierge_service_not_configured");
    }
    return this.concierge.status();
  }

  // ── Agents ──────────────────────────────────────────────────────────

  listAgents(filter?: LocalAgentRegistryFilter): LocalAgentRecord[] {
    this.refreshPersistedLocalAgents();
    const safeFilter: LocalAgentRegistryFilter = {
      ...(filter ?? {}),
      identity_id: this.deps.identityId,
    };
    return this.deps.agentRegistry.list(safeFilter);
  }

  /** Project stored control permissions through the composed executor for console reads. */
  async projectAgentCapabilities(record: LocalAgentRecord): Promise<LocalAgentRecord> {
    const capabilities = { ...record.capabilities };
    // Must match renderAgentControlButtons in dashboard/v1_1/client.ts: permission AND executor support, never stored intent alone.
    // Continuing paths: stored false stays false; only explicit support returns true; missing or failed probes disable the control.
    for (const action of HUB_AGENT_CONTROL_ACTIONS) {
      // lockdown_lift has no stored flag of its own: the console derives it from can_lockdown AND
      // status === "locked_down" (renderAgentControlButtons in client.ts), and the controller re-checks
      // the status at enqueue and at approval. Folding the lift probe into can_lockdown here would make
      // the stop flag depend on the iteration order of HUB_AGENT_CONTROL_ACTIONS, so the lift is skipped.
      if (action === "lockdown_lift") continue;
      const key = `can_${action}` as keyof Pick<LocalAgentRecord["capabilities"], "can_pause" | "can_resume" | "can_restart" | "can_unwrap" | "can_lockdown">;
      let supported = false;
      try { supported = await this.deps.agentController.supports?.(action, record.agent_id) === true; }
      catch { /* A failed support probe is not evidence that a control can run. */ }
      // Must match assertCapability in hub-service.ts: only a boolean true grants stored permission.
      capabilities[key] = record.capabilities[key] === true && supported;
    }
    return { ...record, capabilities };
  }

  getAgent(agentId: string): LocalAgentRecord {
    const record = this.deps.agentRegistry.get(agentId);
    if (!record) throw new HubNotFoundError(`agent ${agentId}`);
    if (record.identity_id !== this.deps.identityId) {
      // Records bound to other identities are out of scope; v1.2 multi-
      // identity work will revisit; v1.1 single-operator denies.
      throw new HubLocalOnlyError(
        "agent belongs to a different operator identity",
      );
    }
    return record;
  }

  getAgentStatusSnapshot(agentId: string): HubAgentStatusSnapshot {
    const record = this.getAgent(agentId);
    const openIds = this.listInbox()
      .filter((i) => !i.resolved && i.agent_id === record.agent_id)
      .map((i) => i.item_id);
    return snapshotForRecord(record, openIds);
  }

  // ── Agent control ──────────────────────────────────────────────────

  async controlAgent(
    agentId: string,
    action: HubAgentControlAction,
  ): Promise<HubAgentControlResult | HubTier1ApprovalEnqueuedResult> {
    if (!(HUB_AGENT_CONTROL_ACTIONS as readonly string[]).includes(action)) {
      throw new HubValidationError(`unknown control action: ${action}`);
    }
    const record = this.getAgent(agentId);
    await this.assertCapability(record, action);

    if (isTier1ControlAction(action)) {
      return this.enqueueTier1ControlAction(record, action);
    }

    const prior = record.status;
    let next: LocalAgentRecord;
    switch (action) {
      case "pause": {
        const status = await this.deps.agentController.pause(agentId);
        next = this.deps.agentRegistry.updateStatus(agentId, status);
        break;
      }
      case "resume": {
        const status = await this.deps.agentController.resume(agentId);
        next = this.deps.agentRegistry.updateStatus(agentId, status);
        break;
      }
      case "restart": {
        const status = await this.deps.agentController.restart(agentId);
        next = this.deps.agentRegistry.updateStatus(agentId, status);
        break;
      }
      default:
        throw new HubValidationError(`unhandled control action: ${action}`);
    }
    return {
      agent_id: agentId,
      prior_status: prior,
      new_status: next.status,
      applied_at: this.nowIso(),
    };
  }

  /**
   * Capability gate. Returns silently when the action is supported by the
   * harness; throws HubCapabilityError when not.
   */
  private async assertCapability(
    record: LocalAgentRecord,
    action: HubAgentControlAction,
  ): Promise<void> {
    const c = record.capabilities;
    const supports: Record<HubAgentControlAction, boolean> = {
      pause: c.can_pause,
      resume: c.can_resume,
      restart: c.can_restart,
      unwrap: c.can_unwrap,
      lockdown: c.can_lockdown,
      lockdown_lift: c.can_lockdown,
    };
    // Must match projectAgentCapabilities in hub-service.ts: malformed stored flags never grant permission.
    if (supports[action] !== true) throw new HubCapabilityError(action);
    // Must match projectAgentCapabilities above: only an explicit true from the probe is executor support, so a
    // missing probe, a non-boolean answer or a failed probe refuses before any Tier 1 work is queued.
    let executorSupports = false;
    try { executorSupports = (await this.deps.agentController.supports?.(action, record.agent_id)) === true; }
    catch { /* A failed support probe is not evidence that a control can run. */ }
    // A lift may only leave locked_down; stored permission alone cannot authorize another state's transition.
    if (!executorSupports || (action === "lockdown_lift" && record.status !== "locked_down")) {
      const reasonByAction: Record<HubAgentControlAction, string> = {
        pause: "agent_control_pause_unsupported_no_process_handle",
        resume: "agent_control_resume_unsupported_no_process_handle",
        restart: "agent_control_restart_unsupported_no_process_handle",
        unwrap: "agent_control_unwrap_unsupported_operator_decision_pending",
        lockdown: "agent_control_lockdown_unsupported_no_confinement",
        // Suffix must match APPROVED_LIFT_REFUSALS in server/src/hub/api-router.ts.
        lockdown_lift: "agent_control_lockdown_lift_unsupported_not_locked_down",
      };
      throw new HubCapabilityError(reasonByAction[action]);
    }
  }

  /**
   * Build a Tier 1 inbox item for an unwrap/lockdown/policy_change action
   * and bind the controller call to its resolution.
   */
  private enqueueTier1ControlAction(
    record: LocalAgentRecord,
    action: HubTier1AgentControlAction,
  ): HubTier1ApprovalEnqueuedResult {
    const operationCategory: HubApprovalPendingItem["operation_category"] =
      action;
    const itemId = `tier1.${action}.${record.agent_id}.${randomUUID()}`;
    const item: HubApprovalPendingItem = {
      version: "1.1",
      item_id: itemId,
      kind: "approval_pending",
      created_at: this.nowIso(),
      agent_id: record.agent_id,
      identity_id: record.identity_id,
      display_template_id: `${HUB_INBOX_TEMPLATE_NAMESPACES.approval_pending}.tier1.${action}`,
      display_template_args: [
        { kind: "agent_id", value: record.agent_id },
        { kind: "identity_id", value: record.identity_id },
        { kind: "tier", value: "tier1" },
      ],
      resolved: false,
      tier: "tier1",
      operation_category: operationCategory,
    };

    this.enqueueAuditedTier1(item, async (approvedItem, decision, _receiver, check) => {
      if (decision === "deny") return;
      switch (action) {
        case "unwrap": {
          const status = await this.deps.agentController.unwrap(
            approvedItem.agent_id ?? record.agent_id,
          );
          this.deps.agentRegistry.updateStatus(
            record.agent_id,
            status,
            "operator_lockdown",
          );
          this.appendActivity(
            "l2",
            "agent_unwrap_engaged",
            this.deps.identityId,
            {
              agent_id: record.agent_id,
              identity_id: record.identity_id,
              operator_audit_id: itemId,
            },
          );
          return;
        }
        case "lockdown_lift": {
          let result: Awaited<ReturnType<typeof this.deps.agentController.liftLockdown>>;
          try {
            // Revalidate after the approval wait so a stale card cannot restore an agent in another state.
            await this.assertCapability(this.getAgent(record.agent_id), action);
            // The current status re-check and claim are one serialized decision: an in-flight lift counts as
            // not locked down, including while an asynchronous capability probe was waiting to return.
            if (this.lockdownLiftsInFlight.has(record.agent_id) || this.getAgent(record.agent_id).status !== "locked_down") {
              // Suffix must match APPROVED_LIFT_REFUSALS in server/src/hub/api-router.ts.
              throw new HubCapabilityError("agent_control_lockdown_lift_unsupported_not_locked_down");
            }
            this.lockdownLiftsInFlight.add(record.agent_id);
            try {
              // The lift acts on the record this handler just re-authorized, never on an id read off the
              // approved card: the registry write and the audit rows below name record.agent_id, and a
              // card naming another agent must not restore that agent's egress under this one's approval.
              check?.();
              result = await this.deps.agentController.liftLockdown(record.agent_id);
            } finally {
              this.lockdownLiftsInFlight.delete(record.agent_id);
            }
          } catch (err) {
            if (err instanceof HubCapabilityError) {
              this.appendActivity(
                "l2",
                "agent_lockdown_lift_refused",
                this.deps.identityId,
                {
                  agent_id: record.agent_id,
                  identity_id: record.identity_id,
                  operator_audit_id: itemId,
                  reason_code: err.reasonCode,
                },
              );
            }
            throw err;
          }
          const restored = result.outcome === "restored" && result.reload_confirmed === true;
          // On-disk rules are not live enforcement evidence; an unconfirmed lift stays locked_down for retry.
          if (restored) this.deps.agentRegistry.updateStatus(record.agent_id, "active");
          // Allowlist response metadata so actuator paths can never cross the API boundary.
          const payload = {
            outcome: restored ? "restored" as const : "partial" as const,
            restored_rule_ids: result.restored_rule_ids,
            removed_rule_ids: result.removed_rule_ids,
            reload_confirmed: result.reload_confirmed === true,
            ...(result.reason_code ? { reason_code: result.reason_code } : {}),
          };
          this.appendActivity(
            "l2",
            restored ? "agent_lockdown_lifted" : "agent_lockdown_lift_partial",
            this.deps.identityId,
            {
              agent_id: record.agent_id,
              identity_id: record.identity_id,
              operator_audit_id: itemId,
              ...payload,
            },
          );
          return { resolution_payload: payload };
        }
        case "lockdown": {
          let result: Awaited<ReturnType<typeof this.deps.agentController.lockdown>>;
          try {
            result = await this.deps.agentController.lockdown(
              approvedItem.agent_id ?? record.agent_id,
            );
          } catch (err) {
            if (err instanceof HubCapabilityError) {
              this.appendActivity(
                "l2",
                "agent_lockdown_refused",
                this.deps.identityId,
                {
                  agent_id: record.agent_id,
                  identity_id: record.identity_id,
                  operator_audit_id: itemId,
                  reason_code: err.reasonCode,
                },
              );
            }
            throw err;
          }
          const status = lockdownStatusFromResult(result);
          if (status !== null) {
            this.deps.agentRegistry.updateStatus(
              record.agent_id,
              status,
              "operator_lockdown",
            );
          }
          const payload = lockdownPayloadFromResult(result);
          this.appendActivity(
            "l2",
            payload.outcome === "partial"
              ? "agent_lockdown_partial"
              : "agent_lockdown_engaged",
            this.deps.identityId,
            {
              agent_id: record.agent_id,
              identity_id: record.identity_id,
              operator_audit_id: itemId,
              ...payload,
            },
          );
          return { resolution_payload: payload };
        }
      }
    });

    return {
      agent_id: record.agent_id,
      inbox_item_id: itemId,
      status: "approval_pending",
      operation_category: operationCategory,
    };
  }

  /**
   * Bind a different policy on an agent. Tier 1: enqueues an approval
   * pending inbox item rather than executing synchronously.
   */
  bindAgentPolicy(
    agentId: string,
    policyId: string,
  ): HubTier1ApprovalEnqueuedResult {
    if (!policyId || typeof policyId !== "string") {
      throw new HubValidationError("policy_id required");
    }
    const record = this.getAgent(agentId);
    const itemId = `tier1.policy_change.${record.agent_id}.${randomUUID()}`;
    const item: HubApprovalPendingItem = {
      version: "1.1",
      item_id: itemId,
      kind: "approval_pending",
      created_at: this.nowIso(),
      agent_id: record.agent_id,
      identity_id: record.identity_id,
      display_template_id: `${HUB_INBOX_TEMPLATE_NAMESPACES.approval_pending}.tier1.policy_change`,
      display_template_args: [
        { kind: "agent_id", value: record.agent_id },
        { kind: "policy_id", value: policyId },
        { kind: "tier", value: "tier1" },
      ],
      resolved: false,
      tier: "tier1",
      operation_category: "policy_change",
    };

    this.enqueueAuditedTier1(item, async (_approvedItem, decision) => {
      if (decision === "deny") return;
      await this.deps.agentController.bindPolicy(record.agent_id, policyId);
      this.deps.agentRegistry.updatePolicyBinding(record.agent_id, policyId);
      this.appendActivity(
        "l2",
        "agent_policy_change_engaged",
        this.deps.identityId,
        {
          agent_id: record.agent_id,
          identity_id: record.identity_id,
          operator_audit_id: itemId,
          policy_id: policyId,
        },
      );
    });

    return {
      agent_id: record.agent_id,
      inbox_item_id: itemId,
      status: "approval_pending",
      operation_category: "policy_change",
    };
  }

  /**
   * Bind a different channel template. Tier 1: enqueues a policy_change
   * approval item and only applies the binding after operator approval.
   */
  bindAgentChannelTemplate(
    agentId: string,
    rawTemplateId: unknown,
  ): HubTemplateBindingApprovalEnqueuedResult {
    const templateId = checkChannelTemplateId(rawTemplateId);
    const record = this.getAgent(agentId);
    const currentTemplate =
      typeof record.channel_template_id === "string" &&
      (CHANNEL_TEMPLATE_IDS as readonly string[]).includes(record.channel_template_id)
        ? (record.channel_template_id as ChannelTemplateId)
        : undefined;
    const compiled = applyChannelTemplate(templateId, {
      agent_id: record.agent_id,
      counterparty: this.deps.identityId,
      fortress_id: this.deps.fortressId,
      policy_version: Date.now(),
    });
    const compiledPolicyId = `${record.agent_id}:${templateId}:v${compiled.policy_version}`;
    const itemId = `tier1.policy_change.template.${record.agent_id}.${randomUUID()}`;
    const item: HubApprovalPendingItem = {
      version: "1.1",
      item_id: itemId,
      kind: "approval_pending",
      created_at: this.nowIso(),
      agent_id: record.agent_id,
      identity_id: record.identity_id,
      display_template_id: `${HUB_INBOX_TEMPLATE_NAMESPACES.approval_pending}.tier1.policy_change_template`,
      display_template_args: [
        { kind: "agent_id", value: record.agent_id },
        { kind: "policy_id", value: templateId },
        { kind: "tier", value: "tier1" },
      ],
      resolved: false,
      tier: "tier1",
      operation_category: "policy_change",
    };

    this.enqueueAuditedTier1(item, async (_approvedItem, decision) => {
      if (decision === "deny") {
        this.appendActivity(
          "l2",
          "agent_policy_change_denied",
          this.deps.identityId,
          {
            agent_id: record.agent_id,
            identity_id: record.identity_id,
            operator_audit_id: itemId,
            current_template: currentTemplate ?? null,
            proposed_template: templateId,
          },
        );
        return;
      }
      await this.deps.agentController.bindChannelTemplate(record.agent_id, templateId);
      this.deps.agentRegistry.updateChannelTemplateBinding(record.agent_id, templateId);
      this.deps.agentRegistry.updatePolicyBinding(record.agent_id, compiledPolicyId);
      this.deps.writePersistedLocalAgents?.(this.deps.agentRegistry.list());
      this.appendActivity(
        "l2",
        "agent_policy_change_engaged",
        this.deps.identityId,
        {
          agent_id: record.agent_id,
          identity_id: record.identity_id,
          operator_audit_id: itemId,
          current_template: currentTemplate ?? null,
          proposed_template: templateId,
          policy_id: compiledPolicyId,
        },
      );
    });

    return {
      agent_id: record.agent_id,
      inbox_item_id: itemId,
      status: "approval_pending",
      operation_category: "policy_change",
      ...(currentTemplate ? { current_template_id: currentTemplate } : {}),
      proposed_template_id: templateId,
      compiled_policy_id: compiledPolicyId,
    };
  }

  // ── Fortress-scope Tier 1 actions ──────────────────────────────────

  /**
   * Enqueue a fortress-scope Tier 1 lockdown. One inbox item is created;
   * on operator approval the handler iterates `agentController.lockdown`
   * over every wrapped agent for the bound identity, captures partial
   * failures as per-agent `agent_error` inbox items, and emits a single
   * `lifecycle` activity entry. Stacked fortress lockdowns are rejected
   * with `HubConflictError` until the prior pending item resolves.
   */
  enqueueFortressLockdown(): HubTier1FortressApprovalEnqueuedResult {
    this.assertNoPendingFortressTier1("lockdown");

    const itemId = `tier1.fortress.lockdown.${randomUUID()}`;
    const item: HubApprovalPendingItem = {
      version: "1.1",
      item_id: itemId,
      kind: "approval_pending",
      created_at: this.nowIso(),
      identity_id: this.deps.identityId,
      display_template_id: `${HUB_INBOX_TEMPLATE_NAMESPACES.approval_pending}.tier1.fortress_lockdown`,
      display_template_args: [
        { kind: "identity_id", value: this.deps.identityId },
        { kind: "tier", value: "tier1" },
      ],
      resolved: false,
      tier: "tier1",
      operation_category: "lockdown",
    };

    this.enqueueAuditedTier1(item, async (_approvedItem, decision) => {
      if (decision === "deny") return;
      const records = this.deps.agentRegistry.list({
        identity_id: this.deps.identityId,
      });
      const failed: Array<{ agent_id: string; error: string }> = [];
      for (const record of records) {
        try {
          const result = await this.deps.agentController.lockdown(
            record.agent_id,
          );
          const status = lockdownStatusFromResult(result);
          if (status !== null) {
            this.deps.agentRegistry.updateStatus(
              record.agent_id,
              status,
              "operator_lockdown",
            );
          } else {
            failed.push({
              agent_id: record.agent_id,
              error: "lockdown returned no applied status",
            });
          }
        } catch (err) {
          const msg = err instanceof Error ? err.message : String(err);
          failed.push({ agent_id: record.agent_id, error: msg });
        }
      }
      const attempted = records.length;
      const locked = attempted - failed.length;
      const outcome =
        attempted === 0
          ? "no_agents"
          : locked === 0
            ? "failed"
            : locked < attempted
              ? "partial"
              : "engaged";
      const operation =
        outcome === "engaged"
          ? "fortress_lockdown_engaged"
          : outcome === "partial"
            ? "fortress_lockdown_partial"
            : outcome === "failed"
              ? "fortress_lockdown_failed"
              : "fortress_lockdown_no_agents";
      // One fortress-level activity entry, regardless of partial-failure
      // count. Per-agent failures surface as individual agent_error items
      // below.
      this.appendActivity(
        "l2",
        operation,
        this.deps.identityId,
        {
          fortress_id: this.deps.fortressId,
          locked_count: locked,
          failed_count: failed.length,
          ...(outcome === "no_agents" ? { agent_count: 0 } : {}),
        },
      );
      if (locked > 0 && this.deps.storagePath) {
        await writeLockdownStatus(this.deps.storagePath, {
          active: true,
          activated_at: this.nowIso(),
          reason: "operator_lockdown",
        });
      }
      // One agent_error inbox item per per-agent failure; the operator
      // sees both the fortress success AND the failed agents.
      for (const f of failed) {
        const errId = `fortress.lockdown.error.${f.agent_id}.${randomUUID()}`;
        this.inboxStore.upsertFromSource({
          version: "1.1",
          item_id: errId,
          kind: "agent_error",
          created_at: this.nowIso(),
          identity_id: this.deps.identityId,
          agent_id: f.agent_id,
          display_template_id: `${HUB_INBOX_TEMPLATE_NAMESPACES.agent_error}.E_FORTRESS_LOCKDOWN_FAILED`,
          display_template_args: [
            { kind: "agent_id", value: f.agent_id },
          ],
          resolved: false,
          error_class: "E_FORTRESS_LOCKDOWN_FAILED",
          agent_still_active: true,
        });
      }
      return {
        resolution_payload: {
          outcome,
          locked_count: locked,
          failed_count: failed.length,
        },
      };
    });

    return {
      inbox_item_id: itemId,
      status: "approval_pending",
      operation_category: "lockdown",
      fortress_scope: true,
    };
  }

  /**
   * Enqueue a fortress-scope Tier 1 exit-bundle export. One inbox item is
   * created; on operator approval the handler invokes
   * `fortressExportBundle()` once at fortress scope, attaches
   * `bundle_dir` + `manifest_hash` + `artifact_count` to the inbox item's
   * `resolution_payload`, and durably records export metadata.
   * Stacked exports are rejected with `HubConflictError`.
   */
  enqueueFortressExportBundle(): HubTier1FortressApprovalEnqueuedResult {
    if (!this.deps.fortressExportBundle) {
      throw new HubCapabilityError("fortress_exit_bundle_export");
    }
    this.assertNoPendingFortressTier1("exit_bundle_export");

    const itemId = `tier1.fortress.exit_bundle_export.${randomUUID()}`;
    const item: HubApprovalPendingItem = {
      version: "1.1",
      item_id: itemId,
      kind: "approval_pending",
      created_at: this.nowIso(),
      identity_id: this.deps.identityId,
      display_template_id: `${HUB_INBOX_TEMPLATE_NAMESPACES.approval_pending}.tier1.fortress_exit_bundle_export`,
      display_template_args: [
        { kind: "identity_id", value: this.deps.identityId },
        { kind: "tier", value: "tier1" },
      ],
      resolved: false,
      tier: "tier1",
      operation_category: "exit_bundle_export",
    };

    const fortressExportBundle = this.deps.fortressExportBundle;
    this.enqueueAuditedTier1(item, async (_approvedItem, decision, receiver) => {
      if (decision === "deny") return;
      const result = projectHubExportResult(await fortressExportBundle(itemId, receiver));
      // Only these metadata fields may enter durable audit; keys and delivery context must never enter an audit argument.
      await this.deps.activitySources.auditLog.appendCritical({
        layer: "l2",
        operation: "exit_bundle_exported",
        identity_id: this.deps.identityId,
        result: "success",
        details: {
          fortress_id: this.deps.fortressId,
          bundle_dir: result.bundle_dir,
          manifest_hash: result.manifest_hash,
          artifact_count: result.artifact_count,
          state_entry_count: result.state_entry_count,
        },
      });
      // Inbox items are retained and re-fetched, so this explicit projection contains no key or delivery capability.
      return { resolution_payload: projectHubExportResult(result) };
    });

    return {
      inbox_item_id: itemId,
      status: "approval_pending",
      operation_category: "exit_bundle_export",
      fortress_scope: true,
    };
  }

  /**
   * Reject stacked fortress-scope Tier 1 items. The check scans the inbox
   * store for an unresolved `approval_pending` item with the same
   * `operation_category` and no `agent_id` (the fortress-scope marker).
   */
  private assertNoPendingFortressTier1(
    operationCategory: HubApprovalPendingItem["operation_category"],
  ): void {
    for (const item of this.inboxStore.list()) {
      if (item.kind !== "approval_pending") continue;
      if (item.resolved) continue;
      if (item.agent_id !== undefined) continue;
      if (item.operation_category !== operationCategory) continue;
      throw new HubConflictError(
        `fortress-scope ${operationCategory} already pending; resolve the existing inbox item first`,
      );
    }
  }

  // ── Activity feed ───────────────────────────────────────────────────

  async listActivity(filter: {
    since?: string;
    limit?: number;
    agent_id?: string;
    category?: HubActivityFeedEntry["category"];
  }): Promise<HubActivityFeedEntry[]> {
    return aggregateActivity(
      {
        ...this.deps.activitySources,
        listLocalAgents: () => this.listAgents(),
      },
      filter,
    );
  }

  // ── Policy + budget summaries ──────────────────────────────────────

  listPolicySummaries(): HubPolicySummary[] {
    return this.deps.policyBudgetSources.listPolicySummaries();
  }

  listBudgetSummaries(): HubBudgetSummary[] {
    return this.deps.policyBudgetSources.listBudgetSummaries();
  }

  // ── Local-only enforcement helpers ─────────────────────────────────

  /**
   * Validate that a caller-supplied filter does not request cross-fortress
   * scope; v1.1 hub is single-fortress; the filter rejects fortress-bridging
   * fields outright; v1.3 federation will introduce an alternate surface.
   */
  static assertLocalOnlyFilter(filter: Record<string, unknown> | null): void {
    if (!filter) return;
    for (const key of Object.keys(filter)) {
      if (
        key === "fortress_id" ||
        key === "peer_id" ||
        key === "remote_fortress_id"
      ) {
        throw new HubLocalOnlyError(
          `filter field '${key}' is not supported at v1.1 (cross-fortress reach)`,
        );
      }
    }
  }

  /**
   * Test/inspection helper. Not part of the public service surface.
   */
  inboxStoreSize(): number {
    return this.inboxStore.size();
  }

  // ── Operator chat (WP-V1.2-4) ──────────────────────────────────────

  private requireOperatorChat(): NonNullable<HubServiceDeps["operatorChat"]> {
    if (!this.deps.operatorChat) {
      throw new HubCapabilityError("operator_chat_not_wired");
    }
    return this.deps.operatorChat;
  }

  /**
   * Operator submit on the concierge chat surface. Pass-through to the
   * operator-chat-service which owns substrate-selector routing, PII
   * filtering, persistence, and audit emission.
   */
  async sendConcierge(query: string): Promise<ConciergeResponse> {
    const chat = this.requireOperatorChat();
    return chat.sendConcierge(query);
  }

  /**
   * Read the persisted concierge thread.
   */
  async getConciergeHistory(): Promise<OperatorChatMessage[]> {
    const chat = this.requireOperatorChat();
    return chat.getConciergeHistory();
  }

  // ── Concierge memory threads (WP-V1.3-9 Tau-1) ─────────────────────

  /**
   * Whether the operator-chat service has the WP-V1.3-9 memory store
   * wired. Routes use this to 503 cleanly when the foundation memory
   * surface is unavailable on a given fortress.
   */
  hasConciergeMemory(): boolean {
    return Boolean(this.deps.operatorChat?.hasConciergeMemory());
  }

  async listConciergeMemoryThreads(
    opts?: ListThreadsOptions,
  ): Promise<ConciergeThreadSummary[]> {
    const chat = this.requireOperatorChat();
    if (!chat.hasConciergeMemory()) {
      throw new HubCapabilityError("concierge_memory_not_wired");
    }
    return chat.listConciergeMemoryThreads(opts);
  }

  async readConciergeMemoryThread(
    threadId: string,
    opts?: ReadThreadOptions,
  ): Promise<ConciergeTurn[]> {
    const chat = this.requireOperatorChat();
    if (!chat.hasConciergeMemory()) {
      throw new HubCapabilityError("concierge_memory_not_wired");
    }
    return chat.readConciergeMemoryThread(threadId, opts);
  }

  async deleteConciergeMemoryThread(threadId: string): Promise<boolean> {
    const chat = this.requireOperatorChat();
    if (!chat.hasConciergeMemory()) {
      throw new HubCapabilityError("concierge_memory_not_wired");
    }
    return chat.deleteConciergeMemoryThread(threadId);
  }

  /**
   * Open the click-to-inspect/approve panel for a wrapped agent. The
   * panel surfaces recent activity routed through this agent, pending
   * Tier 1 approvals on this agent, and the bound policy summary,
   * repurposing the click-to-chat wire-up from PR #98 + PR #100 to a
   * substrate-aligned inspect destination after the v1.2 reshape removed
   * direct-agent chat.
   *
   * Synchronous open shape preserved (caller's `await` semantics
   * unchanged from the prior `openDirectAgentSession` surface). The
   * panel is read-only; no side effects beyond the audit-event emission
   * for the panel-open itself.
   */
  async openAgentInspectPanel(
    agentId: string,
    options: { activityLimit?: number } = {},
  ): Promise<HubAgentInspectPanel> {
    const record = this.getAgent(agentId);
    const limit = options.activityLimit ?? 20;
    const recentActivity = await this.listActivity({
      agent_id: record.agent_id,
      limit,
    });
    const pendingApprovals = this.listInbox().filter(
      (item) =>
        !item.resolved &&
        item.kind === "approval_pending" &&
        item.agent_id === record.agent_id,
    );
    const policySummary =
      typeof record.channel_template_id === "string"
        ? this.listPolicySummaries().find(
            (summary) =>
              summary.channel_template_id === record.channel_template_id,
          ) ?? null
        : null;

    const openedAt = this.nowIso();
    void this.deps.activitySources.auditLog.append(
      "l2",
      "agent_inspect_panel_opened",
      this.deps.identityId,
      {
        agent_id: record.agent_id,
        identity_id: record.identity_id,
        opened_at: openedAt,
        activity_count: recentActivity.length,
        pending_approvals_count: pendingApprovals.length,
      },
    );

    return {
      agent_id: record.agent_id,
      opened_at: openedAt,
      recent_activity: recentActivity,
      pending_approvals: pendingApprovals,
      policy_summary: policySummary,
    };
  }
}

export {
  HubConflictError,
  HubCapabilityError,
  HubLocalOnlyError,
  HubNotFoundError,
  HubValidationError,
};
