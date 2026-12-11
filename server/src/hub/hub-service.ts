import { acquireRosterMutation, withRosterMutation } from "./agent-registry-persistence.js";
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
  HUB_ROSTER_ACTIVITY_OPERATIONS,
  HUB_ROSTER_ROW_CHAIN_CAP,
  HUB_TIER_1_AGENT_CONTROL_ACTIONS,
  type HubAgentControlAction,
  type HubInboxAction,
  type HubRosterActivityOperation,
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
import { writeLockdownStatus } from "../lockdown/status-write.js";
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

/**
 * The binding the live control holds while the roster file says otherwise. Both states carry this approval's written
 * pair (`written_template_id`, `written_policy_id`) and speak for a row only while that row still holds exactly that
 * pair for the same identity; once the row moves on, the disk row is the truth. Named states:
 * - IN_FLIGHT: this agent's one template approval has not finished; refresh projects the prior binding over the
 *   approval's own pending disk write. Refresh never deletes it (the approval owns its lifetime); it just does not apply
 *   it to a row that moved on.
 * - STRANDED: compensation could not run, so the file may still hold this approval's unapplied pair. Refresh and status
 *   writes drop it once the row moves on.
 */
type TemplateBindingPin = Pick<LocalAgentRecord, "identity_id" | "channel_template_id" | "policy_id"> & {
  state: "IN_FLIGHT" | "STRANDED";
  written_template_id: string;
  written_policy_id: string;
};

// Must match the refusal reason a template approval reports in bindAgentChannelTemplate below.
const TEMPLATE_CHANGE_IN_PROGRESS = "Another template change for this agent is still in progress; approve this one after it finishes.";

/** True when the pin's prior binding may stand in for this row: the row is still this approval's own written pair. */
function templatePinApplies(pin: TemplateBindingPin, record: LocalAgentRecord): boolean {
  // A pin never speaks for another identity that now holds the same agent id.
  if (pin.identity_id !== record.identity_id) return false;
  // In flight or stranded, a pin protects only its own written pair; a later writer's row (a protect re-run, another
  // approval path) is the truth and must never be painted over with the prior binding.
  return record.channel_template_id === pin.written_template_id && record.policy_id === pin.written_policy_id;
}

/**
 * What a fresh read of the roster file shows for one approval's written pair. Named states:
 * - HOLDS_PAIR: a row with this agent id and the owned identity holds exactly the pair.
 * - REPLACED: this identity still has a row for the agent id, but it holds another binding (a later writer, such as a
 *   protect re-run), so this operator's dashboard shows that row.
 * - FOREIGN: the read settled the agent id as not this operator's (see classifyRosterRead).
 * - REMOVED: no row carries this agent id.
 */
type TemplateRowState = "HOLDS_PAIR" | "REPLACED" | "FOREIGN" | "REMOVED";

/** How a row that moved on is worded; each value names only what the read showed. */
type SupersededRow = "replaced" | "foreign" | "removed";

const SUPERSEDED_ROW: Record<Exclude<TemplateRowState, "HOLDS_PAIR">, SupersededRow> = {
  REPLACED: "replaced", FOREIGN: "foreign", REMOVED: "removed",
};

/** Words a settled read for one approval's written pair; an UNSETTLED read never reaches here (it is never worded). */
function templateRowState(settled: SettledRosterRead, templateId: string, policyId: string): TemplateRowState {
  if (settled.state === "ABSENT") return "REMOVED";
  // A FOREIGN row is never this operator's replacement.
  if (settled.state === "FOREIGN") return "FOREIGN";
  return settled.row.channel_template_id === templateId && settled.row.policy_id === policyId ? "HOLDS_PAIR" : "REPLACED";
}

/**
 * One read of the roster file, indexed once so every id is classified against the same rows. COMPLETE means every row
 * names a string identity and no agent id repeats; only a complete read lets a missing id count as evidence.
 */
type RosterSnapshot = { complete: boolean; rowsById: ReadonlyMap<string, readonly LocalAgentRecord[]> };

/** `null` is a read that threw. Bounded by the read: one map entry per row. */
function indexRosterRead(records: readonly LocalAgentRecord[] | null): RosterSnapshot | null {
  if (records === null) return null;
  let complete = true;
  const rowsById = new Map<string, LocalAgentRecord[]>();
  for (const record of records) {
    const rows = rowsById.get(record.agent_id);
    if (rows) { rows.push(record); complete = false; } else rowsById.set(record.agent_id, [record]);
    if (typeof record.identity_id !== "string") complete = false;
  }
  return { complete, rowsById };
}

/**
 * THE settlement rule: what one read of the roster file settles for one agent id. Refresh and every post-await arm
 * (template PREPARE, PUBLISH, live-binding and restore reads; status writes, which fortress lockdown goes through)
 * classify with this and nothing else, and hand the result to HubService.projectRosterRead. Named states:
 * - UNSETTLED: the read threw; or this id's rows repeat it or include one with no string identity; or this id has no row
 *   and the read is partial. It is never worded as removed or foreign, never deletes a stored status, projects nothing.
 * - OWNED: exactly one row for this id, under this operator's identity (with an approval's pair or not).
 * - FOREIGN: exactly one row for this id, under another identity.
 * - ABSENT: a complete read with no row for this id.
 */
type RosterRead =
  | { state: "UNSETTLED" }
  | { state: "OWNED" | "FOREIGN"; row: LocalAgentRecord }
  | { state: "ABSENT" };
type SettledRosterRead = Exclude<RosterRead, { state: "UNSETTLED" }>;

const UNSETTLED_READ: RosterRead = { state: "UNSETTLED" };

function classifyRosterRead(snapshot: RosterSnapshot | null, agentId: string, identityId: string): RosterRead {
  if (snapshot === null) return UNSETTLED_READ;
  const rows = snapshot.rowsById.get(agentId);
  // A partial read proves nothing about absence: the missing row may be the one it could not account for.
  if (rows === undefined) return snapshot.complete ? { state: "ABSENT" } : UNSETTLED_READ;
  // A repeated id or a row with no identity cannot say who owns this agent, so neither ownership nor foreignness is
  // settled. Another id's damage elsewhere in the file does not touch this id's own single row.
  if (rows.length !== 1 || typeof rows[0]!.identity_id !== "string") return UNSETTLED_READ;
  return { state: rows[0]!.identity_id === identityId ? "OWNED" : "FOREIGN", row: rows[0]! };
}

/**
 * The audit `message` of each roster activity row (HUB_ROSTER_ACTIVITY_OPERATIONS in constants.ts); the feed renders the
 * registered sentence with the row's agent id instead (dashboard/v1_1/templates.ts). Must match ROSTER_ROW_TEXT in
 * test/hub/agent-status-persistence.test.ts. Each row records an event, worded in the past tense, that was true when the
 * projection decided it, so a row that commits late is still a true record. No text claims reach beyond what its event
 * showed: reach is bounded (CR-1806A).
 */
const ROSTER_ROW_TEXT: Record<HubRosterActivityOperation, string> = {
  [HUB_ROSTER_ACTIVITY_OPERATIONS.ABSENT]: "This agent left the roster file. When it left, this dashboard could still reach " +
    "it with lockdown and lift.",
  [HUB_ROSTER_ACTIVITY_OPERATIONS.FOREIGN]: "This agent left this dashboard, and from then on it was outside this operator's " +
    "lockdown reach.",
  [HUB_ROSTER_ACTIVITY_OPERATIONS.RETURNED_LOCKED_DOWN]: "This agent returned to the roster file, and the dashboard showed " +
    "the file's status. When it returned, the last control applied while it was off the roster had left it locked down " +
    "on the wall.",
  [HUB_ROSTER_ACTIVITY_OPERATIONS.RETURNED_ACTIVE]: "This agent returned to the roster file, and the dashboard showed the " +
    "file's status. When it returned, the last control applied while it was off the roster had left it active on the wall.",
  [HUB_ROSTER_ACTIVITY_OPERATIONS.RETURNED_OTHER]: "This agent returned to the roster file, and the dashboard showed the " +
    "file's status. When it returned, the last control applied while it was off the roster had left it in another state " +
    "on the wall.",
};

/** The return row naming the status the last control applied while the agent was hidden left on the wall. */
function returnedRowOperation(wallStatus: HubAgentStatus): HubRosterActivityOperation {
  if (wallStatus === "locked_down") return HUB_ROSTER_ACTIVITY_OPERATIONS.RETURNED_LOCKED_DOWN;
  if (wallStatus === "active") return HUB_ROSTER_ACTIVITY_OPERATIONS.RETURNED_ACTIVE;
  return HUB_ROSTER_ACTIVITY_OPERATIONS.RETURNED_OTHER;
}

/**
 * One roster event row in an agent's ROSTER ROW CHAIN. A row leaves the chain only when its append resolved, so no later
 * event deletes, cancels or supersedes it. Named states:
 * - OWED: not written yet (new, or its last append failed); the next settled read for the id attempts the chain's head.
 * - WRITING: the chain's head, with its append in flight; nothing later in the chain is appended until it resolves.
 */
type RosterRowState = "OWED" | "WRITING";
interface RosterEventRow { readonly operation: HubRosterActivityOperation; state: RosterRowState }

/**
 * Why a status write found no row this operator owns. Named states, each worded only from what the read showed:
 * - FOREIGN: the read settled this agent id under another identity.
 * - ABSENT: the read settled no row for this agent id, or there is no roster file and the registry entry is gone.
 * - UNREAD: the registry entry changed identity and the read was UNSETTLED (it threw or could not settle ownership).
 */
type UnownedStatusReason = "FOREIGN" | "ABSENT" | "UNREAD";

// Must match the UNOWNED expectations in test/hub/agent-status-persistence.test.ts.
const UNOWNED_STATUS_TEXT: Record<UnownedStatusReason, { audit: string; error: string }> = {
  FOREIGN: {
    audit: "Agent control applied and in force; the agent's roster row is not this operator's to update, so its status was not saved.",
    error: "Agent control applied, but the agent's roster row is not this operator's to update.",
  },
  ABSENT: {
    audit: "Agent control applied and in force; this agent is no longer on the roster, so its status was not saved.",
    error: "Agent control applied, but this agent is no longer on the roster.",
  },
  UNREAD: {
    audit: "Agent control applied and in force; the roster could not be read to confirm this operator still owns the agent, so its status was not saved.",
    error: "Agent control applied, but the roster could not be read to confirm this operator still owns the agent.",
  },
};

/**
 * UNOWNED status write: the actuator applied the control, but the roster read showed no row this operator owns, so it
 * is never reported as a success. A distinct class so fortress lockdown can count the applied control as locked rather
 * than as an actuator failure.
 */
class UnownedAgentStatusError extends HubConflictError {}

function withTemplateBinding(record: LocalAgentRecord, binding: Pick<LocalAgentRecord, "channel_template_id" | "policy_id">): LocalAgentRecord {
  const restored = { ...record, channel_template_id: binding.channel_template_id, policy_id: binding.policy_id };
  // Missing prior fields must remain absent even for persistence adapters that retain undefined keys.
  if (binding.channel_template_id === undefined) delete restored.channel_template_id;
  if (binding.policy_id === undefined) delete (restored as Partial<LocalAgentRecord>).policy_id;
  return restored;
}

/**
 * Failure-row text; it never says "not applied" while the live control still holds the binding, and every claim about
 * the roster file comes from the fresh read that set `roster` (and `row` for a superseded row). Must match LIVE_HEAD and
 * the message expectations in test/hub/agent-status-persistence.test.ts.
 */
function templateFailureMessage(compensation: { roster: string; controller: string; row?: SupersededRow; unread?: true }): string {
  if (compensation.controller === "live_binding_remains") {
    const head = "Agent template binding is in force on the agent but could not be published; the live binding remains";
    // KEPT_LIVE is the only arm that may say the file keeps the binding: the read showed the owned row holding the pair.
    if (compensation.roster === "kept_live") return `${head} and the roster file keeps it.`;
    // The live-binding arm sets `row` in the same step as `superseded`, from the read that classified the row.
    if (compensation.roster === "superseded") return `${head} on the agent, and ${SUPERSEDED_ROW_TEXT[compensation.row!]}.`;
    if (compensation.roster === "not_written") return `${head} on the agent; there is no roster file.`;
    return `${head} on the agent; the roster file could not be read, so what it holds is unknown.`;
  }
  if (compensation.roster === "failed") {
    // HOLDS only when the restore read showed the owned row holding the pair and the write-back then failed.
    return compensation.unread
      ? "Agent template binding could not be applied; the roster file could not be read, so it may still hold a binding that is not applied."
      : "Agent template binding could not be applied; roster file holds a binding that is not applied.";
  }
  if (compensation.roster === "not_written") return "Agent template binding could not be saved, so it was not applied.";
  if (compensation.roster === "superseded") return "Agent template binding could not be applied; changed roster binding was left intact.";
  return "Agent template binding could not be applied.";
}

/**
 * The split a superseded roster row leaves, worded only from what the read showed. Only REPLACED may say the dashboard
 * shows the replacement: a FOREIGN row is not this operator's, so its text makes no claim about what the dashboard shows
 * and says that the live control still holds this operator's template. Must match LIVE_HEAD, SUPERSEDED_FOREIGN and the
 * message expectations in test/hub/agent-status-persistence.test.ts.
 */
const SUPERSEDED_ROW_TEXT: Record<SupersededRow, string> = {
  replaced: "this operator's roster row was replaced, so the dashboard shows the replacement",
  foreign: "the roster no longer records this binding as this operator's, " +
    "and the live control still holds this operator's template on that agent",
  removed: "this operator's roster row was removed, so the roster no longer records this binding",
};

/** Engaged-row note when the controller took the template but the read at PUBLISH showed the owned row moved on. */
function templateSupersededEngagedMessage(row: SupersededRow): string {
  return `Agent template binding is in force on the agent controller, but ${SUPERSEDED_ROW_TEXT[row]}.`;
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
    // Startup seeds through the shared refresh before the stream observer attaches: records already enrolled at boot are
    // the baseline, not changes, so they must not be announced as new agent_status frames. Must match startup
    // initialization in dashboard/v1_1/wiring.ts, which starts the registry empty, relies on this seed, and refreshes the
    // concierge's agent context only after this constructor returns.
    this.refreshPersistedLocalAgents();
    const publisher = deps.streamPublisher;
    if (publisher) {
      // One synchronous attempt per mutation, no queue or retries; publication never re-enters aggregation.
      this.inboxStore.subscribe(item => this.publishInboxChange(item));
      // Seeded from the records present now (the seed above hides nothing: no id was projected before it).
      for (const record of deps.agentRegistry.list({ identity_id: deps.identityId })) this.announcedAgentIds.add(record.agent_id);
      deps.agentRegistry.subscribe?.((agentId, record) => this.announceAgent(agentId, record));
    }
  }

  // Ids this hub has announced on the stream; bounded by the registry size.
  private readonly announcedAgentIds = new Set<string>();

  /**
   * The routes serve only this hub's identity and only agents the roster file lists (listAgents and getAgent serve only
   * this operator's agents), so the stream never announces a record the operator's own console cannot list.
   * A removal, or an agent hidden as ABSENT, carries no record, so it publishes only for an id this hub has announced.
   */
  private announceAgent(agentId: string, record: LocalAgentRecord | null): void {
    const publisher = this.deps.streamPublisher;
    if (!publisher) return;
    this.publishStream(() => {
      // HIDDEN: an ABSENT agent is withdrawn exactly like a removal; its registry entry stays for lockdown only.
      const shown = record !== null && !this.absentAgentIds.has(agentId) ? record : null;
      if (shown) {
        // A record that left the hub identity is dropped from the announced set so its later removal stays silent.
        if (shown.identity_id !== this.deps.identityId) { this.announcedAgentIds.delete(agentId); return; }
        this.announcedAgentIds.add(agentId);
      } else if (!this.announcedAgentIds.delete(agentId)) {
        return;
      }
      // Open ids come from the store; Charter holds are route-only, so this list is a subset of the agents route's.
      const openIds = this.inboxStore.list()
        .filter((item) => !item.resolved && item.agent_id === agentId && item.identity_id === this.deps.identityId)
        .map((item) => item.item_id);
      // Removal invalidates the roster with unknown status; no record remains to attest activity, so last_activity_at
      // carries the invalidation time and the consumer refetches the roster rather than trusting this snapshot.
      publisher.publishAgentStatus(shown ? snapshotForRecord(shown, openIds) : {
        version: "1.1", agent_id: agentId, status: "unknown",
        last_activity_at: this.nowIso(), open_inbox_item_ids: openIds,
      });
    });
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

  // At most one override per agent: a save or a settled read without an owned row (FOREIGN or ABSENT) deletes it; only
  // an UNSETTLED read keeps it. Bounded by the ids the registry and the reads name.
  private readonly failedStatusWrites = new Map<string, Pick<LocalAgentRecord, "status" | "status_reason_class">>();
  // One pin per agent: IN_FLIGHT only while that agent's single approval slot is held (the approval alone removes it),
  // STRANDED only while the roster row still holds the unapplied pair (refresh, status writes and the next approval evict
  // it once the row moves on). Either applies only to a row still holding its own written pair.
  private readonly templateBindingPins = new Map<string, TemplateBindingPin>();
  // One template approval in flight per agent, released on every exit path; bounded by the roster size.
  private readonly templateApprovalsInFlight = new Set<string>();
  // Agent ids a settled read put into the registry. Nothing removes a projected entry (absence hides it), so this set is
  // bounded by the registry it mirrors.
  private readonly projectedAgentIds = new Set<string>();
  // HIDDEN: ids whose last settled read was ABSENT. A subset of projectedAgentIds, so bounded by the ids ever projected.
  private readonly absentAgentIds = new Set<string>();
  // ROSTER ROW CHAIN: the roster event rows each id has not yet written, oldest first. Bounded (rule 8): at most
  // HUB_ROSTER_ROW_CHAIN_CAP rows per id, the WRITING head included (queueRosterRow), and the ids are bounded by the ids
  // ever projected; an id's entry goes when its chain is empty.
  private readonly rosterRowChains = new Map<string, RosterEventRow[]>();
  // STAMPED WHILE HIDDEN: ids whose hidden entry a control stamped since the id was hidden. The marker is set and read
  // synchronously, and the entry's status is the only record of what the wall was last told (the last stamp wins); the
  // entry's return reads it once and clears it, and a FOREIGN read clears it. A subset of absentAgentIds, so bounded too.
  private readonly stampedWhileHidden = new Set<string>();
  private rosterReadNoted = false;

  /**
   * THE projection: put what one settled read says about one agent id into the hub. Refresh calls it for every id, and
   * every post-await arm that read the file calls it for its agent before returning, so no arm decides on its own terms
   * what the operator sees. Named arms:
   * - UNSETTLED: projects nothing and keeps every stored status and pin.
   * - OWNED: the file row, with this operator's stored status and an applying pin; the agent is shown again if hidden.
   *   RETURN: when a control stamped the hidden entry and the stamped status differs from the row's, one RETURNED row
   *   records what that control had left on the wall (the dashboard shows the file's status).
   * - FOREIGN: the foreign row, not shown to this operator; the stored status and a stranded pin go. When
   *   the entry was this operator's, the stream withdraws it and one FOREIGN row records that it left this dashboard, so
   *   it never leaves silently.
   * - ABSENT: the registry entry STAYS, hidden from listAgents, so the live controller and fortress lockdown still reach
   *   it: a row can leave the file while the agent is still wrapped (a lost update, an external edit), and silently
   *   narrowing emergency containment would be the must-never 5 shape. Reach is bounded (CR-1806A). The stored
   *   status and a stranded pin go; the first time, one ABSENT row records the departure.
   * Every settled read then attempts the id's ROSTER ROW CHAIN (writeRosterRowChain). Returns the record put, for OWNED
   * and FOREIGN.
   */
  private projectRosterRead(agentId: string, read: RosterRead): LocalAgentRecord | undefined {
    if (read.state === "UNSETTLED") return undefined;
    const projected = this.projectSettledRead(agentId, read);
    // A row whose append failed on an earlier read is retried by this later settled read, ahead of later rows.
    this.writeRosterRowChain(agentId);
    return projected;
  }

  private projectSettledRead(agentId: string, read: SettledRosterRead): LocalAgentRecord | undefined {
    const pin = this.templateBindingPins.get(agentId);
    if (read.state === "OWNED") {
      // Only this operator's own row carries the control it applied but could not save.
      const status = this.failedStatusWrites.get(agentId);
      const updated = status === undefined ? read.row : { ...read.row, ...status };
      // Only an explicit clear removes the disk reason; a partial override must preserve it.
      if (status !== undefined && Object.hasOwn(status, "status_reason_class") && status.status_reason_class === undefined) delete updated.status_reason_class;
      const pinned = pin !== undefined && templatePinApplies(pin, read.row);
      // A pin whose row moved on (replaced, superseded or re-protected) must never overwrite that later row. A stranded
      // pin then goes; an in-flight pin stays with its approval, which reads the file itself before it publishes.
      if (pin?.state === "STRANDED" && !pinned) this.templateBindingPins.delete(agentId);
      // Only this agent and identity's applied binding can override its own pending or stranded disk write.
      const projected = pinned ? withTemplateBinding(updated, pin) : updated;
      // A later snapshot always wins: a read that shows the row again undoes the hidden mark before the put.
      const wasHidden = this.absentAgentIds.delete(agentId);
      // RETURN: the stamped entry is the one record of what the wall was last told, so it is read before the put
      // replaces it, and the marker is consumed here, synchronously, by the same read that shows the agent again.
      const wallStatus = this.stampedWhileHidden.delete(agentId) ? this.deps.agentRegistry.get(agentId)?.status : undefined;
      this.deps.agentRegistry.put(projected);
      this.projectedAgentIds.add(agentId);
      // An unchanged record does not notify the stream, so an agent shown again is announced here.
      if (wasHidden && !this.announcedAgentIds.has(agentId)) this.announceAgent(agentId, projected);
      // The operator sees the file's status; when the wall was left in another one, one row records that, by name.
      if (wallStatus !== undefined && wallStatus !== projected.status) this.queueRosterRow(agentId, returnedRowOperation(wallStatus));
      return projected;
    }
    // FOREIGN and ABSENT both settled that no owned row exists: a stored status has no row it could truthfully describe
    // and could only surface on a later re-protected row, showing the agent contained when the file does not (fail-open).
    this.failedStatusWrites.delete(agentId);
    // A pin never speaks for another identity's row or for no row; an in-flight pin stays with its approval.
    if (pin?.state === "STRANDED") this.templateBindingPins.delete(agentId);
    const ownedEntry = this.projectedAgentIds.has(agentId) &&
      this.deps.agentRegistry.get(agentId)?.identity_id === this.deps.identityId;
    if (read.state === "FOREIGN") {
      this.absentAgentIds.delete(agentId);
      // The put below replaces the stamped entry, so no later return can read a stamp from it.
      this.stampedWhileHidden.delete(agentId);
      if (ownedEntry) {
        // WITHDRAW before the put: the registry notifies the stream with the foreign record, which announceAgent drops
        // silently, so without this frame the console would keep showing the agent as this operator's.
        this.announceAgent(agentId, null);
        this.queueRosterRow(agentId, HUB_ROSTER_ACTIVITY_OPERATIONS.FOREIGN);
      }
      this.deps.agentRegistry.put(read.row);
      this.projectedAgentIds.add(agentId);
      return read.row;
    }
    // ABSENT: hide only an entry this hub projected for this operator, once; never invent or drop one.
    if (!ownedEntry || this.absentAgentIds.has(agentId)) return undefined;
    this.absentAgentIds.add(agentId);
    this.announceAgent(agentId, null);
    this.queueRosterRow(agentId, HUB_ROSTER_ACTIVITY_OPERATIONS.ABSENT);
    return undefined;
  }

  /**
   * Add one event row to the end of the id's ROSTER ROW CHAIN, in the order the projection decided it. Named outcomes:
   * - COLLAPSED: the tail is an OWED row of the same kind, so this event repeats it with nothing between them; the
   *   waiting row already records it in the same words. Only a consecutive duplicate collapses: a same-kind row further
   *   back is an earlier event with others after it, and skipping this one would make an older event the agent's last.
   * - APPENDED: below the cap, the row goes on the end.
   * - REPLACED: at HUB_ROSTER_ROW_CHAIN_CAP (rule 8 bound), the newest event replaces the OWED tail, so the agent's last
   *   row is always its newest event and only an intermediate event is ever lost. If that leaves it next to an OWED row of
   *   its own kind, the two are a consecutive duplicate and collapse. The WRITING head is never touched.
   */
  private queueRosterRow(agentId: string, operation: HubRosterActivityOperation): void {
    const chain = this.rosterRowChains.get(agentId) ?? [];
    const repeats = (row: RosterEventRow | undefined) => row?.state === "OWED" && row.operation === operation;
    // COLLAPSED: an earlier same-kind row is never consulted, so the newest event always survives.
    if (repeats(chain.at(-1))) return;
    if (chain.length >= HUB_ROSTER_ROW_CHAIN_CAP) {
      // REPLACED: the cap is at least 2 and only the head is ever WRITING, so the tail dropped here is an OWED row,
      // never the head whose append is in flight.
      chain.pop();
      if (repeats(chain.at(-1))) return;
    }
    chain.push({ operation, state: "OWED" });
    this.rosterRowChains.set(agentId, chain);
  }

  /**
   * Attempt the head of the id's ROSTER ROW CHAIN. Only the head is ever appended, so one agent's rows reach the audit
   * log in order: the next row is appended only after the head's append resolved. A row leaves the chain only then; a
   * failed append returns the head to OWED, where it waits for the next settled read and stays ahead of later rows. Each
   * settled read makes at most one attempt per id and a failure never retries itself, so a down sink cannot loop.
   */
  private writeRosterRowChain(agentId: string): void {
    const chain = this.rosterRowChains.get(agentId);
    const head = chain?.[0];
    if (chain === undefined || head?.state !== "OWED") return;
    head.state = "WRITING";
    let attempt: Promise<unknown>;
    // An append that throws is caught here, per id, so it can never abort a refresh loop that still has ids to project.
    try {
      attempt = Promise.resolve(this.deps.activitySources.auditLog.append("l2", head.operation, this.deps.identityId,
        { agent_id: agentId, message: ROSTER_ROW_TEXT[head.operation] }));
    } catch (error) {
      attempt = Promise.reject(error);
    }
    void attempt.then(() => {
      // WRITTEN: the head leaves its chain (the map keeps this same array while it is non-empty), then the next row.
      chain.shift();
      if (chain.length === 0) this.rosterRowChains.delete(agentId);
      else this.writeRosterRowChain(agentId);
    }, () => { head.state = "OWED"; });
  }

  private noteRosterReadFailure(): void {
    // One bit bounds each incomplete-read episode to one activity note until a complete read clears it.
    if (this.rosterReadNoted) return;
    this.rosterReadNoted = true;
    void this.deps.activitySources.auditLog.append("l2", "agent_roster_read_failed", this.deps.identityId,
      { message: "Agent roster could not be read completely; retaining the last available agents." }).catch(() => {
        // An unavailable activity sink must not disable emergency reads.
      });
  }

  // Must match startup initialization in dashboard/v1_1/wiring.ts: the constructor seeds through this projection, so
  // startup and refresh share one duplicate-ID rule and one note per episode.
  private refreshPersistedLocalAgents(strict = false): void {
    const read = this.deps.readPersistedLocalAgents;
    if (!read) return;
    let snapshot: RosterSnapshot;
    try { snapshot = indexRosterRead(read())!; }
    catch (error) {
      this.noteRosterReadFailure();
      // Only the posture observation requires a current roster; controls keep the last good projection.
      if (strict) throw error;
      return;
    }
    if (snapshot.complete) this.rosterReadNoted = false;
    else {
      this.noteRosterReadFailure();
      // A partial roster cannot establish account uniqueness for the posture observation.
      if (strict) throw new Error("Agent roster is incomplete");
    }
    // Every id the read names, and every id the hub holds state for, so a settled read reaches stored statuses, stranded
    // pins and the hidden mark too. These read-local sets are bounded by the read and the hub's own maps.
    const ids = new Set([...snapshot.rowsById.keys(), ...this.projectedAgentIds, ...this.failedStatusWrites.keys(),
      ...this.templateBindingPins.keys()]);
    for (const id of ids) this.projectRosterRead(id, classifyRosterRead(snapshot, id, this.deps.identityId));
  }

  /** This operator's entry for the id, hidden as ABSENT, read now (FRESH OWNERSHIP for the ABSENT stamp). */
  private ownsHiddenEntry(agentId: string): boolean {
    return this.absentAgentIds.has(agentId) && this.deps.agentRegistry.get(agentId)?.identity_id === this.deps.identityId;
  }

  /**
   * Record a control the actuator already applied. `ownedIdentityId` is captured by the caller before the actuator
   * await. After that await the roster file is the truth: ownership is settled only by classifyRosterRead over a fresh
   * read, never by the registry entry, which can lag the file in either direction, and the result is projected.
   * Named outcomes: SAVED (the read settled an owned row, which now holds the status), FAILED (storage refused, or the
   * read was UNSETTLED while the registry entry is still owned; the stored status keeps the control visible), and UNOWNED
   * (the read settled no owned row, or was UNSETTLED with a foreign entry; the control is in force but never reported as a
   * success).
   */
  private async applyAgentStatus(
    agentId: string, ownedIdentityId: string, status: HubAgentStatus, reason?: LocalAgentRecord["status_reason_class"],
  ): Promise<LocalAgentRecord> {
    return withRosterMutation(this.deps.storagePath ?? this.deps.agentRegistry, () =>
      this.applyAgentStatusLocked(agentId, ownedIdentityId, status, reason));
  }

  private async applyAgentStatusLocked(
    agentId: string, ownedIdentityId: string, status: HubAgentStatus, reason?: LocalAgentRecord["status_reason_class"],
  ): Promise<LocalAgentRecord> {
    // Ownership is sampled at each publication, including after the durable write await.
    const registryOwned = (): boolean => this.deps.agentRegistry.get(agentId)?.identity_id === ownedIdentityId;
    const stampRegistry = (): LocalAgentRecord => {
      const stamped = reason === undefined
        ? this.deps.agentRegistry.updateStatus(agentId, status) : this.deps.agentRegistry.updateStatus(agentId, status, reason);
      // STAMPED WHILE HIDDEN: set in the same synchronous step as the stamp, so a return read during any later await of
      // this control already sees it, and the entry's status (the last stamp) is what that return compares.
      if (this.absentAgentIds.has(agentId)) this.stampedWhileHidden.add(agentId);
      return stamped;
    };
    const read = this.deps.readPersistedLocalAgents;
    const write = this.deps.writePersistedLocalAgents;
    if (!read) {
      // NO_FILE: the registry is the whole roster, so an entry that is gone or foreign means the agent left it.
      if (!registryOwned()) return this.refuseUnownedStatus(agentId, status, reason, "ABSENT");
      return stampRegistry();
    }
    let records: LocalAgentRecord[] | null;
    // Re-read at the mutation boundary so status and its reason preserve concurrent enrollment fields.
    try { records = read(); } catch { records = null; }
    const settled = classifyRosterRead(indexRosterRead(records), agentId, this.deps.identityId);
    if (settled.state === "UNSETTLED") {
      // UNSETTLED is never worded as removed or foreign and never deletes a stored status. A foreign registry entry
      // leaves ownership open, so it cannot count as a save (UNREAD); an owned entry keeps the control visible (FAILED).
      if (!registryOwned()) return this.refuseUnownedStatus(agentId, status, reason, "UNREAD");
      return this.recordStatusSaveFailure(agentId, status, reason, stampRegistry);
    }
    if (settled.state !== "OWNED") {
      // FOREIGN or ABSENT: the projection drops the stored status and a stranded pin, and shows the foreign row or hides
      // the absent agent, whose registry entry stays so a later fortress lockdown still reaches it.
      this.projectRosterRead(agentId, settled);
      // ABSENT STAMP: the hidden entry is the live controller's record (its lift support and the hub's lift check read
      // its status), so it carries the control the wall now holds, or a lockdown applied here could never be lifted. It
      // is stamped after the projection hid it, so the stream sees no frame, and it is not a stored status: the next
      // OWNED read replaces it with the file row. FRESH OWNERSHIP: whether to stamp is decided only by the state at this
      // synchronous moment (still this operator's entry, still hidden), never by a bit sampled earlier, so a status of
      // this operator's is never written onto an entry the registry now holds for another identity.
      if (settled.state === "ABSENT" && this.ownsHiddenEntry(agentId)) stampRegistry();
      return this.refuseUnownedStatus(agentId, status, reason, settled.state);
    }
    const pin = this.templateBindingPins.get(agentId);
    const ownedRow = settled.row;
    // Only a stranded pin whose unapplied pair is still on this row is repaired; an in-flight approval is left alone.
    const binding = pin?.state === "STRANDED" && templatePinApplies(pin, ownedRow) ? withTemplateBinding(ownedRow, pin) : ownedRow;
    const savedRow: LocalAgentRecord = { ...binding, status, status_reason_class: reason };
    // Clearing a control must also clear its persisted explanation.
    if (savedRow.status_reason_class === undefined) delete savedRow.status_reason_class;
    // PUBLISH_OWNED: the registry's own stamp (a fresh activity time) rides on the projected row, so one put carries the
    // file row, pins and stored status, and the stream sees one change.
    const publishOwned = (row: LocalAgentRecord): LocalAgentRecord => {
      const stamped = registryOwned() ? stampRegistry() : undefined;
      return this.projectRosterRead(agentId, { state: "OWNED", row: stamped ? { ...row, last_activity_at: stamped.last_activity_at } : row })!;
    };
    try {
      if (!write) throw new Error("Agent status writer unavailable");
      // The control belongs to the owned agent's single row, never another identity sharing its id.
      await write(records!.map(record => record === ownedRow ? savedRow : record));
    } catch {
      // FAILED: the read settled the owned row; the stored status, set first, rides on its projection.
      return this.recordStatusSaveFailure(agentId, status, reason, () => publishOwned(ownedRow));
    }
    // SAVED: the stranded pin was repaired above, or its row moved on; either way the disk row is now the truth.
    if (pin?.state === "STRANDED") this.templateBindingPins.delete(agentId);
    this.failedStatusWrites.delete(agentId);
    return publishOwned(savedRow);
  }

  /** FAILED: storage refused, so the overlay keeps the applied status and the failure is recorded; the control stands. */
  private async recordStatusSaveFailure(
    agentId: string, status: HubAgentStatus, reason: LocalAgentRecord["status_reason_class"], publish: () => LocalAgentRecord,
  ): Promise<LocalAgentRecord> {
    // The actuator already ran, so retaining its status is safer than rolling the control back. Stored before `publish`
    // so a projection of the owned row carries it.
    this.failedStatusWrites.set(agentId, { status, status_reason_class: reason });
    const applied = publish();
    await this.deps.activitySources.auditLog.append("l2", "agent_status_persistence_failed", this.deps.identityId,
      { agent_id: agentId, status, message: "Agent control applied; roster status could not be saved." });
    return applied;
  }

  /**
   * UNOWNED: record what the read showed and refuse success. The applied status is stored only while ownership is
   * unsettled (UNREAD, like the FAILED path). FOREIGN and ABSENT settled that no owned row exists, so a stored status has
   * no row it could truthfully describe and could only surface later on a re-protected row, showing the agent contained
   * (and offering a lift) when the file does not: that direction fails open, so it is deleted.
   */
  private async refuseUnownedStatus(
    agentId: string, status: HubAgentStatus, reason: LocalAgentRecord["status_reason_class"], why: UnownedStatusReason,
  ): Promise<never> {
    if (why === "UNREAD") this.failedStatusWrites.set(agentId, { status, status_reason_class: reason });
    else this.failedStatusWrites.delete(agentId);
    try {
      await this.deps.activitySources.auditLog.append("l2", "agent_status_persistence_failed", this.deps.identityId,
        { agent_id: agentId, status, rollback: "unowned", message: UNOWNED_STATUS_TEXT[why].audit });
    } catch {
      // A failing audit sink must not turn an applied control into an actuator failure: the typed refusal below is what
      // fortress lockdown counts as locked and what a per-agent control returns as 409.
    }
    throw new UnownedAgentStatusError(UNOWNED_STATUS_TEXT[why].error);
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

  /** Must match enforcementRoster in principal-policy/posture.ts: all owners contribute only to account counts. */
  listEnforcementRoster(): LocalAgentRecord[] {
    this.refreshPersistedLocalAgents(true);
    return this.deps.agentRegistry.list();
  }

  listAgents(filter?: LocalAgentRegistryFilter): LocalAgentRecord[] {
    this.refreshPersistedLocalAgents();
    const safeFilter: LocalAgentRegistryFilter = {
      ...(filter ?? {}),
      identity_id: this.deps.identityId,
    };
    const hidden = this.absentAgentIds;
    if (hidden.size === 0) return this.deps.agentRegistry.list(safeFilter);
    // HIDDEN: an ABSENT agent keeps its registry entry for lockdown but is not on this operator's roster. The page is
    // over-fetched by the hidden count so it still holds `limit` visible rows; the cursor still starts after its id.
    // Must match the limit rule in InMemoryLocalAgentRegistry.list (agent-registry.ts): a non-negative whole number.
    const limit = filter?.limit === undefined ? undefined : Math.max(0, Math.floor(filter.limit));
    const page = this.deps.agentRegistry.list(limit === undefined ? safeFilter : { ...safeFilter, limit: limit + hidden.size })
      .filter(record => !hidden.has(record.agent_id));
    return limit === undefined ? page : page.slice(0, limit);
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
    // An ABSENT-hidden agent is still returned: it may still be wrapped, so a per-agent lockdown must still reach it.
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
    // record.identity_id is the owned identity captured before the actuator await; applyAgentStatus rechecks it after.
    switch (action) {
      case "pause": {
        const status = await this.deps.agentController.pause(agentId);
        next = await this.applyAgentStatus(agentId, record.identity_id, status);
        break;
      }
      case "resume": {
        const status = await this.deps.agentController.resume(agentId);
        next = await this.applyAgentStatus(agentId, record.identity_id, status);
        break;
      }
      case "restart": {
        const status = await this.deps.agentController.restart(agentId);
        next = await this.applyAgentStatus(agentId, record.identity_id, status);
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
          await this.applyAgentStatus(
            record.agent_id,
            record.identity_id,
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
          if (restored) await this.applyAgentStatus(record.agent_id, record.identity_id, "active");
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
            await this.applyAgentStatus(
              record.agent_id,
              record.identity_id,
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
   * Apply one approved channel-template binding while this agent's approval slot is held. Named phases: PREPARE (check
   * persistence and ownership, then pin the prior binding), WRITE (durable roster write), BIND (live controller), and
   * PUBLISH (recheck registry ownership, then re-read the file before publishing). A failure compensates the controller
   * first when the bind returned, then the roster file, so the file never claims a binding the live control does not
   * hold. Every outcome that names the roster file comes from a fresh read of it, taken after the bind await.
   *
   * Returns PUBLISHED (the registry now carries the pair) or SUPERSEDED (the controller took the template, but the read
   * at PUBLISH showed this operator's row replaced, taken by another identity, or removed, so nothing was published
   * over it). Every post-await read is settled by classifyRosterRead and, when settled, projected by projectRosterRead
   * before the approval returns or throws, so the registry shows what that read showed at once.
   */
  private async applyTemplateApproval(
    record: LocalAgentRecord, templateId: ChannelTemplateId, compiledPolicyId: string,
  ): Promise<{ outcome: "PUBLISHED" } | { outcome: "SUPERSEDED"; row: SupersededRow }> {
    const releaseRoster = await acquireRosterMutation(this.deps.storagePath ?? this.deps.agentRegistry);
    const agentId = record.agent_id;
    const read = this.deps.readPersistedLocalAgents;
    const write = this.deps.writePersistedLocalAgents;
    let pin: TemplateBindingPin | undefined;
    let phase: "PREPARE" | "WRITE" | "BIND" | "PUBLISH" = "PREPARE";
    const compensation: {
      roster: "not_needed" | "restored" | "superseded" | "not_written" | "kept_live" | "unreadable" | "failed";
      controller: "not_needed" | "rebound" | "live_binding_remains";
      row?: SupersededRow;
      // Set when the restore read itself was UNSETTLED, so a `failed` row cannot claim what the file holds.
      unread?: true;
    } = { roster: "not_needed", controller: "not_needed" };
    const classify = (records: readonly LocalAgentRecord[] | null): RosterRead =>
      classifyRosterRead(indexRosterRead(records), agentId, this.deps.identityId);
    try {
      // PREPARE: persistence and registry must name the approved enrollment before any effect.
      let records: LocalAgentRecord[] | undefined;
      let previous: LocalAgentRecord | undefined;
      if (read || write) {
        // Both persistence dependencies are required before a durable binding can be reported.
        if (!read || !write) throw new Error("Agent roster persistence unavailable");
        records = read();
        const settled = classify(records);
        // Taken before the projection, so an owned disk row cannot authorize publication onto a registry entry that was
        // another identity's when this approval ran.
        const registeredOwned = this.deps.agentRegistry.get(agentId)?.identity_id === record.identity_id;
        // Projected at once, so a read that shows the agent ABSENT hides it now, not at the next refresh.
        this.projectRosterRead(agentId, settled);
        // Approval cannot publish a binding for an enrollment the read did not settle as this identity's.
        if (settled.state !== "OWNED") throw new Error("Agent roster binding unavailable");
        previous = settled.row;
        if (!registeredOwned) throw new Error("Agent registry binding unavailable");
      }
      const registered = this.deps.agentRegistry.get(agentId);
      // An owned disk row cannot authorize publication onto a foreign registry entry with the same id.
      if (registered?.identity_id !== record.identity_id) throw new Error("Agent registry binding unavailable");
      const held = this.templateBindingPins.get(agentId);
      // A stranded pin speaks for the live binding only while the owned row still holds its unapplied pair; otherwise
      // the row this approval replaces is the prior.
      const prior = held !== undefined && previous !== undefined && templatePinApplies(held, previous) ? held : previous ?? registered;
      pin = { identity_id: record.identity_id, channel_template_id: prior.channel_template_id, policy_id: prior.policy_id,
        state: "IN_FLIGHT", written_template_id: templateId, written_policy_id: compiledPolicyId };
      // PINNED: refresh keeps the previous binding over this approval's own written pair through the entire bind wait.
      this.templateBindingPins.set(agentId, pin);
      let superseded: SupersededRow | undefined;
      // The settled read each exit projects after its pin is decided, so an applying pin never outlives its approval.
      let published: SettledRosterRead | undefined;
      try {
        phase = "WRITE";
        if (records && write) {
          // Re-read before changing only this binding so skipped or newly enrolled records survive intact.
          await write(records.map(current => current === previous
            ? { ...current, channel_template_id: templateId, policy_id: compiledPolicyId } : current));
        }
        // APPLY: live control follows the durable write so a failed save cannot apply a rejected template.
        releaseRoster();
        phase = "BIND";
        await this.deps.agentController.bindChannelTemplate(agentId, templateId);
        phase = "PUBLISH";
        // Publication rechecks ownership because refresh can replace the registry entry during the bind await. An ABSENT
        // agent keeps its entry (hidden), so a missing one never stands for absence here.
        if (this.deps.agentRegistry.get(agentId)?.identity_id !== record.identity_id) {
          throw new Error("Agent registry binding unavailable");
        }
        if (read) {
          // The file is the truth after the await: a same-identity writer (a protect re-run) can replace the row without
          // changing the registry identity, so only a fresh read can show whether the pair is still this operator's row.
          // An unreadable file throws here and compensates, because nothing may be published that the read did not show.
          const settled = classify(read());
          // UNSETTLED is never worded as removed or foreign: it is a refused publication and compensates.
          if (settled.state === "UNSETTLED") throw new Error("Agent roster could not be read completely");
          published = settled;
          const state = templateRowState(settled, templateId, compiledPolicyId);
          if (state !== "HOLDS_PAIR") superseded = SUPERSEDED_ROW[state];
        }
      } catch (error) {
        releaseRoster();
        let restoreRead: RosterRead | undefined;
        // RESTORE_CONTROLLER: only a bind that returned leaves this approval's template live on the agent.
        if (phase === "PUBLISH") compensation.controller = await this.compensateTemplateController(agentId, pin);
        // RESTORE_ROSTER: has its own handler so storage failure cannot discard the original error or the pin.
        if (compensation.controller === "live_binding_remains") {
          // The live control still holds this binding, so the file is never written back to a binding that is not live;
          // the report says only what a fresh read of the file settles.
          if (!read) compensation.roster = "not_written";
          else {
            let onDisk: LocalAgentRecord[] | null;
            try { onDisk = read(); } catch { onDisk = null; }
            const settled = classify(onDisk);
            if (settled.state === "UNSETTLED") compensation.roster = "unreadable";
            else {
              restoreRead = settled;
              const state = templateRowState(settled, templateId, compiledPolicyId);
              // KEPT_LIVE only when the owned row still holds exactly this pair; any other row is a later writer's.
              if (state === "HOLDS_PAIR") compensation.roster = "kept_live";
              else { compensation.roster = "superseded"; compensation.row = SUPERSEDED_ROW[state]; }
            }
          }
        } else if (previous && read && write) {
          const releaseRestore = await acquireRosterMutation(this.deps.storagePath ?? this.deps.agentRegistry);
          try {
            let onDisk: LocalAgentRecord[];
            try { onDisk = read(); } catch (readError) { compensation.unread = true; throw readError; }
            const settled = classify(onDisk);
            // An UNSETTLED read cannot show which row is this approval's, so nothing is written back over it.
            if (settled.state === "UNSETTLED") { compensation.unread = true; throw new Error("Agent roster could not be read completely", { cause: error }); }
            restoreRead = settled;
            // Compare the entire approved binding so a later enrollment or protect re-run is never erased.
            if (settled.state === "OWNED" && templateRowState(settled, templateId, compiledPolicyId) === "HOLDS_PAIR") {
              const restored = withTemplateBinding(settled.row, pin);
              await write(onDisk.map(current => current === settled.row ? restored : current));
              restoreRead = { state: "OWNED", row: restored };
              compensation.roster = "restored";
            } else {
              // A write that threw before reaching the file left nothing to restore; any other row is a later writer's.
              compensation.roster = phase === "WRITE" ? "not_written" : "superseded";
            }
          } catch {
            compensation.roster = "failed";
          } finally { releaseRestore(); }
        }
        // The slot makes this pin the map entry; a stranded pin is kept only when the file may still hold this pair.
        if (this.templateBindingPins.get(agentId) === pin) {
          if (compensation.roster === "failed") this.templateBindingPins.set(agentId, { ...pin, state: "STRANDED" });
          else this.templateBindingPins.delete(agentId);
        }
        // PROJECTED after the pin is decided: a stranded pin still applies to its own pair; nothing else does.
        if (restoreRead) this.projectRosterRead(agentId, restoreRead);
        throw error;
      }
      // The approval ends here either way, so its in-flight pin goes; the file row is what refresh projects next.
      if (this.templateBindingPins.get(agentId) === pin) this.templateBindingPins.delete(agentId);
      // PROJECTED: the PUBLISH read, so a replaced, foreign or absent row shows at once and a returning row is shown again.
      if (published) this.projectRosterRead(agentId, published);
      // SUPERSEDED: the controller holds the template, but publishing the pair would paint it over a row that moved on.
      if (superseded !== undefined) return { outcome: "SUPERSEDED", row: superseded };
      // PUBLISHED: the read showed the owned row holding the pair (or there is no file), and the bind returned.
      this.deps.agentRegistry.updateChannelTemplateBinding(agentId, templateId);
      this.deps.agentRegistry.updatePolicyBinding(agentId, compiledPolicyId);
      return { outcome: "PUBLISHED" };
    } catch (error) {
      await this.deps.activitySources.auditLog.append("l2", "agent_status_persistence_failed", this.deps.identityId,
        { agent_id: agentId, status: this.deps.agentRegistry.get(agentId)?.status, rollback: compensation.roster,
          controller_rollback: compensation.controller, message: templateFailureMessage(compensation) });
      throw error;
    } finally { releaseRoster(); }
  }

  /**
   * Put the live control back on the prior template after a bind that returned but could not be published. The
   * controller interface has no unbind (hub/types.ts HubAgentController), so with no prior template the live binding
   * remains and the failure row says so.
   */
  private async compensateTemplateController(agentId: string, prior: TemplateBindingPin): Promise<"rebound" | "live_binding_remains"> {
    const priorTemplate = prior.channel_template_id;
    if (priorTemplate === undefined || !(CHANNEL_TEMPLATE_IDS as readonly string[]).includes(priorTemplate)) return "live_binding_remains";
    try {
      await this.deps.agentController.bindChannelTemplate(agentId, priorTemplate as ChannelTemplateId);
      return "rebound";
    } catch {
      // A failed rebind cannot prove the prior template is live, so the row must not claim the new one was undone.
      return "live_binding_remains";
    }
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
      // SLOT: one template approval in flight per agent. The check and the claim are one synchronous step, so two
      // approvals for one agent can never overlap their write, bind and publish, and no interleaving needs reasoning.
      if (this.templateApprovalsInFlight.has(record.agent_id)) {
        // REFUSED: before any roster read or write, pin, or controller call.
        await this.deps.activitySources.auditLog.append("l2", "agent_policy_change_refused", this.deps.identityId, {
          agent_id: record.agent_id, identity_id: record.identity_id, operator_audit_id: itemId,
          current_template: currentTemplate ?? null, proposed_template: templateId,
          reason: "template_change_in_progress", message: TEMPLATE_CHANGE_IN_PROGRESS,
        }).catch(() => {
          // An unavailable activity sink cannot turn this refusal into an apply; the conflict below still refuses.
        });
        throw new HubConflictError(TEMPLATE_CHANGE_IN_PROGRESS);
      }
      this.templateApprovalsInFlight.add(record.agent_id);
      let applied: Awaited<ReturnType<HubService["applyTemplateApproval"]>>;
      try {
        applied = await this.applyTemplateApproval(record, templateId, compiledPolicyId);
      } finally {
        // RELEASED on success, failure and throw alike, so a failed approval never blocks the next one.
        this.templateApprovalsInFlight.delete(record.agent_id);
      }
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
          // Never a bare "engaged" when the read at PUBLISH showed the roster row moved on: the row states the split.
          ...(applied.outcome === "SUPERSEDED"
            ? { roster: "superseded", message: templateSupersededEngagedMessage(applied.row) } : {}),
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
      // CONTAINMENT REACH: ABSENT-hidden entries are included. A row can leave the roster file while its agent is still
      // wrapped (a lost update, an external edit), so a deleted row does not take the agent out of this lockdown; such an
      // agent's status write is refused as ABSENT, still locked, and its hidden entry is stamped so a lift reaches it
      // too. Reach is bounded (CR-1806A).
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
            await this.applyAgentStatus(
              record.agent_id,
              record.identity_id,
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
          // UNOWNED is an applied control: the actuator locked the agent and only the roster row was not this operator's
          // to update, so it counts as locked (and toward the fortress flag), never as an actuator failure. Its per-agent
          // failure row was attempted; if the audit sink itself failed, refuseUnownedStatus swallowed that so this typed
          // refusal survives, and no such row exists.
          if (err instanceof UnownedAgentStatusError) continue;
          const msg = err instanceof Error ? err.message : String(err);
          failed.push({ agent_id: record.agent_id, error: msg });
        }
      }
      const attempted = records.length;
      // Locked counts every applied control, UNOWNED included; only actuator failures and refused results are subtracted.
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
