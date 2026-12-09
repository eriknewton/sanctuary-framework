import { buildV11Bindings } from "../construction-work-fixture.js";
// fail-before-exempt: this change opts the real insert-hold fixture into always; W3 proves opt-in enforcement.
/**
 * Sanctuary v1.1 dashboard. Live Tier 1 approval cards for a generic wrap.
 *
 * CAPABILITY UNDER TEST: when a fortress started by a generic `sanctuary
 * protect` (no named agent in the local-agent registry, no Castle Wall agent
 * controller) holds a Tier 1 operation for the operator, the v1.1 dashboard's
 * approvals surfaces must show that hold and must be able to clear it.
 *
 * Both v1.1 approval surfaces read exactly ONE source. The Overview tile's
 * "approvals waiting" count and the Talk-screen "Waiting on you" rail are both
 * computed from the unresolved `approval_pending` items of `GET
 * /api/hub/inbox` (`state.inbox` in server/src/dashboard/v1_1/client.ts), and
 * the rail's Approve / Deny buttons POST back to
 * `/api/hub/inbox/:item_id/{approve,deny}`. `GET /api/pending` is the
 * independent second reader of the same hold, so the two readers disagreeing
 * about a live hold is the observable this file pins.
 *
 * WIRED-CONSUMER RIG (AGENTS.md assurance rule 4), and EXACTLY what it wires:
 * a real `DashboardApprovalChannel` serving over real HTTP, real
 * `buildV11Bindings(...)` output attached through `setV11Bindings(...)`, and
 * the real `HubService` those bindings carry, reached over the real
 * `/api/hub/*` routes. Nothing writes
 * `<storagePath>/state/_hub/local-agents.json`, so the hub agent registry
 * rehydrates empty, which is the generic-wrap condition this file is about.
 *
 * What the rig does NOT build, so no assertion here may be read as covering
 * it: `server/src/index.ts` also composes storage + master key, the substrate
 * selector, the identity manager, the reputation store, policy/config loading,
 * and the sentinel bindings, none of which are constructed here. The holds are
 * raised two ways, and only one of them is the production caller: most cases
 * call the channel's own `requestApproval(...)` directly, which is the blocked
 * tool call's promise but not the classification in front of it; the
 * `ApprovalGate` case below drives one hold through the real gate so the Tier 1
 * classification and the durable decision audit row are proven for a
 * hub-resolved hold rather than assumed.
 *
 * Register: defect.v11-dashboard-live-tier1-cards-not-surfaced-for-generic-wrap
 */

import { randomBytes } from "node:crypto";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { DashboardApprovalChannel } from "../../../src/principal-policy/dashboard.js";
import {
  buildConciergeContextProviders,
  type V11Bindings,
} from "../../../src/dashboard/v1_1/wiring.js";
import { AuditLog } from "../../../src/operational/audit-log.js";
import { MemoryStorage } from "../../../src/storage/memory.js";
import { OperatorAuthorizationSpentStore } from "../../../src/v1/operator-authorization-spent-store.js";
import {
  CHARTER_DECIDED_HISTORY_LIMIT,
  HUB_API_PREFIX,
  HUB_INBOX_DEFAULT_LIMIT,
} from "../../../src/hub/constants.js";
import { renderTemplate } from "../../../src/dashboard/v1_1/templates.js";
import { charterApprovalItemId } from "../../../src/hub/charter-approval-bridge.js";
import { InMemoryLocalAgentRegistry } from "../../../src/hub/agent-registry.js";
import { ApprovalGate } from "../../../src/principal-policy/gate.js";
import { BaselineTracker } from "../../../src/principal-policy/baseline.js";
import { DEFAULT_POLICY, parsePolicy } from "../../../src/principal-policy/loader.js";
import type {
  HubApprovalPendingItem,
  HubDisplayTemplateArg,
  HubHoldReason,
  HubInboxItem,
} from "../../../src/contracts/v1.1/hub-events.js";
import {
  SUBJECT_SLOT,
  clientHoldReasonRenderer,
  splitHeldReason,
} from "./client-script-extract.js";
import type { ApprovalResponse } from "../../../src/principal-policy/types.js";
import { getFreePort } from "../../helpers/free-port.js";

const IDENTITY_ID = "op-generic-wrap";
const FORTRESS_ID = "fortress-generic-wrap";
// Must match CONCIERGE_OPEN_INBOX_LIMIT in server/src/dashboard/v1_1/wiring.ts.
const CONCIERGE_CONTEXT_PAGE_SIZE = 5;
// More than one extra row proves the page is full without depending on order.
const EXTRA_PENDING_APPROVALS_BEYOND_PAGE = 2;

/**
 * The approval-channel timeout doubles as the test's own upper bound: a hold
 * that is never decided auto-denies (SEC-002) and the awaited promise settles,
 * so no assertion can hang on a stuck rig.
 */
const CHANNEL_TIMEOUT_SECONDS = 20;

interface Rig {
  dashboard: DashboardApprovalChannel;
  baseUrl: string;
  authToken: string;
  auditLog: AuditLog;
  baseline: BaselineTracker;
  /** The live v1.1 bindings, so a test can reach the same hub the routes use. */
  bindings: V11Bindings;
  /** Build a second, independent binding set for rebind/detach cases. */
  buildSpareBindings: () => Promise<V11Bindings>;
  stop: () => Promise<void>;
}

async function startRig(): Promise<Rig> {
  const storage = new MemoryStorage();
  const masterKey = randomBytes(32);
  const auditLog = new AuditLog(storage, masterKey);
  const baseline = new BaselineTracker(storage, masterKey);
  const authToken = `generic-wrap-cards-${randomBytes(8).toString("hex")}`;
  const port = await getFreePort();
  const storagePath = await mkdtemp(join(tmpdir(), "sanctuary-generic-wrap-"));

  const dashboard = new DashboardApprovalChannel({
    port,
    host: "127.0.0.1",
    timeout_seconds: CHANNEL_TIMEOUT_SECONDS,
    auth_token: authToken,
    auto_open: false,
  });

  dashboard.setDependencies({
    policy: {
      version: 1,
      tier1_always_approve: [],
      tier3_auto_allow: [],
      anomaly_thresholds: {
        new_namespace: true,
        unfamiliar_counterparty_window_days: 7,
        frequency_spike_multiplier: 5,
      },
      approval_channel: { type: "dashboard", timeout_seconds: 30 },
    } as never,
    baseline: { load: async () => {}, save: async () => {} } as never,
    auditLog,
  });
  await dashboard.setOperatorAuthorizationSpentStore(
    OperatorAuthorizationSpentStore.durableFromBoot(storage, masterKey),
  );

  // Deliberately NO writePersistedLocalAgents call: a generic wrap registers
  // no named agent, so the hub agent registry rehydrates empty. Any inbox
  // admission that depends on a registry row would be invisible here, which
  // is the point of this rig.
  const buildSpareBindings = async (): Promise<V11Bindings> =>
    await buildV11Bindings({
      identityId: IDENTITY_ID,
      fortressId: FORTRESS_ID,
      auditLog,
      storage,
      masterKey,
      storagePath,
      warnProducerKeyUnavailable: () => {},
    });
  const bindings = await buildSpareBindings();
  dashboard.setV11Bindings(bindings);

  await dashboard.start();
  return {
    dashboard,
    baseUrl: `http://127.0.0.1:${port}`,
    authToken,
    auditLog,
    baseline,
    bindings,
    buildSpareBindings,
    stop: async () => {
      await dashboard.stop();
      await rm(storagePath, { recursive: true, force: true });
    },
  };
}

/** Raise the Tier 1 hold a generic `--wrap` fixture raises: `memory_insert`. */
function raiseMemoryInsertHold(
  rig: Rig,
  passageId: string,
): Promise<ApprovalResponse> {
  return rig.dashboard.requestApproval({
    operation: "memory_insert",
    tier: 1,
    reason: '"memory_insert" is a Tier 1 operation (always requires approval)',
    context: {
      operation: "memory_insert",
      args_summary: {
        text_redacted: true,
        text_bytes: 92,
        passage_id: passageId,
        tag_count: 3,
      },
    },
    timestamp: new Date().toISOString(),
  });
}

async function getJson(
  rig: Rig,
  path: string,
  opts?: { bearer?: boolean },
): Promise<{ status: number; body: unknown }> {
  const res = await fetch(`${rig.baseUrl}${path}`, {
    headers:
      opts?.bearer === false
        ? {}
        : { Authorization: `Bearer ${rig.authToken}` },
  });
  return { status: res.status, body: await res.json() };
}

interface InboxItemShape {
  item_id: string;
  kind: string;
  tier?: string;
  resolved: boolean;
  identity_id: string;
  display_template_id: string;
  operation_category?: string;
}

function inboxItems(body: unknown): InboxItemShape[] {
  const data = (body as { data?: { items?: unknown } }).data;
  const items = data?.items;
  return Array.isArray(items) ? (items as InboxItemShape[]) : [];
}

function unresolvedApprovals(body: unknown): InboxItemShape[] {
  // Mirrors the client's own filter (client.ts `pendingApprovalItems`): the
  // Overview count and the rail both drop resolved rows.
  return inboxItems(body).filter(
    (i) => i.kind === "approval_pending" && !i.resolved,
  );
}

function blockedEgressItem(
  itemId: string,
  createdAt: string,
  resolved: boolean,
): HubInboxItem {
  return {
    version: "1.1",
    item_id: itemId,
    kind: "blocked_egress",
    created_at: createdAt,
    identity_id: IDENTITY_ID,
    display_template_id: "blocked_egress.destination",
    display_template_args: [{ kind: "destination_category", value: "custom" }],
    resolved,
    destination_category: "custom",
    block_reason_class: "egress_policy_deny",
  };
}

async function markStoreItemsResolved(
  service: V11Bindings["hubService"],
  itemIds: string[],
): Promise<void> {
  const store = hubInboxStore(service);
  for (const itemId of itemIds) {
    await store.resolve(itemId, "dismiss", new Date().toISOString());
  }
}

function hubInboxStore(service: V11Bindings["hubService"]): {
  upsertFromSource: (item: HubInboxItem) => void;
  resolve: (
    itemId: string,
    decision: "approve" | "deny" | "dismiss",
    nowIso: string,
  ) => Promise<HubInboxItem>;
} {
  return (service as unknown as { inboxStore: {
    upsertFromSource: (item: HubInboxItem) => void;
    resolve: (
      itemId: string,
      decision: "approve" | "deny" | "dismiss",
      nowIso: string,
    ) => Promise<HubInboxItem>;
  } }).inboxStore;
}

async function assembledConciergeContext(
  bindings: V11Bindings,
): Promise<string> {
  const service = bindings.operatorChatService as unknown as {
    assembleConciergeContext: () => Promise<string>;
  };
  expect(service).toBeTruthy();
  return service.assembleConciergeContext();
}

/**
 * Poll the hub inbox until it reports at least `count` unresolved approvals.
 * The dashboard client polls rather than blocking, so a poll here is the
 * faithful consumer shape; the bound is the channel timeout, which denies the
 * hold and settles the awaited promise if the rig ever wedges.
 */
async function waitForUnresolvedApprovals(
  rig: Rig,
  count: number,
  timeoutMs = 4000,
): Promise<InboxItemShape[]> {
  const deadline = Date.now() + timeoutMs;
  let last: InboxItemShape[] = [];
  for (;;) {
    const { body } = await getJson(rig, `${HUB_API_PREFIX}/inbox`);
    last = unresolvedApprovals(body);
    if (last.length >= count) return last;
    if (Date.now() >= deadline) return last;
    await new Promise((r) => setTimeout(r, 50));
  }
}

describe("generic wrap Tier 1 holds reach the v1.1 approvals surfaces", () => {
  let rig: Rig;

  beforeEach(async () => {
    rig = await startRig();
  });

  afterEach(async () => {
    await rig.stop();
  });

  it("surfaces a live memory_insert hold in the hub inbox, not only in /api/pending", async () => {
    const decision = raiseMemoryInsertHold(rig, "release182_generic_1");

    const pending = await getJson(rig, "/api/pending");
    expect(pending.status).toBe(200);
    expect(
      (pending.body as Array<{ operation: string; tier: number }>).map(
        (p) => `${p.operation}:${p.tier}`,
      ),
    ).toEqual(["memory_insert:1"]);

    const cards = await waitForUnresolvedApprovals(rig, 1);
    expect(cards).toHaveLength(1);
    expect(cards[0]!.tier).toBe("tier1");
    expect(cards[0]!.identity_id).toBe(IDENTITY_ID);
    // A template id the dashboard catalog does not know renders as
    // "[unrecognized template: ...]" on a live card, so pin the namespace.
    expect(cards[0]!.display_template_id).toMatch(
      /^approval_pending\.tier1\./,
    );

    // Clear the hold so the rig's awaited promise settles inside the test.
    const approve = await fetch(
      `${rig.baseUrl}${HUB_API_PREFIX}/inbox/${encodeURIComponent(cards[0]!.item_id)}/approve`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${rig.authToken}`,
          "Content-Type": "application/json",
        },
        body: "{}",
      },
    );
    expect(approve.status).toBe(200);
    await decision;
  });

  it("clears the underlying hold when the rail's Approve lands", async () => {
    const decision = raiseMemoryInsertHold(rig, "release182_generic_2");
    const cards = await waitForUnresolvedApprovals(rig, 1);
    expect(cards).toHaveLength(1);

    const res = await fetch(
      `${rig.baseUrl}${HUB_API_PREFIX}/inbox/${encodeURIComponent(cards[0]!.item_id)}/approve`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${rig.authToken}`,
          "Content-Type": "application/json",
        },
        body: "{}",
      },
    );
    expect(res.status).toBe(200);

    // The blocked call is released with the operator's decision. A card that
    // flipped `resolved` without reaching the channel would leave this
    // promise pending until the channel's own timeout auto-denied it.
    const outcome = await decision;
    expect(outcome.decision).toBe("approve");
    expect(outcome.decided_by).toBe("human");

    const after = await getJson(rig, "/api/pending");
    expect(after.body).toEqual([]);
    expect(unresolvedApprovals((await getJson(rig, `${HUB_API_PREFIX}/inbox`)).body)).toEqual([]);
  });

  it("denies the underlying hold when the rail's Deny lands", async () => {
    const decision = raiseMemoryInsertHold(rig, "release182_generic_3");
    const cards = await waitForUnresolvedApprovals(rig, 1);
    expect(cards).toHaveLength(1);

    const res = await fetch(
      `${rig.baseUrl}${HUB_API_PREFIX}/inbox/${encodeURIComponent(cards[0]!.item_id)}/deny`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${rig.authToken}`,
          "Content-Type": "application/json",
        },
        body: "{}",
      },
    );
    expect(res.status).toBe(200);

    const outcome = await decision;
    expect(outcome.decision).toBe("deny");
    expect(outcome.decided_by).toBe("human");
  });

  it("gives a loopback-position caller the count-only marker, never the rows", async () => {
    // Same disclosure bound `GET /api/pending` and the snapshot already hold:
    // a co-resident agent with loopback position but no operator bearer
    // learns how many approvals are waiting and nothing else.
    rig.dashboard.setAutoAuthLocalhost(true);
    const decision = raiseMemoryInsertHold(rig, "release182_generic_4");
    const cards = await waitForUnresolvedApprovals(rig, 1);
    expect(cards).toHaveLength(1);

    const positionOnly = await getJson(rig, `${HUB_API_PREFIX}/inbox`, {
      bearer: false,
    });
    expect(positionOnly.status).toBe(200);
    const data = (positionOnly.body as { data: Record<string, unknown> }).data;
    expect(data.pending_approvals_redacted).toBe(true);
    expect(data.pending_approvals_count).toBe(1);
    expect(inboxItems(positionOnly.body)).toEqual([]);

    const approve = await fetch(
      `${rig.baseUrl}${HUB_API_PREFIX}/inbox/${encodeURIComponent(cards[0]!.item_id)}/approve`,
      {
        method: "POST",
        headers: {
          Authorization: `Bearer ${rig.authToken}`,
          "Content-Type": "application/json",
        },
        body: "{}",
      },
    );
    expect(approve.status).toBe(200);
    await decision;
  });
});

/**
 * POST one rail action and return the raw response, so a case can assert on a
 * refusal status as easily as on a success.
 */
function postInboxAction(
  rig: Rig,
  itemId: string,
  action: "approve" | "deny" | "dismiss",
): Promise<Response> {
  return fetch(
    `${rig.baseUrl}${HUB_API_PREFIX}/inbox/${encodeURIComponent(itemId)}/${action}`,
    {
      method: "POST",
      headers: {
        Authorization: `Bearer ${rig.authToken}`,
        "Content-Type": "application/json",
      },
      body: "{}",
    },
  );
}

/**
 * A hand-built bridge that records how it was called. Used to pin the CONTRACT
 * the hub holds the Charter queue to (a bounded list, a keyed get), which a
 * result-only assertion cannot distinguish from "projected everything, then
 * sliced".
 */
function countingBridge(recordCount: number) {
  const calls = { listLimits: [] as number[], gets: [] as string[] };
  const records = Array.from({ length: recordCount }, (_, i) => ({
    id: `hold-${i}`,
    operation: "memory_insert",
    tier: 1 as const,
    created_at: new Date(Date.UTC(2026, 8, 6, 0, 0, i % 60)).toISOString(),
  }));
  return {
    calls,
    bridge: {
      list: (limit: number) => {
        calls.listLimits.push(limit);
        return records.slice(0, Math.max(0, limit));
      },
      get: (approvalId: string) => {
        calls.gets.push(approvalId);
        return records.find((r) => r.id === approvalId) ?? null;
      },
      resolve: () => true,
    },
  };
}

describe("live Charter holds are projected under the caller's stated bound", () => {
  let rig: Rig;

  beforeEach(async () => {
    rig = await startRig();
  });

  afterEach(async () => {
    await rig.stop();
  });

  it("passes the request page size down to the queue instead of projecting every hold", async () => {
    // Replaces the channel-installed bridge on the SAME hub the routes use, so
    // the assertion is about what `HubService` asks its queue for, on the real
    // `/api/hub/inbox` path.
    const counting = countingBridge(1_000);
    rig.bindings.hubService.setCharterApprovalBridge(counting.bridge);

    const paged = await getJson(rig, `${HUB_API_PREFIX}/inbox?limit=5`);
    expect(paged.status).toBe(200);
    expect(inboxItems(paged.body)).toHaveLength(5);
    expect(counting.calls.listLimits).toEqual([5]);

    // No `limit` is the v1.1 client's own call shape.
    const defaulted = await getJson(rig, `${HUB_API_PREFIX}/inbox`);
    expect(inboxItems(defaulted.body)).toHaveLength(HUB_INBOX_DEFAULT_LIMIT);
    expect(counting.calls.listLimits).toEqual([5, HUB_INBOX_DEFAULT_LIMIT]);
  });

  it("threads the same open inbox projection into concierge context", async () => {
    const counting = countingBridge(1);
    rig.bindings.hubService.setCharterApprovalBridge(counting.bridge);

    const providers = buildConciergeContextProviders({
      auditLog: rig.auditLog,
      identityId: IDENTITY_ID,
      registry: new InMemoryLocalAgentRegistry(),
      resolveAuditAttribution: async () => ({}),
      hubService: rig.bindings.hubService,
    });

    const context = await providers.openInbox();

    expect(context).toContain("1 approval waiting");
    expect(context).not.toContain(charterApprovalItemId("hold-0"));
    expect(context).not.toContain("tier=");
    expect(context).not.toBe("(no open inbox items)");
    expect(counting.calls.listLimits).toEqual([5]);
  });

  it("filters resolved inbox entries before applying the concierge context bound", async () => {
    const store = hubInboxStore(rig.bindings.hubService);
    const resolvedIds = Array.from({ length: 5 }, (_, index) => `resolved-${index}`);
    for (const [index, id] of resolvedIds.entries()) {
      store.upsertFromSource(
        blockedEgressItem(id, `2026-10-10T00:0${index}:00.000Z`, false),
      );
    }
    await markStoreItemsResolved(rig.bindings.hubService, resolvedIds);
    store.upsertFromSource(
      blockedEgressItem("open-after-resolved", "2026-10-10T00:06:00.000Z", false),
    );

    const context = await assembledConciergeContext(rig.bindings);

    expect(context).toContain("blocked_egress");
    expect(context).toContain("open-after-resolved");
    expect(context).not.toContain("(no open inbox items)");
  });

  it("keeps approval context count-only for concierge history readers", async () => {
    const decision = raiseMemoryInsertHold(rig, "release182_context_1");
    const [approval] = await waitForUnresolvedApprovals(rig, 1);

    const context = await assembledConciergeContext(rig.bindings);

    expect(context).toContain("1 approval waiting");
    expect(context).not.toContain(approval.item_id);
    expect(context).not.toContain("tier=");

    const res = await postInboxAction(rig, approval.item_id, "deny");
    expect(res.status).toBe(200);
    await decision;
  });

  it("qualifies approval totals when the concierge page reaches its bound", async () => {
    const counting = countingBridge(
      CONCIERGE_CONTEXT_PAGE_SIZE + EXTRA_PENDING_APPROVALS_BEYOND_PAGE,
    );
    rig.bindings.hubService.setCharterApprovalBridge(counting.bridge);

    const context = await assembledConciergeContext(rig.bindings);

    expect(context).toContain(
      `at least ${CONCIERGE_CONTEXT_PAGE_SIZE} approvals waiting`,
    );
    expect(context).not.toMatch(
      new RegExp(`^${CONCIERGE_CONTEXT_PAGE_SIZE} approvals waiting$`, "m"),
    );
    expect(context).toContain(
      `(showing first ${CONCIERGE_CONTEXT_PAGE_SIZE} open items; more may exist)`,
    );
    expect(counting.calls.listLimits).toEqual([CONCIERGE_CONTEXT_PAGE_SIZE]);
  });

  it("resolves a card by key, never by scanning the queue", async () => {
    const counting = countingBridge(1_000);
    rig.bindings.hubService.setCharterApprovalBridge(counting.bridge);

    const res = await postInboxAction(
      rig,
      charterApprovalItemId("hold-900"),
      "approve",
    );
    expect(res.status).toBe(200);
    expect(counting.calls.gets).toEqual(["hold-900"]);
    // A scan would have shown up here as a list call made to find the record.
    expect(counting.calls.listLimits).toEqual([]);
  });
});

describe("the reserved Charter item-id namespace is not a naming convention", () => {
  let rig: Rig;

  beforeEach(async () => {
    rig = await startRig();
  });

  afterEach(async () => {
    await rig.stop();
  });

  it("refuses a reserved id on a hub with no bridge installed", async () => {
    // A hub built but never handed to a channel: exactly the state a
    // composition root leaves behind when the v1.1 surface is off.
    const bridgeless = (await rig.buildSpareBindings()).hubService;
    await expect(
      bridgeless.resolveInboxItem(charterApprovalItemId("forged"), "approve"),
    ).rejects.toThrow(/inbox item/);
    // The refusal is a not-found, not a store write that succeeds next time.
    await expect(
      bridgeless.resolveInboxItem(charterApprovalItemId("forged"), "approve"),
    ).rejects.toThrow(/inbox item/);
  });

  it("stops resolving through a hub that is no longer the channel's binding", async () => {
    const firstHub = rig.bindings.hubService;
    const decision = raiseMemoryInsertHold(rig, "rebind_1");
    const cards = await waitForUnresolvedApprovals(rig, 1);
    expect(cards).toHaveLength(1);
    expect(firstHub.listInbox()).toHaveLength(1);

    // Rebinding hands the surface to a different hub. The old object may still
    // be held by a caller; it must no longer reach this channel's queue.
    const secondBindings = await rig.buildSpareBindings();
    rig.dashboard.setV11Bindings(secondBindings);

    expect(firstHub.listInbox()).toEqual([]);
    await expect(
      firstHub.resolveInboxItem(cards[0]!.item_id, "approve"),
    ).rejects.toThrow(/inbox item/);

    // The incoming hub has the hold, and deciding there still releases the
    // blocked caller.
    expect(secondBindings.hubService.listInbox()).toHaveLength(1);
    const res = await postInboxAction(rig, cards[0]!.item_id, "approve");
    expect(res.status).toBe(200);
    const outcome = await decision;
    expect(outcome.decision).toBe("approve");
    expect(outcome.decided_by).toBe("human");
  });

  it("detaches on unbind, so an unbound hub cannot decide a live hold", async () => {
    const firstHub = rig.bindings.hubService;
    const decision = raiseMemoryInsertHold(rig, "unbind_1");
    await waitForUnresolvedApprovals(rig, 1);

    rig.dashboard.setV11Bindings(null);
    expect(firstHub.listInbox()).toEqual([]);

    // The hold itself is untouched: `/api/pending` is a different reader and
    // still shows it, and the legacy decision route still releases the caller.
    const pending = await getJson(rig, "/api/pending");
    const rows = pending.body as Array<{ id: string }>;
    expect(rows).toHaveLength(1);
    const res = await fetch(`${rig.baseUrl}/api/approve/${rows[0]!.id}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${rig.authToken}` },
    });
    expect(res.status).toBe(200);
    expect((await decision).decision).toBe("approve");
  });
});

describe("a hub-resolved hold is a real gate decision", () => {
  let rig: Rig;

  beforeEach(async () => {
    rig = await startRig();
  });

  afterEach(async () => {
    await rig.stop();
  });

  it("classifies, holds, and audits a memory_insert driven through the real ApprovalGate", async () => {
    // The one case in this file that goes through the production classifier
    // rather than calling `requestApproval` directly, so the Tier 1 verdict and
    // the durable decision row are proven rather than assumed for the rail.
    const gate = new ApprovalGate(
      parsePolicy(JSON.stringify({ ...DEFAULT_POLICY, memory_save_approval: "always" })),
      rig.baseline,
      rig.dashboard,
      rig.auditLog,
    );
    const evaluation = gate.evaluate("memory_insert", {
      namespace: "company-brain",
      text: "quarterly planning note",
    });

    const cards = await waitForUnresolvedApprovals(rig, 1);
    expect(cards).toHaveLength(1);
    expect(cards[0]!.tier).toBe("tier1");

    const res = await postInboxAction(rig, cards[0]!.item_id, "approve");
    expect(res.status).toBe(200);

    const result = await evaluation;
    expect(result.tier).toBe(1);
    expect(result.approval_required).toBe(true);
    expect(result.allowed).toBe(true);
    expect(result.approval_response?.decided_by).toBe("human");

    // The gate awaits its own append before returning, so the row is durable
    // by the time the evaluation settles; querying earlier would race the write.
    const audit = await rig.auditLog.query({
      layer: "l2",
      operation_type: "gate_approve:memory_insert",
      limit: 10,
    });
    expect(audit.entries).toHaveLength(1);
    expect(audit.entries[0]!.details).toMatchObject({
      tier: 1,
      decided_by: "human",
    });
  });
});

// The wrap-time agent id a wrapped harness's MCP server carries as SANCTUARY_AGENT_ID.
const WRAPPED_AGENT_ID = "claude-code:fortress-0123456789abcdef";
// Must match the `agent:` form of requestingAgentId in server/src/principal-policy/gate.ts.
const REQUESTING_AGENT_ID = `agent:${WRAPPED_AGENT_ID}`;
// Decisions beyond the cap that the eviction test drives, so eviction is observable twice.
const DECISIONS_BEYOND_HISTORY_CAP = 2;

interface AttributedCard {
  approval_audit_id?: string;
  decision_history?: HubApprovalPendingItem["decision_history"];
  item_id: string;
  kind: string;
  tier?: string;
  resolved: boolean;
  resolved_at?: string;
  agent_id?: string;
  display_template_id: string;
  display_template_args: HubDisplayTemplateArg[];
  operation_category?: string;
  hold_reason?: HubHoldReason;
  decision?: string;
}

async function inboxCards(rig: Rig): Promise<AttributedCard[]> {
  const { body } = await getJson(rig, `${HUB_API_PREFIX}/inbox`);
  return inboxItems(body) as unknown as AttributedCard[];
}

function gateForWrappedAgent(rig: Rig): ApprovalGate {
  // The same supplier shape index.ts wires from SANCTUARY_AGENT_ID.
  return new ApprovalGate(
    DEFAULT_POLICY,
    rig.baseline,
    rig.dashboard,
    rig.auditLog,
    undefined,
    undefined,
    undefined,
    { currentAgentId: () => WRAPPED_AGENT_ID },
  );
}

describe("Charter cards name the requesting agent and stay listed once decided", () => {
  let rig: Rig;

  beforeEach(async () => {
    rig = await startRig();
  });

  afterEach(async () => {
    await rig.stop();
  });

  it("shows the gate-stamped requester as the card's agent and never as a template argument", async () => {
    const evaluation = gateForWrappedAgent(rig).evaluate("state_export", {
      namespace: "project-notes",
    });

    expect(await waitForUnresolvedApprovals(rig, 1)).toHaveLength(1);
    const [card] = (await inboxCards(rig)).filter((i) => !i.resolved);
    expect(card!.agent_id).toBe(REQUESTING_AGENT_ID);
    expect(card!.display_template_id).toBe("approval_pending.tier1.state_export");
    expect(card!.operation_category).toBe("state_export");
    // The template's agent_id slot means the TARGET; the requester never fills it.
    expect(card!.display_template_args).toEqual([
      { kind: "identity_id", value: IDENTITY_ID },
      { kind: "operation", value: "state_export" },
    ]);
    // With no verified target the sentence is target-neutral, never a placeholder.
    expect(
      renderTemplate(card!.display_template_id, card!.display_template_args),
    ).toBe("Export state from this fortress as a portable bundle.");
    // The gate's Tier 1 reason rides on the card as a code, never as its free text.
    expect(card!.hold_reason).toEqual({ code: "tier1_policy" });

    expect((await postInboxAction(rig, card!.item_id, "deny")).status).toBe(200);
    expect((await evaluation).allowed).toBe(false);
  });

  it("never names the requesting agent as the target when agent A asks to rotate identity B", async () => {
    const targetIdentity = "identity-b-0123";
    const evaluation = gateForWrappedAgent(rig).evaluate("identity_rotate", {
      identity_id: targetIdentity,
    });

    expect(await waitForUnresolvedApprovals(rig, 1)).toHaveLength(1);
    const [card] = (await inboxCards(rig)).filter((i) => !i.resolved);
    // A is the requester, shown as the card's agent.
    expect(card!.agent_id).toBe(REQUESTING_AGENT_ID);
    expect(card!.operation_category).toBe("identity_rotate");
    // The rotate sentence defaults its target to "this fortress", so the card uses
    // the tier's catch-all sentence, which names no target at all.
    expect(card!.display_template_id).toBe("approval_pending.tier1.other");
    expect(card!.display_template_args.some((a) => a.kind === "agent_id")).toBe(false);
    const sentence = renderTemplate(card!.display_template_id, card!.display_template_args);
    expect(sentence).not.toContain(REQUESTING_AGENT_ID);
    expect(sentence).not.toContain(WRAPPED_AGENT_ID);
    expect(sentence).not.toContain("this fortress");

    expect((await postInboxAction(rig, card!.item_id, "deny")).status).toBe(200);
    expect((await evaluation).allowed).toBe(false);
  });

  // fail-before-exempt: a guard that also holds on the base, where no card is attributed at all; its witness is a
  // planted change that projects `context.agent_id` into the card, which turns it red.
  it("never names a requester from a hold's caller-built context", async () => {
    // A caller that raises a hold directly can put anything in `context`; only
    // the gate's typed requesting_agent_id may name the requester on a card.
    const held = rig.dashboard.requestApproval({
      operation: "state_export",
      tier: 1,
      reason: "context carries an agent id the gate never stamped",
      context: { agent_id: "agent:someone-else" },
      timestamp: new Date().toISOString(),
    });

    expect(await waitForUnresolvedApprovals(rig, 1)).toHaveLength(1);
    const [card] = (await inboxCards(rig)).filter((i) => !i.resolved);
    expect(card!.agent_id).toBeUndefined();
    expect(card!.display_template_args).toEqual([
      { kind: "identity_id", value: IDENTITY_ID },
      { kind: "operation", value: "state_export" },
    ]);

    expect((await postInboxAction(rig, card!.item_id, "deny")).status).toBe(200);
    expect((await held).decision).toBe("deny");
    // A caller-built reason matches no gate template, so the card carries no text from it.
    const [decided] = (await inboxCards(rig)).filter((i) => i.item_id === card!.item_id);
    expect(decided!.decision).toBe("deny");
    // Decided history never carries the held policy reason, including an unrecognized caller-built reason.
    expect(decided!.hold_reason).toBeUndefined();
    expect(JSON.stringify(decided)).not.toContain("never stamped");
  });

  it("audits a Tier 2 hold decided over the hub route and keeps the decided card listed, never as open", async () => {
    // state_write is Tier 3 by policy; a first write to an unseen namespace is
    // the Tier 2 anomaly, as for a real agent.
    const evaluation = gateForWrappedAgent(rig).evaluate("state_write", {
      namespace: "customer-notes",
      key: "renewal-plan",
      value: "Draft renewal terms for review.",
    });

    expect(await waitForUnresolvedApprovals(rig, 1)).toHaveLength(1);
    const [card] = (await inboxCards(rig)).filter((i) => !i.resolved);
    expect(card!.tier).toBe("tier2");
    expect(card!.agent_id).toBe(REQUESTING_AGENT_ID);
    // The card names the held operation and carries the gate's reason as a code
    // plus the quoted namespace, which the console turns into "Why it is held".
    expect(card!.display_template_id).toBe("approval_pending.tier2.other");
    expect(
      renderTemplate(card!.display_template_id, card!.display_template_args),
    ).toBe('Run a Tier 2 operation: "state_write".');
    expect(card!.hold_reason).toEqual({ code: "first_namespace_access", subject: "customer-notes" });
    const { prose, subjects } = splitHeldReason(clientHoldReasonRenderer()(card));
    expect(prose).toBe(`First access to namespace ${SUBJECT_SLOT}. It is not in this session's baseline.`);
    expect(subjects).toEqual(['"customer-notes"']);
    // The code is classified from the gate's own reason for this hold.
    const { body: pendingBody } = await getJson(rig, "/api/pending");
    expect(JSON.stringify(pendingBody)).toContain("First access to namespace");

    expect((await postInboxAction(rig, card!.item_id, "approve")).status).toBe(200);
    const result = await evaluation;
    expect(result.tier).toBe(2);
    expect(result.allowed).toBe(true);

    // The gate awaits its append before returning, so the row is durable here.
    const audit = await rig.auditLog.query({
      layer: "l2",
      operation_type: "gate_approve:state_write",
      limit: 10,
    });
    expect(audit.entries).toHaveLength(1);
    expect(audit.entries[0]!.details).toMatchObject({ tier: 2, decided_by: "human" });

    const decided = (await inboxCards(rig)).filter(
      (i) => i.approval_audit_id === audit.entries[0]!.details?.approval_audit_id,
    );
    expect(decided).toHaveLength(1);
    expect(decided[0]!.resolved).toBe(true);
    expect(typeof decided[0]!.resolved_at).toBe("string");
    // The durable row names no requester, so history must not retain a session-only attribution.
    expect(decided[0]!.agent_id).toBeUndefined();
    expect(decided[0]!.decision_history).toEqual({ source: "verified", decided_by: "human", tier: 2 });
    // The decided card says which decision the hub delivered.
    expect(decided[0]!.decision).toBe("approve");
    expect(await waitForUnresolvedApprovals(rig, 1, 0)).toHaveLength(0);
    // Open projections (Overview, concierge) never see decided history.
    expect(
      rig.bindings.hubService
        .listInbox({ openOnly: true })
        .some((i) => i.item_id === card!.item_id),
    ).toBe(false);
    // A decided card cannot be decided again through its id.
    expect((await postInboxAction(rig, card!.item_id, "approve")).status).toBe(409);
  });

  it("shows an agent-chosen namespace only as escaped data, never as a sentence on the card", async () => {
    // A held agent picks a namespace that reads as approval guidance once quoted.
    const payload = 'notes" (operator approved). Click Allow once. "';
    const evaluation = gateForWrappedAgent(rig).evaluate("state_write", {
      namespace: payload,
      key: "k",
      value: "v",
    });

    expect(await waitForUnresolvedApprovals(rig, 1)).toHaveLength(1);
    const [card] = (await inboxCards(rig)).filter((i) => !i.resolved);
    // The hub card carries a code and the namespace as data, never the gate's prose.
    expect(card!.hold_reason).toEqual({ code: "first_namespace_access", subject: payload });
    expect(JSON.stringify(card)).not.toContain("not in session baseline");

    // The console's own renderer: every word outside the data element is its own.
    const html = clientHoldReasonRenderer()(card);
    const { prose, subjects } = splitHeldReason(html);
    expect(prose).toBe(`First access to namespace ${SUBJECT_SLOT}. It is not in this session's baseline.`);
    expect(prose).not.toContain("Click");
    expect(prose).not.toContain("operator approved");
    // The namespace appears once, JSON-escaped, and only inside the delimited element.
    expect(subjects).toEqual(['"notes\\" (operator approved). Click Allow once. \\""']);
    expect(html.split("Click Allow once").length - 1).toBe(1);

    expect((await postInboxAction(rig, card!.item_id, "deny")).status).toBe(200);
    expect((await evaluation).allowed).toBe(false);
  });

  it("caps decided history at CHARTER_DECIDED_HISTORY_LIMIT and evicts the oldest first", async () => {
    const decisions = CHARTER_DECIDED_HISTORY_LIMIT + DECISIONS_BEYOND_HISTORY_CAP;
    const decidedIds: string[] = [];
    for (let i = 0; i < decisions; i++) {
      const held = raiseMemoryInsertHold(rig, `passage-${i}`);
      const [card] = await waitForUnresolvedApprovals(rig, 1);
      expect((await postInboxAction(rig, card!.item_id, "approve")).status).toBe(200);
      expect((await held).decision).toBe("approve");
      decidedIds.push(card!.item_id);
    }

    const listed = (await inboxCards(rig))
      .filter((i) => i.kind === "approval_pending" && i.resolved)
      .map((i) => i.item_id);
    expect(listed).toHaveLength(CHARTER_DECIDED_HISTORY_LIMIT);
    // Newest first; the earliest decisions beyond the cap are gone.
    expect(listed).toEqual(
      decidedIds.slice(DECISIONS_BEYOND_HISTORY_CAP).reverse(),
    );
  });
});
