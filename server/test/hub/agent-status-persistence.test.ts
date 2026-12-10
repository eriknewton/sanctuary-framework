import { describe, expect, it, vi } from "vitest";
import { readFile, writeFile } from "node:fs/promises";
import { writeFileSync } from "node:fs";
import { createTempFortress } from "../helpers/temp-fortress.js";
import { localAgentsFilePath, readPersistedLocalAgentsStrict, writePersistedLocalAgents } from "../../src/hub/agent-registry-persistence.js";
import { readLockdownStatus } from "../../src/lockdown/status.js";
import { randomBytes } from "node:crypto";
import { AuditLog } from "../../src/operational/audit-log.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { HubService, InMemoryLocalAgentRegistry } from "../../src/hub/index.js";
import { HubConflictError } from "../../src/hub/errors.js";
import type { HubAgentStatus } from "../../src/contracts/v1.1/constants.js";
import { buildLocalAgentRecord } from "../../src/wrap/cli.js";
import { HUB_ROSTER_ROW_CHAIN_CAP, type HubAgentControlAction } from "../../src/hub/constants.js";
import type { HubStreamPublisher } from "../../src/hub/types.js";
import { renderTemplate } from "../../src/dashboard/v1_1/templates.js";
async function rig(storagePath?: string, streamPublisher?: HubStreamPublisher) { // Fixture observations follow completed custody writes.
  const record = buildLocalAgentRecord({ storagePath: "/fixture", platform: "hermes" });
  record.capabilities = { ...record.capabilities, can_lockdown: true, can_pause: true, can_resume: true, can_restart: true };
  let disk = [structuredClone(record)], fail = false;
  if (storagePath) await writePersistedLocalAgents(storagePath, disk); // Fixture observations follow completed custody writes.
  const read = () => {
    if (!storagePath) return structuredClone(disk);
    const result = readPersistedLocalAgentsStrict(storagePath);
    if (result.status !== "ok") throw new Error("unreadable");
    return result.agents;
  };
  const bind = vi.fn(async (_agentId: string, _templateId: string) => {});
  const registry = new InMemoryLocalAgentRegistry([record]);
  const auditLog = new AuditLog(new MemoryStorage(), randomBytes(32)); // AES-256 key, in memory only.
  const writer = vi.fn(async (records: typeof disk) => { // Fixture observations follow completed custody writes.
    if (fail) throw new Error("write failure");
    if (storagePath) await writePersistedLocalAgents(storagePath, records); // Fixture observations follow completed custody writes.
    disk = structuredClone(records);
  });
  const controller = { supports: () => true, pause: async (): Promise<HubAgentStatus> => "paused", resume: async (): Promise<HubAgentStatus> => "active", restart: async (): Promise<HubAgentStatus> => "error",
    unwrap: async (): Promise<HubAgentStatus> => "unwrapping", lockdown: async (_agentId?: string): Promise<HubAgentStatus> => "locked_down",
    liftLockdown: async () => ({ outcome: "restored" as const, new_status: "active" as const, reload_confirmed: true, restored_rule_ids: [], removed_rule_ids: [] }),
    bindPolicy: async () => {}, bindChannelTemplate: bind };
  const service = new HubService({ identityId: record.identity_id, fortressId: "fixture", agentRegistry: registry,
    ...(streamPublisher ? { streamPublisher } : {}),
    readPersistedLocalAgents: read, writePersistedLocalAgents: writer,
    agentController: controller,
    inboxSources: { listPendingApprovals: () => [], listRecentBlockedEgress: () => [], listRecentPrivacyEvents: () => [], listActiveBudgetWarnings: () => [], listActiveRecoveryPrompts: () => [], listRecentAgentErrors: () => [] },
    activitySources: { auditLog, identityId: record.identity_id }, policyBudgetSources: { listPolicySummaries: () => [], listBudgetSummaries: () => [] },
  });
  return { service, record, registry, writer, bind, auditLog, controller, get disk() { return storagePath ? read() : disk; }, async setDisk(records: typeof disk) { disk = records; if (storagePath) await writePersistedLocalAgents(storagePath, records); }, fail(value: boolean) { fail = value; }, // Fixture observations follow completed custody writes.
    async control(action: HubAgentControlAction) {
      const result = await service.controlAgent(record.agent_id, action);
      if ("inbox_item_id" in result) await service.resolveInboxItem(result.inbox_item_id, "approve");
    } };
}
describe("roster status persistence at the applied-control boundary", () => {
  it.each<[HubAgentControlAction, HubAgentStatus]>([["pause", "paused"], ["resume", "active"], ["restart", "error"], ["unwrap", "unwrapping"], ["lockdown", "locked_down"], ["lockdown_lift", "active"]])
    ("persists %s while preserving the latest enrollment fields", async (action, status) => {
      const f = await rig(); if (action === "lockdown_lift") await f.control("lockdown"); // Fixture observations follow completed custody writes.
      const concurrent = { ...structuredClone(f.record), agent_id: "concurrent", policy_id: "new-policy" };
      f.setDisk([{ ...f.disk[0], harness_version: "concurrent-change" }, concurrent]);
      const before = structuredClone(f.disk);
      await f.control(action);
      const expected = { ...before[0], status, status_reason_class: ["lockdown", "unwrap"].includes(action) ? "operator_lockdown" : undefined };
      if (expected.status_reason_class === undefined) delete expected.status_reason_class;
      expect(f.disk).toEqual([expected, concurrent]);
      expect(f.service.listAgents().find(row => row.agent_id === f.record.agent_id)?.status).toBe(status);
      f.disk[0].status = "active";
      expect(f.service.listAgents().find(row => row.agent_id === f.record.agent_id)?.status).toBe("active");
    });
  it("persists fortress lockdown for every owned roster member", async () => {
    const f = await rig(); // Fixture observations follow completed custody writes.
    const result = f.service.enqueueFortressLockdown();
    await f.service.resolveInboxItem(result.inbox_item_id, "approve");
    expect(f.disk[0].status).toBe("locked_down");
  });
  it("bounds failed-write overrides by the roster and evicts on disappearance or successful control", async () => {
    const f = await rig(); f.fail(true); // Fixture observations follow completed custody writes.
    for (let wave = 0; wave < 20; wave++) { await f.control("pause"); expect(f.service.listAgents()[0].status).toBe("paused"); }
    const retained = (f.service as unknown as { failedStatusWrites: Map<string, HubAgentStatus> }).failedStatusWrites;
    expect(retained.size).toBe(1);
    f.setDisk([]); f.service.listAgents(); expect(retained.size).toBe(0);
    f.setDisk([structuredClone(f.record)]); f.service.listAgents(); await f.control("pause");
    f.fail(false); await f.control("resume"); expect(retained.size).toBe(0);
    expect(f.service.listAgents()[0].status).toBe("active");
  });
});

it("removes a cleared reason from the failed-write overlay after refresh", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  await f.control("lockdown"); f.fail(true);
  await f.control("lockdown_lift");
  f.service.listAgents();
  expect(f.registry.get(f.record.agent_id)).not.toHaveProperty("status_reason_class");
  expect(f.registry.get(f.record.agent_id)?.status).toBe("active");
});
it("template approval writes, binds, publishes the registry, then records engagement while preserving enrollment", async () => {
  const fortress = await createTempFortress("template-success");
  try {
    const f = await rig(fortress.storagePath); // Fixture observations follow completed custody writes.
    const old = structuredClone(f.record);
    const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
    const skipped = { ...structuredClone(f.record), agent_id: "skipped", identity_id: undefined } as unknown as typeof f.record;
    const concurrent = { ...structuredClone(f.record), agent_id: "concurrent" };
    await f.setDisk([{ ...f.disk[0], harness_version: "concurrent-change" }, skipped, concurrent]); // Fixture observations follow completed custody writes.
    const expected = [{ ...f.record, harness_version: "concurrent-change", channel_template_id: "request-approve-act", policy_id: queued.compiled_policy_id }, skipped, concurrent];
    const order: string[] = [];
    f.bind.mockImplementation(async () => {
      expect(f.disk).toEqual(expected);
      // PREPARE projected the owned row it read (the concurrent enrollment change); the pair is not published yet.
      expect(f.registry.get(f.record.agent_id)).toEqual({ ...old, harness_version: "concurrent-change" });
      order.push("bind");
    });
    const write = f.writer.getMockImplementation()!;
    f.writer.mockImplementation(async records => { await write(records); order.push("write"); }); // Fixture observations follow completed custody writes.
    const updateTemplate = f.registry.updateChannelTemplateBinding.bind(f.registry);
    vi.spyOn(f.registry, "updateChannelTemplateBinding").mockImplementation((...args) => {
      order.push("registry-template"); return updateTemplate(...args);
    });
    const updatePolicy = f.registry.updatePolicyBinding.bind(f.registry);
    vi.spyOn(f.registry, "updatePolicyBinding").mockImplementation((...args) => {
      order.push("registry-policy"); return updatePolicy(...args);
    });
    const append = f.auditLog.append.bind(f.auditLog);
    vi.spyOn(f.auditLog, "append").mockImplementation((...args) => {
      if (args[1] === "agent_policy_change_engaged") {
        expect(f.registry.get(f.record.agent_id)).toMatchObject({ channel_template_id: "request-approve-act", policy_id: queued.compiled_policy_id });
        order.push("engaged");
      }
      return append(...args);
    });
    await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
    await f.auditLog.flush();
    expect(f.disk).toEqual(expected);
    expect(order).toEqual(["write", "bind", "registry-template", "registry-policy", "engaged"]);
    expect((await f.auditLog.query({})).entries.filter(row => row.operation === "agent_policy_change_engaged")).toHaveLength(1);
  } finally { await fortress.cleanup(); }
});
it.each(["read", "write"] as const)("template approval retains the old registry and audits a %s failure", async failure => {
  const fortress = await createTempFortress("template-persistence");
  try {
    const f = await rig(); // Fixture observations follow completed custody writes.
    // The lockdown is saved to the roster the way production saves it, so the file and the registry agree on it.
    await f.control("lockdown");
    const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
    const old = structuredClone(f.registry.get(f.record.agent_id)!);
    const internals = f.service as unknown as { deps: { readPersistedLocalAgents: () => typeof f.disk } };
    await writePersistedLocalAgents(fortress.storagePath, f.disk); // Fixture observations follow completed custody writes.
    if (failure === "read") await writeFile(localAgentsFilePath(fortress.storagePath), "{");
    else f.fail(true);
    internals.deps.readPersistedLocalAgents = () => {
      const read = readPersistedLocalAgentsStrict(fortress.storagePath);
      if (read.status !== "ok") throw new Error("unreadable");
      return read.agents;
    };
    const fileBefore = await readFile(localAgentsFilePath(fortress.storagePath), "utf8");
    await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow();
    expect(await readFile(localAgentsFilePath(fortress.storagePath), "utf8")).toBe(fileBefore);
    expect(f.bind).not.toHaveBeenCalled();
    // The binding and status the registry carries are unchanged (a write failure's PREPARE read re-projected the row).
    const carried = (row: typeof old | null) => ({ status: row?.status, policy_id: row?.policy_id, channel_template_id: row?.channel_template_id });
    expect(carried(f.registry.get(f.record.agent_id))).toEqual(carried(old));
    expect(old.status).toBe("locked_down");
    if (failure === "read") expect(f.writer).toHaveBeenCalledOnce(); // Only the lockdown's own save.
    await f.auditLog.flush();
    const entries = (await f.auditLog.query({})).entries;
    expect(entries.filter(row => row.operation === "agent_status_persistence_failed")).toMatchObject([
      { identity_id: f.record.identity_id, details: { agent_id: f.record.agent_id, status: old.status } },
    ]);
    expect(entries.some(row => row.operation === "agent_policy_change_engaged")).toBe(false);
  } finally { await fortress.cleanup(); }
});
it("preserves the disk reason when a failed-write overlay omits the reason field", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  await f.control("lockdown");
  const overlays = (f.service as unknown as { failedStatusWrites: Map<string, { status: HubAgentStatus }> }).failedStatusWrites;
  overlays.set(f.record.agent_id, { status: "paused" });
  f.service.listAgents();
  expect(f.registry.get(f.record.agent_id)).toMatchObject({ status: "paused", status_reason_class: "operator_lockdown" });
});

it.each(["removed", "foreign"] as const)("template approval refuses a %s enrollment without changing file or live control", async state => {
  const fortress = await createTempFortress("template-no-match");
  try {
    const f = await rig(fortress.storagePath); // Fixture observations follow completed custody writes.
    const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
    await f.setDisk(state === "removed" ? [] : [{ ...f.record, identity_id: "fortress:/other" }]); // Fixture observations follow completed custody writes.
    // Neither is on this operator's dashboard.
    expect(f.service.listAgents()).toEqual([]);
    const old = structuredClone(f.registry.get(f.record.agent_id));
    expect(old).not.toBeNull();
    const fileBefore = await readFile(localAgentsFilePath(fortress.storagePath), "utf8");
    await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("Agent roster binding unavailable");
    expect(await readFile(localAgentsFilePath(fortress.storagePath), "utf8")).toBe(fileBefore);
    expect(f.writer).not.toHaveBeenCalled();
    expect(f.bind).not.toHaveBeenCalled();
    expect(f.registry.get(f.record.agent_id)).toEqual(old);
    await f.auditLog.flush();
    const entries = (await f.auditLog.query({})).entries;
    expect(entries.filter(row => row.operation === "agent_status_persistence_failed")).toMatchObject([
      { identity_id: f.record.identity_id, details: { agent_id: f.record.agent_id, status: old!.status } },
    ]);
    expect(entries.some(row => row.operation === "agent_policy_change_engaged")).toBe(false);
  } finally { await fortress.cleanup(); }
});

it.each(["absent", "present"] as const)("template bind failure restores the %s previous binding and records the current status", async binding => {
  const fortress = await createTempFortress("template-bind-failure");
  try {
    const f = await rig(fortress.storagePath); // Fixture observations follow completed custody writes.
    const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
    const prior = { ...f.disk[0], policy_id: "latest-policy" };
    if (binding === "absent") delete prior.channel_template_id;
    else prior.channel_template_id = "observe-only";
    await f.setDisk([prior]); // Fixture observations follow completed custody writes.
    f.bind.mockImplementation(async () => {
      expect(f.disk[0]).toMatchObject({ channel_template_id: "request-approve-act", policy_id: queued.compiled_policy_id });
      await f.setDisk([{ ...f.disk[0], harness_version: "changed-during-bind" }, { ...prior, agent_id: "new-during-bind" }]); // Fixture observations follow completed custody writes.
      // A control during the bind is saved to the file the way production saves it.
      await f.control("pause");
      throw new Error("bind failed");
    });
    await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("bind failed");
    expect(f.disk).toEqual([{ ...prior, harness_version: "changed-during-bind", status: "paused" }, { ...prior, agent_id: "new-during-bind" }]);
    expect(f.writer).toHaveBeenCalledTimes(3); // The binding write, the pause, and one compensating write.
    expect(f.bind).toHaveBeenCalledExactlyOnceWith(f.record.agent_id, "request-approve-act");
    // The restore read is projected at once: the registry shows the restored row, with the paused status it holds.
    expect(f.registry.get(f.record.agent_id)).toEqual(f.disk[0]);
    await f.auditLog.flush();
    const entries = (await f.auditLog.query({})).entries;
    expect(entries.filter(row => row.operation === "agent_status_persistence_failed")).toMatchObject([
      { identity_id: f.record.identity_id, details: { agent_id: f.record.agent_id, status: "paused" } },
    ]);
    expect(entries.some(row => row.operation === "agent_policy_change_engaged")).toBe(false);
  } finally { await fortress.cleanup(); }
});

it.each(["owned-first", "foreign-first"] as const)("ordinary refresh preserves the prior duplicate entry in %s order and notes each episode once", async order => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const old = structuredClone(f.registry.get(f.record.agent_id));
  const owned = { ...f.record, status: "paused" as const, policy_id: "new-owned-policy" };
  const foreign = { ...f.record, identity_id: "fortress:/other", status: "error" as const, policy_id: "foreign-policy" };
  const unique = { ...f.record, agent_id: "unique", policy_id: "unique-policy" };
  const duplicate = order === "owned-first" ? [owned, foreign] : [foreign, owned];
  f.setDisk([...duplicate, unique]);
  for (const _wave of ["initial", "repeat"]) {
    expect(f.service.listAgents()).toEqual(expect.arrayContaining([old, unique]));
    expect(f.registry.get(f.record.agent_id)).toEqual(old);
    expect(() => f.service.listEnforcementRoster()).toThrow("Agent roster is incomplete");
  }
  const notes = async () => {
    await f.auditLog.flush();
    return (await f.auditLog.query({})).entries.filter(row => row.operation === "agent_roster_read_failed");
  };
  expect(await notes()).toHaveLength(1);
  f.setDisk([owned, unique]);
  expect(f.service.listEnforcementRoster()).toEqual(expect.arrayContaining([owned, unique]));
  f.setDisk([...duplicate, unique]);
  f.service.listAgents();
  expect(f.registry.get(f.record.agent_id)).toEqual(owned);
  expect(await notes()).toHaveLength(2); // One note for each episode separated by a complete read.
});

it.each(["pause", "lockdown"] as const)("%s with a repeated id writes neither row: the read is UNSETTLED and the stored status keeps the control visible", async action => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
  const before = [structuredClone(f.record), foreign];
  f.setDisk(structuredClone(before));
  f.service.listAgents();
  await f.control(action);
  const applied = action === "pause" ? "paused" : "locked_down";
  // Neither occurrence can say who owns the agent, so nothing is written over either row.
  expect(f.disk).toEqual(before);
  expect(f.registry.get(f.record.agent_id)?.status).toBe(applied);
  await f.auditLog.flush();
  expect((await f.auditLog.query({})).entries.filter(row => row.operation === "agent_status_persistence_failed")).toMatchObject([
    { details: { agent_id: f.record.agent_id, status: applied, message: "Agent control applied; roster status could not be saved." } },
  ]);
});

it("template approval refuses a foreign registry entry even when an owned disk row exists", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
  f.setDisk([foreign]); f.service.listAgents();
  // The file returns to this operator's row with no refresh, so the registry entry is still foreign at PREPARE.
  f.setDisk([structuredClone(f.record)]);
  const before = structuredClone(f.disk);
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("Agent registry binding unavailable");
  expect(f.bind).not.toHaveBeenCalled();
  expect(f.writer).not.toHaveBeenCalled();
  expect(f.disk).toEqual(before);
  // The PREPARE read is projected before the refusal returns, so the registry already shows the owned row.
  expect(f.registry.get(f.record.agent_id)).toEqual(before[0]);
  await f.auditLog.flush();
  expect((await f.auditLog.query({})).entries.filter(row => row.operation === "agent_status_persistence_failed")).toHaveLength(1);
});

function deferred() {
  let release!: () => void;
  const promise = new Promise<void>(resolve => { release = resolve; });
  return { promise, release };
}

it.each(["success", "failure"] as const)("refresh during a slow template bind keeps the previous binding until %s", async outcome => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const prior = structuredClone(f.record);
  const entered = deferred(), finish = deferred();
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  f.bind.mockImplementation(async () => {
    entered.release(); await finish.promise;
    if (outcome === "failure") throw new Error("bind failed");
  });
  const approval = f.service.resolveInboxItem(queued.inbox_item_id, "approve");
  const settled = outcome === "failure" ? expect(approval).rejects.toThrow("bind failed") : approval;
  try {
    await entered.promise;
    expect(f.disk[0].policy_id).toBe(queued.compiled_policy_id);
    f.service.listAgents();
    expect(f.registry.get(f.record.agent_id)?.policy_id).toBe(prior.policy_id);
    expect(f.registry.get(f.record.agent_id)?.channel_template_id).toBe(prior.channel_template_id);
  } finally { finish.release(); await settled; }
  f.service.listAgents();
  expect(f.registry.get(f.record.agent_id)?.policy_id).toBe(outcome === "success" ? queued.compiled_policy_id : prior.policy_id);
});

it.each(["read", "write"] as const)("a failed template write-back %s retains the live binding after refresh and records the stranded file", async failure => {
  const fortress = await createTempFortress("template-rollback");
  try {
    const f = await rig(fortress.storagePath); // Fixture observations follow completed custody writes.
    const prior = structuredClone(f.record);
    const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
    const deps = (f.service as unknown as { deps: { readPersistedLocalAgents: () => typeof f.disk } }).deps;
    const read = deps.readPersistedLocalAgents;
    let failRead = false;
    deps.readPersistedLocalAgents = () => { if (failRead) throw new Error("rollback read failed"); return read(); };
    f.bind.mockImplementation(async () => {
      if (failure === "read") failRead = true;
      else f.fail(true);
      throw new Error("bind failed");
    });
    await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("bind failed");
    failRead = false; f.fail(false);
    expect(f.disk[0].policy_id).toBe(queued.compiled_policy_id);
    for (const _refresh of ["first", "repeated"]) {
      f.service.listAgents();
      expect(f.registry.get(f.record.agent_id)?.policy_id).toBe(prior.policy_id);
      expect(f.registry.get(f.record.agent_id)?.channel_template_id).toBe(prior.channel_template_id);
    }
    await f.auditLog.flush();
    const entries = (await f.auditLog.query({})).entries;
    // The read arm cannot see the file, so it says the file may still hold the binding; the write arm read it.
    expect(entries.filter(row => row.operation === "agent_status_persistence_failed")).toMatchObject([
      { details: { rollback: "failed", message: failure === "read"
        ? "Agent template binding could not be applied; the roster file could not be read, so it may still hold a binding that is not applied."
        : "Agent template binding could not be applied; roster file holds a binding that is not applied." } },
    ]);
    expect(entries.some(row => row.operation === "agent_policy_change_engaged")).toBe(false);
  } finally { await fortress.cleanup(); }
});

it("a failed first template bind removes an absent prior policy and template on restore", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const prior = structuredClone(f.record);
  delete prior.channel_template_id;
  delete (prior as Partial<typeof prior>).policy_id;
  f.setDisk([prior]); f.registry.put(prior);
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  f.bind.mockRejectedValue(new Error("bind failed"));
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("bind failed");
  expect(f.disk[0]).not.toHaveProperty("policy_id");
  expect(f.disk[0]).not.toHaveProperty("channel_template_id");
  expect(f.disk).toEqual([prior]);
});

it("a second template approval while one is in flight is refused before any write, and the slot is released", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const first = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  const second = f.service.bindAgentChannelTemplate(f.record.agent_id, "read-then-report");
  const entered = deferred(), finish = deferred();
  f.bind.mockImplementation(async (_id, template) => {
    if (template === first.proposed_template_id) { entered.release(); await finish.promise; }
  });
  const firstApproval = f.service.resolveInboxItem(first.inbox_item_id, "approve");
  try {
    await entered.promise;
    const diskDuring = structuredClone(f.disk);
    await expect(f.service.resolveInboxItem(second.inbox_item_id, "approve"))
      .rejects.toThrow("Another template change for this agent is still in progress");
    // Refused before any effect: no second write, no second bind, the first approval's file is untouched.
    expect(f.writer).toHaveBeenCalledTimes(1);
    expect(f.bind).toHaveBeenCalledTimes(1);
    expect(f.disk).toEqual(diskDuring);
  } finally { finish.release(); await firstApproval; }
  expect(f.disk[0].policy_id).toBe(first.compiled_policy_id);
  f.service.listAgents();
  expect(f.registry.get(f.record.agent_id)?.policy_id).toBe(first.compiled_policy_id);
  await f.auditLog.flush();
  expect((await f.auditLog.query({})).entries.filter(row => row.operation === "agent_policy_change_refused")).toMatchObject([
    { details: { agent_id: f.record.agent_id, proposed_template: "read-then-report", reason: "template_change_in_progress" } },
  ]);
  // The refused card stays open, and the released slot admits it once the first approval has finished.
  await f.service.resolveInboxItem(second.inbox_item_id, "approve");
  expect(f.disk[0].policy_id).toBe(second.compiled_policy_id);
});

it.each(["bind failure", "prepare refusal"] as const)("the template approval slot is released after a %s", async exit => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const failing = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  if (exit === "bind failure") f.bind.mockRejectedValueOnce(new Error("bind failed"));
  else f.setDisk([]);
  await expect(f.service.resolveInboxItem(failing.inbox_item_id, "approve")).rejects.toThrow();
  f.setDisk([structuredClone(f.record)]); f.service.listAgents();
  const next = f.service.bindAgentChannelTemplate(f.record.agent_id, "read-then-report");
  await f.service.resolveInboxItem(next.inbox_item_id, "approve");
  expect(f.disk[0].policy_id).toBe(next.compiled_policy_id);
  expect((f.service as unknown as { templateApprovalsInFlight: Set<string> }).templateApprovalsInFlight.size).toBe(0);
});

it.each(["identity", "template", "policy"] as const)("write-back preserves a concurrent %s replacement", async field => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  let replacement = structuredClone(f.record);
  f.bind.mockImplementation(async () => {
    replacement = { ...f.disk[0], ...(field === "identity" ? { identity_id: "fortress:/other" }
      : field === "template" ? { channel_template_id: "observe-only" } : { policy_id: "concurrent-policy" }) };
    f.setDisk([replacement]); throw new Error("bind failed");
  });
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("bind failed");
  expect(f.disk).toEqual([replacement]);
  expect(f.writer).toHaveBeenCalledTimes(1);
});

it.each(["approval", "status write"] as const)("repeated failed approvals retain one pin until a successful %s", async recovery => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const prior = structuredClone(f.record);
  const pins = (f.service as unknown as { templateBindingPins: Map<string, unknown> }).templateBindingPins;
  const waves = 20; // Repeated admission waves exceed a single retained pin by an order of magnitude.
  for (let wave = 0; wave < waves; wave++) {
    const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
    f.fail(false);
    f.bind.mockImplementation(async () => { f.fail(true); throw new Error("bind failed"); });
    await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("bind failed");
    expect(pins.size).toBe(1);
    f.service.listAgents();
    expect(f.registry.get(f.record.agent_id)?.policy_id).toBe(prior.policy_id);
  }
  f.fail(false);
  let expectedPolicy = prior.policy_id;
  if (recovery === "approval") {
    f.bind.mockResolvedValue(undefined);
    const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "read-then-report");
    await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
    expectedPolicy = queued.compiled_policy_id;
  } else await f.control("pause");
  expect(pins.size).toBe(0);
  f.service.listAgents();
  expect(f.disk[0].policy_id).toBe(expectedPolicy);
  expect(f.registry.get(f.record.agent_id)?.policy_id).toBe(expectedPolicy);
});

it("failed status persistence cannot overlay a foreign registry replacement", async () => {
  const f = await rig(); f.fail(true); // Fixture observations follow completed custody writes.
  await f.control("pause");
  const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other" };
  f.setDisk([foreign]); f.service.listAgents();
  expect(f.registry.get(f.record.agent_id)).toEqual(foreign);
});

// Foreign state arrives the way production delivers it: a roster file write, then the refresh every listAgents runs.
// Only refresh writes the registry, so the registry can change identity during a bind only after the file did.
// Must match templateFailureMessage in src/hub/hub-service.ts.
const LIVE_HEAD = "Agent template binding is in force on the agent but could not be published; the live binding remains";
// Must match SUPERSEDED_ROW_TEXT in src/hub/hub-service.ts.
const SUPERSEDED_REPLACED = "this operator's roster row was replaced, so the dashboard shows the replacement";
const SUPERSEDED_FOREIGN = "the roster no longer records this binding as this operator's, and the live control still holds this operator's template on that agent";
const SUPERSEDED_REMOVED = "this operator's roster row was removed, so the roster no longer records this binding";
it.each([
  ["absent", "foreign"], ["absent", "replaced"], ["absent", "removed"], ["absent", "kept"], ["rebind fails", "foreign"],
] as const)("a bind that succeeded but cannot be published (prior template %s, owned row %s) reports what the file holds", async (prior, row) => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  if (prior === "rebind fails") { f.setDisk([{ ...structuredClone(f.record), channel_template_id: "scheduled-digest" }]); f.service.listAgents(); }
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
  let ownedPair: typeof f.record | undefined;
  let replacement: typeof f.record | undefined;
  f.bind.mockImplementationOnce(async () => {
    ownedPair = structuredClone(f.disk[0]);
    f.setDisk([foreign]); f.service.listAgents();
    // A later writer can put the owned pair back, re-protect this identity's row with another binding, or remove every
    // row, without a refresh in between.
    replacement = { ...structuredClone(ownedPair), channel_template_id: "observe-only", policy_id: "reprotected-policy" };
    if (row === "kept") f.setDisk([ownedPair]);
    if (row === "replaced") f.setDisk([replacement]);
    if (row === "removed") f.setDisk([]);
  });
  if (prior === "rebind fails") f.bind.mockRejectedValueOnce(new Error("rebind failed"));
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("Agent registry binding unavailable");
  expect(f.bind).toHaveBeenCalledTimes(prior === "absent" ? 1 : 2);
  // The live-binding read is projected at once. A removed row leaves the foreign entry the wait's refresh put (absence
  // hides only this operator's entries); every other read shows the row it read.
  expect(f.registry.get(f.record.agent_id)).toEqual(row === "kept" ? ownedPair : row === "replaced" ? replacement : foreign);
  // The live control still holds the approved template, so the file is never written back to a binding that is not live.
  expect(f.writer).toHaveBeenCalledTimes(1);
  expect(f.disk).toEqual(row === "kept" ? [ownedPair] : row === "removed" ? [] : row === "replaced" ? [replacement] : [foreign]);
  await f.auditLog.flush();
  const entries = (await f.auditLog.query({})).entries;
  const failures = entries.filter(entry => entry.operation === "agent_status_persistence_failed");
  const split = row === "removed" ? SUPERSEDED_REMOVED : row === "replaced" ? SUPERSEDED_REPLACED : SUPERSEDED_FOREIGN;
  expect(failures).toMatchObject([{ details: row === "kept"
    ? { rollback: "kept_live", controller_rollback: "live_binding_remains", message: `${LIVE_HEAD} and the roster file keeps it.` }
    : { rollback: "superseded", controller_rollback: "live_binding_remains", message: `${LIVE_HEAD} on the agent, and ${split}.` } }]);
  expect(String(failures[0]?.details?.message)).not.toContain("not applied");
  // Only the kept arm may claim the file keeps the binding: the read showed the owned row holding the pair.
  if (row !== "kept") expect(String(failures[0]?.details?.message)).not.toContain("roster file keeps");
  expect(entries.some(entry => entry.operation === "agent_policy_change_engaged")).toBe(false);
  expect((f.service as unknown as { templateBindingPins: Map<string, unknown> }).templateBindingPins.size).toBe(0);
  // The next refresh shows what the file and the failure row both say: only this operator's own row is on this
  // operator's dashboard; another identity's row is not, and neither is a removed agent.
  const listed = f.service.listAgents();
  expect(f.registry.get(f.record.agent_id)).toEqual(row === "kept" ? ownedPair : row === "replaced" ? replacement : foreign);
  expect(listed).toEqual(row === "kept" ? [ownedPair] : row === "replaced" ? [replacement] : []);
});

it("a bind that cannot be published in the in-memory configuration says there is no roster file", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const deps = (f.service as unknown as { deps: { readPersistedLocalAgents?: () => typeof f.disk; writePersistedLocalAgents?: unknown } }).deps;
  const read = deps.readPersistedLocalAgents;
  deps.readPersistedLocalAgents = undefined; deps.writePersistedLocalAgents = undefined;
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
  f.bind.mockImplementationOnce(async () => {
    // Another component's refresh is the only production writer of the registry; it runs while this approval waits.
    deps.readPersistedLocalAgents = read; f.setDisk([foreign]); f.service.listAgents(); deps.readPersistedLocalAgents = undefined;
  });
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("Agent registry binding unavailable");
  expect(f.writer).not.toHaveBeenCalled();
  await f.auditLog.flush();
  expect((await f.auditLog.query({})).entries.filter(entry => entry.operation === "agent_status_persistence_failed")).toMatchObject([
    { details: { rollback: "not_written", controller_rollback: "live_binding_remains", message: `${LIVE_HEAD} on the agent; there is no roster file.` } },
  ]);
});

it("a bind that succeeded but cannot be published rebinds the prior template and leaves the replacement row intact", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const withTemplate = { ...structuredClone(f.record), channel_template_id: "scheduled-digest" };
  f.setDisk([withTemplate]); f.service.listAgents();
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
  let live: string | undefined = "scheduled-digest";
  f.bind.mockImplementation(async (_id, template) => {
    if (template === "request-approve-act") { f.setDisk([foreign]); f.service.listAgents(); }
    live = template;
  });
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("Agent registry binding unavailable");
  expect(f.bind.mock.calls.map(call => call[1])).toEqual(["request-approve-act", "scheduled-digest"]);
  expect(live).toBe("scheduled-digest");
  // The reachable roster outcome is superseded: the read shows the other identity's row, which is never restored over.
  expect(f.disk).toEqual([foreign]);
  expect(f.writer).toHaveBeenCalledTimes(1);
  expect(f.registry.get(f.record.agent_id)).toEqual(foreign);
  await f.auditLog.flush();
  const entries = (await f.auditLog.query({})).entries;
  expect(entries.filter(entry => entry.operation === "agent_status_persistence_failed")).toMatchObject([
    { details: { rollback: "superseded", controller_rollback: "rebound", message: "Agent template binding could not be applied; changed roster binding was left intact." } },
  ]);
  expect(entries.some(entry => entry.operation === "agent_policy_change_engaged")).toBe(false);
});

it.each(["re-protected", "removed"] as const)("a bind that returns after the owned row was %s records the split and never stamps the registry", async change => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  // The prior binding differs from the re-protected row, so a pin painted over that row would be visible.
  const prior: typeof f.record = { ...structuredClone(f.record), channel_template_id: "scheduled-digest", policy_id: "prior-policy" };
  f.setDisk([prior]); f.service.listAgents();
  const pins = (f.service as unknown as { templateBindingPins: Map<string, unknown> }).templateBindingPins;
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  // A protect re-run keeps the agent and identity and writes an unbound row with no template.
  const reprotected = { ...structuredClone(prior), policy_id: "unbound", harness_version: "reprotected" };
  delete reprotected.channel_template_id;
  const entered = deferred(), finish = deferred();
  f.bind.mockImplementation(async () => { entered.release(); await finish.promise; });
  const approval = f.service.resolveInboxItem(queued.inbox_item_id, "approve");
  try {
    await entered.promise;
    f.setDisk(change === "re-protected" ? [reprotected] : []);
    const listed = f.service.listAgents();
    // The in-flight pin applies only to its own written pair, so the dashboard shows the row the file holds, and a
    // removed agent is hidden: its entry stays (still the prior binding) for lockdown, with no dashboard row...
    expect(f.registry.get(f.record.agent_id)).toEqual(change === "re-protected" ? reprotected : prior);
    expect(listed).toEqual(change === "re-protected" ? [reprotected] : []);
    // ...and refresh leaves the pin to its approval rather than deleting it.
    expect(pins.size).toBe(1);
  } finally { finish.release(); }
  await approval;
  expect(f.bind).toHaveBeenCalledExactlyOnceWith(f.record.agent_id, "request-approve-act");
  // Not stamped: publishing the pair would paint it over a row that moved on.
  expect(f.registry.get(f.record.agent_id)).toEqual(change === "re-protected" ? reprotected : prior);
  expect(pins.size).toBe(0);
  expect((f.service as unknown as { templateApprovalsInFlight: Set<string> }).templateApprovalsInFlight.size).toBe(0);
  await f.auditLog.flush();
  const entries = (await f.auditLog.query({})).entries;
  expect(entries.filter(entry => entry.operation === "agent_policy_change_engaged")).toMatchObject([{ details: {
    agent_id: f.record.agent_id, proposed_template: "request-approve-act", roster: "superseded",
    message: change === "re-protected"
      ? "Agent template binding is in force on the agent controller, but this operator's roster row was replaced, so the dashboard shows the replacement."
      : "Agent template binding is in force on the agent controller, but this operator's roster row was removed, so the roster no longer records this binding.",
  } }]);
  expect(entries.some(entry => entry.operation === "agent_status_persistence_failed")).toBe(false);
  expect(f.service.listAgents()).toEqual(change === "re-protected" ? [reprotected] : []);
  expect(f.registry.get(f.record.agent_id)).toEqual(change === "re-protected" ? reprotected : prior);
});

it("superseded compensation drops the pin, so a later refresh and pause keep the concurrent binding", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  const concurrent = { ...structuredClone(f.record), channel_template_id: "plan-draft-only", policy_id: "concurrent-policy" };
  f.bind.mockImplementation(async () => { f.setDisk([concurrent]); throw new Error("bind failed"); });
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("bind failed");
  expect((f.service as unknown as { templateBindingPins: Map<string, unknown> }).templateBindingPins.size).toBe(0);
  f.service.listAgents();
  expect(f.registry.get(f.record.agent_id)).toMatchObject({ channel_template_id: "plan-draft-only", policy_id: "concurrent-policy" });
  await f.control("pause");
  expect(f.disk).toEqual([{ ...concurrent, status: "paused" }]);
  f.service.listAgents();
  expect(f.registry.get(f.record.agent_id)).toMatchObject({ channel_template_id: "plan-draft-only", policy_id: "concurrent-policy", status: "paused" });
});

it("a forward write that never reached the file reports not saved and leaves the binding to the disk row", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const prior = structuredClone(f.record);
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  f.fail(true);
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("write failure");
  f.fail(false);
  expect(f.bind).not.toHaveBeenCalled();
  expect((f.service as unknown as { templateBindingPins: Map<string, unknown> }).templateBindingPins.size).toBe(0);
  f.service.listAgents(); await f.control("pause");
  expect(f.disk).toEqual([{ ...prior, status: "paused" }]);
  await f.auditLog.flush();
  expect((await f.auditLog.query({})).entries.filter(row => row.operation === "agent_status_persistence_failed")).toMatchObject([
    { details: { rollback: "not_written", message: "Agent template binding could not be saved, so it was not applied." } },
  ]);
});

it.each(["re-protected", "removed"] as const)("a stranded pin is dropped once its row is %s, and a later pause never writes it back", async change => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const prior = structuredClone(f.record);
  const pins = (f.service as unknown as { templateBindingPins: Map<string, unknown> }).templateBindingPins;
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  f.bind.mockImplementation(async () => { f.fail(true); throw new Error("bind failed"); });
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("bind failed");
  f.fail(false);
  expect(pins.size).toBe(1);
  // A protect re-run writes an unbound row with no template for the same agent and identity.
  const reprotected = { ...structuredClone(prior), policy_id: "unbound", harness_version: "reprotected" };
  delete reprotected.channel_template_id;
  f.setDisk(change === "re-protected" ? [reprotected] : []);
  f.service.listAgents();
  expect(pins.size).toBe(0);
  if (change === "removed") return;
  expect(f.registry.get(f.record.agent_id)).toEqual(reprotected);
  await f.control("pause");
  expect(f.disk).toEqual([{ ...reprotected, status: "paused" }]);
});

it("a stranded pin found moved on by a status write is dropped without writing its prior binding", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const pins = (f.service as unknown as { templateBindingPins: Map<string, unknown> }).templateBindingPins;
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  f.bind.mockImplementation(async () => { f.fail(true); throw new Error("bind failed"); });
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("bind failed");
  f.fail(false);
  const later = { ...structuredClone(f.record), channel_template_id: "fortress-relay", policy_id: "later-policy" };
  f.setDisk([later]); // No refresh: the status write itself must notice the row moved on.
  await f.control("pause");
  expect(pins.size).toBe(0);
  expect(f.disk).toEqual([{ ...later, status: "paused" }]);
});

// Must match UNOWNED_STATUS_TEXT in src/hub/hub-service.ts.
const UNOWNED_FOREIGN = "Agent control applied and in force; the agent's roster row is not this operator's to update, so its status was not saved.";
const UNOWNED_ABSENT = "Agent control applied and in force; this agent is no longer on the roster, so its status was not saved.";

it.each([
  ["pause", "foreign"], ["lockdown", "foreign"], ["fortress lockdown", "foreign"],
  ["pause", "removed"], ["lockdown", "removed"], ["fortress lockdown", "removed"],
] as const)("%s whose roster row became %s during the actuator await records a failure, never success", async (action, row) => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
  const prior = structuredClone(f.registry.get(f.record.agent_id));
  const actuator = action === "pause" ? "pause" : "lockdown";
  const original = f.controller[actuator];
  f.controller[actuator] = async () => { f.setDisk(row === "foreign" ? [foreign] : []); return original(); };
  if (action === "fortress lockdown") {
    const queued = f.service.enqueueFortressLockdown();
    const resolved = await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
    // UNOWNED is an applied control: counted as locked, never as an actuator failure.
    expect(resolved).toMatchObject({ resolution_payload: { outcome: "engaged", locked_count: 1, failed_count: 0 } });
    expect(f.service.listInbox().some(item => item.kind === "agent_error")).toBe(false);
  } else {
    await expect(f.control(action)).rejects.toThrow(row === "foreign"
      ? "Agent control applied, but the agent's roster row is not this operator's to update."
      : "Agent control applied, but this agent is no longer on the roster.");
  }
  expect(f.disk).toEqual(row === "foreign" ? [foreign] : []);
  expect(f.writer).not.toHaveBeenCalled();
  // The read decided before any stamp, and its projection is at once: a foreign row is shown as read and never stamped;
  // a removed agent keeps its entry (hidden) so emergency containment still reaches it, and that hidden entry carries
  // the applied status (RULING_r11 item 1), so a lift can reach what a lockdown reached. listAgents never shows it.
  const applied = action === "pause" ? "paused" : "locked_down";
  if (row === "removed") expect(f.registry.get(f.record.agent_id)).toMatchObject({ ...prior, status: applied, last_activity_at: expect.any(String) });
  else expect(f.registry.get(f.record.agent_id)).toEqual(foreign);
  await f.auditLog.flush();
  const entries = (await f.auditLog.query({})).entries;
  expect(entries.filter(entry => entry.operation === "agent_status_persistence_failed")).toMatchObject([
    { details: { agent_id: f.record.agent_id, rollback: "unowned", message: row === "foreign" ? UNOWNED_FOREIGN : UNOWNED_ABSENT } },
  ]);
  if (action === "lockdown") expect(entries.some(entry => entry.operation === "agent_lockdown_engaged")).toBe(false);
  if (action === "fortress lockdown") expect(entries.some(entry => entry.operation === "fortress_lockdown_failed")).toBe(false);
  // A later refresh projects the file; the overlay never surfaces on the row it was refused for.
  expect(f.service.listAgents()).toEqual([]);
  if (row === "removed") expect(f.registry.get(f.record.agent_id)).toMatchObject({ ...prior, status: applied, last_activity_at: expect.any(String) });
  else expect(f.registry.get(f.record.agent_id)).toEqual(foreign);
});

it("fortress lockdown where every agent is UNOWNED counts them as locked, writes the fortress flag, and keeps each agent's row", async () => {
  const fortress = await createTempFortress("fortress-unowned");
  try {
    const f = await rig(); // Fixture observations follow completed custody writes.
    (f.service as unknown as { deps: { storagePath?: string } }).deps.storagePath = fortress.storagePath;
    const second = { ...structuredClone(f.record), agent_id: "second-agent" };
    f.setDisk([structuredClone(f.record), second]); f.service.listAgents();
    const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
    const original = f.controller.lockdown;
    // The first lockdown sees a roster rewrite: the first agent now belongs to another identity and the second is gone.
    f.controller.lockdown = async () => { if (f.disk.length === 2) f.setDisk([foreign]); return original(); };
    const queued = f.service.enqueueFortressLockdown();
    const resolved = await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
    expect(resolved).toMatchObject({ resolution_payload: { outcome: "engaged", locked_count: 2, failed_count: 0 } });
    expect(await readLockdownStatus(fortress.storagePath)).toMatchObject({ active: true, reason: "operator_lockdown" });
    await f.auditLog.flush();
    const entries = (await f.auditLog.query({})).entries;
    expect(entries.filter(entry => entry.operation === "agent_status_persistence_failed")).toMatchObject([
      { details: { agent_id: f.record.agent_id, rollback: "unowned", message: UNOWNED_FOREIGN } },
      { details: { agent_id: "second-agent", rollback: "unowned", message: UNOWNED_ABSENT } },
    ]);
    expect(entries.some(entry => entry.operation === "fortress_lockdown_engaged")).toBe(true);
    expect(entries.some(entry => entry.operation === "fortress_lockdown_failed")).toBe(false);
  } finally { await fortress.cleanup(); }
});

it.each(["owned row", "foreign row", "row removed"] as const)("a status write after a registry swap with the %s on file is decided by the file", async state => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const owned = structuredClone(f.record);
  const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
  f.controller.pause = async () => {
    // Production path: the file changes, a refresh copies it into the registry, then the file may change again.
    f.setDisk([foreign]); f.service.listAgents();
    if (state === "owned row") f.setDisk([owned]);
    if (state === "row removed") f.setDisk([]);
    return "paused";
  };
  const overlays = (f.service as unknown as { failedStatusWrites: Map<string, unknown> }).failedStatusWrites;
  if (state === "owned row") {
    // SAVED: the file holds this operator's row, so the status is saved and reported as a success.
    await f.control("pause");
    expect(f.disk).toEqual([{ ...owned, status: "paused" }]);
    // The foreign registry entry is never stamped; the projection of the read replaces it with the saved row at once.
    expect(f.registry.get(f.record.agent_id)).toEqual({ ...owned, status: "paused" });
    expect(overlays.size).toBe(0);
    f.service.listAgents();
    expect(f.registry.get(f.record.agent_id)).toEqual({ ...owned, status: "paused" });
    await f.auditLog.flush();
    expect((await f.auditLog.query({})).entries.some(entry => entry.operation === "agent_status_persistence_failed")).toBe(false);
    return;
  }
  await expect(f.control("pause")).rejects.toThrow(state === "foreign row"
    ? "Agent control applied, but the agent's roster row is not this operator's to update."
    : "Agent control applied, but this agent is no longer on the roster.");
  expect(f.writer).not.toHaveBeenCalled();
  // Absence hides only this operator's entries, so the foreign entry refresh projected stays either way.
  expect(f.registry.get(f.record.agent_id)).toEqual(foreign);
  await f.auditLog.flush();
  expect((await f.auditLog.query({})).entries.filter(entry => entry.operation === "agent_status_persistence_failed")).toMatchObject([
    { details: { agent_id: f.record.agent_id, status: "paused", rollback: "unowned", message: state === "foreign row" ? UNOWNED_FOREIGN : UNOWNED_ABSENT } },
  ]);
  // In each refusal the overlay never surfaces on the row it was refused for.
  expect(f.service.listAgents()).toEqual([]);
  expect(f.registry.get(f.record.agent_id)).toEqual(foreign);
  expect(overlays.size).toBe(0);
});

// Round 10 and 11: the roster file is the truth for what the operator sees too. Absence is projected (hidden, never
// removed: the entry stays for lockdown), a refused status is stored only while a read is UNSETTLED, and another
// identity's row is worded as its own case.
it.each(["foreign", "replaced", "removed"] as const)("a bind that returns after the owned row became %s with no refresh during the wait records the split and shows the file row at once", async change => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const prior: typeof f.record = { ...structuredClone(f.record), channel_template_id: "scheduled-digest", policy_id: "prior-policy" };
  f.setDisk([prior]); f.service.listAgents();
  const foreign = { ...structuredClone(prior), identity_id: "fortress:/other", policy_id: "foreign-policy" };
  const replaced = { ...structuredClone(prior), channel_template_id: "observe-only", policy_id: "reprotected-policy" };
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  // No refresh during the wait: the registry is still this operator's entry when PUBLISH reads the file.
  f.bind.mockImplementation(async () => { f.setDisk(change === "foreign" ? [foreign] : change === "replaced" ? [replaced] : []); });
  await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
  expect(f.bind).toHaveBeenCalledExactlyOnceWith(f.record.agent_id, "request-approve-act");
  // Never stamped with the pair. The PUBLISH read is projected before any refresh: the registry shows the row the file
  // holds, and a removed agent keeps its prior entry, hidden.
  expect(f.registry.get(f.record.agent_id)).toEqual(change === "foreign" ? foreign : change === "replaced" ? replaced : prior);
  expect((f.service as unknown as { absentAgentIds: Set<string> }).absentAgentIds.has(f.record.agent_id)).toBe(change === "removed");
  await f.auditLog.flush();
  const entries = (await f.auditLog.query({})).entries;
  const split = change === "foreign" ? SUPERSEDED_FOREIGN : change === "replaced" ? SUPERSEDED_REPLACED : SUPERSEDED_REMOVED;
  expect(entries.filter(entry => entry.operation === "agent_policy_change_engaged")).toMatchObject([{ details: {
    roster: "superseded", message: `Agent template binding is in force on the agent controller, but ${split}.`,
  } }]);
  expect(entries.some(entry => entry.operation === "agent_status_persistence_failed")).toBe(false);
  // What the note says is what the operator sees.
  expect(f.service.listAgents()).toEqual(change === "replaced" ? [replaced] : []);
});

it.each(["repeated id", "unidentifiable row", "unreadable file"] as const)("a %s read without the agent hides nothing and keeps its stored status; the next complete read hides it", async kind => {
  // Only the unreadable case needs a real file; the partial rows go through the in-memory roster as the reader returns them.
  const fortress = kind === "unreadable file" ? await createTempFortress("roster-unreadable") : undefined;
  try {
    const f = await rig(fortress?.storagePath); // Fixture observations follow completed custody writes.
    const overlays = (f.service as unknown as { failedStatusWrites: Map<string, unknown> }).failedStatusWrites;
    // A lockdown whose save failed: the stored status keeps it visible on the owned row.
    f.fail(true); await f.control("lockdown"); f.fail(false);
    expect(overlays.has(f.record.agent_id)).toBe(true);
    const other = { ...structuredClone(f.record), agent_id: "other-agent" };
    if (kind === "repeated id") await f.setDisk([other, { ...other, identity_id: "fortress:/other" }]); // Fixture observations follow completed custody writes.
    else if (kind === "unidentifiable row") await f.setDisk([{ ...other, identity_id: undefined } as unknown as typeof other]); // Fixture observations follow completed custody writes.
    else writeFileSync(localAgentsFilePath(fortress!.storagePath), "{");
    const listed = f.service.listAgents();
    // UNSETTLED: still listed, and the stored status still shows, because the read settles nothing about this agent.
    expect(listed.find(row => row.agent_id === f.record.agent_id)).toMatchObject({ status: "locked_down" });
    expect(overlays.has(f.record.agent_id)).toBe(true);
    await f.setDisk([other]); // Fixture observations follow completed custody writes.
    expect(f.service.listAgents()).toEqual([other]);
    // Hidden, not removed: the entry stays for lockdown, and the settled read dropped the stored status.
    expect(f.registry.get(f.record.agent_id)).not.toBeNull();
    expect(overlays.has(f.record.agent_id)).toBe(false);
  } finally { await fortress?.cleanup(); }
});

it.each(["pause", "fortress lockdown"] as const)("%s with the row removed hides the agent, and a later fortress lockdown still reaches it", async action => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const second = { ...structuredClone(f.record), agent_id: "second-agent" };
  f.setDisk([structuredClone(f.record), second]); f.service.listAgents();
  const locked: string[] = [];
  const original = f.controller.lockdown;
  f.controller.lockdown = async (agentId?: string) => {
    locked.push(String(agentId));
    if (agentId === f.record.agent_id) f.setDisk([second]);
    return original();
  };
  const pause = f.controller.pause;
  f.controller.pause = async () => { f.setDisk([second]); return pause(); };
  const hidden = () => (f.service as unknown as { absentAgentIds: Set<string> }).absentAgentIds.has(f.record.agent_id);
  if (action === "pause") {
    await expect(f.control("pause")).rejects.toThrow("Agent control applied, but this agent is no longer on the roster.");
  } else {
    const queued = f.service.enqueueFortressLockdown();
    // Hidden by the status read inside the approval, before anything else refreshes.
    const hiddenAtRefusal: boolean[] = [];
    const append = f.auditLog.append.bind(f.auditLog);
    vi.spyOn(f.auditLog, "append").mockImplementation((...args) => {
      if (args[1] === "agent_status_persistence_failed") hiddenAtRefusal.push(hidden());
      return append(...args);
    });
    await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
    expect(hiddenAtRefusal).toEqual([true]);
  }
  expect(hidden()).toBe(true);
  expect(f.service.listAgents().map(row => row.agent_id)).toEqual(["second-agent"]);
  locked.length = 0;
  const again = f.service.enqueueFortressLockdown();
  const resolved = await f.service.resolveInboxItem(again.inbox_item_id, "approve");
  // Emergency containment reaches the hidden agent too; its status write is refused as ABSENT and counted as locked.
  expect(locked).toEqual([f.record.agent_id, "second-agent"]);
  expect(resolved).toMatchObject({ resolution_payload: { outcome: "engaged", locked_count: 2, failed_count: 0 } });
});

it.each(["foreign", "removed"] as const)("a lockdown whose status save is refused (%s) stores no status for a later re-protected row", async row => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
  const overlays = (f.service as unknown as { failedStatusWrites: Map<string, unknown> }).failedStatusWrites;
  const original = f.controller.lockdown;
  f.controller.lockdown = async () => { f.setDisk(row === "foreign" ? [foreign] : []); return original(); };
  await expect(f.control("lockdown")).rejects.toThrow(row === "foreign"
    ? "Agent control applied, but the agent's roster row is not this operator's to update."
    : "Agent control applied, but this agent is no longer on the roster.");
  expect(overlays.size).toBe(0);
  // A protect re-run writes a fresh row for this operator; for the removed case no refresh ran in between.
  const fresh = structuredClone(f.record);
  f.setDisk([fresh]);
  const listed = f.service.listAgents();
  // The dashboard shows the file's status, never the refused lockdown (which would also offer a lift).
  expect(listed).toEqual([fresh]);
  expect(f.registry.get(f.record.agent_id)?.status).toBe(fresh.status);
  expect(f.registry.get(f.record.agent_id)).not.toHaveProperty("status_reason_class");
});

it("a lockdown refused as UNREAD keeps the stored status, because ownership is unsettled", async () => {
  const fortress = await createTempFortress("roster-unread");
  try {
    const f = await rig(fortress.storagePath); // Fixture observations follow completed custody writes.
    const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
    const overlays = (f.service as unknown as { failedStatusWrites: Map<string, unknown> }).failedStatusWrites;
    const original = f.controller.lockdown;
    f.controller.lockdown = async () => {
      // Production path: the file changes, a refresh copies it into the registry, then the file becomes unreadable.
      await f.setDisk([foreign]); f.service.listAgents(); // Fixture observations follow completed custody writes.
      writeFileSync(localAgentsFilePath(fortress.storagePath), "{");
      return original();
    };
    await expect(f.control("lockdown")).rejects.toThrow(
      "Agent control applied, but the roster could not be read to confirm this operator still owns the agent.");
    expect(f.writer).not.toHaveBeenCalled();
    // Neither stamped nor evicted: an unreadable read settles nothing.
    expect(f.registry.get(f.record.agent_id)).toEqual(foreign);
    expect(overlays.get(f.record.agent_id)).toEqual({ status: "locked_down", status_reason_class: "operator_lockdown" });
    await f.auditLog.flush();
    expect((await f.auditLog.query({})).entries.filter(entry => entry.operation === "agent_status_persistence_failed")).toMatchObject([
      { details: { agent_id: f.record.agent_id, status: "locked_down", rollback: "unowned",
        message: "Agent control applied and in force; the roster could not be read to confirm this operator still owns the agent, so its status was not saved." } },
    ]);
    // Like the FAILED path, the kept status shows once this operator's row is readable again.
    await f.setDisk([structuredClone(f.record)]); // Fixture observations follow completed custody writes.
    expect(f.service.listAgents()).toMatchObject([{ status: "locked_down", status_reason_class: "operator_lockdown" }]);
  } finally { await fortress.cleanup(); }
});

it.each(["prior template known", "no prior template"] as const)("a PUBLISH read that throws with the %s is compensated as a refused publication", async prior => {
  const fortress = await createTempFortress("publish-unread");
  try {
    const f = await rig(fortress.storagePath); // Fixture observations follow completed custody writes.
    const before: typeof f.record = prior === "prior template known"
      ? { ...structuredClone(f.record), channel_template_id: "scheduled-digest", policy_id: "prior-policy" } : structuredClone(f.record);
    await f.setDisk([before]); f.service.listAgents(); // Fixture observations follow completed custody writes.
    const pins = (f.service as unknown as { templateBindingPins: Map<string, { state: string }> }).templateBindingPins;
    const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
    f.bind.mockImplementation(async (_id, template) => {
      // The file becomes unreadable during the bind; a later rebind leaves it so.
      if (template === "request-approve-act") writeFileSync(localAgentsFilePath(fortress.storagePath), "{");
    });
    await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("unreadable");
    // Nothing was published that no read showed.
    expect(f.registry.get(f.record.agent_id)).toEqual(before);
    await f.auditLog.flush();
    const entries = (await f.auditLog.query({})).entries;
    expect(entries.some(entry => entry.operation === "agent_policy_change_engaged")).toBe(false);
    const failures = entries.filter(entry => entry.operation === "agent_status_persistence_failed");
    if (prior === "prior template known") {
      expect(f.bind.mock.calls.map(call => call[1])).toEqual(["request-approve-act", "scheduled-digest"]);
      // The restore read threw too, so the row cannot claim what the file holds, and the pin is stranded.
      expect(failures).toMatchObject([{ details: { rollback: "failed", controller_rollback: "rebound",
        message: "Agent template binding could not be applied; the roster file could not be read, so it may still hold a binding that is not applied." } }]);
      expect(pins.get(f.record.agent_id)?.state).toBe("STRANDED");
    } else {
      expect(f.bind).toHaveBeenCalledOnce();
      expect(failures).toMatchObject([{ details: { rollback: "unreadable", controller_rollback: "live_binding_remains",
        message: `${LIVE_HEAD} on the agent; the roster file could not be read, so what it holds is unknown.` } }]);
      expect(pins.size).toBe(0);
    }
  } finally { await fortress.cleanup(); }
});

it.each(["pause", "fortress lockdown"] as const)("%s keeps the typed UNOWNED refusal when the audit sink fails", async action => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
  const append = f.auditLog.append.bind(f.auditLog);
  vi.spyOn(f.auditLog, "append").mockImplementation((...args) => args[1] === "agent_status_persistence_failed"
    ? Promise.reject(new Error("audit sink unavailable")) : append(...args));
  const actuator = action === "pause" ? "pause" : "lockdown";
  const original = f.controller[actuator];
  f.controller[actuator] = async () => { f.setDisk([foreign]); return original(); };
  if (action === "pause") {
    const refusal = f.control("pause");
    await expect(refusal).rejects.toBeInstanceOf(HubConflictError);
    await expect(refusal).rejects.toThrow("Agent control applied, but the agent's roster row is not this operator's to update.");
    await expect(refusal).rejects.toMatchObject({ statusCode: 409 });
  } else {
    const queued = f.service.enqueueFortressLockdown();
    const resolved = await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
    // Still an applied control: counted as locked, never as an actuator failure.
    expect(resolved).toMatchObject({ resolution_payload: { outcome: "engaged", locked_count: 1, failed_count: 0 } });
    expect(f.service.listInbox().some(item => item.kind === "agent_error")).toBe(false);
  }
});

// Round 11: one read classifier (UNSETTLED, OWNED, FOREIGN, ABSENT) and one projection decide settlement and what the
// operator sees, at refresh and in every post-await arm. ABSENT hides an agent from listAgents but keeps its registry
// entry, so the live controller and fortress lockdown still reach it. Reach is bounded (CR-1806A).
// Must match ROSTER_ROW_TEXT in src/hub/hub-service.ts.
const ROSTER_ROW_TEXT = {
  agent_roster_absent: "This agent left the roster file. When it left, this dashboard could still reach it with lockdown and lift.",
  agent_roster_left_dashboard: "This agent left this dashboard, and from then on it was outside this operator's lockdown reach.",
  agent_roster_returned_locked_down: "This agent returned to the roster file, and the dashboard showed the file's status. When it returned, the last control applied while it was off the roster had left it locked down on the wall.",
  agent_roster_returned_active: "This agent returned to the roster file, and the dashboard showed the file's status. When it returned, the last control applied while it was off the roster had left it active on the wall.",
  agent_roster_returned_other: "This agent returned to the roster file, and the dashboard showed the file's status. When it returned, the last control applied while it was off the roster had left it in another state on the wall.",
} as const;
const ROSTER_ABSENT_TEXT = ROSTER_ROW_TEXT.agent_roster_absent;
const isHidden = (service: HubService, agentId: string) =>
  (service as unknown as { absentAgentIds: Set<string> }).absentAgentIds.has(agentId);

it.each(["another id repeated", "this agent's id repeated", "this agent's row unidentifiable"] as const)("a lockdown whose post-await read is partial (%s) is UNSETTLED: never worded removed or foreign, and its stored status stays", async kind => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const owned = structuredClone(f.record);
  const other = { ...structuredClone(f.record), agent_id: "other-agent" };
  const overlays = (f.service as unknown as { failedStatusWrites: Map<string, unknown> }).failedStatusWrites;
  const original = f.controller.lockdown;
  let partial: typeof f.disk = [];
  f.controller.lockdown = async () => {
    partial = kind === "another id repeated" ? [other, { ...other, identity_id: "fortress:/other" }]
      : kind === "this agent's id repeated" ? [owned, { ...owned, identity_id: "fortress:/other" }]
        : [{ ...owned, identity_id: undefined } as unknown as typeof owned];
    f.setDisk(structuredClone(partial));
    return original();
  };
  // The registry entry is still owned, so an UNSETTLED read is the FAILED arm: the control stands and stays visible.
  await f.control("lockdown");
  expect(f.writer).not.toHaveBeenCalled();
  expect(f.disk).toEqual(partial);
  expect(overlays.get(f.record.agent_id)).toEqual({ status: "locked_down", status_reason_class: "operator_lockdown" });
  expect(f.registry.get(f.record.agent_id)).toMatchObject({ status: "locked_down", status_reason_class: "operator_lockdown" });
  await f.auditLog.flush();
  const failures = (await f.auditLog.query({})).entries.filter(entry => entry.operation === "agent_status_persistence_failed");
  expect(failures).toMatchObject([{ details: { agent_id: f.record.agent_id, status: "locked_down", message: "Agent control applied; roster status could not be saved." } }]);
  expect(String(failures[0]?.details?.message)).not.toMatch(/no longer on the roster|another identity/);
  // The partial read hides nothing; a later complete read of the still-owned pre-control row shows the control, so the
  // console still offers the lift instead of reading the agent as running.
  expect(f.service.listAgents().find(row => row.agent_id === f.record.agent_id)).toMatchObject({ status: "locked_down" });
  expect(isHidden(f.service, f.record.agent_id)).toBe(false);
  f.setDisk([owned]);
  expect(f.service.listAgents()).toMatchObject([{ agent_id: f.record.agent_id, status: "locked_down", status_reason_class: "operator_lockdown" }]);
});

it.each(["another id repeated", "this agent's row unidentifiable"] as const)("a PUBLISH read that is partial (%s) is a refused publication, never worded removed or foreign", async kind => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const prior = structuredClone(f.registry.get(f.record.agent_id)!);
  const other = { ...structuredClone(f.record), agent_id: "other-agent" };
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  f.bind.mockImplementationOnce(async () => {
    f.setDisk(kind === "another id repeated" ? [other, { ...other, identity_id: "fortress:/other" }]
      : [{ ...structuredClone(f.disk[0]), identity_id: undefined } as unknown as typeof other]);
  });
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("Agent roster could not be read completely");
  // No prior template, so the live binding remains; the live-binding read is UNSETTLED too, so it says nothing about rows.
  expect(f.bind).toHaveBeenCalledOnce();
  await f.auditLog.flush();
  const entries = (await f.auditLog.query({})).entries;
  const failures = entries.filter(entry => entry.operation === "agent_status_persistence_failed");
  expect(failures).toMatchObject([{ details: { rollback: "unreadable", controller_rollback: "live_binding_remains",
    message: `${LIVE_HEAD} on the agent; the roster file could not be read, so what it holds is unknown.` } }]);
  expect(String(failures[0]?.details?.message)).not.toMatch(/removed|another identity/);
  expect(entries.some(entry => entry.operation === "agent_policy_change_engaged")).toBe(false);
  // Nothing published and nothing hidden: the registry keeps its last settled projection.
  expect(f.registry.get(f.record.agent_id)).toEqual(prior);
  expect(isHidden(f.service, f.record.agent_id)).toBe(false);
});

it.each(["a refresh", "the restore read"] as const)("an agent hidden by one read is listed again when %s shows its row", async path => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  if (path === "a refresh") {
    f.setDisk([]);
    expect(f.service.listAgents()).toEqual([]);
    expect(isHidden(f.service, f.record.agent_id)).toBe(true);
    f.setDisk([structuredClone(f.record)]);
    expect(f.service.listAgents()).toEqual([f.record]);
    expect(isHidden(f.service, f.record.agent_id)).toBe(false);
    return;
  }
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  f.bind.mockImplementationOnce(async () => {
    const written = structuredClone(f.disk[0]);
    f.setDisk([]); f.service.listAgents();
    expect(isHidden(f.service, f.record.agent_id)).toBe(true);
    // Another writer puts the row back (the roster file is shared) before the bind fails.
    f.setDisk([written]);
    throw new Error("bind failed");
  });
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("bind failed");
  // The restore read showed the row holding this approval's pair, wrote the prior binding back, and projected it: the
  // agent is listed again with no refresh in between.
  expect(isHidden(f.service, f.record.agent_id)).toBe(false);
  expect(f.disk).toEqual([f.record]);
  expect(f.registry.get(f.record.agent_id)).toEqual(f.disk[0]);
  expect(f.service.listAgents()).toEqual([f.disk[0]]);
});

it("a protect run that rewrites the roster with one row hides the other agent, writes one activity row, keeps it in fortress lockdown, and lists it again when its row returns", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const a = structuredClone(f.record);
  const b = { ...structuredClone(f.record), agent_id: "agent-b" };
  const ids = (rows: Array<{ agent_id: string }>) => rows.map(row => row.agent_id).sort();
  f.setDisk([a, b]);
  expect(ids(f.service.listAgents())).toEqual(ids([a, b]));
  // The lenient protect path could not read the roster and wrote back only its own row: a lost update.
  f.setDisk([b]);
  expect(ids(f.service.listAgents())).toEqual(["agent-b"]);
  f.service.listAgents();
  // A per-agent control still finds it.
  expect(f.service.getAgent(a.agent_id)).toMatchObject({ agent_id: a.agent_id });
  const locked: string[] = [];
  const original = f.controller.lockdown;
  f.controller.lockdown = async (agentId?: string) => { locked.push(String(agentId)); return original(); };
  const queued = f.service.enqueueFortressLockdown();
  const resolved = await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
  // Emergency containment reaches the hidden agent.
  expect(locked.sort()).toEqual(ids([a, b]));
  expect(resolved).toMatchObject({ resolution_payload: { outcome: "engaged", locked_count: 2, failed_count: 0 } });
  await f.auditLog.flush();
  const entries = (await f.auditLog.query({})).entries;
  // Exactly one activity row for the hidden agent, however many reads and controls saw it absent.
  expect(entries.filter(entry => entry.operation === "agent_roster_absent")).toMatchObject([
    { details: { agent_id: a.agent_id, message: ROSTER_ABSENT_TEXT } },
  ]);
  expect(entries.filter(entry => entry.operation === "agent_roster_absent")).toHaveLength(1);
  // Its row returns (a re-protect, or a repaired file): it is listed again.
  f.setDisk([a, f.disk[0]]);
  expect(ids(f.service.listAgents())).toEqual(ids([a, b]));
  expect(isHidden(f.service, a.agent_id)).toBe(false);
});

it.each(["UNREAD", "FAILED"] as const)("a status stored under %s is dropped by a later settled foreign read, so a re-protected row shows the file's status", async kind => {
  const fortress = await createTempFortress("roster-settles");
  try {
    const f = await rig(fortress.storagePath); // Fixture observations follow completed custody writes.
    const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
    const overlays = (f.service as unknown as { failedStatusWrites: Map<string, unknown> }).failedStatusWrites;
    const original = f.controller.lockdown;
    f.controller.lockdown = async () => {
      // UNREAD: a refresh copies another identity's row, then the file becomes unreadable. FAILED: the entry stays owned
      // and the file becomes unreadable.
      if (kind === "UNREAD") { await f.setDisk([foreign]); f.service.listAgents(); } // Fixture observations follow completed custody writes.
      writeFileSync(localAgentsFilePath(fortress.storagePath), "{");
      return original();
    };
    if (kind === "UNREAD") await expect(f.control("lockdown")).rejects.toThrow("could not be read to confirm");
    else await f.control("lockdown");
    expect(overlays.get(f.record.agent_id)).toEqual({ status: "locked_down", status_reason_class: "operator_lockdown" });
    // Readable again, and it settles the id under another identity: the stored status has no row it could describe.
    await f.setDisk([foreign]); // Fixture observations follow completed custody writes.
    expect(f.service.listAgents()).toEqual([]);
    expect(overlays.has(f.record.agent_id)).toBe(false);
    // This operator re-protects the agent: the dashboard shows the file's status, never the refused lockdown.
    const fresh = structuredClone(f.record);
    await f.setDisk([fresh]); // Fixture observations follow completed custody writes.
    expect(f.service.listAgents()).toEqual([fresh]);
    expect(f.registry.get(f.record.agent_id)).not.toHaveProperty("status_reason_class");
  } finally { await fortress.cleanup(); }
});

it("a PREPARE read that shows the agent ABSENT hides it at once, before any refresh", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  f.setDisk([]); // No refresh: only the PREPARE read sees the agent gone.
  const hiddenAtRefusal: boolean[] = [];
  const append = f.auditLog.append.bind(f.auditLog);
  vi.spyOn(f.auditLog, "append").mockImplementation((...args) => {
    if (args[1] === "agent_status_persistence_failed") hiddenAtRefusal.push(isHidden(f.service, f.record.agent_id));
    return append(...args);
  });
  await expect(f.service.resolveInboxItem(queued.inbox_item_id, "approve")).rejects.toThrow("Agent roster binding unavailable");
  expect(hiddenAtRefusal).toEqual([true]);
  expect(f.bind).not.toHaveBeenCalled();
  // Hidden, not removed: the entry stays, so the failure row still carries the agent's status.
  expect(f.registry.get(f.record.agent_id)).not.toBeNull();
  f.service.listAgents();
  await f.auditLog.flush();
  const entries = (await f.auditLog.query({})).entries;
  expect(entries.filter(entry => entry.operation === "agent_status_persistence_failed")).toMatchObject([
    { details: { agent_id: f.record.agent_id, status: f.record.status } },
  ]);
  expect(entries.filter(entry => entry.operation === "agent_roster_absent")).toHaveLength(1);
});

it.each(["holding this approval's pair", "re-protected"] as const)("an agent hidden during the bind wait whose row returns %s before PUBLISH is shown again by the PUBLISH read", async returned => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const prior: typeof f.record = { ...structuredClone(f.record), channel_template_id: "scheduled-digest", policy_id: "prior-policy" };
  f.setDisk([prior]); f.service.listAgents();
  const queued = f.service.bindAgentChannelTemplate(f.record.agent_id, "request-approve-act");
  let back: typeof f.record | undefined;
  f.bind.mockImplementationOnce(async () => {
    const written = structuredClone(f.disk[0]);
    // A complete read without the agent hides it during the wait.
    f.setDisk([]);
    expect(f.service.listAgents()).toEqual([]);
    expect(isHidden(f.service, f.record.agent_id)).toBe(true);
    back = returned === "re-protected" ? { ...written, channel_template_id: "observe-only", policy_id: "reprotected-policy" } : written;
    f.setDisk([back]);
  });
  // Both the bind and the row return.
  await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
  // No refresh after the bind: the PUBLISH read itself shows the agent again, with the row the file holds.
  expect(isHidden(f.service, f.record.agent_id)).toBe(false);
  expect(f.registry.get(f.record.agent_id)).toMatchObject({ channel_template_id: back!.channel_template_id, policy_id: back!.policy_id });
  if (returned !== "re-protected") expect(f.registry.get(f.record.agent_id)?.policy_id).toBe(queued.compiled_policy_id);
  await f.auditLog.flush();
  const entries = (await f.auditLog.query({})).entries;
  const engaged = entries.filter(entry => entry.operation === "agent_policy_change_engaged");
  expect(engaged).toHaveLength(1);
  if (returned === "re-protected") {
    expect(engaged[0]?.details).toMatchObject({ roster: "superseded",
      message: `Agent template binding is in force on the agent controller, but ${SUPERSEDED_REPLACED}.` });
  } else expect(engaged[0]?.details?.roster).toBeUndefined();
  expect(entries.filter(entry => entry.operation === "agent_roster_absent")).toHaveLength(1);
  expect(f.service.listAgents()).toHaveLength(1);
});

it("the stream withdraws an agent hidden as ABSENT and announces it again when its row returns", async () => { // Fixture observations follow completed custody writes.
  const frames: Array<{ agent_id: string; status: string }> = [];
  const f = await rig(undefined, { publishInbox: () => {}, publishAgentStatus: frame => { frames.push(frame); } }); // Fixture observations follow completed custody writes.
  f.service.listAgents();
  frames.length = 0;
  f.setDisk([]); f.service.listAgents();
  expect(frames).toMatchObject([{ agent_id: f.record.agent_id, status: "unknown" }]);
  // A repeated read withdraws nothing twice.
  f.service.listAgents();
  expect(frames).toHaveLength(1);
  // The returning row is unchanged, so the registry does not notify; the projection announces it itself.
  f.setDisk([structuredClone(f.record)]); f.service.listAgents();
  expect(frames).toHaveLength(2);
  expect(frames[1]).toMatchObject({ agent_id: f.record.agent_id });
  expect(frames[1]).toHaveProperty("open_inbox_item_ids", []);
});

// Round 12: a control applied to a hidden agent stamps its entry (so a lift reaches what lockdown reached), its return
// says when the wall disagreed with the file, an owned agent leaving this dashboard is announced, every roster row is
// committed only after its append, and each row renders on the activity feed with its agent id.
const rosterRows = async (f: Awaited<ReturnType<typeof rig>>, operation: string) => { // Fixture observations follow completed custody writes.
  await f.auditLog.flush();
  return (await f.auditLog.query({})).entries.filter(entry => entry.operation === operation);
};
const agentIds = (rows: Array<{ agent_id: string }>) => rows.map(row => row.agent_id).sort();

it("a fortress lockdown that reaches a hidden agent stamps its entry, so a lift by id reaches it and the actuator lift runs", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const b = { ...structuredClone(f.record), agent_id: "agent-b" };
  f.setDisk([structuredClone(f.record), b]); f.service.listAgents();
  // A lost update: the roster keeps only B, so this agent is hidden with its entry still active.
  f.setDisk([b]);
  expect(agentIds(f.service.listAgents())).toEqual(["agent-b"]);
  const queued = f.service.enqueueFortressLockdown();
  await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
  // The hidden entry carries what the wall holds; the operator's list still hides it.
  expect(f.service.getAgent(f.record.agent_id)).toMatchObject({ status: "locked_down", status_reason_class: "operator_lockdown" });
  expect(agentIds(f.service.listAgents())).toEqual(["agent-b"]);
  const lifted: string[] = [];
  const original = f.controller.liftLockdown;
  f.controller.liftLockdown = async (agentId?: string) => { lifted.push(String(agentId)); return original(); };
  // The lift is no longer refused as "not locked down": it runs on the actuator, and the status write is refused as
  // ABSENT, the same typed 409 every control on a hidden agent returns.
  await expect(f.control("lockdown_lift")).rejects.toThrow("Agent control applied, but this agent is no longer on the roster.");
  expect(lifted).toEqual([f.record.agent_id]);
  expect(f.service.getAgent(f.record.agent_id)).toMatchObject({ status: "active" });
  expect(isHidden(f.service, f.record.agent_id)).toBe(true);
  // The roster file never gains the hidden agent's row back from a control.
  expect(f.disk.map(row => row.agent_id)).toEqual(["agent-b"]);
});

it.each([
  ["locked while hidden, the file row returns active", "agent_roster_returned_locked_down", "active"],
  ["locked before it was hidden, lifted while hidden, the file row returns locked", "agent_roster_returned_active", "locked_down"],
  ["locked while hidden, the file row returns locked", null, "locked_down"],
] as const)("a hidden agent whose row returns (%s) shows the file's status, with one row when the wall disagrees", async (path, operation, fileStatus) => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  if (path.startsWith("locked before")) await f.control("lockdown");
  const row = structuredClone(f.disk[0]!);
  f.setDisk([]); f.service.listAgents();
  expect(isHidden(f.service, f.record.agent_id)).toBe(true);
  if (path.startsWith("locked before")) {
    await expect(f.control("lockdown_lift")).rejects.toThrow("no longer on the roster");
  } else {
    const queued = f.service.enqueueFortressLockdown();
    await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
  }
  const returned = fileStatus === "locked_down"
    ? { ...row, status: "locked_down" as const, status_reason_class: "operator_lockdown" as const } : { ...row, status: "active" as const };
  if (fileStatus === "active") delete (returned as Partial<typeof row>).status_reason_class;
  f.setDisk([returned]);
  // The dashboard shows the file's status, never the wall's.
  expect(f.service.listAgents()).toEqual([returned]);
  f.service.listAgents();
  await f.auditLog.flush();
  const returnRows = (await f.auditLog.query({})).entries.filter(entry => entry.operation.startsWith("agent_roster_returned_"));
  // Exactly one row naming what the wall holds, and none when the file already agrees with the wall.
  expect(returnRows).toMatchObject(operation === null ? [] : [
    { operation, details: { agent_id: f.record.agent_id, message: ROSTER_ROW_TEXT[operation] } },
  ]);
  expect(returnRows).toHaveLength(operation === null ? 0 : 1);
});

it("an owned agent that leaves this dashboard is withdrawn from the stream with one row per departure; owned again ends the departure", async () => {
  const frames: Array<{ agent_id: string; status: string }> = [];
  const f = await rig(undefined, { publishInbox: () => {}, publishAgentStatus: frame => { frames.push(frame); } }); // Fixture observations follow completed custody writes.
  const owned = structuredClone(f.record);
  const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other" };
  f.service.listAgents();
  frames.length = 0;
  f.setDisk([foreign]);
  expect(f.service.listAgents()).toEqual([]);
  expect(frames).toMatchObject([{ agent_id: f.record.agent_id, status: "unknown" }]);
  // Repeated reads of the same departure publish and write nothing more.
  f.service.listAgents(); f.service.listAgents();
  expect(frames).toHaveLength(1);
  expect(await rosterRows(f, "agent_roster_left_dashboard")).toMatchObject([
    { details: { agent_id: f.record.agent_id, message: ROSTER_ROW_TEXT.agent_roster_left_dashboard } },
  ]);
  // Owned again: listed and announced, so a second departure writes a second row.
  f.setDisk([owned]);
  expect(f.service.listAgents()).toEqual([owned]);
  expect(frames).toHaveLength(2);
  expect(frames[1]).toMatchObject({ agent_id: f.record.agent_id, status: owned.status });
  expect(await rosterRows(f, "agent_roster_left_dashboard")).toHaveLength(1);
  f.setDisk([foreign]); f.service.listAgents();
  expect(frames).toHaveLength(3);
  expect(frames[2]).toMatchObject({ agent_id: f.record.agent_id, status: "unknown" });
  expect(await rosterRows(f, "agent_roster_left_dashboard")).toHaveLength(2);
  // A foreign id this hub never showed as owned is put silently, as before.
  const stranger = { ...structuredClone(foreign), agent_id: "stranger" };
  f.setDisk([foreign, stranger]); f.service.listAgents();
  expect(frames).toHaveLength(3);
  expect(await rosterRows(f, "agent_roster_left_dashboard")).toHaveLength(2);
});

it("an absence row whose append throws neither aborts the refresh nor counts as written: later ids are projected and the next settled read writes it", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const a = structuredClone(f.record);
  const b = { ...structuredClone(f.record), agent_id: "agent-b" };
  const c = { ...structuredClone(f.record), agent_id: "agent-c" };
  f.setDisk([a, b, c]); f.service.listAgents();
  const append = f.auditLog.append.bind(f.auditLog);
  let failures = 1;
  const attempted: string[] = [];
  vi.spyOn(f.auditLog, "append").mockImplementation((...args) => {
    if (args[1] === "agent_roster_absent") {
      attempted.push(String((args[3] as { agent_id?: string }).agent_id));
      if (failures-- > 0) throw new Error("audit sink down");
    }
    return append(...args);
  });
  const changed = { ...b, harness_version: "changed" };
  f.setDisk([changed]);
  // The failing append is caught per id: the same read still projects every later id.
  expect(f.service.listAgents()).toEqual([changed]);
  expect(isHidden(f.service, a.agent_id)).toBe(true);
  expect(isHidden(f.service, c.agent_id)).toBe(true);
  expect(attempted).toHaveLength(2);
  const [failed, written] = attempted as [string, string];
  expect(new Set([failed, written])).toEqual(new Set([a.agent_id, c.agent_id]));
  expect((await rosterRows(f, "agent_roster_absent")).map(entry => entry.details?.agent_id)).toEqual([written]);
  // The failed row was never marked written, so the next settled read writes it, once.
  f.service.listAgents();
  f.service.listAgents();
  const rows = await rosterRows(f, "agent_roster_absent");
  expect(rows.map(entry => entry.details?.agent_id).sort()).toEqual([a.agent_id, c.agent_id].sort());
  expect(rows).toHaveLength(2);
});

it("the absence, departure and return rows render on the activity feed with their agent id", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const b = { ...structuredClone(f.record), agent_id: "agent-b" };
  f.setDisk([structuredClone(f.record), b]); f.service.listAgents();
  f.setDisk([b]); f.service.listAgents();
  const queued = f.service.enqueueFortressLockdown();
  await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
  f.setDisk([structuredClone(f.record), b]); f.service.listAgents();
  f.setDisk([structuredClone(f.record), { ...b, identity_id: "fortress:/other" }]); f.service.listAgents();
  await f.auditLog.flush();
  const feed = (await f.service.listActivity({})).filter(entry => entry.display_template_id.startsWith("activity.lifecycle.agent_roster_"));
  const rendered = feed.map(entry => renderTemplate(entry.display_template_id, entry.display_template_args, { surface: "activity" })).sort();
  expect(rendered).toEqual([
    `Agent ${f.record.agent_id} returned to the roster file, and the dashboard showed the file's status. When it returned, the last control applied while it was off the roster had left it locked down on the wall.`,
    `Agent ${f.record.agent_id} left the roster file. When it left, this dashboard could still reach it with lockdown and lift.`,
    "Agent agent-b left this dashboard, and from then on it was outside this operator's lockdown reach.",
  ].sort());
  // The sentence names the agent; attribution (the entry's agent_id and the per-agent filter) stays signature-gated.
  expect(feed.every(entry => entry.agent_id === undefined)).toBe(true);
});

it("a page of the agent list counts visible rows when an agent is hidden, and its cursor pages past the hidden one", async () => { // Fixture observations follow completed custody writes.
  const f = await rig(); // Fixture observations follow completed custody writes.
  const rows = ["agent-1", "agent-2", "agent-3", "agent-4"].map(agent_id => ({ ...structuredClone(f.record), agent_id }));
  f.setDisk([structuredClone(f.record), ...rows]);
  const all = f.service.listAgents().map(row => row.agent_id);
  expect(all).toHaveLength(5);
  // Hide the second row of the registry's own order, so an unextended page would come up one row short.
  const hidden = all[1]!;
  f.setDisk([structuredClone(f.record), ...rows].filter(row => row.agent_id !== hidden));
  const visible = all.filter(id => id !== hidden);
  expect(f.service.listAgents({ limit: 2 }).map(row => row.agent_id)).toEqual(visible.slice(0, 2));
  expect(f.service.listAgents({ limit: 2, cursor: visible[1] }).map(row => row.agent_id)).toEqual(visible.slice(2, 4));
  // A cursor on the hidden id still resolves, because its entry is kept.
  expect(f.service.listAgents({ limit: 1, cursor: hidden }).map(row => row.agent_id)).toEqual([visible[1]]);
  expect(isHidden(f.service, hidden)).toBe(true);
});

// Round 13: every decision about a hidden agent's stamp and its return is synchronous (the stamp checks ownership at that
// moment, and the stamped entry is the one record of what the wall was last told), and roster rows are past-tense events
// appended in order per agent, never cancelled, with a failed append retried on the next settled read ahead of later
// rows. Fault schedules hold one append on a deferred promise, act during the hold, then release it.
const rosterOrder = async (f: Awaited<ReturnType<typeof rig>>) => { // Fixture observations follow completed custody writes.
  await f.auditLog.flush();
  return (await f.auditLog.query({})).entries.filter(entry => entry.operation.startsWith("agent_roster_"));
};
// Lets rejected appends reach their handlers: a macrotask turn runs every queued microtask first.
const settle = () => new Promise<void>(resolve => { setImmediate(resolve); });
function holdAppend(f: Awaited<ReturnType<typeof rig>>, operation: string) { // Fixture observations follow completed custody writes.
  const entered = deferred(), release = deferred();
  const append = f.auditLog.append.bind(f.auditLog);
  const rosterCalls: string[] = [];
  let held = false;
  vi.spyOn(f.auditLog, "append").mockImplementation((...args) => {
    if (String(args[1]).startsWith("agent_roster_")) rosterCalls.push(String(args[1]));
    if (!held && args[1] === operation) {
      held = true;
      entered.release();
      return release.promise.then(() => append(...args));
    }
    return append(...args);
  });
  return { entered: entered.promise, release: release.release, rosterCalls };
}

it("a control whose actuator wait sees the hidden agent's row put for another identity never stamps that entry", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const foreign = { ...structuredClone(f.record), identity_id: "fortress:/other", policy_id: "foreign-policy" };
  f.setDisk([]); f.service.listAgents();
  expect(isHidden(f.service, f.record.agent_id)).toBe(true);
  const original = f.controller.lockdown;
  f.controller.lockdown = async () => {
    // During the wait a refresh puts the other identity's row, then that row leaves the file too: the read settles ABSENT.
    f.setDisk([foreign]); f.service.listAgents();
    f.setDisk([]);
    return original();
  };
  await expect(f.control("lockdown")).rejects.toThrow("no longer on the roster");
  // The entry the registry now holds for the other identity keeps that identity's own status.
  expect(f.registry.get(f.record.agent_id)).toEqual(foreign);
  expect(isHidden(f.service, f.record.agent_id)).toBe(false);
});

it("a hidden agent whose row returns while the lockdown's refusal is still being recorded gets exactly one return row", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const row = structuredClone(f.disk[0]!);
  f.setDisk([]); f.service.listAgents();
  const hold = holdAppend(f, "agent_status_persistence_failed");
  const queued = f.service.enqueueFortressLockdown();
  const resolving = f.service.resolveInboxItem(queued.inbox_item_id, "approve");
  await hold.entered;
  // During the hold the stamp is already on the entry; the row returns active and the console refetches the list.
  expect(f.service.getAgent(row.agent_id)).toMatchObject({ status: "locked_down" });
  f.setDisk([row]);
  expect(f.service.listAgents()).toEqual([row]);
  hold.release();
  await resolving;
  f.service.listAgents();
  await vi.waitFor(async () => expect(await rosterOrder(f)).toHaveLength(2));
  expect(await rosterOrder(f)).toMatchObject([
    { operation: "agent_roster_absent", details: { agent_id: row.agent_id, message: ROSTER_ROW_TEXT.agent_roster_absent } },
    { operation: "agent_roster_returned_locked_down",
      details: { agent_id: row.agent_id, message: ROSTER_ROW_TEXT.agent_roster_returned_locked_down } },
  ]);
});

it.each([
  ["leaves this dashboard", "agent_roster_left_dashboard"],
  ["returns after a lockdown applied while it was hidden", "agent_roster_returned_locked_down"],
] as const)("an absence row still in flight when the agent %s lands first, and the later row after it", async (_path, later) => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const row = structuredClone(f.disk[0]!);
  const hold = holdAppend(f, "agent_roster_absent");
  f.setDisk([]); f.service.listAgents();
  await hold.entered;
  if (later === "agent_roster_left_dashboard") {
    f.setDisk([{ ...row, identity_id: "fortress:/other" }]);
    expect(f.service.listAgents()).toEqual([]);
  } else {
    const queued = f.service.enqueueFortressLockdown();
    await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
    f.setDisk([row]);
    expect(f.service.listAgents()).toEqual([row]);
  }
  // Chained: the later row waits behind the one in flight, and nothing cancelled the earlier one.
  expect(hold.rosterCalls).toEqual(["agent_roster_absent"]);
  hold.release();
  await vi.waitFor(async () => expect(await rosterOrder(f)).toHaveLength(2));
  expect(await rosterOrder(f)).toMatchObject([
    { operation: "agent_roster_absent", details: { agent_id: row.agent_id, message: ROSTER_ROW_TEXT.agent_roster_absent } },
    { operation: later, details: { agent_id: row.agent_id, message: ROSTER_ROW_TEXT[later] } },
  ]);
});

it("a failed absence row is never dropped by the agent's return: the next settled read writes it ahead of the return row, one attempt per read", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const row = structuredClone(f.disk[0]!);
  const append = f.auditLog.append.bind(f.auditLog);
  let sinkDown = true;
  const attempts: string[] = [];
  vi.spyOn(f.auditLog, "append").mockImplementation((...args) => {
    if (String(args[1]).startsWith("agent_roster_")) {
      attempts.push(String(args[1]));
      if (sinkDown) return Promise.reject(new Error("audit sink down"));
    }
    return append(...args);
  });
  f.setDisk([]); f.service.listAgents();
  await settle();
  const queued = f.service.enqueueFortressLockdown();
  await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
  await settle();
  f.setDisk([row]);
  expect(f.service.listAgents()).toEqual([row]);
  await settle();
  // Every attempt during the outage was the head (the absence row); the return row waited behind it.
  expect(attempts.length).toBeGreaterThan(0);
  expect(attempts.every(operation => operation === "agent_roster_absent")).toBe(true);
  // A failure never retries itself: with no further read, no further attempt.
  const during = attempts.length;
  await settle(); await settle();
  expect(attempts).toHaveLength(during);
  expect(await rosterOrder(f)).toEqual([]);
  sinkDown = false;
  f.service.listAgents();
  await vi.waitFor(async () => expect(await rosterOrder(f)).toHaveLength(2));
  expect((await rosterOrder(f)).map(entry => entry.operation)).toEqual(["agent_roster_absent", "agent_roster_returned_locked_down"]);
  f.service.listAgents();
  await settle();
  expect(await rosterOrder(f)).toHaveLength(2);
});

it.each(["shows it again directly", "reads it absent first"] as const)("a control on a hidden agent whose read is UNSETTLED is applied, stamped and stored; when the file %s, the return row follows what the dashboard shows", async path => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const row = structuredClone(f.disk[0]!);
  const overlays = (f.service as unknown as { failedStatusWrites: Map<string, unknown> }).failedStatusWrites;
  f.setDisk([]); f.service.listAgents();
  const original = f.controller.lockdown;
  f.controller.lockdown = async () => {
    // The post-await read cannot settle ownership: the agent's only row has no identity.
    f.setDisk([{ ...row, identity_id: undefined } as unknown as typeof row]);
    return original();
  };
  // FAILED: the entry is still this operator's, so the control is a success that could not be saved.
  await f.control("lockdown");
  expect(overlays.get(row.agent_id)).toEqual({ status: "locked_down", status_reason_class: "operator_lockdown" });
  expect(f.service.getAgent(row.agent_id)).toMatchObject({ status: "locked_down", status_reason_class: "operator_lockdown" });
  expect(isHidden(f.service, row.agent_id)).toBe(true);
  if (path === "reads it absent first") {
    // A settled read with no owned row drops the stored status; the stamped entry still records the wall.
    f.setDisk([]); f.service.listAgents();
    expect(overlays.has(row.agent_id)).toBe(false);
  }
  f.setDisk([row]);
  const shown = f.service.listAgents();
  await settle();
  const returns = (await rosterOrder(f)).filter(entry => entry.operation.startsWith("agent_roster_returned_"));
  if (path === "shows it again directly") {
    // The stored status rides on the returned row, so the dashboard and the wall agree: no return row.
    expect(shown).toMatchObject([{ agent_id: row.agent_id, status: "locked_down" }]);
    expect(returns).toEqual([]);
  } else {
    expect(shown).toEqual([row]);
    expect(returns).toMatchObject([{ operation: "agent_roster_returned_locked_down", details: { agent_id: row.agent_id } }]);
  }
});

// Round 14: only a consecutive duplicate collapses, and each agent's chain is capped by HUB_ROSTER_ROW_CHAIN_CAP (must
// match src/hub/constants.ts), the newest event replacing the OWED tail and never the WRITING head, so an agent's last
// roster row is always its newest event.
const rosterChain = (service: HubService, agentId: string) =>
  (service as unknown as { rosterRowChains: Map<string, unknown[]> }).rosterRowChains.get(agentId) ?? [];
function rejectRosterAppends(f: Awaited<ReturnType<typeof rig>>) { // Fixture observations follow completed custody writes.
  const append = f.auditLog.append.bind(f.auditLog);
  const sink = { down: true, attempts: 0 };
  vi.spyOn(f.auditLog, "append").mockImplementation((...args) => {
    if (String(args[1]).startsWith("agent_roster_")) {
      sink.attempts += 1;
      if (sink.down) return Promise.reject(new Error("audit sink down"));
    }
    return append(...args);
  });
  return sink;
}

it("with the audit sink rejecting, an agent that leaves this dashboard, returns, leaves the roster file, returns and leaves this dashboard again gets every row in order, the newest last, once the sink recovers", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const owned = structuredClone(f.disk[0]!);
  const elsewhere = { ...owned, identity_id: "fortress:/other" };
  const sink = rejectRosterAppends(f);
  for (const disk of [[elsewhere], [owned], [], [owned], [elsewhere]]) {
    f.setDisk(disk); f.service.listAgents();
    await settle();
  }
  expect(await rosterOrder(f)).toEqual([]);
  sink.down = false;
  f.service.listAgents();
  await vi.waitFor(async () => expect(await rosterOrder(f)).toHaveLength(3));
  // The second departure is a later event than the absence, so it is written after it, never folded into the first.
  expect(await rosterOrder(f)).toMatchObject([
    { operation: "agent_roster_left_dashboard", details: { agent_id: owned.agent_id, message: ROSTER_ROW_TEXT.agent_roster_left_dashboard } },
    { operation: "agent_roster_absent", details: { agent_id: owned.agent_id, message: ROSTER_ROW_TEXT.agent_roster_absent } },
    { operation: "agent_roster_left_dashboard", details: { agent_id: owned.agent_id, message: ROSTER_ROW_TEXT.agent_roster_left_dashboard } },
  ]);
  f.service.listAgents();
  await settle();
  expect(await rosterOrder(f)).toHaveLength(3);
});

it.each(["rejects every roster row", "holds the first roster row"] as const)("a roster flip storm while the audit sink %s keeps each agent's unwritten rows within the cap, never touches the head, and writes the newest event last", async mode => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const owned = structuredClone(f.disk[0]!);
  const elsewhere = { ...owned, identity_id: "fortress:/other" };
  const sink = mode === "rejects every roster row" ? rejectRosterAppends(f) : undefined;
  const hold = mode === "holds the first roster row" ? holdAppend(f, "agent_roster_absent") : undefined;
  // Each cycle decides an absence row, then a departure row; the storm ends on an absence, so the newest event is a
  // different kind from the event that first filled the chain to its cap.
  const cycles = 3 * HUB_ROSTER_ROW_CHAIN_CAP;
  let reads = 0;
  const read = (disk: Array<typeof owned>) => { f.setDisk(disk); f.service.listAgents(); reads += 1; };
  for (let cycle = 0; cycle < cycles; cycle += 1) {
    read([]);
    if (cycle === cycles - 1) break;
    read([owned]); read([elsewhere]); read([owned]);
    await settle();
    expect(rosterChain(f.service, owned.agent_id).length).toBeLessThanOrEqual(HUB_ROSTER_ROW_CHAIN_CAP);
  }
  await settle();
  expect(rosterChain(f.service, owned.agent_id).length).toBeLessThanOrEqual(HUB_ROSTER_ROW_CHAIN_CAP);
  expect(await rosterOrder(f)).toEqual([]);
  // A failure never retries itself: at most one attempt per settled read.
  if (sink) expect(sink.attempts).toBeLessThanOrEqual(reads);
  if (hold) expect(hold.rosterCalls).toEqual(["agent_roster_absent"]);
  if (sink) { sink.down = false; f.service.listAgents(); }
  hold?.release();
  // The first event (the head) and the newest event both survive; only intermediate events were replaced, and no two
  // consecutive rows repeat one kind.
  const expected = Array.from({ length: HUB_ROSTER_ROW_CHAIN_CAP - 1 },
    (_, index) => (index % 2 === 0 ? "agent_roster_absent" : "agent_roster_left_dashboard"));
  await vi.waitFor(async () => expect(await rosterOrder(f)).toHaveLength(expected.length));
  await settle();
  expect((await rosterOrder(f)).map(entry => entry.operation)).toEqual(expected);
  expect(rosterChain(f.service, owned.agent_id)).toEqual([]);
});

// Round 15: at the cap with three kinds of row, the newest event replaces the OWED tail without folding, so the
// agent's last row is that newest event even when it is a kind the dropped tail was not.
it("at the cap, a return row decided after an absence replaces the waiting absence and is written last, with the head untouched", async () => {
  const f = await rig(); // Fixture observations follow completed custody writes.
  const owned = structuredClone(f.disk[0]!);
  const elsewhere = { ...owned, identity_id: "fortress:/other" };
  const sink = rejectRosterAppends(f);
  const read = async (disk: Array<typeof owned>) => { f.setDisk(disk); f.service.listAgents(); await settle(); };
  // One cycle decides an absence, a return after a lockdown applied while hidden, then a departure: three rows.
  const rowsPerCycle = 3;
  let head: unknown;
  for (let decided = 0; decided < HUB_ROSTER_ROW_CHAIN_CAP; decided += rowsPerCycle) {
    await read([]);
    head ??= rosterChain(f.service, owned.agent_id)[0];
    if (decided + 1 === HUB_ROSTER_ROW_CHAIN_CAP) break;
    const queued = f.service.enqueueFortressLockdown();
    await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
    await read([owned]);
    await read([elsewhere]);
    await read([owned]);
  }
  const chain = () => rosterChain(f.service, owned.agent_id) as Array<{ operation: string }>;
  expect(chain()).toHaveLength(HUB_ROSTER_ROW_CHAIN_CAP);
  expect(chain().slice(-2).map(row => row.operation)).toEqual(["agent_roster_left_dashboard", "agent_roster_absent"]);
  // The newest event: a lockdown reaches the hidden agent, then its row returns active.
  const queued = f.service.enqueueFortressLockdown();
  await f.service.resolveInboxItem(queued.inbox_item_id, "approve");
  await read([owned]);
  expect(chain()).toHaveLength(HUB_ROSTER_ROW_CHAIN_CAP);
  expect(chain().slice(-2).map(row => row.operation)).toEqual(["agent_roster_left_dashboard", "agent_roster_returned_locked_down"]);
  expect(chain()[0]).toBe(head);
  expect(await rosterOrder(f)).toEqual([]);
  sink.down = false;
  f.service.listAgents();
  await vi.waitFor(async () => expect(await rosterOrder(f)).toHaveLength(HUB_ROSTER_ROW_CHAIN_CAP));
  const written = await rosterOrder(f);
  expect(written[0]).toMatchObject({ operation: "agent_roster_absent", details: { agent_id: owned.agent_id } });
  expect(written.slice(-2)).toMatchObject([
    { operation: "agent_roster_left_dashboard", details: { agent_id: owned.agent_id } },
    { operation: "agent_roster_returned_locked_down",
      details: { agent_id: owned.agent_id, message: ROSTER_ROW_TEXT.agent_roster_returned_locked_down } },
  ]);
  expect(chain()).toEqual([]);
});
