// fail-before-exempt: repairs persisted provider fixtures to their declared contract; control and race assertions are unchanged.
import { buildV11Bindings } from "../construction-work-fixture.js";
// Snapshot restoration preserves file-specific refusal reasons. IC-11.
// The controller preserves the lift platform refusal and stopped state. IC-11.
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { randomBytes } from "node:crypto";
import { mkdtemp, readdir, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { MemoryStorage } from "../../../src/storage/memory.js";
import { AuditLog } from "../../../src/operational/audit-log.js";
import type { LocalAgentRecord } from "../../../src/contracts/v1.1/local-agent-records.js";
import type { HubAgentControlAction } from "../../../src/hub/constants.js";
import { HubCapabilityError } from "../../../src/hub/errors.js";
import { writePersistedLocalAgents } from "../../../src/hub/agent-registry-persistence.js";
import { protectionSubjectForUid } from "../../../src/castle-wall/subject-binding.js";
import {
  AgentEgressStopError,
  liftAgentEgressStop,
  type StopAgentEgressInput,
  type StopAgentEgressObservation,
} from "../../../src/castle-wall/provision/agent-stop.js";
import {
  fortressIdFromStoragePath,
} from "../../../src/dashboard/v1_1/wiring.js";
import { CastleWallAgentController } from "../../../src/dashboard/v1_1/castle-wall-agent-controller.js";
import { removeRulesBeforeRestoreWrite, stoppedAgentFixture } from "../../castle-wall/provision/agent-stop-fixture.js";

vi.mock("node:fs/promises", async importOriginal => ({
  ...await importOriginal<typeof import("node:fs/promises")>(),
}));

async function withTmpFortress<T>(
  fn: (storagePath: string) => Promise<T>,
): Promise<T> {
  const storagePath = await mkdtemp(join(tmpdir(), "sanctuary-nf07-controller-"));
  try {
    return await fn(storagePath);
  } finally {
    await rm(storagePath, { recursive: true, force: true });
  }
}

function makeRecord(
  overrides: Partial<LocalAgentRecord> = {},
): LocalAgentRecord {
  const fortressId = overrides.identity_id ?? "operator-nf07";
  return {
    version: "1.1",
    agent_id: "agent-nf07",
    identity_id: "operator-nf07",
    harness: "claude_code",
    model_provider: { vendor: "anthropic", model_id: "claude", runs_locally: false },
    policy_id: "policy-1",
    status: "active",
    budget_summary: {} as never,
    protection_subject: subjectForUid(fortressId, 503),
    last_activity_at: "2026-08-08T00:00:00.000Z",
    wrapped_at: "2026-08-08T00:00:00.000Z",
    capabilities: {
      can_pause: false,
      can_resume: false,
      can_restart: false,
      can_unwrap: false,
      can_lockdown: true,
      can_chat: false,
      can_change_template: false,
    },
    ...overrides,
  };
}

function subjectForUid(fortressId: string, uid: number): string {
  const subject = protectionSubjectForUid(fortressId, uid);
  if (subject === null) throw new Error("test subject must resolve");
  return subject;
}

function engagedObservation(
  storagePath: string,
): StopAgentEgressObservation {
  return {
    outcome: "engaged",
    agent_uid: 503,
    revoked_rule_ids: ["provisioned-harness-allow"],
    residual_allow_count: 0,
    reload_confirmed: true,
    snapshot_path: join(storagePath, "state", "_hub", "stop-snapshots", "agent.json"),
  };
}

function makeAuditLog(): AuditLog {
  return new AuditLog(new MemoryStorage(), randomBytes(32));
}

async function listSourceFiles(dir: string): Promise<string[]> {
  const entries = await readdir(dir, { withFileTypes: true });
  const nested = await Promise.all(
    entries.map(async (entry) => {
      const path = join(dir, entry.name);
      if (entry.isDirectory()) return listSourceFiles(path);
      return path.endsWith(".ts") ? [path] : [];
    }),
  );
  return nested.flat();
}

describe("CastleWallAgentController", () => {
  it("refuses unsupported process actions with stable NF07 reason codes", async () => {
    const record = makeRecord();
    const controller = new CastleWallAgentController({
      storagePath: "/tmp/sanctuary-nf07",
      fortressPath: "/tmp/sanctuary-nf07",
      fortressId: "operator-nf07",
      auditLog: makeAuditLog(),
      now: () => new Date("2026-08-08T00:00:00.000Z"),
      getAgentRecord: (agentId) => (agentId === record.agent_id ? record : null),
      stopAgentEgress: async () => engagedObservation("/tmp/sanctuary-nf07"),
    });

    const cases: Array<[HubAgentControlAction, () => Promise<unknown>, string]> = [
      [
        "pause",
        () => controller.pause(record.agent_id),
        "agent_control_pause_unsupported_no_process_handle",
      ],
      [
        "resume",
        () => controller.resume(record.agent_id),
        "agent_control_resume_unsupported_no_process_handle",
      ],
      [
        "restart",
        () => controller.restart(record.agent_id),
        "agent_control_restart_unsupported_no_process_handle",
      ],
      [
        "unwrap",
        () => controller.unwrap(record.agent_id),
        "agent_control_unwrap_unsupported_operator_decision_pending",
      ],
    ];

    for (const [action, call, reasonCode] of cases) {
      expect(controller.supports(action, record.agent_id)).toBe(false);
      await expect(call()).rejects.toMatchObject({ reasonCode });
    }
  });

  it("converts stop refusals into HubCapabilityError reason codes", async () => {
    const record = makeRecord();
    const controller = new CastleWallAgentController({
      storagePath: "/tmp/sanctuary-nf07",
      fortressPath: "/tmp/sanctuary-nf07",
      fortressId: "operator-nf07",
      auditLog: makeAuditLog(),
      now: () => new Date("2026-08-08T00:00:00.000Z"),
      getAgentRecord: (agentId) => (agentId === record.agent_id ? record : null),
      stopAgentEgress: async () => {
        throw new AgentEgressStopError("stop_enforcement_not_verified");
      },
    });

    await expect(controller.lockdown(record.agent_id)).rejects.toMatchObject({
      reasonCode: "stop_enforcement_not_verified",
    });
  });

  it("production v1.1 wiring installs the Castle Wall controller and reaches the stop chokepoint", async () => {
    await withTmpFortress(async (storagePath) => {
      const fortressId = fortressIdFromStoragePath(storagePath);
      const identityId = "operator-nf07";
      const record = makeRecord({
        identity_id: identityId,
        protection_subject: subjectForUid(fortressId, 503),
      });
      await writePersistedLocalAgents(storagePath, [record]); // Fixture observations follow completed custody writes.

      let captured: StopAgentEgressInput | null = null;
      const { hubService } = await buildV11Bindings({
        identityId,
        fortressId,
        storagePath,
        auditLog: makeAuditLog(),
        stopAgentEgress: async (input) => {
          captured = input;
          return engagedObservation(storagePath);
        },
      });
      const controller = (
        hubService as unknown as {
          deps: { agentController: unknown };
        }
      ).deps.agentController;
      expect(controller).toBeInstanceOf(CastleWallAgentController);

      const enqueued = await hubService.controlAgent(record.agent_id, "lockdown");
      expect("inbox_item_id" in enqueued).toBe(true);
      const itemId = "inbox_item_id" in enqueued ? enqueued.inbox_item_id : "";
      const resolved = await hubService.resolveInboxItem(itemId, "approve");

      expect(captured).toMatchObject({
        agentId: record.agent_id,
        protectionSubject: record.protection_subject,
        fortressId,
        fortressPath: storagePath,
        storagePath,
      });
      expect(resolved.kind).toBe("approval_pending");
      if (resolved.kind === "approval_pending") {
        expect(resolved.resolution_payload).toMatchObject({
          outcome: "engaged",
          agent_uid: 503,
          revoked_rule_ids: ["provisioned-harness-allow"],
          residual_allow_count: 0,
          reload_confirmed: true,
        });
      }
    });
  });

  it("does not leave the old placeholder controller in the shipped source tree", async () => {
    const srcFiles = await listSourceFiles(join(process.cwd(), "src"));
    const matches: string[] = [];
    for (const file of srcFiles) {
      const source = await readFile(file, "utf8");
      if (source.includes("CapabilityErrorAgentController")) {
        matches.push(file);
      }
    }
    expect(matches).toEqual([]);
  });
});

// Per-agent restoration uses the shipped controller and preserves honest reload status. IC-11.
import { vi } from "vitest";
import { HUB_AGENT_STATUSES } from "../../../src/contracts/v1.1/constants.js";
import type { LiftAgentEgressStopInput } from "../../../src/castle-wall/provision/agent-stop.js";

describe("per-agent lockdown lift controller IC-11", () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ["Date"] });
    vi.setSystemTime(new Date("2026-10-27T00:00:00.000Z"));
  });
  afterEach(() => {
    vi.restoreAllMocks();
    vi.useRealTimers();
  });
  function controllerFor(record: LocalAgentRecord, storagePath: string, lift?: typeof import("../../../src/castle-wall/provision/agent-stop.js").liftAgentEgressStop) {
    return new CastleWallAgentController({
      storagePath, fortressPath: storagePath, fortressId: record.identity_id,
      auditLog: makeAuditLog(), now: () => new Date("2026-10-26T00:00:00.000Z"),
      getAgentRecord: id => id === record.agent_id ? record : null,
      liftAgentEgressStop: lift,
    });
  }

  it("only locked agents with explicit permission support lifting, and every other status refuses before the actuator", async () => {
    const record = makeRecord();
    const lift = vi.fn();
    const controller = controllerFor(record, "/unused-fixture", lift);
    for (const status of HUB_AGENT_STATUSES) {
      record.status = status;
      expect(controller.supports("lockdown_lift", record.agent_id)).toBe(status === "locked_down");
      if (status !== "locked_down") {
        await expect(controller.liftLockdown(record.agent_id)).rejects.toMatchObject({ reasonCode: "agent_control_lockdown_lift_unsupported_not_locked_down" });
      }
    }
    record.status = "locked_down";
    record.capabilities.can_lockdown = false;
    expect(controller.supports("lockdown_lift", record.agent_id)).toBe(false);
    await expect(controller.liftLockdown(record.agent_id)).rejects.toBeInstanceOf(HubCapabilityError);
    expect(controller.supports("lockdown_lift", "missing-agent")).toBe(false);
    await expect(controller.liftLockdown("missing-agent")).rejects.toMatchObject({ statusCode: 404 }); // Unknown agent cannot consume a snapshot.
    expect(lift).not.toHaveBeenCalled();
  });

  it.each([true, false])("production wiring reaches the lift actuator after approval with reload confirmed=%s", async reloadConfirmed => {
    await withTmpFortress(async storagePath => {
      const fortressId = fortressIdFromStoragePath(storagePath);
      const record = makeRecord({ status: "locked_down", status_reason_class: "operator_lockdown" });
      await writePersistedLocalAgents(storagePath, [record]); // Fixture observations follow completed custody writes.
      const lift = vi.fn(async (_input: LiftAgentEgressStopInput) => ({
        restored_rule_ids: ["allow-inference"], removed_rule_ids: ["temporary-rule"],
        reload_confirmed: reloadConfirmed, snapshot_path: join(storagePath, "private-snapshot.json"),
      }));
      const auditLog = makeAuditLog();
      const { hubService } = await buildV11Bindings({
        identityId: record.identity_id, fortressId, storagePath, auditLog,
        liftAgentEgressStop: lift,
      });
      const enqueued = await hubService.controlAgent(record.agent_id, "lockdown_lift");
      expect("inbox_item_id" in enqueued).toBe(true);
      expect(lift).not.toHaveBeenCalled();
      const resolved = await hubService.resolveInboxItem("inbox_item_id" in enqueued ? enqueued.inbox_item_id : "", "approve");
      expect(lift).toHaveBeenCalledTimes(1); // One approved request reaches one real controller invocation.
      expect(lift).toHaveBeenCalledWith({ agentId: record.agent_id, fortressPath: storagePath, storagePath });
      expect(resolved).toMatchObject({ resolution_payload: {
        outcome: reloadConfirmed ? "restored" : "partial", reload_confirmed: reloadConfirmed,
        restored_rule_ids: ["allow-inference"], removed_rule_ids: ["temporary-rule"],
      } });
      expect(JSON.stringify(resolved)).not.toContain(storagePath);
      expect(hubService.getAgent(record.agent_id).status).toBe(reloadConfirmed ? "active" : "locked_down");
      if (reloadConfirmed) expect(hubService.getAgent(record.agent_id)).not.toHaveProperty("status_reason_class");
      else expect(await hubService.controlAgent(record.agent_id, "lockdown_lift")).toMatchObject({ status: "approval_pending" });
      await auditLog.flush();
    });
  });

  it("the real lift actuator refuses a missing snapshot in temporary storage", async () => {
    await withTmpFortress(async storagePath => {
      const record = makeRecord({ status: "locked_down" });
      const controller = controllerFor(record, storagePath, input => liftAgentEgressStop({ ...input, platform: "darwin" }));
      await expect(controller.liftLockdown(record.agent_id)).rejects.toMatchObject({ reasonCode: "lockdown_lift_no_snapshot" });
      expect(record.status).toBe("locked_down");
    });
  });

  it("serves the real lift platform refusal unchanged and preserves the snapshot without reloading", async () => {
    await withTmpFortress(async storagePath => {
      const record = makeRecord({ status: "locked_down" });
      const { stopped } = await stoppedAgentFixture(storagePath, record.agent_id);
      const snapshotBytes = await readFile(stopped.snapshot_path);
      const reloadPolicy = vi.fn(async () => ({ ok: true }));
      const controller = controllerFor(record, storagePath, input => liftAgentEgressStop({
        ...input, platform: "linux", reloadPolicy,
      }));

      const result = await controller.liftLockdown(record.agent_id).catch(error => error);

      expect.soft(result).toBeInstanceOf(HubCapabilityError);
      expect.soft(result).toMatchObject({ reasonCode: "stop_unsupported_platform", statusCode: 422 });
      await expect.soft(readFile(stopped.snapshot_path)).resolves.toEqual(snapshotBytes);
      expect.soft(reloadPolicy).not.toHaveBeenCalled();
      expect.soft(record.status).toBe("locked_down");
    });
  });

  it("maps restoration refusals and propagates unexpected actuator failures", async () => {
    const record = makeRecord({ status: "locked_down" });
    const refused = controllerFor(record, "/unused-fixture", async () => { throw new AgentEgressStopError("stop_residual_allow_rules"); });
    await expect(refused.liftLockdown(record.agent_id)).rejects.toMatchObject({ reasonCode: "stop_residual_allow_rules" });
    const fault = new Error("actuator fault");
    const failed = controllerFor(record, "/unused-fixture", async () => { throw fault; });
    await expect(failed.liftLockdown(record.agent_id)).rejects.toBe(fault);
  });

  it("propagates the same raw rule-file ENOENT from the lift dependency", async () => {
    await withTmpFortress(async storagePath => {
      const record = makeRecord({ status: "locked_down" });
      const fault: NodeJS.ErrnoException = Object.assign(new Error("Rule file is missing."), {
        code: "ENOENT", path: join(storagePath, "policy", "egress", "rules", "agent-allow.json"),
      });
      const controller = controllerFor(record, storagePath, async () => { throw fault; });
      await expect(controller.liftLockdown(record.agent_id)).rejects.toBe(fault);
    });
  });

  it("maps the typed snapshot reason to the served no-snapshot code", async () => {
    const record = makeRecord({ status: "locked_down" });
    const controller = controllerFor(record, "/unused-fixture", async () => {
      throw new AgentEgressStopError("stop_snapshot_missing");
    });
    await expect(controller.liftLockdown(record.agent_id)).rejects.toMatchObject({
      reasonCode: "lockdown_lift_no_snapshot",
    });
  });

  it("serves the real restore refusal when a present snapshot's rules directory disappears", async () => {
    await withTmpFortress(async storagePath => {
      const record = makeRecord({ status: "locked_down" });
      const { stopped, rulesDir, rulePath } = await stoppedAgentFixture(storagePath, record.agent_id);
      await rm(rulesDir, { recursive: true });
      removeRulesBeforeRestoreWrite(rulesDir, rulePath);
      const controller = controllerFor(record, storagePath, input => liftAgentEgressStop({ ...input, platform: "darwin" }));
      await expect(controller.liftLockdown(record.agent_id)).rejects.toMatchObject({
        reasonCode: "stop_residual_allow_rules",
      });
      await expect(readFile(stopped.snapshot_path, "utf8")).resolves.toContain("agent-allow.json");
    });
  });
});

// Refused lift approvals preserve the operator's reason through authenticated dispatch. IC-11.
import { liftFixture, LIFT_REASONS, REFUSAL_STATUS, refusalDetail } from "../../hub/lift-refusal-fixture.js";

describe("wired lift refusal feedback", () => {
  it("stale lift approval reports its reason without invoking the actuator or resolving the item", async () => {
    const lift = vi.fn();
    const f = await liftFixture(lift);
    try {
      const id = await f.enqueue();
      await f.setStatus("active"); // Fixture observations follow completed custody writes.
      const reply = await f.call(`/api/hub/inbox/${id}/approve`);
      expect(reply.statusCode).toBe(REFUSAL_STATUS);
      expect(reply.json()).toEqual({ ok: false, error: "HubCapabilityError", detail: refusalDetail(LIFT_REASONS[0]) });
      expect(reply.headers["Cache-Control"]).toBe("no-store");
      expect(lift).not.toHaveBeenCalled();
      expect(f.inboxStore.get(id)?.resolved).toBe(false);
      await f.auditLog.flush();
      expect((await f.auditLog.query({})).entries).toEqual(expect.arrayContaining([expect.objectContaining({ operation: "agent_lockdown_lift_refused", details: expect.objectContaining({ reason_code: LIFT_REASONS[0] }) })]));
    } finally { await f.close(); }
  });

  it("real missing snapshot approval reports its reason before any restore", async () => {
    const f = await liftFixture();
    const write = vi.spyOn(await import("node:fs/promises"), "writeFile");
    try {
      const id = await f.enqueue();
      write.mockClear();
      const reply = await f.call(`/api/hub/inbox/${id}/approve`);
      expect(reply.statusCode).toBe(REFUSAL_STATUS);
      expect(reply.json()).toEqual({ ok: false, error: "HubCapabilityError", detail: refusalDetail(LIFT_REASONS[1]) });
      expect(write).not.toHaveBeenCalled();
      expect(f.inboxStore.get(id)?.resolved).toBe(false);
      expect(f.service.getAgent(f.record.agent_id).status).toBe("locked_down");
    } finally { write.mockRestore(); await f.close(); }
  });

  it("concurrent lift approvals disclose only the losing refusal while one actuator completes", async () => {
    let entered!: () => void;
    let release!: () => void;
    const admitted = new Promise<void>(resolve => { entered = resolve; });
    const gate = new Promise<void>(resolve => { release = resolve; });
    const lift = vi.fn(async () => { entered(); await gate; return { restored_rule_ids: [], removed_rule_ids: [], reload_confirmed: true, snapshot_path: "fixture" }; });
    const f = await liftFixture(lift);
    let winner: ReturnType<typeof f.call> | undefined;
    try {
      const first = await f.enqueue();
      const second = await f.enqueue();
      winner = f.call(`/api/hub/inbox/${first}/approve`);
      await admitted;
      const loser = await f.call(`/api/hub/inbox/${second}/approve`);
      expect(loser.statusCode).toBe(REFUSAL_STATUS);
      expect(loser.json()).toEqual({ ok: false, error: "HubCapabilityError", detail: refusalDetail(LIFT_REASONS[0]) });
      expect(f.inboxStore.get(second)?.resolved).toBe(false);
      expect(lift).toHaveBeenCalledTimes(1);
      release();
      expect((await winner).json().data.item.resolution_payload.outcome).toBe("restored");
    } finally { release(); await winner; await f.close(); }
  });
});
