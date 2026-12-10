import { buildV11Bindings } from "../dashboard/construction-work-fixture.js";
/**
 * v1.1.5 (Finding Z) — wrap persists a hub `LocalAgentRecord` so the
 * v1.1 dashboard's Agents view reflects what wrap registered.
 *
 * v1.1.1 shipped the hub API surface (`/api/hub/agents`) backed by an
 * in-memory `InMemoryLocalAgentRegistry` that was constructed empty on
 * every boot (`server/src/dashboard/v1_1/wiring.ts:12-15` documented the
 * deferral). The 2026-04-27 acceptance drill arrested at Phase 1.3
 * because wrap reported success while the v1.1 dashboard's Agents view
 * stayed empty: wrap had no write-side path into the registry, and the
 * registry had no read-side path off disk.
 *
 * v1.1.5 closes the gap with a single hub-layer file at
 * `<storagePath>/state/_hub/local-agents.json`. These tests pin three
 * surfaces:
 *
 *   1. The persistence module's atomic write + best-effort read +
 *      upsert-by-agent_id behavior.
 *   2. `runWrap` end-to-end: a fresh wrap creates the file with mode
 *      0600 and the correct record; a second wrap of a different harness
 *      against the same fortress appends; re-wrapping the same harness
 *      updates rather than duplicates.
 *   3. `buildV11Bindings()` rehydrates the registry from the file when
 *      `storagePath` is passed, so the wrap-auto dashboard and the
 *      standalone dashboard both surface the persisted records.
 *
 * The L1 cognitive identity layer is intentionally left at lazy-init
 * (created on first fortress-unlock; see `cli.ts:588-593`). The hub
 * registry and L1 identities track different concerns and stay
 * decoupled in this hotfix.
 */

import {
  afterEach,
  beforeEach,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { mkdirSync, statSync, writeFileSync } from "node:fs";
import {
  cp,
  mkdir,
  readFile,
  rm,
  stat,
} from "node:fs/promises";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  localAgentsFilePath,
  readPersistedLocalAgents,
  upsertPersistedLocalAgent,
  writePersistedLocalAgents,
} from "../../src/hub/agent-registry-persistence.js";
import {
  fortressIdFromStoragePath,
} from "../../src/dashboard/v1_1/wiring.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import {
  runWrap,
  type DashboardStarter,
  type RunWrapDeps,
  type WrapOptions,
} from "../../src/wrap/cli.js";
import type { AutoProvisionSummary } from "../../src/wrap/auto-provision.js";
import { establishWrapCustody } from "../../src/wrap/custody-flow.js";
import {
  WORKLOAD_LIFECYCLE_OPS,
  WorkloadRegistry,
} from "../../src/workload-lifecycle/index.js";
import type { DashboardHandle } from "../../src/dashboard/index.js";
import type { LocalAgentRecord } from "../../src/contracts/v1.1/local-agent-records.js";
import { randomBytes } from "node:crypto";

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const fixturesDir = join(__dirname, "..", "harness", "fixtures");

function makeRecord(partial: Partial<LocalAgentRecord> = {}): LocalAgentRecord {
  const nowIso = new Date().toISOString();
  return {
    version: "1.1",
    agent_id: "agent:claude_code:test-fortress-id",
    identity_id: "fortress:/tmp/test",
    harness: "claude_code",
    model_provider: {
      vendor: "unknown",
      model_id: "unknown",
      runs_locally: false,
    },
    policy_id: "unbound",
    status: "active",
    budget_summary: { last_refreshed_at: nowIso },
    last_activity_at: nowIso,
    wrapped_at: nowIso,
    capabilities: {
      can_pause: false,
      can_resume: false,
      can_restart: false,
      can_unwrap: true,
      can_lockdown: false,
      can_chat: false,
      can_change_template: false,
    },
    ...partial,
  };
}

describe("agent-registry-persistence module", () => {
  let tmpFortress: string;

  beforeEach(async () => {
    tmpFortress = join(
      tmpdir(),
      `sanctuary-z-persist-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    await mkdir(tmpFortress, { recursive: true, mode: 0o700 });
  });

  afterEach(async () => {
    await rm(tmpFortress, { recursive: true, force: true });
  });

  it("localAgentsFilePath returns the canonical hub-layer path", () => {
    const path = localAgentsFilePath(tmpFortress);
    expect(path).toBe(
      join(tmpFortress, "state", "_hub", "local-agents.json"),
    );
  });

  it("readPersistedLocalAgents returns [] when the file does not exist", () => {
    expect(readPersistedLocalAgents(tmpFortress)).toEqual([]);
  });

  it("readPersistedLocalAgents returns [] on JSON parse error (best-effort)", async () => {
    const path = localAgentsFilePath(tmpFortress);
    await mkdir(dirname(path), { recursive: true });
    writeFileSync(path, "not valid json{{{", { mode: 0o600 });
    expect(readPersistedLocalAgents(tmpFortress)).toEqual([]);
  });

  it("readPersistedLocalAgents returns [] when payload lacks agents array", async () => {
    const path = localAgentsFilePath(tmpFortress);
    await mkdir(dirname(path), { recursive: true });
    writeFileSync(
      path,
      JSON.stringify({ version: "1.1", wrong_field: 42 }),
      { mode: 0o600 },
    );
    expect(readPersistedLocalAgents(tmpFortress)).toEqual([]);
  });

  it("writePersistedLocalAgents creates the file with mode 0600", async () => {
    const record = makeRecord();
    await writePersistedLocalAgents(tmpFortress, [record]); // Fixture observations follow completed custody writes.
    const path = localAgentsFilePath(tmpFortress);
    const s = await stat(path);
    // Mask off the file-type bits; only the permission bits should be 0o600.
    expect((s.mode & 0o777).toString(8)).toBe("600");
  });

  it("writePersistedLocalAgents creates the parent directory chain with mode 0700", async () => {
    const record = makeRecord();
    await writePersistedLocalAgents(tmpFortress, [record]); // Fixture observations follow completed custody writes.
    const hubDir = join(tmpFortress, "state", "_hub");
    const s = await stat(hubDir);
    expect((s.mode & 0o777).toString(8)).toBe("700");
  });

  it("write + read round-trip preserves all fields (single record)", async () => { // Fixture observations follow completed custody writes.
    const record = makeRecord({
      agent_id: "agent:claude_code:abc123",
      harness_version: "1.0.40",
    });
    await writePersistedLocalAgents(tmpFortress, [record]); // Fixture observations follow completed custody writes.
    const read = readPersistedLocalAgents(tmpFortress);
    expect(read).toHaveLength(1);
    expect(read[0]).toEqual(record);
  });

  it("write + read round-trip preserves multiple records in order", async () => { // Fixture observations follow completed custody writes.
    const a = makeRecord({ agent_id: "a", harness: "claude_code" });
    const b = makeRecord({ agent_id: "b", harness: "openclaw" });
    const c = makeRecord({ agent_id: "c", harness: "cursor" });
    await writePersistedLocalAgents(tmpFortress, [a, b, c]); // Fixture observations follow completed custody writes.
    const read = readPersistedLocalAgents(tmpFortress);
    expect(read.map((r) => r.agent_id)).toEqual(["a", "b", "c"]);
  });

  it("upsertPersistedLocalAgent appends a new record when agent_id is novel", async () => { // Fixture observations follow completed custody writes.
    const a = makeRecord({ agent_id: "a" });
    const b = makeRecord({ agent_id: "b", harness: "openclaw" });
    await upsertPersistedLocalAgent(tmpFortress, a); // Fixture observations follow completed custody writes.
    await upsertPersistedLocalAgent(tmpFortress, b); // Fixture observations follow completed custody writes.
    const read = readPersistedLocalAgents(tmpFortress);
    expect(read).toHaveLength(2);
    expect(read.map((r) => r.agent_id).sort()).toEqual(["a", "b"]);
  });

  it("upsertPersistedLocalAgent preserves wrapped_at and bumps last_activity_at on update", async () => {
    const original = makeRecord({
      agent_id: "agent:claude_code:fixed",
      wrapped_at: "2026-01-01T00:00:00.000Z",
      last_activity_at: "2026-01-01T00:00:00.000Z",
    });
    await upsertPersistedLocalAgent(tmpFortress, original); // Fixture observations follow completed custody writes.
    // Wait a tick so the new last_activity_at is observably later.
    await new Promise((r) => setTimeout(r, 5));
    const updated = makeRecord({
      agent_id: "agent:claude_code:fixed",
      wrapped_at: "2099-12-31T23:59:59.999Z",
      last_activity_at: "2099-12-31T23:59:59.999Z",
      harness_version: "1.1.0",
    });
    await upsertPersistedLocalAgent(tmpFortress, updated); // Fixture observations follow completed custody writes.
    const read = readPersistedLocalAgents(tmpFortress);
    expect(read).toHaveLength(1);
    expect(read[0]!.wrapped_at).toBe("2026-01-01T00:00:00.000Z");
    expect(read[0]!.last_activity_at).not.toBe("2026-01-01T00:00:00.000Z");
    expect(read[0]!.harness_version).toBe("1.1.0");
  });

  it("upsertPersistedLocalAgent returns the next list (avoids re-read race)", async () => { // Fixture observations follow completed custody writes.
    const a = makeRecord({ agent_id: "a" });
    const result = await upsertPersistedLocalAgent(tmpFortress, a); // Fixture observations follow completed custody writes.
    expect(result).toHaveLength(1);
    expect(result[0]!.agent_id).toBe("a");
  });
});

describe("buildV11Bindings rehydrates from local-agents.json", () => {
  let tmpFortress: string;

  beforeEach(async () => {
    tmpFortress = join(
      tmpdir(),
      `sanctuary-z-rehydrate-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    await mkdir(tmpFortress, { recursive: true, mode: 0o700 });
  });

  afterEach(async () => {
    await rm(tmpFortress, { recursive: true, force: true });
  });

  it("seeds an empty registry when storagePath has no persisted file (first boot)", async () => {
    const auditLog = new AuditLog(new MemoryStorage(), randomBytes(32));
    const { hubService } = await buildV11Bindings({
      identityId: "id-1",
      fortressId: fortressIdFromStoragePath(tmpFortress),
      auditLog,
      storagePath: tmpFortress,
    });
    expect(hubService.listAgents()).toEqual([]);
  });

  it("rehydrates the registry from the persisted file", async () => {
    // hub-service filters listAgents by identity_id, so seeded records
    // must declare the same identity the bindings are constructed with.
    // This mirrors the production shape: wrap and the standalone
    // dashboard both bind `identityId: fortress:${storagePath}` and
    // wrap writes records with the same value.
    const operatorIdentity = `fortress:${tmpFortress}`;
    const a = makeRecord({
      agent_id: "agent:claude_code:x",
      harness: "claude_code",
      identity_id: operatorIdentity,
    });
    const b = makeRecord({
      agent_id: "agent:openclaw:x",
      harness: "openclaw",
      identity_id: operatorIdentity,
    });
    await writePersistedLocalAgents(tmpFortress, [a, b]); // Fixture observations follow completed custody writes.
    const auditLog = new AuditLog(new MemoryStorage(), randomBytes(32));
    const { hubService } = await buildV11Bindings({
      identityId: operatorIdentity,
      fortressId: fortressIdFromStoragePath(tmpFortress),
      auditLog,
      storagePath: tmpFortress,
    });
    const agents = hubService.listAgents();
    expect(agents.map((r) => r.agent_id).sort()).toEqual([
      "agent:claude_code:x",
      "agent:openclaw:x",
    ]);
  });

  it("keeps empty-boot hub reads available while refusing a current corrupt-roster observation", async () => {
    const path = localAgentsFilePath(tmpFortress);
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    writeFileSync(path, "{ not valid json", { mode: 0o600 });
    const auditLog = new AuditLog(new MemoryStorage(), randomBytes(32));
    const { hubService } = await buildV11Bindings({
      identityId: "id-1",
      fortressId: fortressIdFromStoragePath(tmpFortress),
      auditLog,
      storagePath: tmpFortress,
    });
    expect(hubService.listAgents()).toEqual([]);
    expect(hubService.listInbox()).toEqual([]);
    expect(() => hubService.listEnforcementRoster()).toThrow("Agent roster is unreadable");
    await auditLog.flush();
    expect((await auditLog.query({})).entries.filter(row => row.operation === "agent_roster_read_failed")).toHaveLength(1);
  });
});

describe("runWrap persists a LocalAgentRecord (Finding Z)", () => {
  let tmpHome: string;
  let originalHome: string | undefined;
  let originalStoragePath: string | undefined;
  let originalPassphrase: string | undefined;
  let stderrSpy: ReturnType<typeof vi.spyOn>;

  beforeEach(async () => {
    tmpHome = join(
      tmpdir(),
      `sanctuary-z-runwrap-${Date.now()}-${Math.random().toString(36).slice(2)}`,
    );
    await mkdir(tmpHome, { recursive: true });
    originalHome = process.env.HOME;
    originalStoragePath = process.env.SANCTUARY_STORAGE_PATH;
    originalPassphrase = process.env.SANCTUARY_PASSPHRASE;
    process.env.HOME = tmpHome;
    process.env.SANCTUARY_STORAGE_PATH = join(tmpHome, ".sanctuary");
    process.env.SANCTUARY_PASSPHRASE = "fixture-passphrase-z";
    stderrSpy = vi.spyOn(console, "error").mockImplementation(() => {});
  });

  afterEach(async () => {
    stderrSpy.mockRestore();
    if (originalHome === undefined) delete process.env.HOME;
    else process.env.HOME = originalHome;
    if (originalStoragePath === undefined) {
      delete process.env.SANCTUARY_STORAGE_PATH;
    } else {
      process.env.SANCTUARY_STORAGE_PATH = originalStoragePath;
    }
    if (originalPassphrase === undefined) delete process.env.SANCTUARY_PASSPHRASE;
    else process.env.SANCTUARY_PASSPHRASE = originalPassphrase;
    vi.restoreAllMocks();
    await rm(tmpHome, { recursive: true, force: true });
  });

  function deps(): RunWrapDeps {
    const startDashboard: DashboardStarter = async (startOpts) => {
      return {
        url: `http://127.0.0.1:${startOpts.port}`,
        port: startOpts.port,
        host: "127.0.0.1",
        mode: "co-located",
        stop: async () => {},
        setV11Bindings: () => {},
        setV11LoopbackAutoAuth: () => {},
      } as unknown as DashboardHandle;
    };
    return {
      startDashboard,
      openBrowser: async () => {},
      resolvePassphrase: async () => ({
        value: "fixture-passphrase-z",
        location: "fixture-keychain",
        source: "generated" as const,
      }),
    };
  }

  async function installFixture(
    relPath: string,
    fixtureName: string,
  ): Promise<string> {
    const target = join(tmpHome, relPath);
    await mkdir(dirname(target), { recursive: true });
    await cp(join(fixturesDir, fixtureName), target);
    return target;
  }

  function storagePath(): string {
    return process.env.SANCTUARY_STORAGE_PATH!;
  }

  function options(extra: WrapOptions = {}): WrapOptions {
    return { claudeCode: true, noOpen: true, ...extra };
  }

  async function workloadAuditLog(): Promise<AuditLog> {
    const custody = await establishWrapCustody({
      storagePath: storagePath(),
      passphrase: "fixture-passphrase-z",
      interactive: false,
    });
    return new AuditLog(
      new FilesystemStorage(join(storagePath(), "state")),
      custody.masterKey,
    );
  }

  async function expectRecordedWorkloadRegistration(
    persisted: LocalAgentRecord,
  ): Promise<void> {
    const auditLog = await workloadAuditLog();
    const registered = await auditLog.query({
      operation_type: WORKLOAD_LIFECYCLE_OPS.REGISTERED,
    });
    expect(registered.entries).toHaveLength(1);
    expect(registered.entries[0]!.identity_id).toBe(
      fortressIdFromStoragePath(storagePath()),
    );
    expect(registered.entries[0]!.details).toMatchObject({
      workload_id: persisted.agent_id,
      instance_id: persisted.agent_id,
      workload_class: "wrapped-agent-harness",
      consent_ref: null,
      consent_status: "absent",
      state_disposition: "running",
      manufactured_preference_caveat: true,
    });

    const registry = await WorkloadRegistry.fromAuditLog(auditLog);
    expect(registry.get(persisted.agent_id)).toMatchObject({
      workload_id: persisted.agent_id,
      state: "registered",
      consent_status: "absent",
      consent_ref: null,
    });
  }

  it("first wrap creates state/_hub/local-agents.json and records a lifecycle declaration", async () => {
    await installFixture(".claude.json", "flat-mcp.json");
    await runWrap(options(), deps());

    const filePath = localAgentsFilePath(storagePath());
    const s = statSync(filePath);
    expect((s.mode & 0o777).toString(8)).toBe("600");

    const persisted = readPersistedLocalAgents(storagePath());
    expect(persisted).toHaveLength(1);
    expect(persisted[0]!.harness).toBe("claude_code");
    expect(persisted[0]!.identity_id).toBe(`fortress:${storagePath()}`);
    expect(persisted[0]!.policy_id).toBe("unbound");
    expect(persisted[0]!.model_provider.vendor).toBe("unknown");
    expect(persisted[0]!.status).toBe("active");
    expect(persisted[0]!.capabilities.can_unwrap).toBe(true);
    expect(persisted[0]!.capabilities.can_pause).toBe(false);
    expect(persisted[0]!.capabilities.can_lockdown).toBe(false);
    expect(persisted[0]!.capabilities.can_lockdown).toBe(
      persisted[0]!.protection_subject !== undefined,
    );
    await expectRecordedWorkloadRegistration(persisted[0]!);
  });

  it("derives can_lockdown from the auto-provisioned confinement subject", async () => {
    await installFixture(".hermes/cli-config.json", "hermes.json");
    await runWrap(
      options({ claudeCode: false, hermes: true, noDashboard: true }),
      {
        ...deps(),
        runAutoProvisionForWrap: async () => ({
          ran: true,
          outcome: {
            kind: "armed",
            uid: 503 as never,
            liveness: {
              kind: "cos_liveness_unverified",
              reason: "no_channel_configured",
            },
          },
        }),
      },
    );

    const [persisted] = readPersistedLocalAgents(storagePath());
    expect(persisted).toBeDefined();
    expect(persisted!.protection_subject).toBe(
      `${fortressIdFromStoragePath(storagePath())}/uid-503`,
    );
    expect(persisted!.capabilities.can_lockdown).toBe(true);
    expect(persisted!.capabilities.can_lockdown).toBe(
      persisted!.protection_subject !== undefined,
    );
  });

  // Adjacent fixture accounts above the descriptor's system band avoid using any host account.
  const firstUid = 503;
  const otherUid = firstUid + 1;

  function descriptorPath(): string {
    return join(storagePath(), "policy", "egress", "agent-origin.json");
  }

  async function writeDescriptor(uid = firstUid): Promise<void> {
    await mkdir(dirname(descriptorPath()), { recursive: true });
    writeFileSync(descriptorPath(), JSON.stringify({
      mode: "uid", agent_uid: uid, system_uid_allow_ceiling: firstUid - 1,
    }));
  }

  function armed(uid = firstUid): AutoProvisionSummary {
    return {
      ran: true,
      outcome: {
        kind: "armed", uid: uid as never,
        liveness: { kind: "cos_liveness_unverified", reason: "no_channel_configured" },
      },
    };
  }

  async function protect(
    summary: AutoProvisionSummary,
    noDashboard = true,
    beforeOutcome?: () => void | Promise<void>,
  ): Promise<void> {
    let readerError: unknown;
    await runWrap(
      options({ claudeCode: false, hermes: true, noDashboard }),
      { ...deps(), runAutoProvisionForWrap: async () => {
        // Keep reader assertions outside the command's best-effort provisioning error handler.
        try { await beforeOutcome?.(); } catch (error) { readerError = error; }
        return summary;
      } },
    );
    if (readerError !== undefined) throw readerError;
  }

  function expectBound(uid = firstUid): LocalAgentRecord {
    const record = readPersistedLocalAgents(storagePath()).find((row) => row.harness === "hermes")!;
    expect(record.protection_subject).toBe(`${fortressIdFromStoragePath(storagePath())}/uid-${uid}`);
    expect(record.capabilities.can_lockdown).toBe(true);
    return record;
  }

  async function firstProtect(): Promise<void> {
    await installFixture(".hermes/cli-config.json", "hermes.json");
    await writeDescriptor();
    await protect(armed());
    expectBound();
  }

  it.each([true, false])("second protect keeps the account from its first write (noDashboard=%s)", async (noDashboard) => {
    await firstProtect();
    const prior = expectBound();
    await writePersistedLocalAgents(storagePath(), [{ ...prior, status: "paused", policy_id: "old-policy" }]); // Fixture observations follow completed custody writes.
    let readDuringProvision = false;
    await protect({ ran: false }, noDashboard, () => {
      expectBound();
      readDuringProvision = true;
    });
    expect(readDuringProvision).toBe(true);
    const current = expectBound();
    expect(current.status).toBe("active");
    expect(current.policy_id).toBe("unbound");
    expect(current.wrapped_at).toBe(prior.wrapped_at);
  });

  it("second protect replaces the account when provisioning reports another uid", async () => {
    await firstProtect();
    await protect(armed(otherUid), true, () => { expectBound(); });
    expectBound(otherUid);
  });

  it.each(["absent", "unreadable", "malformed", "another account"] as const)(
    "second protect drops a prior account with a descriptor that is %s and explains recovery once",
    async (descriptor) => {
      await firstProtect();
      if (descriptor === "absent" || descriptor === "unreadable") {
        await rm(descriptorPath());
        // A directory deterministically fails the custody read even when the test runner is root.
        if (descriptor === "unreadable") await mkdir(descriptorPath());
      } else if (descriptor === "malformed") {
        writeFileSync(descriptorPath(), "{not-json");
      } else {
        await writeDescriptor(otherUid);
      }
      stderrSpy.mockClear();
      await expect(protect({ ran: false })).resolves.toBeUndefined();
      const [record] = readPersistedLocalAgents(storagePath());
      expect(record!.protection_subject).toBeUndefined();
      expect(record!.capabilities.can_lockdown).toBe(false);
      const notes = stderrSpy.mock.calls.flat().filter((line: unknown) => String(line).includes("Agent account binding dropped"));
      expect(notes).toEqual([
        "Agent account binding dropped because its descriptor is missing, unreadable, invalid, or names another account; run sanctuary protect again to bind the account.",
      ]);
    },
  );

  it("never binds from the descriptor alone, including a second harness in the same vault", async () => {
    await installFixture(".hermes/cli-config.json", "hermes.json");
    await writeDescriptor();
    await protect({ ran: false });
    expect(readPersistedLocalAgents(storagePath())[0]!.protection_subject).toBeUndefined();
    expect(readPersistedLocalAgents(storagePath())[0]!.capabilities.can_lockdown).toBe(false);
    await protect(armed());
    await installFixture(".cursor/mcp.json", "flat-mcp.json");
    await runWrap(options({ claudeCode: false, cursor: true, noDashboard: true }), deps());
    await protect({ ran: false });
    expectBound();
    const rows = readPersistedLocalAgents(storagePath());
    expect(rows.map((row) => row.harness).sort()).toEqual(["cursor", "hermes"]);
    const cursor = rows.find((row) => row.harness === "cursor")!;
    expect(cursor.protection_subject).toBeUndefined();
    expect(cursor.capabilities.can_lockdown).toBe(false);
  });

  it.each<AutoProvisionSummary>([
    { ran: true },
    { ran: true, outcome: { kind: "skipped-already-dedicated", reason: "fixture" } },
    { ran: true, outcome: { kind: "skipped-non-tty-cooperative-only", reason: "fixture" } },
    { ran: true, outcome: { kind: "declined-by-operator" } },
    { ran: true, outcome: { kind: "aborted", stage: "root-check", reason: "fixture", rolledBack: false, rehomeAttempted: false } },
    { ran: true, outcome: { kind: "aborted", stage: "exclusive-egress-preflight", reason: "fixture", rolledBack: false, rehomeAttempted: false } },
    { ran: true, outcome: { kind: "aborted", stage: "detect", reason: "fixture", rolledBack: false, rehomeAttempted: false } },
    { ran: true, outcome: { kind: "aborted", stage: "shutdown-in-flight", reason: "fixture", rolledBack: false, rehomeAttempted: false } },
    // A second protect on a confined host stops here: the observe half judged the live routing and removed nothing.
    { ran: true, outcome: { kind: "aborted", stage: "exclusive-routing-residue", reason: "fixture", rolledBack: false, rehomeAttempted: false, residueGate: "observe" } },
  ])("keeps a matching prior account for no-uid outcome %j", async (summary) => {
    await firstProtect();
    await protect(summary);
    expectBound();
  });

  it.each<AutoProvisionSummary>([
    { ran: true, outcome: { kind: "armed-then-rolled-back", uid: firstUid, reason: "fixture", disarmOutcome: "corroborated_off" } },
    { ran: true, outcome: { kind: "egress-unprovisioned-rolled-back", uid: firstUid, reason: "fixture", egressRestoredToPreRunState: true, disarmOutcome: "corroborated_off" } },
    { ran: true, outcome: { kind: "armed-rollback-failed", uid: firstUid, reason: "fixture", disarmError: "fixture" } },
    { ran: true, provisionThrew: true },
    { ran: true, outcome: { kind: "aborted", stage: "arm", reason: "fixture", rolledBack: true, wallMayBeArmed: true } },
    { ran: true, outcome: { kind: "aborted", stage: "rehome", reason: "fixture", rolledBack: "partial", rehomeAttempted: true } },
    // The real producers: account creation that failed after the account existed, and a partly cleared routing residue.
    { ran: true, outcome: { kind: "aborted", stage: "create-account", reason: "fixture", rolledBack: false, rehomeAttempted: false } },
    { ran: true, outcome: { kind: "aborted", stage: "exclusive-routing-residue", reason: "fixture", rolledBack: false, rehomeAttempted: false, residueGate: "clear" } },
    { ran: true, outcome: { kind: "aborted", stage: "exclusive-routing-residue", reason: "fixture", rolledBack: false, rehomeAttempted: false } },
    { ran: true, outcome: { kind: "aborted", stage: "root-check", reason: "fixture", rolledBack: false, rehomeAttempted: true } },
  ] as AutoProvisionSummary[])("a run that rolled back, failed to roll back, may have left the wall armed, changed something before aborting, or threw leaves the agent unbound: %j", async (summary) => {
    await firstProtect();
    stderrSpy.mockClear();
    await protect(summary);
    const [record] = readPersistedLocalAgents(storagePath());
    expect(record!.protection_subject).toBeUndefined();
    expect(record!.capabilities.can_lockdown).toBe(false);
    // The run's own output explains a disarm or a throw; the descriptor note is not printed for it.
    expect(stderrSpy.mock.calls.flat().filter((line: unknown) => String(line).includes("Agent account binding dropped"))).toEqual([]);
  });

  it("decides at the end of the run from the binding the agent had before it, not from the first write", async () => {
    await firstProtect();
    await writeDescriptor(otherUid);
    stderrSpy.mockClear();
    // The descriptor names the original account again by the time provisioning ends.
    await protect({ ran: true }, true, () => writeDescriptor(firstUid));
    expectBound();
    expect(stderrSpy.mock.calls.flat().filter((line: unknown) => String(line).includes("Agent account binding dropped"))).toEqual([]);
  });

  it.each(["corroborated_off", "save_accepted_inconclusive", "fail_open_deadman"] as const)(
    "drops the account after no-uid disarm %s even when the descriptor survives",
    async (disarmOutcome) => {
      await firstProtect();
      await protect({ ran: true, outcome: {
        kind: "aborted", stage: "arm", reason: "fixture", rolledBack: true, disarmOutcome,
      } }, true, () => { expectBound(); });
      const [record] = readPersistedLocalAgents(storagePath());
      expect(record!.protection_subject).toBeUndefined();
      expect(record!.capabilities.can_lockdown).toBe(false);
    },
  );

  it("drops the account when the uid existence gate rejects it despite a surviving descriptor", async () => {
    await firstProtect();
    await protect({ ran: true, outcome: {
      kind: "aborted", stage: "uid-existence-gate", reason: "fixture account absent", rolledBack: true,
    } }, true, () => { expectBound(); });
    const [record] = readPersistedLocalAgents(storagePath());
    expect(record!.protection_subject).toBeUndefined();
    expect(record!.capabilities.can_lockdown).toBe(false);
  });

  it("rechecks the descriptor after provisioning changes it without reporting a uid", async () => {
    await firstProtect();
    await protect({ ran: true }, true, async () => {
      expectBound();
      await writeDescriptor(otherUid);
    });
    const [record] = readPersistedLocalAgents(storagePath());
    expect(record!.protection_subject).toBeUndefined();
    expect(record!.capabilities.can_lockdown).toBe(false);
  });

  it("no-dashboard wrap records the harness as a declared workload in the audit chain", async () => {
    await installFixture(".claude.json", "flat-mcp.json");
    await runWrap(options({ noDashboard: true }), deps());

    const [persisted] = readPersistedLocalAgents(storagePath());
    expect(persisted).toBeDefined();
    await expectRecordedWorkloadRegistration(persisted!);
  });

  it("second wrap of a different harness against the same fortress appends a second record", async () => {
    await installFixture(".claude.json", "flat-mcp.json");
    await runWrap(options({ claudeCode: true }), deps());

    await installFixture(".cursor/mcp.json", "flat-mcp.json");
    await runWrap(options({ claudeCode: false, cursor: true }), deps());

    const persisted = readPersistedLocalAgents(storagePath());
    expect(persisted).toHaveLength(2);
    expect(persisted.map((r) => r.harness).sort()).toEqual([
      "claude_code",
      "cursor",
    ]);
  });

  it("re-wrapping the same harness updates the existing record (no duplicate)", async () => {
    await installFixture(".claude.json", "flat-mcp.json");
    await runWrap(options(), deps());

    const firstPersisted = readPersistedLocalAgents(storagePath());
    expect(firstPersisted).toHaveLength(1);
    const firstWrappedAt = firstPersisted[0]!.wrapped_at;

    await new Promise((r) => setTimeout(r, 5));
    await runWrap(options(), deps());

    const secondPersisted = readPersistedLocalAgents(storagePath());
    expect(secondPersisted).toHaveLength(1);
    // wrapped_at preserved across re-wrap
    expect(secondPersisted[0]!.wrapped_at).toBe(firstWrappedAt);
    // last_activity_at bumped past the original
    expect(secondPersisted[0]!.last_activity_at >= firstWrappedAt).toBe(true);
  });

  it("a wrap-flow error in persistence is surfaced on stderr but does not fail wrap", async () => {
    // Pre-create the _hub directory as a regular FILE so the mkdir-recursive
    // call inside writePersistedLocalAgents fails. wrap should still
    // complete (the harness config rewrite is the security-bearing path);
    // the dashboard surface degrades to empty.
    const blockerPath = join(storagePath(), "state", "_hub");
    await mkdir(dirname(blockerPath), { recursive: true });
    writeFileSync(blockerPath, "i am a file blocking the dir", {
      mode: 0o600,
    });
    await installFixture(".claude.json", "flat-mcp.json");

    // Wrap completes (no throw).
    await runWrap(options(), deps());

    // The harness config was still rewritten (the mainline wrap path).
    const configRaw = await readFile(join(tmpHome, ".claude.json"), "utf-8");
    const parsed = JSON.parse(configRaw) as { mcpServers?: Record<string, unknown> };
    expect(parsed.mcpServers?.sanctuary).toBeDefined();

    // The persistence note is on stderr.
    const stderr = (
      console.error as unknown as { mock: { calls: unknown[][] } }
    ).mock.calls
      .map((call) => call.join(" "))
      .join("\n");
    expect(stderr).toContain("v1.1 hub agent record not persisted");
  });
});
