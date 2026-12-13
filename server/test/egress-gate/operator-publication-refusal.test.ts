import { mkdtempSync, rmSync } from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { afterEach, expect, it, vi } from "vitest";

const fixture = vi.hoisted(() => ({
  fail: "", gateUid: 602, // Dedicated test gate identity.
  agentUid: 601, ceiling: 600, // Distinct service identities above the fixture ceiling.
  port: 40001, generation: 1, // First fixture generation and its test listener port.
  metadata: new Map<string, { uid: number; mode: number }>(),
  write: vi.fn(), exec: vi.fn(),
}));
vi.mock("node:child_process", async original => ({ ...await original<typeof import("node:child_process")>(), execFile: fixture.exec }));
vi.mock("node:fs/promises", async original => ({
  ...await original<typeof import("node:fs/promises")>(),
  mkdir: vi.fn(async (path: string) => { fixture.metadata.set(path, { uid: 0, mode: 0o700 }); }),
  chown: vi.fn(async (path, uid) => { fixture.metadata.set(path, { uid, mode: fixture.metadata.get(path)?.mode ?? 0o700 }); }),
  chmod: vi.fn(async (path, mode) => { fixture.metadata.set(path, { uid: fixture.metadata.get(path)?.uid ?? fixture.gateUid, mode }); }),
  lstat: vi.fn(async path => ({
    ...fixture.metadata.get(path), isDirectory: () => !String(path).endsWith(".log"),
    isFile: () => String(path).endsWith(".log"), isSymbolicLink: () => false,
  })),
  readFile: vi.fn(async () => { throw Object.assign(new Error("fixture key absent"), { code: "ENOENT" }); }),
  open: vi.fn(async (path: string) => ({
    close: async () => undefined,
    stat: async () => ({ uid: fixture.metadata.get(path)?.uid ?? 0, mode: fixture.metadata.get(path)?.mode ?? 0o700, isDirectory: () => true }),
    chmod: async (mode: number) => { fixture.metadata.set(path, { uid: fixture.metadata.get(path)?.uid ?? 0, mode }); },
    chown: async (uid: number) => { fixture.metadata.set(path, { uid, mode: fixture.metadata.get(path)?.mode ?? 0o700 }); },
  })),
}));
vi.mock("../../src/storage/custody-fs.js", async original => ({ ...await original<typeof import("../../src/storage/custody-fs.js")>(), writeFileCustody: fixture.write }));
vi.mock("../../src/storage/operator-fs.js", async original => ({
  ...await original<typeof import("../../src/storage/operator-fs.js")>(),
  operatorChange: async (change: { op: string; path: string }) => { if (change.op === "write") await fixture.write(change.path); },
}));
vi.mock("../../src/egress-gate/gate-account.js", async original => ({
  ...await original<typeof import("../../src/egress-gate/gate-account.js")>(),
  planAndCreateGateAccount: async () => ({ accountName: "fixture-gate", uid: fixture.gateUid, observed: "existing" }),
}));
vi.mock("../../src/egress-gate/runtime-fs-plan.js", () => ({ ensureExclusiveEgressRuntimeFs: async () => undefined }));
vi.mock("../../src/castle-wall/provision/egress.js", async original => ({ ...await original<typeof import("../../src/castle-wall/provision/egress.js")>(), readEgressRulesFromDisk: async () => [] }));
vi.mock("../../src/egress-gate/generation.js", async original => ({
  ...await original<typeof import("../../src/egress-gate/generation.js")>(),
  GenerationCoordinator: class {
    constructor(private readonly ops: { publishManifest: (generation: object) => Promise<void> }) {}
    async bringUp() { await this.ops.publishManifest({ agent_uid: fixture.agentUid, gate_port: fixture.port, generation_id: fixture.generation }); throw new Error("fixture publication completed"); }
  },
}));

import { createInstallExclusiveEgressOps, createRepairExclusiveEgressOps, type ExclusiveEgressWiringInput } from "../../src/egress-gate/arming-wiring.js";

const roots: string[] = [];
afterEach(() => { for (const root of roots.splice(0)) rmSync(root, { recursive: true, force: true }); fixture.metadata.clear(); vi.clearAllMocks(); });

function inputFor(fortressPath: string) {
  const reloadPolicy = vi.fn(async () => ({ ok: true }));
  const unusedAccountOperation = async (): Promise<never> => { throw new Error("fixture account resolution is already supplied"); };
  // The production factories run with memory-only system dependencies and a disposable fortress.
  const input = {
    fortressPath, agentId: "fixture", agentUid: fixture.agentUid, agentAccount: "fixture-agent", agentTemplate: "hermes",
    gateHomeDirectory: "/var/sanctuary-agents/fixture-gate", excludeUids: [], gateAccountCeiling: fixture.ceiling,
    harnessLogDir: join(fortressPath, "logs"), gateDaemonArgvPrefix: [], accountOps: {
      lookupAccountUid: unusedAccountOperation, lookupAccountRecord: unusedAccountOperation,
      canonicalizeHomeDirectory: unusedAccountOperation, highestAssignedUid: unusedAccountOperation,
      lookupAccountNamesByUid: unusedAccountOperation, createUser: unusedAccountOperation,
      hardenCreatedUser: unusedAccountOperation,
    },
    reloadPolicy, audit: vi.fn(async () => undefined), print: vi.fn(),
    publishProvisionedRules: vi.fn(async () => fixture.fail === "rules" ? { ok: false as const, error: "fixture publication refused" } : { ok: true as const, ruleIds: [] }),
  } as ExclusiveEgressWiringInput;
  return { input, reloadPolicy };
}

it.each(["arm", "repair"] as const)("%s keeps every publication refusal ahead of reload and recovery", async operation => {
  const fortressPath = mkdtempSync(join(tmpdir(), "pr-")); roots.push(fortressPath);
  const { input, reloadPolicy } = inputFor(fortressPath);
  for (const failure of ["rules", "exclusive-egress-gate.json", "exclusive-routing.json"]) {
    fixture.fail = failure;
    fixture.write.mockImplementation(async (path: string) => {
      if (path.startsWith(fortressPath) && path.endsWith(fixture.fail)) throw new Error("fixture publication refused");
    });
    const ops = operation === "arm" ? createInstallExclusiveEgressOps(input) : createRepairExclusiveEgressOps(input);
    await expect(ops.bringUpGeneration()).rejects.toThrow("fixture publication refused");
    await expect(ops.restoreCoarseComposition("publication refused")).rejects.toThrow("no policy reload");
    await expect(ops.bringUpGeneration()).rejects.toThrow("new invocation");
    expect(reloadPolicy).not.toHaveBeenCalled(); expect(fixture.exec).not.toHaveBeenCalled();
  }
});

it("a complete generation publication reaches reload", async () => {
  const fortressPath = mkdtempSync(join(tmpdir(), "pr-")); roots.push(fortressPath);
  fixture.fail = ""; fixture.write.mockResolvedValue(undefined);
  const { input, reloadPolicy } = inputFor(fortressPath);
  await expect(createInstallExclusiveEgressOps(input).bringUpGeneration()).rejects.toThrow("fixture publication completed");
  expect(reloadPolicy).toHaveBeenCalledOnce(); expect(fixture.exec).not.toHaveBeenCalled();
});
