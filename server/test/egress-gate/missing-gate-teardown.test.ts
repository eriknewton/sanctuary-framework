import * as fs from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { expect, it, vi } from "vitest";
import { createUnprotectExclusiveEgressOps, restoreCoarseCompositionProduction, type ExclusiveEgressWiringInput } from "../../src/egress-gate/arming-wiring.js";
import { runEgressGateUnprotect } from "../../src/castle-wall/provision/exclusive-unprotect.js";
import { renderEgressGateUnprotectOutcome } from "../../src/wrap/auto-provision.js";
import type { PfAnchorRegistry } from "../../src/egress-gate/anchor-registry.js";
import { EXCLUSIVE_EGRESS_GATE_FILENAME } from "../../src/castle-wall/allowlist/gate-derivation.js";
import { exclusiveRoutingMarkerPath } from "../../src/castle-wall/allowlist/routing-marker.js";
import { egressGateRuntimeUidDirPath } from "../../src/egress-gate/gate-daemon.js";

vi.mock("node:fs/promises", async original => ({ ...await original<typeof import("node:fs/promises")>() }));

vi.mock("../../src/castle-wall/provision/egress.js", async original => ({ ...await original<typeof import("../../src/castle-wall/provision/egress.js")>(), readEgressRulesFromDisk: async () => [] }));
vi.mock("../../src/castle-wall/runtime/system-resolvers.js", () => ({ collectSystemResolvers: async () => [] }));

it.each([["unprotect", "present"], ["unprotect", "absent"], ["coarse", "present"], ["coarse", "absent"]])("missing gate identity completes %s with %s runtime state", async (mode, state) => {
  const root = await fs.mkdtemp(join(tmpdir(), "gt-"));
  const agentUid = process.getuid!() + 1; // Distinct declared service identity.
  const runtime = egressGateRuntimeUidDirPath(agentUid);
  const localRuntime = join(root, "runtime");
  const marker = exclusiveRoutingMarkerPath(root);
  const policy = join(root, "policy", "egress", EXCLUSIVE_EGRESS_GATE_FILENAME);
  const realOpen = fs.open;
  const open = vi.spyOn(fs, "open").mockImplementation((path, ...args) => realOpen(path === runtime ? localRuntime : path, ...args));
  const print = vi.fn(); let registered = true;
  try {
    await fs.mkdir(join(root, "policy", "egress"), { recursive: true });
    await fs.mkdir(join(root, "policy"), { recursive: true });
    await fs.mkdir((await import("node:path")).dirname(marker), { recursive: true });
    await fs.writeFile(marker, "marker"); await fs.writeFile(policy, "policy");
    if (state === "present") { await fs.mkdir(localRuntime); await fs.writeFile(join(localRuntime, "state"), "retained state"); }
    const registry = {
      list: async () => ({ entries: registered ? [{ agent_uid: agentUid, fortress_path: root }] : [], dirty: false }),
      remove: async () => { registered = false; return { committed: [], dirty: false }; },
    } as unknown as PfAnchorRegistry;
    const publishProvisionedRules = vi.fn(async () => ({ ok: true as const }));
    const input = { publishProvisionedRules, agentUid, agentId: "hermes", agentAccount: "fixture", fortressPath: root, accountOps: { lookupAccountUid: async () => undefined }, audit: async () => {}, print } as unknown as ExclusiveEgressWiringInput;
    const ops = createUnprotectExclusiveEgressOps(input, {
      registry, runLaunchctl: async () => ({ code: 0, stdout: "", stderr: "" }),
      removeFile: async path => { if (path === marker || path === policy) await fs.rm(path, { force: true }); },
      recoverGeneration: async () => {}, scrubRules: async () => ({ removedRuleIds: [], reloadOk: true }),
    });
    if (mode === "coarse") {
      const action = restoreCoarseCompositionProduction(input, "fixture teardown", {
        registry, runLaunchctl: async () => ({ code: 0, stdout: "", stderr: "" }),
        removeFile: async path => { if (path === marker || path === policy) await fs.rm(path, { force: true }); },
      });
      if (state === "present") await expect(action).rejects.toThrow(`leftover folder at ${runtime}`);
      else await expect(action).resolves.toBeUndefined();
      expect(registered).toBe(false);
      expect(publishProvisionedRules).toHaveBeenCalledWith({ mode: "coarse" });
      await expect(fs.lstat(marker)).rejects.toMatchObject({ code: "ENOENT" });
      await expect(fs.lstat(policy)).rejects.toMatchObject({ code: "ENOENT" });
      if (state === "present") expect(await fs.readFile(join(localRuntime, "state"), "utf8")).toBe("retained state");
      return;
    }
    const outcome = await runEgressGateUnprotect({ agentUid }, { ...ops, withUnprotectLock: async action => action(), parkHarness: async () => {}, verifyParkedPersistent: async () => ({ ok: true }) });
    expect(outcome.kind).toBe("unprotected"); expect(registered).toBe(false);
    await expect(fs.lstat(marker)).rejects.toMatchObject({ code: "ENOENT" });
    await expect(fs.lstat(policy)).rejects.toMatchObject({ code: "ENOENT" });
    expect(renderEgressGateUnprotectOutcome(outcome, agentUid, print)).toBe(state === "present" ? 2 : 0);
    if (state === "present") {
      expect(print).toHaveBeenCalledWith(expect.stringContaining(`left a folder at ${runtime}`));
      expect(await fs.readFile(join(localRuntime, "state"), "utf8")).toBe("retained state");
    }
  } finally { open.mockRestore(); await fs.rm(root, { recursive: true, force: true }); }
});
