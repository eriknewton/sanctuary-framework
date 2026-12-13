import { mkdtemp, mkdir, readFile, readdir, rm, stat, symlink, writeFile, link } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import * as filesystem from "node:fs/promises";
import { afterEach, expect, it, vi } from "vitest";
import { emptyGateRuntimeDirectory, ensureGateAccountHomeLayout } from "../../src/egress-gate/arming-wiring.js";
import { performOperatorChange } from "../../src/storage/operator-fs-operations.js";
import type { OperatorChange } from "../../src/storage/operator-fs-parent.js";

vi.mock("node:fs/promises", async original => ({ ...await original<typeof import("node:fs/promises")>() }));
const roots: string[] = [];
const gateUid = process.getuid!();
const owner = { uid: gateUid, gid: gateUid };
const gateAccount = "_sanctuary_gate_hermes";
const home = `/var/sanctuary-agents/${gateAccount}`;
const agentUid = gateUid + 1; // The agent and gate are separate fixture identities.
afterEach(async () => { vi.restoreAllMocks(); for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true }); });
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), "gate-files-"));
  roots.push(root);
  const changes: OperatorChange[] = [];
  const local = (path: string) => join(root, path.slice(home.length));
  const change = async (request: OperatorChange, identity: { uid: number; gid: number }) => {
    expect(identity).toEqual(owner);
    changes.push(request);
    return performOperatorChange({ ...request, path: local(request.path), ...("base" in request ? { base: local(request.base) } : {}) } as OperatorChange);
  };
  return { root, changes, ops: { ensureHome: async (path: string, identity: { uid: number; gid: number }) => { expect(path).toBe(home); expect(identity).toEqual(owner); }, change } };
}
it("gate log preparation requests every change as the gate and preserves existing bytes", async () => {
  const { root, changes, ops } = await fixture();
  await ensureGateAccountHomeLayout({ agentUid, gateUid, gateAccount, gateHomeDirectory: home }, ops);
  const logs = await readdir(join(root, "logs"));
  expect(logs).toHaveLength(2); // The daemon has stdout and stderr logs.
  for (const name of logs) await writeFile(join(root, "logs", name), "previous log\n");
  await ensureGateAccountHomeLayout({ agentUid, gateUid, gateAccount, gateHomeDirectory: home }, ops);
  for (const name of logs) {
    expect(await readFile(join(root, "logs", name), "utf8")).toBe("previous log\n");
    expect((await stat(join(root, "logs", name))).mode & 0o777).toBe(0o600);
  }
  expect(changes.map(change => change.op)).toEqual(["mode", "mkdir", "mode", "ensureFile", "ensureFile", "mode", "mkdir", "mode", "ensureFile", "ensureFile"]);
});
it("a linked log file refuses and leaves its target unchanged", async () => {
  const { root, ops } = await fixture();
  await ensureGateAccountHomeLayout({ agentUid, gateUid, gateAccount, gateHomeDirectory: home }, ops);
  const [name] = await readdir(join(root, "logs"));
  const log = join(root, "logs", name!);
  const target = join(root, "prior");
  await writeFile(target, "preserved", { mode: 0o644 });
  await rm(log);
  await symlink(target, log);
  await expect(ensureGateAccountHomeLayout({ agentUid, gateUid, gateAccount, gateHomeDirectory: home }, ops)).rejects.toMatchObject({ code: "ELOOP" });
  expect(await readFile(target, "utf8")).toBe("preserved");
  expect((await stat(target)).mode & 0o777).toBe(0o644);
});
it("gate runtime cleanup empties its contents through the gate account and retains the directory", async () => {
  const { root } = await fixture();
  await mkdir(join(root, "state"));
  await writeFile(join(root, "state", "old"), "old state");
  await emptyGateRuntimeDirectory(agentUid, gateUid, async (change, identity) => {
    expect(identity).toEqual(owner);
    expect(change).toEqual({ op: "empty", path: `/var/db/sanctuary/gate-runtime/${agentUid}`, base: `/var/db/sanctuary/gate-runtime/${agentUid}`, missingOk: true });
    return performOperatorChange({ op: "empty", path: root, base: root, missingOk: true });
  });
  expect(await readdir(root)).toEqual([]);
  await performOperatorChange({ op: "empty", path: join(root, "absent"), base: root, missingOk: true });
});

it.each(["present", "absent"])("runtime cleanup without an account leaves a %s directory unchanged", async state => {
  const { root } = await fixture();
  const actual = await vi.importActual<typeof import("node:fs/promises")>("node:fs/promises");
  const path = state === "present" ? root : join(root, "missing");
  await writeFile(join(root, "retained"), "retained");
  vi.spyOn(filesystem, "open").mockImplementation((requested, ...args) => {
    expect(requested).toBe(`/var/db/sanctuary/gate-runtime/${agentUid}`);
    return actual.open(path, ...args);
  });
  const change = vi.fn();
  const operation = emptyGateRuntimeDirectory(agentUid, undefined, change);
  if (state === "present") await expect(operation).rejects.toThrow("Gate account identity is required");
  else await expect(operation).resolves.toBeUndefined();
  expect(change).not.toHaveBeenCalled();
  expect(await readFile(join(root, "retained"), "utf8")).toBe("retained");
});
it.each(["directory", "multiple names", "different owner"])("log preparation preserves an entry with %s", async kind => {
  const { root } = await fixture();
  const path = join(root, "log");
  if (kind === "directory") await mkdir(path);
  else await writeFile(path, "retained", { mode: 0o644 });
  if (kind === "multiple names") await link(path, join(root, "other-name"));
  if (kind === "different owner") vi.spyOn(process, "getuid").mockReturnValue(gateUid + 1); // A distinct observed executor identity.
  await expect(performOperatorChange({ op: "ensureFile", path, base: root, mode: 0o600 })).rejects.toThrow();
  if (kind !== "directory") {
    expect(await readFile(path, "utf8")).toBe("retained");
    expect((await stat(path)).mode & 0o777).toBe(0o644);
  }
});
