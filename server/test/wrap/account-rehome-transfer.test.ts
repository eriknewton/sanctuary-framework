import { spawn } from "node:child_process";
import * as fs from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";

const state = vi.hoisted(() => ({ root: "", changes: [] as { change: any; identity: any }[], processes: [] as any[] }));
const BACKUPS = "/var/root/.sanctuary-rehome-backups";
const ACCOUNT = "/var/sanctuary-agents/fixture";
const owner = { uid: process.getuid!(), gid: process.getgid!() };
const account = { uid: owner.uid + 1, gid: owner.gid + 1 }; // Distinct declared account credentials.
function mapped(path: unknown): any {
  if (typeof path !== "string") return path;
  if (path.startsWith(BACKUPS)) return join(state.root, "backups") + path.slice(BACKUPS.length);
  if (path === "/var/sanctuary-agents") return state.root;
  if (path.startsWith(ACCOUNT)) return join(state.root, "account") + path.slice(ACCOUNT.length);
  return path;
}
vi.mock("node:fs/promises", async original => {
  const real = await original<typeof import("node:fs/promises")>();
  const result: Record<string, any> = { ...real };
  for (const name of ["mkdir", "rm", "lstat", "readFile", "readdir", "chmod", "writeFile", "access"] as const) result[name] = (path: any, ...args: any[]) => (real[name] as any)(mapped(path), ...args);
  for (const name of ["stat", "lstat"] as const) result[name] = async (path: string, ...args: any[]) => {
    const sample = await (real[name] as any)(mapped(path), ...args);
    if (path.startsWith(ACCOUNT)) sample.uid = account.uid;
    if (path === "/var/sanctuary-agents" || path.startsWith(BACKUPS) && sample.isDirectory()) sample.uid = 0;
    return sample;
  };
  result.rename = (from: string, to: string) => real.rename(mapped(from), mapped(to));
  result.open = async (path: any, ...args: any[]) => {
    const handle = await (real.open as any)(mapped(path), ...args);
    if (String(path).startsWith(BACKUPS) || String(path).startsWith(ACCOUNT) || path === "/var/sanctuary-agents") {
      const sample = await handle.stat();
      if (sample.isDirectory()) {
        const stat = handle.stat.bind(handle);
        handle.stat = async (...values: any[]) => Object.assign(await stat(...values), { uid: String(path).startsWith(ACCOUNT) ? account.uid : 0 });
      }
    }
    return handle;
  };
  return result;
});
vi.mock("../../src/storage/operator-fs.js", async original => {
  const real = await original<typeof import("../../src/storage/operator-fs.js")>();
  return { ...real, isPrivilegedFilesystemParent: () => true, filesystemOperator: () => ({ uid: process.getuid!(), gid: process.getgid!() }), operatorChange: async (change: any, identity: any) => {
    state.changes.push({ change, identity });
    const translated = { ...change, path: mapped(change.path), ...(change.base ? { base: mapped(change.base) } : {}), ...(change.destination ? { destination: mapped(change.destination), destinationBase: mapped(change.destinationBase) } : {}) };
    if (change.op === "inspectOwner") translated.uid = process.getuid!();
    const { performOperatorChange } = await import("../../src/storage/operator-fs-operations.js");
    return performOperatorChange(translated);
  } };
});
import { realRehomeOps } from "../../src/wrap/auto-provision.js";
import { executeRehomePlan, restoreRehomeSteps, type RehomePlan } from "../../src/castle-wall/provision/rehome.js";
import { fingerprintTree } from "../../src/storage/operator-fs-tree.js";

beforeEach(async () => {
  state.root = await fs.mkdtemp(join(tmpdir(), "rp-"));
  state.changes = []; state.processes = [];
  await fs.mkdir(join(state.root, "account"), { mode: 0o700 });
  await fs.mkdir(join(state.root, "backups"), { mode: 0o700 });
});
afterEach(async () => { await fs.rm(state.root, { recursive: true, force: true }); });
function operations() {
  return realRehomeOps({ transferDependencies: { start: (file, args, options) => {
    state.processes.push({ file, args, options });
    return spawn(file, args.map(mapped), { ...options, ...owner });
  } } });
}
async function setup() {
  const source = join(state.root, "source"); const destination = `${ACCOUNT}/destination`;
  await fs.writeFile(source, "original", { mode: 0o755 });
  const ops = operations(); await ops.verifyDestinationHomeCustody(ACCOUNT, account);
  return { source, destination, ops };
}

it("production move and later restore start tar with the two declared owners", async () => {
  const { source, destination, ops } = await setup();
  const before = await fingerprintTree(source);
  const { backupPath } = await ops.backup(source);
  await ops.move(source, destination);
  expect(await fingerprintTree(mapped(destination))).toEqual(before);
  expect(await ops.restore(destination, source, backupPath)).toEqual({ restored: true });
  expect(await fingerprintTree(source)).toEqual(before);
  expect(state.processes.map(call => call.options.uid)).toEqual([owner.uid, owner.uid, owner.uid, account.uid, account.uid, owner.uid]);
  expect(state.changes.filter(entry => entry.change.op === "remove" && entry.change.path === destination).every(entry => entry.identity.uid === account.uid)).toBe(true);
  expect((await fs.readdir(join(state.root, "account")))).toEqual([]);
});

it("production rollback restores to a free conflict path and preserves a recreated source", async () => {
  const { source, destination, ops } = await setup();
  await ops.move(source, destination);
  await fs.writeFile(source, "recreated");
  await fs.writeFile(`${source}.restored-conflict`, "earlier");
  const result = await ops.restore(destination, source);
  expect(result.restored).toBe(false);
  expect(result.conflictPath).toBe(`${source}.restored-conflict.1`);
  expect(await fs.readFile(result.conflictPath!, "utf8")).toBe("original");
  expect(await fs.readFile(source, "utf8")).toBe("recreated");
  expect(await fs.readFile(`${source}.restored-conflict`, "utf8")).toBe("earlier");
  expect(await fs.readdir(join(state.root, "account"))).toEqual([]);
});

it("production displacement stores one archive and puts the account tree back", async () => {
  const { destination, ops } = await setup();
  await fs.writeFile(destination, "prior destination", { mode: 0o700 });
  const before = await fingerprintTree(mapped(destination));
  const { displacedPath } = await ops.displaceDestination(destination);
  expect((await fs.stat(mapped(displacedPath))).isFile()).toBe(true);
  expect((await fs.stat(mapped(displacedPath))).mode & 0o777).toBe(0o600);
  expect(await fs.readdir(join(state.root, "account"))).toEqual([]);
  expect(await ops.restoreDisplacedDestination(displacedPath, destination)).toEqual({ restored: true });
  expect(await fingerprintTree(mapped(destination))).toEqual(before);
  expect(state.processes.map(call => call.options.uid)).toEqual([account.uid, account.uid, account.uid]);
});

it("production displacement restore preserves an occupied account destination", async () => {
  const { destination, ops } = await setup();
  await fs.writeFile(destination, "prior destination");
  const { displacedPath } = await ops.displaceDestination(destination);
  await fs.writeFile(destination, "recreated");
  expect(await ops.restoreDisplacedDestination(displacedPath, destination)).toEqual({ restored: false, conflictPath: displacedPath });
  expect(await fs.readFile(destination, "utf8")).toBe("recreated");
  expect((await fs.stat(mapped(displacedPath))).isFile()).toBe(true);
});

it("production restore falls back to its recorded archive when the account copy is absent", async () => {
  const { source, destination, ops } = await setup();
  const { backupPath } = await ops.backup(source);
  await fs.rm(source);
  expect(await ops.restore(destination, source, backupPath)).toEqual({ restored: true });
  expect(await fs.readFile(source, "utf8")).toBe("original");
  expect((await fs.stat(source)).mode & 0o777).toBe(0o755);
});

it("production source-duplicate restore retains both an occupied source and its backup", async () => {
  const { source, ops } = await setup();
  const { backupPath } = await ops.backup(source);
  await fs.writeFile(source, "recreated");
  const result = await ops.restoreSourceDuplicate(backupPath, source);
  expect(result).toEqual({ restored: false, conflictPath: `${source}.restored-conflict` });
  expect(await fs.readFile(source, "utf8")).toBe("recreated");
  expect(await fs.readFile(result.conflictPath!, "utf8")).toBe("original");
  expect((await fs.stat(mapped(backupPath))).isFile()).toBe(true);
});

it("the production plan carries completed moves into rollback after a later step fails", async () => {
  const { source, destination, ops } = await setup();
  const nextSource = join(state.root, "next"); await fs.writeFile(nextSource, "next original");
  const plan: RehomePlan = { harnessId: "fixture", newAccountHome: ACCOUNT, requiresInteractiveReconsent: false, steps: [
    { entry: { sourcePath: source, destRelativePath: "destination", isSecret: true }, destPath: destination },
    { entry: { sourcePath: nextSource, destRelativePath: "next", isSecret: true }, destPath: `${ACCOUNT}/next` },
  ] };
  const realMove = ops.move;
  ops.move = async (...args) => {
    if (args[0] === nextSource) throw new Error("later move refused");
    return realMove(...args);
  };
  let failure: any;
  try { await executeRehomePlan(plan, ops, account); } catch (error) { failure = error; }
  expect(failure.message).toContain("later move refused");
  expect(failure.partialResults.some((result: any) => result.status === "moved")).toBe(true);
  const restored = await restoreRehomeSteps(failure.partialResults, ops, owner);
  expect(restored.fullyRestored).toBe(true);
  expect(await fs.readFile(source, "utf8")).toBe("original");
  expect(await fs.readFile(nextSource, "utf8")).toBe("next original");
  expect(await fs.readdir(join(state.root, "account"))).toEqual([]);
});

it("backup reuse requires matching regular-file modes as well as the legacy digest", async () => {
  const { source, ops } = await setup();
  const first = await ops.backup(source);
  await fs.chmod(source, 0o600);
  const second = await ops.backup(source);
  expect(second.backupPath).not.toBe(first.backupPath);
  expect((await fs.stat(mapped(first.backupPath))).isFile()).toBe(true);
  expect((await fs.stat(mapped(second.backupPath))).isFile()).toBe(true);
  await fs.rm(source);
  expect(await ops.restoreSourceDuplicate(second.backupPath, source)).toEqual({ restored: true });
  expect((await fs.stat(source)).mode & 0o777).toBe(0o600);
});


it.each(["backup", "displacement", "restore"])("production %s requires system tar before any change", async operation => {
  const { source, destination, ops } = await setup();
  await fs.writeFile(destination, "account original");
  state.changes = []; state.processes = [];
  const original = fs.open;
  const probe = vi.spyOn(fs, "open").mockImplementation(async (...args: Parameters<typeof original>) => {
    if (String(args[0]) === "/usr/bin/tar") throw Object.assign(new Error("system tar unavailable"), { code: "ENOENT" });
    return original(...args);
  });
  try {
    const action = operation === "backup" ? ops.backup(source) : operation === "displacement" ? ops.displaceDestination(destination) : ops.restore(destination, join(state.root, "absent", "source"));
    await expect(action).rejects.toThrow("system tar unavailable");
    expect(state.changes).toEqual([]); expect(state.processes).toEqual([]);
    expect(await fs.readdir(state.root)).toEqual(["account", "backups", "source"]);
    expect(await fs.readdir(join(state.root, "backups"))).toEqual([]);
    expect(await fs.readFile(source, "utf8")).toBe("original");
    expect(await fs.readFile(destination, "utf8")).toBe("account original");
  } finally { probe.mockRestore(); }
});
