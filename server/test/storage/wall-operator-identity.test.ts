import * as filesystem from "node:fs/promises";
import { EventEmitter } from "node:events";
import { mkdtemp, mkdir, readFile, rm, writeFile, symlink, link, lstat } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, expect, it, vi } from "vitest";

vi.mock("node:fs/promises", async original => ({ ...await original<typeof import("node:fs/promises")>() }));
const calls = vi.hoisted(() => ({ fork: vi.fn() }));
vi.mock("node:child_process", async original => ({ ...await original<typeof import("node:child_process")>(), fork: calls.fork }));
import { closeOperatorFilesystem, operatorChange } from "../../src/storage/operator-fs.js";
import { writeCustodyRepairManifest, CUSTODY_REPAIR_MANIFEST_KIND } from "../../src/castle-wall/provision/fortress-custody.js";
import { ensureInertLockScaffold } from "../../src/storage/custody-lock-scaffold.js";
import { realRehomeOps } from "../../src/wrap/auto-provision.js";
import { restoreProvisionedEgressRules, scrubProvisionedEgressRules } from "../../src/castle-wall/provision/egress.js";
import { writeActiveConfig } from "../../src/castle-wall/runtime/macos-daemon.js";

const operator = { uid: process.getuid!(), gid: process.getgid!() };
const foreignUid = operator.uid + 1;
const privateMode = 0o600;
const roots: string[] = [];
async function fixture(): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), "wi-")); roots.push(root); return root;
}
function rootIdentity() {
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  vi.stubEnv("SUDO_UID", String(operator.uid)); vi.stubEnv("SUDO_GID", String(operator.gid));
  const worker = Object.assign(new EventEmitter(), {
    connected: true, ref: vi.fn(), unref: vi.fn(), channel: { ref: vi.fn(), unref: vi.fn() },
    disconnect: () => worker.emit("exit", 0),
    send: vi.fn((request, callback) => { callback(null); queueMicrotask(() => worker.emit("message", { id: request.id, ok: true })); }),
  });
  calls.fork.mockReturnValue(worker);
  return worker;
}
afterEach(async () => {
  await closeOperatorFilesystem(); vi.restoreAllMocks(); vi.unstubAllEnvs(); calls.fork.mockReset();
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});

it.each(["restore", "scrub"] as const)("%s removes rule names only through the declared operator", async operation => {
  const root = await fixture();
  const rules = join(root, "policy", "egress", "rules"); await mkdir(rules, { recursive: true });
  const path = join(rules, "provisioned-hermes-old.json"); await writeFile(path, "prior");
  const worker = rootIdentity(); const reloadPolicy = vi.fn(async () => ({ ok: true }));
  const input = { fortressPath: root, harnessId: "hermes", lockAlreadyHeld: true, reloadPolicy };
  if (operation === "restore") expect((await restoreProvisionedEgressRules({ ...input, snapshot: [] })).restored).toBe(false);
  else await expect(scrubProvisionedEgressRules(input)).rejects.toThrow("left");
  expect(worker.send).toHaveBeenCalledWith(expect.objectContaining({ change: expect.objectContaining({ op: "unlink", path, base: root }) }), expect.any(Function));
  expect(await readFile(path, "utf8")).toBe("prior");
  expect(reloadPolicy).not.toHaveBeenCalled();
});

it.each(["restore", "scrub"] as const)("%s leaves a linked parent unchanged and does not reload", async operation => {
  const root = await fixture(); const other = join(root, "other"); await mkdir(other);
  const path = join(other, "provisioned-hermes-old.json"); await writeFile(path, "prior");
  await mkdir(join(root, "policy", "egress"), { recursive: true }); await symlink(other, join(root, "policy", "egress", "rules"));
  rootIdentity(); const reloadPolicy = vi.fn(async () => ({ ok: true }));
  const input = { fortressPath: root, harnessId: "hermes", lockAlreadyHeld: true, reloadPolicy };
  if (operation === "restore") expect((await restoreProvisionedEgressRules({ ...input, snapshot: [] })).restored).toBe(false);
  else await expect(scrubProvisionedEgressRules(input)).rejects.toThrow("symbolic link");
  expect(await readFile(path, "utf8")).toBe("prior"); expect(reloadPolicy).not.toHaveBeenCalled(); expect(calls.fork).not.toHaveBeenCalled();
});

it.each(["leaf", "hard link", "unexpected owner"])("rule restore and scrub keep %s removal out of the root parent", async shape => {
  const root = await fixture(); const rules = join(root, "policy", "egress", "rules"); await mkdir(rules, { recursive: true });
  const target = join(root, "prior"); const path = join(rules, "provisioned-hermes-old.json"); await writeFile(target, "prior");
  if (shape === "leaf") await symlink(target, path); else if (shape === "hard link") await link(target, path); else await writeFile(path, "prior");
  const worker = rootIdentity();
  if (shape === "unexpected owner") {
    const original = filesystem.lstat; vi.spyOn(filesystem, "lstat").mockImplementation((async (...args: Parameters<typeof original>) => {
      const value = await original(...args); return String(args[0]) === path ? Object.assign(value, { uid: foreignUid }) : value;
    }) as typeof original);
  }
  const reloadPolicy = vi.fn(async () => ({ ok: true })); const input = { fortressPath: root, harnessId: "hermes", lockAlreadyHeld: true, reloadPolicy };
  expect((await restoreProvisionedEgressRules({ ...input, snapshot: [] })).restored).toBe(false);
  await expect(scrubProvisionedEgressRules(input)).rejects.toThrow();
  expect(worker.send).toHaveBeenCalled(); expect(await readFile(target, "utf8")).toBe("prior"); expect(await lstat(path)).toBeDefined(); expect(reloadPolicy).not.toHaveBeenCalled();
});

it("a refused snapshot restore never reloads", async () => {
  const root = await fixture(); const reloadPolicy = vi.fn(async () => ({ ok: true }));
  const result = await restoreProvisionedEgressRules({ fortressPath: root, harnessId: "hermes", lockAlreadyHeld: true, snapshot: [{ filename: "not-selected", content: "bytes" }], reloadPolicy });
  expect(result.restored).toBe(false); expect(result.reloadOk).toBe(false); expect(reloadPolicy).not.toHaveBeenCalled();
});

it.each(["chown", "copy"] as const)("%s uses the opened regular file and refuses multiple names", async operation => {
  const root = await fixture(); const source = join(root, "source"); await writeFile(source, "prior", { mode: privateMode }); await link(source, join(root, "second"));
  rootIdentity(); const pathChown = vi.spyOn(filesystem, "chown"); const ops = realRehomeOps({ backupRoot: root });
  const action = operation === "chown" ? ops.chown(source, operator.uid, operator.gid) : ops.restoreSourceDuplicate(source, join(root, "restored"));
  await expect(action).rejects.toThrow("link count"); expect(pathChown).not.toHaveBeenCalled(); expect(await readFile(source, "utf8")).toBe("prior"); expect(calls.fork).not.toHaveBeenCalled();
});

it.each(["chown", "copy"] as const)("%s refuses a linked parent before changing a leaf", async operation => {
  const root = await fixture(); const real = join(root, "real"); await mkdir(real); await writeFile(join(real, "source"), "prior"); await symlink(real, join(root, "parent"));
  rootIdentity(); const ops = realRehomeOps({ backupRoot: root }); const source = join(root, "parent", "source");
  await expect(operation === "chown" ? ops.chown(source, operator.uid, operator.gid) : ops.restoreSourceDuplicate(source, join(root, "restored"))).rejects.toThrow();
  expect(await readFile(join(real, "source"), "utf8")).toBe("prior"); expect(calls.fork).not.toHaveBeenCalled();
});

it.each(["chown", "copy"] as const)("%s leaves a linked leaf unchanged", async operation => {
  const root = await fixture(); const target = join(root, "prior"); await writeFile(target, "prior"); const source = join(root, "source"); await symlink(target, source);
  rootIdentity(); const ops = realRehomeOps({ backupRoot: root });
  if (operation === "chown") expect((await ops.chown(source, operator.uid, operator.gid)).excludedPaths).toEqual([source]);
  else await expect(ops.restoreSourceDuplicate(source, join(root, "restored"))).rejects.toThrow();
  expect(await readFile(target, "utf8")).toBe("prior"); expect(calls.fork).not.toHaveBeenCalled();
});

it.each(["chown", "copy"] as const)("%s requires every source ancestor to be a real directory", async operation => {
  const root = await fixture(); const real = join(root, "real"); const nested = join(real, "nested");
  await mkdir(nested, { recursive: true }); await writeFile(join(nested, "source"), "prior"); await symlink(real, join(root, "parent"));
  rootIdentity(); const ops = realRehomeOps({ backupRoot: root }); const source = join(root, "parent", "nested", "source");
  await expect(operation === "chown" ? ops.chown(source, operator.uid, operator.gid) : ops.restoreSourceDuplicate(source, join(root, "restored"))).rejects.toThrow();
  expect(await readFile(join(nested, "source"), "utf8")).toBe("prior"); expect(calls.fork).not.toHaveBeenCalled();
});

it.each(["chown", "copy"] as const)("%s refuses an unexpected descriptor owner", async operation => {
  const root = await fixture(); const source = join(root, "source"); await writeFile(source, "prior");
  rootIdentity(); const original = filesystem.open;
  vi.spyOn(filesystem, "open").mockImplementation(async (...args: Parameters<typeof original>) => {
    const handle = await original(...args);
    if (String(args[0]) === source) { const held = await handle.stat(); vi.spyOn(handle, "stat").mockResolvedValue(Object.assign(held, { uid: foreignUid })); }
    return handle;
  });
  const ops = realRehomeOps({ backupRoot: root });
  await expect(operation === "chown" ? ops.chown(source, operator.uid, operator.gid) : ops.restoreSourceDuplicate(source, join(root, "restored"))).rejects.toThrow("unexpected owner");
  expect(await readFile(source, "utf8")).toBe("prior"); expect(calls.fork).not.toHaveBeenCalled();
});

it("the chown walk uses descriptors for every owned leaf", async () => {
  const root = await fixture(); await writeFile(join(root, "file"), "prior"); rootIdentity(); const pathChown = vi.spyOn(filesystem, "chown");
  expect((await realRehomeOps({ backupRoot: root }).chown(root, operator.uid, operator.gid)).excludedPaths).toEqual([]);
  expect(pathChown).not.toHaveBeenCalled(); expect(await readFile(join(root, "file"), "utf8")).toBe("prior");
});

it("daemon discovery uses its declared fortress owner without sudo variables", async () => {
  const root = await fixture(); const path = join(root, "active.json"); await writeFile(path, "prior"); const worker = rootIdentity(); vi.stubEnv("SUDO_UID", ""); vi.stubEnv("SUDO_GID", "");
  const observed = await filesystem.lstat(path);
  vi.spyOn(filesystem, "lstat").mockResolvedValue(Object.assign(observed, { uid: foreignUid }));
  await writeActiveConfig(path, { socket_path: join(root, "castle.sock"), fortress_id: "fixture", pid: process.pid, started_at: "2026-12-10T00:00:00Z", pinned_pubkey_sha256: "fixture" }, undefined, operator);
  expect(calls.fork).toHaveBeenCalledWith(expect.any(String), [String(operator.uid), String(operator.gid)], expect.objectContaining({ uid: operator.uid, gid: operator.gid }));
  expect(worker.send).toHaveBeenCalled(); expect(await readFile(path, "utf8")).toBe("prior");
});


it("root backups require their declared system directory", async () => {
  const root = await fixture(); const source = join(root, "source"); await writeFile(source, "prior"); rootIdentity();
  await expect(realRehomeOps({ backupRoot: root }).backup(source)).rejects.toThrow("Root backup custody is not declared");
  expect(await readFile(source, "utf8")).toBe("prior"); expect(calls.fork).not.toHaveBeenCalled();
});

it("rotation preserves a root-owned destination until custody repair", async () => {
  const root = await fixture(); const source = join(root, "source"); const destination = join(root, "destination");
  await writeFile(source, "new"); await writeFile(destination, "prior");
  const original = filesystem.lstat;
  vi.spyOn(filesystem, "lstat").mockImplementation((async (...args: Parameters<typeof original>) => {
    const value = await original(...args); return String(args[0]) === destination ? Object.assign(value, { uid: 0 }) : value;
  }) as typeof original);
  await expect(operatorChange({ op: "rename", path: source, base: root, destination, destinationBase: root }, operator)).rejects.toThrow("repair-custody");
  expect(await readFile(destination, "utf8")).toBe("prior"); expect(await readFile(source, "utf8")).toBe("new");
});

it("root custody manifests require their declared system directory", async () => {
  const root = await fixture(); const destination = join(root, "manifests"); rootIdentity();
  await expect(writeCustodyRepairManifest({
    version: 1, kind: CUSTODY_REPAIR_MANIFEST_KIND, generated_at: new Date().toISOString(),
    fortress_path: root, operator, entries: [], vanished: [],
  }, destination)).rejects.toThrow("require system directory");
  await expect(filesystem.stat(destination)).rejects.toMatchObject({ code: "ENOENT" });
  expect(calls.fork).not.toHaveBeenCalled();
});

it("root runtime scaffolds refuse an operator-owned directory before creation", async () => {
  const root = await fixture(); rootIdentity();
  await expect(ensureInertLockScaffold(root, "lock", true)).rejects.toThrow("Root runtime custody refused");
  expect(await filesystem.readdir(root)).toEqual([]); expect(calls.fork).not.toHaveBeenCalled();
});
