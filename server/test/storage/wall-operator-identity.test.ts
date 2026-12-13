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
import { publishActiveConfigHeartbeat } from "../../src/castle-wall/runtime/active-config-heartbeat.js";
import { socketCoordinates } from "../../src/storage/master-write-barrier.js";

const operator = { uid: process.getuid!(), gid: process.getgid!() };
const foreignUid = operator.uid + 1;
const privateMode = 0o600;
const readUtf8 = (file: string) => readFile(file, "utf8");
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

it.each(["file", "two names", "link", "directory", "linked parent", "nested parent"])("root ownership verification delegates the %s without reading or changing its tree", async shape => {
  const root = await fixture();
  let source = join(root, "source");
  const target = join(root, "prior"); await writeFile(target, "prior");
  if (shape === "link") await symlink(target, source);
  else if (shape === "directory") { await mkdir(source); await writeFile(join(source, "entry"), "prior"); }
  else if (shape === "linked parent" || shape === "nested parent") {
    const real = join(root, "real"); await mkdir(join(real, "nested"), { recursive: true });
    await writeFile(join(real, "nested", "entry"), "prior"); await symlink(real, source);
    source = shape === "linked parent" ? join(source, "nested") : join(source, "nested", "entry");
  } else { await writeFile(source, "prior"); if (shape === "two names") await link(source, join(root, "second")); }
  const worker = rootIdentity();
  const pathChown = vi.spyOn(filesystem, "chown"); const reads = vi.spyOn(filesystem, "open"); const listing = vi.spyOn(filesystem, "readdir");
  await realRehomeOps({ home: root, ...operator }, { backupRoot: root }).chown(source, operator.uid, operator.gid);
  expect(worker.send).toHaveBeenCalledWith(expect.objectContaining({ change: expect.objectContaining({ op: "inspectOwner", path: source, uid: operator.uid }) }), expect.any(Function));
  expect(calls.fork).toHaveBeenCalledWith(expect.any(String), expect.any(Array), expect.objectContaining(operator));
  expect(pathChown).not.toHaveBeenCalled(); expect(reads).not.toHaveBeenCalled(); expect(listing).not.toHaveBeenCalled();
  expect(await readFile(target, "utf8")).toBe("prior");
});

it.each(["file", "two names", "link", "linked parent", "other owner"])("root restore refuses a %s outside its own backup folder without reading it", async shape => {
  const root = await fixture(); let source = join(root, "source");
  const target = join(root, "prior"); await writeFile(target, "prior");
  if (shape === "link") await symlink(target, source);
  else if (shape === "linked parent") { await mkdir(join(root, "real")); await symlink(join(root, "real"), source); source = join(source, "entry"); await writeFile(source, "prior"); }
  else { await writeFile(source, "prior"); if (shape === "two names") await link(source, join(root, "second")); }
  rootIdentity();
  const reads = vi.spyOn(filesystem, "open"); const pathChown = vi.spyOn(filesystem, "chown");
  if (shape === "other owner") {
    const original = filesystem.lstat;
    vi.spyOn(filesystem, "lstat").mockImplementation((async (...args: Parameters<typeof original>) => {
      const held = await original(...args); return String(args[0]) === source ? Object.assign(held, { uid: foreignUid }) : held;
    }) as typeof original);
  }
  await expect(realRehomeOps({ home: root, ...operator }, { backupRoot: root }).restoreSourceDuplicate(source, join(root, "restored"))).rejects.toThrow("Root backup custody is not declared");
  expect(reads).not.toHaveBeenCalled(); expect(pathChown).not.toHaveBeenCalled(); expect(calls.fork).not.toHaveBeenCalled();
  expect(await readFile(target, "utf8")).toBe("prior");
});

it("daemon discovery uses its declared fortress owner without sudo variables", async () => {
  const root = await fixture(); const path = join(root, "active.json"); await writeFile(path, "prior"); const worker = rootIdentity(); vi.stubEnv("SUDO_UID", ""); vi.stubEnv("SUDO_GID", "");
  const observed = await filesystem.lstat(path);
  vi.spyOn(filesystem, "lstat").mockResolvedValue(Object.assign(observed, { uid: foreignUid }));
  await writeActiveConfig(path, { socket_path: join(root, "castle.sock"), fortress_id: "fixture", pid: process.pid, started_at: "2026-12-10T00:00:00Z", pinned_pubkey_sha256: "fixture" }, undefined, operator);
  expect(calls.fork).toHaveBeenCalledWith(expect.any(String), [String(operator.uid), String(operator.gid)], expect.objectContaining({ uid: operator.uid, gid: operator.gid }));
  expect(worker.send).toHaveBeenCalled(); expect(await readUtf8(path)).toBe("prior");
});


it("root backups require their declared system directory", async () => {
  const root = await fixture(); const source = join(root, "source"); await writeFile(source, "prior"); rootIdentity();
  await expect(realRehomeOps({ home: root, ...operator }, { backupRoot: root }).backup(source)).rejects.toThrow("Root backup custody is not declared");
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

it("kernel socket coordinates keep runtime process-owned while target directory dispatches to operator under sudo", async () => {
  const root = await fixture();
  const targetDir = join(root, "fortress-lock");
  await mkdir(targetDir, { mode: 0o700 });
  const runtimeRoot = `/tmp/sc-${process.pid}-${Date.now()}`;
  roots.push(runtimeRoot);
  const worker = rootIdentity();
  vi.spyOn(process, "getuid").mockReturnValue(0);
  const realStat = filesystem.stat;
  const realLstat = filesystem.lstat;
  vi.spyOn(filesystem, "stat").mockImplementation((async (...args: Parameters<typeof realStat>) => {
    const s = await realStat(...args);
    return s && String(args[0]) === runtimeRoot ? Object.assign(s, { uid: 0 }) : s;
  }) as typeof realStat);
  vi.spyOn(filesystem, "lstat").mockImplementation((async (...args: Parameters<typeof realLstat>) => {
    const s = await realLstat(...args);
    return s && String(args[0]).endsWith(`/${runtimeRoot.split("/").pop()}`) ? Object.assign(s, { uid: 0 }) : s;
  }) as typeof realLstat);
  const coords = await socketCoordinates(targetDir, "gate", { runtimeRoot, operator });
  expect(coords.socketPath.startsWith(`${runtimeRoot}/`)).toBe(true);
  const sentPaths = worker.send.mock.calls.map(([msg]) => msg.change?.path);
  expect(sentPaths).toEqual([targetDir]);
  expect(sentPaths).not.toContain(runtimeRoot);
});

it("active-config heartbeat delegates operator directory renewal under sudo even when createParent is false", async () => {
  const root = await fixture();
  const path = join(root, "active.json");
  await writeFile(path, "prior");
  const worker = rootIdentity();
  await publishActiveConfigHeartbeat(path, { pid: 1 }, () => false, false, operator);
  expect(worker.send).toHaveBeenCalledWith(
    expect.objectContaining({ change: expect.objectContaining({ op: "write", path }) }),
    expect.any(Function),
  );
  expect(await readFile(path, "utf8")).toBe("prior");
});
