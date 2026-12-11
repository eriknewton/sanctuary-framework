import * as filesystem from "node:fs/promises";
import { refuseRootLeftover } from "../../src/storage/operator-fs-operations.js";
import { EventEmitter } from "node:events";
import { mkdtemp, mkdir, readFile, rm, chmod, stat, symlink, writeFile, open } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

vi.mock("node:fs/promises", async importOriginal => ({ ...await importOriginal<typeof import("node:fs/promises")>() }));
const state = vi.hoisted(() => ({ fork: vi.fn() }));
vi.mock("node:child_process", async importOriginal => ({ ...await importOriginal<typeof import("node:child_process")>(), fork: state.fork }));
import { closeOperatorFilesystem, filesystemOperator, operatorChange, useEmbeddedOperatorFilesystemWorker, OPERATOR_FILESYSTEM_WORKER_FLAG, type OperatorChange } from "../../src/storage/operator-fs.js";
import { writeFileCustody } from "../../src/storage/custody-fs.js";

const operator = { uid: process.getuid!(), gid: process.getgid!() };
const privateMode = 0o600;
const roots: string[] = [];
async function fixture(): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), "operator-fs-"));
  roots.push(root);
  return root;
}
afterEach(async () => {
  await closeOperatorFilesystem();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  state.fork.mockReset();
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});
function mockWorker(): { send: ReturnType<typeof vi.fn> } {
  const worker = Object.assign(new EventEmitter(), {
    ref: vi.fn(), unref: vi.fn(), channel: { ref: vi.fn(), unref: vi.fn() },
    disconnect: () => { worker.emit("exit", 0); },
    send: vi.fn((request: { id: number }, callback: (error: Error | null) => void) => {
      callback(null);
      queueMicrotask(() => worker.emit("message", { id: request.id, ok: true }));
    }),
  });
  state.fork.mockReturnValue(worker);
  return worker;
}
describe("operator filesystem identity", () => {
  it("root delegates the declared identity without changing the parent filesystem", async () => {
    const root = await fixture();
    const worker = mockWorker();
    const prior = join(root, "prior");
    await writeFile(prior, "prior bytes");
    vi.spyOn(process, "geteuid").mockReturnValue(0);
    const path = join(root, "profile.json");
    const changes: OperatorChange[] = [
      { op: "write", path, data: "profile", options: { mode: privateMode, fortressBase: root } },
      { op: "mkdir", path: join(root, "directory"), base: root, mode: 0o700 },
      { op: "writeDirect", path: prior, base: root, data: "next", mode: privateMode },
      { op: "unlink", path: prior, base: root },
      { op: "exclusive", path: join(root, "lock"), base: root, data: "lock", mode: privateMode },
    ];
    for (const change of changes) await operatorChange(change, operator);
    expect(state.fork).toHaveBeenCalledWith(expect.stringContaining("operator-fs-worker"), [String(operator.uid), String(operator.gid)], expect.objectContaining({ uid: operator.uid, gid: operator.gid }));
    expect(state.fork).toHaveBeenCalledOnce();
    expect(worker.send.mock.calls.map(call => call[0])).toEqual(changes.map(change => expect.objectContaining({ change })));
    await expect(readFile(path)).rejects.toMatchObject({ code: "ENOENT" });
    await expect(stat(join(root, "directory"))).rejects.toMatchObject({ code: "ENOENT" });
    await expect(stat(join(root, "lock"))).rejects.toMatchObject({ code: "ENOENT" });
    expect(await readFile(prior, "utf8")).toBe("prior bytes");
  });
  it("owner custody writes reach the same helper", async () => {
    const root = await fixture();
    const worker = mockWorker();
    vi.spyOn(process, "geteuid").mockReturnValue(0);
    await writeFileCustody(join(root, "owner.json"), "owner", { mode: privateMode, owner: operator, ownerBase: root });
    expect(worker.send).toHaveBeenCalledOnce();
  });
  it("an unresolved root operator refuses", () => {
    vi.spyOn(process, "geteuid").mockReturnValue(0);
    vi.stubEnv("SUDO_UID", "");
    vi.stubEnv("SUDO_GID", "");
    expect(() => filesystemOperator("/unresolved-fortress")).toThrow("unresolved");
  });
  it("root identity is never accepted as the operator", async () => {
    vi.spyOn(process, "geteuid").mockReturnValue(0);
    await expect(operatorChange({ op: "mkdir", path: "/unused", base: "/unused", mode: 0o700 }, { uid: 0, gid: 0 })).rejects.toThrow("non-root operator");
    expect(state.fork).not.toHaveBeenCalled();
  });
  it.each([0o666, 0o4600])("replacement applies declared mode over prior mode %s", async previousMode => {
    const root = await fixture();
    const path = join(root, "file");
    await writeFile(path, "prior");
    await chmod(path, previousMode);
    await operatorChange({ op: "write", path, data: "next", options: { mode: privateMode, fortressBase: root } }, operator);
    expect((await stat(path)).mode & 0o7777).toBe(privateMode);
  });
  it.each(["leaf", "parent", "middle", "fortress"])("a linked %s refuses publication", async location => {
    const root = await fixture();
    const fortress = join(root, "fortress");
    const outside = join(root, "outside");
    await mkdir(join(fortress, "middle", "parent"), { recursive: true });
    await mkdir(outside);
    const path = join(fortress, "middle", "parent", "file");
    const target = location === "leaf" ? path : location === "parent" ? join(fortress, "middle", "parent") : location === "middle" ? join(fortress, "middle") : fortress;
    await rm(target, { recursive: true, force: true });
    await symlink(outside, target);
    await expect(operatorChange({ op: "write", path, data: "next", options: { mode: privateMode, fortressBase: fortress } }, operator)).rejects.toThrow(/symbolic link/);
  });
});

it("a root-owned leftover names its path and repair-custody remedy", async () => {
  const root = await fixture();
  const observed = await filesystem.lstat(root);
  vi.spyOn(filesystem, "lstat").mockResolvedValue({ ...observed, uid: 0, isDirectory: () => true } as typeof observed);
  await expect(refuseRootLeftover(root)).rejects.toThrow(root);
  await expect(refuseRootLeftover(root)).rejects.toThrow("repair-custody");
});

it("overlapping capability owner sections retain their operator identity", async () => {
  const root = await fixture();
  let effectiveUid = 0; // Simulated POSIX root; the runner retains its real non-root identity.
  vi.spyOn(process, "geteuid").mockImplementation(() => effectiveUid);
  vi.spyOn(process, "seteuid").mockImplementation(uid => { effectiveUid = Number(uid); });
  vi.spyOn(process, "setegid").mockImplementation(() => {});
  let finishFirst!: () => void;
  let firstEntered!: () => void;
  const firstReady = new Promise<void>(resolve => { firstEntered = resolve; });
  const barrier = new Promise<void>(resolve => { finishFirst = resolve; });
  const observed: number[] = [];
  const options = { mode: privateMode, createParent: false, owner: operator, stableDirectoryCapability: true };
  const first = writeFileCustody(join(root, "first"), "first", { ...options, prepareTemp: async () => {
    observed.push(effectiveUid); firstEntered(); await barrier; observed.push(effectiveUid);
  } });
  await firstReady;
  const second = writeFileCustody(join(root, "second"), "second", { ...options, prepareTemp: async () => { observed.push(effectiveUid); } });
  finishFirst();
  await Promise.all([first, second]);
  expect(observed).toEqual([operator.uid, operator.uid, operator.uid]);
  expect(effectiveUid).toBe(0);
});

it("exclusive creation applies its declared mode under a restrictive umask", async () => {
  const root = await fixture();
  const path = join(root, "lock");
  const declaredMode = 0o644; // Owner read/write and shared read for lock metadata.
  const previous = process.umask(0o077); // Mask group and other access during creation.
  try {
    await operatorChange({ op: "exclusive", path, base: root, data: "lock", mode: declaredMode }, operator);
    expect((await stat(path)).mode & 0o7777).toBe(declaredMode);
  } finally { process.umask(previous); }
});

it("a root shared writer requires a custody declaration", async () => {
  const root = await fixture();
  const path = join(root, "undeclared");
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  await expect(writeFileCustody(path, "bytes", { mode: privateMode })).rejects.toThrow("declare operator custody");
  await expect(readFile(path)).rejects.toMatchObject({ code: "ENOENT" });
  expect(state.fork).not.toHaveBeenCalled();
});

it("a single-file runtime starts its embedded worker with the operator identity", async () => {
  const root = await fixture();
  mockWorker();
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  useEmbeddedOperatorFilesystemWorker(new URL("../../src/cli/castle-wall-boot-daemon.ts", import.meta.url).href);
  await operatorChange({ op: "mkdir", path: root, base: root, mode: 0o700 }, operator);
  expect(state.fork).toHaveBeenCalledWith(expect.stringContaining("castle-wall-boot-daemon.ts"),
    [OPERATOR_FILESYSTEM_WORKER_FLAG, String(operator.uid), String(operator.gid)],
    expect.objectContaining({ uid: operator.uid, gid: operator.gid }));
});

it("ordinary operator writes can complete while another ordinary write is waiting", async () => {
  const root = await fixture();
  let release!: () => void;
  let entered!: () => void;
  const ready = new Promise<void>(resolve => { entered = resolve; });
  const barrier = new Promise<void>(resolve => { release = resolve; });
  const first = writeFileCustody(join(root, "waiting"), "first", { mode: privateMode, prepareTemp: async () => { entered(); await barrier; } });
  await ready;
  try {
    await writeFileCustody(join(root, "independent"), "second", { mode: privateMode });
    expect(await readFile(join(root, "independent"), "utf8")).toBe("second");
  } finally { release(); await first; }
});

it.runIf(process.platform === "linux" || process.platform === "darwin")("ordinary directory creation retains a held directory boundary", async () => {
  const root = await fixture();
  const handle = await open(root, "r");
  const base = `${process.platform === "linux" ? "/proc/self/fd" : "/dev/fd"}/${handle.fd}`;
  try {
    await operatorChange({ op: "mkdir", path: join(base, "policy", "rules"), base, mode: 0o700 }, operator);
    expect((await stat(join(root, "policy", "rules"))).isDirectory()).toBe(true);
  } finally { await handle.close(); }
});
