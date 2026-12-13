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
import { OPERATOR_REQUEST_TIMEOUT_MS } from "../../src/storage/operator-fs-parent.js";
import { closeOperatorFilesystem, filesystemOperator, operatorChange, useEmbeddedOperatorFilesystemWorker, OPERATOR_FILESYSTEM_WORKER_FLAG, type OperatorChange } from "../../src/storage/operator-fs.js";
import { prepareFortressDirectoryCustody, writeFileCustody } from "../../src/storage/custody-fs.js";

const operator = { uid: process.getuid!(), gid: process.getgid!() };
const privateMode = 0o600;
const roots: string[] = [];
async function fixture(): Promise<string> {
  const root = await mkdtemp(join(tmpdir(), "operator-fs-"));
  roots.push(root);
  return root;
}
afterEach(async () => {
  vi.useRealTimers();
  await closeOperatorFilesystem();
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  state.fork.mockReset();
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});
function mockWorker(): { send: ReturnType<typeof vi.fn> } {
  const worker = Object.assign(new EventEmitter(), {
    connected: true, kill: vi.fn(), ref: vi.fn(), unref: vi.fn(), channel: { ref: vi.fn(), unref: vi.fn() },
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
      { op: "fresh", path: join(root, "fresh"), base: root, mode: 0o700 },
      { op: "append", path: prior, base: root, data: "next", mode: privateMode },
      { op: "symlink", path: join(root, "entry"), base: root, source: prior },
      { op: "acl", path: root, base: root, command: "chmod", args: ["u+r", prior], timeoutMs: OPERATOR_REQUEST_TIMEOUT_MS },
    ];
    for (const change of changes) await operatorChange(change, operator);
    expect(state.fork).toHaveBeenCalledWith(expect.stringContaining("operator-fs-worker"), [String(operator.uid), String(operator.gid)], expect.objectContaining({ cwd: "/", detached: true, uid: operator.uid, gid: operator.gid }));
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
  it.each(["leaf", "parent", "middle"])("a linked %s refuses publication", async location => {
    const root = await fixture();
    const fortress = join(root, "fortress");
    const outside = join(root, "outside");
    await mkdir(join(fortress, "middle", "parent"), { recursive: true });
    await mkdir(outside);
    const path = join(fortress, "middle", "parent", "file");
    const target = location === "leaf" ? path : location === "parent" ? join(fortress, "middle", "parent") : join(fortress, "middle");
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

it("a root stable-capability write requires its operator worker", async () => {
  const root = await fixture();
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  const setuid = vi.spyOn(process, "seteuid");
  const setgid = vi.spyOn(process, "setegid");
  const options = { mode: privateMode, createParent: false, owner: operator, stableDirectoryCapability: true };
  const writes = ["first", "second"].map(name => writeFileCustody(join(root, name), name, options));
  for (const write of writes) await expect(write).rejects.toThrow("declare operator custody");
  expect(setuid).not.toHaveBeenCalled();
  expect(setgid).not.toHaveBeenCalled();
  for (const name of ["first", "second"]) await expect(readFile(join(root, name))).rejects.toMatchObject({ code: "ENOENT" });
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
    expect.objectContaining({ cwd: "/", detached: true, uid: operator.uid, gid: operator.gid }));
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


it("a request deadline reaps the helper before refusing every waiter", async () => {
  const root = await fixture();
  const worker = mockWorker() as unknown as EventEmitter & { send: ReturnType<typeof vi.fn>; kill: ReturnType<typeof vi.fn> };
  worker.send.mockImplementation((_request, callback) => callback(null));
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  vi.useFakeTimers();
  const change: OperatorChange = { op: "mkdir", path: root, base: root, mode: 0o700 };
  const first = operatorChange(change, operator);
  const second = operatorChange(change, operator);
  const results = Promise.allSettled([first, second]);
  let refused = false;
  void results.then(() => { refused = true; });
  await vi.advanceTimersByTimeAsync(OPERATOR_REQUEST_TIMEOUT_MS);
  expect(worker.kill).toHaveBeenCalledExactlyOnceWith("SIGKILL");
  expect(refused).toBe(false);
  worker.emit("message", { id: worker.send.mock.calls[0]![0].id, ok: true });
  expect(refused).toBe(false);
  worker.emit("exit", null, "SIGKILL");
  const outcomes = await results;
  expect(outcomes).toEqual([expect.objectContaining({ status: "rejected", reason: expect.objectContaining({ message: expect.stringContaining("timed out") }) }), expect.objectContaining({ status: "rejected" })]);
});

it("a request during helper disconnect refuses until exit", async () => {
  const root = await fixture();
  const worker = mockWorker() as unknown as EventEmitter & { disconnect: () => void };
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  const change: OperatorChange = { op: "mkdir", path: root, base: root, mode: 0o700 };
  await operatorChange(change, operator);
  worker.disconnect = () => {};
  const closing = closeOperatorFilesystem();
  await expect(operatorChange(change, operator)).rejects.toThrow("closing");
  worker.emit("exit", 0);
  await closing;
});

it("directory custody compares against the resolved sudo operator", async () => {
  const root = await fixture();
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  vi.stubEnv("SUDO_UID", "");
  vi.stubEnv("SUDO_GID", "");
  await expect(prepareFortressDirectoryCustody(root, root, false)).rejects.toThrow("unresolved");
});


it("a helper without group inspection refuses before accepting a request", async () => {
  const root = await fixture();
  const preload = join(root, "groups.mjs");
  await writeFile(preload, "process.getgroups = undefined;\n");
  const { fork } = await vi.importActual<typeof import("node:child_process")>("node:child_process");
  const { createRequire } = await import("node:module");
  const { fileURLToPath } = await import("node:url");
  const child = fork(fileURLToPath(new URL("../../src/storage/operator-fs-worker.ts", import.meta.url)), [String(operator.uid), String(operator.gid)], {
    cwd: "/", execArgv: ["--import", createRequire(import.meta.url).resolve("tsx"), "--import", preload], stdio: ["ignore", "ignore", "pipe", "ipc"],
  });
  const groupInspectionDeadlineMs = 2_000;
  const deadline = setTimeout(() => child.kill("SIGKILL"), groupInspectionDeadlineMs);
  let diagnostic = "";
  child.stderr!.on("data", chunk => { diagnostic += String(chunk); });
  try {
    const status = await new Promise<number | null>(resolve => child.once("exit", resolve));
    expect(status).not.toBe(0);
    expect(diagnostic).toContain("cleared supplementary groups");
  } finally { clearTimeout(deadline); if (child.exitCode === null && child.signalCode === null) { child.kill("SIGKILL"); await new Promise(resolve => child.once("exit", resolve)); } }
});

it("a timed-out helper exits before refusal and cannot publish later", async () => {
  const root = await fixture();
  const fixturePath = join(root, "delayed.mjs");
  const delayedWriteMs = 600;
  const requestLimitMs = 300;
  const observationMs = delayedWriteMs + requestLimitMs;
  await writeFile(fixturePath, `import { writeFile } from "node:fs/promises"; process.on("message", request => { process.send({ received: true }); setTimeout(() => { void writeFile(request.change.path, "late"); }, ${delayedWriteMs}); });`);
  const { fork } = await vi.importActual<typeof import("node:child_process")>("node:child_process");
  let exited = false;
  let received = false;
  state.fork.mockImplementation((_file, _args, options) => {
    const child = fork(fixturePath, [], { ...options, execArgv: [] });
    child.once("exit", () => { exited = true; });
    child.on("message", message => { if ((message as { received?: boolean }).received) received = true; });
    return child;
  });
  const realTimeout = globalThis.setTimeout;
  vi.spyOn(globalThis, "setTimeout").mockImplementation(((callback: (...args: unknown[]) => void, timeout?: number, ...args: unknown[]) => realTimeout(callback, timeout === OPERATOR_REQUEST_TIMEOUT_MS ? requestLimitMs : timeout, ...args)) as typeof setTimeout);
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  const path = join(root, "publication");
  await expect(operatorChange({ op: "exclusive", path, base: root, data: "requested", mode: privateMode }, operator)).rejects.toThrow("timed out");
  expect(received).toBe(true);
  expect(exited).toBe(true);
  await new Promise(resolve => realTimeout(resolve, observationMs));
  await expect(readFile(path)).rejects.toMatchObject({ code: "ENOENT" });
});


it("root storage claims and deletion execute in the declared operator worker", async () => {
  const root = await fixture();
  const { fork } = await vi.importActual<typeof import("node:child_process")>("node:child_process");
  const preload = join(root, "fixture-groups.mjs");
  // This non-root fixture models cleared groups; the production workers retain their complete identity check.
  await writeFile(preload, "process.getgroups = () => [process.getgid()];\n");
  state.fork.mockImplementation((file, args, options) => fork(file, args, { ...options, execArgv: [...options.execArgv, "--import", preload] }));
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  const { FilesystemStorage } = await import("../../src/storage/filesystem.js");
  const storage = new FilesystemStorage(root, { owner: operator });
  expect(await storage.writeIfAbsent("notes", "entry", Buffer.from("first"))).toBe(true);
  expect(await storage.writeIfAbsent("notes", "entry", Buffer.from("second"))).toBe(false);
  expect(Buffer.from((await storage.read("notes", "entry"))!).toString()).toBe("first");
  for (const call of state.fork.mock.calls) expect(call[2]).toMatchObject({ uid: operator.uid, gid: operator.gid });
  expect(await storage.delete("notes", "entry")).toBe(true);
  expect(await storage.read("notes", "entry")).toBeNull();
}, OPERATOR_REQUEST_TIMEOUT_MS);

it("a declared daemon owner permits directory custody without sudo environment", async () => {
  const root = await fixture();
  const worker = mockWorker();
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  vi.stubEnv("SUDO_UID", "");
  vi.stubEnv("SUDO_GID", "");
  await prepareFortressDirectoryCustody(root, root, false, undefined, operator);
  await prepareFortressDirectoryCustody(root, join(root, "daemon"), true, undefined, operator);
  expect(worker.send).toHaveBeenCalledWith(expect.objectContaining({ change: expect.objectContaining({ op: "mkdir", path: join(root, "daemon") }) }), expect.any(Function));
  expect(state.fork).toHaveBeenCalledWith(expect.any(String), expect.any(Array), expect.objectContaining(operator));
});

it.each([false, true])("a root-owned socket requires listener evidence %s", async confirmed => {
  const root = await fixture();
  const path = join(root, "socket");
  await writeFile(path, "socket fixture");
  const original = filesystem.lstat;
  vi.spyOn(filesystem, "lstat").mockImplementation((async (...args: Parameters<typeof original>) => {
    const result = await original(...args);
    return String(args[0]) === path ? Object.assign(result, { uid: 0, isSocket: () => true }) : result;
  }) as typeof original);
  const action = operatorChange({ op: "unlink", path, base: root, listenerProbeConfirmedStale: confirmed }, operator);
  if (confirmed) {
    await action;
    await expect(readFile(path)).rejects.toMatchObject({ code: "ENOENT" });
  } else {
    await expect(action).rejects.toThrow("root-owned socket");
    expect(await readFile(path, "utf8")).toBe("socket fixture");
  }
});

it("listener evidence does not authorize removal of a root-owned regular file", async () => {
  const root = await fixture();
  const path = join(root, "regular");
  await writeFile(path, "original");
  const original = filesystem.lstat;
  vi.spyOn(filesystem, "lstat").mockImplementation((async (...args: Parameters<typeof original>) => {
    const result = await original(...args);
    return String(args[0]) === path ? Object.assign(result, { uid: 0 }) : result;
  }) as typeof original);
  await expect(operatorChange({ op: "unlink", path, base: root, listenerProbeConfirmedStale: true }, operator)).rejects.toThrow("repair-custody");
  expect(await readFile(path, "utf8")).toBe("original");
});

it("the operator and account each have one helper in the same invocation", async () => {
  const root = await fixture();
  const workers = [mockWorker(), mockWorker()];
  state.fork.mockReset().mockReturnValueOnce(workers[0]).mockReturnValueOnce(workers[1]);
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  const account = { uid: operator.uid + 1, gid: operator.gid + 1 }; // The second fixture identity differs in both fields.
  for (const identity of [operator, account, operator, account]) await operatorChange({ op: "mkdir", path: root, base: root, mode: 0o700 }, identity);
  expect(state.fork).toHaveBeenCalledTimes(2);
  for (const worker of workers) expect(worker.send).toHaveBeenCalledTimes(2);
});

it("daemon discovery writes complete as the declared operator without sudo variables", async () => {
  const root = await fixture();
  const { fork } = await vi.importActual<typeof import("node:child_process")>("node:child_process");
  const preload = join(root, "fixture-groups.mjs");
  // The non-root runner models group observation; native group clearing remains a Mac drill.
  await writeFile(preload, "process.getgroups = () => [process.getgid()];\n");
  state.fork.mockImplementation((file, args, options) => {
    expect(options).toMatchObject(operator);
    return fork(file, args, { ...options, execArgv: [...options.execArgv, "--import", preload] });
  });
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  vi.stubEnv("SUDO_UID", ""); vi.stubEnv("SUDO_GID", "");
  const { writeActiveConfig } = await import("../../src/castle-wall/runtime/macos-daemon.js");
  const config = { socket_path: join(root, "castle.sock"), fortress_id: "fixture", pid: process.pid, started_at: "2026-12-11T00:00:00Z", pinned_pubkey_sha256: "fixture" };
  const path = join(root, "discovery", "active.json");
  await prepareFortressDirectoryCustody(root, join(root, "discovery"), true, undefined, operator);
  expect(await writeActiveConfig(path, config, undefined, operator)).toBe(path);
  expect(JSON.parse(await readFile(path, "utf8"))).toEqual(config);
  expect((await stat(root)).uid).toBe(operator.uid);
  expect((await stat(path)).uid).toBe(operator.uid);
  expect((await stat(path)).mode & 0o777).toBe(0o644);
}, OPERATOR_REQUEST_TIMEOUT_MS);

it("a pre-existing account home with another owner refuses before any change", async () => {
  const root = await fixture(); const path = join(root, "existing"); await writeFile(path, "original");
  const original = filesystem.lstat;
  vi.spyOn(filesystem, "lstat").mockImplementation((async (...args: Parameters<typeof original>) => {
    const value = await original(...args); return String(args[0]) === path ? Object.assign(value, { uid: operator.uid + 1 }) : value;
  }) as typeof original);
  const chown = vi.spyOn(filesystem, "chown"); const chmod = vi.spyOn(filesystem, "chmod"); const remove = vi.spyOn(filesystem, "rm");
  await expect(operatorChange({ op: "inspectOwner", path: root, base: root, uid: operator.uid }, operator)).rejects.toThrow(path);
  expect(chown).not.toHaveBeenCalled(); expect(chmod).not.toHaveBeenCalled(); expect(remove).not.toHaveBeenCalled();
  expect(await readFile(path, "utf8")).toBe("original");
});

it("account home inspection reports excluded macOS data-vault paths", async () => {
  const root = await fixture(); const vault = join(root, "Library", "Caches", "com.apple.containermanagerd");
  await mkdir(vault, { recursive: true }); await writeFile(join(vault, "entry"), "vault fixture");
  const original = filesystem.lstat;
  vi.spyOn(filesystem, "lstat").mockImplementation((async (...args: Parameters<typeof original>) => {
    if (String(args[0]).startsWith(vault)) throw Object.assign(new Error("vault unavailable"), { code: "EPERM" });
    return original(...args);
  }) as typeof original);
  expect(await operatorChange({ op: "inspectOwner", path: root, base: root, uid: operator.uid, excludeDataVault: true }, operator)).toEqual({ excludedPaths: [vault] });
});

it("a missing system tar refuses before staging or source changes", async () => {
  const root = await fixture(); const source = join(root, "source"); await writeFile(source, "original");
  const original = filesystem.open;
  vi.spyOn(filesystem, "open").mockImplementation(async (...args: Parameters<typeof original>) => {
    if (String(args[0]) === "/usr/bin/tar" || String(args[0]) === "/usr/bin/bsdtar") throw Object.assign(new Error("system tar unavailable"), { code: "ENOENT" });
    return original(...args);
  });
  const change = vi.fn(operatorChange);
  const { transferTree } = await import("../../src/storage/operator-fs-transfer.js");
  await expect(transferTree(source, join(root, "destination"), operator, operator, root, root, true, { change })).rejects.toThrow("system tar unavailable");
  expect(change).not.toHaveBeenCalled();
  expect(await filesystem.readdir(root)).toEqual(["source"]);
  expect(await readFile(source, "utf8")).toBe("original");
});

it("actual tree work renews the helper idle deadline during long comparisons", async () => {
  const root = await fixture();
  const worker = mockWorker() as any;
  worker.send.mockImplementation((_request: unknown, callback: (error: null) => void) => callback(null));
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  vi.useFakeTimers();
  const action = operatorChange({ op: "fingerprint", path: root, base: root }, operator);
  const request = worker.send.mock.calls[0][0];
  const progressInterval = OPERATOR_REQUEST_TIMEOUT_MS / 2;
  for (let sample = 0; sample < 3; sample++) { // Three progress intervals exceed the original deadline.
    await vi.advanceTimersByTimeAsync(progressInterval);
    worker.emit("message", { id: request.id, ok: true, progress: true });
  }
  expect(worker.kill).not.toHaveBeenCalled();
  worker.emit("message", { id: request.id, ok: true, value: { legacy: "done", comparison: "done" } });
  await expect(action).resolves.toEqual({ legacy: "done", comparison: "done" });
});

it("actual removal work renews the helper idle deadline beyond its request limit", async () => {
  const root = await fixture();
  const worker = mockWorker() as any;
  worker.send.mockImplementation((_request: unknown, callback: (error: null) => void) => callback(null));
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  vi.useFakeTimers();
  const action = operatorChange({ op: "remove", path: root, base: root, recursive: true, force: false }, operator);
  const request = worker.send.mock.calls[0][0];
  const progressInterval = OPERATOR_REQUEST_TIMEOUT_MS / 2;
  for (let sample = 0; sample < 3; sample++) { // Three progress intervals exceed the original deadline.
    await vi.advanceTimersByTimeAsync(progressInterval);
    worker.emit("message", { id: request.id, ok: true, progress: true });
  }
  expect(worker.kill).not.toHaveBeenCalled();
  worker.emit("message", { id: request.id, ok: true, value: { legacy: "done", comparison: "done" } });
  await expect(action).resolves.toEqual({ legacy: "done", comparison: "done" });
});

it("a real progressing deletion completes after the helper request limit", async () => {
  const root = await fixture(); const tree = join(root, "tree"); await mkdir(tree);
  const entryDelayMs = 1_100; // Each completed unlink reports actual progress once per second.
  const entries = Math.ceil(OPERATOR_REQUEST_TIMEOUT_MS / entryDelayMs) + 1;
  for (let index = 0; index < entries; index++) await writeFile(join(tree, String(index)), "fixture");
  const { fork } = await vi.importActual<typeof import("node:child_process")>("node:child_process");
  const preload = join(root, "slow-removal.mjs");
  await writeFile(preload, `import fs from 'node:fs'; import {syncBuiltinESMExports} from 'node:module';
process.getgroups=()=>[process.getgid()]; const unlink=fs.promises.unlink;
fs.promises.unlink=async (...args)=>{await new Promise(resolve=>setTimeout(resolve,${entryDelayMs}));return unlink(...args)};
syncBuiltinESMExports();`);
  let progress = 0;
  state.fork.mockImplementation((file, args, options) => {
    const child = fork(file, args, { ...options, execArgv: [...options.execArgv, "--import", preload] });
    child.on("message", (reply: any) => { if (reply.progress) progress++; });
    return child;
  });
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  const started = Date.now();
  await operatorChange({ op: "remove", path: tree, base: root, recursive: true, force: false }, operator);
  expect(Date.now() - started).toBeGreaterThan(OPERATOR_REQUEST_TIMEOUT_MS);
  expect(progress).toBeGreaterThan(1);
  await expect(stat(tree)).rejects.toMatchObject({ code: "ENOENT" });
}, OPERATOR_REQUEST_TIMEOUT_MS * 2);

it("the operator, agent and gate identities work and a fourth identity refuses", async () => {
  const root = await fixture();
  const workers = [mockWorker(), mockWorker(), mockWorker()];
  state.fork.mockReset();
  for (const worker of workers) state.fork.mockReturnValueOnce(worker);
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  const identities = [operator, { uid: operator.uid + 1, gid: operator.gid + 1 }, { uid: operator.uid + 2, gid: operator.gid + 2 }];
  for (const identity of identities) await operatorChange({ op: "mkdir", path: root, base: root, mode: 0o700 }, identity);
  expect(state.fork).toHaveBeenCalledTimes(identities.length);
  await expect(operatorChange({ op: "mkdir", path: root, base: root, mode: 0o700 }, { uid: operator.uid + identities.length, gid: operator.gid + identities.length })).rejects.toThrow("operator, dedicated agent account, and gate account only");
  for (const [index, identity] of identities.entries()) expect(state.fork.mock.calls[index]?.[2]).toMatchObject({ ...identity, detached: true });
});
