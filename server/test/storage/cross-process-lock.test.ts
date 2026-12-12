// fail-before-exempt: simplification: Wave 2A replace 3627-LOC lock maze with clean socket+O_EXCL implementation
import { spawn, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, readFile, readdir, rm, writeFile, lstat, symlink, chmod } from "node:fs/promises";
import { createConnection } from "node:net";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { withPathLock, withCrossProcessLock, withRequiredCrossProcessLock, acquireMasterWriteBarrier, withExclusiveMasterRotationBarrier, CrossProcessLockError, type CrossProcessLockLease } from "../../src/storage/cross-process-lock.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import { MemoryStorage } from "../../src/storage/memory.js";
let root: string, target: string, runtimeRoot: string;
const children: Array<{ child: ChildProcess; done: Promise<unknown> }> = [];
const kernel = () => ({ kernelBacked: true, runtimeRoot, retryMs: 1 });
beforeEach(async () => {
  root = await mkdtemp("/tmp/w2-"); target = join(root, "state"); runtimeRoot = join(root, "locks");
  vi.stubEnv("SANCTUARY_CUSTODY_LOCK_ROOT", runtimeRoot);
});
afterEach(async () => {
  for (const { child, done } of children.splice(0)) { if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL"); await done; }
  vi.unstubAllEnvs(); await rm(root, { recursive: true, force: true });
});
async function childHolder(mode = "kernel") {
  const child = spawn(process.execPath, ["--import", import.meta.resolve("tsx"), fileURLToPath(new URL("./simple-lock-child.ts", import.meta.url)), mode, target], {
    env: { PATH: process.env.PATH, HOME: root, SANCTUARY_CUSTODY_LOCK_ROOT: runtimeRoot, VITEST: "true", SANCTUARY_NO_UPDATE_CHECK: "1" },
    stdio: ["ignore", "ignore", "pipe", "ipc"],
  });
  let stderr = "";
  child.stderr!.on("data", chunk => { stderr = (stderr + String(chunk)).slice(-4096); }); // Four KiB bounds fixture diagnostics.
  const done = once(child, "close"); children.push({ child, done });
  let path: string | undefined;
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => { child.kill("SIGKILL"); reject(new Error("child admission timed out")); }, 10_000); // One bounded subprocess startup budget.
    child.on("message", (message: { path?: string; ready?: boolean; error?: string }) => {
      path = message.path ?? path;
      if (message.ready || message.error) { clearTimeout(timer); if (message.error) reject(new Error(message.error)); else resolve(); }
    });
    child.once("error", error => { clearTimeout(timer); reject(error); });
    child.once("close", () => { clearTimeout(timer); reject(new Error(`child exited before admission: ${stderr}`)); });
  });
  return { child, done, path };
}
function deferred() { let resolve!: () => void; const promise = new Promise<void>(r => { resolve = r; }); return { promise, resolve }; }

describe("plain O_EXCL", () => {
  it("serializes overlap, exposes metadata and always removes its own file", async () => {
    const ready = deferred(), release = deferred(), contended = deferred(); let active = 0, maximum = 0;
    const holder = withPathLock(target, "lock", async () => { maximum = Math.max(maximum, ++active); ready.resolve(); await release.promise; active--; }, { metadata: { ceremony: "test" } });
    await ready.promise;
    expect(JSON.parse(await readFile(join(target, "lock"), "utf8"))).toMatchObject({ ceremony: "test", pid: process.pid });
    const contender = withPathLock(target, "lock", async () => { maximum = Math.max(maximum, ++active); active--; }, { retryMs: 1, onContended: contended.resolve });
    try { await contended.promise; expect(active).toBe(1); } finally { release.resolve(); await Promise.all([holder, contender]); }
    expect(maximum).toBe(1); expect(await readdir(target)).toEqual([]);
  });
  it("never stale-breaks an abandoned file or symlink", async () => {
    await withPathLock(target, "lock", async () => {});
    for (const link of [false, true]) {
      if (link) await symlink(join(root, "absent"), join(target, "lock")); else await writeFile(join(target, "lock"), '{"pid":-1}');
      await expect(withPathLock(target, "lock", async () => { throw new Error("must not enter"); }, { timeoutMs: 0 })).rejects.toMatchObject({ kind: "contention" });
      expect((await lstat(join(target, "lock"))).isSymbolicLink()).toBe(link);
      await rm(join(target, "lock"));
    }
  });
  it("cleans up after a callback throws and does not reinterpret EEXIST from that callback", async () => {
    const failure = Object.assign(new Error("callback"), { code: "EEXIST" });
    await expect(withPathLock(target, "lock", async () => { throw failure; })).rejects.toBe(failure);
    expect(await readdir(target)).toEqual([]);
  });
  it("aborts a sleeping contender without affecting its holder", async () => {
    const abort = new AbortController();
    await withPathLock(target, "lock", async () => {
      await expect(withPathLock(target, "lock", async () => {}, { retryMs: 60_000, abortSignal: abort.signal, onContended: () => queueMicrotask(() => abort.abort()) })).rejects.toMatchObject({ kind: "operation_aborted" });
      expect(await lstat(join(target, "lock"))).toBeDefined();
    });
  });
  it("keeps ordinary memory operations available and required capabilities fail closed", async () => {
    const memory = new MemoryStorage();
    expect(await withCrossProcessLock(memory, "ns", "lock", async () => "ok")).toBe("ok");
    const noLocks = Object.create(memory) as MemoryStorage;
    Object.defineProperty(noLocks, "withNamespaceLock", { value: undefined });
    await expect(withRequiredCrossProcessLock(noLocks, "ns", "lock", async () => {})).rejects.toMatchObject({ kind: "capability" });
  });
});

describe("process-owned kernel sockets", () => {
  it("excludes a separate live process then admits after release", async () => {
    const holder = await childHolder();
    await expect(withPathLock(target, "lock", async () => {}, { ...kernel(), timeoutMs: 0 })).rejects.toMatchObject({ kind: "contention" });
    holder.child.send("release"); await holder.done;
    await expect(withPathLock(target, "lock", async () => "entered", kernel())).resolves.toBe("entered");
    expect(await readdir(runtimeRoot)).toEqual([]);
  });
  it("recovers a SIGKILL socket with racing contenders and never double-acquires", async () => {
    const holder = await childHolder(); holder.child.kill("SIGKILL"); await holder.done;
    expect((await lstat(holder.path!)).isSocket()).toBe(true);
    let active = 0, max = 0;
    await Promise.all(Array.from({ length: 12 }, () => withPathLock(target, "lock", async () => {
      max = Math.max(max, ++active); await new Promise(r => setTimeout(r, 2)); active--;
    }, kernel())));
    expect(max).toBe(1); expect(await readdir(runtimeRoot)).toEqual([]);
    expect(await readFile(join(target, "lock"), "utf8")).toBe("");
  });
  it("two independent processes recover the same dead socket without overlapping their critical sections", async () => {
    const dead = await childHolder(); dead.child.kill("SIGKILL"); await dead.done;
    const [first, second] = await Promise.all([childHolder("race"), childHolder("race")]);
    first.child.send("start"); second.child.send("start");
    await Promise.all([first.done, second.done]);
    expect(first.child.exitCode).toBe(0); expect(second.child.exitCode).toBe(0);
    expect(await readdir(runtimeRoot)).toEqual([]);
  });
  it("a surviving cleanup guard refuses admission without spawning or breaking it", async () => {
    const holder = await childHolder(); holder.child.kill("SIGKILL"); await holder.done;
    await writeFile(`${holder.path}.reap.lock`, "");
    await expect(withPathLock(target, "lock", async () => {}, { ...kernel(), timeoutMs: 0 })).rejects.toMatchObject({ kind: "contention" });
    expect((await lstat(holder.path!)).isSocket()).toBe(true);
  });
  it("released leases refuse and signal abort; a throwing body still releases", async () => {
    let saved!: CrossProcessLockLease;
    const failure = new Error("body");
    await expect(withPathLock(target, "lock", async lease => { saved = lease; throw failure; }, kernel())).rejects.toBe(failure);
    expect(saved.signal.aborted).toBe(true); expect(() => saved.assertHeld()).toThrow(CrossProcessLockError);
    expect(await readdir(runtimeRoot)).toEqual([]);
  });
  it("refuses unsupported platforms before creating any target", async () => {
    await expect(withPathLock(target, "lock", async () => {}, { ...kernel(), __testPlatform: "win32" })).rejects.toMatchObject({ kind: "capability" });
    await expect(lstat(target)).rejects.toMatchObject({ code: "ENOENT" });
  });
  it("refuses malformed target markers and repairs only the legacy empty 0644 marker", async () => {
    await withPathLock(target, "lock", async () => {}, kernel());
    await chmod(join(target, "lock"), 0o644);
    await withPathLock(target, "lock", async () => {}, kernel());
    expect((await lstat(join(target, "lock"))).mode & 0o777).toBe(0o600);
    await writeFile(join(target, "lock"), "not empty");
    await expect(withPathLock(target, "lock", async () => {}, kernel())).rejects.toMatchObject({ kind: "scaffold-integrity" });
  });
});

describe("shared master sessions and exclusive rotation", () => {
  it("allows simultaneous readers, blocks rotation, and fences writes after release", async () => {
    const storage = new FilesystemStorage(target);
    const first = await acquireMasterWriteBarrier(storage, "_meta", "rotation");
    const second = await acquireMasterWriteBarrier(storage, "_meta", "rotation");
    try {
      await storage.write("data", "key", Buffer.from("before"));
      await expect(withExclusiveMasterRotationBarrier(storage, "_meta", "rotation", async () => {}, { timeoutMs: 0 })).rejects.toMatchObject({ kind: "contention" });
    } finally { await first.release(); await second.release(); }
    await expect(storage.write("data", "key", Buffer.from("late"))).rejects.toMatchObject({ kind: "holder-lost" });
    await withExclusiveMasterRotationBarrier(storage, "_meta", "rotation", async () => { await storage.write("data", "key", Buffer.from("rotated")); });
    expect(Buffer.from((await storage.read("data", "key"))!).toString()).toBe("rotated");
  });
  it("drains dead readers across processes but waits for live readers", async () => {
    const reader = await childHolder("reader");
    const storage = new FilesystemStorage(target);
    await expect(withExclusiveMasterRotationBarrier(storage, "_meta", "rotation", async () => {}, { timeoutMs: 0 })).rejects.toMatchObject({ kind: "contention" });
    reader.child.kill("SIGKILL"); await reader.done;
    await expect(withExclusiveMasterRotationBarrier(storage, "_meta", "rotation", async () => "rotated")).resolves.toBe("rotated");
  });
  it("a live exclusive process prevents shared admission", async () => {
    const rotator = await childHolder("exclusive");
    const storage = new FilesystemStorage(target);
    await expect(acquireMasterWriteBarrier(storage, "_meta", "rotation", { timeoutMs: 0 })).rejects.toMatchObject({ kind: "contention" });
    rotator.child.send("release"); await rotator.done;
    const lease = await acquireMasterWriteBarrier(storage, "_meta", "rotation"); await lease.release();
  });
  it("leases do not retain accepted probe connections", async () => {
    const storage = new FilesystemStorage(target);
    const lease = await acquireMasterWriteBarrier(storage, "_meta", "rotation");
    try { const socket = createConnection(lease.socketPath!); await once(socket, "close"); }
    finally { await lease.release(); }
  });
});
