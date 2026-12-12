// fail-before-exempt: simplification: Wave 2A replace 3627-LOC lock maze with clean socket+O_EXCL implementation
import { mkdtemp, rm, readdir } from "node:fs/promises";
import * as fs from "node:fs/promises";
import * as cp from "node:child_process";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
vi.mock("node:fs/promises", async original => ({ ...await original<typeof import("node:fs/promises")>() }));
vi.mock("node:child_process", async original => ({ ...await original<typeof import("node:child_process")>() }));
import { withPathLock, probeKernelBackedCrossProcessLockCapability } from "../../src/storage/cross-process-lock.js";
let root: string;
beforeEach(async () => { root = await mkdtemp("/tmp/w2a-"); });
afterEach(async () => { vi.restoreAllMocks(); await rm(root, { recursive: true, force: true }); });
it.each([0x6969, 0xff534d42, 0x517b, 0x65735546, 0xdeadbeef])("refuses shared or unknown filesystem magic %s before callback", async magic => {
  vi.spyOn(fs, "statfs").mockResolvedValue({ type: magic } as never);
  const operation = vi.fn(async () => {});
  await expect(withPathLock(join(root, "state"), "lock", operation, { kernelBacked: true, runtimeRoot: join(root, "locks"), __testPlatform: "linux" })).rejects.toMatchObject({ kind: "capability" });
  expect(operation).not.toHaveBeenCalled();
});
it("locality is checked again on later acquisitions, without spawning helpers", async () => {
  const spawn = vi.spyOn(cp, "spawn"), exec = vi.spyOn(cp, "execFile");
  vi.spyOn(fs, "statfs").mockResolvedValue({ type: 0xef53 } as never);
  const options = { kernelBacked: true, runtimeRoot: join(root, "locks"), __testPlatform: "linux" as const };
  const target = join(root, "state");
  await withPathLock(target, "lock", async () => {}, options);
  vi.spyOn(fs, "statfs").mockResolvedValue({ type: 0x6969 } as never);
  await expect(withPathLock(target, "lock", async () => {}, options)).rejects.toMatchObject({ kind: "capability" });
  expect(spawn).not.toHaveBeenCalled(); expect(exec).not.toHaveBeenCalled();
});
it("capability probe binds and releases a listener with no retained files", async () => {
  const runtime = join(root, "locks");
  expect(await probeKernelBackedCrossProcessLockCapability(process.platform, undefined, undefined, runtime)).toEqual({ available: true, command: "process-owned-unix-domain-socket" });
  expect(await readdir(runtime)).toEqual([]);
});
it("plain metadata errors remove the newly-created lock and preserve the cause", async () => {
  const failure = new Error("serialize metadata");
  await expect(withPathLock(root, "lock", async () => {}, { metadata: { toJSON() { throw failure; } } })).rejects.toBe(failure);
  expect(await readdir(root)).toEqual([]);
});
it("bounds repeated concurrent admission waves and refunds only released listeners", async () => {
  const { acquireSocket } = await import("../../src/storage/master-write-barrier.js");
  const { ensureKernelSocketRuntimeDirectory, MAX_RETAINED_KERNEL_LOCK_LISTENERS } = await import("../../src/storage/cross-process-lock.js");
  const runtime = await ensureKernelSocketRuntimeDirectory(undefined, undefined, join(root, "r"));
  const leases: Awaited<ReturnType<typeof acquireSocket>>[] = [];
  try {
    for (let i = 0; i < MAX_RETAINED_KERNEL_LOCK_LISTENERS; i++) leases.push(await acquireSocket(join(runtime, `${i}.sock`)));
    for (let wave = 0; wave < 3; wave++) {
      const outcomes = await Promise.allSettled(Array.from({ length: 8 }, (_, i) => acquireSocket(join(runtime, `extra-${i}.sock`))));
      expect(outcomes.every(result => result.status === "rejected" && result.reason.kind === "poisoned")).toBe(true);
      expect(await readdir(runtime)).toHaveLength(MAX_RETAINED_KERNEL_LOCK_LISTENERS);
    }
    await leases.pop()!.release();
    leases.push(await acquireSocket(join(runtime, "replacement.sock")));
  } finally { await Promise.all(leases.map(lease => lease.release())); }
  expect(await readdir(runtime)).toEqual([]);
});
it("a timed-out close keeps its listener reservation until the actual close settles", async () => {
  const { acquireSocket } = await import("../../src/storage/master-write-barrier.js");
  const { ensureKernelSocketRuntimeDirectory, MAX_RETAINED_KERNEL_LOCK_LISTENERS } = await import("../../src/storage/cross-process-lock.js");
  const { Server } = await import("node:net");
  const runtime = await ensureKernelSocketRuntimeDirectory(undefined, undefined, join(root, "r"));
  const leases: Awaited<ReturnType<typeof acquireSocket>>[] = [];
  let completeLate: (() => Promise<void>) | undefined;
  try {
    for (let i = 0; i < MAX_RETAINED_KERNEL_LOCK_LISTENERS; i++) leases.push(await acquireSocket(join(runtime, `${i}.sock`), { __testReleaseTimeoutMs: 5 }));
    const original = Server.prototype.close;
    const close = vi.spyOn(Server.prototype, "close").mockImplementation(function(this: InstanceType<typeof Server>, callback) {
      completeLate = () => new Promise<void>(resolve => { original.call(this, error => { callback?.(error); resolve(); }); });
      return this;
    });
    const delayed = leases.pop()!;
    await expect(delayed.release()).rejects.toMatchObject({ kind: "poisoned" });
    close.mockRestore();
    for (let wave = 0; wave < 3; wave++) await expect(acquireSocket(join(runtime, "extra.sock"))).rejects.toMatchObject({ kind: "poisoned" });
    await completeLate!(); completeLate = undefined;
    leases.push(await acquireSocket(join(runtime, "extra.sock")));
  } finally {
    vi.restoreAllMocks(); await completeLate?.(); await Promise.all(leases.map(lease => lease.release()));
  }
  expect(await readdir(runtime)).toEqual([]);
});
it("an in-flight bind guard also excludes admission before a socket pathname exists", async () => {
  const { acquireSocket } = await import("../../src/storage/master-write-barrier.js");
  const { ensureKernelSocketRuntimeDirectory } = await import("../../src/storage/cross-process-lock.js");
  const runtime = await ensureKernelSocketRuntimeDirectory(undefined, undefined, join(root, "r"));
  const path = join(runtime, "pending.sock");
  await fs.writeFile(`${path}.reap.lock`, "", { flag: "wx", mode: 0o600 });
  await expect(acquireSocket(path, { timeoutMs: 0 })).rejects.toMatchObject({ kind: "contention" });
  expect(await readdir(runtime)).toEqual(["pending.sock.reap.lock"]);
  await fs.unlink(`${path}.reap.lock`);
  const lease = await acquireSocket(path); await lease.release();
  expect(await readdir(runtime)).toEqual([]);
});
