/**
 * Abandoned lock sockets are removed by a short helper process with a fixed
 * deadline. A busy machine alone can make that helper late, so a late helper is
 * stopped and the caller looks again within its own budget. An unfinished
 * cleanup never counts as "nobody is there".
 */
import * as childProcess from "node:child_process";
import type { ChildProcess, spawn } from "node:child_process";
import { EventEmitter } from "node:events";
import { existsSync, linkSync, lstatSync } from "node:fs";
import { chmod, mkdir, mkdtemp, rm } from "node:fs/promises";
import { createServer, type Server } from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { PassThrough } from "node:stream";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import {
  acquireMasterWriteBarrier,
  withExclusiveMasterRotationBarrier,
  withPathLock,
} from "../../src/storage/cross-process-lock.js";

vi.mock("node:child_process", async importOriginal => ({ ...await importOriginal<typeof import("node:child_process")>() }));

// Must match STALE_REAPER_TIMEOUT_MS in src/storage/cross-process-lock.ts.
const HELPER_DEADLINE_MS = 2_000;
// Must match the label spawnReaperLockTool receives in src/storage/cross-process-lock.ts.
const HELPER_LABEL = "stale-socket-reaper-lock";
// Ten helper deadlines, so a slow runner cannot turn the wait into a timeout.
const PATIENT_TIMEOUT_MS = HELPER_DEADLINE_MS * 10;
// Shorter than one helper deadline, so the first late helper also spends the caller's budget.
const SPENT_TIMEOUT_MS = HELPER_DEADLINE_MS / 4;
const RETRY_MS = 20;
// Longer than any budget here, so a pause that is not cut to the remaining budget outlasts the case.
const RETRY_LONGER_THAN_BUDGET_MS = HELPER_DEADLINE_MS * 100;
const CASE_TIMEOUT_MS = PATIENT_TIMEOUT_MS + HELPER_DEADLINE_MS * 5;
// Must match the "another process is there" exit of the helper script in reapStaleSocketWithSerializedAuthority.
const HELPER_FOUND_LIVE_EXIT = 75;
// Must match the "this socket is no longer here" exit of the same script.
const HELPER_FOUND_GONE_EXIT = 73;
// The gap between the outer process's exit and the inner script's: long enough for a wrong early look to enter first.
const SCRIPT_OUTLIVES_SHELL_MS = 500;
// Above BARRIER_READER_EVICTION_THRESHOLD (16) in src/storage/cross-process-lock.ts, so the sweep runs.
const READERS_ABOVE_SWEEP_THRESHOLD = 20;
const BARRIER = "slow-cleanup-test";

let root: string;
let runtimeRoot: string;
let servers: Server[];

beforeEach(async () => {
  root = await mkdtemp(join(process.platform === "darwin" ? "/private/tmp" : tmpdir(), "slc-"));
  runtimeRoot = join(root, "g");
  servers = [];
  vi.stubEnv("HOME", root);
  vi.stubEnv("SANCTUARY_CUSTODY_LOCK_ROOT", runtimeRoot);
});
afterEach(async () => {
  vi.restoreAllMocks();
  vi.unstubAllEnvs();
  for (const server of servers) if (server.listening) await new Promise<void>(resolve => server.close(() => resolve()));
  await rm(root, { recursive: true, force: true });
});

type Spawned = { child: ChildProcess; closed: boolean };
type Behaviour = "late" | "finds-live" | "unstoppable" | "script-outlives-shell" | "finds-gone" | "removes-then-stalls" | "normal";

/** Runs each cleanup helper with the next listed behaviour, and normally after that. Other processes are untouched. */
function helpers(...behaviours: Behaviour[]): Spawned[] {
  const real = childProcess.spawn;
  const started: Spawned[] = [];
  vi.spyOn(childProcess, "spawn").mockImplementation(((...args: Parameters<typeof spawn>) => {
    const label = Array.isArray(args[1]) ? args[1][2] : undefined;
    if (label !== HELPER_LABEL) return real(...args);
    const behaviour = behaviours[started.length] ?? "normal";
    let child: ChildProcess;
    if (behaviour === "unstoppable" || behaviour === "script-outlives-shell") {
      // No pid to signal. "unstoppable" never exits; the other exits first and closes its pipes later, when its script ends.
      child = Object.assign(new EventEmitter(), { pid: undefined, stdout: new PassThrough(), stderr: new PassThrough() }) as unknown as ChildProcess;
      if (behaviour === "script-outlives-shell") {
        const shell = child;
        setTimeout(() => { shell.emit("exit", null, "SIGKILL"); }, HELPER_DEADLINE_MS + RETRY_MS);
        setTimeout(() => { shell.emit("close", null, "SIGKILL"); }, HELPER_DEADLINE_MS + RETRY_MS + SCRIPT_OUTLIVES_SHELL_MS);
      }
    } else if (behaviour === "finds-live") {
      child = real("/bin/sh", ["-c", `exit ${HELPER_FOUND_LIVE_EXIT}`], args[2]);
    } else if (behaviour === "finds-gone") {
      // The owner removes its own socket after it was seen and before the helper looks.
      const socketPath = args[1]!.at(-3)!;
      child = real("/bin/sh", ["-c", `rm -f "$1"; exit ${HELPER_FOUND_GONE_EXIT}`, "sh", socketPath], args[2]);
    } else if (behaviour === "removes-then-stalls") {
      child = real("/bin/sh", ["-c", 'rm -f "$1"; exec sleep 600', "sh", args[1]!.at(-3)!], args[2]);
    } else if (behaviour === "late") {
      // Never reaches the socket, however the machine schedules it; pausing the real helper could leave its script running.
      child = real("/bin/sh", ["-c", "exec sleep 600"], args[2]);
    } else {
      child = real(...args);
    }
    const entry: Spawned = { child, closed: false };
    child.once("close", () => { entry.closed = true; });
    started.push(entry);
    return child;
  }) as typeof spawn);
  return started;
}

/** A socket whose owner is gone: the inode outlives its listener through a second link. */
async function abandon(path: string): Promise<void> {
  const source = join(dirname(path), "s.sock");
  const server = createServer(connection => connection.destroy());
  await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen({ path: source }, resolve); });
  linkSync(source, path);
  await new Promise<void>(resolve => server.close(() => resolve()));
  await chmod(path, 0o600);
}

describe.runIf(process.platform === "darwin" || process.platform === "linux")("a cleanup helper that does not finish", () => {
  describe("path lock", () => {
    let target: string;
    let socketPath: string;
    beforeEach(async () => {
      target = join(root, "d");
      await mkdir(target, { mode: 0o700 });
      await withPathLock(target, ".test", async () => undefined, {
        kernelBacked: true, runtimeRoot, __testAfterKernelSocketAcquired: path => { socketPath = path; },
      });
      await abandon(socketPath);
    });

    it("looks again after a late helper, and enters only once that helper has exited", async () => {
      const started = helpers("late");
      const callback = vi.fn(async () => { expect(started[0]!.closed).toBe(true); });
      await withPathLock(target, ".test", callback, {
        kernelBacked: true, runtimeRoot, timeoutMs: PATIENT_TIMEOUT_MS, retryMs: RETRY_MS,
      });
      expect(callback).toHaveBeenCalledTimes(1);
      expect(started).toHaveLength(2);
      expect(started[0]!.child.signalCode).toBe("SIGKILL");
    }, CASE_TIMEOUT_MS);

    it("waits for the script under a stopped helper, not only for the outer process", async () => {
      const started = helpers("script-outlives-shell");
      const callback = vi.fn(async () => { expect(started[0]!.closed).toBe(true); });
      await withPathLock(target, ".test", callback, {
        kernelBacked: true, runtimeRoot, timeoutMs: PATIENT_TIMEOUT_MS, retryMs: RETRY_MS,
      });
      expect(callback).toHaveBeenCalledTimes(1);
    }, CASE_TIMEOUT_MS);

    it("refuses with the helper's deadline once its own budget is spent, and leaves the socket in place", async () => {
      const before = lstatSync(socketPath).ino;
      const started = helpers("late", "late");
      const callback = vi.fn(async () => undefined);
      await expect(withPathLock(target, ".test", callback, {
        kernelBacked: true, runtimeRoot, timeoutMs: SPENT_TIMEOUT_MS, retryMs: RETRY_MS,
      })).rejects.toMatchObject({ kind: "io", diagnosticReason: "reaper-deadline" });
      expect(callback).not.toHaveBeenCalled();
      expect(started).toHaveLength(1);
      expect(lstatSync(socketPath).ino).toBe(before);
    }, CASE_TIMEOUT_MS);

    it.each(["a late helper", "a live owner"] as const)("never pauses past its budget after %s", async cause => {
      if (cause === "a live owner") {
        await rm(socketPath);
        const server = createServer(connection => connection.destroy());
        servers.push(server);
        await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen({ path: socketPath }, resolve); });
        await chmod(socketPath, 0o600);
      }
      helpers("late");
      const timers = vi.spyOn(globalThis, "setTimeout");
      // One helper deadline plus a quarter: the first late helper leaves budget, so the call pauses once and then refuses.
      const timeoutMs = HELPER_DEADLINE_MS + SPENT_TIMEOUT_MS;
      await expect(withPathLock(target, ".test", async () => { throw new Error("entered"); }, {
        kernelBacked: true, runtimeRoot, timeoutMs, retryMs: RETRY_LONGER_THAN_BUDGET_MS,
      })).rejects.toMatchObject(cause === "a live owner" ? { kind: "contention" } : { diagnosticReason: "reaper-deadline" });
      // A fractional pause is cut short by the timer and would wake before the deadline it was cut to.
      expect(timers.mock.calls.filter(([, delay]) => !Number.isInteger(delay ?? 0))).toEqual([]);
    }, CASE_TIMEOUT_MS);

    it("refuses at once when a helper cannot be stopped, since it could still remove a later owner's socket", async () => {
      const started = helpers("unstoppable");
      const callback = vi.fn(async () => undefined);
      await expect(withPathLock(target, ".test", callback, {
        kernelBacked: true, runtimeRoot, timeoutMs: PATIENT_TIMEOUT_MS, retryMs: RETRY_MS,
      })).rejects.toMatchObject({ kind: "io", diagnosticReason: "reaper-deadline" });
      expect(callback).not.toHaveBeenCalled();
      expect(started).toHaveLength(1);
    }, CASE_TIMEOUT_MS);
  });

  describe("master barrier", () => {
    let storage: FilesystemStorage;
    beforeEach(() => { storage = new FilesystemStorage(join(root, "state")); });
    const patient = { timeoutMs: PATIENT_TIMEOUT_MS, retryMs: RETRY_MS };
    const spent = { timeoutMs: SPENT_TIMEOUT_MS, retryMs: RETRY_MS };

    async function exclusiveSocketPath(): Promise<string> {
      let path: string | undefined;
      await withExclusiveMasterRotationBarrier(storage, "_meta", BARRIER, async () => undefined, {
        __testAfterExclusiveSocketAcquired: observed => { path = observed; },
      });
      return path!;
    }
    async function readerSocketPath(): Promise<string> {
      const lease = await acquireMasterWriteBarrier(storage, "_meta", BARRIER);
      const path = lease.socketPath!;
      await lease.release();
      return path;
    }

    /** A second reader socket name for the same barrier: 24 hex digits, as 12 random bytes print. */
    function anotherReader(path: string): string {
      return `${path.slice(0, path.lastIndexOf("reader-") + "reader-".length)}${"0".repeat(24)}.sock`;
    }

    it("a writer looks again when cleaning up an old rotation is slow", async () => {
      const path = await exclusiveSocketPath();
      await abandon(path);
      const started = helpers("late");
      const lease = await acquireMasterWriteBarrier(storage, "_meta", BARRIER, patient);
      expect(existsSync(path)).toBe(false);
      expect(started).toHaveLength(2);
      await lease.release();
    }, CASE_TIMEOUT_MS);

    it("a writer is refused with the helper's deadline once its budget is spent", async () => {
      await abandon(await exclusiveSocketPath());
      helpers("late");
      await expect(acquireMasterWriteBarrier(storage, "_meta", BARRIER, spent))
        .rejects.toMatchObject({ kind: "io", diagnosticReason: "reaper-deadline" });
    }, CASE_TIMEOUT_MS);

    it.each(["late", "finds-live"] as const)("a rotation starts only after a %s helper is followed by a finished one", async behaviour => {
      const path = await readerSocketPath();
      await abandon(path);
      const started = helpers(behaviour);
      const callback = vi.fn(async () => { expect(existsSync(path)).toBe(false); });
      await withExclusiveMasterRotationBarrier(storage, "_meta", BARRIER, callback, patient);
      expect(callback).toHaveBeenCalledTimes(1);
      expect(started).toHaveLength(2);
    }, CASE_TIMEOUT_MS);

    it.each([0, PATIENT_TIMEOUT_MS])("a rotation with %i ms to wait starts when the writer's socket is already gone", async timeoutMs => {
      const path = await readerSocketPath();
      await abandon(path);
      const started = helpers("finds-gone");
      const callback = vi.fn(async () => { expect(existsSync(path)).toBe(false); });
      await withExclusiveMasterRotationBarrier(storage, "_meta", BARRIER, callback, { timeoutMs, retryMs: RETRY_MS });
      expect(callback).toHaveBeenCalledTimes(1);
      expect(started).toHaveLength(1);
    }, CASE_TIMEOUT_MS);

    it("a rotation with no time to wait is refused when the helper finds the writer alive", async () => {
      await abandon(await readerSocketPath());
      helpers("finds-live");
      const callback = vi.fn(async () => undefined);
      await expect(withExclusiveMasterRotationBarrier(storage, "_meta", BARRIER, callback, { timeoutMs: 0 }))
        .rejects.toMatchObject({ kind: "contention" });
      expect(callback).not.toHaveBeenCalled();
    }, CASE_TIMEOUT_MS);

    it("a rotation stops at a helper that removed the socket and then stalled, and starts no other", async () => {
      const first = await readerSocketPath();
      await abandon(first);
      await abandon(anotherReader(first));
      const started = helpers("removes-then-stalls", "removes-then-stalls");
      const callback = vi.fn(async () => undefined);
      await expect(withExclusiveMasterRotationBarrier(storage, "_meta", BARRIER, callback, { timeoutMs: 0 }))
        .rejects.toMatchObject({ kind: "io", diagnosticReason: "reaper-deadline" });
      expect(callback).not.toHaveBeenCalled();
      expect(started).toHaveLength(1);
    }, CASE_TIMEOUT_MS);

    // Both orders, because the directory decides which socket is looked at first.
    it.each([["finds-live", "finds-gone"], ["finds-gone", "finds-live"]] as const)(
      "a writer that left never hides one that is still there (%s, then %s)", async (...order) => {
        const first = await readerSocketPath();
        await abandon(first);
        await abandon(anotherReader(first));
        const started = helpers(...order);
        const callback = vi.fn(async () => undefined);
        await expect(withExclusiveMasterRotationBarrier(storage, "_meta", BARRIER, callback, { timeoutMs: 0 }))
          .rejects.toMatchObject({ kind: "contention" });
        expect(callback).not.toHaveBeenCalled();
        expect(started).toHaveLength(2);
      }, CASE_TIMEOUT_MS);

    it("a rotation is refused with the helper's deadline once its budget is spent", async () => {
      await abandon(await readerSocketPath());
      helpers("late");
      const callback = vi.fn(async () => undefined);
      await expect(withExclusiveMasterRotationBarrier(storage, "_meta", BARRIER, callback, spent))
        .rejects.toMatchObject({ kind: "io", diagnosticReason: "reaper-deadline" });
      expect(callback).not.toHaveBeenCalled();
    }, CASE_TIMEOUT_MS);

    it.each(["late", "unstoppable"] as const)("a writer's sweep of old sockets stops at the first %s helper", async behaviour => {
      const first = await readerSocketPath();
      const marker = first.lastIndexOf("reader-") + "reader-".length;
      for (let index = 0; index < READERS_ABOVE_SWEEP_THRESHOLD; index += 1) {
        await abandon(`${first.slice(0, marker)}${index.toString(16).padStart(24, "0")}.sock`);
      }
      const started = helpers(behaviour, behaviour, behaviour);
      const lease = await acquireMasterWriteBarrier(storage, "_meta", BARRIER, patient);
      await lease.release();
      expect(started).toHaveLength(1);
    }, CASE_TIMEOUT_MS);
  });
});
