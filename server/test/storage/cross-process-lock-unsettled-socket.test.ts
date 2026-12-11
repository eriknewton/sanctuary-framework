/**
 * A lock holder binds its socket first and secures its mode (0600) a moment later.
 * A contender that looks in between must wait within its own budget: how long that
 * moment lasts is decided by the other process's scheduler, not by a constant here.
 */
import { chmod, mkdir, mkdtemp, readdir, rm } from "node:fs/promises";
import * as net from "node:net";
import { createServer, Server } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import {
  acquireMasterWriteBarrier,
  withExclusiveMasterRotationBarrier,
  withPathLock,
} from "../../src/storage/cross-process-lock.js";

vi.mock("node:net", async importOriginal => ({ ...await importOriginal<typeof import("node:net")>() }));

// Past the short settle window (4 looks, 10 ms apart) in settleOwnedSocketPermissions.
const UNSETTLED_HOLD_MS = 300;
// Far above UNSETTLED_HOLD_MS, so a slow runner cannot turn the wait into a timeout.
const PATIENT_TIMEOUT_MS = 20_000;
// Long enough to prove a refusal waited for the budget, short enough for a unit test.
const SPENT_TIMEOUT_MS = 600;
const RETRY_MS = 20;
// Longer than the whole budget, and a value no other timer uses, so an unclamped pause is recognisable.
const RETRY_LONGER_THAN_BUDGET_MS = 1_973;
// Must match the loop in settleOwnedSocketPermissions in src/storage/cross-process-lock.ts.
const SETTLE_LOOKS = 4;
const SETTLE_SLEEP_MS = 10;
// Above BARRIER_READER_EVICTION_THRESHOLD (16) in src/storage/cross-process-lock.ts, so the sweep runs.
const READERS_ABOVE_SWEEP_THRESHOLD = 20;

let root: string;
let runtimeRoot: string;
let servers: Server[];

beforeEach(async () => {
  root = await mkdtemp(join(process.platform === "darwin" ? "/private/tmp" : tmpdir(), "uns-"));
  runtimeRoot = join(root, "g");
  servers = [];
  vi.stubEnv("HOME", root);
  vi.stubEnv("SANCTUARY_CUSTODY_LOCK_ROOT", runtimeRoot);
});
afterEach(async () => {
  vi.restoreAllMocks();
  for (const server of servers) await close(server);
  vi.unstubAllEnvs();
  await rm(root, { recursive: true, force: true });
});

const sleep = (ms: number) => new Promise<void>(resolve => setTimeout(resolve, ms));

async function close(server: Server): Promise<void> {
  if (server.listening) await new Promise<void>(resolve => server.close(() => resolve()));
}

/** A live listener whose mode is still the one bind gave it. */
async function bindUnsettled(path: string): Promise<Server> {
  const server = createServer(connection => connection.destroy());
  servers.push(server);
  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen({ path }, resolve);
  });
  await chmod(path, 0o755);
  return server;
}

/** The holder finishes its setup and later releases, as an ordinary process would. */
async function settleThenRelease(server: Server, path: string, events: string[]): Promise<void> {
  await sleep(UNSETTLED_HOLD_MS);
  await chmod(path, 0o600);
  await sleep(50);
  events.push("released");
  await close(server);
}

/** Run a refusal and report how often it asked to pause for the full, over-long retry interval. */
async function fullRetryPauses(run: () => Promise<unknown>): Promise<number> {
  const timers = vi.spyOn(globalThis, "setTimeout");
  try {
    await expect(run()).rejects.toMatchObject({ kind: "io", message: expect.stringContaining("permissions are too broad") });
    return timers.mock.calls.filter(([, delay]) => delay === RETRY_LONGER_THAN_BUDGET_MS).length;
  } finally { timers.mockRestore(); }
}

describe.runIf(process.platform === "darwin" || process.platform === "linux")("a socket seen before its mode is secured", () => {
  describe("path lock", () => {
    let target: string;
    let socketPath: string;
    beforeEach(async () => {
      target = join(root, "d");
      await mkdir(target, { mode: 0o700 });
      await withPathLock(target, ".test", async () => undefined, {
        kernelBacked: true, runtimeRoot, __testAfterKernelSocketAcquired: path => { socketPath = path; },
      });
    });

    it("waits for the holder instead of refusing after the settle window", async () => {
      const server = await bindUnsettled(socketPath);
      const events: string[] = [];
      const contended = vi.fn();
      const contender = withPathLock(target, ".test", async () => { events.push("entered"); }, {
        kernelBacked: true, runtimeRoot, timeoutMs: PATIENT_TIMEOUT_MS, retryMs: RETRY_MS, onContended: contended,
      }).catch(error => { events.push(`refused: ${(error as Error).message}`); });
      await settleThenRelease(server, socketPath, events);
      await contender;
      expect(events).toEqual(["released", "entered"]);
      expect(contended).toHaveBeenCalled();
    });

    it("refuses a socket that stays broad, once its own budget is spent, and leaves it in place", async () => {
      await bindUnsettled(socketPath);
      const callback = vi.fn(async () => undefined);
      const started = performance.now();
      await expect(withPathLock(target, ".test", callback, {
        kernelBacked: true, runtimeRoot, timeoutMs: SPENT_TIMEOUT_MS, retryMs: RETRY_MS,
      })).rejects.toMatchObject({ kind: "io", message: expect.stringContaining("permissions are too broad") });
      // The setup before the budget starts can only lengthen this, never shorten it.
      expect(performance.now() - started).toBeGreaterThanOrEqual(SPENT_TIMEOUT_MS - 1);
      expect(callback).not.toHaveBeenCalled();
      expect((await readdir(runtimeRoot)).filter(name => name.endsWith(".sock"))).toHaveLength(1);
    });

    it("never pauses for longer than the budget it has left", async () => {
      await bindUnsettled(socketPath);
      expect(await fullRetryPauses(() => withPathLock(target, ".test", async () => undefined, {
        kernelBacked: true, runtimeRoot, timeoutMs: SPENT_TIMEOUT_MS, retryMs: RETRY_LONGER_THAN_BUDGET_MS,
      }))).toBe(0);
    });

    it("does not blame an earlier socket when the budget ends after its own was secured", async () => {
      const server = await bindUnsettled(socketPath);
      let skippedMs = 0;
      const callback = vi.fn(async () => undefined);
      await expect(withPathLock(target, ".test", callback, {
        kernelBacked: true, runtimeRoot, timeoutMs: PATIENT_TIMEOUT_MS, retryMs: RETRY_MS,
        onContended: () => { void close(server); },
        __testMonotonicNow: () => performance.now() + skippedMs,
        __testAfterKernelSocketAcquired: () => { skippedMs = PATIENT_TIMEOUT_MS; },
      })).rejects.toMatchObject({ kind: "contention", message: expect.stringContaining("budget exhausted") });
      expect(callback).not.toHaveBeenCalled();
    });

    it("a zero-wait call still refuses without retrying", async () => {
      await bindUnsettled(socketPath);
      const contended = vi.fn();
      await expect(withPathLock(target, ".test", async () => undefined, {
        kernelBacked: true, runtimeRoot, timeoutMs: 0, onContended: contended,
      })).rejects.toMatchObject({ kind: "io", message: expect.stringContaining("permissions are too broad") });
      expect(contended).toHaveBeenCalledTimes(1);
    });

    it.each(["EEXIST", "EADDRINUSE"])("treats a bind that lost a race with %s as contention", async code => {
      const realListen = Server.prototype.listen;
      let binds = 0;
      // The capability probe binds its own path first; only the lock's path loses the race, and only once.
      const listen = vi.spyOn(Server.prototype, "listen").mockImplementation(function (this: Server, ...args: unknown[]) {
        if ((args[0] as { path?: string }).path === socketPath && ++binds === 1) {
          process.nextTick(() => this.emit("error", Object.assign(new Error(`listen ${code}`), { code })));
          return this;
        }
        return Reflect.apply(realListen, this, args);
      } as typeof realListen);
      const callback = vi.fn(async () => undefined);
      try {
        await withPathLock(target, ".test", callback, { kernelBacked: true, runtimeRoot, timeoutMs: PATIENT_TIMEOUT_MS });
      } finally { listen.mockRestore(); }
      expect(binds).toBe(2);
      expect(callback).toHaveBeenCalledTimes(1);
    });

    it("an abort ends the wait", async () => {
      await bindUnsettled(socketPath);
      const controller = new AbortController();
      const callback = vi.fn(async () => undefined);
      const outcome = withPathLock(target, ".test", callback, {
        kernelBacked: true, runtimeRoot, timeoutMs: PATIENT_TIMEOUT_MS, retryMs: RETRY_MS, abortSignal: controller.signal,
        onContended: () => controller.abort(),
      });
      await expect(outcome).rejects.toMatchObject({ kind: "operation_aborted" });
      expect(callback).not.toHaveBeenCalled();
    });
  });

  describe("master barrier", () => {
    const BARRIER = "unsettled-test";
    let storage: FilesystemStorage;
    beforeEach(() => { storage = new FilesystemStorage(join(root, "state")); });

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

    it("a writer waits for a rotation that has not secured its socket", async () => {
      const path = await exclusiveSocketPath();
      const server = await bindUnsettled(path);
      const events: string[] = [];
      const writer = acquireMasterWriteBarrier(storage, "_meta", BARRIER, {
        timeoutMs: PATIENT_TIMEOUT_MS, retryMs: RETRY_MS,
      }).then(async lease => { events.push("entered"); await lease.release(); },
        error => { events.push(`refused: ${(error as Error).message}`); });
      await settleThenRelease(server, path, events);
      await writer;
      expect(events).toEqual(["released", "entered"]);
    });

    /** Answers the first `times` liveness probes the way a socket closing under them does, then lets them through. */
    function unclearProbes(times: number): { probes: () => number } {
      const real = net.createConnection as (...args: unknown[]) => net.Socket;
      let probes = 0;
      vi.spyOn(net, "createConnection").mockImplementation(((...args: unknown[]) => {
        if (++probes > times) return real(...args);
        const socket = new net.Socket();
        queueMicrotask(() => socket.emit("error", Object.assign(new Error("read ECONNRESET"), { code: "ECONNRESET" })));
        return socket;
      }) as typeof net.createConnection);
      return { probes: () => probes };
    }
    async function settled(path: string): Promise<Server> {
      const server = await bindUnsettled(path);
      await chmod(path, 0o600);
      return server;
    }

    it("a writer looks again when a rotation's socket gives no clear answer, and enters only after the release", async () => {
      const path = await exclusiveSocketPath();
      const server = await settled(path);
      const seen = unclearProbes(2);
      const events: string[] = [];
      const writer = acquireMasterWriteBarrier(storage, "_meta", BARRIER, { timeoutMs: PATIENT_TIMEOUT_MS, retryMs: RETRY_MS })
        .then(async lease => { events.push("entered"); await lease.release(); },
          error => { events.push(`refused: ${(error as Error).message}`); });
      await vi.waitFor(() => expect(seen.probes()).toBeGreaterThan(2));
      events.push("released");
      await close(server);
      await writer;
      expect(events).toEqual(["released", "entered"]);
    });

    it("a rotation looks again when a writer's socket gives no clear answer, and enters only after the release", async () => {
      const path = await readerSocketPath();
      const server = await settled(path);
      const seen = unclearProbes(2);
      const events: string[] = [];
      const rotation = withExclusiveMasterRotationBarrier(storage, "_meta", BARRIER,
        async () => { events.push("entered"); }, { timeoutMs: PATIENT_TIMEOUT_MS, retryMs: RETRY_MS })
        .catch(error => { events.push(`refused: ${(error as Error).message}`); });
      await vi.waitFor(() => expect(seen.probes()).toBeGreaterThan(2));
      events.push("released");
      await close(server);
      await rotation;
      expect(events).toEqual(["released", "entered"]);
    });

    it("neither a writer nor a rotation ever passes a socket that never gives a clear answer", async () => {
      const bounds = { timeoutMs: SPENT_TIMEOUT_MS, retryMs: RETRY_MS };
      const reader = await readerSocketPath();
      const rotator = await settled(await exclusiveSocketPath());
      const seen = unclearProbes(Infinity);
      await expect(acquireMasterWriteBarrier(storage, "_meta", BARRIER, bounds))
        .rejects.toMatchObject({ kind: "io", diagnosticReason: "probe-unknown" });
      expect(seen.probes()).toBeGreaterThan(1);
      await close(rotator);
      await settled(reader);
      const callback = vi.fn(async () => undefined);
      await expect(withExclusiveMasterRotationBarrier(storage, "_meta", BARRIER, callback, bounds))
        .rejects.toMatchObject({ kind: "io", diagnosticReason: "probe-unknown" });
      expect(callback).not.toHaveBeenCalled();
    });

    it("a writer refuses a rotation socket that stays broad", async () => {
      await bindUnsettled(await exclusiveSocketPath());
      await expect(acquireMasterWriteBarrier(storage, "_meta", BARRIER, {
        timeoutMs: SPENT_TIMEOUT_MS, retryMs: RETRY_MS,
      })).rejects.toMatchObject({ kind: "io", message: expect.stringContaining("permissions are too broad") });
    });

    it("neither a writer nor a rotation pauses for longer than the budget it has left", async () => {
      const bounds = { timeoutMs: SPENT_TIMEOUT_MS, retryMs: RETRY_LONGER_THAN_BUDGET_MS };
      const reader = await readerSocketPath();
      const rotator = await bindUnsettled(await exclusiveSocketPath());
      expect(await fullRetryPauses(() => acquireMasterWriteBarrier(storage, "_meta", BARRIER, bounds))).toBe(0);
      await close(rotator);
      await bindUnsettled(reader);
      expect(await fullRetryPauses(() =>
        withExclusiveMasterRotationBarrier(storage, "_meta", BARRIER, async () => undefined, bounds))).toBe(0);
    });

    it("a rotation waits for a writer that has not secured its socket", async () => {
      const path = await readerSocketPath();
      const server = await bindUnsettled(path);
      const events: string[] = [];
      const rotation = withExclusiveMasterRotationBarrier(storage, "_meta", BARRIER,
        async () => { events.push("entered"); }, { timeoutMs: PATIENT_TIMEOUT_MS, retryMs: RETRY_MS })
        .catch(error => { events.push(`refused: ${(error as Error).message}`); });
      await settleThenRelease(server, path, events);
      await rotation;
      expect(events).toEqual(["released", "entered"]);
    });

    it("a writer's cleanup of old sockets waits out one unsettled socket, not each of them", async () => {
      const first = await readerSocketPath();
      const marker = first.lastIndexOf("reader-") + "reader-".length;
      for (let index = 0; index < READERS_ABOVE_SWEEP_THRESHOLD; index += 1) {
        await bindUnsettled(`${first.slice(0, marker)}${index.toString(16).padStart(24, "0")}.sock`);
      }
      const timers = vi.spyOn(globalThis, "setTimeout");
      const lease = await acquireMasterWriteBarrier(storage, "_meta", BARRIER);
      const settleSleeps = timers.mock.calls.filter(([, delay]) => delay === SETTLE_SLEEP_MS).length;
      timers.mockRestore();
      await lease.release();
      expect(settleSleeps).toBe(SETTLE_LOOKS);
    });

    it("a rotation never starts while a writer's socket stays broad", async () => {
      await bindUnsettled(await readerSocketPath());
      const operation = vi.fn(async () => undefined);
      await expect(withExclusiveMasterRotationBarrier(storage, "_meta", BARRIER, operation, {
        timeoutMs: SPENT_TIMEOUT_MS, retryMs: RETRY_MS,
      })).rejects.toMatchObject({ kind: "io", message: expect.stringContaining("permissions are too broad") });
      expect(operation).not.toHaveBeenCalled();
    });
  });
});
