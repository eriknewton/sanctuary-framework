// fail-before-exempt: simplification: Wave 2A replace 3627-LOC lock maze with clean socket+O_EXCL implementation
// The running macOS daemon renews its active-config discovery file, so macOS's
// tmp cleaner cannot age it out, and shutdown never lets a late renewal recreate
// a file it removed.
import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdir, mkdtemp, readFile, rm, stat, unlink, utimes, writeFile } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { AuditLog } from "../../../src/operational/audit-log.js";
import { FilesystemStorage } from "../../../src/storage/filesystem.js";
import { generateRandomKey } from "../../../src/core/random.js";
import { toBase64url } from "../../../src/core/encoding.js";
import { runProvisionPin } from "../../../src/cli/castle-wall.js";
import { initializeTestCustody } from "../../helpers/custody-fixture.js";
import {
  CASTLE_WALL_DEFAULT_ACTIVE_CONFIG_REFRESH_INTERVAL_SECONDS,
  refreshActiveConfig,
  startMacOSCastleWallDaemon,
  type ActiveCastleWallConfig,
  type MacOSCastleWallListenerOptions,
} from "../../../src/castle-wall/runtime/index.js";
import { Writable } from "node:stream";

const silent = new Writable({ write(_c, _e, cb) { cb(); } });
const dirs: string[] = [];
const servers: ReturnType<typeof createServer>[] = [];

afterEach(async () => {
  for (const s of servers.splice(0)) await new Promise<void>(r => s.close(() => r()));
  for (const d of dirs.splice(0)) await rm(d, { recursive: true, force: true });
});

async function provisionFortress() {
  const fortressPath = await mkdtemp(join(tmpdir(), "cw-active-refresh-"));
  dirs.push(fortressPath);
  const masterKey = generateRandomKey();
  const recoveryKey = toBase64url(masterKey);
  await initializeTestCustody(fortressPath, { recoveryKey });
  await mkdir(join(fortressPath, "test-system"), { mode: 0o700 });
  const pinResult = await runProvisionPin([], {
    out: silent,
    err: silent,
    globalPinnedPublicKeyPath: join(fortressPath, "test-system", "global-pin.bin"),
    env: { SANCTUARY_STORAGE_PATH: fortressPath, SANCTUARY_RECOVERY_KEY: recoveryKey },
  });
  expect(pinResult).toBe(0);
  const auditLog = new AuditLog(
    new FilesystemStorage(join(fortressPath, "state")),
    masterKey,
    { integrityMode: "lenient" },
  );
  return { fortressPath, masterKey, auditLog };
}

let listenerStops = 0;

function fakeListener(options: MacOSCastleWallListenerOptions) {
  let server: ReturnType<typeof createServer> | null = null;
  return {
    async start() {
      await new Promise<void>((resolve, reject) => {
        const s = createServer();
        s.once("error", reject);
        s.listen(options.socketPath, () => {
          server = s;
          servers.push(s);
          resolve();
        });
      });
    },
    async stop() {
      listenerStops += 1;
      if (server) {
        const s = server;
        server = null;
        await new Promise<void>(r => s.close(() => r()));
      }
      await unlink(options.socketPath).catch(() => {});
    },
    async broadcastManifestUpdate() {
      return 0;
    },
    async broadcastDecisionResponse() {
      return 0;
    },
    async broadcastArmLease() {
      return 0;
    },
    recycleConnection() {
      return false;
    },
  };
}

async function exists(path: string): Promise<boolean> {
  return stat(path).then(() => true, () => false);
}

describe("active-config discovery renewal", () => {
  it("defaults to one twelfth of the three-day tmp cleaner age", () => {
    expect(CASTLE_WALL_DEFAULT_ACTIVE_CONFIG_REFRESH_INTERVAL_SECONDS).toBe(21_600);
  });

  it("a discovery file deleted while the daemon runs is written again, naming the same daemon", async () => {
    const { fortressPath, masterKey, auditLog } = await provisionFortress();
    const activeConfigPath = join(fortressPath, "active.json");
    const handle = await startMacOSCastleWallDaemon({
      fortressPath, fortressId: "fortress-refresh", masterKey, localSign: true, auditLog,
      // Keep signing pins beside the fixture's discovery file, never in a system directory.
      globalPinnedPublicKeyPath: join(fortressPath, "test-system", "global-pin.bin"),
      platform: "darwin", activeConfigPath, armLeaseHeartbeatIntervalSeconds: 0.02,
      listenerFactory: fakeListener,
    });
    try {
      const before = JSON.parse(await readFile(activeConfigPath, "utf8")) as ActiveCastleWallConfig;
      await unlink(activeConfigPath);
      await vi.waitFor(async () => { expect(await exists(activeConfigPath)).toBe(true); }, { timeout: 5_000, interval: 10 });
      const after = JSON.parse(await readFile(activeConfigPath, "utf8")) as ActiveCastleWallConfig;
      expect(after).toEqual(before);
    } finally {
      await handle.stop();
    }
    expect(await exists(activeConfigPath)).toBe(false);
  });

  it("does not restore discovery after its IPC listener closes unexpectedly", async () => {
    const { fortressPath, masterKey, auditLog } = await provisionFortress();
    const activeConfigPath = join(fortressPath, "active.json");
    const handle = await startMacOSCastleWallDaemon({
      fortressPath, fortressId: "fortress-refresh", masterKey, localSign: true, auditLog,
      globalPinnedPublicKeyPath: join(fortressPath, "test-system", "global-pin.bin"),
      platform: "darwin", activeConfigPath, armLeaseHeartbeatIntervalSeconds: 0.01,
      listenerFactory: fakeListener,
    });
    try {
      await new Promise<void>(resolve => servers.at(-1)!.close(() => resolve()));
      await unlink(activeConfigPath);
      await new Promise(resolve => setTimeout(resolve, 100)); // Ten heartbeat opportunities while the IPC listener is closed.
      expect(await exists(activeConfigPath)).toBe(false);
    } finally { await handle.stop(); }
    expect(await exists(activeConfigPath)).toBe(false);
  });

  it("shutdown waits for a renewal already in flight, so the renewal cannot recreate the removed file", async () => {
    const { fortressPath, masterKey, auditLog } = await provisionFortress();
    const activeConfigPath = join(fortressPath, "active.json");
    let release!: () => void;
    const held = new Promise<void>(r => { release = r; });
    let entered!: () => void;
    const renewalEntered = new Promise<void>(r => { entered = r; });
    let renewalDone!: (outcome: string) => void;
    const renewalOutcome = new Promise<string>(r => { renewalDone = r; });
    let calls = 0;
    const handle = await startMacOSCastleWallDaemon({
      fortressPath, fortressId: "fortress-refresh", masterKey, localSign: true, auditLog,
      // Keep signing pins beside the fixture's discovery file, never in a system directory.
      globalPinnedPublicKeyPath: join(fortressPath, "test-system", "global-pin.bin"),
      platform: "darwin", activeConfigPath, activeConfigRefreshIntervalSeconds: 0.02,
      listenerFactory: fakeListener,
      // Ignores the fence on purpose: this test isolates the cleanup ordering.
      async activeConfigRefreshForTest(path, config) {
        calls += 1;
        if (calls > 1) return "rewritten";
        entered();
        await held;
        const outcome = await refreshActiveConfig(path, config);
        renewalDone(outcome);
        return outcome;
      },
    });
    try {
      await renewalEntered;
      // The file is gone while the renewal is held, so a renewal that lands after
      // the cleanup would write it back.
      await unlink(activeConfigPath);
      const stopsBefore = listenerStops;
      let stopSettled = false;
      const stopped = handle.stop().finally(() => { stopSettled = true; });
      for (let i = 0; i < 20; i += 1) await new Promise(r => setImmediate(r));
      expect(stopSettled).toBe(false);
      // The listener still answers while the renewal is held, so no successor can start.
      expect(listenerStops).toBe(stopsBefore);
      release();
      const [, outcome] = await Promise.all([stopped, renewalOutcome]);
      expect(outcome).toBe("rewritten");
      expect(listenerStops).toBe(stopsBefore + 1);
      expect(await exists(activeConfigPath)).toBe(false);
    } finally {
      release();
      await handle.stop();
    }
  });

  it("a renewal that was waiting when shutdown began writes nothing", async () => {
    const { fortressPath, masterKey, auditLog } = await provisionFortress();
    const activeConfigPath = join(fortressPath, "active.json");
    let release!: () => void;
    const held = new Promise<void>(r => { release = r; });
    let entered!: () => void;
    const renewalEntered = new Promise<void>(r => { entered = r; });
    let renewalDone!: (outcome: string) => void;
    const renewalOutcome = new Promise<string>(r => { renewalDone = r; });
    let calls = 0;
    const handle = await startMacOSCastleWallDaemon({
      fortressPath, fortressId: "fortress-refresh", masterKey, localSign: true, auditLog,
      // Keep signing pins beside the fixture's discovery file, never in a system directory.
      globalPinnedPublicKeyPath: join(fortressPath, "test-system", "global-pin.bin"),
      platform: "darwin", activeConfigPath, activeConfigRefreshIntervalSeconds: 0.02,
      listenerFactory: fakeListener,
      async activeConfigRefreshForTest(path, config, fenced) {
        calls += 1;
        if (calls > 1) return "rewritten";
        entered();
        await held;
        const outcome = await refreshActiveConfig(path, config, fenced);
        renewalDone(outcome);
        return outcome;
      },
    });
    try {
      await renewalEntered;
      const stopped = handle.stop();
      release();
      const [, outcome] = await Promise.all([stopped, renewalOutcome]);
      expect(outcome).toBe("fenced");
    } finally {
      release();
      await handle.stop();
    }
  });

  it("a tick that finds the previous renewal still running is skipped, not queued", async () => {
    const { fortressPath, masterKey, auditLog } = await provisionFortress();
    const activeConfigPath = join(fortressPath, "active.json");
    let release!: () => void;
    const held = new Promise<void>(r => { release = r; });
    let entered!: () => void;
    const renewalEntered = new Promise<void>(r => { entered = r; });
    let markFirstDone!: () => void;
    const firstDone = new Promise<void>(r => { markFirstDone = r; });
    let calls = 0;
    const handle = await startMacOSCastleWallDaemon({
      fortressPath, fortressId: "fortress-refresh", masterKey, localSign: true, auditLog,
      // Keep signing pins beside the fixture's discovery file, never in a system directory.
      globalPinnedPublicKeyPath: join(fortressPath, "test-system", "global-pin.bin"),
      platform: "darwin", activeConfigPath, activeConfigRefreshIntervalSeconds: 0.01,
      listenerFactory: fakeListener,
      async activeConfigRefreshForTest() {
        calls += 1;
        entered();
        try {
          await held;
          return "rewritten";
        } finally {
          markFirstDone();
        }
      },
    });
    let stopped: Promise<void> | undefined;
    try {
      await renewalEntered;
      // Let many intervals pass while the first renewal is held.
      await new Promise(r => setTimeout(r, 200));
      expect(calls).toBe(1);
      // A queue of held-back ticks would run as microtasks the moment the first
      // renewal settles, before any new timer tick can fire; skipped ticks
      // leave nothing behind.
      release();
      await firstDone;
      for (let i = 0; i < 20; i += 1) await Promise.resolve();
      expect(calls).toBe(1);
      stopped = handle.stop();
      await stopped;
    } finally {
      release();
      await (stopped ?? handle.stop());
    }
  });

  it("a discovery cleanup error still lets shutdown close the listener, then is reported", async () => {
    const { fortressPath, masterKey, auditLog } = await provisionFortress();
    const activeConfigPath = join(fortressPath, "active.json");
    const handle = await startMacOSCastleWallDaemon({
      fortressPath, fortressId: "fortress-refresh", masterKey, localSign: true, auditLog,
      // Keep signing pins beside the fixture's discovery file, never in a system directory.
      globalPinnedPublicKeyPath: join(fortressPath, "test-system", "global-pin.bin"),
      platform: "darwin", activeConfigPath, listenerFactory: fakeListener,
    });
    // A directory at the path makes the cleanup's read throw.
    await unlink(activeConfigPath);
    await mkdir(activeConfigPath);
    const stopsBefore = listenerStops;
    await expect(handle.stop()).rejects.toBeDefined();
    expect(listenerStops).toBe(stopsBefore + 1);
  });

  it("warns once when the discovery file names another daemon", async () => {
    const { fortressPath, masterKey, auditLog } = await provisionFortress();
    const activeConfigPath = join(fortressPath, "active.json");
    const errors: string[] = [];
    let calls = 0;
    const spy = vi.spyOn(console, "error").mockImplementation((...args: unknown[]) => {
      errors.push(args.map(String).join(" "));
    });
    try {
      const handle = await startMacOSCastleWallDaemon({
        fortressPath, fortressId: "fortress-refresh", masterKey, localSign: true, auditLog,
        // Keep signing pins beside the fixture's discovery file, never in a system directory.
        globalPinnedPublicKeyPath: join(fortressPath, "test-system", "global-pin.bin"),
        platform: "darwin", activeConfigPath, activeConfigRefreshIntervalSeconds: 0.01,
        listenerFactory: fakeListener,
        async activeConfigRefreshForTest() {
          calls += 1;
          return "left_foreign_record";
        },
      });
      try {
        await vi.waitFor(() => { expect(calls).toBeGreaterThanOrEqual(3); }, { timeout: 5_000, interval: 10 });
        expect(errors.filter(e => e.includes("names another daemon"))).toHaveLength(1);
      } finally {
        await handle.stop();
      }
    } finally {
      spy.mockRestore();
    }
  });

  it("refuses an interval Node would clamp to a tight loop, before starting anything", async () => {
    for (const bad of [0, -1, 0.0001, Number.NaN, Number.POSITIVE_INFINITY, 3_000_000]) {
      await expect(
        startMacOSCastleWallDaemon({
          fortressPath: "/nonexistent", fortressId: "f", masterKey: new Uint8Array(32), localSign: true,
          auditLog: undefined as unknown as AuditLog, platform: "darwin",
          activeConfigPath: "/nonexistent/active.json", activeConfigRefreshIntervalSeconds: bad,
          listenerFactory: fakeListener,
        }),
      ).rejects.toBeInstanceOf(RangeError);
    }
  });
});

describe("refreshActiveConfig", () => {
  const config: ActiveCastleWallConfig = {
    socket_path: "/tmp/x.sock", fortress_id: "f", pid: 4242, started_at: "2026-11-30T00:00:00.000Z", mode: "full",
  };

  it("writes a missing file", async () => {
    const dir = await mkdtemp(join(tmpdir(), "cw-refresh-unit-")); dirs.push(dir);
    const path = join(dir, "active.json");
    expect(await refreshActiveConfig(path, config)).toBe("rewritten");
    expect(JSON.parse(await readFile(path, "utf8"))).toEqual(config);
  });

  it("rewrites a file that names this daemon, renewing its modification time", async () => {
    const dir = await mkdtemp(join(tmpdir(), "cw-refresh-unit-")); dirs.push(dir);
    const path = join(dir, "active.json");
    await writeFile(path, `${JSON.stringify(config)}\n`);
    const old = new Date("2026-11-01T00:00:00.000Z");
    await utimes(path, old, old);
    expect(await refreshActiveConfig(path, config)).toBe("rewritten");
    expect((await stat(path)).mtimeMs).toBeGreaterThan(old.getTime());
  });

  it("treats a record with a different start time as another daemon's", async () => {
    const dir = await mkdtemp(join(tmpdir(), "cw-refresh-unit-")); dirs.push(dir);
    const path = join(dir, "active.json");
    const other = `${JSON.stringify({ ...config, started_at: "2026-11-30T01:00:00.000Z" })}\n`;
    await writeFile(path, other);
    expect(await refreshActiveConfig(path, config)).toBe("left_foreign_record");
    expect(await readFile(path, "utf8")).toBe(other);
  });

  it("writes nothing when shutdown begins while the read is pending", async () => {
    const dir = await mkdtemp(join(tmpdir(), "cw-refresh-unit-")); dirs.push(dir);
    const path = join(dir, "active.json");
    let checks = 0;
    // Open on entry, fenced by the check after the read.
    expect(await refreshActiveConfig(path, config, () => (checks += 1) > 1)).toBe("fenced");
    expect(checks).toBe(2);
    expect(await exists(path)).toBe(false);
  });

  it("writes nothing when already fenced", async () => {
    const dir = await mkdtemp(join(tmpdir(), "cw-refresh-unit-")); dirs.push(dir);
    const path = join(dir, "active.json");
    expect(await refreshActiveConfig(path, config, () => true)).toBe("fenced");
    expect(await exists(path)).toBe(false);
  });

  it("leaves a file that names another daemon untouched", async () => {
    const dir = await mkdtemp(join(tmpdir(), "cw-refresh-unit-")); dirs.push(dir);
    const path = join(dir, "active.json");
    const other = `${JSON.stringify({ ...config, pid: 9999 })}\n`;
    await writeFile(path, other);
    expect(await refreshActiveConfig(path, config)).toBe("left_foreign_record");
    expect(await readFile(path, "utf8")).toBe(other);
  });
});
