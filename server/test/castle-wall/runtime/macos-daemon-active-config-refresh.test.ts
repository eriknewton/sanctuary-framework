// The running macOS daemon renews its active-config discovery file, so macOS's
// tmp cleaner cannot age it out, and shutdown never lets a late renewal recreate
// a file it removed.
import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdir, mkdtemp, readFile, rm, stat, unlink, writeFile } from "node:fs/promises";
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
      platform: "darwin", activeConfigPath, activeConfigRefreshIntervalSeconds: 0.02,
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

  it("shutdown waits for a renewal already in flight, so the renewal cannot recreate the removed file", async () => {
    const { fortressPath, masterKey, auditLog } = await provisionFortress();
    const activeConfigPath = join(fortressPath, "active.json");
    let release!: () => void;
    const held = new Promise<void>(r => { release = r; });
    let entered!: () => void;
    const renewalEntered = new Promise<void>(r => { entered = r; });
    let calls = 0;
    const handle = await startMacOSCastleWallDaemon({
      fortressPath, fortressId: "fortress-refresh", masterKey, localSign: true, auditLog,
      platform: "darwin", activeConfigPath, activeConfigRefreshIntervalSeconds: 0.02,
      listenerFactory: fakeListener,
      async activeConfigRefreshForTest(path, config) {
        calls += 1;
        if (calls > 1) return;
        entered();
        await held;
        await refreshActiveConfig(path, config);
      },
    });
    await renewalEntered;
    // The file is gone while the renewal is held, so a renewal that lands after
    // the cleanup would write it back.
    await unlink(activeConfigPath);
    const stopped = handle.stop();
    release();
    await stopped;
    expect(await exists(activeConfigPath)).toBe(false);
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

  it("rewrites a file that names this daemon", async () => {
    const dir = await mkdtemp(join(tmpdir(), "cw-refresh-unit-")); dirs.push(dir);
    const path = join(dir, "active.json");
    await writeFile(path, `${JSON.stringify(config)}\n`);
    expect(await refreshActiveConfig(path, config)).toBe("rewritten");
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
