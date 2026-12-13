// fail-before-exempt: contract witness for Wave 2A direct Unix socket lock isolation.
/**
 * Verifies that releasing a kernel-backed Unix domain socket lock closes only
 * its own listener and leaves any successor socket bound at the same path intact.
 */
import { mkdtemp, rm, lstat } from "node:fs/promises";
import { createServer } from "node:net";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { acquireSocket } from "../../src/storage/master-write-barrier.js";

const dirs: string[] = [];
afterEach(async () => {
  for (const dir of dirs.splice(0)) {
    await rm(dir, { recursive: true, force: true });
  }
});

describe("kernel socket lock release and successor isolation", () => {
  it("keeps a successor socket bound after the prior holder releases", async () => {
    const dir = await mkdtemp("/tmp/lrel-");
    dirs.push(dir);
    const socketPath = join(dir, "lock.sock");

    const first = await acquireSocket(socketPath);
    const firstStat = await lstat(socketPath);
    await first.release();

    const second = await acquireSocket(socketPath);
    try {
      const secondStat = await lstat(socketPath);
      expect(secondStat.isSocket()).toBe(true);
      second.assertHeld();
      // Calling release() a second time on the already-released first lease is idempotent and leaves second untouched.
      await first.release();
      const afterRepeat = await lstat(socketPath);
      expect(afterRepeat.ino).toBe(secondStat.ino);
      expect(afterRepeat.dev).toBe(firstStat.dev);
      second.assertHeld();
    } finally {
      await second.release();
    }
  });

  it("allows an immediate raw Unix socket successor right after release completes", async () => {
    const dir = await mkdtemp("/tmp/lrel-");
    dirs.push(dir);
    const socketPath = join(dir, "probe.sock");

    const lease = await acquireSocket(socketPath);
    await lease.release();

    const successor = createServer();
    await new Promise<void>((resolve, reject) => {
      successor.once("error", reject);
      // port-discipline: ignore - Unix domain socket path in isolated mkdtemp directory
      successor.listen(socketPath, () => resolve());
    });
    try {
      expect((await lstat(socketPath)).isSocket()).toBe(true);
    } finally {
      await new Promise<void>((resolve) => successor.close(() => resolve()));
    }
  });
});
