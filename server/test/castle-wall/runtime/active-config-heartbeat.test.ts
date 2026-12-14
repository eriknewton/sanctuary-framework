// fail-before-exempt: active-config heartbeat dot-dot path refusal, Darwin /tmp system symlink custody, and descriptor reads
import { randomUUID } from "node:crypto";
import { lstat, mkdir, mkdtemp, open, readdir, rm, symlink, unlink } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { canonicalizeDarwinSystemTmpConfigPath, publishActiveConfigHeartbeat } from "../../../src/castle-wall/runtime/active-config-heartbeat.js";

let root: string, path: string;
const payload = { socket_path: "/tmp/test.sock", pid: 123, started_at: "2026-12-12T00:00:00.000Z" };

async function readSnapshot(target: string): Promise<{ data: unknown; mode: number; ino: number }> {
  const handle = await open(target, "r", 0o600);
  try {
    const info = await handle.stat();
    return { data: JSON.parse(await handle.readFile("utf8")), mode: info.mode & 0o777, ino: info.ino };
  } finally {
    await handle.close();
  }
}

beforeEach(async () => { root = await mkdtemp("/tmp/w2h-"); path = join(root, "active.json"); });
afterEach(async () => { await rm(root, { recursive: true, force: true }); });

it("restores a deleted discovery record with the exact payload and mode, leaving no staging file", async () => {
  await publishActiveConfigHeartbeat(path, payload, () => false);
  await unlink(path);
  expect(await publishActiveConfigHeartbeat(path, payload, () => false)).toBe("rewritten");
  const snap = await readSnapshot(path);
  expect(snap.data).toEqual(payload);
  expect(snap.mode).toBe(0o644);
  expect(await readdir(root)).toEqual(["active.json"]);
});

it("atomic renewal lets a reader holding the old inode finish reading the old complete record", async () => {
  await publishActiveConfigHeartbeat(path, payload, () => false);
  const old = await open(path, "r", 0o600);
  try {
    await publishActiveConfigHeartbeat(path, { ...payload, pid: 456 }, () => false);
    expect(JSON.parse(await old.readFile("utf8"))).toEqual(payload);
    const updated = await readSnapshot(path);
    expect(updated.data).toEqual({ ...payload, pid: 456 });
    expect((await old.stat()).ino).not.toBe(updated.ino);
  } finally {
    await old.close();
  }
});

it.each([false, true])("refuses symlinks including dangling targets (dangling=%s)", async dangling => {
  const target = join(root, "target");
  if (!dangling) await publishActiveConfigHeartbeat(target, payload, () => false);
  await symlink(target, path);
  await expect(publishActiveConfigHeartbeat(path, payload, () => false)).rejects.toThrow("not a regular file");
  if (!dangling) expect((await readSnapshot(target)).data).toEqual(payload);
  else await expect(lstat(target)).rejects.toMatchObject({ code: "ENOENT" });
});

it("shutdown during the existence check fences publication", async () => {
  let calls = 0;
  expect(await publishActiveConfigHeartbeat(path, payload, () => ++calls > 1)).toBe("fenced");
  expect(await readdir(root)).toEqual([]);
});

it("recreates a deleted non-root parent directory when createParent is true", async () => {
  const nested = join(root, "sub", "active.json");
  expect(await publishActiveConfigHeartbeat(nested, payload, () => false, true)).toBe("rewritten");
  expect((await readSnapshot(nested)).data).toEqual(payload);
});

it("refuses dot-dot traversal in active-config target path before classification or write", async () => {
  await expect(publishActiveConfigHeartbeat(`${root}/pivot/../../Library/Application Support/Sanctuary/active.json`, payload, () => false)).rejects.toThrow("dot-dot traversal");
});

it("publishes directly under /tmp/<leaf> across both Linux real /tmp and Darwin /tmp -> /private/tmp system symlink", async () => {
  const leaf = `/tmp/sanctuary-castle-active-test-${randomUUID()}.json`;
  try {
    const canonical = await canonicalizeDarwinSystemTmpConfigPath(leaf);
    if (process.platform === "darwin" && (await lstat("/tmp")).isSymbolicLink()) {
      expect(canonical).toBe(`/private${leaf}`);
    } else {
      expect(canonical).toBe(leaf);
    }
    expect(await publishActiveConfigHeartbeat(leaf, payload, () => false)).toBe("rewritten");
    const viaTmp = await readSnapshot(leaf);
    const viaCanonical = await readSnapshot(canonical);
    expect(viaTmp.data).toEqual(payload);
    expect(viaTmp.ino).toBe(viaCanonical.ino);
  } finally {
    await unlink(leaf).catch(() => undefined);
  }
});

it("still refuses a non-system symlinked parent directory under O_NOFOLLOW custody", async () => {
  const realDir = join(root, "real-parent");
  const linkedDir = join(root, "linked-parent");
  await mkdir(realDir, { mode: 0o700 });
  await symlink(realDir, linkedDir);
  await expect(publishActiveConfigHeartbeat(join(linkedDir, "active.json"), payload, () => false)).rejects.toThrow(/refusing an owner-write through/);
});
