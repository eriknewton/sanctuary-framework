// fail-before-exempt: active-config heartbeat dot-dot path refusal and operator delegation
import { mkdtemp, readFile, readdir, rm, stat, symlink, unlink } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { publishActiveConfigHeartbeat } from "../../../src/castle-wall/runtime/active-config-heartbeat.js";
let root: string, path: string;
const payload = { socket_path: "/tmp/test.sock", pid: 123, started_at: "2026-12-12T00:00:00.000Z" };
beforeEach(async () => { root = await mkdtemp("/tmp/w2h-"); path = join(root, "active.json"); });
afterEach(async () => { await rm(root, { recursive: true, force: true }); });
it("restores a deleted discovery record with the exact payload and mode, leaving no staging file", async () => {
  await publishActiveConfigHeartbeat(path, payload, () => false);
  await unlink(path);
  expect(await publishActiveConfigHeartbeat(path, payload, () => false)).toBe("rewritten");
  expect(JSON.parse(await readFile(path, "utf8"))).toEqual(payload);
  expect((await stat(path)).mode & 0o777).toBe(0o644);
  expect(await readdir(root)).toEqual(["active.json"]);
});
it("atomic renewal lets a reader holding the old inode finish reading the old complete record", async () => {
  const { open } = await import("node:fs/promises");
  await publishActiveConfigHeartbeat(path, payload, () => false);
  const old = await open(path, "r");
  try {
    await publishActiveConfigHeartbeat(path, { ...payload, pid: 456 }, () => false);
    expect(JSON.parse(await old.readFile("utf8"))).toEqual(payload);
    expect(JSON.parse(await readFile(path, "utf8"))).toEqual({ ...payload, pid: 456 });
    expect((await old.stat()).ino).not.toBe((await stat(path)).ino);
  } finally { await old.close(); }
});
it.each([false, true])("refuses symlinks including dangling targets (dangling=%s)", async dangling => {
  const target = join(root, "target");
  if (!dangling) await publishActiveConfigHeartbeat(target, payload, () => false);
  await symlink(target, path);
  await expect(publishActiveConfigHeartbeat(path, payload, () => false)).rejects.toThrow("not a regular file");
  if (!dangling) expect(JSON.parse(await readFile(target, "utf8"))).toEqual(payload);
  else await expect(stat(target)).rejects.toMatchObject({ code: "ENOENT" });
});
it("shutdown during the existence check fences publication", async () => {
  let calls = 0;
  expect(await publishActiveConfigHeartbeat(path, payload, () => ++calls > 1)).toBe("fenced");
  expect(await readdir(root)).toEqual([]);
});
it("recreates a deleted non-root parent directory when createParent is true", async () => {
  const nested = join(root, "sub", "active.json");
  expect(await publishActiveConfigHeartbeat(nested, payload, () => false, true)).toBe("rewritten");
  expect(JSON.parse(await readFile(nested, "utf8"))).toEqual(payload);
});
it("refuses dot-dot traversal in active-config target path before classification or write", async () => {
  await expect(publishActiveConfigHeartbeat(`${root}/pivot/../../Library/Application Support/Sanctuary/active.json`, payload, () => false)).rejects.toThrow("dot-dot traversal");
});
