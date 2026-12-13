// fail-before-exempt: simplification: Wave 2A replace 3627-LOC lock maze with clean socket+O_EXCL implementation
import { spawn } from "node:child_process";
import { once } from "node:events";
import { mkdtemp, rm, readdir } from "node:fs/promises";
import { join } from "node:path";
import { afterEach, beforeEach, expect, it } from "vitest";
import { withPathLock } from "../../src/storage/cross-process-lock.js";
let root: string;
beforeEach(async () => { root = await mkdtemp("/tmp/w2z-"); });
afterEach(async () => { await rm(root, { recursive: true, force: true }); });
async function plant(path: string) {
  const child = spawn(process.execPath, ["--input-type=module", "-e", 'import {createServer} from "node:net"; createServer().listen(process.argv[1], () => process.exit(0));', path], { stdio: "ignore" });
  const done = once(child, "close");
  const timeout = setTimeout(() => child.kill("SIGKILL"), 5_000); // Five seconds bounds this minimal socket fixture.
  try { expect((await done)[0]).toBe(0); } finally { clearTimeout(timeout); if (child.exitCode === null) child.kill("SIGKILL"); await done; }
}
it("zero wait permits one dead-socket cleanup and a fresh bind", async () => {
  const options = { kernelBacked: true, runtimeRoot: join(root, "r"), timeoutMs: 0 };
  let path = "";
  await withPathLock(root, "lock", async () => {}, { ...options, __testAfterKernelSocketAcquired: p => { path = p; } });
  await plant(path);
  expect(await withPathLock(root, "lock", async () => "entered", options)).toBe("entered");
  expect(await readdir(options.runtimeRoot)).toEqual([]);
});
it("deadline expiration after reaping cannot admit a late callback", async () => {
  const options = { kernelBacked: true, runtimeRoot: join(root, "r") };
  let path = "", now = 0;
  await withPathLock(root, "lock", async () => {}, { ...options, __testAfterKernelSocketAcquired: p => { path = p; } });
  await plant(path);
  await expect(withPathLock(root, "lock", async () => { throw new Error("late admission"); }, {
    ...options, __testMonotonicNow: () => now, monotonicDeadlineMs: 100, __testAfterStaleSocketReaped: () => { now = 100; },
  })).rejects.toMatchObject({ kind: "contention" });
  expect(await readdir(options.runtimeRoot)).toEqual([]);
});
