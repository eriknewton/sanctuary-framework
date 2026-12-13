import { fork, spawn, type ChildProcess } from "node:child_process";
import { mkdtemp, readFile, rm, stat, writeFile } from "node:fs/promises";
import { createRequire } from "node:module";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, expect, it, vi } from "vitest";

const active = new Map<ChildProcess, Promise<void>>();
const temporaryRoots = new Set<string>();
afterEach(async () => {
  for (const [worker, exited] of active) { worker.kill(); await exited; }
  for (const root of temporaryRoots) await rm(root, { recursive: true, force: true });
  temporaryRoots.clear();
});
const operator = { uid: process.getuid!(), gid: process.getgid!() };
const FIRST_REQUEST_ID = 1; // Each isolated worker fixture starts with its first request.
it.each(["source", "built", "boot source", "boot built"] as const)("the %s entry completes a request after verifying operator credentials", async entry => {
  const root = await mkdtemp(join(tmpdir(), "operator-worker-"));
  temporaryRoots.add(root);
  const path = join(root, "file");
  // This non-root runner cannot clear supplementary groups. Only that observation is supplied by the fixture;
  // operator-fs.test.ts separately checks the uid/gid launch options that cause Node to clear them in root mode.
  const preload = join(root, "groups.mjs");
  await writeFile(preload, "process.getgroups = () => [process.getgid()];\n");
  const source = entry.endsWith("source");
  const boot = entry.startsWith("boot");
  const entryPath = boot
    ? source ? "../../src/cli/castle-wall-boot-daemon.ts" : "../../dist/boot-runtime/castle-wall-boot-daemon.js"
    : source ? "../../src/storage/operator-fs-worker.ts" : "../../dist/operator-fs-worker.js";
  const worker = fork(fileURLToPath(new URL(entryPath, import.meta.url)), [...(boot ? ["--operator-filesystem-worker"] : []), String(operator.uid), String(operator.gid)], {
    uid: operator.uid, gid: operator.gid,
    execArgv: ["--import", preload, ...(source ? ["--import", createRequire(import.meta.url).resolve("tsx")] : [])],
    env: { PATH: process.env.PATH }, stdio: ["ignore", "ignore", "pipe", "ipc"], serialization: "advanced",
  });
  const exited = new Promise<void>(resolve => worker.once("exit", () => { active.delete(worker); resolve(); }));
  active.set(worker, exited);
  try {
    const reply = new Promise<unknown>((resolve, reject) => {
      worker.once("message", resolve);
      worker.once("error", reject);
      worker.once("exit", code => reject(new Error(`Worker exited with ${code}`)));
    });
    worker.send({ id: FIRST_REQUEST_ID, change: { op: "write", path, data: "operator bytes", options: { mode: 0o600, fortressBase: root } } });
    expect(await reply).toMatchObject({ id: FIRST_REQUEST_ID, ok: true });
    expect(await readFile(path, "utf8")).toBe("operator bytes");
    const metadata = await stat(path);
    expect([metadata.uid, metadata.gid, metadata.mode & 0o7777]).toEqual([operator.uid, operator.gid, 0o600]);
  } finally {
    if (worker.connected) worker.disconnect();
    await exited;
    await rm(root, { recursive: true, force: true });
    temporaryRoots.delete(root);
  }
});

it("an idle parent reaps its operator helper before exiting", async () => {
  const root = await mkdtemp(join(tmpdir(), "operator-parent-"));
  temporaryRoots.add(root);
  const path = join(root, "file");
  const preload = join(root, "groups.mjs");
  // The same supplementary-group observation fixture is used by the entry tests above.
  await writeFile(preload, "process.getgroups = () => [process.getgid()];\n");
  const script = join(root, "parent.mjs");
  const moduleUrl = new URL("../../src/storage/operator-fs.ts", import.meta.url).href;
  await writeFile(script, `
import childProcess from "node:child_process";
import { syncBuiltinESMExports } from "node:module";
const operator = { uid: process.getuid(), gid: process.getgid() };
const originalFork = childProcess.fork;
childProcess.fork = (entry, args, options) => {
  const worker = originalFork(entry, args, { ...options, execArgv: [...options.execArgv, "--import", ${JSON.stringify(preload)}] });
  process.stdout.write(String(worker.pid) + "\\n");
  return worker;
};
syncBuiltinESMExports();
// Only the parent's branch observation changes; native credentials remain those of the test operator.
process.geteuid = () => 0;
const { operatorChange } = await import(${JSON.stringify(moduleUrl)});
await operatorChange(${JSON.stringify({ op: "write", path, data: "completed", options: { mode: 0o600, fortressBase: root } })}, operator);
`);
  const parent = spawn(process.execPath, ["--import", createRequire(import.meta.url).resolve("tsx"), script], {
    env: { PATH: process.env.PATH }, stdio: ["ignore", "pipe", "pipe"],
  });
  const exited = new Promise<void>(resolve => parent.once("exit", () => { active.delete(parent); resolve(); }));
  active.set(parent, exited);
  let stdout = "";
  let stderr = "";
  parent.stdout.on("data", chunk => { stdout += chunk.toString(); });
  parent.stderr.on("data", chunk => { stderr += chunk.toString(); });
  const EXIT_BUDGET_MS = 5 * 1_000; // Five seconds for imports, one request and helper reaping.
  const timeout = setTimeout(() => parent.kill(), EXIT_BUDGET_MS);
  try {
    const status = await new Promise<unknown>((resolve, reject) => {
      parent.once("error", reject);
      parent.once("close", (code, signal) => resolve({ code, signal }));
    });
    expect(status, stderr).toEqual({ code: 0, signal: null });
    expect(await readFile(path, "utf8")).toBe("completed");
    const helperPid = Number(stdout.trim());
    expect(Number.isSafeInteger(helperPid) && helperPid > 0).toBe(true);
    expect(() => process.kill(helperPid, 0)).toThrow(); // A reaped helper has no remaining process identity.
  } finally {
    clearTimeout(timeout);
    if (parent.exitCode === null && parent.signalCode === null) parent.kill();
    await exited;
    const helperPid = Number(stdout.trim());
    if (Number.isSafeInteger(helperPid) && helperPid > 0) {
      try { process.kill(helperPid); } catch (error) { if ((error as NodeJS.ErrnoException).code !== "ESRCH") throw error; }
      await vi.waitFor(() => { expect(() => process.kill(helperPid, 0)).toThrow(); }, { timeout: EXIT_BUDGET_MS });
    }
  }
});
