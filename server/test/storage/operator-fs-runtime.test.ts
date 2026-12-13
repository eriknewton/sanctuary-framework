import { mkdtemp, mkdir, writeFile, readFile, realpath, stat, rm, chmod, access, copyFile, readdir } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, expect, it, vi } from "vitest";
import { withAccountFilesystemRuntime, accountCanReachFile } from "../../src/storage/operator-fs-runtime.js";
import { performOperatorChange } from "../../src/storage/operator-fs-operations.js";
import { probeOperatorFilesystemRuntime } from "../../src/storage/operator-fs-parent.js";
import { operatorChange, closeOperatorFilesystem } from "../../src/storage/operator-fs.js";

const state = vi.hoisted(() => ({ fork: vi.fn() }));
vi.mock("node:child_process", async original => ({ ...await original<typeof import("node:child_process")>(), fork: state.fork }));
const operator = { uid: process.getuid!(), gid: process.getgid!() };
const roots: string[] = [];
afterEach(async () => {
  await closeOperatorFilesystem(); vi.restoreAllMocks(); state.fork.mockReset();
  for (const root of roots.splice(0)) await rm(root, { recursive: true, force: true });
});
async function fixture() {
  const root = await realpath(await mkdtemp(join(tmpdir(), "rt-"))); roots.push(root);
  const node = join(root, "node"); const worker = join(root, "worker.mjs");
  await writeFile(node, "node fixture", { mode: 0o755 }); await writeFile(worker, "worker fixture", { mode: 0o644 });
  return { root, source: { node, worker, args: [] } };
}

it.each(["success", "failure", "refusal"])("operator runtime copy is removed after %s", async outcome => {
  const { root, source } = await fixture();
  let directory = "";
  const identities: unknown[] = [];
  const run = withAccountFilesystemRuntime(operator, async () => {
    expect(await accountCanReachFile(join(directory, "bin/node"), true)).toBe(true);
    expect(await accountCanReachFile(join(directory, "worker/worker.mjs"), false)).toBe(true);
    expect((await stat(directory)).mode & 0o777).toBe(0o755);
    expect((await stat(join(directory, "bin/node"))).mode & 0o777).toBe(0o555);
    expect((await stat(join(directory, "worker/worker.mjs"))).mode & 0o777).toBe(0o444);
    expect((await stat(directory)).uid).toBe(operator.uid);
    if (outcome !== "success") throw new Error(outcome);
    return "done";
  }, { source, probe: async () => {}, change: async (change, identity) => {
    identities.push(identity); expect(identity).toEqual(operator);
    const value = await performOperatorChange(change);
    if (change.op === "prepareRuntime") directory = (value as { directory: string }).directory;
    return value;
  } });
  if (outcome === "success") await expect(run).resolves.toBe("done");
  else await expect(run).rejects.toThrow(outcome);
  expect(identities).toEqual([operator, operator]);
  await expect(access(directory)).rejects.toMatchObject({ code: "ENOENT" });
  expect(await readFile(join(root, "worker.mjs"), "utf8")).toBe("worker fixture");
});

it("reachable runtime files continue without copying", async () => {
  const { root, source } = await fixture(); await chmod(root, 0o755);
  const change = vi.fn();
  await expect(withAccountFilesystemRuntime(operator, async () => "done", { source, change, probe: async () => {} })).resolves.toBe("done");
  expect(change).not.toHaveBeenCalled();
});

it("a copy refusal precedes account work and names the installation location", async () => {
  const { source } = await fixture(); const action = vi.fn();
  await expect(withAccountFilesystemRuntime(operator, action, { source, change: async () => { throw new Error("copy unavailable"); } })).rejects.toThrow("Install Node and Sanctuary in an account-readable location under /usr/local");
  expect(action).not.toHaveBeenCalled();
});

it("the copied worker starts alone from an empty folder with the operator identity", async () => {
  const { root } = await fixture(); const empty = join(root, "empty"); await mkdir(empty);
  const worker = join(root, "closed-worker.mjs");
  await writeFile(worker, await readFile(fileURLToPath(new URL("../../dist/operator-fs-worker.js", import.meta.url))), { mode: 0o644 });
  const { fork } = await vi.importActual<typeof import("node:child_process")>("node:child_process");
  const preload = join(root, "groups.mjs");
  await writeFile(preload, "process.getgroups=()=>[process.getgid()];");
  const starts: any[] = [];
  let copied = "";
  const account = { uid: operator.uid + 1, gid: operator.gid + 1 }; // A distinct declared account, executed as the test runner.
  state.fork.mockImplementation((file, args, options) => {
    starts.push({ file, args, options });
    // The injected starter observes credentials and models group clearing without sudo.
    const child = fork(file, [String(operator.uid), String(operator.gid)], { ...options, ...operator, cwd: empty, execArgv: [...options.execArgv, "--import", preload] });
    child.on("message", (reply: any) => { if (reply.value?.directory) copied = reply.value.directory; });
    return child;
  });
  vi.spyOn(process, "geteuid").mockReturnValue(0);
  await withAccountFilesystemRuntime(operator, async () => {
    await operatorChange({ op: "mkdir", path: join(root, "created"), base: root, mode: 0o700 }, account);
    expect(starts).toHaveLength(3);
    expect(starts[0].options).toMatchObject({ ...operator, detached: true });
    expect(starts[1]).toMatchObject({ file: join(copied, "worker/worker.mjs"), args: [String(operator.uid), String(operator.gid)], options: { ...operator, execPath: process.execPath, env: { PATH: process.env.PATH, LANG: process.env.LANG } } });
    expect(starts[2]).toMatchObject({ file: join(copied, "worker/worker.mjs"), args: [String(account.uid), String(account.gid)], options: { ...account, cwd: "/", detached: true, execPath: process.execPath, execArgv: [], env: { PATH: process.env.PATH, LANG: process.env.LANG } } });
    expect((await stat(copied)).uid).toBe(operator.uid);
    await expect(access(join(copied, "node_modules"))).rejects.toMatchObject({ code: "ENOENT" });
    await expect(access(join(empty, "node_modules"))).rejects.toMatchObject({ code: "ENOENT" });
  }, { source: { node: process.execPath, worker, args: [] } });
  expect((await stat(join(root, "created"))).isDirectory()).toBe(true);
  await expect(access(copied)).rejects.toMatchObject({ code: "ENOENT" });
});

it("production account work is enclosed by runtime preflight and cleanup", async () => {
  const source = await readFile(new URL("../../src/wrap/auto-provision.ts", import.meta.url), "utf8");
  const start = source.indexOf("return withAccountFilesystemRuntime(operatorIdentity, async () => {");
  const end = source.indexOf("export async function finishProvisionOutcomeWithCustodyNormalize", start);
  const scope = source.slice(start, end);
  expect(start).toBeGreaterThan(0);
  expect(scope).toContain("await verifyRehomeSourceCustody(");
  expect(scope).toContain("await withProvisionLock(");
  expect(scope).toContain("runProvisionFlow(");
});

it("the CommonJS worker starts alone from an empty folder", async () => {
  const { root } = await fixture();
  const worker = join(root, "worker.cjs");
  await writeFile(worker, await readFile(new URL("../../dist/operator-fs-worker.cjs", import.meta.url)));
  const preload = join(root, "groups.mjs");
  await writeFile(preload, "process.getgroups=()=>[process.getgid()];");
  const { fork } = await vi.importActual<typeof import("node:child_process")>("node:child_process");
  const child = fork(worker, [String(operator.uid), String(operator.gid)], {
    cwd: root, ...operator, detached: true, execArgv: ["--import", preload],
    env: { PATH: "/usr/bin:/bin", LANG: "C", VITEST: process.env.VITEST }, stdio: ["ignore", "ignore", "pipe", "ipc"],
  });
  const exited = new Promise<void>(resolve => child.once("exit", () => resolve()));
  try {
    const reply = new Promise<unknown>((resolve, reject) => { child.once("message", resolve); child.once("error", reject); child.once("exit", () => reject(new Error("Worker exited before its reply"))); });
    child.send({ id: 1, change: { op: "mkdir", path: join(root, "created"), base: root, mode: 0o700 } });
    await expect(reply).resolves.toMatchObject({ id: 1, ok: true });
    expect((await stat(join(root, "created"))).isDirectory()).toBe(true);
    await expect(access(join(root, "node_modules"))).rejects.toMatchObject({ code: "ENOENT" });
  } finally { child.disconnect(); await exited; }
});


it.each([[true, false], [false, true], [true, true], [false, false]])("only unreachable runtime files are copied: node=%s worker=%s", async (copyNode, copyWorker) => {
  const { root, source } = await fixture(); await chmod(root, 0o755);
  await chmod(source.node, copyNode ? 0o700 : 0o755);
  await chmod(source.worker, copyWorker ? 0o600 : 0o644);
  let copied: { directory: string; node: string; worker: string } | undefined;
  const probe = vi.fn(async identity => { expect(identity).toEqual(operator); });
  const change = vi.fn(async (request, identity) => {
    expect(identity).toEqual(operator);
    const value = await performOperatorChange(request);
    if (request.op === "prepareRuntime") copied = value as typeof copied;
    return value;
  });
  await withAccountFilesystemRuntime(operator, async () => {
    expect(probe).toHaveBeenCalledTimes(1);
    if (copyNode || copyWorker) {
      expect(copied!.node).toBe(copyNode ? join(copied!.directory, "bin/node") : source.node);
      expect(copied!.worker).toBe(copyWorker ? join(copied!.directory, "worker/worker.mjs") : source.worker);
      expect((await readdir(copied!.directory)).sort()).toEqual([...(copyNode ? ["bin"] : []), ...(copyWorker ? ["worker"] : [])]);
      if (copyNode) expect(await readFile(copied!.node)).toEqual(await readFile(source.node));
      if (copyWorker) expect(await readFile(copied!.worker)).toEqual(await readFile(source.worker));
    } else expect(change).not.toHaveBeenCalled();
  }, { source, probe, change });
  if (copied) await expect(access(copied.directory)).rejects.toMatchObject({ code: "ENOENT" });
});

it.each(["exit", "silent"])("a copied runtime that is %s refuses before account creation and daemon stop", async behavior => {
  const { source } = await fixture();
  await copyFile(process.execPath, source.node); await chmod(source.node, 0o755);
  await writeFile(source.worker, behavior === "exit" ? "process.exit(7);" : "process.on('message', () => {});");
  const { fork } = await vi.importActual<typeof import("node:child_process")>("node:child_process");
  state.fork.mockImplementation(fork);
  let directory = "";
  const createAccount = vi.fn(); const stopDaemons = vi.fn();
  await expect(withAccountFilesystemRuntime(operator, async () => { createAccount(); stopDaemons(); }, {
    source, probe: identity => probeOperatorFilesystemRuntime(identity, 100), // One tenth of a second bounds the silent fixture.
    change: async request => {
      const value = await performOperatorChange(request);
      if (request.op === "prepareRuntime") directory = (value as { directory: string }).directory;
      return value;
    },
  })).rejects.toThrow(/Nothing has changed.*under \/usr\/local/);
  expect(createAccount).not.toHaveBeenCalled(); expect(stopDaemons).not.toHaveBeenCalled();
  expect(state.fork).toHaveBeenCalledTimes(1);
  expect(state.fork.mock.calls[0]).toEqual([join(directory, "worker/worker.mjs"), [String(operator.uid), String(operator.gid)], expect.objectContaining({ ...operator, execPath: join(directory, "bin/node"), execArgv: [], cwd: "/", env: { PATH: process.env.PATH, LANG: process.env.LANG } })]);
  await expect(access(directory)).rejects.toMatchObject({ code: "ENOENT" });
});

it.each(["success", "failure"])("runtime cleanup is a warning after action %s", async outcome => {
  const { source } = await fixture(); let directory = "";
  const warn = vi.fn();
  const run = withAccountFilesystemRuntime(operator, async () => { if (outcome === "failure") throw new Error("action failed"); return "done"; }, {
    source, probe: async () => {}, warn, change: async request => {
      if (request.op === "removeRuntime") throw new Error("cleanup unavailable");
      const value = await performOperatorChange(request); directory = (value as { directory: string }).directory; roots.push(directory); return value;
    },
  });
  if (outcome === "success") await expect(run).resolves.toBe("done");
  else await expect(run).rejects.toThrow("action failed");
  expect(warn).toHaveBeenCalledWith(`Warning: runtime copy remains at ${directory}: cleanup unavailable`);
});


it("a runtime in place is started once before work with the operator environment", async () => {
  const { root, source } = await fixture(); await chmod(root, 0o755);
  source.node = process.execPath;
  await writeFile(source.worker, await readFile(new URL("../../dist/operator-fs-worker.js", import.meta.url)));
  const preload = join(root, "groups.mjs"); await writeFile(preload, "process.getgroups=()=>[process.getgid()];");
  const { fork } = await vi.importActual<typeof import("node:child_process")>("node:child_process");
  state.fork.mockImplementation((file, args, options) => fork(file, args, { ...options, execArgv: ["--import", preload] }));
  const change = vi.fn();
  await withAccountFilesystemRuntime(operator, async () => {
    expect(state.fork).toHaveBeenCalledTimes(1);
    expect(state.fork.mock.calls[0]).toEqual([source.worker, [String(operator.uid), String(operator.gid)], expect.objectContaining({ ...operator, execPath: source.node, execArgv: [], env: { PATH: process.env.PATH, LANG: process.env.LANG } })]);
  }, { source, change });
  expect(change).not.toHaveBeenCalled();
});

it("repair and unprotect enter runtime preflight before their daemon actions", async () => {
  const source = await readFile(new URL("../../src/wrap/auto-provision.ts", import.meta.url), "utf8");
  expect(source).toContain("await withAccountFilesystemRuntime(operatorIdentity, () => runEgressGateRepairUnderProvisionLock(");
  expect(source).toContain("await withAccountFilesystemRuntime(operatorIdentity, () => runEgressGateUnprotect(");
});

it("prepareRuntime sets 0755 on bin and worker subdirectories even under restrictive 0077 umask", async () => {
  const { source } = await fixture();
  const priorUmask = process.umask(0o077);
  let directory = "";
  try {
    const prepared = await performOperatorChange({
      op: "prepareRuntime",
      path: source.node,
      worker: source.worker,
      copyNode: true,
      copyWorker: true,
    }) as { directory: string };
    directory = prepared.directory;
    roots.push(directory);
    expect((await stat(directory)).mode & 0o777).toBe(0o755);
    expect((await stat(join(directory, "bin"))).mode & 0o777).toBe(0o755);
    expect((await stat(join(directory, "worker"))).mode & 0o777).toBe(0o755);
  } finally {
    process.umask(priorUmask);
  }
});
