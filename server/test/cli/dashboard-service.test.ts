import * as locks from "../../src/storage/cross-process-lock.js";
import { withPathLock } from "../../src/storage/cross-process-lock.js";
import { dashboardSecurityShim, spawn, spawnSync, securitySelectionProbe, type ChildProcess } from "../helpers/dashboard-security-shim.js";
import { tmpdir } from "node:os";
/** The service command boots the built production CLI with the plist's argument vector. */
import * as fs from "node:fs";
import { join, resolve } from "node:path";
import { createHash } from "node:crypto";
import { createServer } from "node:net";
import { createServer as createHttpServer } from "node:http";
import { once } from "node:events";
import { Writable } from "node:stream";
import { afterEach, describe, expect, it, vi } from "vitest";
import { establishMaster } from "../../src/core/master-custody.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import { runDashboardServiceCommand, START_WINDOW_MS, type DashboardServiceContext } from "../../src/cli/dashboard-service.js";
import { DASHBOARD_LAUNCHAGENT_LABEL, dashboardLaunchAgentWellFormed } from "../../src/cli/dashboard-launchagent.js";
import { plistProgramArguments } from "../../src/cli/castle-wall-full-agent.js";
import { dashboardServiceStatePath, DASHBOARD_SERVICE_REFUSALS } from "../../src/cli/dashboard-service-state.js";
import { dashboardCredentialPath } from "../../src/cli/dashboard-credential.js";

const TEST_TIMEOUT = START_WINDOW_MS + 30 * 1000; // Allow the product startup window plus thirty seconds for child teardown.
const PASSPHRASE = "dashboard-service-test-only-custody";
class Capture extends Writable {
  text = "";
  override _write(chunk: unknown, _encoding: BufferEncoding, callback: () => void) { this.text += String(chunk); callback(); }
}
const roots: string[] = [];
const children: ChildProcess[] = [];
const shims: ReturnType<typeof dashboardSecurityShim>[] = [];
async function reap(child: ChildProcess) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = once(child, "exit"); child.kill("SIGKILL"); await exited;
}
afterEach(async () => {
  try {
    await Promise.all(children.splice(0).map(reap));
    for (const shim of shims.splice(0)) shim.check();
  } finally {
    vi.restoreAllMocks();
    for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
  }
});

async function freePort() {
  const server = createServer();
  try {
    await new Promise<void>(done => server.listen(0, "127.0.0.1", done));
    return (server.address() as { port: number }).port;
  } finally { await new Promise<void>(done => server.close(() => done())); }
}
function decode(value: string) { return value.replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&quot;", '"').replaceAll("&apos;", "'").replaceAll("&amp;", "&"); }
async function fixture(mintRecoveryKey = false, keyringAbsent = false, homeBytes?: number) {
  // Homes and logs may use arbitrarily long temporary paths; only the injected socket root must be short.
  const root = fs.realpathSync(fs.mkdtempSync(`${tmpdir()}/`)); roots.push(root);
  const shim = dashboardSecurityShim(root);
  shims.push(shim);
  // The test-only override lets confined builders keep sockets inside their job folder; production never reads it.
  const socketRoot = fs.realpathSync(fs.mkdtempSync(join(process.env.SANCTUARY_TEST_SOCKET_PARENT ?? "/tmp", "ds-"))); roots.push(socketRoot);
  const home = homeBytes === undefined ? root : join(socketRoot, "h".repeat(homeBytes - Buffer.byteLength(socketRoot) - 1));
  const fortress = join(home, "fortress");
  fs.mkdirSync(join(home, "Library", "LaunchAgents", ".d"), { recursive: true, mode: 0o700 });
  fs.mkdirSync(fortress, { recursive: true, mode: 0o700 });
  // Must match runDashboardServiceCommand in src/cli/dashboard-service.ts: prepare inert lock artifacts before byte-preservation snapshots.
  await withPathLock(join(home, "Library", "LaunchAgents", ".d"), "lifecycle", async () => {}, { kernelBacked: true, scaffold: false, timeoutMs: 0, runtimeRoot: socketRoot });
  const custody = await establishMaster({ storage: new FilesystemStorage(join(fortress, "state")), passphrase: PASSPHRASE, firstRun: { installMode: "headless", mintRecoveryKey }, storagePathHint: fortress });
  custody.masterKey.fill(0); await custody.masterWriteBarrier?.release();
  const port = await freePort();
  const plistPath = join(home, "Library", "LaunchAgents", `${DASHBOARD_LAUNCHAGENT_LABEL}.plist`);
  const out = new Capture(), err = new Capture();
  let cli = resolve("dist/cli.js");
  if (keyringAbsent) {
    cli = join(root, "absent-keyring-cli.mjs");
    // The production source entry shares its credential chokepoint with this injected, read-only absent store.
    fs.writeFileSync(cli, `import { register } from ${JSON.stringify(resolve("node_modules/tsx/dist/esm/api/index.mjs"))};
register();
const { installInMemoryKeychainStore } = await import(${JSON.stringify(resolve("test/setup/keychain-memory-store.ts"))});
installInMemoryKeychainStore();
await import(${JSON.stringify(resolve("src/cli.ts"))});
`);
  }
  let loaded = false, child: ChildProcess | undefined, fail = "";
  let childEnv: NodeJS.ProcessEnv = {};
  let pending: Promise<void> | undefined;
  const boot = () => {
    const plist = fs.readFileSync(plistPath, "utf8");
    const args = plistProgramArguments(plist);
    const environmentXml = /<key>EnvironmentVariables<\/key>\s*<dict>([\s\S]*?)<\/dict>/.exec(plist)![1]!;
    const env = Object.fromEntries([...environmentXml.matchAll(/<key>(.*?)<\/key>\s*<string>(.*?)<\/string>/g)].map(match => [decode(match[1]!), decode(match[2]!)]));
    // Plist environment pins the installing account home before test-only isolation is applied.
    expect(env.HOME).toBe(home);
    const stdout = fs.openSync(join(fortress, "logs", "dashboard.log"), "a");
    const stderr = fs.openSync(join(fortress, "logs", "dashboard.err.log"), "a");
    try { child = spawn(args[0]!, args.slice(1), { env: shim.env({ ...env, ...childEnv }), stdio: ["ignore", stdout, stderr] }); children.push(child); }
    finally { fs.closeSync(stdout); fs.closeSync(stderr); }
  };
  const ctx: DashboardServiceContext = {
    home, lockRuntimeRoot: socketRoot, env: { HOME: home }, platform: "darwin", euid: process.geteuid!(), isTTY: true, out, err,
    stableRuntime: () => ({ ok: true, node: process.execPath, cli, nodeVersion: process.versions.node }),
    sleep: async () => { await pending; await new Promise(done => setTimeout(done, 100)); }, // Poll real startup within the bounded test budget.
    execFileFn: (_command, args) => {
      if (args[0] === "print") return loaded ? { code: 0, stderr: "", stdout: `gui/${process.geteuid!()}/${DASHBOARD_LAUNCHAGENT_LABEL} = {\n${child?.pid && child.exitCode === null && child.signalCode === null ? `pid = ${child.pid}\n` : ""}arguments = {\n${plistProgramArguments(fs.readFileSync(plistPath, "utf8")).map(value => JSON.stringify(value)).join("\n")}\n}\nlast exit code = 0\n}\n` } : { code: 113, stdout: "", stderr: "absent" };
      if (args[0] === fail) return { code: 1, stdout: "", stderr: "injected failure" };
      if (args[0] === "bootstrap") { loaded = true; boot(); }
      if (args[0] === "bootout") { loaded = false; if (child) { child.kill("SIGKILL"); } }
      if (args[0] === "kickstart") { if (child) child.kill("SIGKILL"); boot(); }
      return { code: 0, stdout: "", stderr: "" };
    },
  };
  const args = ["--fortress", fortress, "--port", String(port)];
  const invoke = (verb: Parameters<typeof runDashboardServiceCommand>[0], extra: string[] = []) => runDashboardServiceCommand(verb, [...args, ...extra], ctx);
  const token = () => /Operator token: ([a-f0-9]{64})/.exec(out.text)![1]!;
  const logs = () => ["dashboard.log", "dashboard.err.log"].map(name => fs.readFileSync(join(fortress, "logs", name), "utf8")).join("\n");
  const request = (path: string, bearer: string, method = "POST") => fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { Authorization: `Bearer ${bearer}`, "Content-Type": "application/json" }, ...(method === "GET" ? {} : { body: "{}" }), signal: AbortSignal.timeout(2000) });
  return { setChildEnv: (env: NodeJS.ProcessEnv) => { childEnv = env; }, recoveryKey: custody.mintedRecoveryKey, shim, root, home, fortress, port, out, err, ctx, invoke, token, logs, request, plistPath, setFailure: (value: string) => { fail = value; }, child: () => child!, startChild: boot, restart: async () => { await reap(child!); boot(); for (const deadline = performance.now() + START_WINDOW_MS; performance.now() < deadline;) { try { if ((await request("/api/health", "", "GET")).status === 200) return; } catch { /* wait for real boot */ } await ctx.sleep!(100); } throw new Error(logs()); } };
}

// The entry module owns argv parsing; this wrapper supplies only the installer's existing OS seams.
async function installThroughCli(f: Awaited<ReturnType<typeof fixture>>, verb = "install-service", selection?: { topLevel?: string; local?: string; env?: string }): Promise<number> {
  const argv = process.argv, exitCode = process.exitCode;
  vi.doMock("../../src/cli/dashboard-service.js", async () => {
    const original = await vi.importActual<typeof import("../../src/cli/dashboard-service.js")>("../../src/cli/dashboard-service.js");
    return { ...original, runDashboardServiceCommand: (verb: Parameters<typeof runDashboardServiceCommand>[0], args: string[], context: DashboardServiceContext = {}) => original.runDashboardServiceCommand(verb, args, { ...f.ctx, ...context, env: { ...f.ctx.env, SANCTUARY_STORAGE_PATH: process.env.SANCTUARY_STORAGE_PATH } }) };
  });
  vi.stubEnv("HOME", f.home); vi.stubEnv("SANCTUARY_STORAGE_PATH", selection ? selection.env : f.fortress);
  vi.stubEnv("SANCTUARY_FORTRESS_PATH", undefined);
  const globalArgs = selection?.topLevel !== undefined ? ["--fortress", selection.topLevel] : [];
  const local = selection ? selection.local : f.fortress;
  process.argv = [process.execPath, "sanctuary", ...globalArgs, "dashboard", verb, ...(local !== undefined ? ["--fortress", local] : []), "--port", String(f.port)];
  try {
    vi.resetModules();
    await (await import("../../src/cli.js")).cliEntryInvocation;
    return Number(process.exitCode ?? 0);
  } finally {
    process.argv = argv; process.exitCode = exitCode;
    vi.doUnmock("../../src/cli/dashboard-service.js"); vi.unstubAllEnvs(); vi.resetModules();
  }
}

function snapshot(root: string): Record<string, string> {
  const result: Record<string, string> = {};
  // Read before inspecting, so the recorded mode and bytes never rest on an earlier check of the name.
  function bytesOf(path: string): string | undefined {
    try { return fs.readFileSync(path).toString("hex"); } catch { return undefined; }
  }
  function walk(dir: string) {
    for (const name of fs.readdirSync(dir)) {
      const path = join(dir, name), bytes = bytesOf(path), st = fs.lstatSync(path);
      if (st.isFile() && bytes === undefined) throw new Error(`Snapshot could not read ${path}`);
      result[path.slice(root.length)] = `${st.mode}:${st.isFile() ? bytes : "directory"}`;
      if (st.isDirectory()) walk(path);
    }
  }
  walk(root); return result;
}

describe("dashboard installed production boot", () => {
  it("installs an accepted plist, retains one token across restart, reports status and reinstalls without writes", async () => {
    const f = await fixture();
    expect(await installThroughCli(f), f.err.text + (() => { try { return f.logs(); } catch { return ""; } })()).toBe(0);
    const token = f.token();
    const hash = fs.readFileSync(dashboardCredentialPath(f.fortress), "utf8");
    expect(hash).toBe(createHash("sha256").update(token).digest("hex"));
    expect(dashboardLaunchAgentWellFormed(fs.readFileSync(f.plistPath, "utf8"))).toBe(true);
    expect((await f.request("/auth/session", token)).status).toBe(200);
    expect((await f.request("/auth/session", hash)).status).toBe(401);
    await f.restart();
    expect((await f.request("/auth/session", token)).status).toBe(200);
    for (const secret of [token, token.slice(0, 4), token.slice(-4)]) expect(f.logs()).not.toContain(secret);
    const before = snapshot(f.home);
    expect(await f.invoke("install-service"), f.err.text).toBe(0);
    expect(snapshot(f.home)).toEqual(before);
    const configPath = join(f.fortress, "sanctuary.json");
    fs.writeFileSync(configPath, JSON.stringify({ dashboard: { enabled: true, port: f.port } }));
    expect(await f.invoke("install-service")).toBe(1);
    expect(f.err.text).toContain("different service --port");
    fs.unlinkSync(configPath);
    expect(await f.invoke("service-status")).toBe(0);
    expect(f.out.text).toContain("installed; running but LOCKED; run sanctuary dashboard unlock");
    expect(await f.invoke("uninstall-service")).toBe(0);
    expect(await f.invoke("uninstall-service")).toBe(0);
    expect(fs.existsSync(dashboardCredentialPath(f.fortress))).toBe(false);
    expect(fs.existsSync(join(f.fortress, "state"))).toBe(true);
    expect(fs.existsSync(join(f.fortress, "logs"))).toBe(true);
  }, TEST_TIMEOUT);

  it("rotates a loaded service and verifies new acceptance and old rejection over HTTP", async () => {
    const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
    const old = f.token(); f.out.text = "";
    const exec = f.ctx.execFileFn!;
    const sleep = f.ctx.sleep!;
    let restartRequested = false;
    f.ctx.execFileFn = (command, args) => {
      if (args[0] === "kickstart") { restartRequested = true; return { code: 0, stdout: "", stderr: "" }; }
      return exec(command, args);
    };
    f.ctx.sleep = async ms => {
      if (restartRequested) { restartRequested = false; exec("launchctl", ["kickstart", "-k", "fixture"]); }
      await sleep(ms);
    };
    expect(await f.invoke("rotate-token"), f.err.text).toBe(0);
    expect((await f.request("/auth/session", f.token())).status).toBe(200);
    expect((await f.request("/auth/session", old)).status).toBe(401);
    expect(f.logs()).not.toContain(f.token());
  }, TEST_TIMEOUT);

  it.each(["current", "older"])("recovers the saved token after a failed restart with a %s record", async record => {
    const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
    const old = f.token(); f.out.text = ""; f.setFailure("kickstart");
    expect(await f.invoke("rotate-token")).toBe(1);
    expect((await f.request("/auth/session", old)).status).toBe(200);
    const next = f.token();
    if (record === "older") {
      const path = dashboardServiceStatePath(f.fortress);
      const state = JSON.parse(fs.readFileSync(path, "utf8")); delete state.savedCredentialFingerprint;
      fs.writeFileSync(path, JSON.stringify(state));
    }
    expect(await f.invoke("service-status")).toBe(1);
    expect(f.out.text).toContain("the saved token is not in force yet");
    f.setFailure("");
    expect(await f.invoke("install-service"), f.err.text).toBe(0);
    expect((await f.request("/auth/session", next)).status).toBe(200);
    expect((await f.request("/auth/session", old)).status).toBe(401);
  }, TEST_TIMEOUT);

  it.each(["missing", "malformed", "wrong-length", "symlink", "group-readable", "unreadable"])("refuses a %s persisted credential through the production CLI", async reason => {
    const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
    await reap(f.child());
    const path = dashboardCredentialPath(f.fortress);
    if (reason === "missing") fs.unlinkSync(path);
    if (reason === "malformed") fs.writeFileSync(path, "z".repeat(64));
    if (reason === "wrong-length") fs.writeFileSync(path, "a");
    if (reason === "group-readable") fs.chmodSync(path, 0o640);
    if (reason === "unreadable") fs.chmodSync(path, 0o000);
    if (reason === "symlink") { const target = join(f.root, "digest"); fs.renameSync(path, target); fs.symlinkSync(target, path); }
    const child = spawn(process.execPath, plistProgramArguments(fs.readFileSync(f.plistPath, "utf8")).slice(1), { env: f.shim.env({ VITEST: process.env.VITEST, HOME: f.home, SANCTUARY_STORAGE_PATH: f.fortress, NODE_ENV: "test" }), stdio: ["ignore", "pipe", "pipe"] }); children.push(child);
    let output = ""; child.stdout!.on("data", chunk => { output += String(chunk); }); child.stderr!.on("data", chunk => { output += String(chunk); });
    const [code] = await once(child, "exit");
    expect(code).toBe(0); expect(output).toMatch(/credential/i); expect(output).not.toContain("Operator token:");
  }, TEST_TIMEOUT);

  it.each(["root", "non-macOS", "remote", "non-terminal", "unknown-flag", "foreign-port"])("refuses %s before writing", async reason => {
    const f = await fixture(); const before = snapshot(f.home);
    const server = createServer();
    try {
      if (reason === "root") f.ctx.euid = 0;
      if (reason === "non-macOS") f.ctx.platform = "linux";
      if (reason === "non-terminal") f.ctx.isTTY = false;
      if (reason === "foreign-port") await new Promise<void>(done => server.listen(f.port, "127.0.0.1", done));
      expect(await f.invoke("install-service", reason === "remote" ? ["--host", "0.0.0.0"] : reason === "unknown-flag" ? ["--unknown"] : [])).not.toBe(0);
      expect(snapshot(f.home)).toEqual(before);
    } finally { if (server.listening) await new Promise<void>(done => server.close(() => done())); }
  }, TEST_TIMEOUT);

  it("rolls back the files it created when bootstrap fails", async () => {
    const f = await fixture(); const before = snapshot(f.home); f.setFailure("bootstrap");
    expect(await f.invoke("install-service")).toBe(1);
    expect(snapshot(f.home)).toEqual(before);
    expect(f.err.text).toContain("Rolled back");
  }, TEST_TIMEOUT);
});

it.each(["mkdirSync", "openSync", "writeSync", "fchmodSync", "fsyncSync", "renameSync"] as const)("install rolls back an injected %s failure", async operation => {
  const f = await fixture(); const before = snapshot(f.home);
  const io = { ...fs }; let fired = false;
  const original = io[operation] as (...args: unknown[]) => unknown;
  // Fail one mutating operation, then allow cleanup to complete through the same filesystem seam.
  Object.assign(io, { [operation]: (...args: unknown[]) => {
    const isWrite = operation !== "openSync" || args[1] === "wx" || (typeof args[1] === "number" && (args[1] & fs.constants.O_WRONLY) !== 0);
    if (!fired && isWrite) { fired = true; throw new Error("injected filesystem failure"); }
    return original(...args);
  } });
  f.ctx.fs = io;
  expect(await f.invoke("install-service")).toBe(1); expect(fired).toBe(true);
  expect(snapshot(f.home)).toEqual(before);
}, TEST_TIMEOUT);

it.each(["writeSync", "renameSync", "fsync-after-rename"])("rotation interrupted at %s leaves a known token working after reboot", async operation => {
  const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const old = f.token(); f.out.text = "";
  const io = { ...fs }; let fired = false, renamed = false;
  io.writeSync = ((...args: Parameters<typeof fs.writeSync>) => { if (!fired && operation === "writeSync") { fired = true; throw new Error("injected write failure"); } return fs.writeSync(...args); }) as typeof fs.writeSync;
  io.renameSync = (...args) => { if (!fired && operation === "renameSync") { fired = true; throw new Error("injected rename failure"); } fs.renameSync(...args); renamed = true; };
  io.fsyncSync = fd => { if (!fired && renamed && operation === "fsync-after-rename") { fired = true; throw new Error("injected directory sync failure"); } fs.fsyncSync(fd); };
  f.ctx.fs = io;
  expect(await f.invoke("rotate-token")).toBe(1); expect(fired).toBe(true);
  expect(f.err.text).toContain("The printed token may now be the valid one");
  expect(f.err.text).toContain("rotate-token can be run again");
  const next = f.token(); const saved = fs.readFileSync(dashboardCredentialPath(f.fortress), "utf8");
  const known = saved === createHash("sha256").update(old).digest("hex") ? old : next;
  expect(saved).toBe(createHash("sha256").update(known).digest("hex"));
  await f.restart(); expect((await f.request("/auth/session", known)).status).toBe(200);
}, TEST_TIMEOUT);

it("refuses effective root before any credential output even when root owns every fixture file", async () => {
  const f = await fixture(); f.ctx.euid = 0;
  const io = { ...fs };
  io.lstatSync = ((...args: Parameters<typeof fs.lstatSync>) => new Proxy(fs.lstatSync(...args)!, { get: (target, key) => key === "uid" ? 0 : Reflect.get(target, key) })) as typeof fs.lstatSync;
  io.fstatSync = ((...args: Parameters<typeof fs.fstatSync>) => new Proxy(fs.fstatSync(...args), { get: (target, key) => key === "uid" ? 0 : Reflect.get(target, key) })) as typeof fs.fstatSync;
  f.ctx.fs = io;
  expect(await f.invoke("install-service")).not.toBe(0); expect(f.out.text).not.toContain("Operator token:");
  expect(fs.existsSync(dashboardCredentialPath(f.fortress))).toBe(false);
}, TEST_TIMEOUT);

it("a token output failure leaves the old live and persisted credential untouched", async () => {
  const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const old = f.token(), before = fs.readFileSync(dashboardCredentialPath(f.fortress), "utf8");

  const broken = new Writable({ write(_chunk, _encoding, callback) { callback(new Error("closed terminal")); } });
  broken.on("error", () => {}); f.ctx.out = broken;
  expect(await f.invoke("rotate-token")).toBe(1);
  expect(fs.readFileSync(dashboardCredentialPath(f.fortress), "utf8")).toBe(before);
  expect((await f.request("/auth/session", old)).status).toBe(200);
}, TEST_TIMEOUT);

it("a rollback that cannot unload has its own exit code and preserves recovery artifacts", async () => {
  const f = await fixture();
  f.ctx.stableRuntime = () => ({ ok: true, node: process.execPath, cli: join(f.root, "missing-cli.js"), nodeVersion: process.versions.node });
  f.setFailure("bootout");
  expect(await f.invoke("install-service")).toBe(3);
  expect(f.err.text).toContain("Rollback incomplete");
  expect(fs.existsSync(f.plistPath)).toBe(true);
  expect(fs.existsSync(dashboardCredentialPath(f.fortress))).toBe(true);
}, TEST_TIMEOUT);

it("a lost port race exits zero and is visible as not running without unconditional KeepAlive", async () => {
  const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
  await reap(f.child()); const other = createServer();
  try {
    await new Promise<void>(done => other.listen(f.port, "127.0.0.1", done));
    f.startChild(); const [code] = await once(f.child(), "exit"); expect(code).toBe(0);
    expect(fs.readFileSync(f.plistPath, "utf8")).toContain("<key>SuccessfulExit</key><false/>");
    expect(await f.invoke("service-status")).toBe(1); expect(f.out.text).toContain("not running");
  } finally { await new Promise<void>(done => other.close(() => done())); }
}, TEST_TIMEOUT);

it("all public CLI verbs route their own help and enforce platform admission", async () => {
  const f = await fixture(); const before = snapshot(f.home);
  for (const verb of ["install-service", "service-status", "uninstall-service", "rotate-token", "unlock"]) {
    const result = spawnSync(process.execPath, [resolve("dist/cli.js"), "dashboard", verb, "--help"], { env: f.shim.env({ VITEST: process.env.VITEST, HOME: f.home, NODE_ENV: "test" }), encoding: "utf8", timeout: 10_000 });
    const admitted = process.platform === "darwin" && process.geteuid!() !== 0;
    expect(result.status, result.stderr).toBe(admitted ? 0 : 1);
    expect(admitted ? result.stdout : result.stderr).toContain(admitted ? verb : "non-root macOS");
  }
  const dashboardHelp = spawnSync(process.execPath, [resolve("dist/cli.js"), "dashboard", "--help"], { env: f.shim.env({ HOME: f.home }), encoding: "utf8", timeout: 10_000 }); // Help must finish inside the service's initial startup budget.
  expect(dashboardHelp.status, dashboardHelp.stderr).toBe(0);
  expect(dashboardHelp.stdout).toContain("sanctuary dashboard install-service --fortress /absolute/fortress --port 3502");
  expect(snapshot(f.home)).toEqual(before);
}, TEST_TIMEOUT);

it("bounds launchd log growth on the production service boot", async () => {
  const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
  await reap(f.child());
  const { DASHBOARD_LOG_CAP_BYTES } = await import("../../src/cli/dashboard-service-state.js");
  const log = join(f.fortress, "logs", "dashboard.err.log");
  fs.writeFileSync(log, Buffer.alloc(DASHBOARD_LOG_CAP_BYTES, "x"));
  await f.restart();
  const text = fs.readFileSync(log);
  expect(text.length).toBeLessThanOrEqual(DASHBOARD_LOG_CAP_BYTES);
  expect(text.toString("utf8")).toContain("Sanctuary");
}, TEST_TIMEOUT);

it.each(["linked", "oversized"] as const)("a %s configuration file refuses installation before anything is written", async kind => {
  const f = await fixture(), configPath = join(f.fortress, "sanctuary.json");
  const valid = JSON.stringify({ dashboard: { host: "127.0.0.1" } });
  if (kind === "linked") {
    const target = join(f.root, "elsewhere.json");
    fs.writeFileSync(target, valid); fs.rmSync(configPath, { force: true }); fs.symlinkSync(target, configPath);
  } else {
    // 16 KiB is MAX_HTTP_BYTES in src/cli/dashboard-service.ts; trailing spaces keep the JSON valid, so only the size can refuse it.
    fs.writeFileSync(configPath, valid.padEnd(16 * 1024 + 1));
  }
  expect(await f.invoke("install-service")).toBe(1);
  expect(f.err.text).toContain("Dashboard configuration is invalid");
  expect(fs.existsSync(f.plistPath)).toBe(false);
  expect(fs.existsSync(dashboardCredentialPath(f.fortress))).toBe(false);
}, TEST_TIMEOUT);

it("status refuses unreadable configuration while uninstall retains it without reading", async () => {
  const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const configPath = join(f.fortress, "sanctuary.json");
  fs.writeFileSync(configPath, "malformed token-bearing configuration");
  let opens = 0;
  f.ctx.fs = { ...fs, openSync: ((path: fs.PathLike, ...args: unknown[]) => {
    if (path === configPath) { opens++; throw new Error("Configuration must not be read"); }
    return Reflect.apply(fs.openSync, fs, [path, ...args]);
  }) as typeof fs.openSync };
  expect(await f.invoke("service-status"), f.err.text).toBe(1);
  expect(f.err.text).toContain("sanctuary.json");
  expect(opens).toBe(1);
  expect(await f.invoke("uninstall-service"), f.err.text).toBe(0);
  expect(opens).toBe(1);
  expect(fs.readFileSync(configPath, "utf8")).toBe("malformed token-bearing configuration");
}, TEST_TIMEOUT);

it.each(["logs", "plist", "health"])("late install failure at %s restores artifacts and retains populated logs", async stage => {
  const f = await fixture(); const before = snapshot(f.home);
  const io = { ...fs };
  io.mkdirSync = ((...args: Parameters<typeof fs.mkdirSync>) => {
    if (stage === "logs" && args[0] === join(f.fortress, "logs")) throw new Error("injected log directory failure");
    return fs.mkdirSync(...args);
  }) as typeof fs.mkdirSync;
  io.renameSync = (from, to) => {
    if (stage === "plist" && to === f.plistPath) throw new Error("injected plist publication failure");
    fs.renameSync(from, to);
  };
  f.ctx.fs = io;
  const exec = f.ctx.execFileFn!;
  const retainedLogs: Record<string, string> = {};
  f.ctx.execFileFn = (command, args) => {
    if (stage === "health" && args[0] === "bootout") {
      const beforeUnload = snapshot(f.home);
      for (const name of ["dashboard.log", "dashboard.err.log"]) {
        const path = join(f.fortress, "logs", name);
        if (fs.statSync(path).size > 0) {
          retainedLogs["/fortress/logs"] = beforeUnload["/fortress/logs"]!;
          retainedLogs[`/fortress/logs/${name}`] = beforeUnload[`/fortress/logs/${name}`]!;
        }
      }
    }
    const result = exec(command, args);
    // A live listener with a different launchctl PID must never establish this service's health.
    return stage === "health" && args[0] === "print"
      ? { ...result, stdout: result.stdout.replace(/pid = \d+/, `pid = ${(f.child()?.pid ?? 0) + 1}`) }
      : result;
  };
  expect(await f.invoke("install-service"), f.err.text).toBe(1);
  if (f.child()) await reap(f.child());
  if (stage === "health") expect(Object.keys(retainedLogs).length).toBeGreaterThan(1); // A nonempty log and its parent must survive.
  expect(snapshot(f.home)).toEqual({ ...before, ...retainedLogs });
}, TEST_TIMEOUT);

it("rotates while unloaded, then reinstalls using the same new credential without printing another", async () => {
  const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const old = f.token(); f.ctx.execFileFn!("launchctl", ["bootout", `gui/${process.geteuid!()}/${DASHBOARD_LAUNCHAGENT_LABEL}`]);
  await reap(f.child()); f.out.text = "";
  expect(await f.invoke("rotate-token"), f.err.text).toBe(0);
  const next = f.token(); f.out.text = "";
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  expect(f.out.text).not.toContain("Operator token:");
  expect((await f.request("/auth/session", next)).status).toBe(200);
  expect((await f.request("/auth/session", old)).status).toBe(401);
}, TEST_TIMEOUT);

it("unlock proves the listener before hidden prompts and proves unlocked after the POST", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  f.ctx.readOperatorToken = vi.fn(async () => f.token());
  f.ctx.readUnlockCredential = vi.fn(async () => "wrong answer");
  expect(await f.invoke("unlock")).toBe(1);
  expect(f.err.text).toContain("Unlock failed");
  expect(f.out.text).not.toContain("Dashboard unlocked.");
  f.ctx.readUnlockCredential = vi.fn(async () => PASSPHRASE);
  expect(await f.invoke("unlock"), f.err.text + f.logs()).toBe(0);
  expect(f.out.text).toContain("Dashboard unlocked.");
  const { readDashboardServiceState } = await import("../../src/cli/dashboard-service-state.js");
  expect(readDashboardServiceState(f.fortress, process.geteuid!())?.locked).toBe(false);
  f.ctx.readOperatorToken = vi.fn(async () => { throw new Error("already unlocked must not prompt"); });
  expect(await f.invoke("unlock")).toBe(0);
  expect(f.out.text).toContain("already unlocked");
  expect(f.ctx.readOperatorToken).not.toHaveBeenCalled();
}, TEST_TIMEOUT);

it("never prompts or sends custody to a listener that fails the health proof", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const { dashboardServiceStatePath } = await import("../../src/cli/dashboard-service-state.js");
  fs.unlinkSync(dashboardServiceStatePath(f.fortress));
  f.ctx.readOperatorToken = vi.fn(async () => f.token());
  f.ctx.readUnlockCredential = vi.fn(async () => PASSPHRASE);
  expect(await f.invoke("unlock")).toBe(1);
  expect(f.ctx.readOperatorToken).not.toHaveBeenCalled();
  expect(f.ctx.readUnlockCredential).not.toHaveBeenCalled();
  expect(f.err.text).toContain("no unlock credential was sent");
}, TEST_TIMEOUT);

it("configured tokens install and rotate without minting and prove their source", async () => {
  const f = await fixture();
  const raw = "configured-service-test-token";
  fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: { auth_token: raw } }));
  f.ctx.isTTY = false;
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  expect(fs.existsSync(dashboardCredentialPath(f.fortress))).toBe(false);
  expect(f.out.text).toContain("configured token in sanctuary.json applies");
  expect(f.out.text).not.toContain("Operator token:");
  expect((await f.request("/auth/session", raw)).status).toBe(200);
  expect(await f.invoke("service-status")).toBe(0);
  expect(f.out.text).toContain("Credential: configured in sanctuary.json");
  expect(await f.invoke("rotate-token"), f.err.text).toBe(0);
  expect(f.out.text).toContain("the service now uses the token in sanctuary.json");
  expect(f.out.text + f.err.text + f.logs()).not.toContain(raw);
}, TEST_TIMEOUT);

it.each(["environment", "auto", "mcp-config", "mcp-policy"])("install refuses %s configuration before service writes", async kind => {
  const f = await fixture();
  if (kind === "environment") f.ctx.env = { ...f.ctx.env, SANCTUARY_DASHBOARD_AUTH_TOKEN: "environment-only" };
  if (kind === "auto") fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: { auth_token: "auto" } }));
  if (kind.startsWith("mcp-")) fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: { port: f.port, enabled: kind === "mcp-config" } }));
  if (kind === "mcp-policy") fs.writeFileSync(join(f.fortress, "principal-policy.yaml"), "tier1_always_approve: []\napproval_channel:\n  type: dashboard\n");
  const before = snapshot(f.home);
  expect(await f.invoke("install-service")).toBe(1);
  expect(snapshot(f.home)).toEqual(before);
  expect(f.err.text).toContain(kind.startsWith("mcp-") ? "different service --port" : kind === "auto" ? "auto" : "environment");
}, TEST_TIMEOUT);

it("rotation recovers a loaded stopped job without asking for the lost token", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const old = f.token();
  await reap(f.child());
  f.out.text = "";
  expect(await f.invoke("rotate-token"), f.err.text).toBe(0);
  expect((await f.request("/auth/session", f.token())).status).toBe(200);
  expect((await f.request("/auth/session", old)).status).toBe(401);
}, TEST_TIMEOUT);

it("uninstall waits for SIGTERM and the open page stream to finish even when bootout reports in progress", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  f.ctx.readOperatorToken = async () => f.token();
  f.ctx.readUnlockCredential = async () => PASSPHRASE;
  expect(await f.invoke("unlock"), f.err.text).toBe(0);
  const abort = new AbortController();
  const stream = await fetch(`http://127.0.0.1:${f.port}/api/posture/stream`, { headers: { Authorization: `Bearer ${f.token()}` }, signal: abort.signal });
  const reader = stream.body!.getReader();
  const exec = f.ctx.execFileFn!;
  f.ctx.sleep = ms => new Promise(done => setTimeout(done, ms));
  f.ctx.execFileFn = (command, args) => {
    if (args[0] === "bootout") {
      f.child().kill("SIGTERM");
      return { code: 1, stdout: "", stderr: "in progress" };
    }
    if (args[0] === "print" && (f.child().exitCode !== null || f.child().signalCode !== null)) return { code: 113, stdout: "", stderr: "absent" };
    return exec(command, args);
  };
  try {
    expect(stream.status).toBe(200);
    expect(await f.invoke("uninstall-service"), f.err.text).toBe(0);
    expect(f.child().exitCode !== null || f.child().signalCode !== null).toBe(true);
    expect(fs.existsSync(f.plistPath)).toBe(false);
    expect(fs.existsSync(dashboardCredentialPath(f.fortress))).toBe(false);
  } finally { abort.abort(); await reader.cancel().catch(() => undefined); }
}, TEST_TIMEOUT);

it.each(["sudo-absent", "sudo-installed", "no-domain", "other-fortress", "never-installed", "removed"])("the real general-uninstall dashboard operation classifies %s from evidence", async kind => {
  const f = await fixture();
  const { removeDashboardForUninstall } = await import("../../src/cli/dashboard-service.js");
  if (["sudo-installed", "other-fortress", "removed"].includes(kind)) expect(await f.invoke("install-service"), f.err.text).toBe(0);
  if (kind.startsWith("sudo-")) {
    f.ctx.euid = 0;
    f.ctx.env = { HOME: join(f.root, "untrusted-home"), SUDO_UID: String(process.geteuid!()) };
    f.ctx.home = join(f.root, "untrusted-home");
    f.ctx.lookupAccount = vi.fn(uid => uid === process.geteuid!() ? { home: f.home, name: "fixture-operator" } : undefined);
  }
  if (kind === "no-domain") f.ctx.execFileFn = () => ({ code: 112, stdout: "", stderr: "Could not find domain" });
  const target = kind === "other-fortress" ? join(f.home, "another-fortress") : f.fortress;
  const before = snapshot(f.home);
  const { runUninstallCommand } = await import("../../src/cli/uninstall.js");
  let outcome: Awaited<ReturnType<typeof removeDashboardForUninstall>> | undefined;
  const report = new Capture();
  const code = await runUninstallCommand({ argv: ["--fortress", target], platform: "darwin", getuid: () => f.ctx.euid!, out: report, err: new Capture(), ops: {
    uninstallDashboardService: async () => { outcome = await removeDashboardForUninstall(target, f.ctx); return outcome; },
    disarm: async () => "corroborated_off", uninstallHarnessDaemon: async () => {},
    scrubProvisionedEgressRules: async () => ({ removedRuleIds: [], reloadOk: true }),
    bootServiceStatus: async () => "absent", uninstallBootService: async () => {},
    globalPinStatus: async () => "absent", systemExtensionStatus: async () => "absent",
    deactivateSystemExtension: async () => ({ kind: "request-completed" }),
  } });
  expect(code).toBe(kind === "sudo-installed" ? 1 : 0);
  expect(outcome).toBeDefined();
  if (outcome!.state === "absent") expect(report.text).toContain("skipped: dashboard-service - not installed");
  const expected = kind === "sudo-installed" ? "cannot-remove" : kind === "other-fortress" ? "other-fortress" : kind === "removed" ? "removed" : "absent";
  expect(outcome!.state).toBe(expected);
  if (outcome?.state === "cannot-remove") expect(outcome.nextStep).toContain("as fixture-operator");
  if (outcome?.state === "other-fortress") expect(outcome.fortress).toBe(f.fortress);
  if (kind !== "removed") expect(snapshot(f.home)).toEqual(before);
}, TEST_TIMEOUT);

it.each([
  ["credential-damaged", "damage"], ["credential-missing", "missing"], ["token-auto", "auto"], ["token-unusable", "spaces"],
  ["policy-invalid", "policy"], ["config-invalid", "config"], ["fortress-uninitialized", "custody"],
  ["unlock-credential-wrong", "wrong"], ["port-taken", "port"],
])("permanent refusal %s exits zero and leaves an owner-only fixed reason through the real child", async (reason, damage) => {
  const f = await fixture(false, damage === "wrong");
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  await reap(f.child());
  if (damage === "damage") fs.writeFileSync(dashboardCredentialPath(f.fortress), "bad");
  if (damage === "missing") fs.unlinkSync(dashboardCredentialPath(f.fortress));
  if (damage === "auto") fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: { auth_token: "auto" } }));
  if (damage === "spaces") fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: { auth_token: "a token with spaces" } }));
  if (damage === "policy") fs.writeFileSync(join(f.fortress, "principal-policy.yaml"), "approval_channel:\n  type: invalid\n");
  if (damage === "config") fs.writeFileSync(join(f.fortress, "sanctuary.json"), "not JSON");
  if (damage === "wrong") {
    const { persistUserProvidedPassphrase } = await import("../../src/wrap/passphrase.js");
    await persistUserProvidedPassphrase("wrong-saved-credential", { home: f.home, storagePath: f.fortress, exec: async () => ({ code: 44, stdout: "", stderr: "fixture" }) });
  }
  if (damage === "custody") fs.rmSync(join(f.fortress, "state"), { recursive: true });
  const portOwner = createServer();
  try {
    if (damage === "port") await new Promise<void>(done => portOwner.listen(f.port, "127.0.0.1", done));
    const child = spawn(process.execPath, plistProgramArguments(fs.readFileSync(f.plistPath, "utf8")).slice(1), {
      env: f.shim.env({ VITEST: process.env.VITEST, HOME: f.home, SANCTUARY_STORAGE_PATH: f.fortress }), stdio: ["ignore", "pipe", "pipe"],
    });
    children.push(child);
    let output = "";
    child.stdout!.on("data", bytes => { output += String(bytes); });
    child.stderr!.on("data", bytes => { output += String(bytes); });
    const [code] = await once(child, "exit");
    expect(code, output).toBe(0);
    const { readDashboardServiceState, dashboardServiceStatePath } = await import("../../src/cli/dashboard-service-state.js");
    expect(readDashboardServiceState(f.fortress, process.geteuid!())?.reason).toBe(reason);
    expect(fs.statSync(dashboardServiceStatePath(f.fortress)).mode & 0o777).toBe(0o600);
    expect(await f.invoke("service-status")).toBe(1);
    expect(f.out.text).toContain(`Reason: ${reason}.`);
    if (damage === "custody") expect(fs.existsSync(join(f.fortress, "state"))).toBe(false);
  } finally { if (portOwner.listening) await new Promise<void>(done => portOwner.close(() => done())); }
}, TEST_TIMEOUT);

it("a rejected bootstrap never boots out another run's job", async () => {
  const f = await fixture();
  const exec = f.ctx.execFileFn!;
  const bootouts: string[][] = [];
  let anotherJob = false;
  f.ctx.execFileFn = (command, args) => {
    if (args[0] === "bootout") bootouts.push(args);
    if (args[0] === "print" && anotherJob) return { code: 0, stderr: "", stdout: `service = {\npid = ${process.pid}\narguments = {\n${plistProgramArguments(fs.readFileSync(f.plistPath, "utf8")).map(value => JSON.stringify(value)).join("\n")}\n}\n}\n` };
    if (args[0] === "bootstrap") { anotherJob = true; return { code: 1, stdout: "", stderr: "another job won admission" }; }
    return exec(command, args);
  };
  expect(await f.invoke("install-service")).toBe(1);
  expect(bootouts).toEqual([]);
}, TEST_TIMEOUT);

it("a path is owned by rollback only after this invocation publishes it", async () => {
  const f = await fixture();
  const io = { ...fs };
  io.renameSync = (from, to) => {
    if (to === f.plistPath) {
      fs.writeFileSync(to, "foreign publication", { mode: 0o600 });
      throw new Error("this invocation did not publish the plist");
    }
    fs.renameSync(from, to);
  };
  f.ctx.fs = io;
  expect(await f.invoke("install-service")).toBe(3);
  expect(fs.readFileSync(f.plistPath, "utf8")).toBe("foreign publication");
}, TEST_TIMEOUT);

it("status displays never exited and the killed job's reason", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const exec = f.ctx.execFileFn!;
  f.ctx.execFileFn = (command, args) => {
    const result = exec(command, args);
    return args[0] === "print" ? { ...result, stdout: result.stdout.replace("last exit code = 0", "last exit code = (never exited)\nlast exit reason = signal SIGKILL") } : result;
  };
  expect(await f.invoke("service-status")).toBe(0);
  expect(f.out.text).toContain("Last exit: never exited");
  expect(f.out.text).toContain("Last exit reason: signal SIGKILL");
}, TEST_TIMEOUT);

it("two real concurrent installers admit exactly one and retain its service, plist and credential", async () => {
  const f = await fixture();
  const harness = join(f.root, "installer.mts");
  fs.writeFileSync(harness, `
import * as fs from "node:fs";
import { spawn } from ${JSON.stringify(resolve("test/helpers/dashboard-security-shim.ts"))};
import { Writable } from "node:stream";
import { once } from "node:events";
import { runDashboardServiceCommand } from ${JSON.stringify(resolve("src/cli/dashboard-service.ts"))};
import { plistProgramArguments } from ${JSON.stringify(resolve("src/cli/castle-wall-full-agent.ts"))};
let output = "";
let child;
let stopped = false;
const jobPath = ${JSON.stringify(join(f.root, "job.json"))};
const plistPath = ${JSON.stringify(f.plistPath)};
const sink = new Writable({ write(bytes, encoding, done) { output += String(bytes); done(); } });
const ctx = {
  lockRuntimeRoot: ${JSON.stringify(f.ctx.lockRuntimeRoot)}, home: ${JSON.stringify(f.home)}, platform: "darwin", euid: process.geteuid(), env: { HOME: ${JSON.stringify(f.home)} }, isTTY: true, out: sink, err: sink,
  stableRuntime: () => ({ ok: true, node: process.execPath, cli: ${JSON.stringify(resolve("dist/cli.js"))}, nodeVersion: process.versions.node }),
  sleep: async ms => {
    if (stopped) throw new Error("fixture stopped");
    await new Promise(resolve => setTimeout(resolve, ms));
  },
  execFileFn: (command, args) => {
    if (stopped && args[0] === "bootstrap") return { code: 1, stdout: "", stderr: "fixture stopped" };
    if (args[0] === "print") {
      if (!fs.existsSync(jobPath)) return { code: 113, stdout: "", stderr: "absent" };
      const job = JSON.parse(fs.readFileSync(jobPath, "utf8"));
      return { code: 0, stderr: "", stdout: "service = {\\npid = " + job.pid + "\\narguments = {\\n" + job.args.map(value => JSON.stringify(value)).join("\\n") + "\\n}\\n}\\n" };
    }
    if (args[0] === "bootstrap") {
      const argv = plistProgramArguments(fs.readFileSync(plistPath, "utf8"));
      child = spawn(argv[0], argv.slice(1), { env: process.env, stdio: "ignore" });
      fs.writeFileSync(jobPath, JSON.stringify({ pid: child.pid, args: argv }), { flag: "wx" });
      child.on("exit", () => { fs.rmSync(jobPath, { force: true }); });
    }
    if (args[0] === "bootout" && child) child.kill("SIGTERM");
    return { code: 0, stdout: "", stderr: "" };
  }
};
process.on("message", async message => {
  if (message === "stop") {
    stopped = true;
    if (child && child.exitCode === null && child.signalCode === null) { const exited = once(child, "exit"); child.kill("SIGKILL"); await exited; }
    process.disconnect();
  }
});
process.send({ ready: true });
const [start] = await once(process, "message");
if (start === "go" && !stopped) {
  const code = await runDashboardServiceCommand("install-service", ${JSON.stringify(["--fortress", f.fortress, "--port", String(f.port)])}, ctx);
  if (process.connected) process.send({ code, output, pid: child?.pid });
}
`);
  const installers = [0, 1].map(index => {
    // Both subprocess environments remain distinct while their unrelated custody sockets retain a bounded path.
    const temp = join(f.ctx.lockRuntimeRoot!, `tmp-${index}`);
    fs.mkdirSync(temp, { mode: 0o700 });
    const child = spawn(process.execPath, ["--import", "tsx", harness], {
      env: f.shim.env({ VITEST: process.env.VITEST, HOME: f.home, TMPDIR: temp, SANCTUARY_CUSTODY_LOCK_ROOT: join(f.ctx.lockRuntimeRoot!, `k${index}`), SANCTUARY_STORAGE_PATH: f.fortress }), stdio: ["ignore", "pipe", "pipe", "ipc"],
    });
    children.push(child);
    return child;
  });
  const results: Array<{ code: number; output: string; pid?: number }> = [];
  try {
    await Promise.all(installers.map(child => once(child, "message")));
    const messagesPromise = Promise.all(installers.map(async child => {
      let timer: ReturnType<typeof setTimeout> | undefined;
      try {
        return await Promise.race([once(child, "message"), new Promise<never>((_done, reject) => {
          timer = setTimeout(() => reject(new Error("installer did not report its outcome")), TEST_TIMEOUT / 2);
        })]);
      } finally { if (timer) clearTimeout(timer); }
    }));
    for (const child of installers) child.send("go");
    const messages = await messagesPromise;
    for (const [message] of messages) results.push(message);
    expect(results.map(result => result.code).sort(), results.map(result => result.output.replace(/Operator token: [a-f0-9]+/g, "Operator token: [fixture redacted]")).join("\n")).toEqual([0, 1]);
    expect(results.find(result => result.code !== 0)!.output).toContain("Another dashboard command is running; try again");
    const winner = results.find(result => result.code === 0)!;
    const token = /Operator token: ([a-f0-9]{64})/.exec(winner.output)![1]!;
    expect(fs.existsSync(f.plistPath)).toBe(true);
    expect(fs.readFileSync(dashboardCredentialPath(f.fortress), "utf8")).toBe(createHash("sha256").update(token).digest("hex"));
    expect((await f.request("/auth/session", token)).status).toBe(200);
    expect(winner.pid).toBeTruthy();
  } finally {
    for (const child of installers) {
      if (child.connected) {
        const exited = once(child, "exit");
        child.send("stop");
        await exited;
      }
    }
  }
}, TEST_TIMEOUT);

it("unlock accepts a recovery key only from its hidden prompt", async () => {
  const f = await fixture(true);
  expect(f.recoveryKey).toBeTruthy();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  f.ctx.readOperatorToken = async () => f.token();
  f.ctx.readUnlockCredential = async () => f.recoveryKey!;
  expect(await f.invoke("unlock", ["--recovery"]), f.err.text).toBe(0);
  expect(f.out.text).toContain("Dashboard unlocked.");
  for (const verb of ["install-service", "service-status", "uninstall-service", "rotate-token", "unlock"] as const) {
    expect(await f.invoke(verb, ["--passphrase", PASSPHRASE])).toBe(2);
    expect(await f.invoke(verb, ["--token", f.token()])).toBe(2);
  }
  expect(f.err.text).not.toContain(PASSPHRASE);
  expect(f.err.text + f.logs()).not.toContain(f.recoveryKey!);
}, TEST_TIMEOUT);

it("waits beyond the old startup window and prints fifteen-second progress", async () => {
  const f = await fixture();
  const exec = f.ctx.execFileFn!;
  const sleep = f.ctx.sleep!;
  let polls = 0;
  let elapsed = 0;
  f.ctx.now = () => elapsed;
  f.ctx.sleep = async ms => { polls++; elapsed += ms; await sleep(ms); };
  f.ctx.execFileFn = (command, args) => {
    const result = exec(command, args);
    // Three progress intervals exceed the old thirty-poll window before launchd supplies the matching pid.
    return args[0] === "print" && polls <= 3 * 15
      ? { ...result, stdout: result.stdout.replace(/pid = \d+/, `pid = ${(f.child()?.pid ?? 0) + 1}`) }
      : result;
  };
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  expect(polls).toBeGreaterThan(3 * 15);
  expect(f.out.text.match(/Waiting for the dashboard to finish starting/g)?.length).toBeGreaterThanOrEqual(2);
}, TEST_TIMEOUT);

it("unclassified configuration and policy I/O errors exit nonzero so launchd may restart", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  await reap(f.child());
  for (const name of ["sanctuary.json", "principal-policy.yaml"]) {
    const path = join(f.fortress, name);
    fs.mkdirSync(path);
    try {
      const child = spawn(process.execPath, plistProgramArguments(fs.readFileSync(f.plistPath, "utf8")).slice(1), { env: f.shim.env({ VITEST: process.env.VITEST, HOME: f.home, SANCTUARY_STORAGE_PATH: f.fortress }), stdio: "ignore" });
      children.push(child);
      const [code] = await once(child, "exit");
      expect(code, name).toBe(1);
    } finally { fs.rmdirSync(path); }
  }
}, TEST_TIMEOUT);


it("configured token edits, additions and removals follow the credential accepted by the real service", async () => {
  const f = await fixture();
  const config = join(f.fortress, "sanctuary.json");
  const set = (token?: string) => fs.writeFileSync(config, JSON.stringify({ dashboard: { auth_token: token } }));
  expect(await installThroughCli(f), f.err.text).toBe(0);
  const saved = f.token();
  for (const [token, verb] of [["configured-one", "install-service"], ["configured-two", "install-service"], ["configured-three", "rotate-token"]]) {
    const old = token === "configured-one" ? saved : token === "configured-two" ? "configured-one" : "configured-two";
    set(token);
    f.out.text = "";
    expect(await installThroughCli(f, "service-status"), f.err.text).toBe(1);
    expect(f.out.text + f.err.text).toContain("the token in sanctuary.json is not in force yet");
    expect(f.out.text).toContain(token === "configured-one" ? "Credential: saved one-way credential" : "Credential: configured in sanctuary.json");
    expect(await installThroughCli(f, verb), f.err.text).toBe(0);
    expect(f.out.text).not.toContain("Operator token:");
    expect((await f.request("/auth/session", old)).status).toBe(401);
    expect((await f.request("/auth/session", token)).status).toBe(200);
    expect(await installThroughCli(f, "service-status"), f.err.text).toBe(0);
  }
  set();
  expect(await installThroughCli(f, "service-status")).toBe(1);
  expect(await installThroughCli(f), f.err.text).toBe(0);
  expect((await f.request("/auth/session", saved)).status).toBe(200);
  expect((await f.request("/auth/session", "configured-three")).status).toBe(401);
}, TEST_TIMEOUT);

it("removing the sole configured token names the missing credential in status and install", async () => {
  const f = await fixture();
  const config = join(f.fortress, "sanctuary.json");
  fs.writeFileSync(config, JSON.stringify({ dashboard: { auth_token: "sole-configured-token" } }));
  expect(await installThroughCli(f), f.err.text).toBe(0);
  expect(fs.existsSync(dashboardCredentialPath(f.fortress))).toBe(false);
  let previous = "sole-configured-token";
  for (const [token, verb] of [["sole-configured-next", "install-service"], ["sole-configured-last", "rotate-token"]] as const) {
    fs.writeFileSync(config, JSON.stringify({ dashboard: { auth_token: token } }));
    expect(await installThroughCli(f, "service-status"), f.err.text).toBe(1);
    expect(f.out.text).toContain("the token in sanctuary.json is not in force yet");
    expect(await installThroughCli(f, verb), f.err.text).toBe(0);
    expect((await f.request("/auth/session", previous)).status).toBe(401);
    expect((await f.request("/auth/session", token)).status).toBe(200);
    expect(fs.existsSync(dashboardCredentialPath(f.fortress))).toBe(false);
    expect(f.out.text).not.toContain("Operator token:");
    previous = token;
  }
  fs.unlinkSync(config);
  for (const stopped of [false, true]) {
    if (stopped) await reap(f.child());
    const exec = f.ctx.execFileFn!;
    const starts: string[] = [];
    f.ctx.execFileFn = (command, args) => { if (["kickstart", "bootstrap"].includes(args[0]!)) starts.push(args[0]!); return exec(command, args); };
    expect(await f.invoke("service-status")).toBe(1);
    expect(await f.invoke("install-service")).toBe(1);
    expect(f.out.text + f.err.text).toContain("credential is missing");
    expect(f.err.text).toContain("rotate-token");
    expect(starts).toEqual([]);
  }
}, TEST_TIMEOUT);

it.each(["install", "rotation", "reinstall"])("%s tolerates initial launchctl samples without a pid", async kind => {
  const f = await fixture();
  if (kind !== "install") expect(await f.invoke("install-service"), f.err.text).toBe(0);
  if (kind === "reinstall") await reap(f.child());
  const exec = f.ctx.execFileFn!;
  let missing = 0;
  f.ctx.execFileFn = (command, args) => {
    if (["bootstrap", "kickstart"].includes(args[0]!)) missing = 4; // Four launchctl samples precede publication of the first pid.
    const result = exec(command, args);
    if (args[0] === "print" && missing-- > 0) return { ...result, stdout: result.stdout.replace(/pid = \d+\n/, "") };
    return result;
  };
  expect(await f.invoke(kind === "rotation" ? "rotate-token" : "install-service"), f.err.text).toBe(0);
  if (kind === "rotation") expect(f.out.text).toContain("running but LOCKED; run sanctuary dashboard unlock");
}, TEST_TIMEOUT);

it("a job never assigned a pid gets its own ten-second failure", async () => {
  const f = await fixture();
  const exec = f.ctx.execFileFn!;
  let elapsed = 0;
  f.ctx.now = () => elapsed;
  f.ctx.sleep = async ms => { elapsed += ms; };
  f.ctx.execFileFn = (command, args) => {
    const result = exec(command, args);
    return args[0] === "print" ? { ...result, stdout: result.stdout.replace(/pid = \d+\n/, "") } : result;
  };
  expect(await f.invoke("install-service")).toBe(1);
  expect(elapsed).toBeGreaterThanOrEqual(10 * 1000);
  expect(f.err.text).toContain("did not start within ten seconds");
}, TEST_TIMEOUT);

it("first install reports the saved passphrase refusal before rolling back its record", async () => {
  const f = await fixture(false, true);
  const { persistUserProvidedPassphrase } = await import("../../src/wrap/passphrase.js");
  const stale = "stale-fixture-passphrase";
  await persistUserProvidedPassphrase(stale, { home: f.home, storagePath: f.fortress, exec: async () => ({ code: 44, stdout: "", stderr: "fixture" }) });
  expect(await f.invoke("install-service")).toBe(1);
  expect(f.err.text).toContain("The saved unlock credential does not open this fortress");
  expect(f.err.text).not.toContain(stale);
  expect(f.err.text).not.toContain(f.token());
  expect(fs.existsSync(f.plistPath)).toBe(false);
}, TEST_TIMEOUT);

it("missing service folder names the folder and its repair command", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  await reap(f.child());
  fs.rmSync(join(f.fortress, "dashboard-service"), { recursive: true });
  expect(await f.invoke("rotate-token")).toBe(1);
  expect(f.err.text).toContain("dashboard-service folder is missing");
  expect(f.err.text).toContain("uninstall-service");
  expect(f.err.text).toContain("install-service");
  expect(await f.invoke("service-status")).toBe(1);
  expect(f.out.text).toContain("No recorded reason");
  expect(f.out.text).toContain(join(f.fortress, "logs", "dashboard.err.log"));
}, TEST_TIMEOUT);

it("TLS is refused before install writes and permanently at service boot", async () => {
  const f = await fixture();
  const config = join(f.fortress, "sanctuary.json");
  const tls = { dashboard: { tls: { cert_path: "fixture-cert", key_path: "fixture-key" } } };
  fs.writeFileSync(config, JSON.stringify(tls));
  const before = snapshot(f.home);
  expect(await f.invoke("install-service")).toBe(1);
  expect(f.err.text).toContain("plain HTTP on loopback");
  expect(f.err.text).toContain("hand");
  expect(snapshot(f.home)).toEqual(before);
  fs.unlinkSync(config);
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  await reap(f.child());
  fs.writeFileSync(config, JSON.stringify(tls));
  f.startChild();
  expect((await once(f.child(), "exit"))[0]).toBe(0);
  expect(f.logs()).toContain("plain HTTP on loopback");
  const { readDashboardServiceState } = await import("../../src/cli/dashboard-service-state.js");
  expect(readDashboardServiceState(f.fortress, process.geteuid!())?.reason).toBe("tls-configured");
}, TEST_TIMEOUT);

it.each(['{ "dashboard": { typo', "", "  "])("service JSON refusals preserve invalid bytes %j across consecutive starts", async bytes => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  await reap(f.child());
  const config = join(f.fortress, "sanctuary.json");
  fs.writeFileSync(config, bytes);
  for (const attempt of [0, 1]) {
    f.startChild();
    let timer: ReturnType<typeof setTimeout> | undefined;
    try {
      const exit = await Promise.race([once(f.child(), "exit"), new Promise<never>((_done, reject) => {
        timer = setTimeout(() => reject(new Error("invalid sanctuary.json did not refuse before startup")), 10_000); // Configuration admission precedes the ten-second startup window.
      })]);
      expect(exit[0], String(attempt)).toBe(0);
    } finally { if (timer) clearTimeout(timer); }
    expect(fs.existsSync(config)).toBe(true);
    expect(fs.readFileSync(config, "utf8")).toBe(bytes);
    expect(f.logs()).toContain("sanctuary.json");
  }
  for (const verb of ["install-service", "rotate-token", "service-status"] as const) {
    expect(await f.invoke(verb)).toBe(1);
    expect(fs.readFileSync(config, "utf8")).toBe(bytes);
    expect(f.err.text).toContain("sanctuary.json");
  }
}, TEST_TIMEOUT);

it("a service never opens a browser when parked or unlocked and requires no-open", async () => {
  const f = await fixture();
  f.setChildEnv({ VITEST: undefined, CI: undefined, NODE_ENV: undefined, SANCTUARY_DASHBOARD_AUTO_OPEN: undefined });
  const cli = join(f.root, "live-browser-cli.mjs");
  fs.writeFileSync(cli, `
if (process.env.VITEST || process.env.CI || process.env.NODE_ENV === "test" || process.env.SANCTUARY_DASHBOARD_AUTO_OPEN !== undefined) throw new Error("Browser launch path must be live");
if (process.env.SANCTUARY_DASHBOARD_TEST_OBSERVER !== "1") throw new Error("Fixture observation marker is required");
// A source-reversal run must stop before importing a runtime without the fixture selector.
const { readFileSync } = await import("node:fs");
if (!readFileSync(${JSON.stringify(resolve("src/dashboard/trust-anchor-observer.ts"))}, "utf8").includes("process.env.SANCTUARY_DASHBOARD_TEST_OBSERVER")) throw new Error("Fixture observation selector is required");
const { register } = await import(${JSON.stringify(resolve("node_modules/tsx/dist/esm/api/index.mjs"))});
register();
const { dashboardTrustAnchorObserver } = await import(${JSON.stringify(resolve("src/dashboard/trust-anchor-observer.ts"))});
if (dashboardTrustAnchorObserver()() !== "unknown") throw new Error("Fixture observation is required");
await import(${JSON.stringify(resolve("src/cli.ts"))});
`);
  f.ctx.stableRuntime = () => ({ ok: true, node: process.execPath, cli, nodeVersion: process.versions.node });
  fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: { auto_open: true } }));
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  f.ctx.readOperatorToken = async () => f.token();
  f.ctx.readUnlockCredential = async () => PASSPHRASE;
  expect(await f.invoke("unlock"), f.err.text).toBe(0);
  await reap(f.child());
  f.setChildEnv({ VITEST: undefined, CI: undefined, NODE_ENV: undefined, SANCTUARY_DASHBOARD_AUTO_OPEN: undefined, SANCTUARY_PASSPHRASE: PASSPHRASE });
  await f.restart();
  expect(fs.readFileSync(join(f.root, "browser-calls"), "utf8")).toBe("");
  await reap(f.child());
  const argv = plistProgramArguments(fs.readFileSync(f.plistPath, "utf8")).slice(1).filter(arg => arg !== "--no-open");
  const child = spawn(process.execPath, argv, { env: { ...f.shim.env({ HOME: f.home, SANCTUARY_PASSPHRASE: PASSPHRASE }), VITEST: undefined, CI: undefined, NODE_ENV: undefined, SANCTUARY_DASHBOARD_AUTO_OPEN: undefined }, stdio: "ignore" });
  children.push(child);
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const exit = await Promise.race([once(child, "exit"), new Promise<never>((_done, reject) => {
      timer = setTimeout(() => reject(new Error("service without --no-open did not refuse before startup")), 10_000); // The service admission guard must precede the ten-second startup window.
    })]);
    expect(exit[0]).toBe(1);
  } finally { if (timer) clearTimeout(timer); }
  expect(fs.readFileSync(join(f.root, "browser-calls"), "utf8")).toBe("");
  // The same isolated runtime must exercise the recorder when an attended hand start requests auto-open.
  fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: { auto_open: true, auth_token: f.token() } }));
  const hand = spawn(process.execPath, [cli, "dashboard", "--port", String(f.port)], {
    env: { ...f.shim.env({ HOME: f.home, SANCTUARY_STORAGE_PATH: f.fortress, SANCTUARY_PASSPHRASE: PASSPHRASE }), VITEST: undefined, CI: undefined, NODE_ENV: undefined, SANCTUARY_DASHBOARD_AUTO_OPEN: undefined }, stdio: "ignore",
  });
  children.push(hand);
  const recorderDeadline = performance.now() + 10_000; // Match the service admission witness's ten-second startup budget.
  while (!fs.readFileSync(join(f.root, "browser-calls"), "utf8") && performance.now() < recorderDeadline && hand.exitCode === null) await f.ctx.sleep!(100);
  expect(fs.readFileSync(join(f.root, "browser-calls"), "utf8")).toContain(join(f.root, "bin", process.platform === "darwin" ? "open" : "xdg-open"));
}, TEST_TIMEOUT);

it("the security audit rejects an executable selected outside the shim folder", async () => {
  const f = await fixture();
  const planted = join(f.root, "planted");
  fs.mkdirSync(planted);
  fs.writeFileSync(join(planted, "security"), "#!/bin/sh\nexit 99\n", { mode: 0o700 });
  const child = securitySelectionProbe({ env: { ...f.shim.env({ HOME: f.home }), PATH: planted }, encoding: "utf8" });
  expect(child.status, child.stderr).toBe(0);
  expect(() => f.shim.check()).toThrow("security executable must resolve to the fixture shim");
  fs.writeFileSync(join(f.root, "security-attempts"), ""); // The deliberately rejected probe has been asserted before ordinary teardown.
}, TEST_TIMEOUT);


it("unlock polls for confirmation and distinguishes an already unlocked response", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  f.ctx.readOperatorToken = async () => f.token();
  f.ctx.readUnlockCredential = async () => PASSPHRASE;
  const exec = f.ctx.execFileFn!;
  const { readDashboardServiceState } = await import("../../src/cli/dashboard-service-state.js");
  let withheld = 0;
  f.ctx.execFileFn = (command, args) => {
    const result = exec(command, args);
    if (args[0] === "print" && readDashboardServiceState(f.fortress, process.geteuid!())?.locked === false && withheld++ < 3) return { ...result, stdout: result.stdout.replace(/pid = \d+/, "pid = 1") };
    return result;
  };
  expect(await f.invoke("unlock"), f.err.text).toBe(0);
  expect(withheld).toBeGreaterThan(3);
  f.ctx.execFileFn = exec;
  await f.restart();
  f.ctx.readUnlockCredential = async () => {
    const response = await fetch(`http://127.0.0.1:${f.port}/api/unlock`, { method: "POST", headers: { Authorization: `Bearer ${f.token()}`, "Content-Type": "application/json" }, body: JSON.stringify({ passphrase: PASSPHRASE }) });
    expect(response.status).toBe(200);
    await response.arrayBuffer();
    return "not-checked-fixture-passphrase";
  };
  expect(await f.invoke("unlock"), f.err.text).toBe(0);
  expect(f.out.text).toContain("already unlocked; this passphrase was not checked");
}, TEST_TIMEOUT);

it("health, install, unlock and rotation bypass an environment proxy", async () => {
  const f = await fixture();
  const nativeFetch = globalThis.fetch;
  const seen: string[] = [];
  const proxy = createHttpServer((req, res) => {
    seen.push(req.url!);
    // A recording forwarder preserves the listener proof if a request takes the proxy path.
    const body: Buffer[] = [];
    req.on("data", chunk => body.push(chunk));
    req.on("end", () => {
      void nativeFetch(`http://127.0.0.1:${f.port}${req.url}`, { method: req.method, headers: { Authorization: req.headers.authorization ?? "", "Content-Type": "application/json" }, ...(req.method === "GET" ? {} : { body: Buffer.concat(body) }) }).then(async reply => { res.writeHead(reply.status); res.end(await reply.text()); }).catch(() => { res.writeHead(502); res.end("{}"); });
    });
  });
  try {
    await new Promise<void>(done => proxy.listen(0, "127.0.0.1", done));
    const proxyUrl = `http://127.0.0.1:${(proxy.address() as { port: number }).port}`;
    vi.stubEnv("NODE_USE_ENV_PROXY", "1");
    vi.stubEnv("HTTP_PROXY", proxyUrl);
    vi.stubEnv("NO_PROXY", "");
    // Node 22 lacks environment-proxy fetch; emulate Node 24 selection while retaining real sockets and HTTP responses.
    vi.stubGlobal("fetch", (input: string | URL | Request, init?: RequestInit) => nativeFetch(`${process.env.HTTP_PROXY}${new URL(String(input)).pathname}`, init));
    expect(await f.invoke("install-service"), f.err.text).toBe(0);
    expect(seen).toEqual([]);
    expect(await f.invoke("service-status"), f.err.text).toBe(0);
    expect(seen).toEqual([]);
    f.ctx.readOperatorToken = async () => f.token();
    f.ctx.readUnlockCredential = async () => PASSPHRASE;
    expect(await f.invoke("unlock"), f.err.text).toBe(0);
    expect(await f.invoke("rotate-token"), f.err.text).toBe(0);
    expect(seen).toEqual([]);
  } finally {
    vi.unstubAllGlobals();
    vi.unstubAllEnvs();
    proxy.closeAllConnections();
    if (proxy.listening) await new Promise<void>(done => proxy.close(() => done()));
  }
}, TEST_TIMEOUT);

it("fallback install diagnostics redact secret-bearing log lines before rollback", async () => {
  const f = await fixture();
  const exec = f.ctx.execFileFn!;
  let elapsed = 0;
  f.ctx.now = () => elapsed;
  f.ctx.sleep = async ms => { elapsed += ms; };
  f.ctx.execFileFn = (command, args) => {
    if (args[0] === "bootstrap") {
      fs.writeFileSync(join(f.fortress, "logs", "dashboard.err.log"), "token: fixture-token\npassphrase: fixture-passphrase\nkey: fixture-key\n", { mode: 0o600 });
      return { code: 1, stdout: "", stderr: "fixture bootstrap failure" };
    }
    return exec(command, args);
  };
  expect(await f.invoke("install-service")).toBe(1);
  expect(f.err.text).not.toContain("[diagnostic line redacted]");
  expect(f.err.text).toContain(join(f.fortress, "logs", "dashboard.err.log"));
  for (const secret of ["fixture-token", "fixture-passphrase", "fixture-key"]) expect(f.err.text).not.toContain(secret);
  expect(fs.existsSync(join(f.fortress, "logs", "dashboard.err.log"))).toBe(true);
}, TEST_TIMEOUT);


it("a transient credential read fault exits nonzero through the service child", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  await reap(f.child());
  const preload = join(f.root, "credential-read-fault.cjs");
  fs.writeFileSync(preload, `const fs = require("node:fs");
const open = fs.openSync;
fs.openSync = function(path, ...args) {
  if (String(path).endsWith("/operator.sha256")) throw Object.assign(new Error("temporary read fault"), { code: "EIO" });
  return open.call(this, path, ...args);
};
require("node:module").syncBuiltinESMExports();
`);
  f.setChildEnv({ NODE_OPTIONS: `--require=${preload}` });
  f.startChild();
  expect((await once(f.child(), "exit"))[0]).toBe(1);
  const { readDashboardServiceState } = await import("../../src/cli/dashboard-service-state.js");
  expect(readDashboardServiceState(f.fortress, process.geteuid!())?.reason).toBeUndefined();
}, TEST_TIMEOUT);


it("status ignores caller-only credential and listener environment overrides", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  f.ctx.env = { ...f.ctx.env, SANCTUARY_DASHBOARD_AUTH_TOKEN: "caller-only-fixture-token", SANCTUARY_DASHBOARD_HOST: "0.0.0.0" };
  expect(await f.invoke("service-status"), f.err.text).toBe(0);
  expect(f.out.text).toContain("Credential: saved one-way credential");
  expect(f.out.text + f.err.text).not.toContain("caller-only-fixture-token");
  expect((await f.request("/auth/session", f.token())).status).toBe(200);
}, TEST_TIMEOUT);


it("general uninstall uses the account home despite HOME overrides", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  vi.doMock("node:os", async () => {
    const actual = await vi.importActual<typeof import("node:os")>("node:os");
    return { ...actual, userInfo: () => ({ ...actual.userInfo(), homedir: f.home }) };
  });
  f.ctx.home = undefined;
  vi.stubEnv("HOME", join(f.root, "other-home"));
  try {
    vi.resetModules();
    const { removeDashboardForUninstall } = await import("../../src/cli/dashboard-service.js");
    const exited = once(f.child(), "exit");
    expect(await removeDashboardForUninstall(f.fortress, f.ctx), f.err.text).toEqual({ state: "removed" });
    expect(fs.existsSync(f.plistPath)).toBe(false);
    await exited;
    expect(f.child().exitCode !== null || f.child().signalCode !== null).toBe(true);
  } finally {
    vi.doUnmock("node:os"); vi.unstubAllEnvs(); vi.resetModules();
  }
}, TEST_TIMEOUT);


it("uses a sixty-byte home for install, rotate and uninstall", async () => {
  const f = await fixture(false, false, 60); // Sixty bytes models a supported long account path.
  expect(Buffer.byteLength(f.home)).toBe(60);
  for (const verb of ["install-service", "rotate-token", "uninstall-service"] as const) {
    expect(await f.invoke(verb), f.err.text).toBe(0);
  }
}, TEST_TIMEOUT);

it("the production Darwin socket default uses the environment-free OS root", async () => {
  const f = await fixture();
  const runtimeRoot = f.ctx.lockRuntimeRoot!;
  delete f.ctx.lockRuntimeRoot;
  const directory = vi.spyOn(locks, "auditGuardDarwinUserTempDir").mockResolvedValue(runtimeRoot);
  const resolver = vi.spyOn(locks, "resolveAuditGuardRuntimeRoot");
  const lock = vi.spyOn(locks, "withPathLock");
  f.ctx.env = { TMPDIR: join(f.root, "other-temp"), SANCTUARY_CUSTODY_LOCK_ROOT: join(f.root, "other-lock") };
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  expect(directory).toHaveBeenCalledOnce();
  expect(resolver).toHaveBeenCalledWith(process.geteuid!(), "darwin", runtimeRoot);
  expect(lock).toHaveBeenCalledWith(join(f.home, "Library", "LaunchAgents", ".d"), "lifecycle", expect.any(Function), expect.objectContaining({ runtimeRoot }));
}, TEST_TIMEOUT);

it.each(["completed", "failed"])("a lock release failure does not hide a %s token change", async kind => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const real = locks.withPathLock;
  vi.spyOn(locks, "withPathLock").mockImplementation(async (...args: Parameters<typeof real>) => {
    await real(...args);
    throw new Error("fixture release failure");
  });
  if (kind === "failed") f.setFailure("kickstart");
  f.out.text = ""; f.err.text = "";
  expect(await f.invoke("rotate-token"), f.err.text).toBe(kind === "completed" ? 0 : 1);
  expect(f.err.text).toContain("could not be released cleanly");
  expect(f.err.text).not.toContain("could not be taken");
  if (kind === "completed") expect(f.out.text).toContain("Dashboard token rotated.");
  else expect(f.err.text).toContain("The printed token may now be the valid one");
}, TEST_TIMEOUT);

it.each(["socket", "identity"])("explains a non-contention %s lock failure and its next step", async kind => {
  const f = await fixture();
  if (kind === "socket") f.ctx.lockRuntimeRoot = join(f.root, "missing-parent", "socket");
  else {
    const identity = join(f.home, "Library", "LaunchAgents", ".d");
    fs.rmSync(identity, { recursive: true }); fs.writeFileSync(identity, "fixture non-directory");
  }
  expect(await f.invoke("install-service")).toBe(1);
  expect(f.err.text).toContain("The dashboard lock could not be taken:");
  expect(f.err.text).toContain("Check the user runtime directory and retry in your login session");
  expect(fs.existsSync(f.plistPath)).toBe(false);
}, TEST_TIMEOUT);

it.each(["auto", "tls", "a token with spaces", "a malformed policy"].flatMap(setting => ["service-status", "install-service", "rotate-token"].map(verb => [setting, verb] as const)))("%s is refused by %s while the running service is retained", async (setting, verb) => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const child = f.child(), before = await (await f.request("/api/health", "", "GET")).json() as { instance: string };
  const digest = fs.readFileSync(dashboardCredentialPath(f.fortress));
  if (setting === "a malformed policy") fs.writeFileSync(join(f.fortress, "principal-policy.yaml"), "approval_channel:\n  type: invalid\n");
  else fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: setting === "tls" ? { tls: { cert: "fixture-cert", key: "fixture-key" } } : { auth_token: setting } }));
  f.out.text = ""; f.err.text = "";
  expect(await f.invoke(verb as Parameters<typeof f.invoke>[0])).toBe(1);
  expect(f.err.text).toContain({ auto: "Set a fixed dashboard.auth_token", tls: "plain HTTP on loopback only", "a token with spaces": "visible ASCII characters without spaces", "a malformed policy": "The principal policy is malformed" }[setting]!);
  expect(f.out.text + f.err.text).not.toMatch(/Operator token:|not in force yet/);
  expect(f.child()).toBe(child); expect(child.exitCode).toBeNull(); expect(child.signalCode).toBeNull();
  expect((await (await f.request("/api/health", "", "GET")).json() as { instance: string }).instance).toBe(before.instance);
  expect(fs.readFileSync(dashboardCredentialPath(f.fortress))).toEqual(digest);
}, TEST_TIMEOUT);

// Eleven seconds is one second beyond the initial-pid window; zero still includes an old-pid sample.
it.each([0, 11])("waits for launchd's old pid without a record and a %s-second departure", async departureSeconds => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  fs.unlinkSync(dashboardServiceStatePath(f.fortress));
  const exec = f.ctx.execFileFn!, sleep = f.ctx.sleep!;
  let elapsed = 0, requested = false, restarted = false, gap = false;
  const second = 1000; // Injected milliseconds per launchd poll.
  f.ctx.now = () => elapsed;
  f.ctx.execFileFn = (command, args) => {
    if (args[0] === "kickstart") { requested = true; return { code: 0, stdout: "", stderr: "" }; }
    const result = exec(command, args);
    if (args[0] === "print" && gap) return { ...result, stdout: result.stdout.replace(/pid = \d+\n/, "") };
    return result;
  };
  f.ctx.sleep = async ms => {
    // First observe the old pid, then one empty sample, then the real replacement process.
    if (requested && !restarted) {
      elapsed += ms;
      if (gap) { gap = false; restarted = true; exec("launchctl", ["kickstart", "-k", "fixture"]); }
      else if (elapsed >= departureSeconds * second) gap = true;
    }
    await sleep(ms);
  };
  expect(await f.invoke("rotate-token"), f.err.text).toBe(0);
  expect((await f.request("/auth/session", f.token())).status).toBe(401); // The first printed token was replaced.
}, TEST_TIMEOUT);

it.each([false, true])("waits through unreadable launchctl samples, persistent=%s", async persistent => {
  const f = await fixture(); const exec = f.ctx.execFileFn!, sleep = f.ctx.sleep!;
  let requested = false, elapsed = 0, samples = 0;
  f.ctx.now = () => elapsed;
  f.ctx.sleep = async ms => { elapsed += ms; await sleep(ms); };
  f.ctx.execFileFn = (command, args) => {
    if (args[0] === "bootstrap") requested = true;
    if (args[0] === "bootout") requested = false;
    const result = exec(command, args);
    if (args[0] === "print" && requested && (persistent || ++samples === 2)) return { code: 1, stdout: "", stderr: "unreadable fixture reply" };
    return result;
  };
  expect(await f.invoke("install-service"), f.err.text).toBe(persistent ? 3 : 0);
  if (persistent) {
    // Rollback cannot confirm an unreadable job; both the deadline diagnosis and retained artifacts must be visible.
    expect(elapsed).toBeGreaterThanOrEqual(START_WINDOW_MS);
    expect(f.err.text).toContain("launchctl state could not be read within three minutes");
  } else expect(samples).toBeGreaterThan(2);
}, TEST_TIMEOUT);

it("keeps and names a first child's startup log without repeating unknown text", async () => {
  const f = await fixture();
  const preload = join(f.root, "early-exit.cjs");
  fs.writeFileSync(preload, 'process.stderr.write("fixture-private-startup-detail\\n"); process.exit(1);');
  f.setChildEnv({ NODE_OPTIONS: `--require=${preload}` });
  expect(await f.invoke("install-service"), f.err.text).toBe(1);
  const log = join(f.fortress, "logs", "dashboard.err.log");
  expect(fs.readFileSync(log, "utf8")).toContain("fixture-private-startup-detail");
  expect(f.err.text).toContain(log);
  expect(f.err.text).not.toMatch(/fixture-private-startup-detail|diagnostic line redacted/);
  expect(fs.existsSync(f.plistPath)).toBe(false);
}, TEST_TIMEOUT);

it("does not attribute a refused bootstrap to a previous recorded reason", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const exec = f.ctx.execFileFn!; exec("launchctl", ["bootout", "fixture"]); await reap(f.child());
  const record = JSON.parse(fs.readFileSync(dashboardServiceStatePath(f.fortress), "utf8")); record.reason = "port-taken";
  fs.writeFileSync(dashboardServiceStatePath(f.fortress), JSON.stringify(record));
  f.err.text = ""; f.setFailure("bootstrap");
  expect(await f.invoke("install-service")).toBe(1);
  expect(f.err.text).not.toContain("The dashboard port is occupied");
}, TEST_TIMEOUT);

it("does not explain a refused bootstrap with the log of an earlier attempt", async () => {
  const f = await fixture();
  fs.mkdirSync(join(f.fortress, "logs"), { mode: 0o700 });
  fs.writeFileSync(join(f.fortress, "logs", "dashboard.err.log"), `${DASHBOARD_SERVICE_REFUSALS["unlock-credential-wrong"]}\n`, { mode: 0o600 });
  f.setFailure("bootstrap");
  expect(await f.invoke("install-service")).toBe(1);
  expect(f.err.text).toContain("Rolled back");
  expect(f.err.text).not.toContain("does not open this fortress");
}, TEST_TIMEOUT);

it("one slow unreadable launchctl answer does not use up the ten seconds for the first pid", async () => {
  const f = await fixture();
  const exec = f.ctx.execFileFn!, sleep = f.ctx.sleep!;
  let elapsed = 0, samples = -1;
  f.ctx.now = () => elapsed;
  f.ctx.sleep = async ms => { elapsed += ms; await sleep(ms); };
  f.ctx.execFileFn = (command, args) => {
    const result = exec(command, args);
    if (args[0] === "bootstrap") samples = 0;
    if (args[0] !== "print" || samples < 0) return result;
    // The first answer times out after the whole window; the second is readable but has no pid yet.
    if (samples++ === 0) { elapsed += 10 * 1000; return { code: 1, stdout: "", stderr: "", error: new Error("timeout") }; }
    return samples === 2 ? { ...result, stdout: result.stdout.replace(/pid = \d+\n/, "") } : result;
  };
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
}, TEST_TIMEOUT);

it("a process that takes the port of a stopping service receives no credential", async () => {
  const f = await fixture();
  const raw = "configured-service-test-token";
  fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: { auth_token: raw } }));
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const health = await (await f.request("/api/health", "", "GET")).text();
  const abort = new AbortController();
  // An open stream keeps the stopping process, and so its launchd pid, alive after its port is free.
  const stream = await fetch(`http://127.0.0.1:${f.port}/events`, { headers: { Authorization: `Bearer ${raw}` }, signal: abort.signal });
  const reader = stream.body!.getReader();
  const seen: string[] = [];
  const taker = createHttpServer((request, response) => {
    if (request.headers.authorization) seen.push(request.url!);
    response.setHeader("Content-Type", "application/json"); response.end(health);
  });
  f.ctx.readOperatorToken = async () => raw;
  f.ctx.readUnlockCredential = async () => PASSPHRASE;
  try {
    expect(stream.status).toBe(200);
    f.child().kill("SIGTERM");
    while (!taker.listening) {
      await new Promise<void>(done => {
        taker.once("error", () => setTimeout(done, 1)); // Retry each millisecond until the service has closed its port.
        taker.listen(f.port, "127.0.0.1", done);
      });
      taker.removeAllListeners("error");
    }
    expect(f.child().exitCode, "the stopping process must still be alive for this case").toBeNull();
    expect(await f.invoke("service-status")).toBe(1);
    expect(await f.invoke("unlock")).toBe(1);
    expect(seen).toEqual([]);
    expect(f.err.text).toContain("no unlock credential was sent");
  } finally {
    abort.abort(); await reader.cancel().catch(() => undefined);
    taker.closeAllConnections(); await new Promise<void>(done => taker.close(() => done()));
  }
}, TEST_TIMEOUT);

it("a service whose pid is gone after the health answer is not reported as running", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const exec = f.ctx.execFileFn!;
  let prints = 0;
  f.ctx.execFileFn = (command, args) => {
    const result = exec(command, args);
    // Status reads launchd twice before the HTTP answer; the third read follows it.
    return args[0] === "print" && ++prints > 2 ? { ...result, stdout: result.stdout.replace(/pid = \d+\n/, "") } : result;
  };
  f.out.text = "";
  expect(await f.invoke("service-status")).toBe(1);
  expect(prints).toBeGreaterThan(2);
  expect(f.out.text).toContain("HTTP not verified");
}, TEST_TIMEOUT);

it("status without a plist does not direct the operator to an absent startup log", async () => {
  const f = await fixture();
  expect(await f.invoke("service-status")).toBe(1);
  expect(f.out.text).toContain("not installed");
  expect(f.out.text).not.toContain("No recorded reason");
}, TEST_TIMEOUT);


it("a foreign unreadable digest is a permanent credential-damaged refusal through the service child", async () => {
  const f = await fixture(false, true);
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  await reap(f.child());
  const preload = join(f.root, "foreign-credential.cjs");
  fs.writeFileSync(preload, `const fs = require("node:fs");
const open = fs.openSync, lstat = fs.lstatSync;
fs.openSync = function(path, ...args) {
  if (String(path).endsWith("/operator.sha256")) throw Object.assign(new Error("fixture permission denied"), { code: "EACCES" });
  return open.call(this, path, ...args);
};
fs.lstatSync = function(path, ...args) {
  const info = lstat.call(this, path, ...args);
  if (String(path).endsWith("/operator.sha256")) Object.defineProperty(info, "uid", { value: process.geteuid() + 1 });
  return info;
};
require("node:module").syncBuiltinESMExports();
`);
  f.setChildEnv({ NODE_OPTIONS: `--require=${preload}` }); f.startChild();
  expect((await once(f.child(), "exit"))[0]).toBe(0);
  expect(JSON.parse(fs.readFileSync(dashboardServiceStatePath(f.fortress), "utf8")).reason).toBe("credential-damaged");
}, TEST_TIMEOUT);


it.each(["install-service", "service-status", "rotate-token", "unlock", "uninstall-service"].flatMap(verb =>
  ["top-level", "local", "environment"].map(selection => [verb, selection] as const)))
("keeps installed identity for %s with a different %s selection", async (verb, selection) => {
  const f = await fixture();
  expect(await installThroughCli(f), f.err.text).toBe(0);
  const other = join(f.home, "other-fortress");
  fs.mkdirSync(other, { mode: 0o700 });
  const before = snapshot(f.home);
  const pid = f.child().pid;
  const exec = vi.fn(f.ctx.execFileFn!); f.ctx.execFileFn = exec;
  f.ctx.readOperatorToken = vi.fn(async () => f.token());
  f.ctx.readUnlockCredential = vi.fn(async () => PASSPHRASE);
  f.err.text = "";
  expect(await installThroughCli(f, verb, selection === "top-level" ? { topLevel: other } : selection === "local" ? { local: other } : { env: other })).toBe(1);
  expect(f.err.text).toContain("Dashboard fortress mismatch:");
  for (const fortress of [other, f.fortress]) expect(f.err.text).toContain(fortress);
  expect(exec).not.toHaveBeenCalled();
  expect(f.ctx.readOperatorToken).not.toHaveBeenCalled();
  expect(f.ctx.readUnlockCredential).not.toHaveBeenCalled();
  expect(snapshot(f.home)).toEqual(before);
  expect(f.child().pid).toBe(pid);
  expect(f.child().exitCode).toBeNull();
}, TEST_TIMEOUT);

it.each([undefined, ""])("uses the installed fortress when the public command has no selection and environment %s", async env => {
  const f = await fixture();
  expect(await installThroughCli(f), f.err.text).toBe(0);
  expect(await installThroughCli(f, "service-status", { env }), f.err.text).toBe(0);
  expect(f.out.text).toContain(f.fortress);
}, TEST_TIMEOUT);

it("boots the public service command with the fixture observation", async () => {
  const f = await fixture();
  const cli = join(f.root, "fixture-observer-cli.mjs");
  fs.writeFileSync(cli, `
if (process.env.SANCTUARY_DASHBOARD_TEST_OBSERVER !== "1") throw new Error("Fixture observation marker is required");
const { register } = await import(${JSON.stringify(resolve("node_modules/tsx/dist/esm/api/index.mjs"))});
register();
const { dashboardTrustAnchorObserver } = await import(${JSON.stringify(resolve("src/dashboard/trust-anchor-observer.ts"))});
if (dashboardTrustAnchorObserver()() !== "unknown") throw new Error("Fixture observation is required");
await import(${JSON.stringify(resolve("src/cli.ts"))});
`);
  f.ctx.stableRuntime = () => ({ ok: true, node: process.execPath, cli, nodeVersion: process.versions.node });
  expect(await installThroughCli(f), f.err.text + f.logs()).toBe(0);
  expect((await f.request("/api/pending", "fixture-wrong-credential", "GET")).status).toBe(401);
}, TEST_TIMEOUT);

it.each(["unchanged", "configured", "older-record", "unexpected-acceptance"])("proves a reused saved credential after bootstrap with %s state", async change => {
  const f = await fixture();
  expect(await installThroughCli(f), f.err.text).toBe(0);
  const token = f.token();
  const exec = f.ctx.execFileFn!;
  exec("launchctl", ["bootout", "fixture"]); await reap(f.child());
  if (change === "unexpected-acceptance") {
    const preload = join(f.root, "fixture-pending-response.cjs");
    fs.writeFileSync(preload, `const { Server } = require("node:http");
const emit = Server.prototype.emit;
Server.prototype.emit = function(event, ...args) {
  if (event === "request" && args[0].url === "/api/pending") { args[1].writeHead(200); args[1].end("{}"); return true; }
  return emit.call(this, event, ...args);
};
`);
    f.setChildEnv({ NODE_OPTIONS: `--require=${preload}` });
  }
  f.ctx.execFileFn = (command, args) => {
    if (args[0] === "bootstrap" && change === "configured") fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: { auth_token: "fixture-changed-at-boot" } }));
    const result = exec(command, args);
    if (args[0] === "print" && change === "older-record") {
      const path = dashboardServiceStatePath(f.fortress);
      const state = JSON.parse(fs.readFileSync(path, "utf8"));
      delete state.savedCredentialFingerprint;
      fs.writeFileSync(path, JSON.stringify(state));
    }
    return result;
  };
  f.out.text = ""; f.err.text = "";
  expect(await installThroughCli(f), f.err.text).toBe(change === "unchanged" ? 0 : 1);
  if (change === "unchanged") {
    expect((await f.request("/api/pending", token, "GET")).status).toBe(200);
    expect((await f.request("/api/pending", "fixture-wrong-credential", "GET")).status).toBe(401);
    expect(f.out.text).toContain("installed and answering");
  } else {
    expect(f.err.text).toContain("credential is not in force");
    expect(f.out.text).not.toContain("installed and answering");
  }
}, TEST_TIMEOUT);


it.each(["minted", "configured"])("requires selective credential acceptance on a %s first install", async kind => {
  const f = await fixture();
  if (kind === "configured") fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: { auth_token: "fixture-configured-token" } }));
  const preload = join(f.root, "fixture-pending-response.cjs");
  fs.writeFileSync(preload, `const { Server } = require("node:http");
const emit = Server.prototype.emit;
Server.prototype.emit = function(event, ...args) {
  if (event === "request" && args[0].url === "/api/pending") { args[1].writeHead(200); args[1].end("{}"); return true; }
  return emit.call(this, event, ...args);
};
`);
  f.setChildEnv({ NODE_OPTIONS: `--require=${preload}` });
  expect(await installThroughCli(f)).toBe(1);
  expect(f.err.text).toContain("credential is not in force");
  expect(f.out.text).not.toContain("installed and answering");
}, TEST_TIMEOUT);

it.each(["install-service", "service-status", "rotate-token", "unlock", "uninstall-service"])
("requires consistent explicit selections for %s", async verb => {
  const f = await fixture();
  expect(await installThroughCli(f), f.err.text).toBe(0);
  const other = join(f.home, "other-fortress");
  const before = snapshot(f.home);
  const exec = vi.fn(f.ctx.execFileFn!); f.ctx.execFileFn = exec;
  f.ctx.readOperatorToken = vi.fn(async () => f.token());
  f.ctx.readUnlockCredential = vi.fn(async () => PASSPHRASE);
  f.err.text = "";
  expect(await installThroughCli(f, verb, { topLevel: other, local: f.fortress })).toBe(1);
  expect(f.err.text).toContain("Dashboard fortress selections conflict:");
  for (const fortress of [other, f.fortress]) expect(f.err.text).toContain(fortress);
  expect(exec).not.toHaveBeenCalled();
  expect(f.ctx.readOperatorToken).not.toHaveBeenCalled();
  expect(f.ctx.readUnlockCredential).not.toHaveBeenCalled();
  expect(snapshot(f.home)).toEqual(before);
  expect(f.child().exitCode).toBeNull();
}, TEST_TIMEOUT);

it("names the environment source for a relative fortress selection", async () => {
  const f = await fixture();
  const before = snapshot(f.home);
  expect(await installThroughCli(f, "service-status", { env: "relative-fortress" })).toBe(1);
  expect(f.err.text).toContain("from SANCTUARY_STORAGE_PATH must be an absolute path");
  expect(snapshot(f.home)).toEqual(before);
}, TEST_TIMEOUT);


it("fences a child with only stdio options", async () => {
  const descendant = securitySelectionProbe({ stdio: "ignore" });
  expect(descendant.status, descendant.stderr).toBe(0);
});

it.each([
  { local: "", env: "/absolute-fixture" },
  { local: "" },
  { topLevel: "relative-fixture" },
])("names the command-line source for selection %j", async selection => {
  const f = await fixture();
  const before = snapshot(f.home);
  expect(await installThroughCli(f, "service-status", selection)).toBe(selection.local === "" ? 2 : 1);
  expect(f.err.text).toContain(selection.local === "" ? "--fortress requires a value" : "from --fortress must be an absolute path");
  expect(f.err.text).not.toContain("from SANCTUARY_STORAGE_PATH");
  expect(snapshot(f.home)).toEqual(before);
}, TEST_TIMEOUT);

it("retains the dashboard refusal reason in general uninstall", async () => {
  const f = await fixture();
  expect(await f.invoke("install-service"), f.err.text).toBe(0);
  f.ctx.env = { HOME: f.home, SANCTUARY_STORAGE_PATH: join(f.root, "other-fortress") };
  const before = snapshot(f.home);
  const { runUninstallCommand } = await import("../../src/cli/uninstall.js");
  const { removeDashboardForUninstall } = await import("../../src/cli/dashboard-service.js");
  const code = await runUninstallCommand({ argv: ["--fortress", f.fortress], platform: "darwin", out: f.out, err: f.err,
    ops: { uninstallDashboardService: () => removeDashboardForUninstall(f.fortress, f.ctx),
      disarm: async () => "corroborated_off", uninstallHarnessDaemon: async () => {},
      scrubProvisionedEgressRules: async () => ({ removedRuleIds: [], reloadOk: true }),
      bootServiceStatus: async () => "absent", globalPinStatus: async () => "absent", systemExtensionStatus: async () => "absent" } });
  expect(code).toBe(1);
  expect(f.out.text).toContain("Dashboard fortress selections conflict:");
  expect(f.out.text).toContain("SANCTUARY_STORAGE_PATH");
  expect(snapshot(f.home)).toEqual(before);
}, TEST_TIMEOUT);
