/** The service command boots the built production CLI with the plist's argument vector. */
import * as fs from "node:fs";
import { join, resolve } from "node:path";
import { createHash } from "node:crypto";
import { createServer } from "node:net";
import { spawn, spawnSync, type ChildProcess } from "node:child_process";
import { once } from "node:events";
import { Writable } from "node:stream";
import { afterEach, describe, expect, it, vi } from "vitest";
import { establishMaster } from "../../src/core/master-custody.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import { runDashboardServiceCommand, type DashboardServiceContext } from "../../src/cli/dashboard-service.js";
import { DASHBOARD_LAUNCHAGENT_LABEL, dashboardLaunchAgentWellFormed } from "../../src/cli/dashboard-launchagent.js";
import { plistProgramArguments } from "../../src/cli/castle-wall-full-agent.js";
import { dashboardCredentialPath } from "../../src/cli/dashboard-credential.js";

const TEST_TIMEOUT = 60_000; // Includes real bundled CLI startup and child teardown.
const PASSPHRASE = "dashboard-service-test-only-custody";
class Capture extends Writable {
  text = "";
  override _write(chunk: unknown, _encoding: BufferEncoding, callback: () => void) { this.text += String(chunk); callback(); }
}
const roots: string[] = [];
const children: ChildProcess[] = [];
async function reap(child: ChildProcess) {
  if (child.exitCode !== null || child.signalCode !== null) return;
  const exited = once(child, "exit"); child.kill("SIGKILL"); await exited;
}
afterEach(async () => {
  for (const child of children.splice(0)) await reap(child);
  for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
});
async function freePort() {
  const server = createServer();
  try {
    await new Promise<void>(done => server.listen(0, "127.0.0.1", done));
    return (server.address() as { port: number }).port;
  } finally { await new Promise<void>(done => server.close(() => done())); }
}
function decode(value: string) { return value.replaceAll("&lt;", "<").replaceAll("&gt;", ">").replaceAll("&quot;", '"').replaceAll("&apos;", "'").replaceAll("&amp;", "&"); }
async function fixture() {
  const parent = resolve("../result");
  const root = fs.mkdtempSync(join(parent, "dashboard-service-test-")); roots.push(root);
  const home = join(root, "home"), fortress = join(home, "fortress");
  fs.mkdirSync(fortress, { recursive: true, mode: 0o700 });
  const custody = await establishMaster({ storage: new FilesystemStorage(join(fortress, "state")), passphrase: PASSPHRASE, firstRun: { installMode: "headless", mintRecoveryKey: false }, storagePathHint: fortress });
  custody.masterKey.fill(0); await custody.masterWriteBarrier?.release();
  const port = await freePort();
  const plistPath = join(home, "Library", "LaunchAgents", `${DASHBOARD_LAUNCHAGENT_LABEL}.plist`);
  const out = new Capture(), err = new Capture();
  let loaded = false, child: ChildProcess | undefined, fail = "";
  let pending: Promise<void> | undefined;
  const boot = () => {
    const plist = fs.readFileSync(plistPath, "utf8");
    const args = plistProgramArguments(plist);
    const environmentXml = /<key>EnvironmentVariables<\/key>\s*<dict>([\s\S]*?)<\/dict>/.exec(plist)![1]!;
    const env = Object.fromEntries([...environmentXml.matchAll(/<key>(.*?)<\/key>\s*<string>(.*?)<\/string>/g)].map(match => [decode(match[1]!), decode(match[2]!)]));
    // Exact plist environment, including the pinned installing account home.
    expect(env.HOME).toBe(home);
    const stdout = fs.openSync(join(fortress, "logs", "dashboard.log"), "a");
    const stderr = fs.openSync(join(fortress, "logs", "dashboard.err.log"), "a");
    try { child = spawn(args[0]!, args.slice(1), { env, stdio: ["ignore", stdout, stderr] }); children.push(child); }
    finally { fs.closeSync(stdout); fs.closeSync(stderr); }
  };
  const ctx: DashboardServiceContext = {
    home, env: { HOME: home }, platform: "darwin", euid: process.geteuid!(), isTTY: true, out, err,
    stableRuntime: () => ({ ok: true, node: process.execPath, cli: resolve("dist/cli.js"), nodeVersion: process.versions.node }),
    sleep: async () => { await pending; await new Promise(done => setTimeout(done, 100)); }, // Poll real startup within the bounded test budget.
    execFileFn: (_command, args) => {
      if (args[0] === "print") return loaded ? { code: 0, stderr: "", stdout: `gui/${process.geteuid!()}/${DASHBOARD_LAUNCHAGENT_LABEL} = {\n${child?.pid && child.exitCode === null && child.signalCode === null ? `pid = ${child.pid}\n` : ""}arguments = {\n${plistProgramArguments(fs.readFileSync(plistPath, "utf8")).map(value => JSON.stringify(value)).join("\n")}\n}\nlast exit code = 0\n}\n` } : { code: 113, stdout: "", stderr: "absent" };
      if (args[0] === fail) return { code: 1, stdout: "", stderr: "injected failure" };
      if (args[0] === "bootstrap") { loaded = true; boot(); }
      if (args[0] === "bootout") { loaded = false; if (child) { child.kill("SIGKILL"); } }
      if (args[0] === "kickstart") { pending = (child ? reap(child) : Promise.resolve()).then(boot); }
      return { code: 0, stdout: "", stderr: "" };
    },
  };
  const args = ["--fortress", fortress, "--port", String(port)];
  const invoke = (verb: Parameters<typeof runDashboardServiceCommand>[0], extra: string[] = []) => runDashboardServiceCommand(verb, [...args, ...extra], ctx);
  const token = () => /Operator token: ([a-f0-9]{64})/.exec(out.text)![1]!;
  const logs = () => ["dashboard.log", "dashboard.err.log"].map(name => fs.readFileSync(join(fortress, "logs", name), "utf8")).join("\n");
  const request = (path: string, bearer: string, method = "POST") => fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { Authorization: `Bearer ${bearer}`, "Content-Type": "application/json" }, ...(method === "GET" ? {} : { body: "{}" }), signal: AbortSignal.timeout(2000) });
  return { root, home, fortress, port, out, err, ctx, invoke, token, logs, request, plistPath, setFailure: (value: string) => { fail = value; }, child: () => child!, startChild: boot, restart: async () => { await reap(child!); boot(); for (let n = 0; n < 30; n++) { try { if ((await request("/api/health", "", "GET")).status === 200) return; } catch { /* wait for real boot */ } await ctx.sleep!(100); } throw new Error(logs()); } };
}

// The entry module owns argv parsing; this wrapper supplies only the installer's existing OS seams.
async function installThroughCli(f: Awaited<ReturnType<typeof fixture>>): Promise<number> {
  const argv = process.argv, exitCode = process.exitCode;
  vi.doMock("../../src/cli/dashboard-service.js", async () => {
    const original = await vi.importActual<typeof import("../../src/cli/dashboard-service.js")>("../../src/cli/dashboard-service.js");
    return { ...original, runDashboardServiceCommand: (verb: Parameters<typeof runDashboardServiceCommand>[0], args: string[]) => original.runDashboardServiceCommand(verb, args, f.ctx) };
  });
  vi.stubEnv("HOME", f.home); vi.stubEnv("SANCTUARY_STORAGE_PATH", f.fortress);
  process.argv = [process.execPath, "sanctuary", "dashboard", "install-service", "--fortress", f.fortress, "--port", String(f.port)];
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
  function walk(dir: string) { for (const name of fs.readdirSync(dir)) { const path = join(dir, name), st = fs.lstatSync(path); result[path.slice(root.length)] = `${st.mode}:${st.isFile() ? fs.readFileSync(path).toString("hex") : "directory"}`; if (st.isDirectory()) walk(path); } }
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
    expect(await f.invoke("service-status")).toBe(0);
    expect(f.out.text).toContain("installed; running; locked");
    expect(await f.invoke("uninstall-service")).toBe(0);
    expect(await f.invoke("uninstall-service")).toBe(0);
    expect(fs.existsSync(dashboardCredentialPath(f.fortress))).toBe(false);
    expect(fs.existsSync(join(f.fortress, "state"))).toBe(true);
    expect(fs.existsSync(join(f.fortress, "logs"))).toBe(true);
  }, TEST_TIMEOUT);

  it("rotates a loaded service and verifies new acceptance and old rejection over HTTP", async () => {
    const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
    const old = f.token(); f.ctx.readCurrentToken = async () => old; f.out.text = "";
    expect(await f.invoke("rotate-token"), f.err.text).toBe(0);
    expect((await f.request("/auth/session", f.token())).status).toBe(200);
    expect((await f.request("/auth/session", old)).status).toBe(401);
    expect(f.logs()).not.toContain(f.token());
  }, TEST_TIMEOUT);

  it("keeps a usable known credential when restart fails after rotation publication", async () => {
    const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
    const old = f.token(); f.ctx.readCurrentToken = async () => old; f.out.text = ""; f.setFailure("kickstart");
    expect(await f.invoke("rotate-token")).toBe(1);
    expect((await f.request("/auth/session", old)).status).toBe(200);
    const next = f.token(); await f.restart();
    expect((await f.request("/auth/session", next)).status).toBe(200);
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
    const child = spawn(process.execPath, plistProgramArguments(fs.readFileSync(f.plistPath, "utf8")).slice(1), { env: { HOME: f.home, SANCTUARY_STORAGE_PATH: f.fortress, NODE_ENV: "test" }, stdio: ["ignore", "pipe", "pipe"] }); children.push(child);
    let output = ""; child.stdout!.on("data", chunk => { output += String(chunk); }); child.stderr!.on("data", chunk => { output += String(chunk); });
    const [code] = await once(child, "exit");
    expect(code).not.toBe(0); expect(output).toMatch(/credential/i); expect(output).not.toContain("Operator token:");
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
  const old = f.token(); f.ctx.readCurrentToken = async () => old; f.out.text = "";
  const io = { ...fs }; let fired = false, renamed = false;
  io.writeSync = ((...args: Parameters<typeof fs.writeSync>) => { if (!fired && operation === "writeSync") { fired = true; throw new Error("injected write failure"); } return fs.writeSync(...args); }) as typeof fs.writeSync;
  io.renameSync = (...args) => { if (!fired && operation === "renameSync") { fired = true; throw new Error("injected rename failure"); } fs.renameSync(...args); renamed = true; };
  io.fsyncSync = fd => { if (!fired && renamed && operation === "fsync-after-rename") { fired = true; throw new Error("injected directory sync failure"); } fs.fsyncSync(fd); };
  f.ctx.fs = io;
  expect(await f.invoke("rotate-token")).toBe(1); expect(fired).toBe(true);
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
  f.ctx.readCurrentToken = async () => old;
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
  for (const verb of ["install-service", "service-status", "uninstall-service", "rotate-token"]) {
    const result = spawnSync(process.execPath, [resolve("dist/cli.js"), "dashboard", verb, "--help"], { env: { HOME: f.home, NODE_ENV: "test" }, encoding: "utf8", timeout: 10_000 });
    const admitted = process.platform === "darwin" && process.geteuid!() !== 0;
    expect(result.status, result.stderr).toBe(admitted ? 0 : 1);
    expect(admitted ? result.stdout : result.stderr).toContain(admitted ? verb : "non-root macOS");
  }
  expect(snapshot(f.home)).toEqual(before);
}, TEST_TIMEOUT);

it("bounds launchd log growth on the production service boot", async () => {
  const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
  await reap(f.child());
  const { DASHBOARD_LOG_CAP_BYTES } = await import("../../src/cli/dashboard-service-state.js");
  const log = join(f.fortress, "logs", "dashboard.err.log");
  fs.writeFileSync(log, Buffer.alloc(DASHBOARD_LOG_CAP_BYTES, "x"));
  await f.restart();
  expect(fs.statSync(log).size).toBeLessThanOrEqual(DASHBOARD_LOG_CAP_BYTES);
  expect(fs.readFileSync(log, "utf8")).toContain("Sanctuary");
}, TEST_TIMEOUT);

it("status and uninstall never read token-bearing fortress configuration", async () => {
  const f = await fixture(); expect(await f.invoke("install-service"), f.err.text).toBe(0);
  const configPath = join(f.fortress, "sanctuary.json");
  fs.writeFileSync(configPath, "malformed token-bearing configuration");
  f.ctx.fs = { ...fs, readFileSync: ((path: fs.PathOrFileDescriptor, ...args: unknown[]) => {
    if (path === configPath) throw new Error("Configuration must not be read");
    return Reflect.apply(fs.readFileSync, fs, [path, ...args]);
  }) as typeof fs.readFileSync };
  expect(await f.invoke("service-status"), f.err.text).toBe(0);
  expect(await f.invoke("uninstall-service"), f.err.text).toBe(0);
  expect(fs.readFileSync(configPath, "utf8")).toBe("malformed token-bearing configuration");
}, TEST_TIMEOUT);

it.each(["logs", "plist", "health"])("late install failure at %s restores the original directory", async stage => {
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
  f.ctx.execFileFn = (command, args) => {
    const result = exec(command, args);
    // A live listener with a different launchctl PID must never establish this service's health.
    return stage === "health" && args[0] === "print"
      ? { ...result, stdout: result.stdout.replace(/pid = \d+/, `pid = ${(f.child()?.pid ?? 0) + 1}`) }
      : result;
  };
  expect(await f.invoke("install-service"), f.err.text).toBe(1);
  if (f.child()) await reap(f.child());
  expect(snapshot(f.home)).toEqual(before);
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
