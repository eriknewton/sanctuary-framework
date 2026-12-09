import { createRequire } from "node:module";
import { dashboardSecurityShim } from "./helpers/dashboard-security-shim.js";
import { tmpdir } from "node:os";
/** Credential propagation through the actual standalone composition root and its HTTP consumers. */
import * as fs from "node:fs";
import { join, resolve, dirname } from "node:path";
import { createServer } from "node:net";
import { afterEach, describe, expect, it, vi } from "vitest";
import { startStandaloneDashboard } from "../src/dashboard-standalone.js";
import { establishMaster } from "../src/core/master-custody.js";
import { FilesystemStorage } from "../src/storage/filesystem.js";
import * as credentialStore from "../src/cli/dashboard-credential.js";
import { dashboardCredentialPath, mintDashboardToken, writeDashboardCredential } from "../src/cli/dashboard-credential.js";
import { IdentityManager } from "../src/cognitive/tools.js";
import { createIdentity } from "../src/core/identity.js";
import { derivePurposeKey } from "../src/core/key-derivation.js";
import type { DashboardApprovalChannel } from "../src/principal-policy/dashboard.js";

const PASSPHRASE = "service-auth-fixture-passphrase";
const roots: string[] = [];
const dashboards: DashboardApprovalChannel[] = [];
const shims: ReturnType<typeof dashboardSecurityShim>[] = [];
afterEach(async () => {
  try { for (const dashboard of dashboards.splice(0)) await dashboard.stop(); }
  finally {
    try { for (const shim of shims.splice(0)) shim.check(); }
    finally { vi.restoreAllMocks(); vi.unstubAllEnvs(); for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true }); }
  }
});
async function fixture(keychainKey?: Uint8Array) {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "dash-auth-"))); roots.push(root);
  const shim = dashboardSecurityShim(root);
  shims.push(shim);
  for (const [key, value] of Object.entries(shim.env({}))) if (value !== undefined) vi.stubEnv(key, value);
  const fortress = join(root, "fortress"); fs.mkdirSync(fortress, { mode: 0o700 });
  vi.stubEnv("HOME", root); vi.stubEnv("SANCTUARY_STORAGE_PATH", fortress); vi.stubEnv("SANCTUARY_DASHBOARD_AUTH_TOKEN", ""); vi.stubEnv("SANCTUARY_PASSPHRASE", "");
  const storage = new FilesystemStorage(join(fortress, "state"));
  const custody = await establishMaster({ storage, passphrase: PASSPHRASE, keychainKey, firstRun: { installMode: "headless", mintRecoveryKey: false }, storagePathHint: fortress });
  try {
    const key = derivePurposeKey(custody.masterKey, "identity-encryption");
    const writes: Promise<unknown>[] = [], write = storage.write.bind(storage);
    const spy = vi.spyOn(storage, "write").mockImplementation((...args) => { const pending = write(...args); writes.push(pending); return pending; });
    try {
      const identities = new IdentityManager(storage, custody.masterKey); await identities.load();
      await identities.save(createIdentity("service-test", key, "passphrase").storedIdentity);
    } finally { await Promise.all(writes); spy.mockRestore(); key.fill(0); }
  } finally { custody.masterKey.fill(0); await custody.masterWriteBarrier?.release(); }
  fs.mkdirSync(dirname(dashboardCredentialPath(fortress)), { mode: 0o700 });
  const token = mintDashboardToken(); writeDashboardCredential(fortress, token);
  const hash = fs.readFileSync(dashboardCredentialPath(fortress), "utf8");
  const probe = createServer();
  let port: number;
  try { await new Promise<void>(done => probe.listen(0, "127.0.0.1", done)); port = (probe.address() as { port: number }).port; }
  finally { await new Promise<void>(done => probe.close(() => done())); }
  const boot = async (extra: Parameters<typeof startStandaloneDashboard>[0] = {}) => {
    const dashboard = await startStandaloneDashboard({ storagePath: fortress, port, distressPort: 0, host: "127.0.0.1", allowPark: true, noOpen: true, serviceMode: true, ...extra });
    dashboards.push(dashboard); return dashboard;
  };
  const request = (path: string, bearer: string, method = "GET") => fetch(`http://127.0.0.1:${port}${path}`, { method, headers: { Authorization: `Bearer ${bearer}` }, ...(method === "GET" ? {} : { body: "{}" }), signal: AbortSignal.timeout(2000) });
  return { root, fortress, port, token, hash, boot, request };
}

// Every operator-auth route family reached from the standalone dispatcher. The v1 federation
// session ceremony uses its own signed credentials and is intentionally not an operator bearer gate.
const ROUTE_FAMILIES = [
  ["session", "/auth/session", "POST"], ["unlock", "/api/unlock", "POST"],
  ["legacy", "/api/pending", "GET"], ["approvals", "/api/approve/fixture", "POST"],
  ["fleet", "/api/fleet/activate", "POST"], ["posture", "/api/posture/home", "GET"],
  ["hub", "/api/hub/inbox", "GET"], ["identities", "/api/identities", "GET"],
  ["intelligence", "/api/hub/intelligence", "GET"], ["console", "/api/console/status", "GET"],
  ["anomaly", "/api/anomaly", "GET"], ["english-policy", "/api/policy/current", "GET"],
  ["pii", "/api/query-anonymity/pii", "GET"], ["query-anonymity", "/api/query-anonymity/status", "GET"],
  ["sentinel", "/api/sentinels", "GET"], ["auto-trigger", "/api/auto-trigger", "GET"],
  ["honeypot", "/api/honeypot", "GET"], ["approval-inbox", "/api/approval-inbox", "GET"],
  ["unified-inbox", "/api/inbox/unified", "GET"], ["retention", "/api/inbox/retention", "GET"],
  ["local", "/api/local/tasks", "GET"], ["distress", "/api/distress", "GET"],
  ["coordination", "/api/coordination", "GET"], ["recognition", "/api/hub/recognition/did-web", "GET"],
] as const;

describe("standalone service credential", () => {
  it("refuses the stored hash across the complete operator route-family table after real unlocked boot", async () => {
    const f = await fixture(); await f.boot({ passphrase: PASSPHRASE });
    expect((await f.request("/auth/session", f.token, "POST")).status).toBe(200);
    for (const [family, path, method] of ROUTE_FAMILIES) {
      const response = await f.request(path, f.hash, method);
      expect(response.status, `${family}: ${path}`).toBe(401);
    }
  }, 60_000);

  it.each(["option", "environment", "config"])("preserves explicit %s token precedence over the stored hash", async source => {
    const f = await fixture(); const raw = "explicit-operator-token";
    if (source === "environment") vi.stubEnv("SANCTUARY_DASHBOARD_AUTH_TOKEN", raw);
    if (source === "config") fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: { auth_token: raw } }));
    await f.boot(source === "option" ? { authToken: raw } : {});
    expect((await f.request("/auth/session", raw, "POST")).status).toBe(200);
    expect((await f.request("/auth/session", f.token, "POST")).status).toBe(401);
    expect((await f.request("/auth/session", f.hash, "POST")).status).toBe(401);
  }, 60_000);

  it("preserves auto minting for an interactive start even with a saved hash", async () => {
    const f = await fixture(); const output = vi.spyOn(console, "error").mockImplementation(() => {});
    await f.boot({ authToken: "auto", serviceMode: false });
    const raw = /Operator token: ([a-f0-9]{64})/.exec(output.mock.calls.map(call => call.join(" ")).join("\n"))![1]!;
    expect((await f.request("/auth/session", raw, "POST")).status).toBe(200);
    expect((await f.request("/auth/session", f.token, "POST")).status).toBe(401);
  }, 60_000);

  it("refuses a wrong owner during standalone service admission", async () => {
    const f = await fixture(); const uid = process.geteuid!();
    vi.spyOn(process, "geteuid").mockReturnValue(uid + 1); // Model a file owned by a different principal without chown privileges.
    await expect(f.boot()).rejects.toThrow(/credential.*damaged|unsafe/i);
  }, 60_000);

  it("never mints or starts when the saved service credential is missing", async () => {
    const f = await fixture(); fs.unlinkSync(dashboardCredentialPath(f.fortress));
    await expect(f.boot()).rejects.toThrow(/credential is missing/i);
    expect(fs.existsSync(dashboardCredentialPath(f.fortress))).toBe(false);
  }, 60_000);

  it("never prints a token or fragment from parked or unlocked service boot", async () => {
    const f = await fixture(); const output = vi.spyOn(console, "error").mockImplementation(() => {});
    const writes = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    const parked = await f.boot(); await parked.stop(); dashboards.splice(dashboards.indexOf(parked), 1);
    const unlocked = await f.boot({ passphrase: PASSPHRASE });
    await unlocked.stop(); dashboards.splice(dashboards.indexOf(unlocked), 1);
    await f.boot({ authToken: f.token });
    const text = [...output.mock.calls, ...writes.mock.calls].map(call => call.join(" ")).join("\n");
    expect(text).not.toContain("Auth token:"); expect(text).not.toContain("Operator token:");
    for (const value of [f.token, f.token.slice(0, 4), f.token.slice(-4)]) expect(text).not.toContain(value);
  }, 60_000);
});

it.each(["valid", "damaged", "foreign"])("hand starts ignore a %s service credential", async kind => {
  const f = await fixture();
  if (kind === "damaged") fs.writeFileSync(dashboardCredentialPath(f.fortress), "!".repeat(64));
  if (kind === "foreign") vi.spyOn(process, "geteuid").mockReturnValue(process.geteuid!() + 1);
  const read = vi.spyOn(credentialStore, "readDashboardCredential");
  await f.boot({ serviceMode: false, authToken: "hand-token", passphrase: PASSPHRASE });
  expect(read).not.toHaveBeenCalled();
  expect((await f.request("/auth/session", "hand-token", "POST")).status).toBe(200);
  expect((await f.request("/auth/session", f.token, "POST")).status).toBe(401);
}, 60_000);

it("a stored hash cannot log in to the legacy browser shell", async () => {
  const f = await fixture(); await f.boot();
  expect(await (await f.request("/v1.0", f.hash)).text()).toContain('id="login-form"');
  expect(await (await f.request("/v1.0", f.token)).text()).not.toContain('id="login-form"');
}, 60_000);

it.each(["legacy", "multi"])("the exported %s server boot also refuses a hash presented as its operator token", async kind => {
  const f = await fixture();
  const { OperatorCredential } = await import("../src/http/operator-credential.js");
  const credential = OperatorCredential.fromHash(f.hash);
  const handle = kind === "multi"
    ? await (await import("../src/dashboard/multi-server.js")).startMultiDashboardServer({ port: 0, authToken: credential, home: dirname(f.fortress), discoveryRoot: f.fortress })
    : await (await import("../src/dashboard/index.js")).startDashboard({ port: 0, authToken: credential, mode: "standalone", serverVersion: "test" });
  try {
    for (const path of kind === "multi" ? ["/", "/api/health", "/api/agents"] : ["/api/snapshot", "/auth/session"]) {
      const method = path === "/auth/session" ? "POST" : "GET";
      const bad = await fetch(handle.url + path, { method, headers: { Authorization: `Bearer ${f.hash}` } });
      expect(bad.status, path).toBe(401);
      const good = await fetch(handle.url + path, { method, headers: { Authorization: `Bearer ${f.token}` } });
      expect(good.status, path).not.toBe(401);
    }
  } finally { await handle.stop(); }
}, 60_000);

it("refuses a credential inode owned by another principal even when the parent is correct", async () => {
  const f = await fixture();
  const original = credentialStore.readDashboardCredential;
  const io = { ...fs, fstatSync: ((fd: number) => {
    const st = fs.fstatSync(fd); Object.defineProperty(st, "uid", { value: process.geteuid!() + 1 }); return st;
  }) as typeof fs.fstatSync };
  vi.spyOn(credentialStore, "readDashboardCredential").mockImplementation((fortress, uid) => original(fortress, uid, io));
  await expect(f.boot()).rejects.toThrow(/credential.*damaged|unsafe/i);
}, 60_000);

it("service and hand starts agree on every tokenless loopback route family, with operator-only decisions, details and unlock", async () => {
  const f = await fixture();
  const routes = [...ROUTE_FAMILIES, ["approval-details", "/api/pending", "GET"], ["deny", "/api/deny/fixture", "POST"], ["readiness", "/api/readiness", "GET"], ["badge", "/api/posture/castle-wall", "GET"]] as const;
  const statuses: number[][] = [];
  for (const serviceMode of [false, true]) {
    const dashboard = await f.boot({ serviceMode, authToken: f.token, passphrase: PASSPHRASE });
    try {
      const row: number[] = [];
      for (const [, path, method] of routes) {
        const response = await fetch(`http://127.0.0.1:${f.port}${path}`, { method, ...(method === "GET" ? {} : { body: "{}" }) });
        row.push(response.status);
        await response.arrayBuffer();
      }
      statuses.push(row);
    } finally { await dashboard.stop(); dashboards.splice(dashboards.indexOf(dashboard), 1); }
  }
  expect(statuses[1]).toEqual(statuses[0]);
  for (const family of ["approvals", "deny", "approval-details", "unlock"]) expect(statuses[1]![routes.findIndex(route => route[0] === family)], family).toBe(401);
}, 60_000);

it("a managed boot without custody refuses before initializing state", async () => {
  const f = await fixture();
  fs.rmSync(join(f.fortress, "state"), { recursive: true });
  const before = fs.readdirSync(f.fortress);
  await expect(f.boot({ passphrase: PASSPHRASE })).rejects.toThrow(/not initialized/);
  expect(fs.readdirSync(f.fortress)).toEqual(before);
  expect(fs.existsSync(join(f.fortress, "state"))).toBe(false);
}, 60_000);

it("in-memory default policy equals the persisted forced-tier policy and freezes every nested field", async () => {
  const f = await fixture();
  const { loadPrincipalPolicy } = await import("../src/principal-policy/loader.js");
  const memory = await loadPrincipalPolicy(f.fortress, { persistMissingDefault: false });
  await loadPrincipalPolicy(f.fortress);
  const disk = await loadPrincipalPolicy(f.fortress);
  expect(memory).toEqual(disk);
  expect(memory.tier1_always_approve).toContain("file_grant");
  for (const policy of [memory, disk]) {
    expect(Object.isFrozen(policy)).toBe(true);
    for (const value of Object.values(policy)) if (typeof value === "object") expect(Object.isFrozen(value)).toBe(true);
  }
});

it("the served root token dialog supplies a credential accepted for a read, an approve and a deny", async () => {
  const f = await fixture();
  const dashboard = await f.boot({ passphrase: PASSPHRASE });
  const page = await fetch(`http://127.0.0.1:${f.port}/`);
  expect(page.status).toBe(200);
  const html = await page.text();
  expect(html).toContain('id="operator-token-dialog"');
  expect(html).toContain("Paste operator token");
  const script = /<script type="module">([\s\S]*?)<\/script>/.exec(html)![1]!;
  const ts = createRequire(import.meta.url)("typescript") as typeof import("typescript");
  const source = ts.createSourceFile("served-client.js", script, ts.ScriptTarget.Latest, true, ts.ScriptKind.JS);
  const names = new Set(["operatorTokenDialogParts", "operatorTokenSendable", "openOperatorTokenDialog", "closeOperatorTokenDialog", "submitOperatorToken"]);
  const functions = source.statements.filter(node => ts.isFunctionDeclaration(node) && node.name && names.has(node.name.text)).map(node => node.getText(source)).join("\n");
  const shape = /const OPERATOR_TOKEN_SHAPE = ([^\n]+);/.exec(script)![1]!;
  const input = { value: "", focus: vi.fn() };
  const error = { hidden: true, textContent: "" };
  const dialog = { open: false, showModal() { this.open = true; }, close() { this.open = false; } };
  const elements: Record<string, unknown> = { "operator-token-dialog": dialog, "operator-token-input": input, "operator-token-error": error };
  const storage = new Map<string, string>();
  const location = { reload: vi.fn() };
  const ui = new Function("document", "sessionStorage", "location", `let TOKEN = ""; const OPERATOR_TOKEN_SHAPE = ${shape}; ${functions}; return { openOperatorTokenDialog, submitOperatorToken };`)(
    { getElementById: (id: string) => elements[id] }, { setItem: (key: string, value: string) => storage.set(key, value) }, location,
  ) as { openOperatorTokenDialog(): void; submitOperatorToken(): void };
  ui.openOperatorTokenDialog();
  expect(dialog.open).toBe(true);
  input.value = f.token;
  ui.submitOperatorToken();
  expect(dialog.open).toBe(false);
  expect(input.value).toBe("");
  expect(location.reload).toHaveBeenCalledOnce();
  expect(storage.get("authToken")).toBe(f.token);
  const entered = storage.get("authToken")!;
  for (const decision of ["approve", "deny"] as const) {
    const pending = dashboard.requestApproval({ operation: `page-dialog-${decision}`, tier: 1, reason: "served-page test", context: {}, timestamp: new Date().toISOString() });
    try {
      let id: string | undefined;
      for (let attempt = 0; attempt < 50 && !id; attempt++) {
        const response = await f.request("/api/pending", entered);
        expect(response.status).toBe(200);
        const rows = await response.json() as Array<{ id: string; operation: string }>;
        id = rows.find(row => row.operation === `page-dialog-${decision}`)?.id;
        if (!id) await new Promise(done => setTimeout(done, 20));
      }
      expect(id).toBeTruthy();
      expect((await f.request(`/api/${decision}/${id}`, entered, "POST")).status).toBe(200);
      expect((await pending).decision).toBe(decision);
    } finally {
      // Stop settles any pending approval if an assertion fails before its decision POST.
      if (!storage.has("authToken")) await dashboard.stop();
    }
  }
}, 60_000);

it("a malformed saved service credential cannot fall back to an unauthenticated boot", async () => {
  const f = await fixture();
  fs.writeFileSync(dashboardCredentialPath(f.fortress), "malformed");
  await expect(f.boot()).rejects.toThrow(/credential.*damaged/);
}, 60_000);

it("configured-token service boot also refuses an unsafe status directory", async () => {
  const f = await fixture();
  fs.chmodSync(dirname(dashboardCredentialPath(f.fortress)), 0o755);
  await expect(f.boot({ authToken: f.token })).rejects.toThrow(/credential.*damaged/);
  expect(fs.existsSync(join(dirname(dashboardCredentialPath(f.fortress)), "status.json"))).toBe(false);
}, 60_000);

it.each(["rejected", "unreadable", "absent", "accepted"].flatMap(key => ["rejected", "unreadable", "absent", "accepted"].map(saved => [key, saved])))("service custody sources key=%s saved=%s distinguish rejection from unreadability", async (key, saved) => {
  const factor = Buffer.alloc(32, 1); // The enrolled factor has 256 bits.
  const f = await fixture(key === "accepted" ? factor : undefined);
  const options: Parameters<typeof startStandaloneDashboard>[0] = {
    __testReadKeychainCustody: async () => key === "unreadable" ? { status: "unreachable" as const, service: "fixture" } : key === "absent" ? { status: "not-found" as const, service: "fixture" } : { status: "found" as const, service: "fixture", key: Buffer.alloc(32, 1) }, // A custody factor is 256 bits.
    __testReadStoredPassphrase: async () => {
      if (saved === "unreadable") throw new Error("fixture read unavailable");
      return saved === "absent" ? null : { value: saved === "accepted" ? PASSPHRASE : "rejected-fixture-passphrase", source: "fallback-file" as const, location: "fixture" };
    },
  };
  const refusal = key !== "accepted" && saved !== "accepted" && key !== "unreadable" && saved !== "unreadable" && (key === "rejected" || saved === "rejected");
  if (refusal) await expect(f.boot(options)).rejects.toMatchObject({ reason: "unlock-credential-wrong" });
  else {
    await f.boot(options);
    const { readDashboardServiceState } = await import("../src/cli/dashboard-service-state.js");
    expect(readDashboardServiceState(f.fortress, process.geteuid!())?.locked).toBe(key !== "accepted" && saved !== "accepted");
  }
}, 60_000);

it("a transient saved credential read error stays restartable", async () => {
  const f = await fixture();
  vi.spyOn(credentialStore, "readDashboardCredential").mockImplementation(() => { throw Object.assign(new Error("temporary read failure"), { code: "EIO" }); });
  await expect(f.boot()).rejects.toMatchObject({ message: "temporary read failure" });
}, 60_000);


it("public status and install token proofs leave browser sessions unchanged, also with a long approval list", async () => {
  const f = await fixture();
  fs.writeFileSync(join(f.fortress, "sanctuary.json"), JSON.stringify({ dashboard: { auth_token: f.token } }));
  const dashboard = await f.boot();
  const { runDashboardServiceCommand } = await import("../src/cli/dashboard-service.js");
  const { generateDashboardLaunchAgentPlist, DASHBOARD_LAUNCHAGENT_LABEL } = await import("../src/cli/dashboard-launchagent.js");
  const { Writable } = await import("node:stream");
  const args = [process.execPath, join(f.root, "cli.js"), "dashboard", "--service-managed", "--fortress", f.fortress, "--port", String(f.port), "--host", "127.0.0.1", "--allow-park", "--no-open"];
  const agents = join(f.root, "Library", "LaunchAgents"); fs.mkdirSync(agents, { recursive: true });
  fs.writeFileSync(join(agents, `${DASHBOARD_LAUNCHAGENT_LABEL}.plist`), generateDashboardLaunchAgentPlist({ programArguments: args, fortressPath: f.fortress, nodeBinDir: dirname(process.execPath), extraEnv: [["HOME", f.root]] }));
  const socketRoot = fs.mkdtempSync(join(process.env.SANCTUARY_TEST_SOCKET_PARENT ?? "/tmp", "ds-")); roots.push(socketRoot);
  let output = "";
  const sink = new Writable({ write(chunk, _encoding, done) { output += String(chunk); done(); } });
  const sessions = (dashboard as unknown as { sessions: Map<string, unknown> }).sessions;
  expect((await f.request("/auth/session", f.token, "POST")).status).toBe(200);
  const before = [...sessions.keys()];
  const pending = (dashboard as unknown as { pending: Map<string, unknown> }).pending;
  // Twice the sixteen-KiB bound on health and unlock answers: the proof must not depend on the size of this list.
  pending.set("long", { id: "long", request: { operation: "state_export", context: { note: "x".repeat(2 * 16 * 1024) } } });
  for (const verb of ["service-status", "install-service"] as const) {
    expect(await runDashboardServiceCommand(verb, ["--fortress", f.fortress, "--port", String(f.port)], {
      home: f.root, env: {}, platform: "darwin", euid: process.geteuid!(), out: sink, err: sink, lockRuntimeRoot: socketRoot,
      execFileFn: (_command, argv) => {
        expect(argv[0]).toBe("print");
        return { code: 0, stderr: "", stdout: `service = {\npid = ${process.pid}\narguments = {\n${args.map(arg => JSON.stringify(arg)).join("\n")}\n}\n}\n` };
      },
    }), output).toBe(0);
    expect([...sessions.keys()]).toEqual(before);
  }
  pending.delete("long");
}, 60_000);

it.each(["written", "removed"])("a stopping service has its health record %s before the port is free", async kind => {
  const state = await import("../src/cli/dashboard-service-state.js");
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "stopping-"))); roots.push(root);
  const path = state.dashboardServiceStatePath(root);
  fs.mkdirSync(dirname(path), { mode: 0o700 });
  state.publishDashboardServiceState(root, false, "configured");
  // A full disk refuses the replacement record; removing the old one still works.
  const full = { ...fs, openSync: () => { throw Object.assign(new Error("fixture full disk"), { code: "ENOSPC" }); } } as unknown as typeof fs;
  state.markDashboardServiceStopping(root, kind === "removed" ? full : fs);
  const after = state.readDashboardServiceState(root, process.geteuid!());
  if (kind === "removed") expect(after).toBeUndefined();
  else expect(after).toMatchObject({ pid: process.pid, stopping: true, credentialSource: "configured" });
  // A record of another process is that process's evidence and stays as it is.
  const foreign = JSON.stringify({ pid: process.pid + 1, instance: "other", fortress: root, locked: false });
  fs.writeFileSync(path, foreign, { mode: 0o600 });
  state.markDashboardServiceStopping(root);
  expect(fs.readFileSync(path, "utf8")).toBe(foreign);
});

it("a late write failure of a stopping service keeps the record of the process that followed", async () => {
  const state = await import("../src/cli/dashboard-service-state.js");
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "stopping-"))); roots.push(root);
  const path = state.dashboardServiceStatePath(root);
  fs.mkdirSync(dirname(path), { mode: 0o700 });
  state.publishDashboardServiceState(root, false, "configured");
  const next = JSON.stringify({ pid: process.pid + 1, instance: "next", fortress: root, locked: true });
  // The next process publishes right after this one's rename, and then the folder sync of this one fails.
  const late = { ...fs,
    renameSync: (from: string, to: string) => { fs.renameSync(from, to); fs.writeFileSync(to, next); },
    openSync: (target: string, ...rest: [number, number?]) => { if (target === dirname(path)) throw Object.assign(new Error("fixture sync failure"), { code: "EIO" }); return fs.openSync(target, ...rest); },
  } as unknown as typeof fs;
  expect(() => state.markDashboardServiceStopping(root, late)).not.toThrow();
  expect(fs.readFileSync(path, "utf8")).toBe(next);
});
