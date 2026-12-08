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
afterEach(async () => {
  try { for (const dashboard of dashboards.splice(0)) await dashboard.stop(); }
  finally { vi.restoreAllMocks(); vi.unstubAllEnvs(); for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true }); }
});
async function fixture() {
  const root = fs.mkdtempSync(join(resolve("../result"), "dashboard-auth-test-")); roots.push(root);
  const fortress = join(root, "fortress"); fs.mkdirSync(fortress, { mode: 0o700 });
  vi.stubEnv("HOME", root); vi.stubEnv("SANCTUARY_STORAGE_PATH", fortress); vi.stubEnv("SANCTUARY_DASHBOARD_AUTH_TOKEN", ""); vi.stubEnv("SANCTUARY_PASSPHRASE", "");
  const storage = new FilesystemStorage(join(fortress, "state"));
  const custody = await establishMaster({ storage, passphrase: PASSPHRASE, firstRun: { installMode: "headless", mintRecoveryKey: false }, storagePathHint: fortress });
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
  return { fortress, token, hash, boot, request };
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
    await expect(f.boot()).rejects.toThrow(/credential directory/i);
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

it.each([undefined, "explicit-configured-token"])("malformed stored credentials refuse boot even with override %s", async authToken => {
  const f = await fixture(); fs.writeFileSync(dashboardCredentialPath(f.fortress), "!".repeat(64));
  await expect(f.boot({ authToken })).rejects.toThrow(/malformed|wrong length/i);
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
  await expect(f.boot()).rejects.toThrow(/owner-owned/);
}, 60_000);
