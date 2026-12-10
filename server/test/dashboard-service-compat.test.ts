// fail-before-exempt: compatibility test that must pass on the code before this change, proving hand starts and the MCP dashboard are unchanged.
/** The same boot vectors are run unchanged on d04a2505 for the compatibility comparison. */
import * as fs from "node:fs";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { createServer } from "node:net";
import { afterEach, expect, it, vi } from "vitest";
import { establishMaster } from "../src/core/master-custody.js";
import { FilesystemStorage } from "../src/storage/filesystem.js";
import { startStandaloneDashboard } from "../src/dashboard-standalone.js";
import { createSanctuaryServer } from "../src/index.js";
import { generateDefaultPolicyYaml } from "../src/principal-policy/loader.js";
import { dashboardSecurityShim } from "./helpers/dashboard-security-shim.js";

const roots: string[] = [];
const stops: Array<() => Promise<void>> = [];
const shims: ReturnType<typeof dashboardSecurityShim>[] = [];
afterEach(async () => {
  try {
    for (const stop of stops.splice(0)) await stop();
    for (const shim of shims.splice(0)) shim.check();
  } finally {
    vi.restoreAllMocks();
    vi.unstubAllEnvs();
    for (const root of roots.splice(0)) fs.rmSync(root, { recursive: true, force: true });
  }
});

it.each(["hand", "protect", "demo", "mcp"].flatMap(mode => ["valid", "damaged", "foreign"].map(kind => [mode, kind])))("%s boot retains the baseline behavior with a %s saved service credential", async (mode, kind) => {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "dash-compat-")));
  roots.push(root);
  const fortress = join(root, "fortress");
  fs.mkdirSync(fortress, { mode: 0o700 });
  const shim = dashboardSecurityShim(root);
  shims.push(shim);
  for (const [key, value] of Object.entries(shim.env({}))) if (value !== undefined) vi.stubEnv(key, value);
  vi.stubEnv("HOME", root);
  vi.stubEnv("SANCTUARY_STORAGE_PATH", fortress);
  vi.stubEnv("SANCTUARY_DASHBOARD_AUTH_TOKEN", "");
  vi.stubEnv("SANCTUARY_DASHBOARD_ENABLED", "false");
  const passphrase = "compatibility-fixture-passphrase";
  const custody = await establishMaster({ storage: new FilesystemStorage(join(fortress, "state")), passphrase, firstRun: { installMode: "headless", mintRecoveryKey: false }, storagePathHint: fortress });
  custody.masterKey.fill(0);
  await custody.masterWriteBarrier?.release();
  const folder = join(fortress, "dashboard-service");
  fs.mkdirSync(folder, { mode: 0o700 });
  fs.writeFileSync(join(folder, "operator.sha256"), kind === "damaged" ? "malformed" : "a".repeat(64), { mode: 0o600 });
  if (kind === "foreign") vi.spyOn(process, "geteuid").mockReturnValue(process.geteuid!() + 1);
  const probe = createServer();
  let port: number;
  try {
    await new Promise<void>(done => probe.listen(0, "127.0.0.1", done));
    port = (probe.address() as { port: number }).port;
  } finally { await new Promise<void>(done => probe.close(() => done())); }
  const output = vi.spyOn(console, "error").mockImplementation(() => {});
  const raw = "configured-compatibility-token";
  if (mode === "demo" || mode === "mcp") {
    fs.writeFileSync(join(fortress, "sanctuary.json"), JSON.stringify({ storage_path: fortress, dashboard: { enabled: true, port, host: "127.0.0.1", auth_token: raw, auto_open: false } }));
    fs.writeFileSync(join(fortress, "principal-policy.yaml"), generateDefaultPolicyYaml().replace("type: stderr", "type: dashboard"));
    const server = await createSanctuaryServer({ configPath: join(fortress, "sanctuary.json"), passphrase });
    stops.push(server.cleanup);
  } else {
    const dashboard = await startStandaloneDashboard({ storagePath: fortress, port, host: "127.0.0.1", passphrase, noOpen: true, distressPort: 0, ...(mode === "protect" ? { mintAuthTokenIfAbsent: true } : {}) });
    stops.push(() => dashboard.stop());
  }
  const text = output.mock.calls.map(call => call.join(" ")).join("\n");
  const generated = /Operator token: ([a-f0-9]{64})/.exec(text)?.[1];
  expect(!!generated).toBe(mode === "protect");
  const pending = await fetch(`http://127.0.0.1:${port}/api/pending`);
  expect(pending.status).toBe(mode === "hand" ? 200 : 401);
  await pending.arrayBuffer();
  if (mode !== "hand") {
    const response = await fetch(`http://127.0.0.1:${port}/auth/session`, { method: "POST", headers: { Authorization: `Bearer ${generated ?? raw}` } });
    expect(response.status).toBe(200);
    await response.arrayBuffer();
  }
  expect(fs.readFileSync(join(folder, "operator.sha256"), "utf8")).toBe(kind === "damaged" ? "malformed" : "a".repeat(64));
}, 60_000);


it.each(["hand", "mcp"])("%s retains baseline JSON quarantine behavior", async mode => {
  const root = fs.realpathSync(fs.mkdtempSync(join(tmpdir(), "dash-json-compat-")));
  roots.push(root);
  const shim = dashboardSecurityShim(root);
  shims.push(shim);
  for (const [key, value] of Object.entries(shim.env({}))) if (value !== undefined) vi.stubEnv(key, value);
  vi.stubEnv("HOME", root);
  vi.stubEnv("SANCTUARY_STORAGE_PATH", root);
  const configPath = join(root, "sanctuary.json");
  fs.writeFileSync(configPath, '{ "dashboard": typo');
  const boot = mode === "hand" ? startStandaloneDashboard({ storagePath: root, noOpen: true }) : createSanctuaryServer({ configPath });
  await expect(boot).rejects.toThrow("sanctuary.json");
  expect(fs.existsSync(configPath)).toBe(false);
  expect(fs.readdirSync(root).filter(name => name.startsWith("sanctuary.json.corrupted."))).toHaveLength(1);
}, 60_000);
