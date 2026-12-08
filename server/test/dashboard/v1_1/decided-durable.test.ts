/** Durable decisions exercised through the MCP factory, standalone boot, HTTP and the served client script. */
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { mkdir, readFile, writeFile, readdir } from "node:fs/promises";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { createContext, runInContext } from "node:vm";
import { AuditLog } from "../../../src/operational/audit-log.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createSanctuaryServer, type SanctuaryServer } from "../../../src/index.js";
import { startStandaloneDashboard } from "../../../src/dashboard-standalone.js";
import { DashboardApprovalChannel } from "../../../src/principal-policy/dashboard.js";
import { generateDefaultPolicyYaml } from "../../../src/principal-policy/loader.js";
import { createTempHome, TEST_PASSPHRASE } from "../../helpers/temp-fortress.js";
import { getFreePort } from "../../helpers/free-port.js";
import { CHARTER_DECIDED_HISTORY_LIMIT } from "../../../src/hub/constants.js";
import type { HubServiceDeps } from "../../../src/hub/index.js";
import type { V11Bindings } from "../../../src/dashboard/v1_1/wiring.js";
import type { LocalAgentRecord } from "../../../src/contracts/v1.1/local-agent-records.js";
import { readLockdownStatus } from "../../../src/lockdown/status.js";
import type { HubApprovalPendingItem } from "../../../src/contracts/v1.1/hub-events.js";

const TOKEN = "durable-history-test-token";
const SECOND_MS = 1000;
const BOOT_BUDGET_MS = 60 * SECOND_MS; // Includes real custody derivation and both production graphs.
const POLL_MS = SECOND_MS / 50; // Fifty small HTTP polling opportunities per second.
const headers = { Authorization: `Bearer ${TOKEN}`, "Content-Type": "application/json" };
let home: Awaited<ReturnType<typeof createTempHome>>;
let app: SanctuaryServer | undefined;
let client: Client | undefined;
let channel: DashboardApprovalChannel | undefined;
let standalone: DashboardApprovalChannel | undefined;

beforeEach(async () => {
  home = await createTempHome("decided-durable");
  await mkdir(home.defaultFortressPath, { recursive: true });
  vi.stubEnv("SANCTUARY_PASSPHRASE", TEST_PASSPHRASE);
  vi.stubEnv("SANCTUARY_DASHBOARD_ENABLED", "true");
  vi.stubEnv("SANCTUARY_DASHBOARD_PORT", String(await getFreePort()));
  vi.stubEnv("SANCTUARY_DASHBOARD_AUTH_TOKEN", TOKEN);
  vi.stubEnv("SANCTUARY_RECOVERY_OUT", join(home.home, "recovery.txt"));
  await writeFile(join(home.defaultFortressPath, "principal-policy.yaml"),
    generateDefaultPolicyYaml().replace(/approval_channel:\n  type: \w+/, "approval_channel:\n  type: dashboard")
      .replace(/timeout_seconds: \d+/, "timeout_seconds: 1"), { mode: 0o600 });
});
afterEach(async () => {
  try {
    try { await client?.close(); } finally { await app?.cleanup(); }
  } finally {
    try { await standalone?.stop(); } finally {
      // A failed factory can have started the channel before ownership transferred.
      await channel?.stop();
      client = undefined; app = undefined; standalone = undefined; channel = undefined;
      vi.restoreAllMocks(); vi.unstubAllEnvs(); await home.cleanup();
    }
  }
});
async function bootMcp() {
  const start = DashboardApprovalChannel.prototype.start;
  vi.spyOn(DashboardApprovalChannel.prototype, "start").mockImplementation(async function (this: DashboardApprovalChannel) {
    channel = this;
    return start.call(this);
  });
  app = await createSanctuaryServer({ passphrase: TEST_PASSPHRASE });
  client = new Client({ name: "decided-history", version: "1.0.0" });
  const [a, b] = InMemoryTransport.createLinkedPair();
  await app.server.connect(b); await client.connect(a);
  expect(channel).toBeDefined();
}
type DashboardEndpoint = Pick<DashboardApprovalChannel, "getBaseUrl">;
function base(dashboard: DashboardEndpoint = channel!) { return dashboard.getBaseUrl(); }
async function inbox(dashboard: DashboardEndpoint = channel!) {
  const response = await fetch(base(dashboard) + "/api/hub/inbox", { headers, signal: AbortSignal.timeout(SECOND_MS) });
  expect(response.status).toBe(200);
  return ((await response.json()) as { data: { items: HubApprovalPendingItem[]; decision_history: { state: "loading" | "verified" | "unverified"; checked_at: string | null; verified: boolean; omitted: number } } }).data;
}
async function hold(operation: string, dashboard = channel!) {
  const deadline = Date.now() + 5 * SECOND_MS; // Five seconds bounds a failed fixture admission.
  while (Date.now() < deadline) {
    const items = (await inbox(dashboard)).items;
    const item = items.find(i => !i.resolved && i.display_template_args.some(a => a.kind === "operation" && a.value === operation));
    if (item) return item;
    await new Promise(resolve => setTimeout(resolve, POLL_MS));
  }
  throw new Error(`No live ${operation} hold`);
}
async function decide(item: HubApprovalPendingItem, decision: "approve" | "deny", dashboard = channel!) {
  return fetch(base(dashboard) + `/api/hub/inbox/${encodeURIComponent(item.item_id)}/${decision}`, { method: "POST", headers });
}
async function restart() {
  await client?.close(); client = undefined;
  await app?.cleanup(); app = undefined;
  await channel?.stop(); channel = undefined;
  standalone = await startStandaloneDashboard({ storagePath: home.defaultFortressPath, passphrase: TEST_PASSPHRASE,
    port: await getFreePort(), distressPort: 0, host: "127.0.0.1", noConfirm: true,
    discoveryOptions: { root: home.home, home: home.home, env: {} } });
  return standalone;
}
async function render(dashboard: DashboardEndpoint, data: Awaited<ReturnType<typeof inbox>>, scope = "") {
  const response = await fetch(base(dashboard) + "/v1.1", { headers });
  expect(response.status).toBe(200);
  const html = await response.text();
  const script = /<script type="module">([\s\S]*?)<\/script>/.exec(html)?.[1];
  expect(script).toBeTruthy();
  const context = createContext({
    document: { getElementById: () => null, addEventListener() {}, querySelectorAll: () => [], documentElement: { setAttribute() {} } },
    window: { addEventListener() {} }, location: { hash: "#approvals", search: "", origin: base(dashboard) },
    sessionStorage: { getItem: () => null }, URLSearchParams, URL, AbortController, TextDecoder,
    setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0, clearInterval() {},
    fetch: async () => ({ ok: false, status: 503, json: async () => ({}) }),
    data, scope,
  });
  runInContext(script!, context);
  return runInContext('applyInboxPayload(data); state.agentScope.selectedAgentId = scope; sourceLoaded = function () { return true; }; renderApprovalsScreen()', context) as string;
}

it.each(["approve", "deny", "timeout"] as const)("MCP %s survives standalone restart and renders without decision controls", async decision => {
  await bootMcp();
  const call = client!.callTool({ name: "state_delete", arguments: { namespace: "fixture", key: "secret-argument" } });
  const pending = await hold("state_delete");
  if (decision !== "timeout") expect((await decide(pending, decision)).status).toBe(200);
  await call;
  const before = await inbox();
  const records = before.items.filter(i => i.resolved);
  expect(records).toHaveLength(1);
  expect(records[0]!.decision_history?.decided_by).toBe(decision === "timeout" ? "timeout" : "human");
  expect(records[0]!.approval_audit_id).toBe(pending.approval_audit_id);
  expect((await decide(records[0]!, "approve")).status).toBeGreaterThanOrEqual(400);
  const dashboard = await restart();
  const after = await inbox(dashboard);
  expect(after.decision_history.verified).toBe(true);
  expect(after.items).toEqual(records);
  const page = await render(dashboard, after);
  expect(page).toContain("state_delete");
  expect(page).toContain(decision === "timeout" ? "TIMED OUT" : decision === "approve" ? "APPROVED BY OPERATOR" : "REFUSED BY OPERATOR");
  expect(page).toContain(records[0]!.resolved_at!);
  expect(page).not.toContain("secret-argument");
  expect(page).not.toMatch(/data-action="inbox-(approve|deny)"/);
  expect((await decide(after.items[0]!, "approve", dashboard)).status).toBeGreaterThanOrEqual(400);
}, BOOT_BUDGET_MS);

it.each(["approve", "deny", "timeout"] as const)("dashboard template %s is durable", async decision => {
  await bootMcp();
  // Only the wrapped-agent discovery dependency is a fixture; admission, queue, audit and HTTP are production.
  (channel! as unknown as { templateInitDeps: { isAgentWrapped: () => Promise<boolean> } }).templateInitDeps.isAgentWrapped = async () => true;
  const mutation = fetch(base() + "/api/templates/research-assistant/init", { method: "POST", headers,
    body: JSON.stringify({ agent_name: "fixture-agent" }) });
  const pending = await hold("template_init");
  if (decision !== "timeout") expect((await decide(pending, decision)).status).toBe(200);
  expect((await mutation).status).toBe(decision === "approve" ? 200 : 403);
  expect((await inbox()).items.filter(i => i.resolved)).toHaveLength(1);
  const dashboard = await restart();
  const data = await inbox(dashboard);
  expect(data.items).toHaveLength(1);
  expect(data.items[0]).toMatchObject({ resolved: true, decision: decision === "approve" ? "approve" : "deny",
    decision_history: { source: "verified", decided_by: decision === "timeout" ? "timeout" : "human" } });
  expect(await render(dashboard, data)).toContain("template_init");
}, BOOT_BUDGET_MS);

it("retains distinct ids at identical operation/time, legacy sequences, newest cap and exact omitted count", async () => {
  await bootMcp();
  const timestamp = new Date().toISOString();
  const count = CHARTER_DECIDED_HISTORY_LIMIT + 2; // Two overflow decisions prove eviction and a nontrivial omitted count.
  for (let i = 0; i < count; i++) await app!.auditLog.appendCritical({ layer: "l2", operation: "gate_deny:state_delete",
    identity_id: "system", result: "failure", timestamp,
    details: { tier: 1, decided_by: "human", ...(i === count - 1 ? {} : { approval_audit_id: `distinct-${i}` }) } });
  await app!.auditLog.appendCritical({ layer: "l2", operation: "gate_allow:state_read", identity_id: "system", result: "success" });
  await app!.auditLog.appendCritical({ layer: "l2", operation: "gate_approve:state_read", identity_id: "system", result: "success",
    details: { tier: 2, decided_by: "auto", approval_audit_id: "automatic-allowance" } });
  const dashboard = await restart();
  const data = await inbox(dashboard);
  expect(data.items).toHaveLength(CHARTER_DECIDED_HISTORY_LIMIT);
  expect(data.decision_history).toEqual({ state: "verified", checked_at: expect.any(String), verified: true, omitted: 2 });
  expect(data.items[0]!.approval_audit_id).toBeUndefined();
  expect(data.items[1]!.approval_audit_id).toBe(`distinct-${count - 2}`);
  expect(new Set(data.items.map(i => i.item_id)).size).toBe(CHARTER_DECIDED_HISTORY_LIMIT);
  expect((await inbox(dashboard)).items).toEqual(data.items);
  expect(await render(dashboard, data)).toContain("2 older decisions not shown");
}, BOOT_BUDGET_MS);

it("tampered history is explicitly unverified with session decisions retained", async () => {
  await bootMcp();
  const call = client!.callTool({ name: "state_delete", arguments: { namespace: "fixture", key: "fixture" } });
  expect((await decide(await hold("state_delete"), "deny")).status).toBe(200); await call;
  const directory = join(home.defaultFortressPath, "state", "_audit");
  const file = (await readdir(directory)).find(name => name.startsWith("entry-"))!;
  const path = join(directory, file);
  const bytes = await readFile(path);
  await writeFile(path, Buffer.concat([bytes, Buffer.from("tampered")]));
  // The existing cache's explicit byte-pass trigger is used without substituting the reader or its findings.
  (app!.auditLog as unknown as { lastFullVerifyAtMs: number }).lastFullVerifyAtMs = 0;
  const data = await inbox();
  expect(data.decision_history.verified).toBe(false);
  expect(data.items).toHaveLength(1);
  expect(data.items[0]!.decision_history?.source).toBe("session");
  const page = await render(channel!, data);
  expect(page).toContain("history could not be verified");
  expect(page).toContain("This session only");
}, BOOT_BUDGET_MS);

it("bounds the fold on a small chain and reuses verified decryptions", async () => {
  await bootMcp();
  const count = CHARTER_DECIDED_HISTORY_LIMIT * 3; // Three display windows prove eviction and omitted counting.
  for (let i = 0; i < count; i++) await app!.auditLog.appendCritical({ layer: "l2", operation: "gate_deny:fixture",
    identity_id: "system", result: "failure", details: { tier: 1, decided_by: "auto", approval_audit_id: `small-${i}` } });
  const first = await inbox();
  const decryptions = vi.spyOn(app!.auditLog as unknown as {
    decryptEntryPayload: (encrypted: unknown) => Promise<Uint8Array>;
  }, "decryptEntryPayload");
  const repeated = await inbox();
  expect(first.decision_history.verified).toBe(true);
  expect(first.items).toHaveLength(CHARTER_DECIDED_HISTORY_LIMIT);
  expect(first.decision_history.omitted).toBe(count - CHARTER_DECIDED_HISTORY_LIMIT);
  expect(repeated.items).toEqual(first.items);
  expect(decryptions).not.toHaveBeenCalled();
  expect(await render(channel!, first)).toContain("AUTOMATIC REFUSAL");
}, BOOT_BUDGET_MS);

it("an unreadable audit log cannot become empty history, and unknown attribution stays unknown", async () => {
  await bootMcp();
  await app!.auditLog.appendCritical({ layer: "l2", operation: "gate_deny:unattributed", identity_id: "system", result: "failure" });
  const valid = await inbox();
  expect(valid.items[0]!.decision_history?.decided_by).toBe("unknown");
  expect(await render(channel!, valid)).toContain("REFUSED · DECIDING PARTY UNKNOWN");
  // Empty routine findings cannot claim verified history when the shared verdict cannot verify the sealed region.
  const verdict = vi.spyOn(app!.auditLog, "getAuditChainVerdict").mockResolvedValue({ status: "verified_suffix_only",
    routine_finding_count: 0, sealed_region: { status: "unreadable", note: "fixture sealed region unavailable" } });
  const sealed = await inbox();
  expect(sealed.decision_history.verified).toBe(false);
  expect(await render(channel!, sealed)).toContain("history could not be verified");
  verdict.mockRestore();
  vi.spyOn(app!.auditLog, "query").mockRejectedValue(new Error("fixture unreadable storage"));
  const failed = await inbox();
  expect(failed.decision_history.verified).toBe(false);
  expect(await render(channel!, failed)).toContain("history could not be verified");
}, BOOT_BUDGET_MS);

it("dashboard approval cannot proceed when its critical decision write fails", async () => {
  await bootMcp();
  (channel! as unknown as { templateInitDeps: { isAgentWrapped: () => Promise<boolean> } }).templateInitDeps.isAgentWrapped = async () => true;
  const append = app!.auditLog.appendCritical.bind(app!.auditLog);
  vi.spyOn(app!.auditLog, "appendCritical").mockImplementation(input => {
    if (input.operation === "gate_approve:template_init") return Promise.reject(new Error("fixture write failure"));
    return append(input);
  });
  const mutation = fetch(base() + "/api/templates/research-assistant/init", { method: "POST", headers,
    body: JSON.stringify({ agent_name: "fixture-agent" }) });
  expect((await decide(await hold("template_init"), "approve")).status).toBe(200);
  expect((await mutation).status).toBe(503);
}, BOOT_BUDGET_MS);

it("hub-owned holds persist their refusal and merge only once in the deciding server", async () => {
  await bootMcp();
  const enqueued = await fetch(base() + "/api/hub/fortress/lockdown", { method: "POST", headers });
  expect(enqueued.status).toBe(202);
  const pending = (await inbox()).items.find(item => !item.resolved)!;
  expect((await decide(pending, "deny")).status).toBe(200);
  const before = await inbox();
  expect(before.items).toHaveLength(1);
  expect(before.items[0]).toMatchObject({ decision: "deny", approval_audit_id: pending.item_id,
    decision_history: { source: "verified", decided_by: "human" } });
  const dashboard = await restart();
  expect((await inbox(dashboard)).items).toEqual(before.items);
}, BOOT_BUDGET_MS);

it("a failed approval channel renders as channel failure rather than human refusal", async () => {
  await bootMcp();
  vi.spyOn(channel!, "requestApproval").mockRejectedValue(new Error("fixture channel failed"));
  await client!.callTool({ name: "state_delete", arguments: { namespace: "fixture", key: "fixture" } });
  const dashboard = await restart();
  const data = await inbox(dashboard);
  expect(data.items).toHaveLength(1);
  expect(data.items[0]!.decision_history?.decided_by).toBe("channel_failure");
  expect(await render(dashboard, data)).toContain("CHANNEL FAILED");
}, BOOT_BUDGET_MS);

it("a dashboard-raised decision is read over HTTP by a fresh OS process", async () => {
  await bootMcp();
  (channel! as unknown as { templateInitDeps: { isAgentWrapped: () => Promise<boolean> } }).templateInitDeps.isAgentWrapped = async () => true;
  const mutation = fetch(base() + "/api/templates/research-assistant/init", { method: "POST", headers,
    body: JSON.stringify({ agent_name: "fixture-agent" }) });
  expect((await decide(await hold("template_init"), "deny")).status).toBe(200);
  expect((await mutation).status).toBe(403);
  const expected = (await inbox()).items;
  await client!.close(); client = undefined; await app!.cleanup(); app = undefined;
  await channel!.stop(); channel = undefined;
  const port = await getFreePort();
  const child = spawn(process.execPath, ["--import", "tsx", fileURLToPath(new URL("./decided-durable-child.ts", import.meta.url)),
    home.defaultFortressPath, String(port), home.home], { stdio: ["pipe", "pipe", "pipe"], env: { ...process.env } });
  const exited = once(child, "exit");
  let stderr = "";
  const diagnosticCap = 64 * 1024; // One 64 KiB diagnostic tail, evicting oldest bytes.
  child.stderr.on("data", bytes => { stderr = (stderr + bytes.toString()).slice(-diagnosticCap); });
  let timer: ReturnType<typeof setTimeout> | undefined;
  try {
    const url = await new Promise<string>((resolve, reject) => {
      let output = "";
      timer = setTimeout(() => reject(new Error(`Standalone child readiness timed out: ${stderr}`)), BOOT_BUDGET_MS);
      child.once("error", reject);
      child.once("exit", code => reject(new Error(`Standalone child exited ${code}: ${stderr}`)));
      child.stdout.on("data", bytes => {
        output = (output + bytes.toString()).slice(-diagnosticCap);
        const line = output.split("\n").find(value => value.startsWith('{"ready":'));
        if (line) resolve((JSON.parse(line) as { ready: string }).ready);
      });
    });
    clearTimeout(timer);
    const endpoint = { getBaseUrl: () => url };
    const data = await inbox(endpoint);
    expect(data.items).toEqual(expected);
    expect(await render(endpoint, data)).toContain("REFUSED BY OPERATOR");
  } finally {
    clearTimeout(timer);
    child.stdin.end();
    // Even a failed readiness assertion must reap the process; the grace budget is one sixth of the boot budget.
    const kill = setTimeout(() => child.kill("SIGKILL"), BOOT_BUDGET_MS / 6);
    try { await exited; } finally { clearTimeout(kill); }
  }
}, BOOT_BUDGET_MS * 2); // Both the parent and the child execute production boot.

it("twenty parallel inbox reads share a stuck read and keep live controls within one second", async () => {
  await bootMcp();
  const queued = await fetch(base() + "/api/hub/fortress/lockdown", { method: "POST", headers });
  expect(queued.status).toBe(202);
  const query = vi.spyOn(app!.auditLog, "query").mockImplementation(() => new Promise(() => {}));
  const start = performance.now();
  const answers = await Promise.all(Array.from({ length: CHARTER_DECIDED_HISTORY_LIMIT }, () => inbox()));
  expect(performance.now() - start).toBeLessThan(SECOND_MS * 0.9); // Reserve a tenth of the required one-second ceiling.
  expect(query).toHaveBeenCalledTimes(1);
  const service = (channel! as unknown as { v11Bindings: V11Bindings }).v11Bindings.hubService;
  const pending = (service as unknown as { historyRead: Promise<void> }).historyRead;
  const subscriptions = vi.spyOn(pending, "then");
  // A second full wave must reuse the settled wait, without retaining callbacks on the stuck read.
  const repeated = await Promise.all(Array.from({ length: CHARTER_DECIDED_HISTORY_LIMIT }, () => inbox()));
  expect(query).toHaveBeenCalledTimes(1);
  expect(subscriptions).not.toHaveBeenCalled();
  for (const data of [...answers, ...repeated]) {
    expect(data.decision_history).toMatchObject({ state: "loading", checked_at: null, verified: false });
    expect(data.items.filter(item => !item.resolved)).toHaveLength(1);
  }
  const page = await render(channel!, answers[0]!);
  expect(page).toContain("History is loading");
  expect(page).not.toContain("history could not be verified");
  expect(page).toContain('data-action="inbox-deny"');
  expect(page).toContain('data-action="approval-start-tier1-allow"');
}, BOOT_BUDGET_MS);

it("late history is published, shared through the sealed check, and revoked by a tampered read", async () => {
  await bootMcp();
  await app!.auditLog.appendCritical({ layer: "l2", operation: "gate_approve:late", identity_id: "system", result: "success",
    details: { decided_by: "human", approval_audit_id: "late" } });
  const query = app!.auditLog.query.bind(app!.auditLog);
  let release!: () => void;
  const barrier = new Promise<void>(resolve => { release = resolve; });
  const read = vi.spyOn(app!.auditLog, "query").mockImplementation(async filter => { await barrier; return query(filter); });
  expect((await inbox()).decision_history.state).toBe("loading");
  const verdict = app!.auditLog.getAuditChainVerdict.bind(app!.auditLog);
  let sealRelease!: () => void;
  const sealed = new Promise<void>(resolve => { sealRelease = resolve; });
  const sealRead = vi.spyOn(app!.auditLog, "getAuditChainVerdict").mockImplementation(async () => { await sealed; return verdict(); });
  release();
  await inbox();
  await inbox();
  expect(read).toHaveBeenCalledTimes(1);
  expect(sealRead).toHaveBeenCalledTimes(1);
  sealRelease();
  await vi.waitFor(async () => { expect((await inbox()).decision_history.state).toBe("verified"); });
  const completed = await inbox();
  expect(completed.items[0]!.approval_audit_id).toBe("late");
  expect(await render(channel!, completed)).toContain("History checked " + completed.decision_history.checked_at);
  let newerRelease!: () => void;
  const newer = new Promise<void>(resolve => { newerRelease = resolve; });
  read.mockImplementation(async filter => { await newer; return query(filter); });
  const whileReading = await inbox();
  expect(whileReading.items).toEqual(completed.items);
  expect(whileReading.decision_history.checked_at).toBe(completed.decision_history.checked_at);
  const directory = join(home.defaultFortressPath, "state", "_audit");
  const file = (await readdir(directory)).find(name => name.startsWith("entry-"))!;
  const path = join(directory, file);
  await writeFile(path, Buffer.concat([await readFile(path), Buffer.from("tampered")]));
  (app!.auditLog as unknown as { lastFullVerifyAtMs: number }).lastFullVerifyAtMs = 0;
  newerRelease();
  await vi.waitFor(async () => { expect((await inbox()).decision_history.state).toBe("unverified"); });
  const failed = await inbox();
  expect(failed.items).toHaveLength(0);
  expect(await render(channel!, failed)).toContain("history could not be verified");
}, BOOT_BUDGET_MS);

it("takes the live snapshot after the wait when one hold closes and another opens", async () => {
  await bootMcp();
  const first = await fetch(base() + "/api/hub/fortress/lockdown", { method: "POST", headers });
  const id = (await first.json() as { data: { inbox_item_id: string } }).data.inbox_item_id;
  vi.spyOn(app!.auditLog, "query").mockImplementation(() => new Promise(() => {}));
  const pendingRead = inbox();
  const response = await decide({ item_id: id } as HubApprovalPendingItem, "deny");
  expect(response.status).toBe(200);
  expect((await fetch(base() + "/api/hub/fortress/lockdown", { method: "POST", headers })).status).toBe(202);
  const data = await pendingRead;
  expect(data.items.filter(item => item.item_id === id)).toHaveLength(1);
  expect(data.items.find(item => item.item_id === id)?.resolved).toBe(true);
  expect(data.items.filter(item => !item.resolved)).toHaveLength(1);
  expect(data.items.find(item => item.item_id === id)?.decision_history).toMatchObject({ source: "session", decided_by: "human" });
}, BOOT_BUDGET_MS);

it("position-only callers get neither past decisions nor their count and never start history", async () => {
  await bootMcp();
  const count = CHARTER_DECIDED_HISTORY_LIMIT + CHARTER_DECIDED_HISTORY_LIMIT / 4; // Twenty-five past decisions.
  for (let i = 0; i < count; i++) await app!.auditLog.appendCritical({ layer: "l2", operation: "gate_deny:past",
    identity_id: "system", result: "failure", details: { decided_by: "human", approval_audit_id: `past-${i}` } });
  // Include a same-session resolution as well as durable rows.
  const enqueued = await fetch(base() + "/api/hub/fortress/lockdown", { method: "POST", headers });
  const id = (await enqueued.json() as { data: { inbox_item_id: string } }).data.inbox_item_id;
  expect((await decide({ item_id: id } as HubApprovalPendingItem, "deny")).status).toBe(200);
  channel!.setAutoAuthLocalhost(true);
  const read = vi.spyOn(app!.auditLog, "query");
  const response = await fetch(base() + "/api/hub/inbox");
  expect(response.status).toBe(200);
  expect((await response.json() as { data: unknown }).data).toEqual({ items: [] });
  expect(read).not.toHaveBeenCalled();
}, BOOT_BUDGET_MS);

it("reserves human history, excludes calls never asked, and escapes a newline operation once", async () => {
  await bootMcp();
  const operation = "proxy/up/send\n<script>mail</script>";
  await app!.auditLog.appendCritical({ layer: "l2", operation: `gate_approve:${operation}`, identity_id: "system", result: "success",
    details: { decided_by: "human", approval_audit_id: "person" } });
  const automatic = CHARTER_DECIDED_HISTORY_LIMIT * 5 / 2; // Fifty automatic decisions follow the human one.
  for (let i = 0; i < automatic; i++) await app!.auditLog.appendCritical({ layer: "l2", operation: "gate_deny:auto", identity_id: "system", result: "failure",
    details: { decided_by: "timeout", approval_audit_id: `automatic-${i}` } });
  for (const details of [{ decided_by: "pre_gate" }, { approval_proof: "invalid" }, { decided_by: "auto" }]) {
    await app!.auditLog.appendCritical({ layer: "l2", operation: `gate_${details.decided_by === "auto" ? "approve" : "deny"}:not-asked`, identity_id: "system", result: "failure", details });
  }
  const data = await inbox();
  expect(data.items).toHaveLength(CHARTER_DECIDED_HISTORY_LIMIT);
  expect(data.items.filter(item => item.approval_audit_id === "person")).toHaveLength(1);
  expect(data.decision_history.omitted).toBe(automatic + 1 - CHARTER_DECIDED_HISTORY_LIMIT);
  expect(data.items[0]!.approval_audit_id).toBe(`automatic-${automatic - 1}`);
  const page = await render(channel!, data, "an-agent");
  expect(page).toContain("Not recorded");
  expect(page).toContain("Decided history is not filtered by agent");
  expect(page).toContain("proxy/up/send\\n&lt;script&gt;mail&lt;/script&gt;");
  expect(data.items.filter(item => item.display_template_args.some(arg => arg.kind === "operation" && arg.value === operation))).toHaveLength(1);
  expect(page).not.toContain("<script>mail</script>");
  expect(data.items.find(item => item.approval_audit_id === "person")!.tier).toBe("unknown");
}, BOOT_BUDGET_MS);

function controlFixture() {
  const service = (channel! as unknown as { v11Bindings: V11Bindings }).v11Bindings.hubService;
  const deps = (service as unknown as { deps: HubServiceDeps }).deps;
  const record: LocalAgentRecord = {
    version: "1.1", agent_id: "fixture-agent", identity_id: deps.identityId, harness: "openclaw", harness_version: "1",
    model_provider: { vendor: "fixture", model_id: "fixture", runs_locally: true }, policy_id: "fixture-policy",
    channel_template_id: "request-approve-act", status: "active", wrapped_at: new Date().toISOString(), last_activity_at: new Date().toISOString(),
    budget_summary: { daily: { unit: "tokens", cap: 1, used: 0, soft_warn: 1 }, monthly: { unit: "usd", cap: 1, used: 0, soft_warn: 1 }, last_refreshed_at: new Date().toISOString() },
    capabilities: { can_pause: true, can_resume: true, can_restart: true, can_unwrap: true, can_lockdown: true, can_chat: true, can_change_template: true },
  };
  deps.agentRegistry.put(record);
  // Discovery and actuators are fixtures; the production service, approval route, store and audit path remain wired.
  deps.readPersistedLocalAgents = () => deps.agentRegistry.list();
  const controller = deps.agentController;
  vi.spyOn(controller, "supports").mockResolvedValue(true);
  const lockdown = vi.spyOn(controller, "lockdown").mockResolvedValue("locked_down");
  const unwrap = vi.spyOn(controller, "unwrap").mockResolvedValue("unwrapping");
  const lift = vi.spyOn(controller, "liftLockdown").mockResolvedValue({ outcome: "restored", reload_confirmed: true, restored_rule_ids: [], removed_rule_ids: [] });
  const policy = vi.spyOn(controller, "bindPolicy").mockResolvedValue(undefined);
  const template = vi.spyOn(controller, "bindChannelTemplate").mockResolvedValue(undefined);
  const exportBundle = vi.fn().mockResolvedValue({});
  deps.fortressExportBundle = exportBundle;
  return { service, deps, record, lockdown, unwrap, lift, policy, template, exportBundle };
}
async function enqueue(path: string, body = {}) {
  const response = await fetch(base() + "/api/hub/" + path, { method: "POST", headers, body: JSON.stringify(body) });
  expect(response.status).toBe(202);
  const id = (await response.json() as { data: { inbox_item_id: string } }).data.inbox_item_id;
  return { item_id: id } as HubApprovalPendingItem;
}

it.each(["full disk", "strict integrity", "lock timeout", "stuck"])("%s decision writes cannot block protection or permit grants", async fault => {
  await bootMcp();
  channel = await restart(); standalone = undefined;
  const fixture = controlFixture();
  const audit = fixture.deps.activitySources.auditLog;
  const append = audit.appendCritical.bind(audit);
  const failure = Object.assign(new Error(fault), { code: fault === "full disk" ? "ENOSPC" : fault === "lock timeout" ? "LOCK_TIMEOUT" : "INTEGRITY" });
  vi.spyOn(audit, "appendCritical").mockImplementation(input => input.operation.startsWith("gate_")
    ? fault === "stuck" ? new Promise(() => {}) : Promise.reject(failure) : append(input));
  for (const path of ["agents/fixture-agent/lockdown", "fortress/lockdown"]) {
    const held = await enqueue(path);
    const response = await decide(held, "approve");
    expect(response.status).toBe(200);
    const data = await response.json() as { data: { item: HubApprovalPendingItem } };
    expect(data.data.item).toMatchObject({ resolved: true, decision: "approve", decision_recording: "not_recorded" });
    expect(await render(channel!, { items: [data.data.item], decision_history: { state: "loading", checked_at: null, verified: false, omitted: 0 } })).toContain("Decision was not recorded");
  }
  expect(fixture.lockdown).toHaveBeenCalledTimes(2);
  expect((await readLockdownStatus(home.defaultFortressPath))?.active).toBe(true);
  const refusal = await enqueue("fortress/lockdown");
  const denied = await decide(refusal, "deny");
  expect(denied.status).toBe(200);
  expect((await denied.json() as { data: { item: HubApprovalPendingItem } }).data.item).toMatchObject({ resolved: true, decision: "deny", decision_recording: "not_recorded" });
  expect(fixture.lockdown).toHaveBeenCalledTimes(2);
  const grants = [
    ["agents/fixture-agent/lockdown_lift", {}, fixture.lift],
    ["agents/fixture-agent/unwrap", {}, fixture.unwrap],
    ["agents/fixture-agent/policy", { policy_id: "new-policy" }, fixture.policy],
    ["agents/fixture-agent/template", { template_id: "request-approve-act" }, fixture.template],
    ["fortress/exit-bundle/export", {}, fixture.exportBundle],
  ] as const;
  async function rejectGrant(id: string) {
    if (fault === "stuck") {
      // Aborting the receiver cannot release a grant whose critical write never lands.
      await expect(fetch(base() + `/api/hub/inbox/${encodeURIComponent(id)}/approve`,
        { method: "POST", headers, signal: AbortSignal.timeout(SECOND_MS / 4) })).rejects.toThrow();
    } else expect((await decide({ item_id: id } as HubApprovalPendingItem, "approve")).status).toBeGreaterThanOrEqual(400);
  }
  for (const [path, body, effect] of grants) {
    await rejectGrant((await enqueue(path, body)).item_id);
    expect(effect).not.toHaveBeenCalled();
  }
  const task = await fixture.service.createTask({ title: "Review fixture", creator: fixture.deps.identityId });
  await fixture.service.updateTaskStatus(task.id, { status: "in_progress", actor: fixture.deps.identityId });
  const review = await fixture.service.updateTaskStatus(task.id, { status: "ready_for_review", actor: fixture.deps.identityId });
  expect(review.approval_request_id).toBeTruthy();
  await rejectGrant(review.approval_request_id!);
  expect((await fixture.service.getTask(task.id)).status).toBe("ready_for_review");
}, BOOT_BUDGET_MS);

it("a trailing audit failure preserves partial lockdown, its marker and per-agent error card", async () => {
  await bootMcp();
  const fixture = controlFixture();
  fixture.deps.agentRegistry.put({ ...fixture.record, agent_id: "second-agent" });
  fixture.lockdown.mockImplementation(async id => { if (id === "second-agent") throw new Error("fixture controller refused"); return "locked_down"; });
  const append = app!.auditLog.append.bind(app!.auditLog);
  vi.spyOn(app!.auditLog, "append").mockImplementation((...args) => args[1].startsWith("fortress_lockdown")
    ? Promise.reject(new Error("fixture trailing log failure")) : append(...args));
  const response = await decide(await enqueue("fortress/lockdown"), "approve");
  expect(response.status).toBe(200);
  const item = (await response.json() as { data: { item: HubApprovalPendingItem } }).data.item;
  expect(item).toMatchObject({ resolved: true, decision: "approve", resolution_payload: { outcome: "partial", locked_count: 1, failed_count: 1 } });
  expect((await readLockdownStatus(home.defaultFortressPath))?.active).toBe(true);
  expect((await inbox()).items).toEqual(expect.arrayContaining([expect.objectContaining({ kind: "agent_error", agent_id: "second-agent", resolved: false })]));
}, BOOT_BUDGET_MS);

it("a failed approved handler leaves an undecided hold and a later refusal retains both decision rows", async () => {
  await bootMcp();
  const fixture = controlFixture();
  fixture.unwrap.mockRejectedValue(new Error("fixture cannot unwrap"));
  const held = await enqueue("agents/fixture-agent/unwrap");
  expect((await decide(held, "approve")).status).toBe(500);
  const afterFailure = await inbox();
  expect(afterFailure.items.find(item => item.item_id === held.item_id)).toMatchObject({ resolved: false });
  expect(afterFailure.items.find(item => item.item_id === held.item_id)!.decision).toBeUndefined();
  expect(afterFailure.items.filter(item => item.resolved)).toMatchObject([{ decision: "approve" }]);
  expect((await decide(held, "deny")).status).toBe(200);
  const decided = await inbox();
  expect(decided.items.filter(item => !item.resolved)).toHaveLength(0);
  expect(decided.items.map(item => item.decision).sort()).toEqual(["approve", "deny"]);
  expect(new Set(decided.items.map(item => item.item_id)).size).toBe(2);
  expect(await render(channel!, decided)).toContain("not the outcome of the operation");
}, BOOT_BUDGET_MS);

it("task reviews name the operation in durable history", async () => {
  await bootMcp();
  channel = await restart(); standalone = undefined;
  const fixture = controlFixture();
  const task = await fixture.service.createTask({ title: "Review fixture", creator: fixture.deps.identityId });
  await fixture.service.updateTaskStatus(task.id, { status: "in_progress", actor: fixture.deps.identityId });
  const review = await fixture.service.updateTaskStatus(task.id, { status: "ready_for_review", actor: fixture.deps.identityId });
  expect((await decide({ item_id: review.approval_request_id! } as HubApprovalPendingItem, "approve")).status).toBe(200);
  expect((await fixture.service.getTask(task.id)).status).toBe("completed");
  const data = await inbox();
  expect(data.items).toHaveLength(1);
  expect(data.items[0]!.display_template_args).toContainEqual({ kind: "operation", value: "task_review" });
  expect(await render(channel!, data)).toContain("task_review");
}, BOOT_BUDGET_MS);

it("a task refusal returns it for revision even when every critical audit write is stuck", async () => {
  await bootMcp();
  channel = await restart(); standalone = undefined;
  const fixture = controlFixture();
  const task = await fixture.service.createTask({ title: "Review fixture", creator: fixture.deps.identityId });
  await fixture.service.updateTaskStatus(task.id, { status: "in_progress", actor: fixture.deps.identityId });
  const review = await fixture.service.updateTaskStatus(task.id, { status: "ready_for_review", actor: fixture.deps.identityId });
  vi.spyOn(fixture.deps.activitySources.auditLog, "appendCritical").mockImplementation(() => new Promise(() => {}));
  const response = await fetch(base() + `/api/hub/inbox/${encodeURIComponent(review.approval_request_id!)}/deny`,
    { method: "POST", headers, signal: AbortSignal.timeout(SECOND_MS) });
  expect(response.status).toBe(200);
  expect((await response.json() as { data: { item: HubApprovalPendingItem } }).data.item).toMatchObject({ decision: "deny", decision_recording: "not_recorded" });
  expect((await fixture.service.getTask(task.id)).status).toBe("in_progress");
}, BOOT_BUDGET_MS);
