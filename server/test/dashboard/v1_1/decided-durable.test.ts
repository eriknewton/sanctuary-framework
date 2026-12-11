import { AUDIT_CHAIN_VERIFIED_MAX_AGE_MS } from "../../../src/principal-policy/posture-home-types.js";
// fail-before-exempt: the restart comparison waited too little for the history check on slow runners; the product code is unchanged.
/** Durable decisions exercised through the MCP factory, standalone boot, HTTP and the served client script. */
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { mkdir, readFile, writeFile, readdir, realpath } from "node:fs/promises";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { createContext, runInContext } from "node:vm";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createSanctuaryServer, type SanctuaryServer } from "../../../src/index.js";
import { startStandaloneDashboard } from "../../../src/dashboard-standalone.js";
import { DashboardApprovalChannel } from "../../../src/principal-policy/dashboard.js";
import { generateDefaultPolicyYaml } from "../../../src/principal-policy/loader.js";
import { createTempHome, TEST_PASSPHRASE } from "../../helpers/temp-fortress.js";
import { getFreePort } from "../../helpers/free-port.js";
import { CHARTER_DECIDED_HISTORY_LIMIT } from "../../../src/hub/constants.js";
import type { HubServiceDeps, InMemoryLocalAgentRegistry } from "../../../src/hub/index.js";
import type { V11Bindings } from "../../../src/dashboard/v1_1/wiring.js";
import type { LocalAgentRecord } from "../../../src/contracts/v1.1/local-agent-records.js";
import { PROTECTIVE_RECORD_WAIT_MS } from "../../../src/principal-policy/decision-audit.js";
import { readLockdownStatus } from "../../../src/lockdown/status.js";
import type { HubApprovalPendingItem } from "../../../src/contracts/v1.1/hub-events.js";

const TOKEN = "durable-history-test-token";
const SECOND_MS = 1000;
const BOOT_BUDGET_MS = 60 * SECOND_MS; // Includes real custody derivation and both production graphs.
const HOLD_SECONDS = 60; // A whole test's budget: no hold expires by itself unless the test asks for it.
const EXPIRING_HOLD_SECONDS = 1; // For a hold that nobody decides.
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
  // macOS spells its temp folder two ways; one spelling keeps a record's fortress identity comparable across a restart.
  home = { ...home, defaultFortressPath: await realpath(home.defaultFortressPath) };
  vi.stubEnv("HOME", dirname(home.defaultFortressPath));
  vi.stubEnv("SANCTUARY_PASSPHRASE", TEST_PASSPHRASE);
  vi.stubEnv("SANCTUARY_DASHBOARD_ENABLED", "true");
  vi.stubEnv("SANCTUARY_DASHBOARD_PORT", String(await getFreePort()));
  vi.stubEnv("SANCTUARY_DASHBOARD_AUTH_TOKEN", TOKEN);
  vi.stubEnv("SANCTUARY_RECOVERY_OUT", join(home.home, "recovery.txt"));
  await writeFile(join(home.defaultFortressPath, "principal-policy.yaml"),
    generateDefaultPolicyYaml().replace(/approval_channel:\n  type: \w+/, "approval_channel:\n  type: dashboard")
      .replace(/timeout_seconds: \d+/, "timeout_seconds: " + HOLD_SECONDS), { mode: 0o600 });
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
async function bootMcp(holdSeconds = HOLD_SECONDS) {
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
  (channel! as unknown as { config: { timeout_seconds: number } }).config.timeout_seconds = holdSeconds;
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
// The text of an acknowledged approval after one more inbox read.
const ACKNOWLEDGED_MESSAGE = 'state.approvals.result = {kind:"item", status:"acknowledged", records:[], action:"approve", approvalId:given.approvalId, attemptId:given.attemptId, recordingLine:given.sentence, message:"Allowed." + given.sentence}; applyInboxPayload(data); state.approvals.result.message';
/** Values reach the page as `given`, never as script text, so the expression is always a fixed string. */
async function render(dashboard: DashboardEndpoint, data: Awaited<ReturnType<typeof inbox>>, scope = "", expression?: string, given: Record<string, unknown> = {}) {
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
    data, scope, given,
  });
  runInContext(script!, context);
  return runInContext('applyInboxPayload(data); state.agentScope.selectedAgentId = scope; sourceLoaded = function () { return true; }; ' + (expression ?? 'renderApprovalsScreen()'), context) as string;
}

it.each(["approve", "deny", "timeout"] as const)("MCP %s survives standalone restart and renders without decision controls", async decision => {
  await bootMcp(decision === "timeout" ? EXPIRING_HOLD_SECONDS : HOLD_SECONDS);
  const call = client!.callTool({ name: "state_delete", arguments: { namespace: "fixture", key: "secret-argument" } });
  const pending = await hold("state_delete");
  if (decision !== "timeout") {
    const response = await decide(pending, decision);
    expect(response.status).toBe(200);
    const item = (await response.json() as { data: { item: HubApprovalPendingItem } }).data.item;
    expect(item.decision_recording).toBeUndefined();
    expect(await render(channel!, { ...(await inbox()), items: [item] }, "", 'decisionRecordLine(data.items[0], given.decision)', { decision })).toBe(" Recorded in your audit log.");
  }
  await call;
  // The history check may outlast the inbox's short wait on a slow runner; compare across the restart only once this dashboard verified the row too.
  let before = await inbox();
  for (const deadline = Date.now() + 5 * SECOND_MS; Date.now() < deadline &&
    !before.items.some(i => i.resolved && i.decision_history?.source === "verified");) {
    await new Promise(resolve => setTimeout(resolve, POLL_MS));
    before = await inbox();
  }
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
  await bootMcp(decision === "timeout" ? EXPIRING_HOLD_SECONDS : HOLD_SECONDS);
  // Only the wrapped-agent discovery dependency is a fixture; admission, queue, audit and HTTP are production.
  (channel! as unknown as { templateInitDeps: { isAgentWrapped: () => Promise<boolean> } }).templateInitDeps.isAgentWrapped = async () => true;
  const mutation = fetch(base() + "/api/templates/research-assistant/init", { method: "POST", headers,
    body: JSON.stringify({ agent_name: "fixture-agent" }) });
  const pending = await hold("template_init");
  if (decision !== "timeout") {
    const response = await decide(pending, decision);
    expect(response.status).toBe(200);
    const item = (await response.json() as { data: { item: HubApprovalPendingItem } }).data.item;
    expect(item.decision_recording).toBe("recorded");
    expect(await render(channel!, { ...(await inbox()), items: [item] }, "", 'decisionRecordLine(data.items[0], given.decision)', { decision })).toBe(" Recorded in your audit log.");
  }
  expect((await mutation).status).toBe(decision === "approve" ? 200 : 403);
  // A refusal may be returned before its record is written (PROTECTIVE_RECORD_WAIT_MS), so wait for the record.
  await vi.waitFor(async () => expect((await inbox()).items.filter(i => i.resolved)).toHaveLength(1),
    { timeout: BOOT_BUDGET_MS / 2, interval: POLL_MS });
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
  expect(data.decision_history).toEqual({ state: "verified", checked_at: expect.any(String), started_at: null, verified: true, omitted: 2 });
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
  // A check slower than the history wait leaves the last checked result in place for that read, so read until this one lands.
  let data!: Awaited<ReturnType<typeof inbox>>;
  await vi.waitFor(async () => { data = await inbox(); expect(data.decision_history.verified).toBe(false); }, { timeout: 5 * SECOND_MS, interval: POLL_MS });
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
  const card = await hold("template_init");
  expect((await decide(card, "approve")).status).toBe(409);
  expect((await inbox()).items.find(item => item.item_id === card.item_id)?.resolved).toBe(false);
  expect((await decide(card, "deny")).status).toBe(200);
  expect((await mutation).status).toBe(403);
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
    expect(data.data.item).toMatchObject({ resolved: true, decision: "approve", decision_recording: fault === "stuck" ? "pending" : "failed" });
    expect(await render(channel!, { items: [data.data.item], decision_history: { state: "loading", checked_at: null, verified: false, omitted: 0 } })).toContain(fault === "stuck" ? "Not yet confirmed in your audit log" : "Decision was not recorded");
  }
  expect(fixture.lockdown).toHaveBeenCalledTimes(2);
  expect((await readLockdownStatus(home.defaultFortressPath))?.active).toBe(true);
  const refusal = await enqueue("fortress/lockdown");
  const denied = await decide(refusal, "deny");
  expect(denied.status).toBe(200);
  expect((await denied.json() as { data: { item: HubApprovalPendingItem } }).data.item).toMatchObject({ resolved: true, decision: "deny", decision_recording: fault === "stuck" ? "pending" : "failed" });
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
    { method: "POST", headers, signal: AbortSignal.timeout(SECOND_MS * 2) });
  expect(response.status).toBe(200);
  expect((await response.json() as { data: { item: HubApprovalPendingItem } }).data.item).toMatchObject({ decision: "deny", decision_recording: "pending" });
  expect((await fixture.service.getTask(task.id)).status).toBe("in_progress");
}, BOOT_BUDGET_MS);

it.each(["approve", "deny"] as const)("healthy hub lockdown %s reports the real recording sentence and row", async decision => {
  await bootMcp();
  controlFixture();
  const held = await enqueue("fortress/lockdown");
  const response = await decide(held, decision);
  expect(response.status).toBe(200);
  const item = (await response.json() as { data: { item: HubApprovalPendingItem } }).data.item;
  expect(item.decision_recording).toBe("recorded");
  expect(await render(channel!, { ...(await inbox()), items: [item] }, "", 'decisionRecordLine(data.items[0], given.decision)', { decision })).toBe(" Recorded in your audit log.");
  const rows = (await app!.auditLog.query({ limit: CHARTER_DECIDED_HISTORY_LIMIT })).entries;
  expect(rows.filter(row => row.operation === `gate_${decision}:lockdown` && row.details?.approval_audit_id === held.item_id)).toHaveLength(1);
}, BOOT_BUDGET_MS);

it.each(["late", "failed"] as const)("protective recording %s updates the stored card and served page without another decision", async outcome => {
  await bootMcp();
  const fixture = controlFixture();
  const audit = app!.auditLog;
  const append = audit.appendCritical.bind(audit);
  let release!: () => void;
  const barrier = new Promise<void>(resolve => { release = resolve; });
  vi.spyOn(audit, "appendCritical").mockImplementation(async input => {
    if (input.operation === "gate_approve:lockdown") {
      if (outcome === "failed") throw new Error("private fixture content");
      await barrier;
    }
    return append(input);
  });
  const stderr = vi.spyOn(process.stderr, "write");
  const held = await enqueue("agents/fixture-agent/lockdown");
  const start = Date.now();
  try {
    const response = await decide(held, "approve");
    expect(response.status).toBe(200);
    expect(fixture.lockdown).toHaveBeenCalledTimes(1);
    const item = (await response.json() as { data: { item: HubApprovalPendingItem } }).data.item;
    expect(item.decision_recording).toBe(outcome === "late" ? "pending" : "failed");
    const sentence = outcome === "late" ? " Not yet confirmed in your audit log." : " Decision was not recorded.";
    expect(await render(channel!, { ...(await inbox()), items: [item] }, "", 'decisionRecordLine(data.items[0], "approve")')).toBe(sentence);
    if (outcome === "late") {
      // Three seconds exceeds the one-second acknowledgement wait and exercises late storage completion.
      await new Promise(resolve => setTimeout(resolve, Math.max(0, 3 * SECOND_MS - (Date.now() - start))));
      release();
      await vi.waitFor(() => expect(fixture.service.listInbox().find(card => card.item_id === held.item_id)).toMatchObject({ decision_recording: "recorded" }));
    }
    // Keep history unavailable so the assertion proves the stored-card update, not a verified-history replacement.
    vi.spyOn(audit, "query").mockImplementation(() => new Promise(() => {}));
    const later = await inbox();
    const finalCard = later.items.find(card => card.approval_audit_id === held.item_id)!;
    expect(finalCard.decision_recording).toBe(outcome === "late" ? "recorded" : "failed");
    expect(await render(channel!, later, "", ACKNOWLEDGED_MESSAGE, { approvalId: held.item_id, attemptId: item.decision_attempt_id, sentence })).toBe("Allowed." + (outcome === "late" ? " Recorded in your audit log." : sentence));
    if (outcome === "failed") {
      const lines = stderr.mock.calls.map(call => String(call[0])).filter(line => line.includes("Protective decision audit write failed"));
      expect(lines).toEqual(["[Sanctuary] Protective decision audit write failed.\n"]);
      expect(JSON.stringify(lines)).not.toContain("private fixture content");
      expect((await inbox()).items.find(card => card.approval_audit_id === held.item_id)?.decision_recording).toBe("failed");
    }
  } finally { release(); }
}, BOOT_BUDGET_MS);

const grantSchedules = ["lockdown_lift", "unwrap", "policy"] as const;
it.each(grantSchedules.flatMap(action => [false, true].flatMap(refuse => [false, true].map(fortress => ({ action, refuse, fortress })))))
("queued $action loses to newer protection (refusal=$refuse, fortress=$fortress)", async ({ action, refuse, fortress }) => {
  await bootMcp();
  const fixture = controlFixture();
  fixture.deps.agentRegistry.updateStatus(fixture.record.agent_id, "locked_down");
  const held = await enqueue(`agents/fixture-agent/${action}`, action === "policy" ? { policy_id: "next-policy" } : {});
  const audit = app!.auditLog;
  const queue = audit as unknown as { appendQueue: Promise<void> };
  let release!: () => void;
  const barrier = new Promise<void>(resolve => { release = resolve; });
  queue.appendQueue = queue.appendQueue.then(() => barrier);
  const append = vi.spyOn(audit, "appendCritical");
  const approving = decide(held, "approve");
  try {
    await vi.waitFor(() => expect(append.mock.calls.some(([row]) => row.operation.startsWith("gate_approve:"))).toBe(true));
    const repeat = await decide(held, "approve");
    expect(repeat.status).toBe(409);
    expect(await repeat.text()).toContain("An earlier approval is still waiting for its audit row");
    const waitingData = await inbox();
    expect(await render(channel!, waitingData, "", 'state.approvals.lock = {status:"pending",action:"approve",itemId:given.itemId}; approvalDecisionDisabled(data.items.find(item => item.item_id === given.itemId), "deny")', { itemId: held.item_id })).toBe("");
    if (refuse) expect((await decide(held, "deny")).status).toBe(200);
    expect((await decide(await enqueue(fortress ? "fortress/lockdown" : "agents/fixture-agent/lockdown"), "approve")).status).toBe(200);
    expect(fixture.lockdown).toHaveBeenCalledTimes(1);
    release();
    expect((await approving).status).toBe(409);
    await audit.flush();
    expect(fixture.lift).not.toHaveBeenCalled();
    expect(fixture.unwrap).not.toHaveBeenCalled();
    expect(fixture.policy).not.toHaveBeenCalled();
    expect(fixture.deps.agentRegistry.get(fixture.record.agent_id)?.status).toBe("locked_down");
    const rows = (await audit.query({ limit: CHARTER_DECIDED_HISTORY_LIMIT })).entries;
    expect(rows.filter(row => row.operation === "approval_not_applied" && row.details?.approval_audit_id === held.item_id)).toHaveLength(1);
    const data = await inbox();
    expect(data.items.find(card => card.approval_audit_id === held.item_id && card.decision === "approve")?.decision_history?.not_applied).toBe(true);
    expect(await render(channel!, data)).toContain("Approved, not applied");
    expect(await render(channel!, data, "", 'renderTemplate("activity.approval.approval_not_applied", [])')).toBe("Approved, not applied.");
  } finally { release(); await approving; }
}, BOOT_BUDGET_MS);

it("a grant deadline reopens its card and a late row records not applied without an effect", async () => {
  await bootMcp();
  const fixture = controlFixture();
  const held = await enqueue("agents/fixture-agent/unwrap");
  const audit = app!.auditLog;
  const queue = audit as unknown as { appendQueue: Promise<void> };
  let release!: () => void;
  queue.appendQueue = queue.appendQueue.then(() => new Promise<void>(resolve => { release = resolve; }));
  try {
    const response = await decide(held, "approve");
    expect(response.status).toBe(409);
    expect(await response.text()).toContain("The approval could not be recorded and nothing was changed");
    expect(fixture.service.listInbox().find(card => card.item_id === held.item_id)?.resolved).toBe(false);
    const retry = await decide(held, "approve");
    expect(retry.status).toBe(409);
    expect(await retry.text()).toContain("An earlier approval is still waiting for its audit row");
    release();
    await audit.flush();
    await vi.waitFor(async () => expect((await inbox()).items.find(card => card.decision === "approve")?.decision_history?.not_applied).toBe(true));
    expect(fixture.unwrap).not.toHaveBeenCalled();
    expect(fixture.service.listInbox().find(card => card.item_id === held.item_id)?.resolved).toBe(false);
    expect(await render(channel!, await inbox())).toContain("Approved, not applied");
  } finally { release?.(); }
}, BOOT_BUDGET_MS);

it("a started export failure closes its card and permits a new export without reminting", async () => {
  await bootMcp();
  const fixture = controlFixture();
  fixture.exportBundle.mockRejectedValue(new Error("private export failure"));
  const held = await enqueue("fortress/exit-bundle/export");
  expect((await decide(held, "approve")).status).toBe(500);
  expect(fixture.service.listInbox().find(card => card.item_id === held.item_id)).toMatchObject({ resolved: true, resolution_payload: { outcome: "failed" } });
  expect((await decide(held, "approve")).status).toBe(409);
  // The closed card and its audit row are one decision, so the page lists it once.
  await vi.waitFor(async () => {
    const cards = (await inbox()).items.filter(card => card.approval_audit_id === held.item_id);
    expect(cards.map(card => [card.decision, card.decision_history?.source, card.decision_history?.decided_by])).toEqual([["approve", "verified", "human"]]);
  });
  await enqueue("fortress/exit-bundle/export");
  expect(fixture.exportBundle).toHaveBeenCalledTimes(1);
}, BOOT_BUDGET_MS);

it("a history check stuck beyond ten minutes expires verified evidence and shows both check times", async () => {
  await bootMcp();
  const fixture = controlFixture();
  let now = Date.now();
  fixture.deps.now = () => new Date(now);
  const completed = await inbox();
  expect(completed.decision_history.state).toBe("verified");
  now += SECOND_MS;
  const query = vi.spyOn(app!.auditLog, "query").mockImplementation(() => new Promise(() => {}));
  const reading = await inbox();
  expect(reading.decision_history).toMatchObject({ state: "verified", checked_at: completed.decision_history.checked_at, started_at: new Date(now).toISOString() });
  now += AUDIT_CHAIN_VERIFIED_MAX_AGE_MS;
  const expired = await inbox();
  expect(expired.decision_history).toMatchObject({ state: "loading", verified: false, checked_at: completed.decision_history.checked_at, started_at: new Date(now - AUDIT_CHAIN_VERIFIED_MAX_AGE_MS).toISOString() });
  expect(query).toHaveBeenCalledTimes(1);
  const page = await render(channel!, expired);
  expect(page).toContain("History is loading; last checked " + completed.decision_history.checked_at);
  expect(page).toContain("History check started " + new Date(now - AUDIT_CHAIN_VERIFIED_MAX_AGE_MS).toISOString());
}, BOOT_BUDGET_MS);

it("300 sequential refused calls leave every critical row settled before the last reply", async () => {
  await bootMcp();
  const audit = app!.auditLog;
  const append = audit.appendCritical.bind(audit);
  let unsettled = 0;
  let maximum = 0;
  let completed = 0;
  vi.spyOn(audit, "appendCritical").mockImplementation(async input => {
    if (!input.operation.startsWith("gate_deny:")) return append(input);
    maximum = Math.max(maximum, ++unsettled);
    try { return await append(input); } finally { unsettled--; completed++; }
  });
  const calls = CHARTER_DECIDED_HISTORY_LIMIT * 15; // Fifteen full displays exercise 300 sequential refusals.
  for (let i = 0; i < calls; i++) await client!.callTool({ name: "state_delete", arguments: { namespace: "fixture", key: "unused", approval_ref: "invalid" } });
  expect(maximum).toBe(1);
  expect(unsettled).toBe(0);
  expect(completed).toBe(calls);
  expect((await audit.query({ limit: calls * 2 })).entries.filter(row => row.operation === "gate_deny:state_delete")).toHaveLength(calls);
}, BOOT_BUDGET_MS);

/** Hold each named critical row until its own release; every other write goes straight through. Install once per test. */
function holdRows(...operations: string[]) {
  const audit = app!.auditLog;
  // A second install would capture the first one's mock and call itself for ever.
  expect(vi.isMockFunction(audit.appendCritical)).toBe(false);
  const append = audit.appendCritical.bind(audit);
  const waiting: string[] = [];
  const written: string[] = [];
  const gates = new Map(operations.map(operation => {
    let open!: () => void;
    const barrier = new Promise<void>(resolve => { open = resolve; });
    return [operation, { open, barrier }];
  }));
  vi.spyOn(audit, "appendCritical").mockImplementation(async input => {
    const gate = gates.get(input.operation);
    if (gate !== undefined) { waiting.push(input.operation); await gate.barrier; }
    const row = await append(input);
    written.push(input.operation);
    return row;
  });
  return { waiting, written, release: (operation?: string) => {
    for (const [name, gate] of gates) if (operation === undefined || operation === name) gate.open();
  } };
}

it("a refused card stays refused when a second approval arrives while the refusal is being recorded", async () => {
  await bootMcp();
  const fixture = controlFixture();
  fixture.deps.agentRegistry.updateStatus(fixture.record.agent_id, "locked_down");
  const held = await enqueue("agents/fixture-agent/lockdown_lift");
  const [approval, denial] = ["gate_approve:lockdown_lift", "gate_deny:lockdown_lift"];
  const rows = holdRows(approval, denial);
  const first = decide(held, "approve");
  let refusal: Promise<Response> | undefined;
  let refusalAnswered = false;
  // Without its one-second acknowledgement the refusal stays in flight until its row is released, however slow the machine is.
  const schedule = globalThis.setTimeout;
  const timers = vi.spyOn(globalThis, "setTimeout").mockImplementation(((run: () => void, delay?: number, ...args: unknown[]) =>
    Reflect.apply(schedule, globalThis, [run, delay === PROTECTIVE_RECORD_WAIT_MS ? BOOT_BUDGET_MS : delay, ...args])) as typeof setTimeout);
  try {
    await vi.waitFor(() => expect(rows.waiting).toEqual([approval]));
    refusal = decide(held, "deny").finally(() => { refusalAnswered = true; });
    await vi.waitFor(() => expect(rows.waiting).toEqual([approval, denial]));
    rows.release(approval);
    expect((await first).status).toBe(409);
    // Once the first row is written, only the refusal's claim on the card can turn a second approval away.
    await vi.waitFor(() => expect(rows.written).toContain(approval), { interval: 1 });
    expect((await decide(held, "approve")).status).toBe(409);
    expect(refusalAnswered).toBe(false);
    rows.release(denial);
    const answer = await refusal;
    expect(answer.status).toBe(200);
    expect((await answer.json() as { data: { item: HubApprovalPendingItem } }).data.item.decision).toBe("deny");
    await app!.auditLog.flush();
    expect(fixture.lift).not.toHaveBeenCalled();
    expect(fixture.deps.agentRegistry.get(fixture.record.agent_id)?.status).toBe("locked_down");
  } finally { timers.mockRestore(); rows.release(); await first; await refusal; }
}, BOOT_BUDGET_MS);

it("an applied retry is shown beside an earlier approval that was not applied", async () => {
  await bootMcp();
  const fixture = controlFixture();
  fixture.deps.agentRegistry.updateStatus(fixture.record.agent_id, "locked_down");
  const held = await enqueue("agents/fixture-agent/lockdown_lift");
  const rows = holdRows("gate_approve:lockdown_lift");
  const first = decide(held, "approve");
  try {
    await vi.waitFor(() => expect(rows.waiting).toHaveLength(1));
    expect((await decide(await enqueue("agents/fixture-agent/lockdown"), "approve")).status).toBe(200);
  } finally { rows.release(); }
  expect((await first).status).toBe(409);
  await vi.waitFor(async () => expect((await inbox()).items.find(card => card.resolved && card.approval_audit_id === held.item_id)?.decision_history?.not_applied).toBe(true));
  // The next check never finishes, so the page has the older verified history and this session's own cards.
  const stuck = vi.spyOn(app!.auditLog, "query").mockImplementation(() => new Promise(() => {}));
  expect((await decide(held, "approve")).status).toBe(200);
  expect(fixture.lift).toHaveBeenCalledTimes(1);
  const cards = (await inbox()).items.filter(card => card.resolved && card.approval_audit_id === held.item_id);
  expect(cards.map(card => [card.decision, card.decision_history?.source, card.decision_history?.not_applied ?? false])).toEqual([
    ["approve", "session", false], ["approve", "verified", true],
  ]);
  // Once both rows are verified, as after a restart, the two attempts are still two entries and nothing counts as omitted.
  stuck.mockRestore();
  const after = await inbox(await restart());
  expect(after.items.filter(card => card.approval_audit_id === held.item_id).map(card => [card.decision, card.decision_history?.source, card.decision_history?.not_applied ?? false])).toEqual([
    ["approve", "verified", false], ["approve", "verified", true],
  ]);
  expect(new Set(after.items.map(card => card.item_id)).size).toBe(after.items.length);
  expect(after.decision_history).toMatchObject({ verified: true, omitted: 0 });
}, BOOT_BUDGET_MS);

it.each(["another agent", "an agent that was removed and added again"] as const)("a waiting grant loses to a newer lockdown of %s", async subject => {
  await bootMcp();
  const fixture = controlFixture();
  const registry = fixture.deps.agentRegistry as InMemoryLocalAgentRegistry;
  const other = subject === "another agent" ? "other-agent" : fixture.record.agent_id;
  registry.put({ ...fixture.record, agent_id: other });
  const held = await enqueue("agents/fixture-agent/unwrap");
  const rows = holdRows("gate_approve:unwrap");
  const approving = decide(held, "approve");
  try {
    await vi.waitFor(() => expect(rows.waiting).toHaveLength(1));
    expect((await decide(await enqueue(`agents/${other}/lockdown`), "approve")).status).toBe(200);
    registry.remove(other);
    registry.put({ ...fixture.record, agent_id: other });
  } finally { rows.release(); }
  const answer = await approving;
  expect(answer.status).toBe(409);
  expect(await answer.text()).toContain("This approval was abandoned and nothing was changed");
  expect(fixture.unwrap).not.toHaveBeenCalled();
  // The card stays open, so the operator can simply approve again.
  expect((await decide(held, "approve")).status).toBe(200);
  expect(fixture.unwrap).toHaveBeenCalledTimes(1);
}, BOOT_BUDGET_MS);

it("the direct decision route tells a duplicate approver that the first one is still waiting", async () => {
  await bootMcp();
  (channel! as unknown as { templateInitDeps: { isAgentWrapped: () => Promise<boolean> } }).templateInitDeps.isAgentWrapped = async () => true;
  const rows = holdRows("gate_approve:template_init");
  const mutation = fetch(base() + "/api/templates/research-assistant/init", { method: "POST", headers,
    body: JSON.stringify({ agent_name: "fixture-agent" }) });
  await hold("template_init");
  const id = [...(channel! as unknown as { pending: Map<string, unknown> }).pending.keys()][0]!;
  const approve = () => fetch(base() + `/api/approve/${id}`, { method: "POST", headers });
  const first = approve();
  try {
    await vi.waitFor(() => expect(rows.waiting).toHaveLength(1));
    const repeat = await approve();
    expect(repeat.status).toBe(409);
    expect(await repeat.text()).toContain("An earlier approval is still waiting for its audit row");
  } finally { rows.release(); }
  expect((await first).status).toBe(200);
  expect((await mutation).status).not.toBe(403);
}, BOOT_BUDGET_MS);

it("an approval recorded after its hold expired is not applied, even when the expiry timer is late", async () => {
  await bootMcp();
  (channel! as unknown as { templateInitDeps: { isAgentWrapped: () => Promise<boolean> } }).templateInitDeps.isAgentWrapped = async () => true;
  const rows = holdRows("gate_approve:template_init");
  const mutation = fetch(base() + "/api/templates/research-assistant/init", { method: "POST", headers,
    body: JSON.stringify({ agent_name: "fixture-agent" }) });
  const held = await hold("template_init");
  const approving = decide(held, "approve");
  try {
    await vi.waitFor(() => expect(rows.waiting).toHaveLength(1));
    // The published deadline passes while the row is being written; the sixty-second timer has not fired yet.
    for (const pending of (channel! as unknown as { pending: Map<string, { expires_at: string }> }).pending.values())
      pending.expires_at = new Date(Date.now() - 1).toISOString();
  } finally { rows.release(); }
  expect((await approving).status).toBe(409);
  // Nobody decides again and the timer is still far off: the waiting request is refused as timed out, and no template was started.
  expect((await mutation).status).toBe(403);
  expect((await inbox()).items.some(card => !card.resolved && card.approval_audit_id === held.approval_audit_id)).toBe(false);
}, BOOT_BUDGET_MS);

it("the late row of a failed lockdown never marks the refusal that followed it as recorded", async () => {
  await bootMcp();
  const fixture = controlFixture();
  fixture.lockdown.mockRejectedValue(new Error("fixture cannot lock down"));
  const held = await enqueue("agents/fixture-agent/lockdown");
  const [approval, denial] = ["gate_approve:lockdown", "gate_deny:lockdown"];
  const rows = holdRows(approval, denial);
  const recording = () => (fixture.service.listInbox().find(card => card.item_id === held.item_id) as HubApprovalPendingItem).decision_recording;
  try {
    expect((await decide(held, "approve")).status).toBe(500);
    const answer = await decide(held, "deny");
    expect(answer.status).toBe(200);
    expect((await answer.json() as { data: { item: HubApprovalPendingItem } }).data.item).toMatchObject({ decision: "deny", decision_recording: "pending" });
    rows.release(approval);
    await vi.waitFor(() => expect(rows.written).toEqual([approval]));
    await new Promise(resolve => setImmediate(resolve)); // Lets the settled row's own callbacks run first.
    expect(recording()).toBe("pending");
    rows.release(denial);
    await vi.waitFor(() => expect(recording()).toBe("recorded"));
  } finally { rows.release(); }
}, BOOT_BUDGET_MS);

it("an older attempt's verified row never stands in for a retry whose own row failed", async () => {
  await bootMcp();
  const fixture = controlFixture();
  fixture.lockdown.mockRejectedValueOnce(new Error("fixture cannot lock down"));
  const held = await enqueue("agents/fixture-agent/lockdown");
  expect((await decide(held, "approve")).status).toBe(500);
  await app!.auditLog.flush();
  const append = app!.auditLog.appendCritical.bind(app!.auditLog);
  vi.spyOn(app!.auditLog, "appendCritical").mockImplementation(async input => {
    if (input.operation === "gate_approve:lockdown") throw new Error("fixture disk full");
    return append(input);
  });
  const answer = await decide(held, "approve");
  expect(answer.status).toBe(200);
  const item = (await answer.json() as { data: { item: HubApprovalPendingItem } }).data.item;
  expect(item).toMatchObject({ decision: "approve", decision_recording: "failed" });
  // The first attempt's row is verified; the retry is listed beside it and still says that it was not recorded.
  let data!: Awaited<ReturnType<typeof inbox>>;
  await vi.waitFor(async () => { data = await inbox(); expect(data.items.some(card => card.decision_history?.source === "verified")).toBe(true); });
  const cards = data.items.filter(card => card.resolved && card.approval_audit_id === held.item_id);
  expect(cards.map(card => [card.decision_history?.source, card.decision_recording]).sort()).toEqual([["session", "failed"], ["verified", undefined]]);
  expect(new Set(cards.map(card => card.decision_attempt_id)).size).toBe(2);
  const sentence = " Decision was not recorded.";
  const acknowledge = (order: typeof cards) => render(channel!, { ...data, items: order }, "", ACKNOWLEDGED_MESSAGE, { approvalId: held.item_id, attemptId: item.decision_attempt_id, sentence });
  expect(await acknowledge(cards)).toBe("Allowed." + sentence);
  expect(await acknowledge([...cards].reverse())).toBe("Allowed." + sentence);
}, BOOT_BUDGET_MS);
