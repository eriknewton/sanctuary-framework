/** Durable decisions exercised through the MCP factory, standalone boot, HTTP and the served client script. */
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { mkdir, readFile, writeFile, readdir } from "node:fs/promises";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { fileURLToPath } from "node:url";
import { join } from "node:path";
import { createContext, runInContext } from "node:vm";
import { AuditLog, type PersistedAuditEnvelopeV2 } from "../../../src/operational/audit-log.js";
import { FilesystemStorage } from "../../../src/storage/filesystem.js";
import { derivePurposeKey } from "../../../src/core/key-derivation.js";
import { encrypt } from "../../../src/core/encryption.js";
import { stringToBytes, toBase64url } from "../../../src/core/encoding.js";
import { AUDIT_CHAIN_SCHEMA_VERSION, computeAuditEntryHash } from "../../../src/audit/chain.js";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createSanctuaryServer, type SanctuaryServer } from "../../../src/index.js";
import { startStandaloneDashboard } from "../../../src/dashboard-standalone.js";
import { DashboardApprovalChannel } from "../../../src/principal-policy/dashboard.js";
import { generateDefaultPolicyYaml } from "../../../src/principal-policy/loader.js";
import { createTempHome, TEST_PASSPHRASE } from "../../helpers/temp-fortress.js";
import { getFreePort } from "../../helpers/free-port.js";
import { CHARTER_DECIDED_HISTORY_LIMIT } from "../../../src/hub/constants.js";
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
  const response = await fetch(base(dashboard) + "/api/hub/inbox", { headers });
  expect(response.status).toBe(200);
  return ((await response.json()) as { data: { items: HubApprovalPendingItem[]; decision_history: { verified: boolean; omitted: number } } }).data;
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
async function render(dashboard: DashboardEndpoint, data: Awaited<ReturnType<typeof inbox>>) {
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
    data,
  });
  runInContext(script!, context);
  return runInContext('applyInboxPayload(data); sourceLoaded = function () { return true; }; renderApprovalsScreen()', context) as string;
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
  expect(data.decision_history).toEqual({ verified: true, omitted: 2 });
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

it("bounds first and repeated HTTP history reads on a 25,000-row chain using the verified cache", async () => {
  await bootMcp();
  const masterKey = new Uint8Array(app!.masterKey);
  const storage = new FilesystemStorage(join(home.defaultFortressPath, "state"));
  // Settle the production graph before publishing fixture bytes so no background audit append races the seeded chain.
  await client!.close(); client = undefined;
  await app!.cleanup(); app = undefined;
  await channel!.stop(); channel = undefined;
  const head = await new AuditLog(storage, masterKey).getChainHead();
  const encryptionKey = derivePurposeKey(masterKey, "audit-log");
  const count = 25_000; // Requested adversarial chain size.
  const fixtureTip = count - 1; // Standalone boot appends one intelligence_config_loaded row before serving.
  let prevHash = head.entry_hash;
  // Byte-identical fixture envelopes avoid quadratic setup from 25,000 separately locked appends.
  // The final real append establishes the authenticated head, as in aggregator-listing-eager.test.ts.
  for (let sequence = head.sequence + 1; sequence < fixtureTip; sequence++) {
    const timestamp = new Date().toISOString();
    const payload = { timestamp, layer: "l2", operation: "gate_deny:fixture", identity_id: "system", result: "failure",
      details: { tier: 1, decided_by: "auto", approval_audit_id: `large-${sequence}` } };
    const encrypted_payload_bytes = toBase64url(stringToBytes(JSON.stringify(encrypt(stringToBytes(JSON.stringify(payload)), encryptionKey))));
    const envelope: PersistedAuditEnvelopeV2 = { schema_version: AUDIT_CHAIN_SCHEMA_VERSION, sequence,
      prev_hash: prevHash, timestamp, encrypted_payload_bytes,
      entry_hash: computeAuditEntryHash({ schema_version: AUDIT_CHAIN_SCHEMA_VERSION, sequence, prev_hash: prevHash, timestamp, encrypted_payload_bytes }) };
    // Must match persistChainedEntry in operational/audit-log.ts: twenty decimal digits preserve key ordering.
    // Offline fixture bytes use the FilesystemStorage .enc layout; the real reader still authenticates every envelope.
    await writeFile(join(home.defaultFortressPath, "state", "_audit", `entry-${String(sequence).padStart(20, "0")}-fixture.enc`),
      JSON.stringify(envelope), { mode: 0o600 });
    prevHash = envelope.entry_hash;
  }
  const writer = new AuditLog(storage, masterKey, { checkpointInterval: 0, integrityMode: "lenient" });
  await writer.appendCritical({ layer: "l2", operation: "gate_deny:fixture", identity_id: "system", result: "failure",
    details: { tier: 1, decided_by: "auto", approval_audit_id: "large-tail" } });
  await writer.flush();
  const dashboard = await restart();
  masterKey.fill(0);
  const reader = (dashboard as unknown as { auditLog: AuditLog }).auditLog;
  expect(reader.currentInMemorySequence()).toBe(count);
  // Force the first real page read to pay the full verification cost; the repeated page must reuse its verified view.
  (reader as unknown as { verificationCache: Map<string, unknown> }).verificationCache.clear();
  (reader as unknown as { lastFullVerifyAtMs: number }).lastFullVerifyAtMs = 0;
  const start = performance.now();
  const first = await inbox(dashboard);
  const firstMs = performance.now() - start;
  const readerStorage = (reader as unknown as { storage: FilesystemStorage }).storage;
  const reads = vi.spyOn(readerStorage, "read");
  const decryptions = vi.spyOn(reader as unknown as {
    decryptEntryPayload: (encrypted: unknown) => Promise<Uint8Array>;
  }, "decryptEntryPayload");
  const repeatStart = performance.now();
  const repeated = await inbox(dashboard);
  const repeatedMs = performance.now() - repeatStart;
  const payloadReads = reads.mock.calls.filter(([namespace, key]) => namespace === "_audit" && key.startsWith("entry-")).length;
  process.stderr.write(JSON.stringify({ chain_rows: count, first_read_ms: firstMs, repeated_read_ms: repeatedMs,
    repeated_payload_reads: payloadReads, repeated_decryptions: decryptions.mock.calls.length }) + "\n");
  expect(first.decision_history.verified).toBe(true);
  expect(first.items).toHaveLength(CHARTER_DECIDED_HISTORY_LIMIT);
  expect(first.decision_history.omitted).toBe(fixtureTip - head.sequence - CHARTER_DECIDED_HISTORY_LIMIT);
  expect(repeated.items).toEqual(first.items);
  // The existing byte-pass backstop still reads bytes; exact-byte cache hits must reuse their verified decrypted entries.
  expect(payloadReads).toBeLessThanOrEqual(count); // At most one bounded byte pass for this one page request.
  expect(decryptions).not.toHaveBeenCalled();
  expect(repeatedMs).toBeLessThan(firstMs);
  expect(await render(dashboard, first)).toContain("AUTOMATIC REFUSAL");
}, BOOT_BUDGET_MS * 3); // Three boot budgets include writing and verifying the requested 25,000 filesystem rows.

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
