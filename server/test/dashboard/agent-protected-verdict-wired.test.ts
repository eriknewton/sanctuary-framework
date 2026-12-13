// fail-before-exempt: await async writePersistedLocalAgents custody write in post-merge test fixture
import { agreeingHermesParity, installHermesParityHook, clearHermesParityHook } from "../helpers/hermes-parity.js";
import { POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE } from "../../src/principal-policy/posture-home-types.js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdir, writeFile, readFile, rm, symlink, rename } from "node:fs/promises"; // Fixture observations follow completed custody writes.
import { createServer, createConnection, type Socket, type Server } from "node:net";
import { runInNewContext } from "node:vm";
import { AGENT_PILL_FN_SOURCE } from "../../src/principal-policy/posture-html-shared.js";
import { join } from "node:path";
import { ed25519 } from "@noble/curves/ed25519";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import { startStandaloneDashboard } from "../../src/dashboard-standalone.js";
import { runInit } from "../../src/wrap/init.js";
import { createIdentity } from "../../src/core/identity.js";
import { derivePurposeKey } from "../../src/core/key-derivation.js";
import { IdentityManager } from "../../src/cognitive/tools.js";
import type { V11Bindings } from "../../src/dashboard/v1_1/wiring.js";
import { CastleWallAgentController } from "../../src/dashboard/v1_1/castle-wall-agent-controller.js";
import { runWrap, buildLocalAgentRecord } from "../../src/wrap/cli.js";
import { readPersistedLocalAgents, writePersistedLocalAgents, localAgentsFilePath } from "../../src/hub/agent-registry-persistence.js";
import { fortressIdFromStoragePath } from "../../src/dashboard/v1_1/wiring.js";
import { MacOSFlowEventConsumer } from "../../src/castle-wall/runtime/macos-flow-events.js";
import { frame, parseFrame } from "../../src/castle-wall/ipc/framing.js";
import { canonicalize } from "../../src/core/canonical-json.js";
import { producerSigningBytes, toBase64url } from "../../src/castle-wall/runtime/producer-signature.js";
import { CASTLE_WALL_PRODUCER_SIG_KEY_ID_V1 } from "../../src/castle-wall/constants.js";
import { agentTableRow, bootAgentPage, visibleText } from "./v1_1/fixtures/agent-page-rig.js";
import { createTempFortress, TEST_PASSPHRASE } from "../helpers/temp-fortress.js";
import { availabilitySnapshot, makeAvailabilityProducerKey, signAvailabilityReport } from "../castle-wall/runtime/availability-report-helper.js";
import { DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS as LIVE_MS } from "../../src/castle-wall/runtime/enforcement-availability.js";
import { DEFAULT_ENFORCEMENT_FRESHNESS_MS as EVIDENCE_MS, ENFORCEMENT_FUTURE_SKEW_MS as SKEW } from "../../src/principal-policy/posture.js";
import type { PostureHome } from "../../src/principal-policy/posture-home-types.js";
import type { PosturePanelStore } from "../../src/principal-policy/panel-producer.js";
import { AUDIT_EAGER_SENTINEL_INTERVAL_MS } from "../../src/operational/audit-log.js";
import type { AuditLog } from "../../src/operational/audit-log.js";
import type { FlowDecisionRecordedNotification, EnforcementAvailabilityReportNotification } from "../../src/castle-wall/ipc/messages.js";

// A Mac with the wall installed has a real host-wide producer key, which readers prefer.
// An unused path inside the fixture fortress leaves the fixture's own key as the one under test.
vi.mock("../../src/castle-wall/runtime/producer-signature.js", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../../src/castle-wall/runtime/producer-signature.js")>();
  return { ...actual, loadFortressProducerKey: (storagePath: string, options: Parameters<typeof actual.loadFortressProducerKey>[1] = {}) =>
    actual.loadFortressProducerKey(storagePath, { macosProducerPubKeyPath: join(storagePath, "no-host-wide-producer.pub"), ...options }) };
});

const TOKEN = "protected-agent-test";
const UID = 601; // Fixture confined account, above the system band.
const SECOND_UID = UID + 1;
const SECOND = 1000;
const auth = { Authorization: `Bearer ${TOKEN}` };
const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => {
  const errors: unknown[] = [];
  for (const cleanup of cleanups.splice(0).reverse()) {
    try { await cleanup(); } catch (error) { errors.push(error); }
  }
  vi.restoreAllMocks();
  if (errors.length) throw new AggregateError(errors, "fixture cleanup failed");
});

function signedFlow(privateKey: Uint8Array, capturedAt: number, uid = UID, negative = false): FlowDecisionRecordedNotification {
  // audit_token_t has eight little-endian UInt32 words; RUID is word 3.
  const token = Buffer.alloc(8 * 4); token.writeUInt32LE(uid, 3 * 4);
  const flow: FlowDecisionRecordedNotification = {
    type: "flow_decision_recorded", decision: "drop", destination: { host: "example.test", ip: "192.0.2.1", port: 443, protocol: "tcp", hostname_source: "sni", opaque: false },
    ...(negative ? { enforcement: availabilitySnapshot({ provider_bound: false }) } : {}),
    agent: { id: token.toString("hex"), template: "coding-assistant" }, matched_rule_id: "test-rule", recorded_at: new Date(capturedAt).toISOString(),
  };
  const seq = 1; // First and only audit flow in each isolated consumer.
  const event = canonicalize({ timestamp: flow.recorded_at, layer: "l1", operation: "egress_blocked", identity_id: flow.agent.id, result: "blocked",
    details: { agent_id: flow.agent.id, agent_template: flow.agent.template, dest_host: flow.destination.host, dest_ip: flow.destination.ip,
      dest_port: flow.destination.port, dest_protocol: flow.destination.protocol, decision: flow.decision,
      prior_sha256_hex: null, rule_id: flow.matched_rule_id, seq, source: "macos_extension", ...(flow.enforcement ? { enforcement: flow.enforcement } : {}) } });
  flow.producer = { event_canonical_json: event, captured_at_unix_ms: capturedAt, seq, prior_sha256_hex: null,
    signature_b64url: toBase64url(ed25519.sign(producerSigningBytes(event, capturedAt, seq), privateKey)), key_id: CASTLE_WALL_PRODUCER_SIG_KEY_ID_V1 };
  return flow;
}

async function rig(options: { evidenceAge?: number; evidenceUid?: number; unsigned?: boolean; noKey?: boolean; duplicate?: boolean; ownerMismatch?: boolean; initialized?: boolean; noEvidence?: boolean; reportAge?: number; olderDaemon?: boolean; readerNoKey?: boolean; negativeEvidence?: boolean; nonGreen?: boolean; egressFailure?: boolean; hermes?: boolean } = {}) {
  const fortress = await createTempFortress("av"); cleanups.push(fortress.cleanup);
  if (options.initialized) {
    // Real init seeds operator identity and the vault note; the suite's injected keychain never reaches the OS.
    const initialized = await runInit({ fortress: fortress.storagePath, noConfirm: true });
    const disclosure = await readFile(initialized.recoveryKeyDisclosurePath, "utf8");
    const recovery = disclosure.match(/Recovery key:\s*(\S+)/)?.[1];
    expect(recovery).toBeTruthy();
    const prior = process.env.SANCTUARY_RECOVERY_KEY;
    process.env.SANCTUARY_RECOVERY_KEY = recovery;
    cleanups.push(async () => { if (prior === undefined) delete process.env.SANCTUARY_RECOVERY_KEY; else process.env.SANCTUARY_RECOVERY_KEY = prior; });
    await mkdir(join(fortress.home, ".hermes"), { recursive: true });
    await writeFile(join(fortress.home, ".hermes", "cli-config.json"), JSON.stringify({ mcp_servers: {} }));
    installHermesParityHook(agreeingHermesParity); cleanups.push(async () => clearHermesParityHook());
    // The protect CLI delegates enrollment to runWrap; only host provisioning and registry network probes are substituted.
    await runWrap({ hermes: true, fortress: fortress.storagePath, noDashboard: true, noOpen: true }, {
      checkPinResolvability: async () => "resolvable",
      runAutoProvisionForWrap: async () => ({ ran: true, outcome: { kind: "armed", uid: UID, liveness: { kind: "cos_liveness_unverified", reason: "no_channel_configured" } } }) as never,
    });
  }
  const key = makeAvailabilityProducerKey();
  const fortressId = fortressIdFromStoragePath(fortress.storagePath);
  const policyPath = join(fortress.storagePath, "policy", "egress");
  await mkdir(policyPath, { recursive: true });
  await writeFile(join(policyPath, "agent-origin.json"), JSON.stringify({ mode: "uid", agent_uid: UID, system_uid_allow_ceiling: 500 }));
  if (!options.noKey && !options.readerNoKey) await writeFile(join(policyPath, "audit-producer.pub"), key.publicKey);
  const record = options.initialized ? readPersistedLocalAgents(fortress.storagePath)[0] : { ...buildLocalAgentRecord({ storagePath: fortress.storagePath, platform: options.hermes ? "hermes" : "claude-code" }), protection_subject: `${fortressId}/uid-${UID}` };
  if (options.ownerMismatch) record.identity_id = "another-operator";
  record.capabilities.can_lockdown = true;
  const second = { ...record, agent_id: "second", protection_subject: `${fortressId}/uid-${SECOND_UID}` };
  if (options.duplicate) { second.protection_subject = record.protection_subject!; second.identity_id = "another-operator"; }
  const start = () => startStandaloneDashboard({ storagePath: fortress.storagePath, passphrase: TEST_PASSPHRASE,
    host: "127.0.0.1", port: 0, distressPort: 0, authToken: TOKEN, configPath: join(fortress.home, "config.json"),
    discoveryOptions: { home: fortress.home, root: fortress.storagePath, env: {} }, __testEnforcementPlatform: () => "darwin",
    __testReadStoredPassphrase: async () => null, __testReadKeychainCustody: async () => ({ status: "not-found", service: "test" }),
    processLifecycle: { registerCleanup: () => () => {} },
  });
  let dashboard = await start();
  cleanups.push(() => dashboard.stop());
  await writePersistedLocalAgents(fortress.storagePath, [record, second]); // Fixture observations follow completed custody writes.
  type Internals = { auditLog: AuditLog; panelStore: PosturePanelStore; httpServer: Server; v11Bindings: V11Bindings; identityManager: IdentityManager };
  let internals = dashboard as unknown as Internals;
  // The macOS key lookup prefers the machine-wide pin, so a Mac with a real Castle Wall installed would judge the fixture's
  // proofs by its own key. The page case supplies the fixture key; the other cases keep exercising the lookup itself.
  if (options.hermes) (dashboard as unknown as { injectedResolvePinnedProducerKey: () => string | null }).injectedResolvePinnedProducerKey = () => key.publicKeyB64url;
  const audit = internals.auditLog;
  let now = Date.now(); const initialNow = now;
  const clock = vi.spyOn(Date, "now").mockImplementation(() => now);
  cleanups.push(async () => clock.mockRestore());
  if (options.egressFailure) dashboard.setExclusiveEgressPostureProvider(() => { throw new Error("fixture read failure"); });
  const consumer = new MacOSFlowEventConsumer({ fortressId, pinnedProducerKeyB64url: options.noKey ? null : key.publicKeyB64url,
    defaultApprovalTimeoutSeconds: 30, now: () => now,
    manifestProvider: { currentSnapshot: () => ({ signed_manifest: null, rules: [] }) } as never,
    approvalQueue: { enqueue: async () => {} },
    auditSink: { append: (...args) => audit.append(...args), flush: () => audit.flush() },
  });
  consumer.registerSubscriber({ subscriberId: "extension", emitManifestUpdate: async () => {} });
  const socketPath = join(fortress.storagePath, "castle.sock");
  const sockets = new Set<Socket>();
  let pending = Promise.resolve();
  // Fake daemon transport, real wire frames and real macOS verifier/consumer and fortress audit sink.
  const daemon = createServer(socket => {
    sockets.add(socket); socket.on("close", () => sockets.delete(socket));
    let bytes = Buffer.alloc(0);
    socket.on("data", (chunk: Buffer) => {
      bytes = Buffer.concat([bytes, chunk]);
      const parsed = parseFrame(bytes); if (parsed.kind !== "complete") return;
      bytes = bytes.subarray(parsed.consumedBytes);
      const message = JSON.parse(parsed.body).params;
      pending = pending.then(async () => {
        if (message.type === "enforcement_availability_request") {
          const availability = consumer.resolveEnforcementAvailability();
          if (options.olderDaemon) delete availability.signed_captured_at;
          socket.end(frame(JSON.stringify({ jsonrpc: "2.0", method: "castle-wall.enforcement_availability_response",
            params: { type: "enforcement_availability_response", request_id: message.request_id, availability } })));
        } else {
          if (message.type === "flow_decision_recorded") await consumer.handleFlowDecisionRecorded(message);
          else consumer.handleEnforcementAvailabilityReport(message, "extension");
          socket.end(frame(JSON.stringify({ result: "received" })));
        }
      });
    });
  });
  cleanups.push(async () => {
    try { await pending; } finally {
      for (const socket of sockets) socket.destroy();
      if (daemon.listening) await new Promise<void>(resolve => daemon.close(() => resolve()));
    }
  });
  await new Promise<void>((resolve, reject) => { daemon.once("error", reject); daemon.listen(socketPath, resolve); }); // port-discipline: ignore - local Unix socket.
  async function send(message: FlowDecisionRecordedNotification | EnforcementAvailabilityReportNotification) {
    await new Promise<void>((resolve, reject) => {
      const socket = createConnection(socketPath); socket.once("error", reject);
      socket.setTimeout(5 * SECOND, () => socket.destroy(new Error("fixture frame deadline"))); // One dashboard read budget.
      socket.once("connect", () => socket.write(frame(JSON.stringify({ jsonrpc: "2.0", method: `castle-wall.${message.type}`, params: message }))));
      socket.once("data", () => { socket.destroy(); resolve(); });
    });
  }
  if (!options.noEvidence) {
    // Persist at capture time through the real consumer, then let the evidence age before the read.
    const readTime = now; now -= options.evidenceAge ?? 0;
    const flow = signedFlow(key.privateKey, now, options.evidenceUid, options.negativeEvidence);
    if (options.unsigned || options.noKey) delete flow.producer;
    await send(flow);
    now = readTime;
  }
  let seq = 2; // Reports use their own existing replay stream, after the fixture flow's seq 1.
  async function report(age = options.reportAge ?? 0) {
    await send(signAvailabilityReport({ privateKey: key.privateKey, fortressId, seq: seq++, capturedAtUnixMs: now - age,
      visibleReport: availabilitySnapshot(options.nonGreen ? { provider_bound: false } : {}) }));
  }
  await report();
  const address = internals.httpServer.address();
  if (!address || typeof address === "string") throw new Error("missing dashboard TCP address");
  let url = `http://127.0.0.1:${address.port}`;
  async function read(): Promise<PostureHome> {
    // Each assertion requests a new observation; this does not replace any producer or audit verification.
    for (const id of internals.panelStore.ids()) internals.panelStore.invalidate(id);
    const response = await fetch(`${url}/api/posture/home`, { headers: auth }); expect(response.status).toBe(200);
    return response.json() as Promise<PostureHome>;
  }
  async function post(path: string, body = {}) {
    const response = await fetch(url + path, { method: "POST", headers: { ...auth, "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const json = await response.json() as { data: { inbox_item_id: string } };
    expect(response.ok, JSON.stringify(json)).toBe(true); return json;
  }
  async function approve(action: string, body = {}) {
    // Seed/refresh the real registry through its HTTP consumer before control.
    await read();
    const queued = await post(`/api/hub/agents/${encodeURIComponent(record.agent_id)}/${action}`, body);
    await post(`/api/hub/inbox/${encodeURIComponent(queued.data.inbox_item_id)}/approve`);
  }
  return { storagePath: fortress.storagePath, read, report, audit, consumer, get dashboard() { return dashboard; }, get url() { return url; }, initialNow, record,
    approve, post, get internals() { return internals; },
    async restart() {
      await dashboard.stop(); dashboard = await start(); internals = dashboard as unknown as Internals;
      const address = internals.httpServer.address(); if (!address || typeof address === "string") throw new Error("missing address");
      url = `http://127.0.0.1:${address.port}`;
    },
    advance: (ms: number) => { now += ms; } };

}

describe("standalone dashboard signed agent verdict over castle.sock", () => {
  it("confirms only the enrolled account, expires when reports stop, and recovers", async () => {
    const f = await rig(); let home = await f.read();
    expect(home.agents[0].enforcement_active, JSON.stringify(home)).toBe("active");
    const active = home.agents.find(row => row.agent_id === f.record.agent_id)!;
    expect(active.last_enforcement_evidence_at).toBe(new Date(f.initialNow).toISOString());
    expect(Date.parse(active.valid_until!)).toBeLessThanOrEqual(f.initialNow + LIVE_MS);
    expect(active.freshness_window_ms).toBeLessThanOrEqual(LIVE_MS - 1);
    expect(home.agents.find(row => row.agent_id === "second")?.enforcement_reason).toBe("other_account");
    expect(home.enforcement_confirmed_count).toBe(1);
    for (const path of ["/posture", `/posture/agent/${encodeURIComponent(f.record.agent_id)}`]) {
      const html = await (await fetch(f.url + path, { headers: auth })).text();
      expect(html).toContain(AGENT_PILL_FN_SOURCE);
      let elapsed = 0, drawn = "";
      let callback = () => {};
      class SlowDate extends Date { static override now() { return f.initialNow - 60 * 60 * SECOND; } }
      const page = runInNewContext(`${POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE}
${AGENT_PILL_FN_SOURCE}; ({ acceptAgentClock, agentPill, agentRequestClock })`, {
        Date: SlowDate, performance: { now: () => elapsed }, clearTimeout() {},
        setTimeout(fn: () => void) { callback = fn; return 1; },
      });
      const draw = () => { drawn = page.agentPill(active); };
      page.acceptAgentClock(home, draw, page.agentRequestClock()); draw(); expect(drawn).toContain("pill green");
      elapsed = Date.parse(active.valid_until!) - Date.parse(home.server_now!); callback();
      expect(drawn).not.toContain("pill green");
    }
    const reach = await fetch(`${f.url}/api/posture/reach/${encodeURIComponent(f.record.agent_id)}`, { headers: auth });
    expect((await reach.json() as { enforcement_confirmed: boolean }).enforcement_confirmed).toBe(false);
    f.advance(LIVE_MS); home = await f.read();
    expect(home.agents[0].enforcement_reason).toBe("live_report_stale"); expect(home.enforcement_confirmed_count).toBe(0);
    await f.report(); home = await f.read(); expect(home.agents[0].enforcement_active).toBe("active");
  });
  it.each([
    [{ noEvidence: true }, "no_recent_evidence"],
    [{ evidenceAge: -SKEW - SECOND }, "no_recent_evidence"],
    [{ negativeEvidence: true }, "wall_not_enforcing"],
    [{ evidenceAge: EVIDENCE_MS + SECOND }, "no_recent_evidence"],
    [{ evidenceUid: SECOND_UID }, "no_recent_evidence"],
    [{ unsigned: true }, "no_recent_evidence"],
    [{ noKey: true }, "live_report_missing"],
    [{ readerNoKey: true }, "evidence_not_signed"],
    [{ reportAge: LIVE_MS + 10 * SECOND }, "live_report_stale"],
    [{ reportAge: -SKEW - SECOND }, "live_report_future"],
    [{ olderDaemon: true }, "live_report_missing"],
    [{ duplicate: true }, "shared_account"],
    [{ egressFailure: true }, "egress_not_confirmed"],
    [{ nonGreen: true }, "wall_not_enforcing"],
  ] as const)("refuses %j with %s", async (options, reason) => {
    const f = await rig(options); const home = await f.read();
    const row = home.agents.find(row => row.agent_id === f.record.agent_id)!;
    expect(row.enforcement_reason, JSON.stringify(home)).toBe(reason);
    expect(row.enforcement_active).toBe(reason === "wall_not_enforcing" ? "inactive" : "unknown");
    expect(home.enforcement_confirmed_count).toBe(0);
    if ("olderDaemon" in options && options.olderDaemon) expect(home.castle_wall.arm_state).toBe("armed");
  });
  it("does not renew copied signed evidence with a new outer timestamp", async () => {
    const f = await rig({ evidenceAge: EVIDENCE_MS + SECOND });
    const evidence = (await f.audit.query({ layer: "l1", limit: 100 })).entries.find(row => row.operation === "egress_blocked")!;
    expect(evidence).toBeDefined();
    await f.audit.appendCritical({ layer: "l1", operation: evidence.operation, identity_id: evidence.identity_id,
      result: evidence.result, details: evidence.details, timestamp: new Date(f.initialNow).toISOString() });
    expect((await f.read()).agents[0].enforcement_reason).toBe("no_recent_evidence");
  });
  it("refuses a real audit-chain finding", async () => {
    const f = await rig();
    const storage = new FilesystemStorage(join(f.storagePath, "state"));
    const keys = await storage.listKeys("_audit");
    const key = keys.find(key => key.startsWith("entry-"))!;
    const bytes = await storage.read("_audit", key);
    expect(bytes).not.toBeNull();
    const envelope = JSON.parse(Buffer.from(bytes!).toString());
    envelope.entry_hash = "0".repeat(64); // SHA-256 hex length, a deliberately incorrect chain commitment.
    await storage.write("_audit", key, Buffer.from(JSON.stringify(envelope)));
    f.advance(AUDIT_EAGER_SENTINEL_INTERVAL_MS);
    const home = await f.read();
    expect(home.castle_wall.audit_integrity_ok).toBe(false);
    expect(home.agents[0].enforcement_reason).toBe("audit_not_verified");
    expect(home.enforcement_confirmed_count).toBe(0);
  });

});

describe("the served v1.1 page over the standalone dashboard", () => {
  it("names Hermes as protected and gives the second agent its own reason, then lets go when the proof ends", async () => {
    const f = await rig({ hermes: true });
    // As on an operator's machine: both agents enrolled long ago, so the roster read serves them as "unknown".
    const quiet = new Date(f.initialNow - 60 * 60 * SECOND).toISOString();
    await writePersistedLocalAgents(f.storagePath, readPersistedLocalAgents(f.storagePath).map(row => ({ ...row, last_activity_at: quiet })));
    const served = await (await fetch(`${f.url}/`, { headers: auth })).text();
    const script = served.match(/<script type="module">([\s\S]*?)<\/script>/)?.[1];
    expect(script).toContain("function agentVerdictNow(");
    let homeReads = 0;
    const page = bootAgentPage({ script: script!, wall: f.initialNow - 2 * 60 * 60 * SECOND, fetch: (path, init) => {
      // One real posture answer; a second would renew the proof this test lets run out.
      if (path === "/api/posture/home" && ++homeReads > 1) return new Promise(() => {});
      return fetch(f.url + path, { ...init, headers: { ...init?.headers as Record<string, string>, ...auth } });
    } });
    // Real HTTP answers arrive on real time while the page's own clocks stand still.
    await vi.waitFor(() => expect(page.run('sourceLoaded("/api/posture/home") && sourceLoaded("/api/hub/agents")')).toBe(true), { timeout: 10 * SECOND });
    const agents = JSON.parse(page.run<string>("JSON.stringify(state.agents)")) as Array<{ agent_id: string; harness: string; status: string }>;
    expect(agents.find(row => row.agent_id === f.record.agent_id)).toMatchObject({ harness: "hermes", status: "unknown" });
    const row = (id: string) => agentTableRow(page.show("agents"), id);
    expect(visibleText(row(f.record.agent_id))).toContain("Protected by the Castle Wall, as of");
    expect(row(f.record.agent_id)).toContain(`<time title="${new Date(f.initialNow).toISOString()}"`);
    expect(row(f.record.agent_id)).toContain(">ENROLLED<");
    expect(visibleText(row("second"))).toContain("This agent runs under a different account from the one the wall protects.");
    expect(row("second")).not.toMatch(/state-chip good|>PROTECTED</);
    await page.advance(LIVE_MS);
    expect(visibleText(row(f.record.agent_id))).toContain("The last proof has expired. Waiting for a new one.");
    expect(page.main).not.toContain(">PROTECTED<");
  });
});

describe("ordinary enrollment and durable HTTP controls", () => {
  it("keeps real init/protect enrollment visible through restart, template writes and primary identity change", async () => {
    const f = await rig({ initialized: true });
    const assertVisible = async () => {
      const response = await fetch(f.url + "/api/hub/agents", { headers: auth });
      expect(await response.text()).toContain(f.record.agent_id);
      const home = await f.read();
      expect(home.agents.find(row => row.agent_id === f.record.agent_id)?.enforcement_reason).toBe("vault_not_confirmed");
    };
    expect(f.internals.v11Bindings.identityId).not.toBe(f.record.identity_id);
    await assertVisible(); await f.restart(); await assertVisible();
    await f.approve("template", { template_id: "request-approve-act" });
    expect(readPersistedLocalAgents(f.storagePath).find(row => row.agent_id === f.record.agent_id)?.identity_id).toBe(f.record.identity_id);
    const { storedIdentity } = createIdentity("replacement operator", derivePurposeKey(f.internals.v11Bindings.masterKey!, "identity-encryption"), "passphrase");
    await f.internals.identityManager.save(storedIdentity);
    expect(await f.internals.identityManager.setPrimary(storedIdentity.identity_id)).toBe(true);
    await f.restart(); await assertVisible();
    expect(f.internals.v11Bindings.identityId).toBe(storedIdentity.identity_id);
  });
  it.each(["another-operator", "fortress:/another-fortress"])("hides and refuses foreign owner %s on every roster surface", async owner => {
    const f = await rig({ ownerMismatch: true });
    const records = readPersistedLocalAgents(f.storagePath).map(row => ({ ...row, identity_id: owner }));
    await writePersistedLocalAgents(f.storagePath, records); // Fixture observations follow completed custody writes.
    const home = await f.read(); expect(home.agents).toEqual([]);
    expect(home.protection_requested_count).toBe(0); expect(home.enforcement_confirmed_count).toBe(0);
    const agents = await fetch(f.url + "/api/hub/agents", { headers: auth }); expect(await agents.text()).not.toContain(f.record.agent_id);
    for (const path of [`/api/posture/reach/${encodeURIComponent(f.record.agent_id)}`, `/api/hub/agents/${encodeURIComponent(f.record.agent_id)}`]) {
      expect((await fetch(f.url + path, { headers: auth })).ok).toBe(false);
    }
    const unwrapped = await fetch(f.url + "/api/posture/unwrapped", { headers: auth }); expect(await unwrapped.text()).not.toContain(f.record.agent_id);
  });
  function mockActuator() {
    vi.spyOn(CastleWallAgentController.prototype, "lockdown").mockResolvedValue({ outcome: "engaged", new_status: "locked_down", reload_confirmed: true });
    vi.spyOn(CastleWallAgentController.prototype, "liftLockdown").mockResolvedValue({ outcome: "restored", new_status: "active", reload_confirmed: true, restored_rule_ids: [], removed_rule_ids: [] });
  }
  it("keeps approved lockdown through repeated home reads and restart, then lifts through approval", async () => {
    mockActuator(); const f = await rig();
    expect((await f.read()).agents[0].enforcement_active).toBe("active");
    await f.approve("lockdown");
    for (let read = 0; read < 3; read++) expect((await f.read()).agents[0]).toMatchObject({ status: "locked_down", enforcement_active: "unknown", enforcement_reason: "agent_state" });
    expect(readPersistedLocalAgents(f.storagePath)[0]).toMatchObject({ status: "locked_down", status_reason_class: "operator_lockdown" });
    expect(f.internals.v11Bindings.hubService.listAgents()[0].status_reason_class).toBe("operator_lockdown");
    await f.restart(); expect((await f.read()).agents[0].enforcement_reason).toBe("agent_state");
    expect(f.internals.v11Bindings.hubService.listAgents()[0].status_reason_class).toBe("operator_lockdown");
    await f.approve("lockdown_lift"); expect((await f.read()).agents[0].enforcement_active).toBe("active");
    expect(readPersistedLocalAgents(f.storagePath)[0]).not.toHaveProperty("status_reason_class");
    expect(f.internals.v11Bindings.hubService.listAgents()[0]).not.toHaveProperty("status_reason_class");
  });
  it("retains failed-write lockdown in this process and audits it into activity", async () => {
    mockActuator(); const f = await rig();
    // A readable linked roster retains its prior bytes while custody refuses publication.
    const roster = localAgentsFilePath(f.storagePath), prior = roster + ".prior"; // The prior fixture keeps the readable roster available during refusal.
    await rename(roster, prior); await symlink(prior, roster); // A linked publication entry is refused without changing its readable target.
    await f.approve("lockdown");
    expect(readPersistedLocalAgents(f.storagePath)[0].status).toBe("active");
    for (let read = 0; read < 3; read++) expect((await f.read()).agents[0]).toMatchObject({ status: "locked_down", enforcement_reason: "agent_state" });
    await f.audit.flush();
    expect((await f.audit.query({})).entries.filter(row => row.operation === "agent_status_persistence_failed")).toHaveLength(1);
    const activity = await fetch(f.url + "/api/hub/activity", { headers: auth }); expect(await activity.text()).toContain("agent_status_persistence_failed");
    await rm(roster); await rename(prior, roster); await f.approve("lockdown_lift"); // Restoring the regular fixture permits the subsequent custody publication.
    expect((await f.read()).agents[0].enforcement_active).toBe("active");
  });
});

describe("wired refusal observations", () => {
  it.each([false, true])("unsigned rows explain only this account inside the evidence window, other=%s", async other => {
    const f = await rig({ noEvidence: true });
    for (const age of [EVIDENCE_MS + SECOND, 0]) {
      await f.audit.appendCritical({ layer: "l1", operation: "egress_blocked", result: "failure",
        identity_id: other ? `${fortressIdFromStoragePath(f.storagePath)}/uid-${SECOND_UID}` : f.record.protection_subject!,
        timestamp: new Date(f.initialNow - age).toISOString(), details: { cw_source: "castle_wall_audit_consumer" } });
      const reason = !other && age === 0 ? "evidence_not_signed" : "no_recent_evidence";
      expect((await f.read()).agents[0].enforcement_reason).toBe(reason);
    }
  });
  it("an unreadable subject is observation_not_current before binding or egress", async () => {
    const f = await rig({ egressFailure: true });
    await writeFile(join(f.storagePath, "policy", "egress", "agent-origin.json"), "{");
    expect((await f.read()).agents[0].enforcement_reason).toBe("observation_not_current");
  });
  it("an unreadable roster cannot reuse active in-memory rows", async () => {
    const f = await rig(); expect((await f.read()).enforcement_confirmed_count).toBe(1);
    await writeFile(localAgentsFilePath(f.storagePath), "{");
    const home = await f.read(); expect(home.enforcement_confirmed_count).toBe(0);
    expect(home.panels.agents_roster.state).toBe("unavailable");
  });
});

it("normalizes only this fortress's owner path at the shared persistence boundary", async () => {
  const f = await rig();
  await writePersistedLocalAgents(f.storagePath, readPersistedLocalAgents(f.storagePath).map(row => ({ ...row, identity_id: `fortress:${f.storagePath}/../.sanctuary` }))); // Fixture observations follow completed custody writes.
  expect((await f.read()).agents[0].enforcement_active).toBe("active");
});


it("keeps corrupt-roster emergency HTTP controls and ordinary reads available with one activity note", async () => {
  vi.spyOn(CastleWallAgentController.prototype, "lockdown").mockResolvedValue({ outcome: "engaged", new_status: "locked_down", reload_confirmed: true });
  const f = await rig(); await f.read();
  const queued = await f.post(`/api/hub/agents/${encodeURIComponent(f.record.agent_id)}/lockdown`);
  await writeFile(localAgentsFilePath(f.storagePath), "{");
  const inbox = await fetch(f.url + "/api/hub/inbox", { headers: auth });
  expect(inbox.status).toBe(200); expect(await inbox.text()).toContain(queued.data.inbox_item_id);
  await f.post(`/api/hub/inbox/${encodeURIComponent(queued.data.inbox_item_id)}/approve`);
  for (const path of ["/api/hub/activity", "/api/hub/agents", `/api/hub/agents/${encodeURIComponent(f.record.agent_id)}`]) {
    const response = await fetch(f.url + path, { headers: auth }); expect(response.status).toBe(200);
  }
  await f.post(`/api/hub/agents/${encodeURIComponent(f.record.agent_id)}/inspect/open`);
  expect(f.internals.v11Bindings.hubService.getAgentStatusSnapshot(f.record.agent_id)?.status).toBe("locked_down");
  const home = await f.read();
  expect(home.agents[0].enforcement_reason).toBe("observation_not_current");
  await f.audit.flush();
  expect((await f.audit.query({})).entries.filter(row => row.operation === "agent_roster_read_failed")).toHaveLength(1);
  const activity = await fetch(f.url + "/api/hub/activity", { headers: auth });
  expect(await activity.text()).toContain("agent_roster_read_failed");
});
it.each([undefined, null, 42])("skips a roster record with non-string identity %s and notes it once", async identity => {
  const f = await rig(); await f.read();
  const records = readPersistedLocalAgents(f.storagePath);
  await writeFile(localAgentsFilePath(f.storagePath), JSON.stringify({ version: "1.1", agents: [...records, { ...records[0], agent_id: "malformed", identity_id: identity }] }));
  for (const path of ["/api/hub/inbox", "/api/hub/activity", "/api/hub/agents"]) {
    const response = await fetch(f.url + path, { headers: auth }); expect(response.status).toBe(200);
    expect(await response.text()).not.toContain('"agent_id":"malformed"');
  }
  expect(f.internals.v11Bindings.hubService.listAgents()).toHaveLength(records.length);
  const registry = (f.internals.v11Bindings.hubService as unknown as { deps: { agentRegistry: { get(id: string): unknown } } }).deps.agentRegistry;
  expect(registry.get("malformed")).toBeNull();
  expect((await f.read()).agents[0].enforcement_reason).toBe("observation_not_current");
  await f.audit.flush();
  expect((await f.audit.query({})).entries.filter(row => row.operation === "agent_roster_read_failed")).toHaveLength(1);
});
it("maps a symlinked storage owner through the shared real-path label", async () => {
  const f = await rig();
  const alias = f.storagePath + "-alias";
  await symlink(f.storagePath, alias); cleanups.push(() => rm(alias));
  await writePersistedLocalAgents(f.storagePath, readPersistedLocalAgents(f.storagePath).map(row => ({ ...row, identity_id: `fortress:${alias}` }))); // Fixture observations follow completed custody writes.
  expect((await f.read()).agents[0].enforcement_active).toBe("active");
});

it("hides one unresolvable foreign owner without making the roster unreadable", async () => {
  const f = await rig();
  const records = readPersistedLocalAgents(f.storagePath);
  const foreign = { ...records[0], agent_id: "foreign", protection_subject: "other-account",
    identity_id: `fortress:${localAgentsFilePath(f.storagePath)}/child` };
  await writePersistedLocalAgents(f.storagePath, [...records, foreign]); // Fixture observations follow completed custody writes.
  expect((await f.read()).agents[0].enforcement_reason).toBe("confirmed");
  expect(f.internals.v11Bindings.hubService.listAgents().some(row => row.agent_id === "foreign")).toBe(false);
});
it("notes each roster failure episode after a complete successful read", async () => {
  const f = await rig();
  const records = readPersistedLocalAgents(f.storagePath);
  for (const expected of [1, 2]) {
    await writeFile(localAgentsFilePath(f.storagePath), "{");
    f.internals.v11Bindings.hubService.listAgents(); f.internals.v11Bindings.hubService.listAgents();
    await f.audit.flush();
    expect((await f.audit.query({})).entries.filter(row => row.operation === "agent_roster_read_failed")).toHaveLength(expected);
    await writePersistedLocalAgents(f.storagePath, records); // Fixture observations follow completed custody writes.
    f.internals.v11Bindings.hubService.listAgents();
  }
});

it("refuses a strict observation when a foreign record repeats the owned agent ID", async () => {
  const f = await rig();
  expect((await f.read()).agents[0].enforcement_reason).toBe("confirmed");
  const records = readPersistedLocalAgents(f.storagePath);
  const foreign = { ...records[0], identity_id: "fortress:/other" };
  // Foreign B precedes owned A with the same ID and subject, so a map would hide B.
  await writeFile(localAgentsFilePath(f.storagePath), JSON.stringify({ version: "1.1", agents: [foreign, ...records] }));
  expect((await f.read()).agents[0].enforcement_reason).toBe("observation_not_current");
  await f.audit.flush();
  expect((await f.audit.query({})).entries.filter(row => row.operation === "agent_roster_read_failed")).toHaveLength(1);
});
