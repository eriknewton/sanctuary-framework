import { randomBytes, createHash } from "node:crypto";
import { chmod, mkdir, mkdtemp, readdir, readFile, realpath, rm } from "node:fs/promises";
import { join } from "node:path";
import { createContext, runInContext } from "node:vm";
import { expect } from "vitest";
import { IdentityManager } from "../../src/cognitive/tools.js";
import { createIdentity } from "../../src/core/identity.js";
import { derivePurposeKey } from "../../src/core/key-derivation.js";
import { establishMaster } from "../../src/core/master-custody.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import { HermesBridgeCore, type HermesTimerHandle } from "../../src/hermes-memory-bridge/bridge-core.js";
import { composeHermesMemoryAdapterOptions } from "../../src/hermes-memory-bridge/memory-adapter-composition.js";
import { AuditForwarder } from "../../src/hermes-memory-bridge/process-shell.js";
import { parsePublicFrame, type NodeToRelayInput } from "../../src/hermes-memory-bridge/envelopes.js";
import { SdwMemoryBackendAdapter } from "../../src/sdw/adapters/sdw-memory-backend.js";
import { DashboardApprovalChannel } from "../../src/principal-policy/dashboard.js";
import { buildV11Bindings, fortressIdFromStoragePath } from "../../src/dashboard/v1_1/wiring.js";
import { ConstructionWork } from "../../src/dashboard/construction-work.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { bindWithRetry, randomTestPort } from "../util/port-collision-retry.js";
import type { HermesMemoryDashboardOptions } from "../../src/hermes-memory-bridge/dashboard-activity-reader.js";

export const PASSAGE = "Board meeting moved to Thursday 3pm SECRET_PASSAGE_MARKER_991";
export const PASSAGE_ID = "meeting-991";
export const AGENT = "hermes";
export async function treeHash(root: string): Promise<string> {
  const hash = createHash("sha256");
  async function visit(path: string) {
    for (const entry of (await readdir(path, { withFileTypes: true })).sort((a,b) => a.name.localeCompare(b.name))) {
      const file = join(path, entry.name);
      if (entry.isDirectory()) await visit(file);
      else if (entry.isFile()) { hash.update(file.slice(root.length)); hash.update(await readFile(file)); }
    }
  }
  await visit(root);
  return hash.digest("hex");
}

export async function memoryFixture(input: { home?: string; fortressId?: string } = {}) {
  const home = input.home ?? await realpath(await mkdtemp("/tmp/hermes-evidence-"));
  const fortressId = input.fortressId ?? "hermes-mem-1";
  const fortress = join(home, "Library/Application Support/Sanctuary/Fortresses", fortressId);
  await mkdir(fortress, { recursive: true, mode: 0o700 });
  await chmod(home, 0o700);
  const storage = new FilesystemStorage(join(fortress, "state"));
  const custodyKey = randomBytes(32);
  const custody = await establishMaster({ storage, keychainKey: custodyKey,
    firstRun: { installMode: "headless", mintRecoveryKey: false }, storagePathHint: fortress });
  const audit = new AuditLog(storage, custody.masterKey);
  const forwarder = new AuditForwarder(); forwarder.bind(audit);
  const timers = new Map<HermesTimerHandle, ReturnType<typeof setTimeout>>();
  const frames: NodeToRelayInput[] = [];
  let adapter!: SdwMemoryBackendAdapter;
  const core = new HermesBridgeCore({ agentId: AGENT, abort: new AbortController(), nowMs: () => performance.now(),
    appendAudit: row => forwarder.append(row), completeAuditInsert: id => forwarder.completeInsert(id),
    setTimer(ms, fire) { const handle = {}; timers.set(handle, setTimeout(fire, ms)); return handle; },
    clearTimer(handle) { clearTimeout(timers.get(handle)); timers.delete(handle); },
    writeFrame(frame) {
      frames.push(frame);
      if (frame.type === "probe") queueMicrotask(() => core.relayFrame({ kind: "probe_reply", connectionId: frame.connectionId, nonce: frame.nonce }));
    },
    adapter: { insertPassage: (input, taint) => adapter.insertPassage(input, taint), getPassage: id => adapter.getPassage(id),
      searchPassages: query => adapter.searchPassages(query), recallPassages: budget => adapter.recallPassages(budget) },
  });
  const identities = new IdentityManager(storage, custody.masterKey);
  await identities.load();
  const { storedIdentity } = createIdentity("hermes memory fixture", derivePurposeKey(custody.masterKey, "identity-encryption"), "passphrase");
  await identities.save(storedIdentity);
  const canonicalFortress = await realpath(fortress);
  const composed = await composeHermesMemoryAdapterOptions({
    storage,
    masterKey: custody.masterKey,
    fortressId: fortressIdFromStoragePath(canonicalFortress),
    ownerRef: AGENT,
    identityManager: identities,
    scanForeignDependencies: async (did, fingerprint) => adapter.scanForeignSignerDependencies(did, fingerprint),
  });
  adapter = new SdwMemoryBackendAdapter({ mode: "hermes-bridge", ...composed.options, commitCheck: core.commitCheck });
  core.relayFrame({ kind: "accepted", connectionId: "c1" });
  let request = 0;
  async function call(name: string, args: Record<string, unknown>) {
    const requestId = `request-${++request}`;
    const publicBytes = Buffer.from(JSON.stringify({ type: "tools_call", request_id: requestId, name, arguments: args }));
    core.relayFrame({ kind: "frame", connectionId: "c1", publicBytes, publicFrame: parsePublicFrame(publicBytes) });
    let response: Record<string, any> | undefined;
    await expect.poll(() => {
      response = frames.filter(f => f.type === "response").map(f => JSON.parse(Buffer.from(f.publicPayloadBytes).toString()))
        .find(f => f.request_id === requestId);
      return !!response;
    }, { timeout: 15_000 }).toBe(true);
    await Promise.all(forwarder.pending);
    await audit.flush();
    return response!;
  }
  const options: HermesMemoryDashboardOptions = { home, operatorStoragePath: join(home, ".sanctuary"),
    readStored: async () => null, readCustodyKey: async () => ({ status: "found", service: "test", key: new Uint8Array(custodyKey) }) };
  return { home, fortress, storage, custody, custodyKey, audit, core, options, call,
    async close() {
      core.relayFrame({ kind: "relay_shutdown" });
      for (const timer of timers.values()) clearTimeout(timer);
      await Promise.allSettled(forwarder.pending);
      await audit.flush();
      audit.zeroizeKeyMaterial();
      await custody.masterWriteBarrier?.release();
      custody.masterKey.fill(0); custodyKey.fill(0);
      await rm(input.home ? fortress : home, { recursive: true, force: true });
    } };
}

export async function dashboardFixture(options: HermesMemoryDashboardOptions) {
  const token = randomBytes(32).toString("hex");
  const operatorAudit = new AuditLog(new MemoryStorage(), randomBytes(32));
  const constructionWork = new ConstructionWork();
  const storagePath = typeof options.operatorStoragePath === "function" ? options.operatorStoragePath()! : options.operatorStoragePath!;
  const bindings = buildV11Bindings({ constructionWork, identityId: "operator", fortressId: "operator",
    auditLog: operatorAudit, storagePath });
  await constructionWork.drain();
  let channel!: DashboardApprovalChannel, port = 0;
  await bindWithRetry(async () => {
    port = randomTestPort();
    channel = new DashboardApprovalChannel({ port, host: "127.0.0.1", timeout_seconds: 30,
      auth_token: token, auto_open: false, hermes_memory_options: options });
    channel.setAutoAuthLocalhost(true);
    channel.setV11Bindings(bindings);
    await channel.start();
  });
  return { channel, base: `http://127.0.0.1:${port}`, token, headers: { Authorization: `Bearer ${token}` },
    async close() { await channel.stop(); await operatorAudit.flush(); operatorAudit.zeroizeKeyMaterial(); } };
}

/** Execute the actual served inline client and its Evidence renderer with a minimal DOM. */
export function browserFixture(html: string) {
  // Plain string slicing, not an HTML-tag regexp: extracts the unified console script body to execute it.
  const script = html.split("<script").slice(1)
    .map(part => part.slice(part.indexOf(">") + 1, part.indexOf("</script>")))
    .find(s => s.includes("function renderMain"));
  if (!script) throw new Error("served unified client missing");
  const main = { innerHTML: "", querySelector: () => null, querySelectorAll: () => [] };
  const context = createContext({
    document: { getElementById: (id: string) => id === "main" ? main : id === "app" ? { setAttribute() {}, classList: { add() {}, remove() {} } } : id === "dashboard-config" ? { textContent: "{}" } : null,
      addEventListener() {}, querySelectorAll: () => [], documentElement: { setAttribute() {}, removeAttribute() {} } },
    window: { addEventListener() {} }, location: { hash: "#evidence", search: "", origin: "http://fixture" },
    sessionStorage: { getItem: () => null }, URLSearchParams, URL, AbortController, Date, performance,
    Element: class {}, setTimeout: () => 0, clearTimeout() {}, setInterval: () => 0, clearInterval() {},
    EventSource: class { addEventListener() {} close() {} }, fetch: () => new Promise(() => {}),
  });
  runInContext(script, context);
  return { context, main, render(view: unknown, loaded = true) {
    context.view = view; context.loaded = loaded;
    runInContext('state.evidence.hermesMemory.view = view; sourceRead("/api/posture/hermes-memory").state = loaded ? "state_LOADED" : "state_FAILED"; setRoute("evidence"); renderMain();', context);
    return main.innerHTML;
  } };
}
