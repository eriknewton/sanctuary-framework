import { createServer } from "node:http";
import { once } from "node:events";
import { handleRequest } from "../../src/dashboard/api.js";
import { createDashboardReadFlightMap } from "../../src/dashboard/read-response.js";
import { createPosturePanelStore } from "../../src/principal-policy/panel-producer.js";
import { hermesMemoryReaderFor } from "../../src/dashboard/hermes-memory-route.js";
import { chmod, mkdir, mkdtemp, rm, symlink, writeFile, unlink } from "node:fs/promises";
import { basename, dirname, join } from "node:path";
import { runInContext } from "node:vm";
import { describe, expect, it, afterEach, vi } from "vitest";
import { createHermesMemoryDashboardReader, POSTURE_HERMES_MEMORY_PATH as PATH } from "../../src/hermes-memory-bridge/dashboard-activity-reader.js";
import { settleHermesMemoryActivity } from "../../src/hermes-memory-bridge/dashboard-activity-settlement.js";
import type { HermesMemoryActivityResponse } from "../../src/hermes-memory-bridge/dashboard-activity-contract.js";
import type { AuditEntry } from "../../src/operational/audit-log.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import { SDW_DOCUMENT_CORPUS_NAMESPACE } from "../../src/sdw/records.js";
import { HERMES_INSERT_INTENT_KEY, HERMES_INSERT_INTENT_NAMESPACE } from "../../src/sdw/adapters/sdw-memory-backend.js";
import { readKeychainCustodyKeyStatus } from "../../src/wrap/keychain-custody.js";
import { installInMemoryKeychainStore } from "../setup/keychain-memory-store.js";
import { AGENT, PASSAGE, PASSAGE_ID, browserFixture, dashboardFixture, memoryFixture, treeHash } from "./hermes-memory-evidence-fixture.js";

afterEach(() => { vi.restoreAllMocks(); installInMemoryKeychainStore(); });

const cleanups: Array<() => Promise<void>> = [];
afterEach(async () => { for (const close of cleanups.splice(0).reverse()) await close(); });
async function rig() {
  const memory = await memoryFixture(); cleanups.push(() => memory.close());
  const dashboard = await dashboardFixture(memory.options); cleanups.push(() => dashboard.close());
  return { memory, dashboard };
}
async function response(dashboard: Awaited<ReturnType<typeof dashboardFixture>>, suffix = "") {
  const res = await fetch(dashboard.base + PATH + suffix, { headers: dashboard.headers });
  expect(res.status).toBe(200);
  expect(res.headers.get("cache-control")).toBe("no-store");
  return await res.json() as HermesMemoryActivityResponse;
}
function noWords(value: unknown) {
  const text = typeof value === "string" ? value : JSON.stringify(value);
  for (const words of ["Thursday 3pm", "SECRET_PASSAGE_MARKER_991", "board meeting"]) expect(text.toLowerCase()).not.toContain(words.toLowerCase());
  for (const field of ["text_sha256", "query_sha256", '"bytes"', '"details"']) expect(text).not.toContain(field);
}

describe("Hermes memory Evidence wired consumer", () => {
  it("reads a LIVE bridge vault with bearer and session, renders metadata, and never changes vault bytes or reads corpus values", async () => {
    const { memory, dashboard } = await rig();
    expect(memory.custody.masterWriteBarrier).toBeTruthy();
    const saved = await memory.call("memory_insert", { text: PASSAGE, taint: "user_content", passage_id: PASSAGE_ID });
    expect(JSON.stringify(saved)).toContain('saved');
    const recalled = await memory.call("memory_recall", { query: "board meeting" });
    expect(JSON.stringify(recalled)).toContain(PASSAGE_ID);
    const read = vi.spyOn(FilesystemStorage.prototype, "read");
    const before = await treeHash(memory.fortress);
    const credentialReads = vi.spyOn(memory.options, "readCustodyKey");
    // Tokenless GET and HEAD must stop before vault custody, even with loopback auto-auth.
    for (const method of ["GET", "HEAD"]) expect((await fetch(dashboard.base + PATH, { method })).status).toBe(401);
    expect(credentialReads).not.toHaveBeenCalled();
    const zeroize = vi.spyOn(AuditLog.prototype, "zeroizeKeyMaterial");
    const body = await response(dashboard);
    expect(body).toMatchObject({ status: "available", chain_verdict: "verified", integrity_findings_count: 0, total_events: 2, truncated: false });
    expect(body.rows).toEqual(expect.arrayContaining([
      expect.objectContaining({ action: "saved", settlement: "confirmed", agent_id: `agent:${AGENT}`, agent_label: "Hermes", passage_ids: [PASSAGE_ID] }),
      expect.objectContaining({ action: "recalled", settlement: "recorded", agent_label: "Hermes", passage_ids: [PASSAGE_ID] }),
    ]));
    const exchange = await fetch(dashboard.base + "/auth/session", { method: "POST", headers: dashboard.headers });
    expect(exchange.status).toBe(200);
    const session = await exchange.json() as { session_id: string };
    const sessionResponse = await fetch(dashboard.base + PATH + "?session=" + encodeURIComponent(session.session_id));
    expect(sessionResponse.status).toBe(200);
    expect(await sessionResponse.json()).toEqual(body);
    const head = await fetch(dashboard.base + PATH, { method: "HEAD", headers: dashboard.headers });
    expect(head.status).toBe(200); expect(await head.text()).toBe("");
    expect(zeroize).toHaveBeenCalledTimes(3);
    expect(read.mock.calls.filter(([namespace]) => namespace === SDW_DOCUMENT_CORPUS_NAMESPACE)).toEqual([]);
    expect(await treeHash(memory.fortress)).toBe(before);
    const shell = await (await fetch(dashboard.base + "/", { headers: dashboard.headers })).text();
    const evidencePage = await (await fetch(dashboard.base + "/posture/evidence", { headers: dashboard.headers })).text();
    expect(evidencePage).toContain("Sanctuary - Audit evidence");
    expect(evidencePage).toContain("Hermes memory");
    const browser = browserFixture(shell);
    const rendered = browser.render(body);
    for (const label of ["Agent Memory", "Saved by Hermes", "Recalled by Hermes", "Hermes", "Inspect", "CHAIN VERIFIED"]) expect(rendered).toContain(label);
    noWords(body); noWords(rendered);
    expect(Object.keys(body.rows[0]!).sort()).toEqual(["timestamp", "action", "settlement", "agent_id", "agent_label", "passage_ids", "entry_id", "fortress_id"].sort());
    // Single-passage inspection is strictly operator-bearer-gated and on-demand: anonymous, ?session=, and cookie-only requests fail 401 before touching custody.
    const passageUrl = `${dashboard.base}${PATH}/passage?fortress_id=${encodeURIComponent(body.rows[0]!.fortress_id)}&agent_id=${encodeURIComponent(body.rows[0]!.agent_id)}&passage_id=${encodeURIComponent(PASSAGE_ID)}`;
    expect((await fetch(passageUrl)).status).toBe(401);
    expect((await fetch(`${passageUrl}&session=${encodeURIComponent(session.session_id)}`)).status).toBe(401);
    expect((await fetch(passageUrl, { headers: { Cookie: `sanctuary_session=${encodeURIComponent(session.session_id)}` } })).status).toBe(401);
    const passageRes = await fetch(passageUrl, { headers: dashboard.headers });
    expect(passageRes.status).toBe(200);
    const passageBody = await passageRes.json() as { status: string; text?: string; passage_id: string; fortress_id?: string };
    expect(passageBody).toMatchObject({ status: "present", fortress_id: basename(memory.fortress), passage_id: PASSAGE_ID, text: PASSAGE });
    expect(await treeHash(memory.fortress)).toBe(before);
  }, 45_000);

  it("never labels an unpersisted, unfinished, refused, latched, or owner-deleted save as Saved by Hermes", async () => {
    const { memory, dashboard } = await rig();
    await memory.call("memory_insert", { text: PASSAGE, taint: "user_content", passage_id: PASSAGE_ID });
    const browser = browserFixture(await (await fetch(dashboard.base + "/")).text());
    const intentDir = join(memory.fortress, "state", HERMES_INSERT_INTENT_NAMESPACE);
    await mkdir(intentDir, { recursive: true, mode: 0o700 });
    const intentFile = join(intentDir, HERMES_INSERT_INTENT_KEY + ".enc");
    await writeFile(intentFile, "unfinished fixture");
    let body = await response(dashboard);
    expect(body.rows[0]?.action).toBe("save_unsettled");
    expect(browser.render(body)).not.toContain("Saved by Hermes");
    await unlink(intentFile);
    const admission = { kind: "insert_admitted", entryId: "hermes-entry-999", passage_id: "missing", document_id: `doc.mem.${AGENT}.missing`, agent_id: `agent:${AGENT}` };
    await memory.audit.appendCritical({ identity_id: "hermes-memory-bridge", layer: "l1", operation: "hermes_memory_bridge", result: "success", details: admission });
    body = await response(dashboard);
    expect(body.rows.find(r => r.passage_ids.includes("missing"))?.action).toBe("save_unsettled");
    await memory.audit.appendCritical({ identity_id: "hermes-memory-bridge", layer: "l1", operation: "hermes_memory_bridge", result: "success", details: { ...admission, kind: "insert_refused" } });
    await memory.audit.appendCritical({ identity_id: "hermes-memory-bridge", layer: "l1", operation: "hermes_memory_owner_delete", result: "success",
      details: { outcome: "deleted", passage_id: PASSAGE_ID, document_id: `doc.mem.${AGENT}.${PASSAGE_ID}` } });
    body = await response(dashboard);
    expect(body.rows.map(r => r.action)).toEqual(expect.arrayContaining(["save_refused", "save_deleted"]));
    expect(browser.render(body)).not.toContain("Saved by Hermes");
    expect(browser.render(body)).toContain("Deleted by owner");
  }, 45_000);

  it("renders missing and invalid sibling vaults unavailable, including overlapping and linked paths", async () => {
    const { memory, dashboard } = await rig();
    const browser = browserFixture(await (await fetch(dashboard.base + "/")).text());
    const missing = await createHermesMemoryDashboardReader({ ...memory.options, hermesFortressDirs: [] }).read();
    expect(missing).toMatchObject({ status: "unavailable", reason: "no_memory_vault", rows: [] });
    expect(browser.render(missing)).toContain("Not available");
    expect(browser.render(missing)).not.toContain("No Hermes memory saves");
    expect(browser.render(null, false)).toContain("Not available");
    const bad = join(memory.home, "bad-vault"); await mkdir(bad, { mode: 0o755 });
    const linked = join(memory.home, "linked-vault"); await symlink(memory.fortress, linked);
    for (const invalid of [bad, linked]) {
      const view = await createHermesMemoryDashboardReader({ ...memory.options, hermesFortressDirs: [memory.fortress, invalid] }).read();
      expect(view.status).toBe("unavailable"); expect(view.vaults).toHaveLength(2);
      expect(view.rows).toEqual([]); expect(view.total_events).toBe(0); expect(view.truncated).toBe(false);
      expect(view.vaults.map(v => v.status)).toEqual(["available", "unavailable"]);
      expect(view.vaults[1]?.reason).toBe("invalid_vault_path");
      expect(browser.render(view)).toContain("Not available");
    }
    for (const path of [memory.fortress, join(memory.fortress, "state")]) {
      expect(await createHermesMemoryDashboardReader({ ...memory.options, operatorStoragePath: path }).read()).toMatchObject({ reason: "invalid_vault_path" });
    }
    await chmod(memory.fortress, 0o770);
    expect(await response(dashboard)).toMatchObject({ status: "unavailable", reason: "invalid_vault_path" });
  }, 45_000);

  it("latches exit-36 custody failures until HTTP retry, coalesces concurrent polls, and zeroizes borrowed custody keys", async () => {
    const memory = await memoryFixture(); cleanups.push(() => memory.close());
    let attempts = 0;
    const execDenied = async () => { attempts++; return { code: 36, stdout: "", stderr: "denied" }; };
    const options = { ...memory.options, readCustodyKey: (path: string) => readKeychainCustodyKeyStatus(path, { home: memory.home, platformOverride: "darwin" as const, exec: execDenied }) };
    const dashboard = await dashboardFixture(options); cleanups.push(() => dashboard.close());
    const browser = browserFixture(await (await fetch(dashboard.base + "/")).text());
    const first = await response(dashboard);
    expect(first).toMatchObject({ status: "unavailable", reason: "custody_unavailable" });
    const count = attempts; expect(count).toBeGreaterThan(0);
    expect(browser.render(first)).toContain("Not available");
    await Promise.all([response(dashboard), response(dashboard)]);
    expect(attempts).toBe(count);
    await response(dashboard, "?retry=1"); expect(attempts).toBeGreaterThan(count);
    const key = new Uint8Array(memory.custodyKey);
    const readKey = vi.fn(async () => ({ status: "found" as const, service: "test", key }));
    const reader = createHermesMemoryDashboardReader({ ...memory.options, readCustodyKey: readKey });
    const [a,b] = await Promise.all([reader.read(), reader.read()]);
    expect(a).toBe(b); expect(a.status).toBe("available"); expect(readKey).toHaveBeenCalledTimes(1);
    expect(key.every(byte => byte === 0)).toBe(true);
    const wrongKey = new Uint8Array(memory.custodyKey.length).fill(1);
    const wrong = vi.fn(async () => ({ status: "found" as const, service: "test", key: new Uint8Array(wrongKey) }));
    const locked = createHermesMemoryDashboardReader({ ...memory.options, readCustodyKey: wrong });
    expect(await locked.read()).toMatchObject({ status: "unavailable", reason: "custody_unavailable" });
    await locked.read(); expect(wrong).toHaveBeenCalledTimes(1);
    expect(browser.render(await locked.read())).toContain("Not available");
    await locked.read({ manualRetry: true }); expect(wrong).toHaveBeenCalledTimes(2);
    const aliasRoot = await mkdtemp("/tmp/r12-alias-");
    cleanups.push(() => rm(aliasRoot, { recursive: true, force: true }));
    const linkParent = join(aliasRoot, "homes");
    await symlink(dirname(memory.home), linkParent);
    const aliasHome = join(linkParent, basename(memory.home));
    let symlinkAttempts = 0;
    const symlinkLatched = createHermesMemoryDashboardReader({
      home: aliasHome,
      operatorStoragePath: join(aliasHome, ".sanctuary"),
      readStored: async () => null,
      readCustodyKey: async () => { symlinkAttempts++; return { status: "unreachable" as const, service: "test", reason: "exit 36" }; },
    });
    expect(await symlinkLatched.read()).toMatchObject({ status: "unavailable", reason: "custody_unavailable" });
    await symlinkLatched.read();
    expect(symlinkAttempts).toBe(1);
    await symlinkLatched.read({ manualRetry: true });
    expect(symlinkAttempts).toBe(2);
    // The browser's explicit Retry carries retry=1, not every automatic poll.
    const urls: string[] = []; browser.context.readUrls = urls;
    runInContext('pendingPanels.clear(); sourceReads.forEach(function(read) { read.transportDone = Promise.resolve(); }); readResponse = async function(url) { readUrls.push(url); return {ok:true,json:async function(){return view;}}; };', browser.context);
    await runInContext('retryPanel("/api/posture/hermes-memory")', browser.context);
    expect(urls.at(-1)).toContain("retry=1");
  }, 45_000);

  it("keeps the alternate API operator-only and retains custody latches across rebuilt request dependencies", async () => {
    const memory = await memoryFixture(); cleanups.push(() => memory.close());
    let calls = 0;
    const readFlightMap = createDashboardReadFlightMap(), panelStore = createPosturePanelStore();
    hermesMemoryReaderFor(readFlightMap, { ...memory.options, readCustodyKey: async () => {
      calls++; throw new Error("simulated helper timeout");
    } });
    const sessions = { create: () => ({ id: "operator-session", expiresInSeconds: 60 }), validate: (id: string) => id === "operator-session" };
    const server = createServer((req, res) => { void handleRequest({ readFlightMap, panelStore, sessions,
      sources: { mode: "standalone", server_version: "test" }, authToken: "operator-alt", loopbackAutoAuth: true,
    }, req, res); });
    server.listen(0, "127.0.0.1"); await once(server, "listening");
    cleanups.push(() => new Promise<void>((resolve, reject) => { server.close(error => error ? reject(error) : resolve()); server.closeAllConnections(); }));
    const addr = server.address(); if (!addr || typeof addr === "string") throw new Error("no bound port");
    const base = `http://127.0.0.1:${addr.port}`;
    expect((await fetch(base + PATH)).status).toBe(401); expect(calls).toBe(0);
    const headers = { Authorization: "Bearer operator-alt" };
    const first = await fetch(base + PATH, { headers }); expect(first.status).toBe(200);
    expect(await first.json()).toMatchObject({ status: "unavailable", reason: "custody_unavailable" });
    expect(calls).toBe(1);
    const exchange = await fetch(base + "/auth/session", { method: "POST", headers }); expect(exchange.status).toBe(200);
    const session = await exchange.json() as { session_id: string };
    expect((await fetch(base + PATH + "?session=" + session.session_id)).status).toBe(200);
    expect(calls).toBe(1);
    await fetch(base + PATH + "?retry=1", { headers }); expect(calls).toBe(2);
  }, 45_000);

  it("slices only after full-chain pairing and bounds the newest merged vault rows", async () => {
    const memory = await memoryFixture(); cleanups.push(() => memory.close());
    await memory.audit.appendCritical({ identity_id: "operator", layer: "l1", operation: "hermes_memory_owner_delete", result: "success",
      details: { outcome: "intent", document_id: `mem.${AGENT}.${PASSAGE_ID}`, passage_id: PASSAGE_ID } });
    for (let i = 0; i < 55; i++) await memory.audit.appendCritical({ identity_id: "hermes-memory-bridge", layer: "l1", operation: "hermes_memory_bridge", result: "success",
      details: { kind: "memory_recall", agent_id: `agent:${AGENT}`, passage_ids: ["id-" + i] } });
    await memory.call("memory_insert", { text: PASSAGE, taint: "user_content", passage_id: PASSAGE_ID });
    const sibling = await memoryFixture({ home: memory.home, fortressId: "hermes-mem-2" }); cleanups.push(() => sibling.close());
    await sibling.audit.appendCritical({ identity_id: "hermes-memory-bridge", layer: "l1", operation: "hermes_memory_bridge", result: "success",
      details: { kind: "memory_recall", agent_id: `agent:${AGENT}`, passage_ids: ["sibling"] } });
    const view = await createHermesMemoryDashboardReader({ ...memory.options, readCustodyKey: path =>
      path === sibling.fortress ? sibling.options.readCustodyKey!(path) : memory.options.readCustodyKey!(path) }).read();
    expect(view).toMatchObject({ status: "available", total_events: 57, truncated: true });
    expect(view.rows).toHaveLength(50);
    expect(view.rows[0]?.passage_ids).toEqual(["sibling"]);
    expect(view.vaults).toHaveLength(2);
    expect(new Set(view.rows.map(row => row.fortress_id)).size).toBe(2);
    // The hold predates the newest fifty rows, but still prevents the new admission from claiming settlement.
    expect(view.rows.find(row => row.passage_ids.includes(PASSAGE_ID))?.action).toBe("save_unsettled");
    const admission = { kind: "insert_admitted", entryId: "hermes-entry-1", passage_id: "p1", document_id: "doc.mem.hermes.p1", agent_id: "agent:hermes" };
    const entry = (details: Record<string, unknown>, operation = "hermes_memory_bridge"): AuditEntry => ({
      timestamp: new Date().toISOString(), identity_id: "hermes-memory-bridge", layer: "l1", operation, result: "success", details,
    });
    const corpus = new Set(["doc.mem.hermes.p1", "doc.mem.hermes.sibling"]);
    const cases = [
      [entry({ kind: "latch" })],
      [entry({ outcome: "intent", document_id: admission.document_id, passage_id: "p1" }, "hermes_memory_owner_delete")],
      [entry({ ...admission, kind: "insert_unconfirmed" })],
      [entry({ outcome: "rolled_back" }, "hermes_save_recovered")],
    ];
    for (const suffix of cases) expect(settleHermesMemoryActivity([entry(admission), ...suffix], "vault", corpus, false)[0]?.action).toBe("save_unsettled");
    expect(settleHermesMemoryActivity([entry(admission)], "vault", corpus, false)[0]?.action).toBe("saved");
    const missingCorpus = { ...admission, passage_id: "p2", document_id: "doc.mem.hermes.p2" };
    expect(settleHermesMemoryActivity([entry(missingCorpus)], "vault", corpus, false)[0]?.action).toBe("save_unsettled");
    const recallWithWords = entry({ kind: "memory_recall", agent_id: "agent:hermes", passage_ids: ["valid-id", "free text secret words", "also bad!"] });
    expect(settleHermesMemoryActivity([recallWithWords], "vault", corpus, false)[0]?.passage_ids).toEqual(["valid-id"]);
  }, 45_000);
});
