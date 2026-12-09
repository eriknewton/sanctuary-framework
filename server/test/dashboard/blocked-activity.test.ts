/** Live wall records reach the standalone Overview through the HTTP-served script. */
import { afterEach, expect, it, vi } from "vitest";
import { mkdir, writeFile } from "node:fs/promises";
import { dirname } from "node:path";
import { boot, page, ROUND, SECOND } from "../helpers/overview-standalone.js";
import { blockedFlow, producerPublicKey } from "../helpers/blocked-flow.js";
import { resolveProducerPubKeyPath } from "../../src/castle-wall/runtime/producer-signature.js";
import { fortressIdFromStoragePath } from "../../src/dashboard/v1_1/wiring.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import * as C from "../../src/castle-wall/constants.js";
import { CANARY_IP, CANARY_PORT } from "../../src/castle-wall/liveness/constants.js";
import { FLOW_COALESCE_SUMMARY_OPERATION } from "../../src/castle-wall/runtime/macos-flow-coalescing.js";

// On macOS the wall's machine-wide key is preferred, so a Mac that runs the wall would replace the fixture's key.
// This keeps the real loader and points only that machine-wide path at the fixture's own file.
vi.mock("../../src/castle-wall/runtime/producer-signature.js", async original => {
  const real = await original<typeof import("../../src/castle-wall/runtime/producer-signature.js")>();
  return { ...real, loadFortressProducerKey: (path: string, options: Parameters<typeof real.loadFortressProducerKey>[1] = {}) =>
    real.loadFortressProducerKey(path, { ...options, macosProducerPubKeyPath: real.resolveProducerPubKeyPath(path) }) };
});

const HOUR = 60 * 60 * SECOND;
afterEach(() => { vi.useRealTimers(); vi.unstubAllEnvs(); });
async function fixture(grouped = false, seed?: (flow: ReturnType<typeof blockedFlow>, audit: AuditLog) => Promise<void>, maxEntries?: number, unreadablePin = false) {
  let flow!: ReturnType<typeof blockedFlow>;
  let pinPath = "";
  const h = await boot(async (storage, key, statePath) => {
    const fortress = dirname(statePath);
    pinPath = resolveProducerPubKeyPath(fortress);
    await mkdir(dirname(pinPath), { recursive: true });
    await writeFile(pinPath, producerPublicKey);
    const audit = new AuditLog(storage, key, maxEntries === undefined ? {} : { maxEntries });
    flow = blockedFlow(audit, fortressIdFromStoragePath(fortress), grouped);
    await seed?.(flow, audit);
    if (unreadablePin) await writeFile(pinPath, "unreadable test producer pin");
  });
  return { ...h, flow, pinPath };
}
const activity = (p: Awaited<ReturnType<typeof page>>) => p.read("state.posture.home.digest.blocked_activity");
const panel = (p: Awaited<ReturnType<typeof page>>) => p.main.innerHTML.match(/<section class="card blocked-hour">[\s\S]*?<\/section>/)?.[0] ?? "";

it("a real pinned wall block reaches the tile and list within two steady rounds without a click", async () => {
  const h = await fixture(); const p = await page(h.base);
  expect(activity(p)?.today).toBe(0);
  await h.flow.block("quiet.example");
  expect(h.flow.consumer.getStats().decisionsRecorded).toBe(1);
  // Expire the server byte pass and panel reuse, independently of the page's virtual clock.
  await new Promise(resolve => setTimeout(resolve, 2 * SECOND));
  await p.advance(ROUND);
  expect(activity(p)).toMatchObject({ today: 1, hour: 1, basis: "producer_signed" });
  expect(p.main.innerHTML).toMatch(/Blocked today[\s\S]*?1/);
  expect(panel(p)).toContain("quiet.example:443");
  expect(p.calls.filter(path => path === "/api/posture/home")).toHaveLength(2);
  expect(ROUND).toBeLessThanOrEqual(60 * SECOND);
});

it("a quiet destination appears after ten busier destinations, with capture-time order and escaping", async () => {
  vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime("2026-12-09T12:00:00Z");
  const h = await fixture(false, async flow => {
    for (let i = 0; i < 10; i++) for (let j = 0; j < 2; j++) await flow.block(`busy-${i}.example`, Date.now() - SECOND);
    await flow.block('<img src=x onerror=alert(1)>');
  });
  const p = await page(h.base);
  expect(activity(p).hour_rows).toHaveLength(21);
  expect(activity(p).hour_rows[0].destination).toBe('<img src=x onerror=alert(1)>:443');
  expect(panel(p)).toContain('&lt;img'); expect(panel(p)).not.toContain('<img');
  expect(p.read("state.posture.home.digest.blocked_destinations").map((r: { destination: string }) => r.destination)).not.toContain('<img src=x onerror=alert(1)>:443');
});

it("500 distinct blocks in one minute serve the newest fifty, sequence ties, 450 left out and pass time", async () => {
  const now = Date.now();
  const h = await fixture(false, async flow => {
    // All captures tie, so producer sequence alone determines their newest-first order.
    for (let i = 0; i < 500; i++) await flow.block(`host-${i}.example`, now);
  });
  const p = await page(h.base); const a = activity(p);
  p.jump(SECOND); p.read("rerender()");
  expect(a).toMatchObject({ today: 500, hour: 500, hour_left_out: 450 });
  expect(Date.parse(a.as_of)).toBeGreaterThanOrEqual(now);
  expect(Date.parse(a.as_of)).toBeLessThanOrEqual(Date.now());
  expect(a.hour_rows.map((r: { destination: string }) => r.destination)).toEqual(Array.from({ length: 50 }, (_, i) => `host-${499 - i}.example:443`));
  expect(panel(p)).toContain("450 left out"); expect(panel(p)).toContain("as of");
});

it("grouping keeps the first signed block separate and shows repeat-only recent activity", async () => {
  vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime("2026-12-09T12:00:00Z");
  const h = await fixture(true, async flow => {
    await flow.block("repeat.example");
    vi.setSystemTime(Date.now() + HOUR + SECOND);
    await flow.block("repeat.example"); await flow.block("repeat.example");
    await flow.consumer.flushCoalescedFlowSummaries();
  });
  const p = await page(h.base); const a = activity(p);
  expect(a).toMatchObject({ today: 1, hour: 0, repeats_today: 2, repeats_hour: 2, hour_rows: [], repeats_left_out: 0 });
  expect(a.repeat_rows).toEqual([{ destination: "192.0.2.1:443 (first name seen: repeat.example)", count: 2, last_at: new Date().toISOString() }]);
  expect(panel(p)).toContain("and 2 repeats reported by the wall, not individually signed"); expect(panel(p)).not.toContain("No blocks");
  expect(panel(p)).toContain("192.0.2.1:443 (first name seen: repeat.example)");
});

for (const [name, at, capture, start] of [
  ["midnight", "2026-12-09T05:00:00Z", "2026-12-09T04:59:59Z", "2026-12-09T05:00:00Z"],
  ["23-hour day", "2026-03-09T03:45:00Z", "2026-03-08T05:15:00Z", "2026-03-08T05:00:00Z"],
  ["25-hour day", "2026-11-02T04:45:00Z", "2026-11-01T04:15:00Z", "2026-11-01T04:00:00Z"],
] as const) it(`uses calendar midnight on a ${name} through the served page`, async () => {
  vi.stubEnv("TZ", "America/New_York"); vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime(capture);
  const h = await fixture(false, async flow => { await flow.block("calendar.example"); vi.setSystemTime(at); });
  const p = await page(h.base);
  expect(activity(p)).toMatchObject({ today_start: new Date(start).toISOString(), time_zone: "America/New_York", today: name === "midnight" ? 0 : 1 });
  if (name === "25-hour day") expect(p.read("state.posture.home.digest.kernel_blocks")).toBe(0);
  expect(p.main.innerHTML).toContain("Blocked today"); expect(p.main.innerHTML).not.toContain("Today starts");
  expect(p.main.innerHTML).not.toContain("(America/New_York)");
  // A browser in a different zone must see the dashboard machine's zone named explicitly.
  expect(p.read(`(() => { const saved = Intl.DateTimeFormat; try {
    Intl.DateTimeFormat = function () { return { resolvedOptions() { return { timeZone: "UTC" }; } }; };
    return blockedActivityDay(state.posture.home.digest.blocked_activity);
  } finally { Intl.DateTimeFormat = saved; } })()`)).toMatch(/^Today starts .*\(America\/New_York\); /);
  // A zone the browser cannot name costs only the zone, never the count or its other qualifiers.
  expect(p.read(`(() => { const d = JSON.parse(JSON.stringify(state.posture.home.digest)); d.blocked_activity.time_zone = "Not/AZone"; d.blocked_activity.counted_since = d.blocked_activity.as_of;
    return renderBlockedToday(d, state.posture.home.panels.digest); })()`)).toMatch(/Today starts .* in this browser&#039;s time; counted from the records kept since .*; as of /);
});

it("a capture from yesterday written today does not become today's block", async () => {
  vi.stubEnv("TZ", "UTC"); vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime("2026-12-09T00:00:01Z");
  const h = await fixture(false, async flow => { await flow.block("yesterday.example", Date.parse("2026-12-08T23:59:59Z")); });
  const p = await page(h.base);
  expect(activity(p)).toMatchObject({ today: 0, hour: 1 });
  expect(activity(p).hour_rows[0].captured_at).toBe("2026-12-08T23:59:59.000Z");
});

it("a missing activity field never displays zero or No blocks today", async () => {
  vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime("2026-12-09T12:00:00Z");
  const h = await fixture(false, async flow => { await flow.block(); });
  const p = await page(h.base, (path, body) => {
    if (path !== "/api/posture/home") return body;
    const home = JSON.parse(body); delete home.digest.blocked_activity; return JSON.stringify(home);
  });
  expect(panel(p)).toContain("count not served"); expect(p.main.innerHTML).not.toContain("No blocks today");
  expect(p.main.innerHTML).not.toMatch(/>Blocked today<\/a><span class="ot-value">0<\//);
});

it("a pruned chain shows the retained count and kept-since qualification", async () => {
  const h = await fixture(false, async flow => {
    // Three appends cross the two-entry cap and leave a retained suffix.
    for (let i = 0; i < 3; i++) await flow.block(`retained-${i}.example`);
  }, 2);
  const p = await page(h.base);
  p.jump(SECOND); p.read("rerender()");
  expect(activity(p).today).toBeGreaterThan(0);
  expect(activity(p).counted_since).not.toBeNull();
  expect(p.main.innerHTML).toContain("counted from the records kept since");
  expect(panel(p)).not.toContain("Not evaluated");
  expect(p.read("state.posture.home.digest.window_complete")).toBe(false);
});

for (const fault of ["findings", "missing key", "cut read", "failed read"] as const) it(`withholds new counts on a live ${fault}`, async () => {
  const h = await fixture(false, async flow => { await flow.block(); }, undefined, fault === "missing key");
  const runtime = (h.dashboard as unknown as { auditLog: AuditLog }).auditLog;
  const original = runtime.query.bind(runtime);
  if (fault === "findings") {
    const verdict = await runtime.getAuditChainVerdict();
    vi.spyOn(runtime, "getAuditChainVerdict").mockResolvedValue({ ...verdict, status: "findings" });
  } else if (fault === "cut read" || fault === "failed read") vi.spyOn(runtime, "query").mockImplementation(async options => {
    if (options.limit === 50_000 && options.since) { // Digest's fixed read ceiling.
      if (fault === "failed read") throw new Error("fixture read failure");
      const r = await original(options); return { ...r, total: r.total + 1 };
    }
    return original(options);
  });
  const p = await page(h.base);
  expect(panel(p)).toContain("Not evaluated");
  expect(p.main.innerHTML).not.toContain("No blocks today");
});

it("excludes probes, unsigned and copied rows, future captures and unmarked summary reports", async () => {
  vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime("2026-12-09T12:00:00Z");
  const h = await fixture(false, async (flow, audit) => {
    await flow.block("real.example");
    const original = (await audit.query({ operation_type: "egress_blocked", limit: 1 })).entries[0]!;
    await audit.appendCritical({ ...original });
    await audit.appendCritical({ ...original, details: { dest_host: "unsigned.example", ...{
      [C.CASTLE_WALL_AUDIT_PROVENANCE_KEY]: C.CASTLE_WALL_AUDIT_PROVENANCE_VALUE,
    } } });
    await flow.block(null, Date.now(), CANARY_IP, CANARY_PORT);
    await flow.block("future.example", Date.now() + SECOND);
    await audit.appendCritical({ layer: "l1", operation: FLOW_COALESCE_SUMMARY_OPERATION, identity_id: "fixture", result: "success",
      details: { decision: "drop", coalesced_count: 100, consumer_instance_id: "fixture", summary_seq: 1,
        first_captured_at: new Date().toISOString(), last_captured_at: new Date().toISOString(), destination: { host: "forged.example" } } });
  });
  const p = await page(h.base);
  expect(activity(p)).toMatchObject({ today: 1, hour: 1, repeats_today: 0, repeats_hour: 0, older_repeat_reports: 1 });
  expect(panel(p)).toContain("1 older repeat report is not counted");
  for (const name of ["unsigned.example", "future.example", "forged.example"]) expect(panel(p)).not.toContain(name);
});

// Must match the count gate table in principal-policy/posture.ts; all cases use the HTTP-served client functions.
it("tables every old and new display gate, including stale panels and missing fields", async () => {
  const h = await fixture(false, async flow => { await flow.block(); }); const p = await page(h.base);
  p.jump(SECOND);
  const original = p.read("state.posture.home.digest");
  const fresh = p.read("state.posture.home.panels.digest");
  const cases = ["complete", "retention", "sealed_region", "moving_head", "coverage_unknown", "findings",
    "missing_key", "failed_read", "read_limit", "stale_panel", "missing_panel", "missing_counts", "missing_activity", "missing_left_out",
    "missing_old_start", "missing_coverage", "missing_today_start", "missing_as_of", "missing_shared_end", "allowed_overrides", "legacy_repeats", "repeat_overflow"];
  for (const reason of cases) {
    const d = structuredClone(original); const status = structuredClone(fresh);
    d.window_complete = true; d.window_incomplete_reason = null;
    if (["retention", "sealed_region", "coverage_unknown", "moving_head", "read_limit"].includes(reason)) {
      d.window_complete = false; d.window_incomplete_reason = reason === "moving_head" ? "coverage_unknown" : reason;
    }
    if (["findings", "missing_key", "failed_read"].includes(reason)) { d.chain_verdict = "findings"; d.chain_verified = false; }
    if (reason === "coverage_unknown") d.blocked_activity.unavailable_reason = "window coverage not established";
    if (reason === "read_limit") d.blocked_activity.unavailable_reason = "window larger than one read";
    if (reason === "stale_panel") status.state = "stale";
    if (reason === "missing_counts") { delete d.blocked_activity.today; delete d.kernel_blocks; }
    if (reason === "missing_activity") delete d.blocked_activity;
    if (reason === "missing_left_out") delete d.blocked_activity.hour_left_out;
    if (reason === "missing_old_start") delete d.window_start;
    if (reason === "missing_coverage") delete d.window_complete;
    if (reason === "missing_today_start") delete d.blocked_activity.today_start;
    if (reason === "missing_as_of") delete d.blocked_activity.as_of;
    if (reason === "missing_shared_end") delete d.window_end;
    if (reason === "allowed_overrides") d.kernel_allow_overrides = 1;
    if (reason === "legacy_repeats") d.blocked_activity.older_repeat_reports = 2;
    if (reason === "repeat_overflow") { d.blocked_activity.repeats_today = null; d.blocked_activity.repeats_hour = null; }
    const arg = JSON.stringify(d); const panelArg = reason === "missing_panel" ? "undefined" : JSON.stringify(status);
    const current = p.read(`renderBlockedToday(${arg}, ${panelArg}) + renderBlockedActivity(${arg}, ${panelArg})`);
    const old = p.read(`renderOutboundConnections(${arg}, true, ${panelArg})`);
    const newShown = ["complete", "retention", "sealed_region", "moving_head", "missing_old_start", "missing_coverage", "allowed_overrides", "legacy_repeats", "repeat_overflow"].includes(reason);
    const oldShown = ["complete", "missing_activity", "missing_left_out", "missing_today_start", "missing_as_of", "legacy_repeats", "repeat_overflow"].includes(reason);
    expect(current.includes("Not evaluated"), reason).toBe(!newShown);
    expect(old.includes("Not evaluated"), reason).toBe(!oldShown);
    // A slow or missing panel is not an integrity finding.
    if (["stale_panel", "missing_panel"].includes(reason)) { expect(current, reason).toContain("audit check not current"); expect(current, reason).not.toContain("chain not verified"); }
    if (reason === "findings") expect(current).toContain("chain not verified");
    if (!newShown) expect(current, reason).not.toContain("No blocks today");
    if (reason === "allowed_overrides") expect(old).toContain("Blocked <strong>1</strong>");
    if (reason === "legacy_repeats") expect(current).toContain("2 older repeat reports are not counted");
    if (reason === "repeat_overflow") expect(current).toContain("Repeat count not served");
  }
});

it("keeps block activity visible when the agent roster is empty without changing protection", async () => {
  const h = await fixture(false, async flow => { await flow.block(); }); const p = await page(h.base);
  const before = p.read("renderOverviewProtection(state.posture.home)");
  p.read("state.agents = []; state.posture.home.agents = []");
  const firstRun = p.read("renderPostureScreen()");
  expect(firstRun).toContain("Blocked today"); expect(firstRun).toContain("Blocked in the last hour");
  expect(p.read("renderOverviewProtection(state.posture.home)")).toBe(before);
});

it("earns No blocks today only when the verified read reaches midnight", async () => {
  vi.stubEnv("TZ", "UTC"); vi.useFakeTimers({ toFake: ["Date"] }); vi.setSystemTime("2026-12-09T12:00:00Z");
  const h = await fixture(false, async (_flow, audit) => {
    await audit.appendCritical({ layer: "l1", operation: "fixture", identity_id: "fixture", result: "success", timestamp: "2026-12-08T23:59:59.000Z" });
  });
  const p = await page(h.base);
  expect(activity(p)).toMatchObject({ today: 0, counted_since: null });
  expect(p.main.innerHTML).toContain("No blocks today");
  p.read('state.posture.home.digest.blocked_activity.counted_since = "2026-12-09T10:00:00.000Z"');
  const partial = p.read("renderBlockedToday(state.posture.home.digest, state.posture.home.panels.digest)");
  expect(partial).toContain("No blocks in the records kept since"); expect(partial).not.toContain("No blocks today");
});
