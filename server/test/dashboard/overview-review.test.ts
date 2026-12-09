/** Review drills use the production standalone server and its HTTP-served script. */
import { expect, it, vi } from "vitest";
import { boot, page, ROUND, SECOND, setDetected, TOKEN } from "../helpers/overview-standalone.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { POSTURE_UNWRAPPED_BUDGET_MS } from "../../src/principal-policy/panel-producer.js";
const HOME = "/api/posture/home";
const SOVEREIGNTY = "/api/sovereignty";
const headers = { Authorization: `Bearer ${TOKEN}` };
const DEADLINE = 5 * SECOND; // Must match DASHBOARD_READ_DEADLINE_MS in dashboard/v1_1/client.ts.
function deferred() { let release!: () => void; const promise = new Promise<void>(resolve => { release = resolve; }); return { promise, release }; }
function reader(h: Awaited<ReturnType<typeof boot>>) { return (h.dashboard as unknown as { auditLog: AuditLog }).auditLog; }
async function roster(h: Awaited<ReturnType<typeof boot>>) {
  const response = await fetch(h.base + "/api/posture/unwrapped", { headers, signal: AbortSignal.timeout(POSTURE_UNWRAPPED_BUDGET_MS) });
  expect(response.status).toBe(200); return response.json();
}
async function records(h: Awaited<ReturnType<typeof boot>>, count: number) {
  await vi.waitFor(async () => expect((await h.audit.query({ operation_type: "posture_unwrapped_scan" })).total).toBe(count));
  return (await h.audit.query({ operation_type: "posture_unwrapped_scan", limit: count })).entries.map(row => row.details?.detected_harnesses);
}
function evidence(path: string, body: string, now: number) {
  if (path !== SOVEREIGNTY) return body;
  return JSON.stringify({ ...JSON.parse(body), live_enforcement: { castle_wall_arm_state: "armed",
    last_enforcement_evidence_at: new Date(now).toISOString(), freshness_window_ms: ROUND + DEADLINE / 2 } });
}
it("keeps Overview, decisions and seal throughout a two-second steady home and sovereignty read", async () => {
  const h = await boot();
  void h.dashboard.requestApproval({ operation: "fixture_review", tier: 2, reason: "fixture", context: {}, timestamp: new Date().toISOString() });
  const p = await page(h.base, evidence); const hold = deferred();
  const seal = p.read("deriveSeal().word");
  expect(JSON.stringify(p.read("deriveSeal()"))).toContain("Protected");
  p.hold(hold.promise); p.hold(hold.promise, SOVEREIGNTY);
  try {
    await p.advance(ROUND, false);
    for (let step = 0; step <= 2; step++) { // Observe admission, midpoint and the two-second response boundary.
      expect(p.main.innerHTML).toContain("Allow once"); expect(p.main.innerHTML).toContain("Deny");
      expect(p.main.innerHTML).toContain('class="overview-page"');
      expect(p.main.innerHTML).not.toContain("Protection status unavailable");
      expect(p.read("deriveSeal().word")).toEqual(seal);
      if (step < 2) await p.advance(SECOND, false);
    }
  } finally { hold.release(); p.hold(); p.hold(undefined, SOVEREIGNTY); await p.settle(); }
});
it("reports a steady home deadline and expires evidence during the held read", async () => {
  const h = await boot(); const p = await page(h.base, evidence); const hold = deferred();
  p.hold(hold.promise); p.hold(hold.promise, SOVEREIGNTY);
  try {
    await p.advance(ROUND, false);
    expect(p.main.innerHTML).not.toContain("Protection status unavailable");
    await p.advance(DEADLINE / 2 + 1, false);
    expect(JSON.stringify(p.read("deriveSeal()"))).not.toContain('"word":"Protected"');
    await p.advance(DEADLINE / 2, false);
    expect(p.main.innerHTML).toContain("Read timed out");
    expect(p.main.innerHTML).toContain("Protection status unavailable");
    expect(p.read('sourceLoaded("/api/posture/home")')).toBe(false);
  } finally { hold.release(); p.hold(); p.hold(undefined, SOVEREIGNTY); await p.settle(); }
});
it("caps sleep duration so an eight-hour jump cannot postpone steady reads beyond the normal bounded idle", async () => {
  const h = await boot(); const p = await page(h.base); const hold = deferred(); p.hold(hold.promise);
  try { await p.advance(ROUND, false); p.jump(8 * 60 * 60 * SECOND); }
  finally { hold.release(); p.hold(); await p.settle(); }
  const before = p.calls.filter(path => path === HOME).length;
  await p.advance(Math.max(ROUND, DEADLINE * 9)); // Nine idle budgets plus one read budget bound slow occupancy to one tenth.
  expect(p.calls.filter(path => path === HOME).length).toBeGreaterThan(before);
});
it("runs exactly one follow-up when visibility returns during a home read", async () => {
  const h = await boot(); const p = await page(h.base); const hold = deferred(); p.hold(hold.promise);
  try {
    await p.advance(ROUND, false); p.visibility(true); p.visibility(false);
    p.read("scheduleSteadyRefetch()"); // Another settlement may reschedule before the zero-delay callback runs.
    await p.advance(0, false);
    expect(p.calls.filter(path => path === HOME)).toHaveLength(2);
  } finally { hold.release(); p.hold(); await p.settle(); }
  await p.advance(0);
  expect(p.calls.filter(path => path === HOME)).toHaveLength(3);
  expect(p.peak.get(HOME)).toBe(1);
});
it("returns a fresh unprotected roster with a disk-altered audit record", async () => {
  setDetected(true);
  const h = await boot();
  await h.audit.appendCritical({ layer: "l2", operation: "fixture", identity_id: "fixture", details: {}, result: "success" });
  const [entry] = await h.storage.list("_audit");
  const envelope = JSON.parse(new TextDecoder().decode((await h.storage.read("_audit", entry.key))!));
  envelope.entry_hash = "0".repeat(64); // SHA-256 hex width.
  await h.storage.write("_audit", entry.key, new TextEncoder().encode(JSON.stringify(envelope)));
  await new Promise(resolve => setTimeout(resolve, 2 * SECOND)); // Expire the eager reader's byte sentinel.
  expect(JSON.stringify(await roster(h))).toContain("claude_code");
  const home = await (await fetch(h.base + HOME, { headers })).json() as { panels: { unwrapped: { state: string } }; unwrapped: unknown };
  expect(home.panels.unwrapped.state).toBe("fresh");
  expect(JSON.stringify(home.unwrapped)).toContain("claude_code");
});
it("returns the roster inside its budget when an audit comparison never finishes", async () => {
  setDetected(true); const h = await boot(); const log = reader(h); const query = log.query.bind(log);
  const hold = deferred();
  vi.spyOn(log, "query").mockImplementation(async options => { if (options.operation_type === "posture_unwrapped_scan") await hold.promise; return query(options); });
  try { expect(JSON.stringify(await roster(h))).toContain("claude_code"); }
  finally { hold.release(); await records(h, 1); }
});
it("records A to B to A once each, including newer sets detected while the older task runs", async () => {
  const h = await boot(); await roster(h); await records(h, 1);
  const log = reader(h); const append = log.append.bind(log); const hold = deferred(); let entered = false;
  vi.spyOn(log, "append").mockImplementation(async (...args) => { if (args[1] === "posture_unwrapped_scan" && !entered) { entered = true; await hold.promise; } return append(...args); });
  try {
    setDetected(true); await roster(h); await vi.waitFor(() => expect(entered).toBe(true));
    setDetected(false); await roster(h); await roster(h);
  } finally { hold.release(); }
  expect(await records(h, 3)).toEqual([[], ["claude_code"], []]);
  await roster(h); expect(await records(h, 3)).toEqual([[], ["claude_code"], []]);
});
it("retries a failed audit comparison on the next scan without changing detection", async () => {
  setDetected(true); const h = await boot(); const log = reader(h);
  vi.spyOn(log, "query").mockRejectedValueOnce(new Error("fixture unreadable audit"));
  expect(JSON.stringify(await roster(h))).toContain("claude_code");
  await roster(h); expect(await records(h, 1)).toEqual([["claude_code"]]);
});
it("refreshes the decision queue without waiting for held home or sovereignty sources", async () => {
  const h = await boot(); const p = await page(h.base); const hold = deferred(); p.hold(hold.promise); p.hold(hold.promise, SOVEREIGNTY);
  try {
    await p.advance(ROUND, false);
    await p.read("refreshAfterDecision({})");
    expect(p.calls.filter(path => path === "/api/hub/inbox")).toHaveLength(3);
    expect(p.read('sourceLoaded("/api/hub/inbox")')).toBe(true);
    expect(p.read('sourceRead("/api/posture/home").transportPending')).toBe(true);
  } finally { hold.release(); p.hold(); p.hold(undefined, SOVEREIGNTY); await p.settle(); }
});
it("replays a hidden seal re-read for a non-steady source on visibility", async () => {
  const h = await boot(); const p = await page(h.base, (path, body) => {
    if (path === "/api/hub/intelligence/status") return JSON.stringify({ data: { surfaces: [] } });
    if (path === "/api/hub/intelligence/config") return JSON.stringify({ data: {} });
    return body;
  });
  const paths = ["/api/hub/activity", "/api/hub/intelligence/status"];
  for (const path of paths) p.read(`scheduleSealFreshnessRefresh(${JSON.stringify(path)}, { current: true, refreshAt: Date.now() + 1 })`);
  p.visibility(true); await p.advance(ROUND + DEADLINE);
  const before = paths.map(path => p.calls.filter(call => call === path).length);
  p.visibility(false); await p.advance(0);
  paths.forEach((path, index) => {
    expect(p.calls.filter(call => call === path), path).toHaveLength(before[index] + 1);
    expect(p.peak.get(path), path).toBe(1);
  });
  const config = "/api/hub/intelligence/config"; const status = paths[1]; const hold = deferred();
  p.hold(hold.promise, config);
  void p.read('loadPanel(jobsForPaths(["/api/hub/intelligence"])[0], true)');
  try {
    await vi.waitFor(() => expect(p.read(`sourceRead(${JSON.stringify(config)}).transportPending`)).toBe(true));
    p.read(`scheduleSealFreshnessRefresh(${JSON.stringify(status)}, { current: true, refreshAt: Date.now() + 1 })`);
    p.visibility(true); await p.advance(ROUND + DEADLINE + 1, false); // Pass the seal reread floor, UI deadline and first retry backoff.
    expect(p.read(`sourceRead(${JSON.stringify(status)}).catchUp`)).toBe(true);
    const held = p.calls.filter(path => path === config).length;
    const previous = p.calls.filter(path => path === status).length;
    p.visibility(false); await p.advance(0, false);
    expect(p.calls.filter(path => path === status)).toHaveLength(previous);
    expect(p.calls.filter(path => path === config)).toHaveLength(held);
  } finally { hold.release(); p.hold(undefined, config); await p.settle(); }
  await p.advance(0);
  expect(p.peak.get(config)).toBe(1);
});
it("polls immediately on visibility while fallback polling is active", async () => {
  const h = await boot(); const p = await page(h.base);
  p.read("schedulePolling()"); p.visibility(true); await p.advance(ROUND);
  const before = p.calls.filter(path => path === "/api/hub/activity").length;
  p.visibility(false); await p.advance(0);
  expect(p.calls.filter(path => path === "/api/hub/activity")).toHaveLength(before + 1);
  expect(p.peak.get(HOME)).toBe(1);
});
it("renders monthly and daily budgets and gives anomaly counts precedence over mode absence", async () => {
  const h = await boot(); const p = await page(h.base, (path, body) => {
    if (path === "/api/hub/agents") {
      const value = JSON.parse(body); value.data.agents[0].budget_summary = { monthly: { used: 1, cap: 10, unit: "USD" } }; return JSON.stringify(value);
    }
    if (path === "/api/anomaly/findings") return JSON.stringify({ data: { findings: [{ finding_id: "fixture", summary: "Fixture anomaly", severity: "high" }] } });
    return body;
  });
  expect(p.main.innerHTML).toContain("1 of 10 USD monthly");
  expect(p.main.innerHTML).not.toContain("No budget set");
  expect(p.main.innerHTML).toContain('Open Sentinel findings</a><span class="ot-value">1</span>');
  expect(p.main.innerHTML).toContain("anomaly detector findings");
  expect(p.main.innerHTML).toContain("Fixture anomaly");
  expect(p.main.innerHTML).not.toContain("Sentinel findings Unknown");
  expect(p.main.innerHTML).not.toContain("Retry Sentinel findings");
  expect(p.read('agentBudgetText({budget_summary:{daily:{used:2,cap:3,unit:"USD"},monthly:{used:4,cap:5,unit:"USD"}}})')).toBe("2 of 3 USD daily · 4 of 5 USD monthly");
});
it("never offers Retry or Unknown for feeds positively absent in this mode", async () => {
  const h = await boot(); const p = await page(h.base);
  expect(p.main.innerHTML).toContain("Sentinel feed not part of this mode");
  expect(p.main.innerHTML).not.toContain("Sentinel findings Unknown");
  expect(p.main.innerHTML).not.toContain("Retry Anomaly findings");
  expect(p.main.innerHTML).not.toContain("Retry Sentinel findings");
});
it("labels a failed anomaly read separately from the absent Sentinel feed", async () => {
  const h = await boot(); const p = await page(h.base, (path, body) => path === "/api/anomaly/findings" ? "{}" : body);
  expect(p.main.innerHTML).toContain("Anomaly findings Unknown");
  expect(p.main.innerHTML).toContain("Retry Anomaly findings");
  expect(p.main.innerHTML).not.toContain("Sentinel findings Unknown");
  expect(p.main.innerHTML).not.toContain("Retry Sentinel findings");
});
it("coalesces visibility into exactly one trailing poll when a polling read is in flight", async () => {
  const h = await boot(); const p = await page(h.base); const hold = deferred(); p.hold(hold.promise);
  p.read("schedulePolling()");
  try {
    await p.advance(DEADLINE, false); p.visibility(true); p.visibility(false); await p.advance(0, false);
    expect(p.calls.filter(path => path === HOME)).toHaveLength(2);
  } finally { hold.release(); p.hold(); await p.settle(); }
  await p.advance(0);
  expect(p.calls.filter(path => path === HOME)).toHaveLength(3);
  expect(p.peak.get(HOME)).toBe(1);
});
it("bounds queued audit transitions during a stalled writer and records the latest detected set last", async () => {
  const TRANSITION_CAP = 64; // Must match HARNESS_AUDIT_TRANSITION_CAP in src/principal-policy/posture-routes.ts.
  const h = await boot(); await roster(h); await records(h, 1);
  const log = reader(h); const append = log.append.bind(log); const hold = deferred(); const completed = deferred(); let entered = false; let appended = 0;
  vi.spyOn(log, "append").mockImplementation(async (...args) => {
    if (args[1] === "posture_unwrapped_scan" && !entered) { entered = true; await hold.promise; }
    const result = await append(...args);
    if (++appended === TRANSITION_CAP + 1) completed.release();
    return result;
  });
  try {
    setDetected(true); await roster(h); await vi.waitFor(() => expect(entered).toBe(true));
    for (let index = 0; index < TRANSITION_CAP * 2; index++) { setDetected(index % 2 !== 0); await roster(h); }
  } finally { hold.release(); }
  // Initial A, active B, then the bounded waiting transitions, ending in the last detected B.
  await completed.promise; // Observe the final append directly instead of imposing a polling timeout on durable I/O.
  const rows = await records(h, TRANSITION_CAP + 2);
  expect(rows.at(-1)).toEqual(["claude_code"]);
  expect(rows).toHaveLength(TRANSITION_CAP + 2);
});
