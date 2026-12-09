/** Decision races and feed states through the standalone server's served client. */
import { expect, it, vi } from "vitest";
import { boot, page, ROUND, SECOND } from "../helpers/overview-standalone.js";
const INBOX = "/api/hub/inbox";
const HOME = "/api/posture/home";
const SOVEREIGNTY = "/api/sovereignty";
const DEADLINE = 5 * SECOND; // Must match DASHBOARD_READ_DEADLINE_MS in src/dashboard/v1_1/client.ts.
function deferred() { let release!: () => void; const promise = new Promise<void>(resolve => { release = resolve; }); return { promise, release }; }
async function ready() {
  const h = await boot();
  void h.dashboard.requestApproval({ operation: "fixture_decision", tier: 2, reason: "fixture", context: {}, timestamp: new Date().toISOString() });
  const p = await page(h.base, (path, body, now) => path !== SOVEREIGNTY ? body : JSON.stringify({ ...JSON.parse(body),
    live_enforcement: { castle_wall_arm_state: "armed", last_enforcement_evidence_at: new Date(now).toISOString(), freshness_window_ms: ROUND } }));
  return { h, p };
}
function decide(p: Awaited<ReturnType<typeof page>>) { return p.read('onInboxAction(state.inbox.find(item => !item.resolved).item_id, "deny")') as Promise<boolean>; }
const inboxCalls = (p: Awaited<ReturnType<typeof page>>) => p.calls.filter(path => path === INBOX).length;
it.each([false, true])("awaits one approval-frame replacement with the real decision lock (failed=%s)", async failed => {
  const { p } = await ready(); const first = deferred(); const replacement = deferred();
  p.hold(first.promise, INBOX);
  const decision = decide(p);
  try {
    await vi.waitFor(() => expect(inboxCalls(p)).toBe(2));
    expect(p.read("state.approvals.lock === state.approvals.result")).toBe(true);
    p.emit("approval"); p.hold(replacement.promise, INBOX); first.release();
    await vi.waitFor(() => expect(inboxCalls(p)).toBe(3));
    expect(p.read("state.approvals.result.refresh")).toBe("pending");
    expect(p.read("state.approvals.lock")).not.toBeNull();
    if (failed) p.fail(INBOX);
    replacement.release();
    expect(await decision).toBe(true);
    expect(p.read("state.approvals.result.refresh")).toBe(failed ? "unavailable" : "loaded");
    expect(p.read("state.approvals.lock")).toBeNull();
  } finally { first.release(); replacement.release(); p.hold(undefined, INBOX); p.fail(INBOX, false); await p.settle(); }
});
it("releases the decision lock after at most one replacement under two approval frames", async () => {
  const { p } = await ready(); const first = deferred(); const second = deferred(); const third = deferred();
  p.hold(first.promise, INBOX); const decision = decide(p);
  try {
    await vi.waitFor(() => expect(inboxCalls(p)).toBe(2));
    p.emit("approval"); p.hold(second.promise, INBOX); first.release();
    await vi.waitFor(() => expect(inboxCalls(p)).toBe(3));
    p.emit("approval"); p.hold(third.promise, INBOX); second.release();
    await vi.waitFor(() => expect(inboxCalls(p)).toBe(4));
    await vi.waitFor(() => expect(p.read("state.approvals.lock")).toBeNull());
    expect(await decision).toBe(true);
    expect(p.read("state.approvals.result.refresh")).toBe("unavailable");
  } finally { first.release(); second.release(); third.release(); p.hold(undefined, INBOX); await p.settle(); }
});
it("sends the inbox first and finishes a decision with every other panel held in six connections", async () => {
  const { p } = await ready(); const hold = deferred(); const paths = [...new Set(p.calls)].filter(path => path !== INBOX);
  paths.forEach(path => p.hold(hold.promise, path));
  const before = p.calls.length; const decision = decide(p);
  try {
    await vi.waitFor(() => expect(p.read("state.approvals.lock")).toBeNull());
    expect(await decision).toBe(true);
    expect(p.read("state.approvals.result.refresh")).toBe("loaded");
    // The POST precedes the inbox GET; no panel may take a connection between them.
    expect(p.calls.slice(before, before + 2)).toEqual([expect.stringMatching(/\/deny$/), INBOX]);
  } finally { hold.release(); paths.forEach(path => p.hold(undefined, path)); await p.settle(); }
});
it.each(["failed", "deadline"])("starts the other panels after an inbox %s", async mode => {
  const { p } = await ready(); const hold = deferred(); const inbox = deferred(); const before = p.calls.filter(path => path === HOME).length;
  p.hold(hold.promise); p.hold(inbox.promise, INBOX);
  if (mode === "failed") p.fail(INBOX);
  const decision = decide(p);
  try {
    await vi.waitFor(() => expect(inboxCalls(p)).toBe(2));
    expect(p.calls.filter(path => path === HOME)).toHaveLength(before);
    if (mode === "deadline") await p.advance(DEADLINE, false); else inbox.release();
    await vi.waitFor(() => expect(p.read("state.approvals.lock")).toBeNull());
    expect(await decision).toBe(true);
    await vi.waitFor(() => expect(p.calls.filter(path => path === HOME)).toHaveLength(before + 1));

  } finally { inbox.release(); hold.release(); p.hold(); p.hold(undefined, INBOX); p.fail(INBOX, false); await p.settle(); }
});
it("keeps Overview and seal after a decision until home answers, with the same expiry and deadline", async () => {
  const { p } = await ready(); const hold = deferred();
  p.jump(ROUND - DEADLINE / 2); // Existing evidence expires halfway through the forthcoming read budget.
  const seal = p.read("deriveSeal().word");
  expect(seal).toBe("Protected"); p.hold(hold.promise); p.hold(hold.promise, SOVEREIGNTY);
  try {
    expect(await decide(p)).toBe(true);
    await vi.waitFor(() => expect(p.read(`sourceRead('${HOME}').transportPending`)).toBe(true));
    expect(p.main.innerHTML).not.toContain("Protection status unavailable");
    expect(p.read("deriveSeal().word")).toBe(seal);
    await p.advance(2 * SECOND, false);
    expect(p.main.innerHTML).not.toContain("Protection status unavailable");
    expect(p.read("deriveSeal().word")).toBe(seal);
    await p.advance(DEADLINE / 2 - 2 * SECOND + 1, false);
    expect(p.read("deriveSeal().word")).not.toBe(seal);
    expect(p.main.innerHTML).not.toContain("Protection status unavailable");
    await p.advance(DEADLINE / 2, false);
    expect(p.main.innerHTML).toContain("Protection status unavailable");
    expect(p.main.innerHTML).toContain("Read timed out");
    expect(p.read("deriveSeal().word")).not.toBe(seal);
  } finally { hold.release(); p.hold(); p.hold(undefined, SOVEREIGNTY); await p.settle(); }
});
it("does not spend failed polling waves on visibility catch-up", async () => {
  const h = await boot(); const p = await page(h.base); p.fail("*"); p.read("schedulePolling()");
  for (let wave = 0; wave < 5; wave++) { // Five catch-ups must not exhaust five scheduled attempts.
    p.visibility(true); p.visibility(false); await p.advance(0);
    expect(p.read("liveUpdatesStopped")).toBe(false);
  }
  await p.advance(DEADLINE);
  expect(p.read("liveUpdatesStopped")).toBe(false);
  // Scheduled attempts still exhaust normally, so focus cannot disable the failure bound.
  await p.advance(DEADLINE * (2 + 4 + 8 + 16));
  expect(p.read("liveUpdatesStopped")).toBe(true);
});
it("recovers stream frames and steady reads after a read settles during CONNECTING", async () => {
  const h = await boot(); const p = await page(h.base); const hold = deferred(); p.hold(hold.promise);
  try {
    await p.advance(ROUND, false); p.reconnecting(); hold.release(); p.hold(); await p.settle();
    // The scheduler marker is cleared, but connectStream still owns the actual EventSource and its handlers.
    expect(p.read("connectedStream")).toBeNull();
    expect(p.read("pollingStarted")).toBe(false);
    p.reopen(); const inboxBefore = inboxCalls(p); p.emit("approval"); await p.settle();
    expect(inboxCalls(p)).toBe(inboxBefore + 1);
    const before = p.calls.filter(path => path === HOME).length;
    await p.advance(ROUND);
    expect(p.calls.filter(path => path === HOME)).toHaveLength(before + 1);
  } finally { hold.release(); p.hold(); await p.settle(); }
  const reconnect = deferred(); p.hold(reconnect.promise);
  try {
    await p.advance(ROUND, false); p.reconnecting(); p.streamError();
    reconnect.release(); p.hold(); await p.settle();
    await p.advance(SECOND); // The first explicit reconnect backoff is one second.
    expect(p.read("connectedStream !== null")).toBe(true);
    const before = p.calls.filter(path => path === HOME).length;
    await p.advance(ROUND);
    expect(p.calls.filter(path => path === HOME)).toHaveLength(before + 1);
  } finally { reconnect.release(); p.hold(); await p.settle(); }
});

// Full five-by-five contract: E=loaded empty, N=loaded nonempty, L=loading, F=failed, X=not served.
// The expected text is shared evidence between the tile and the findings panel, never a zero for an unread feed.
const cells = [
  ["E", "E", "zero"], ["E", "N", "sentinel"], ["E", "L", "sentinelUnknown"], ["E", "F", "sentinelUnknown"], ["E", "X", "sentinelAbsent"],
  ["N", "E", "anomaly"], ["N", "N", "anomaly"], ["N", "L", "anomaly"], ["N", "F", "anomaly"], ["N", "X", "anomaly"],
  ["L", "E", "anomalyUnknown"], ["L", "N", "anomalyUnknown"], ["L", "L", "anomalyUnknown"], ["L", "F", "anomalyUnknown"], ["L", "X", "anomalyUnknown"],
  ["F", "E", "anomalyUnknown"], ["F", "N", "anomalyUnknown"], ["F", "L", "anomalyUnknown"], ["F", "F", "anomalyUnknown"], ["F", "X", "anomalyUnknown"],
  ["X", "E", "anomalyAbsent"], ["X", "N", "anomalyAbsent"], ["X", "L", "anomalyAbsent"], ["X", "F", "anomalyAbsent"], ["X", "X", "anomalyAbsent"],
] as const;
it.each(cells)("tile and panel agree for anomaly=%s Sentinel=%s (%s)", async (anomaly, sentinel, expected) => {
  const h = await boot(); const p = await page(h.base);
  const states = { E: "state_LOADED", N: "state_LOADED", L: "state_LOADING", F: "state_FAILED", X: "state_NOT_SERVED" };
  p.read(`Object.assign(sourceRead(ANOMALY_FEED_PATH), { state: '${states[anomaly]}', error: 'fixture failure' });
    Object.assign(sourceRead(SENTINEL_FEED_PATH), { state: '${states[sentinel]}', error: 'fixture failure' });
    state.posture.anomalies = ${anomaly === "E" || anomaly === "X" ? "[]" : '[{ finding_id: "fixture", summary: "Fixture anomaly", severity: "high" }]'};
    state.posture.anomaliesUnknown = ${anomaly !== "E" && anomaly !== "N"};
    state.posture.home.anomaly_findings = state.posture.anomalies;
    state.posture.home.anomaly_findings_unknown = state.posture.anomaliesUnknown;
    state.mfp.totals.findings = ${sentinel === "E" ? 0 : 1}; rerender();`);
  const tile = p.main.innerHTML.match(/Open Sentinel findings<\/a>([\s\S]*?)<\/article>/)?.[1] ?? p.main.innerHTML.split("Open Sentinel findings</a>")[1].split("Audit chain")[0];
  const panel = p.read("renderOverviewFindingsPanel()") as string;
  if (expected === "zero") { expect(tile).toContain('class="ot-value">0</span>'); expect(panel).toContain("0 of 0 open findings"); }
  else { expect(tile).not.toContain('class="ot-value">0</span>'); expect(panel).not.toContain("0 of 0 open findings"); }
  if (expected === "anomaly") { expect(tile).toContain('class="ot-value">1</span>'); expect(panel).toContain("Fixture anomaly"); }
  if (expected === "sentinel") { expect(tile).toContain("1 FINDING"); expect(panel).toContain("1 finding, status unknown"); }
  for (const [key, text] of [["anomalyUnknown", "Anomaly findings Unknown"], ["anomalyAbsent", "Anomaly feed not part of this mode"], ["sentinelAbsent", "Sentinel feed not part of this mode"]]) {
    if (expected === key) { expect(tile).toContain(text); expect(panel).toContain(text); }
  }
  if (expected === "anomalyUnknown" || expected === "sentinelUnknown") {
    const path = expected === "anomalyUnknown" ? "/api/anomaly/findings" : "/api/sentinels/findings";
    const noun = expected === "anomalyUnknown" ? "Anomaly findings" : "Sentinel findings";
    const reason = p.read(`sentenceCase(overviewSourceReason('${path}', '${noun}'))`);
    expect(tile).toContain(reason); expect(panel).toContain(reason);
  }
  if (anomaly === "L") {
    p.read('sourceRead(ANOMALY_FEED_PATH).state = "state_UNREAD"; rerender();');
    expect(p.main.innerHTML).toContain("Anomaly findings Unknown");
    expect(p.read("renderOverviewFindingsPanel()")).toContain("Anomaly findings Unknown");
    expect(p.main.innerHTML.split("Open Sentinel findings</a>")[1].split("Audit chain")[0]).not.toContain('class="ot-value">1</span>');
  }
  if (anomaly === "X") { expect(tile).not.toContain("Anomaly findings Unknown"); expect(panel).not.toContain("Retry Anomaly findings"); }
});

it("coalesces quick decisions into one running and one trailing home read", async () => {
  const { h, p } = await ready(); const hold = deferred(); p.hold(hold.promise);
  try {
    expect(await decide(p)).toBe(true);
    await vi.waitFor(() => expect(p.calls.filter(path => path === HOME)).toHaveLength(2));
    for (let next = 0; next < 2; next++) { // Two more decisions share the single trailing home slot.
      void h.dashboard.requestApproval({ operation: "fixture_next", tier: 2, reason: "fixture", context: {}, timestamp: new Date().toISOString() });
      await p.read('fetchAll(true, jobsForPaths([HUB + "/inbox"]))');
      expect(await decide(p)).toBe(true);
    }
    expect(p.calls.filter(path => path === HOME)).toHaveLength(2);
    expect(p.peak.get(HOME)).toBe(1);
  } finally { hold.release(); p.hold(); await p.settle(); }
  expect(p.calls.filter(path => path === HOME)).toHaveLength(3);
});

it("keeps the Overview, the seal and the rail when a second decision supersedes the first one's posture reads", async () => {
  const { h } = await ready();
  void h.dashboard.requestApproval({ operation: "fixture_second", tier: 2, reason: "fixture", context: {}, timestamp: new Date().toISOString() });
  const p = await page(h.base, (path, body, now) => path !== SOVEREIGNTY ? body : JSON.stringify({ ...JSON.parse(body), federation: { operator_cloud_nodes: 1 },
    live_enforcement: { castle_wall_arm_state: "armed", last_enforcement_evidence_at: new Date(now).toISOString(), freshness_window_ms: ROUND } }));
  const first = deferred(); const second = deferred(); const paths = [HOME, SOVEREIGNTY];
  const calls = (path: string) => p.calls.filter(call => call === path).length;
  const unchanged = () => {
    expect(p.main.innerHTML).not.toContain("Protection status unavailable");
    expect(p.read("deriveSeal().word")).toBe("Protected");
    expect(p.rail.innerHTML).toContain('<span class="n">On</span><span class="l">Federation</span>');
  };
  unchanged();
  const before = paths.map(calls);
  paths.forEach(path => p.hold(first.promise, path));
  try {
    expect(await decide(p)).toBe(true);
    await vi.waitFor(() => expect(paths.map(calls)).toEqual(before.map(count => count + 1)));
    expect(await decide(p)).toBe(true); // Supersedes both posture reads while they are still held.
    paths.forEach(path => p.hold(second.promise, path));
    first.release();
    await vi.waitFor(() => expect(paths.map(calls)).toEqual(before.map(count => count + 2)));
    p.read("rerender()"); unchanged();
    paths.forEach(path => p.fail(path)); second.release(); await p.settle(); // A read that really fails still clears both.
    expect(p.main.innerHTML).toContain("Protection status unavailable");
    expect(p.read("deriveSeal().word")).toBe("Unknown");
    expect(p.rail.innerHTML).toContain('<span class="n">Unknown</span><span class="l">Federation</span>');
  } finally { first.release(); second.release(); paths.forEach(path => { p.hold(undefined, path); p.fail(path, false); }); await p.settle(); }
});
it.each([["armed", "Protected", "Unknown"], ["degraded", "Attention", "Attention"]])(
  "claims no protection between an approved lockdown and the reads that confirm it (wall %s: %s, then %s)", async (arm, earlier, pending) => {
  const { h } = await ready(); const AGENTS = "/api/hub/agents";
  const p = await page(h.base, (path, body, now) => {
    if (path === SOVEREIGNTY) return JSON.stringify({ ...JSON.parse(body),
      live_enforcement: { castle_wall_arm_state: arm, last_enforcement_evidence_at: new Date(now).toISOString(), freshness_window_ms: ROUND } });
    if (!path.endsWith("/approve")) return body;
    const answer = JSON.parse(body); answer.data.item.resolution_payload = { outcome: "engaged" }; return JSON.stringify(answer);
  });
  const inbox = deferred(); const agents = deferred();
  expect(p.read("deriveSeal().word")).toBe(earlier);
  const agentsBefore = p.calls.filter(path => path === AGENTS).length;
  p.hold(inbox.promise, INBOX); p.hold(agents.promise, AGENTS);
  try {
    const decision = p.read('state.tier1.lockdown.inboxItemId = state.inbox.find(item => !item.resolved).item_id, onInboxAction(state.tier1.lockdown.inboxItemId, "approve")') as Promise<boolean>;
    await vi.waitFor(() => expect(p.read("state.tier1.lockdown.state")).toBe("engaged"));
    expect(p.read("deriveSeal().word")).toBe(pending);
    inbox.release(); expect(await decision).toBe(true);
    await vi.waitFor(() => expect(p.calls.filter(path => path === AGENTS).length).toBeGreaterThan(agentsBefore));
    expect(p.read("deriveSeal().word")).toBe(pending);
    agents.release(); await p.settle();
    expect(p.read("deriveSeal().word")).toBe("Locked");
  } finally { inbox.release(); agents.release(); p.hold(undefined, INBOX); p.hold(undefined, AGENTS); await p.settle(); }
});
