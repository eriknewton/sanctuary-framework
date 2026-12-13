import { describe, expect, it } from "vitest";
import { runInNewContext } from "node:vm";
import { renderPostureHomeHTML } from "../../src/principal-policy/posture-home-html.js";
import { AGENT_PILL_FN_SOURCE } from "../../src/principal-policy/posture-html-shared.js";
import { POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE } from "../../src/principal-policy/posture-home-types.js";
import { DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS as WINDOW } from "../../src/castle-wall/runtime/enforcement-availability.js";
const NOW = Date.parse("2026-12-09T00:00:00Z");
const REWIND = 2 * WINDOW; // Review schedule: sixty seconds, twice the live window.
const iso = (time: number) => new Date(time).toISOString();
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>(done => { resolve = done; });
  return { promise, resolve };
}
function rig() {
  const html = renderPostureHomeHTML();
  const start = html.indexOf("  var nextPoll");
  // Include the old declaration boundary too so fail-before executes the actual old polling path.
  const source = html.slice(start < 0 ? html.indexOf("  function applyHome(") : start, html.indexOf("  var pollTimer"));
  const responses: ReturnType<typeof deferred<unknown>>[] = [];
  const auxiliaries: ReturnType<typeof deferred<{ approvals: never[]; findings: string[] }>>[] = [];
  let elapsed = 0;
  const draws: { id: string; green: boolean; findings: unknown }[] = [];
  const page = runInNewContext(`${POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE}\n${AGENT_PILL_FN_SOURCE}
var lastApprovals = [], lastFindings = [], streamAvailable = false, supportsSSE = false, es = null, reconnectTimer = null;
${source}; ({ pollOnce })`, {
    Date, performance: { now: () => elapsed }, clearTimeout() {}, setTimeout() { return 1; },
    api() { const d = deferred<unknown>(); responses.push(d); return d.promise; },
    refreshAuxiliary() { const d = deferred<{ approvals: never[]; findings: string[] }>(); auxiliaries.push(d); return d.promise; },
    renderHome(home: { id: string; agents: unknown[] }, _a: unknown, findings: unknown, pill: (row: unknown) => string) {
      draws.push({ id: home.id, green: pill(home.agents[0]).includes("pill green"), findings });
    }, setConn() {},
    document: { addEventListener() {}, getElementById() { return { innerHTML: "" }; } }, esc: String,
  });
  function home(id: string, server = NOW, active = true) {
    return { id, server_now: iso(server), agents: [{ enforcement_active: active ? "active" : "unknown", policy_protected: true,
      last_enforcement_evidence_at: iso(server), valid_until: iso(server + WINDOW) }] };
  }
  return { page, responses, auxiliaries, draws, home, advance(ms: number) { elapsed += ms; } };
}
describe("home response ordering and response-owned clocks", () => {
  it("drops an older poll that finishes after a newer lockdown response", async () => {
    const f = rig(); const first = f.page.pollOnce(); const second = f.page.pollOnce();
    f.responses[0].resolve(f.home("old")); await Promise.resolve();
    f.responses[1].resolve(f.home("new", NOW, false)); await Promise.resolve();
    // Same-turn completions expose auxiliary globals that could otherwise pair the newer frame with older findings.
    f.auxiliaries[1].resolve({ approvals: [], findings: ["new"] });
    f.auxiliaries[0].resolve({ approvals: [], findings: ["old"] });
    await Promise.all([first, second]);
    expect(f.draws).toEqual([{ id: "new", green: false, findings: ["new"] }]);
  });
  it("keeps a delayed draw on its own clock after the server rewinds sixty seconds", async () => {
    const f = rig(); const first = f.page.pollOnce();
    f.responses[0].resolve(f.home("first")); await Promise.resolve();
    f.advance(WINDOW);
    const second = f.page.pollOnce();
    f.responses[1].resolve(f.home("second", NOW - REWIND)); await Promise.resolve();
    f.auxiliaries[0].resolve({ approvals: [], findings: [] }); await first;
    expect(f.draws).toEqual([{ id: "first", green: false, findings: [] }]);
    f.auxiliaries[1].resolve({ approvals: [], findings: [] }); await second;
    expect(f.draws[1]).toEqual({ id: "second", green: true, findings: [] });
  });
});

it("a retained pill renderer keeps its clock when a later response rewinds the server", () => {
  let elapsed = 0;
  const page = runInNewContext(`${POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE}\n${AGENT_PILL_FN_SOURCE}; ({ acceptAgentClock, agentRequestClock })`, {
    Date, performance: { now: () => elapsed }, clearTimeout() {}, setTimeout() { return 1; },
  });
  const row = { enforcement_active: "active", last_enforcement_evidence_at: iso(NOW), valid_until: iso(NOW + WINDOW) };
  const first = page.acceptAgentClock({ server_now: iso(NOW), agents: [row] }, () => {}, page.agentRequestClock());
  elapsed = WINDOW;
  page.acceptAgentClock({ server_now: iso(NOW - REWIND), agents: [] }, () => {}, page.agentRequestClock());
  expect(first(row)).not.toContain("pill green");
});

it("counts every protected agent, not only the first, as confirmed", () => {
  const html = renderPostureHomeHTML();
  const banner = html.slice(html.indexOf("function renderBanner("), html.indexOf("  // F2 BLOCKER-1: three-state pill"));
  const el = { innerHTML: "", textContent: "" };
  const page = runInNewContext(`${POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE}\n${AGENT_PILL_FN_SOURCE}\n${banner}; ({ renderBanner, acceptAgentClock, agentRequestClock })`, {
    Date, performance: { now: () => 0 }, clearTimeout() {}, setTimeout() { return 1; },
    document: { addEventListener() {}, getElementById: () => el }, esc: String,
    stat: (value: unknown, label: string) => `[${label}: ${String(value)}]`,
    approvalsWaitingValue: () => 0, wallPill: String, auditChainPill: () => "",
  });
  const row = (active: string) => ({ enforcement_active: active, policy_protected: true, last_enforcement_evidence_at: iso(NOW), valid_until: iso(NOW + WINDOW) });
  const home = { server_now: iso(NOW), origin_machine: "fixture", agents: [row("active"), row("active"), row("unknown"), row("active")],
    protection_requested_count: 4, castle_wall: { arm_state: "armed" }, digest: {} };
  page.acceptAgentClock(home, () => {}, page.agentRequestClock());
  page.renderBanner(home, { rows: [] }, { status: "available", findings: [] });
  expect(el.innerHTML).toContain("[Enforcement confirmed: 3]");
});
