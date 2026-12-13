import { describe, expect, it } from "vitest";
import { runInNewContext } from "node:vm";
import { AGENT_PILL_FN_SOURCE } from "../../src/principal-policy/posture-html-shared.js";
import { POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE } from "../../src/principal-policy/posture-home-types.js";
import { DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS as WINDOW } from "../../src/castle-wall/runtime/enforcement-availability.js";
const SECOND = 1000, HOUR = 60 * 60 * SECOND;
const NOW = Date.parse("2026-12-09T00:00:00Z");
const iso = (ms: number) => new Date(ms).toISOString();
function rig() {
  let wall = NOW, elapsed = 0, draw = "", onVisible = () => {}, timer = () => {};
  class ClockDate extends Date { static override now() { return wall; } }
  const page = runInNewContext(`${POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE}\n${AGENT_PILL_FN_SOURCE}; ({ agentRequestClock, acceptAgentClock, agentPill })`, {
    Date: ClockDate, performance: { now: () => elapsed }, clearTimeout() {}, setTimeout(fn: () => void) { timer = fn; return 1; },
    document: { hidden: false, addEventListener(_name: string, fn: () => void) { onVisible = fn; } },
  });
  const row = { enforcement_active: "active", policy_protected: true, last_enforcement_evidence_at: iso(NOW), valid_until: iso(NOW + WINDOW) };
  return { page, row, sent: () => page.agentRequestClock(), timer: () => timer(), visible: () => onVisible(),
    step(perf: number, date: number) { elapsed += perf; wall += date; },
    accept(server = NOW, sent = page.agentRequestClock()) { row.valid_until = iso(server + WINDOW); page.acceptAgentClock({ server_now: iso(server), agents: [row] }, () => { draw = page.agentPill(row); }, sent); },
    draw: () => page.agentPill(row), lastDraw: () => draw };
}
describe("per-response browser evidence lifetime", () => {
  it("is not green at first draw or visibility after eight hours of frozen performance time", () => {
    const f = rig(); f.accept(); expect(f.draw()).toContain("pill green");
    f.step(0, 8 * HOUR); expect(f.draw()).not.toContain("pill green");
    f.visible(); expect(f.lastDraw()).not.toContain("pill green");
  });
  it("does not extend lifetime when the wall clock steps back one hour", () => {
    const f = rig(); f.accept(); f.step(WINDOW, -HOUR); f.timer();
    expect(f.draw()).not.toContain("pill green"); expect(f.lastDraw()).not.toContain("pill green");
  });
  it("recovers with the next response after the server steps back sixty seconds", () => {
    const f = rig(); f.accept(); f.step(WINDOW, WINDOW); f.accept(NOW - 60 * SECOND);
    expect(f.draw()).toContain("pill green");
  });
  it("charges a slow response from request send time", () => {
    const f = rig(), sent = f.sent(); f.step(WINDOW, WINDOW); f.accept(NOW, sent);
    expect(f.draw()).not.toContain("pill green");
  });
});
