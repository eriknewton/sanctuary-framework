import { availabilitySnapshot } from "../castle-wall/runtime/availability-report-helper.js";
import { POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE } from "../../src/principal-policy/posture-home-types.js";
import { describe, expect, it } from "vitest";
import { runInNewContext } from "node:vm";
import { buildLocalAgentRecord } from "../../src/wrap/cli.js";
import { AGENT_ENFORCEMENT_REASONS, buildPostureAgentRows, DEFAULT_ENFORCEMENT_FRESHNESS_MS, ENFORCEMENT_FUTURE_SKEW_MS, type BuildPostureAgentRowsInput, type AgentEnforcementReason } from "../../src/principal-policy/posture.js";
import { failedExclusiveEgressStatus } from "../../src/egress-gate/posture.js";
import { AGENT_PILL_FN_SOURCE } from "../../src/principal-policy/posture-html-shared.js";
import { renderPostureHomeHTML } from "../../src/principal-policy/posture-home-html.js";
import { renderPostureAgentHTML } from "../../src/principal-policy/posture-agent-html.js";
import { EnforcementAvailabilityStore, DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS as LIVE_MS } from "../../src/castle-wall/runtime/enforcement-availability.js";

const NOW = Date.parse("2026-12-08T00:00:00.000Z");
const SUBJECT = "fixture/uid-601";
const iso = (ms: number) => new Date(ms).toISOString();
function input(): BuildPostureAgentRowsInput {
  const record = { ...buildLocalAgentRecord({ storagePath: "/fixture", platform: "claude-code" }), protection_subject: SUBJECT };
  return { originMachine: "fixture", ownerIdentityId: record.identity_id, claimSubject: SUBJECT,
    enforcementRoster: [record], records: [record], now: NOW, observationCurrent: true, wall: {
      origin_machine: "fixture", platform: "macos", arm_state: "armed", evidence_basis: "fresh_enforcement_evidence",
      last_enforcement_evidence_at: iso(NOW), freshness_window_ms: DEFAULT_ENFORCEMENT_FRESHNESS_MS,
      verdict_counts: { allowed: 0, blocked: 1, operator_decisions: 0 }, audit_integrity_ok: true,
      sealed_region_unverified_at_privilege: false, producer_authenticity: "producer_signed",
      agent_evidence: { subject: SUBJECT, captured_at: iso(NOW), signed: true, unsigned_seen: false, not_enforcing_at: null },
      enforcement_availability: { status: "live", reason: "ok", observed_at: iso(NOW), signed_captured_at: iso(NOW), freshness_window_ms: LIVE_MS, active_connection_count: 1 },
    } };
}
type Refusal = [AgentEnforcementReason, (value: BuildPostureAgentRowsInput) => void];
// Each row takes the continuing path up to its first refusal, in the production order.
const cases: Refusal[] = [
  ["observation_not_current", v => { v.observationCurrent = false; }],
  ["not_supported_on_platform", v => { v.wall!.platform = "linux"; }],
  ["agent_not_bound", v => { delete v.records[0].protection_subject; }],
  ["other_account", v => { v.records[0].protection_subject = "fixture/uid-602"; }],
  ["shared_account", v => { v.enforcementRoster!.push({ ...v.records[0], agent_id: "second", identity_id: "different-owner" }); }],
  ["owner_mismatch", v => { v.ownerIdentityId = "different-owner"; }],
  ["agent_state", v => { v.records[0].status = "paused"; }],
  ["wall_not_enforcing", v => { v.wall!.enforcement_availability!.status = "non_green"; v.wall!.agent_evidence!.not_enforcing_at = iso(NOW); }],
  ["egress_not_confirmed", v => { v.wall!.exclusive_egress = failedExclusiveEgressStatus("unreadable"); }],
  ["live_report_future", v => { v.wall!.enforcement_availability!.signed_captured_at = iso(NOW + ENFORCEMENT_FUTURE_SKEW_MS + 1); }],
  ["live_report_stale", v => { v.wall!.enforcement_availability!.signed_captured_at = iso(NOW - LIVE_MS); }],
  ["live_report_missing", v => { delete v.wall!.enforcement_availability!.signed_captured_at; }],
  ["audit_not_verified", v => { v.wall!.audit_integrity_ok = false; }],
  ["evidence_not_signed", v => { v.wall!.agent_evidence!.signed = false; v.wall!.agent_evidence!.unsigned_seen = true; }],
  ["no_recent_evidence", v => { v.wall!.agent_evidence!.captured_at = iso(NOW - DEFAULT_ENFORCEMENT_FRESHNESS_MS); }],
  ["vault_not_confirmed", v => { v.wall!.castle_wall_provision = "not_yet_walled"; }],
  ["confirmed", () => {}],
];

describe("agent verdict complete continuing and refusal table", () => {
  it("covers the complete closed reason set", () => {
    expect(cases.map(([reason]) => reason)).toEqual(AGENT_ENFORCEMENT_REASONS);
  });
  it.each(cases)("%s", (reason, change) => {
    const value = input(); change(value);
    const row = buildPostureAgentRows(value)[0];
    expect(row.enforcement_reason).toBe(reason);
    expect(row.enforcement_active).toBe(reason === "confirmed" ? "active" : reason === "wall_not_enforcing" ? "inactive" : "unknown");
  });
  it("checks every continuing lifecycle, egress and vault combination", () => {
    for (const status of ["active", "restarting", "unknown"] as const) {
      for (const egress of [undefined,
        { fine_grained_declared: false, exclusive_egress_live: true, mode: null, agents: [], reasons: [] },
        { fine_grained_declared: true, exclusive_egress_live: true, mode: "exclusive" as const, agents: [], reasons: [] }]) {
        for (const provision of [undefined, "walled"] as const) {
          const value = input(); value.records[0].status = status;
          value.wall!.exclusive_egress = egress; value.wall!.castle_wall_provision = provision;
          expect(buildPostureAgentRows(value)[0].enforcement_reason).toBe("confirmed");
        }
      }
    }
  });
  it("walks every pair of simultaneous refusals in both mutation orders", () => {
    const refusals = cases.filter(([reason]) => reason !== "confirmed");
    // These setters overwrite one fact; daemon-reason overlaps are checked separately below.
    const incompatible = new Set(["agent_not_bound:other_account", "live_report_future:live_report_stale",
      "live_report_future:live_report_missing", "live_report_stale:live_report_missing"]);
    for (let i = 0; i < refusals.length; i++) for (let j = i + 1; j < refusals.length; j++) {
      const [first, a] = refusals[i], [second, b] = refusals[j];
      if (incompatible.has(`${first}:${second}`)) continue;
      for (const order of [[a, b], [b, a]]) {
        const value = input(); order.forEach(change => change(value));
        // Signed negative account evidence can decide inactive even when the separate availability report is unusable.
        const expected = first;
        expect(buildPostureAgentRows(value)[0].enforcement_reason, `${first} with ${second}`).toBe(expected);
      }
    }
  });
  it.each(["unwrapping", "paused", "locked_down", "error"] as const)("refuses lifecycle %s", status => {
    const value = input(); value.records[0].status = status;
    expect(buildPostureAgentRows(value)[0].enforcement_reason).toBe("agent_state");
  });
  it.each(["coarse_only", "degraded", "unknown", "not_installed"] as const)("refuses final wall %s", state => {
    const value = input(); value.wall!.arm_state = state;
    expect(buildPostureAgentRows(value)[0].enforcement_active).toBe("unknown");
  });
  it("refuses the vault's uncleared claim", () => {
    const value = input(); value.wall!.castle_wall_provision = "not_yet_walled";
    expect(buildPostureAgentRows(value)[0].enforcement_reason).toBe("vault_not_confirmed");
  });
  it("never substitutes the machine's signed basis for subject evidence", () => {
    const value = input(); delete value.wall!.agent_evidence;
    expect(buildPostureAgentRows(value)[0].enforcement_reason).toBe("no_recent_evidence");
  });
  it.each([0, DEFAULT_ENFORCEMENT_FRESHNESS_MS - LIVE_MS / 2])("expires at the earlier signed end for evidence age %s", age => {
    const value = input(); value.wall!.agent_evidence!.captured_at = iso(NOW - age);
    const row = buildPostureAgentRows(value)[0];
    const end = Math.min(NOW + LIVE_MS, NOW - age + DEFAULT_ENFORCEMENT_FRESHNESS_MS);
    expect(row.valid_until).toBe(iso(end));
    expect(row.freshness_window_ms).toBe(end - (NOW - age) - 1);
  });
  it("aligns the unchanged SPA expiry timer with the serialized deadline", () => {
    const value = input();
    value.availabilityElapsedMs = 1 / 4; // A quarter millisecond exercises elapsed-clock precision.
    const row = buildPostureAgentRows(value)[0];
    // The unchanged SPA adds one millisecond after its inclusive freshness comparison.
    const spaExpiry = Date.parse(row.last_enforcement_evidence_at!) + Math.min(row.freshness_window_ms!, DEFAULT_ENFORCEMENT_FRESHNESS_MS) + 1;
    expect(spaExpiry).toBeLessThanOrEqual(Date.parse(row.valid_until!));
    expect(Number.isInteger(row.freshness_window_ms)).toBe(true);
  });
  it("refuses timestamps without an explicit offset in the join", () => {
    const ambiguous = iso(NOW).slice(0, -1);
    for (const field of ["report", "evidence", "observation"]) {
      const value = input();
      if (field === "report") value.wall!.enforcement_availability!.signed_captured_at = ambiguous;
      if (field === "evidence") value.wall!.agent_evidence!.captured_at = ambiguous;
      if (field === "observation") value.availabilityObservedAt = ambiguous;
      expect(buildPostureAgentRows(value)[0].enforcement_active, field).toBe("unknown");
    }
  });
  it("cannot renew a zero signed window after a clock reversal", () => {
    let clockNow = NOW, elapsed = 0;
    const store = new EnforcementAvailabilityStore({ now: () => clockNow, monotonicNow: () => elapsed });
    store.recordValidReport("extension", availabilitySnapshot(), NOW, 1, "dedicated_report", NOW);
    elapsed = LIVE_MS / 2;
    clockNow = NOW - (ENFORCEMENT_FUTURE_SKEW_MS - elapsed);
    const value = input(); value.now = clockNow;
    value.availabilityObservedAt = iso(clockNow);
    value.wall!.agent_evidence!.captured_at = iso(NOW - ENFORCEMENT_FUTURE_SKEW_MS);
    value.wall!.enforcement_availability = store.resolve();
    expect(value.wall!.enforcement_availability.freshness_window_ms).toBe(0);
    expect(buildPostureAgentRows(value)[0].enforcement_active).toBe("unknown");
  });
  it("cached availability cannot gain elapsed lifetime from a clock reversal", () => {
    const value = input(); value.now = NOW - LIVE_MS / 2;
    value.availabilityObservedAt = iso(NOW); value.availabilityElapsedMs = LIVE_MS;
    expect(buildPostureAgentRows(value)[0].enforcement_active).toBe("unknown");
  });
  it("only fresh, current negative evidence can say inactive", () => {
    for (const [, change] of cases.filter(([reason]) => ["observation_not_current", "live_report_future", "live_report_stale"].includes(reason))) {
      const value = input(); cases.find(([reason]) => reason === "wall_not_enforcing")![1](value);
      value.wall!.agent_evidence!.not_enforcing_at = null; // Isolate availability from the independent negative audit path.
      change(value);
      expect(buildPostureAgentRows(value)[0].enforcement_active).toBe("unknown");
    }
  });
});

describe("shared HTML agent expiry", () => {
  it.each([renderPostureHomeHTML, renderPostureAgentHTML])("expires in the rendered page with an hour-slow browser", render => {
    const html = render();
    expect(html).toContain(AGENT_PILL_FN_SOURCE);
    expect(html.match(/acceptAgentClock\(home,/g)?.length).toBeGreaterThan(1);
    let elapsed = 0;
    let callback: () => void = () => {};
    let delay = 0;
    class SlowDate extends Date { static override now() { return NOW - 60 * 60 * 1000; } }
    const page = runInNewContext(`${POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE}
${AGENT_PILL_FN_SOURCE}; ({ acceptAgentClock, agentPill, agentRequestClock })`, {
      performance: { now: () => elapsed }, Date: SlowDate,
      clearTimeout() {}, setTimeout(fn: () => void, ms: number) { callback = fn; delay = ms; return 1; },
    });
    const row = buildPostureAgentRows(input())[0];
    let drawn = "";
    const draw = () => { drawn = page.agentPill(row); };
    page.acceptAgentClock({ server_now: iso(NOW), agents: [row] }, draw, page.agentRequestClock()); draw();
    expect(drawn).toContain('pill green'); expect(delay).toBe(LIVE_MS);
    elapsed = LIVE_MS; callback();
    expect(drawn).not.toContain('pill green');
    expect(page.agentPill(row)).not.toContain('pill green');
  });
});

describe("agent verdict observation boundaries", () => {
  it("refuses a rounded deadline equal to server time", () => {
    const v = input();
    v.wall!.agent_evidence!.captured_at = iso(NOW - LIVE_MS);
    v.availabilityElapsedMs = LIVE_MS - 1 / 4; // Remaining quarter millisecond rounds down to now.
    expect(buildPostureAgentRows(v)[0].enforcement_active).toBe("unknown");
  });
  it.each([LIVE_MS, ENFORCEMENT_FUTURE_SKEW_MS])("names an unusable future signed capture %s", ahead => {
    const v = input(); v.wall!.enforcement_availability!.signed_captured_at = iso(NOW + ahead);
    v.wall!.enforcement_availability!.freshness_window_ms = 0;
    expect(buildPostureAgentRows(v)[0].enforcement_reason).toBe("live_report_future");
  });
  it("names an unavailable expected key on otherwise current panels", () => {
    const v = input(); v.producerKeyUnavailable = true; delete v.wall!.agent_evidence;
    expect(buildPostureAgentRows(v)[0].enforcement_reason).toBe("evidence_not_signed");
  });
});

it("old channel-basis evidence is no_recent_evidence, not a current signature refusal", () => {
  const v = input(); v.wall!.agent_evidence!.signed = false;
  v.wall!.agent_evidence!.captured_at = iso(NOW - DEFAULT_ENFORCEMENT_FRESHNESS_MS);
  expect(buildPostureAgentRows(v)[0].enforcement_reason).toBe("no_recent_evidence");
});

it.each(["future-missing", "stale-missing", "future-stale"] as const)("orders overlapping daemon refusals %s", pair => {
  const v = input(), report = v.wall!.enforcement_availability!;
  report.reason = pair === "future-missing" ? "future_report" : "stale_report";
  if (pair === "future-stale") report.signed_captured_at = iso(NOW + ENFORCEMENT_FUTURE_SKEW_MS + 1);
  else delete report.signed_captured_at;
  expect(buildPostureAgentRows(v)[0].enforcement_reason).toBe(pair === "stale-missing" ? "live_report_stale" : "live_report_future");
});


it("requires an all-owner roster when the hub has an owner", () => {
  const v = input(); delete v.enforcementRoster;
  expect(buildPostureAgentRows(v)[0].enforcement_reason).toBe("observation_not_current");
});
it.each([false, true])("checks unarmed before the vault note in either mutation order: %s", reverse => {
  const v = input();
  const changes = [() => { v.wall!.arm_state = "unknown"; }, () => { v.wall!.castle_wall_provision = "not_yet_walled"; }];
  (reverse ? changes.reverse() : changes).forEach(change => change());
  expect(buildPostureAgentRows(v)[0].enforcement_reason).toBe("observation_not_current");
});
it("accepts fresh earlier-signed negative audit evidence after a sixty-second rewind", () => {
  const v = input(); v.now = NOW - ENFORCEMENT_FUTURE_SKEW_MS;
  v.wall!.agent_evidence!.not_enforcing_at = iso(v.now);
  expect(buildPostureAgentRows(v)[0]).toMatchObject({ enforcement_active: "inactive", enforcement_reason: "wall_not_enforcing" });
});
it.each(["pageshow", "focus"])("expires on %s with a frozen performance clock", event => {
  let wall = NOW, drawn = "";
  const events = new Map<string, () => void>();
  class WallDate extends Date { static override now() { return wall; } }
  const page = runInNewContext(`${POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE}
${AGENT_PILL_FN_SOURCE}; ({ acceptAgentClock, agentRequestClock })`, {
    Date: WallDate, performance: { now: () => 0 }, clearTimeout() {}, setTimeout() { return 1; },
    window: { addEventListener(name: string, fn: () => void) { events.set(name, fn); } },
  });
  const row = buildPostureAgentRows(input())[0];
  const draw = (pill: (row: unknown) => string) => { drawn = pill(row); };
  draw(page.acceptAgentClock({ server_now: iso(NOW), agents: [row] }, draw, page.agentRequestClock()));
  expect(drawn).toContain("pill green");
  wall += LIVE_MS; events.get(event)?.();
  expect(drawn).not.toContain("pill green");
});

it("confirms recovery when positive audit evidence exceeds the negative by skew plus one millisecond", () => {
  const v = input();
  v.wall!.agent_evidence!.not_enforcing_at = iso(NOW - ENFORCEMENT_FUTURE_SKEW_MS - 1);
  v.wall!.agent_evidence!.captured_at = iso(NOW);
  expect(buildPostureAgentRows(v)[0]).toMatchObject({ enforcement_active: "active", enforcement_reason: "confirmed" });
});
