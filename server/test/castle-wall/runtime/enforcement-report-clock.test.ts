import { describe, expect, it, vi } from "vitest";
import { EnforcementAvailabilityStore, DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS as WINDOW } from "../../../src/castle-wall/runtime/enforcement-availability.js";
import { availabilitySnapshot } from "./availability-report-helper.js";
const SECOND = 1000;
const HOUR = 60 * 60 * SECOND;
const NOW = Date.parse("2026-12-09T00:00:00Z");
const positive = availabilitySnapshot();
const negative = availabilitySnapshot({ provider_bound: false });
function rig() {
  let wall = NOW, elapsed = 0;
  const callback = vi.fn();
  const store = new EnforcementAvailabilityStore({ now: () => wall, monotonicNow: () => elapsed, onVerifiedReport: callback });
  return { store, callback, step(ms: number, back = 0) { elapsed += ms; wall += ms - back; },
    report(seq: number, green = true, stream: "dedicated_report" | "flow_carried" = "dedicated_report", capture = wall) {
      store.recordValidReport("extension", green ? positive : negative, wall, seq, stream, capture);
    } };
}
describe("signed sequence and elapsed report ordering", () => {
  it.each([10 * SECOND, HOUR].flatMap(back => [SECOND, 5 * SECOND].flatMap(spacing => [true, false].map(green => ({ back, spacing, green })))))
    ("recovers within one report after $back ms rewind, $spacing ms spacing, positive=$green", ({ back, spacing, green }) => {
      const f = rig(); f.report(1); f.step(spacing, back);
      for (let seq = 2; seq <= 6; seq++) {
        f.report(seq, green);
        expect(f.store.resolve().status).toBe(green ? "live" : "non_green");
        f.step(spacing);
      }
      expect(f.callback).toHaveBeenCalledTimes(6);
    });
  it("feeds the watchdog for verified late, stale and future reports too", () => {
    const f = rig(); f.report(1); f.step(SECOND); f.report(2, false, "flow_carried", NOW - SECOND);
    f.report(3, false, "dedicated_report", NOW - HOUR);
    f.report(4, false, "dedicated_report", NOW + HOUR);
    expect(f.callback).toHaveBeenCalledTimes(4);
    expect(f.store.resolve().status).toBe("non_green");
    expect(f.store.lastProducerSeq("extension", "dedicated_report")).toBe(4);
  });
  it("accepts an independent positive immediately after the other stream clock rewinds", () => {
    const f = rig(); f.report(1); f.step(SECOND, HOUR); f.report(1, true, "flow_carried");
    expect(f.store.resolve()).toMatchObject({ status: "live", signed_captured_at: new Date(NOW + SECOND - HOUR).toISOString() });
    f.step(WINDOW); f.report(2, true, "flow_carried");
    expect(f.store.resolve().status).toBe("live");
  });
  it.each([true, false])("equal cross-stream signed time always chooses negative, positive first=%s", green => {
    const f = rig(); f.report(1, green); f.report(1, !green, "flow_carried");
    expect(f.store.resolve().status).toBe("non_green");
  });
  it("all clock-step schedules expire by one elapsed window after the last positive report", () => {
    // Exhaust the three-step product of large/small steps in either direction plus no wall step.
    const steps = [-HOUR, -10 * SECOND, 0, 10 * SECOND, HOUR];
    for (const a of steps) for (const b of steps) for (const c of steps) {
      const f = rig(); f.report(1);
      for (const step of [a, b, c]) { f.step(WINDOW / 3, step); f.store.resolve(); }
      expect(f.store.resolve().status, `${a},${b},${c}`).not.toBe("live");
      f.step(0, -a - b - c);
      expect(f.store.resolve().status).not.toBe("live");
    }
  });
  it("serves integer milliseconds rounded down", () => {
    const f = rig(); f.report(1); f.step(1 / 4, 1 / 4);
    expect(f.store.resolve().freshness_window_ms).toBe(WINDOW - 1);
  });
});
