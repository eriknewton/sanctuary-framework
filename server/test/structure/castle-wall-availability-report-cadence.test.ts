/**
 * The macOS extension's availability-report cadence must stay inside the
 * daemon's freshness window.
 *
 * The extension reports on a timer and, at most once per minimum interval,
 * after a flow verdict, so availability reports never scale with flow volume.
 * If either spacing grew past the daemon's freshness window, a healthy wall
 * would read as stale between reports. This pins both sides of that
 * cross-file contract.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS } from "../../src/castle-wall/runtime/enforcement-availability.js";

const dispatcher = readFileSync(
  resolve(__dirname, "../../../castle-wall-macos/Sources/CastleWallFilter/ExtensionDispatcher.swift"),
  "utf8",
);
const MS_PER_SECOND = 1000;

function secondsConstant(name: string): number {
  const match = dispatcher.match(new RegExp(`static let ${name}: TimeInterval = ([0-9.]+)\\n`));
  expect(match, name).not.toBeNull();
  return Number(match![1]);
}

describe("castle-wall macOS availability-report cadence", () => {
  it("reports on the timer well inside the daemon freshness window", () => {
    const timerMs = secondsConstant("availabilityReportIntervalSeconds") * MS_PER_SECOND;
    // At least two timer reports per window, so one lost report does not read as stale.
    expect(timerMs * 2).toBeLessThan(DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS);
  });

  it("spaces flow-triggered reports by less than the timer interval", () => {
    const flowMs = secondsConstant("flowDecisionAvailabilityReportMinIntervalSeconds") * MS_PER_SECOND;
    expect(flowMs).toBeGreaterThan(0);
    expect(flowMs).toBeLessThan(secondsConstant("availabilityReportIntervalSeconds") * MS_PER_SECOND);
  });

  it("rate limits the flow-triggered report at its only call site", () => {
    const calls = dispatcher.split("\n").filter((line) => line.includes('emitAvailabilityReport(trigger: .flowDecision)'));
    expect(calls).toHaveLength(1);
    const site = dispatcher.indexOf('emitAvailabilityReport(trigger: .flowDecision)');
    expect(dispatcher.slice(site - 120, site)).toContain("if claimFlowDecisionAvailabilityReport() {");
  });
});
