import type { AgentState, CoverageState, LivenessVerdicts, WallState } from "../castle-wall/liveness/constants.js";

// Must match LIVENESS_STATES in castle-wall/liveness/constants.js; every known state has operator wording.
const LIVENESS_BADGE_WORDS: Record<WallState | AgentState | CoverageState, string> = {
  wall_OK_TTL_COUNTDOWN: "Healthy, lease counting down", wall_OK_AGED_HISTORY: "Healthy, past faults expired",
  wall_OK_ACTIVE: "Healthy, active", wall_OK_IDLE: "Healthy, idle",
  wall_RECOVERING: "Recovering", wall_DEGRADED: "Degraded", wall_TTL_WARNING: "Lease expires soon",
  wall_DOWN: "Down", wall_INITIALIZING: "Starting", wall_SAFE_MODE: "Safe mode",
  wall_REBOOT_NO_LOGIN: "Rebooted, login required", wall_LOGGED_OUT: "Logged out",
  agent_OK_OPTIONAL_REPLY: "Healthy, reply received", agent_OK_PASSIVE: "Healthy, passive",
  agent_RECOVERING: "Recovering", agent_DEGRADED_STALE_MCP: "Stale child process",
  agent_INITIALIZING: "Starting", agent_DOWN: "Down", agent_UNMONITORED: "Not monitored",
  coverage_COMPLETE: "Complete", coverage_WALL_ONLY: "Wall only",
  coverage_LEGACY_PARTIAL: "Partial legacy coverage", coverage_UNAVAILABLE: "Unavailable",
};

export type LivenessBadgeTone = "healthy" | "neutral" | "alarm";

export interface LivenessBadge {
  component: "wall" | "agent" | "coverage";
  label: string;
  state: string;
  alarm: boolean;
  tone: LivenessBadgeTone;
  optionalHidden: boolean;
  text: string;
  detail: string;
}

function isUncommissionedReasonList(list: readonly string[], allowAgentUnmonitored: boolean): boolean {
  const hasBothUncommissionedFlags = list.includes("commissioning_unproven") && list.includes("canary_unprovisioned");
  return list.every(r =>
    r === "commissioning_unproven" ||
    r === "canary_unprovisioned" ||
    r === "observer_missing" ||
    (allowAgentUnmonitored && r === "agent_unmonitored") ||
    (hasBothUncommissionedFlags && (r === "canary_failed" || r === "observation_invalid"))
  );
}

function isPureUncommissionedWall(reasons: readonly string[], coverageReasons: readonly string[], agentUnconfigured: boolean): boolean {
  return (
    agentUnconfigured &&
    reasons.includes("commissioning_unproven") &&
    isUncommissionedReasonList(reasons, false) &&
    isUncommissionedReasonList(coverageReasons, true)
  );
}

function isPureUnsupportedWall(reasons: readonly string[]): boolean {
  return reasons.length > 0 && reasons.every(r => r === "unsupported_adapter");
}

/**
 * Must match LIVENESS_BADGE_FN_SOURCE below.
 * Purely uncommissioned setup (`commissioning_unproven` with no accompanying live
 * fault) or pure `unsupported_adapter` renders as a neutral status ("Canary: Not provisioned"
 * / "Canary: macOS only"), while any accompanying fault (`canary_failed`,
 * `observer_stale`, `enforcement_not_live`, `observation_invalid`, `daemon_missing`,
 * `canary_destination_allowed`, `custody_invalid`) or any `canary_unprovisioned`
 * integrity failure on an already-commissioned host preserves the alarm tone.
 */
export function buildLivenessBadges(projection: LivenessVerdicts): LivenessBadge[] {
  const labels = { wall: "Canary", agent: "Agent", coverage: "Coverage" };
  const agentReasons = Array.isArray(projection.agent?.reasons) ? projection.agent.reasons : [];
  const coverageReasons = Array.isArray(projection.coverage?.reasons) ? projection.coverage.reasons : [];
  const agentUnconfigured =
    projection.agent?.state === "agent_UNMONITORED" && !agentReasons.includes("custody_invalid");

  return (["wall", "agent", "coverage"] as const).map(component => {
    const verdict = projection[component];
    const reasons = Array.isArray(verdict.reasons) ? verdict.reasons : [];
    const known = Object.hasOwn(LIVENESS_BADGE_WORDS, verdict.state) && verdict.state.startsWith(component + "_");
    const healthy = known && !verdict.alarm && (verdict.state.includes("_OK_") || verdict.state === "coverage_COMPLETE");

    if (component === "wall" && verdict.state === "wall_DOWN") {
      if (isPureUnsupportedWall(reasons)) {
        return {
          component, label: labels[component], state: verdict.state, alarm: false, tone: "neutral",
          optionalHidden: false, text: "macOS only", detail: reasons.join(", "),
        };
      }
      if (isPureUncommissionedWall(reasons, coverageReasons, agentUnconfigured)) {
        return {
          component, label: labels[component], state: verdict.state, alarm: false, tone: "neutral",
          optionalHidden: false, text: "Not provisioned", detail: reasons.join(", "),
        };
      }
    }
    if (component === "agent" && agentUnconfigured) {
      return {
        component, label: labels[component], state: verdict.state, alarm: false, tone: "neutral",
        optionalHidden: true, text: "Not monitored", detail: reasons.join(", "),
      };
    }
    if (
      component === "coverage" &&
      agentUnconfigured &&
      !reasons.includes("custody_invalid") &&
      (verdict.state === "coverage_UNAVAILABLE" || verdict.state === "coverage_WALL_ONLY")
    ) {
      return {
        component, label: labels[component], state: verdict.state, alarm: false, tone: "neutral",
        optionalHidden: true, text: known ? LIVENESS_BADGE_WORDS[verdict.state as CoverageState] : "Unavailable",
        detail: reasons.join(", "),
      };
    }

    const tone: LivenessBadgeTone = healthy ? "healthy" : "alarm";
    return {
      component, label: labels[component], state: verdict.state, alarm: tone === "alarm", tone,
      optionalHidden: false,
      text: known ? LIVENESS_BADGE_WORDS[verdict.state as WallState | AgentState | CoverageState] : "Down",
      detail: reasons.join(", "),
    };
  });
}

function pillClassForTone(tone: LivenessBadgeTone): string {
  if (tone === "healthy") return "green tone-verified";
  if (tone === "neutral") return "neutral tone-unknown";
  return "amber tone-unverified";
}

// Tone classes must match .pill.tone-verified/.pill.tone-unknown/.pill.tone-unverified in dashboard/v1_1/styles-shell.ts
// and .pill.green/.pill.neutral/.pill.amber in principal-policy/posture-html-shared.ts.
export function renderLivenessBadges(projection: LivenessVerdicts): string {
  const escape = (value: string) => value.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  return buildLivenessBadges(projection)
    .filter(badge => !badge.optionalHidden)
    .map(badge =>
      '<span class="pill ' + pillClassForTone(badge.tone) + '" data-liveness-component="' + badge.component +
      '" data-state="' + escape(badge.state) + '" title="' + escape(badge.detail) + '"><strong>' +
      badge.label + ':</strong> ' + escape(badge.text) + '</span>')
    .join(" ");
}

/** Must match buildLivenessBadges/renderLivenessBadges above and the interpolation sites in posture-home-html.ts, posture-agent-html.ts and dashboard/v1_1/client.ts. */
export const LIVENESS_BADGE_FN_SOURCE = String.raw`
var livenessBadgeWords = ${JSON.stringify(LIVENESS_BADGE_WORDS)};
function isUncommissionedReasonList(list, allowAgentUnmonitored) {
  var hasBoth = list.includes("commissioning_unproven") && list.includes("canary_unprovisioned");
  return list.every(function(r) {
    return r === "commissioning_unproven" || r === "canary_unprovisioned" || r === "observer_missing" ||
      (allowAgentUnmonitored && r === "agent_unmonitored") ||
      (hasBoth && (r === "canary_failed" || r === "observation_invalid"));
  });
}
function isPureUncommissionedWall(reasons, coverageReasons, agentUnconfigured) {
  return agentUnconfigured &&
    reasons.includes("commissioning_unproven") &&
    isUncommissionedReasonList(reasons, false) &&
    isUncommissionedReasonList(coverageReasons, true);
}
function isPureUnsupportedWall(reasons) {
  return reasons.length > 0 && reasons.every(function(r) { return r === "unsupported_adapter"; });
}
function buildLivenessBadges(projection) {
  var labels = { wall: "Canary", agent: "Agent", coverage: "Coverage" };
  var agentReasons = projection.agent && Array.isArray(projection.agent.reasons) ? projection.agent.reasons : [];
  var coverageReasons = projection.coverage && Array.isArray(projection.coverage.reasons) ? projection.coverage.reasons : [];
  var agentUnconfigured = projection.agent && projection.agent.state === "agent_UNMONITORED" && !agentReasons.includes("custody_invalid");
  return ["wall", "agent", "coverage"].map(function(component) {
    var verdict = projection[component];
    var reasons = Array.isArray(verdict.reasons) ? verdict.reasons : [];
    var known = Object.hasOwn(livenessBadgeWords, verdict.state) && verdict.state.startsWith(component + "_");
    var healthy = known && !verdict.alarm && (verdict.state.includes("_OK_") || verdict.state === "coverage_COMPLETE");
    if (component === "wall" && verdict.state === "wall_DOWN") {
      if (isPureUnsupportedWall(reasons)) {
        return { component: component, label: labels[component], state: verdict.state, alarm: false, tone: "neutral",
          optionalHidden: false, text: "macOS only", detail: reasons.join(", ") };
      }
      if (isPureUncommissionedWall(reasons, coverageReasons, agentUnconfigured)) {
        return { component: component, label: labels[component], state: verdict.state, alarm: false, tone: "neutral",
          optionalHidden: false, text: "Not provisioned", detail: reasons.join(", ") };
      }
    }
    if (component === "agent" && agentUnconfigured) {
      return { component: component, label: labels[component], state: verdict.state, alarm: false, tone: "neutral",
        optionalHidden: true, text: "Not monitored", detail: reasons.join(", ") };
    }
    if (component === "coverage" && agentUnconfigured && !reasons.includes("custody_invalid") &&
        (verdict.state === "coverage_UNAVAILABLE" || verdict.state === "coverage_WALL_ONLY")) {
      return { component: component, label: labels[component], state: verdict.state, alarm: false, tone: "neutral",
        optionalHidden: true, text: known ? livenessBadgeWords[verdict.state] : "Unavailable", detail: reasons.join(", ") };
    }
    var tone = healthy ? "healthy" : "alarm";
    return { component: component, label: labels[component], state: verdict.state, alarm: tone === "alarm", tone: tone,
      optionalHidden: false, text: known ? livenessBadgeWords[verdict.state] : "Down", detail: reasons.join(", ") };
  });
}
function renderLivenessBadges(projection) {
  function escape(value) { return value.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }
  function pillClass(tone) {
    if (tone === "healthy") return "green tone-verified";
    if (tone === "neutral") return "neutral tone-unknown";
    return "amber tone-unverified";
  }
  return buildLivenessBadges(projection).filter(function(badge) { return !badge.optionalHidden; }).map(function(badge) {
    return '<span class="pill ' + pillClass(badge.tone) + '" data-liveness-component="' + badge.component +
      '" data-state="' + escape(badge.state) + '" title="' + escape(badge.detail) + '"><strong>' +
      badge.label + ':</strong> ' + escape(badge.text) + '</span>';
  }).join(' ');
}
`;
