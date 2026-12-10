// fail-before-exempt: this round only removes inaccurate earlier exemption text; unchanged behavioral tests fail on e76c0959 but pass on the starting 175c4b4d source.
import { POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE } from "../../src/principal-policy/posture-home-types.js";
import { AGENT_PILL_FN_SOURCE } from "../../src/principal-policy/posture-html-shared.js";
import { describe, expect, it } from "vitest";
import {
  custodyPill,
  featureHealthPill,
  queryPrivacyPill,
  renderPostureHomeHTML,
} from "../../src/principal-policy/posture-home-html.js";
// S3: the page's renderers now call the shared freshness formatter for their
// "checked Ns ago" stamps. These harnesses eval SLICES of the page script, so
// each slice must be given the same page-level helper the real page has in
// scope. Supplying the real shared source (not a stub) keeps the harness
// honest: the tests exercise the exact formatter the browser runs.
import { REL_TIME_FN_SOURCE } from "../../src/principal-policy/posture-html-shared.js";
import type { FeatureHealthStatus } from "../../src/principal-policy/feature-health.js";
import type { CustodyState } from "../../src/principal-policy/posture.js";
import type { FleetRoster } from "../../src/principal-policy/fleet-roster.js";

type StoryDigestFixture = {
  total_operations: number;
  kernel_blocks: number;
  kernel_allows: number;
  approvals_denied: number;
  approvals_granted: number;
  chain_verified: boolean;
  chain_verdict?: string;
  window_end?: string;
  integrity_finding_count: number;
};

type StoryHarness = {
  renderStory: (digest: StoryDigestFixture, panel?: { state: string; reason?: string }) => void;
  wireStoryToggle: () => void;
  storyEl: { innerHTML: string };
  toggle: {
    checked: boolean;
    listeners: Record<string, () => void>;
    addEventListener: (event: string, listener: () => void) => void;
  };
  store: Record<string, string>;
};

type FleetHarness = {
  renderFleet: (roster: FleetRoster | null) => void;
  fleetEl: { innerHTML: string };
  section: { style: { display: string } };
  summaryEl: { textContent: string };
};

type BannerHarness = {
  renderBanner: (
    home: {
      origin_machine: string;
      federation?: {
        available: boolean;
        enabled: boolean;
        fleet_node_count: number;
      };
      protection_requested_count: number;
      enforcement_confirmed_count: number;
      castle_wall: { arm_state: string };
      digest: { chain_verified: boolean };
    },
    approvalState: { rows: unknown[]; locked?: boolean; unavailable?: boolean },
    anomalies: unknown[],
  ) => void;
  originEl: { textContent: string };
  bannerEl: { innerHTML: string };
};

function storyHarness(initialStore: Record<string, string> = {}): StoryHarness {
  const html = renderPostureHomeHTML();
  const escStart = html.indexOf("function esc(s)");
  const escEnd = html.indexOf('  // "Never fake green": ARMED');
  const storyStart = html.indexOf("var STORY_PLAIN_SUMMARY_KEY");
  const storyEnd = html.indexOf("function renderAnomalies(findings)");
  expect(escStart).toBeGreaterThan(-1);
  expect(escEnd).toBeGreaterThan(escStart);
  expect(storyStart).toBeGreaterThan(-1);
  expect(storyEnd).toBeGreaterThan(storyStart);

  const storyEl = { innerHTML: "" };
  const toggle = {
    checked: false,
    listeners: {} as Record<string, () => void>,
    addEventListener(event: string, listener: () => void): void {
      this.listeners[event] = listener;
    },
  };
  const document = {
    addEventListener() {},
    getElementById(id: string) {
      if (id === "story") return storyEl;
      if (id === "story-plain-summary") return toggle;
      return null;
    },
  };
  const store = { ...initialStore };
  const sessionStorage = {
    getItem(key: string): string | null {
      return Object.prototype.hasOwnProperty.call(store, key) ? store[key]! : null;
    },
    setItem(key: string, value: string): void {
      store[key] = value;
    },
  };
  const source =
    POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE + AGENT_PILL_FN_SOURCE + "\n" +
    html.slice(escStart, escEnd) +
    "\n" +
    REL_TIME_FN_SOURCE +
    "\n" +
    html.slice(html.indexOf("function auditChainPill("), html.indexOf("  // S3 evidence spine tile.")) +
    html.slice(storyStart, storyEnd) +
    "\nreturn { renderStory: renderStory, wireStoryToggle: wireStoryToggle };";
  const helpers = new Function("document", "sessionStorage", source)(
    document,
    sessionStorage,
  ) as Pick<StoryHarness, "renderStory" | "wireStoryToggle">;
  // Story fixtures carry the panel and observation time supplied by the production home.
  return { ...helpers, storyEl, toggle, store, renderStory: (digest, panel = { state: "fresh" }) =>
    helpers.renderStory({ window_end: new Date().toISOString(), ...digest }, panel) };
}

function fleetNode(
  nodeId: string,
  policy: FleetRoster["nodes"][number]["policy"],
): FleetRoster["nodes"][number] {
  return {
    node_id: nodeId,
    label: null,
    trust_state: "admitted",
    trust_evaluable: true,
    reach: "recent",
    node_mode: "local",
    provider_in_trust_boundary: false,
    last_sync_received_at: "2026-06-24T11:59:00.000Z",
    policy,
    first_seen: "2026-06-24T11:00:00.000Z",
    last_seen: "2026-06-24T11:59:00.000Z",
  };
}

function policyFixture(
  version: number | null,
  driftState: FleetRoster["nodes"][number]["policy"]["drift_state"],
  hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
): FleetRoster["nodes"][number]["policy"] {
  return {
    version,
    hash: version === null ? null : hash,
    hash_algorithm: version === null ? null : "sha256-base64url",
    applied_at: version === null ? null : "2026-06-24T11:59:00.000Z",
    source_event_id: version === null ? null : `operator:fortress:test:${version}`,
    drift_state: driftState,
  };
}

function fleetRosterFixture(overrides: Partial<FleetRoster> = {}): FleetRoster {
  const operatorPolicy = {
    version: 7,
    hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    hash_algorithm: "sha256-base64url",
    applied_at: "2026-06-24T11:58:00.000Z",
    source_event_id: "operator:fortress:test:7",
  };
  const nodes = overrides.nodes ?? [
    fleetNode("fresh", policyFixture(7, "in_sync")),
    fleetNode("old", policyFixture(6, "drifted", "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb")),
    fleetNode("unknown", policyFixture(null, "unknown")),
  ];
  return {
    available: true,
    enabled: true,
    fortress_id: "fortress:test",
    node_id: "home-mac",
    eviction_serial: 0,
    nodes,
    summary: { total: nodes.length, admitted: nodes.length, revoked: 0, untrusted: 0 },
    sync_health: {
      reachable: nodes.length,
      stale: 0,
      never: 0,
      oldest_last_sync: "2026-06-24T11:59:00.000Z",
      freshness_window_ms: 300_000,
    },
    policy_distribution: {
      available: true,
      operator_policy: operatorPolicy,
      summary: { in_sync: 1, drifted: 1, unknown: 1 },
    },
    ...overrides,
  };
}

function fleetHarness(): FleetHarness {
  const html = renderPostureHomeHTML();
  const escStart = html.indexOf("function esc(s)");
  const escEnd = html.indexOf('  // "Never fake green": ARMED');
  const fleetStart = html.indexOf('  // "Never fake green" for the fleet roster.');
  const fleetEnd = html.indexOf("function renderWall(w)");
  expect(escStart).toBeGreaterThan(-1);
  expect(escEnd).toBeGreaterThan(escStart);
  expect(fleetStart).toBeGreaterThan(-1);
  expect(fleetEnd).toBeGreaterThan(fleetStart);

  const section = { style: { display: "none" } };
  const fleetEl = { innerHTML: "" };
  const summaryEl = { textContent: "" };
  const document = {
    addEventListener() {},
    getElementById(id: string) {
      if (id === "fleet-section") return section;
      if (id === "fleet") return fleetEl;
      if (id === "fleet-summary") return summaryEl;
      return null;
    },
  };
  const source =
    POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE + AGENT_PILL_FN_SOURCE + "\n" +
    html.slice(escStart, escEnd) +
    "\n" +
    REL_TIME_FN_SOURCE +
    "\n" +
    html.slice(fleetStart, fleetEnd) +
    "\nreturn { renderFleet: renderFleet };";
  const helpers = new Function("document", source)(document) as Pick<
    FleetHarness,
    "renderFleet"
  >;
  return { ...helpers, fleetEl, section, summaryEl };
}

function bannerHarness(): BannerHarness {
  const html = renderPostureHomeHTML();
  const escStart = html.indexOf("function esc(s)");
  const escEnd = html.indexOf('  // "Never fake green": ARMED');
  const wallStart = html.indexOf("function wallPill(state)");
  const wallEnd = html.indexOf("  // \"Never fake green\" for the agent grid");
  const bannerStart = html.indexOf("function renderBanner(home");
  const bannerEnd = html.indexOf("function renderAgents(home");
  // The banner's "Approvals waiting" value comes from this helper (it reports
  // LOCKED, not a confident 0, when the queue read was denied). Slice in the
  // REAL implementation so the harness never diverges from the page.
  const waitingStart = html.indexOf("function approvalsWaitingValue(");
  const waitingEnd = html.indexOf("function renderApprovals(approvalState)");
  expect(escStart).toBeGreaterThan(-1);
  expect(escEnd).toBeGreaterThan(escStart);
  expect(wallStart).toBeGreaterThan(-1);
  expect(wallEnd).toBeGreaterThan(wallStart);
  expect(bannerStart).toBeGreaterThan(-1);
  expect(bannerEnd).toBeGreaterThan(bannerStart);
  expect(waitingStart).toBeGreaterThan(-1);
  expect(waitingEnd).toBeGreaterThan(waitingStart);

  const originEl = { textContent: "" };
  const bannerEl = { innerHTML: "" };
  const document = {
    addEventListener() {},
    getElementById(id: string) {
      if (id === "origin") return originEl;
      if (id === "banner") return bannerEl;
      return null;
    },
  };
  const source =
    POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE + AGENT_PILL_FN_SOURCE + "\n" +
    html.slice(escStart, escEnd) +
    "\n" +
    html.slice(wallStart, wallEnd) +
    "\n" +
    REL_TIME_FN_SOURCE +
    "\n" +
    html.slice(waitingStart, waitingEnd) +
    "\n" +
    html.slice(bannerStart, bannerEnd) +
    "\nreturn { renderBanner: renderBanner };";
  const helpers = new Function("document", source)(document) as Pick<
    BannerHarness,
    "renderBanner"
  >;
  return { ...helpers, originEl, bannerEl };
}

/**
 * Slice 2 of the unified posture dashboard: the feature-health panel is now
 * rendered on Home. These tests pin the #617/#634 honesty contract on the new
 * panel — an "unknown"/"unconfirmed" feature must NEVER render green; green is
 * earned only by "active"; "fault" is red. The contract is enforced both by the
 * pure exported mapper (the canonical definition) and inside the self-contained
 * client-side renderer string (which mirrors it).
 */
describe("posture home — feature-health panel honesty", () => {
  it("featureHealthPill: an unknown/unconfirmed feature never renders green", () => {
    expect(featureHealthPill("unknown").cls).toBe("amber");
    expect(featureHealthPill("unconfirmed").cls).toBe("amber");
    // Neither non-green status may map to the single green class.
    expect(featureHealthPill("unknown").cls).not.toBe("green");
    expect(featureHealthPill("unconfirmed").cls).not.toBe("green");
  });

  it("featureHealthPill: a known-good (active) feature renders its positive green chip", () => {
    const pill = featureHealthPill("active");
    expect(pill.cls).toBe("green");
    expect(pill.label).toBe("active");
  });

  it("featureHealthPill: a fault renders red, never green", () => {
    expect(featureHealthPill("fault").cls).toBe("red");
    expect(featureHealthPill("fault").cls).not.toBe("green");
  });

  it("featureHealthPill: green is reserved exclusively for active across every status", () => {
    const statuses: FeatureHealthStatus[] = [
      "active",
      "fault",
      "unconfirmed",
      "unknown",
    ];
    for (const s of statuses) {
      const isGreen = featureHealthPill(s).cls === "green";
      expect(isGreen).toBe(s === "active");
    }
  });

  it("renders a Security features section on the Home page", () => {
    const html = renderPostureHomeHTML();
    expect(html).toContain("Security features");
    expect(html).toContain('id="features"');
    // The panel is fed from the home payload's already-built feature-health
    // panel (no duplicate endpoint logic on the surface).
    expect(html).toContain("renderFeatures(home.feature_health)");
  });

  it("the client-side feature renderer never maps a non-active status to a green pill", () => {
    const html = renderPostureHomeHTML();
    // Isolate the embedded featurePill function source and assert its honest
    // mapping: only "active" produces a green pill; unconfirmed/unknown are amber.
    const start = html.indexOf("function featurePill(status)");
    expect(start).toBeGreaterThan(-1);
    const fnSource = html.slice(start, start + 400);
    expect(fnSource).toContain('status === "active") return \'<span class="pill green">');
    // No green branch keyed on unconfirmed or unknown.
    expect(fnSource).not.toMatch(/unconfirmed[^\n]*pill green/);
    expect(fnSource).not.toMatch(/unknown[^\n]*pill green/);
    expect(fnSource).toContain('unconfirmed") return \'<span class="pill amber">');
  });

  it("explains subject-binding non-green bases with distinct non-daemon copy", () => {
    const html = renderPostureHomeHTML();

    expect(html).toContain('case "subject_unbound_evidence":');
    expect(html).toContain(
      "Castle Wall has recent enforcement evidence, but it is not attributed to this confined agent.",
    );
    expect(html).toContain('case "legacy_macos_audit_token":');
    expect(html).toContain(
      "Evidence predates the subject-binding format; re-arm Castle Wall to produce subject-bound evidence.",
    );
    expect(html).toContain('case "pre_canonical_linux_agent_name":');
    expect(html).toContain(
      "Linux evidence predates canonical subject binding; upgrade the daemon path before claiming this agent is protected.",
    );
    expect(html).toContain('case "subject_unresolvable":');
    expect(html).toContain(
      "This agent's confinement identity could not be read, so no enforcement evidence can be bound to it.",
    );
  });
});

describe("posture home - Today's story plain summary toggle", () => {
  const digest: StoryDigestFixture = {
    total_operations: 212,
    kernel_blocks: 4,
    kernel_allows: 208,
    approvals_denied: 1,
    approvals_granted: 3,
    chain_verified: true,
    chain_verdict: "verified",
    integrity_finding_count: 0,
  };

  it("renders factual counts by default and leaves the Plain summary toggle off", () => {
    const h = storyHarness();
    h.wireStoryToggle();
    h.renderStory(digest);

    expect(h.toggle.checked).toBe(false);
    expect(h.storyEl.innerHTML).toContain(
      '<div class="story-line"><strong>212</strong> operations in the last 24h.</div>',
    );
    // S3 (2026-07-18): the story counts gained DENOMINATORS. "4 blocked" is
    // ambiguous on its own; "4 of 212 observed" is the auditable claim. The
    // baseline moved deliberately, and the totals are computed from digest
    // fields already on the payload (blocks + allows, denied + granted).
    expect(h.storyEl.innerHTML).toContain(
      "<strong>4</strong> of 212 observed outbound connections blocked at the kernel; 208 allowed.",
    );
    expect(h.storyEl.innerHTML).toContain(
      "<strong>1</strong> of 4 decided approvals denied by you, 3 granted.",
    );
    expect(h.storyEl.innerHTML).not.toContain("story-summary");
  });

  it("toggled ON renders prose from the same counts and stores only the session preference", () => {
    const h = storyHarness();
    h.wireStoryToggle();
    h.renderStory(digest);

    h.toggle.checked = true;
    h.toggle.listeners.change!();

    expect(h.store.postureStoryPlainSummary).toBe("1");
    expect(h.storyEl.innerHTML).toContain('<p class="story-summary">');
    expect(h.storyEl.innerHTML).toContain(
      "Today your agents ran <strong>212</strong> operations",
    );
    expect(h.storyEl.innerHTML).toContain(
      "Sanctuary blocked <strong>4</strong> outbound connections and allowed <strong>208</strong>",
    );
    expect(h.storyEl.innerHTML).toContain(
      "You denied <strong>1</strong> approvals and granted <strong>3</strong>",
    );
    expect(h.storyEl.innerHTML).toContain(
      "The audit log verified clean: no tampering.",
    );
    expect(h.storyEl.innerHTML).not.toContain("—");
    expect(h.storyEl.innerHTML.toLowerCase()).not.toContain("sovereignty");
    h.renderStory(digest, { state: "stale", reason: "budget_exceeded" });
    expect(h.storyEl.innerHTML).toContain("not current");
    expect(h.storyEl.innerHTML).not.toContain("verified clean");
  });

  it("restores the session preference, says zero counts plainly, and toggles back to factual rows", () => {
    const h = storyHarness({ postureStoryPlainSummary: "1" });
    h.wireStoryToggle();
    h.renderStory({
      total_operations: 0,
      kernel_blocks: 0,
      kernel_allows: 0,
      approvals_denied: 0,
      approvals_granted: 0,
      chain_verified: false,
      chain_verdict: "findings",
      integrity_finding_count: 2,
    });

    expect(h.toggle.checked).toBe(true);
    expect(h.storyEl.innerHTML).toContain("ran <strong>0</strong> operations");
    expect(h.storyEl.innerHTML).toContain(
      "blocked <strong>0</strong> outbound connections and allowed <strong>0</strong>",
    );
    expect(h.storyEl.innerHTML).toContain(
      "denied <strong>0</strong> approvals and granted <strong>0</strong>",
    );
    expect(h.storyEl.innerHTML).toContain(
      "The audit log is unverified: 2 integrity finding(s).",
    );

    h.toggle.checked = false;
    h.toggle.listeners.change!();

    expect(h.store.postureStoryPlainSummary).toBe("0");
    expect(h.storyEl.innerHTML).toContain(
      '<div class="story-line"><strong>0</strong> operations in the last 24h.</div>',
    );
    expect(h.storyEl.innerHTML).not.toContain("story-summary");
    h.toggle.checked = true;
    h.toggle.listeners.change!();
    h.renderStory(digest, { state: "stale", reason: "observation_superseded" });
    expect(h.storyEl.innerHTML).toContain("check is withheld");
    expect(h.storyEl.innerHTML).not.toContain("integrity finding(s)");

  });
});

/**
 * Slice 3 of the unified posture dashboard: the Custody and Exit panel. These
 * tests pin the #617 honesty contract on the new tile — custody is GREEN NEVER
 * (custody HEALTH lives under the transient master at boot and is not
 * re-derivable from the dashboard's request-time view), so "unconfirmed" is
 * amber and "damaged" is red, with no green branch. The exit half is the honest
 * CLI-gated export capability with NO clean-exit guarantee claimed.
 */
describe("posture home — Custody and Exit panel honesty", () => {
  it("custodyPill: there is no green branch — unconfirmed is amber, damaged is red", () => {
    expect(custodyPill("unconfirmed").cls).toBe("amber");
    expect(custodyPill("damaged").cls).toBe("red");
    // Neither state may ever map to a green class.
    const states: CustodyState[] = ["unconfirmed", "damaged"];
    for (const s of states) {
      expect(custodyPill(s).cls).not.toBe("green");
    }
  });

  it("renders a Custody and Exit section on the Home page", () => {
    const html = renderPostureHomeHTML();
    expect(html).toContain("Custody and Exit");
    expect(html).toContain('id="custody"');
    // Fed from the home payload's already-built custody-exit panel (no duplicate
    // endpoint logic on the surface).
    expect(html).toContain("renderCustodyExit(home.custody_exit)");
  });

  it("the client-side custody renderer never maps any state to a green pill", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function custodyPill(state)");
    expect(start).toBeGreaterThan(-1);
    const fnSource = html.slice(start, start + 300);
    // damaged -> red; the default (unconfirmed) -> amber. No green anywhere.
    expect(fnSource).toContain('state === "damaged") return \'<span class="pill red">');
    expect(fnSource).toContain('<span class="pill amber">UNCONFIRMED');
    expect(fnSource).not.toContain("pill green");
  });

  it("surfaces the exit evidence bundle as a capability WITHOUT claiming a clean-exit guarantee", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function renderCustodyExit(panel)");
    const end = html.indexOf("// ── Recognition + portability");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const region = html.slice(start, end);
    // The honest exit affordance is display-named as an evidence bundle and
    // remains Tier-1 gated. The command string is sourced from the panel at
    // render time; the renderer falls back to the literal `sanctuary exit` verb,
    // which is therefore present statically.
    expect(region).toContain("evidence bundle");
    expect(region).toContain("sanctuary exit");
    // It is a Tier-1 (approval-gated) operation, surfaced honestly.
    expect(region).toContain("a Tier-1 operation");
    // And the explicit honesty disclaimer that the full clean-exit guarantee is
    // NOT yet earned (delta review). No "clean exit guaranteed" claim on Home.
    expect(region).toContain("does not yet mean a guaranteed clean exit");
    expect(region).not.toContain("export available");
    expect(region.toLowerCase()).not.toContain("clean exit guaranteed");
  });

  it("uses no em-dashes in the rendered Custody and Exit user-facing copy", () => {
    const html = renderPostureHomeHTML();
    // Isolate the custody renderer's user-facing strings region.
    const start = html.indexOf("function renderCustodyExit(panel)");
    const end = html.indexOf("function renderBanner(home");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const region = html.slice(start, end);
    expect(region).not.toContain("—"); // em-dash
  });
});

/**
 * Phase 2 query-privacy section (design 2026-06-19 2.1). Surfaces the Opacity
 * principle from real header-strip evidence. Honesty contract:
 *  - it must NEVER imply anonymity (header stripping is metadata hygiene; the
 *    provider still sees content + the API key);
 *  - Tier A is never green from absence; Tier B PII rewrite is never green from
 *    config (it stays unconfirmed until its emitter is wired).
 */
describe("posture home - Query-privacy section honesty", () => {
  it("queryPrivacyPill: green is reserved exclusively for active", () => {
    const statuses: FeatureHealthStatus[] = [
      "active",
      "fault",
      "unconfirmed",
      "unknown",
    ];
    for (const s of statuses) {
      const isGreen = queryPrivacyPill(s).cls === "green";
      expect(isGreen).toBe(s === "active");
    }
    // unconfirmed/unknown never green (Tier B PII-rewrite stays here).
    expect(queryPrivacyPill("unconfirmed").cls).toBe("amber");
    expect(queryPrivacyPill("unknown").cls).toBe("amber");
  });

  it("renders a Query privacy section on the Home page fed by the home payload", () => {
    const html = renderPostureHomeHTML();
    expect(html).toContain("Query privacy");
    expect(html).toContain('id="queryprivacy"');
    expect(html).toContain("renderQueryPrivacy(home.query_privacy)");
  });

  it("the headline is metadata-hygiene, never an anonymity claim", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function renderQueryPrivacy(qp)");
    expect(start).toBeGreaterThan(-1);
    const end = html.indexOf("function renderBanner(home");
    const region = html.slice(start, end);
    // The honest boundary statement is present.
    expect(region).toContain("metadata hygiene, not anonymity");
    expect(region).toContain("still sees the query content");
    expect(region).toContain("does not make");
    // It must NOT make an AFFIRMATIVE anonymity claim. The honest negation
    // ("does not make your queries anonymous") is allowed; the affirmative is not.
    const lower = region.toLowerCase();
    expect(lower).not.toContain("your queries are anonymous");
    expect(lower).not.toContain("queries are anonymous");
    expect(lower).not.toContain("makes your queries anonymous");
    // No em-dash in the user-facing query-privacy copy.
    expect(region).not.toContain("—");
  });

  it("the Tier-A copy distinguishes 'stripped' from 'nothing to strip' from 'no calls' (#617)", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function queryPrivacyWhy(row)");
    expect(start).toBeGreaterThan(-1);
    const end = html.indexOf("function renderQueryPrivacy(qp)");
    const region = html.slice(start, end);
    // Three distinct branches keyed on the honesty discriminator, so a viewer
    // never reads a 0-stripped window as stripping-happened.
    expect(region).toContain('row.tier_a_evidence === "stripped"');
    expect(region).toContain('row.tier_a_evidence === "none_to_strip"');
    // The "calls observed but nothing stripped" copy plainly says NOTHING was
    // stripped - it cannot be misread as the affirmative stripped-headers copy.
    expect(region).toContain("none carried a fingerprintable header to strip");
    expect(region).toContain("nothing was stripped");
    // The affirmative stripped copy stays gated to the "stripped" branch only.
    const strippedIdx = region.indexOf("Fingerprintable headers were stripped");
    const noneIdx = region.indexOf("none carried a fingerprintable header");
    expect(strippedIdx).toBeGreaterThan(-1);
    expect(noneIdx).toBeGreaterThan(-1);
    expect(strippedIdx).not.toBe(noneIdx);
    // No em-dash in the new copy.
    expect(region).not.toContain("—");
  });

  it("the client-side query-privacy pill never maps a non-active status to green", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function queryPrivacyPill(status)");
    expect(start).toBeGreaterThan(-1);
    const fnSource = html.slice(start, start + 400);
    expect(fnSource).toContain('status === "active") return \'<span class="pill green">');
    expect(fnSource).not.toMatch(/unconfirmed[^\n]*pill green/);
    expect(fnSource).not.toMatch(/unknown[^\n]*pill green/);
    // The default (covers unconfirmed/unknown, including Tier B) is amber.
    expect(fnSource).toContain('<span class="pill amber">unconfirmed');
  });
});

/**
 * SEC-012 stream handshake (this PR). The posture board's live-refresh SSE
 * stream cannot authenticate in a REMOTE token-hash session (EventSource cannot
 * set an Authorization header, and checkAuth rejects the long-lived ?token= in
 * the URL). The fix reuses the dashboard's EXISTING short-lived session mint
 * (POST /auth/session) and ?session= acceptance: the client exchanges the bearer
 * (in the POST header, never a URL) for a short-lived session id, then connects
 * via ?session=<id>. These tests pin the invariants:
 *  - the mint is performed ONLY for a remote token-hash session (token in hash,
 *    no session cookie); the loopback / cookie path is unchanged (no mint);
 *  - any mint failure / 401 / expiry degrades to honest polling, never blocks;
 *  - the long-lived bearer NEVER appears in any URL (only the Authorization
 *    header of the POST);
 *  - the static page still renders.
 *
 * The client is a self-contained string, so (matching the convention in the
 * panels above) these assert on the embedded source rather than running a DOM.
 */
describe("posture home - SEC-012 SSE ?session= handshake", () => {
  it("the static page still renders (progressive enhancement, never blocked)", () => {
    const html = renderPostureHomeHTML();
    expect(html.length).toBeGreaterThan(0);
    // The boot path still renders once and only attaches the stream as an
    // enhancement (poll-only fallback survives if SSE is unavailable).
    expect(html).toContain("function connectStream()");
    expect(html).toContain("function pollOnce()");
  });

  it("reuses the EXISTING POST /auth/session mint with the bearer in the header, never a URL", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function mintStreamSession()");
    expect(start).toBeGreaterThan(-1);
    const end = html.indexOf("function esc(");
    expect(end).toBeGreaterThan(start);
    const fn = html.slice(start, end);
    // The existing mint endpoint and method.
    expect(fn).toContain('if (urlSession) return Promise.resolve("?session=" + encodeURIComponent(urlSession))');
    expect(fn).toContain('fetch("/auth/session", {');
    expect(fn).toContain('method: "POST"');
    // The long-lived bearer travels in the Authorization header of the POST,
    // NOT in any URL (SEC-012).
    expect(fn).toContain('"Authorization": "Bearer " + token');
    // It consumes the existing response shape and emits a ?session= query.
    expect(fn).toContain("body.session_id");
    expect(fn).toContain('"?session=" + encodeURIComponent(body.session_id)');
  });

  it("mints ONLY for a remote token-hash session - no token or a session cookie means no mint (loopback/cookie path unchanged)", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function mintStreamSession()");
    const end = html.indexOf("function esc(");
    const fn = html.slice(start, end);
    // The guard: no bearer token in the hash, OR a session cookie already
    // authorizes -> resolve "" and attempt NO mint. This is what keeps the
    // loopback / cookie path byte-for-byte unchanged.
    expect(fn).toContain("if (!token || hasSessionCookie()) return Promise.resolve");
    // The cookie probe looks for the EXISTING sanctuary_session cookie name.
    const cookieStart = html.indexOf("function hasSessionCookie()");
    expect(cookieStart).toBeGreaterThan(-1);
    const cookieFn = html.slice(cookieStart, cookieStart + 260);
    expect(cookieFn).toContain("sanctuary_session=");
    expect(cookieFn).toContain("document.cookie");
  });

  it("connects the stream via ?session=<id> when one was minted, and never appends the long-lived token to the stream URL", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function connectStream()");
    expect(start).toBeGreaterThan(-1);
    const end = html.indexOf("function wireStream()");
    expect(end).toBeGreaterThan(start);
    const fn = html.slice(start, end);
    // The handshake runs first; the minted ?session= query is appended to the
    // stream URL (empty string when no mint, so the bare URL is unchanged).
    expect(fn).toContain("mintStreamSession().then(function (sessionQuery)");
    expect(fn).toContain('"/api/posture/stream" + (sessionQuery || "")');
    expect(fn).toContain("new EventSource(url, { withCredentials: true })");
    // The long-lived token is NEVER placed on the stream URL anywhere on the page.
    expect(html).not.toMatch(/posture\/stream[^"]*token=/);
    // And no ?token= query is ever constructed for any stream URL.
    expect(html).not.toContain('"/api/posture/stream?token=');
  });

  it("threads the one-click ?session= credential into board reads and decision POSTs", () => {
    const html = renderPostureHomeHTML();
    expect(html).toContain("function readUrlSession()");
    expect(html).toContain('new URLSearchParams(location.search || "").get("session")');
    expect(html).toContain("function credentialedPath(path)");
    expect(html).toContain('u.searchParams.set("session", urlSession)');

    const apiStart = html.indexOf("function api(path)");
    const apiEnd = html.indexOf("function rememberToken");
    expect(apiStart).toBeGreaterThan(-1);
    expect(apiEnd).toBeGreaterThan(apiStart);
    const apiFn = html.slice(apiStart, apiEnd);
    expect(apiFn).toContain("var url = credentialedPath(path)");
    expect(apiFn).toContain("fetch(url, opts)");

    const decisionStart = html.indexOf("function postDecision(path, retried)");
    const decisionEnd = html.indexOf("// SEC-012 stream handshake");
    expect(decisionStart).toBeGreaterThan(-1);
    expect(decisionEnd).toBeGreaterThan(decisionStart);
    const decisionFn = html.slice(decisionStart, decisionEnd);
    expect(decisionFn).toContain("fetch(credentialedPath(path),");
    expect(decisionFn).toContain('method: "POST"');
    expect(decisionFn).not.toContain('"Authorization": "Bearer " + urlSession');
  });

  it("degrades to honest polling on mint failure / 401 / expiry - the mint never throws and reconnect re-mints", () => {
    const html = renderPostureHomeHTML();
    const mStart = html.indexOf("function mintStreamSession()");
    const mEnd = html.indexOf("function esc(");
    const mintFn = html.slice(mStart, mEnd);
    // A non-ok mint response (e.g. 401) resolves to "" rather than throwing, so
    // the caller falls through to opening the bare stream and the existing
    // onerror -> scheduleReconnect -> startPolling path keeps the board honest.
    expect(mintFn).toContain("if (!r.ok) return");
    // Both the network-reject and json-parse-reject branches resolve to "".
    expect(mintFn).toContain('function () { return ""; }');
    // The reconnect path keeps polling while disconnected (honest staleness) and
    // re-enters connectStream (which re-mints), handling session expiry.
    const sStart = html.indexOf("function scheduleReconnect()");
    expect(sStart).toBeGreaterThan(-1);
    const sEnd = html.indexOf("function connectStream()");
    expect(sEnd).toBeGreaterThan(sStart);
    const sFn = html.slice(sStart, sEnd);
    expect(sFn).toContain("startPolling()");
    expect(sFn).toContain("connectStream()");
  });

  it("uses no em-dashes in the handshake client source", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function hasSessionCookie()");
    const end = html.indexOf("function esc(");
    const region = html.slice(start, end);
    expect(region).not.toContain("—");
  });
});

describe("posture home - folded approval controls", () => {
  type ApprovalState = {
    rows: Array<{
      source: string;
      approve_path: string;
      deny_path: string;
      review_href: string;
    }>;
    can_decide: boolean;
    mode: string;
    unavailable?: boolean;
  };
  type ApprovalHelpers = {
    buildApprovalState: (
      legacyBody: unknown,
      inboxBody: unknown,
      status: unknown,
    ) => ApprovalState;
  };

  function approvalHelpers(): ApprovalHelpers {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function normalizeLegacyApproval");
    const end = html.indexOf("function renderApprovals");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const source =
      html.slice(start, end) +
      "\nreturn { buildApprovalState: buildApprovalState };";
    // eslint-disable-next-line @typescript-eslint/no-implied-eval, no-new-func
    return new Function(source)() as ApprovalHelpers;
  }

  it("refreshes both approval read models plus status before rendering", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function refreshAuxiliary(");
    expect(start).toBeGreaterThan(-1);
    const end = html.indexOf("// Apply a fresh home payload");
    expect(end).toBeGreaterThan(start);
    const region = html.slice(start, end);
    expect(region).toContain('api("/api/pending")');
    expect(region).toContain('api("/api/approval-inbox?status=pending")');
    expect(region).toContain('api("/api/status")');
    // The 4th argument is the denied-read flag; see the locked-approvals suite
    // below, which executes the behavior rather than asserting on this text.
    expect(region).toContain(
      "buildApprovalState(rest[0], rest[1], rest[2], approvalsDenied)",
    );
  });

  it("default co-located mode renders decision routes against the legacy pending inbox", () => {
    const helpers = approvalHelpers();
    const state = helpers.buildApprovalState(
      [{ id: "legacy-1", operation: "state_export", tier: 1 }],
      {
        data: {
          entries: [
            {
              aggregator_id: "agg-1",
              action_summary: "state export",
              source_harness: "claude-code",
            },
          ],
        },
      },
      {
        standalone_mode: false,
        decision_capable: true,
        policy: { approval_redirect: { enabled: false, mode: "replace" } },
      },
    );
    expect(state.can_decide).toBe(true);
    expect(state.mode).toBe("co-located");
    expect(state.rows).toHaveLength(1);
    expect(state.rows[0]!.source).toBe("legacy");
    expect(state.rows[0]!.approve_path).toBe("/api/approve/legacy-1");
    expect(state.rows[0]!.deny_path).toBe("/api/deny/legacy-1");
  });

  it("replace mode renders decision routes against the approval inbox", () => {
    const helpers = approvalHelpers();
    const state = helpers.buildApprovalState(
      [{ id: "legacy-should-not-win", operation: "state_export", tier: 1 }],
      {
        data: {
          entries: [
            {
              aggregator_id: "agg-1",
              action_summary: "state export",
              source_harness: "claude-code",
            },
          ],
        },
      },
      {
        standalone_mode: false,
        decision_capable: true,
        policy: { approval_redirect: { enabled: true, mode: "replace" } },
      },
    );
    expect(state.can_decide).toBe(true);
    expect(state.rows).toHaveLength(1);
    expect(state.rows[0]!.source).toBe("approval-inbox");
    expect(state.rows[0]!.approve_path).toBe("/api/approval-inbox/agg-1/approve");
    expect(state.rows[0]!.deny_path).toBe("/api/approval-inbox/agg-1/deny");
  });

  it("standalone mode keeps the approval section read-only", () => {
    const helpers = approvalHelpers();
    const state = helpers.buildApprovalState(
      [{ id: "legacy-1", operation: "state_export", tier: 1 }],
      { data: { entries: [] } },
      {
        standalone_mode: true,
        decision_capable: false,
        policy: { approval_redirect: { enabled: false, mode: "replace" } },
      },
    );
    expect(state.mode).toBe("standalone");
    expect(state.can_decide).toBe(false);

    const html = renderPostureHomeHTML();
    const start = html.indexOf("function renderApprovals(approvalState)");
    const end = html.indexOf("function wireApprovalButtons");
    const region = html.slice(start, end);
    expect(region).toContain("approvalState && approvalState.can_decide");
    expect(html).toContain("status.decision_capable === true");
    expect(region).toContain("review &rarr;");
  });

  it("a malformed /api/pending body marks approvals unavailable instead of throwing", () => {
    const helpers = approvalHelpers();
    const state = helpers.buildApprovalState(
      {},
      { data: { entries: [] } },
      {
        standalone_mode: false,
        decision_capable: false,
        policy: { approval_redirect: { enabled: false, mode: "replace" } },
      },
    );
    expect(state.rows).toEqual([]);
    expect(state.unavailable).toBe(true);
  });

  it("an inbox body whose data.entries is not an array marks approvals unavailable", () => {
    const helpers = approvalHelpers();
    const state = helpers.buildApprovalState(
      [],
      { data: { entries: {} } },
      {
        standalone_mode: false,
        decision_capable: false,
        policy: { approval_redirect: { enabled: false, mode: "replace" } },
      },
    );
    expect(state.rows).toEqual([]);
    expect(state.unavailable).toBe(true);
  });

  it("decision POSTs prefer the bearer header and retry once after a 401 prompt", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function decisionHeaders()");
    const end = html.indexOf("// SEC-012 stream handshake");
    const region = html.slice(start, end);
    expect(region).toContain('method: "POST"');
    expect(region).toContain('credentials: "same-origin"');
    expect(region).toContain('headers["Authorization"] = "Bearer " + token');
    expect(region).toContain("r.status === 401 && !retried");
    expect(region).toContain("promptForToken()");
    expect(region).toContain("return postDecision(path, true)");
  });
});

/**
 * Recognition + portability panel (P5) renderer honesty. The panel is the most
 * impartiality-loaded surface: these assert the rendered HTML/source honors the
 * contract — the panel is hidden until the composition gate is confirmed, it
 * never fetches a vendor score, and counterparty verification is labeled local
 * bridge crypto. The client is a self-contained string, so (per the convention
 * above) we assert on the embedded source rather than running a DOM.
 */
describe("posture home - Recognition panel (P5) impartiality", () => {
  it("renders the Recognition section hidden by default (absent until composition gate confirmed)", () => {
    const html = renderPostureHomeHTML();
    expect(html).toContain('id="recognition-section"');
    // The section markup carries display:none so the panel is absent (never a
    // greyed shell) until /api/posture/recognition returns 200.
    const idx = html.indexOf('id="recognition-section"');
    const sectionTag = html.slice(idx - 40, idx + 60);
    expect(sectionTag).toContain('style="display:none"');
  });

  it("reveals the section only on a 200 and hides it on any error (404 = composition off)", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function loadRecognition(attempt)");
    const end = html.indexOf("function loadRecognitionOnce()");
    const region = html.slice(start, end);
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    // On success the section is revealed; on catch it is hidden (absent).
    expect(region).toContain('section.style.display = ""');
    expect(region).toContain('section.style.display = "none"');
    expect(region).toContain("/api/posture/recognition");
  });

  it("retries on a locked (503) first response so the panel appears after unlock, but a 404 (composition off) is a permanent absence (#651)", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function loadRecognition(attempt)");
    const end = html.indexOf("function loadRecognitionOnce()");
    const region = html.slice(start, end);
    expect(start).toBeGreaterThan(-1);
    // A 404 stops retrying (composition off is a config fact, not a transient
    // lock): the catch returns early on a 404.
    expect(region).toMatch(/404\$/);
    expect(region).toContain("return;");
    // Any non-404 error schedules a retry via setTimeout + backoff so a locked /
    // booting fortress recovers the panel after unlock. The first one-shot fetch
    // alone would have left the panel hidden forever.
    expect(region).toContain("setTimeout(");
    expect(region).toContain("loadRecognition(");
    // The retry never renders a greyed shell while waiting: the section stays
    // display:none until a 200, so there is exactly one reveal path.
    expect(region).toContain('section.style.display = "none"');
  });

  it("keeps Recognition absent when a 200 response is not the served panel shape", async () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function isRecognitionPanel(panel)");
    const end = html.indexOf("function loadRecognitionOnce()");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const section = { style: { display: "" } };
    const rendered: unknown[] = [];
    const source =
      html.slice(start, end) +
      "\nreturn loadRecognition(0).then(function () { return { display: section.style.display, rendered: rendered.length }; });";
    // eslint-disable-next-line @typescript-eslint/no-implied-eval, no-new-func
    const result = await new Function("api", "document", "renderRecognition", "setTimeout", "section", "rendered", source)(
      () => Promise.resolve({}),
      { getElementById: (id: string) => id === "recognition-section" ? section : null },
      (panel: unknown) => { rendered.push(panel); },
      () => undefined,
      section,
      rendered,
    ) as { display: string; rendered: number };

    expect(result).toEqual({ display: "none", rendered: 0 });
  });

  it("never fetches a vendor reputation score: no score-fetch path in the page source", () => {
    const html = renderPostureHomeHTML();
    // There is no Verascore (or any vendor) score-fetch URL anywhere in the page.
    expect(html).not.toContain("verascore.ai/api");
    expect(html).not.toContain("api.verascore");
    expect(html).not.toMatch(/fetch\([^)]*score/i);
  });

  it("labels counterparty verification as LOCAL bridge crypto, never 'by Concordia/Verascore'", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function renderRecognition");
    const end = html.indexOf("function loadRecognitionOnce");
    const region = html.slice(start, end);
    expect(region).toContain("local_bridge_crypto");
    expect(region).toContain("verified locally");
    expect(region.toLowerCase()).not.toContain("verified by concordia");
    expect(region.toLowerCase()).not.toContain("verified by verascore");
  });

  it("never-fake-green: the reputation pill is amber unless evidence is present", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function recognitionRepPill");
    const end = html.indexOf("function renderRecognition");
    const region = html.slice(start, end);
    // Green is returned ONLY for "present"; everything else is amber.
    expect(region).toContain('"present"');
    expect(region).toContain('pill green');
    expect(region).toContain('pill amber');
    // The amber "no evidence yet" copy must be the default branch.
    expect(region).toContain("no evidence yet");
    // NEGATIVE GUARD (#651 LOW): green must bind STRICTLY to the "present" state.
    // Mirror featureHealthPill's guards: no branch keyed on a non-present state
    // (the "red" branch, or the default "no evidence yet" branch) may emit a
    // green pill. The `[^\n]*` keeps the match on a single source line so a green
    // branch elsewhere cannot satisfy it. This turns the weak presence check into
    // a real never-fake-green assertion: a future edit that returns green for
    // "red" or for the amber default would fail here.
    expect(region).not.toMatch(/"red"[^\n]*pill green/);
    expect(region).not.toMatch(/no evidence yet[^\n]*pill green/);
    // The green pill line is the "present" line: assert green is co-located with
    // the present state, never with another state token on its line.
    expect(region).toMatch(/"present"[^\n]*pill green/);
  });
});

describe("posture home - Fleet panel (Slice 1) honesty", () => {
  it("renders the banner as federated when the home payload reports a live fleet", () => {
    const { renderBanner, originEl } = bannerHarness();
    renderBanner(
      {
        origin_machine: "home-mac",
        federation: {
          available: true,
          enabled: true,
          fleet_node_count: 3,
        },
        protection_requested_count: 0,
        enforcement_confirmed_count: 0,
        castle_wall: { arm_state: "armed" },
        digest: { chain_verified: true },
      },
      { rows: [] },
      [],
    );

    expect(originEl.textContent).toBe("Machine: home-mac · federation: 3 machines");
    expect(originEl.textContent).not.toContain("federation off");
    expect(originEl.textContent).not.toContain("single-machine view");
  });

  it("keeps the single-machine banner only when no federation fleet is available", () => {
    const { renderBanner, originEl } = bannerHarness();
    renderBanner(
      {
        origin_machine: "solo-mac",
        federation: {
          available: false,
          enabled: false,
          fleet_node_count: 0,
        },
        protection_requested_count: 0,
        enforcement_confirmed_count: 0,
        castle_wall: { arm_state: "unknown" },
        digest: { chain_verified: true },
      },
      { rows: [] },
      [],
    );

    expect(originEl.textContent).toBe(
      "Machine: solo-mac · single-machine view (federation off)",
    );
  });

  it("ships the fleet section hidden by default (absent until federation says otherwise)", () => {
    const html = renderPostureHomeHTML();
    // The section exists in the shell but is display:none until the gated fetch
    // confirms a provisioned fleet (available:true). So a non-federated fortress
    // never shows a fabricated roster.
    expect(html).toContain('id="fleet-section"');
    expect(html).toMatch(/id="fleet-section"[^>]*style="display:none"/);
    expect(html).toContain('id="fleet"');
    // Boot wires the gated loader.
    expect(html).toContain("loadFleetOnce()");
  });

  it("never fakes green: admitted is the ONLY green trust pill; untrusted/revoked are red", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function fleetTrustPill(state)");
    const end = html.indexOf("function fleetReachLabel(");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const region = html.slice(start, end);
    // admitted -> green; revoked -> red; the default (untrusted / unevaluable)
    // -> red. There must be NO amber and NO green outside the admitted branch.
    expect(region).toMatch(/"admitted"[^\n]*pill green/);
    expect(region).toMatch(/"revoked"[^\n]*pill red/);
    // The fail-closed default branch is red, NEVER amber and NEVER green.
    expect(region).toContain('"pill red">UNTRUSTED');
    expect(region).not.toMatch(/UNTRUSTED[^\n]*pill amber/);
    // Green appears ONLY on the admitted line.
    expect(region).not.toMatch(/"revoked"[^\n]*pill green/);
    expect(region).not.toContain('pill green">UNTRUSTED');
  });

  it("keeps reach (liveness) separate from trust: reach never uses a green trust pill", () => {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function fleetReachLabel(reach)");
    const end = html.indexOf("function fleetTrustWhy(");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const region = html.slice(start, end);
    // Reach is informational. A "recent"/reachable node must NOT borrow the green
    // trust pill (that would launder liveness into trust). It uses a muted chip.
    expect(region).not.toContain("pill green");
    expect(region).toContain("reachable");
  });

  it("renders the live operator policy version and fleet drift rollup", () => {
    const { renderFleet, fleetEl, section, summaryEl } = fleetHarness();
    renderFleet(fleetRosterFixture());
    expect(section.style.display).toBe("");
    expect(summaryEl.textContent).toContain("operator policy v7");
    expect(summaryEl.textContent).toContain(
      "1 of 3 nodes in sync / 1 drifted / 1 unknown",
    );
    expect(fleetEl.innerHTML).toContain("operator policy v7");
    expect(fleetEl.innerHTML).toContain(
      "1 of 3 nodes in sync / 1 drifted / 1 unknown",
    );
    expect(fleetEl.innerHTML).not.toContain("not yet available");
    expect(fleetEl.innerHTML).not.toContain("Signed policy state is unavailable");
  });

  it("renders each node's applied policy version beside its drift pill", () => {
    const { renderFleet, fleetEl } = fleetHarness();
    renderFleet(fleetRosterFixture());
    expect(fleetEl.innerHTML).toContain('<span class="pill green">policy in sync</span>');
    expect(fleetEl.innerHTML).toContain('<span class="pill red">policy drifted</span>');
    expect(fleetEl.innerHTML).toContain('<span class="pill amber">policy unknown</span>');
    expect(fleetEl.innerHTML).toContain("applied policy v7");
    expect(fleetEl.innerHTML).toContain("applied policy v6");
    expect(fleetEl.innerHTML).toContain("applied policy unknown");
  });

  it("keeps unknown policy drift amber and never green", () => {
    const { renderFleet, fleetEl, summaryEl } = fleetHarness();
    renderFleet(
      fleetRosterFixture({
        nodes: [fleetNode("partial", { ...policyFixture(7, "unknown"), hash: null })],
        summary: { total: 1, admitted: 1, revoked: 0, untrusted: 0 },
        policy_distribution: {
          available: true,
          operator_policy: {
            version: 7,
            hash: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            hash_algorithm: "sha256-base64url",
            applied_at: "2026-06-24T11:58:00.000Z",
            source_event_id: "operator:fortress:test:7",
          },
          summary: { in_sync: 0, drifted: 0, unknown: 1 },
        },
      }),
    );
    expect(summaryEl.textContent).toContain(
      "0 of 1 nodes in sync / 0 drifted / 1 unknown",
    );
    expect(fleetEl.innerHTML).toContain('<span class="pill amber">policy unknown</span>');
    expect(fleetEl.innerHTML).not.toContain('pill green">policy unknown');
    expect(fleetEl.innerHTML).not.toContain("policy in sync");
  });

  it("renders an honest absent state when no operator policy is known", () => {
    const { renderFleet, fleetEl, summaryEl } = fleetHarness();
    renderFleet(
      fleetRosterFixture({
        nodes: [fleetNode("node-1", policyFixture(7, "unknown"))],
        summary: { total: 1, admitted: 1, revoked: 0, untrusted: 0 },
        policy_distribution: {
          available: true,
          operator_policy: null,
          summary: { in_sync: 0, drifted: 0, unknown: 1 },
        },
      }),
    );
    expect(summaryEl.textContent).toContain("no operator policy");
    expect(fleetEl.innerHTML).toContain("No signed operator policy bundle is known yet.");
    expect(fleetEl.innerHTML).toContain("applied policy v7");
    expect(fleetEl.innerHTML).toContain('<span class="pill amber">policy unknown</span>');
    expect(fleetEl.innerHTML).not.toContain("policy in sync");
  });
});

describe("posture home — Fleet Switcher nav affordance (C1 Finding 4)", () => {
  it("renders a clickable link to /fleet in the page header", () => {
    const html = renderPostureHomeHTML();
    // A real anchor whose href is /fleet (discoverable without typing the URL).
    expect(html).toMatch(/<a[^>]+href="\/fleet"[^>]*>/);
    // The affordance is labelled so an operator recognises it.
    expect(html).toContain("Fleet Switcher");
    // It lives in the header, not buried below the fold.
    const headerStart = html.indexOf("<header>");
    const headerEnd = html.indexOf("</header>");
    expect(headerStart).toBeGreaterThan(-1);
    expect(headerEnd).toBeGreaterThan(headerStart);
    expect(html.slice(headerStart, headerEnd)).toContain('href="/fleet"');
  });
});

/**
 * A DENIED approval-queue read is HIDDEN, never EMPTY (2026-08-02).
 *
 * `GET /api/pending` now requires an operator-derived credential (loopback
 * position is not one, because a co-resident agent uid holds it too). The page
 * used to swallow every failure on that read into `[]`, which would have turned
 * the gate into a silent regression: the operator would see a calm "Nothing
 * needs you" over a queue they were simply not allowed to read, with no error
 * and no prompt until an operation they could not see timed out. That is a
 * worse product outcome than the exposure the gate closes, which is why the
 * route could not be gated without this change.
 *
 * These tests EXECUTE the page's own client source (sliced out of the rendered
 * HTML and evaluated with stubbed globals) rather than asserting on its text,
 * so they fail if the behavior regresses, not merely if the wording changes.
 */
describe("posture home - a denied approval-queue read renders locked, never empty", () => {
  interface StubElement {
    innerHTML: string;
    querySelector: (selector: string) => { addEventListener: (type: string, fn: () => void) => void } | null;
    querySelectorAll: () => never[];
    clickUnlock: () => void;
  }

  function makeApprovalsElement(): StubElement {
    const clickHandlers: Array<() => void> = [];
    const el: StubElement = {
      innerHTML: "",
      querySelector: (selector: string) => {
        if (
          selector.indexOf("data-approvals-unlock") === -1 ||
          el.innerHTML.indexOf("data-approvals-unlock") === -1
        ) {
          return null;
        }
        return {
          addEventListener: (_type: string, fn: () => void) => {
            clickHandlers.push(fn);
          },
        };
      },
      querySelectorAll: () => [],
      clickUnlock: () => {
        for (const fn of clickHandlers) fn();
      },
    };
    return el;
  }

  interface RenderHarness {
    el: StubElement;
    buildApprovalState: (
      legacyBody: unknown,
      inboxBody: unknown,
      status: unknown,
      queueDenied?: boolean,
    ) => { rows: unknown[]; locked: boolean; unavailable?: boolean; can_decide: boolean };
    renderApprovals: (state: unknown) => void;
    approvalsWaitingValue: (state: unknown) => string | number;
    prompts: number;
    polls: number;
    credentialed: string[];
  }

  /**
   * Evaluate the page's approvals region with a stubbed DOM. The slice ends at
   * `wireApprovalButtons`, which the locked paths never reach (`can_decide` is
   * false in every case here).
   *
   * `credentialedPath` is injected (2026-08-02): the "review" anchor now routes
   * its href through it, because both approval reads it can target are
   * operator-only and a bare anchor carries no Authorization header. The stub
   * records its arguments so a test can prove the anchor is really wired
   * through it rather than asserting on the page's source text.
   */
  function renderHarness(opts?: { promptSucceeds?: boolean }): RenderHarness {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("function normalizeLegacyApproval");
    const end = html.indexOf("function wireApprovalButtons");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const el = makeApprovalsElement();
    const counters = { prompts: 0, polls: 0 };
    const credentialed: string[] = [];
    const source =
      html.slice(start, end) +
      "\nreturn { buildApprovalState: buildApprovalState," +
      " renderApprovals: renderApprovals," +
      " approvalsWaitingValue: approvalsWaitingValue };";
    // eslint-disable-next-line @typescript-eslint/no-implied-eval, no-new-func
    const factory = new Function(
      "document",
      "esc",
      "promptForToken",
      "pollOnce",
      "credentialedPath",
      source,
    );
    const api = factory(
      { getElementById: () => el },
      (v: unknown) => String(v),
      () => {
        counters.prompts += 1;
        return opts?.promptSucceeds === false ? null : "pasted-operator-token";
      },
      () => {
        counters.polls += 1;
      },
      (path: string) => {
        credentialed.push(path);
        return path + "?session=harness-session";
      },
    ) as Omit<
      RenderHarness,
      "el" | "prompts" | "polls" | "credentialed"
    >;
    return {
      el,
      ...api,
      credentialed,
      get prompts() {
        return counters.prompts;
      },
      get polls() {
        return counters.polls;
      },
    } as RenderHarness;
  }

  const NO_STATUS = {
    standalone_mode: false,
    decision_capable: false,
    policy: { approval_redirect: { enabled: false, mode: "replace" } },
  };

  it("renders the locked notice, and NOT the calm empty state, when the queue read was denied", () => {
    const h = renderHarness();
    const state = h.buildApprovalState([], { data: { entries: [] } }, NO_STATUS, true);
    expect(state.locked).toBe(true);
    h.renderApprovals(state);
    expect(h.el.innerHTML).toContain("Approvals are hidden, not empty");
    expect(h.el.innerHTML).toContain("data-approvals-locked");
    // The lie this whole change exists to prevent.
    expect(h.el.innerHTML).not.toContain("Nothing needs you");
  });

  it("CONTROL: a genuinely empty queue still renders the calm empty state (so the test above discriminates)", () => {
    const h = renderHarness();
    const state = h.buildApprovalState([], { data: { entries: [] } }, NO_STATUS, false);
    expect(state.locked).toBe(false);
    h.renderApprovals(state);
    expect(h.el.innerHTML).toContain("Nothing needs you");
    expect(h.el.innerHTML).not.toContain("data-approvals-locked");
  });

  it("the locked notice offers the operator-token prompt and re-polls once a token is entered", () => {
    const h = renderHarness();
    h.renderApprovals(h.buildApprovalState([], { data: { entries: [] } }, NO_STATUS, true));
    h.el.clickUnlock();
    expect([h.prompts, h.polls]).toEqual([1, 1]);
  });

  it("does NOT re-poll when the operator dismisses the token prompt", () => {
    const h = renderHarness({ promptSucceeds: false });
    h.renderApprovals(h.buildApprovalState([], { data: { entries: [] } }, NO_STATUS, true));
    h.el.clickUnlock();
    expect([h.prompts, h.polls]).toEqual([1, 0]);
  });

  it("keeps the locked notice ABOVE rows another source did answer, so a partial view is never read as the whole", () => {
    const h = renderHarness();
    const state = h.buildApprovalState(
      [],
      {
        data: {
          entries: [
            {
              aggregator_id: "agg-1",
              action_summary: "state export",
              source_harness: "claude-code",
            },
          ],
        },
      },
      NO_STATUS,
      true,
    );
    expect(state.rows).toHaveLength(1);
    h.renderApprovals(state);
    expect(h.el.innerHTML).toContain("data-approvals-locked");
    expect(h.el.innerHTML).toContain("state export");
    expect(h.el.innerHTML.indexOf("data-approvals-locked")).toBeLessThan(
      h.el.innerHTML.indexOf("state export"),
    );
  });

  it("renders the unavailable notice, and NOT the calm empty state, when the queue read failed", () => {
    const h = renderHarness();
    const state = h.buildApprovalState(null, { data: { entries: [] } }, NO_STATUS, false);
    expect(state.unavailable).toBe(true);
    h.renderApprovals(state);
    expect(h.el.innerHTML).toContain("Approval queue unavailable");
    expect(h.el.innerHTML).toContain("data-approvals-unavailable");
    expect(h.el.innerHTML).not.toContain("Nothing needs you");
  });

  it("keeps the unavailable notice ABOVE rows another source did answer, so a partial view is never read as the whole", () => {
    const h = renderHarness();
    const state = h.buildApprovalState(
      null,
      {
        data: {
          entries: [
            {
              aggregator_id: "agg-1",
              action_summary: "state export",
              source_harness: "claude-code",
            },
          ],
        },
      },
      {
        standalone_mode: true,
        decision_capable: false,
        policy: { approval_redirect: { enabled: true, mode: "replace" } },
      },
      false,
    );
    expect(state.rows).toHaveLength(1);
    h.renderApprovals(state);
    expect(h.el.innerHTML).toContain("data-approvals-unavailable");
    expect(h.el.innerHTML).toContain("state export");
    expect(h.el.innerHTML.indexOf("data-approvals-unavailable")).toBeLessThan(
      h.el.innerHTML.indexOf("state export"),
    );
  });

  it('the "Approvals waiting" tile reports LOCKED, never a confident 0, when the read was denied', () => {
    const h = renderHarness();
    expect(String(h.approvalsWaitingValue({ locked: true, rows: [] }))).toContain(
      "LOCKED",
    );
    // CONTROL: an unlocked state still reports the real count.
    expect(h.approvalsWaitingValue({ locked: false, rows: [1, 2] })).toBe(2);
    expect(h.approvalsWaitingValue({ locked: false, rows: [] })).toBe(0);
  });

  it('the "Approvals waiting" tile reports UNAVAILABLE, never a confident 0, when the read failed', () => {
    const h = renderHarness();
    expect(String(h.approvalsWaitingValue({ unavailable: true, rows: [] }))).toContain(
      "UNAVAILABLE",
    );
    expect(h.approvalsWaitingValue({ unavailable: false, rows: [1, 2] })).toBe(2);
    expect(h.approvalsWaitingValue({ unavailable: false, rows: [] })).toBe(0);
  });

  it("the rendered banner really prints LOCKED for a denied queue (the helper is wired, not dead code)", () => {
    const { renderBanner, bannerEl } = bannerHarness();
    const home = {
      origin_machine: "home-mac",
      federation: { available: false, enabled: false, fleet_node_count: 0 },
      protection_requested_count: 0,
      enforcement_confirmed_count: 0,
      castle_wall: { arm_state: "armed" },
      digest: { chain_verified: true },
    };
    renderBanner(home, { rows: [], locked: true }, []);
    expect(bannerEl.innerHTML).toContain("Approvals waiting");
    expect(bannerEl.innerHTML).toContain("LOCKED");

    // CONTROL: an unlocked banner prints the real count and no LOCKED pill.
    const second = bannerHarness();
    second.renderBanner(home, { rows: [{}, {}], locked: false }, []);
    expect(second.bannerEl.innerHTML).not.toContain("LOCKED");
    expect(second.bannerEl.innerHTML).toContain("Approvals waiting");
  });

  it("the rendered banner really prints UNAVAILABLE for a failed queue read (the helper is wired, not dead code)", () => {
    const { renderBanner, bannerEl } = bannerHarness();
    const home = {
      origin_machine: "home-mac",
      federation: { available: false, enabled: false, fleet_node_count: 0 },
      protection_requested_count: 0,
      enforcement_confirmed_count: 0,
      castle_wall: { arm_state: "armed" },
      digest: { chain_verified: true },
    };
    renderBanner(home, { rows: [], unavailable: true }, []);
    expect(bannerEl.innerHTML).toContain("Approvals waiting");
    expect(bannerEl.innerHTML).toContain("UNAVAILABLE");

    const second = bannerHarness();
    second.renderBanner(home, { rows: [{}, {}], unavailable: false }, []);
    expect(second.bannerEl.innerHTML).toContain(
      '<span class="v">2</span><span class="l">Approvals waiting',
    );
  });
});

/**
 * The 401 must reach the approval state. The renderer above is only honest if
 * something actually sets `locked`, so this executes `refreshAuxiliary` itself
 * with a stubbed `api` and checks the flag it produces.
 */
describe("posture home - refreshAuxiliary distinguishes a denied queue read from an empty one", () => {
  interface AuxHarness {
    refreshAuxiliary: () => Promise<void>;
    state: () => { locked: boolean; unavailable?: boolean; rows: unknown[] };
  }

  /**
   * `inboxFailure` (2026-08-02) covers the OTHER approval source. Both
   * `/api/pending` and `/api/approval-inbox` are operator-only reads now, so
   * either can be refused on its own and either refusal must reach the locked
   * state. In standalone/redirect mode the inbox is the source that answers,
   * which makes it the likelier half to be wrong.
   */
  function auxHarness(
    pendingFailure: { status?: number } | null,
    inboxFailure?: { status?: number } | null,
    pendingRows: unknown[] = [],
  ): AuxHarness {
    const html = renderPostureHomeHTML();
    const start = html.indexOf("var lastApprovals = ");
    const end = html.indexOf("// Apply a fresh home payload");
    const helpersStart = html.indexOf("function normalizeLegacyApproval");
    const helpersEnd = html.indexOf("function lockedApprovalsHTML", helpersStart);
    if (start < 0 || end <= start || helpersStart < 0 || helpersEnd <= helpersStart) {
      throw new Error("Missing approval helper or refreshAuxiliary slice anchor");
    }
    const source =
      // Use the shipped normalization and availability rules so the harness cannot invent inbox semantics.
      html.slice(helpersStart, helpersEnd) +
      html.slice(start, end) +
      "\nreturn { refreshAuxiliary: function () { return refreshAuxiliary().then(function (data) { lastApprovals = data.approvals; lastFindings = data.findings; }); }," +
      " state: function () { return lastApprovals; } };";
    const rejection = (failure: { status?: number }): Promise<never> => {
      const e = new Error("denied") as Error & { status?: number };
      if (failure.status !== undefined) e.status = failure.status;
      return Promise.reject(e);
    };
    const api = (path: string): Promise<unknown> => {
      if (path === "/api/pending") {
        if (pendingFailure) return rejection(pendingFailure);
        return Promise.resolve(pendingRows);
      }
      if (path === "/api/approval-inbox?status=pending") {
        if (inboxFailure) return rejection(inboxFailure);
        return Promise.resolve({ data: { entries: [] } });
      }
      if (path === "/api/status") {
        return Promise.resolve({
          standalone_mode: false,
          decision_capable: false,
          policy: { approval_redirect: { enabled: false, mode: "replace" } },
        });
      }
      return Promise.resolve({ findings: [] });
    };
    // eslint-disable-next-line @typescript-eslint/no-implied-eval, no-new-func
    return new Function("api", source)(api) as AuxHarness;
  }

  it("marks the approval state LOCKED when /api/pending answers 401", async () => {
    const h = auxHarness({ status: 401 });
    await h.refreshAuxiliary();
    expect(h.state().locked).toBe(true);
  });

  it("CONTROL: a successful /api/pending read is NOT locked", async () => {
    const h = auxHarness(null);
    await h.refreshAuxiliary();
    expect(h.state().locked).toBe(false);
  });

  // fail-before-exempt: plant PENDING_FAILURE_AS_EMPTY changes the pending catch's null to [].
  it("a non-401 /api/pending failure is unavailable, not locked or empty", async () => {
    const h = auxHarness({ status: 503 });
    await h.refreshAuxiliary();
    expect(h.state().locked).toBe(false);
    expect(h.state().unavailable).toBe(true);
  });

  it("a network /api/pending failure is unavailable, not locked or empty", async () => {
    const h = auxHarness({});
    await h.refreshAuxiliary();
    expect(h.state().locked).toBe(false);
    expect(h.state().unavailable).toBe(true);
  });

  // fail-before-exempt: plant INBOX_DENIAL_IGNORED removes noteDenied(e) from the inbox catch.
  it("a 401 inbox failure stays on the locked path, not unavailable", async () => {
    const h = auxHarness(null, { status: 401 });
    await h.refreshAuxiliary();
    expect(h.state().locked).toBe(true);
    expect(h.state().unavailable).toBe(false);
  });

  it("never blocks the rest of the page: the other auxiliary reads still resolve through a denied queue", async () => {
    const h = auxHarness({ status: 401 });
    await expect(h.refreshAuxiliary()).resolves.toBeUndefined();
  });

  /**
   * The OTHER approval source (2026-08-02). `GET /api/approval-inbox` is now an
   * operator-only read too, and this page swallowed its failure into an empty
   * entries list with no denial signal at all. Gating the route without these
   * would have re-created, on the cross-harness inbox, exactly the silent
   * empty-inbox regression #1077 closed on the legacy queue -- and in
   * standalone/redirect mode the inbox is the source that answers, so it is the
   * half an operator is MORE likely to be reading.
   */
  it("marks the approval state LOCKED when /api/approval-inbox answers 401, even though the legacy queue succeeded", async () => {
    const h = auxHarness(null, { status: 401 });
    await h.refreshAuxiliary();
    expect(h.state().locked).toBe(true);
  });

  it("marks the approval state LOCKED when BOTH approval reads answer 401", async () => {
    const h = auxHarness({ status: 401 }, { status: 401 });
    await h.refreshAuxiliary();
    expect(h.state().locked).toBe(true);
  });

  it("CONTROL: a non-401 failure on the inbox read is NOT a lock (a broken request is a retry, not a credential problem)", async () => {
    const h = auxHarness(null, { status: 503 });
    await h.refreshAuxiliary();
    expect(h.state().locked).toBe(false);
  });

  it("CONTROL: both approval reads succeeding is NOT locked (the denial flag discriminates)", async () => {
    const h = auxHarness(null, null);
    await h.refreshAuxiliary();
    expect(h.state().locked).toBe(false);
  });

  it("never blocks the rest of the page when the INBOX read is the denied one", async () => {
    const h = auxHarness(null, { status: 401 });
    await expect(h.refreshAuxiliary()).resolves.toBeUndefined();
  });

  // fail-before-exempt: plant INBOX_404_UNAVAILABLE returns malformed entries from the inbox catch.
  // The page does not tell a 404 from other non-denial failures; a missing route is the case this pins.
  it("an inbox read that fails without a denial, such as a 404 from a server with no inbox route, leaves the legacy queue available and unlocked", async () => {
    const pending = { id: "legacy-pending", operation: "state_export" };
    const h = auxHarness(null, { status: 404 /* HTTP Not Found: wrap has no inbox route. */ }, [pending]);
    await h.refreshAuxiliary();
    expect(h.state().locked).toBe(false);
    expect(h.state().unavailable).toBe(false);
    expect(h.state().rows).toEqual([
      expect.objectContaining({ id: pending.id, source: "legacy", title: pending.operation }),
    ]);
  });
});

/**
 * The "review" link points AT a gated route (2026-08-02).
 *
 * Each approval row renders `<a href="{review_href}">review</a>`, targeting
 * `/api/pending` (legacy source) or `/api/approval-inbox/:id` (cross-harness
 * source). Both are operator-only reads now. A browser following a plain
 * anchor sends no Authorization header, so unless the href carries the page's
 * session the operator clicks "review" and lands on a bare 401 JSON body.
 *
 * `credentialedPath` is the page's existing helper for exactly this (it
 * appends the `?session=` the `sanctuary protect` link opened with, and is a
 * no-op when there is no session). These tests execute the renderer rather
 * than asserting on source text.
 */
describe("posture home - the approval review link carries the page credential", () => {
  interface Row {
    aggregator_id?: string;
    action_summary?: string;
    source_harness?: string;
  }

  function renderRows(rows: Row[]): { html: string; credentialed: string[] } {
    const page = renderPostureHomeHTML();
    const start = page.indexOf("function normalizeLegacyApproval");
    const end = page.indexOf("function wireApprovalButtons");
    expect(start).toBeGreaterThan(-1);
    expect(end).toBeGreaterThan(start);
    const el = { innerHTML: "", querySelector: () => null };
    const credentialed: string[] = [];
    const source =
      page.slice(start, end) +
      "\nreturn { buildApprovalState: buildApprovalState," +
      " renderApprovals: renderApprovals };";
    // eslint-disable-next-line @typescript-eslint/no-implied-eval, no-new-func
    const api = new Function(
      "document",
      "esc",
      "promptForToken",
      "pollOnce",
      "credentialedPath",
      source,
    )(
      { getElementById: () => el },
      (v: unknown) => String(v),
      () => null,
      () => {},
      (path: string) => {
        credentialed.push(path);
        return path + "?session=harness-session";
      },
    ) as {
      buildApprovalState: (
        a: unknown,
        b: unknown,
        c: unknown,
        d?: boolean,
      ) => unknown;
      renderApprovals: (state: unknown) => void;
    };
    const state = api.buildApprovalState(
      [],
      { data: { entries: rows } },
      {
        standalone_mode: true,
        decision_capable: false,
        policy: { approval_redirect: { enabled: true, mode: "replace" } },
      },
      false,
    );
    api.renderApprovals(state);
    return { html: el.innerHTML, credentialed };
  }

  it("routes the cross-harness review href through credentialedPath, so the link is not a naked 401", () => {
    const { html, credentialed } = renderRows([
      {
        aggregator_id: "agg-77",
        action_summary: "state export",
        source_harness: "claude-code",
      },
    ]);
    // The renderer really called the helper, with the inbox detail route.
    expect(credentialed).toContain("/api/approval-inbox/agg-77");
    // And the credential the helper returned really reached the anchor.
    expect(html).toContain(
      'href="/api/approval-inbox/agg-77?session=harness-session"',
    );
    // MUTATION GUARD: the bare, uncredentialed href must NOT survive.
    expect(html).not.toContain('href="/api/approval-inbox/agg-77"');
  });

  it("CONTROL: a row still renders its review link at all (the assertion above is not passing on an empty panel)", () => {
    const { html } = renderRows([
      {
        aggregator_id: "agg-77",
        action_summary: "state export",
        source_harness: "claude-code",
      },
    ]);
    expect(html).toContain("review");
    expect(html).toContain("state export");
  });
});


it("story never verifies an authoritative flag without its matching observed verdict", () => {
  const h = storyHarness();
  h.renderStory({ total_operations: 0, kernel_blocks: 0, kernel_allows: 0, approvals_denied: 0, approvals_granted: 0,
    chain_verified: true, chain_verdict: "findings", integrity_finding_count: 1 });
  expect(h.storyEl.innerHTML).toContain("FAILED");
  expect(h.storyEl.innerHTML).not.toContain('pill green');
});
