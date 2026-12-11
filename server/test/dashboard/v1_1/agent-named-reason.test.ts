/**
 * The v1.1 page names why each agent is or is not protected.
 *
 * Every test runs the served page script. Green is earned in one place, from the server's clock, and it ends by itself;
 * every other answer is a named sentence. The wired case over the real standalone dashboard is in
 * test/dashboard/agent-protected-verdict-wired.test.ts.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { getClientScript } from "../../../src/dashboard/v1_1/client.js";
import { AGENT_ENFORCEMENT_REASONS, DEFAULT_ENFORCEMENT_FRESHNESS_MS, type AgentEnforcementReason } from "../../../src/principal-policy/posture.js";
import { AGENT_CLOCK_FN_SOURCE, AGENT_PILL_FN_SOURCE } from "../../../src/principal-policy/posture-html-shared.js";
import { renderPostureHomeHTML } from "../../../src/principal-policy/posture-home-html.js";
import { agentTableRow, bootAgentPage, jsonReply, replies, visibleText } from "./fixtures/agent-page-rig.js";
import { confirmedProof } from "./fixtures/agent-proof.js";

const SECOND = 1000, MINUTE = 60 * SECOND, HOUR = 60 * MINUTE;
const NOW = Date.parse("2026-12-11T05:42:00.000Z"); // 9:42 PM the evening before in Los Angeles.
const LASTS = 20 * SECOND; // Inside the thirty-second signed live window.
const iso = (ms: number) => new Date(ms).toISOString();

// The operator's table from the brief, typed out here so a changed sentence in the page fails a test.
const SENTENCES: Record<Exclude<AgentEnforcementReason, "confirmed">, string> = {
  wall_not_enforcing: "The Castle Wall reports that it is not enforcing.",
  not_supported_on_platform: "Per-agent proof is only available on a Mac.",
  agent_not_bound: "This agent is not linked to the account the wall protects.",
  other_account: "This agent runs under a different account from the one the wall protects.",
  shared_account: "More than one agent shares this account, so the proof cannot be tied to this one.",
  owner_mismatch: "This agent is enrolled under a different owner.",
  agent_state: "This agent is paused, locked down, being removed or in an error state.",
  egress_not_confirmed: "The agent's own network rules could not be confirmed.",
  observation_not_current: "The last check is out of date.",
  live_report_future: "The wall's report has a time in the future. Check this Mac's clock.",
  live_report_stale: "The wall's last report is too old.",
  live_report_missing: "The wall has not sent a signed report.",
  audit_not_verified: "The record of what happened could not be verified.",
  evidence_not_signed: "This agent's proof has no signature that could be checked.",
  no_recent_evidence: "No signed proof for this agent in the last 10 minutes.",
  vault_not_confirmed: "This vault is not confirmed on the Castle Wall.",
};
const EXPIRED = "The last proof has expired. Waiting for a new one.";
const NO_KNOWN_REASON = "The server gave no reason this page knows.";
const NOT_LOADED = "Protection status has not loaded.";
const GREEN = /state-chip good|state-dot live|att-agent verified|tone-verified|glyph online|>PROTECTED<|Protected by the Castle Wall/;

type Row = Record<string, unknown> & { agent_id: string };
const rosterAgent = (agent_id: string, overrides: Record<string, unknown> = {}) => ({ version: "1.1", agent_id, identity_id: "operator-1", harness: "hermes", policy_id: "unbound",
  // The roster read serves a quiet enrolled agent as "unknown" two minutes after its last activity.
  status: "unknown", last_activity_at: iso(NOW - HOUR), wrapped_at: iso(NOW - HOUR), budget_summary: { last_refreshed_at: iso(NOW) }, capabilities: {}, ...overrides });
const refusedRow = (agent_id: string, enforcement_reason: unknown): Row => ({ agent_id, harness: "hermes", status: "active", policy_protected: true,
  enforcement_active: enforcement_reason === "wall_not_enforcing" ? "inactive" : "unknown", ...(enforcement_reason === undefined ? {} : { enforcement_reason }) });
const provenRow = (agent_id: string, at = NOW, lasts = LASTS): Row => ({ agent_id, harness: "hermes", policy_protected: true, ...confirmedProof(at, lasts) });
const homeBody = (agents: Row[], overrides: Record<string, unknown> = {}) => ({ origin_machine: "fixture-mac", server_now: iso(NOW), agents, digest: {},
  castle_wall: { arm_state: "unknown" }, unwrapped: { unwrapped: [] }, panels: { agents_roster: { state: "fresh", reason: null } },
  protection_requested_count: agents.length, protection_detected_count: agents.length, enforcement_confirmed_count: 0, ...overrides });

async function open(agents: Row[], options: { roster?: ReturnType<typeof rosterAgent>[]; home?: Record<string, unknown>; wall?: number; monotonic?: boolean; homeReply?: () => unknown } = {}) {
  const page = bootAgentPage({ script: getClientScript("darwin"), wall: options.wall ?? NOW, monotonic: options.monotonic, fetch: replies({
    "/api/posture/home": options.homeReply ?? (() => jsonReply(homeBody(agents, options.home))),
    "/api/hub/agents": () => jsonReply({ data: { agents: options.roster ?? agents.map(row => rosterAgent(row.agent_id)) } }),
  }) });
  await page.settle();
  return page;
}
type Page = Awaited<ReturnType<typeof open>>;
const countTile = (page: Page) => visibleText(page.show("agents").match(/Protected of detected<\/a><span class="ot-value">([\s\S]*?)<\/span>/)![1]!);
/** Every place on the page that speaks about one agent's protection, drawn at one instant. */
function everySurface(page: Page, agentId: string) {
  const given = { agentId };
  page.run(`state.selectedAgentId = given.agentId; state.agentScope.switcherOpen = true; state.chat.inspect.panelByAgentId[given.agentId] = { recent_activity: [], pending_approvals: [], policy_summary: null, opened_at: "2026-12-11T05:00:00.000Z" };
    state.agentReach = { state: "state_LOADED", agentId: given.agentId, readAt: Date.now(), data: { enforcement_confirmed: true, has_wall_policy: true, destinations: [] } };`, given);
  const find = "state.agents.find(function (a) { return a.agent_id === given.agentId; })";
  const detail = page.show("agent-detail");
  return {
    list: agentTableRow(page.show("agents"), agentId),
    overview: agentTableRow(page.show("posture"), agentId),
    header: detail.match(/<header class="agent-entity-header">([\s\S]*?)<\/header>/)![1]!,
    standing: detail.match(/<section class="card" aria-label="Standing">([\s\S]*?)<\/section>/)![1]!,
    reach: page.run<string>(`renderAgentReach(${find})`, given),
    inspect: page.run<string>(`renderAgentInspectPanel(${find})`, given),
    enforcement: page.run<string>("renderPostureAgentRows({ agents: state.posture.home.agents.filter(function (a) { return a.agent_id === given.agentId; }) })", given),
    sidebar: page.run<string>("renderFortressAgentsCard()").split('<div class="row agent-row"').find(part => part.includes(`data-agent-row="${agentId}"`))!,
    switcher: page.elements["agent-switcher-options"]!.innerHTML.split("<button").find(part => part.includes(`data-agent-id="${agentId}"`))!,
    search: page.run<string>('searchGroups(given.agentId.toLowerCase())[0].hits.join("")', given),
  };
}
const SENTENCE_SURFACES = ["list", "overview", "header", "standing", "enforcement"] as const;
afterEach(() => vi.unstubAllEnvs());

describe("the words for every reason", () => {
  it("has a sentence for exactly the server's reasons, no more and no fewer", async () => {
    const page = await open([]);
    const table = page.run<Record<string, { word: string; sentence: string }>>("AGENT_ENFORCEMENT_WORDS");
    expect(Object.keys(table).sort()).toEqual([...AGENT_ENFORCEMENT_REASONS].sort());
    expect(table.confirmed!.sentence).toBe(EXPIRED);
    for (const [reason, sentence] of Object.entries(SENTENCES)) expect(table[reason]!.sentence, reason).toBe(sentence);
    // No row of the table is the green word: only a checked verdict can say it.
    for (const [reason, words] of Object.entries(table)) expect(words.word, reason).toBe(reason === "wall_not_enforcing" ? "NOT PROTECTED" : "NOT CONFIRMED");
    expect(table.no_recent_evidence!.sentence).toContain(`${DEFAULT_ENFORCEMENT_FRESHNESS_MS / MINUTE} minutes`);
  });
  it.each(Object.entries(SENTENCES))("shows %s as its own sentence everywhere and never green", async (reason, sentence) => {
    const page = await open([refusedRow("hermes", reason)]);
    const surfaces = everySurface(page, "hermes");
    for (const [name, html] of Object.entries(surfaces)) expect(html, name).not.toMatch(GREEN);
    for (const name of SENTENCE_SURFACES) {
      expect(visibleText(surfaces[name]), name).toContain(sentence);
      expect(surfaces[name], name).toContain(reason === "wall_not_enforcing" ? ">NOT PROTECTED<" : ">NOT CONFIRMED<");
    }
    for (const name of ["sidebar", "switcher", "search"] as const) expect(visibleText(surfaces[name]), name).toContain(reason === "wall_not_enforcing" ? "Not protected" : "Not confirmed");
    for (const [name, html] of Object.entries(surfaces)) expect(html, name).not.toMatch(/UNKNOWN|>Unknown</);
    expect(countTile(page)).toBe("0 of 1");
  });
  it.each([["unrecognised", "a_new_reason"], ["markup", "<img src=x onerror=1>"], ["inherited name", "constructor"], ["prototype", "__proto__"], ["absent", undefined], ["not a string", { toString: null }], ["null", null]])(
    "an %s reason reads as the fallback without echoing the served value", async (_name, reason) => {
      const page = await open([refusedRow("hermes", reason)]);
      const surfaces = everySurface(page, "hermes");
      for (const name of SENTENCE_SURFACES) expect(visibleText(surfaces[name]), name).toContain(NO_KNOWN_REASON);
      for (const html of Object.values(surfaces)) { expect(html).not.toMatch(GREEN); expect(html).not.toMatch(/a_new_reason|onerror|constructor|__proto__/); }
    });
  it("an enrolled agent the posture read does not list reads as the fallback", async () => {
    const page = await open([provenRow("other")], { roster: [rosterAgent("hermes"), rosterAgent("other")] });
    expect(visibleText(agentTableRow(page.show("agents"), "hermes"))).toContain(NO_KNOWN_REASON);
    expect(agentTableRow(page.main, "hermes")).not.toMatch(GREEN);
  });
  it("says protection status has not loaded until it has", async () => {
    const page = await open([provenRow("hermes")], { homeReply: () => new Promise(() => {}) });
    const row = agentTableRow(page.show("agents"), "hermes");
    expect(visibleText(row)).toContain(NOT_LOADED);
    expect(row).toContain(">NOT CONFIRMED<");
    expect(row).toContain(">ENROLLED<");
  });
  it("gives two agents their own reasons, never the first agent's", async () => {
    const page = await open([provenRow("hermes"), refusedRow("second", "other_account"), refusedRow("third", "owner_mismatch")]);
    const html = page.show("agents");
    expect(visibleText(agentTableRow(html, "hermes"))).toContain("Protected by the Castle Wall, as of");
    expect(visibleText(agentTableRow(html, "second"))).toContain(SENTENCES.other_account);
    expect(visibleText(agentTableRow(html, "third"))).toContain(SENTENCES.owner_mismatch);
    for (const id of ["second", "third"]) expect(agentTableRow(html, id)).not.toMatch(GREEN);
    const enforcement = page.show("enforcement").match(/Per-agent enforcement[\s\S]*/)![0];
    for (const sentence of [SENTENCES.other_account, SENTENCES.owner_mismatch]) expect(visibleText(enforcement)).toContain(sentence);
    expect(enforcement.match(/>PROTECTED</g)).toHaveLength(1);
    expect(countTile(page)).toBe("1 of 3");
  });
});

describe("green needs the server's proof", () => {
  it("shows the local evidence time with the full instant on hover, on every surface", async () => {
    vi.stubEnv("TZ", "America/Los_Angeles");
    const page = await open([provenRow("hermes")]);
    const surfaces = everySurface(page, "hermes");
    for (const name of SENTENCE_SURFACES) {
      expect(visibleText(surfaces[name]), name).toContain("Protected by the Castle Wall, as of 9:42 PM.");
      expect(surfaces[name], name).toContain('<time title="2026-12-11T05:42:00.000Z"');
      expect(surfaces[name], name).toContain(">PROTECTED<");
    }
    expect(surfaces.reach).toContain("<p>Enforcement confirmed</p>");
    expect(surfaces.inspect).toContain("att-agent verified");
    for (const name of ["sidebar", "switcher", "search"] as const) expect(visibleText(surfaces[name]), name).toContain("Protected");
    // The state column says enrolled and stays neutral while the agent is protected.
    expect(surfaces.list).toMatch(/state-chip neutral overview-chip"><span class="overview-chip-head"><i aria-hidden="true"><\/i>ENROLLED</);
    expect(page.show("agents")).not.toContain("RUNNING");
    expect(countTile(page)).toBe("1 of 1");
  });
  const cases: Array<[string, Row, Record<string, unknown>, string]> = [
    ["an active flag with another reason", { ...provenRow("hermes"), enforcement_reason: "no_recent_evidence" }, {}, SENTENCES.no_recent_evidence],
    ["an active flag with no reason", { ...provenRow("hermes"), enforcement_reason: undefined }, {}, NO_KNOWN_REASON],
    ["a confirmed reason without the active flag", { ...provenRow("hermes"), enforcement_active: "unknown" }, {}, NO_KNOWN_REASON],
    ["no server time", provenRow("hermes"), { server_now: undefined }, NO_KNOWN_REASON],
    ["an unreadable server time", provenRow("hermes"), { server_now: "2026-12-11 05:42" }, NO_KNOWN_REASON],
    ["no end time", { ...provenRow("hermes"), valid_until: undefined }, {}, NO_KNOWN_REASON],
    ["an end time without an offset", { ...provenRow("hermes"), valid_until: "2026-12-11T05:42:20.000" }, {}, NO_KNOWN_REASON],
    ["no evidence time", { ...provenRow("hermes"), last_enforcement_evidence_at: undefined }, {}, NO_KNOWN_REASON],
    ["an end time already reached", { ...provenRow("hermes"), valid_until: iso(NOW) }, {}, EXPIRED],
    ["an end time far past the longest proof", { ...provenRow("hermes", NOW - 11 * MINUTE), valid_until: "9999-01-01T00:00:00Z" }, {}, EXPIRED],
    ["a roster read the server marked stale", provenRow("hermes"), { panels: { agents_roster: { state: "stale", reason: "budget_exceeded" } } }, SENTENCES.observation_not_current],
    ["a suspended posture row", { ...provenRow("hermes"), status: "paused" }, {}, SENTENCES.agent_state],
  ];
  it.each(cases)("refuses %s", async (_name, row, home, sentence) => {
    const page = await open([row], { home });
    for (const [name, html] of Object.entries(everySurface(page, "hermes"))) expect(html, name).not.toMatch(GREEN);
    expect(visibleText(agentTableRow(page.show("agents"), "hermes"))).toContain(sentence);
    expect(countTile(page)).toBe("0 of 1");
  });
  it("refuses a browser with no monotonic clock", async () => {
    const page = await open([provenRow("hermes")], { monotonic: false });
    expect(agentTableRow(page.show("agents"), "hermes")).not.toMatch(GREEN);
  });
  it.each([["paused", "PAUSED"], ["locked_down", "LOCKED DOWN"], ["error", "ERROR"], ["unwrapping", "REMOVING PROTECTION"]])(
    "a roster that already shows %s refuses green on both screens before the posture read catches up", async (status, label) => {
      const page = await open([provenRow("hermes")], { roster: [rosterAgent("hermes", { status })] });
      const surfaces = everySurface(page, "hermes");
      for (const [name, html] of Object.entries(surfaces)) expect(html, name).not.toMatch(GREEN);
      expect(surfaces.list).toContain(`>${label}<`);
      expect(visibleText(surfaces.enforcement)).toContain(SENTENCES.agent_state);
    });
  it("keeps the restarting label beside a proof the server still stands behind", async () => {
    const page = await open([{ ...provenRow("hermes"), status: "restarting" }], { roster: [rosterAgent("hermes", { status: "restarting" })] });
    expect(agentTableRow(page.show("agents"), "hermes")).toContain(">RESTARTING<");
    expect(agentTableRow(page.main, "hermes")).toContain(">PROTECTED<");
  });
});

describe("green ends on the server's clock", () => {
  /** The chip, the count, the detail page and the Enforcement screen, all from what is on screen without a new response. */
  async function greenPlaces(page: Page) {
    const places = [/>PROTECTED</.test(agentTableRow(page.show("agents"), "hermes")), countTile(page) === "1 of 1"];
    page.run('state.selectedAgentId = "hermes"');
    places.push(/>PROTECTED</.test(page.show("agent-detail")), />PROTECTED</.test(page.show("enforcement")));
    return places;
  }
  const ALL = [true, true, true, true], NONE = [false, false, false, false];
  it.each([["a correct clock", 0], ["a clock two hours behind", -2 * HOUR], ["a clock two hours ahead", 2 * HOUR]])(
    "ends at valid_until in the chip, the count and the detail page together with %s", async (_name, skew) => {
      let reads = 0;
      const page = await open([], { wall: NOW + skew, roster: [rosterAgent("hermes")],
        homeReply: () => ++reads === 1 ? jsonReply(homeBody([provenRow("hermes")])) : new Promise(() => {}) });
      expect(await greenPlaces(page)).toEqual(ALL);
      await page.advance(LASTS - 1);
      expect(await greenPlaces(page)).toEqual(ALL);
      // Nothing below renders by hand: the page's own timer must redraw the screen it left open.
      page.show("agents");
      await page.advance(1);
      expect(page.main).not.toMatch(GREEN);
      expect(visibleText(agentTableRow(page.main, "hermes"))).toContain(EXPIRED);
      expect(reads).toBe(1);
      expect(await greenPlaces(page)).toEqual(NONE);
    });
  it("redraws an open detail page by itself when the proof ends", async () => {
    let reads = 0;
    const page = await open([], { roster: [rosterAgent("hermes")], homeReply: () => ++reads === 1 ? jsonReply(homeBody([provenRow("hermes")])) : new Promise(() => {}) });
    page.run('state.selectedAgentId = "hermes"');
    expect(page.show("agent-detail")).toContain(">PROTECTED<");
    await page.advance(LASTS);
    expect(page.main).not.toContain(">PROTECTED<");
    expect(visibleText(page.main)).toContain(EXPIRED);
  });
  it("charges a slow answer from when the request was sent", async () => {
    const TRAVEL = 4 * SECOND; // Inside the five-second read budget.
    let answer!: (value: unknown) => void;
    const page = await open([], { roster: [rosterAgent("hermes")], homeReply: () => new Promise(resolve => { answer = resolve; }) });
    await page.advance(TRAVEL);
    answer(jsonReply(homeBody([provenRow("hermes", NOW, TRAVEL + SECOND)]))); await page.settle();
    expect(page.show("agents")).toContain(">PROTECTED<");
    // One second of the five-second proof is left after a four-second journey.
    await page.advance(SECOND);
    expect(page.main).not.toContain(">PROTECTED<");
  });
  it.each(["focus", "pageshow", "visibilitychange"] as const)("rechecks at once on %s after a sleep that froze every timer", async event => {
    const page = await open([provenRow("hermes")]);
    expect(page.show("agents")).toContain(">PROTECTED<");
    page.sleep(8 * HOUR);
    expect(page.main).toContain(">PROTECTED<"); // Still the pixels from before the sleep.
    page.wake(event);
    expect(page.main).not.toContain(">PROTECTED<");
    expect(visibleText(agentTableRow(page.main, "hermes"))).toContain(EXPIRED);
  });
  it("does not redraw on focus while the proof still stands", async () => {
    const page = await open([provenRow("hermes")]); page.show("agents");
    page.elements.main!.innerHTML = "untouched"; page.run("__renderCache.html = null");
    page.wake("focus");
    expect(page.main).toBe("untouched");
  });
  it("is not extended when the browser's wall clock steps back", async () => {
    const page = await open([provenRow("hermes")]); page.show("agents");
    page.sleep(-HOUR); await page.advance(LASTS);
    expect(page.main).not.toContain(">PROTECTED<");
  });
  it("stays ended once it has ended, when the browser's clock is then set back", async () => {
    const page = await open([provenRow("hermes")]); page.show("agents");
    page.sleep(LASTS); page.wake("focus");
    expect(page.main).not.toContain(">PROTECTED<");
    page.sleep(-LASTS);
    expect(page.show("agents")).not.toContain(">PROTECTED<");
    expect(await greenPlaces(page)).toEqual(NONE);
  });
  it("rechecks on wake by the verdict's clock when the browser's own clock was set back", async () => {
    const page = await open([provenRow("hermes")]); page.show("agents");
    page.sleep(-HOUR); page.run(`performance.now = function () { return ${LASTS}; }`);
    page.wake("focus");
    expect(page.main).not.toContain(">PROTECTED<");
  });
  it("never outlasts ten minutes from the response, whatever times it carries", async () => {
    const FAR = Date.parse("9999-01-01T00:00:00.000Z");
    const page = await open([], { roster: [rosterAgent("hermes")], homeReply: (() => { let reads = 0; return () => ++reads === 1 ? jsonReply(homeBody([provenRow("hermes", FAR, LASTS)])) : new Promise(() => {}); })() });
    page.show("agents"); page.sleep(DEFAULT_ENFORCEMENT_FRESHNESS_MS); page.wake("focus");
    expect(page.main).not.toContain(">PROTECTED<");
  });
});

describe("the newest request owns the evidence and the clock", () => {
  it("an answer to an older request never replaces a newer one", async () => {
    const page = await open([refusedRow("hermes", "live_report_stale")]);
    await page.advance(SECOND);
    const older = homeBody([provenRow("hermes", NOW, 5 * MINUTE)]);
    const newer = homeBody([refusedRow("hermes", "wall_not_enforcing")], { server_now: iso(NOW + SECOND) });
    page.run("globalThis.olderSent = agentRequestClock()"); await page.advance(SECOND);
    expect(page.run("acceptPostureHome(given.newer, agentRequestClock())", { newer })).toBe(true);
    const clock = page.run("JSON.stringify(agentClock)");
    expect(page.run("acceptPostureHome(given.older, olderSent)", { older })).toBe(false);
    expect(page.run("JSON.stringify(agentClock)")).toBe(clock);
    const row = agentTableRow(page.show("agents"), "hermes");
    expect(row).not.toMatch(GREEN);
    expect(visibleText(row)).toContain(SENTENCES.wall_not_enforcing);
  });
  it("an answer that arrives after its read timed out does not bring green back", async () => {
    let late!: (value: unknown) => void, reads = 0;
    const page = await open([], { roster: [rosterAgent("hermes")], homeReply: () => ++reads === 1 ? new Promise(resolve => { late = resolve; }) : new Promise(() => {}) });
    await page.advance(5 * SECOND);
    late(jsonReply(homeBody([provenRow("hermes", NOW, 5 * MINUTE)]))); await page.settle();
    expect(page.show("agents")).not.toContain(">PROTECTED<");
    expect(visibleText(agentTableRow(page.main, "hermes"))).toContain(NOT_LOADED);
  });
});

describe("one clock for both dashboards", () => {
  it("the v1.1 page and the posture pages run the same clock source, and agree case by case", async () => {
    expect(getClientScript()).toContain(AGENT_CLOCK_FN_SOURCE);
    expect(AGENT_PILL_FN_SOURCE).toContain(AGENT_CLOCK_FN_SOURCE);
    expect(renderPostureHomeHTML()).toContain(AGENT_CLOCK_FN_SOURCE);
    // The shared part carries no behaviour of its own, or embedding it would install a second set of listeners.
    expect(AGENT_CLOCK_FN_SOURCE).not.toMatch(/addEventListener|setTimeout|document|window/);
    for (const [lasts, elapsed, green] of [[LASTS, 0, true], [LASTS, LASTS - 1, true], [LASTS, LASTS, false], [LASTS, HOUR, false]] as const) {
      const page = await open([provenRow("hermes", NOW, lasts)], {}); page.sleep(elapsed);
      const posturePill = page.run<string>(`(function () { var document, window, clearTimeout = function () {}, setTimeout = clearTimeout;
        ${AGENT_PILL_FN_SOURCE}
        acceptAgentClock({ server_now: given.now, agents: [] }, function () {}, { elapsed: performance.now(), wall: Date.now() - given.elapsed });
        return agentPill(given.agent); })()`, { now: iso(NOW), elapsed, agent: provenRow("hermes", NOW, lasts) });
      expect(posturePill.includes("pill green"), `posture page after ${elapsed}`).toBe(green);
      expect(page.run<{ green: boolean }>('agentVerdictNow(state.agents[0])').green, `v1.1 page after ${elapsed}`).toBe(green);
    }
  });
});

describe("a suspension only the newer roster shows", () => {
  it.each(["state_LOADING", "state_FAILED", "state_UNREAD"])("still refuses green while the roster read is %s", async readState => {
    const page = await open([provenRow("hermes")], { roster: [rosterAgent("hermes", { status: "paused" })] });
    for (const [name, html] of Object.entries(everySurface(page, "hermes"))) expect(html, name).not.toMatch(GREEN);
    page.run('sourceRead("/api/hub/agents").state = given.readState', { readState });
    expect(page.run("agentVerdictNow(state.posture.home.agents[0]).green")).toBe(false);
    for (const route of ["agents", "enforcement", "posture"]) expect(page.show(route), route).not.toContain(">PROTECTED<");
  });
});

describe("the side panel's badge", () => {
  it.each([["restarting", "not confirmed"], ["unwrapping", "not confirmed"], ["paused", "not confirmed"], ["locked_down", "locked"], ["error", "unverified"]])(
    "uses the verdict's word for an unproved agent that is %s", async (status, word) => {
      const page = await open([{ ...refusedRow("hermes", "agent_state"), status }], { roster: [rosterAgent("hermes", { status })] });
      const badge = everySurface(page, "hermes").inspect.match(/<span class="att-agent [\s\S]*?<\/span><\/span>|<span class="att-agent [^>]*><span class="mark"><\/span>[^<]*<\/span>/)![0];
      expect(visibleText(badge)).toBe(word);
    });
  it("says protected for a restarting agent whose proof stands", async () => {
    const page = await open([{ ...provenRow("hermes"), status: "restarting" }], { roster: [rosterAgent("hermes", { status: "restarting" })] });
    expect(everySurface(page, "hermes").inspect).toMatch(/att-agent verified[^>]*><span class="mark"><\/span>protected</);
  });
});

describe("filters and detail rows", () => {
  const listed = (page: Page, filter: string) => {
    page.run("state.agentInventory.status = given.filter", { filter });
    return ["hermes", "second", "third", "held"].filter(id => page.show("agents").split("<tbody>")[1]!.includes(`data-agent-id="${id}"`));
  };
  it("splits the roster on the same verdict as the chips, before and after the proof ends", async () => {
    let reads = 0;
    const rows = [provenRow("hermes"), refusedRow("second", "wall_not_enforcing"), refusedRow("third", "other_account"), { ...refusedRow("held", "agent_state"), status: "paused" }];
    const page = await open([], { roster: rows.map(row => rosterAgent(row.agent_id, row.agent_id === "held" ? { status: "paused" } : {})),
      homeReply: () => ++reads === 1 ? jsonReply(homeBody(rows)) : new Promise(() => {}) });
    expect(page.show("agents")).toContain('<option value="unknown">Not confirmed</option>');
    expect(page.main).not.toContain(">Unknown</option>");
    expect(listed(page, "active")).toEqual(["hermes"]);
    expect(listed(page, "unknown")).toEqual(["second", "third", "held"]);
    expect(listed(page, "paused")).toEqual(["held"]);
    expect(countTile(page)).toBe("1 of 4");
    await page.advance(LASTS);
    expect(listed(page, "active")).toEqual([]);
    expect(listed(page, "unknown")).toEqual(["hermes", "second", "third", "held"]);
    expect(countTile(page)).toBe("0 of 4");
  });
  it("names the facts nothing serves once, and a missing owner plainly", async () => {
    const page = await open([provenRow("hermes")], { roster: [rosterAgent("hermes", { identity_id: "" })] });
    page.run('state.selectedAgentId = "hermes"');
    const text = visibleText(page.show("agent-detail"));
    expect(text).toContain("Not shown here yet: account isolation, memory, reputation, last anomaly.");
    expect(text).toContain("Not shown here yet: DID, fingerprint, rotation, custody.");
    expect(text).toContain("OwnerNo owner set");
    expect(page.main).not.toMatch(/Unknown · [^<]*not served<\/dd>/);
  });
});
