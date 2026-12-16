
/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`// ── Render: agents list / detail ───────────────────────────────────────
//
// Sprint Piece 2 PR 4 polish: empty state uses .agents-empty with the
// concentric icon-frame + a terminal-block CTA. Populated state uses the
// .agents-layout grid with the .agents-list 4-column table (Agent /
// State / Attestation / Last seen). The empty-state branch keeps the
// literal '<h1>Agents</h1>' start and the "No wrapped agents yet." copy
// because agents-empty-state-canary.test.ts pins both.
function agentInitials(agentId) {
  const tail = String(agentId || "").split(":").pop() || "";
  const cleaned = tail.replace(/[^a-zA-Z0-9]/g, "");
  return (cleaned.slice(0, 2) || "??").toUpperCase();
}
// The state dot beside an agent's state word, one shape per state so it
// reads in monochrome: active is the pass circle, locked down the hollow
// locked square, an error the fault square, Unknown the hollow unknown ring,
// and known transitional states (paused, restarting, unwrapping) the warn triangle.
// An agent with no current evidence is Unknown, never painted as working.
function agentStateClass(status) {
  if (status === "active") return "live";
  if (status === "locked_down") return "locked";
  if (status === "error") return "off";
  if (!status || status === "unknown") return "unknown";
  if (status === "paused" || status === "restarting" || status === "unwrapping") return "idle";
  return "unknown";
}
// The inspect pane's state pill wears the same state as the dot inside it.
const AGENT_STATE_PILL_TONE = { live: "tone-verified", locked: "tone-locked", off: "tone-unverified", unknown: "tone-unknown", idle: "tone-degraded" };
// Per-agent attestation badge (Q1 layer 2). Square chip beside each
// agent: a bounded glyph beside a bounded entity. Color and fill pattern
// carry meaning together so the badge reads even monochrome. The "locked"
// status maps to the unverified visual (rust + hatched mark) since a
// locked-down agent has no current attestation; the inspect-pane copy
// explains the distinction. Pure visual surface; no state derivation.
function renderAgentAttestationBadge(status, verdictWord) {
  let cls;
  let label;
  if (status === "active") { cls = "verified"; label = "protected"; }
  else if (status === "locked_down") { cls = "unverified"; label = "locked"; }
  else if (status === "error") { cls = "unverified"; label = "unverified"; }
  else { cls = "neutral"; label = verdictWord || "not confirmed"; } // Any other state is explained by the pill beside it.
  return '<span class="att-agent ' + cls + '" title="Agent attestation"><span class="mark"></span>' + escHtml(label) + '</span>';
}
// Per-action attestation tick (Q1 layer 3). Tiny inline shape on every
// timeline row. Two-byte signature fragment is enough at low resolution;
// the full signature is one click away. Neutral state shows a circle
// instead of a tick when the signer was unreachable; the action is still
// recorded. Visual surface only.
function renderActionAttestationBadge(stateName, sig) {
  const valid = stateName === "verified" || stateName === "degraded" || stateName === "unverified" || stateName === "neutral";
  const cls = valid ? stateName : "neutral";
  const sigText = sig ? String(sig) : "--";
  return '<span class="att-action ' + cls + '" title="Action attestation">' +
    '<span class="tick"></span>' +
    '<span>' + escHtml(sigText) + '</span>' +
  '</span>';
}
function attRow(demoHtml, strong, smallText) {
  return '<div class="att-row">' +
    '<div class="demo">' + demoHtml + '</div>' +
    '<div class="desc"><strong>' + escHtml(strong) + '</strong>' +
      '<small>' + escHtml(smallText) + '</small>' +
    '</div>' +
  '</div>';
}
// Gallery-only variant: render a per-agent badge for a given visual state
// (verified / degraded / unverified) without going through the agent
// status mapping. Used by renderAttestation to show all three states
// side by side as design reference.
function renderAgentAttestationBadgeForState(cls, label) {
  return '<span class="att-agent ' + escHtml(cls) + '" title="Agent attestation"><span class="mark"></span>' + escHtml(label) + '</span>';
}

function relTimeFromIso(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  const diffMs = Date.now() - d.getTime();
  const diffSec = Math.max(0, Math.floor(diffMs / 1000));
  if (diffSec < 60) return diffSec + "s ago";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return diffMin + "m ago";
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return diffHr + "h ago";
  const diffDay = Math.floor(diffHr / 24);
  return diffDay + "d ago";
}

function durationLabelFromMs(ms) {
  const safeMs = Math.max(0, Number(ms) || 0);
  const sec = Math.floor(safeMs / 1000);
  if (sec < 60) return sec + "s";
  const min = Math.floor(sec / 60);
  if (min < 60) return min + "m";
  const hr = Math.floor(min / 60);
  if (hr < 24) return hr + "h";
  const day = Math.floor(hr / 24);
  return day + "d";
}

// Inventory pages hold one screenful; detail lists hold twenty rows to keep review bounded.
const AGENTS_PAGE_SIZE = 25;
const AGENT_DETAIL_LIST_LIMIT = 20;
const AGENT_STATE_FILTERS = [["", "All states"], ["active", "Protected"], ["unknown", "Not confirmed"], ["paused", "Paused"], ["locked_down", "Locked down"], ["error", "Error"]];
// Protected and Not confirmed split the roster on the same verdict the chips show, so each agent is in exactly one of
// them, and an agent the wall reports as not protected is listed under Not confirmed instead of under no filter.
function agentMatchesStateFilter(agent, filter) {
  if (filter === "ownerless") return !agent.identity_id;
  if (filter === "active") return agentVerdictNow(agent).green;
  if (filter === "unknown") return !agentVerdictNow(agent).green;
  return agent.status === filter;
}
const AGENT_TABS = ["overview", "approvals", "activity", "policy", "identity", "memory", "evidence"];
function agentEmpty(title, reason, href, action) {
  return '<div class="overview-empty"><h3>' + escHtml(title) + '</h3><p>' + escHtml(reason) + '</p><a class="btn" href="' + escHtml(href) + '">' + escHtml(action) + '</a></div>';
}
function renderAgentsList() {
  const loaded = sourceLoaded(HUB + "/agents");
  if (loaded && !state.agents.length) return '<h1>Agents</h1><section data-agents-first-run>' + agentEmpty("No protected agents yet", "Run sanctuary protect in your agent's project. The roster returned no registered agents.", "#posture", "Open Overview") + '</section>';
  const total = loaded ? state.agents.length : null;
  const age = loadedSourceReadAge(HUB + "/agents");
  const home = sourceLoaded("/api/posture/home") && state.posture.home;
  const detected = loaded && home && unprotectedHarnesses(home);
  const protectedCount = loaded && home ? state.agents.filter(function (a) { return agentVerdictNow(a).green; }).length : null;
  const denominator = detected ? total + detected.length : null;
  const count = function (n, d) { return n === null || d === null ? overviewChip("unknown", "UNKNOWN") : escHtml(n + " of " + d); };
  const rosterAge = "roster read " + (age || "Unknown");
  const tiles = overviewTile("Enrolled", count(total, denominator), escHtml("Enrolled in Sanctuary of total detected harnesses · " + rosterAge + "; scan read " + (loadedSourceReadAge("/api/posture/home") || "Unknown")), "#agents",
      "agents-tile-enrolled", "Agents registered under Sanctuary out of all agent harness configurations detected on this machine's disk.") +
    overviewTile("Protected of detected", count(protectedCount, denominator), escHtml("Active Castle Wall enforcement proof · posture read " + (loadedSourceReadAge("/api/posture/home") || "Unknown")), "#agents?state=active",
      "agents-tile-protected", "Detected agents with verified live Castle Wall network confinement and signed audit integrity.") +
    overviewTile("Unprotected on disk", !Array.isArray(detected) ? overviewChip("unknown", "UNKNOWN") : escHtml(String(detected.length)), escHtml("Detected harness configs not yet enrolled · scan read " + (loadedSourceReadAge("/api/posture/home") || "Unknown")), "#agents?state=unknown",
      "agents-tile-unprotected", "Agent configurations found on disk (such as ~/.claude.json) that are not yet enrolled with sanctuary protect.");
  if (!loaded) return '<h1>Agents</h1><div class="agents-tiles">' + posturePanelContent(home, "unwrapped", tiles) + '</div>' + renderOverviewAgentsTable();
  const filters = state.agentInventory;
  const rows = state.agents.filter(function (a) {
    return (!filters.harness || a.harness === filters.harness) && (!filters.status || agentMatchesStateFilter(a, filters.status));
  }).sort(function (a, b) {
    if (filters.sort === "activity") return String(b.last_activity_at || "").localeCompare(String(a.last_activity_at || ""));
    const order = String(a.agent_id).localeCompare(String(b.agent_id));
    return filters.sort === "name-desc" ? -order : order;
  });
  const matchingDetectedCount = Array.isArray(detected) ? detected.filter(function (u) {
    if (filters.status && filters.status !== "unknown") return false;
    if (filters.harness && u.harness !== filters.harness) return false;
    return true;
  }).length : 0;
  const combinedRowsCount = rows.length + matchingDetectedCount;
  const pageCount = Math.max(1, Math.ceil(combinedRowsCount / AGENTS_PAGE_SIZE));
  filters.page = Math.min(filters.page, pageCount - 1);
  const select = function (label, action, values, selected) {
    return '<label>' + label + '<select data-action="' + action + '">' + values.map(function (v) { return '<option value="' + escHtml(v[0]) + '"' + (v[0] === selected ? ' selected' : '') + '>' + escHtml(v[1]) + '</option>'; }).join("") + '</select></label>';
  };
  const detectedHarnesses = Array.isArray(detected) ? detected.map(function (u) { return u.harness; }).filter(Boolean) : [];
  const harnesses = Array.from(new Set(state.agents.map(function (a) { return a.harness; }).concat(detectedHarnesses))).sort();
  const controls = select("State", "agents-state", AGENT_STATE_FILTERS, filters.status) +
    select("Harness", "agents-harness", [["", "All harnesses"]].concat(harnesses.map(function (h) { return [h, h]; })), filters.harness) +
    select("Sort", "agents-sort", [["name", "Agent A to Z"], ["name-desc", "Agent Z to A"], ["activity", "Last activity"]], filters.sort);
  const page = '<div class="agent-pagination"><span>Page ' + (filters.page + 1) + ' of ' + pageCount + ' · ' + escHtml(rosterAge) + '</span>' +
    '<button class="btn" data-action="agents-page" data-page="' + (filters.page - 1) + '"' + (filters.page === 0 ? ' disabled' : '') + '>Previous</button>' +
    '<button class="btn" data-action="agents-page" data-page="' + (filters.page + 1) + '"' + ((filters.page + 1) * AGENTS_PAGE_SIZE >= combinedRowsCount ? ' disabled' : '') + '>Next</button></div>';
  return '<h1>Agents</h1><div class="agents-tiles">' + posturePanelContent(home, "unwrapped", tiles) + '</div><div class="agent-filters">' + controls + '</div>' +
    renderOverviewAgentsTable(rows, AGENTS_PAGE_SIZE, filters.page * AGENTS_PAGE_SIZE) + page +
    '<p class="muted">Inventory covers the served roster. Detection uses harness configuration presence; counts are not a process census.</p>';
}

function agentPolicySummary(agent) {
  return sourceLoaded(HUB + "/policies") && state.policies.find(function (p) { return p.policy_id === agent.policy_id; });
}
function renderAgentStanding(agent) {
  // A served negative policy flag is evidence of intent, not an unanswered policy read.
  const evidence = sourceLoaded("/api/posture/home") && postureEvidenceByAgent(state.posture.home || {})[agent.agent_id];
  const row = function (k, v) { return '<dt>' + k + '</dt><dd>' + v + '</dd>'; };
  return '<section class="card" aria-label="Standing"><h3>Standing</h3><dl class="kv">' +
    row("Status", (agentLifecycle(agent).glyph ? '<span class="glyph ' + agentLifecycle(agent).glyph + '"></span> ' : '') + escHtml(agentLifecycle(agent).label)) +
    row("Protection requested", escHtml(evidence && typeof evidence.policy_protected === "boolean" ? (evidence.policy_protected ? "Yes" : "No") + " · roster intent; posture read " + loadedSourceReadAge("/api/posture/home") : "Unknown · no agent policy evidence served")) +
    row("Enforcement", agentEnforcementCell(agent)) +
    row("Budget", escHtml(agentBudgetText(agent) + " · budget evidence " + (agent.budget_summary && agent.budget_summary.last_refreshed_at ? relTimeFromIso(agent.budget_summary.last_refreshed_at) : "Unknown"))) + '</dl>' +
    agentNotShownLine(["account isolation", "memory", "reputation", "last anomaly"]) + '</section>';
}
// Facts no server read answers are named once as missing, never given a value or an Unknown that looks like a reading.
function agentNotShownLine(names) {
  return '<p class="muted">Not shown here yet: ' + escHtml(names.join(", ")) + '.</p>';
}
function renderAgentIdentity(agent) {
  // Only these public metadata fields are rendered; extra response fields never enumerate key material.
  return '<section class="card" aria-label="Identity"><h3>Identity</h3><dl class="kv"><dt>Owner</dt><dd>' + escHtml(agent.identity_id || "No owner set") + '</dd>' +
    '<dt>Evidence age</dt><dd>Roster read ' + escHtml(loadedSourceReadAge(HUB + "/agents") || "Unknown") + '</dd></dl>' +
    agentNotShownLine(["DID", "fingerprint", "rotation", "custody"]) + '</section>';
}
// One unresolved transport slot survives a UI timeout; a transport ignoring abort cannot accumulate reads.
const AGENT_REACH_MAX_IN_FLIGHT = 1;
const AGENT_REACH_DESTINATION_LIMIT = 256; // A detail snapshot, with the full policy available at its existing link.
const AGENT_REACH_FIELD_LIMIT = 2048; // Accommodates URL-sized destinations without retaining arbitrary strings.
const AGENT_REACH_BODY_LIMIT = 2 * 1024 * 1024; // Two MiB covers 256 pairs of URL-sized fields plus JSON framing.
const AGENT_REACH_MAX_AGE_MS = 60 * 1000; // Configured reach must be reread after one minute; it is not live enforcement evidence.
let agentReachController = null;
let agentReachRevision = 0;
let agentReachInFlight = 0;
let agentReachExpiry = null;
// One pending slot: the newest subject asked for while a read holds admission, never a queue.
let agentReachPendingId = null;
async function readAgentReachBody(response) {
  if (!response.ok || !response.body) throw new Error("Reach unavailable");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  try {
    while (true) {
      const chunk = await reader.read();
      if (chunk.done) break;
      bytes += chunk.value.byteLength;
      // Refuse the whole read before decoding or retaining a body beyond the per-request budget.
      if (bytes > AGENT_REACH_BODY_LIMIT) throw new Error("Reach unavailable");
      text += decoder.decode(chunk.value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } finally { void reader.cancel().catch(function () {}); reader.releaseLock(); }
}
async function loadAgentReach(agentId) {
  if (agentReachInFlight >= AGENT_REACH_MAX_IN_FLIGHT) {
    if (state.agentReach.agentId !== agentId) {
      ++agentReachRevision;
      agentReachController.abort();
      // This subject has not been read yet, so it waits as loading and never reads as a failed read.
      agentReachPendingId = agentId;
      state.agentReach = { state: "state_LOADING", agentId: agentId, data: null, readAt: 0 };
      rerender();
    }
    return;
  }
  const revision = ++agentReachRevision;
  const controller = new AbortController();
  agentReachController = controller;
  agentReachInFlight++;
  clearTimeout(agentReachExpiry);
  state.agentReach = { state: "state_LOADING", agentId: agentId, data: null, readAt: 0 };
  rerender();
  const headers = {};
  if (TOKEN) headers.Authorization = "Bearer " + TOKEN;
  let deadline;
  const expired = new Promise(function (_, reject) {
    deadline = setTimeout(function () { controller.abort(); reject(new Error("Reach unavailable")); }, DASHBOARD_READ_DEADLINE_MS);
  });
  // Release admission only when transport AND body reading settle, never when the UI deadline wins.
  const transport = (async function () {
    try {
      const response = await fetch(credentialedReadUrl("/api/posture/reach/" + encodeURIComponent(agentId), "GET"), { headers: headers, cache: "no-store", signal: controller.signal });
      if (controller.signal.aborted) { if (response.body) void response.body.cancel().catch(function () {}); throw new Error("Reach unavailable"); }
      return await readAgentReachBody(response);
    } finally {
      agentReachInFlight--;
      const next = agentReachPendingId;
      agentReachPendingId = null;
      // setRoute clears this slot whenever the detail or policy route closes, so a subject still pending here belongs
      // to an open detail page or active policy allowlist selection.
      if (next && (next === state.selectedAgentId || (state.route === "policy" && next === state.agentReach.agentId))) void loadAgentReach(next);
    }
  })();
  try {
    const data = await Promise.race([transport, expired]);
    // Only this requested subject's current read may populate reach; late or cancelled reads never publish.
    if (revision !== agentReachRevision || controller.signal.aborted) return;
    if (!data || data.agent_id !== agentId || !Array.isArray(data.destinations) || data.destinations.length > AGENT_REACH_DESTINATION_LIMIT || !data.destinations.every(function (d) { return d && typeof d.destination === "string" && d.destination.length <= AGENT_REACH_FIELD_LIMIT && typeof d.rule_id === "string" && d.rule_id.length <= AGENT_REACH_FIELD_LIMIT && ["allow", "prompt", "deny"].includes(d.disposition) && ["castle_wall", "policy"].includes(d.enforcing_layer); })) throw new Error("Reach unavailable");
    // Retain only the bounded public projection; unknown response fields are not a cache or a secret inventory.
    const projection = { enforcement_confirmed: data.enforcement_confirmed === true, has_wall_policy: data.has_wall_policy === true,
      destinations: data.destinations.map(function (d) { return { destination: d.destination, rule_id: d.rule_id, disposition: d.disposition, enforcing_layer: d.enforcing_layer }; }) };
    state.agentReach = { state: "state_LOADED", agentId: agentId, data: projection, readAt: Date.now() };
    agentReachExpiry = setTimeout(function () {
      if (revision !== agentReachRevision) return;
      state.agentReach = { state: "state_EXPIRED", agentId: agentId, data: null, readAt: state.agentReach.readAt };
      rerender();
    }, AGENT_REACH_MAX_AGE_MS);
  } catch (e) {
    if (revision !== agentReachRevision) return;
    state.agentReach = { state: "state_FAILED", agentId: agentId, data: null, readAt: Date.now() };
  } finally {
    clearTimeout(deadline);
    if (revision === agentReachRevision) rerender();
  }
}
// Every way of opening an agent row must reset the tab and start its read before navigation and inspection.
function openAgentRowInspect(agentId) {
  state.selectedAgentId = agentId;
  state.agentTab = "overview";
  void loadAgentReach(agentId);
  if (location.hash !== "#agent-detail") location.hash = "agent-detail";
  else setRoute("agent-detail");
  void onAgentInspectOpen(agentId);
}

function renderAgentReach(agent) {
  const policy = agentPolicySummary(agent);
  const read = state.agentReach;
  const now = Date.now();
  // Only a numeric read time can be aged; any other value counts as no time, so no comparison or Date below can throw.
  const readMs = typeof read.readAt === "number" ? read.readAt : NaN;
  // A different subject has no read here, regardless of the stored read's state.
  let reachState = read.agentId !== agent.agent_id ? "state_UNREAD" : read.state;
  if (reachState === "state_LOADED" && read.data) {
    // A stopped stream cannot establish current reach even when its last read is recent.
    if (liveUpdatesStopped) reachState = "state_STOPPED";
    // A read time that is not a finite number cannot be aged, so it cannot establish freshness either.
    else if (!Number.isFinite(readMs)) reachState = "state_UNDATED";
    // A future read cannot establish freshness against this device's clock.
    else if (now < readMs) reachState = "state_FUTURE";
    // Configured reach expires at the same one-minute boundary used by the loader.
    else if (now - readMs >= AGENT_REACH_MAX_AGE_MS) reachState = "state_EXPIRED";
  }
  // A read time outside the Date range has no ISO form, so its age reads Unknown instead of throwing while the card renders.
  const readTime = new Date(readMs);
  const readAge = Number.isFinite(readTime.getTime()) ? relTimeFromIso(readTime.toISOString()) : "time Unknown";
  // Only a current, matching loaded read may expose destinations; malformed clocks remain withheld.
  const reach = reachState === "state_LOADED" && !liveUpdatesStopped && now >= readMs && now - readMs < AGENT_REACH_MAX_AGE_MS ? read.data : null;
  const intro = '<p>' + escHtml(policy ? policy.display_label : "Policy summary Unknown") + ' · ' + escHtml(agent.policy_id || "policy Unknown") + ' · version Unknown · policy read ' + escHtml(loadedSourceReadAge(HUB + "/policies") || "Unknown") + '</p>';
  const lanes = [["allow", "May reach"], ["prompt", "Asks you first"], ["deny", "Never"]].map(function (lane) {
    const entries = reach ? reach.destinations.filter(function (d) { return d.disposition === lane[0]; }) : [];
    return '<div class="agent-reach-lane"><h4>' + lane[1] + '</h4><div>' + (reach ? entries.slice(0, AGENT_DETAIL_LIST_LIMIT).map(function (d) {
      return '<div class="mono">' + escHtml(d.destination) + ' <span class="muted">' + (d.enforcing_layer === "castle_wall" ? "Castle Wall" : "Charter") + ' · ' + escHtml(d.rule_id) + '</span></div>';
    }).join("") + '<p class="muted">showing ' + Math.min(entries.length, AGENT_DETAIL_LIST_LIMIT) + ' of ' + entries.length + ' configured destinations</p>' : '<span class="state-chip unknown"><i aria-hidden="true"></i>UNKNOWN</span>') + '</div></div>';
  }).join("");
  // A configured rule and a fresh read do not prove enforcement; both the scoped reach and posture must confirm it.
  const confirmed = reach && reach.enforcement_confirmed === true && agentVerdictNow(agent).green;
  // Each read state describes its own evidence; absence never borrows a failure or loading claim.
  const descriptions = {
    state_UNREAD: "Reach not read yet.",
    state_LOADING: "Reading this agent's reach.",
    state_EXPIRED: "Reach read expired after one minute without interaction.",
    state_STOPPED: "Live updates stopped. Retry to resume.",
    state_FUTURE: "Reach read time is ahead of this device's clock, so it is not current.",
    state_UNDATED: "Reach read time is unknown, so it is not current.",
    state_FAILED: "Reach read failed · " + readAge,
    state_LOADED: "The reach source answered without a record for this agent."
  };
  // Withheld loaded evidence must not leave lanes visible as though they describe current reach.
  const visibleLanes = ["state_STOPPED", "state_UNDATED", "state_FUTURE", "state_EXPIRED"].includes(reachState) ? "" : lanes;
  const description = reach ? (confirmed ? "Enforcement confirmed" : "Configured; enforcement not confirmed") + (reach.has_wall_policy ? "" : ". No Castle Wall ruleset applies") : descriptions[reachState];
  return '<section class="card" aria-label="Effective reach"><h3>Effective reach</h3>' + intro + '<p>' + escHtml(description) + '</p>' + visibleLanes +
    '<p class="muted">' + (reach ? reach.destinations.filter(function (d) { return d.disposition === "allow"; }).length + ' allowed destinations; ' : '') + 'requested hosts Unknown · MCP servers Unknown · tools Unknown · reach read ' + escHtml(reach ? readAge : "Unknown") + '</p>' +
    '<a class="btn" href="/posture/agent/' + escHtml(encodeURIComponent(agent.agent_id)) + '">All configured reach</a> ' +
    '<button class="btn" data-action="agent-reach-refresh" data-agent-id="' + escHtml(agent.agent_id) + '">Refresh reach</button></section>';
}
function agentApprovalRows(items) {
  return items.slice(0, AGENT_DETAIL_LIST_LIMIT).map(function (item) {
    // Only an explicit Tier 2 hold is safe inline; unknown tiers must take the Approvals review path.
    const controls = item.tier === "tier2"
      ? '<button class="btn" data-action="inbox-deny" data-item-id="' + escHtml(item.item_id) + '"' + approvalDecisionDisabled(item, "deny") + '>Deny</button><button class="btn btn-primary" data-action="inbox-approve" data-item-id="' + escHtml(item.item_id) + '"' + approvalDecisionDisabled(item) + '>Allow once</button>' + renderDecisionInline(item)
      : '<a class="btn" href="#approvals">Review in Approvals</a>';
    return '<div class="approval-row"><div class="what">' + overviewChip("warn", "WAITING") + ' <span>' + (item.tier === "tier1" ? "Tier 1" : item.tier === "tier2" ? "Tier 2" : "Tier Unknown") + '</span> ' +
      renderTemplateHtml(item.display_template_id, item.display_template_args, item.operation_truncated) + approvalCountdownHtml(item) + '<span class="muted"> · ' + escHtml(item.created_at ? relTimeFromIso(item.created_at) : "age Unknown") + '</span></div><div class="actions">' + controls + '</div></div>';
  }).join("");
}
function renderAgentApprovals(agent) {
  const items = sourceLoaded(HUB + "/inbox") && !state.inboxRedacted ? state.inbox.filter(function (i) { return i.agent_id === agent.agent_id && i.kind === "approval_pending" && !i.resolved; }) : null;
  return '<section class="card"><h3>This agent\'s approvals</h3>' + (items ? (items.length ? agentApprovalRows(items) : agentEmpty("No waiting approvals", "The loaded queue has no waiting items for this agent.", "#approvals", "Open Approvals")) +
    '<p class="muted">showing ' + Math.min(items.length, AGENT_DETAIL_LIST_LIMIT) + ' of ' + items.length + ' · queue read ' + escHtml(loadedSourceReadAge(HUB + "/inbox")) + ' · <a href="#approvals">All approvals</a></p>' : agentEmpty("Approvals Unknown", "Agent-scoped approval details are unavailable.", "#approvals", "Review in Approvals")) + '</section>';
}
function renderAgentTimeline(agent, evidenceTab) {
  const entries = sourceLoaded(HUB + "/activity") ? state.activity.filter(function (e) { return e.agent_id === agent.agent_id; }).sort(function (a, b) { return String(b.emitted_at).localeCompare(String(a.emitted_at)); }) : null;
  const href = '#activity?agent=' + encodeURIComponent(agent.agent_id);
  const rows = entries && entries.slice(0, AGENT_DETAIL_LIST_LIMIT).map(function (e) {
    // The approval category also holds requests and denied or resolved decisions, so only a denial names an outcome.
    const verdict = e.category === "denial" ? ["bad", "DENIED"] : ["neutral", "RECORDED"];
    // Must match categorizeOperation in hub/activity-feed.ts: categories classify operation names, not their audit layer.
    // Even egress admits dynamic operation names from multiple producers, so no category alone proves a layer.
    const layer = "Layer not served";
    return '<div class="agent-event"><time>' + escHtml(relTimeFromIso(e.emitted_at)) + '</time>' + overviewChip(verdict[0], verdict[1]) +
      '<a href="' + escHtml(href) + '" title="Evidence entry ' + escHtml(e.entry_id) + '">' + renderTemplateHtml(e.display_template_id, e.display_template_args) + '<small>Entry ' + escHtml(e.entry_id) + '</small></a><span class="muted">' + layer + '</span>' +
      (e.attestation ? '<div class="att">' + renderActionAttestationBadge(e.attestation.state, e.attestation.fragment) + '</div>' : '') + '</div>';
  }).join("");
  return '<section class="card"><h3>' + (evidenceTab ? 'Agent evidence' : 'Recent activity') + '</h3>' + (entries ? (entries.length ? rows : agentEmpty("No agent activity in this read", "The loaded feed has no entries for this agent.", href, "Open Evidence")) +
    '<p class="muted">showing ' + Math.min(entries.length, AGENT_DETAIL_LIST_LIMIT) + ' of ' + entries.length + ' loaded entries · feed read ' + escHtml(loadedSourceReadAge(HUB + "/activity")) + ' · <a href="' + escHtml(href) + '">All activity</a></p>' : agentEmpty("Activity Unknown", "The activity source has not answered.", href, "Open Evidence")) + '</section>';
}
function renderAgentDetail() {
  if (!sourceLoaded(HUB + "/agents")) return unavailablePanel("Agent", [HUB + "/agents"]);
  const a = state.agents.find(function (x) { return x.agent_id === state.selectedAgentId; });
  if (!a) return agentEmpty("Agent not found", "This agent is not in the loaded roster.", "#agents", "Back to Agents");
  const tab = AGENT_TABS.includes(state.agentTab) ? state.agentTab : "overview";
  const tabs = '<nav class="agent-tabs" aria-label="Agent sections">' + AGENT_TABS.map(function (id) { return '<button class="btn" data-action="agent-tab" data-tab="' + id + '" aria-pressed="' + (id === tab) + '">' + sentenceCase(id) + '</button>'; }).join("") + '</nav>';
  let body;
  switch (tab) {
    case "approvals": body = renderAgentApprovals(a); break;
    case "activity": body = renderAgentTimeline(a, false); break;
    case "policy": body = renderAgentReach(a); break;
    case "identity": body = renderAgentIdentity(a); break;
    case "memory": body = agentEmpty("Memory inventory unavailable", "The server does not serve a per-agent memory inventory. This is not a confirmation of empty memory.", "#activity", "Open Evidence"); break;
    case "evidence": body = renderAgentTimeline(a, true); break;
    default: body = '<div class="agent-entity-grid"><div>' + renderAgentStanding(a) + renderAgentReach(a) + renderAgentIdentity(a) + '</div><div>' + renderAgentTimeline(a, false) + renderAgentApprovals(a) + renderAgentInspectPanel(a) + '</div></div>';
  }
  return '<div class="agent-entity"><nav aria-label="Breadcrumb"><a href="#agents">Agents</a> / ' + escHtml(a.agent_id) + '</nav><header class="agent-entity-header"><h1>' + escHtml(a.agent_id) + ' ' + agentStateChip(a) + ' ' + agentEnforcementChip(a) + '</h1>' +
    '<p>' + agentVerdictSentenceHtml(agentVerdictNow(a)) + '</p>' +
    '<p class="muted">' + escHtml(a.harness || "Harness Unknown") + ' · ' + escHtml(a.model_provider ? a.model_provider.vendor + " / " + a.model_provider.model_id : "Model Unknown") + ' · Policy template: ' + escHtml(a.channel_template_id || "No template") + ' · protection requested ' + escHtml(a.wrapped_at ? relTimeFromIso(a.wrapped_at) : "Unknown") + '</p>' +
    '<div class="agent-entity-actions">' + renderAgentControlButtons(a, true) + '<a class="btn" href="#policy">' + escHtml(agentControlLabel("edit_policy")) + '</a><button class="btn" disabled title="Per-agent identity rotation is not served by this dashboard.">' + escHtml(agentControlLabel("identity_rotate")) + ' <span>Tier 1</span></button></div></header>' + tabs + '<div data-agent-tab="' + tab + '">' + body + '</div></div>';
}

// Inspect panel for the Agents view (WP-V1.2 reshape). Clicking the
// inspect affordance opens the panel synchronously via POST
// /api/hub/agents/:id/inspect/open. The panel is read-only:
// recent activity, pending approvals, policy summary. States:
//   1. No panel data yet: show "Open inspect panel" CTA.
//   1b. Optimistic-open in flight: render an interim "Opening..." pane.
//   2. Panel loaded: render activity feed + pending approvals + policy
//      summary. Operator can re-open to refresh.
function renderAgentInspectPanel(agent) {
  const ip = state.chat.inspect;
  const panel = ip.panelByAgentId[agent.agent_id] || null;
  const opening = ip.openingAgentId === agent.agent_id;
  const errorBanner = ip.error
    ? '<div class="banner banner-warn">' + escHtml(ip.error) + '</div>'
    : "";

  // state_LOADED: the inspect response is available.
  // Sprint Piece 2 PR 4 polish: outer wrapper combines .card with
  // .inspect-pane (sticky right rail, internal scroll, sectioned body).
  // The .card class is preserved so the rendered surface keeps its
  // shared card chrome; .inspect-pane overrides .card padding so the
  // inspect-head and inspect-body control their own spacing per design.
  if (panel) {
    const dotCls = agentStateClass(agentEvidenceStatus(agent));
    const stateMap = agentDisplayStatus(agent);
    const activity = (panel.recent_activity || []).slice(0, AGENT_DETAIL_LIST_LIMIT);
    const activityHtml = activity.length
      ? '<div class="timeline">' +
        activity.map(function (e) {
          const tHtml = renderTemplateHtml(e.display_template_id, e.display_template_args);
          const badgeHtml = e.attestation
            ? renderActionAttestationBadge(e.attestation.state, e.attestation.fragment)
            : '';
          // An activity row carries no verdict, so its mark is the neutral
          // dash; the pass circle is kept for an observed success.
          return '<div class="timeline-item">' +
            '<div class="ts">' + escHtml(shortTime(e.emitted_at)) + '</div>' +
            '<div class="what">' + tHtml + '</div>' +
            (badgeHtml ? '<div class="att">' + badgeHtml + '</div>' : '') +
            '</div>';
        }).join("") +
        '</div>'
      : '<p class="muted">No recent activity for this agent.</p>';

    const approvals = (panel.pending_approvals || []).filter(function (item) { return !item.resolved; });
    const approvalsHtml = (approvals.length ? agentApprovalRows(approvals) : '<p class="muted">No pending approvals routed through this agent.</p>') +
      '<p class="muted">showing ' + Math.min(approvals.length, AGENT_DETAIL_LIST_LIMIT) + ' of ' + approvals.length + ' · panel read ' + escHtml(relTimeFromIso(panel.opened_at)) + ' · <a href="#approvals">All approvals</a></p>';

    const policySection = panel.policy_summary
      ? '<div class="policy-line"><span class="k">Policy</span><span class="v">' + escHtml(panel.policy_summary.display_label || panel.policy_summary.policy_id) + '</span></div>' +
        (panel.policy_summary.channel_template_id
          ? '<div class="policy-line"><span class="k">Template</span><span class="v">' + escHtml(panel.policy_summary.channel_template_id) + '</span></div>'
          : '') +
        '<div class="policy-line"><span class="k">Bound</span><span class="v">' + escHtml(shortTime(panel.policy_summary.bound_at)) + '</span></div>'
      : '<div class="policy-line"><span class="k">Policy</span><span class="v">No bound policy yet.</span></div>';

    const modelLine = agent.model_provider
      ? '<div class="policy-line"><span class="k">Model</span><span class="v">' + escHtml(agent.model_provider.vendor) + ' / ' + escHtml(agent.model_provider.model_id) + '</span></div>'
      : '';

    return '<div class="card inspect-pane">' +
      '<div class="inspect-head">' +
        '<div class="row1">' +
          '<div class="agent-glyph">' + escHtml(agentInitials(agent.agent_id)) + '</div>' +
          '<h3>' + escHtml(agent.agent_id) + '</h3>' +
          '<span style="margin-left:auto;">' + renderAgentAttestationBadge(agentEvidenceStatus(agent), agentVerdictNow(agent).word.toLowerCase()) + '</span>' +
        '</div>' +
        '<div class="meta">' +
          '<span class="pill ' + (AGENT_STATE_PILL_TONE[dotCls] || "tone-unknown") + '"><span class="state-dot ' + dotCls + '" style="margin-right:4px;"></span>' + escHtml(stateMap.label) + '</span>' +
          '<span class="pill">opened ' + escHtml(shortTime(panel.opened_at)) + '</span>' +
          '<button class="btn btn-quiet" data-action="agent-inspect-open" data-agent-id="' + escHtml(agent.agent_id) + '" title="Refresh inspect panel">Refresh</button>' +
        '</div>' +
      '</div>' +
      '<div class="inspect-body">' +
        errorBanner +
        '<div class="inspect-section">' +
          '<h4>Pending approvals' + (approvals.length ? ' <span class="count">' + approvals.length + '</span>' : '') + '</h4>' +
          approvalsHtml +
        '</div>' +
        '<div class="inspect-section">' +
          '<h4>Recent activity</h4>' +
          activityHtml + '<p class="muted">showing ' + activity.length + ' of ' + (panel.recent_activity || []).length + ' · <a href="#activity">All activity</a></p>' +
        '</div>' +
        '<div class="inspect-section">' +
          '<h4>Policy summary</h4>' +
          policySection +
        '</div>' +
        '<div class="inspect-section">' +
          '<h4>Identity</h4>' +
          '<div class="policy-line"><span class="k">Agent id</span><span class="v">' + escHtml(agent.agent_id) + '</span></div>' +
          '<div class="policy-line"><span class="k">Harness</span><span class="v">' + escHtml(agent.harness) + '</span></div>' +
          modelLine +
          '<div class="policy-line"><span class="k">Protection requested</span><span class="v">' + escHtml(shortTime(agent.wrapped_at)) + '</span></div>' +
        '</div>' +
        '<p class="muted" style="margin-top:10px;font-size:12px;">' +
          '<a href="#activity?agent=' + escHtml(agent.agent_id) + '">View full activity</a> · ' +
          '<a href="#policy">Edit policy</a>' +
        '</p>' +
      '</div>' +
    '</div>';
  }

  // state_LOADING: the inspect response is pending.
  if (opening) {
    return '<div class="card">' +
      '<h3>Inspect</h3>' +
      errorBanner +
      '<p class="muted">Opening inspect panel for ' + escHtml(agent.agent_id) + '...</p>' +
    '</div>';
  }

  // state_UNREAD: request an inspect response.
  return '<div class="card">' +
    '<h3>Inspect</h3>' +
    errorBanner +
    '<p>Open the inspect panel to see this agent\'s recent activity, ' +
      'pending approvals, and policy summary at a glance. ' +
      'Read-only; the panel re-fetches on each open.</p>' +
    '<button class="btn btn-primary" data-action="agent-inspect-open" data-agent-id="' + escHtml(agent.agent_id) + '">Open inspect panel</button>' +
  '</div>';
}
`;
