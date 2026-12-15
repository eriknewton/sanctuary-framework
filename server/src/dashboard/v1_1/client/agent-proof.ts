import { AGENT_CLOCK_FN_SOURCE, AGENT_ENFORCEMENT_WORDS } from "./contracts.js";

/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`// ── One agent's protection verdict ───────────────────────────────────────
// agentVerdictNow is the only place this page turns an agent green. Every chip, count, filter, badge, label and
// sentence about one agent's protection is derived from its answer, so no two of them can disagree.

// The per-agent clock shared with the posture pages: these are the same bytes as AGENT_CLOCK_FN_SOURCE in
// principal-policy/posture-html-shared.ts, so the two surfaces cannot measure an agent's remaining time differently.
${AGENT_CLOCK_FN_SOURCE}

// The table's keys must match AGENT_ENFORCEMENT_REASONS in principal-policy/posture.ts.
const AGENT_ENFORCEMENT_WORDS = ${JSON.stringify(AGENT_ENFORCEMENT_WORDS)};
const AGENT_NO_KNOWN_REASON = { word: "NOT CONFIRMED", sentence: "The server gave no reason this page knows." };
const AGENT_POSTURE_NOT_LOADED = { word: "NOT CONFIRMED", sentence: "Protection status has not loaded." };
// The roster states that do not themselves refuse protection. Must match the agent_state check in agentVerdict
// (principal-policy/posture.ts). "unknown" is what the roster read serves for an enrolled agent with no recent activity
// (effectiveLivenessStatus in contracts/v1.1/liveness.ts), and it is not evidence against the wall's own proof.
const AGENT_PROTECTABLE_STATES = ["active", "restarting", "unknown"];
function ownEntry(table, key) {
  // Own string keys only: a served word such as "constructor" must not find an inherited property, and a served
  // value that is not a string must not throw while the page draws.
  return typeof key === "string" && Object.prototype.hasOwnProperty.call(table, key) ? table[key] : null;
}
// The instant this agent's proof ends on the server's clock. The server sets valid_until; the page also holds every proof to
// ten minutes from its own capture time and from this response, so no malformed time buys a longer green than evidence earns.
function agentProofEndsAt(row) {
  return Math.min(parseEvidenceTimestamp(row.valid_until), parseEvidenceTimestamp(row.last_enforcement_evidence_at) + SEAL_FRESHNESS_MAX_MS,
    agentClock ? agentClock.server + SEAL_FRESHNESS_MAX_MS : NaN);
}
function agentProofCurrent(row) { return agentCurrent(row) && agentServerNow() < agentProofEndsAt(row); }
// Paths, in order. Only the last one is green.
//   posture not loaded, or a roster record whose roster read is not loaded -> has not loaded
//   no posture row, no reason, or a reason outside the table               -> no reason this page knows
//   any served reason other than confirmed                                 -> that reason's own words
//   confirmed, roster panel not fresh                                      -> observation_not_current
//   confirmed, agent paused, locked down, in error or being removed        -> agent_state
//   confirmed, but not active, or a missing or unreadable time             -> no reason this page knows
//   confirmed, server time at or past the end of the proof                 -> confirmed (the expired words)
//   confirmed, active, readable times, before the end on the server clock  -> PROTECTED
function agentVerdictNow(agent) {
  const refused = function (words) { return { green: false, word: words.word, sentence: words.sentence, evidenceAt: null }; };
  const home = sourceLoaded("/api/posture/home") && state.posture.home;
  if (!home || !agent) return refused(AGENT_POSTURE_NOT_LOADED);
  // Only this agent's own posture row can vouch for it; another agent's row or the machine's evidence cannot.
  const row = postureEvidenceByAgent(home)[agent.agent_id];
  const rosterLoaded = sourceLoaded(HUB + "/agents");
  // A roster record is only as current as the roster read. A posture row already carries the state the server judged.
  if (agent !== row && !rosterLoaded) return refused(AGENT_POSTURE_NOT_LOADED);
  const words = row && ownEntry(AGENT_ENFORCEMENT_WORDS, row.enforcement_reason);
  if (!words) return refused(AGENT_NO_KNOWN_REASON);
  if (row.enforcement_reason !== "confirmed") return refused(words);
  if (row.panel_state && row.panel_state !== "fresh") return refused(AGENT_ENFORCEMENT_WORDS.observation_not_current);
  // The roster and posture reads land separately, so a suspension that either one already shows refuses green everywhere. The
  // last roster keeps refusing while it is read again or when that read fails; only a newer answer lifts what it said.
  const listed = state.agents.find(function (a) { return a.agent_id === row.agent_id; });
  if ([agent, row].concat(listed || []).some(function (record) { return !AGENT_PROTECTABLE_STATES.includes(record.status); })) return refused(AGENT_ENFORCEMENT_WORDS.agent_state);
  if (row.enforcement_active !== "active" || !Number.isFinite(agentProofEndsAt(row)) || !Number.isFinite(agentServerNow())) return refused(AGENT_NO_KNOWN_REASON);
  if (!agentProofCurrent(row)) return refused(words);
  return { green: true, word: "PROTECTED", sentence: "Protected by the Castle Wall", evidenceAt: parseEvidenceTimestamp(row.last_enforcement_evidence_at) };
}
// The sentence beside the chip. Only a green verdict carries a time: the operator's local time, with the exact instant on hover.
function agentVerdictSentenceHtml(verdict) {
  if (!verdict.green) return escHtml(verdict.sentence);
  const at = new Date(verdict.evidenceAt);
  return escHtml(verdict.sentence) + ', as of <time title="' + escHtml(at.toISOString()) + '" datetime="' + escHtml(at.toISOString()) + '">' +
    escHtml(at.toLocaleTimeString("en-US", { hour: "numeric", minute: "2-digit" })) + '</time>.';
}
// One word for the compact places that have room for nothing else. Green comes first, then a roster state that explains
// itself (paused, locked down, error), then the verdict's own word.
function agentEvidenceStatus(agent) {
  if (agentVerdictNow(agent).green) return "active";
  return sourceLoaded(HUB + "/agents") && agent.status !== "active" ? agent.status : "unknown";
}
function agentDisplayStatus(agent) {
  const known = ownEntry(STATUS_MAP, agentEvidenceStatus(agent));
  if (known && known !== STATUS_MAP.unknown) return known;
  return { label: sentenceCase(agentVerdictNow(agent).word.toLowerCase()), glyph: STATUS_MAP.unknown.glyph };
}
// The agent's state in the roster, which is separate from whether it is protected. Being listed means enrolled; it never
// means a process is running, because the wall's own monitoring probes keep evidence fresh while the agent is stopped.
// The roster read serves an enrolled agent with no recent activity as "unknown", and that agent is enrolled all the same.
function agentLifecycle(agent) {
  if (!sourceLoaded(HUB + "/agents") && !(state.posture.home && (state.posture.home.agents || []).includes(agent))) return { label: STATUS_MAP.unknown.label, tone: "unknown", glyph: STATUS_MAP.unknown.glyph };
  if (agent.status === "active" || agent.status === "unknown") return { label: "Enrolled", tone: "neutral", glyph: "" };
  const known = ownEntry(STATUS_MAP, agent.status) || STATUS_MAP.unknown;
  const tone = { paused: "neutral", restarting: "neutral", unwrapping: "neutral", locked_down: "locked", error: "bad" }[agent.status] || "unknown";
  return { label: known.label, tone: tone, glyph: known.glyph };
}
function postureWallLabel(armState) {
  const panel = state.posture.home && state.posture.home.panels && state.posture.home.panels.castle_wall;
  if (panel && panel.state !== "fresh") return { cls: "pill tone-unknown", text: "Unknown" };
  if (!sourceLoaded("/api/posture/home") || (armState === "armed" && !evidenceCurrent(state.posture.home && state.posture.home.castle_wall))) return { cls: "pill tone-unknown", text: "Unknown" };
  if (armState === "armed") return { cls: "pill tone-verified", text: "Enforcing" };
  // S5-P distinct non-green: coarse wall enforcing, fine-grained exclusive-egress
  // stack not live. Never the verified/green tone.
  if (armState === "coarse_only") return { cls: "pill tone-degraded", text: "Coarse-only" };
  if (armState === "degraded") return { cls: "pill tone-degraded", text: "Degraded" };
  if (armState === "not_installed") return { cls: "pill", text: "Not installed" };
  if (armState === "locked_down") return { cls: "pill tone-locked", text: "Locked down" };
  return { cls: "pill tone-unknown", text: "Unknown" };
}
// Slice 3 Overview caps. Each rendered list prints "showing M of N" beside
// the panel title so the cap bounds client work without hiding the backlog.
const OVERVIEW_DECISION_LIMIT = 4;
const OVERVIEW_FINDING_LIMIT = 3;
const OVERVIEW_AGENT_LIMIT = 8;
const OVERVIEW_DESTINATION_LIMIT = 3; // Compact Overview preview, with the full served list on Enforcement.
// Must match BLOCKED_DESTINATION_SERVED_LIMIT in principal-policy/posture.ts.
const OUTBOUND_DESTINATION_LIMIT = 10;

function overviewSourceReason(path, noun) {
  const read = sourceRead(path);
  if (sourceNotServed(path)) return noun + " is not served on this host";
  if (!read || read.state === "state_UNREAD" || read.state === "state_LOADING") return noun + " has not answered yet";
  if (read.state === "state_FAILED") return noun + " did not answer" + (read.error ? ": " + stripTrailingPeriod(read.error) : "");
  return noun + " is not evaluated";
}
function sentenceCase(text) {
  const value = String(text || "");
  return value ? value.charAt(0).toUpperCase() + value.slice(1) : value;
}
function stripTrailingPeriod(text) {
  return String(text || "").replace(/[.]+$/, "");
}
function loadedSourceReadAge(path) {
  return sourceLoaded(path) ? sourceReadAge(path) : null;
}

function overviewChip(kind, word, detail) {
  return '<span class="state-chip ' + escHtml(kind) + ' overview-chip"><span class="overview-chip-head"><i aria-hidden="true"></i>' +
    escHtml(word) + '</span>' + (detail ? '<span class="overview-chip-detail">' + escHtml(detail) + '</span>' : '') + '</span>';
}

function overviewTile(label, valueHtml, evidenceHtml, href) {
  return '<div class="overview-tile">' +
    '<a class="ot-label" href="' + escHtml(href || "#activity") + '">' + escHtml(label) + '</a>' +
    '<span class="ot-value">' + valueHtml + '</span>' +
    '<span class="ot-evidence">' + (typeof evidenceHtml === "string" ? evidenceHtml : (evidenceHtml && evidenceHtml.text) || "") + '</span>' +
  '</div>';
}

function servedCount(value) {
  return Number.isSafeInteger(value) && value >= 0;
}

function renderOverviewProtection(home) {
  const loaded = sourceLoaded("/api/posture/home") && home;
  // A missed roster cannot establish zero protected agents, even when detection succeeded.
  const rosterFresh = !home?.panels?.agents_roster || home.panels.agents_roster.state === "fresh";
  const requested = loaded && rosterFresh ? home.protection_requested_count : null;
  // An unavailable scan cannot establish a denominator for any "of detected" count.
  const detected = loaded && rosterFresh && unprotectedHarnesses(home) !== null ? home.protection_detected_count : null;
  const known = servedCount(requested) && servedCount(detected) && requested <= detected;
  const reason = !loaded ? overviewSourceReason("/api/posture/home", "posture")
    : !servedCount(requested) || !servedCount(detected) ? "protection counts not served"
    : "requested count exceeds detected count";
  // Policy intent is never an enforcement claim, including a fully requested roster.
  return overviewTile("Protection requested", known ? escHtml(requested + " of " + detected) : overviewChip("unknown", "UNKNOWN"),
    known ? "registered agents plus unprotected harnesses · posture read " + escHtml(loadedSourceReadAge("/api/posture/home") || "Unknown") : escHtml(reason), "#agents");
}

function auditChainEvidence(digest) {
  return { last_enforcement_evidence_at: digest && digest.window_end, freshness_window_ms: AUDIT_CHAIN_VERIFIED_MAX_AGE_MS };
}

function auditChainCheckCurrent(digest, panel) {
  // capped is a panel status, not a verdict flag: the producer sets chain_verified only for a fully verified chain, so a suffix-only observation is never authoritative by that flag and never capped by it.
  const digestFresh = !!panel && panel.state === "fresh";
  return digestFresh && !!digest && ((digest.chain_verdict === "verified" && digest.chain_verified === true) ||
    digest.chain_verdict === "verified_suffix_only") && evidenceCurrent(auditChainEvidence(digest));
}

function windowCoverageReason(d) {
  // Must match AuditDigest.window_incomplete_reason in principal-policy/posture.ts.
  if (typeof d.window_complete !== "boolean") return "window completeness not served";
  if (d.window_complete) return null;
  switch (d.window_incomplete_reason) {
    case "read_limit": return "window larger than one read";
    case "sealed_region": return "sealed audit region coverage not established";
    // This reason establishes missing coverage, not whether pruning, a legacy prefix, or an append caused it.
    case "retention": return "the check could not reach the oldest audit entry, so this window is not fully covered";
    default: return "window coverage not established";
  }
}

function renderOutboundConnections(d, overview, panel) {
  d = d || {};
  // capped is a panel status, not a verdict flag: the producer sets chain_verified only for a fully verified chain, so a suffix-only observation is never authoritative by that flag and never capped by it.
  const digestFresh = !!panel && panel.state === "fresh";
  // Counts require both a covered window and the same current verified/suffix check as the chip.
  // Continuing paths also require dated reads and safe served counts; all refusals name their missing evidence.
  // Must match the fail-honest returns in buildAuditDigest (principal-policy/posture.ts).
  // Counts and the chip must name the same missing evidence; a mismatched verdict is not a stale verification.
  const reason = (d.chain_verdict !== "verified" && d.chain_verdict !== "verified_suffix_only") || (d.chain_verdict === "verified" && d.chain_verified !== true && digestFresh) ? "chain not verified"
    : windowCoverageReason(d) ? windowCoverageReason(d)
    : !Number.isFinite(parseEvidenceTimestamp(d.window_start)) || !Number.isFinite(parseEvidenceTimestamp(d.window_end)) ? "window not stated"
    : !auditChainCheckCurrent(d, panel) ? "audit check not current"
    : !servedCount(d.kernel_blocks) || !servedCount(d.kernel_allows) ? "count not served" : null;
  const notEvaluated = function (why) {
    const age = why === "audit check not current" ? ' <span class="outbound-reason muted">last verified ' + escHtml(relTimeFromIso(d.window_end)) + '</span>' : '';
    return overviewChip("unknown", "Not evaluated") + ' <span class="outbound-reason muted">' + escHtml(why) + '</span>' + age;
  };
  // Continuing paths: Blocked needs the common gate; Allowed additionally needs exactly zero overrides.
  const allowedReason = reason || (!servedCount(d.kernel_allow_overrides) ? "override count not served"
    : d.kernel_allow_overrides === 1 ? "1 allowed verdict was overridden after it was recorded"
    : d.kernel_allow_overrides > 0 ? d.kernel_allow_overrides + " allowed verdicts were overridden after they were recorded" : null);
  const counts = '<div class="outbound-counts"><div>Blocked ' + (reason ? notEvaluated(reason) : '<strong>' + escHtml(d.kernel_blocks) + '</strong>') + '</div><div>Allowed ' +
    (allowedReason ? notEvaluated(allowedReason) : '<strong>' + escHtml(d.kernel_allows) + '</strong>') + '</div></div>';
  const windowLabel = Number.isFinite(parseEvidenceTimestamp(d.window_start)) && Number.isFinite(parseEvidenceTimestamp(d.window_end))
    ? '<p class="muted">window ' + escHtml(shortTime(d.window_start)) + ' to ' + escHtml(shortTime(d.window_end)) + '</p>' : '';
  let destinations;
  if (reason) destinations = '<p>' + notEvaluated(reason) + '</p>';
  else if (!Array.isArray(d.blocked_destinations)) destinations = '<p>' + notEvaluated("Blocked destinations are not served") + '</p>';
  else {
    const rows = d.blocked_destinations;
    // Validation compares served values only; displayed counts are never reconstructed from rows.
    const validRows = rows.length <= OUTBOUND_DESTINATION_LIMIT && rows.every(function (row) {
      return row && (row.destination === null || typeof row.destination === "string") && servedCount(row.blocks) && row.blocks > 0 &&
        (row.last_blocked_at === null || Number.isFinite(parseEvidenceTimestamp(row.last_blocked_at)));
    });
    const sum = validRows ? rows.reduce(function (n, row) { return n + row.blocks; }, 0) : NaN;
    const disagree = !validRows || !servedCount(sum) || sum > d.kernel_blocks ||
      !servedCount(d.blocked_destination_count) || d.blocked_destination_count < rows.length ||
      d.blocked_destination_count > d.kernel_blocks ||
      (d.kernel_blocks > 0 && (rows.length === 0 || d.blocked_destination_count === 0)) ||
      (d.blocked_destination_count === rows.length && sum < d.kernel_blocks);
    // Destinations continue only through the count gate plus row-shape and consistency checks.
    if (disagree) destinations = '<p>' + notEvaluated("served destination values disagree") + '</p>';
    else if (d.kernel_blocks === 0) destinations = '<p>No blocked connections in this window</p>';
    else {
      const shown = rows.slice(0, overview ? OVERVIEW_DESTINATION_LIMIT : OUTBOUND_DESTINATION_LIMIT);
      destinations = '<div class="card-head-row"><h4>Blocked destinations <span class="count-age">showing ' + escHtml(shown.length) + ' of ' + escHtml(d.blocked_destination_count) + '</span></h4>' +
        (overview ? '<a href="#enforcement">all outbound connections</a>' : '') + '</div>' +
        '<div class="overview-table-scroll"><table class="overview-table outbound-table"><thead><tr><th>Destination</th><th>Blocks</th><th>Last blocked</th></tr></thead><tbody>' +
        shown.map(function (row) { return '<tr><td>' + escHtml(row.destination === null ? "destination not recorded" : row.destination) + '</td><td>' + escHtml(row.blocks) + '</td><td>' + escHtml(row.last_blocked_at === null ? "Unknown" : shortTime(row.last_blocked_at)) + '</td></tr>'; }).join("") + '</tbody></table></div>';
    }
  }
  // Enforcement always keeps the window's age and evidence destination, including withheld and empty reads.
  const foot = overview ? '' : '<div class="evidence pm-foot"><span class="pm-fresh">' +
    (Number.isFinite(parseEvidenceTimestamp(d.window_end)) ? 'window closed ' + escHtml(relTimeFromIso(d.window_end)) : 'window not stated') +
    '</span><a class="pm-ev" href="/posture/evidence">Open the Evidence view &rarr;</a></div>';
  const body = counts + windowLabel + destinations + foot;
  if (overview && digestFresh && (d.chain_verdict === "verified" || d.chain_verdict === "verified_suffix_only") &&
      (d.window_incomplete_reason === "retention" || d.window_incomplete_reason === "read_limit")) {
    const foldOpen = typeof state !== "undefined" && state && state.posture && state.posture.openFolds && state.posture.openFolds["outbound-24h"] ? " open" : "";
    return '<section class="card outbound-card"><details class="outbound-fold" data-fold-key="outbound-24h"' + foldOpen + '><summary><span>24-hour rolling totals</span><span class="muted">partial 24h window on rotated log · live blocks shown above</span></summary><div class="outbound-fold-body"><h3>Outbound connections</h3>' + body + '</div></details></section>';
  }
  return '<section class="card outbound-card"><h3>Outbound connections</h3>' + body + '</section>';
}

// Must match BLOCKED_HOUR_LIMIT and BLOCKED_REPEAT_LIMIT in principal-policy/posture.ts.
const BLOCKED_HOUR_LIMIT = 5 * OUTBOUND_DESTINATION_LIMIT; // Five screens of ten primary blocks.
const BLOCKED_REPEAT_LIMIT = OUTBOUND_DESTINATION_LIMIT; // One screen of summaries.

function blockedActivityReason(d, panel) {
  // Must match the count gate table and BlockedActivity in principal-policy/posture.ts and the cap in panel-producer.ts.
  // A slow or missing read says nothing about the chain, so it is named before any integrity reason.
  if (!d || !panel || panel.state !== "fresh") return "audit check not current";
  if ((d.chain_verdict !== "verified" && d.chain_verdict !== "verified_suffix_only") ||
      (d.chain_verdict === "verified" && d.chain_verified !== true)) return "chain not verified";
  if (!auditChainCheckCurrent(d, panel)) return "audit check not current";
  const a = d.blocked_activity;
  if (!a) return "count not served";
  if (a.unavailable_reason) return a.unavailable_reason;
  if (!Number.isFinite(parseEvidenceTimestamp(a.today_start)) || !Number.isFinite(parseEvidenceTimestamp(a.as_of)) ||
      typeof a.time_zone !== "string" || [a.counted_since, a.hour_counted_since].some(function (since) { return since !== null && !Number.isFinite(parseEvidenceTimestamp(since)); })) return "window not stated";
  // Missing values never earn zero, even when a previous server version served a complete rolling window.
  if (!servedCount(a.today) || !servedCount(a.hour) || !servedCount(a.hour_left_out)) return "count not served";
  return null;
}

function blockedActivityDay(a) {
  // The machine's midnight is spelled out only when this browser's own midnight can be a different instant.
  if (Intl.DateTimeFormat().resolvedOptions().timeZone === a.time_zone) return "";
  try { return "Today starts " + new Date(a.today_start).toLocaleString(undefined, { timeZone: a.time_zone }) + " (" + a.time_zone + "); "; }
  // A zone this browser cannot name costs only the zone: the instant is known, so it is shown in the browser's own time.
  catch { return "Today starts " + shortTime(a.today_start) + " in this browser's time; "; }
}

function blockedActivityPeriod(a, since) {
  return (since ? "counted from the records kept since " + shortTime(since) + "; " : "") +
    "as of " + shortTime(a.as_of) + (a.basis === "channel" ? "; these rows are not individually signed" : "");
}

function olderRepeatReports(a) {
  return servedCount(a.older_repeat_reports) && a.older_repeat_reports > 0
    ? a.older_repeat_reports + (a.older_repeat_reports === 1 ? " older repeat report is not counted" : " older repeat reports are not counted") : "";
}

function wallRepeats(count) {
  if (!servedCount(count)) return "Repeat count not served";
  return count === 0 ? "" : "and " + count + (count === 1 ? " repeat" : " repeats") + " reported by the wall, not individually signed";
}

function renderBlockedToday(d, panel) {
  const reason = blockedActivityReason(d, panel);
  const a = d && d.blocked_activity;
  const zero = a && (a.repeats_today !== 0 || a.older_repeat_reports > 0) ? ""
    : a && a.counted_since ? "No blocks in the records kept since " + shortTime(a.counted_since) : "No blocks today";
  return overviewTile("Blocked today", reason ? overviewChip("unknown", "Not evaluated") : escHtml(a.today),
    reason ? escHtml(reason) : (a.today === 0 && zero ? escHtml(zero) + ". " : "") + escHtml(blockedActivityDay(a) + blockedActivityPeriod(a, a.counted_since)) +
      (wallRepeats(a.repeats_today) ? '<br>' + escHtml(wallRepeats(a.repeats_today)) : '') +
      (olderRepeatReports(a) ? '<br>' + escHtml(olderRepeatReports(a)) : ''), "#enforcement");
}

function groupBlockedHourRows(hourRows) {
  const groups = [];
  const byKey = Object.create(null);
  hourRows.forEach(function (r, idx) {
    const label = r.destination === null ? "destination not recorded" : r.destination;
    const ts = parseEvidenceTimestamp(r.captured_at);
    let g = byKey[label];
    if (!g) {
      g = { label: label, count: 0, latestAt: r.captured_at, latestMs: ts, firstIndex: idx, ips: [], protocols: [], uids: [], pids: [], rules: [], times: [] };
      byKey[label] = g;
      groups.push(g);
    } else if (Number.isFinite(ts) && (!Number.isFinite(g.latestMs) || ts > g.latestMs)) {
      g.latestMs = ts;
      g.latestAt = r.captured_at;
    }
    g.count += 1;
    if (g.times.length < 12) g.times.push({ at: ts, text: shortTime(r.captured_at), idx: idx });
    if (typeof r.ip === "string" && r.ip && g.ips.indexOf(r.ip) < 0) g.ips.push(r.ip);
    if (typeof r.protocol === "string" && r.protocol && g.protocols.indexOf(r.protocol) < 0) g.protocols.push(r.protocol.toUpperCase());
    if (typeof r.uid === "number" && g.uids.indexOf(r.uid) < 0) g.uids.push(r.uid);
    if (typeof r.pid === "number" && g.pids.indexOf(r.pid) < 0) g.pids.push(r.pid);
    if (typeof r.rule_id === "string" && r.rule_id && g.rules.indexOf(r.rule_id) < 0) g.rules.push(r.rule_id);
  });
  groups.sort(function (a, b) {
    const am = Number.isFinite(a.latestMs) ? a.latestMs : -Infinity;
    const bm = Number.isFinite(b.latestMs) ? b.latestMs : -Infinity;
    return bm !== am ? bm - am : a.firstIndex - b.firstIndex;
  });
  groups.forEach(function (g) {
    g.times = g.times.sort(function (a, b) {
      const am = Number.isFinite(a.at) ? a.at : -Infinity;
      const bm = Number.isFinite(b.at) ? b.at : -Infinity;
      return bm !== am ? bm - am : a.idx - b.idx;
    }).map(function (t) { return t.text; });
  });
  return groups;
}

function renderBlockedInspectDrawer(g) {
  const ruleLine = g.rules.length
    ? 'Denied by policy rule <code>' + escHtml(g.rules.join(", ")) + '</code>'
    : 'No allow rule matched (not on the signed egress allowlist, or rule ID not recorded)';
  const hasNonTcp = g.protocols.some(function (p) { return p !== "TCP"; });
  const dropBasis = hasNonTcp
    ? "0 bytes (dropped by the OS kernel socket filter before transmission)"
    : "0 bytes (blocked in the OS kernel before TCP/TLS handshake)";
  const originParts = [];
  if (g.protocols.length) originParts.push('Protocol: <strong>' + escHtml(g.protocols.join(", ")) + '</strong>');
  if (g.ips.length) originParts.push('Resolved IP: <span class="mono">' + escHtml(g.ips.slice(0, 4).join(", ")) + (g.ips.length > 4 ? " (+" + (g.ips.length - 4) + ")" : "") + '</span>');
  if (g.uids.length) originParts.push('Origin UID: <span class="mono">' + escHtml(g.uids.join(", ")) + '</span>');
  if (g.pids.length) originParts.push('Process PID: <span class="mono">' + escHtml(g.pids.slice(0, 4).join(", ")) + (g.pids.length > 4 ? " (+" + (g.pids.length - 4) + ")" : "") + '</span>');
  const originHtml = originParts.length ? originParts.join(" · ") : "Kernel socket filter verdict (pre-handshake)";
  return '<tr class="blocked-inspect-row"><td colspan="4"><div class="blocked-inspect-box">' +
    '<div class="bi-line"><strong>Payload sent:</strong> ' + dropBasis + '</div>' +
    '<div class="bi-line"><strong>Why blocked:</strong> ' + ruleLine + '</div>' +
    '<div class="bi-line"><strong>Socket metadata:</strong> ' + originHtml + '</div>' +
    '<div class="bi-line muted"><strong>Captured attempts (' + escHtml(g.count) + '):</strong> ' + escHtml(g.times.join(", ")) + (g.count > g.times.length ? " …" : "") + '</div>' +
  '</div></td></tr>';
}

function renderBlockedActivity(d, panel) {
  const reason = blockedActivityReason(d, panel);
  const a = d && d.blocked_activity;
  const heading = '<section class="card blocked-hour"><div class="card-head-row"><h3>Blocked in the last hour</h3><a href="#enforcement">all outbound connections</a></div>';
  const withheld = function (why) { return heading + overviewChip("unknown", "Not evaluated") + ' <p>' + escHtml(why) + '</p></section>'; };
  if (reason) return withheld(reason);
  if (!Array.isArray(a.hour_rows) || a.hour_rows.length > BLOCKED_HOUR_LIMIT || a.hour_rows.length + a.hour_left_out !== a.hour ||
      !a.hour_rows.every(function (r) { return r && (r.destination === null || typeof r.destination === "string") && Number.isFinite(parseEvidenceTimestamp(r.captured_at)); })) return withheld("served destination values disagree");
  const groups = groupBlockedHourRows(a.hour_rows);
  const inspected = typeof state !== "undefined" && state && state.posture ? state.posture.inspectedBlockDest : null;
  const rows = groups.map(function (g) {
    const isOpen = inspected === g.label;
    const countCell = g.count > 1 ? '<span class="blocked-count-pill">&times;' + escHtml(g.count) + '</span>' : '<span class="muted">1</span>';
    return '<tr><td class="mono">' + escHtml(g.label) + '</td><td>' + countCell + '</td><td class="mono muted">' + escHtml(shortTime(g.latestAt)) + '</td>' +
      '<td class="actions"><button type="button" class="btn btn-sm" data-action="toggle-block-inspect" data-dest="' + escHtml(g.label) + '" aria-expanded="' + (isOpen ? "true" : "false") + '">' + (isOpen ? "Hide" : "Inspect") + '</button></td></tr>' +
      (isOpen ? renderBlockedInspectDrawer(g) : '');
  }).join("");
  const repeatSummaryText = wallRepeats(a.repeats_hour);
  let repeats = (olderRepeatReports(a) ? '<p class="muted">' + escHtml(olderRepeatReports(a)) + '</p>' : '');
  if (servedCount(a.repeats_hour) && servedCount(a.repeats_left_out) && Array.isArray(a.repeat_rows) &&
      a.repeat_rows.length <= BLOCKED_REPEAT_LIMIT && a.repeat_rows.every(function (r) { return r && servedCount(r.count) && r.count > 0 &&
        (r.destination === null || typeof r.destination === "string") && Number.isFinite(parseEvidenceTimestamp(r.last_at)); }) && a.repeat_rows.length) {
    const repeatTable = '<table class="overview-table repeat-table"><thead><tr><th>Address</th><th>Repeats</th><th>Last time</th></tr></thead><tbody>' +
      a.repeat_rows.map(function (r) { return '<tr><td class="mono">' + escHtml(r.destination === null ? "destination not recorded" : r.destination) + '</td><td>' + escHtml(r.count) + '</td><td class="mono muted">' + escHtml(shortTime(r.last_at)) + '</td></tr>'; }).join("") + '</tbody></table>' +
      (a.repeats_left_out > 0 ? '<p class="muted">' + escHtml(a.repeats_left_out) + ' more repeat rows left out</p>' : '');
    const repeatsOpen = typeof state !== "undefined" && state && state.posture && state.posture.openFolds && state.posture.openFolds["blocked-repeats"] ? " open" : "";
    repeats = '<details class="blocked-repeats-fold" data-fold-key="blocked-repeats"' + repeatsOpen + '><summary>' + escHtml(repeatSummaryText || (a.repeats_hour + " coalesced repeats")) + '</summary>' + repeatTable + '</details>' + repeats;
  } else if (repeatSummaryText) {
    repeats = '<p class="muted">' + escHtml(repeatSummaryText) + '</p>' + repeats;
  }
  const summaryMeta = (a.hour > 0 ? '<strong>' + escHtml(a.hour) + (a.hour === 1 ? ' block' : ' blocks') + '</strong> across ' + escHtml(groups.length) + (groups.length === 1 ? ' destination' : ' destinations') +
      (a.hour_left_out > 0 ? ' (newest ' + escHtml(a.hour_rows.length) + ' events grouped, ' + escHtml(a.hour_left_out) + ' left out)' : '') + ' · ' : '') +
      escHtml(blockedActivityPeriod(a, a.hour_counted_since));
  return heading + '<p class="muted">' + summaryMeta + '</p>' +
    (rows ? '<div class="overview-table-scroll"><table class="overview-table blocked-hour-table"><thead><tr><th>Destination</th><th>Attempts</th><th>Latest</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' :
      (a.repeats_hour !== 0 || a.older_repeat_reports > 0 ? '' : '<p>' + escHtml(a.hour_counted_since ? "No blocks in the records kept since " + shortTime(a.hour_counted_since) : "No blocks in the last hour") + '</p>')) + repeats + '</section>';
}

function postureEvidenceByAgent(home) {
  const map = Object.create(null);
  (home && home.agents || []).forEach(function (row) { if (row && row.agent_id) map[row.agent_id] = row; });
  return map;
}

// Must match PosturePanelStatus.reason in principal-policy/panel-producer.ts.
const POSTURE_PANEL_REASONS = ["budget_exceeded", "producer_failed", "never_completed", "upstream_unavailable", "observation_superseded"];
function posturePanelNote(home, id) {
  // Must match PosturePanelReason in principal-policy/panel-producer.ts and the HTML consumer copy tables.
  const reasons = { budget_exceeded: "Time budget exceeded", producer_failed: "Observation failed", never_completed: "No completed observation", upstream_unavailable: "Required evidence unavailable", observation_superseded: "Newer evidence is available" };
  const panel = home && home.panels && home.panels[id];
  if (!panel || panel.state === "fresh") return "";
  const note = panel.state === "unavailable" ? "Not available right now" : "Last checked " + durationLabelFromMs(panel.age_ms || 0) + " ago";
  // Must match PostureHome.producer_keys: unresolved copy never claims a configured key.
  const keyNote = id === "castle_wall" && home.producer_keys && home.producer_keys.message;
  return note + (panel.reason && reasons[panel.reason] ? ". " + reasons[panel.reason] : "") + (keyNote ? ". " + keyNote : "");
}
function posturePanelContent(home, id, html) {
  const note = posturePanelNote(home, id);
  const panel = home && home.panels && home.panels[id];
  return panel && panel.state === "unavailable" ? '<section class="card"><p>' + escHtml(note) + '</p></section>' :
    html + (note ? '<p class="muted">' + escHtml(note) + '</p>' : '');
}
function auditVerificationNote(home) {
  // Must match PostureHome.audit_verification in principal-policy/posture-home-types.ts.
  const count = home && home.audit_verification && home.audit_verification.verified_uncached_last_pass;
  return count > 0 ? '<p class="muted">' + escHtml(count) + ' more entries are checked in full on every pass</p>' : '';
}

function unprotectedHarnesses(home) {
  // An unavailable scan cannot establish an empty detected roster.
  if (home && home.panels && home.panels.unwrapped && home.panels.unwrapped.state === "unavailable") return null;
  return home && home.unwrapped && Array.isArray(home.unwrapped.unwrapped) ? home.unwrapped.unwrapped : null;
}

function oldestAge(items) {
  const times = items.map(function (i) { return parseEvidenceTimestamp(i.created_at || ""); }).filter(Number.isFinite);
  if (!times.length) return "oldest age Unknown";
  return "oldest " + durationLabelFromMs(Date.now() - Math.min.apply(null, times)) + " ago";
}

function overviewFirstRun(home) {
  const unwrapped = unprotectedHarnesses(home);
  const detectedHarnesses = Array.isArray(unwrapped) ? unwrapped : [];
  const reason = !Array.isArray(unwrapped)
    ? "Unprotected-harness list was not served"
    : detectedHarnesses.length
    ? String(detectedHarnesses.length) + " agent harness" + (detectedHarnesses.length === 1 ? "" : "es") + " detected, none protected"
    : "No harness was detected";
  return '<section class="overview-empty" data-overview-first-run="1">' +
    '<h2>No agents protected yet</h2>' +
    '<p>' + escHtml(sentenceCase(reason) + ". Evidence read " + (loadedSourceReadAge("/api/posture/home") || "is current only after the first check") + ".") + '</p>' +
    (detectedHarnesses.length ? '<p class="muted">' + escHtml(detectedHarnesses.map(function (u) { return u.harness || "unknown harness"; }).join(", ")) + '</p>' : '') +
    '<a class="btn btn-primary" href="#agents">Protect an agent</a>' +
  '</section>';
}

function overviewDecisionRow(item) {
  const textHtml = renderTemplateHtml(item.display_template_id, item.display_template_args, item.operation_truncated);
  const agentId = item.agent_id || "";
  const createdAt = parseEvidenceTimestamp(item.created_at || "");
  const wait = Number.isFinite(createdAt) ? durationLabelFromMs(Date.now() - createdAt) + " ago" : "Unknown";
  const tier = item.tier === "tier1" ? "Tier 1" : item.tier === "tier2" ? "Tier 2" : (item.tier ? "Tier " + String(item.tier) : "Tier unknown");
  // Invariant: inline decisions are a positive Tier 2 affordance only; every other served tier stays on the full Approvals path.
  const actions = item.tier === "tier2"
    ? '<div class="actions"><button class="btn btn-sm at-approve" data-action="inbox-approve" data-item-id="' + escHtml(item.item_id) + '"' + approvalDecisionDisabled() + '>Allow once</button>' +
      '<button class="btn btn-sm" data-action="inbox-deny" data-item-id="' + escHtml(item.item_id) + '"' + approvalDecisionDisabled(item, "deny") + '>Deny</button></div>' + renderDecisionInline(item)
    : '<a class="btn btn-sm" href="#approvals" data-overview-review="' + escHtml(item.item_id) + '">Review in Approvals</a>';
  const agentCell = agentId
    ? '<a href="#agent-detail" data-action="open-agent" data-agent-id="' + escHtml(agentId) + '">' + escHtml(agentId) + '</a>'
    : '<span>agent not named</span>';
  return '<tr><td class="overview-tier"><span class="mono">' + escHtml(tier) + '</span></td><td>' + agentCell + '</td>' +
    '<td class="mono">' + (item.operation_category ? approvalOperationHtml(item) : escHtml("approval")) + '</td><td>' + textHtml + '</td><td class="mono">' + escHtml(wait) + '</td><td>' + actions + '</td></tr>';
}

function renderOverviewDecisionQueue() {
  if (!sourceLoaded(HUB + "/inbox")) {
    return '<section class="card"><div class="card-head-row"><h3>Needs your decision <span class="count-age">Not evaluated</span></h3></div>' +
      '<div class="overview-empty"><h3>Approvals Unknown</h3><p>' + escHtml(sentenceCase(overviewSourceReason(HUB + "/inbox", "approval queue"))) + '.</p><button class="btn" data-action="retry-panel" data-read="' + HUB + "/inbox" + '">Retry</button></div></section>';
  }
  if (state.inboxRedacted) {
    return '<section class="card"><div class="card-head-row"><h3>Needs your decision <span class="count-age">Unknown</span></h3></div>' +
      '<div class="overview-empty"><h3>Approvals hidden</h3><p>Approval queue is hidden until you paste the operator token. Pending count: ' + escHtml(state.inboxRedactedCount) + '.</p><a class="btn" href="#approvals">Open Approvals</a></div></section>';
  }
  const all = heldApprovalItems(null).slice().sort(function (a, b) {
    return (parseEvidenceTimestamp(a.created_at || "") || 0) - (parseEvidenceTimestamp(b.created_at || "") || 0);
  });
  const shown = all.slice(0, OVERVIEW_DECISION_LIMIT);
  const evidence = approvalQueueEvidence();
  if (!all.length) {
    // The same evidence bound as Approvals prevents a full or unrecognized page from claiming an empty queue.
    if (!evidence.earned) return '<section class="card"><div class="card-head-row"><h3>Needs your decision <span class="count-age">queue read ' + escHtml(sourceReadAge(HUB + "/inbox") || "now") + '</span></h3></div>' + evidence.emptyHtml + evidence.warning + '<a class="btn" href="#approvals">Open Approvals</a></section>';
    return '<section class="card compact-decision-card"><div class="card-head-row"><h3>Needs your decision</h3><span class="muted">No approvals waiting · queue read ' + escHtml(sourceReadAge(HUB + "/inbox") || "now") + ' · <a href="#activity">Open Evidence</a></span></div>' + evidence.warning + '</section>';
  }
  // The card's recognized total covers only the served page, so a full page cannot present it as exact.
  return '<section class="card"><div class="card-head-row"><h3>Needs your decision <span class="count-age">showing ' + escHtml(shown.length) + ' of ' + escHtml(all.length) + (evidence.full ? '+' : '') + ' · ' + escHtml(oldestAge(all)) + '</span></h3>' +
    '<a href="#approvals">all approvals</a></div><div class="overview-table-scroll"><table class="overview-table overview-table-decisions"><thead><tr><th>Tier</th><th>Agent</th><th>Operation</th><th>Why it asked</th><th>Waiting</th><th></th></tr></thead><tbody>' +
    // Recognized rows do not account for unknown tiers, so the card must retain their separate warning.
    shown.map(overviewDecisionRow).join("") + '</tbody></table></div>' + evidence.warning + '</section>';
}

function severityClass(level) {
  const v = String(level || "info").toLowerCase();
  if (v === "critical" || v === "high" || v === "medium" || v === "low") return v;
  return "info";
}
function severityRank(level) {
  const sev = severityClass(level);
  return sev === "critical" ? 0 : sev === "high" ? 1 : sev === "medium" ? 2 : sev === "low" ? 3 : 4;
}

function agentBudgetText(agent) {
  const summary = agent && agent.budget_summary;
  // Only a completed summary with neither bucket proves that no budget was configured.
  if (!sourceLoaded(HUB + "/agents") || !summary || typeof summary !== "object" || Array.isArray(summary)) return "Budget could not be read";
  const buckets = [["daily", summary.daily], ["monthly", summary.monthly]].filter(function (entry) { return entry[1] !== undefined; });
  if (!buckets.length) return "No budget set";
  if (buckets.some(function (entry) { const bucket = entry[1]; return !bucket || !Number.isFinite(bucket.used) || !Number.isFinite(bucket.cap) || typeof bucket.unit !== "string"; })) return "Budget could not be read";
  return buckets.map(function (entry) { const bucket = entry[1]; return String(bucket.used) + " of " + String(bucket.cap) + " " + bucket.unit + " " + entry[0]; }).join(" · ");
}

function agentStateChip(agent) {
  const lifecycle = agentLifecycle(agent);
  return overviewChip(lifecycle.tone, lifecycle.label.toUpperCase());
}

function agentVerdictChip(verdict) {
  // The good tone is read from the verdict alone, so a word can never carry a green the verdict did not earn.
  return overviewChip(verdict.green ? "good" : verdict.word === "NOT PROTECTED" ? "bad" : "unknown", verdict.word);
}
function agentEnforcementChip(agent) { return agentVerdictChip(agentVerdictNow(agent)); }
// The chip and its reason come from one verdict, so the word and the sentence describe the same instant.
function agentEnforcementCell(agent) {
  const verdict = agentVerdictNow(agent);
  return agentVerdictChip(verdict) + ' <div class="cell-sub muted">' + agentVerdictSentenceHtml(verdict) + '</div>';
}

function formatOwnerCellHtml(owner) {
  if (!owner) return escHtml("No owner set");
  if (/^[0-9a-f]{32}$/.test(owner)) {
    return '<span class="mono" title="' + escHtml(owner) + '">' + escHtml(owner.slice(0, 8) + "…" + owner.slice(-4)) + '</span>';
  }
  return escHtml(owner);
}

function latestAgentActivityText(agent) {
  const rosterMs = agent && agent.last_activity_at ? parseEvidenceTimestamp(agent.last_activity_at) : NaN;
  const verdict = agentVerdictNow(agent);
  const wallMs = verdict && Number.isFinite(verdict.evidenceAt) ? verdict.evidenceAt : NaN;
  const bestMs = Number.isFinite(rosterMs) && Number.isFinite(wallMs)
    ? Math.max(rosterMs, wallMs)
    : Number.isFinite(wallMs) ? wallMs : rosterMs;
  return Number.isFinite(bestMs) ? relTimeFromIso(new Date(bestMs).toISOString()) : "no activity reported";
}

function renderOverviewAgentsTable(agents, limit, offset) {
  const roster = agents || state.agents;
  const pageLimit = limit || OVERVIEW_AGENT_LIMIT;
  if (!sourceLoaded(HUB + "/agents")) {
    return '<section class="card"><div class="card-head-row"><h3>Agents <span class="count-age">Not evaluated</span></h3></div><div class="overview-empty"><h3>Agent roster Unknown</h3><p>' + escHtml(overviewSourceReason(HUB + "/agents", "agent roster")) + '.</p><button class="btn" data-action="retry-panel" data-read="' + HUB + "/agents" + '">Retry</button></div></section>';
  }
  const shown = roster.slice(offset || 0, (offset || 0) + pageLimit);
  const rows = shown.map(function (a) {
    const template = a.channel_template_id || "No template";
    const policyAge = loadedSourceReadAge(HUB + "/policies");
    return '<tr><td><a href="#agent-detail" data-action="open-agent" data-agent-id="' + escHtml(a.agent_id) + '">' + escHtml(a.agent_id) + '</a></td>' +
      '<td>' + formatOwnerCellHtml(a.identity_id) + '</td><td>' + escHtml(a.harness || "Unknown") + '</td><td>' + escHtml(template) + '</td>' +
      '<td class="mono"><a href="#agent-detail" data-action="open-agent" data-agent-id="' + escHtml(a.agent_id) + '">View reach</a> <div class="cell-sub muted">' + escHtml((a.policy_id || "policy Unknown") + (policyAge ? " · policy read " + policyAge : "")) + '</div></td>' +
      '<td>' + agentEnforcementCell(a) + '</td><td>' + agentStateChip(a) + '</td><td>' + escHtml(agentBudgetText(a)) + '</td><td class="mono muted">' + escHtml(latestAgentActivityText(a)) + '</td></tr>';
  }).join("");
  return '<section class="card"><div class="card-head-row"><h3>Agents <span class="n">showing ' + escHtml(shown.length) + ' of ' + escHtml(roster.length) + ' · <a href="#agents">all agents</a></span></h3><span class="count-age">Reach (allowed of requested)' + (loadedSourceReadAge(HUB + "/policies") ? ' · policy read ' + escHtml(loadedSourceReadAge(HUB + "/policies")) : '') + '</span></div>' +
    '<div class="overview-table-scroll"><table class="overview-table overview-table-agents"><thead><tr><th>Agent</th><th>Owner</th><th>Harness</th><th>Policy template</th><th>Reach (allowed of requested)</th><th>Enforcement</th><th>State</th><th>Budget</th><th>Last activity</th></tr></thead><tbody>' + rows + '</tbody></table></div></section>';
}`;
