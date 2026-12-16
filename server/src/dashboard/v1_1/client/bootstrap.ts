import { AUDIT_CHAIN_VERIFIED_MAX_AGE_MS, DASHBOARD_CLIENT_MODE_NOT_SERVED_ERROR, DASHBOARD_CLIENT_MODE_NOT_SERVED_MESSAGE, DASHBOARD_CLIENT_MODE_NOT_SERVED_MODE, DASHBOARD_CLIENT_MODE_NOT_SERVED_STATUS, LIVENESS_BADGE_FN_SOURCE, LIVENESS_SCHEDULE_FN_SOURCE, POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE } from "./contracts.js";

/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`
"use strict";
// Must match LIVENESS_SCHEDULE_FN_SOURCE in castle-wall/liveness/browser-contract.ts.
// Must match LIVENESS_BADGE_FN_SOURCE in principal-policy/posture.ts.
${LIVENESS_BADGE_FN_SOURCE}
${LIVENESS_SCHEDULE_FN_SOURCE}
const livenessDisplay = mountLivenessDisplay();

// Must match parseIsoInstantWithOffset in server/src/core/time.ts: dashboard
// freshness is a protection claim, so offset-less or normalised timestamps
// fail toward stale/unknown instead of borrowing the browser's local zone.
${POSTURE_AUDIT_TIMESTAMP_PARSER_SOURCE}

// ── Config ─────────────────────────────────────────────────────────────
const cfgEl = document.getElementById("dashboard-config");
const config = cfgEl ? JSON.parse(cfgEl.textContent || "{}") : {};
const HUB = config.hubApiBase || "/api/hub";
const POLICY = "/api/policy";
const INBOX_PREFS = "/api/inbox/unified/prefs";
const STREAM = config.streamUrl || "/api/stream";
let TOKEN = config.authToken || sessionStorage.getItem("authToken") || "";
const SANCTUARY_VERSION = config.sanctuaryVersion || "";
const SESSION_KEY = "sanctuary-v11-sidebar";
const URL_SESSION = (function () {
  try { return new URLSearchParams(location.search || "").get("session") || ""; }
  catch (_e) { return ""; }
})();
// The top-bar seal is the strongest visible protection claim on the page.
// It must be backed by evidence, not just the backend arm-state label. Ten
// minutes is only an upper bound here; if the payload supplies a smaller
// window, the smaller window wins. Missing, malformed, or non-positive
// freshness windows are unknown, never silently widened to this maximum.
const SEAL_FRESHNESS_MAX_MS = ${AUDIT_CHAIN_VERIFIED_MAX_AGE_MS};
// Must match AUDIT_CHAIN_VERIFIED_MAX_AGE_MS in posture-home-types.ts and both posture HTML renderers.
// Must match windowEnd in buildAuditDigest (principal-policy/posture.ts): the verdict and window end share a build.
const AUDIT_CHAIN_VERIFIED_MAX_AGE_MS = SEAL_FRESHNESS_MAX_MS;
const sealFreshnessTimers = new Map();
let homeFreshnessTimer = null;
let homeFreshnessAt = null; // The wall-clock moment homeFreshnessTimer is due, so a wake from sleep can tell it was missed.
let homeProofsDrawn = 0; // How many agents' proofs stood when that timer was set, counted on the server's clock.
// One five-second interaction budget bounds a read, including its JSON body.
// Preferences are optional and get the same budget; neither gates startup.
// Must match DASHBOARD_CLIENT_READ_DEADLINE_MS in server/src/dashboard/read-response.ts.
const DASHBOARD_MILLISECONDS_PER_SECOND = 1000;
const DASHBOARD_READ_DEADLINE_SECONDS = 5;
// Must match historyWaitMs in hub/hub-service.ts: the inbox history wait is one twentieth of this five-second deadline.
// Must match PROTECTIVE_RECORD_WAIT_MS and GRANT_RECORD_DEADLINE_MS in principal-policy/decision-audit.ts: one fifth and twice this read deadline.
// Must match DEADLINE in test/dashboard/overview-review.test.ts and test/dashboard/overview-decisions.test.ts.
const DASHBOARD_READ_DEADLINE_MS = DASHBOARD_READ_DEADLINE_SECONDS * DASHBOARD_MILLISECONDS_PER_SECOND;
// Twenty reads in the ten-minute seal window keep each visible source within thirty seconds.
const STEADY_REFETCH_INTERVAL_DIVISOR = 20;
const DASHBOARD_STEADY_REFETCH_INTERVAL_MS = SEAL_FRESHNESS_MAX_MS / STEADY_REFETCH_INTERVAL_DIVISOR;
// Recheck occupied slots once per second; completions reschedule their own due time.
const DASHBOARD_STEADY_REFETCH_RETRY_MS = DASHBOARD_MILLISECONDS_PER_SECOND;
// Nine idle durations plus one read duration limit slow-source occupancy to one tenth.
const DASHBOARD_STEADY_IDLE_MULTIPLIER = 9;
// A read that carries a proof of protection is repeated this long before the proof ends, so a healthy agent never shows an
// ended proof between reads: one read deadline to reach the front of the queue and one for the read itself.
const AGENT_PROOF_REREAD_LEAD_MS = DASHBOARD_READ_DEADLINE_MS * 2;
// However slow the read or short the proof, the server rests this long between these reads. A read ends within one deadline,
// so they occupy at most a third of its time; the idle multiplier above would let a three-second read outlast a proof.
const AGENT_PROOF_REREAD_MIN_IDLE_MS = DASHBOARD_READ_DEADLINE_MS * 2;
const SEAL_REREAD_MIN_INTERVAL_DIVISOR = 20;
// 20 = at most one automatic seal re-read per source per 30 s of the 10-minute
// SEAL_FRESHNESS_MAX_MS window (10m / 20 = 30 s); the 5 s read deadline is added so a
// re-read is never issued while the previous one may still be in flight. Bound: one read
// per 35 s per source even when evidence arrives at its window edge. Trade-off: a payload
// with under 35 s of window left shows Attention until the floored re-read lands.
const DASHBOARD_SEAL_REREAD_MIN_INTERVAL_MS = (SEAL_FRESHNESS_MAX_MS / SEAL_REREAD_MIN_INTERVAL_DIVISOR) + DASHBOARD_READ_DEADLINE_MS;
const SEAL_FRESHNESS_BOUNDARY_OFFSET_MS = 1; // One millisecond moves past the inclusive freshness boundary.
const INBOX_PREFS_DEADLINE_MS = DASHBOARD_READ_DEADLINE_MS;
const pendingReads = new Map();
// Must match DASHBOARD_CLIENT_MODE_NOT_SERVED_* exports in
// server/src/dashboard/v1_1/client.ts, which tests pin to
// server/src/dashboard/standalone-mode-signal.ts. This is a positive server
// signal, distinct from a bare 404, so optional standalone panels render as
// unavailable without a Retry button.
const DASHBOARD_MODE_NOT_SERVED_STATUS = ${DASHBOARD_CLIENT_MODE_NOT_SERVED_STATUS};
const DASHBOARD_MODE_NOT_SERVED_ERROR = ${JSON.stringify(DASHBOARD_CLIENT_MODE_NOT_SERVED_ERROR)};
const DASHBOARD_MODE_NOT_SERVED_MODE = ${JSON.stringify(DASHBOARD_CLIENT_MODE_NOT_SERVED_MODE)};
const DASHBOARD_MODE_NOT_SERVED_MESSAGE = ${JSON.stringify(DASHBOARD_CLIENT_MODE_NOT_SERVED_MESSAGE)};
// Invariant: every panel tracks one explicit read state per source; only
// state_LOADED may render a count, checked empty list, clear, configured or
// protective status, including while a steady read has refreshing=true and retains
// the loaded snapshot. UNREAD/LOADING/FAILED render Unknown with a labeled Retry;
// state_NOT_SERVED renders the positive standalone-mode signal with no Retry.
// Protection additionally requires fresh evidence. Fixed sources never evict.
const sourceReads = new Map([
  INBOX_PREFS, HUB + "/agents", HUB + "/inbox", HUB + "/activity",
  "/api/posture/evidence", "/api/posture/hermes-memory",
  HUB + "/policies", HUB + "/activity?category=privacy", HUB + "/activity?category=handoff", POLICY + "/current",
  "/api/sovereignty", "/api/posture/home", "/api/fleet/roster",
].map(function (path) { return [readKey(path), { state: "state_UNREAD", refreshing: false, error: null, failures: 0, nextReadAt: 0, revision: 0, lastReadAt: 0 }]; }));
const READ_BACKOFF_MAX_MS = 60 * 1000; // At most one automatic retry per minute after repeated failures.
function readKey(url) {
  const parsed = new URL(url, location.origin);
  parsed.searchParams.delete("_t"); parsed.searchParams.delete("session");
  if (parsed.pathname === "/api/posture/hermes-memory") parsed.searchParams.delete("retry");
  // Filter changes share one bounded read slot; queuePanel invalidates the old revision.
  if (parsed.pathname === "/api/posture/evidence") {
    ["agent", "since", "operation_type", "layer", "result", "limit"].forEach(function (key) {
      parsed.searchParams.delete(key);
    });
  }
  return parsed.origin + parsed.pathname + parsed.search;
}
function sourceRead(path) { return sourceReads.get(readKey(path)); }
let liveUpdatesStopped = false;
function sourceLoaded(path) { const read = sourceRead(path); return !liveUpdatesStopped && !!read && read.state === "state_LOADED"; }
function sourceNotServed(path) { const read = sourceRead(path); return !liveUpdatesStopped && !!read && read.state === "state_NOT_SERVED"; }
function failSource(path, error) {
  const read = sourceRead(path);
  if (!read) return;
  read.state = "state_FAILED";
  read.error = error.message || "The latest result is unavailable.";
  read.failures = Math.min(read.failures + 1, 5); // Five doublings already reach the one-minute ceiling.
  // Failed steady sources still owe a thirty-second retry; slow transport occupancy is bounded separately.
  const backoffCap = STEADY_READ_PATHS.some(function (candidate) { return readKey(candidate) === readKey(path); }) ? DASHBOARD_STEADY_REFETCH_INTERVAL_MS : READ_BACKOFF_MAX_MS;
  read.nextReadAt = steadyNow() + Math.min(backoffCap, DASHBOARD_READ_DEADLINE_MS * Math.pow(2, read.failures - 1));
  clearSealFreshnessTimer(path);
}
function markSourceNotServed(path) {
  const read = sourceRead(path);
  if (!read) return;
  read.state = "state_NOT_SERVED";
  read.error = DASHBOARD_MODE_NOT_SERVED_MESSAGE;
  read.failures = 0;
  read.nextReadAt = 0;
  read.status = null;
  clearSealFreshnessTimer(path);
}
function isDashboardModeNotServedResponse(status, body) {
  return !!body &&
    body.ok === false &&
    body.error === DASHBOARD_MODE_NOT_SERVED_ERROR &&
    body.mode === DASHBOARD_MODE_NOT_SERVED_MODE &&
    body.unavailable === true &&
    body.message === DASHBOARD_MODE_NOT_SERVED_MESSAGE;
}
function mfpOptionalText(value) { return value == null || typeof value === "string"; }
function validateReadBody(key, body) {
  const data = body && body.data;
  const arrayFields = [
    [HUB + "/agents", "agents"], [HUB + "/inbox", "items"],
    [HUB + "/activity", "entries"], [HUB + "/activity?category=privacy", "entries"],
    [HUB + "/activity?category=handoff", "entries"], [HUB + "/policies", "policies"],
  ];
  if (key === readKey("/api/fleet/roster") && (!body || typeof body.available !== "boolean" || !Array.isArray(body.nodes) || !body.nodes.every(function (node) {
    return node && typeof node.node_id === "string" && mfpOptionalText(node.label) && mfpOptionalText(node.trust_state) &&
      // The roster's evaluator reports this node's trust; a mistyped flag cannot establish evaluability.
      (node.trust_evaluable === undefined || typeof node.trust_evaluable === "boolean") &&
      mfpOptionalText(node.reach) && mfpOptionalText(node.last_sync_received_at) &&
      (node.policy == null || (typeof node.policy === "object" && mfpOptionalText(node.policy.drift_state)));
  }))) return false;
  const array = arrayFields.find(function (entry) { return readKey(entry[0]) === key; });
  if (array && !(array[1] === "items" && isPendingApprovalsRedactedMarker(data)) && (!data || !Array.isArray(data[array[1]]))) return false;
  if ([ POLICY + "/current"].some(function (path) { return readKey(path) === key; }) && (!data || typeof data !== "object" || Array.isArray(data))) return false;
  if (key === readKey("/api/posture/home") && (!body.castle_wall || !Array.isArray(body.agents) || !body.digest)) return false;
  if (key === readKey("/api/posture/home") && body.panels !== undefined && (!body.panels || typeof body.panels !== "object" || Array.isArray(body.panels))) return false;
  if (key === readKey("/api/posture/evidence") && (!Array.isArray(body.entries) || !Array.isArray(body.integrity_findings))) return false;
  if (key === readKey("/api/sovereignty") && (!body.live_enforcement || typeof body.live_enforcement !== "object")) return false;
  return true;
}

// ── State ──────────────────────────────────────────────────────────────
const state = {
  // Posture-first landing (S2, 2026-07-18): the SPA opens on the posture
  // Overview board ("How safe you are right now"), not the concierge. Talk
  // stays fully reachable at the frozen "dashboard" route via the Assist nav.
  route: "posture",
  mfp: { roster: null, findings: [], totals: { roster: 0, findings: 0, policy: 0 }, findingId: null, folds: { "auto-trigger": false, }, pages: { roster: 0, findings: 0, policy: 0, bindings: 0, rules: 0, recommendations: 0, toolTraps: 0, credentialTraps: 0 } },
  agents: [],
  agentInventory: { status: "", harness: "", sort: "name", page: 0 },
  agentTab: "overview",
  agentReach: { state: "state_UNREAD", agentId: null, data: null, readAt: 0 },
  inbox: [],
  decisionHistory: null,
  inboxRedacted: false,
  inboxRedactedCount: 0,
  inboxOps: {
    selected: {},
    filters: { search: "", source: "", severity: "", agent: "", from: "", to: "" },
    snoozeDialog: null
  },
  approvals: {
    selectedId: null,
    alwaysAllow: false,
    confirmingTier1Id: null,
    cancelledTier1Id: null,
    inFlightItemId: null,
    // One retained decision result for every inbox decision, and the lock that is its in-flight form.
    // Both are owned by the decision-result section below (state_ADMITTEDDecision through state_RELEASEDDecision).
    lock: null,
    result: null,
    filters: { state: "all", agent: "", tier: "both", category: "" }
  },
  activity: [],
  evidence: {
    hermesMemory: { view: null, openRowKey: null, passageCache: {} },
    view: null,
    filters: { query: "", layer: "", agent: "", event: "", result: "", from: "" },
    selectedIndex: 0
  },
  policies: [],
  // Tunability UX: plain-English view of the LIVE Principal Policy, fetched
  // from the operator-bearer-gated GET /api/policy/current. null until first
  // load; loadError carries a truthful failure message. Read-only surface.
  policyView: { view: null, loadError: null, loading: false },
  templateBinding: { agentId: null, selectedTemplateId: null, pendingItemId: null, error: null },
  privacyEvents: [],
  handoffEvents: [],
  topbarPills: { deployment: "unavailable", mode: "unavailable" },
  // Wave 1 (2026-06-30): which protected agent the operator is steering.
  // null means "All agents" (fortress-wide). Scopes the approvals queue +
  // ambient posture readout. The conversation spine is fortress-wide today
  // (the concierge reads fortress state), so the scope label is shown but
  // the concierge thread is not re-queried per agent in wave 1.
  agentScope: { selectedAgentId: null, switcherOpen: false },
  search: { query: "", open: false },
  timeRange: "all",
  // Wave 1: HONEST posture from the evidence-gated /api/sovereignty verdict
  // (#828). castleWallArmState drives the seal color; NEVER green-on-presence.
  // null until first load; load failure leaves it null and the seal reads
  // "Unknown / Attention", never a fabricated "Protected".
  //
  // home / homeError (2026-06-30 one-surface fold): the full posture-home
  // payload from GET /api/posture/home (today's story, anomaly
  // findings, per-agent rows). Reuses the EXISTING posture data endpoint - the
  // Posture screen folded into this single surface renders from this, and links
  // out to the per-agent drill-down (/posture/agent/:id) and the evidence view
  // (/posture/evidence).
  posture: { data: null, error: null, sealOpen: false, home: null, homeError: null, inspectedBlockDest: null, openFolds: {}, openHelpTips: {}, lastVerifiedBlockedActivity: null },
  tier1: {
    lockdown: { state: "idle", inboxItemId: null }
  },
  exitDrill: { step: 1, inboxItemId: null, bundleResult: null },
  selectedAgentId: null,
  seenEventIds: new Set(),
  sidebarCollapsed: sessionStorage.getItem(SESSION_KEY) === "1",
  // WP-V1.2-4: operator chat surfaces. Concierge is fortress-wide; direct-
  // agent is per-agent. v1.2.x click-to-chat opens the session
  // synchronously on click (the click IS the affirmative action; no
  // separate approval ask). Composer text is held module-local
  // so input keystrokes do NOT trigger re-render (the input listener mirrors
  // value into state without rerender; send handler reads from state).
  chat: {
    inspect: {
      // panelByAgentId: keyed by agent_id, the most recently fetched
      // inspect-panel response (recent_activity + pending_approvals +
      // policy_summary + opened_at). The panel is read-only; no
      // streaming updates. The dashboard re-fetches on click.
      panelByAgentId: {},
      // openingAgentId: agent id whose inspect-open round-trip is in
      // flight. Set during onAgentInspectOpen so the CTA hides on click;
      // cleared in the finally branch.
      openingAgentId: null,
      error: null
    }
  }
};

// ── Helpers ────────────────────────────────────────────────────────────
function escHtml(v) {
  if (v == null) return "";
  return String(v).replace(/[&<>"']/g, function (c) {
    return ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#039;"})[c];
  });
}

// Characters that can hide, disguise or reorder displayed text: every control (Cc), format (Cf: bidi embeddings,
// overrides and isolates, zero-width marks, interlinear annotation marks, supplementary tag characters), lone
// surrogate (Cs), line separator (Zl) and paragraph separator (Zp) code point, plus the visibly blank combining
// grapheme joiner, Hangul fillers and variation selectors. Must match HELD_SUBJECT_HIDDEN_CHARS in templates.ts.
const HELD_SUBJECT_HIDDEN_CHARS = /\p{Cc}|\p{Cf}|\p{Cs}|\p{Zl}|\p{Zp}|\u034f|\u115f|\u1160|\u3164|\uffa0|[\ufe00-\ufe0f]|[\u{e0100}-\u{e01ef}]/gu;
// The last code point a four-digit \uXXXX escape can name; anything above it is written \u{XXXXX}. Must match
// LAST_FOUR_DIGIT_ESCAPE_CODE_POINT in templates.ts.
const LAST_FOUR_DIGIT_ESCAPE_CODE_POINT = 0xffff;

// An untrusted identifier (a held operation name, a namespace, a counterparty DID) as visible data: JSON-quoted so
// its own quotes and backslashes are escaped, and every hidden or reordering character shown as a visible escape.
// Must match heldSubjectText in templates.ts, which writes the same text into server-rendered sentences.
function heldSubjectText(value) {
  return JSON.stringify(String(value)).replace(HELD_SUBJECT_HIDDEN_CHARS, heldSubjectEscape);
}
// One hidden or reordering character as its visible escape: four hex digits, or the braced form above that range.
function heldSubjectEscape(c) {
  const codePoint = c.codePointAt(0);
  return codePoint > LAST_FOUR_DIGIT_ESCAPE_CODE_POINT
    ? "\\u{" + codePoint.toString(16) + "}"
    : "\\u" + ("0000" + codePoint.toString(16)).slice(-4);
}

function heldSubjectHtml(value, truncated) {
  return '<code class="held-subject" data-held-subject="1">' + escHtml(heldSubjectText(value)) + '</code>' + (truncated ? " (shortened)" : "");
}

function escCssAttr(v) {
  return String(v || "").replace(/\\/g, "\\\\").replace(/"/g, '\\"');
}

function shortTime(iso) {
  if (!iso) return "";
  const d = new Date(iso);
  if (isNaN(d.getTime())) return iso;
  const month = d.toLocaleString("en-US", { month: "short" });
  const day = d.getDate();
  const hh = String(d.getHours()).padStart(2, "0");
  const mm = String(d.getMinutes()).padStart(2, "0");
  return month + " " + day + ", " + hh + ":" + mm;
}

function promptForOperatorToken() {
  if (!window.prompt) return false;
  const entered = window.prompt("Operator token required for this action.");
  if (!entered || !entered.trim()) return false;
  TOKEN = entered.trim();
  sessionStorage.setItem("authToken", TOKEN);
  return true;
}

// ── Operator token entry for refused reads ─────────────────────────────
// promptForOperatorToken above stays the only path for a refused mutation. A
// refused READ shows a notice in F with a Paste operator token control that
// opens the shell's token dialog; saving stores the token where TOKEN is read
// at boot (sessionStorage "authToken") and reloads the page, so every read,
// the stream session and the launch URL's read session restart from one
// state. Must match the operator-token-* ids in html.ts.
// 401 = the server's answer for a missing or unaccepted operator bearer; 403
// is a refusal of a held, accepted credential and a new token cannot fix it.
const OPERATOR_TOKEN_REFUSED_STATUS = 401;
// Every token the server mints is hex (randomBytes(...).toString("hex")) or base64url, and an operator-set
// SANCTUARY_DASHBOARD_AUTH_TOKEN travels in the same "Bearer <token>" header, so a usable token is one or more
// visible ASCII characters, 0x21 "!" through 0x7E "~": no space, no control character, nothing outside Latin-1. A
// value outside that set either cannot be put in a header at all (fetch throws before any request leaves) or is
// altered in transit, so it is refused at entry rather than stored.
const OPERATOR_TOKEN_SHAPE = /^[\x21-\x7E]+$/;
function operatorTokenSendable(token) { return typeof token === "string" && OPERATOR_TOKEN_SHAPE.test(token); }
function operatorTokenRefused() {
  // A source's status keeps its last failed answer until a read loads (readResponse resets it), so the notice
  // does not flicker while a trailing read is in flight, and leaves as soon as any read of that source succeeds.
  // A held token that could not be sent at all counts as refused too: no 401 can arrive for a request that never
  // left, and without this the notice would vanish exactly when a replacement is needed.
  let refused = !!TOKEN && !operatorTokenSendable(TOKEN);
  sourceReads.forEach(function (read) { if (read.status === OPERATOR_TOKEN_REFUSED_STATUS || read.tokenUnsendable === true) refused = true; });
  return refused;
}
// A bearer request whose header could not be built never reached the server; it reads as a refusal of the held
// token, never as an ordinary network failure, so the replacement notice stays available.
function unsendableTokenError() {
  const error = new Error("Operator access required: the operator token held in this tab cannot be sent.");
  error.operatorTokenUnsendable = true;
  return error;
}
const BEARER_PREFIX = "Bearer ";
function requestCarriesBearer(init) {
  const headers = init && init.headers;
  return !!headers && typeof headers === "object" && typeof headers.Authorization === "string" && headers.Authorization.indexOf(BEARER_PREFIX) === 0;
}
function headerRejected(init) {
  // Browsers report both an invalid header and an unreachable server as TypeError; rebuilding the headers on their
  // own tells the two apart, and with no Headers constructor the failure stays an ordinary read failure.
  if (typeof Headers !== "function") return false;
  try { new Headers(init.headers); return false; } catch (_e) { return true; }
}
let lastOperatorTokenEntryHtml = null;
function renderOperatorTokenEntry() {
  const host = document.getElementById("operator-token-entry");
  if (!host) return;
  // Static text only: the token itself is never written into the page, a URL, a log or the console.
  const html = !operatorTokenRefused() ? "" :
    '<div class="operator-token-entry" role="group" aria-labelledby="operator-token-entry-title"><p><strong id="operator-token-entry-title">Operator token needed.</strong> ' +
    (TOKEN && !operatorTokenSendable(TOKEN) ? "The operator token held in this tab contains characters that cannot be sent, so these screens stay Unknown."
      : TOKEN ? "The server did not accept the operator token held in this tab, so these screens stay Unknown."
      : "No operator token is held in this tab, so the server refused these reads and the screens stay Unknown.") +
    '</p><button type="button" class="btn btn-primary" data-action="operator-token-open" aria-haspopup="dialog">Paste operator token</button></div>';
  // Rewriting an unchanged notice would drop keyboard focus from its button on every background redraw.
  if (lastOperatorTokenEntryHtml === html) return;
  host.innerHTML = html;
  lastOperatorTokenEntryHtml = html;
}
function operatorTokenDialogParts() {
  return {
    dialog: document.getElementById("operator-token-dialog"),
    input: document.getElementById("operator-token-input"),
    error: document.getElementById("operator-token-error")
  };
}
function openOperatorTokenDialog() {
  const parts = operatorTokenDialogParts();
  if (!parts.dialog) return;
  if (parts.error) parts.error.hidden = true;
  if (parts.input) parts.input.value = "";
  if (typeof parts.dialog.showModal === "function") { if (!parts.dialog.open) parts.dialog.showModal(); }
  else parts.dialog.setAttribute("open", "");
  if (parts.input && typeof parts.input.focus === "function") parts.input.focus();
}
function closeOperatorTokenDialog() {
  const parts = operatorTokenDialogParts();
  // A cancelled entry must not leave a pasted token sitting in the field.
  if (parts.input) parts.input.value = "";
  if (!parts.dialog) return;
  if (typeof parts.dialog.close === "function") { if (parts.dialog.open) parts.dialog.close(); }
  else parts.dialog.removeAttribute("open");
}
function submitOperatorToken() {
  const parts = operatorTokenDialogParts();
  const entered = parts.input ? String(parts.input.value || "").trim() : "";
  // The field is emptied as soon as it is read, so the token is never retained in the page.
  if (parts.input) parts.input.value = "";
  // Shape is checked before storage, so a malformed paste never replaces the token already held for this tab.
  const problem = !entered ? "Paste the operator token first."
    : !operatorTokenSendable(entered) ? "That is not an operator token: a token is letters, digits and punctuation with no spaces. Copy it again from the token file and paste it here."
    : "";
  let stored = false;
  if (!problem) {
    try { sessionStorage.setItem("authToken", entered); stored = true; } catch (_e) { stored = false; }
  }
  if (!stored) {
    if (parts.error) {
      parts.error.textContent = problem || "This browser did not keep the token for this tab. Check that site storage is allowed, then try again.";
      parts.error.hidden = false;
    }
    if (parts.input && typeof parts.input.focus === "function") parts.input.focus();
    return;
  }
  TOKEN = entered;
  closeOperatorTokenDialog();
  // A reload re-reads every source and reopens the stream with the stored token; nothing about it enters the URL.
  location.reload();
}

function credentialedReadUrl(url, method) {
  // The launch URL's short-lived session may authenticate same-origin reads and
  // SSE only. Decisions continue to require the explicit operator bearer.
  if (String(method || "GET").toUpperCase() !== "GET" || !URL_SESSION) return url;
  try {
    const parsed = new URL(url, location.origin);
    if (parsed.origin !== location.origin) return url;
    // A freshly minted stream session from an explicit bearer is newer and
    // more specific than the launch URL's read session; never replace it.
    if (!parsed.searchParams.has("session")) parsed.searchParams.set("session", URL_SESSION);
    return parsed.pathname + parsed.search + parsed.hash;
  } catch (_e) { return url; }
}

// These three snapshot readers carry a per-source generation through transport and projection.
function beginMfpRead(path) {
  const source = sourceRead(path);
  source.generation = (source.generation || 0) + 1;
  return source.generation;
}
function currentMfpRead(path, generation) { return sourceRead(path).generation === generation; }
// For the three snapshot readers (fetchMfpRead and readPolicyView), every site that bumps the read's revision also sets
// its state (queuePanel to LOADING and queues the trailing read; a restart to UNREAD; a stop to FAILED), so this refusal
// means "not mine to publish", never a failed read. loadPanel also preserves that refusal for other panels.
function supersededByRefresh() {
  const error = new Error("A newer refresh is pending.");
  error.supersededByRefresh = true;
  return error;
}
// A rejected race cannot publish late bytes, even if a transport ignores abort.
// Only GETs use this helper; a mutation timeout must not imply it was undone.`;
