import { CARD_OPERATION_MAX_CHARS, EVIDENCE_CHAIN_VERDICTS, MEMORY_SAVE_AUDIT_OPERATIONS, MEMORY_SAVE_INTENT_OPERATIONS } from "./contracts.js";

/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`// ── Render: fortress column ───────────────────────────────────────────
function normalizeInboxPrefs(raw) {
  const source = raw && typeof raw === "object" ? raw : {};
  return {
    search: typeof source.search === "string" ? source.search : "",
    source: typeof source.source === "string" ? source.source : "",
    severity: typeof source.severity === "string" ? source.severity : "",
    agent: typeof source.agent === "string" ? source.agent : "",
    from: typeof source.from === "string" ? source.from : "",
    to: typeof source.to === "string" ? source.to : ""
  };
}

async function loadInboxPrefs() {
  const initialFilters = JSON.stringify(state.inboxOps.filters);
  try {
    const res = await readResponse(credentialedReadUrl(INBOX_PREFS, "GET"), {
      headers: TOKEN ? { "Authorization": "Bearer " + TOKEN } : {},
      cache: "no-store"
    }, INBOX_PREFS_DEADLINE_MS);
    if (!res.ok) return;
    const body = await res.json();
    // A delayed preference read must not overwrite filters the operator edited.
    if (JSON.stringify(state.inboxOps.filters) === initialFilters) {
      state.inboxOps.filters = normalizeInboxPrefs(body && body.data && body.data.filters);
    }
  } catch (_) {}
}

async function saveInboxPrefs() {
  try {
    await fetch(INBOX_PREFS, {
      method: "PUT",
      headers: Object.assign({ "Content-Type": "application/json" }, TOKEN ? { "Authorization": "Bearer " + TOKEN } : {}),
      cache: "no-store",
      body: JSON.stringify({ filters: normalizeInboxPrefs(state.inboxOps.filters) })
    });
  } catch (_) {}
}

function isPendingApprovalsRedactedMarker(value) {
  return !!(
    value &&
    value.pending_approvals_redacted === true &&
    typeof value.pending_approvals_count === "number"
  );
}

function setInboxRedacted(marker) {
  state.inboxRedacted = true;
  state.inboxRedactedCount = Math.max(0, marker.pending_approvals_count || 0);
  state.inbox = state.inbox.filter(function (i) {
    return i.kind !== "approval_pending";
  });
}

function applyInboxPayload(data) {
  // Must match listInboxWithHistory in hub/hub-service.ts and hub/api-router.ts: checked_at is the last completed check, started_at is the running check.
  state.decisionHistory = data && data.decision_history || null;
  // server_now must match the inbox envelope in hub/api-router.ts. Client wall-clock skew never decides expiry.
  const serverNow = parseEvidenceTimestamp(data && data.server_now);
  if (Number.isFinite(serverNow)) {
    approvalClockOffsetMs = serverNow - Date.now();
    approvalClockSample = { serverNow: Date.now() + approvalClockOffsetMs, tick: approvalMonotonicNow() };
  }
  if (isPendingApprovalsRedactedMarker(data)) {
    setInboxRedacted(data);
  } else {
    state.inboxRedacted = false;
    state.inboxRedactedCount = 0;
  }
  const confirmedTimeoutIds = new Set(state.inbox.filter(function (item) { return item.timeoutConfirmed; }).map(function (item) { return item.item_id; }));
  state.inbox = (data && data.items) || [];
  const result = state.approvals.result;
  if (result && result.status === "acknowledged" && result.recordingLine) {
    // Must match decision_attempt_id in contracts/v1.1/hub-events.ts: an older attempt's row never confirms this decision.
    const card = state.inbox.find(function (item) { return item.approval_audit_id === result.approvalId && item.decision === result.action && item.decision_attempt_id === result.attemptId; });
    if (card) {
      const line = card.decision_history && card.decision_history.source === "verified" ? (card.decision_history.not_applied ? " Recorded, but not applied." : " Recorded in your audit log.") : decisionRecordLine(card, result.action);
      result.message = result.message.replace(result.recordingLine, line);
      result.recordingLine = line;
      announceDecision(result);
    }
  }
  // An older in-flight read cannot erase a timeout frame already observed for a visible or retained selected hold.
  state.inbox.forEach(function (item) {
    if (confirmedTimeoutIds.has(item.item_id) || expiredApprovalSelection && expiredApprovalSelection.item_id === item.item_id && expiredApprovalSelection.timeoutConfirmed) item.timeoutConfirmed = true;
  });
}

function inboxOption(value, bucket) {
  const selected = (bucket === "severity" ? state.inboxOps.filters.severity : state.inboxOps.filters.source) === value;
  return '<option value="' + escHtml(value) + '"' + (selected ? ' selected' : '') + '>' + escHtml(value) + '</option>';
}

function inboxAgentOptions() {
  const seen = {};
  state.inbox.forEach(function (i) {
    if (i.agent_id) seen[i.agent_id] = true;
    if (i.display_template_args && i.display_template_args.agent_id) seen[i.display_template_args.agent_id] = true;
  });
  return Object.keys(seen).sort().map(function (agent) {
    return '<option value="' + escHtml(agent) + '"' + (state.inboxOps.filters.agent === agent ? ' selected' : '') + '>' + escHtml(agent) + '</option>';
  }).join("");
}

function filterInbox(items, ignoreTimeRange) {
  const f = state.inboxOps.filters;
  const q = f.search.trim().toLowerCase();
  const fromMs = f.from ? Date.parse(f.from + "T00:00:00.000Z") : null;
  const toMs = f.to ? Date.parse(f.to + "T23:59:59.999Z") : null;
  // The top-bar time range narrows the same list; like the date filters, an
  // item whose time does not parse is kept rather than silently dropped.
  const windowMs = ignoreTimeRange ? undefined : TIME_RANGE_MS[state.timeRange];
  const sinceMs = typeof windowMs === "number" ? Date.now() - windowMs : null;
  return items.filter(function (i) {
    const args = i.display_template_args || {};
    const agent = i.agent_id || args.agent_id || "";
    const severity = i.severity || args.severity || "";
    const source = i.source_class || i.kind || "";
    const when = Date.parse(i.created_at || i.observed_at || i.timestamp || "");
    const text = (renderTemplate(i.display_template_id, args) + " " + JSON.stringify(args)).toLowerCase();
    if (f.source && source !== f.source) return false;
    if (f.severity && severity !== f.severity) return false;
    if (f.agent && agent !== f.agent) return false;
    if (fromMs !== null && Number.isFinite(when) && when < fromMs) return false;
    if (toMs !== null && Number.isFinite(when) && when > toMs) return false;
    if (sinceMs !== null && Number.isFinite(when) && when < sinceMs) return false;
    if (q && text.indexOf(q) < 0) return false;
    return true;
  });
}

// Wave 1 (2026-06-30): the right rail is now a calm two-element column:
// the click-to-clear approvals queue + ambient posture. The heavy six-field
// inbox filter panel and the full multi-kind inbox moved OFF the rail to the
// Activity screen (renderActivityScreen); the rail holds only what is
// "waiting on you" plus an at-a-glance "how protected am I right now".
//
// SECURITY (HIGH, non-negotiable): each Approve/Deny tile issues the
// IDENTICAL operator-bearer-token-gated request the inbox path uses, by
// calling onInboxAction(itemId, action) -> api("/inbox/:id/approve|deny",
// {method:"POST"}). There is NO new approve path, NO loopback shortcut, NO
// token in served HTML (api() reads TOKEN from sessionStorage at runtime).
// A tokenless POST is rejected by the requireToken chokepoint in
// hub/api-router.ts (#823). See test/dashboard/v1_1/queue-approve-token-gate.test.ts.
function pendingApprovalItems() {
  // Pending Tier-1 approvals, scoped to the selected agent when one is
  // chosen. These are the only items the queue shows; everything else
  // (privacy events, budget warnings, blocked egress) lives on Evidence.
  return heldApprovalItems(state.agentScope.selectedAgentId);
}
// Every held operation, optionally narrowed to one agent. Called with null
// it is the fortress-wide denominator the waiting count is stated against.
function heldApprovalItems(scope) {
  return state.inbox.filter(function (i) {
    if (i.resolved) return false;
    if (i.kind !== "approval_pending") return false;
    if (i.tier !== "tier1" && i.tier !== "tier2" && !i.decision_history) return false;
    if (scope && !i.decision_history && (i.agent_id || "") !== scope) return false;
    return true;
  });
}

const AGENT_CONTROL_LABELS = {
  pause: "Pause",
  resume: "Resume",
  restart: "Restart",
  // Must match TIER1_BUTTON_COPY.lockdown.idle in status-mapping.ts; both renderers use this map.
  lockdown: "Lock down",
  lockdown_lift: "Restore network access",
  // Must match TIER1_BUTTON_COPY.unwrap.idle in status-mapping.ts; both renderers use this map.
  unwrap: "Remove protection",
  edit_policy: "Edit policy",
  identity_rotate: "Rotate identity"
};

function agentControlLabel(action) {
  return AGENT_CONTROL_LABELS[action] || "This control";
}

function renderAgentControlButtons(a, scoped) {
  // Must match projectAgentCapabilities in hub/hub-service.ts: a flag includes stored permission AND controller support.
  const c = a.capabilities || {};
  // Must match HUB_AGENT_CONTROL_ACTIONS in hub/constants.ts.
  const menuItems = [
    { action: "pause", enabled: !!c.can_pause },
    { action: "resume", enabled: !!c.can_resume },
    { action: "restart", enabled: !!c.can_restart },
    // "Lock down" is the top bar's verb; "Remove protection" is the
    // operator's word for the frozen "unwrap" action id, which stays
    // the wire name in data-action only.
    { action: "lockdown", enabled: !!c.can_lockdown, tier1: true },
    { action: "lockdown_lift", enabled: !!c.can_lockdown && a.status === "locked_down", tier1: true },
    { action: "unwrap", enabled: !!c.can_unwrap, tier1: true }
  ];
  const disabledTipByAction = {
    pause: "Sanctuary does not control this agent's process, so pause is not available.",
    resume: "Sanctuary does not control this agent's process, so resume is not available.",
    restart: "Sanctuary does not control this agent's process, so restart is not available.",
    lockdown: "This agent is not confined to a dedicated uid, so network lockdown is not available.",
    unwrap: "Removing protection from the dashboard is not available yet; an unsupported request is refused before any approval is queued."
  };
  return menuItems.map(function (mi) {
    const tip = mi.enabled
      ? (mi.tier1 ? "Tier 1: requires inbox approval." : "")
      : (disabledTipByAction[mi.action] || "");
    return '<button class="btn" data-action="agent-' + mi.action + '" data-agent-id="' + escHtml(a.agent_id) + '"' + (mi.enabled ? '' : ' disabled') + ' title="' + escHtml(tip) + '">' + escHtml(agentControlLabel(mi.action) + (scoped && mi.action === "lockdown" ? " this agent" : "")) + '</button>';
  }).join("");
}

// Wave 1: the fortress-column agents card and Recognition Layer health card
// previously lived on the right rail. They are real surfaces (agent
// lifecycle controls + did:web rotation), so they were relocated to the
// Activity screen rather than removed; the markup, data-action hooks, and
// capability-gating logic are preserved verbatim. The rail keeps only the
// approvals queue + ambient posture.
function renderFortressAgentsCard() {
  if (!sourceLoaded(HUB + "/agents")) return renderSourceRead(HUB + "/agents");
  return state.agents.length
    ? state.agents.slice(0, 8).map(function (a) {
        const map = agentDisplayStatus(a);
        const buttons = renderAgentControlButtons(a, false);
        // Click-to-inspect: the head sub-row is the click target. A click
        // navigates to agent-detail and opens the read-only inspect panel
        // synchronously via the WP-V1.2 reshape route. Lifecycle buttons in
        // agent-row-actions still take precedence (the dispatcher walks up to
        // the closest data-action ancestor; buttons are siblings, not
        // children, of the head).
        return '<div class="row agent-row" data-agent-row="' + escHtml(a.agent_id) + '">' +
          '<div class="agent-row-head" data-action="agent-row-inspect-open" data-agent-id="' + escHtml(a.agent_id) + '" role="button" tabindex="0" title="Open inspect panel for ' + escHtml(a.agent_id) + '">' +
            '<span class="glyph ' + map.glyph + '" title="' + escHtml(REASON_LABELS[a.status_reason_class] || "") + '"></span>' +
            '<div class="grow"><strong>' + escHtml(a.agent_id) + '</strong></div>' +
            '<span class="pill">' + escHtml(map.label) + '</span>' +
          '</div>' +
          '<div class="agent-row-actions">' + buttons + '</div>' +
          '</div>';
      }).join("\n")
    : '<p class="muted">No agents protected.</p>';
}

// The operation an approval names, when it maps to a promotable standing
// rule. Returns null for approvals with no concrete operation to promote
// (e.g. policy_change, lockdown, unwrap). Kept in sync with the server
// deterministic compiler, which recognizes "auto-allow <snake_case_op>".
const NON_PROMOTABLE_OPERATIONS = {
  policy_change: true,
  lockdown: true,
  lockdown_lift: true,
  unwrap: true,
  // "other" is the category enum's catch-all, never an operation name, so
  // promoting it would compile the standing rule "auto-allow other" against
  // an operation that does not exist. A Charter card's typed "operation" arg
  // names the held tool for display only (approvalOperation); promotion stays
  // keyed on the category, so this display change adds no promotable name.
  other: true
};
function promotableOperation(i) {
  const op = i && i.operation_category;
  if (typeof op !== "string" || op.length === 0) return null;
  if (NON_PROMOTABLE_OPERATIONS[op]) return null;
  // Server compiler pattern is /^auto-allow [a-z][a-z0-9_]*$/. Guard the
  // client side to the same shape so we never send a payload the compiler
  // would low-confidence-reject.
  if (!/^[a-z][a-z0-9_]*$/.test(op)) return null;
  return op;
}

const EVIDENCE_LAYER_NAMES = {
  // Must match validLayers in server/src/principal-policy/posture-routes.ts.
  l1: "Castle Wall",
  l2: "Sentinels",
  l3: "Charter",
  l4: "Heralds"
};
const EVIDENCE_LAYER_ORDER = ["l1", "l2", "l3", "l4"];
const EVIDENCE_ROUTE_DEFAULT_LIMIT = 50; // Must match buildEvidence default in principal-policy/posture-routes.ts.
const EVIDENCE_CHAIN_VERDICTS = ${JSON.stringify(EVIDENCE_CHAIN_VERDICTS)};
// 50 is the route default limit in buildEvidence, so the first page and the
// server window have the same bound unless the route changes.
const EVIDENCE_PAGE_SIZE = EVIDENCE_ROUTE_DEFAULT_LIMIT;
const EVIDENCE_DETAIL_VALUE_MAX_CHARS = 240; // 240 = four 60-char lines in the drawer key-value column.
const EVIDENCE_RAW_RECORD_MAX_CHARS = 6000; // 6000 = about 100 60-char lines, enough for inspection without unbounded DOM growth.
// The decided approvals list shows at most one audit page of rows, so the screen's two lists share one row budget.
const EVIDENCE_DECIDED_APPROVAL_LIMIT = EVIDENCE_PAGE_SIZE;
const EVIDENCE_DETAIL_KEY_LIMIT = EVIDENCE_PAGE_SIZE; // One record gets at most the same row budget as one audit page.
const EVIDENCE_SINCE_ROUND_MS = 60 * 1000; // One minute: the time range start sent with the read is rounded to it.
const EVIDENCE_FINDING_DISPLAY_LIMIT = 5; // Five findings fit in the strip before the table leaves the first viewport.
// Must match the limit default in handleAuditLog in server/src/principal-policy/dashboard.ts: the audit
// log read serves the most recent entries up to this limit, so the export says it is that bound.
const EVIDENCE_JSON_EXPORT_LIMIT = 50;

function evidenceLayerName(layer) {
  return EVIDENCE_LAYER_NAMES[layer] || "Unknown";
}

function evidenceTimestamp(entry) {
  return entry && entry.timestamp || "";
}

// Invariant: the Evidence read serves AuditEntry only, so every cell reads a
// served AuditEntry field or says the value is missing.
// Save operations must match MEMORY_SAVE_AUDIT_OPERATIONS in principal-policy/types.ts and the Evidence filter in operational/audit-log.ts.
// agent_id must match the writers in sdw/memory-tools.ts and agent-native/cooperative-surface.ts.
function evidenceAgent(entry) {
  const agent = entry && entry.details && entry.details.agent_id;
  if (${JSON.stringify(MEMORY_SAVE_AUDIT_OPERATIONS)}.includes(entry && entry.operation) && typeof agent === "string" && agent.startsWith("agent:") && agent.length <= EVIDENCE_HELD_OPERATION_MAX_CHARS) return agent;
  return entry && entry.identity_id || "agent not named";
}

function evidenceEvent(entry) {
  return entry && entry.operation || "operation not named";
}

// An audit operation the approval gate writes as "<gate verb>:<tool name>" (gate.ts) names the tool it classified,
// which an upstream server names for a proxied tool.
const EVIDENCE_GATE_OPERATION = /^(gate_[a-z_]+|injection_detected):([\s\S]+)$/;
// Must match CARD_OPERATION_MAX_CHARS in server/src/hub/charter-approval-bridge.ts, injected from it.
const EVIDENCE_HELD_OPERATION_MAX_CHARS = ${CARD_OPERATION_MAX_CHARS};

// Evidence's operation as HTML. Invariant: a gate entry's tool name is shown only as the delimited, escaped
// held-subject element, bounded like a card's operation, so it cannot read as words of the console's record view.
function evidenceEventHtml(entry) {
  const event = evidenceEvent(entry);
  const gate = EVIDENCE_GATE_OPERATION.exec(event);
  if (!gate) return escHtml(event);
  const truncated = gate[2].length > EVIDENCE_HELD_OPERATION_MAX_CHARS;
  return escHtml(gate[1] + ":") + heldSubjectHtml(truncated ? gate[2].slice(0, EVIDENCE_HELD_OPERATION_MAX_CHARS) : gate[2], truncated);
}

function evidenceResult(entry) {
  // Intent success attests only to a durable attempt, never a committed save.
  if (entry && ${JSON.stringify(MEMORY_SAVE_INTENT_OPERATIONS)}.includes(entry.operation)) return "";
  const raw = String(entry && entry.result || "").toLowerCase();
  if (raw === "success" || raw === "failure") return raw;
  return "";
}

// Who decided, from the gate's own details.decided_by. Must match ApprovalResponse.decided_by in
// server/src/principal-policy/types.ts and the gate_approve / gate_deny writers in server/src/principal-policy/gate.ts.
const EVIDENCE_DECIDED_BY = {
  human: { phrase: "operator decision", actor: "operator", denyKind: "neutral" },
  timeout: { phrase: "timed out", actor: "", denyKind: "warn" },
  auto: { phrase: "automatic", actor: "", denyKind: "warn" },
  "stderr:non-interactive": { phrase: "no interactive approver", actor: "", denyKind: "warn" },
  channel_failure: { phrase: "approval channel failed", actor: "", denyKind: "bad" }
};

// Rule 7: a gate decision row is written by ApprovalGate with identity_id "system" (the gate wrote it; no agent
// did) and with result "failure" for every deny, including an operator's deliberate refusal. The label therefore
// reads the decision from the operation prefix and the decider from the entry's own details.decided_by, and names
// the operator only when that field says "human". An entry that does not record who decided says so; the console
// never supplies an actor or a channel the entry does not carry.
function evidenceGateDecision(entry) {
  const op = String(entry && entry.operation || "");
  const verb = op.indexOf("gate_approve:") === 0 ? "Approved" : op.indexOf("gate_deny:") === 0 ? "Denied" : "";
  if (!verb) return null;
  const details = entry.details && typeof entry.details === "object" && !Array.isArray(entry.details) ? entry.details : {};
  const decidedBy = typeof details.decided_by === "string" ? details.decided_by : "";
  const known = Object.prototype.hasOwnProperty.call(EVIDENCE_DECIDED_BY, decidedBy) ? EVIDENCE_DECIDED_BY[decidedBy] : null;
  const phrase = known ? known.phrase : decidedBy ? "decided by " + decidedBy : "decider not recorded";
  return {
    label: verb + " (" + phrase + ")",
    kind: verb === "Approved" ? "neutral" : known ? known.denyKind : "warn",
    actor: known ? known.actor : ""
  };
}

function evidenceResultChip(entry) {
  if (entry && ${JSON.stringify(MEMORY_SAVE_INTENT_OPERATIONS)}.includes(entry.operation)) {
    // Intent operations must match MEMORY_SAVE_INTENT_OPERATIONS in principal-policy/types.ts.
    // intent_audit_ref must match sdw/memory-tools.ts, agent-native/cooperative-surface.ts and posture-evidence-html.ts.
    const ref = entry.details && entry.details.audit_ref;
    const entries = state.evidence.view && state.evidence.view.entries || [];
    const recorded = typeof ref === "string" && entries.some(function (outcome) {
      return outcome.operation === entry.operation.replace(/_intent$/, "") && outcome.details && outcome.details.intent_audit_ref === ref;
    });
    return renderEvidenceStatusChip("unknown", recorded ? "save attempted, outcome recorded separately" : "save attempted, outcome not shown on this page");
  }
  const decision = evidenceGateDecision(entry);
  if (decision) return renderEvidenceStatusChip(decision.kind, decision.label);
  const result = evidenceResult(entry);
  return renderEvidenceStatusChip(result === "success" ? "neutral" : result === "failure" ? "bad" : "unknown", result ? sentenceCase(result) : "Missing");
}

// The Agent cell names the operator for an operator decision and otherwise shows the served identity_id.
function evidenceRowActor(entry) {
  const decision = evidenceGateDecision(entry);
  return decision && decision.actor ? decision.actor : evidenceAgent(entry);
}

function cappedText(value, maxChars) {
  var raw;
  if (value === null) raw = "null";
  else if (value === undefined) raw = "missing";
  else if (typeof value === "string") raw = value;
  else {
    try { raw = JSON.stringify(value); } catch (_e) { raw = String(value); }
  }
  if (raw.length <= maxChars) return raw;
  return raw.slice(0, maxChars) + "... truncated at " + maxChars + " chars";
}

function evidenceDetailsList(entry) {
  const details = entry && entry.details && typeof entry.details === "object" && !Array.isArray(entry.details) ? entry.details : null;
  if (!details) return "";
  const keys = Object.keys(details).sort();
  if (!keys.length) return "";
  // A gate entry's recorded reason can quote an identifier the agent chose, and its recorded operation is a tool name
  // an upstream server can choose, so both are shown as delimited recorded data (heldSubjectHtml), never as a line of
  // prose the operator could read as guidance.
  const gateEntry = EVIDENCE_GATE_OPERATION.test(String(entry && entry.operation || ""));
  return '<dt>Details</dt><dd>showing ' + Math.min(keys.length, EVIDENCE_DETAIL_KEY_LIMIT) + ' of ' + keys.length + ' fields</dd>' + keys.slice(0, EVIDENCE_DETAIL_KEY_LIMIT).map(function (key) {
    const value = gateEntry && (key === "reason" || key === "operation") && typeof details[key] === "string"
      ? 'recorded text ' + heldSubjectHtml(cappedText(details[key], EVIDENCE_DETAIL_VALUE_MAX_CHARS), false)
      : escHtml(cappedText(details[key], EVIDENCE_DETAIL_VALUE_MAX_CHARS));
    return '<dt>' + escHtml(cappedText(key, EVIDENCE_DETAIL_VALUE_MAX_CHARS)) + '</dt><dd>' + value + '</dd>';
  }).join("");
}

function evidenceContributorsList(entry) {
  const contributors = entry && Array.isArray(entry.contributors) ? entry.contributors : [];
  if (!contributors.length) return "";
  return '<dt>contributors</dt><dd>' + escHtml(cappedText(contributors, EVIDENCE_DETAIL_VALUE_MAX_CHARS)) + '</dd>';
}

function evidenceEntryText(entry) {
  const details = entry && entry.details && typeof entry.details === "object" ? entry.details : {};
  return [
    evidenceEvent(entry),
    evidenceAgent(entry),
    evidenceResult(entry),
    (evidenceGateDecision(entry) || {}).label,
    evidenceLayerName(entry && entry.layer),
    JSON.stringify(details)
  ].filter(Boolean).join(" ");
}

function evidenceMatchesQuery(entry, query) {
  const trimmed = String(query || "").trim().toLowerCase();
  if (!trimmed) return true;
  const words = trimmed.split(/\s+/).filter(Boolean);
  const haystack = evidenceEntryText(entry).toLowerCase();
  return words.every(function (word) {
    const split = word.indexOf(":");
    if (split > 0) {
      const field = word.slice(0, split);
      const value = word.slice(split + 1);
      if (field === "agent") return String(evidenceAgent(entry)).toLowerCase().indexOf(value) >= 0;
      if (field === "layer") return evidenceLayerName(entry.layer).toLowerCase().indexOf(value) >= 0 || String(entry.layer || "").toLowerCase() === value;
      if (field === "result") return evidenceResult(entry).toLowerCase().indexOf(value) >= 0;
      if (field === "event" || field === "operation" || field === "text") return haystack.indexOf(value) >= 0;
    }
    return haystack.indexOf(word) >= 0;
  });
}

function applyEvidenceHashFilters(hash) {
  const route = String(hash || "").split("?")[0];
  if (route !== "activity") return;
  const qs = String(hash || "").split("?")[1] || "";
  const params = new URLSearchParams(qs);
  const filters = state.evidence.filters;
  filters.query = params.get("q") || "";
  const layer = params.get("layer") || "";
  filters.layer = EVIDENCE_LAYER_NAMES[layer] ? layer : "";
  filters.agent = params.get("agent") || "";
  filters.event = params.get("event") || "";
  const result = params.get("result") || "";
  filters.result = result === "success" || result === "failure" ? result : "";
  filters.from = evidenceFromDate(params.get("from") || "");
}

// The From filter is a calendar date in the operator's own time zone (what a date input holds), so
// anything that is not a real YYYY-MM-DD date is dropped instead of sent as a window that matches nothing.
function evidenceFromDate(value) {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(String(value || ""));
  if (!m) return "";
  const local = new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3]));
  return local.getFullYear() === Number(m[1]) && local.getMonth() === Number(m[2]) - 1 && local.getDate() === Number(m[3]) ? value : "";
}

// The start of the Evidence read's window: the later of the From date's local midnight and the start of
// the top-bar time range. The time range start is rounded down to the minute, so reads within one minute
// ask for the same window and a repeated read compares equal.
function evidenceSinceIso() {
  const from = evidenceFromDate(state.evidence.filters.from);
  const fromMs = from ? new Date(Number(from.slice(0, 4)), Number(from.slice(5, 7)) - 1, Number(from.slice(8, 10))).getTime() : null;
  const windowMs = TIME_RANGE_MS[state.timeRange];
  const rangeMs = typeof windowMs === "number" ? Math.floor((Date.now() - windowMs) / EVIDENCE_SINCE_ROUND_MS) * EVIDENCE_SINCE_ROUND_MS : null;
  const since = fromMs === null ? rangeMs : rangeMs === null ? fromMs : Math.max(fromMs, rangeMs);
  return since === null ? "" : new Date(since).toISOString();
}

function evidenceHashFromFilters() {
  const params = new URLSearchParams();
  const filters = state.evidence.filters;
  if (filters.query) params.set("q", filters.query);
  if (filters.layer) params.set("layer", filters.layer);
  if (filters.agent) params.set("agent", filters.agent);
  if (filters.event) params.set("event", filters.event);
  if (filters.result) params.set("result", filters.result);
  if (filters.from) params.set("from", filters.from);
  const qs = params.toString();
  return "#activity" + (qs ? "?" + qs : "");
}
`;
