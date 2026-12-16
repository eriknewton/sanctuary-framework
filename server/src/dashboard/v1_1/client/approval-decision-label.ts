import { CARD_OPERATION_MAX_CHARS, HUB_APPROVAL_PASSAGE_MAX_UNITS, HUB_APPROVAL_PREVIEW_MAX_FIELDS, LOCAL_CASTLE_WALL_SUBJECT_PLACEHOLDER } from "./contracts.js";

/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`function approvalDecisionLabel(item) {
  if (item && item.decision_history && item.decision_history.not_applied) return "Approved, not applied";
  // Must match HubApprovalPendingItem.decision_history in contracts/v1.1/hub-events.ts; absent attribution never implies a human.
  if (item && item.decision_history) {
    const by = item.decision_history.decided_by;
    if (by === "timeout") return "TIMED OUT";
    if (by === "channel_failure") return "CHANNEL FAILED";
    if (by === "auto") return item.decision === "approve" ? "AUTOMATIC APPROVAL" : "AUTOMATIC REFUSAL";
    if (by !== "human") return (item.decision === "approve" ? "APPROVED" : item.decision === "deny" ? "REFUSED" : "DECIDED") + " · DECIDING PARTY UNKNOWN";
    return item.decision === "approve" ? "APPROVED BY OPERATOR" : "REFUSED BY OPERATOR";
  }
  if (item && item.decision === "approve") return "ALLOWED";
  if (item && item.decision === "deny") return "DENIED";
  return "DECIDED";
}

function isCharterApprovalItem(item) {
  return !!(item && typeof item.item_id === "string" && item.item_id.indexOf(CHARTER_APPROVAL_ITEM_ID_PREFIX) === 0);
}

function approvalRecordLine(item) {
  return "recorded in your audit log when available";
}

function approvalOutcomeLine(item) {
  // Must match HubApprovalPendingItem.decision_recording in contracts/v1.1/hub-events.ts.
  if (item.decision_recording === "failed") return "Decision was not recorded";
  if (item.decision_recording === "pending") return "Not yet confirmed in your audit log";
  if (item.decision_recording === "recorded") return "Recorded in your audit log";
  if (item.decision_history) return item.decision_history.source === "verified" ? "Verified audit history" : "This session only";
  return isCharterApprovalItem(item) ? "outcome in your audit log" : "outcome not reported by the inbox";
}

function approvalPolicyUnavailableReason() {
  if (state.policyView.loadError) return state.policyView.loadError;
  const read = sourceRead(POLICY + "/current");
  if (read && read.state === "state_FAILED") return read.error || "Policy engine is not configured on this fortress.";
  if (read && read.state === "state_NOT_SERVED") return read.error || DASHBOARD_MODE_NOT_SERVED_MESSAGE;
  if (state.policyView.loading || (read && read.state === "state_LOADING")) return "Checking the policy-change path.";
  if (!sourceLoaded(POLICY + "/current")) return "Checking the policy-change path.";
  return "";
}

// The checkbox label leads with this phrase only when its reason does not already say it.
const ALWAYS_ALLOW_UNAVAILABLE = "Always allow is unavailable";
function approvalStandingState(item) {
  const op = promotableOperation(item);
  if (!op) return { enabled: false, reason: ALWAYS_ALLOW_UNAVAILABLE + " for this operation." };
  if (item.tier === "tier1") return { enabled: false, reason: "Tier 1 approvals cannot become standing rules from this drawer." };
  const unavailable = approvalPolicyUnavailableReason();
  if (unavailable) return { enabled: false, reason: unavailable };
  // The standing rule is activated into the fortress policy through the policy engine; this console has no
  // control that removes one, so the note states that bound instead of promising a revocation path.
  return { enabled: true, reason: "Adds a standing rule to this fortress's policy. The console has no control to remove a standing rule yet. Allow always first allows this request, then asks the policy engine to compile a standing rule for " + op + " and activate it with your operator token. Either step can be refused; your policy changes only if both succeed." };
}

function batchSelectionLocked() { return exitRekeyActive || !!state.approvals.lock && state.approvals.lock.kind === "batch"; }
function batchSelectionDisabled() {
  // The selection checkboxes pause only while a batch holds the lock; an item decision leaves them live.
  return batchSelectionLocked() ? ' disabled title="' + DECISION_BUSY_REASON + '"' : "";
}
// Must match HubApprovalPendingItem.expires_at in contracts/v1.1/hub-events.ts and server_now in hub/api-router.ts.
let approvalClockOffsetMs = 0;
let approvalClockSample = null;
function approvalMonotonicNow() { return typeof performance !== "undefined" ? performance.now() : Date.now(); }
function approvalServerNow() {
  return approvalClockSample ? approvalClockSample.serverNow + Math.max(0, approvalMonotonicNow() - approvalClockSample.tick) : NaN;
}
function approvalExpired(item) {
  return !!item && !item.resolved && (item.timeoutConfirmed === true || Number.isFinite(parseEvidenceTimestamp(item.expires_at)) && approvalServerNow() >= parseEvidenceTimestamp(item.expires_at));
}
function approvalExpirySentence(item) {
  if (!item.timeoutConfirmed) return "This request reached its time limit.";
  const seconds = Math.max(0, Math.round((parseEvidenceTimestamp(item.expires_at) - parseEvidenceTimestamp(item.created_at)) / 1000));
  return approvalRefusalSentence({ public_code: "approval_expired", expired_after_seconds: seconds });
}
function approvalCountdownText(item) {
  if (item.timeoutConfirmed) return approvalExpirySentence(item);
  const remaining = parseEvidenceTimestamp(item.expires_at) - approvalServerNow();
  if (!Number.isFinite(remaining)) return "Waiting for server time.";
  const seconds = Math.max(0, Math.ceil(remaining / 1000));
  return seconds ? 'Expires in ' + Math.floor(seconds / 60) + ':' + String(seconds % 60).padStart(2, '0') : approvalExpirySentence(item);
}
function approvalCountdownHtml(item) {
  if (!item || item.resolved || !Number.isFinite(parseEvidenceTimestamp(item.expires_at))) return "";
  return '<p class="muted" data-approval-countdown="' + escHtml(item.item_id) + '">' + escHtml(approvalCountdownText(item)) + '</p>';
}
// Must match HubApprovalPreviewArg in contracts/v1.1/hub-events.ts and buildOperatorPreview in principal-policy/gate.ts.
function approvalPreviewHtml(item) {
  const fields = item.operator_preview;
  if (!Array.isArray(fields)) return "";
  const labels = { memory: "bytes", tags: "tags", payload: "bytes", namespace: "Namespace", format: "Format", identity_id: "Identity", type: "Type", destination_host: "Destination host" };
  let excerpt = "";
  const parts = fields.slice(0, ${HUB_APPROVAL_PREVIEW_MAX_FIELDS}).map(function (arg) {
    if (!arg || !Object.prototype.hasOwnProperty.call(labels, arg.field)) return "";
    // passage_excerpt must match principal-policy/gate.ts, principal-policy/types.ts and contracts/v1.1/hub-events.ts.
    if (arg.kind === "passage_excerpt" && arg.field === "memory" && approvalHeldOperation(item) === "memory_insert" && typeof arg.value === "string" && !excerpt) {
      let end = Math.min(arg.value.length, ${HUB_APPROVAL_PASSAGE_MAX_UNITS});
      if (end && arg.value.codePointAt(end - 1) > 0xffff) end--;
      // Escape each line through the existing held-subject renderer before inserting fixed line breaks; never interpret HTML or links.
      excerpt = '<blockquote class="approval-passage">' + arg.value.slice(0, end).split(/\r\n|\r|\n/).map(function (line) { return heldSubjectHtml(line, false); }).join('<br>') + '</blockquote>' +
        (arg.truncated === true || end < arg.value.length ? '<p class="muted">(cut to the first ${HUB_APPROVAL_PASSAGE_MAX_UNITS} characters)</p>' : '');
      return "";
    }
    if ((arg.kind === "byte_count" || arg.kind === "item_count") && Number.isSafeInteger(arg.value) && arg.value >= 0)
      return arg.value.toLocaleString("en-US") + " " + labels[arg.field];
    if (arg.kind === "subject" && typeof arg.value === "string") return labels[arg.field] + " " + heldSubjectHtml(arg.value.slice(0, ${CARD_OPERATION_MAX_CHARS}), arg.truncated === true || arg.value.length > ${CARD_OPERATION_MAX_CHARS});
    if (arg.kind === "digest12" && arg.field === "payload" && /^[a-f0-9]{12}$/.test(arg.value)) return "SHA-256 of signed bytes " + heldSubjectHtml(arg.value, false);
    return "";
  }).filter(Boolean);
  return parts.length ? '<p class="approval-preview">' + (approvalHeldOperation(item) === "memory_insert" ? "Save a memory: " : "") + parts.join(", ") + '</p>' + excerpt : excerpt;
}
// One retained selected card, one deadline watermark and two timers bound feedback and read work independently of queue size.
let expiredApprovalSelection = null;
let approvalDeadlineTimer = null;
let approvalDeadlineRetryTimer = null;
let approvalDeadlineReadThrough = -Infinity;
const APPROVAL_DEADLINE_RETRY_MS = 5 * 1000; // One retry after the ordinary five-second read window, never a 1 Hz reread loop.
function confirmApprovalClose(close) {
  // Must match request-resolved projection in principal-policy/dashboard.ts; only a timeout denial permits automatic-denial wording.
  if (!close || close.resolved !== true || close.decision !== "deny" || close.decided_by !== "timeout" || typeof close.id !== "string") return;
  const id = CHARTER_APPROVAL_ITEM_ID_PREFIX + close.id;
  const item = state.inbox.find(function (entry) { return entry.item_id === id; }) || (expiredApprovalSelection && expiredApprovalSelection.item_id === id ? expiredApprovalSelection : null);
  if (!item) return;
  item.timeoutConfirmed = true;
  if (state.approvals.selectedId === id) expiredApprovalSelection = item;
  checkApprovalDeadlines();
}
function checkApprovalDeadlines() {
  let reread = false;
  let latestDueDeadline = approvalDeadlineReadThrough;
  state.inbox.forEach(function (item) {
    if (!approvalExpired(item)) return;
    if (parseEvidenceTimestamp(item.expires_at) > approvalDeadlineReadThrough) { reread = true; latestDueDeadline = Math.max(latestDueDeadline, parseEvidenceTimestamp(item.expires_at)); }
    if (state.approvals.selectedId === item.item_id) expiredApprovalSelection = item;
    if (state.approvals.confirmingTier1Id === item.item_id) resetApprovalConsent();
    document.querySelectorAll('[data-item-id]').forEach(function (node) {
      if (node.getAttribute('data-item-id') !== item.item_id) return;
      const action = node.getAttribute('data-action');
      if (["approval-start-tier1-allow", "approval-confirm-tier1-allow", "inbox-deny", "inbox-approve"].indexOf(action) < 0) return;
      node.disabled = true;
      if (action === "approval-confirm-tier1-allow") { const row = node.closest('.approval-confirm-row'); if (row) row.remove(); }
    });
  });
  if (reread) {
    // The scalar watermark survives fresh inbox objects; each due cohort owns at most one read and one bounded retry.
    approvalDeadlineReadThrough = Math.max(latestDueDeadline, Number.isFinite(approvalServerNow()) ? approvalServerNow() : latestDueDeadline);
    void queueStreamRefresh([HUB + "/inbox"]);
    if (approvalDeadlineRetryTimer !== null) clearTimeout(approvalDeadlineRetryTimer);
    approvalDeadlineRetryTimer = setTimeout(function () { approvalDeadlineRetryTimer = null; void queueStreamRefresh([HUB + "/inbox"]); }, APPROVAL_DEADLINE_RETRY_MS);
  }
  document.querySelectorAll('[data-approval-countdown]').forEach(function (node) {
    const id = node.getAttribute('data-approval-countdown');
    const item = state.inbox.find(function (entry) { return entry.item_id === id; }) || (expiredApprovalSelection && expiredApprovalSelection.item_id === id ? expiredApprovalSelection : null);
    if (item) node.textContent = approvalCountdownText(item);
  });
}
function scheduleApprovalDeadlineTick() {
  if (approvalDeadlineTimer !== null) return;
  if (!state.inbox.some(function (item) { return !item.resolved && Number.isFinite(parseEvidenceTimestamp(item.expires_at)); })) return;
  // Only countdown text and expired controls change; replacing main.innerHTML here would steal focus and lose a mid-tick click.
  approvalDeadlineTimer = setTimeout(function () { approvalDeadlineTimer = null; checkApprovalDeadlines(); scheduleApprovalDeadlineTick(); }, 1000); // One-second precision for m:ss.
}

function canRefuseInFlight(item) {
  const lock = state.approvals.lock;
  // Must match dashboard-approval- in requestAuditedApproval in principal-policy/dashboard.ts: gate-owned holds keep their original queue semantics.
  return !!(lock && lock.status === "pending" && lock.action === "approve" && !exitRekeyActive && item && item.approval_audit_id && !item.resolved && lock.itemId === item.item_id &&
    (!isCharterApprovalItem(item) || item.approval_audit_id.indexOf("dashboard-approval-") === 0));
}
function approvalDecisionDisabled(item, action) {
  if (action === "deny" && canRefuseInFlight(item)) return "";
  if (approvalExpired(item)) return ' disabled title="This request expired."';
  // Invariant: every decision control on every screen reads the one decision lock, so while a decision is in
  // flight no second request can be clicked anywhere, and each paused control says why.
  if (!decisionInFlight()) return "";
  if (exitRekeyActive) return ' disabled title="Save or close the export key view first."';
  return ' disabled title="' + (state.approvals.lock.status === "pending" ? DECISION_BUSY_REASON : DECISION_REREAD_BUSY_REASON) + '"';
}

function renderApprovalRow(item, selectedId) {
  const selected = item.item_id === selectedId;
  const agent = approvalAgentId(item);
  const opHtml = approvalOperationHtml(item);
  const created = item.created_at || "";
  const age = created ? relTimeFromIso(created) : "age unknown";
  const tier = item.decision_history && item.decision_history.tier === null ? "Tier unknown" : item.tier === "tier1" ? "Tier 1" : "Tier 2";
  if (item.resolved) {
    // Allowed or denied comes only from the served decision field, never inferred
    // from agent-control result fields; without it the row says only DECIDED.
    const outcomeLine = approvalOutcomeLine(item);
    const decisionLabel = approvalDecisionLabel(item);
    return '<tr class="' + (selected ? "sel" : "") + '" data-approval-row="' + escHtml(item.item_id) + '">' +
      '<td><button class="link-btn" data-action="approval-select" data-item-id="' + escHtml(item.item_id) + '">' + escHtml(tier) + '</button></td>' +
      '<td><strong>' + escHtml(agent) + '</strong></td>' +
      '<td class="mono">' + opHtml + '</td>' +
      '<td>' + approvalHoldReasonHtml(item) + '</td>' +
      '<td class="mono muted decided-at">Decided at ' + escHtml(shortTime(item.resolved_at || created)) + '</td>' +
      '<td><span class="state-chip neutral" data-approval-decision="' + escHtml(decisionLabel.toLowerCase()) + '"><i aria-hidden="true"></i>' + escHtml(decisionLabel) + '</span><div class="muted">' + escHtml(outcomeLine) + ' · <a href="#activity">Evidence</a></div></td>' +
    '</tr>';
  }
  const disabled = approvalDecisionDisabled(item);
  const decisionCell = item.tier === "tier1"
    ? '<button class="btn btn-sm" data-action="approval-select" data-item-id="' + escHtml(item.item_id) + '">Review in drawer</button><div class="muted">' + escHtml(approvalRecordLine(item)) + '</div>'
    : '<button class="btn btn-sm btn-primary" data-action="inbox-approve" data-item-id="' + escHtml(item.item_id) + '"' + disabled + '>Allow once</button> <button class="btn btn-sm" data-action="inbox-deny" data-item-id="' + escHtml(item.item_id) + '"' + approvalDecisionDisabled(item, "deny") + '>Deny</button><div class="muted">' + escHtml(approvalRecordLine(item)) + '</div>';
  // The queue row echoes its own decision as the drawer does, since the drawer may be showing another request.
  const echo = item.tier === "tier1" ? "" : renderDecisionInline(item);
  return '<tr class="' + (selected ? "sel" : "") + '" data-approval-row="' + escHtml(item.item_id) + '">' +
    '<td><button class="link-btn" data-action="approval-select" data-item-id="' + escHtml(item.item_id) + '">' + escHtml(tier) + '</button></td>' +
    '<td><strong>' + escHtml(agent) + '</strong></td>' +
    '<td class="mono">' + opHtml + '</td>' +
    '<td>' + approvalHoldReasonHtml(item) + '</td>' +
    '<td class="mono">' + escHtml(age) + approvalCountdownHtml(item) + '</td>' +
    '<td>' + decisionCell + echo + '</td>' +
  '</tr>';
}

function renderApprovalDrawer(item, empty) {
  if (!item) {
    const e = empty || {};
    const evidence = approvalQueueEvidence();
    // Filters can hide loaded holds but cannot establish that no holds exist.
    const title = e.filteredOut ? "Nothing selected" : evidence.title;
    const line = e.filteredOut
      ? "No held operation matches these filters. " + heldOperationsPhrase(e.waiting, "in this scope is", "in this scope are") + " waiting on you."
      : evidence.line;
    return '<aside class="card approval-drawer"><div class="approval-empty"><div class="empty-glyph neutral" aria-hidden="true"></div><h3>' + escHtml(title) + '</h3><p>' + escHtml(line) + ' Queue checked ' + escHtml(sourceReadAge(HUB + "/inbox") || "at an unknown time") + '.</p>' + evidence.warning + '<a class="btn" href="#activity">Open Evidence</a></div></aside>';
  }
  const agent = approvalAgentId(item);
  // The held operation name is untrusted, so every drawer line that names it uses the delimited element.
  const opHtml = approvalOperationHtml(item);
  const tier = item.decision_history && item.decision_history.tier === null ? "Tier unknown" : item.tier === "tier1" ? "Tier 1" : "Tier 2";
  // A historical row carries only decision facts and never offers a new decision or a pending argument preview.
  if (item.decision_history) return '<aside class="card approval-drawer"><h3>Decided operation</h3><p>This records the decision, not the outcome of the operation.</p><p>' + opHtml + '</p><p>' + escHtml(tier) + ' · ' + escHtml(approvalDecisionLabel(item)) + '</p><p>Decided at ' + escHtml(item.resolved_at || "Unknown") + '</p><p>' + escHtml(approvalOutcomeLine(item)) + '</p></aside>';
  const standing = approvalStandingState(item);
  const checked = state.approvals.alwaysAllow && standing.enabled && !item.resolved;
  const disabled = approvalDecisionDisabled(item);
  const primaryAction = checked ? "inbox-promote" : "inbox-approve";
  const primaryLabel = checked ? "Allow always" : "Allow once";
  const checkbox = item.resolved ? "" : '<label class="approval-standing"><input type="checkbox" data-action="approval-always-allow"' +
    (checked ? " checked" : "") + (standing.enabled && !disabled ? "" : " disabled") + '><span>' +
    (standing.enabled ? "Always allow this operation for every agent on this fortress. " : standing.reason.indexOf(ALWAYS_ALLOW_UNAVAILABLE) === 0 ? "" : ALWAYS_ALLOW_UNAVAILABLE + ". ") +
    '<strong class="warn">' + escHtml(standing.reason) + '</strong></span></label>';
  const tier1Confirming = state.approvals.confirmingTier1Id === item.item_id;
  const tier1Cancelled = state.approvals.cancelledTier1Id === item.item_id;
  const startButton = '<button class="btn btn-primary approval-tier1-step" data-action="approval-start-tier1-allow" data-item-id="' + escHtml(item.item_id) + '"' + disabled + '>Allow once…</button>';
  const cancelButton = '<button class="btn approval-tier1-step" data-action="approval-cancel-tier1-allow" data-item-id="' + escHtml(item.item_id) + '"' + disabled + '>Cancel</button>';
  const primaryButton = item.resolved ? "" : item.tier === "tier1"
    ? (tier1Confirming || tier1Cancelled ? cancelButton : startButton)
    : '<button class="btn btn-primary" data-approval-primary="' + escHtml(item.item_id) + '" data-action="' + primaryAction + '" data-item-id="' + escHtml(item.item_id) + '"' + disabled + '>' + primaryLabel + '</button>';
  const denyButton = item.resolved ? "" : '<button class="btn" data-action="inbox-deny" data-item-id="' + escHtml(item.item_id) + '"' + approvalDecisionDisabled(item, "deny") + '>Deny</button>';
  // Confirm occupies a separate row so the second click in the first-step slot can only cancel.
  const confirmRow = !item.resolved && tier1Confirming
    ? '<div class="approval-confirm-row"><button class="btn btn-primary" data-action="approval-confirm-tier1-allow" data-item-id="' + escHtml(item.item_id) + '"' + disabled + '>Yes, allow ' + opHtml + '</button><p>This sends the approval</p></div>' : "";
  // Keep Cancel in its original slot and focused after disarming; a new Allow step uses a separate slot.
  const restartButton = !item.resolved && tier1Cancelled ? startButton : "";
  const standingEffect = checked
    ? "Later matching operations stop asking only if the policy engine accepts both steps."
    : "The next matching operation asks again.";
  // A Tier 1 Allow once only arms the request; the card says so, matching the note below it.
  const allowCopyHtml = checked
    ? escHtml("Allows this request once, then requests a standing rule for every agent on this fortress. " + standingEffect)
    : item.tier === "tier1" && !item.resolved
      ? escHtml("Allow once… arms this request, and Yes, allow ") + opHtml + escHtml(" sends the approval; the decision is " + approvalRecordLine(item) + ".")
      : escHtml("Allow once sends this approval and the decision is " + approvalRecordLine(item) + ".");
  const tier1Note = item.tier === "tier1" && !item.resolved
    ? '<div class="approval-tier-note">Tier 1 takes two steps here: Allow once…, then Yes, allow ' + opHtml + '. Only Yes, allow sends the approval.</div>'
    : "";
  return '<aside class="card approval-drawer" aria-label="Selected approval">' +
    '<div class="approval-drawer-head"><div><span class="pill">' + escHtml(tier) + '</span> <span class="state-chip ' + (item.resolved ? "neutral" : "warn") + '"><i aria-hidden="true"></i>' + (item.resolved ? approvalDecisionLabel(item) : approvalExpired(item) ? "EXPIRED" : "WAITING") + '</span></div><h3 tabindex="-1" data-approval-drawer-focus="1">Selected approval</h3><div class="mono">' + opHtml + '</div><p class="muted">Requested by ' + escHtml(agent) + ' · request id ' + escHtml(item.item_id) + '</p></div>' +
    '<div class="approval-drawer-sec"><h4>What it wants to do</h4><p>' + approvalTextHtml(item) + '</p>' + approvalPreviewHtml(item) + approvalCountdownHtml(item) + '</div>' +
    // The inbox contract carries typed template args only, no free agent prose. The drawer must not invent a context channel.
    '<div class="approval-drawer-sec"><h4>Why it is held</h4><p>' + approvalHoldReasonHtml(item) + '</p></div>' +
    '<div class="approval-drawer-sec"><h4>If you decide</h4><div class="approval-effects"><div><strong>' + primaryLabel + '</strong><p>' + allowCopyHtml + '</p></div><div><strong>Deny</strong><p>Deny sends this refusal and the decision is ' + escHtml(approvalRecordLine(item)) + '.</p></div></div></div>' +
    tier1Note +
    '<div class="approval-decide">' + checkbox + '<div class="toolbar">' + primaryButton + denyButton + restartButton + '</div>' + confirmRow + renderDecisionInline(item) + '<p class="muted mono">Decision ' + escHtml(approvalRecordLine(item)) + ' · <a href="#activity">Evidence</a></p></div>' +
  '</aside>';
}

function approvalFilterOptions(items, field, current) {
  const seen = Object.create(null);
  items.forEach(function (item) {
    // A held operation name is untrusted; a select option cannot hold markup, so it is listed in its quoted, escaped form.
    const value = field === "agent" ? approvalAgentId(item) : approvalOperationText(item);
    if (value) seen[value] = true;
  });
  // A stale filter remains visible and selected, so choosing All can actually clear it.
  const stale = current && !seen[current]
    ? '<option value="' + escHtml(current) + '" selected>' + escHtml(current) + ' (none loaded)</option>' : "";
  return stale + Object.keys(seen).sort().map(function (value) {
    return '<option value="' + escHtml(value) + '"' + (current === value ? " selected" : "") + '>' + escHtml(value) + '</option>';
  }).join("");
}

function filterApprovalItems(items) {
  const f = state.approvals.filters || {};
  return items.filter(function (item) {
    if (f.state === "waiting" && item.resolved) return false;
    if (f.state === "decided" && !item.resolved) return false;
    if (f.agent && !item.decision_history && approvalAgentId(item) !== f.agent) return false;
    if (f.tier === "tier1" && (item.tier !== "tier1" || item.decision_history && item.decision_history.tier !== 1)) return false;
    if (f.tier === "tier2" && (item.tier !== "tier2" || item.decision_history && item.decision_history.tier !== 2)) return false;
    if (f.category && approvalOperationText(item) !== f.category) return false;
    return true;
  });
}

function renderApprovalsScreen() {
  if (!sourceLoaded(HUB + "/inbox")) {
    return '<section class="concierge-wrap"><div class="page-head"><div><p class="eyebrow">Approvals</p><h1>Held operations waiting on you.</h1><p class="sub">Approval data is Unknown until the queue read loads.</p></div></div>' + renderSourceRead(HUB + "/inbox") + '</section>';
  }
  if (state.inboxRedacted) {
    return '<section class="concierge-wrap"><div class="page-head"><div><p class="eyebrow">Approvals</p><h1>Held operations waiting on you.</h1><p class="sub">Approvals are hidden, not empty. Pending count: ' + escHtml(state.inboxRedactedCount) + '.</p></div></div>' + renderSourceRead(HUB + "/inbox") + '</section>';
  }
  const all = approvalItemsForScreen();
  const filtered = filterApprovalItems(all);
  // Waiting operations get the bounded decision slots before decided history can consume them.
  const capped = filtered.filter(function (i) { return !i.resolved; }).concat(filtered.filter(function (i) { return !!i.resolved; })).slice(0, APPROVAL_QUEUE_ITEM_CAP);
  const allWaitingCount = all.filter(function (i) { return !i.resolved; }).length;
  const waiting = capped.filter(function (i) { return !i.resolved; }).sort(function (a, b) {
    return (parseEvidenceTimestamp(a.created_at || "") || 0) - (parseEvidenceTimestamp(b.created_at || "") || 0);
  });
  const decided = capped.filter(function (i) { return !!i.resolved; });
  const selectedId = (expiredApprovalSelection && expiredApprovalSelection.item_id === state.approvals.selectedId) || capped.some(function (i) { return i.item_id === state.approvals.selectedId; })
    ? state.approvals.selectedId
    : (waiting[0] || capped[0] || {}).item_id || null;
  if (state.approvals.selectedId !== selectedId) resetApprovalConsent();
  state.approvals.selectedId = selectedId;
  const selected = capped.find(function (i) { return i.item_id === selectedId; }) || (expiredApprovalSelection && expiredApprovalSelection.item_id === selectedId ? expiredApprovalSelection : null);
  const oldest = waiting.length && waiting[0].created_at ? relTimeFromIso(waiting[0].created_at) : "none waiting";
  const rows = [
    waiting.length ? '<tr class="sect"><td colspan="6">Waiting on you · ' + waiting.length + ' of ' + allWaitingCount + ' · oldest wait ' + escHtml(oldest) + '</td></tr>' : "",
    waiting.map(function (i) { return renderApprovalRow(i, selectedId); }).join(""),
    decided.length ? '<tr class="sect"><td colspan="6">Decided · showing ' + decided.length + ' of ' + filtered.filter(function (i) { return !!i.resolved; }).length + '</td></tr>' : "",
    decided.map(function (i) { return renderApprovalRow(i, selectedId); }).join("")
  ].join("");
  const evidence = approvalQueueEvidence();
  const noFilterMatch = all.length > 0 && filtered.length === 0;
  // One inbox read returns at most APPROVAL_QUEUE_ITEM_CAP items of every kind and serves no total,
  // so a full page means held operations past it may exist; the counts above cover the loaded page only.
  const pageFullNotice = state.inbox.length >= APPROVAL_QUEUE_ITEM_CAP
    ? '<p class="muted" data-inbox-page-full="1">The inbox read returned a full page of ' + APPROVAL_QUEUE_ITEM_CAP + ' items; held operations beyond it are not shown here.</p>'
    : "";
  // Decided history cannot hide holds waiting elsewhere when the selected scope has no waiting operations.
  const outsideNotice = evidence.outside && !evidence.waiting ? evidence.emptyHtml : "";
  const body = capped.length ? outsideNotice + '<div class="approval-table-wrap" id="approval-queue"><table class="approval-table"><thead><tr><th>Tier</th><th>Agent</th><th>Operation</th><th>Why it asked</th><th>Waiting / decided</th><th>Decision</th></tr></thead><tbody>' + rows + '</tbody></table></div>' :
    noFilterMatch ? '<div class="queue-empty">No held operation matches these filters.</div>' :
    evidence.emptyHtml;
  const f = state.approvals.filters;
  const filterBar = '<div class="approval-filters" role="group" aria-label="Filter approvals">' +
      '<label class="filter-field">State<select class="input" data-action="approval-filter-state"><option value="all"' + (f.state === "all" ? " selected" : "") + '>All</option><option value="waiting"' + (f.state === "waiting" ? " selected" : "") + '>Waiting</option><option value="decided"' + (f.state === "decided" ? " selected" : "") + '>Decided</option></select></label>' +
      '<label class="filter-field">Agent<select class="input" data-action="approval-filter-agent"><option value="">All</option>' + approvalFilterOptions(all, "agent", f.agent) + '</select></label>' +
      '<label class="filter-field">Tier<select class="input" data-action="approval-filter-tier"><option value="both"' + (f.tier === "both" ? " selected" : "") + '>Tier 1 and Tier 2</option><option value="tier1"' + (f.tier === "tier1" ? " selected" : "") + '>Tier 1</option><option value="tier2"' + (f.tier === "tier2" ? " selected" : "") + '>Tier 2</option></select></label>' +
      '<label class="filter-field">Category<select class="input" data-action="approval-filter-category"><option value="">All</option>' + approvalFilterOptions(all, "category", f.category) + '</select></label>' +
      '<span class="count-age">showing ' + capped.length + ' of ' + all.length + ' · cap ' + APPROVAL_QUEUE_ITEM_CAP + '</span>' +
    '</div>';
  return [
    '<section class="concierge-wrap approvals-wide">',
      '<div class="page-head"><div>',
        '<p class="eyebrow">Approvals</p>',
        '<h1>Held operations waiting on you.</h1>',
        '<p class="sub">Past decisions come from your audit log, plus any made on this page that the log does not show. A decision records what was approved or refused, not the outcome of the operation.</p>',
      '</div></div>',
      filterBar,
      '<p class="muted">Agent scope applies to waiting requests. Decided history is not filtered by agent.</p>',
      pageFullNotice,
      state.decisionHistory && state.decisionHistory.state === "loading" ? '<p role="status">History is loading' + (state.decisionHistory.checked_at ? '; last checked ' + escHtml(state.decisionHistory.checked_at) : '') + '</p>' : state.decisionHistory && state.decisionHistory.state === "verified" ? '<p role="status">History checked ' + escHtml(state.decisionHistory.checked_at) + '</p>' : state.decisionHistory ? '<p role="status">Decision history could not be verified. In-memory decisions are marked this session only.</p>' : "",
      state.decisionHistory && state.decisionHistory.started_at ? '<p role="status">History check started ' + escHtml(state.decisionHistory.started_at) + '</p>' : "",
      state.decisionHistory && state.decisionHistory.omitted ? '<p class="muted">' + escHtml(state.decisionHistory.omitted) + ' older decisions not shown.</p>' : "",
      evidence.warning,
      '<div class="approval-layout"><section class="card"><h3>Queue <span class="count-age">showing ' + capped.length + ' of ' + all.length + '</span></h3>' + body + '</section>' + renderApprovalDrawer(selected, { filteredOut: noFilterMatch, waiting: allWaitingCount, total: all.length }) + '</div>',
    '</section>'
  ].join("");
}

function activeEnforcementLines() {
  const seal = deriveSeal();
  var wallV;
  if (seal.arm === "armed" && seal.freshness.current) wallV = "enforcing";
  else if (seal.arm === "armed") wallV = "evidence not current";
  else if (seal.arm === "coarse_only") wallV = "coarse-only (exclusive egress not live)";
  else if (seal.arm === "degraded") wallV = "degraded";
  else if (seal.arm === "locked_down") wallV = "locked down";
  else if (seal.arm) wallV = "not enforcing";
  else wallV = "Unknown";
  const wallWarn = !(seal.arm === "armed" && seal.freshness.current);
  const home = sourceLoaded("/api/posture/home") ? state.posture.home : null;
  const inventory = home && Array.isArray(home.protection_layers) ? home.protection_layers : [];
  const vaultRow = inventory.find(function (r) { return r.id === "encrypted_vault"; });
  const vaultStatus = !home || !vaultRow ? "Unknown" : vaultRow.status === "on" ? "active" : vaultRow.status === "off" ? "off" : "Unknown";
  const memView = sourceLoaded("/api/posture/hermes-memory") && state.evidence && state.evidence.hermesMemory ? state.evidence.hermesMemory.view : null;
  const memStatus = memView && memView.status === "available"
    ? (memView.chain_verdict === "verified" && memView.integrity_findings_count === 0 ? "verified" : "degraded")
    : (memView && memView.reason === "no_memory_vault" ? "not configured" : (vaultStatus === "active" ? "vault ready" : "Unknown"));
  const digest = home && home.digest;
  const digestCheck = home ? auditChainCheckCurrent(digest, home.panels && home.panels.digest) : false;
  const auditStatus = !home || !digest ? "Unknown"
    : digest.chain_verdict === "findings" ? "findings detected"
    : digestCheck && digest.chain_verdict === "verified" ? "verified"
    : digestCheck && digest.chain_verdict === "verified_suffix_only" ? "verified (suffix)"
    : "Unknown";
  const pending = heldApprovalItems(null).length;
  const approvalsEvidence = approvalQueueEvidence();
  const approvalsValue = !sourceLoaded(HUB + "/inbox") || state.inboxRedacted ? "Unknown" : approvalsEvidence.earned ? "clear" :
    pending + (approvalsEvidence.full ? "+" : "") + " waiting" + (approvalsEvidence.unknown ? "; " + approvalsEvidence.unknownLine : "");
  return [
    {
      id: "enf-wall",
      k: "Castle Wall (OS network boundary)",
      v: wallV,
      warn: wallWarn,
      unknown: wallV === "Unknown",
      help: "Kernel-level macOS Network Extension (or NIC-less microVM gate) that drops all outbound agent connections not on your signed allowlist."
    },
    {
      id: "enf-memory",
      k: "Agent Memory governance",
      v: memStatus,
      warn: memStatus === "degraded",
      off: memStatus === "not configured",
      unknown: memStatus === "Unknown",
      help: "Isolates durable agent memory writes and recalls inside an encrypted vault with Ed25519 provenance verification and secret-floor screening."
    },
    {
      id: "enf-vault",
      k: "Encrypted vault (AES-256-GCM)",
      v: vaultStatus,
      warn: vaultStatus !== "active",
      off: vaultStatus === "off",
      unknown: vaultStatus === "Unknown",
      help: "Encrypts keys, policies, and fortress state at rest using AES-256-GCM unlocked via local macOS Keychain or passphrase custody."
    },
    {
      id: "enf-audit",
      k: "Signed audit chain (Ed25519)",
      v: auditStatus,
      warn: auditStatus !== "verified",
      unknown: auditStatus === "Unknown",
      help: "Tamper-evident hash chain and Ed25519 producer signatures over network verdicts, vault unlocks, and policy decisions."
    },
    {
      id: "enf-charter",
      k: "Charter approvals",
      v: approvalsValue,
      warn: approvalsValue !== "clear",
      unknown: approvalsValue === "Unknown",
      help: "Holds sensitive Tier 1 and Tier 2 operations in the approval queue until you explicitly allow or deny them."
    }
  ];
}

function renderEnforcementScreen() {
  const home = state.posture.home;
  const head =
    '<div class="page-head"><div>' +
      '<p class="eyebrow">Enforcement</p>' +
      '<h1>What is enforced on this machine.</h1>' +
      '<p class="sub">Active protections verified on this host. Click any question mark to see what each protection enforces.</p>' +
    '</div></div>';
  if (!sourceLoaded("/api/posture/home") || !home) {
    const why = state.posture.homeError
      ? 'Enforcement status unavailable. This dashboard could not read the latest check. ' + escHtml(state.posture.homeError)
      : 'Enforcement status unavailable. Current data is Unknown.';
    return '<section class="concierge-wrap">' + head +
      '<section class="card"><p class="muted">' + why + '</p></section>' + renderSourceRead("/api/posture/home") +
      '</section>';
  }
  const wall = postureWallLabel(home.castle_wall && home.castle_wall.arm_state);
  const wallEvidenceAt = home.castle_wall && home.castle_wall.last_enforcement_evidence_at;
  const wallAge = wallEvidenceAt ? relTimeFromIso(wallEvidenceAt) : "";
  const wallAgeHtml = wallAge
    ? '<span class="pm-fresh" title="' + escHtml(wallEvidenceAt) + '">last enforcement evidence ' + escHtml(wallAge) + '</span>'
    : '<span class="pm-fresh none">no enforcement evidence yet</span>';
  const vaultProvision = home.castle_wall && home.castle_wall.castle_wall_provision;
  const vaultNotice = vaultProvision === "not_yet_walled"
    ? '<p class="muted">This vault is not on ${LOCAL_CASTLE_WALL_SUBJECT_PLACEHOLDER}\'s Castle Wall yet, so the wall state above is the machine\'s, not this vault\'s.</p>'
    : "";
  const layers = activeEnforcementLines().map(function (l) {
    const dotCls = layerDotClass(l);
    return '<div class="pp-line"><span class="' + dotCls + '"></span>' +
      '<span class="pp-k">' + escHtml(l.k) + renderHelpTipButton(l.id, l.k) + renderHelpTipBox(l.id, l.help) + '</span>' +
      '<span class="pp-v">' + escHtml(l.v) + '</span></div>';
  }).join("");
  return [
    '<section class="concierge-wrap">',
      head,
      '<section class="card">',
        '<div class="card-head-row"><h3>Active protections</h3><span class="' + wall.cls + '">' + escHtml(wall.text) + '</span></div>',
        '<div class="evidence pm-foot">' + wallAgeHtml + '<a class="pm-ev" href="#activity">Open Evidence &rarr;</a></div>',
        '<div id="castle-wall-liveness" aria-label="Castle Wall liveness"></div>',
        vaultNotice,
        '<div class="enforcement-layers">' + layers + '</div>',
        renderSourceRead("/api/sovereignty"),
      '</section>',
      renderBlockedActivity(home.digest, home.panels?.digest),
      posturePanelContent(home, "digest", renderAuditBlockedDestinations(home.digest, home.panels?.digest)),
      auditVerificationNote(home),
      '<section class="card">',
        // A roster miss is Unknown even in the heading outside the panel wrapper.
        '<h3>Per-agent enforcement (' + (home.panels && home.panels.agents_roster?.state !== "fresh" ? "Unknown" : (home.agents || []).length) + ')</h3>',
        posturePanelContent(home, "agents_roster", renderPostureAgentRows(home)),
      '</section>',
    '</section>'
  ].join("");
}

// 25 rows per page keeps the console scannable; 20 pages bound sorting and retained snapshots.
const MFP_PAGE_SIZE = 25;
const MFP_RECORD_LIMIT = MFP_PAGE_SIZE * 20;
// Evidence text is a preview capped at 16 KiB, with the original read available separately.
const MFP_EVIDENCE_CHAR_LIMIT = 16 * 1024;
// Control lists page over all served items so the preview cap cannot hide an operator action.
const MFP_ALL_SERVED = "all-served";
function mfpPage(items, key, scope) {
  const count = scope === MFP_ALL_SERVED ? items.length : Math.min(items.length, MFP_RECORD_LIMIT);
  const last = Math.max(0, Math.ceil(count / MFP_PAGE_SIZE) - 1);
  const page = Math.min(last, Math.max(0, state.mfp.pages[key] || 0));
  state.mfp.pages[key] = page;
  const start = page * MFP_PAGE_SIZE;
  return { rows: items.slice(start, start + MFP_PAGE_SIZE), total: items.length, allServed: scope === MFP_ALL_SERVED, start: start, page: page, last: last };
}
// Read URLs carry the launch session only inside fetch calls; a rendered link would place it in the page and in the
// browser history, so these lists name their count and read age without linking to the raw read.
function mfpPager(page, key, path) {
  return '<div class="mfp-pager"><span>Showing ' + page.rows.length + ' of ' + page.total + ' returned records · read ' + escHtml(sourceReadAge(path) || "Unknown") + '</span>' +
    (!page.allServed && page.total > MFP_RECORD_LIMIT ? '<span>Only the first ' + MFP_RECORD_LIMIT + ' returned records are browsable here.</span>' : '') +
    (page.last ? '<button class="btn" data-action="mfp-page" data-list="' + key + '" data-step="-1"' + (page.page === 0 ? ' disabled' : '') + '>Previous</button>' +
      '<span>Page ' + (page.page + 1) + ' of ' + (page.last + 1) + '</span><button class="btn" data-action="mfp-page" data-list="' + key + '" data-step="1"' + (page.page === page.last ? ' disabled' : '') + '>Next</button>' : '') + '</div>';
}
function mfpEmpty(title, reason, path) {
  return '<div class="overview-empty">' + overviewChip("neutral", "EMPTY") + '<h3>' + title + '</h3><p>' + reason + ' Read ' + escHtml(sourceReadAge(path) || "Unknown") + '.</p>' +
    '<button class="btn" data-action="retry-panel" data-read="' + escHtml(path) + '">Refresh</button></div>';
}
// Only Sentinel wire values carry severity: alert maps to High, warn to Medium and info to Info; any other value reads
// Unknown.
function mfpSeverity(value) {
  // Sentinel wire values alone carry severity evidence; display-scale words are not server verdicts.
  return value === "alert" ? "high" : value === "warn" ? "medium" : value === "info" ? "info" : null;
}
function mfpSeverityMark(value) {
  return mfpDisplaySeverityMark(mfpSeverity(value));
}
// The legend names the display scale independently of the server's narrower severity vocabulary.
function mfpDisplaySeverityMark(level) {
  return level ? '<span class="mfp-severity ' + level + '"><b aria-hidden="true"></b>' + escHtml(sentenceCase(level)) + '</span>' : overviewChip("unknown", "UNKNOWN");
}
// Keep expanded configuration sections open across polling renders; only these two fixed keys persist.
document.addEventListener("toggle", function (event) {
  const target = event.target;
  if (!target || !target.getAttribute) return;
  const key = target.getAttribute("data-mfp-fold");
  if (Object.prototype.hasOwnProperty.call(state.mfp.folds, key)) state.mfp.folds[key] = target.open === true;
}, true);
function mfpFindingAgent(finding) {
  // Missing agent evidence cannot establish fortress-wide scope in either the queue or the drawer.
  return finding.agent_id || "Unknown · agent not served";
}
function renderFindingDrawer(finding) {
  const details = JSON.stringify(finding.details || {}, null, 2);
  const evidence = Array.isArray(finding.evidence_audit_ids) ? finding.evidence_audit_ids : [];
  return '<aside class="mfp-drawer" aria-label="Finding evidence"><div class="card-head-row"><h2>Finding evidence</h2><button class="btn" data-action="mfp-finding-close">Close</button></div>' +
    mfpSeverityMark(finding.severity) + ' ' + overviewChip("unknown", "LIFECYCLE UNKNOWN") +
    '<h3>' + escHtml(finding.summary || "Finding") + '</h3><p class="mono">' + escHtml(finding.finding_id) + '</p>' +
    '<dl><dt>Sentinel</dt><dd>' + escHtml(finding.sentinel_id || "Unknown") + '</dd><dt>Agent</dt><dd>' + escHtml(mfpFindingAgent(finding)) +
    '</dd><dt>Observed</dt><dd>' + escHtml(finding.observed_at || "Unknown") + ' · ' + escHtml(finding.observed_at ? relTimeFromIso(finding.observed_at) : "Unknown") + '</dd></dl>' +
    '<h3>Evidence and baseline</h3><p class="muted">Detector-supplied data. Shown as recorded, not as instructions.</p><pre>' + escHtml(details.slice(0, MFP_EVIDENCE_CHAR_LIMIT)) + '</pre>' +
    (details.length > MFP_EVIDENCE_CHAR_LIMIT ? '<p>Evidence preview truncated at ' + MFP_EVIDENCE_CHAR_LIMIT + ' characters of ' + details.length + '.</p>' : '') +
    '<h3>Audit references</h3><p>Showing ' + Math.min(evidence.length, MFP_PAGE_SIZE) + ' of ' + evidence.length + ' recorded references.</p><ul>' +
    evidence.slice(0, MFP_PAGE_SIZE).map(function (id) { return '<li class="mono">' + escHtml(id) + '</li>'; }).join("") + '</ul><a href="#activity">Open Evidence</a></aside>';
}
`;
