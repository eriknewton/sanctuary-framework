import { composeProtectionLayers } from "./contracts.js";

/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`function postureLayerLines() {
  const d = state.posture.data;
  const seal = deriveSeal();
  var wallV;
  if (seal.arm === "armed" && seal.freshness.current) wallV = "enforcing";
  else if (seal.arm === "armed") wallV = "evidence not current";
  else if (seal.arm === "coarse_only") wallV = "coarse-only (exclusive egress not live)";
  else if (seal.arm === "degraded") wallV = "degraded";
  else if (seal.arm === "locked_down") wallV = "locked down";
  else if (seal.arm) wallV = "not enforcing";
  else wallV = "unknown";
  const wallWarn = !(seal.arm === "armed" && seal.freshness.current);
  const home = sourceLoaded("/api/posture/home") ? state.posture.home : null;
  // Must match protection_layers in principal-policy/posture-home-types.ts.
  const inventory = home && Array.isArray(home.protection_layers)
    ? home.protection_layers : ${JSON.stringify(composeProtectionLayers({}))};
  const layers = inventory.map(function (row) {
    // The shared observation may lose freshness while the page remains open.
    const status = row.id === "castle_wall" && row.status === "on" && !evidenceCurrent(home && home.castle_wall)
      ? "unknown" : row.status;
    const detail = row.id === "castle_wall" && home && home.castle_wall && home.castle_wall.arm_state === "coarse_only"
      ? "; coarse-only (exclusive egress not live)" : "";
    return { k: row.name, v: (status === "unknown" ? "Unknown" : status.replace("_", " ")) + detail,
      unknown: status === "unknown", off: status === "off" || status === "not_built" };
  });
  const pending = heldApprovalItems(null).length;
  const approvalsEvidence = approvalQueueEvidence();
  // Only a complete, readable queue without recognized or unknown holds can earn a clear Charter row.
  const approvalsValue = !sourceLoaded(HUB + "/inbox") || state.inboxRedacted ? "Unknown" : approvalsEvidence.earned ? "clear" :
    pending + (approvalsEvidence.full ? "+" : "") + " waiting" + (approvalsEvidence.unknown ? "; " + approvalsEvidence.unknownLine : "");
  return [
    { k: "What was evidenced", v: seal.freshness.what, warn: !seal.freshness.current, off: seal.freshness.state === "absent" },
    { k: "Evidence time", v: seal.freshness.detail, warn: !seal.freshness.current, off: seal.freshness.state === "absent" },
    { k: "Freshness window", v: seal.freshness.windowKnown ? "within " + seal.freshness.windowLabel : "unknown", warn: !seal.freshness.windowKnown },
    // The shared inventory supplements the live seal's boundary observation.
    { k: "Castle Wall (boundary)", v: wallV, warn: wallWarn },
    // Every value short of earned clear keeps the warning; unknown values retain the shared Unknown dot.
    { k: "Charter approvals", v: approvalsValue, warn: approvalsValue !== "clear" },
    // A Heralds layer that is configured but not active is not signing: it
    // reads "configured" with the warn dot, never the pass dot.
    { k: "Heralds (reputation)", v: !sourceLoaded("/api/sovereignty") || !d || !d.layers || !d.layers.l4 ? "Unknown" : d.layers.l4.status === "active" ? "signed" : "configured", warn: !sourceLoaded("/api/sovereignty") || !d || !d.layers || !d.layers.l4 || d.layers.l4.status !== "active" }
  ].concat(layers);
}

// Tier 1 lockdown click. Two-step: POST returns 202 + inbox_item_id, button
// transitions to "pending"; only the inbox approval lifts the controller call.
async function onLockdownClick() {
  if (state.tier1.lockdown.state !== "idle") return;
  try {
    const r = await api("/agents/all/lockdown", { method: "POST", body: {} });
    state.tier1.lockdown = { state: "pending", inboxItemId: r.data.inbox_item_id };
    renderTopbar();
  } catch (e) {
    if (e.status === 404) {
      toast("Fortress-level lockdown endpoint not yet wired. Use per-agent lockdown.", "error");
    } else {
      toast("Lockdown request failed: " + e.message, "error");
    }
  }
}

async function onAgentControl(agentId, action) {
  const label = agentControlLabel(action);
  try {
    const r = await api("/agents/" + encodeURIComponent(agentId) + "/" + action, { method: "POST", body: {} });
    if (r.data && r.data.status === "approval_pending") {
      toast("Approval pending. See inbox.", "info");
    } else {
      toast('"' + label + '" applied to ' + agentId, "info");
    }
    await fetchAll(true);
    rerender();
  } catch (e) {
    if (e.status === 422) {
      toast('Sanctuary cannot apply "' + label + '" for this agent.', "error");
    } else {
      toast('"' + label + '" failed. Try again.', "error");
    }
  }
}

function decisionNotAdmissible(ids) {
  // Invariant: a decision is sent only against a loaded inbox read in which every admitted id is still held; a
  // stale selection, a resolved row or a queue that could not be re-read sends nothing and says why.
  if (!sourceLoaded(HUB + "/inbox")) return "the queue has not been read since it last changed, so nothing was sent. Re-read the queue first.";
  const gone = ids.filter(function (id) { const item = state.inbox.find(function (i) { return i.item_id === id; }); return !item || item.resolved || approvalExpired(item); });
  if (gone.length === 0) return "";
  return (ids.length === 1 ? "the request is no longer waiting in the loaded queue"
    : gone.length + " of the " + ids.length + " selected items " + (gone.length === 1 ? "is" : "are") + " no longer waiting in the loaded queue") + ", so nothing was sent.";
}
function state_NOTADMITTEDDecision(fields, reason) {
  // Nothing was sent, so no lock is taken; the retained result still tells the operator what did not happen.
  if (decisionInFlight()) return;
  const notSent = decisionVerb(fields.action) + " was not sent for " + fields.subject + ": " + reason;
  const current = state.approvals.result;
  if (current && current.status === "uncertain") {
    // Invariant: an unconfirmed result is replaced only by a decision that was sent; a later click that sends
    // nothing is noted on it (one slot, so repeated clicks cannot grow it) and the warning stays unclearable.
    current.notSent = "Your next " + notSent;
    // The note names its own request, so it carries that request's held operation; rendering it with the
    // unconfirmed result's metadata would leave this request's name outside the delimited element.
    current.notSentHeldOperation = fields.heldOperation || null;
    announceDecision(current);
    renderFeedback();
    return;
  }
  state.approvals.result = Object.assign({ status: "not_sent", rule: null, refresh: "loaded", records: [] }, fields, { message: notSent });
  announceDecision(state.approvals.result);
  rerender();
}
async function onInboxAction(itemId, action) {
  // A refusal of the same owned card may supersede its waiting grant; the old result cannot settle the new lock.
  const selected = state.inbox.find(function (item) { return item.item_id === itemId; });
  if (decisionInFlight() && !(action === "deny" && canRefuseInFlight(selected))) return false;
  const fields = { kind: "item", action: action, itemId: itemId, ids: [itemId], subject: decisionSubject(itemId), heldOperation: decisionHeldOperation(itemId) };
  const blocked = decisionNotAdmissible([itemId]);
  if (blocked) { state_NOTADMITTEDDecision(fields, blocked); return false; }
  const result = state_ADMITTEDDecision(fields);
  let acknowledged = false;
  await runDecision(result, async function () {
    const outcome = await performInboxAction(itemId, action, result.subject);
    result.approvalId = outcome.approvalId;
    result.attemptId = outcome.attemptId;
    result.recordingLine = outcome.recordingLine;
    settleDecision(result, outcome.status, outcome.message);
    acknowledged = outcome.status === "acknowledged";
  });
  return acknowledged;
}

// ── Decision result: one retained outcome for every inbox decision ─────
// Every per-item and batch decision is admitted into state.approvals.result and settles there; the screens
// with decision controls render from it, and nothing else reports a decision. Named states, in order:
// state_ADMITTEDDecision, then settleDecision (acknowledged, refused or uncertain), then
// refreshAfterDecision, then state_RELEASEDDecision. The lock (state.approvals.lock) is the admitted result
// and is held through the refresh, so no new decision is taken against a list the last one has not re-read.
// Must match the reason and note text asserted in test/dashboard/v1_1/approval-decision-result.test.ts.
const DECISION_BUSY_REASON = "Another decision is being sent.";
const DECISION_REREAD_NOTE = "The queue could not be re-read after this decision, so this list may be out of date.";
const DECISION_UNCERTAIN_ADVICE = "The decision may or may not have been applied. Check the queue before deciding again.";
const DECISION_VERB = { approve: "Allow once", deny: "Deny", dismiss: "Dismiss", archive: "Archive", delete: "Delete", snooze: "Snooze" };
const DECISION_DONE = { approve: "Allowed once", deny: "Denied", dismiss: "Dismissed", archive: "Archived", delete: "Deleted", snooze: "Snoozed" };
const DECISION_REREAD_BUSY_REASON = "The queue is being re-read after a decision.";
// not_sent is client-side only: nothing reached the server, so it is neither a refusal (a 4xx) nor unconfirmed.
const DECISION_HEADLINE = { pending: "Sending your decision", acknowledged: "Decision taken", refused: "Decision refused", uncertain: "Decision unconfirmed", not_sent: "Decision not sent" };
const DECISION_UNCERTAIN_STAYS = "This result stays on screen until your next decision replaces it.";
// The fixed sentence a not-sent note falls back to when its text cannot be shown safely.
const DECISION_NOT_SENT_FIXED = "Your next decision was not sent.";

function decisionInFlight() { return !!state.approvals.lock || exitRekeyActive; }
function decisionVerb(action) { return DECISION_VERB[action] || action; }
function decisionDone(action) { return DECISION_DONE[action] || "Done"; }
function decisionSubject(itemId) {
  // Captured at admission: after the refresh the item may have left the served projection.
  const item = state.inbox.find(function (i) { return i.item_id === itemId; });
  if (!item) return "(request " + itemId + ")";
  // The category is an internal token (state_export); the operator reads it as words (state export). A held operation
  // name is untrusted, so it keeps its quoted, escaped form, which renderFeedbackText turns into the delimited element.
  const operation = approvalHeldOperation(item) === null ? approvalOperation(item).replace(/_/g, " ") : approvalOperationText(item);
  return operation + " by " + approvalAgentId(item) + " (request " + itemId + ")";
}
// The held operation name a decision is about, captured at admission with its subject, so the feedback can show it as
// the delimited element even after the item leaves the served projection.
function decisionHeldOperation(itemId) {
  const item = state.inbox.find(function (i) { return i.item_id === itemId; });
  return item ? approvalHeldOperation(item) : null;
}
// Feedback text as HTML. Invariant: a feedback line shows its own text only when that text has no double quote at
// all, or when every double quote in it belongs to an exact occurrence of heldSubjectText(name) for the name in the
// line's own metadata (heldOperation: the single decision's, the batch record's own, or the not-sent note's), found
// by exact string match of that known encoding; each such occurrence is shown as the delimited held-subject element.
// Any other quote, anywhere in the line, means the text is not shown and the fixed console sentence stands in for it.
// Allowlist, not a parser: no quoted run is ever shown as an element built from its own text, so name bytes the
// metadata does not account for can never become prose or a misleading element.
function renderFeedbackText(text, heldOperation, fixed) {
  const raw = String(text);
  if (raw.indexOf('"') < 0) return escHtml(raw);
  const held = typeof heldOperation === "string" && heldOperation ? heldOperation : null;
  if (held === null) return escHtml(fixed);
  const parts = raw.split(heldSubjectText(held));
  if (parts.length < 2 || parts.some(function (part) { return part.indexOf('"') >= 0; })) return escHtml(fixed);
  return parts.map(escHtml).join(heldSubjectHtml(held, false));
}
// The fixed console sentence a feedback line falls back to when its text cannot be shown safely.
function decisionFixedSentence(status) {
  return (DECISION_HEADLINE[status] || "Decision result") + ".";
}
function decisionHeadline(result) {
  // A batch that was taken for some items and refused for others says so in its headline, never "taken" alone.
  if (result.status === "acknowledged" && result.records.some(function (rec) { return rec.status !== "acknowledged"; })) return "Decision partly taken";
  return DECISION_HEADLINE[result.status];
}
function endSentence(text) {
  const t = String(text || "").trim();
  return t ? (/[.!?]$/.test(t) ? t : t + ".") : "";
}
function announceDecision(result) {
  // The shell live region outlives every #main repaint, so an announcement is never lost to innerHTML replacement.
  const region = document.getElementById("decision-announcement");
  // The re-read note is part of the announcement, so a screen reader hears that the list may be stale.
  if (region) region.textContent = decisionHeadline(result) + ". " + result.message + (result.refresh === "unavailable" ? " " + DECISION_REREAD_NOTE : "") + (result.notSent ? " " + result.notSent : "");
}
function state_ADMITTEDDecision(fields) {
  // Invariant: the lock and the retained result are set together, so the paused controls and the status text
  // can never disagree about whether a decision is in flight.
  const result = Object.assign({ status: "pending", rule: null, refresh: "pending", records: [] }, fields);
  result.message = "Sending " + decisionVerb(result.action) + " for " + result.subject + ". Other decision controls are paused until the server answers.";
  state.approvals.lock = result;
  state.approvals.result = result;
  state.approvals.inFlightItemId = result.kind === "item" ? result.itemId : null;
  announceDecision(result);
  rerender();
  return result;
}
function settleDecision(result, status, message) {
  // Invariant: only the result holding the lock settles, and only once; a late or foreign settlement is
  // dropped, so the retained outcome always belongs to the admitted request.
  if (state.approvals.lock !== result || result.status !== "pending") return;
  result.status = status;
  result.message = message;
  announceDecision(result);
  rerender();
}
function extendDecision(result, text, rule) {
  if (state.approvals.lock !== result) return;
  result.message += " " + text;
  if (rule) result.rule = rule;
  announceDecision(result);
  rerender();
}
async function refreshAfterDecision(result) {
  // The refresh never changes the decision status; only current inbox evidence can confirm the re-read.
  let loaded = false;
  const inboxJob = jobsForPaths([HUB + "/inbox"])[0];
  try {
    const initial = queuePanel(inboxJob);
    rerender();
    if (!(await initial)) {
      const replacement = trailingPanels.get(inboxJob) || pendingPanels.get(inboxJob);
      // One replacement bounds lock ownership even when more stream frames keep invalidating the queue.
      if (replacement && replacement !== initial) await settlePanelRead(replacement);
    }
    loaded = sourceLoaded(HUB + "/inbox");
  } catch (e) { loaded = false; }
  finally {
    // Inbox settlement frees the browser connection before independent panels can occupy its limited pool.
    void fetchAll(true, panelJobs.filter(function (job) { return job.load !== loadInboxPrefs && job !== inboxJob; }), true).catch(function () { /* Each panel reports its own failure. */ });
  }
  if (state.approvals.lock !== result) return;
  result.refresh = loaded ? "loaded" : "unavailable";
  if (!loaded) announceDecision(result);
}
function state_RELEASEDDecision(result) {
  if (state.approvals.lock !== result) return;
  state.approvals.lock = null;
  state.approvals.inFlightItemId = null;
  // Consent belongs to the selected request; a decision on another row leaves it in place.
  if (result.ids.indexOf(state.approvals.selectedId) >= 0) resetApprovalConsent();
  rerender();
}
async function runDecision(result, send) {
  try {
    try { await send(); }
    catch (e) { settleDecision(result, "uncertain", "The server's answer could not be read (" + ((e && e.message) || "no detail") + "). " + DECISION_UNCERTAIN_ADVICE); }
    await refreshAfterDecision(result);
  } finally { state_RELEASEDDecision(result); }
}
function decisionRefusedByServer(error) {
  // Invariant: only a 4xx answer proves the server refused; no answer, a 5xx or an unreadable body leaves the
  // decision uncertain, never refused and never acknowledged.
  const status = error && error.status;
  return typeof status === "number" && status >= 400 && status < 500;
}
// Must match the approved lift-refusal detail contract in server/src/hub/api-router.ts.
// Must match HubApprovalRefusalError codes in hub/errors.ts and the router-owned serialization in hub/api-router.ts.
function approvalRefusalSentence(body) {
  if (!body) return "";
  if (body.public_code === "approval_expired" && Number.isSafeInteger(body.expired_after_seconds) && body.expired_after_seconds >= 0)
    return "This request expired after " + body.expired_after_seconds + " seconds and was denied automatically. The agent was told no. Ask the agent to try again.";
  if (body.public_code === "approval_already_decided" && Number.isFinite(parseEvidenceTimestamp(body.decided_at)))
    return "Already decided at " + shortTime(body.decided_at) + ", from this dashboard or another surface.";
  if (body.public_code === "approval_not_found")
    return "This request is no longer waiting. If the server restarted, every request that was waiting was denied.";
  return "";
}
function decisionOutcomeFromError(action, subject, error, item) {
  const approvalSentence = approvalRefusalSentence(error && error.body);
  if (decisionRefusedByServer(error) && approvalSentence) return { status: "refused", message: approvalSentence };
  const http = error && typeof error.status === "number" ? " (HTTP " + error.status + ")" : "";
  const reason = (error && error.message) || "no answer from the server";
  if (decisionRefusedByServer(error)) {
    // A Tier 1 dismiss returns 409 (binding addendum 1.2) and the operator needs the next step, not the code; any
    // other 409 (for example a request another surface already resolved) keeps the server's own reason.
    const tier1Dismiss = error.status === 409 && action === "dismiss" && !!item && item.tier === "tier1";
    const detail = tier1Dismiss ? "Tier 1 items cannot be dismissed. Approve or deny instead." : endSentence(reason + http);
    // A refusal proves only that this decision was not applied; the queue below shows the request's current state.
    return { status: "refused", message: decisionVerb(action) + " was refused for " + subject + ": " + detail + " The decision was not applied." };
  }
  return { status: "uncertain", message: "The server did not confirm " + decisionVerb(action) + " for " + subject + " (" + reason + http + "). " + DECISION_UNCERTAIN_ADVICE };
}
function decisionAcknowledges(body, itemId) {
  // Invariant: an acknowledgement is only a 2xx body that names the admitted item as resolved; a 2xx that says
  // anything else is uncertain, so the screen never shows a decision the server did not confirm.
  const item = body && body.data && body.data.item;
  return !!(item && item.item_id === itemId && item.resolved === true);
}
function decisionRecordLine(item, action) {
  if (!item || (action !== "approve" && action !== "deny")) return "";
  // Must match HubApprovalPendingItem.decision_recording in contracts/v1.1/hub-events.ts.
  if (item.decision_recording === "failed") return " Decision was not recorded.";
  if (item.decision_recording === "pending") return " Not yet confirmed in your audit log.";
  if (item.decision_recording === "recorded") return " Recorded in your audit log.";
  return isCharterApprovalItem(item) ? " Recorded in your audit log." : " Marked decided in this inbox.";
}
// The host id must match decision-feedback-result in html.ts. Clear uses this
// patch directly so it does not replace route nodes or restore input focus.
let lastFeedbackHtml = null;
function renderFeedback() {
  const host = document.getElementById("decision-feedback-result");
  if (!host) return;
  const html = renderDecisionResult();
  // Compare emitted strings: DOM serialization changes quote entities and would replace focused Clear.
  if (lastFeedbackHtml !== html) {
    host.innerHTML = html;
    lastFeedbackHtml = html;
    // A changed result starts at F's origin so stale scrolling cannot hide its headline.
    const feedback = document.getElementById("feedback");
    if (feedback) feedback.scrollTop = 0;
  }
}
function renderDecisionResult() {
  const r = state.approvals.result;
  if (!r || r.cleared) return "";
  const note = r.refresh === "unavailable" ? " " + DECISION_REREAD_NOTE : r.status !== "pending" && r.refresh === "pending" ? " Re-reading the queue." : "";
  // Each record renders with its own request's held operation: a batch result has no single name of its own.
  const records = r.records.length
    ? '<ul>' + r.records.map(function (rec) { return '<li>' + renderFeedbackText(rec.message, rec.heldOperation, decisionFixedSentence(rec.status)) + '</li>'; }).join("") + '</ul>' : "";
  // Clear waits for the release: a result cannot leave the screen while its decision still holds the lock. An
  // unconfirmed result has no Clear at all: the operator owes the queue a check, and only the next decision
  // replaces the warning, so it cannot be dismissed unread.
  const stays = r.status === "uncertain" ? " " + DECISION_UNCERTAIN_STAYS : "";
  // The not-sent note is about a different request than the result, so it renders with that request's metadata.
  const notSent = r.status === "uncertain" && r.notSent ? " " + renderFeedbackText(r.notSent, r.notSentHeldOperation, DECISION_NOT_SENT_FIXED) : "";
  const clear = r.status === "pending" || r.status === "uncertain" ? "" : '<button class="btn btn-sm" data-action="decision-result-clear"' + approvalDecisionDisabled() + '>Clear</button>';
  return '<section class="decision-result" data-decision-status="' + r.status + '" aria-label="Decision result"><div><strong>' + decisionHeadline(r) + '</strong><p>' + renderFeedbackText(r.message, r.heldOperation, decisionHeadline(r) + ".") + escHtml(note + stays) + notSent + '</p>' + records + '</div>' + clear + '</section>';
}
function decisionFirstSentence(message) {
  const first = message.split(". ")[0];
  return first.slice(-1) === "." ? first : first + ".";
}
function renderDecisionBatchInline() {
  // The Evidence inbox repeats the last batch status beside its toolbar; full text stays in F.
  const r = state.approvals.result;
  if (!r || r.kind !== "batch") return "";
  // A partly taken batch keeps its whole short message here, so the refusal is not dropped with the second sentence.
  const line = r.status === "pending" ? "Sending " + decisionVerb(r.action) + " for " + r.ids.length + " selected item" + (r.ids.length === 1 ? "" : "s") + "."
    : r.status === "acknowledged" ? (decisionHeadline(r) === DECISION_HEADLINE.acknowledged ? decisionFirstSentence(r.message) : r.message)
    : r.status === "refused" ? (/^(This request|Already decided)/.test(r.message) ? decisionFirstSentence(r.message) : "Refused.")
    : r.status === "not_sent" ? "Not sent."
    : "Unconfirmed.";
  return '<p class="decision-inline" data-decision-status="' + r.status + '">' + escHtml(line) + '</p>';
}
function renderDecisionInline(item) {
  // The drawer and rows repeat the status for the decided request; full text stays in F.
  const r = state.approvals.result;
  if (!r || r.kind !== "item" || r.itemId !== item.item_id || item.resolved) return "";
  const line = r.status === "pending" ? "Sending " + decisionVerb(r.action) + "."
    : r.status === "acknowledged" ? decisionDone(r.action) + "."
    : r.status === "refused" ? (/^(This request|Already decided)/.test(r.message) ? decisionFirstSentence(r.message) : "Refused.")
    : r.status === "not_sent" ? "Not sent."
    : "Unconfirmed.";
  return '<p class="decision-inline" data-decision-status="' + r.status + '">' + escHtml(line) + '</p>';
}

// Below the stacking breakpoint the drawer sits under the whole queue, so selecting a row moves focus to
// the drawer's heading, which brings it into view. The target is a heading, not a decision control, so a
// stray key press after the click cannot decide.
function focusApprovalDrawer() {
  const main = document.getElementById("main");
  const head = main && main.querySelector('[data-approval-drawer-focus="1"]');
  if (head && typeof head.focus === "function") head.focus();
}
function focusTier1Cancel() {
  const main = document.getElementById("main");
  const cancel = main && main.querySelector('[data-action="approval-cancel-tier1-allow"]');
  if (cancel) cancel.focus();
}
function state_ARMEDTier1(itemId) {
  const item = state.inbox.find(function (i) { return i.item_id === itemId; });
  // Arming binds consent to the current unresolved Tier 1 request, never a stale or in-flight row.
  if (!item || item.resolved || approvalExpired(item) || item.tier !== "tier1" || state.approvals.selectedId !== itemId || decisionInFlight()) return;
  state.approvals.confirmingTier1Id = itemId;
  state.approvals.cancelledTier1Id = null;
  rerender();
  focusTier1Cancel();
}
function state_CANCELLEDTier1(itemId) {
  // An in-flight approval cannot be cancelled by a local control after submission.
  if (decisionInFlight()) return;
  // Cancellation disarms the request before repainting, so no subsequent Confirm can submit it.
  state.approvals.confirmingTier1Id = null;
  state.approvals.cancelledTier1Id = itemId;
  rerender();
  focusTier1Cancel();
}
async function state_APPROVINGAlwaysAllow(itemId) {
  const item = state.inbox.find(function (i) { return i.item_id === itemId; });
  // Only an explicitly checked, available standing option on this waiting item can begin promotion.
  if (!item || item.resolved || state.approvals.selectedId !== itemId || !state.approvals.alwaysAllow || !approvalStandingState(item).enabled || decisionInFlight()) return;
  const op = promotableOperation(item);
  const fields = { kind: "item", action: "approve", itemId: itemId, ids: [itemId], subject: decisionSubject(itemId), heldOperation: decisionHeldOperation(itemId), rule: "pending" };
  const blocked = decisionNotAdmissible([itemId]);
  if (blocked) { state_NOTADMITTEDDecision(fields, blocked); return; }
  const result = state_ADMITTEDDecision(fields);
  await runDecision(result, async function () {
    const outcome = await performInboxAction(itemId, "approve", result.subject);
    result.approvalId = outcome.approvalId;
    result.attemptId = outcome.attemptId;
    result.recordingLine = outcome.recordingLine;
    settleDecision(result, outcome.status, outcome.message);
    // Invariant: a refused or unconfirmed approval never grants a standing rule; only an acknowledged approval reaches compile.
    if (outcome.status !== "acknowledged") { extendDecision(result, "No standing rule was requested.", "refused"); return; }
    await state_PROMOTINGAlwaysAllow(result, itemId, op);
  });
}
async function state_PROMOTINGAlwaysAllow(result, itemId, op) {
  try {
    await onInboxPromote(itemId, op);
    extendDecision(result, "Standing rule added: agents may " + op.replace(/_/g, " ") + " without asking.", "added");
  } catch (e) {
    // The approval already succeeded, so a policy failure reports that partial outcome in words, never as a refused decision.
    extendDecision(result, e && e.ruleUncertain
      ? "The standing rule may not have been added: " + endSentence(e.message) + " Check the policy before relying on it."
      : "The standing rule was not added: " + endSentence((e && e.message) || "no detail"), e && e.ruleUncertain ? "uncertain" : "refused");
  }
}
`;
