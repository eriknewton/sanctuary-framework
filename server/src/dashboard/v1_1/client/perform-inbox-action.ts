
/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`async function performInboxAction(itemId, action, subject) {
  // WP-V1.2 reshape: direct-agent chat surface removed; the
  // pending-approval bookkeeping that previously synced with chat
  // session state is gone. Inbox approve/deny now is a clean inbox-only
  // resolve with the lockdown / exit-drill side effects preserved.
  // After approve, the inspect panel for the bound agent (if any) is
  // re-fetched via the route, not through state mutation.
  // Returns the settled outcome { status, message } for the caller's retained result; it never reports on its own.
  const item0 = state.inbox.find(function (x) { return x.item_id === itemId; });
  const boundAgentId = (item0 && item0.agent_id) || null;
  // The subject was captured at admission, so a row that moves during the request cannot rewrite the sentence.
  subject = subject || decisionSubject(itemId);
  const deliveryEpoch = exitRekeyEpoch;
  let r;
  try {
    r = await api("/inbox/" + encodeURIComponent(itemId) + "/" + action, { method: "POST", body: {} });
  } catch (e) {
    // Only an uncertain answer (no answer, a 5xx, an unreadable body) can mean the export ran without delivering its key;
    // a 4xx proves the server refused before any export, so the refusal sentence applies and no key was ever at stake.
    if (item0 && item0.operation_category === "exit_bundle_export" && action === "approve" && !decisionRefusedByServer(e)) return { status: "uncertain", message: EXIT_REKEY_LOST };
    return decisionOutcomeFromError(action, subject, e, item0);
  }
  const delivered = consumeOneTimeExport(r, itemId, action, deliveryEpoch);
  if (!decisionAcknowledges(r, itemId)) {
    return { status: "uncertain", message: "The server answered but did not confirm " + decisionVerb(action) + " for " + subject + ". " + DECISION_UNCERTAIN_ADVICE };
  }
  const item = r.data.item;
  // payload is resolved here, before the lockdown and exit-drill branches, so both can
  // read it. Declaring it inside the lockdown if-block puts it out of scope for the
  // exit-drill branch and causes ReferenceError when the lockdown branch did not execute.
  const payload = item.resolution_payload || {};
  let effect = "";
  if (item.operation_category === "exit_bundle_export" && action === "approve" && !delivered) effect = " " + (payload.state_entry_count === 0 ? EXIT_REKEY_EMPTY : EXIT_REKEY_UNAVAILABLE);
  if (item && state.tier1.lockdown.inboxItemId === itemId) {
    if (action === "approve" && payload.outcome === "engaged") {
      state.tier1.lockdown.state = "engaged";
      effect = " Lockdown engaged.";
    } else if (action === "approve" && payload.outcome === "partial") {
      state.tier1.lockdown.state = "partial";
      effect = " Lockdown partially applied. At least one confined agent did not confirm a live stop.";
    } else {
      state.tier1.lockdown.state = "idle";
      if (action === "approve" && payload.outcome) {
        effect = " Lockdown outcome: " + payload.outcome + ".";
      }
    }
    renderTopbar();
  }
  if (state.exitDrill.inboxItemId === itemId && action === "approve") {
    // A7: read the real export values from resolution_payload rather than
    // a placeholder, so the dashboard renders the honest state_entry_count
    // and warnings. payload is in scope from the outer block above.
    // state_entry_count accepts only nonneg integers; fractional or negative
    // values are stored as null so the renderer omits the field rather than
    // displaying a nonsensical count.
    // warnings accepts only string entries; non-string entries are filtered
    // out before they reach escHtml so a future coercion change cannot widen
    // the injection surface.
    const rawCount = payload.state_entry_count;
    const secCount = (typeof rawCount === "number" && Number.isInteger(rawCount) && rawCount >= 0) ? rawCount : null;
    const rawWarnings = payload.warnings;
    const secWarnings = Array.isArray(rawWarnings)
      ? rawWarnings.filter(function(w) { return typeof w === "string"; })
      : undefined;
    state.exitDrill.bundleResult = {
      bundle_dir: payload.bundle_dir || "(see activity feed)",
      manifest_hash: payload.manifest_hash || "",
      artifact_count: typeof payload.artifact_count === "number" ? payload.artifact_count : 0,
      state_entry_count: secCount,
      warnings: (secWarnings && secWarnings.length > 0) ? secWarnings : undefined,
    };
  }
  // After approve on an agent-bound inbox item, refresh the inspect
  // panel for that agent if the operator is currently viewing it, so
  // the panel reflects the resolved approval.
  if (
    action === "approve" &&
    boundAgentId &&
    state.selectedAgentId === boundAgentId &&
    state.chat.inspect.panelByAgentId[boundAgentId]
  ) {
    void onAgentInspectOpen(boundAgentId);
  }
  return { status: "acknowledged", approvalId: item.approval_audit_id, attemptId: item.decision_attempt_id, recordingLine: decisionRecordLine(item, action), message: decisionDone(action) + ": " + subject + "." + decisionRecordLine(item, action) + effect };
}

// Tunability UX: promote a pending approval into a durable standing rule.
// ONE guided action, backed by the REAL english-policy activator (no stub,
// no parallel path):
//   1. POST /api/policy/compile      -> deterministic "auto-allow <op>"
//                                        yields a tier3_add_operation draft.
//   2. POST /api/policy/drafts/:id/activate
//                                     -> the SAME EnglishPolicyActivator the
//                                        Xi-2 lifecycle uses. Server-side it
//                                        runs the conflict-detector AND the
//                                        #805 config-downgrade gate, so a
//                                        promotion that would WEAKEN posture
//                                        is refused (or requires the explicit
//                                        audited override) and every promote
//                                        emits an audit event.
// Both requests carry the operator bearer via policyApi(); a co-resident
// agent on loopback cannot promote by network position alone. This never
// creates an agent-readable policy path (AGENTS.md hard rule 7): the agent
// sees only the generic gate denial, never the promoted rule.
async function onInboxPromote(itemId, approvedOperation) {
  // The approved operation is captured before refetch because resolved Charter holds leave the projection.
  const op = approvedOperation;
  const compiled = await policyApi("/compile", {
    method: "POST",
    body: { english_text: "auto-allow " + op }
  });
  const draft = compiled && compiled.data && compiled.data.draft;
  // Missing draft evidence cannot authorize an activation.
  if (!draft || !draft.draft_id) throw new Error("Could not prepare a rule for " + op.replace(/_/g, " ") + ".");
  await activateStandingRule(draft.draft_id, op, false);
}

// Activate a compiled standing-rule draft. On a #805 posture-downgrade
// refusal (409), the operator is asked to explicitly confirm; ONLY then do
// we retry with the audited override. The gate is never bypassed silently:
// a refused promote either stops or goes through the operator-confirmed,
// server-audited (policy_force_downgrade_used) path.
// Resolves when the rule is activated and throws otherwise; the caller's retained result carries the outcome.
async function activateStandingRule(draftId, op, force) {
  const path = "/drafts/" + encodeURIComponent(draftId) + "/activate" +
    (force ? "?override_downgrade=true" : "");
  try {
    const activated = await policyApi(path, { method: "POST", body: {} });
    const status = activated && activated.data && typeof activated.data.status === "string" ? activated.data.status : null;
    if (status === "activated") {
      if (state.route === "policy") await loadPolicyView(true);
    } else if (status === null) {
      // Invariant: a 2xx whose body carries no readable status may already have changed the policy, so it is
      // unconfirmed, never a refusal; only an explicit non-activated status is a refusal.
      const unreadable = new Error("the activation answer could not be read.");
      unreadable.ruleUncertain = true;
      throw unreadable;
    } else {
      // Only an explicit activated result establishes that the standing rule was added.
      const notActivated = new Error("Rule not activated (" + status + ").");
      notActivated.ruleRefused = true;
      throw notActivated;
    }
  } catch (e) {
    if (e.status === 409 && !force) {
      // The downgrade gate refused because the rule would WEAKEN protection.
      // Confirm explicitly, then retry through the audited override path.
      const ok = window.confirm(
        "This rule would relax your protection so agents can " + op +
        " without asking you. This is recorded in your audit log. Add it anyway?");
      if (ok) return activateStandingRule(draftId, op, true);
      throw new Error("you chose to keep your protection.");
    }
    let error = e;
    if (e.status === 401 || e.status === 403) {
      error = new Error("Operator token required to change policy.");
    } else if (e.status === 503) {
      error = new Error("Policy engine is not configured on this fortress.");
    }
    // Invariant: a 4xx, a non-activated status, an unconfigured engine or the operator's own cancel is a definite
    // refusal; only an activate call with no readable answer may have taken effect, so only that is uncertain.
    error.ruleUncertain = e.ruleUncertain === true || !(e.ruleRefused || decisionRefusedByServer(e) || e.status === 503);
    throw error;
  }
}

async function onInboxBatchAction(action, until) {
  // The batch shares the one decision lock, so it never overlaps an individual decision or another batch.
  if (decisionInFlight()) return;
  const ids = Object.keys(state.inboxOps.selected).filter(function (id) { return state.inboxOps.selected[id]; });
  if (ids.length === 0) return;
  const fields = { kind: "batch", action: action, ids: ids, subject: ids.length + (ids.length === 1 ? " selected item" : " selected items") };
  const blocked = decisionNotAdmissible(ids);
  if (blocked) { state_NOTADMITTEDDecision(fields, blocked); return; }
  // Each record's subject and held operation are captured at admission, like a single decision's, so a row that
  // moves during the batch cannot rewrite its record, and each record renders with its own request's name.
  const admitted = ids.map(function (id) { return { id: id, subject: decisionSubject(id), heldOperation: decisionHeldOperation(id) }; });
  const result = state_ADMITTEDDecision(fields);
  await runDecision(result, async function () {
    if (action === "dismiss") {
      // Each id takes the same path as an individual decision under the batch's lock, and each outcome is kept.
      for (const entry of admitted) {
        if (exitRekeyActive) break;
        const outcome = await performInboxAction(entry.id, "dismiss", entry.subject);
        result.records.push({ itemId: entry.id, status: outcome.status, message: outcome.message, heldOperation: entry.heldOperation });
      }
      settleBatchFromRecords(result);
    } else if (action === "archive" || action === "delete" || action === "snooze") {
      settleUnifiedBatch(result, ids, await submitUnifiedBatch(action, ids, until));
    } else {
      settleDecision(result, "refused", "Unsupported batch action " + action + "; nothing was sent.");
    }
    // Invariant: the selection clears only on an acknowledgement, so a refused or unconfirmed batch leaves the
    // operator's choice in place for a retry instead of looking done.
    if (result.status === "acknowledged") {
      state.inboxOps.selected = {};
      state.inboxOps.snoozeDialog = null;
    }
  });
}
function settleBatchFromRecords(result) {
  const counts = { acknowledged: 0, refused: 0, uncertain: 0 };
  result.records.forEach(function (rec) { counts[rec.status]++; });
  const total = result.records.length;
  // One unconfirmed item makes the batch unconfirmed; a batch with no acknowledgement is refused.
  const status = counts.uncertain ? "uncertain" : counts.acknowledged ? "acknowledged" : "refused";
  const message = decisionDone(result.action) + " " + counts.acknowledged + " of " + total + (total === 1 ? " item." : " items.") +
    (counts.refused ? " " + counts.refused + (counts.refused === 1 ? " was refused." : " were refused.") : "") +
    (counts.uncertain ? " " + counts.uncertain + (counts.uncertain === 1 ? " is unconfirmed. " : " are unconfirmed. ") + DECISION_UNCERTAIN_ADVICE : "");
  settleDecision(result, status, message);
}
async function submitUnifiedBatch(action, ids, until) {
  // The unified inbox keeps its own route and bearer handling; only the answer is now read before anything is reported.
  const res = await fetch("/api/inbox/unified/batch", {
    method: "POST",
    headers: Object.assign({ "Content-Type": "application/json" }, TOKEN ? { "Authorization": "Bearer " + TOKEN } : {}),
    body: JSON.stringify({ action: action, entry_ids: ids, until: until })
  });
  let body = null;
  try { body = await res.json(); } catch (e) { body = null; }
  return { ok: res.ok, status: res.status, body: body };
}
function settleUnifiedBatch(result, ids, answer) {
  const body = answer.body;
  if (!answer.ok) {
    const error = new Error(body && (body.error || body.detail) ? (body.error || body.detail) : "HTTP " + answer.status);
    error.status = answer.status;
    const outcome = decisionOutcomeFromError(result.action, result.subject, error);
    result.approvalId = outcome.approvalId;
    result.attemptId = outcome.attemptId;
    result.recordingLine = outcome.recordingLine;
    settleDecision(result, outcome.status, outcome.message);
    return;
  }
  const summary = body && body.ok === true && body.data && body.data.result;
  // Invariant: a batch is acknowledged only by a summary whose counts account for every id sent (must match
  // BatchActionResult in principal-policy/unified-inbox-bridge.ts); anything else is uncertain.
  const consistent = !!summary && summary.requested === ids.length && Number.isInteger(summary.affected) && summary.affected >= 0 &&
    Array.isArray(summary.missing) && summary.affected + summary.missing.length === summary.requested &&
    // Every missing entry must be one of the ids this batch sent, once; a foreign, duplicated or non-string entry
    // means the summary describes some other batch, so it confirms nothing about this one.
    summary.missing.every(function (id, index) { return typeof id === "string" && ids.indexOf(id) >= 0 && summary.missing.indexOf(id) === index; });
  if (!consistent) {
    settleDecision(result, "uncertain", "The server answered but did not confirm " + decisionVerb(result.action) + " for " + result.subject + ". " + DECISION_UNCERTAIN_ADVICE);
    return;
  }
  const missing = summary.missing.length;
  settleDecision(result, "acknowledged", decisionDone(result.action) + " " + summary.affected + " of " + ids.length + (ids.length === 1 ? " item." : " items.") +
    (missing ? " " + missing + (missing === 1 ? " was not found: " : " were not found: ") + summary.missing.map(String).join(", ") + "." : ""));
}

async function onExitExportStart() {
  try {
    const r = await api("/agents/all/exit-bundle/export", { method: "POST", body: {} });
    state.exitDrill.inboxItemId = r.data.inbox_item_id;
    rerender();
  } catch (e) {
    if (e.status === 404) {
      toast("Fortress-level exit-bundle endpoint not yet wired. See backend gap follow-up.", "error");
    } else {
      toast("Export start failed: " + e.message, "error");
    }
  }
}

async function onEvidenceJsonExport() {
  try {
    // api() sends the exact /api/audit-log path unprefixed, so the read relies on the route's default limit.
    const body = await api("/api/audit-log", { method: "GET" });
    // Must match handleAuditLog in server/src/principal-policy/dashboard.ts: with an audit log it serves the
    // query result object ({ entries, total, integrity_findings }), and without one, or when the query fails,
    // an empty array. An empty answer of either shape is reported as no entries, never as a downloaded log.
    const entries = Array.isArray(body) ? body : body && typeof body === "object" && Array.isArray(body.entries) ? body.entries : null;
    if (!entries) throw new Error("the audit log read did not return entries");
    if (!entries.length) {
      toast("No audit entries were returned, so nothing was exported. The audit log read returns none both for an empty log and for a log it could not read.", "info");
      return;
    }
    // The file is the served answer unchanged, so the export carries the read's own total and findings with its entries.
    downloadJsonFile(body, "sanctuary-audit-log.json");
    toast("Downloaded the latest " + entries.length + (entries.length === 1 ? " audit entry" : " audit entries") + " as JSON (at most " + EVIDENCE_JSON_EXPORT_LIMIT + ").", "info");
  } catch (e) {
    toast("Audit log JSON export failed: " + (e && e.message ? e.message : "unknown"), "error");
  }
}

function downloadJsonFile(body, filename) {
  if (typeof Blob === "undefined" || typeof URL === "undefined" || !URL.createObjectURL) throw new Error("File downloads are not available in this browser.");
  const blob = new Blob([JSON.stringify(body, null, 2)], { type: "application/json" });
  const href = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = href;
  a.download = filename;
  a.style.display = "none";
  if (document.body && document.body.appendChild) document.body.appendChild(a);
  if (typeof a.click === "function") a.click();
  if (a.parentElement && a.parentElement.removeChild) a.parentElement.removeChild(a);
  if (URL.revokeObjectURL) URL.revokeObjectURL(href);
}

async function onTemplateBind(agentId) {
  const templateId = state.templateBinding.selectedTemplateId;
  if (!templateId) {
    state.templateBinding.error = "Pick a template before binding.";
    return rerender();
  }
  try {
    state.templateBinding.pendingItemId = "pending";
    state.templateBinding.error = null;
    rerender();
    const r = await api("/agents/" + encodeURIComponent(agentId) + "/template", {
      method: "POST",
      body: { template_id: templateId }
    });
    state.templateBinding.pendingItemId = r.data.inbox_item_id;
    toast("Approval pending. See inbox.", "info");
    await fetchAll(true);
    rerender();
  } catch (e) {
    state.templateBinding.pendingItemId = null;
    state.templateBinding.error = e.message;
    toast("Template binding failed: " + e.message, "error");
    rerender();
  }
}

// ── SSE wire-up ────────────────────────────────────────────────────────
let steadyRefetchTimer = null;
let steadyRefetch = null;
// Fixed source slots retain one catch-up bit, cleared on admission; no event queue can grow.
let catchUpTimer = null;
function scheduleCatchUpReads() {
  if (catchUpTimer !== null || liveUpdatesStopped || document.visibilityState === "hidden" || !Array.from(sourceReads.values()).some(function (read) { return read.catchUp; })) return;
  catchUpTimer = setTimeout(function () {
    catchUpTimer = null;
    if (liveUpdatesStopped || document.visibilityState === "hidden") return;
    sourceReads.forEach(function (read, path) {
      if (!read.catchUp || read.transportPending) return;
      const job = panelJobs.concat([policyPanelJob]).find(function (candidate) { return candidate.paths.some(function (prefix) { return path === readKey(prefix) || path.indexOf(readKey(prefix) + "/") === 0; }); });
      // A visibility event during a read owes one trailing read after both projection and transport settle.
      if (!job || pendingPanels.has(job) || trailingPanels.has(job)) return;
      // An idle child cannot restart its group while a sibling still owns a transport after its UI deadline.
      if (Array.from(sourceReads).some(function (entry) { return entry[1].transportPending && job.paths.some(function (prefix) { return entry[0] === readKey(prefix) || entry[0].indexOf(readKey(prefix) + "/") === 0; }); })) return;
      read.nextReadAt = 0;
      void loadPanel(job, true).catch(function () { /* Source feedback reports failure. */ });
    });
  }, 0);
}
let connectedStream = null;
let disposeStream = null;
let recoveryProbeTimer = null;
let recoveryProbeInFlight = false;
let observedServerBootId = null;
let restartBannerShown = false;
const STREAM_RECOVERY_PROBE_MS = 30 * 1000; // At most two probe admissions per minute after fast retries are exhausted.
const STREAM_RESTART_BANNER = "The server restarted. Requests that were waiting before the restart were denied.";
// server_boot_id must match DASHBOARD_PROCESS_BOOT_ID in principal-policy/dashboard.ts: 16 random bytes encoded as 32 hex characters.
function observeServerBoot(id) {
  if (typeof id !== "string" || !/^[a-f0-9]{32}$/.test(id)) return;
  const changed = observedServerBootId !== null && observedServerBootId !== id;
  observedServerBootId = id;
  if (restartBannerShown !== changed) { restartBannerShown = changed; rerender(); }
}
function scheduleRecoveryProbe() {
  if (recoveryProbeTimer !== null || recoveryProbeInFlight) return;
  recoveryProbeTimer = setTimeout(async function () {
    recoveryProbeTimer = null;
    if (!liveUpdatesStopped || recoveryProbeInFlight) return;
    recoveryProbeInFlight = true;
    try {
      // A single deadline-bounded session/health read owns each probe; no parallel polling wave is admitted.
      if (TOKEN) await createStreamSessionQuery();
      else { const response = await readResponse("/api/health", { cache: "no-store" }); if (!response.ok) throw new Error("Server unavailable"); }
      void retryPanel(HUB + "/inbox");
    } catch (error) { /* Keep the stopped state visible until a probe succeeds. */ }
    finally { recoveryProbeInFlight = false; if (liveUpdatesStopped) scheduleRecoveryProbe(); }
  }, STREAM_RECOVERY_PROBE_MS);
}
function clearSteadyRefetchTimer() {
  if (steadyRefetchTimer !== null) clearTimeout(steadyRefetchTimer);
  steadyRefetchTimer = null;
}
// Steady reads and retries are paced by elapsed time, so changing the computer's clock can neither stall nor bunch them.
function steadyNow() { const elapsed = agentElapsedNow(); return Number.isFinite(elapsed) ? elapsed : Date.now(); }
// Fixed paths bound scheduler state; each source replaces its previous completion and transport flags.
const STEADY_READ_PATHS = [HUB + "/inbox", HUB + "/agents", "/api/posture/home", "/api/sovereignty"];
// A proof can only bring the posture read forward, and never past the rest every one of these reads owes the server. A proof
// that has already ended counts too: its agent is waiting for the next one.
// The scheduler rechecks an occupied slot every second, so it sees each new body's proofs within a second of accepting it.
function steadyReadDueAt(path, read) { // On steadyNow's clock.
  const due = read.nextSteadyReadAt || 0;
  if (path !== "/api/posture/home" || !due || !state.posture.home) return due;
  const left = (state.posture.home.agents || []).filter(function (row) { return row.enforcement_active === "active"; }).map(function (row) { return agentProofEndsAt(row) - agentServerNow(); }).filter(Number.isFinite);
  if (!left.length) return due;
  return Math.min(due, Math.max(read.earliestProofReadAt, steadyNow() + Math.floor(Math.min.apply(null, left)) - AGENT_PROOF_REREAD_LEAD_MS));
}
function scheduleSteadyRefetch(delay) {
  clearSteadyRefetchTimer();
  if (connectedStream && connectedStream.readyState !== EventSource.OPEN) connectedStream = null;
  if (!connectedStream || pollingStarted || liveUpdatesStopped || document.visibilityState === "hidden") return;
  const wait = Math.min.apply(null, STEADY_READ_PATHS.map(function (path) {
    const read = sourceRead(path);
    const job = jobsForPaths([path])[0];
    if ((read && read.transportPending) || pendingPanels.has(job) || trailingPanels.has(job)) return DASHBOARD_STEADY_REFETCH_RETRY_MS;
    if (read && read.state === "state_NOT_SERVED") return DASHBOARD_STEADY_REFETCH_INTERVAL_MS;
    const due = read && steadyReadDueAt(path, read);
    return Math.max(0, ((read && read.nextReadAt) || 0) - steadyNow(), due ? due - steadyNow() : DASHBOARD_STEADY_REFETCH_INTERVAL_MS);
  }));
  steadyRefetchTimer = setTimeout(function () {
    steadyRefetchTimer = null;
    if (connectedStream && connectedStream.readyState !== EventSource.OPEN) connectedStream = null;
    if (!connectedStream || pollingStarted || liveUpdatesStopped || document.visibilityState === "hidden") return;
    STEADY_READ_PATHS.forEach(function (path) {
      const read = sourceRead(path);
      const job = jobsForPaths([path])[0];
      // Admission belongs to this path until its transport settles, including a late abort.
      if (!job || pendingPanels.has(job) || trailingPanels.has(job) || (read && read.transportPending)) return;
      if (read && (read.state === "state_NOT_SERVED" || steadyNow() < Math.max(read.nextReadAt, steadyReadDueAt(path, read)))) return;
      void loadPanel(job, true).catch(function () { /* Source feedback survives renderer failures. */ });
    });
    // Full reconnect/poll waves share ordering, while selected decision reads wait only on their own sources.
    if (!steadyRefetch) {
      const current = Promise.all(jobsForPaths(STEADY_READ_PATHS).map(function (job) { return settlePanelRead(pendingPanels.get(job)); }));
      steadyRefetch = current;
      void current.finally(function () { if (steadyRefetch === current) steadyRefetch = null; });
    }
    scheduleSteadyRefetch();
  }, delay === undefined ? wait : delay);
}`;
