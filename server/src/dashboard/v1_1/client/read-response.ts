import { ACTIVITY_FALLBACK_TEMPLATE_BY_NAMESPACE, HUB_ACTIVITY_TEMPLATE_NAMESPACES } from "./contracts.js";

/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`function readResponse(url, init, deadlineMs, generation, refreshing) {
  const key = readKey(url);
  if (generation === undefined && pendingReads.has(key)) return pendingReads.get(key);
  const source = sourceReads.get(key);
  // A UI timeout does not release transport admission, even for an explicit retry or queued stream refresh.
  if (source && source.transportPending && STEADY_READ_PATHS.some(function (path) { return readKey(path) === key; })) {
    const error = new Error("The previous read is still in flight.");
    failSource(url, error);
    return Promise.reject(error);
  }
  const revision = source && source.revision;
  if (source && source.state === "state_FAILED" && steadyNow() < source.nextReadAt) {
    const error = new Error(source.error); error.status = source.status; return Promise.reject(error);
  }
  if (source) {
    // A steady read keeps the original expiry timer so retained evidence cannot gain a longer lifetime.
    if (!refreshing) clearSealFreshnessTimer(url);
    source.lastReadAt = Date.now();
    // A steady read retains loaded controls until its result arrives; timer feedback must not move decision targets.
    source.refreshing = refreshing === true && source.state === "state_LOADED";
    if (!source.refreshing) source.state = "state_LOADING";
    source.error = null; rerender();
  }
  const controller = new AbortController();
  const startedAt = Date.now();
  // Taken before the request leaves: an answer is at least as old as its own journey, and a caller that joins this read
  // later must not restart that age. Must match agentResponseClock in principal-policy/posture-html-shared.ts.
  const sent = agentRequestClock();
  if (source) source.transportPending = true;
  let timer;
  const expired = new Promise(function (_, reject) {
    timer = setTimeout(function dashboardReadDeadline() {
      reject(new Error("Read timed out. The latest result is unavailable."));
      controller.abort();
    }, deadlineMs === undefined ? DASHBOARD_READ_DEADLINE_MS : deadlineMs);
  });
  const read = (async function () {
    if (deadlineMs !== undefined && deadlineMs <= 0) throw new Error("Read timed out. The latest result is unavailable.");
    let res;
    try { res = await fetch(url, Object.assign({}, init, { signal: controller.signal })); }
    catch (error) {
      // fetch rejects with a TypeError when a header value is invalid; with a bearer attached that is the token.
      if (requestCarriesBearer(init) && error && error.name === "TypeError" && !controller.signal.aborted && headerRejected(init)) throw unsendableTokenError();
      throw error;
    }
    let body = null;
    try {
      body = key === readKey("/api/fleet/roster") || key === readKey(POLICY + "/current") ? await readMfpBody(res) : await res.json();
    } catch (_) { /* Preserve HTTP status even for proxy HTML or empty error bodies. */ }
    // Must match dashboardModeNotServedBody in dashboard/standalone-mode-signal.ts: availability is in the body, not HTTP status.
    if (isDashboardModeNotServedResponse(res.status, body)) {
        const error = new Error(DASHBOARD_MODE_NOT_SERVED_MESSAGE);
        error.status = res.status;
        error.body = body;
        error.dashboardModeNotServed = true;
        throw error;
    }
    if (!res.ok) {
      const error = new Error(res.status === 401 || res.status === 403
        ? "Operator access required (HTTP " + res.status + ")."
        : "Read failed (HTTP " + res.status + ").");
      error.status = res.status;
      error.body = body;
      throw error;
    }
    if (!body || typeof body !== "object" || body.error || !validateReadBody(key, body)) throw new Error("The latest result is unavailable.");
    if (body.castle_wall_liveness) {
      try { livenessDisplay.install(body.castle_wall_liveness); } catch { livenessDisplay.refuse(); }
    }
    return { ok: res.ok, status: res.status, sent: sent, json: async function () { return body; } };
  })();
  // Transport ownership survives a UI deadline, so an abort-ignoring read cannot stack steady work.
  const transportDone = read.finally(function () {
    if (source) {
      source.transportPending = false;
      // Sleep and clock jumps cannot inflate transport cost beyond its interaction budget.
      source.nextSteadyReadAt = steadyNow() + Math.max(DASHBOARD_STEADY_REFETCH_INTERVAL_MS,
        Math.min(DASHBOARD_READ_DEADLINE_MS, Math.max(0, Date.now() - startedAt)) * DASHBOARD_STEADY_IDLE_MULTIPLIER);
      source.earliestProofReadAt = steadyNow() + AGENT_PROOF_REREAD_MIN_IDLE_MS;
    }
    scheduleSteadyRefetch();
    scheduleCatchUpReads();
  }).catch(function () { /* The result below reports the failure. */ });
  if (source) source.transportDone = transportDone;
  const result = Promise.race([read, expired]).then(function (res) {
    // Only the newest read may publish loaded state; an older success carries no current evidence.
    if (generation !== undefined && !currentMfpRead(url, generation)) throw new Error("A newer read replaced this response.");
    // A response admitted before an event or decision cannot publish over its trailing read.
    if (source && source.revision !== revision) throw supersededByRefresh();
    if (source) { source.state = "state_LOADED"; source.failures = 0; source.nextReadAt = 0; source.status = null; source.tokenUnsendable = false; }
    return res;
  }, function (error) {
    // An older failure cannot revoke evidence already supplied by a newer generation.
    if (generation !== undefined && !currentMfpRead(url, generation)) throw error;
    // A snapshot read whose revision moved failed after a trailing read or a stop took over its state, so the failure
    // is not this source's result: the reader keeps its snapshot, as it does when a superseded read succeeds.
    if (source && source.revision !== revision) throw supersededByRefresh();
    if (error && error.dashboardModeNotServed) markSourceNotServed(url);
    else failSource(url, error);
    if (source && source.state !== "state_NOT_SERVED") { source.status = error.status; source.tokenUnsendable = !!(error && error.operatorTokenUnsendable); }
    rerender();
    throw error;
  }).finally(function () {
    clearTimeout(timer);
    if (source && source.revision === revision) source.refreshing = false;
    if (pendingReads.get(key) === result) pendingReads.delete(key);
  });
  pendingReads.set(key, result);
  return result;
}

function dashboardResponse(url, init, deadlineAt, refreshing) {
  return !init || !init.method || init.method.toUpperCase() === "GET"
    ? readResponse(url, init, deadlineAt === undefined ? undefined : Math.max(0, deadlineAt - Date.now()), undefined, refreshing)
    : fetch(url, init);
}

function readLabel(path) {
  const labels = [
    ["/api/fleet/roster", "Fleet roster"],
    [INBOX_PREFS, "Saved inbox filters"], ["/api/posture/home", "Protection status"],
    ["/api/sovereignty", "Protection evidence"],
    [HUB + "/agents", "Agents"], [HUB + "/inbox", "Decisions"],
    ["/api/posture/evidence", "Chain verification"],
    [HUB + "/activity?category=privacy", "Privacy"], [HUB + "/activity?category=handoff", "Coordination"],
    [HUB + "/activity", "Activity"], [HUB + "/policies", "Agent policies"], [POLICY, "Operator policy"],
  ];
  const match = labels.find(function (entry) { return path.indexOf(entry[0]) === 0; });
  return match ? match[1] : "Panel";
}
function renderSourceRead(path) {
  const read = sourceRead(path);
  if (!read || (!liveUpdatesStopped && read.state === "state_LOADED")) return "";
  const label = readLabel(path);
  if (sourceNotServed(path)) {
    return '<section class="card" data-source="' + escHtml(path) + '">' +
      '<p role="status" aria-live="polite">' + escHtml(label) + ': ' +
      escHtml(read.error || DASHBOARD_MODE_NOT_SERVED_MESSAGE) + '</p></section>';
  }
  const loading = read.state === "state_LOADING";
  return '<section class="card" data-source="' + escHtml(path) + '">' +
    '<p role="status" aria-live="polite">' + escHtml(label) + ': Unknown. ' +
    escHtml(liveUpdatesStopped ? "Live updates stopped. Retry to resume." : loading ? "Read in progress." : (read.error || "Current data is unavailable.")) + '</p>' +
    '<button class="btn" data-action="retry-panel" data-read="' + escHtml(path) +
    '" aria-label="Retry ' + escHtml(label) + '" aria-busy="' + loading + '">Retry</button></section>';
}
function unavailablePanel(title, paths) {
  return '<h1>' + escHtml(title) + '</h1>' + paths.map(renderSourceRead).join("");
}
function restoreRetryFocus(active, container) {
  if (!active || !active.getAttribute || active.getAttribute("data-action") !== "retry-panel") return;
  const path = active.getAttribute("data-read");
  const next = container.querySelector && container.querySelector('[data-action="retry-panel"][data-read="' + escCssAttr(path) + '"]');
  if (next) next.focus();
  else if (container.setAttribute && container.focus) { container.setAttribute("tabindex", "-1"); container.focus(); }
}

async function api(path, opts, deadlineAt, refreshing) {
  const init = Object.assign({ headers: {} }, opts || {});
  if (TOKEN) init.headers["Authorization"] = "Bearer " + TOKEN;
  if (init.body && typeof init.body !== "string") {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(init.body);
  }
  // Finding ZZ (v1.2.0-rc.5): the dashboard SPA wants fresh state on
  // every fetch. WebKit/Safari's HTTP cache serves prior /status,
  // /policies, /activity responses on subsequent GETs even when the
  // server-side state has changed (e.g. recent-failures buffer cleared
  // on substrate flip). The pre-rc.5 client used bare fetch with no
  // cache control, which on Mini1 Safari produced a stale view of
  // server state and made the operator-visible badge color stick to
  // its prior value across substrate changes. Belt + suspenders:
  // cache: "no-store" turns off the response cache; the _t query
  // string defeats heuristic caches that ignore Cache-Control. Both
  // are required: Safari has a known history of ignoring no-store on
  // ETag'd responses with no Last-Modified, and a heuristic cache may
  // stick on a URL with no query string variation. A POST/PUT/DELETE
  // is never cached, so the cache-bust path is GET-only; the query
  // string is appended for GETs that don't already carry one.
  init.cache = "no-store";
  init.headers["Cache-Control"] = "no-cache";
  init.headers["Pragma"] = "no-cache";
  // The audit download uses the same bearer and read handling as hub calls.
  let url = path === "/api/audit-log" ? path : HUB + path;
  const method = (init.method || "GET").toUpperCase();
  if (method === "GET") {
    url += (url.indexOf("?") >= 0 ? "&" : "?") + "_t=" + Date.now();
  }
  url = credentialedReadUrl(url, method);
  let res = await dashboardResponse(url, init, deadlineAt, refreshing);
  if (res.status === 401 && method !== "GET" && promptForOperatorToken()) {
    init.headers["Authorization"] = "Bearer " + TOKEN;
    res = await fetch(url, init);
  }
  let body = null;
  try { body = await res.json(); } catch (e) { body = null; }
  if (!res.ok) {
    // Must match the approved lift-refusal detail contract in server/src/hub/api-router.ts.
    const detail = body && (body.detail || body.error) ? (body.detail || body.error) : ("HTTP " + res.status);
    const err = new Error(detail);
    err.status = res.status;
    err.body = body;
    throw err;
  }
  return body;
}

// Tunability UX: all /api/policy/* calls (plain-English view + promote)
// go through here. Same operator-bearer gate as api(): the token is read
// from sessionStorage at runtime and sent as the Authorization header;
// it is NEVER embedded in served HTML. A 401 on a mutation re-prompts for
// the operator token once, exactly like api(). There is no loopback
// shortcut and no second, weaker path: the server runs authMiddleware
// then requireOperatorCredential on every sensitive policy route.
async function policyApi(path, opts, generation) {
  const init = Object.assign({ headers: {} }, opts || {});
  if (TOKEN) init.headers["Authorization"] = "Bearer " + TOKEN;
  if (init.body && typeof init.body !== "string") {
    init.headers["Content-Type"] = "application/json";
    init.body = JSON.stringify(init.body);
  }
  init.cache = "no-store";
  init.headers["Cache-Control"] = "no-cache";
  init.headers["Pragma"] = "no-cache";
  let url = POLICY + path;
  const method = (init.method || "GET").toUpperCase();
  if (method === "GET") url += (path.indexOf("?") >= 0 ? "&" : "?") + "_t=" + Date.now();
  url = credentialedReadUrl(url, method);
  let res = await (generation === undefined ? dashboardResponse(url, init) : readResponse(url, init, undefined, generation));
  if (res.status === 401 && method !== "GET" && promptForOperatorToken()) {
    init.headers["Authorization"] = "Bearer " + TOKEN;
    res = await fetch(url, init);
  }
  let body = null;
  try { body = await res.json(); } catch (e) { body = null; }
  if (!res.ok) {
    const detail = body && (body.detail || body.error) ? (body.detail || body.error) : ("HTTP " + res.status);
    const err = new Error(detail);
    err.status = res.status;
    err.body = body;
    throw err;
  }
  return body;
}

async function createStreamSessionQuery() {
  if (!TOKEN) return "";
  const res = await readResponse("/auth/session", {
    method: "POST",
    headers: { "Authorization": "Bearer " + TOKEN },
    cache: "no-store"
  });
  let body = null;
  try { body = await res.json(); } catch (e) { body = null; }
  if (!res.ok) throw new Error(body && body.error ? body.error : ("HTTP " + res.status));
  if (!body || !body.session_id || body.session_id === "no-auth") return "";
  return "?session=" + encodeURIComponent(body.session_id);
}

function toast(message, kind) {
  const host = document.getElementById("toast-host");
  if (!host) return;
  const el = document.createElement("div");
  el.className = "toast" + (kind === "error" ? " error" : "");
  el.textContent = message;
  // Newest first keeps F at its origin so expiry cannot hide the retained headline.
  host.insertBefore(el, host.firstChild);
  const feedback = document.getElementById("feedback");
  if (feedback) feedback.scrollTop = 0;
  const toastLifetimeMs = 4 * 1000; // Four seconds, preserving the existing toast lifetime.
  setTimeout(function () { el.remove(); }, toastLifetimeMs);
}

// ── Template registry (mirror of server templates.ts) ──────────────────
function arg(args, kind, fallback) {
  fallback = fallback || "(unknown)";
  for (let i = 0; i < args.length; i++) {
    if (args[i].kind === kind) return String(args[i].value);
  }
  return fallback;
}

// True when the first arg of the kind, the one arg() renders, carries a nonempty string. Must match hasArgValue in
// templates.ts.
function hasArgValue(args, kind) {
  if (!Array.isArray(args)) return false;
  for (let i = 0; i < args.length; i++) {
    if (args[i] && args[i].kind === kind) return typeof args[i].value === "string" && args[i].value.length > 0;
  }
  return false;
}

// "agent <id>" when a target agent is named, otherwise the neutral phrase. Must match agentOr in templates.ts.
function agentOr(args, neutral) {
  return hasArgValue(args, "agent_id") ? "agent " + arg(args, "agent_id") : neutral;
}

// The approval_pending catch-all, 'Run a Tier 2 operation: "state_write".'. Must match heldOperationSentence in
// templates.ts: the operation clause only when the card names its operation, the agent clause only for a target.
// The held operation name is untrusted (an upstream server names a proxied tool), so it is written only in
// heldSubjectText's quoted, escaped form.
function heldOperationSentence(args, tier) {
  const target = hasArgValue(args, "agent_id") ? " on agent " + arg(args, "agent_id") : "";
  const operation = hasArgValue(args, "operation") ? ": " + heldSubjectText(arg(args, "operation")) : "";
  return "Run a " + tier + " operation" + target + operation + ".";
}

// The same sentence as HTML: the console's words escaped, the operation only inside the held-subject element.
// Its text content must equal heldOperationSentence(args, tier) whenever the name was not shortened.
function heldOperationSentenceHtml(args, tier, truncated) {
  const head = "Run a " + tier + " operation" + (hasArgValue(args, "agent_id") ? " on agent " + arg(args, "agent_id") : "");
  return hasArgValue(args, "operation")
    ? escHtml(head + ": ") + heldSubjectHtml(arg(args, "operation"), truncated) + escHtml(".")
    : escHtml(head + ".");
}

// Template ids whose sentence names the held operation, with the tier each one names. Must match the
// heldOperationSentence entries of TEMPLATES below and of TEMPLATES in templates.ts; a test renders every
// template with two different operation names and requires each id whose text changes to be listed here.
const HELD_OPERATION_TEMPLATE_TIERS = { "approval_pending.tier1.other": "Tier 1", "approval_pending.tier2.other": "Tier 2" };

// Cross-file contract: every key here must have a matching key in the
// server TEMPLATES registry in templates.ts (this map is a mirror of that
// registry). Enforced by the full-set parity test in
// test/dashboard/v1_1/templates.test.ts; a key present only here is a
// client orphan, a key present only in templates.ts falls through to
// "[unrecognized template: ...]" on a live operator-facing card.
const TEMPLATES = {
  // Each approval_pending entry must match its server sentence in templates.ts, including the target-neutral
  // wording it renders when its target is absent, so no card reads "(unknown)" or "(no agent)".
  "approval_pending.tier1.lockdown": (a) => "Cut " + (hasArgValue(a,"agent_id") ? "agent " + arg(a,"agent_id") + "'s" : "an agent's") + " network access. The agent keeps running and keeps local access; it stops reaching anything off this machine.",
  // Must match approval_pending.tier1.lockdown_lift in templates.ts.
  "approval_pending.tier1.lockdown_lift": (a) => "Restore " + (hasArgValue(a,"agent_id") ? "agent " + arg(a,"agent_id") + "'s" : "an agent's") + " network access. Castle Wall puts back the allow rules it removed at lockdown; the agent reaches off-machine destinations again once the reload is confirmed.",
  "approval_pending.tier1.fortress_lockdown": () => "Lockdown approval pending. Approving revokes network access for confined agents. Agents keep running and keep local access; off-machine reachability is cut when Castle Wall reloads.",
  // Must match "approval_pending.tier1.fortress_exit_bundle_export" in templates.ts.
  "approval_pending.tier1.fortress_exit_bundle_export": () => "Export the entire fortress as a portable exit bundle.",
  // Must match "approval_pending.tier1.unwrap" in templates.ts.
  "approval_pending.tier1.unwrap": (a) => "Request to remove protection from " + agentOr(a, "an agent") + ". This build refuses unsupported removals before approval is queued.",
  "approval_pending.tier1.policy_change": (a) => "Bind " + agentOr(a, "an agent") + " to " + (hasArgValue(a,"policy_id") ? "policy " + arg(a,"policy_id") : "a policy") + ".",
  "approval_pending.tier1.policy_change_template": (a) => "Bind " + agentOr(a, "an agent") + " to " + (hasArgValue(a,"policy_id") ? "template " + arg(a,"policy_id") : "a template") + ".",
  "approval_pending.tier1.exit_bundle_export": (a) => "Export the fortress as a portable bundle. Agent: " + arg(a,"agent_id","all agents") + ".",
  "approval_pending.tier1.exit_bundle_import": (a) => "Import a portable bundle into this fortress. Agent: " + arg(a,"agent_id","all agents") + ".",
  "approval_pending.tier1.exit_bundle_rekey": (a) => "Re-key encrypted state for portable export. Agent: " + arg(a,"agent_id","all agents") + ".",
  "approval_pending.tier1.state_export": (a) => hasArgValue(a,"agent_id") ? "Export agent " + arg(a,"agent_id") + " state as a portable bundle." : "Export state from this fortress as a portable bundle.",
  "approval_pending.tier1.state_import": (a) => hasArgValue(a,"agent_id") ? "Import state into agent " + arg(a,"agent_id") + "." : "Import state into this fortress.",
  "approval_pending.tier1.state_delete": (a) => hasArgValue(a,"agent_id") ? "Delete state for agent " + arg(a,"agent_id") + ". This is irreversible." : "Delete stored state from this fortress. This is irreversible.",
  "approval_pending.tier1.identity_rotate": (a) => "Rotate the identity key for " + arg(a,"agent_id","this fortress") + ".",
  "approval_pending.tier1.reputation_export": (a) => hasArgValue(a,"agent_id") ? "Export reputation bundle for " + arg(a,"agent_id") + "." : "Export a reputation bundle from this fortress.",
  "approval_pending.tier1.reputation_import": (a) => hasArgValue(a,"agent_id") ? "Import reputation bundle for " + arg(a,"agent_id") + "." : "Import a reputation bundle into this fortress.",
  "approval_pending.tier1.sanctuary_export_identity_bundle": (a) => "Export the operator identity bundle for " + arg(a,"agent_id","this operator") + ".",
  "approval_pending.tier1.other": (a) => heldOperationSentence(a, "Tier 1"),
  "approval_pending.tier2.policy_change": (a) => hasArgValue(a,"agent_id") ? "Tier 2 policy change requested on agent " + arg(a,"agent_id") + "." : "Tier 2 policy change requested.",
  "approval_pending.tier2.other": (a) => heldOperationSentence(a, "Tier 2"),
  // Must match "approval_pending.task.ready_for_review" in templates.ts.
  "approval_pending.task.ready_for_review": (a) => hasArgValue(a,"agent_id") ? "Agent " + arg(a,"agent_id") + " marked a task ready for review. Allow completes it; Deny returns it to work." : "A task is ready for review. Allow completes it; Deny returns it to work.",
  "blocked_egress.egress_policy_deny": (a) => "Egress to " + arg(a,"destination_category") + " blocked by policy on agent " + arg(a,"agent_id") + ".",
  "blocked_egress.budget_exceeded": (a) => "Egress to " + arg(a,"destination_category") + " blocked: budget exceeded for agent " + arg(a,"agent_id") + ".",
  "blocked_egress.privacy_fail_closed": (a) => "Egress to " + arg(a,"destination_category") + " blocked: privacy filter unavailable, fail-closed default applied for agent " + arg(a,"agent_id") + ".",
  "blocked_egress.privacy_deny_rule": (a) => "Egress to " + arg(a,"destination_category") + " blocked by privacy rule on agent " + arg(a,"agent_id") + ".",
  "blocked_egress.lockdown_active": (a) => "Egress to " + arg(a,"destination_category") + " blocked by active lockdown on agent " + arg(a,"agent_id") + ".",
  "blocked_egress.other": (a) => "Egress to " + arg(a,"destination_category") + " blocked on agent " + arg(a,"agent_id") + ".",
  "privacy_event.filtered": (a) => "Privacy filter applied to outbound traffic from agent " + arg(a,"agent_id") + ".",
  "privacy_event.allowed": (a) => "Outbound traffic allowed by privacy policy for agent " + arg(a,"agent_id") + ".",
  "privacy_event.denied": (a) => "Outbound traffic denied by privacy policy for agent " + arg(a,"agent_id") + ".",
  "privacy_event.error": (a) => "Privacy filter error on agent " + arg(a,"agent_id") + ". Outbound traffic blocked, fail-closed.",
  "privacy_event.rehydrated": (a) => "Inbound response rehydrated through placeholder vault for agent " + arg(a,"agent_id") + ".",
  "budget_warning.soft_warn": (a) => "Budget soft-warn on agent " + arg(a,"agent_id") + ".",
  "budget_warning.hard_cap": (a) => "Budget hard-cap reached on agent " + arg(a,"agent_id") + ". Operator unblock required.",
  "recovery_prompt.passphrase_reset": () => "Recommended: rotate the fortress passphrase.",
  "recovery_prompt.keychain_rebind": () => "Recommended: rebind the keychain entry for this fortress.",
  "recovery_prompt.config_backup_restore": () => "Recommended: back up your current configuration.",
  "recovery_prompt.exit_drill": () => "Recommended: run an exit drill so you know recovery works.",
  "recovery_prompt.other": () => "Recovery action recommended.",
  "agent_error.harness_error": (a) => "Agent " + arg(a,"agent_id") + " reported a harness error.",
  "agent_error.harness_unreachable": (a) => "Agent " + arg(a,"agent_id") + " is unreachable.",
  "agent_error.policy_breach": (a) => "Agent " + arg(a,"agent_id") + " attempted a policy-breaching action and was blocked.",
  "agent_error.config_drift": (a) => "Agent " + arg(a,"agent_id") + " configuration has drifted from the bound policy.",
  "agent_error.other": (a) => "Agent " + arg(a,"agent_id") + " reported an internal error.",
  "activity.policy_decision": (a) => "Policy gate decision on agent " + arg(a,"agent_id") + ".",
  // Must match approval_not_applied in hub/hub-service.ts and this template in templates.ts.
  "activity.approval.approval_not_applied": () => "Approved, not applied.",
  "activity.approval": (a) => "Operator approved action for agent " + arg(a,"agent_id") + ".",
  "activity.denial": (a) => "Operator denied action for agent " + arg(a,"agent_id") + ".",
  "activity.egress": (a) => "Outbound traffic from agent " + arg(a,"agent_id") + " to " + arg(a,"destination_category") + ".",
  "activity.privacy": (a) => "Privacy event recorded for agent " + arg(a,"agent_id") + ".",
  "activity.handoff": (a) => "Internal handoff event involving agent " + arg(a,"agent_id") + ".",
  "activity.lifecycle": (a) => "Lifecycle change on agent " + arg(a,"agent_id") + (hasArgValue(a,"iso8601") ? " at " + shortTime(arg(a,"iso8601")) : "") + ".",
  "activity.lifecycle.agent_lockdown_engaged": (a) => "Network access revoked for agent " + arg(a,"agent_id") + ".",
  "activity.lifecycle.agent_lockdown_partial": (a) => "Network access was revoked on disk for agent " + arg(a,"agent_id") + ", but the live Castle Wall reload was not confirmed.",
  "activity.lifecycle.agent_lockdown_refused": (a) => "Network stop refused for agent " + arg(a,"agent_id") + ".",
  // These lift templates must match the activity.lifecycle.agent_lockdown_lift* entries in templates.ts.
  "activity.lifecycle.agent_lockdown_lifted": (a) => "Network access restored for agent " + arg(a,"agent_id") + ".",
  "activity.lifecycle.agent_lockdown_lift_partial": (a) => "Network access rules were restored on disk for agent " + arg(a,"agent_id") + ", but the live Castle Wall reload was not confirmed.",
  "activity.lifecycle.agent_lockdown_lift_refused": (a) => "Network restore refused for agent " + arg(a,"agent_id") + ".",
  "activity.lifecycle.fortress_lockdown_engaged": () => "Fortress lockdown engaged for all confined agents.",
  "activity.lifecycle.fortress_lockdown_partial": () => "Fortress lockdown partially engaged; at least one confined agent could not be locked.",
  "activity.lifecycle.fortress_lockdown_failed": () => "Fortress lockdown failed; no confined agent was locked.",
  "activity.lifecycle.fortress_lockdown_no_agents": () => "Fortress lockdown found no confined agents to lock.",
  // These past-tense roster rows must match the activity.lifecycle.agent_roster_* entries in templates.ts.
  "activity.lifecycle.agent_roster_absent": (a) => (hasArgValue(a,"agent_id") ? "Agent " + arg(a,"agent_id") : "An agent") + " left the roster file. When it left, this dashboard could still reach it with lockdown and lift.",
  "activity.lifecycle.agent_roster_left_dashboard": (a) => (hasArgValue(a,"agent_id") ? "Agent " + arg(a,"agent_id") : "An agent") + " left this dashboard, and from then on it was outside this operator's lockdown reach.",
  "activity.lifecycle.agent_roster_returned_locked_down": (a) => (hasArgValue(a,"agent_id") ? "Agent " + arg(a,"agent_id") : "An agent") + " returned to the roster file, and the dashboard showed the file's status. When it returned, the last control applied while it was off the roster had left it locked down on the wall.",
  "activity.lifecycle.agent_roster_returned_active": (a) => (hasArgValue(a,"agent_id") ? "Agent " + arg(a,"agent_id") : "An agent") + " returned to the roster file, and the dashboard showed the file's status. When it returned, the last control applied while it was off the roster had left it active on the wall.",
  "activity.lifecycle.agent_roster_returned_other": (a) => (hasArgValue(a,"agent_id") ? "Agent " + arg(a,"agent_id") : "An agent") + " returned to the roster file, and the dashboard showed the file's status. When it returned, the last control applied while it was off the roster had left it in another state on the wall.",
  "activity.agent_policy_change_engaged": (a) => "Template binding changed on agent " + arg(a,"agent_id") + ": " + arg(a,"channel_template_id","default none") + " to " + arg(a,"policy_id") + ".",
  "activity.agent_policy_change_denied": (a) => "Template binding denied on agent " + arg(a,"agent_id") + ": " + arg(a,"channel_template_id","default none") + " to " + arg(a,"policy_id") + ".",
  "activity.config": (a) => "Configuration change applied. Agent: " + arg(a,"agent_id","(fortress)") + ".",
  "activity.other": (a) => "Audit event recorded for agent " + arg(a,"agent_id","(fortress)") + "."
};

// Must match ACTIVITY_TEMPLATE_NAMESPACES in templates.ts, sourced from hub/constants.ts.
const ACTIVITY_TEMPLATE_NAMESPACES = ${JSON.stringify(Object.values(HUB_ACTIVITY_TEMPLATE_NAMESPACES))};
// Must match ACTIVITY_FALLBACK_TEMPLATE_BY_NAMESPACE in templates.ts, injected from it when the script is built.
const ACTIVITY_FALLBACK_TEMPLATES = ${JSON.stringify(ACTIVITY_FALLBACK_TEMPLATE_BY_NAMESPACE)};

function renderTemplate(id, args) {
  let fn = TEMPLATES[id];
  if (!fn && typeof id === "string") {
    // The hub serves operation-suffixed ids; the dashboard registers sentences per category. An operation renders its
    // category's sentence only where that sentence is true of every operation the hub files there.
    const namespace = ACTIVITY_TEMPLATE_NAMESPACES.find((prefix) => id.startsWith(prefix + "."));
    const fallback = namespace ? ACTIVITY_FALLBACK_TEMPLATES[namespace] : undefined;
    // A row without a verified agent never renders a sentence that would name the fortress as its subject: the hub
    // serves agent_id only for a re-verified producer signature, so the row keeps the diagnostic fallback instead.
    if (fallback && (fallback.requiredArg === null || hasArgValue(args, fallback.requiredArg))) fn = TEMPLATES[fallback.template];
  }
  if (!fn) return "[unrecognized template: " + id + "]";
  try { return fn(args || []); } catch (e) { return "[template render failed: " + id + "]"; }
}

// A template sentence as HTML for any surface that shows it. Invariant: a sentence that names the held operation
// renders that name only as the delimited, escaped held-subject element, so an upstream-chosen tool name can never
// read as words of the console's sentence; every other sentence is the escaped text of renderTemplate.
function renderTemplateHtml(id, args, operationTruncated) {
  const tier = Object.prototype.hasOwnProperty.call(HELD_OPERATION_TEMPLATE_TIERS, id) ? HELD_OPERATION_TEMPLATE_TIERS[id] : null;
  return tier ? heldOperationSentenceHtml(Array.isArray(args) ? args : [], tier, operationTruncated === true) : escHtml(renderTemplate(id, args));
}

// ── Status mapping ─────────────────────────────────────────────────────
// Table-level pin: must match STATUS_MAPPING in status-mapping.ts. Enforced
// by the status parity guard in test/dashboard/v1_1/templates.test.ts.
const STATUS_MAP = {
  active: { label: "Protected", glyph: "online" },
  paused: { label: "Paused", glyph: "idle" },
  restarting: { label: "Restarting", glyph: "idle" },
  locked_down: { label: "Locked down", glyph: "offline" },
  // Must match STATUS_MAPPING.unwrapping in status-mapping.ts.
  unwrapping: { label: "Removing protection", glyph: "idle" },
  error: { label: "Error", glyph: "away" },
  unknown: { label: "Unknown", glyph: "unknown" }
};

const REASON_LABELS = {
  operator_lockdown: "Locked down by operator",
  policy_breach: "Policy breach detected",
  budget_hard_cap: "Budget hard-cap reached",
  harness_error: "Harness reported an error",
  harness_unreachable: "Harness is unreachable",
  passphrase_required: "Fortress passphrase required",
  config_drift: "Configuration drift detected",
  other: "Other reason. See activity feed."
};

const CHANNEL_TEMPLATES = [
  {
    id: "request-approve-act",
    severity: "MEDIUM",
    title: "Request -> approve -> act",
    description: "Operator sends a task. Agent proposes writes, pauses for approval, then executes. Most protected agents live here."
  },
  {
    id: "read-then-report",
    severity: "LOW",
    title: "Read -> report",
    description: "Agent reads allowed sources and reports back. Any fetch outside allowed-hosts surfaces as an approval request."
  },
  {
    id: "scheduled-digest",
    severity: "LOW",
    title: "Scheduled digest",
    description: "Runs on timer or external trigger. Pushes summaries into chat. Cannot write outward without approval."
  },
  {
    id: "plan-draft-only",
    severity: "LOW",
    title: "Plan, draft-only",
    description: "Drafts plans you review before anything runs. Cannot execute, pay, or mutate state on its own."
  },
  {
    id: "fortress-relay",
    severity: "MEDIUM",
    title: "Fortress relay",
    description: "Routes signed events between peer fortresses. Commits bind only when both sides sign."
  }
];
`;
