
/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`// ── Render: privacy ────────────────────────────────────────────────────
function renderPrivacyPage() {
  if (!sourceLoaded(HUB + "/activity?category=privacy")) return unavailablePanel("Privacy", [HUB + "/activity?category=privacy"]);
  // Safe-metadata-only render (binding addendum 1.6). Content_hash visible
  // only as opaque hex with a tooltip; no raw_path, no raw_value, no
  // source bytes.
  const events = state.privacyEvents.slice(0, 50);
  if (!events.length) return '<h1>Privacy</h1>' +
    '<section class="card"><h3>No privacy events recorded yet.</h3>' +
    '<p class="muted">Privacy events appear when the privacy filter redacts, denies, or logs an outbound payload. Protect an agent with a privacy-minimization policy to start seeing events here.</p>' +
    '</section>';
  const rows = events.map(function (e) {
    const payload = e.payload || {};
    const hashShort = payload.outbound_payload_hash ? String(payload.outbound_payload_hash).slice(0, 12) + "..." : "n/a";
    const denialReason = payload.denial_reason_class ? escHtml(payload.denial_reason_class) : "";
    return '<div class="row">' +
      '<span class="muted">' + escHtml(shortTime(e.emitted_at)) + '</span>' +
      '<span class="pill">' + escHtml(payload.kind || "(unknown)") + '</span>' +
      '<span class="muted mono">' + escHtml(payload.destination_category || "") + '</span>' +
      '<span class="grow">' + (denialReason ? "Reason: " + denialReason : "") + '</span>' +
      '<span class="mono" data-content-hash="' + escHtml(hashShort) + '" title="Local fingerprint, not the value">hash: ' + escHtml(hashShort) + '</span>' +
      '</div>';
  }).join("\n");
  return '<h1>Privacy</h1>' +
    '<p class="muted">Events show only safe metadata. Raw values never leave the privacy filter.</p>' +
    '<div class="card">' + rows + '</div>' +
    '<p class="muted">Per-agent toggles are read-only. <a href="#policy">Edit via Policy center</a>.</p>';
}

// ── Render: health ─────────────────────────────────────────────────────
function renderHealthPage() {
  const totalAgents = sourceLoaded(HUB + "/agents") ? state.agents.length : "Unknown";
  const lockedDown = state.agents.filter(function (a) { return a.status === "locked_down"; }).length;
  const errored = state.agents.filter(function (a) { return a.status === "error"; }).length;
  const recentDenials = state.activity.filter(function (e) { return e.category === "denial"; }).length;
  // No hub verifier route exists; this renders an honest unavailable state,
  // never a button that posts to a missing endpoint.
  const auditVerifyState = '<p class="muted">Audit-chain verification is not available from this dashboard in this build.</p>';
  return '<h1>Health</h1>' +
    '<p class="muted">Projected from existing data.</p>' +
    '<div class="card"><h3>Fortress at a glance</h3>' +
      '<dl class="kv">' +
      '<dt>Protection requested</dt><dd>' + escHtml(totalAgents) + '</dd>' +
      '<dt>Locked down</dt><dd>' + escHtml(sourceLoaded(HUB + "/agents") ? lockedDown : "Unknown") + '</dd>' +
      '<dt>Errored</dt><dd>' + escHtml(sourceLoaded(HUB + "/agents") ? errored : "Unknown") + '</dd>' +
      '<dt>Denials in feed</dt><dd>' + escHtml(sourceLoaded(HUB + "/activity") ? recentDenials : "Unknown") + '</dd>' +
      '</dl>' +
    '</div>' +
    renderSourceRead(HUB + "/agents") + renderSourceRead(HUB + "/activity") + auditVerifyState;
}

function statusDotClass(status) {
  if (status === "green") return "green";
  if (status === "yellow") return "yellow";
  return "red";
}

// Card-grid polish (Sprint Piece 2 PR 3) maps the badge dot class onto
// the shaped glyph token. Sage circle for ok, ochre triangle for warn,
// rust diamond for fail. Keep aligned with .status-glyph rules in
// html.ts and the .intel-card-status modifier classes.
function statusGlyphClass(dotClass) {
  if (dotClass === "green") return "ok";
  if (dotClass === "yellow") return "warn";
  return "fail";
}

function statusLabel(health) {
  if (health === "ok") return "Working";
  if (health === "degraded") return "Degraded";
  return "Unavailable";
}

function tierLabel(tier) {
  if (tier === "below-baseline") return "Below baseline (under 8 GB RAM)";
  if (tier === "baseline") return "Baseline (8 to 16 GB RAM)";
  if (tier === "mid") return "Mid (16 to 32 GB RAM)";
  if (tier === "pro") return "Pro (32 GB+ RAM)";
  return "Unknown";
}

function substrateBadgeLabel(sub) {
  if (sub === "local") return "Concierge: Local model";
  if (sub === "venice") return "Concierge: Venice.ai";
  if (sub === "frontier-with-filter") return "Concierge: Frontier with PII filter";
  if (sub === "hybrid") return "Concierge: Hybrid (per-surface)";
  if (sub === "disabled") return "Concierge: substrate not configured";
  return "Concierge: " + sub;
}

async function onAgentInspectOpen(agentId) {
  // WP-V1.2 reshape click-to-inspect: the operator's click on the
  // inspect affordance hits POST /api/hub/agents/:id/inspect/open
  // synchronously. Returns the panel data (recent activity + pending
  // approvals + policy summary). The panel is read-only; no streaming
  // updates. The operator can re-open to refresh.
  const ip = state.chat.inspect;
  ip.error = null;
  // Optimistic render: drop the CTA immediately so the operator sees
  // the click registered. The panel swaps in as soon as the route
  // returns. On error, the optimistic state is rolled back by the
  // catch branch (no panel data to render).
  ip.openingAgentId = agentId;
  rerender();
  try {
    const res = await api("/agents/" + encodeURIComponent(agentId) + "/inspect/open", {
      method: "POST",
      body: {}
    });
    const panel = (res.data && res.data.panel) || null;
    if (panel && panel.agent_id) {
      ip.panelByAgentId[panel.agent_id] = panel;
    } else {
      ip.error = "Inspect panel returned an unexpected shape.";
    }
  } catch (e) {
    ip.error = e.message || "Could not open inspect panel.";
  } finally {
    ip.openingAgentId = null;
    rerender();
  }
}

// ── Render: policy ─────────────────────────────────────────────────────

// Tunability UX: the LIVE Principal Policy rendered in plain English, so the
// operator can SEE what their fine-grained policy actually does without
// reading manifest YAML. Read-only view (editing is guided elsewhere). The
// data comes from the operator-bearer-gated GET /api/policy/current; a
// co-resident agent cannot reach it, upholding AGENTS.md hard rule 7.
const POLICY_SECTION_TITLES = {
  approval: "Always asks you first",
  auto_allow: "Agents may do freely",
  anomaly: "Unusual-behavior rules",
  channel: "How approvals reach you"
};
const POLICY_SECTION_ORDER = ["approval", "auto_allow", "anomaly", "channel"];
function renderPolicyPlainEnglishPanel() {
  const path = POLICY + "/current";
  const read = sourceRead(path);
  if (sourceNotServed(path) || (read && read.status === 404)) return "";
  const view = sourceLoaded(path) && state.policyView.view;
  if (!view || !Array.isArray(view.lines)) return '<section class="policy-panel"><h2>Policy Unknown</h2>' + overviewChip("unknown", "UNKNOWN") +
    '<p>' + escHtml(state.policyView.loadError || "The current policy did not answer with a rule list.") + '</p>' + (sourceLoaded(path) ? '<button class="btn" data-action="retry-panel" data-read="/api/policy/current">Retry</button>' : renderSourceRead(path)) + '</section>';
  const page = mfpPage(view.lines, "policy");
  page.total = state.mfp.totals.policy;
  const sections = POLICY_SECTION_ORDER.map(function (section) {
    const lines = page.rows.filter(function (line) { return line.section === section; });
    if (!lines.length) return "";
    return '<section><h3>' + escHtml(POLICY_SECTION_TITLES[section]) + '</h3><ul>' +
      lines.map(function (line) { return '<li>' + escHtml(line.text) + '</li>'; }).join("") + '</ul></section>';
  }).join("");
  const unknownGroup = function (title, reason) { return '<section><h3>' + title + '</h3>' + overviewChip("unknown", "UNKNOWN") + '<p>' + reason + '</p></section>'; };
  const rows = page.rows.map(function (line, index) {
    return '<tr><td class="mono">' + (page.start + index + 1) + '</td><td>' + escHtml(POLICY_SECTION_TITLES[line.section] || "Unknown") + '</td><td>' + escHtml(line.text) + '</td></tr>';
  }).join("");
  return '<section class="policy-panel" data-mfp-policy><div class="card-head-row"><h2>Principal policy</h2>' +
    overviewChip(typeof view.policy_version === "number" ? "neutral" : "unknown", typeof view.policy_version === "number" ? "Version " + view.policy_version : "Version Unknown") + '</div>' +
    '<p>Signature: ' + overviewChip("unknown", "UNKNOWN") + ' Signature state is not served by this policy view.</p>' +
    '<p class="muted">Read-only policy lines. Groups and table show the same page of the current policy; row numbers are display positions.</p>' +
    (view.lines.length ? mfpPager(page, "policy", path) : "") +
    (view.lines.length ? '<div class="mfp-policy-grid"><div class="mfp-policy-groups">' +
      unknownGroup("What agents may reach", "Destination and tool reach rules are not served by this policy view.") + sections +
      unknownGroup("What is never allowed", "A deny list is not served by this policy view.") +
      '</div><section><h3>Rule table</h3><div class="overview-table-scroll"><table class="overview-table mfp-table"><thead><tr><th>Row</th><th>Group</th><th>Rule</th></tr></thead><tbody>' + rows + '</tbody></table></div></section></div>' :
      mfpEmpty("No policy lines returned", "The current policy returned 0 of 0 lines; this is not a claim that every action is allowed.", path)) + '</section>';
}

function renderCastleWallPolicyPanel() {
  const home = sourceLoaded("/api/posture/home") && state.posture ? state.posture.home : null;
  const wall = postureWallLabel(home && home.castle_wall && home.castle_wall.arm_state);
  if (!sourceLoaded(HUB + "/agents")) {
    return '<section class="policy-panel"><div class="card-head-row"><h2>Allowed network destinations (Castle Wall)</h2><span class="' + wall.cls + '">' + escHtml(wall.text) + '</span></div>' + renderSourceRead(HUB + "/agents") + '</section>';
  }
  if (!state.agents.length) {
    return '<section class="policy-panel"><div class="card-head-row"><h2>Allowed network destinations (Castle Wall)</h2><span class="' + wall.cls + '">' + escHtml(wall.text) + '</span></div><p class="muted">No enrolled agents yet. Enroll an agent with <code>sanctuary protect</code> to inspect its network egress allowlist.</p></section>';
  }
  const reach = state.agentReach || { state: "state_UNREAD", agentId: null, data: null };
  const activeAgent = state.agents.find(function (a) { return a.agent_id === reach.agentId; }) || state.agents[0];
  const read = reach;
  const loadedForActive = read && read.agentId === activeAgent.agent_id && read.state === "state_LOADED" && read.data;
  const loadingForActive = read && read.agentId === activeAgent.agent_id && read.state === "state_LOADING";
  const agentButtons = state.agents.map(function (a) {
    const isCurrent = activeAgent && a.agent_id === activeAgent.agent_id && loadedForActive;
    return '<button type="button" class="btn' + (isCurrent ? ' btn-primary' : '') + '" data-action="policy-load-reach" data-agent-id="' + escHtml(a.agent_id) + '">' +
      (loadingForActive && a.agent_id === activeAgent.agent_id ? "Loading " + escHtml(a.agent_id) + "..." : "Inspect allowlist: " + escHtml(a.agent_id)) + '</button>';
  }).join(" ");
  let reachBody = '<p class="muted">Click above to inspect the outbound destination rules configured for an agent.</p>';
  if (loadedForActive) {
    const dests = read.data.destinations || [];
    const confirmed = read.data.enforcement_confirmed === true && wall.text === "Enforcing";
    const statusNote = '<p class="muted">' + (confirmed
      ? 'Live Castle Wall enforcement is confirmed for ' + escHtml(activeAgent.agent_id) + '.'
      : 'Configured destination rules for ' + escHtml(activeAgent.agent_id) + ' (live OS enforcement is not currently confirmed on this read).') + '</p>';
    if (!read.data.has_wall_policy) {
      reachBody = '<p class="muted">No Castle Wall egress allowlist is configured for ' + escHtml(activeAgent.agent_id) + ' yet.</p>';
    } else if (!dests.length) {
      reachBody = statusNote + '<p class="muted">' + (confirmed
        ? 'Default-deny policy active: 0 external destinations allowed for ' + escHtml(activeAgent.agent_id) + '.'
        : 'Configured default-deny policy: 0 external destinations listed for ' + escHtml(activeAgent.agent_id) + ' (enforcement not confirmed).') + '</p>';
    } else {
      reachBody = statusNote + '<div class="overview-table-scroll"><table class="overview-table"><thead><tr><th>Destination</th><th>Disposition</th><th>Rule layer</th><th>Rule ID</th></tr></thead><tbody>' +
        dests.map(function (d) {
          const tone = d.disposition === "allow" ? "neutral" : d.disposition === "deny" ? "bad" : "warn";
          return '<tr><td class="mono">' + escHtml(d.destination) + '</td><td>' + overviewChip(tone, d.disposition.toUpperCase()) + '</td><td>' + escHtml(d.enforcing_layer === "castle_wall" ? "Castle Wall rule" : "Operator policy") + '</td><td class="mono muted">' + escHtml(d.rule_id) + '</td></tr>';
        }).join("") + '</tbody></table></div>';
    }
  } else if (read && read.agentId === activeAgent.agent_id && read.state === "state_FAILED") {
    reachBody = '<p class="muted">Could not load destination rules for ' + escHtml(activeAgent.agent_id) + '. Click Inspect allowlist to retry.</p>';
  }
  return '<section class="policy-panel"><div class="card-head-row"><h2>Allowed network destinations (Castle Wall)</h2><span class="' + wall.cls + '">' + escHtml(wall.text) + '</span></div>' +
    '<p class="muted">Configured outbound destination rules per agent, paired with current Castle Wall enforcement status.</p>' +
    '<div class="toolbar" style="margin:10px 0;">' + agentButtons + '</div>' +
    reachBody + '</section>';
}

function renderSettingsScreen() {
  const isDark = typeof document !== "undefined" && document.documentElement && typeof document.documentElement.getAttribute === "function"
    ? document.documentElement.getAttribute("data-theme") === "dark"
    : true;
  const hasStoredToken = !!TOKEN;
  const home = sourceLoaded("/api/posture/home") && state.posture ? state.posture.home : null;
  const wall = postureWallLabel(home && home.castle_wall && home.castle_wall.arm_state);
  const machineLabel = config.tenantName || "This machine";
  const fortressId = config.fortressId || "local";
  let canaryText = "Unknown";
  if (home && home.castle_wall_liveness) {
    const badges = buildLivenessBadges(home.castle_wall_liveness);
    const wallBadge = badges.find(function (b) { return b.component === "wall"; });
    if (wallBadge) canaryText = wallBadge.text;
  }
  return '<section class="concierge-wrap">' +
    '<div class="page-head"><div>' +
      '<p class="eyebrow">Settings</p>' +
      '<h1>System &amp; session settings</h1>' +
      '<p class="sub">Local operator session, machine identity, background service status, and theme preference.</p>' +
    '</div></div>' +
    '<section class="card" style="margin-bottom:14px;">' +
      '<h3>Operator token</h3>' +
      '<p class="muted">Your operator token authorizes reading protected evidence and approving or denying held actions. It is stored only in this browser tab (<code>sessionStorage</code>), never in persistent browser storage.</p>' +
      '<dl class="kv" style="margin:10px 0;">' +
        '<dt>Session token</dt><dd>' + (hasStoredToken ? overviewChip("good", "SAVED IN THIS TAB") : overviewChip("neutral", "NOT SET (LOOPBACK AUTO-AUTH)")) + '</dd>' +
      '</dl>' +
      '<div class="toolbar">' +
        '<button type="button" class="btn btn-primary" data-action="operator-token-open">' + (hasStoredToken ? "Replace operator token" : "Paste operator token") + '</button>' +
        (hasStoredToken ? '<button type="button" class="btn" data-action="operator-token-clear">Clear token</button>' : '') +
      '</div>' +
    '</section>' +
    '<section class="card" style="margin-bottom:14px;">' +
      '<h3>Machine &amp; local services</h3>' +
      '<dl class="kv" style="margin:10px 0;">' +
        '<dt>Sanctuary version</dt><dd class="mono">v' + escHtml(SANCTUARY_VERSION || "unknown") + '</dd>' +
        '<dt>Machine name</dt><dd>' + escHtml(machineLabel) + '</dd>' +
        '<dt>Fortress ID</dt><dd><span class="mono">' + escHtml(fortressId) + '</span> <button type="button" class="btn btn-sm" data-action="copy-fortress-id" data-fortress-id="' + escHtml(fortressId) + '">Copy ID</button></dd>' +
        '<dt>Castle Wall</dt><dd><span class="' + wall.cls + '">' + escHtml(wall.text) + '</span></dd>' +
        '<dt>Liveness canary</dt><dd>' + escHtml(canaryText) + '</dd>' +
      '</dl>' +
    '</section>' +
    '<section class="card">' +
      '<h3>Appearance</h3>' +
      '<p class="muted">Current theme: <strong>' + (isDark ? "Dark" : "Light") + '</strong>. Preference is remembered for this browser session.</p>' +
      '<button type="button" class="btn" data-action="theme-toggle">Switch to ' + (isDark ? "Light" : "Dark") + ' theme</button>' +
    '</section>' +
  '</section>';
}

function renderPolicyCenter() {
  const tmplCards = CHANNEL_TEMPLATES.map(function (t) {
    return '<article class="template-card">' +
      '<div class="template-card-head">' +
        '<span class="severity ' + (t.severity === "MEDIUM" ? "medium" : "low") + '">' + escHtml(t.severity) + '</span>' +
        '<span class="template-id mono">' + escHtml(t.id) + '</span>' +
      '</div>' +
      '<h3>' + escHtml(t.title) + '</h3>' +
      '<p>' + escHtml(t.description) + '</p>' +
    '</article>';
  }).join("\n");
  const bindingPage = mfpPage(state.agents, "bindings");
  const rows = state.agents.length
    ? bindingPage.rows.map(function (a) {
        const binding = a.channel_template_id || "default none";
        const budget = a.budget_summary && a.budget_summary.daily
          ? "$" + escHtml(a.budget_summary.daily.cap) + "/day"
          : "Not set";
        const open = state.templateBinding.agentId === a.agent_id;
        return '<tr>' +
          '<td><button class="link-btn" data-action="open-agent" data-agent-id="' + escHtml(a.agent_id) + '">' + escHtml(a.agent_id) + '</button></td>' +
          '<td><button class="template-cell" data-action="template-picker-open" data-agent-id="' + escHtml(a.agent_id) + '">' + escHtml(binding) + '</button>' +
            (open ? renderTemplatePicker(a) : '') +
          '</td>' +
          '<td>' + budget + '</td>' +
        '</tr>';
      }).join("\n")
    : '<tr><td colspan="3" class="muted">No protected agents yet.</td></tr>';
  return '<section class="policy-center">' +
    '<h1>Policies</h1>' +
    '<p class="policy-subtitle">Network egress rules enforced by Castle Wall and approval presets assigned to each agent. A template change waits for your approval; approving it records the new template on the agent, and your decision either way is written to your audit log.</p>' +
    renderCastleWallPolicyPanel() +
    renderPolicyPlainEnglishPanel() +
    '<section class="policy-panel"><h2>Channel templates · ' + CHANNEL_TEMPLATES.length + ' shipped</h2><div class="template-grid">' + tmplCards + '</div></section>' +
    '<section class="policy-panel"><h2>Per-agent rules</h2><p class="muted">Approval template bindings and daily spend caps per enrolled agent.</p>' + (sourceLoaded(HUB + "/agents") && state.agents.length ? mfpPager(bindingPage, "bindings", HUB + "/agents") : "") +
      '<div class="rules-scroll"><table class="rules-table">' +
      '<thead><tr><th>AGENT</th><th>TEMPLATE</th><th>DAILY BUDGET</th></tr></thead>' +
      '<tbody>' + (sourceLoaded(HUB + "/agents") ? rows : '<tr><td colspan="3">' + renderSourceRead(HUB + "/agents") + '</td></tr>') + '</tbody></table></div>' +
    '</section>' +
  '</section>';
}
function trendOutcomeClass(outcome) {
  if (outcome === "auto_proceeded" || outcome === "operator_approved") return "good";
  if (outcome === "operator_canceled" || outcome === "operator_revoked") return "warn";
  return "pending";
}

function renderTemplatePicker(agent) {
  const current = agent.channel_template_id || "";
  const selected = state.templateBinding.selectedTemplateId || current || CHANNEL_TEMPLATES[0].id;
  const options = CHANNEL_TEMPLATES.map(function (t) {
    return '<label class="template-option">' +
      '<input type="radio" name="template-choice-' + escHtml(agent.agent_id) + '" value="' + escHtml(t.id) + '"' + (selected === t.id ? ' checked' : '') + ' data-action="template-picker-select" data-agent-id="' + escHtml(agent.agent_id) + '" data-template-id="' + escHtml(t.id) + '">' +
      '<span><strong>' + escHtml(t.title) + '</strong><small>' + escHtml(t.description) + '</small></span>' +
    '</label>';
  }).join("");
  const pending = state.templateBinding.pendingItemId ? '<p class="muted">Awaiting approval...</p>' : '';
  const error = state.templateBinding.error ? '<p class="error-text">' + escHtml(state.templateBinding.error) + '</p>' : '';
  return '<div class="template-picker">' +
    '<div class="template-picker-options">' + options + '</div>' +
    pending + error +
    '<div class="template-picker-actions">' +
      '<button class="btn" data-action="template-picker-close">Cancel</button>' +
      '<button class="btn btn-primary" data-action="template-bind" data-agent-id="' + escHtml(agent.agent_id) + '"' + (state.templateBinding.pendingItemId ? ' disabled' : '') + '>Bind</button>' +
    '</div>' +
  '</div>';
}

// Must match the permanent exit-rekey-view host in html.ts; normal renders never replace it.
const EXIT_REKEY_DISPLAY_TTL_MS = 5 * 60 * 1000; // Five minutes, seconds per minute, milliseconds per second.
const EXIT_REKEY_UNAVAILABLE = "The re-key key is no longer available here. If you did not save it, create a new export from the source fortress.";
const EXIT_REKEY_LOST = "The export may have completed, but this dashboard did not receive its re-key key. Check the export result and create a new export if you did not save the key.";
const EXIT_REKEY_EMPTY = "This bundle contains no encrypted state. No re-key key was created.";
let exitRekeyActive = false;
let exitRekeyItemId = null;
let exitRekeyTimer = null;
let exitRekeyEpoch = 0;
function clearExitRekey() {
  // Clearing ends this disclosure; another decision cannot overwrite the view or queue a second secret.
  exitRekeyEpoch++;
  clearTimeout(exitRekeyTimer);
  exitRekeyTimer = null;
  exitRekeyActive = false;
  exitRekeyItemId = null;
  const host = document.getElementById("exit-rekey-view");
  if (host) { host.textContent = ""; host.hidden = true; }
}
function consumeOneTimeExport(response, itemId, action, epoch) {
  // Must match one_time_export in hub/api-router.ts; consume only in the one-time DOM host, never shared state, storage, feedback, or telemetry.
  const data = response && response.data;
  const delivery = data && data.one_time_export;
  try {
    if (!delivery) return false;
    const item = data.item;
    const payload = item && item.resolution_payload;
    const host = document.getElementById("exit-rekey-view");
    if (action !== "approve" || !item || item.item_id !== itemId || item.resolved !== true ||
        item.operation_category !== "exit_bundle_export" || !payload ||
        !Number.isSafeInteger(payload.state_entry_count) || payload.state_entry_count <= 0 ||
        !Number.isSafeInteger(payload.artifact_count) || payload.artifact_count <= 0 ||
        typeof delivery.bundle_dir !== "string" || !delivery.bundle_dir.startsWith("/") ||
        delivery.bundle_dir !== payload.bundle_dir || delivery.manifest_hash !== payload.manifest_hash ||
        !/^[a-f0-9]{64}$/.test(delivery.manifest_hash) ||
        typeof delivery.state_rekey_key !== "string" || !/^[A-Za-z0-9_-]{43}$/.test(delivery.state_rekey_key) ||
        epoch !== exitRekeyEpoch || exitRekeyActive || document.hidden || !host) return false;
    host.textContent = "";
    host.hidden = false;
    const heading = document.createElement("h2");
    heading.textContent = "Re-key key available for this export.";
    const explanation = document.createElement("p");
    explanation.textContent = "Bundle created. Save this re-key key separately from the bundle. You will need it to import the encrypted state on another machine.";
    const bound = document.createElement("p");
    bound.textContent = "This key is shown once and is not saved by Sanctuary. It disappears when you close this view or after five minutes.";
    const key = document.createElement("pre");
    key.textContent = delivery.state_rekey_key;
    const button = document.createElement("button");
    button.textContent = "I saved it";
    button.setAttribute("data-action", "exit-rekey-clear");
    [heading, explanation, bound, key, button].forEach(function (node) { host.appendChild(node); });
    if (host.getClientRects && host.getClientRects().length === 0) { clearExitRekey(); return false; }
    exitRekeyActive = true;
    exitRekeyItemId = itemId;
    exitRekeyTimer = setTimeout(function () { clearExitRekey(); rerender(); }, EXIT_REKEY_DISPLAY_TTL_MS);
    return true;
  } catch (_) {
    clearExitRekey();
    return false;
  } finally {
    if (delivery) delete delivery.state_rekey_key;
    if (data) delete data.one_time_export;
  }
}

// ── Render: exit drill ────────────────────────────────────────────────
function renderExitDrill() {
  const step = state.exitDrill.step;
  function stepBlock(n, title, body, isActive, isDone) {
    const cls = "wizard-step" + (isActive ? " active" : "") + (isDone ? " done" : "");
    return '<div class="' + cls + '"><strong>Step ' + n + ': ' + escHtml(title) + '</strong><div>' + body + '</div></div>';
  }
  const lockState = state.tier1.lockdown.state;
  const exportPending = state.exitDrill.inboxItemId !== null && !state.exitDrill.bundleResult;
  const exportDone = !!state.exitDrill.bundleResult;
  const step1Body = exportDone
    ? 'Bundle approved and packaging.'
    : exportPending
    ? '<span class="muted">Awaiting approval. It waits in <a href="#approvals">Approvals</a>.</span>'
    : '<button class="btn btn-primary" data-action="exit-export-start">Snapshot now</button>';
  const step2Body = escHtml(exportDone ? (state.exitDrill.bundleResult.state_entry_count === 0 ? EXIT_REKEY_EMPTY : exitRekeyActive && exitRekeyItemId === state.exitDrill.inboxItemId ? "Re-key key available for this export." : EXIT_REKEY_UNAVAILABLE) : "This export includes a re-key key when it contains encrypted state. The key will be shown only in the dashboard that approves this export.");
  // A7: always render state_entry_count (including 0) so "Bundle ready" cannot
  // imply state was included when none was. When count is null/undefined despite
  // exportDone, render explicit "Unavailable" so absence is not silent.
  // Warnings are text-escaped to prevent HTML injection; they must not be rendered as raw HTML.
  var step3StateCount = exportDone
    ? (state.exitDrill.bundleResult.state_entry_count !== null && state.exitDrill.bundleResult.state_entry_count !== undefined
        ? '<dt>State entries</dt><dd class="mono">' + escHtml(String(state.exitDrill.bundleResult.state_entry_count)) + '</dd>'
        : '<dt>State entries</dt><dd class="mono">Unavailable</dd>')
    : '';
  var step3Warnings = (exportDone && Array.isArray(state.exitDrill.bundleResult.warnings) && state.exitDrill.bundleResult.warnings.length > 0)
    ? '<ul class="warnings">' + state.exitDrill.bundleResult.warnings.map(function(w) { return '<li>' + escHtml(String(w)) + '</li>'; }).join('') + '</ul>'
    : '';
  const step3Body = exportDone
    ? '<dl class="kv"><dt>Bundle dir</dt><dd class="mono">' + escHtml(state.exitDrill.bundleResult.bundle_dir || "") + '</dd>' +
      '<dt>Manifest hash</dt><dd class="mono">' + escHtml((state.exitDrill.bundleResult.manifest_hash || "").slice(0, 32) + "...") + '</dd>' +
      step3StateCount + '</dl>' + step3Warnings
    : '<span class="muted">Bundle artifacts will be listed here once packaging completes.</span>';
  const verifyCmd = "sanctuary verify-exit-bundle &lt;bundle_dir&gt;";
  const importCmd = "sanctuary import-exit-bundle &lt;bundle_dir&gt;";
  const step4Body = '<p class="muted">Run on a fresh shell:</p><pre class="code-block">' + verifyCmd + '</pre>' +
    '<button class="btn" data-action="exit-mark-verified">Mark verified</button>';
  const step5Body = '<p class="muted">Import on the destination fortress using the re-key key saved with this export. Sanctuary has not verified the import from this dashboard.</p><pre class="code-block">' + importCmd + '</pre>';
  const step6Body = '<p class="muted">Optional. Re-protect the destination harness using <code>sanctuary protect</code>. See <a href="#" data-action="open-harness-doc">harness compatibility matrix</a>.</p>';
  return '<h1>Exit drill</h1>' +
    '<p class="muted">Six-step wizard. Verify and import are run out-of-band on the operator shell. The dashboard does not call the verifier in-process.</p>' +
    stepBlock(1, "Snapshot the fortress", step1Body, step === 1, exportDone) +
    stepBlock(2, "Re-key encrypted state", step2Body, step === 2, exportDone) +
    stepBlock(3, "Package the bundle", step3Body, step === 3, exportDone) +
    stepBlock(4, "Verify offline", step4Body, step === 4, false) +
    stepBlock(5, "Import on the new host", step5Body, step === 5, false) +
    stepBlock(6, "Harness migration", step6Body, step === 6, false);
}
`;
