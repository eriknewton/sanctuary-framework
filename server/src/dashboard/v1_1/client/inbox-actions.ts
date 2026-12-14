
/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`// ── Inbox action surface per kind (binding addendum 1.2) ───────────────
function inboxActions(item) {
  switch (item.kind) {
    case "approval_pending":
      // Tier 1 items refuse dismiss; the 'dismiss' action is missing here.
      if (item.tier === "tier1") return ["approve", "deny"];
      return ["approve", "deny", "dismiss"];
    case "blocked_egress": return ["dismiss", "review_receipt"];
    case "privacy_event": return ["open_filter_event"];
    case "budget_warning": return ["dismiss"];
    case "recovery_prompt": return ["dismiss", "schedule_drill"];
    case "agent_error": return ["dismiss", "view_log"];
    default: return ["dismiss"];
  }
}

const INBOX_ACTION_LABEL = {
  approve: "Allow once",
  deny: "Deny",
  dismiss: "Dismiss",
  review_receipt: "Review receipt",
  open_filter_event: "Open filter event",
  schedule_drill: "Schedule drill",
  view_log: "View log"
};

// ── Render: app-level ─────────────────────────────────────────────────
// Slice 2 rail (2026-10-13): which rail item a hash route lights. The rail
// carries ten destinations; the older routes fold into them as tabs,
// sections or actions, and every older hash still renders its own screen
// when navigated directly. Talk ("dashboard") lights no rail item: it is a
// top-bar button. Must match RAIL_PRIMARY and RAIL_CONFIGURE in
// server/src/dashboard/v1_1/html.ts: every value here is a rail id there.
const ROUTE_RAIL_PARENT = {
  "posture": "posture",
  "approvals": "approvals",
  "agents": "agents",
  "agent-detail": "agents",
  "machines": "machines",
  "enforcement": "enforcement",
  "activity": "activity",
  "exit-drill": "activity",
  "policy": "policy",

  "settings": "settings",
  "health": "settings",
  "privacy": "settings",
};
// Settings tabs: each is a plain hash link to the older route id, so the tab
// IS the route and a deep link to #privacy still lands on Privacy.
const SETTINGS_TABS = [
  { id: "health", label: "Health" },
  { id: "privacy", label: "Privacy" },
];
// Time-range windows, in milliseconds, for the Evidence list. Only the
// Evidence screen has a client-side window today; every other screen shows
// current state, so the control is disabled there with a title saying so.
const MS_PER_HOUR = 60 * 60 * 1000;
const TIME_RANGE_MS = { "24h": 24 * MS_PER_HOUR, "7d": 7 * 24 * MS_PER_HOUR, "30d": 30 * 24 * MS_PER_HOUR };
const TIME_RANGE_LABEL = { "all": "all time", "24h": "the last 24 hours", "7d": "the last 7 days", "30d": "the last 30 days" };
const TIME_RANGE_ROUTES = ["activity"];
// Every route but Talk's full page is route-full: the fortress column (the
// queue and ambient posture beside the concierge) shows only there. The
// route-walk test asserts this for every hash id but "dashboard".
const ROUTE_FULL = Object.keys(ROUTE_RAIL_PARENT);
function setRoute(route) {
  if (route === "evidence") route = "activity";
  if (!Object.prototype.hasOwnProperty.call(ROUTE_RAIL_PARENT, route)) route = "posture";
  if (state.route !== route) clearExitRekey();
  // A queued reach read belongs to the open detail route, never to a remembered selection; a cleared subject was
  // never read, so its loading placeholder returns to unread rather than claiming a read in progress.
  if (route !== "agent-detail") {
    if (agentReachPendingId && state.agentReach.agentId === agentReachPendingId && state.agentReach.state === "state_LOADING") state.agentReach = { state: "state_UNREAD", agentId: null, data: null, readAt: 0 };
    agentReachPendingId = null;
  }
  // A new screen opens at its top; a redraw or re-entry of the screen already showing keeps the reader's place.
  const routeChanged = state.route !== route;
  state.route = route;
  const app = document.getElementById("app");
  if (!app) return;
  app.setAttribute("data-route", route);
  if (ROUTE_FULL.indexOf(route) >= 0) app.classList.add("route-full");
  else app.classList.remove("route-full");
  const railRoute = Object.prototype.hasOwnProperty.call(ROUTE_RAIL_PARENT, route) ? ROUTE_RAIL_PARENT[route] : null;
  document.querySelectorAll("#sidebar-nav a").forEach(function (a) {
    if (railRoute && a.getAttribute("data-route") === railRoute) { a.classList.add("active"); a.setAttribute("aria-current", "page"); }
    else { a.classList.remove("active"); a.removeAttribute("aria-current"); }
  });
  state.search.open = false;
  if (route === "machines") { void probeFleetMachines(); scheduleFleetAgeTick(); }
  else renderMain();
  renderFortress();
  renderShellChrome();
  // Tunability UX: entering the Policy surface loads the LIVE plain-English
  // policy from the operator-bearer-gated GET /api/policy/current. Fired
  // fire-and-forget; loadPolicyView rerenders when the view arrives.
  if (route === "policy" || route === "approvals") void loadPolicyView();
  // Machines probes on every entry, as the Fleet Switcher does on load, and
  // keeps its check age current while it shows.
  // After the new body is written, so the browser cannot re-clamp the old offset onto it.
  if (routeChanged) resetMainScroll();
}
function resetMainScroll() {
  // #main is the workspace scroller (html.ts); the shell itself never scrolls.
  const main = document.getElementById("main");
  if (main) main.scrollTop = 0;
}

// Tunability UX: fetch the plain-English rendering of the LIVE Principal
// Policy from the operator-bearer-gated GET /api/policy/current. Read-only.
// On failure it records a truthful loadError rather than showing a
// fabricated policy. Never exposes an agent-readable path: policyApi()
// sends the operator bearer and the server gates the route.
async function loadPolicyView(afterMutation) {
  if (afterMutation) return refreshPanel(POLICY + "/current");
  return loadPanel(policyPanelJob);
}
async function readPolicyView() {
  const path = POLICY + "/current";
  const generation = beginMfpRead(path);
  state.policyView.loading = true;
  state.policyView.loadError = null;
  try {
    const r = await policyApi("/current", { method: "GET" }, generation);
    // Only the newest generation may commit a policy projection or its total.
    if (!currentMfpRead(path, generation)) return;
    const view = r && r.data && r.data.view;
    if (!view || !Array.isArray(view.lines) || !view.lines.every(function (line) { return line && typeof line.section === "string" && typeof line.text === "string" && line.text.length <= MFP_EVIDENCE_CHAR_LIMIT; })) throw new Error("Policy rule list unavailable.");
    state.mfp.totals.policy = view.lines.length;
    // Only a bounded projection is retained; every refresh replaces the previous policy snapshot.
    state.policyView.view = { policy_version: view.policy_version, lines: view.lines.slice(0, MFP_RECORD_LIMIT).map(function (line) {
      return { section: line.section, text: line.text };
    }) };
  } catch (e) {
    // A superseded failure must leave the newer policy and its loaded state intact.
    if (!currentMfpRead(path, generation)) return;
    // The refresh that superseded this read owns the next policy and already set the read state.
    if (e && e.supersededByRefresh === true) return;
    if (sourceRead(path).state !== "state_FAILED" && !sourceNotServed(path)) failSource(path, e);
    state.mfp.totals.policy = 0;
    state.policyView.view = null;
    state.policyView.loadError =
      e.status === 401 || e.status === 403
        ? "Operator token required to view your policy."
        : e.status === 503
          ? "Policy engine is not configured on this fortress."
          : (e.message || "Could not load policy.");
  } finally {
    if (currentMfpRead(path, generation)) {
      state.policyView.loading = false;
      if (state.route === "policy" || state.route === "approvals") rerender();
    }
  }
}

// Legacy clipboard path for non-secure contexts, where navigator.clipboard is
// undefined. Returns true only when the copy actually succeeded, so the caller
// can fall through to an honest "copy it manually" message. The scratch textarea
// is positioned offscreen and removed synchronously; it never enters layout.
function copyViaExecCommand(text) {
  try {
    const ta = document.createElement("textarea");
    ta.value = text;
    ta.setAttribute("readonly", "");
    ta.style.position = "fixed";
    ta.style.top = "-1000px";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    const ok = document.execCommand && document.execCommand("copy");
    document.body.removeChild(ta);
    if (ok) toast("Machine id copied.", "info");
    return ok === true;
  } catch (e) {
    return false;
  }
}

function renderTopbar() {
  // S3 nit: id renamed topbar-pills -> sidebar-pills. S2 relocated these chips
  // from the top bar into the sidebar footer, leaving the old id describing a
  // place they no longer live. The element is still found by id here.
  const pillEl = document.getElementById("sidebar-pills");
  if (!pillEl) return;
  // Version pill (Finding CCC, v1.2.0-rc.3): operator-visible binary
  // version so a stale build is impossible to mistake for a fresh one.
  // Server-rendered initially in html.ts; refreshed here on every
  // renderTopbar so the pill survives any future state-driven topbar
  // rewrite. Reads from the immutable SANCTUARY_VERSION constant
  // hydrated at boot from the dashboard-config script block.
  const versionPill = SANCTUARY_VERSION
    ? '<span class="pill" data-pill="version">v' + escHtml(SANCTUARY_VERSION) + '</span>'
    : '';
  pillEl.innerHTML = [
    versionPill,
    '<span class="pill" data-pill="deployment">deployment: ' + escHtml(state.topbarPills.deployment) + '</span>',
    '<span class="pill" data-pill="mode">mode: ' + escHtml(state.topbarPills.mode) + '</span>',
  ].join("");
  // Lock down button reflects the approved handler's reported outcome.
  const btn = document.getElementById("btn-lockdown");
  if (!btn) return;
  const t1 = state.tier1.lockdown;
  btn.classList.remove("tier1-pending", "tier1-partial", "tier1-engaged");
  btn.disabled = false;
  if (t1.state === "pending") {
    // Must match TIER1_BUTTON_COPY.lockdown.pending in status-mapping.ts.
    btn.textContent = "Awaiting approval";
    btn.classList.add("tier1-pending");
    btn.disabled = true;
  } else if (t1.state === "partial") {
    // Must match TIER1_BUTTON_COPY.lockdown.partial in status-mapping.ts.
    btn.textContent = "Partly locked down";
    btn.classList.add("tier1-partial");
  } else if (t1.state === "engaged") {
    // Must match TIER1_BUTTON_COPY.lockdown.engaged in status-mapping.ts.
    btn.textContent = "Locked down";
    btn.classList.add("tier1-engaged");
    btn.disabled = true;
  } else {
    // Must match TIER1_BUTTON_COPY.lockdown.idle in status-mapping.ts.
    btn.textContent = "Lock down";
  }
  renderAgentSwitcher();
  renderPostureSeal();
}

// Wave 1 (2026-06-30): the top-bar agent switcher. Wired to the EXISTING
// GET /api/hub/agents (state.agents, populated by the wrap command).
// Selecting an agent sets state.agentScope.selectedAgentId, which scopes the
// approvals queue (pendingApprovalItems) and the ambient posture readout.
// "All agents" (null) is the fortress-wide default. The fortress (machine)
// switcher is DEFERRED to wave 2; the existing "Fleet Switcher" deep-link
// remains the cross-machine affordance for now.
function agentScopeGlyph(agentId) {
  if (!agentId) return "··";
  const tail = String(agentId).split(":").pop() || "";
  const cleaned = tail.replace(/[^a-zA-Z0-9]/g, "");
  return (cleaned.slice(0, 2) || "··").toUpperCase();
}
function renderAgentSwitcher() {
  // Slice 2: the agent switcher folded into the top bar's scope control. The
  // trigger shows the machine and its id (server-rendered) plus the agent
  // scope; the menu's static head carries the full id and its copy control,
  // and the agent options are written into #agent-switcher-options.
  const labelEl = document.getElementById("agent-switcher-label");
  const menuEl = document.getElementById("agent-switcher-menu");
  const optionsEl = document.getElementById("agent-switcher-options") || menuEl;
  const trigger = document.getElementById("agent-switcher-trigger");
  if (!labelEl || !menuEl) return;
  const selected = state.agentScope.selectedAgentId;
  const selectedAgent = selected
    ? state.agents.find(function (a) { return a.agent_id === selected; })
    : null;
  // If the selected agent disappeared from the registry, fall back to "All".
  if (selected && !selectedAgent) state.agentScope.selectedAgentId = null;
  const curLabel = state.agentScope.selectedAgentId || "All agents";
  labelEl.textContent = curLabel;
  const open = !!state.agentScope.switcherOpen;
  menuEl.hidden = !open;
  if (trigger) trigger.setAttribute("aria-expanded", open ? "true" : "false");
  if (!open) return;
  if (!sourceLoaded(HUB + "/agents")) { optionsEl.innerHTML = renderSourceRead(HUB + "/agents"); return; }
  const allSelected = !state.agentScope.selectedAgentId;
  const rows = ['<button type="button" class="agent-switcher-opt' + (allSelected ? ' selected' : '') +
    '" data-action="agent-scope-select" data-agent-id="">' +
    '<span class="opt-glyph">··</span>' +
    '<span class="opt-name">All agents</span>' +
    // A roster count, never "protected": enforcement evidence is per agent.
    '<span class="opt-state">' + (state.agents.length === 1 ? "1 agent" : state.agents.length + " agents") + '</span>' +
    '</button>'];
  state.agents.forEach(function (a) {
    const map = agentDisplayStatus(a);
    const isSel = a.agent_id === state.agentScope.selectedAgentId;
    rows.push('<button type="button" class="agent-switcher-opt' + (isSel ? ' selected' : '') +
      '" data-action="agent-scope-select" data-agent-id="' + escHtml(a.agent_id) + '">' +
      '<span class="opt-glyph">' + escHtml(agentScopeGlyph(a.agent_id)) + '</span>' +
      '<span class="opt-name">' + escHtml(a.agent_id) + '</span>' +
      '<span class="opt-state">' + escHtml(map.label || "") + '</span>' +
      '</button>');
  });
  optionsEl.innerHTML = rows.join("");
}

// Wave 1 (2026-06-30): the posture seal. Honest verdict drives its color and
// word (deriveSeal); the popover spells out the named layers (no L-numbers).
function renderPostureSeal() {
  const seal = deriveSeal();
  const sealEl = document.getElementById("posture-seal");
  const wordEl = document.getElementById("posture-seal-word");
  const freshnessEl = document.getElementById("posture-seal-freshness");
  const popEl = document.getElementById("posture-seal-pop");
  if (!sealEl || !wordEl || !popEl) return;
  sealEl.classList.remove("tone-protected", "tone-attention", "tone-locked", "tone-unknown");
  if (seal.tone === "protected") sealEl.classList.add("tone-protected");
  else if (seal.tone === "locked") sealEl.classList.add("tone-locked");
  else if (seal.tone === "attention") sealEl.classList.add("tone-attention");
  // Unknown wears its own full-weight slate and an empty dotted ring, never
  // the neutral "Checking" chrome and never the pass hue.
  else sealEl.classList.add("tone-unknown");
  wordEl.textContent = seal.word;
  if (freshnessEl) {
    freshnessEl.textContent = seal.freshness.inline;
    // The freshness may ellipsize on a narrow bar; the full text stays here.
    freshnessEl.setAttribute("title", seal.freshness.inline);
    freshnessEl.classList.remove("fresh", "not-fresh");
    freshnessEl.classList.add(seal.freshness.current ? "fresh" : "not-fresh");
  }
  const open = !!state.posture.sealOpen;
  popEl.hidden = !open;
  sealEl.setAttribute("aria-expanded", open ? "true" : "false");
  sealEl.setAttribute("title", seal.title);
  if (!open) return;
  var head, sub;
  if (seal.tone === "protected") {
    head = "Protected. " + seal.freshness.inline + ".";
    sub = "Protected means Castle Wall enforcement was observed within the freshness window and the Charter still gates risky actions. It does not mean every past action is fully verified here.";
  } else if (seal.tone === "locked") {
    head = "This fortress is locked down.";
    // Must match the Lock down button title in html.ts and the
    // approval_pending.tier1.fortress_lockdown template: network access is
    // revoked for confined agents, and agents keep running and local access.
    sub = "Lockdown revokes network access for every confined agent; agents keep running and keep local access. Protected is only shown when Castle Wall enforcement has current evidence.";
  } else if (seal.tone === "attention") {
    head = "Protected is not confirmed.";
    sub = seal.freshness && seal.freshness.state === "stale"
      ? "No kernel flow verdict was observed within the " + seal.freshness.windowLabel + " freshness window (agent idle without an active canary, or evidence delayed)."
      : "The current enforcement observation is missing, stale, invalid, degraded, or missing a freshness window.";
  } else {
    head = "Protection evidence is unavailable.";
    sub = "Current enforcement is Unknown. Retry the protection evidence read.";
  }
  const lines = postureLayerLines().map(function (l) {
    const dotCls = layerDotClass(l);
    return '<div class="pp-line"><span class="' + dotCls + '"></span>' +
      '<span class="pp-k">' + escHtml(l.k) + '</span>' +
      '<span class="pp-v">' + escHtml(l.v) + '</span></div>';
  }).join("");
  const sourceHtml = renderSourceRead("/api/sovereignty");
  const refreshBtn = !sourceHtml
    ? '<div class="pp-actions"><button type="button" class="btn btn-sm" data-action="retry-panel" data-read="/api/sovereignty">Refresh protection check</button></div>'
    : "";
  const more = '<a class="pp-more" href="#posture" data-action="posture-detail-open">See full posture detail</a>';
  popEl.innerHTML = '<h4>' + escHtml(head) + '</h4><p class="pp-sub">' + escHtml(sub) + '</p>' + lines + sourceHtml + refreshBtn + more;
}

// Per-route cache of the last HTML written to #main. Used by renderMain
// to skip innerHTML assignment when a poll-driven rerender produces
// identical output, preserving the existing DOM tree and (crucially) any
// active text selection in the chat-history container. Finding UU
// (v1.2.0-rc.1): unconditional innerHTML replacement on every poll cycle
// destroyed click-and-drag and double-click selections in the concierge
// chat surface, making it impossible for operators to copy a Sanctuary-
// generated reply via the standard macOS selection mechanism.
const __renderCache = { route: null, html: null, normalizedHtml: null };

function normalizeLiveHtml(html) {
  return String(html || "")
    .replace(/\b\d+\s*(?:ms|s|m|h|d)\s+ago\b/g, "<age>")
    .replace(/\bjust now\b/g, "<age>");
}

function patchSameShapeDom(liveRoot, nextHtml) {
  if (!liveRoot || !liveRoot.childNodes || typeof document.createElement !== "function") return false;
  const tpl = document.createElement("template");
  if (!tpl || !tpl.content) return false;
  tpl.innerHTML = nextHtml;
  function sameAttrsExceptTitle(a, b) {
    if (!a.attributes || !b.attributes || a.attributes.length !== b.attributes.length) return false;
    for (let i = 0; i < b.attributes.length; i++) {
      const attr = b.attributes[i];
      if (!a.hasAttribute(attr.name)) return false;
      if (attr.name === "title") continue;
      if (a.getAttribute(attr.name) !== attr.value) return false;
    }
    return true;
  }
  function canPatch(a, b) {
    if (!a || !b || a.nodeType !== b.nodeType) return false;
    if (a.nodeType === 3 || a.nodeType === 8) return true;
    if (a.nodeType !== 1 || a.tagName !== b.tagName) return false;
    if (a.tagName === "INPUT" || a.tagName === "TEXTAREA" || a.tagName === "SELECT" || a.tagName === "OPTION") return false;
    if (!sameAttrsExceptTitle(a, b)) return false;
    if (a.id === "castle-wall-liveness" || b.id === "castle-wall-liveness") {
      return a.id === "castle-wall-liveness" && b.id === "castle-wall-liveness" && b.childNodes.length === 0;
    }
    const ac = a.childNodes, bc = b.childNodes;
    if (!ac || !bc || ac.length !== bc.length) return false;
    for (let i = 0; i < ac.length; i++) if (!canPatch(ac[i], bc[i])) return false;
    return true;
  }
  function applyPatch(a, b) {
    if (a.nodeType === 3 || a.nodeType === 8) {
      if (a.nodeValue !== b.nodeValue) a.nodeValue = b.nodeValue;
      return;
    }
    if (b.hasAttribute("title") && a.getAttribute("title") !== b.getAttribute("title")) {
      a.setAttribute("title", b.getAttribute("title"));
    }
    if (a.id === "castle-wall-liveness") return;
    for (let i = 0; i < a.childNodes.length; i++) applyPatch(a.childNodes[i], b.childNodes[i]);
  }
  const ac = liveRoot.childNodes, bc = tpl.content.childNodes;
  if (!ac || !bc || ac.length !== bc.length) return false;
  for (let i = 0; i < ac.length; i++) if (!canPatch(ac[i], bc[i])) return false;
  for (let i = 0; i < ac.length; i++) applyPatch(ac[i], bc[i]);
  return true;
}

function captureViewScrollAndFolds(container) {
  if (!container || typeof container.querySelectorAll !== "function") return null;
  const scrollers = Array.from(container.querySelectorAll(".overview-table-scroll, #approval-queue")).map(function (el) {
    return { top: el.scrollTop || 0, left: el.scrollLeft || 0 };
  });
  const openFolds = {};
  Array.from(container.querySelectorAll("details[data-fold-key]")).forEach(function (el) {
    const k = el.getAttribute("data-fold-key");
    if (k) openFolds[k] = !!el.open;
  });
  return { mainTop: container.scrollTop || 0, mainLeft: container.scrollLeft || 0, scrollers: scrollers, openFolds: openFolds };
}

function restoreViewScrollAndFolds(container, saved) {
  if (!container || !saved || typeof container.querySelectorAll !== "function") return;
  Array.from(container.querySelectorAll("details[data-fold-key]")).forEach(function (el) {
    const k = el.getAttribute("data-fold-key");
    if (k && Object.prototype.hasOwnProperty.call(saved.openFolds, k)) el.open = saved.openFolds[k];
  });
  Array.from(container.querySelectorAll(".overview-table-scroll, #approval-queue")).forEach(function (el, idx) {
    if (saved.scrollers[idx]) { el.scrollTop = saved.scrollers[idx].top; el.scrollLeft = saved.scrollers[idx].left; }
  });
  if (typeof saved.mainTop === "number") container.scrollTop = saved.mainTop;
  if (typeof saved.mainLeft === "number") container.scrollLeft = saved.mainLeft;
}

// F8 fix: capture focused-input identity + caret position so an SSE-
// triggered rerender during typing does not clobber the operator's typing
// experience. innerHTML replacement creates new DOM nodes; we re-find the
// equivalent input or route control by data-action, href and optional
// data-agent-id and restore focus. Shared by #main and the Talk panel, the
// two containers whose inputs a rerender rewrites.
function captureInputFocus(container) {
  const active = document.activeElement;
  if (!active || (container.contains && !container.contains(active)) || typeof active.getAttribute !== "function") return null;
  if (active.tagName === "INPUT" && ["text", "search", "email", "url", "tel", "password"].indexOf(active.type || "text") >= 0 && active.getAttribute("data-action")) {
    return {
      kind: "input",
      action: active.getAttribute("data-action"),
      agentId: active.getAttribute("data-agent-id"),
      itemId: active.getAttribute("data-item-id"),
      selectionStart: active.selectionStart,
      selectionEnd: active.selectionEnd
    };
  }
  if ((active.tagName === "BUTTON" || active.tagName === "A") && (active.getAttribute("data-action") || active.getAttribute("href"))) {
    return {
      kind: "control",
      action: active.getAttribute("data-action"),
      href: active.getAttribute("href"),
      agentId: active.getAttribute("data-agent-id"),
      itemId: active.getAttribute("data-item-id")
    };
  }
  return null;
}
function restoreInputFocus(container, focus) {
  if (!focus || !container.querySelector) return;
  // Decision controls disappear and reappear on different queue rows as the
  // inbox changes. Restoring them by selector can move focus to the wrong
  // decision, so only stable route controls and text inputs are restored.
  if (focus.kind === "control" && focus.itemId) return;
  let sel;
  if (focus.kind === "input") sel = 'input[data-action="' + escCssAttr(focus.action) + '"]';
  else if (focus.action) sel = '[data-action="' + escCssAttr(focus.action) + '"]';
  else if (focus.href) sel = 'a[href="' + escCssAttr(focus.href) + '"]';
  else return;
  if (focus.agentId) sel += '[data-agent-id="' + escCssAttr(focus.agentId) + '"]';
  if (focus.itemId) sel += '[data-item-id="' + escCssAttr(focus.itemId) + '"]';
  let matches;
  try {
    matches = container.querySelectorAll ? container.querySelectorAll(sel) : [];
  } catch (e) { return; }
  // A stable control is restored only when the selector names one element.
  // Ambiguous matches can move focus to a sibling control with the same action.
  if (!matches || matches.length !== 1) return;
  const el = matches[0];
  if (el && typeof el.focus === "function") {
    try {
      el.focus();
      if (
        focus.kind === "input" &&
        typeof el.setSelectionRange === "function" &&
        focus.selectionStart != null &&
        focus.selectionEnd != null
      ) {
        el.setSelectionRange(focus.selectionStart, focus.selectionEnd);
      }
    } catch (e) { /* ignore browsers that disallow programmatic focus */ }
  }
}
function renderMain() {
  const main = document.getElementById("main");
  if (!main) return;
  const focus = captureInputFocus(main);
  let nextHtml;
  switch (state.route) {
    case "activity": nextHtml = renderActivityScreen(); break;
    case "posture": nextHtml = renderPostureScreen(); break;
    case "approvals": nextHtml = renderApprovalsScreen(); break;
    case "agents": nextHtml = renderAgentsList(); break;
    case "agent-detail": nextHtml = renderAgentDetail(); break;
    case "machines": nextHtml = renderMachinesScreen(); break;
    case "enforcement": nextHtml = renderEnforcementScreen(); break;
    // Policies hosts the auto-trigger ladder as a section; #auto-trigger
    // still renders the ladder on its own.
    case "policy": nextHtml = renderPolicyCenter(); break;

    case "settings": nextHtml = settingsTabStrip("health") + renderHealthPage(); break;
    case "privacy": nextHtml = settingsTabStrip("privacy") + renderPrivacyPage(); break;
    case "health": nextHtml = settingsTabStrip("health") + renderHealthPage(); break;
    case "exit-drill": nextHtml = renderExitDrill(); break;
    default: nextHtml = '<p class="muted">Route not found.</p>';
  }
  if (liveUpdatesStopped) nextHtml = unavailablePanel("Live updates stopped", ["/api/posture/home"]);
  if (restartBannerShown) nextHtml = '<div class="notice" role="status" data-stream-recovery-banner="1">' + STREAM_RESTART_BANNER + '</div>' + nextHtml;
  renderFeedback();
  renderOperatorTokenEntry();
  const nextNormalized = normalizeLiveHtml(nextHtml);
  if (__renderCache.route !== state.route || __renderCache.html !== nextHtml) {
    const sameRoute = __renderCache.route === state.route;
    if (sameRoute && __renderCache.normalizedHtml === nextNormalized && patchSameShapeDom(main, nextHtml)) {
      if (typeof livenessDisplay !== "undefined") livenessDisplay.render();
    } else {
      const viewState = sameRoute ? captureViewScrollAndFolds(main) : null;
      main.innerHTML = nextHtml;
      if (typeof livenessDisplay !== "undefined") livenessDisplay.render();
      if (viewState) restoreViewScrollAndFolds(main, viewState);
    }
    __renderCache.route = state.route;
    __renderCache.html = nextHtml;
    __renderCache.normalizedHtml = nextNormalized;
  }
  if (state.route === "machines") hydrateMachinesScreen();
  restoreInputFocus(main, focus);
}


// ── Render: dashboard concierge ────────────────────────────────────────
// WP-V1.2-4 concierge surface (replaces v1.1.7's "What you can do today"
// landing card per Finding EE follow-up). The concierge is a fortress-
// wide chat panel: operator types in plain English, the substrate
// selector summarizes audit log + activity feed + agent registry, the
// response renders inline. No session model. PII filter (Tier 1 regex)
// runs pre-substrate; Tier 2 NER is substrate-routed.
//
// Visual contract per the spawn-prompt screenshots 00 + 01:
// - Header: "Chat / This fortress" with sub-header
//   "Sanctuary Fortress concierge" persona.
// - Chat history (operator + concierge messages, oldest first).
// - Input field at the bottom, send button.
// - Suggested-action chips below the input (hardcoded in v1.2 per
//   spawn-prompt §4.1; LLM-suggested chips defer to v1.3+).
// - Substrate badge in the header (e.g. "Local Gemma 2 2B" or
//   "Concierge unavailable; substrate not configured") sourced from the
//   last response's served_by + display_label.
const CONCIERGE_SUGGESTIONS = [
  { id: "summarize-hour", category: "Summarize", label: "summarize the last hour", query: "Summarize what happened in this fortress in the last hour." },
  { id: "agent-touched", category: "Inspect", label: "what has each agent touched today", query: "What has each protected agent done today? Group by agent." },
  { id: "open-approvals", category: "Approvals", label: "any open approvals?", query: "Are there any open Tier 1 approvals or pending inbox items I should look at?" }
];

// Direct-agent chat surface was removed in the v1.2 reshape; the
// click-to-chat affordance now opens the inspect/approve panel
// (recent activity + pending approvals + policy summary). The
// "Active chats" panel is gone with the surface; its replacement
// surfaces live on each agent row + the inspect panel itself.
function renderActiveChatsPanel() {
  return "";
}
`;
