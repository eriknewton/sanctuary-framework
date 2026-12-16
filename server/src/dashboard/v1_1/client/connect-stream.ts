
/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`function connectStream() {
  if (disposeStream) disposeStream();
  if (recoveryProbeTimer !== null) clearTimeout(recoveryProbeTimer);
  recoveryProbeTimer = null;
  clearSteadyRefetchTimer();
  connectedStream = null;
  let es = null;
  let reconnectTimer = null;
  let reconnectAttempts = 0;
  const MAX_RECONNECT_ATTEMPTS = 5; // Five fast retries, then the bounded 30-second probe.
  let disposed = false;
  disposeStream = function () { disposed = true; if (reconnectTimer !== null) clearTimeout(reconnectTimer); if (es) es.close(); };
  function reconnect() {
    if (disposed) return;
    clearSteadyRefetchTimer();
    connectedStream = null;
    try { if (es) es.close(); } catch (error) { /* Closed already. */ }
    es = null;
    if (liveUpdatesStopped || pollingStarted || reconnectTimer !== null) return;
    if (reconnectAttempts >= MAX_RECONNECT_ATTEMPTS) { stopLiveUpdates(); return; }
    const delay = 1000 * Math.pow(2, reconnectAttempts++);
    reconnectTimer = setTimeout(async function () {
      reconnectTimer = null;
      if (disposed || liveUpdatesStopped || pollingStarted) return;
      // Preserve the existing recovery read ownership: queued mutations finish before the replacement stream opens.
      try { await fetchAll(true); rerender(); }
      catch (error) { /* A failed refresh must not strand stream recovery. */ }
      finally { void open(); }
    }, delay);
  }
  function markStreamFrameReceived() {
    reconnectAttempts = 0;
  }
  async function open() {
    if (disposed || liveUpdatesStopped || pollingStarted) return;
    try {
      const sessionQuery = await createStreamSessionQuery();
      if (disposed || liveUpdatesStopped || pollingStarted) return;
      const url = credentialedReadUrl(STREAM + sessionQuery, "GET");
      es = new EventSource(url);
      const stream = es;
      const close = stream.close;
      // Native close emits no error event, so release timer ownership synchronously at the close boundary.
      stream.close = function () {
        if (connectedStream === stream) { clearSteadyRefetchTimer(); connectedStream = null; }
        return close.call(stream);
      };
    } catch (e) { reconnect(); return; }
    es.onopen = function () {
      if (disposed || liveUpdatesStopped || pollingStarted) return;
      connectedStream = es;
      scheduleSteadyRefetch();
    };
    es.addEventListener("snapshot", function (ev) {
      markStreamFrameReceived();
      try { observeServerBoot(JSON.parse(ev.data).server_boot_id); } catch (error) { /* No restart claim without a valid process identity. */ }
    });
    es.addEventListener("activity", function (ev) {
      try {
        markStreamFrameReceived();
        const e = JSON.parse(ev.data);
        if (state.seenEventIds.has(e.entry_id)) return;
        state.seenEventIds.add(e.entry_id);
        const paths = [HUB + "/activity", HUB + "/activity?category=privacy", HUB + "/activity?category=handoff"];
        void queueStreamRefresh(paths);
      } catch (err) { /* ignore */ }
    });
    es.addEventListener("inbox", function (ev) {
      try {
        markStreamFrameReceived();
        const item = JSON.parse(ev.data);
        if (isPendingApprovalsRedactedMarker(item)) {
          setInboxRedacted(item);
          void queueStreamRefresh([HUB + "/inbox", HUB + "/activity", HUB + "/agents"]);
          return;
        }
        // Must match extractStreamEventId in sse-events.ts: a resolution or re-emission of a known item carries a new
        // state and emission time and must refetch; item_id alone would drop every frame after the first for that item.
        // The agent snapshot carries open_inbox_item_ids, so an inbox change invalidates the agents panel as well.
        const inboxKey = item.item_id + ":" + (item.resolved ? "resolved" : "open") + ":" + (item.emitted_at || "");
        if (state.seenEventIds.has(inboxKey)) return;
        state.seenEventIds.add(inboxKey);
        void queueStreamRefresh([HUB + "/inbox", HUB + "/activity", HUB + "/agents"]);
      } catch (err) { /* ignore */ }
    });
    es.addEventListener("agent_status", function (ev) {
      try {
        markStreamFrameReceived();
        JSON.parse(ev.data);
        void queueStreamRefresh([HUB + "/agents", HUB + "/activity"]);
      } catch (err) { /* ignore */ }
    });
    es.addEventListener("approval", function (ev) { markStreamFrameReceived(); try { confirmApprovalClose(JSON.parse(ev.data)); } catch (error) { /* No inferred decision from malformed frames. */ } void queueStreamRefresh([HUB + "/inbox", HUB + "/activity", HUB + "/agents"]); });
    es.onerror = reconnect;
  }
  void open();
}

function stopLiveUpdates() {
  scheduleRecoveryProbe();
  liveUpdatesStopped = true;
  clearSteadyRefetchTimer();
  connectedStream = null;
  clearSealFreshnessTimer();
  sourceReads.forEach(function (read) { read.revision++; read.refreshing = false; read.state = "state_FAILED"; read.error = "Live updates stopped. Retry to resume."; });
  // Every read is now failed, so no findings snapshot is current: the selection closes, as a failed findings read
  // closes it, and a restart cannot reopen it.
  state.mfp.findingId = null;
  rerender();
}

// Polling fallback compiled-in but not user-facing. Activated by build-time
// flag (window.__sanctuaryDashboardPolling__ = true) or when EventSource
// is unavailable.
let pollingStarted = false;
let kickPolling = null;
function schedulePolling() {
  clearSteadyRefetchTimer();
  connectedStream = null;
  if (pollingStarted) return;
  pollingStarted = true;
  let failedWaves = 0;
  const MAX_POLL_ATTEMPTS = 5; // Bound automatic recovery work; panel Retry remains available.
  let pollTimer = null;
  let pollInFlight = false;
  let pollCatchUp = false;
  kickPolling = function () { pollCatchUp = true; if (!pollInFlight) poll(0); };
  function poll(delay) {
    if (pollTimer !== null) clearTimeout(pollTimer);
    if (failedWaves >= MAX_POLL_ATTEMPTS) { stopLiveUpdates(); return; }
    pollTimer = setTimeout(async function () {
      pollTimer = null;
      if (!pollingStarted || liveUpdatesStopped) return;
      if (document.visibilityState === "hidden") { poll(); return; }
      const catchUpWave = pollCatchUp;
      pollCatchUp = false; pollInFlight = true;
      let refreshed = false;
      try { refreshed = await fetchAll(true); } catch (error) { /* The next bounded wave retries. */ }
      pollInFlight = false;
      // Visibility catch-up is extra work and must not consume the scheduled retry allowance.
      failedWaves = refreshed ? 0 : failedWaves + (catchUpWave ? 0 : 1);
      rerender();
      if (pollCatchUp) { poll(0); return; }
      if (refreshed && typeof EventSource !== "undefined") { pollingStarted = false; connectStream(); return; }
      poll();
    }, delay === undefined ? Math.min(READ_BACKOFF_MAX_MS, DASHBOARD_READ_DEADLINE_MS * Math.pow(2, failedWaves)) : delay);
  }
  poll();
}

// WP-V1.2 reshape: the F9 polling loop for direct-agent chat history
// was removed with the chat surface. The inspect panel is fetched
// lazily on click and is read-only; no streaming updates required.

// ── Rerender ───────────────────────────────────────────────────────────
function rerender() {
  scheduleApprovalDeadlineTick();
  renderTopbar();
  renderMain();
  renderFortress();
  renderShellChrome();
}

// ── Wire-up: events ────────────────────────────────────────────────────
function bindHashRoute() {
  function fromHash() {
    const raw = (location.hash || (location.pathname === "/posture/evidence" ? "#evidence" + location.search : "#posture")).slice(1);
    const h = raw.replace(/^evidence(?=\?|$)/, "activity");
    const previousUrl = evidenceReadUrl();
    applyEvidenceHashFilters(h);
    if (evidenceReadUrl() !== previousUrl) { state.evidence.selectedIndex = 0; queueEvidenceRead(); }
    if (h.split("?")[0] === "agents") {
      const requestedState = new URLSearchParams(h.split("?")[1] || "").get("state") || "";
      // The select and filter share one allowed set so an unknown hash cannot silently hide rows.
      state.agentInventory.status = AGENT_STATE_FILTERS.some(function (option) { return option[0] === requestedState; }) ? requestedState : "";
      state.agentInventory.page = 0;
    }
    setRoute(h.split("?")[0] || "posture");
  }
  window.addEventListener("hashchange", function () { clearExitRekey(); fromHash(); });
  // Must match the wake events in AGENT_PILL_FN_SOURCE (principal-policy/posture-html-shared.ts).
  ["pageshow", "focus"].forEach(function (event) { window.addEventListener(event, recheckHomeFreshness); });
  window.addEventListener("pagehide", function () {
    clearExitRekey();
    if (approvalDeadlineTimer !== null) clearTimeout(approvalDeadlineTimer);
    if (approvalDeadlineRetryTimer !== null) clearTimeout(approvalDeadlineRetryTimer);
    expiredApprovalSelection = null;
    if (disposeStream) disposeStream();
    if (recoveryProbeTimer !== null) clearTimeout(recoveryProbeTimer);
    recoveryProbeTimer = null;
  });
  fromHash();
}

// Slice 2 keyboard: Ctrl-K (Cmd-K on a Mac) focuses the top-bar search;
// Escape closes, in order, the search results, an open top-bar popover, and
// the Talk panel.
document.addEventListener("keydown", function (ev) {
  // With no focused control, native page keys must target the workspace scroller.
  if (document.activeElement === document.body && !ev.ctrlKey && !ev.metaKey && !ev.altKey &&
      ["PageDown", "PageUp", "Home", "End", "ArrowDown", "ArrowUp", " "].includes(ev.key)) {
    const main = document.getElementById("main");
    if (main && typeof main.focus === "function") main.focus({ preventScroll: true });
  }
  if ((ev.ctrlKey || ev.metaKey) && !ev.altKey && String(ev.key || "").toLowerCase() === "k") {
    const input = document.getElementById("global-search");
    if (input && typeof input.focus === "function") {
      ev.preventDefault();
      input.focus();
      if (typeof input.select === "function") input.select();
      if (state.search.query) { state.search.open = true; renderSearchResults(); }
    }
    return;
  }
  if (ev.key !== "Escape") return;
  if (state.search.open) { state.search.open = false; renderSearchResults(); return; }
  if (state.agentScope.switcherOpen || state.posture.sealOpen) {
    state.agentScope.switcherOpen = false;
    state.posture.sealOpen = false;
    renderTopbar();
    return;
  }

});

document.addEventListener("visibilitychange", function () {
  if (document.hidden || document.visibilityState === "hidden") clearExitRekey();
  clearSteadyRefetchTimer();
  if (document.visibilityState === "visible") {
    // A polling wave owns its trailing catch-up; a second set of per-source requests would duplicate it.
    if (pollingStarted && kickPolling) kickPolling();
    else STEADY_READ_PATHS.forEach(function (path) { const read = sourceRead(path); if (read) read.catchUp = true; });
    scheduleCatchUpReads();
    scheduleSteadyRefetch();
  }
  if (document.visibilityState === "visible") { rerender(); scheduleHomeFreshness(); }
});
document.addEventListener("submit", function (ev) {
  const form = ev.target;
  // The token form is static shell markup (html.ts); its native dialog submit would close without storing.
  if (form && typeof form.getAttribute === "function" && form.getAttribute("data-action") === "operator-token-submit") {
    ev.preventDefault();
    return submitOperatorToken();
  }

});

document.addEventListener("click", function (ev) {
  const rawTgt = ev.target;
  if (!(rawTgt instanceof Element)) return;
  // Walk up to the first ancestor that carries a data-action so clicks on
  // child elements inside option buttons land on the option, not on the
  // inner text node. Fall back to the original target for non-action
  // clicks (the early-return below catches them).
  let tgt = rawTgt;
  while (tgt && !tgt.getAttribute("data-action")) {
    tgt = tgt.parentElement;
  }
  // Wave 1: close the top-bar popovers on any click that lands outside both
  // of them (and is not their own toggle, which is handled below). Runs
  // before the no-action early-return so a click on empty page chrome
  // dismisses an open switcher / seal.
  if (state.agentScope.switcherOpen || state.posture.sealOpen) {
    const insideSwitcher = !!rawTgt.closest("[data-switcher]");
    const insideSeal = !!rawTgt.closest("[data-seal]");
    if (!insideSwitcher && !insideSeal) {
      state.agentScope.switcherOpen = false;
      state.posture.sealOpen = false;
      renderTopbar();
    }
  }
  // Slice 2: the search results close on any click outside the search box,
  // and on any click on a result. A result that links to the route already
  // showing (an approval hit from #approvals, an evidence hit from
  // #activity) assigns an unchanged hash, so no hashchange fires; the close
  // here is explicit for that reason, not left to the route change.
  if (state.search.open && (!rawTgt.closest("[data-search]") || rawTgt.closest("#search-results a"))) {
    state.search.open = false;
    renderSearchResults();
  }
  if (!tgt) return;
  const action = tgt.getAttribute("data-action");
  if (action === "retry-panel") return void retryPanel(tgt.getAttribute("data-read"));
  if (!action) return;
  if (action === "mfp-page") {
    const key = tgt.getAttribute("data-list");
    if (Object.prototype.hasOwnProperty.call(state.mfp.pages, key)) {
      const step = tgt.getAttribute("data-step") === "-1" ? -1 : 1;
      // mfpPage clamps against this list's served length when it renders, including control lists beyond 500.
      state.mfp.pages[key] = Math.max(0, state.mfp.pages[key] + step);
      rerender();
    }
    return;
  }
  if (action === "mfp-finding" || action === "mfp-finding-close") {
    state.mfp.findingId = action === "mfp-finding" ? tgt.getAttribute("data-finding-id") : null;
    rerender(); return;
  }
  if (action === "toggle-block-inspect") {
    const dest = tgt.getAttribute("data-dest") || "";
    state.posture.inspectedBlockDest = state.posture.inspectedBlockDest === dest ? null : dest;
    renderMain();
    return;
  }
  if (action === "toggle-help-tip") {
    const tipKey = tgt.getAttribute("data-tip") || "";
    if (tipKey) {
      state.posture.openHelpTips[tipKey] = !state.posture.openHelpTips[tipKey];
      renderMain();
    }
    return;
  }
  if (action === "toggle-memory-inspect") {
    const rowKey = tgt.getAttribute("data-row-key") || "";
    if (!rowKey) return;
    if (state.evidence.hermesMemory.openRowKey === rowKey) {
      state.evidence.hermesMemory.openRowKey = null;
      renderMain();
      return;
    }
    state.evidence.hermesMemory.openRowKey = rowKey;
    const fortressId = tgt.getAttribute("data-fortress-id") || "";
    const agentId = tgt.getAttribute("data-agent-id") || "";
    const passageList = (tgt.getAttribute("data-passage-ids") || "").split(",").filter(Boolean);
    renderMain();
    passageList.forEach(function (pid) {
      void fetchHermesMemoryPassage(fortressId, agentId, pid);
    });
    return;
  }
  if (action === "policy-load-reach") {
    const targetAgent = tgt.getAttribute("data-agent-id") || "";
    if (targetAgent) void loadAgentReach(targetAgent);
    return;
  }
  if (action === "operator-token-clear") {
    TOKEN = "";
    try { sessionStorage.removeItem("authToken"); } catch (_e) { /* ignore */ }
    toast("Operator token cleared for this browser tab.", "info");
    renderMain();
    return;
  }
  const itemId = tgt.getAttribute("data-item-id");
  const agentId = tgt.getAttribute("data-agent-id");
  const ruleId = tgt.getAttribute("data-rule-id");
  const route = tgt.getAttribute("data-route");
  const intelSurface = tgt.getAttribute("data-intel-surface");
  const intelSubstrate = tgt.getAttribute("data-intel-substrate");
  const intelLocalModel = tgt.getAttribute("data-intel-local-model");
  const intelFrontierProvider = tgt.getAttribute("data-intel-frontier-provider");
  if (action === "operator-token-open") return openOperatorTokenDialog();
  if (action === "operator-token-cancel") return closeOperatorTokenDialog();
  if (action === "lockdown") return void onLockdownClick();
  if (action === "theme-toggle") {
    const isDark = document.documentElement.getAttribute("data-theme") === "dark";
    const next = isDark ? "light" : "dark";
    sessionStorage.setItem(THEME_KEY, next);
    applyTheme(next);
    if (state.route === "settings") renderMain();
    return;
  }
  // S2 (2026-07-18): copy the full machine id to the clipboard. The top bar
  // shows a human machine name with the id demoted to a short mono chip; the
  // chip copies the untruncated id so operators can paste it verbatim.
  // S3 nit: the handler previously did nothing at all when navigator.clipboard
  // was unavailable, which is the common case rather than the rare one -- the
  // async Clipboard API needs a secure context, so reaching this dashboard over
  // plain http on a LAN address (http://192.168.x.x:3501) silently disabled the
  // chip while it still looked clickable. It now falls back to the legacy
  // execCommand path and, failing that, tells the operator to copy manually.
  // A copy affordance that quietly does nothing is worse than one that admits
  // it cannot: never a silent no-op.
  if (action === "copy-fortress-id") {
    const id = tgt.getAttribute("data-fortress-id") || "";
    if (!id) return;
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(id).then(
        function () { toast("Machine id copied.", "info"); },
        function () { if (!copyViaExecCommand(id)) toast("Could not copy. Select the id and copy it manually.", "error"); }
      );
      return;
    }
    if (!copyViaExecCommand(id)) {
      toast("Copying needs a secure connection. Select the id and copy it manually.", "error");
    }
    return;
  }
  // Wave 1: agent switcher + posture seal (top-bar popovers).
  if (action === "agent-switcher-toggle") {
    ev.stopPropagation();
    state.agentScope.switcherOpen = !state.agentScope.switcherOpen;
    state.posture.sealOpen = false;
    return renderTopbar();
  }
  if (action === "agent-scope-select") {
    const id = tgt.getAttribute("data-agent-id") || "";
    state.agentScope.selectedAgentId = id || null;
    state.approvals.filters.agent = "";
    state.posture.inspectedBlockDest = null;
    resetApprovalConsent();
    state.agentScope.switcherOpen = false;
    // Scope the queue + ambient posture to the chosen agent and repaint
    // everything that shows them: since slice 2 the queue renders on the
    // Approvals screen (main) and its scoped count on the rail pill and the
    // bell (shell chrome), so repainting only the top bar and the fortress
    // column left a stale, unscoped count. The conversation spine stays
    // fortress-wide in wave 1 (the concierge reads fortress state);
    // per-agent conversation scoping is a wave-2 follow-up.
    rerender();
    return;
  }
  if (action === "posture-seal-toggle") {
    ev.stopPropagation();
    state.posture.sealOpen = !state.posture.sealOpen;
    state.agentScope.switcherOpen = false;
    return renderTopbar();
  }
  // One-surface fold: the seal click-to-expand routes into the full Posture
  // screen (the folded-in posture detail). Closes the popover and navigates.
  if (action === "posture-detail-open") {
    ev.preventDefault();
    state.posture.sealOpen = false;
    setRoute("posture");
    location.hash = "#posture";
    renderTopbar();
    return;
  }
  if (action === "agent-tab") {
    const tab = tgt.getAttribute("data-tab");
    if (AGENT_TABS.includes(tab)) state.agentTab = tab;
    return rerender();
  }
  if (action === "agents-page") {
    const page = Number(tgt.getAttribute("data-page"));
    if (Number.isSafeInteger(page) && page >= 0) state.agentInventory.page = page;
    return rerender();
  }
  if (action === "agent-reach-refresh" && agentId) return void loadAgentReach(agentId);
  // WP-V1.2 reshape click-to-inspect handler ────────────────────────
  if (action === "agent-inspect-open" && agentId) return void onAgentInspectOpen(agentId);
  if (action === "exit-export-start") return void onExitExportStart();
  if (action === "evidence-select") {
    const index = Number(tgt.getAttribute("data-evidence-index"));
    if (Number.isInteger(index) && index >= 0 && index < EVIDENCE_PAGE_SIZE) state.evidence.selectedIndex = index;
    return rerender();
  }
  if (action === "evidence-export-json") return void onEvidenceJsonExport();
  if (action === "exit-rekey-clear") { clearExitRekey(); return rerender(); }
  if (action === "exit-mark-verified") { state.exitDrill.step = 5; return rerender(); }
  if (action === "open-agent" && agentId) {
    if (ev && typeof ev.preventDefault === "function") ev.preventDefault();
    state.selectedAgentId = agentId;
    state.agentTab = "overview";
    void loadAgentReach(agentId);
    // Close the search results here: a hit opened from #agent-detail assigns
    // the hash it already has, so no hashchange fires to close them or to
    // render the newly selected agent; setRoute does both explicitly.
    state.search.open = false;
    renderSearchResults();
    if (location.hash !== "#agent-detail") location.hash = "agent-detail";
    else setRoute("agent-detail");
    return;
  }
  // Click-to-inspect from the fortress-column agent rows (PR #100
  // sidebar wire-up): navigate to the agent-detail view AND fire the
  // synchronous /inspect/open route so the panel renders already-loaded.
  // Same component as the Agents-view CTA; the optimistic "Opening..."
  // pane (openingAgentId) renders during the round-trip.
  if (action === "agent-row-inspect-open" && agentId) {
    openAgentRowInspect(agentId);
    return;
  }
  // Keyboard activation for the role="button" agent-row-head: Enter and
  // Space invoke the same handler as a click. Mirrors native button
  // semantics for accessibility without restructuring the head into a
  // real <button> (the head contains a glyph span + grow div + pill,
  // which would be awkward children of a button element).
  if (action === "template-picker-open" && agentId) {
    const agent = state.agents.find(function (a) { return a.agent_id === agentId; });
    state.templateBinding = {
      agentId: agentId,
      selectedTemplateId: (agent && agent.channel_template_id) || CHANNEL_TEMPLATES[0].id,
      pendingItemId: null,
      error: null
    };
    return rerender();
  }
  if (action === "template-picker-close") {
    state.templateBinding = { agentId: null, selectedTemplateId: null, pendingItemId: null, error: null };
    return rerender();
  }
  if (action === "template-picker-select" && agentId) {
    state.templateBinding.agentId = agentId;
    state.templateBinding.selectedTemplateId = tgt.getAttribute("data-template-id");
    state.templateBinding.error = null;
    return rerender();
  }
  if (action === "template-bind" && agentId) return void onTemplateBind(agentId);
  if (action === "set-route" && route) {
    state.agentScope.switcherOpen = false;
    const nextHash = "#" + route;
    // Hashchange is the route owner; direct setRoute runs only when the hash
    // is already there, so a click starts one probe wave.
    if (location.hash !== nextHash) location.hash = nextHash;
    else setRoute(route);
    renderTopbar();
    return;
  }
  if (action === "machines-recheck") { void probeFleetMachines(); return; }
  if (action === "show-details" && itemId) {
    const i = state.inbox.find(function (x) { return x.item_id === itemId; });
    if (i) toast("Template: " + i.display_template_id);
    return;
  }
  if (action === "approval-select" && itemId) {
    state.approvals.selectedId = itemId;
    resetApprovalConsent();
    rerender();
    return focusApprovalDrawer();
  }
  if (action === "decision-result-clear") {
    // F hides a result only through its own control, never while its decision holds the lock, and an
    // unconfirmed result has no such control: a stray click on a stale button must not clear it either.
    if (decisionInFlight() || (state.approvals.result && state.approvals.result.status === "uncertain")) return;
    const clearHadFocus = document.activeElement === tgt;
    // Clear hides only F; keep status echoes stable on background redraws until the next decision.
    if (state.approvals.result) state.approvals.result.cleared = true;
    renderFeedback();
    // Removing focused Clear must retain the keyboard user's place without moving decision controls.
    if (clearHadFocus) document.getElementById("feedback").focus({ preventScroll: true });
    return;
  }
  if (action === "approval-always-allow") {
    // An in-flight decision retains its consent state until settlement.
    if (decisionInFlight()) return;
    state.approvals.alwaysAllow = !!tgt.checked;
    state.approvals.confirmingTier1Id = null;
    return rerender();
  }
  if (action === "approval-start-tier1-allow" && itemId) return state_ARMEDTier1(itemId);
  if (action === "approval-cancel-tier1-allow" && itemId) return state_CANCELLEDTier1(itemId);
  if (action === "approval-confirm-tier1-allow" && itemId) {
    // Only an armed confirmation for the selected request may submit a Tier 1 approval.
    if (state.approvals.confirmingTier1Id !== itemId || state.approvals.selectedId !== itemId) return;
    return void onInboxAction(itemId, "approve");
  }
  if (action === "inbox-select" && itemId) {`;
