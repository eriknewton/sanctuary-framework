
/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`    // A batch in flight owns its selection until it settles; a tick under that lock would rewrite what a refusal keeps.
    if (batchSelectionLocked()) return;
    state.inboxOps.selected[itemId] = tgt.checked;
    return rerender();
  }
  if (action === "inbox-batch-archive") return void onInboxBatchAction("archive");
  if (action === "inbox-batch-dismiss") return void onInboxBatchAction("dismiss");
  if (action === "inbox-batch-delete") return void onInboxBatchAction("delete");
  if (action === "inbox-batch-snooze-open") {
    state.inboxOps.snoozeDialog = true;
    return rerender();
  }
  if (action === "inbox-snooze-menu" && itemId) {
    // Invariant: the row menu replaces the selection, so under the lock it is refused like every other decision
    // control; otherwise a refused batch would report against a selection the operator no longer sees.
    if (decisionInFlight()) return;
    state.inboxOps.selected = {};
    state.inboxOps.selected[itemId] = true;
    state.inboxOps.snoozeDialog = true;
    return rerender();
  }
  if (action === "inbox-batch-snooze-close") {
    state.inboxOps.snoozeDialog = null;
    return rerender();
  }
  if (action === "inbox-batch-snooze") {
    const ms = Number(tgt.getAttribute("data-snooze-ms") || "0");
    return void onInboxBatchAction("snooze", new Date(Date.now() + ms).toISOString());
  }
  if (action === "inbox-batch-snooze-custom") {
    const input = document.querySelector('[data-action="inbox-snooze-custom"]');
    const raw = input && input.value ? input.value : "";
    return void onInboxBatchAction("snooze", raw ? new Date(raw).toISOString() : new Date(Date.now() + MS_PER_HOUR).toISOString());
  }
  // Tunability UX: promote-to-standing-rule. Intercepted BEFORE the generic
  // inbox-* dispatcher: approve the request first, then compile and activate
  // the standing rule through the existing operator-gated policyApi path.
  if (action === "inbox-promote" && itemId) {
    return void state_APPROVINGAlwaysAllow(itemId);
  }
  if (action.indexOf("inbox-") === 0 && itemId) {
    const sub = action.slice("inbox-".length);
    // Only a loaded read after the decision may remove a tile or change its queue count.
    return void onInboxAction(itemId, sub);
  }
  if (action.indexOf("agent-") === 0 && agentId) {
    const sub = action.slice("agent-".length);
    return void onAgentControl(agentId, sub);
  }
});

// Keyboard activation for the fortress-column agent-row click target.
// The agent-row-head is a div with role="button" + tabindex="0", so it
// is focusable but does not activate on Enter/Space the way a real
// button does. This handler restores native button keyboard semantics
// for the click-to-inspect surface only; other data-action elements
// are real buttons and inherit Enter/Space natively.
document.addEventListener("keydown", function (ev) {
  if (ev.key !== "Enter" && ev.key !== " ") return;
  const rawTgt = ev.target;
  if (!(rawTgt instanceof Element)) return;
  const action = rawTgt.getAttribute("data-action");
  if (action !== "agent-row-inspect-open") return;
  const agentId = rawTgt.getAttribute("data-agent-id");
  if (!agentId) return;
  ev.preventDefault();
  openAgentRowInspect(agentId);
});

// Intelligence picker: capture password / text input updates without
// re-rendering on every keystroke (re-rendering would clobber the input
// state). The state mirrors back into the picker on save.
document.addEventListener("input", function (ev) {
  const tgt = ev.target;
  if (!(tgt instanceof HTMLInputElement)) return;
  const action = tgt.getAttribute("data-action"); if (action === "global-search") {
    // Search results re-render alone, so typing never rewrites the input.
    state.search.query = tgt.value;
    state.search.open = true;
    renderSearchResults();
  } else if (action === "inbox-filter-search") {
    state.inboxOps.filters.search = tgt.value;
    saveInboxPrefs();
    rerender();
  } else if (action === "inbox-filter-from") {
    state.inboxOps.filters.from = tgt.value;
    saveInboxPrefs();
    rerender();
  } else if (action === "inbox-filter-to") {
    state.inboxOps.filters.to = tgt.value;
    saveInboxPrefs();
    rerender();
  } else if (action === "evidence-filter-query") {
    setEvidenceFilter("query", tgt.value);
  } else if (action === "evidence-filter-agent") {
    setEvidenceFilter("agent", tgt.value);
  } else if (action === "evidence-filter-event") {
    setEvidenceFilter("event", tgt.value);
  } else if (action === "evidence-filter-from") {
    setEvidenceFilter("from", evidenceFromDate(tgt.value));
  }
});

document.addEventListener("change", function (ev) {
  const tgt = ev.target;
  if (!(tgt instanceof Element) || tgt.tagName !== "SELECT") return;
  const action = tgt.getAttribute("data-action");
  if (["agents-state", "agents-harness", "agents-sort"].includes(action)) {
    const field = { "agents-state": "status", "agents-harness": "harness", "agents-sort": "sort" }[action];
    state.agentInventory[field] = tgt.value;
    state.agentInventory.page = 0;
    return rerender();
  }
  if (action === "time-range") {
    // Not saved with the inbox preferences. It narrows the loaded inbox list on the client, and it is
    // sent with the Evidence entries read as that read's window start, so the table, its counts and the
    // integrity strip's entry total cover the range the control shows.
    const previousUrl = evidenceReadUrl();
    state.timeRange = Object.prototype.hasOwnProperty.call(TIME_RANGE_LABEL, tgt.value) ? tgt.value : "all";
    rerender();
    if (evidenceReadUrl() !== previousUrl) { state.evidence.selectedIndex = 0; queueEvidenceRead(); }
    return;
  }
  if (action === "inbox-filter-source") state.inboxOps.filters.source = tgt.value;
  else if (action === "inbox-filter-severity") state.inboxOps.filters.severity = tgt.value;
  else if (action === "inbox-filter-agent") state.inboxOps.filters.agent = tgt.value;
  else if (action === "evidence-filter-layer") return setEvidenceFilter("layer", tgt.value);
  else if (action === "evidence-filter-result") return setEvidenceFilter("result", tgt.value);
  else if (action === "approval-filter-state") state.approvals.filters.state = tgt.value === "waiting" || tgt.value === "decided" ? tgt.value : "all";
  else if (action === "approval-filter-agent") state.approvals.filters.agent = tgt.value;
  else if (action === "approval-filter-tier") state.approvals.filters.tier = tgt.value === "tier1" || tgt.value === "tier2" ? tgt.value : "both";
  else if (action === "approval-filter-category") state.approvals.filters.category = tgt.value;
  else return;
  if (action.indexOf("inbox-filter-") === 0) saveInboxPrefs();
  if (action.indexOf("approval-filter-") === 0) {
    state.approvals.selectedId = null;
    resetApprovalConsent();
  }
  rerender();
});

// v1.1.7: chat composer submit handler removed alongside the half-built
// chat surface (Finding EE). Direct concierge chat ships in v1.2; until
// then the dashboard view renders a static welcome card with no form
// inputs that could be confused for a working command surface.

// Theme: the ratified console is DARK BY DEFAULT (2026-10-13). An explicit
// operator choice (sessionStorage, written by the top-bar toggle) wins; with
// no explicit choice the page is dark whatever the OS reports. Must match
// THEME_BOOTSTRAP_SCRIPT in server/src/dashboard/design-tokens.ts, which
// applies the same rule in the head before first paint: same key, and "no
// explicit choice" resolves to dark in both.
const THEME_KEY = "sanctuary-v11-theme";
function applyTheme(theme) {
  if (theme === "dark") document.documentElement.setAttribute("data-theme", "dark");
  else document.documentElement.removeAttribute("data-theme");
}
const explicitTheme = sessionStorage.getItem(THEME_KEY);
const mq = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
applyTheme(explicitTheme === "light" ? "light" : "dark");
if (mq) mq.addEventListener("change", function () {
  // An OS appearance change applies only when the operator has made no
  // explicit choice, and the no-choice state is dark: it no longer follows
  // the OS to light.
  if (sessionStorage.getItem(THEME_KEY)) return;
  applyTheme("dark");
});

// Escape closes the native token dialog without the Cancel handler; the field is emptied on every close too.
document.addEventListener("toggle", function (ev) {
  const el = ev && ev.target;
  if (el && el.tagName === "DETAILS" && typeof el.getAttribute === "function") {
    const foldKey = el.getAttribute("data-fold-key");
    if (foldKey && state.posture && state.posture.openFolds) {
      state.posture.openFolds[foldKey] = !!el.open;
    }
  }
}, true);
const operatorTokenDialogEl = document.getElementById("operator-token-dialog");
if (operatorTokenDialogEl && typeof operatorTokenDialogEl.addEventListener === "function") {
  operatorTokenDialogEl.addEventListener("close", function () {
    const input = document.getElementById("operator-token-input");
    if (input) input.value = "";
  });
}

// Boot.
void loadPanel(panelJobs[0]);
void fetchAll();
bindHashRoute();
connectStream();
`;
