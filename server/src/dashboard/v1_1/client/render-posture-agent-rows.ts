import { LOCAL_CASTLE_WALL_SUBJECT_PLACEHOLDER } from "./contracts.js";

/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`function renderPostureAgentRows(home) {
  const rows = (home.agents || []);
  // S3 first-run empty state: emptiness becomes a guided path rather than a
  // void. Step 1 is the only step actionable before an agent exists; the wall
  // and chain steps are described, never claimed. Nothing here asserts a
  // protection that is not in place, and the tiles above stay grey until
  // there is evidence for them.
  if (!rows.length) return '<div class="posture-firstrun">' +
    '<h4>No agents protected yet.</h4>' +
    '<p>Sanctuary protects an agent by giving it an identity, a policy, and approval ' +
    'gates, then enforcing them at the operating system. Three steps get this board to green.</p>' +
    '<ol class="firstrun-steps">' +
      '<li><strong>Protect your first agent.</strong> Run this where your agent lives.' +
      '<code class="firstrun-cmd">sanctuary protect</code></li>' +
      '<li><strong>Arm the wall.</strong> Turns policy into blocking the agent cannot talk its way past.' +
      '<code class="firstrun-cmd">sanctuary castle-wall arm</code></li>' +
      '<li><strong>Verify your audit chain.</strong> Confirms the record of what happened has not been altered.' +
      '<code class="firstrun-cmd">sanctuary audit-chain verify</code></li>' +
    '</ol>' +
    '<p class="firstrun-foot">Each step lights its own tile above.</p>' +
    '</div>';
  return rows.map(function (a) {
    // HONEST per-agent row (#634): the chip and sentence are the shared verdict, so this list is green exactly when the
    // Agents page is. What the operator requested is written beside it as intent and never colors the chip.
    const drill = "/posture/agent/" + encodeURIComponent(a.agent_id);
    return '<div class="row">' +
      '<div class="grow"><strong>' + escHtml(a.agent_id) + '</strong> ' + agentEnforcementCell(a) +
      '<div class="muted mono">' + escHtml(a.harness) + ' &middot; ' + escHtml(agentLifecycle(a).label.toLowerCase()) +
        ' &middot; ' + (a.policy_protected ? "protection requested" : "protection not requested") + '</div></div>' +
      '<a class="btn" href="' + drill + '">View posture</a>' +
      '</div>';
  }).join("");
}
function renderPostureScreen() {
  const home = state.posture.home;
  const head =
    '<div class="page-head"><div>' +
      '<p class="eyebrow">Overview</p>' +
      '<h1>Overview</h1>' +
      '<p class="sub">What needs attention now.</p>' +
    '</div></div>';
  if (!sourceLoaded("/api/posture/home") || !home) {
    const why = state.posture.homeError
      ? 'Protection status unavailable. Overview unavailable. This dashboard could not read the latest posture check. ' + escHtml(state.posture.homeError)
      : 'Protection status unavailable. Overview unavailable. Current posture is Unknown.';
    return '<section class="overview-page">' + head + '<div class="overview-tiles" aria-label="At a glance">' + posturePanelContent(home, "unwrapped", renderOverviewProtection(home)) + renderBlockedToday(home?.digest, home?.panels?.digest) + '</div>' +
      '<section class="card"><p class="muted">' + why + '</p></section>' + renderSourceRead("/api/posture/home") + renderBlockedActivity(home?.digest, home?.panels?.digest) +
      '</section>';
  }
  const machineLine = home.origin_machine
    ? '<p class="muted overview-machine">Machine <span class="mono">' + escHtml(home.origin_machine) + '</span></p>'
    : '';
  if (sourceLoaded(HUB + "/agents") && state.agents.length === 0 && (home.agents || []).length === 0) {
    const below = [];
    // An empty agent roster cannot establish that a full or unrecognized inbox page has no holds.
    if (sourceLoaded(HUB + "/inbox") && ((!state.inboxRedacted && !approvalQueueEvidence().earned) || (state.inboxRedacted && Number(state.inboxRedactedCount) > 0))) below.push(renderOverviewDecisionQueue());
    return '<section class="overview-page">' + head + machineLine + posturePanelContent(home, "agents_roster", overviewFirstRun(home)) + '<div class="overview-tiles" aria-label="At a glance">' + posturePanelContent(home, "unwrapped", renderOverviewProtection(home)) + renderBlockedToday(home.digest, home.panels?.digest) + '</div><div id="castle-wall-liveness" aria-label="Castle Wall liveness"></div>' + renderBlockedActivity(home.digest, home.panels?.digest) + below.join("") + '</section>';
  }
  const wall = postureWallLabel(home.castle_wall && home.castle_wall.arm_state);
  const vaultProvision = home.castle_wall && home.castle_wall.castle_wall_provision;
  const vaultNotice = vaultProvision === "not_yet_walled"
    ? '<p class="muted">This vault is not on ${LOCAL_CASTLE_WALL_SUBJECT_PLACEHOLDER}\'s Castle Wall yet, so the wall state above is the machine\'s, not this vault\'s.</p>'
    : "";
  const wallEvidenceAt = home.castle_wall && home.castle_wall.last_enforcement_evidence_at;
  const digest = home.digest || {};
  const wallAge = wallEvidenceAt ? relTimeFromIso(wallEvidenceAt) : "";
  const wallChip = wall.text === "Enforcing"
    ? overviewChip("good", "ENFORCING", wallAge)
    : wall.text === "Coarse-only" || wall.text === "Degraded"
      ? overviewChip("warn", wall.text.toUpperCase(), wallAge || "evidence not current")
      : wall.text === "Locked down"
        ? overviewChip("locked", "LOCKED DOWN", wallAge)
        : wall.text === "Not installed"
          ? overviewChip("warn", "NOT INSTALLED", wallAge || "not installed")
          : overviewChip("unknown", "UNKNOWN", wallAge || "no evidence");
  const pendingKnown = sourceLoaded(HUB + "/inbox") && !state.inboxRedacted;
  const pending = pendingKnown ? heldApprovalItems(null) : [];
  const pendingEvidence = approvalQueueEvidence();
  // Only earned evidence permits an unqualified zero; full pages and unknown tiers retain their bounds below.
  const pendingValue = pendingEvidence.earned ? "0" : pending.length + (pendingEvidence.full ? "+" : "");
  const pendingNote = (pendingEvidence.full ? "from the first " + APPROVAL_QUEUE_ITEM_CAP + " inbox items · " : "") +
    (pendingEvidence.unknown ? pendingEvidence.unknownLine + " · " : "");
  const chainWindowEnd = parseEvidenceTimestamp(digest.window_end || "");
  // VERIFIED requires current evidence from this digest build; stale and future checks never remain green.
  // capped is a panel status, not a verdict flag: the producer sets chain_verified only for a fully verified chain, so a suffix-only observation is never authoritative by that flag and never capped by it.
  const digestFresh = home.panels?.digest?.state === "fresh";
  const checkCurrent = auditChainCheckCurrent(digest, home.panels?.digest);
  const acceptedVerdict = (digest.chain_verdict === "verified" && digest.chain_verified === true) || digest.chain_verdict === "verified_suffix_only";
  const chainVerified = digest.chain_verified === true && digest.chain_verdict === "verified" && checkCurrent;
  // The verdict covers the whole chain, so only a positive safe window count can supply a findings detail.
  const findingDetail = Number.isSafeInteger(digest.integrity_finding_count) && digest.integrity_finding_count > 0
    ? digest.integrity_finding_count + (digest.integrity_finding_count === 1 ? " finding" : " findings") : "chain not verified";
  // Must match observation_superseded in panel-producer.ts: withholding evidence is not a failed verification.
  const chainWithheld = !digestFresh && home.panels?.digest?.reason === "observation_superseded";
  // An observed failure is never hidden by a freshness cap; must match auditChainPill in posture-home-html.ts and the audit line in posture-agent-html.ts.
  const chainChip = digest.chain_verdict === "findings"
    ? overviewChip("bad", "FAILED", findingDetail)
    : chainWithheld
    ? overviewChip("unknown", "WITHHELD", "observation superseded")
    : chainVerified
    ? overviewChip("good", "VERIFIED", relTimeFromIso(digest.window_end))
    : (!digestFresh || acceptedVerdict) && !checkCurrent
      ? overviewChip("unknown", "UNKNOWN", "last verified " + (Number.isFinite(chainWindowEnd) ? relTimeFromIso(digest.window_end) : "Unknown"))
    : digest.chain_verdict === "verified_suffix_only" && checkCurrent
      ? overviewChip("warn", "SUFFIX ONLY", "sealed history not re-verifiable at this privilege; " + (digest.window_end ? relTimeFromIso(digest.window_end) : ""))
      : overviewChip("unknown", "NOT YET VERIFIED", digest.window_end ? relTimeFromIso(digest.window_end) : "no check age");
  const pendingAgeText = pending.length === 0 && pendingEvidence.earned ? "No held requests" : oldestAge(pending);
  const metricCards =
    '<div class="overview-tiles" aria-label="At a glance">' +
      posturePanelContent(home, "unwrapped", renderOverviewProtection(home)) +
      overviewTile("Castle Wall", (posturePanelNote(home, "castle_wall") ? escHtml(posturePanelNote(home, "castle_wall")) : wallChip) + '<div id="castle-wall-liveness" aria-label="Castle Wall liveness"></div>', escHtml((home.castle_wall && home.castle_wall.platform) || "platform not served") + " · " + (wallEvidenceAt ? "evidence " + escHtml(wallAge) : "no enforcement evidence yet"), "#enforcement",
        "tile-castle-wall", "OS-level network boundary (macOS Network Extension or NIC-less microVM gate) that blocks unauthorized outbound connections from confined agents.") +
      renderBlockedToday(digest, home.panels?.digest) +
      overviewTile("Approvals waiting", pendingKnown ? escHtml(pendingValue) : overviewChip("unknown", state.inboxRedacted ? "UNKNOWN" : "Not evaluated"), pendingKnown ? escHtml(pendingNote) + escHtml(pendingAgeText) + " · queue read " + escHtml(loadedSourceReadAge(HUB + "/inbox") || "Unknown") + ' · <a href="#approvals">decide</a>' : (state.inboxRedacted ? escHtml("approval queue hidden; pending count " + state.inboxRedactedCount) : escHtml(overviewSourceReason(HUB + "/inbox", "approval queue"))), "#approvals",
        "tile-approvals", "Sensitive Tier 1 and Tier 2 agent actions currently paused waiting for your Allow or Deny decision.") +
      // A failed chain stays visibly failed beside its stale note; a stale note never restores a verified badge.
      overviewTile("Audit chain", chainChip + (posturePanelNote(home, "digest") ? escHtml(posturePanelNote(home, "digest")) : ""), Number.isFinite(chainWindowEnd) ? (checkCurrent ? "checked " : "digest from ") + escHtml(relTimeFromIso(digest.window_end)) + (checkCurrent ? "" : digest.chain_verdict !== "findings" && (!digestFresh || acceptedVerdict) ? ", not current" : ", not verified") : "last check Not evaluated", "#activity",
        "tile-audit-chain", "Cryptographic hash-chain and Ed25519 signature verification over this machine's local audit log.") +
    '</div>';
  return [
    '<section class="overview-page">',
      head,
      machineLine,
      metricCards,
      vaultNotice,
      renderOverviewDecisionQueue(),
      renderBlockedActivity(digest, home.panels?.digest),
      posturePanelContent(home, "digest", renderAuditBlockedDestinations(digest, home.panels?.digest)),
      auditVerificationNote(home),
      posturePanelContent(home, "agents_roster", renderOverviewAgentsTable()),
    '</section>'
  ].join("");
}

// ── Slice 2 shell: folded destinations (2026-10-13) ─────────────────────
// The rail's new screens are compositions of renderers this client already
// had; none reads a new endpoint, and every number keeps its denominator and
// the age of the read behind it. The older routes they host keep rendering
// on their own hashes.

// A folded section: an older screen hosted inside a rail destination, with a
// link to the same content on its own route (the frozen hash id). The fold's
// head carries the hosted page's eyebrow and title, and the stylesheet hides
// the hosted page's own eyebrow and h1 inside a fold, so no heading repeats.
// titleSuffixHtml is trusted markup from the caller (a status pill the hosted
// h1 carried), never data.
function renderFoldedSection(eyebrow, title, routeId, html, titleSuffixHtml) {
  return '<section class="folded-section" data-folded-route="' + escHtml(routeId) + '">' +
    '<div class="folded-head"><div><p class="eyebrow">' + escHtml(eyebrow) + '</p>' +
    '<h2>' + escHtml(title) + (titleSuffixHtml ? ' ' + titleSuffixHtml : '') + '</h2></div>' +
    '<a href="#' + escHtml(routeId) + '">Open on its own page</a></div>' +
    html + '</section>';
}

// Settings tab strip. Each tab is a hash link to the older route id, so the
// active tab is simply the current route.
function settingsTabStrip(activeId) {
  return '<div class="screen-tabs"><p class="eyebrow">Settings</p><nav aria-label="Settings">' +
    SETTINGS_TABS.map(function (t) {
      const active = t.id === activeId;
      return '<a href="#' + t.id + '"' + (active ? ' class="active" aria-current="page"' : '') + '>' + escHtml(t.label) + '</a>';
    }).join("") + '</nav></div>';
}

// The age of a source's last read, as "Ns ago", or null before any read.
// Read start is the bound: the data on screen is at least this old.
function sourceReadAge(path) {
  const read = sourceRead(path);
  if (!read || !read.lastReadAt) return null;
  return durationLabelFromMs(Date.now() - read.lastReadAt) + " ago";
}

// The waiting count, its denominator, and the age of the queue read behind
// it, as one sentence for titles and accessible names. Unknown until the
// queue read is LOADED (never a zero the client has not observed). The
// numerator honors the agent scope; the denominator is every held operation
// on this fortress. A redacted queue reports the server's pending count,
// which no agent scope can narrow.
function approvalWaitingSummary() {
  if (!sourceLoaded(HUB + "/inbox")) {
    return { known: false, n: null, of: null, sentence: "Held operations waiting on you: Unknown until the approval queue loads." };
  }
  const age = sourceReadAge(HUB + "/inbox") || "at an unknown time";
  if (state.inboxRedacted) {
    const hidden = state.inboxRedactedCount;
    // A served redacted count cannot establish emptiness because hidden rows and tiers cannot be checked.
    return { known: true, n: hidden, of: hidden, earned: false, unrecognized: 0, sentence: hidden + " of " + heldOperationsPhrase(hidden, "waits", "wait") + " on you, hidden until you paste the operator token · queue read " + age + "." };
  }
  const evidence = approvalQueueEvidence();
  const n = evidence.waiting;
  const of = evidence.total;
  const scope = state.agentScope.selectedAgentId;
  // A full page establishes observed counts only, so the sentence binds them to the served inbox page.
  const countLine = n + " of " + (evidence.full
    ? heldOperationsPhrase(of) + " in the first " + APPROVAL_QUEUE_ITEM_CAP + " inbox items " + (of === 1 ? "waits" : "wait")
    : heldOperationsPhrase(of, "waits", "wait")) + " on you";
  // Unknown tiers cannot disappear into a recognized zero, even when the current agent scope hides them.
  // The wording comes from approvalQueueEvidence so the queue warning, tile, seal row and this sentence say it the same way.
  const unknownClause = evidence.unknown ? "; " + evidence.unknownLine : "";
  return { known: true, n: n, of: of, full: evidence.full, earned: evidence.earned, unrecognized: evidence.unknown, sentence: countLine + (scope ? " (scoped to " + scope + ")" : "") + unknownClause + " · queue read " + age + "." + (evidence.full ? evidence.pageEdge : "") };
}

function renderApprovalCounts() {
  const w = approvalWaitingSummary();
  const suffix = w.full ? "+" : "";
  const text = w.known ? w.n + suffix + " of " + w.of + suffix : "Unknown";
  // The pill's digits count recognized holds only, so a hold they count, inside or outside the agent scope, looks hot.
  const counted = w.known && w.of > 0;
  // An unearned zero cannot look calm because unseen or unrecognized holds may still need a decision.
  const unknown = !w.known || (!w.earned && !counted);
  const railCount = document.getElementById("rail-approvals-count");
  if (railCount) {
    railCount.className = "count" + (unknown ? " unknown" : counted ? " hot" : "");
    railCount.textContent = text;
    const link = railCount.parentElement;
    if (link && typeof link.setAttribute === "function") {
      link.setAttribute("title", w.sentence);
      link.setAttribute("aria-label", "Approvals: " + w.sentence);
    }
  }
  const notify = document.getElementById("btn-notifications");
  if (notify) {
    notify.setAttribute("title", w.sentence);
    notify.setAttribute("aria-label", "Approvals: " + w.sentence);
    // The badge goes only when nothing waits fortress-wide: a zero scoped to
    // one agent while other agents' holds wait is not an all-clear, so the
    // badge stays and reads "0 of N". Full pages and unknown tiers also cannot
    // earn an empty claim; the title states the count bounds and age.
    if (w.known && w.earned) notify.classList.remove("waiting");
    else notify.classList.add("waiting");
  }
  const badge = document.getElementById("notify-count");
  if (badge) {
    // Hiding the badge is an empty-queue claim and requires the same evidence as the calm summary.
    badge.hidden = w.known && w.earned;
    // The badge signals any observed hold, including a tier this console cannot decide, so only a zero with
    // nothing observed takes the unknown look.
    badge.className = "wait" + (unknown && !(w.known && w.unrecognized > 0) ? " unknown" : "");
    badge.innerHTML = '<i aria-hidden="true"></i>' + escHtml(text);
  }
}

// Route-dependent top-bar state: the waiting count, the time range (live
// only where a screen has a client-side window), the Talk button and panel,
// and the search results. Called on every route change and rerender.
function renderShellChrome() {
  renderApprovalCounts();
  const range = document.getElementById("time-range");
  if (range) {
    const applies = TIME_RANGE_ROUTES.indexOf(state.route) >= 0;
    range.disabled = !applies;
    range.value = state.timeRange;
    range.setAttribute("title", applies
      ? "Time range for the Evidence list: " + TIME_RANGE_LABEL[state.timeRange] + "."
      : "This screen shows current state and has no time window. The time range applies to the Evidence list.");
  }
  renderSearchResults();
}

// Talk as a panel: the full-page concierge renderer, mounted in the right-hand
// panel. On Talk's own full-page route the panel stays shut, so the
// concierge's element ids exist once in the document.
let talkPanelLegacyCache = null;

// Top-bar search over what this page already holds: agents, waiting
// approvals and recent evidence rows. No endpoint; a group whose read has not
// loaded says so instead of reporting no match.
const SEARCH_HITS_PER_GROUP = 6;
function searchGroups(needle) {
  const match = function (text) { return String(text || "").toLowerCase().indexOf(needle) >= 0; };
  return [
    {
      label: "Agents",
      loaded: sourceLoaded(HUB + "/agents"),
      total: state.agents.length,
      hits: state.agents.filter(function (a) { return match(a.agent_id) || match(a.harness); }).map(function (a) {
        return '<a href="#agent-detail" data-action="open-agent" data-agent-id="' + escHtml(a.agent_id) + '">' + escHtml(a.agent_id) +
          '<span class="sr-meta">' + escHtml(agentDisplayStatus(a).label || "") + '</span></a>';
      })
    },
    {
      label: "Waiting approvals",
      loaded: sourceLoaded(HUB + "/inbox") && !state.inboxRedacted,
      // Loaded but redacted: the server withheld the items, so a match can be
      // neither shown nor ruled out until the operator token is pasted.
      hidden: sourceLoaded(HUB + "/inbox") && !!state.inboxRedacted,
      total: heldApprovalItems(null).length,
      hits: heldApprovalItems(null).filter(function (i) {
        return match(renderTemplate(i.display_template_id, i.display_template_args)) || match(i.agent_id);
      }).map(function (i) {
        return '<a href="#approvals">' + renderTemplateHtml(i.display_template_id, i.display_template_args, i.operation_truncated) +
          '<span class="sr-meta">' + escHtml(i.tier || "") + '</span></a>';
      })
    },
    {
      label: "Recent evidence",
      loaded: sourceLoaded(HUB + "/activity"),
      total: state.activity.length,
      hits: state.activity.filter(function (e) {
        return match(renderTemplate(e.display_template_id, e.display_template_args)) || match(e.agent_id) || match(e.category);
      }).map(function (e) {
        return '<a href="#activity">' + renderTemplateHtml(e.display_template_id, e.display_template_args) +
          '<span class="sr-meta">' + escHtml(shortTime(e.emitted_at)) + '</span></a>';
      })
    }
  ];
}
function renderSearchResults() {
  const panel = document.getElementById("search-results");
  const input = document.getElementById("global-search");
  if (!panel) return;
  const needle = String(state.search.query || "").trim().toLowerCase();
  const open = !!state.search.open && needle.length > 0;
  panel.hidden = !open;
  if (input && typeof input.setAttribute === "function") input.setAttribute("aria-expanded", open ? "true" : "false");
  if (!open) return;
  const groups = searchGroups(needle);
  const scope = groups.map(function (g) {
    return g.loaded ? g.total + " " + g.label.toLowerCase() : g.label.toLowerCase() + (g.hidden ? " hidden" : " not loaded");
  }).join(", ");
  let any = false;
  // A "no match" line is a negative result, so it is earned only when at
  // least one group actually loaded and none matched; with nothing loaded
  // the honest answer is that nothing searchable has loaded yet.
  const anyLoaded = groups.some(function (g) { return g.loaded; });
  const body = groups.map(function (g) {
    if (g.hidden) return '<div class="sr-group">' + escHtml(g.label) + '</div><div class="sr-empty">Unknown: hidden until you paste the operator token, so a match cannot be ruled out.</div>';
    if (!g.loaded) return '<div class="sr-group">' + escHtml(g.label) + '</div><div class="sr-empty">Unknown: not loaded yet, so a match cannot be ruled out.</div>';
    if (!g.hits.length) return "";
    any = true;
    const shown = g.hits.slice(0, SEARCH_HITS_PER_GROUP);
    return '<div class="sr-group">' + escHtml(g.label) + ' (' + shown.length + ' of ' + g.hits.length + ' matches)</div>' + shown.join("");
  }).join("");
  panel.innerHTML = '<div class="sr-scope">Searching what this page has loaded: ' + escHtml(scope) + '.</div>' +
    body + (any ? "" : anyLoaded
      ? '<div class="sr-empty" data-search-no-match="1">No match in what this page has loaded.</div>'
      : '<div class="sr-empty" data-search-nothing-loaded="1">Nothing searchable has loaded yet, so no result is known.</div>');
}

// One page bounds the Approvals queue and its evidence claims.
const APPROVAL_QUEUE_ITEM_CAP = 100; // 100 matches HUB_INBOX_DEFAULT_LIMIT in hub/constants.ts, the one page this client reads.
// Must match CHARTER_APPROVAL_ITEM_ID_PREFIX in server/src/hub/charter-approval-bridge.ts.
const CHARTER_APPROVAL_ITEM_ID_PREFIX = "charter.approval.";

// All three approval surfaces share the same evidence bounds so none can earn a false calm zero.
function approvalQueueEvidence() {
  const ready = sourceLoaded(HUB + "/inbox") && !state.inboxRedacted;
  const full = state.inbox.length >= APPROVAL_QUEUE_ITEM_CAP;
  // A decided item is no longer held, so only waiting items with an unrecognized tier are counted.
  const unknown = state.inbox.filter(function (i) {
    return i.kind === "approval_pending" && !i.resolved && i.tier !== "tier1" && i.tier !== "tier2";
  }).length;
  const unknownLine = unknown === 1 ? "1 held item carries a tier this console does not recognize" : unknown + " held items carry a tier this console does not recognize";
  const warning = ready && unknown
    ? '<p class="muted">' + unknownLine + (unknown === 1
      ? '. It is not shown here and cannot be decided from this screen.'
      : '. They are not shown here and cannot be decided from this screen.') + '</p>' : "";
  const waiting = pendingApprovalItems().length;
  const outside = heldApprovalItems(null).length - waiting;
  let title = "Nothing selected";
  let line = "";
  // A partial or redacted read cannot establish an empty queue.
  const earned = ready && !full && !unknown && !waiting && !outside;
  const pageEdge = " The inbox has at least " + APPROVAL_QUEUE_ITEM_CAP + " items and this read shows only the first " + APPROVAL_QUEUE_ITEM_CAP + ", so a held operation may be waiting past them.";
  if (!ready) line = state.inboxRedacted ? "Approvals are hidden, not empty. Pending count: " + state.inboxRedactedCount + "." : "Approval data is Unknown until the queue read loads.";
  // Observed recognized holds cannot exclude unknown tiers or holds beyond this page in the selected scope.
  else if (outside && !waiting) line = "No recognized held operation for " + (state.agentScope.selectedAgentId || "this agent") + " is waiting in this read. " + (full ? "At least " : "") + heldOperationsPhrase(outside, "waits", "wait") + " outside this agent scope; choose All agents in the scope menu to see them." + (full ? pageEdge : "");
  else if (full && !waiting) {
    // The inbox serves no total, so a full page cannot rule out a held operation beyond its edge.
    line = state.inbox.some(function (i) { return i.kind === "approval_pending"; }) ? "No recognized held operation is waiting in this page." : "None of the first " + APPROVAL_QUEUE_ITEM_CAP + " inbox items is a held operation.";
    line += pageEdge;
  } else if (unknown && !waiting) {
    // Unrecognized holds are not shown, so the empty state says what is known instead of rendering blank.
    line = "No recognized held operation is waiting.";
  } else if (earned) {
    title = "No approvals waiting";
    line = "0 of 0 held operations are waiting on you.";
  }
  const emptyHtml = '<div class="queue-empty"' + (outside && !waiting ? ' data-scoped-empty="1"' : '') + '>' +
    (earned ? '<span class="qe-check"></span>Nothing waiting on you.' : escHtml(line)) + '</div>';
  let summary = emptyHtml;
  if (ready && waiting) {
    // Full-page counts describe only a lower bound, never the fortress total.
    const count = full ? "At least " + heldOperationsPhrase(waiting) + " waiting (from the first " + APPROVAL_QUEUE_ITEM_CAP + " inbox items)." : heldOperationsPhrase(waiting) + " waiting.";
    summary = '<div class="queue-empty"><span class="qe-warn"></span>' + escHtml(count) + ' <a href="#approvals">Open Approvals</a>.</div>';
  }
  if (!sourceLoaded(HUB + "/inbox")) summary = renderSourceRead(HUB + "/inbox");
  else if (state.inboxRedacted) summary = '<div class="queue-empty" data-pending-approvals-redacted="1">' + escHtml(line) + '</div>';
  // Only recognized holds belong in scoped counts; unknown tiers retain their separate warning and cannot earn calm.
  const total = waiting + outside;
  const suffix = full ? "+" : "";
  // A full page bounds both counts even when every observed hold belongs to the selected scope.
  const count = waiting + suffix + (outside || full ? " of " + total + suffix : "");
  return { title: title, line: line, emptyHtml: emptyHtml, summary: summary + warning, warning: warning, count: count, earned: earned, waiting: waiting, outside: outside, total: total, full: full, pageEdge: pageEdge, unknown: unknown, unknownLine: unknownLine };
}

// "1 held operation" or "N held operations", with the verb that agrees when one is given.
function heldOperationsPhrase(n, singularVerb, pluralVerb) {
  const phrase = n === 1 ? "1 held operation" : n + " held operations";
  return singularVerb ? phrase + " " + (n === 1 ? singularVerb : pluralVerb) : phrase;
}

function resetApprovalConsent() {
  // Consent belongs to the selected request and never transfers to a replacement or a changed view.
  state.approvals.alwaysAllow = false;
  state.approvals.confirmingTier1Id = null;
  state.approvals.cancelledTier1Id = null;
}

function approvalItemsForScreen() {
  const scope = state.agentScope.selectedAgentId;
  return state.inbox.filter(function (i) {
    if (i.kind !== "approval_pending") return false;
    if (i.tier !== "tier1" && i.tier !== "tier2" && !i.decision_history) return false;
    if (scope && !i.decision_history && (i.agent_id || "") !== scope) return false;
    return true;
  });
}

function approvalArg(item, names, fallback) {
  const args = item && item.display_template_args;
  if (!Array.isArray(args)) return fallback || "";
  for (let i = 0; i < args.length; i++) {
    if (names.indexOf(args[i].kind) >= 0) return String(args[i].value);
  }
  return fallback || "";
}

function approvalAgentId(item) {
  return item.agent_id || approvalArg(item, ["agent_id"], item.decision_history ? "Not recorded" : "this fortress");
}

function approvalOperation(item) {
  // "other" is the catch-all category, not an operation; a Charter card names its held operation in the typed
  // "operation" arg (projectCharterApproval in server/src/hub/charter-approval-bridge.ts), which is shown instead.
  const category = item.operation_category || String(item.display_template_id || "").split(".").pop() || "approval";
  return category === "other" ? approvalArg(item, ["operation"], category) : category;
}

// The held operation name a card shows, or null when the card shows a console category instead. The name is the tool
// the gate classified, which an upstream server names for a proxied tool and the call names for an uncategorised
// one, so it is untrusted: callers render it only through heldSubjectHtml or heldSubjectText, never as bare words.
function approvalHeldOperation(item) {
  const category = item.operation_category || String(item.display_template_id || "").split(".").pop() || "approval";
  if (category !== "other") return null;
  const operation = approvalArg(item, ["operation"], "");
  return operation ? operation : null;
}

// The Operation as HTML: a console category as plain text, a held operation name only as the delimited element.
function approvalOperationHtml(item) {
  const held = approvalHeldOperation(item);
  return held === null ? escHtml(approvalOperation(item)) : heldSubjectHtml(held, item.operation_truncated === true);
}

// The Operation as plain text, for a select option or a feedback message: a held name in its quoted, escaped form.
function approvalOperationText(item) {
  const held = approvalHeldOperation(item);
  return held === null ? approvalOperation(item) : heldSubjectText(held) + (item.operation_truncated === true ? " (shortened)" : "");
}

function approvalTextHtml(item) {
  return renderTemplateHtml(item.display_template_id, item.display_template_args, item.operation_truncated);
}

// Why a Charter hold is held, written by this console from the card's structured hold_reason code. Must match
// HUB_HOLD_REASON_CODES in server/src/contracts/v1.1/hub-events.ts and HOLD_REASON_TEMPLATES in
// server/src/hub/charter-approval-bridge.ts. A sentence with a subject slot shows the
// gate-quoted identifier only through heldSubjectHtml, as delimited data, never inside the sentence's own words.
const HOLD_REASON_SENTENCES = {
  memory_save_quota_reached: { before: "This agent has used its memory save allowance for now, so this save asks for approval." },
  memory_save_quota_unavailable: { before: "The memory save allowance could not be checked, so this save asks for approval." },
  tier1_policy: { before: "Your operator policy lists this operation as Tier 1, so it always asks for approval." },
  tier1_forced: { before: "This operation is always Tier 1, so it always asks for approval." },
  tier1_secret_waiver: { before: "This call names a file excluded from the secret check, so it always asks for approval." },
  tier1_unclassified: { before: "This operation is not listed in any policy tier, so it asks for approval by default." },
  proxy_tier1: { before: "Proxied tool ", after: " is configured as Tier 1, so it always asks for approval." },
  first_session: { before: "This is the first session, so this operation has no established baseline yet." },
  first_namespace_access: { before: "First access to namespace ", after: ". It is not in this session's baseline." },
  first_counterparty: { before: "First interaction with counterparty ", after: "." },
  signing_rate: { before: "Signing is happening faster than the policy limit." },
  bulk_read: { before: "Many reads from namespace ", after: " in the last 60 seconds." },
  frequency_spike: { before: "This operation is being called far more often than its average." },
  injection_escalation: { before: "The injection check flagged this call's arguments as possible prompt injection, so it asks for approval." }
};

// "Why it is held" as HTML. Must-never #7 keeps denials returned to the AGENT generic. This text is shown to the
// OPERATOR, and every word of it is written here: a Charter card carries why the gate held the call only as a
// structured code (classifyHoldReason in server/src/hub/charter-approval-bridge.ts), never the gate's free text,
// so an identifier the agent chose cannot pose as guidance, and an unrecognised reason gets a fixed sentence.
function approvalHoldReasonHtml(item) {
  if (item.decision_history) return "Not included in decision history";
  const tier = item.tier === "tier1" ? "Tier 1" : "Tier 2";
  // A served hold_reason that is not the structured object (free text from an older or foreign producer) is never
  // shown; it reads as unrecognised and takes the fixed sentence below.
  const served = isCharterApprovalItem(item) && item.hold_reason !== undefined && item.hold_reason !== null ? item.hold_reason : null;
  const reason = served === null ? null : (typeof served === "object" && !Array.isArray(served) ? served : { code: "unrecognized" });
  if (reason) {
    const sentence = Object.prototype.hasOwnProperty.call(HOLD_REASON_SENTENCES, reason.code) ? HOLD_REASON_SENTENCES[reason.code] : null;
    const hasSubject = typeof reason.subject === "string" && reason.subject.length > 0;
    // A known code renders only in the shape it was written for; a subject slot with no subject falls through.
    if (sentence && (sentence.after === undefined) === !hasSubject) {
      const prefix = reason.via_proxy === true ? "Through a proxied tool: " : "";
      return escHtml(prefix + sentence.before) + (hasSubject ? heldSubjectHtml(reason.subject, reason.subject_truncated === true) + escHtml(sentence.after) : "");
    }
    const held = approvalHeldOperation(item);
    return escHtml("Held under the operator policy (" + tier + "): ") +
      heldSubjectHtml(held === null ? approvalOperation(item) : held, held !== null && item.operation_truncated === true);
  }
  // Hub controls and the catch-all category carry no policy-gate reason in the served item.
  if (item.operation_category === "other" || !isCharterApprovalItem(item)) return escHtml("Held for your decision (") + approvalOperationHtml(item) + escHtml(", " + tier + ").");
  return approvalOperationHtml(item) + escHtml(" is a " + tier + " operation under the operator policy.");
}

// Rule 7: item.decision is the operator action the hub delivered and the approval queue accepted
// (HubService.resolveInboxItem); it labels who decided what, never what the held call then did. Absent, the
// row says only that it was decided.`;
