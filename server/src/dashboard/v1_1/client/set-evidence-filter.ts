
/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`function setEvidenceFilter(name, value) {
  if (!Object.prototype.hasOwnProperty.call(state.evidence.filters, name)) return;
  const previousUrl = evidenceReadUrl();
  state.evidence.filters[name] = value;
  state.evidence.selectedIndex = 0;
  const nextHash = evidenceHashFromFilters();
  if (location.hash !== nextHash) location.hash = nextHash;
  else rerender();
  if (evidenceReadUrl() !== previousUrl) queueEvidenceRead();
}

function evidenceReadUrl() {
  const params = new URLSearchParams();
  const filters = state.evidence.filters;
  if (filters.agent) params.set("agent", filters.agent);
  const since = evidenceSinceIso();
  if (since) params.set("since", since);
  if (filters.event) params.set("operation_type", filters.event);
  if (filters.layer) params.set("layer", filters.layer);
  if (filters.result) params.set("result", filters.result);
  params.set("limit", String(EVIDENCE_PAGE_SIZE));
  const qs = params.toString();
  return "/api/posture/evidence" + (qs ? "?" + qs : "");
}

function queueEvidenceRead() {
  const job = panelJobs.find(function (candidate) {
    return candidate.paths.indexOf("/api/posture/evidence") >= 0;
  });
  if (job) { void queuePanel(job); rerender(); }
}

function filteredEvidenceEntries(entries) {
  const filters = state.evidence.filters;
  return (entries || []).filter(function (entry) {
    return evidenceMatchesQuery(entry, filters.query);
  });
}

function renderEvidenceStatusChip(kind, word) {
  return '<span class="state-chip ' + escHtml(kind) + '"><i aria-hidden="true"></i>' + escHtml(word) + '</span>';
}

function renderFortress() {
  const fortress = document.getElementById("fortress");
  if (!fortress) return;
  const evidence = approvalQueueEvidence();
  const queueCount = !sourceLoaded(HUB + "/inbox") ? "Unknown" : state.inboxRedacted ? state.inboxRedactedCount : evidence.count;
  // The muted zero badge is the same claim as the green check, so it needs the same earned evidence.
  const countCls = evidence.earned ? "count zero" : "count";
  const approvalSummary = evidence.summary;

  // Ambient posture: honest, glanceable. The seal mirrors the top bar; the
  // one-line "what's protecting you" uses NAMED layers only (no L-numbers).
  const seal = deriveSeal();
  const scopeLabel = state.agentScope.selectedAgentId
    ? escHtml(state.agentScope.selectedAgentId)
    : "All agents";
  const fortressLabel = escHtml(config.tenantName || config.fortressId || "this fortress");
  var protectingLine;
  if (seal.tone === "protected") {
    protectingLine = "Castle Wall enforcement has current evidence on this machine.";
  } else if (seal.arm === "locked_down") {
    protectingLine = "This fortress reports lockdown. See the current agent status for its scope.";
  } else if (seal.arm === "armed") {
    protectingLine = "Castle Wall enforcement evidence is not current enough for a protected claim. Current protection is unavailable. Retry the protection evidence read.";
  } else if (seal.arm === "degraded") {
    protectingLine = "Castle Wall protection is degraded right now. Current protection is unavailable. Retry the protection evidence read. Check the Health screen.";
  } else {
    protectingLine = "Castle Wall enforcement is not confirmed on this machine right now. Current protection is unavailable. Retry the protection evidence read.";
  }
  const wrapped = sourceLoaded(HUB + "/agents") ? state.agents.length : "Unknown";
  const federationState = !sourceLoaded("/api/sovereignty") ? "Unknown" : (state.posture.data && state.posture.data.federation && state.posture.data.federation.operator_cloud_nodes)
    ? "On" : "Off";

  const active = !fortress.contains || fortress.contains(document.activeElement) ? document.activeElement : null;
  fortress.innerHTML = [
      '<div class="rail-section">',
      '<div class="rail-section-label">Waiting on you <span class="' + countCls + '" id="queue-count">' + queueCount + '</span></div>',
      approvalSummary,
    '</div>',
    '<div class="rail-section">',
      '<div class="rail-section-label">Right now</div>',
      '<div class="ambient-posture">',
        '<div class="ambient-seal tone-' + seal.tone + '">',
          '<span class="as-glyph"></span>',
          '<span class="as-text"><strong>' + escHtml(seal.word) + '</strong><small>' + escHtml(seal.freshness.inline) + ' &middot; ' + scopeLabel + ' &middot; ' + fortressLabel + '</small></span>',
        '</div>',
        '<div class="ambient-line"><span class="lead">What is protecting you</span>' + escHtml(protectingLine) + '</div>',
        '<div class="ambient-stats">',
          '<div class="ambient-stat" title="Agents placed under Sanctuary protection; enforcement evidence is stated per agent"><span class="n">' + wrapped + '</span><span class="l">Protection requested</span></div>',
          '<div class="ambient-stat"><span class="n">' + queueCount + '</span><span class="l">Waiting</span></div>',
          '<div class="ambient-stat"><span class="n">' + federationState + '</span><span class="l">Federation</span></div>',
        '</div>',
      '</div>',
    renderSourceRead(HUB + "/agents"), renderSourceRead("/api/sovereignty"),
    '</div>'
  ].join("");
  restoreRetryFocus(active, fortress);
}

function renderEvidenceIntegrity(view) {
  const read = sourceRead("/api/posture/evidence");
  if (!sourceLoaded("/api/posture/evidence") || !view) {
    const reason = read && read.error ? read.error : "server verification has not answered";
    return '<section class="evidence-integrity unknown"><div class="ei-badge">' + renderEvidenceStatusChip("unknown", "UNKNOWN") +
      '</div><div class="ei-facts"><strong>Chain verification Unknown</strong><span>' + escHtml(reason) + '</span></div></section>';
  }
  const findings = Array.isArray(view.integrity_findings) ? view.integrity_findings : [];
  const total = typeof view.total === "number" ? view.total : "Unknown";
  const sealed = renderSealedRegion(view.sealed_region);
  const status = view.chain_verdict;
  const known = Object.prototype.hasOwnProperty.call(EVIDENCE_CHAIN_VERDICTS, status);
  // Only the served whole-chain verdict with no findings earns CHAIN VERIFIED.
  // Continuing paths: verified -> clean; suffix -> qualified; any served finding -> bad, whatever the
  // served verdict, so no reassuring word sits above a finding; key unavailable or an unrecognized
  // verdict -> no verification claim.
  const verdict = known ? EVIDENCE_CHAIN_VERDICTS[findings.length ? "findings" : status] : {
    kind: "unknown", word: "UNKNOWN", summary: "The audit chain status was not recognized or was not served."
  };
  const chipKind = verdict.kind;
  const chipWord = verdict.word;
  const summary = verdict.summary;
  const shownFindings = findings.slice(0, EVIDENCE_FINDING_DISPLAY_LIMIT).map(function (finding) {
    return '<span>' + escHtml(cappedText(finding.kind || "finding", EVIDENCE_DETAIL_VALUE_MAX_CHARS)) + ': ' +
      escHtml(cappedText(finding.message || "message not served", EVIDENCE_DETAIL_VALUE_MAX_CHARS)) + '</span>';
  }).join("");
  const findingCount = findings.length
    ? '<span>showing ' + escHtml(Math.min(findings.length, EVIDENCE_FINDING_DISPLAY_LIMIT)) + ' of ' + escHtml(findings.length) + ' findings</span>'
    : '<span><b>0</b> integrity findings reported for the whole chain</span>';
  return '<section class="evidence-integrity ' + escHtml(chipKind) + '"><div class="ei-badge">' + renderEvidenceStatusChip(chipKind, chipWord) + '</div>' +
    '<div class="ei-facts"><strong>' + escHtml(summary) + '</strong><span><b>' + escHtml(total) + '</b> entries in the served window before page limit and result filter</span>' +
    findingCount + '<span>sealed region: ' + escHtml(sealed) + '</span><span>age of this read: ' + escHtml(sourceReadAge("/api/posture/evidence") || "now") + '</span>' +
    shownFindings + '</div></section>';
}

// Must match SealedRegionVerdict in server/src/operational/audit-log.ts: every served status has its own
// words here, and a status this list does not name reads Unknown, never a verification.
function renderSealedRegion(sealed) {
  if (!sealed || typeof sealed !== "object") return "Unknown";
  if (sealed.status === "not_present") return "no sealed legacy region present";
  if (sealed.status === "empty") return "sealed legacy region is empty";
  if (sealed.status === "verified") return "sealed region verified, entries verified " + String(sealed.entries_verified || 0);
  if (sealed.status === "unreadable") return "sealed older region unreadable at this privilege: " + cappedText(sealed.note || "reason not served", EVIDENCE_DETAIL_VALUE_MAX_CHARS);
  if (sealed.status === "incomplete") return "sealed region incomplete, highest present " + String(sealed.highest_present || 0) + " of expected tip " + String(sealed.expected_tip || 0);
  if (sealed.status === "hash_mismatch") return "sealed region hash mismatch at sequence " + String(sealed.sequence || "unknown");
  return "Unknown";
}

function renderEvidenceQueryBar() {
  const f = state.evidence.filters;
  const layerOptions = ['<option value="">Any</option>'].concat(EVIDENCE_LAYER_ORDER.map(function (token) {
    return '<option value="' + token + '"' + (f.layer === token ? ' selected' : '') + '>' + escHtml(evidenceLayerName(token)) + '</option>';
  })).join("");
  const resultOptions = ["", "success", "failure"].map(function (value) {
    const label = value ? sentenceCase(value) : "Any";
    return '<option value="' + escHtml(value) + '"' + (f.result === value ? ' selected' : '') + '>' + escHtml(label) + '</option>';
  }).join("");
  const rangeOptions = [["all", "All time"], ["24h", "24 hours"], ["7d", "7 days"], ["30d", "30 days"]].map(function (pair) {
    return '<option value="' + pair[0] + '"' + (state.timeRange === pair[0] ? ' selected' : '') + '>' + pair[1] + '</option>';
  }).join("");
  return '<section class="card evidence-query"><div class="filter-bar" role="group" aria-label="Filter evidence entries">' +
    '<label class="field"><span class="field-label">Time range</span><select class="input" id="time-range" data-action="time-range">' + rangeOptions + '</select></label>' +
    '<label class="field evidence-query-field"><span class="field-label">Query</span><input class="input" data-action="evidence-filter-query" placeholder="Search loaded entries" value="' + escHtml(f.query) + '"></label>' +
    '<label class="field"><span class="field-label">Layer</span><select class="input" data-action="evidence-filter-layer">' + layerOptions + '</select></label>' +
    '<label class="field"><span class="field-label">Agent</span><input class="input" data-action="evidence-filter-agent" value="' + escHtml(f.agent) + '"></label>' +
    '<label class="field"><span class="field-label">Event</span><input class="input" data-action="evidence-filter-event" value="' + escHtml(f.event) + '"></label>' +
    '<label class="field"><span class="field-label">Result</span><select class="input" data-action="evidence-filter-result">' + resultOptions + '</select></label>' +
    '<label class="field"><span class="field-label">From</span><input class="input" data-action="evidence-filter-from" type="date" value="' + escHtml(f.from) + '"></label>' +
    '</div></section>';
}

function renderEvidenceRow(entry, index) {
  const selected = state.evidence.selectedIndex === index;
  return '<tr' + (selected ? ' class="sel"' : '') + ' data-evidence-row="' + escHtml(index) + '">' +
    '<td class="mono">' + escHtml(shortTime(evidenceTimestamp(entry)) || "timestamp missing") + '</td>' +
    '<td><span class="lay">' + escHtml(evidenceLayerName(entry.layer)) + '</span></td>' +
    '<td><span class="row">' + escHtml(evidenceRowActor(entry)) + '</span></td>' +
    '<td><button class="btn" data-action="evidence-select" data-evidence-index="' + index + '" aria-pressed="' + selected + '">' + evidenceEventHtml(entry) + '</button></td>' +
    '<td>' + evidenceResultChip(entry) + '</td>' +
  '</tr>';
}

function renderEvidenceDrawer(entry) {
  if (!entry) {
    return '<aside class="panel evidence-detail"><div class="overview-empty"><h3>No record selected</h3><p>Select an entry to inspect the served audit record.</p></div></aside>';
  }
  const decision = evidenceGateDecision(entry);
  const details = evidenceDetailsList(entry);
  const contributors = evidenceContributorsList(entry);
  const raw = cappedText(entry, EVIDENCE_RAW_RECORD_MAX_CHARS);
  return '<aside class="panel evidence-detail" aria-label="Selected entry">' +
    '<div class="hd"><div class="t">' + evidenceEventHtml(entry) + '</div><div class="m">' + escHtml(evidenceTimestamp(entry)) + ' · ' + escHtml(evidenceLayerName(entry.layer)) + '</div></div>' +
    '<div class="sec"><h3>What happened</h3><dl class="kv">' +
      '<dt>Operation</dt><dd>' + evidenceEventHtml(entry) + '</dd>' +
      '<dt>Agent</dt><dd>' + escHtml(evidenceAgent(entry)) + '</dd>' +
      '<dt>Layer</dt><dd>' + escHtml(evidenceLayerName(entry.layer)) + '</dd>' +
      '<dt>Result</dt><dd>' + evidenceResultChip(entry) + '</dd>' +
      (decision ? '<dt>Decided by</dt><dd>' + escHtml(decision.actor ? decision.actor + " (recorded as decided_by: human)" : decision.label) + '</dd>' : "") +
      '<dt>Time</dt><dd>' + escHtml(evidenceTimestamp(entry) || "timestamp missing") + '</dd>' +
      details + contributors +
    '</dl></div>' +
    '<div class="sec"><h3>Seal</h3><div class="chain">' +
      '<p class="muted">Per-entry seal data is not served by this read. Chain integrity is the strip above.</p>' +
    '</div></div>' +
    '<div class="sec"><h3>Raw record</h3><pre class="json">' + escHtml(raw) + '</pre></div>' +
  '</aside>';
}

function renderEvidenceExports() {
  return '<section class="card evidence-export"><h3>Export</h3><div class="toolbar">' +
    '<button class="btn" data-action="evidence-export-json">JSON: latest ' + EVIDENCE_JSON_EXPORT_LIMIT + ' audit entries</button>' +
    '<button class="btn" disabled title="CEF export is available from the audit_export_siem tool, not from this dashboard yet.">CEF unavailable from this dashboard</button>' +
    '<button class="btn" disabled title="Compliance bundle export is Tier 1 through compliance_generate_eu_ai_act_bundle, not from this dashboard yet.">Compliance bundle unavailable from this dashboard</button>' +
    '<a class="btn" href="/posture/evidence">Open the signed Evidence view</a>' +
    '<a class="btn" href="#exit-drill">Exit drill</a>' +
  '</div></section>';
}

// Wave 1 (2026-06-30): the Activity screen. The heavy six-field inbox
// filter panel + the full multi-kind inbox (privacy events, blocked egress,
// budget warnings, recovery prompts, agent errors, AND the tiered approvals)
// moved here OFF the right rail, where power-querying belongs. The rail now
// shows only the click-to-clear approvals queue. This renderer reuses the
// EXACT filter panel + inbox-row markup that previously lived inline in the
// rail, including the same data-action hooks, so the batch toolbar, snooze
// dialog, and per-item approve/deny continue to route through the same
// token-gated paths (onInboxAction -> api()). No behavior change; only the
// home of the panel moved.
function renderActivityScreen() {
  const view = state.evidence.view;
  // Must match AuditLog.query in server/src/operational/audit-log.ts, which serves the most recent
  // entries oldest first (filtered.slice(-limit)); the table lists that page newest first.
  const entries = sourceLoaded("/api/posture/evidence") && view && Array.isArray(view.entries) ? view.entries.slice().reverse() : [];
  const filtered = filteredEvidenceEntries(entries);
  const shown = filtered.slice(0, EVIDENCE_PAGE_SIZE);
  if (!shown[state.evidence.selectedIndex]) state.evidence.selectedIndex = 0;
  const selected = shown[state.evidence.selectedIndex] || null;
  const total = view && typeof view.total === "number" ? view.total : "Unknown";
  // buildEvidence applies the page limit before the result filter and serves total before both, so a
  // result filter narrows only the most recent page, and the count says so.
  const resultScopeLine = state.evidence.filters.result
    ? '<p class="muted" data-evidence-result-scope="1">The result filter checks the ' + EVIDENCE_PAGE_SIZE + ' most recent entries in the window; ' + escHtml(total) + ' counts entries of every result.</p>'
    : "";
  const searchedLine = state.evidence.filters.query
    ? "searching the " + entries.length + " entries loaded"
    : "search is local to the " + entries.length + " entries loaded";
  const timeRangeActive = state.timeRange !== "all";
  const serverFiltersActive = Object.keys(state.evidence.filters).some(function (key) { return key !== "query" && !!state.evidence.filters[key]; });
  const searchActive = !!state.evidence.filters.query;
  // Name only filters actually applied; a range-only view cannot be cleared by navigating to its existing hash.
  const activeFilterNames = (timeRangeActive ? ["time range"] : []).concat(serverFiltersActive ? ["server filters"] : [], searchActive ? ["page-local search"] : []);
  const noMatchNote = entries.length + " entries were loaded" + (timeRangeActive ? " for " + TIME_RANGE_LABEL[state.timeRange] : "") + ". " +
    (activeFilterNames.length ? "Active filters: " + activeFilterNames.join(", ") + ". " : "") + "No matches on this page." +
    (timeRangeActive ? (serverFiltersActive || searchActive ? " Clear filters keeps the time range; change it in the top bar." : " Change the time range in the top bar.") : "");
  const clearFiltersLink = serverFiltersActive || searchActive ? '<a class="btn" href="#activity">Clear filters</a>' : "";
  const empty = sourceLoaded("/api/posture/evidence") && !filtered.length
    // AuditLog.query applies range/agent/layer/operation before total and paging; only buildEvidence's result
    // post-filter can explain an empty served page with a positive total. Page-local search runs after that read.
    ? !entries.length && total > 0 && !state.evidence.filters.result
      ? '<div class="overview-empty"><h3>No entries on this page</h3><p>' + escHtml("The server counts " + total + (total === 1 ? " entry" : " entries") + " in this view, but this read shows none.") + '</p><button class="btn" data-action="retry-panel" data-read="/api/posture/evidence">Retry</button></div>'
      : entries.length || total > 0 || timeRangeActive || Object.values(state.evidence.filters).some(Boolean)
      ? '<div class="overview-empty"><h3>No entries match this view</h3><p>' + escHtml(noMatchNote) + '</p>' + clearFiltersLink + '</div>'
      : '<div class="overview-empty"><h3>No audit entries in this view</h3><p>The server returned an empty Evidence window for these filters.</p></div>'
    : "";
  const table = sourceLoaded("/api/posture/evidence")
    ? '<section class="panel evidence-entries" aria-label="Entries"><div class="ph"><h2>Entries <span class="n">showing ' + escHtml(shown.length) + ' of ' + escHtml(total) + '</span></h2><span class="hint">page size ' + EVIDENCE_PAGE_SIZE + ' · ' + escHtml(searchedLine) + '</span></div>' + resultScopeLine +
      (shown.length ? '<div class="overview-table-scroll"><table class="overview-table evidence-table"><thead><tr><th>Time</th><th>Layer</th><th>Agent</th><th>Event</th><th>Result</th></tr></thead><tbody>' + shown.map(renderEvidenceRow).join("") + '</tbody></table></div>' : empty) + '</section>'
    : '<section class="panel evidence-entries" aria-label="Entries"><div class="overview-empty"><h3>Entries Unknown</h3><p>The server verification read has not loaded entries.</p></div></section>';
  const operations = renderEvidenceOperationsSection();
  return [
    '<section class="evidence-page">',
      '<div class="page-head"><div>',
        '<p class="eyebrow">Evidence</p>',
        '<h1>Evidence</h1>',
        '<p class="sub">Cryptographic proof of agent memory activity and the signed system audit log recorded on this machine.</p>',
      '</div></div>',
      renderHermesMemoryEvidenceSection(),
      '<section class="card"><div class="card-head-row"><h2>Signed System Audit Log</h2><button class="btn btn-sm" data-action="evidence-export-json">JSON: latest ' + EVIDENCE_JSON_EXPORT_LIMIT + ' audit entries</button></div><p class="muted">Hash-chained, Ed25519-authenticated log of OS network blocks and allows, vault custody unlocks, and operator policy decisions.</p>',
      renderEvidenceIntegrity(view),
      '</section>',
      renderEvidenceQueryBar(),
      renderSourceRead("/api/posture/evidence"),
      '<div class="evidence-layout">' + table + renderEvidenceDrawer(selected) + '</div>',
      operations,
    '</section>'
  ].join("");
}

function renderEvidenceDecidedApprovals() {
  if (!sourceLoaded(HUB + "/inbox")) return "";
  if (state.inboxRedacted) return '<section class="card"><h3>Decided approvals</h3><p>Approvals are hidden, not empty. Paste the operator token to review them.</p></section>';
  const decided = state.inbox.filter(function (item) { return item.kind === "approval_pending" && item.resolved; });
  const shown = filterInbox(decided).slice(0, EVIDENCE_DECIDED_APPROVAL_LIMIT);
  // Resolution is a served historical fact, never permission to decide the item again.
  return '<section class="card"><h3>Decided approvals</h3><p class="muted">showing ' + shown.length + ' of ' + decided.length +
    ' loaded decisions · inbox read ' + escHtml(sourceReadAge(HUB + "/inbox") || "now") + '</p>' +
    (shown.length ? shown.map(function (item) {
      return '<div class="row" data-decided-approval="' + escHtml(item.item_id) + '"><div class="grow">' +
        renderTemplateHtml(item.display_template_id, item.display_template_args, item.operation_truncated) + '</div>' +
        renderEvidenceStatusChip("neutral", item.decision === "approve" ? "Allowed" : item.decision === "deny" ? "Denied" : "Resolved") + '<span class="mono">' + escHtml(item.resolved_at || "resolution time not served") + '</span></div>';
    }).join("") : '<p class="muted">No decided approvals in this loaded view.</p>') + '</section>';
}

function renderEvidenceOperationsSection() {
  const visibleInbox = filterInbox(state.inbox.filter(function (i) { return !i.resolved; }));
  const selectedIds = Object.keys(state.inboxOps.selected).filter(function (id) { return state.inboxOps.selected[id]; });
  const batchToolbar = selectedIds.length
    ? '<div class="toolbar" style="margin-bottom:8px;">' +
        '<span class="pill">' + selectedIds.length + ' selected</span>' +
        '<button class="btn" data-action="inbox-batch-archive"' + approvalDecisionDisabled() + '>Archive</button>' +
        '<button class="btn" data-action="inbox-batch-dismiss"' + approvalDecisionDisabled() + '>Dismiss</button>' +
        '<button class="btn" data-action="inbox-batch-snooze-open"' + approvalDecisionDisabled() + '>Snooze</button>' +
        '<button class="btn btn-danger" data-action="inbox-batch-delete"' + approvalDecisionDisabled() + '>Delete</button>' +
      '</div>'
    : "";
  const snoozeDialog = state.inboxOps.snoozeDialog
    ? '<div class="modal-backdrop"><div class="modal"><h3>Snooze</h3><div class="toolbar">' +
        '<button class="btn" data-action="inbox-batch-snooze" data-snooze-ms="' + (MS_PER_HOUR) + '"' + approvalDecisionDisabled() + '>1h</button>' +
        '<button class="btn" data-action="inbox-batch-snooze" data-snooze-ms="' + (4 * MS_PER_HOUR) + '"' + approvalDecisionDisabled() + '>4h</button>' +
        '<button class="btn" data-action="inbox-batch-snooze" data-snooze-ms="' + (24 * MS_PER_HOUR) + '"' + approvalDecisionDisabled() + '>1d</button>' +
        '<button class="btn" data-action="inbox-batch-snooze" data-snooze-ms="' + (7 * 24 * MS_PER_HOUR) + '"' + approvalDecisionDisabled() + '>1w</button>' +
        '<input class="input" data-action="inbox-snooze-custom" type="datetime-local">' +
        '<button class="btn" data-action="inbox-batch-snooze-custom"' + approvalDecisionDisabled() + '>Custom</button>' +
        '<button class="btn" data-action="inbox-batch-snooze-close">Cancel</button>' +
      '</div></div></div>'
    : "";
  // Each filter is a labelled field in a wrapping grid: the label sits above
  // its control in the label style, so no label runs into its neighbour.
  const filterField = function (label, control) {
    return '<label class="field"><span class="field-label">' + label + '</span>' + control + '</label>';
  };
  const filterPanel =
    '<div class="filter-bar" role="group" aria-label="Filter the inbox">' +
      filterField("Search", '<input class="input" data-action="inbox-filter-search" value="' + escHtml(state.inboxOps.filters.search) + '">') +
      filterField("Source", '<select class="input" data-action="inbox-filter-source"><option value="">Any</option>' + inboxOption("blocked_egress") + inboxOption("privacy_event") + inboxOption("budget_warning") + inboxOption("recovery_prompt") + inboxOption("agent_error") + inboxOption("approval") + inboxOption("sentinel_finding") + '</select>') +
      filterField("Severity", '<select class="input" data-action="inbox-filter-severity"><option value="">Any</option>' + inboxOption("info", "severity") + inboxOption("warn", "severity") + inboxOption("alert", "severity") + inboxOption("critical", "severity") + '</select>') +
      filterField("Agent", '<select class="input" data-action="inbox-filter-agent"><option value="">Any</option>' + inboxAgentOptions() + '</select>') +
      filterField("From", '<input class="input" data-action="inbox-filter-from" type="date" value="' + escHtml(state.inboxOps.filters.from) + '">') +
      filterField("To", '<input class="input" data-action="inbox-filter-to" type="date" value="' + escHtml(state.inboxOps.filters.to) + '">') +
    '</div>';
  const redactedNotice = state.inboxRedacted
    ? '<div class="banner-warn" data-pending-approvals-redacted="1">Approvals are hidden, not empty. Pending count: ' + escHtml(state.inboxRedactedCount) + '. Paste the operator token to review and decide them.</div>'
    : '';
  var inboxRows;
  const openItems = state.inbox.filter(function (i) { return !i.resolved; });
  if (!visibleInbox.length && !openItems.length) {
    inboxRows = redactedNotice || '<p class="muted">Nothing pending.</p>';
  } else if (!visibleInbox.length) {
    // Open items exist but the view shows none: say where they went, so an
    // empty window never reads as an empty inbox.
    const anyTime = filterInbox(openItems, true).length;
    const hiddenByFilters = openItems.length - anyTime;
    const parts = [];
    if (anyTime) parts.push(anyTime + (anyTime === 1 ? " older item is" : " older items are") + " outside " + TIME_RANGE_LABEL[state.timeRange]);
    if (hiddenByFilters) parts.push(hiddenByFilters + (hiddenByFilters === 1 ? " item is" : " items are") + " hidden by your filters");
    inboxRows = redactedNotice + '<p class="muted">No open items in this view: ' + escHtml(parts.join("; ")) + '.</p>';
  } else {
    var tier1Items = visibleInbox.filter(function (i) { return i.kind === "approval_pending" && i.tier === "tier1"; });
    var tier2Items = visibleInbox.filter(function (i) { return i.kind === "approval_pending" && i.tier === "tier2"; });
    var otherItems = visibleInbox.filter(function (i) { return i.kind !== "approval_pending" || (i.tier !== "tier1" && i.tier !== "tier2"); });
    function renderInboxRow(i) {
      var textHtml = renderTemplateHtml(i.display_template_id, i.display_template_args, i.operation_truncated);
      var actions = inboxActions(i);
      // Invariant: as on the Overview, a held approval is decided inline only at Tier 2; every other
      // served tier links to Approvals, where a Tier 1 decision takes the drawer's two steps.
      var reviewInApprovals = i.kind === "approval_pending" && i.tier !== "tier2";
      var buttons = reviewInApprovals
        ? '<a class="btn" href="#approvals" data-evidence-review="' + escHtml(i.item_id) + '">Review in Approvals</a>'
        : actions.map(function (act) {
          // A decision control shares the one decision lock; a receipt link is not a decision.
          const decides = act === "approve" || act === "deny" || act === "dismiss";
          return '<button class="btn" data-action="inbox-' + act + '" data-item-id="' + escHtml(i.item_id) + '"' + (decides ? approvalDecisionDisabled() : "") + '>' + INBOX_ACTION_LABEL[act] + '</button>';
        }).join("");
      var tierBadge = i.kind === "approval_pending"
        ? '<span class="pill">' + escHtml(i.tier) + '</span>'
        : '<span class="pill">' + escHtml(i.kind) + '</span>';
      return '<div class="row" data-inbox-row="' + escHtml(i.item_id) + '" data-inbox-kind="' + escHtml(i.kind) + '"' +
        (i.kind === "approval_pending" ? ' data-inbox-tier="' + escHtml(i.tier) + '"' : '') + '>' +
        '<input type="checkbox" data-action="inbox-select" data-item-id="' + escHtml(i.item_id) + '"' + (state.inboxOps.selected[i.item_id] ? ' checked' : '') + batchSelectionDisabled() + '>' +
        '<div class="grow">' + textHtml + '</div>' +
        tierBadge +
        '<button class="btn" data-action="inbox-snooze-menu" data-item-id="' + escHtml(i.item_id) + '"' + (decisionInFlight() ? approvalDecisionDisabled() : ' title="Snooze"') + '>...</button>' +
        '<div style="display:flex;gap:4px;">' + buttons + '</div>' + renderDecisionInline(i) +
        '</div>';
    }
    var sections = [];
    if (tier1Items.length) sections.push('<h4 class="inbox-group-head">Tier 1 approvals</h4>' + tier1Items.map(renderInboxRow).join("\n"));
    if (tier2Items.length) sections.push('<h4 class="inbox-group-head">Tier 2 approvals</h4>' + tier2Items.map(renderInboxRow).join("\n"));
    if (otherItems.length) sections.push((tier1Items.length || tier2Items.length ? '<h4 class="inbox-group-head">Other</h4>' : '') + otherItems.map(renderInboxRow).join("\n"));
    inboxRows = redactedNotice + sections.join("\n");
  }
  const total = sourceLoaded(HUB + "/inbox") ? state.inbox.filter(function (i) { return !i.resolved; }).length : "Unknown";
  // The count states what the filters and the time range left showing, out of
  // every open item, so a narrowed list never reads as the whole inbox.
  const inboxCount = sourceLoaded(HUB + "/inbox") ? visibleInbox.length + " of " + total : "Unknown";
  if (!sourceLoaded(HUB + "/inbox")) inboxRows = renderSourceRead(HUB + "/inbox");
  const historyFoldOpen = state.posture && state.posture.openFolds && state.posture.openFolds["evidence-inbox-history"] ? " open" : "";
  return [
    '<section class="evidence-ops">',
      '<details class="card" data-fold-key="evidence-inbox-history"' + historyFoldOpen + '>',
        '<summary><strong>System Notifications &amp; Decided Approvals</strong> <span class="muted">(' + escHtml(String(inboxCount)) + ' open)</span></summary>',
        '<div style="margin-top:12px;display:grid;gap:12px;">',
          '<section class="card"><h3>Inbox (' + inboxCount + ')' + (state.timeRange !== "all" ? ' <span class="count-age">' + escHtml(TIME_RANGE_LABEL[state.timeRange]) + '</span>' : '') + '</h3>' + renderSourceRead(INBOX_PREFS) + filterPanel + (sourceLoaded(HUB + "/inbox") ? batchToolbar : '') + renderDecisionBatchInline() + inboxRows + snoozeDialog + '</section>',
          renderEvidenceDecidedApprovals(),
        '</div>',
      '</details>',
    '</section>'
  ].join("");
}

function evidenceCurrent(evidence) {
  if (evidence && evidence.panel_state && evidence.panel_state !== "fresh") return false;
  // Protection requires one unambiguous, valid instant; invalid or offset-less evidence fails closed.
  const raw = evidence && evidence.last_enforcement_evidence_at;
  const timestamp = evidence && parseEvidenceTimestamp(raw);
  const windowMs = evidence && Number(evidence.freshness_window_ms);
  const flowCurrent = Number.isFinite(timestamp) && Number.isFinite(windowMs) && windowMs > 0 && Date.now() >= timestamp && Date.now() - timestamp <= Math.min(windowMs, SEAL_FRESHNESS_MAX_MS);
  if (flowCurrent) return true;
  if (raw != null && String(raw).trim() !== "" && (!Number.isFinite(timestamp) || Date.now() < timestamp)) return false;
  const avail = evidence && evidence.enforcement_availability;
  const availAt = avail && avail.status === "live" && typeof avail.signed_captured_at === "string" ? parseEvidenceTimestamp(avail.signed_captured_at) : NaN;
  const availWin = avail ? Number(avail.freshness_window_ms) : NaN;
  const hasSignedAgentEvidence = !!((evidence && evidence.agent_evidence && evidence.agent_evidence.signed === true) ||
    (evidence && evidence.agent_evidence_signed === true));
  return !!(evidence && evidence.arm_state === "armed" && evidence.audit_integrity_ok === true &&
    evidence.castle_wall_provision !== "not_yet_walled" && hasSignedAgentEvidence &&
    Number.isFinite(windowMs) && windowMs > 0 &&
    Number.isFinite(availAt) && Number.isFinite(availWin) && availWin > 0 &&
    Date.now() >= availAt && (Date.now() - availAt) <= Math.min(availWin, SEAL_FRESHNESS_MAX_MS));
}`;
