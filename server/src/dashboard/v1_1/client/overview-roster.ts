/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`function oldestAge(items) {
  const times = items.map(function (i) { return parseEvidenceTimestamp(i.created_at || ""); }).filter(Number.isFinite);
  if (!times.length) return "oldest age Unknown";
  return "oldest " + durationLabelFromMs(Date.now() - Math.min.apply(null, times)) + " ago";
}

function overviewFirstRun(home) {
  const unwrapped = unprotectedHarnesses(home);
  const detectedHarnesses = Array.isArray(unwrapped) ? unwrapped : [];
  const reason = !Array.isArray(unwrapped)
    ? "Unprotected-harness list was not served"
    : detectedHarnesses.length
    ? String(detectedHarnesses.length) + " agent harness" + (detectedHarnesses.length === 1 ? "" : "es") + " detected, none protected"
    : "No harness was detected";
  return '<section class="overview-empty" data-overview-first-run="1">' +
    '<h2>No agents protected yet</h2>' +
    '<p>' + escHtml(sentenceCase(reason) + ". Evidence read " + (loadedSourceReadAge("/api/posture/home") || "is current only after the first check") + ".") + '</p>' +
    (detectedHarnesses.length ? '<p class="muted">' + escHtml(detectedHarnesses.map(function (u) { return u.harness || "unknown harness"; }).join(", ")) + '</p>' : '') +
    '<a class="btn btn-primary" href="#agents">Protect an agent</a>' +
  '</section>';
}

function overviewDecisionRow(item) {
  const textHtml = renderTemplateHtml(item.display_template_id, item.display_template_args, item.operation_truncated);
  const agentId = item.agent_id || "";
  const createdAt = parseEvidenceTimestamp(item.created_at || "");
  const wait = Number.isFinite(createdAt) ? durationLabelFromMs(Date.now() - createdAt) + " ago" : "Unknown";
  const tier = item.tier === "tier1" ? "Tier 1" : item.tier === "tier2" ? "Tier 2" : (item.tier ? "Tier " + String(item.tier) : "Tier unknown");
  // Invariant: inline decisions are a positive Tier 2 affordance only; every other served tier stays on the full Approvals path.
  const actions = item.tier === "tier2"
    ? '<div class="actions"><button class="btn btn-sm at-approve" data-action="inbox-approve" data-item-id="' + escHtml(item.item_id) + '"' + approvalDecisionDisabled() + '>Allow once</button>' +
      '<button class="btn btn-sm" data-action="inbox-deny" data-item-id="' + escHtml(item.item_id) + '"' + approvalDecisionDisabled(item, "deny") + '>Deny</button></div>' + renderDecisionInline(item)
    : '<a class="btn btn-sm" href="#approvals" data-overview-review="' + escHtml(item.item_id) + '">Review in Approvals</a>';
  const agentCell = agentId
    ? '<a href="#agent-detail" data-action="open-agent" data-agent-id="' + escHtml(agentId) + '">' + escHtml(agentId) + '</a>'
    : '<span>agent not named</span>';
  return '<tr><td class="overview-tier"><span class="mono">' + escHtml(tier) + '</span></td><td>' + agentCell + '</td>' +
    '<td class="mono">' + (item.operation_category ? approvalOperationHtml(item) : escHtml("approval")) + '</td><td>' + textHtml + '</td><td class="mono">' + escHtml(wait) + '</td><td>' + actions + '</td></tr>';
}

function renderOverviewDecisionQueue() {
  if (!sourceLoaded(HUB + "/inbox")) {
    return '<section class="card"><div class="card-head-row"><h3>Needs your decision <span class="count-age">Not evaluated</span></h3></div>' +
      '<div class="overview-empty"><h3>Approvals Unknown</h3><p>' + escHtml(sentenceCase(overviewSourceReason(HUB + "/inbox", "approval queue"))) + '.</p><button class="btn" data-action="retry-panel" data-read="' + HUB + "/inbox" + '">Retry</button></div></section>';
  }
  if (state.inboxRedacted) {
    return '<section class="card"><div class="card-head-row"><h3>Needs your decision <span class="count-age">Unknown</span></h3></div>' +
      '<div class="overview-empty"><h3>Approvals hidden</h3><p>Approval queue is hidden until you paste the operator token. Pending count: ' + escHtml(state.inboxRedactedCount) + '.</p><a class="btn" href="#approvals">Open Approvals</a></div></section>';
  }
  const all = heldApprovalItems(null).slice().sort(function (a, b) {
    return (parseEvidenceTimestamp(a.created_at || "") || 0) - (parseEvidenceTimestamp(b.created_at || "") || 0);
  });
  const shown = all.slice(0, OVERVIEW_DECISION_LIMIT);
  const evidence = approvalQueueEvidence();
  if (!all.length) {
    // The same evidence bound as Approvals prevents a full or unrecognized page from claiming an empty queue.
    if (!evidence.earned) return '<section class="card"><div class="card-head-row"><h3>Needs your decision <span class="count-age">queue read ' + escHtml(sourceReadAge(HUB + "/inbox") || "now") + '</span></h3></div>' + evidence.emptyHtml + evidence.warning + '<a class="btn" href="#approvals">Open Approvals</a></section>';
    return '<section class="card compact-decision-card"><div class="card-head-row"><h3>Needs your decision</h3><span class="muted">No approvals waiting · queue read ' + escHtml(sourceReadAge(HUB + "/inbox") || "now") + ' · <a href="#activity">Open Evidence</a></span></div>' + evidence.warning + '</section>';
  }
  // The card's recognized total covers only the served page, so a full page cannot present it as exact.
  return '<section class="card"><div class="card-head-row"><h3>Needs your decision <span class="count-age">showing ' + escHtml(shown.length) + ' of ' + escHtml(all.length) + (evidence.full ? '+' : '') + ' · ' + escHtml(oldestAge(all)) + '</span></h3>' +
    '<a href="#approvals">all approvals</a></div><div class="overview-table-scroll"><table class="overview-table overview-table-decisions"><thead><tr><th>Tier</th><th>Agent</th><th>Operation</th><th>Why it asked</th><th>Waiting</th><th></th></tr></thead><tbody>' +
    // Recognized rows do not account for unknown tiers, so the card must retain their separate warning.
    shown.map(overviewDecisionRow).join("") + '</tbody></table></div>' + evidence.warning + '</section>';
}

function severityClass(level) {
  const v = String(level || "info").toLowerCase();
  if (v === "critical" || v === "high" || v === "medium" || v === "low") return v;
  return "info";
}
function severityRank(level) {
  const sev = severityClass(level);
  return sev === "critical" ? 0 : sev === "high" ? 1 : sev === "medium" ? 2 : sev === "low" ? 3 : 4;
}

function agentBudgetText(agent) {
  const summary = agent && agent.budget_summary;
  // Only a completed summary with neither bucket proves that no budget was configured.
  if (!sourceLoaded(HUB + "/agents") || !summary || typeof summary !== "object" || Array.isArray(summary)) return "Budget could not be read";
  const buckets = [["daily", summary.daily], ["monthly", summary.monthly]].filter(function (entry) { return entry[1] !== undefined; });
  if (!buckets.length) return "No budget set";
  if (buckets.some(function (entry) { const bucket = entry[1]; return !bucket || !Number.isFinite(bucket.used) || !Number.isFinite(bucket.cap) || typeof bucket.unit !== "string"; })) return "Budget could not be read";
  return buckets.map(function (entry) { const bucket = entry[1]; return String(bucket.used) + " of " + String(bucket.cap) + " " + bucket.unit + " " + entry[0]; }).join(" · ");
}

function agentStateChip(agent) {
  const lifecycle = agentLifecycle(agent);
  return overviewChip(lifecycle.tone, lifecycle.label.toUpperCase());
}

function agentVerdictChip(verdict) {
  // The good tone is read from the verdict alone, so a word can never carry a green the verdict did not earn.
  return overviewChip(verdict.green ? "good" : verdict.word === "NOT PROTECTED" ? "bad" : "unknown", verdict.word);
}
function agentEnforcementChip(agent) { return agentVerdictChip(agentVerdictNow(agent)); }
// The chip and its reason come from one verdict, so the word and the sentence describe the same instant.
function agentEnforcementCell(agent) {
  const verdict = agentVerdictNow(agent);
  return agentVerdictChip(verdict) + ' <div class="cell-sub muted">' + agentVerdictSentenceHtml(verdict) + '</div>';
}

function formatOwnerCellHtml(owner) {
  if (!owner) return escHtml("No owner set");
  if (/^[0-9a-f]{32}$/.test(owner)) {
    return '<span class="mono" title="' + escHtml(owner) + '">' + escHtml(owner.slice(0, 8) + "…" + owner.slice(-4)) + '</span>';
  }
  return escHtml(owner);
}

function latestAgentActivityText(agent) {
  const candidates = [];
  const pushIso = function (iso) {
    const ms = iso ? parseEvidenceTimestamp(iso) : NaN;
    if (Number.isFinite(ms)) candidates.push(ms);
  };
  pushIso(agent && agent.last_activity_at);
  const verdict = agentVerdictNow(agent);
  if (verdict && Number.isFinite(verdict.evidenceAt)) pushIso(new Date(verdict.evidenceAt).toISOString());
  const home = state.posture && state.posture.home;
  const pRow = home && agent ? postureEvidenceByAgent(home)[agent.agent_id] : null;
  if (pRow && pRow.enforcement_reason === "no_recent_evidence") {
    pushIso(pRow.last_enforcement_evidence_at);
    if (home && home.castle_wall && home.castle_wall.agent_evidence && (home.agents || []).length === 1 && home.agents[0] && home.agents[0].agent_id === agent.agent_id) {
      pushIso(home.castle_wall.agent_evidence.captured_at);
    }
  }
  const memRows = state.evidence && state.evidence.hermesMemory && state.evidence.hermesMemory.view && state.evidence.hermesMemory.view.rows;
  if (Array.isArray(memRows) && agent) {
    memRows.forEach(function (r) {
      if (r && (r.agent_id === agent.agent_id || (agent.harness === "hermes" && String(r.agent_id || "").indexOf("hermes") >= 0))) {
        pushIso(r.timestamp);
      }
    });
  }
  if (!candidates.length) return "no activity reported";
  const bestMs = Math.max.apply(null, candidates);
  return relTimeFromIso(new Date(bestMs).toISOString());
}

function renderOverviewAgentsTable(agents, limit, offset) {
  const roster = agents || state.agents;
  const pageLimit = limit || OVERVIEW_AGENT_LIMIT;
  if (!sourceLoaded(HUB + "/agents")) {
    return '<section class="card"><div class="card-head-row"><h3>Agents <span class="count-age">Not evaluated</span></h3></div><div class="overview-empty"><h3>Agent roster Unknown</h3><p>' + escHtml(overviewSourceReason(HUB + "/agents", "agent roster")) + '.</p><button class="btn" data-action="retry-panel" data-read="' + HUB + "/agents" + '">Retry</button></div></section>';
  }
  const home = sourceLoaded("/api/posture/home") && state.posture.home;
  const detectedRaw = home ? unprotectedHarnesses(home) : null;
  const filterStatus = state.route === "agents" && state.agentInventory ? state.agentInventory.status : "";
  const filterHarness = state.route === "agents" && state.agentInventory ? state.agentInventory.harness : "";
  const unwrappedList = Array.isArray(detectedRaw) ? detectedRaw.filter(function (u) {
    if (filterStatus && filterStatus !== "unknown") return false;
    if (filterHarness && u.harness !== filterHarness) return false;
    return true;
  }) : [];
  const combinedTotal = roster.length + unwrappedList.length;
  const shown = roster.slice(offset || 0, (offset || 0) + pageLimit);
  const remainingSlots = Math.max(0, pageLimit - shown.length);
  const unwrappedOffset = Math.max(0, (offset || 0) - roster.length);
  const shownUnwrapped = remainingSlots > 0 ? unwrappedList.slice(unwrappedOffset, unwrappedOffset + remainingSlots) : [];
  const enrolledRows = shown.map(function (a) {
    const template = a.channel_template_id || "No template";
    const policyAge = loadedSourceReadAge(HUB + "/policies");
    return '<tr><td><a href="#agent-detail" data-action="open-agent" data-agent-id="' + escHtml(a.agent_id) + '">' + escHtml(a.agent_id) + '</a><div class="cell-sub muted">' + formatOwnerCellHtml(a.identity_id) + ' · ' + escHtml(agentBudgetText(a)) + '</div></td>' +
      '<td>' + escHtml(a.harness || "Unknown") + '</td><td>' + escHtml(template) + '</td>' +
      '<td class="mono"><a href="#agent-detail" data-action="open-agent" data-agent-id="' + escHtml(a.agent_id) + '">View reach</a> <div class="cell-sub muted">' + escHtml((a.policy_id || "policy Unknown") + (policyAge ? " · policy read " + policyAge : "")) + '</div></td>' +
      '<td>' + agentEnforcementCell(a) + '</td><td>' + agentStateChip(a) + '</td><td class="mono muted">' + escHtml(latestAgentActivityText(a)) + '</td></tr>';
  }).join("");
  const unwrappedRows = shownUnwrapped.map(function (u) {
    const label = u.harness || "detected-harness";
    const detail = u.config_path ? '<div class="cell-sub muted mono">' + escHtml(u.config_path) + '</div>' : '';
    return '<tr data-unprotected-harness="' + escHtml(label) + '"><td><strong>' + escHtml(label) + '</strong>' + detail + '</td>' +
      '<td>' + escHtml(label) + '</td><td class="muted">Not enrolled</td>' +
      '<td class="muted">Unrestricted</td>' +
      '<td>' + overviewChip("warn", "UNPROTECTED") + ' <div class="cell-sub muted">Detected on disk. Run <code>sanctuary protect</code> to enroll.</div></td>' +
      '<td>' + overviewChip("unknown", "DETECTED") + '</td><td class="mono muted">config on disk</td></tr>';
  }).join("");
  const totalShown = shown.length + shownUnwrapped.length;
  return '<section class="card"><div class="card-head-row"><h3>Agents <span class="n">showing ' + escHtml(totalShown) + ' of ' + escHtml(combinedTotal) + ' · <a href="#agents">all agents</a></span></h3><span class="count-age">Reach (allowed of requested)' + (loadedSourceReadAge(HUB + "/policies") ? ' · policy read ' + escHtml(loadedSourceReadAge(HUB + "/policies")) : '') + '</span></div>' +
    '<div class="overview-table-scroll"><table class="overview-table overview-table-agents"><thead><tr><th>Agent</th><th>Harness</th><th>Policy template</th><th>Reach (allowed of requested)</th><th>Enforcement</th><th>State</th><th>Last activity</th></tr></thead><tbody>' + enrolledRows + unwrappedRows + '</tbody></table></div></section>';
}`;
