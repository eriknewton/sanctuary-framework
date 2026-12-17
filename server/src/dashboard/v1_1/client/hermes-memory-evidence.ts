/** Read-only Agent Memory evidence section, joined into the unified console script. */
export const script = String.raw`
let hermesMemoryManualRetry = false;
async function fetchHermesMemoryEvidence(deadlineAt) {
  const retry = hermesMemoryManualRetry;
  hermesMemoryManualRetry = false;
  const headers = TOKEN ? { Authorization: "Bearer " + TOKEN } : {};
  try {
    const res = await readResponse(credentialedReadUrl("/api/posture/hermes-memory?_t=" + Date.now() + (retry ? "&retry=1" : ""), "GET"),
      { headers: headers, cache: "no-store" }, deadlineAt === undefined ? undefined : Math.max(0, deadlineAt - Date.now()));
    const body = await res.json();
    state.evidence.hermesMemory.view = res.ok ? body : null;
  } catch (error) {
    if (error && error.supersededByRefresh === true) return;
    state.evidence.hermesMemory.view = null;
  }
}

function memoryPassageCacheKey(fortressId, agentId, passageId) {
  return (fortressId || "") + "|" + (agentId || "") + "|" + (passageId || "");
}

async function fetchHermesMemoryPassage(fortressId, agentId, passageId) {
  if (!fortressId || !agentId || !passageId) return;
  const cache = state.evidence.hermesMemory.passageCache;
  const key = memoryPassageCacheKey(fortressId, agentId, passageId);
  if (cache[key] && (cache[key].loading || cache[key].status === "present" || cache[key].status === "absent")) return;
  cache[key] = { loading: true };
  renderMain();
  if (!TOKEN) {
    cache[key] = { status: "unavailable", reason: "operator_token_required" };
    if (state.route === "activity") renderMain();
    return;
  }
  const headers = { Authorization: "Bearer " + TOKEN };
  try {
    const qs = "fortress_id=" + encodeURIComponent(fortressId) + "&agent_id=" + encodeURIComponent(agentId || "") + "&passage_id=" + encodeURIComponent(passageId) + "&_t=" + Date.now();
    const res = await readResponse("/api/posture/hermes-memory/passage?" + qs,
      { headers: headers, cache: "no-store" }, DASHBOARD_READ_DEADLINE_MS);
    const body = await res.json();
    cache[key] = res.ok && body ? body : { status: "unavailable", reason: "read_failed" };
  } catch (_err) {
    cache[key] = { status: "unavailable", reason: "read_failed" };
  }
  if (state.route === "activity") renderMain();
}

function renderMemoryPassageInspectDrawer(row) {
  const cache = state.evidence.hermesMemory.passageCache || {};
  const pids = Array.isArray(row.passage_ids) ? row.passage_ids : [];
  const cards = pids.length ? pids.map(function (pid) {
    const item = cache[memoryPassageCacheKey(row.fortress_id, row.agent_id, pid)];
    let bodyHtml;
    if (!item || item.loading) {
      bodyHtml = '<p class="muted">Decrypting and verifying Ed25519 passage provenance...</p>';
    } else if (item.status === "present" && typeof item.text === "string") {
      const metaParts = [];
      if (item.created_at) metaParts.push("saved " + shortTime(item.created_at));
      if (typeof item.byte_length === "number") metaParts.push(item.byte_length + " bytes");
      if (Array.isArray(item.tags) && item.tags.length) metaParts.push("tags: " + item.tags.join(", "));
      bodyHtml = (metaParts.length ? '<div class="muted mono">' + escHtml(metaParts.join(" · ")) + '</div>' : '') +
        '<div class="memory-passage-text">' + escHtml(item.text) + '</div>';
    } else if (item.status === "absent") {
      bodyHtml = '<p class="muted">This passage was deleted by the owner and is no longer stored in the vault.</p>';
    } else if (item.reason === "operator_token_required") {
      bodyHtml = '<p class="muted">Operator token required to decrypt stored memory passages. <button type="button" class="btn btn-sm" data-action="operator-token-open">Paste operator token</button></p>';
    } else {
      bodyHtml = '<p class="muted">Passage content unavailable (' + escHtml((item && item.reason) || "vault locked or provenance unverified") + ').</p>';
    }
    return '<div class="memory-passage-card"><div class="mono muted">Passage ID: ' + escHtml(pid) + '</div>' + bodyHtml + '</div>';
  }).join("") : (row.action === "recalled" ? '<p class="muted">Recall search returned 0 matching passages.</p>' : '<p class="muted">No stored passage IDs recorded on this event.</p>');
  return '<tr class="memory-inspect-row"><td colspan="4"><div class="memory-inspect-box">' +
    '<div class="muted"><strong>Settlement:</strong> ' + escHtml(row.settlement || "unknown") +
      ' · <strong>Vault:</strong> <span class="mono">' + escHtml(row.fortress_id || "unknown") + '</span>' +
      (row.entry_id ? ' · <strong>Audit entry:</strong> <span class="mono">' + escHtml(row.entry_id) + '</span>' : '') + '</div>' +
    cards +
  '</div></td></tr>';
}

function renderHermesMemoryEvidenceSection() {
  const view = state.evidence.hermesMemory.view;
  const retry = '<button class="btn" data-action="retry-source" data-source="/api/posture/hermes-memory">Retry</button>';
  const title = '<section class="card hermes-memory-evidence"><div class="card-head-row"><h2>Agent Memory</h2></div><p class="muted">Durable memory saves and recalls governed by your local encrypted memory vault. Click Inspect on any event to view the verified passage.</p>';
  if (!sourceLoaded("/api/posture/hermes-memory") || !view || view.status !== "available") {
    const hermesReasons = {
      no_memory_vault: "No governed agent memory vault was found on this host.",
      custody_unavailable: "Agent memory vault custody is locked or unavailable.",
      invalid_vault_path: "Agent memory vault path could not be validated.",
      vault_read_failed: "Agent memory evidence could not be read."
    };
    const reasonText = view && typeof view.reason === "string" && Object.prototype.hasOwnProperty.call(hermesReasons, view.reason)
      ? hermesReasons[view.reason]
      : "Agent memory evidence has not loaded. An operator credential may be required.";
    return title + '<div class="evidence-integrity unknown"><strong>Not available</strong><p>' +
      escHtml(reasonText) + '</p>' + retry + '</div></section>';
  }
  const clean = view.chain_verdict === "verified" && view.integrity_findings_count === 0;
  const badge = clean ? "CHAIN VERIFIED" : view.integrity_findings_count > 0 || view.chain_verdict === "findings" ? "FINDINGS" : view.chain_verdict === "verified_suffix_only" ? "QUALIFIED" : "UNKNOWN";
  const rows = Array.isArray(view.rows) ? view.rows.slice(0, 50) : []; // Same fifty-row display bound as the server contract.
  const openRowKey = state.evidence.hermesMemory.openRowKey;
  const body = rows.length ? '<div class="overview-table-scroll"><table class="overview-table"><thead><tr><th>Time</th><th>Event</th><th>Agent</th><th></th></tr></thead><tbody>' + rows.map(function (row, idx) {
    // Even a malformed response cannot label an unconfirmed settlement as a saved passage.
    const actorName = row.agent_label || "Agent";
    const labels = {
      saved: "Saved by " + actorName,
      recalled: "Recalled by " + actorName,
      save_refused: "Save refused",
      save_deleted: "Deleted by owner",
      save_unsettled: "Save unconfirmed"
    };
    const confirmed = row.action === "saved" && row.settlement === "confirmed";
    const knownLabel = typeof row.action === "string" && Object.prototype.hasOwnProperty.call(labels, row.action) ? labels[row.action] : "Save unconfirmed";
    const label = row.action === "saved" && !confirmed ? "Save unconfirmed" : knownLabel;
    const pids = Array.isArray(row.passage_ids) ? row.passage_ids : [];
    const rowKey = (row.entry_id || row.timestamp || "") + ":" + idx;
    const isOpen = openRowKey === rowKey;
    const countNote = pids.length > 1 ? ' <span class="muted mono">(' + pids.length + ' passages)</span>' : '';
    return '<tr><td class="mono">' + escHtml(shortTime(row.timestamp) || row.timestamp) + '</td><td>' + renderEvidenceStatusChip(confirmed || row.action === "recalled" ? "neutral" : "unknown", label) + countNote +
      '</td><td>' + escHtml(actorName) + ' <small class="muted mono">' + escHtml(row.agent_id) + '</small></td>' +
      '<td class="actions"><button type="button" class="btn btn-sm" data-action="toggle-memory-inspect" data-row-key="' + escHtml(rowKey) + '" data-fortress-id="' + escHtml(row.fortress_id || "") + '" data-agent-id="' + escHtml(row.agent_id || "") + '" data-passage-ids="' + escHtml(pids.join(",")) + '" aria-expanded="' + (isOpen ? "true" : "false") + '">' + (isOpen ? "Hide" : "Inspect") + '</button></td></tr>' +
      (isOpen ? renderMemoryPassageInspectDrawer(row) : '');
  }).join("") + '</tbody></table></div>' : '<p>' + (clean ? "No agent memory saves or recalls recorded yet." : "Verification is incomplete; memory activity is unknown.") + '</p>';
  return title + renderEvidenceStatusChip(clean ? "good" : "unknown", badge) + body +
    (view.truncated ? '<p>Showing the newest 50 events.</p>' : '') + retry + '</section>';
}
`;
