/** Read-only Hermes evidence section, joined into the unified console script. */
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
function renderHermesMemoryEvidenceSection() {
  const view = state.evidence.hermesMemory.view;
  const retry = '<button class="btn" data-action="retry-source" data-source="/api/posture/hermes-memory">Retry</button>';
  const title = '<section class="card hermes-memory-evidence"><h2>Hermes memory</h2>';
  if (!sourceLoaded("/api/posture/hermes-memory") || !view || view.status !== "available") {
    const hermesReasons = {
      no_memory_vault: "Hermes memory vault is not configured or not found on this host.",
      custody_unavailable: "Hermes memory vault custody is locked or unavailable.",
      invalid_vault_path: "Hermes memory vault path could not be validated.",
      vault_read_failed: "Hermes memory evidence could not be read."
    };
    const reasonText = view && typeof view.reason === "string" && Object.prototype.hasOwnProperty.call(hermesReasons, view.reason)
      ? hermesReasons[view.reason]
      : "Hermes memory evidence has not loaded. An operator credential may be required.";
    return title + '<div class="evidence-integrity unknown"><strong>Not available</strong><p>' +
      escHtml(reasonText) + '</p>' + retry + '</div></section>';
  }
  const clean = view.chain_verdict === "verified" && view.integrity_findings_count === 0;
  const badge = clean ? "CHAIN VERIFIED" : view.integrity_findings_count > 0 || view.chain_verdict === "findings" ? "FINDINGS" : view.chain_verdict === "verified_suffix_only" ? "QUALIFIED" : "UNKNOWN";
  const rows = Array.isArray(view.rows) ? view.rows.slice(0, 50) : []; // Same fifty-row display bound as the server contract.
  const labels = { saved: "Saved by Hermes", recalled: "Recalled by Hermes", save_refused: "Save refused", save_deleted: "Deleted by owner", save_unsettled: "Save unconfirmed" };
  const body = rows.length ? '<div class="overview-table-scroll"><table class="overview-table"><thead><tr><th>Time</th><th>Event</th><th>Agent</th><th>Passage IDs</th></tr></thead><tbody>' + rows.map(function (row) {
    // Even a malformed response cannot label an unconfirmed settlement as a saved passage.
    const confirmed = row.action === "saved" && row.settlement === "confirmed";
    const knownLabel = typeof row.action === "string" && Object.prototype.hasOwnProperty.call(labels, row.action) ? labels[row.action] : "Save unconfirmed";
    const label = row.action === "saved" && !confirmed ? "Save unconfirmed" : knownLabel;
    return '<tr><td>' + escHtml(row.timestamp) + '</td><td>' + renderEvidenceStatusChip(confirmed || row.action === "recalled" ? "neutral" : "unknown", label) +
      '</td><td>Hermes<small>' + escHtml(row.agent_id) + '</small></td><td>' + escHtml((row.passage_ids || []).join(", ")) + '</td></tr>';
  }).join("") + '</tbody></table></div>' : '<p>' + (clean ? "No Hermes memory saves or recalls recorded" : "Verification is incomplete; memory activity is unknown.") + '</p>';
  return title + renderEvidenceStatusChip(clean ? "good" : "unknown", badge) + body +
    (view.truncated ? '<p>Showing the newest 50 events.</p>' : '') + retry + '</section>';
}
`;
