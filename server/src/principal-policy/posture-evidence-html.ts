/**
 * Sovereignty Posture Dashboard - Evidence View HTML (Phase 2, design section 2.5).
 *
 * Renders a filterable audit-entry table at `/posture/evidence`, composing the
 * existing `AuditLog.query()` output (entries + integrity_findings) into a
 * human-readable, operator-gated view.  This is the "third IA level" the Phase 1
 * design promised: two clicks from the posture home to the individual signed
 * entries that back every claim on the board.
 *
 * HONESTY CONTRACT (#617/#634, mandatory across all posture surfaces):
 *   - `integrity_findings` are surfaced ON-VIEW, prominently.  A fortress with
 *     chain findings never renders a clean/green evidence banner.
 *   - A log with zero entries is "no audit entries found" (neutral), never a
 *     fabricated "all clear".
 *   - Timestamps, operation names, layers, and detail values are HTML-escaped
 *     before insertion; no field value from audit content can inject markup.
 *   - Filter parameters (agent, since, operation class, result) pass through to
 *     `AuditLog.query()` verbatim; no new backend query logic is added.
 *
 * Auth: served behind the SAME `checkAuth` gate as `/posture/agent/:id` and
 * `/api/posture/*` - the dashboard runs the gate before dispatch.  The audit log
 * is the operator's own data, but it MUST be operator-gated (never exposed
 * unauthenticated, never to a non-operator, never cross-tenant).
 *
 * Returns a string so the dashboard can serve it directly, mirroring
 * `renderPostureAgentHTML`.
 */

import { MEMORY_SAVE_INTENT_OPERATIONS } from "./types.js";
import {
  CONSOLE_FONT_FACE_CSS,
  POSTURE_ROOT_TOKENS_CSS,
  STATUS_PILL_CSS,
  THEME_BOOTSTRAP_SCRIPT,
} from "./posture-html-shared.js";
import { LEGACY_LAYER_NAMES } from "../dashboard/legacy-layer-names.js";

export function renderPostureEvidenceHTML(): string {
  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Sanctuary - Audit evidence</title>
<script>${THEME_BOOTSTRAP_SCRIPT}</script>
<style>
  ${CONSOLE_FONT_FACE_CSS}
  ${POSTURE_ROOT_TOKENS_CSS}
  * { box-sizing: border-box; }
  html { color-scheme: light; }
  html[data-theme="dark"] { color-scheme: dark; }
  body {
    margin: 0; background: var(--paper); color: var(--ink);
    font: 14px/1.5 var(--sans);
  }
  header { padding: 16px 24px; border-bottom: 1px solid var(--rule); }
  h1 { font-size: 16px; margin: 0; font-weight: 600; letter-spacing: .2px; }
  .sub { color: var(--ink-3); font-size: 12px; margin-top: 2px; }
  .back { display: inline-block; margin-top: 6px; font-size: 12px; }
  main { padding: 20px 24px; max-width: 1200px; margin: 0 auto; }
  ${STATUS_PILL_CSS}
  section { margin-bottom: 24px; }
  section > h2 {
    font-size: 13px; text-transform: uppercase; letter-spacing: .5px;
    color: var(--ink-3); margin: 0 0 10px;
  }
  .panel {
    background: var(--surface); border: 1px solid var(--rule);
    border-radius: 10px; padding: 16px;
  }
  a { color: var(--indigo); text-decoration: none; }
  a:hover { text-decoration: underline; }
  .empty { color: var(--ink-3); font-style: italic; }
  .err { color: var(--rust); }
  code {
    background: var(--surface-2); padding: 1px 5px; border-radius: 4px;
    font-family: var(--mono); font-size: 12px;
  }
  .findings-banner {
    background: var(--rust-bg); border: 1px solid var(--rust);
    border-radius: 8px; padding: 12px 16px; margin-bottom: 16px;
    color: var(--rust);
  }
  .findings-banner h3 { margin: 0 0 8px; font-size: 13px; }
  .finding-item { font-size: 12px; margin: 4px 0; font-family: var(--mono); }
  .filters {
    display: flex; flex-wrap: wrap; gap: 8px; margin-bottom: 16px;
    align-items: flex-end;
  }
  .filter-group { display: flex; flex-direction: column; gap: 4px; }
  .filter-group label { font-size: 11px; color: var(--ink-3); text-transform: uppercase; letter-spacing: .3px; }
  .filter-group input, .filter-group select {
    background: var(--surface-2); border: 1px solid var(--ink-3); color: var(--ink);
    padding: 5px 8px; border-radius: 6px; font-size: 13px; min-width: 140px;
  }
  .filter-group input:focus, .filter-group select:focus {
    outline: 2px solid var(--indigo); outline-offset: 1px;
  }
  button.apply {
    padding: 6px 14px; background: var(--indigo); color: var(--paper);
    border: none; border-radius: 6px; font-size: 13px; font-weight: 600;
    cursor: pointer; align-self: flex-end;
  }
  button.apply:hover { opacity: .9; }
  .result-meta { font-size: 12px; color: var(--ink-3); margin-bottom: 10px; }
  .result-meta .total { color: var(--ink); font-weight: 600; }
  table.entries { width: 100%; border-collapse: collapse; font-size: 12px; }
  table.entries th {
    text-align: left; color: var(--ink-3); font-weight: 600;
    font-size: 11px; text-transform: uppercase; letter-spacing: .4px;
    padding: 4px 8px; border-bottom: 1px solid var(--rule);
    white-space: nowrap;
  }
  table.entries td {
    padding: 5px 8px; border-bottom: 1px solid var(--rule); vertical-align: top;
    word-break: break-all;
  }
  table.entries tr:last-child td { border-bottom: 0; }
  table.entries tr:hover td { background: var(--surface-2); }
  .ts { white-space: nowrap; font-family: var(--mono); font-size: 11px; color: var(--ink-3); }
  .op { font-family: var(--mono); }
  .details-toggle { cursor: pointer; color: var(--indigo); font-size: 11px; user-select: none; }
  .details-block {
    display: none; margin-top: 4px; background: var(--paper); border: 1px solid var(--rule);
    border-radius: 4px; padding: 6px 8px; font-family: var(--mono); font-size: 11px;
    white-space: pre-wrap; word-break: break-all; color: var(--ink-3); max-width: 480px;
  }
  .footer {
    margin: 24px 0 8px; padding: 14px 16px; background: var(--surface-2);
    border: 1px solid var(--rule); border-radius: 10px;
    color: var(--ink-3); font-size: 12px;
  }
  .footer strong { color: var(--ink); }
</style>
</head>
<body>
<header>
  <h1>Sanctuary - Audit evidence</h1>
  <div class="sub" id="origin">Loading...</div>
  <a class="back" href="/posture">&larr; Back to posture home</a>
</header>
<main>
  <section>
    <h2>Filters</h2>
    <div class="panel">
      <div class="filters">
        <div class="filter-group">
          <label>Agent / identity</label>
          <input id="f-agent" type="text" placeholder="any" />
        </div>
        <div class="filter-group">
          <label>Since (ISO / date)</label>
          <input id="f-since" type="text" placeholder="e.g. 2026-06-01" />
        </div>
        <div class="filter-group">
          <label>Operation</label>
          <input id="f-op" type="text" placeholder="any" />
        </div>
        <div class="filter-group">
          <label>Layer</label>
          <select id="f-layer">
            <option value="">any</option>
            ${Object.entries(LEGACY_LAYER_NAMES)
              .map(([token, name]) => `<option value="${token}">${name}</option>`)
              .join("")}
          </select>
        </div>
        <div class="filter-group">
          <label>Result</label>
          <select id="f-result">
            <option value="">any</option>
            <option value="success">success</option>
            <option value="failure">failure</option>
          </select>
        </div>
        <div class="filter-group">
          <label>Limit</label>
          <select id="f-limit">
            <option value="50">50</option>
            <option value="100">100</option>
            <option value="200">200</option>
          </select>
        </div>
        <button class="apply" id="btn-apply">Apply</button>
      </div>
    </div>
  </section>

  <section>
    <h2>Chain integrity</h2>
    <div class="panel" id="integrity"><span class="empty">Loading...</span></div>
  </section>

  <section>
    <h2>Hermes memory</h2>
    <div class="panel" id="hermes-memory-panel"><span class="empty">Loading...</span></div>
  </section>

  <section>
    <h2>Entries</h2>
    <div class="panel" id="entries-panel"><span class="empty">Loading...</span></div>
  </section>

  <div class="footer">
    <strong>Evidence-based, never fake green.</strong>
    This view reads the encrypted, tamper-evident audit chain directly. Chain
    integrity findings are surfaced prominently - a fortress with findings never
    shows a green banner. All field values are HTML-escaped; no audit content can
    inject markup. Filters pass through to the same
    <code>AuditLog.query()</code> the rest of the posture surface uses; no
    additional query logic is added here.
  </div>
</main>

<script>
(function () {
  "use strict";

  // Same auth model as the rest of the dashboard: loopback auto-auth or a
  // bearer token the operator pasted.  We send credentials: same-origin so
  // the session cookie rides along; if a token is in the URL hash we use it.
  var tokenMatch = /[#&]token=([^&]+)/.exec(location.hash);
  var token = tokenMatch ? decodeURIComponent(tokenMatch[1]) : null;

  function api(path) {
    var opts = { credentials: "same-origin", headers: {} };
    if (token) opts.headers["Authorization"] = "Bearer " + token;
    return fetch(path, opts).then(function (r) {
      if (!r.ok) {
        return r.json().then(function (body) {
          var err = new Error(body.reason || body.error || (path + " -> " + r.status));
          err.status = r.status;
          throw err;
        }).catch(function (e) {
          if (e.status) throw e;
          throw new Error(path + " -> " + r.status);
        });
      }
      return r.json();
    });
  }

  // HTML-escape: ALL audit field values pass through this before being inserted
  // into the DOM.  Audit content is operator-controlled but can contain arbitrary
  // strings; we must never trust it as markup.
  function esc(s) {
    return String(s == null ? "" : s).replace(/[&<>"']/g, function (c) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c];
    });
  }

  // Safely JSON-stringify an arbitrary value so it can be dropped into a
  // <pre> / code block (the result is STILL HTML-escaped before insertion).
  function safeJson(v) {
    try { return JSON.stringify(v, null, 2); } catch { return String(v); }
  }

  var LEGACY_LAYER_NAMES = ${JSON.stringify(LEGACY_LAYER_NAMES)};
  function layerPill(layer) {
    var raw = String(layer == null ? "" : layer);
    var label = Object.prototype.hasOwnProperty.call(LEGACY_LAYER_NAMES, raw)
      ? LEGACY_LAYER_NAMES[raw]
      : null;
    return '<span class="pill neutral" title="' + esc(raw) + '">' +
      esc(label || raw) + "</span>";
  }

  function resultPill(result, entry, entries) {
    if (entry && ${JSON.stringify(MEMORY_SAVE_INTENT_OPERATIONS)}.includes(entry.operation)) {
      // Intent operations must match MEMORY_SAVE_INTENT_OPERATIONS in principal-policy/types.ts.
    // intent_audit_ref must match sdw/memory-tools.ts, agent-native/cooperative-surface.ts and dashboard/v1_1/client.ts.
      var ref = entry.details && entry.details.audit_ref;
      var recorded = typeof ref === "string" && entries.some(function (outcome) {
        return outcome.operation === entry.operation.replace(/_intent$/, "") && outcome.details && outcome.details.intent_audit_ref === ref;
      });
      return '<span class="pill neutral">' + (recorded ? "save attempted, outcome recorded separately" : "save attempted, outcome not shown on this page") + "</span>";
    }
    if (result === "success")
      return '<span class="pill green">success</span>';
    if (result === "failure")
      return '<span class="pill red">failure</span>';
    return '<span class="pill neutral">' + esc(result) + "</span>";
  }

  // HONESTY: integrity findings must be surfaced prominently.  A chain with
  // findings never renders a green banner.  A clean chain renders a neutral
  // "no findings" pill - not green, because chain integrity is only as strong
  // as the last verification pass, and absence of findings is not a proof of
  // tamper-free operation (only the full verify-chain path proves that).
  function renderIntegrity(findings) {
    var el = document.getElementById("integrity");
    if (!findings || findings.length === 0) {
      el.innerHTML =
        '<span class="pill neutral">no findings</span>' +
        '<span style="margin-left:8px;color:var(--ink-3);font-size:12px">' +
        "No chain integrity findings on this read. Absence of findings is not a " +
        "positive proof of tamper-free operation - it means the reader found no " +
        "anomalies in the entries it loaded. A full chain re-verification is " +
        "separate from this per-read check.</span>";
      return;
    }
    // Chain has findings: show them all, prominently, in red.
    var rows = findings.map(function (f) {
      var parts = [
        '<span class="pill red">' + esc(f.kind) + "</span>",
        esc(f.message)
      ];
      if (f.key) parts.push("key: <code>" + esc(f.key) + "</code>");
      if (f.sequence != null) parts.push("seq: <code>" + esc(f.sequence) + "</code>");
      if (f.expected != null) parts.push("expected: <code>" + esc(f.expected) + "</code>");
      if (f.actual != null) parts.push("actual: <code>" + esc(f.actual) + "</code>");
      return '<div class="finding-item">' + parts.join(" &nbsp; ") + "</div>";
    }).join("");
    el.innerHTML =
      '<div class="findings-banner">' +
      '<h3>Chain integrity findings (' + esc(findings.length) + ')</h3>' +
      rows +
      '<p style="margin:8px 0 0;font-size:12px">These findings indicate anomalies ' +
      "in the audit chain. The entries below may be incomplete or altered. " +
      "Do not treat the evidence view as authoritative until the chain is repaired.</p>" +
      "</div>";
  }

  // Toggle the JSON details block for one entry row.
  function toggleDetails(id) {
    var el = document.getElementById("d-" + id);
    if (!el) return;
    el.style.display = el.style.display === "block" ? "none" : "block";
  }
  // Expose globally so the onclick attribute can reach it.
  window._evToggle = toggleDetails;

  function renderEntries(data) {
    var el = document.getElementById("entries-panel");
    var entries = data.entries || [];
    var total = typeof data.total === "number" ? data.total : entries.length;
    var meta = '<div class="result-meta"><span class="total">' + esc(total) +
      "</span> entr" + (total === 1 ? "y" : "ies") +
      (entries.length < total
        ? " (showing most recent " + esc(entries.length) + ")"
        : "") + "</div>";
    if (entries.length === 0) {
      el.innerHTML = meta + '<div class="empty">No audit entries match the current filters.</div>';
      return;
    }
    var rows = entries.map(function (e, i) {
      var detailsId = "entry-" + i;
      var hasDetails = e.details && Object.keys(e.details).length > 0;
      var detailsHtml = "";
      if (hasDetails) {
        // safeJson output is itself escaped before insertion.
        detailsHtml =
          '<span class="details-toggle" onclick="window._evToggle(' + JSON.stringify(detailsId) + ')">details &darr;</span>' +
          '<div class="details-block" id="d-' + esc(detailsId) + '">' +
          esc(safeJson(e.details)) + "</div>";
      }
      return "<tr>" +
        '<td class="ts">' + esc(e.timestamp) + "</td>" +
        "<td>" + layerPill(e.layer) + "</td>" +
        '<td class="op"><code>' + esc(e.operation) + "</code></td>" +
        "<td>" + resultPill(e.result, e, entries) + "</td>" +
        '<td style="max-width:220px;word-break:break-all;font-size:11px">' +
        esc(e.identity_id) + "</td>" +
        "<td>" + detailsHtml + "</td>" +
        "</tr>";
    }).join("");
    el.innerHTML = meta +
      '<table class="entries"><thead><tr>' +
      "<th>Timestamp</th><th>Layer</th><th>Operation</th><th>Result</th>" +
      "<th>Identity</th><th>Details</th>" +
      "</tr></thead><tbody>" + rows + "</tbody></table>";
  }

  function buildQueryParams() {
    var params = new URLSearchParams();
    var agent = document.getElementById("f-agent").value.trim();
    var since = document.getElementById("f-since").value.trim();
    var op = document.getElementById("f-op").value.trim();
    var layer = document.getElementById("f-layer").value;
    var result = document.getElementById("f-result").value;
    var limit = document.getElementById("f-limit").value;
    if (agent) params.set("agent", agent);
    if (since) params.set("since", since);
    if (op) params.set("operation_type", op);
    if (layer) params.set("layer", layer);
    if (result) params.set("result", result);
    if (limit) params.set("limit", limit);
    return params.toString();
  }

  function renderHermesMemory(view) {
    var el = document.getElementById("hermes-memory-panel");
    if (!el) return;
    var retryBtn = ' <button class="apply" type="button" onclick="window._evLoadHermes(true)">Retry</button>';
    if (!view || view.status !== "available") {
      var hermesReasons = {
        no_memory_vault: "Hermes memory vault is not configured or not found on this host.",
        custody_unavailable: "Hermes memory vault custody is locked or unavailable.",
        invalid_vault_path: "Hermes memory vault path could not be validated.",
        vault_read_failed: "Hermes memory evidence could not be read."
      };
      var reasonText = view && typeof view.reason === "string" && Object.prototype.hasOwnProperty.call(hermesReasons, view.reason)
        ? hermesReasons[view.reason]
        : "Hermes memory evidence is unavailable.";
      el.innerHTML = '<strong>Not available</strong> <span class="empty">' +
        esc(reasonText) + "</span>" + retryBtn;
      return;
    }
    var clean = view.chain_verdict === "verified" && view.integrity_findings_count === 0;
    var badgeLabel = clean ? "CHAIN VERIFIED" : (view.integrity_findings_count > 0 || view.chain_verdict === "findings") ? "FINDINGS" : view.chain_verdict === "verified_suffix_only" ? "QUALIFIED" : "UNKNOWN";
    var badge = '<span class="pill ' + (clean ? "green" : "neutral") + '">' + badgeLabel + "</span>";
    var rows = Array.isArray(view.rows) ? view.rows.slice(0, 50) : [];
    if (!rows.length) {
      el.innerHTML = badge + ' <span class="empty">' + (clean ? "No Hermes memory saves or recalls recorded" : "Verification is incomplete; memory activity is unknown.") + "</span>" + retryBtn;
      return;
    }
    var labels = { saved: "Saved by Hermes", recalled: "Recalled by Hermes", save_refused: "Save refused", save_deleted: "Deleted by owner", save_unsettled: "Save unconfirmed" };
    var body = rows.map(function (row) {
      var confirmed = row.action === "saved" && row.settlement === "confirmed";
      var knownLabel = typeof row.action === "string" && Object.prototype.hasOwnProperty.call(labels, row.action) ? labels[row.action] : "Save unconfirmed";
      var label = row.action === "saved" && !confirmed ? "Save unconfirmed" : knownLabel;
      return '<tr><td class="ts">' + esc(row.timestamp) + '</td><td><span class="pill neutral">' + esc(label) +
        "</span></td><td>Hermes <code>" + esc(row.agent_id) + "</code></td><td><code>" + esc((row.passage_ids || []).join(", ")) + "</code></td></tr>";
    }).join("");
    el.innerHTML = '<div class="result-meta">' + badge + (view.truncated ? " (showing newest 50 events)" : "") + retryBtn +
      '</div><table class="entries"><thead><tr><th>Timestamp</th><th>Event</th><th>Agent</th><th>Passage IDs</th></tr></thead><tbody>' + body + "</tbody></table>";
  }

  function loadHermesMemory(retry) {
    var urlParams = new URLSearchParams(location.search);
    var qs = new URLSearchParams();
    qs.set("_t", String(Date.now()));
    if (retry) qs.set("retry", "1");
    if (urlParams.get("session")) qs.set("session", urlParams.get("session"));
    api("/api/posture/hermes-memory?" + qs.toString()).then(renderHermesMemory).catch(function () {
      renderHermesMemory(null);
    });
  }
  window._evLoadHermes = loadHermesMemory;

  function load() {
    var qs = buildQueryParams();
    var url = "/api/posture/evidence" + (qs ? "?" + qs : "");
    document.getElementById("entries-panel").innerHTML = '<span class="empty">Loading...</span>';
    document.getElementById("integrity").innerHTML = '<span class="empty">Loading...</span>';
    loadHermesMemory(false);
    api(url).then(function (data) {
      document.getElementById("origin").textContent =
        "Machine: " + esc(data.origin_machine || "") +
        " - single-machine view (federation off)";
      renderIntegrity(data.integrity_findings);
      renderEntries(data);
    }).catch(function (e) {
      var msg = e && e.message ? e.message : String(e);
      document.getElementById("integrity").innerHTML =
        '<span class="err">Could not load evidence: ' + esc(msg) + "</span>";
      document.getElementById("entries-panel").innerHTML = "";
    });
  }

  document.getElementById("btn-apply").addEventListener("click", load);

  // Pre-populate filter params from URL query string so a direct link can
  // carry filters (e.g. the posture-home story link can include an agent id).
  (function initFromURL() {
    var urlParams = new URLSearchParams(location.search);
    var agent = urlParams.get("agent");
    var since = urlParams.get("since");
    var op = urlParams.get("operation_type");
    var layer = urlParams.get("layer");
    var result = urlParams.get("result");
    var limit = urlParams.get("limit");
    if (agent) document.getElementById("f-agent").value = agent;
    if (since) document.getElementById("f-since").value = since;
    if (op) document.getElementById("f-op").value = op;
    if (layer) {
      var sel = document.getElementById("f-layer");
      for (var i = 0; i < sel.options.length; i++) {
        if (sel.options[i].value === layer) { sel.selectedIndex = i; break; }
      }
    }
    if (result) {
      var sel2 = document.getElementById("f-result");
      for (var j = 0; j < sel2.options.length; j++) {
        if (sel2.options[j].value === result) { sel2.selectedIndex = j; break; }
      }
    }
    if (limit) {
      var sel3 = document.getElementById("f-limit");
      for (var k = 0; k < sel3.options.length; k++) {
        if (sel3.options[k].value === limit) { sel3.selectedIndex = k; break; }
      }
    }
  })();

  load();
})();
</script>
</body>
</html>`;
}
