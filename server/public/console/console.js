/**
 * Sanctuary Operator Console v1.0 -- Client JS
 *
 * Vanilla JS router + view renderers + API client + SSE subscriber.
 * No framework. No external CDN imports. Zero external resource fetches.
 *
 * WP-MVP-2: Key 4 Console.
 *
 */

/* global document, window, fetch, EventSource, FormData, JSON, alert, confirm */

(function () {
  "use strict";

  // ── API paths ──────────────────────────────────────────────────────
  var API = {
    HEADER_BADGE: "/api/console/header/badge",
    AGENT_LIST: "/api/console/agents",
    POLICY_TEMPLATES: "/api/console/policy/templates",
    POLICY_COMPILE: "/api/console/policy/compile",
    AUDIT_EVENTS: "/api/console/audit/events",
    EVENTS: "/api/console/events",
    TEMPLATES_LIST: "/api/templates",
    TEMPLATE_DETAIL: "/api/templates/",
    TEMPLATE_INIT: "/api/templates/",
  };

  // ── Helpers ────────────────────────────────────────────────────────

  function qs(sel, root) { return (root || document).querySelector(sel); }
  function qsa(sel, root) { return Array.from((root || document).querySelectorAll(sel)); }

  function escapeHtml(s) {
    return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;")
      .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  }

  async function apiGet(url) {
    var resp = await fetch(url, { credentials: "include" });
    return resp.json();
  }

  async function apiPost(url, body) {
    var resp = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
      credentials: "include",
    });
    return resp.json();
  }

  // ── View Routing ───────────────────────────────────────────────────

  var currentView = "agent_roster";

  function updateNav() {
    var hash = (window.location.hash || "#agent_roster").slice(1);
    if (!["agent_roster", "policy_editor", "audit_log"].includes(hash)) hash = "agent_roster";
    currentView = hash;
    qsa(".nav-item").forEach(function (el) {
      if (el.dataset.view === hash) el.classList.add("active");
      else el.classList.remove("active");
    });
    qsa(".view-panel").forEach(function (s) {
      s.style.display = s.dataset.view === hash ? "" : "none";
    });
    loadView(hash);
  }

  window.addEventListener("hashchange", updateNav);

  // ── Header ─────────────────────────────────────────────────────────

  async function loadHeader() {
    try {
      var res = await apiGet(API.HEADER_BADGE);
      if (res.ok && res.data) {
        var d = res.data;
        qs("#header-peer-count").textContent = (d.federation_peer_count || 0) + " peers";
      }
    } catch (e) { /* offline fallback */ }
  }

  // ── Agent Roster View ──────────────────────────────────────────────

  async function loadAgentRosterView() {
    var res = await apiGet(API.AGENT_LIST);
    if (!res.ok) return;
    var d = res.data;
    var tbody = qs("#agent-table tbody");
    tbody.innerHTML = "";
    var empty = qs("#agent-empty");

    if (!d.agents || d.agents.length === 0) {
      empty.style.display = "";
      return;
    }
    empty.style.display = "none";

    d.agents.forEach(function (a) {
      var tr = document.createElement("tr");
      tr.innerHTML = "<td>" + escapeHtml(a.agent_id) + "</td>"
        + "<td>" + escapeHtml(a.tier) + "</td>"
        + "<td>" + escapeHtml(a.harness_id) + "</td>"
        + "<td>" + escapeHtml(a.model_provider + "/" + a.model_id) + "</td>"
        + "<td>v" + a.policy_version + "</td>";
      tbody.appendChild(tr);
    });
  }

  // ── Policy Editor View ─────────────────────────────────────────────

  async function loadPolicyEditorView() {
    var res = await apiGet(API.POLICY_TEMPLATES);
    if (!res.ok) return;
    var templates = res.data.templates || [];
    var select = qs("#policy-template-select");
    select.innerHTML = "";
    templates.forEach(function (t) {
      var opt = document.createElement("option");
      opt.value = t.id;
      opt.textContent = t.label;
      select.appendChild(opt);
    });

    var list = qs("#policy-template-list");
    list.innerHTML = "";
    templates.forEach(function (t) {
      var li = document.createElement("li");
      li.innerHTML = "<strong>" + escapeHtml(t.label) + "</strong> (<code>" + escapeHtml(t.id) + "</code>): " + escapeHtml(t.description);
      list.appendChild(li);
    });
  }

  // ── Audit Log View ─────────────────────────────────────────────────

  async function loadAuditLogView() {
    var filterSelect = qs("#audit-filter");
    var selected = Array.from(filterSelect.selectedOptions).map(function (o) { return o.value; });
    var url = API.AUDIT_EVENTS;
    if (selected.length > 0) url += "?filters=" + encodeURIComponent(selected.join(","));

    var res = await apiGet(url);
    if (!res.ok) return;
    var d = res.data;
    var tbody = qs("#audit-table tbody");
    tbody.innerHTML = "";
    (d.events || []).forEach(function (e) {
      var tr = document.createElement("tr");
      tr.style.cursor = "pointer";
      tr.innerHTML = "<td><code>" + escapeHtml((e.event_id || "").slice(0, 12)) + "...</code></td>"
        + "<td>" + escapeHtml(e.event_type) + "</td>"
        + "<td><code>" + escapeHtml((e.emitter_node || "").slice(0, 12)) + "...</code></td>"
        + "<td>" + escapeHtml(e.emitted_at) + "</td>"
        + "<td>" + escapeHtml(e.payload_preview) + "</td>";
      tr.addEventListener("click", function () {
        qs("#envelope-json").textContent = e.envelope_json || "{}";
        qs("#envelope-dialog").showModal();
      });
      tbody.appendChild(tr);
    });
  }

  // ── Template Picker + Scaffold Flow ─────────────────────────────────

  var scaffoldTemplateName = null;

  async function openTemplatePicker() {
    var dialog = qs("#template-picker-dialog");
    var step1 = qs("#template-picker-step-1");
    var step2 = qs("#template-picker-step-2");
    var cardList = qs("#template-card-list");
    var resultBox = qs("#scaffold-result");

    // Reset to step 1
    step1.style.display = "";
    step2.style.display = "none";
    resultBox.style.display = "none";
    cardList.innerHTML = '<p class="empty-state">Loading templates...</p>';

    dialog.showModal();

    try {
      var res = await apiGet(API.TEMPLATES_LIST);
      var templates = (res && res.templates) || [];
      cardList.innerHTML = "";
      templates.forEach(function (t) {
        var card = document.createElement("div");
        card.className = "template-card";
        card.innerHTML = "<strong>" + escapeHtml(t.metadata.name) + "</strong>"
          + "<br/><small>" + escapeHtml(t.metadata.description) + "</small>"
          + "<br/><span class='badge badge-local'>" + escapeHtml(t.metadata.channel) + "</span>"
          + " <span class='badge badge-local'>Tier " + escapeHtml(t.metadata.tier) + "</span>";
        card.style.cursor = "pointer";
        card.addEventListener("click", function () {
          selectTemplate(t.metadata.name);
        });
        cardList.appendChild(card);
      });
    } catch (e) {
      cardList.innerHTML = '<p class="empty-state">Failed to load templates.</p>';
    }
  }

  async function selectTemplate(name) {
    scaffoldTemplateName = name;
    var step1 = qs("#template-picker-step-1");
    var step2 = qs("#template-picker-step-2");
    var resultBox = qs("#scaffold-result");
    resultBox.style.display = "none";

    qs("#scaffold-template-title").textContent = "Scaffold: " + name;
    step1.style.display = "none";
    step2.style.display = "";

    // Fetch template details for policy preview + egress
    try {
      var res = await apiGet(API.TEMPLATE_DETAIL + encodeURIComponent(name));
      if (res && res.metadata) {
        var preview = qs("#scaffold-policy-preview");
        preview.textContent = "Channel: " + res.metadata.channel
          + "\nTier: " + res.metadata.tier
          + "\n\n" + (res.onboarding || "").slice(0, 500);

        // Default model provider; channel-shape archetypes do not prescribe one.
        var provSelect = qs('#scaffold-form select[name="model_provider"]');
        provSelect.value = "anthropic";
      }
    } catch (e) { /* proceed with defaults */ }

    // Reset form
    qs('#scaffold-form input[name="agent_name"]').value = "";
    qs('#scaffold-form input[name="extra_egress"]').value = "";
  }

  async function handleScaffoldSubmit(ev) {
    ev.preventDefault();
    if (!scaffoldTemplateName) return;
    var fd = new FormData(qs("#scaffold-form"));
    var agentName = fd.get("agent_name");
    var modelProvider = fd.get("model_provider");
    var extraEgress = fd.get("extra_egress");

    var body = {
      agent_name: agentName,
      model_provider: modelProvider,
    };
    if (extraEgress) {
      body.overrides = { egress_allow: [extraEgress] };
    }

    var resultBox = qs("#scaffold-result");
    try {
      var res = await apiPost(
        API.TEMPLATE_INIT + encodeURIComponent(scaffoldTemplateName) + "/init",
        body
      );
      if (res.agent_id) {
        resultBox.style.display = "";
        resultBox.textContent = "Agent \"" + res.agent_id + "\" scaffolded successfully. "
          + "Policy v" + res.policy_version + " pinned. "
          + "Event: " + res.signed_event_id;
        // Refresh agent roster after scaffold
        loadAgentRosterView();
      } else {
        resultBox.style.display = "";
        resultBox.textContent = "Error: " + (res.message || res.error || "Unknown error");
      }
    } catch (e) {
      resultBox.style.display = "";
      resultBox.textContent = "Error: " + (e.message || "Request failed");
    }
  }

  // ── View Router ────────────────────────────────────────────────────

  function loadView(view) {
    switch (view) {
      case "agent_roster": loadAgentRosterView(); break;
      case "policy_editor": loadPolicyEditorView(); break;
      case "audit_log": loadAuditLogView(); break;
    }
  }

  // ── Form Handlers ──────────────────────────────────────────────────

  document.addEventListener("DOMContentLoaded", function () {
    // Policy form
    var pf = qs("#policy-form");
    if (pf) pf.addEventListener("submit", function (ev) {
      ev.preventDefault();
      var fd = new FormData(pf);
      var scopeStr = fd.get("scope_json");
      var scope;
      if (scopeStr) {
        try { scope = JSON.parse(scopeStr); } catch (_) {
          alert("Scope must be valid JSON or empty."); return;
        }
      }
      apiPost(API.POLICY_COMPILE, {
        agent_id: fd.get("agent_id"),
        counterparty: fd.get("counterparty"),
        channel_template_id: fd.get("channel_template_id"),
        scope: scope,
      }).then(function (r) {
        var box = qs("#policy-result");
        if (r.ok) {
          box.style.display = "";
          box.textContent = "Policy v" + r.data.policy_version + " pinned. " + r.data.source_english;
        } else {
          box.style.display = "";
          box.textContent = "Error: " + (r.detail || r.error);
        }
      });
    });

    // Audit refresh
    var ar = qs("#audit-refresh");
    if (ar) ar.addEventListener("click", loadAuditLogView);

    // Envelope dialog close
    var ec = qs("#envelope-close");
    if (ec) ec.addEventListener("click", function () {
      qs("#envelope-dialog").close();
    });

    // Template picker: "Add Agent" button
    var addAgentBtn = qs("#add-agent-btn");
    if (addAgentBtn) addAgentBtn.addEventListener("click", openTemplatePicker);

    // Template picker: close button
    var tpc = qs("#template-picker-close");
    if (tpc) tpc.addEventListener("click", function () {
      qs("#template-picker-dialog").close();
    });

    // Template picker: back button
    var sb = qs("#scaffold-back");
    if (sb) sb.addEventListener("click", function () {
      qs("#template-picker-step-1").style.display = "";
      qs("#template-picker-step-2").style.display = "none";
    });

    // Template picker: scaffold form submit
    var sf = qs("#scaffold-form");
    if (sf) sf.addEventListener("submit", handleScaffoldSubmit);

    // ── SSE ─────────────────────────────────────────────────────────
    try {
      var es = new EventSource(API.EVENTS);
      es.addEventListener("hydrate", function (e) {
        try {
          var data = JSON.parse(e.data);
          if (data.header) {
            var h = data.header;
            qs("#header-peer-count").textContent = (h.federation_peer_count || 0) + " peers";
          }
        } catch (_) {}
      });
      es.addEventListener("message", function (e) {
        try {
          var evt = JSON.parse(e.data);
          if (evt.kind === "header") loadHeader();
          if (evt.kind === currentView) loadView(currentView);
          if (evt.kind === "audit_event" && currentView === "audit_log") loadAuditLogView();
        } catch (_) {}
      });
      es.addEventListener("error", function () { /* browser auto-retries */ });
    } catch (_) { /* older runtime */ }

    // Init
    loadHeader();
    updateNav();
  });

})();
