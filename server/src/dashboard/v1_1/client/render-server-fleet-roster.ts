
/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`function renderServerFleetRoster() {
  const path = "/api/fleet/roster";
  const roster = sourceLoaded(path) && state.mfp.roster;
  if (!roster) return '<section class="card" data-mfp-roster><h2>Fleet roster Unknown</h2>' + overviewChip("unknown", "UNKNOWN") + renderSourceRead(path) + '</section>';
  if (!roster.available) return '<section class="card" data-mfp-roster><h2>Fleet not configured</h2><p>The server reports no provisioned federation roster. Read ' + escHtml(sourceReadAge(path)) + '.</p><a class="btn" href="/fleet">Open Fleet Switcher</a></section>';
  const page = mfpPage(roster.nodes, "roster");
  page.total = state.mfp.totals.roster;
  const status = function (value, labels, warnings) {
    if (!Object.prototype.hasOwnProperty.call(labels, value)) return overviewChip("unknown", "UNKNOWN");
    // These are recorded federation verdicts, not fresh enforcement claims; never infer trust from reach.
    return overviewChip(value === "revoked" || value === "untrusted" ? "bad" : warnings.indexOf(value) >= 0 ? "warn" : "neutral", labels[value]);
  };
  const rows = page.rows.map(function (node) {
    // The server evaluator's false flag means this node's trust is unprovable, never proven safe.
    const trust = node.trust_evaluable === false
      ? overviewChip("warn", "NOT EVALUATED") + '<div>Trust could not be evaluated; treated as untrusted</div>'
      : status(node.trust_state, { admitted: "ADMITTED", revoked: "REVOKED", untrusted: "UNTRUSTED" }, ["revoked", "untrusted"]);
    return '<tr><td><strong>' + escHtml(node.label || node.node_id || "Unknown") + '</strong><div class="mono">' + escHtml(node.node_id || "Unknown") + '</div></td>' +
      '<td>' + trust + '</td>' +
      '<td>' + status(node.reach, { recent: "RECENT SYNC", stale: "STALE SYNC", never: "NEVER SYNCED" }, ["stale"]) + '</td>' +
      '<td>' + status(node.policy && node.policy.drift_state, { in_sync: "IN SYNC", drifted: "DRIFTED" }, ["drifted"]) + '</td>' +
      '<td>' + overviewChip("unknown", "UNKNOWN") + '</td><td class="mono">Roster read ' + escHtml(sourceReadAge(path) || "Unknown") +
      '<div>Last sync: ' + escHtml(node.last_sync_received_at ? relTimeFromIso(node.last_sync_received_at) : "Unknown") + '</div></td></tr>';
  }).join("");
  return '<section class="card" data-mfp-roster><h2>Fleet roster</h2><p>Trust, reach and policy drift are server verdicts at the roster read. Enrollment status is not served. Enrollment actions are not available in this read-only roster.</p>' +
    (!roster.nodes.length ? mfpEmpty("No machines in the roster", "The server returned 0 of 0 machines in the federation roster.", path) :
      mfpPager(page, "roster", path) + '<div class="overview-table-scroll"><table class="overview-table mfp-table"><thead><tr><th>Machine</th><th>Trust</th><th>Reach</th><th>Drift</th><th>Enrollment</th><th>Last check</th></tr></thead><tbody>' + rows + '</tbody></table></div>') + '</section>';
}

// ── Machines (slice 2b) ────────────────────────────────────────────────
// The fleet the Fleet Switcher page (/fleet) shows, inside the shell, from
// the same two reads: the machine list the operator saved in this browser,
// and each machine's unauthenticated GET /api/health liveness probe. This
// screen only reads: adding and removing machines stays on /fleet, which
// owns and writes the list. fleetMachines below is this client's one read
// of persistent browser storage, and nothing here ever writes it.
// Must match STORAGE_KEY in generateFleetSwitcherHTML
// (server/src/principal-policy/dashboard-html.ts).
const FLEET_STORAGE_KEY = "sanctuary_fleet_machines";
// Must match the Fleet Switcher's health-probe abort (3000 ms in
// generateFleetSwitcherHTML), so both views give a machine the same time to
// answer before they stop waiting.
const FLEET_PROBE_DEADLINE_SECONDS = 3;
const FLEET_PROBE_DEADLINE_MS = FLEET_PROBE_DEADLINE_SECONDS * DASHBOARD_MILLISECONDS_PER_SECOND;
// 25 probes = the visible current machine plus two dozen saved peers, which
// bounds one Check-again wave while leaving enough rows for a real small fleet.
const FLEET_PROBED_MACHINE_LIMIT = 25;
// The check age is rewritten once a second while the screen shows, so the
// age on screen is never more than one second younger than the probe round.
const FLEET_AGE_TICK_MS = DASHBOARD_MILLISECONDS_PER_SECOND;
// Named probe states. Only state_ONLINE counts toward the online numerator.
// state_UNKNOWN is no answer at all (a timeout, a refused or blocked
// connection, an answer that is not the health JSON): it is never counted
// as online and never as down, because no answer is evidence of neither.
const FLEET_PROBE = {
  CHECKING: "state_CHECKING",
  ONLINE: "state_ONLINE",
  NOT_HEALTHY: "state_NOT_HEALTHY",
  UNKNOWN: "state_UNKNOWN",
  UNPROBED: "state_UNPROBED"
};
// The Fleet Switcher's probe words in generateFleetSwitcherHTML in
// server/src/principal-policy/dashboard-html.ts must match this table's words
// for the same outcomes, so switching views does not change what the evidence means.
const FLEET_PROBE_VIEW = {
  state_CHECKING: { word: "Checking", cls: "checking" },
  state_ONLINE: { word: "Online", cls: "good" },
  state_NOT_HEALTHY: { word: "Not healthy", cls: "bad" },
  state_UNKNOWN: { word: "Unknown", cls: "unknown" },
  state_UNPROBED: { word: "Unchecked", cls: "unknown" }
};
const FLEET_ROW_UPDATE_REASON = "Unknown: this row could not be updated; use Check again.";
const FLEET_ROW_DRAW_FAILED = "One machine could not be shown; use Check again.";
const fleet = { round: 0, roundStartedAt: null, roundDone: false, probes: {}, ageTimer: null, controller: null, paintScheduled: false, machines: null, paintRows: {}, rowUpdateFailed: {} };

// Only an http or https address becomes a link or a probe target: the list
// is operator-typed text in browser storage, and a javascript: or data:
// address must never reach an href or a fetch.
function fleetHttpUrl(raw) {
  try {
    const u = new URL(String(raw));
    return u.protocol === "http:" || u.protocol === "https:" ? u : null;
  } catch (e) { return null; }
}

// The saved list, plus this machine when the list does not carry it (the
// Fleet Switcher adds it on load; this read-only screen shows it without
// writing). An unreadable or malformed list reads as empty, never as a
// failure that hides this machine.
function fleetMachines() {
  let saved = [];
  try {
    const parsed = JSON.parse(localStorage.getItem(FLEET_STORAGE_KEY) || "[]");
    if (Array.isArray(parsed)) saved = parsed;
  } catch (e) { saved = []; }
  const here = location.origin;
  const seen = {};
  const list = [];
  saved.forEach(function (m) {
    if (!m || typeof m.url !== "string" || !m.url) return;
    const web = fleetHttpUrl(m.url);
    const key = web ? web.origin : "raw:" + m.url;
    if (seen[key]) return;
    seen[key] = true;
    list.push({
      name: typeof m.name === "string" && m.name ? m.name : m.url,
      url: m.url,
      origin: web ? web.origin : null,
      probeUrl: web ? web.origin + "/api/health" : null,
      current: web ? web.origin === here : m.url === here,
      capped: false
    });
  });
  const currentIndex = list.findIndex(function (m) { return m.current; });
  if (currentIndex > 0) {
    // The local console is probed before the cap is applied; otherwise a
    // saved list could make this page skip the machine serving it.
    list.unshift(list.splice(currentIndex, 1)[0]);
  }
  // The machine serving this console is always in the list, under the name
  // the scope trigger shows for it, so the denominator never omits it.
  if (currentIndex < 0) {
    const selfUrl = fleetHttpUrl(here);
    list.unshift({ name: config.tenantName || "This machine", url: here, origin: selfUrl ? selfUrl.origin : null, probeUrl: selfUrl ? selfUrl.origin + "/api/health" : null, current: true, capped: false });
  }
  let probeSlots = 0;
  list.forEach(function (m) {
    if (!m.origin) return;
    probeSlots++;
    // The cap is enforced on web addresses only: non-web entries are never
    // probe candidates, so they cannot consume probe slots.
    m.capped = probeSlots > FLEET_PROBED_MACHINE_LIMIT;
  });
  return list;
}

// One liveness probe. It never carries the operator bearer or a cookie: a
// machine in a browser-stored list must never receive this machine's
// credential, and /api/health needs none.
async function probeFleetMachine(machine, signal) {
  if (!machine.origin || machine.capped) return machine.capped ? FLEET_PROBE.UNPROBED : FLEET_PROBE.UNKNOWN;
  try {
    const resp = await fetch(machine.probeUrl, { signal: signal, credentials: "omit", cache: "no-store", redirect: "manual" });
    // A health result is trusted only when the named web origin answered a
    // non-redirecting 2xx response. Error pages and redirects are not a
    // machine-health answer, even if their body happens to contain ok.
    if (!resp || !resp.ok || resp.redirected || resp.type === "opaqueredirect") return FLEET_PROBE.UNKNOWN;
    const body = await resp.json();
    return body && body.ok === true ? FLEET_PROBE.ONLINE : body && body.ok === false ? FLEET_PROBE.NOT_HEALTHY : FLEET_PROBE.UNKNOWN;
  } catch (e) {
    return FLEET_PROBE.UNKNOWN;
  }
}

function scheduleFleetPaint(url) {
  if (state.route !== "machines") return;
  if (url) fleet.paintRows[url] = true;
  if (fleet.paintScheduled) return;
  fleet.paintScheduled = true;
  Promise.resolve().then(function () {
    fleet.paintScheduled = false;
    if (state.route === "machines") paintMachinesScreen();
  });
}

// A probe round. A result from an older round never overwrites a newer
// one, so a slow answer cannot repaint a machine after "Check again".
async function probeFleetMachines() {
  const round = ++fleet.round;
  const machines = fleetMachines();
  if (fleet.controller) fleet.controller.abort();
  const controller = new AbortController();
  fleet.controller = controller;
  const timer = setTimeout(function () { controller.abort(); }, FLEET_PROBE_DEADLINE_MS);
  fleet.roundStartedAt = Date.now();
  fleet.roundDone = false;
  fleet.machines = machines;
  fleet.probes = {};
  fleet.paintRows = {};
  fleet.rowUpdateFailed = {};
  machines.forEach(function (m) {
    fleet.probes[m.url] = !m.origin ? FLEET_PROBE.UNKNOWN : m.capped ? FLEET_PROBE.UNPROBED : FLEET_PROBE.CHECKING;
  });
  if (state.route === "machines") renderMain();
  await Promise.all(machines.filter(function (m) { return m.origin && !m.capped; }).map(async function (m) {
    const result = await probeFleetMachine(m, controller.signal);
    if (round !== fleet.round) return;
    fleet.probes[m.url] = result;
    scheduleFleetPaint(m.url);
  }));
  clearTimeout(timer);
  if (round !== fleet.round) return;
  fleet.roundDone = true;
  if (fleet.controller === controller) fleet.controller = null;
  scheduleFleetPaint(null);
}

// The fleet count with its denominator and its check age. The age is the
// round's start, so the answers on screen are at least this old. Unknown
// and not-healthy machines are named beside the count, never folded into it.
function fleetSummary(machines) {
  const total = machines.length;
  const noun = total === 1 ? " machine" : " machines";
  if (!fleet.roundStartedAt) return { text: "Not checked yet: 0 of " + total + noun + " checked", age: "" };
  let online = 0, unknown = 0, notHealthy = 0, checking = 0, unprobed = 0, probeable = 0;
  machines.forEach(function (m) {
    if (m.origin && !m.capped) probeable++;
    const s = fleet.probes[m.url] || FLEET_PROBE.UNKNOWN;
    if (s === FLEET_PROBE.ONLINE) online++;
    else if (s === FLEET_PROBE.NOT_HEALTHY) notHealthy++;
    else if (s === FLEET_PROBE.CHECKING) checking++;
    else if (s === FLEET_PROBE.UNPROBED) unprobed++;
    else unknown++;
  });
  const parts = [online + " of " + total + noun + " online"];
  if (unprobed) {
    const cappedWebTotal = probeable + unprobed;
    const cappedNoun = cappedWebTotal === 1 ? " machine" : " machines";
    // The cap denominator counts web addresses only; non-web rows keep their
    // own Unknown reason and must not be folded into the unchecked remainder.
    parts.push((checking ? "checking " : "checked ") + probeable + " of " + cappedWebTotal + cappedNoun + " with a web address; the rest are listed unchecked");
  }
  if (checking && !unprobed) parts.push(checking + " checking");
  if (notHealthy) parts.push(notHealthy + " not healthy");
  if (unknown) parts.push(unknown + " Unknown");
  return { text: parts.join(" · "), age: "checked " + durationLabelFromMs(Date.now() - fleet.roundStartedAt) + " ago" };
}

function scheduleFleetAgeTick() {
  if (fleet.ageTimer) return;
  fleet.ageTimer = setTimeout(function () {
    fleet.ageTimer = null;
    if (state.route !== "machines") return;
    const el = document.getElementById("machines-age");
    if (el && fleet.roundStartedAt) el.textContent = "checked " + durationLabelFromMs(Date.now() - fleet.roundStartedAt) + " ago";
    scheduleFleetAgeTick();
  }, FLEET_AGE_TICK_MS);
}

function renderMachinesScreen() {
  return [
    '<section class="concierge-wrap">',
      '<div class="page-head"><div>',
        '<p class="eyebrow">Machines</p>',
        '<h1>Machines</h1>',
        '<p class="sub">The authenticated federation roster is separate from machines saved in this browser. Saved machines are checked at their host health check. Online means the host answered; it is not a statement about that machine\'s protection. Add or remove machines on the <a href="/fleet">Fleet Switcher</a>.</p>',
      '</div></div>',
      renderServerFleetRoster(),
      '<section class="card browser-machines" aria-label="Saved in this browser">',
        '<div class="card-head-row"><div><h1>Machines saved in this browser.</h1><span class="count-age" id="machines-summary"></span></div>',
        '<button type="button" class="btn" data-action="machines-recheck">Check again</button></div>',
        '<div class="machine-list" id="machines-list"></div>',
      '</section>',
    '</section>'
  ].join("");
}

function appendText(parent, text) {
  parent.appendChild(document.createTextNode(String(text)));
}

function makeTextElement(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  appendText(el, text);
  return el;
}

function machineStatus(machine) {
  return fleet.roundStartedAt ? (fleet.probes[machine.url] || FLEET_PROBE.UNKNOWN) : FLEET_PROBE.UNKNOWN;
}

function machineStatusReason(machine, status) {
  return !machine.origin
    ? "Unknown: this saved address is not a web address, so it was not linked or checked."
    : status === FLEET_PROBE.UNPROBED
      ? "Unchecked: this row is past the " + FLEET_PROBED_MACHINE_LIMIT + "-machine probe cap, so it was listed but not checked."
      : status === FLEET_PROBE.UNKNOWN
        ? "Unknown: no answer to the health check within " + FLEET_PROBE_DEADLINE_SECONDS + " seconds, or an answer that was not the health check. This is not proof the machine is down."
        : status === FLEET_PROBE.NOT_HEALTHY ? "The machine answered its health check with ok false."
        : status === FLEET_PROBE.ONLINE ? "The machine answered its health check with ok true. This says only that the host answered." : "The health check is in flight.";
}

function updateMachinesSummary(summaryEl, machines) {
  const summary = fleetSummary(machines);
  summaryEl.replaceChildren(document.createTextNode(summary.text));
  if (summary.age) {
    appendText(summaryEl, " · ");
    const age = makeTextElement("span", "", summary.age);
    age.setAttribute("id", "machines-age");
    summaryEl.appendChild(age);
  }
}

function makeMachineRow(machine, index) {
  const status = machineStatus(machine);
  const view = FLEET_PROBE_VIEW[status] || FLEET_PROBE_VIEW.state_UNKNOWN;
  const row = document.createElement("div");
  row.className = "machine-row";
  row.setAttribute("data-machine-index", String(index));
  row.setAttribute("data-machine-url", machine.url);
  const chip = document.createElement("span");
  chip.className = "state-chip " + view.cls;
  chip.setAttribute("title", machineStatusReason(machine, status));
  const mark = document.createElement("i");
  mark.setAttribute("aria-hidden", "true");
  chip.appendChild(mark);
  appendText(chip, view.word);
  row.appendChild(chip);
  const id = document.createElement("div");
  id.className = "machine-id";
  const name = makeTextElement("strong", "", machine.name);
  const address = makeTextElement("small", "mono", machine.url);
  id.appendChild(name);
  id.appendChild(address);
  if (machine.origin) id.appendChild(makeTextElement("small", "mono", "host health check"));
  row.appendChild(id);
  if (machine.current) {
    row.appendChild(makeTextElement("span", "machine-here", "This machine"));
  } else if (machine.origin) {
    const open = makeTextElement("a", "btn", "Open console");
    const parsed = fleetHttpUrl(machine.url);
    // The link uses the same parsed web address as the probe, so a loosely
    // written address cannot resolve as a path on this console.
    if (parsed) open.setAttribute("href", parsed.href);
    open.setAttribute("rel", "noopener");
    row.appendChild(open);
  } else {
    row.appendChild(makeTextElement("span", "muted", "Not a web address"));
  }
  return row;
}

function makeMachineUpdateFallbackRow(machine, index) {
  const row = document.createElement("div");
  row.className = "machine-row";
  row.setAttribute("data-machine-index", String(index));
  row.setAttribute("data-machine-url", machine.url);
  const chip = document.createElement("span");
  chip.className = "state-chip unknown";
  chip.setAttribute("title", FLEET_ROW_UPDATE_REASON);
  const mark = document.createElement("i");
  mark.setAttribute("aria-hidden", "true");
  chip.appendChild(mark);
  appendText(chip, "Unknown");
  row.appendChild(chip);
  const id = document.createElement("div");
  id.className = "machine-id";
  id.appendChild(makeTextElement("strong", "", machine.name || machine.url));
  row.appendChild(id);
  return row;
}

function guardedMachineRow(machine, index) {
  try { return makeMachineRow(machine, index); }
  catch (e) {
    fleet.rowUpdateFailed[machine.url] = true;
    try { return makeMachineUpdateFallbackRow(machine, index); }
    catch (fallbackError) {
      // A row whose fallback also fails still takes its place in the list as
      // fixed text that reads no machine field, so the list never silently
      // shows fewer machines than the summary counts; if even that fails, an
      // empty node keeps the other rows and the focus restore running.
      try {
        const placeholder = document.createElement("div");
        placeholder.className = "machine-row";
        placeholder.appendChild(makeTextElement("span", "muted", FLEET_ROW_DRAW_FAILED));
        return placeholder;
      } catch (placeholderError) {
        return document.createTextNode("");
      }
    }
  }
}

function replaceMachineWithFallback(oldRow) {
  try {
    const chip = oldRow && oldRow.querySelector(".state-chip");
    if (!chip) return;
    // Reuse the chip and its mark so a repeated row-construction failure cannot
    // leave Checking behind or discard the operator's focused link.
    chip.className = "state-chip unknown";
    chip.title = FLEET_ROW_UPDATE_REASON;
    if (chip.lastChild) chip.lastChild.textContent = "Unknown";
  } catch (e) { /* A failed in-place mark leaves the existing row; other rows and focus restore still run. */ }
}

function rebuildMachinesList(listEl, machines) {
  const frag = document.createDocumentFragment();
  machines.forEach(function (m, index) {
    frag.appendChild(guardedMachineRow(m, index));
  });
  listEl.replaceChildren(frag);
}

function paintMachinesScreen() {
  const summaryEl = document.getElementById("machines-summary");
  const listEl = document.getElementById("machines-list");
  if (!summaryEl || !listEl) return;
  const machines = fleet.roundStartedAt && fleet.machines ? fleet.machines : fleetMachines();
  updateMachinesSummary(summaryEl, machines);
  const pending = fleet.paintRows || {};
  fleet.paintRows = {};
  const focus = captureInputFocus(listEl);
  try {
    let rebuilt = false;
    Object.keys(pending).forEach(function (url) {
      let oldRow = null;
      let index = -1;
      try {
        index = machines.findIndex(function (m) { return m.url === url; });
        if (index < 0 || !listEl.querySelector) return;
        // Row lookup is by the generated numeric index; saved machine addresses
        // can contain control characters that are not safe selector text.
        oldRow = listEl.querySelector('[data-machine-index="' + index + '"]');
        if (!oldRow) {
          try { oldRow = listEl.querySelector('[data-machine-url="' + escCssAttr(machines[index].url) + '"]'); }
          catch (e) { oldRow = null; }
          if (oldRow) {
            fleet.rowUpdateFailed[url] = true;
            replaceMachineWithFallback(oldRow);
            return;
          }
        }
        if (!oldRow) {
          if (!rebuilt) {
            rebuilt = true;
            rebuildMachinesList(listEl, machines);
          }
          return;
        }
        if (fleet.rowUpdateFailed[url]) {
          replaceMachineWithFallback(oldRow);
          return;
        }
        if (oldRow && typeof oldRow.replaceWith === "function") oldRow.replaceWith(makeMachineRow(machines[index], index));
      } catch (e) {
        // A finished probe must never leave an old Checking chip behind; that
        // would claim work is still in flight after the answer arrived.
        if (index >= 0) fleet.rowUpdateFailed[url] = true;
        if (oldRow && index >= 0) replaceMachineWithFallback(oldRow);
        else if (!rebuilt) {
          rebuilt = true;
          rebuildMachinesList(listEl, machines);
        }
      }
    });
  } finally {
    // restoreInputFocus enforces the exactly-one-match rule, so a replaced
    // row can regain focus without moving the operator to a sibling control.
    restoreInputFocus(listEl, focus);
  }
}

function hydrateMachinesScreen() {
  const summaryEl = document.getElementById("machines-summary");
  const listEl = document.getElementById("machines-list");
  if (!summaryEl || !listEl) return;
  const machines = fleet.roundStartedAt && fleet.machines ? fleet.machines : fleetMachines();
  updateMachinesSummary(summaryEl, machines);
  const frag = document.createDocumentFragment();
  machines.forEach(function (m, index) {
    frag.appendChild(guardedMachineRow(m, index));
  });
  listEl.replaceChildren(frag);
}
`;
