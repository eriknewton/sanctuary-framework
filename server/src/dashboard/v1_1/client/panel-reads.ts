
/** Ordered browser-script section; joined verbatim by getClientScript. */
export const script = String.raw`// ── Hub API actions ────────────────────────────────────────────────────
// Each independent panel publishes as soon as it settles. One slow route must
// never hold Posture, or another panel, behind it. Retries select one panel.
// Two MiB covers 500 public records at roughly 4 KiB each; larger reads fail Unknown.
const MFP_BODY_BYTE_LIMIT = 2 * 1024 * 1024;
async function readMfpBody(response) {
  if (!response.body || !response.body.getReader) throw new Error("Dashboard read body unavailable");
  const reader = response.body.getReader();
  const decoder = new TextDecoder();
  let bytes = 0;
  let text = "";
  try {
    while (true) {
      const part = await reader.read();
      if (part.done) break;
      bytes += part.value.byteLength;
      // Untrusted roster, finding and policy text cannot grow the retained response beyond the fixed budget.
      if (bytes > MFP_BODY_BYTE_LIMIT) throw new Error("Dashboard read body too large");
      text += decoder.decode(part.value, { stream: true });
    }
    return JSON.parse(text + decoder.decode());
  } finally { void reader.cancel().catch(function () {}); reader.releaseLock(); }
}
async function fetchMfpRead(path, key) {
  const generation = beginMfpRead(path);
  const headers = TOKEN ? { Authorization: "Bearer " + TOKEN } : {};
  try {
    const res = await readResponse(credentialedReadUrl(path + "?_t=" + Date.now(), "GET"), { headers: headers, cache: "no-store" }, undefined, generation);
    const body = await res.json();
    // Only the newest generation may commit rows and totals; older completions have no current authority.
    if (!currentMfpRead(path, generation)) return;
    // Snapshots replace prior state; the byte cap bounds text and the record cap bounds sorting and DOM work.
    const rows = key === "roster" ? body.nodes : body.data.findings;
    state.mfp.totals[key] = rows.length;
    state.mfp[key] = key === "roster" ? { available: body.available, nodes: rows.slice(0, MFP_RECORD_LIMIT) } : rows.slice(0, MFP_RECORD_LIMIT);
  } catch (error) {
    // A superseded failure cannot clear the current snapshot or change its loaded state.
    if (!currentMfpRead(path, generation)) return;
    // The refresh that superseded this read owns the next snapshot and its selection, and already set the read state.
    if (error && error.supersededByRefresh === true) return;
    if (sourceRead(path).state !== "state_FAILED" && !sourceNotServed(path)) failSource(path, error);
    state.mfp.totals[key] = 0;
    state.mfp[key] = key === "roster" ? null : [];
    // Selection belongs to the failed snapshot; a later success must not reopen its drawer.
    if (key === "findings") state.mfp.findingId = null;
  }
}

const panelJobs = [
  { paths: [INBOX_PREFS], load: loadInboxPrefs },
  { paths: ["/api/posture/hermes-memory"], load: fetchHermesMemoryEvidence },
  { paths: ["/api/fleet/roster"], load: function () { return fetchMfpRead("/api/fleet/roster", "roster"); } },
  { paths: [HUB + "/agents"], load: async function (deadlineAt, refreshing) {
    const ar = await api("/agents", undefined, deadlineAt, refreshing);
    state.agents = ar.data.agents || [];
    state.chatActiveAgentId = state.chatActiveAgentId || (state.agents[0] ? state.agents[0].agent_id : null);
  } },
  { paths: [HUB + "/inbox"], load: async function (deadlineAt, refreshing) { const r = await api("/inbox", undefined, deadlineAt, refreshing); applyInboxPayload(r.data || {}); } },
  { paths: [HUB + "/activity"], load: async function () { const r = await api("/activity"); state.activity = r.data.entries || []; } },
  { paths: ["/api/posture/evidence"], load: async function (deadlineAt) {
    const url = evidenceReadUrl();
    const sep = url.indexOf("?") >= 0 ? "&" : "?";
    const res = await readResponse(credentialedReadUrl(url + sep + "_t=" + Date.now(), "GET"), {
      headers: Object.assign({ "Cache-Control": "no-cache", "Pragma": "no-cache" }, TOKEN ? { "Authorization": "Bearer " + TOKEN } : {}),
      cache: "no-store"
    }, deadlineAt === undefined ? undefined : Math.max(0, deadlineAt - Date.now()));
    state.evidence.view = await res.json();
  } },
  { paths: [HUB + "/policies"], load: async function () { const r = await api("/policies"); state.policies = r.data.policies || []; } },
  { paths: [HUB + "/activity?category=privacy"], load: async function () { const r = await api("/activity?category=privacy"); state.privacyEvents = r.data.entries || []; } },
  { paths: [HUB + "/activity?category=handoff"], load: async function () { const r = await api("/activity?category=handoff"); state.handoffEvents = r.data.entries || []; } },
  { paths: ["/api/sovereignty"], load: fetchSovereignty },
  { paths: ["/api/posture/home"], load: fetchPostureHome },
];
const policyPanelJob = { paths: [POLICY + "/current"], load: readPolicyView };
const pendingPanels = new Map();
function loadPanel(job, refreshing) {
  if (pendingPanels.has(job)) return pendingPanels.get(job);
  // Dependent reads share the panel's budget instead of resetting it per step.
  const deadlineAt = Date.now() + DASHBOARD_READ_DEADLINE_MS;
  // Grouped panels own their child read slots too; admission consumes each deferred catch-up exactly once.
  sourceReads.forEach(function (read, key) { if (job.paths.some(function (path) { return key === readKey(path) || key.indexOf(readKey(path) + "/") === 0; })) read.catchUp = false; });
  const pending = Promise.resolve().then(function () { return job.load(deadlineAt, refreshing); }).then(function () {
    return job.paths.some(function (path) { const read = sourceRead(path); return read && read.state === "state_LOADED"; });
  }).catch(function (error) {
    // A newer refresh owns this source; supersession is not a failed read or a backoff attempt.
    if (error && error.supersededByRefresh === true) return false;
    job.paths.forEach(function (path) { if (sourceRead(path) && sourceRead(path).state !== "state_FAILED" && sourceRead(path).state !== "state_NOT_SERVED") failSource(path, error); });
    return false;
  }).finally(function () { pendingPanels.delete(job); rerender(); scheduleCatchUpReads(); });
  pendingPanels.set(job, pending);
  return pending;
}
const trailingPanels = new Map();
function settlePanelRead(pending) {
  // Admission waits for ownership to end, even when a renderer or transport rejects.
  return Promise.resolve(pending).then(function (value) { return value; }, function () { return false; });
}
function queuePanel(job, wave, refreshing) {
  // One queued read per fixed panel coalesces bursts; every event invalidates older admitted bytes.
  job.paths.forEach(function (path) {
    sourceReads.forEach(function (read, key) {
      if (key === readKey(path) || key.indexOf(readKey(path) + "/") === 0) {
        // Decision posture reads preserve current evidence under the same expiry and deadline as steady reads.
        read.revision++; read.refreshing = !!refreshing;
        if (!refreshing || read.state !== "state_LOADED") read.state = "state_LOADING";
        read.nextReadAt = 0;
      }
    });
  });
  if (trailingPanels.has(job)) return trailingPanels.get(job);
  // A decision waits only for its own sources, so unrelated panels cannot delay the queue.
  const queued = Promise.all([settlePanelRead(pendingPanels.get(job)), settlePanelRead(wave)].concat(Array.from(sourceReads).filter(function (entry) { return job.paths.some(function (path) { return entry[0] === readKey(path) || entry[0].indexOf(readKey(path) + "/") === 0; }); }).map(function (entry) { return settlePanelRead(entry[1].transportDone); }))).then(function () {
    trailingPanels.delete(job); // An event during the new read must queue a subsequent read.
    job.paths.forEach(function (path) {
      sourceReads.forEach(function (read, key) { if (key === readKey(path) || key.indexOf(readKey(path) + "/") === 0) read.nextReadAt = 0; });
    });
    return loadPanel(job, refreshing);
  });
  trailingPanels.set(job, queued);
  return queued;
}
function orderedPanelJobs(jobs) {
  const critical = jobs.filter(function (job) { return job.load === fetchSovereignty || job.load === fetchPostureHome; });
  return critical.concat(jobs.filter(function (job) { return critical.indexOf(job) < 0; }));
}
async function fetchAll(afterMutation, selectedJobs, refreshing) {
  const jobs = selectedJobs || panelJobs.filter(function (job) { return job.load !== loadInboxPrefs; });
  const pending = orderedPanelJobs(jobs).map(function (job) { return afterMutation ? queuePanel(job, selectedJobs ? undefined : steadyRefetch, refreshing && (job.load === fetchPostureHome || job.load === fetchSovereignty)) : loadPanel(job, refreshing); });
  if (afterMutation) rerender();
  const results = await Promise.all(pending);
  return results.some(Boolean);
}
function fetchEverySource(afterMutation) {
  return fetchAll(afterMutation, panelJobs.concat([policyPanelJob]));
}
function jobsForPaths(paths) {
  return panelJobs.filter(function (job) {
    return job.paths.some(function (path) { return paths.some(function (target) { return readKey(path) === readKey(target); }); });
  });
}
function queueStreamRefresh(paths) {
  // Preserve selected expiry feedback before an invalidation removes the live row.
  if (paths.indexOf(HUB + "/inbox") >= 0) {
    const selected = state.inbox.find(function (item) { return item.item_id === state.approvals.selectedId; });
    if (approvalExpired(selected)) { expiredApprovalSelection = selected; resetApprovalConsent(); }
  }
  return fetchAll(true, jobsForPaths(paths));
}
function retryPanel(path) {
  if (path === "/api/posture/hermes-memory") hermesMemoryManualRetry = true;
  if (liveUpdatesStopped) {
    // A manual restart must reread every source before old snapshots may look current again.
    sourceReads.forEach(function (read) { read.revision++; read.state = "state_UNREAD"; read.error = null; read.failures = 0; read.nextReadAt = 0; });
    liveUpdatesStopped = false;
    pollingStarted = false;
    const pending = fetchEverySource(true);
    connectStream();
    return pending;
  }
  const source = sourceRead(path);
  if (source) source.nextReadAt = 0;
  if (readKey(path) === readKey(POLICY + "/current")) return loadPolicyView();
  const job = panelJobs.slice().reverse().find(function (candidate) {
    return candidate.paths.some(function (prefix) { return readKey(path) === readKey(prefix) || readKey(path).indexOf(readKey(prefix) + "/") === 0; });
  });
  if (job) {
    job.paths.forEach(function (prefix) { sourceReads.forEach(function (read, key) { if (key === readKey(prefix) || key.indexOf(readKey(prefix) + "/") === 0) read.nextReadAt = 0; }); });
    const result = path === "/api/posture/hermes-memory" ? queuePanel(job) : loadPanel(job); rerender(); return result;
  }
}
async function refreshPanel(path) {
  await Promise.all(Array.from(pendingPanels.values()));
  return retryPanel(path);
}

// Wave 1 (2026-06-30): the HONEST posture read. /api/sovereignty returns
// the evidence-gated Castle Wall arm-state (#828): green ONLY on a fresh
// enforcement verdict (arm_state "armed"), never on config presence. The
// seal + ambient posture render from this, so the operator never sees a
// fabricated "Protected". This endpoint lives at the server root (NOT under
// /api/hub), so it is fetched directly with the same bearer token. A read
// failure leaves state.posture.data null; the seal then reads "Unknown"
// (an honest non-green state), never "Protected".
async function fetchSovereignty(deadlineAt, refreshing) {
  try {
    const headers = { "Cache-Control": "no-cache", "Pragma": "no-cache" };
    if (TOKEN) headers["Authorization"] = "Bearer " + TOKEN;
    const res = await dashboardResponse(credentialedReadUrl("/api/sovereignty?_t=" + Date.now(), "GET"), { headers: headers, cache: "no-store" }, deadlineAt, refreshing);
    let body = null;
    try { body = await res.json(); } catch (e) { body = null; }
    if (!res.ok || !body || body.error) {
      state.posture.data = null;
      state.posture.error = (body && body.error) || ("HTTP " + res.status);
      clearSealFreshnessTimer("/api/sovereignty");
      return;
    }
    state.posture.data = body;
    state.posture.error = null;
    scheduleSealFreshnessRefresh("/api/sovereignty", deriveSealFreshness(body.live_enforcement));
  } catch (e) {
    // The refresh that superseded this read owns the next snapshot. The evidence on screen keeps its own expiry until then.
    if (e && e.supersededByRefresh === true) return;
    state.posture.data = null;
    state.posture.error = e && e.message ? e.message : String(e);
    clearSealFreshnessTimer("/api/sovereignty");
  }
}

// One-surface fold (2026-06-30): hydrate the full posture detail folded into
// this surface. Reuses the EXISTING posture data endpoints, never a duplicate:
// GET /api/posture/home (the same buildHome payload the /posture board renders -
// metric cards, today's story digest, per-agent rows). This GET is behind the
// SAME read-auth contract as the rest of the surface (the operator bearer from
// sessionStorage when set; on a local bind the server may grant a loopback read
// without a token, exactly as the other GET reads do). These are READS only; no
// approve/deny or mutation is issued here. A read failure leaves
// state.posture.home null and the Posture screen shows an honest "could not
// load" state, never fabricated data.
function evidenceExpiryAt(evidence) {
  if (!evidenceCurrent(evidence)) return null;
  const raw = evidence && evidence.last_enforcement_evidence_at;
  const timestamp = evidence && parseEvidenceTimestamp(raw);
  const windowMs = evidence && Number(evidence.freshness_window_ms);
  const flowCurrent = Number.isFinite(timestamp) && Number.isFinite(windowMs) && windowMs > 0 &&
    Date.now() >= timestamp && Date.now() - timestamp <= Math.min(windowMs, SEAL_FRESHNESS_MAX_MS);
  if (flowCurrent) return timestamp + Math.min(windowMs, SEAL_FRESHNESS_MAX_MS) + SEAL_FRESHNESS_BOUNDARY_OFFSET_MS;
  const avail = evidence && evidence.enforcement_availability;
  const availAt = avail && avail.status === "live" && typeof avail.signed_captured_at === "string" ? parseEvidenceTimestamp(avail.signed_captured_at) : NaN;
  const availWin = avail ? Number(avail.freshness_window_ms) : NaN;
  return Number.isFinite(availAt) && Number.isFinite(availWin) && availWin > 0
    ? availAt + Math.min(availWin, SEAL_FRESHNESS_MAX_MS) + SEAL_FRESHNESS_BOUNDARY_OFFSET_MS
    : null;
}
function postureHomeExpiryAt(home) {
  if (!home) return null;
  const expiries = [home.castle_wall, auditChainCheckCurrent(home.digest, home.panels?.digest) ? auditChainEvidence(home.digest) : null]
    .map(evidenceExpiryAt)
    .filter(function (at) { return typeof at === "number" && Number.isFinite(at); })
    .concat((home.agents || []).filter(function (row) { return agentProofCurrent(row); }).map(function (row) {
      // Each agent expires on its own proof; a machine timestamp cannot extend an agent badge. The deadline is on the server's
      // clock, so only the time remaining is carried onto this browser's clock. Rounding up never fires before the deadline,
      // and the ten-minute maximum keeps a malformed far-future time inside what a browser timer can hold.
      return Date.now() + Math.ceil(Math.min(agentProofEndsAt(row) - agentServerNow(), SEAL_FRESHNESS_MAX_MS));
    }));
  return expiries.length ? Math.min.apply(null, expiries) : null;
}
function currentAgentProofs() { return ((state.posture.home && state.posture.home.agents) || []).filter(function (row) { return agentVerdictNow(row).green; }).length; }
function scheduleHomeFreshness() {
  clearTimeout(homeFreshnessTimer);
  const refreshAt = postureHomeExpiryAt(state.posture.home);
  homeFreshnessAt = refreshAt;
  homeProofsDrawn = currentAgentProofs();
  // Invariant: expired evidence removes protection claims immediately; only the following LOADED read may restore them.
  if (refreshAt !== null) homeFreshnessTimer = setTimeout(function () { rerender(); scheduleHomeFreshness(); }, Math.max(SEAL_FRESHNESS_BOUNDARY_OFFSET_MS, refreshAt - Date.now()));
}
// Timers pause while the machine sleeps, so every wake signal rechecks whether a claim on screen ended in the meantime.
// It redraws only when one did: a redraw on every window focus could replace a button between press and release.
function recheckHomeFreshness() {
  // The proofs are counted on the verdict's own clock: the browser's alone may have been set back during the sleep.
  if (homeFreshnessAt === null || (Date.now() < homeFreshnessAt && currentAgentProofs() === homeProofsDrawn)) return;
  rerender();
  scheduleHomeFreshness();
}
// One response owns the evidence on screen together with the clock that ages it.
function acceptPostureHome(body, sent) {
  // A response to an older request never replaces a newer one's evidence or clock, however late it arrives.
  if (agentClock && sent && sent.elapsed < agentClock.elapsed) return false;
  agentClock = agentResponseClock(body, sent);
  state.posture.home = body;
  return true;
}
async function fetchPostureHome(deadlineAt, refreshing) {
  const headers = { "Cache-Control": "no-cache", "Pragma": "no-cache" };
  if (TOKEN) headers["Authorization"] = "Bearer " + TOKEN;
  try {
    const res = await dashboardResponse(credentialedReadUrl("/api/posture/home?_t=" + Date.now(), "GET"), { headers: headers, cache: "no-store" }, deadlineAt, refreshing);
    let body = null;
    try { body = await res.json(); } catch (e) { body = null; }
    if (!res.ok || !body || body.error) {
      state.posture.home = null;
      state.posture.homeError = (body && body.error) || ("HTTP " + res.status);
      clearSealFreshnessTimer("/api/posture/home");
    } else {
      // Optional detector evidence is independent of the primary home read.
      body.anomaly_findings = state.posture.anomalies || [];
      body.anomaly_findings_unknown = state.posture.anomaliesUnknown !== false;
      if (!acceptPostureHome(body, res.sent)) return;
      if (body.panels) {
        if (body.castle_wall) body.castle_wall.panel_state = body.panels.castle_wall && body.panels.castle_wall.state;
        (body.agents || []).forEach(function (agent) { agent.panel_state = body.panels.agents_roster && body.panels.agents_roster.state; });
      }
      scheduleHomeFreshness();
      scheduleSealFreshnessRefresh("/api/posture/home", { current: true, refreshAt: postureHomeExpiryAt(body) });
      state.posture.homeError = null;
    }
  } catch (e) {
    // As in fetchSovereignty: a superseded read is not a failed one and clears nothing.
    if (e && e.supersededByRefresh === true) return;
    state.posture.home = null;
    state.posture.homeError = e && e.message ? e.message : String(e);
    clearSealFreshnessTimer("/api/posture/home");
  }
}

function liveEnforcementSnapshot() {
  if (!sourceLoaded("/api/sovereignty")) return null;
  const d = state.posture.data;
  return d && d.live_enforcement ? d.live_enforcement : null;
}

function sealFreshnessWindowMs(live) {
  const payloadWindow = live ? Number(live.freshness_window_ms) : NaN;
  if (Number.isFinite(payloadWindow) && payloadWindow > 0) {
    return Math.min(payloadWindow, SEAL_FRESHNESS_MAX_MS);
  }
  return null;
}

function sealEvidenceWhat(live) {
  if (!live) return "not loaded";
  switch (live.evidence_basis) {
    case "fresh_enforcement_evidence":
    case "stale_evidence":
      return "Castle Wall enforcement";
    case "not_enforcing_evidence":
      return "not enforcing";
    case "intentionally_stopped":
      return "intentional stand-down";
    case "daemon_liveness_unconfirmed":
      return "daemon liveness unconfirmed";
    case "not_installed":
      return "wall not installed";
    case "subject_unbound_evidence":
      return "subject unbound";
    case "legacy_macos_audit_token":
      return "legacy macOS audit token";
    case "pre_canonical_linux_agent_name":
      return "pre-canonical Linux agent name";
    case "subject_unresolvable":
      return "subject unresolved";
    case "producer_key_unavailable":
      return "producer key unavailable";
    case "no_evidence":
      return "no enforcement evidence";
    default:
      return live.castle_wall_arm_state
        ? String(live.castle_wall_arm_state).replace(/_/g, " ")
        : "unknown";
  }
}

function deriveSealFreshness(live, now) {
  const checkedAt = typeof now === "number" ? now : Date.now();
  const windowMs = sealFreshnessWindowMs(live);
  const windowKnown = typeof windowMs === "number" && Number.isFinite(windowMs);
  const windowLabel = windowKnown ? durationLabelFromMs(windowMs) : "unknown";
  const what = sealEvidenceWhat(live);
  if (!windowKnown) {
    return {
      state: "unknown",
      current: false,
      inline: "freshness window unknown",
      detail: "freshness window unknown",
      windowLabel: windowLabel,
      windowKnown: false,
      refreshAt: null,
      what: what
    };
  }
  const avail = live && live.enforcement_availability && typeof live.enforcement_availability === "object" ? live.enforcement_availability : null;
  const availAt = avail && avail.status === "live" && typeof avail.signed_captured_at === "string" ? parseEvidenceTimestamp(avail.signed_captured_at) : NaN;
  const availWin = avail ? Number(avail.freshness_window_ms) : NaN;
  const availCurrent = live && live.castle_wall_arm_state === "armed" && live.audit_integrity_ok === true &&
    live.agent_evidence_signed === true &&
    Number.isFinite(availAt) && Number.isFinite(availWin) && availWin > 0 &&
    checkedAt >= availAt && (checkedAt - availAt) <= Math.min(availWin, SEAL_FRESHNESS_MAX_MS);
  const raw = live && live.last_enforcement_evidence_at;
  if (typeof raw !== "string" || raw.trim() === "") {
    if (availCurrent) {
      const availAge = durationLabelFromMs(checkedAt - availAt);
      return {
        state: "fresh",
        current: true,
        inline: "wall live · agent idle",
        detail: "wall report " + availAge + " ago (no agent traffic yet)",
        windowLabel: windowLabel,
        windowKnown: true,
        refreshAt: availAt + Math.min(availWin, SEAL_FRESHNESS_MAX_MS) + SEAL_FRESHNESS_BOUNDARY_OFFSET_MS,
        what: what
      };
    }
    return {
      state: "absent",
      current: false,
      inline: "no evidence",
      detail: "not provided",
      windowLabel: windowLabel,
      windowKnown: true,
      refreshAt: null,
      what: what
    };
  }
  const iso = raw.trim();
  const observedAt = parseEvidenceTimestamp(iso);
  if (!Number.isFinite(observedAt)) {
    return {
      state: "unparseable",
      current: false,
      inline: "invalid evidence time",
      detail: "unparseable timestamp",
      windowLabel: windowLabel,
      windowKnown: true,
      refreshAt: null,
      what: what
    };
  }
  const ageMs = checkedAt - observedAt;
  if (ageMs < 0) {
    return {
      state: "unparseable",
      current: false,
      inline: "invalid evidence time",
      detail: "timestamp is in the future",
      windowLabel: windowLabel,
      windowKnown: true,
      refreshAt: null,
      what: what
    };
  }
  const ageLabel = durationLabelFromMs(ageMs);
  const inline = "last evidenced " + ageLabel + " ago";
  const current = ageMs <= windowMs;
  if (!current && availCurrent) {
    const availAge = durationLabelFromMs(checkedAt - availAt);
    return {
      state: "fresh",
      current: true,
      inline: "wall live · last traffic " + ageLabel + " ago",
      detail: "wall report " + availAge + " ago; last agent traffic " + shortTime(iso),
      windowLabel: windowLabel,
      windowKnown: true,
      refreshAt: availAt + Math.min(availWin, SEAL_FRESHNESS_MAX_MS) + SEAL_FRESHNESS_BOUNDARY_OFFSET_MS,
      what: what
    };
  }
  return {
    state: current ? "fresh" : "stale",
    current: current,
    inline: inline,
    detail: shortTime(iso) + " (" + ageLabel + " ago)",
    windowLabel: windowLabel,
    windowKnown: true,
    refreshAt: current ? observedAt + windowMs + SEAL_FRESHNESS_BOUNDARY_OFFSET_MS : null,
    what: what
  };
}

function clearSealFreshnessTimerValue(value) {
  if (Array.isArray(value)) value.forEach(function (timer) { clearTimeout(timer); });
  else clearTimeout(value);
}
function clearSealFreshnessTimer(path) {
  if (path === undefined) {
    sealFreshnessTimers.forEach(clearSealFreshnessTimerValue);
    sealFreshnessTimers.clear();
    return;
  }
  const key = readKey(path);
  const timers = sealFreshnessTimers.get(key);
  if (timers !== undefined) clearSealFreshnessTimerValue(timers);
  sealFreshnessTimers.delete(key);
}

function scheduleSealFreshnessRefresh(path, freshness) {
  clearSealFreshnessTimer(path);
  // Stopped means stopped: a user-action refetch while live updates are stopped must not
  // re-arm automatic seal re-reads; Retry clears the flag before it rereads and re-arms.
  if (liveUpdatesStopped) return;
  if (
    !freshness ||
    !freshness.current ||
    typeof freshness.refreshAt !== "number" ||
    !Number.isFinite(freshness.refreshAt)
  ) return;
  const source = sourceRead(path);
  const lastReadAt = source && Number.isFinite(source.lastReadAt) ? source.lastReadAt : 0;
  const rereadAt = Math.max(freshness.refreshAt, lastReadAt + DASHBOARD_SEAL_REREAD_MIN_INTERVAL_MS);
  const expiryDelayMs = Math.max(0, freshness.refreshAt - Date.now());
  const rereadDelayMs = Math.max(0, rereadAt - Date.now());
  const key = readKey(path);
  const expiryTimer = setTimeout(function () {
    // Invariant: the visual protection claim expires on the evidence boundary even when the network re-read is rate-limited.
    rerender();
  }, expiryDelayMs);
  const rereadTimer = setTimeout(function () {
    sealFreshnessTimers.delete(key);
    if (document.visibilityState === "hidden") { if (source) source.catchUp = true; return; }
    // Invariant: the source is set loading before the network read, so expired evidence cannot keep rendering Protected while the re-read is pending.
    queueStreamRefresh([path]);
  }, rereadDelayMs);
  sealFreshnessTimers.set(key, [expiryTimer, rereadTimer]);
}

// Wave 1: map the honest Castle Wall arm-state to the operator-facing seal.
// "armed" plus current, parseable enforcement evidence is the ONLY
// green/Protected state; "degraded" reads Attention; everything else
// (unknown, not_installed, missing data, absent evidence timestamp,
// unparseable evidence timestamp, stale evidence timestamp) reads non-green.
// A locked-down fortress (the lockdown control engaged) reads Locked.
function deriveSeal() {
  const t1 = state.tier1.lockdown.state;
  const live = liveEnforcementSnapshot();
  const freshness = deriveSealFreshness(live);
  const arm = live ? live.castle_wall_arm_state : null;
  const title = function (word) {
    const qualifier = freshness.inline.charAt(0).toUpperCase() + freshness.inline.slice(1);
    return word + ". " + qualifier + ".";
  };
  if (t1 === "engaged" && sourceLoaded(HUB + "/agents") && sourceLoaded(HUB + "/inbox")) {
    return { tone: "locked", word: "Locked", arm: "locked_down", freshness: freshness, title: title("Locked") };
  }
  if (t1 === "engaged" && arm === "armed" && freshness.current) {
    // Wall evidence from before the lockdown cannot vouch for a locked fortress until both reads confirm it. A known warning still shows below.
    return { tone: "unknown", word: "Unknown", arm: null, freshness: freshness, title: title("Unknown") };
  }
  if (arm === "armed" && freshness.current) {
    return { tone: "protected", word: "Protected", arm: arm, freshness: freshness, title: title("Protected") };
  }
  if (arm === "degraded") {
    return { tone: "attention", word: "Attention", arm: arm, freshness: freshness, title: title("Attention") };
  }
  if (arm) {
    return { tone: "attention", word: "Attention", arm: arm, freshness: freshness, title: title("Attention") };
  }
  return { tone: "unknown", word: "Unknown", arm: null, freshness: freshness, title: title("Unknown") };
}

// Plain-English line for the named layer in the posture popover. Uses the
// retired-L-number rule: named layers only, never "L1".."L4". Values are
// honest: the wall line reflects the real arm-state, not config presence.
// The dot beside a layer line. A line whose word is Unknown wears the unknown
// dot (slate, hollow) whatever its other flags say: the pass dot is earned by
// observed evidence, never by the absence of a warning. Shared by the seal
// popover and the Enforcement screen so the two cannot disagree.
function layerDotClass(l) {
  if (l.unknown || /^unknown$/i.test(String(l.v).trim())) return "pp-dot unknown";
  if (l.off) return "pp-dot off";
  return l.warn ? "pp-dot warn" : "pp-dot";
}`;
