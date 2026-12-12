import { CONSOLE_FONT_FACE_CSS } from "../dashboard/design-fonts.js";
import {
  PAPER_INK_ROOT_TOKENS_CSS,
  THEME_BOOTSTRAP_SCRIPT,
} from "../dashboard/design-tokens.js";

// Emit this regex source inside an inline `<script>`. JSON.stringify escapes JS
// string syntax; escaping `<` separately prevents a future `</script>` sequence
// in the shared source from becoming an HTML parser break-out.

export function generateFleetSwitcherHTML(options: {
  serverVersion: string;
  protocol: string;
  currentHost: string;
  currentPort: number;
}): string {
  const { serverVersion, protocol, currentHost, currentPort } = options;
  const currentEndpoint = `${protocol}://${currentHost}:${currentPort}`;

  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Sanctuary Fleet Switcher</title>
  <script>${THEME_BOOTSTRAP_SCRIPT}</script>
  <style>
    /* The shared "paper/ink" design tokens (server/src/dashboard/design-tokens.ts),
       the SAME block the v1.1 board and the posture surfaces interpolate. This
       page now includes the dark theme and follows the dashboard's
       light/dark choice via the head bootstrap above, instead of the old
       light-only scoped mirror that ignored the console theme. */
    ${CONSOLE_FONT_FACE_CSS}
    ${PAPER_INK_ROOT_TOKENS_CSS}
    * { margin: 0; padding: 0; box-sizing: border-box; }
    body {
      font-family: var(--sans);
      font-size: var(--text-md);
      background-color: var(--paper);
      color: var(--ink);
      line-height: 1.45;
      min-height: 100vh;
      padding: 20px;
    }
    .fleet-wrap { max-width: 980px; margin: 0 auto; }
    .header {
      display: flex;
      align-items: center;
      gap: 12px;
      margin-bottom: 24px;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--rule);
    }
    .header h1 { font-family: var(--serif); font-size: 28px; font-weight: 400; letter-spacing: -0.3px; }
    .header .version {
      padding: 2px 8px;
      border: 1px solid var(--rule);
      border-radius: 12px;
      background: var(--surface-2);
      font-family: var(--mono);
      font-size: var(--text-xs);
      color: var(--ink-3);
    }
    .back-link {
      color: var(--ink-2);
      text-decoration: none;
      font-size: var(--text-md);
      margin-left: auto;
    }
    .back-link:hover { color: var(--ink); text-decoration: underline; }

    .add-form {
      background: var(--surface);
      border: 1px solid var(--rule);
      border-radius: var(--rad-lg);
      box-shadow: var(--shadow);
      padding: 16px;
      margin-bottom: 24px;
      display: flex;
      gap: 8px;
      align-items: end;
    }
    .add-form .field { flex: 1; min-width: 0; }
    .add-form label {
      display: block;
      font-family: var(--mono);
      font-size: var(--text-xs);
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: var(--ink-3);
      margin-bottom: 4px;
    }
    .add-form input {
      width: 100%;
      padding: 8px 12px;
      background: var(--surface);
      border: 1px solid var(--rule);
      border-radius: var(--rad);
      color: var(--ink);
      font-family: var(--sans);
      font-size: var(--text-md);
    }
    .add-form input#machine-url { font-family: var(--mono); }
    .add-form input::placeholder { color: var(--ink-3); } /* --ink-4 never carries text a person reads; a placeholder is read */
    .add-form input:focus { outline: 2px solid var(--ink-3); outline-offset: 1px; border-color: var(--ink-3); }
    .add-form input.invalid { border-color: var(--rust); }
    .add-form button {
      padding: 8px 18px;
      background: var(--ink);
      color: var(--paper);
      border: 1px solid var(--ink);
      border-radius: var(--rad);
      font-family: var(--sans);
      font-size: var(--text-base);
      font-weight: 500;
      cursor: pointer;
      white-space: nowrap;
    }
    .add-form button:hover { background: var(--ink-2); border-color: var(--ink-2); }
    .add-form button:focus-visible { outline: 2px solid var(--ink-3); outline-offset: 2px; }
    .form-hint {
      display: none;
      color: var(--rust);
      font-size: var(--text-sm);
      margin: -16px 0 24px;
    }
    .form-hint.show { display: block; }

    .machine-list { display: flex; flex-direction: column; gap: 8px; }
    .machine-card {
      background: var(--surface);
      border: 1px solid var(--rule);
      border-radius: var(--rad-lg);
      box-shadow: var(--shadow);
      padding: 16px;
      display: flex;
      /* Let the fixed status words and action group wrap while identity keeps its intrinsic text width. */
      flex-wrap: wrap;
      align-items: center;
      gap: 12px;
    }
    .machine-card.current { border-color: var(--sage); }
    .machine-card .status-dot {
      width: 10px; height: 10px;
      border-radius: 50%;
      background: var(--ink-4);
      flex-shrink: 0;
    }
    .machine-card .status-dot.online { background: var(--sage); }
    .machine-card .status-dot.offline { background: var(--rust); }
    .machine-card .status-dot.checking { background: var(--ochre); }
    /* Unknown is hollow because a probe without an explicit boolean health answer earns neither the pass nor the failure color. */
    .machine-card .status-dot.unknown { background: transparent; border: 1px solid var(--ink-3); } /* One CSS pixel outlines the hollow dot. */
    .machine-card .status-label {
      font-family: var(--mono);
      font-size: var(--text-xs);
      color: var(--ink-3);
      flex-shrink: 0;
      /* 11ch = "Not healthy" and "Not checked", the longest status words, in this monospace face, so names align when status and identity share one row. */
      min-width: 11ch;
    }
    .machine-card .info { flex: 1 1 auto; min-width: 0; }
    .machine-card .name {
      font-weight: 600;
      font-size: 15px;
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .machine-card .url {
      color: var(--ink-3);
      font-size: var(--text-base);
      font-family: var(--mono);
      white-space: nowrap;
      overflow: hidden;
      text-overflow: ellipsis;
    }
    .machine-card .current-badge {
      font-family: var(--mono);
      font-size: var(--text-xs);
      background: var(--sage-bg);
      color: var(--sage);
      border: 1px solid var(--sage);
      padding: 2px 8px;
      border-radius: 12px;
    }
    .machine-card .actions { display: flex; gap: 8px; flex-shrink: 0; }
    .machine-card .btn-open {
      padding: 6px 14px;
      background: var(--surface);
      color: var(--ink);
      border: 1px solid var(--rule);
      border-radius: var(--rad);
      font-family: var(--sans);
      font-size: var(--text-base);
      cursor: pointer;
      text-decoration: none;
    }
    .machine-card .btn-open:hover { background: var(--surface-2); }
    .machine-card .btn-remove {
      padding: 6px 10px;
      background: var(--rust-bg);
      color: var(--rust);
      border: 1px solid var(--rust);
      border-radius: var(--rad);
      font-family: var(--sans);
      font-size: var(--text-base);
      cursor: pointer;
    }
    .machine-card .btn-remove:hover { background: var(--rust-bg); filter: brightness(0.97); }
    .empty-state {
      text-align: center;
      color: var(--ink-3);
      padding: 40px;
      font-size: var(--text-md);
    }
  </style>
</head>
<body>
  <div class="fleet-wrap">
  <div class="header">
    <h1>Fleet Switcher</h1>
    <span class="version">v${serverVersion}</span>
    <a href="/" class="back-link">Back to Dashboard</a>
  </div>

  <div class="add-form">
    <div class="field">
      <label for="machine-name">Name</label>
      <input id="machine-name" type="text" placeholder="e.g. Mini1, Cloud-GPU, Dev-Box" />
    </div>
    <div class="field" style="flex:2">
      <label for="machine-url">Dashboard URL</label>
      <input id="machine-url" type="text" placeholder="e.g. https://100.64.0.5:3501" />
    </div>
    <button id="add-machine" type="button">Add Machine</button>
  </div>
  <div id="form-hint" class="form-hint"></div>

  <div id="machine-list" class="machine-list"></div>
  </div>

  <script>
    const STORAGE_KEY = 'sanctuary_fleet_machines';
    // Must match FLEET_STORAGE_KEY in server/src/dashboard/v1_1/client.ts,
    // because the Machines screen reads the saved list this page writes.
    const CURRENT_ENDPOINT = ${JSON.stringify(currentEndpoint)};

    function loadStoredMachines() {
      try {
        const stored = localStorage.getItem(STORAGE_KEY);
        return stored === null ? [] : JSON.parse(stored);
      } catch {
        // An unreadable saved value is preserved until an explicit Add replaces it.
        return null;
      }
    }

    function saveMachines(machines) {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(machines));
    }

    function isSavedMachine(value) {
      return value !== null
        && typeof value === 'object'
        && typeof value.name === 'string'
        && typeof value.url === 'string';
    }

    function loadMachines() {
      const stored = loadStoredMachines();
      return Array.isArray(stored) ? stored.filter(isSavedMachine) : [];
    }

    function acceptedDashboardUrl(value) {
      try {
        // Explicit authority forms resolve to the same machine with or without a page base.
        if (!/^https?:[/][/]/i.test(value)) return null;
        const parsed = new URL(value);
        return parsed.protocol === 'http:' || parsed.protocol === 'https:' ? value : null;
      } catch {
        return null;
      }
    }

    function showFormHint(message) {
      const hint = document.getElementById('form-hint');
      hint.textContent = message;
      hint.classList.add('show');
    }

    function clearFormHint() {
      const hint = document.getElementById('form-hint');
      hint.classList.remove('show');
      document.getElementById('machine-name').classList.remove('invalid');
      document.getElementById('machine-url').classList.remove('invalid');
    }

    function addMachine() {
      const nameEl = document.getElementById('machine-name');
      const urlEl = document.getElementById('machine-url');
      const name = nameEl.value.trim();
      let url = urlEl.value.trim();
      clearFormHint();
      if (!name || !url) {
        nameEl.classList.toggle('invalid', !name);
        urlEl.classList.toggle('invalid', !url);
        showFormHint('Enter both a name and a dashboard URL.');
        return;
      }

      // Normalize: strip trailing slashes. A linear scan, not the equivalent
      // regex, because this runs in the operator's browser on form input and
      // a "/" quantifier anchored at the end can be super-linear on adversarial
      // input shaped as a long run of slashes followed by a non-slash character;
      // this mirrors stripTrailingSlashes() in server/src/strings.ts,
      // duplicated here because embedded dashboard JS cannot import a server module.
      { let end = url.length; while (end > 0 && url[end - 1] === '/') end -= 1; url = url.slice(0, end); }

      if (!acceptedDashboardUrl(url)) {
        urlEl.classList.add('invalid');
        showFormHint('Enter an http or https address.');
        return;
      }

      const machines = loadMachines();
      // Prevent duplicates by URL
      if (machines.some(m => m.url === url)) {
        alert('A machine with this URL already exists.');
        return;
      }
      const stored = loadStoredMachines();
      const nextMachines = Array.isArray(stored) ? stored : [];
      nextMachines.push({ name, url, added: new Date().toISOString() });
      saveMachines(nextMachines);
      nameEl.value = '';
      urlEl.value = '';
      render();
    }

    function removeMachine(url) {
      const stored = loadStoredMachines();
      const machines = Array.isArray(stored)
        ? stored.filter(m => !(isSavedMachine(m) && m.url === url))
        : [];
      saveMachines(machines);
      render();
    }

    async function checkHealth(url) {
      // These words must match FLEET_PROBE_VIEW in server/src/dashboard/v1_1/client.ts,
      // so both views describe the same probe evidence with the same words.
      const PROBE_VIEW = {
        state_ONLINE: { word: 'Online', cls: 'online' },
        state_NOT_HEALTHY: { word: 'Not healthy', cls: 'offline' },
        state_UNKNOWN: { word: 'Unknown', cls: 'unknown' }
      };
      let timeout;
      try {
        const controller = new AbortController();
        // 3000 ms = FLEET_PROBE_DEADLINE_SECONDS (3) times 1000 ms per second; must match
        // FLEET_PROBE_DEADLINE_MS in server/src/dashboard/v1_1/client.ts so both views give a machine the same time to answer.
        timeout = setTimeout(() => controller.abort(), 3000);
        const resp = await fetch(url + '/api/health', { signal: controller.signal });
        // Only a non-redirecting successful response is evidence from this machine's health endpoint.
        if (!resp.ok || resp.redirected) return PROBE_VIEW.state_UNKNOWN;
        const data = await resp.json();
        // Only an explicit boolean true earns the healthy label and pass color.
        if (data && data.ok === true) return PROBE_VIEW.state_ONLINE;
        // Only an explicit boolean false earns the unhealthy label and failure color.
        if (data && data.ok === false) return PROBE_VIEW.state_NOT_HEALTHY;
        // An unrecognized body supplies no health verdict.
        return PROBE_VIEW.state_UNKNOWN;
      } catch {
        // A failed, aborted or unreadable probe is not evidence that the machine is unhealthy.
        return PROBE_VIEW.state_UNKNOWN;
      } finally {
        // The deadline also covers the body read, so a machine that answers headers and then stalls settles to Unknown.
        clearTimeout(timeout);
      }
    }

    function render() {
      const machines = loadMachines();
      const list = document.getElementById('machine-list');

      if (machines.length === 0) {
        list.innerHTML = '<div class="empty-state">No machines saved. Add a machine above to get started.</div>';
        return;
      }

      list.replaceChildren();
      const healthTargets = [];

      machines.forEach((m) => {
        const isCurrent = m.url === CURRENT_ENDPOINT || m.url === location.origin;
        const acceptedUrl = acceptedDashboardUrl(m.url);
        const card = document.createElement('div');
        card.className = 'machine-card' + (isCurrent ? ' current' : '');
        card.dataset.url = m.url;

        const dot = document.createElement('div');
        dot.className = acceptedUrl ? 'status-dot checking' : 'status-dot';
        card.appendChild(dot);

        const label = document.createElement('div');
        label.className = 'status-label';
        label.textContent = acceptedUrl ? 'Checking' : 'Not checked';
        card.appendChild(label);

        const info = document.createElement('div');
        info.className = 'info';

        const name = document.createElement('div');
        name.className = 'name';
        name.textContent = m.name;
        if (isCurrent) {
          name.appendChild(document.createTextNode(' '));
          const badge = document.createElement('span');
          badge.className = 'current-badge';
          badge.textContent = 'CURRENT';
          name.appendChild(badge);
        }
        info.appendChild(name);

        const url = document.createElement('div');
        url.className = 'url';
        url.textContent = m.url;
        info.appendChild(url);
        card.appendChild(info);

        const actions = document.createElement('div');
        actions.className = 'actions';
        if (acceptedUrl) {
          const open = document.createElement('a');
          open.className = 'btn-open';
          open.setAttribute('href', acceptedUrl);
          open.textContent = 'Open Console';
          actions.appendChild(open);
        }

        const remove = document.createElement('button');
        remove.className = 'btn-remove';
        remove.type = 'button';
        remove.textContent = 'Remove';
        remove.addEventListener('click', () => removeMachine(m.url));
        actions.appendChild(remove);
        card.appendChild(actions);
        list.appendChild(card);

        if (acceptedUrl) healthTargets.push({ url: acceptedUrl, dot, label });
      });

      // Check health for each accepted machine address.
      healthTargets.forEach(async (target) => {
        const { url, dot, label } = target;
        const status = await checkHealth(url);
        // The named state supplies both color and word so they describe the same evidence.
        dot.className = 'status-dot ' + status.cls;
        if (label) label.textContent = status.word;
      });
    }

    // Auto-add current machine if not in list
    (function autoAddCurrent() {
      const stored = loadStoredMachines();
      if (!Array.isArray(stored)) return;
      const machines = stored.filter(isSavedMachine);
      const origin = location.origin;
      if (!machines.some(m => m.url === origin)) {
        const hostname = location.hostname;
        const name = hostname === '127.0.0.1' || hostname === 'localhost'
          ? 'This machine (local)'
          : hostname;
        stored.push({ name, url: origin, added: new Date().toISOString() });
        saveMachines(stored);
      }
    })();

    document.getElementById('add-machine').addEventListener('click', addMachine);

    // Clear the validation hint once the operator starts correcting the fields.
    ['machine-name', 'machine-url'].forEach((id) => {
      document.getElementById(id).addEventListener('input', clearFormHint);
    });

    render();
  </script>
</body>
</html>`;
}
