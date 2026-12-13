/**
 * Sanctuary v1.1 Dashboard — HTML Shell
 *
 * Server-rendered single-page HTML. Embeds the client module as inline
 * ESM. The shared shell serves every unified console entry point.
 *
 * The shell renders the static skeleton: the top bar, the rail, the main
 * column (plus the fortress column beside Talk's full page), the Talk panel,
 * and the SSE wire-up bootstrap. The
 * client.ts module fills the dynamic regions from the hub API.
 *
 * Naming-discipline rule: no competitor names anywhere here.
 * No-em-dash rule: every operator-visible string uses periods, commas,
 * colons, or parentheses.
 * UBAI-retirement rule: no Universal-Basic-AI-style framing.
 * Composition partners (Coinbase x402, Anthropic, Google AP2, Hermes A2A)
 * are NOT named here at v1.1 ship.
 */

import { SANCTUARY_VERSION } from "../../config.js";
import { THEME_BOOTSTRAP_SCRIPT } from "../design-tokens.js";
import { getClientScript } from "./client.js";

export interface DashboardV11HtmlOptions {
  /** Bearer token for hub API auth, when not running loopback auto-auth. */
  authToken?: string;
  /** Hub API base. Defaults to `/api/hub`. */
  hubApiBase?: string;
  /** Stream endpoint. Defaults to `/api/stream`. */
  streamUrl?: string;
  /** Operator identity id surfaced in the top bar. */
  identityId?: string;
  /** Stable fortress id surfaced in the top bar. */
  fortressId?: string;
  /** Human-friendly tenant name (directory basename), consistent with CLI output. */
  tenantName?: string;
  /**
   * Server build-time binary version (read from package.json at module
   * load). Surfaced as a topbar pill so operators can verify the running
   * binary matches what they expect (Finding CCC, v1.2.0-rc.3). Defaults
   * to the package's own version constant; tests override.
   */
  sanctuaryVersion?: string;
  /** Override for tests: render the inline client script body. Defaults to true. */
  embedClient?: boolean;
}

import { styles as styles1 } from "./styles-dialogs.js";
import { styles as styles3 } from "./styles-evidence.js";
import { styles as styles2 } from "./styles-inbox.js";
import { styles as styles4 } from "./styles-overview.js";
import { styles as styles0 } from "./styles-shell.js";

const STYLES = [styles0, styles1, styles2, styles3, styles4].join("\n");


type NavItem = { id: string; label: string; href?: string; icon?: string; count?: "approvals"; title?: string };

/**
 * The rail (slice 2, 2026-10-13): eight destinations in the buyer's words,
 * then a Configure group, per the ratified information architecture
 * (Dashboard_Design_Research_2026-10-12 section 5.3). A security buyer reads
 * Overview / Approvals / Agents / Machines / Enforcement / Findings / Evidence
 * / Policies as a console of theirs; the fourteen destinations the rail
 * carried before fold into these ten instead of disappearing:
 *   - Talk (route "dashboard") is a top-bar button that opens the concierge
 *     as a panel; "#dashboard" still renders it as a full page.
 *   - Health, Privacy, Intelligence (shown as "Local models") and Attestation
 *     are the four tabs of Settings; each old hash still renders directly.
 *   - Coordination is the content of Integrations; Auto-trigger is a section
 *     of Policies; Honeypots is a section of Findings; Exit drill is the
 *     Export action group on Evidence. Each old hash still renders directly.
 * Route ids are frozen surfaces (posture, agents, policy, activity,
 * dashboard, attestation, health, auto-trigger, intelligence, privacy,
 * honeypot, coordination, exit-drill): only labels, grouping and order move.
 * The new hash ids (approvals, machines, enforcement, findings,
 * integrations, settings) are additive. Machines (slice 2b) is a shell
 * screen over the Fleet Switcher's own reads; the /fleet page itself stays
 * served and is linked from that screen. Out-of-scope
 * screens (Federation, Composition, full Recovery) are absent by
 * construction. Castle Wall, Sentinels, Charter and Heralds survive as
 * layer names inside screens and help text, never as rail labels.
 *
 * Must match ROUTE_RAIL_PARENT in client.ts: every rail id below is a parent
 * there, and every folded route there names one of these ids.
 */
export const RAIL_PRIMARY: readonly NavItem[] = [
  // Overview: the posture board, the landing surface (frozen id "posture").
  { id: "posture", label: "Overview" },
  // Approvals: the held-operation queue as its own screen; its rail item
  // carries the waiting count with its denominator.
  { id: "approvals", label: "Approvals", count: "approvals" },
  { id: "agents", label: "Agents" },
  // Machines: the fleet inside the shell, from the Fleet Switcher's reads.
  { id: "machines", label: "Machines" },
  { id: "enforcement", label: "Enforcement" },
  // Evidence: the activity and audit feed (frozen id "activity").
  { id: "activity", label: "Evidence" },
  // Policies: the policy center (frozen id "policy"), auto-trigger folded in.
  { id: "policy", label: "Policies" },
];

export const RAIL_CONFIGURE: readonly NavItem[] = [
  { id: "settings", label: "Settings" },
];

/**
 * Rail glyphs from the RailItem preview: 24-unit viewBox, 2px stroke,
 * fill none, drawn in currentColor so the active and hover states recolor
 * them. Each is a distinct shape (grid, list-with-check, person, monitor,
 * shield, clock, document, page, rows, gear), so the rail reads in
 * monochrome. Inline SVG, no icon library dependency.
 */
const RAIL_ICON_PATHS: Record<string, string> = {
  posture:
    '<rect x="3" y="3" width="8" height="8" rx="1"/><rect x="13" y="3" width="8" height="8" rx="1"/><rect x="3" y="13" width="8" height="8" rx="1"/><rect x="13" y="13" width="8" height="8" rx="1"/>',
  approvals: '<path d="M4 6h16M4 12h10M4 18h7"/><path d="M16 16l2 2 4-4"/>',
  agents: '<circle cx="12" cy="8" r="4"/><path d="M4 21a8 8 0 0116 0"/>',
  machines: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8"/>',
  enforcement: '<path d="M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z"/>',
  findings: '<circle cx="12" cy="12" r="9"/><path d="M12 8v4l3 2"/>',
  activity: '<path d="M6 3h9l5 5v13H6z"/><path d="M14 3v6h6M9 13h6M9 17h6"/>',
  policy: '<path d="M5 4h14v16H5z"/><path d="M9 9h6M9 13h6"/>',
  integrations: '<path d="M4 7h16M4 12h16M4 17h16"/>',
  settings:
    '<circle cx="12" cy="12" r="3"/><path d="M12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M5 19l2-2M17 7l2-2"/>',
};

const RAIL_SVG_OPEN = '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">';
// Top-bar glyphs share the rail's 24-unit geometry (TopBar preview).
const ICON_MACHINE = RAIL_SVG_OPEN + '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8"/></svg>';
const ICON_CARET = RAIL_SVG_OPEN + '<path d="M6 9l6 6 6-6"/></svg>';
const ICON_SEARCH = RAIL_SVG_OPEN + '<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/></svg>';
const ICON_BELL = RAIL_SVG_OPEN + '<path d="M6 16V11a6 6 0 0112 0v5l2 2H4z"/><path d="M10 21h4"/></svg>';

const SVG_OPEN = '<svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">';

/**
 * Theme-toggle icons. Sun for "switch to light" (visible when dark theme
 * is active), moon for "switch to dark" (visible when light theme is
 * active). CSS in STYLES toggles visibility off the [data-theme="dark"]
 * selector so the rendered button stays a single span.
 */
const THEME_ICON_MOON = SVG_OPEN +
  '<path d="M13 9.5A5.5 5.5 0 0 1 6.5 3 5.5 5.5 0 1 0 13 9.5z"/></svg>';
const THEME_ICON_SUN = SVG_OPEN +
  '<circle cx="8" cy="8" r="2.5"/><path d="M8 1.5v2M8 12.5v2M1.5 8h2M12.5 8h2M3.2 3.2l1.4 1.4M11.4 11.4l1.4 1.4M3.2 12.8l1.4-1.4M11.4 4.6l1.4-1.4"/></svg>';

function escHtml(value: unknown): string {
  if (value == null) return "";
  return String(value)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#039;");
}

/** Two initials for the operator avatar: the first two letters or digits of
 *  the identity label, uppercased; the full label rides in the title. */
function operatorInitials(identityId: string): string {
  const cleaned = identityId.replace(/[^a-zA-Z0-9]/g, "");
  return (cleaned.slice(0, 2) || "OP").toUpperCase();
}

export function renderDashboardV11Html(
  options: DashboardV11HtmlOptions = {},
): string {
  // The operator bearer must never be serialized into the HTML body. The
  // client reads an operator-entered token from sessionStorage when needed.
  void options.authToken;
  const authToken = "";
  const hubApiBase = options.hubApiBase ?? "/api/hub";
  const streamUrl = options.streamUrl ?? "/api/stream";
  const identityId = options.identityId ?? "operator";
  const fortressId = options.fortressId ?? "fortress";
  const tenantName = options.tenantName ?? "";
  const sanctuaryVersion = options.sanctuaryVersion ?? SANCTUARY_VERSION;
  const embedClient = options.embedClient !== false;

  const navItemHtml = (n: NavItem) => {
    const iconPath = RAIL_ICON_PATHS[n.icon ?? n.id] ?? "";
    const icon = iconPath ? RAIL_SVG_OPEN + iconPath + "</svg>" : "";
    const label = `<span class="rail-label">${escHtml(n.label)}</span>`;
    // A href item is a full-page link, not a hash route, so it carries no
    // data-route and never matches the SPA active-highlight. No rail item
    // uses one today; Machines became a hash route in slice 2b.
    if (n.href) {
      return `<a href="${escHtml(n.href)}" title="${escHtml(n.title ?? n.label)}">${icon}${label}</a>`;
    }
    // The waiting count is Unknown until the queue read lands: never blank,
    // never a zero the client has not observed. The client rewrites the
    // count, the title and the accessible name on every render.
    const count = n.count === "approvals"
      ? `<span class="count unknown" id="rail-approvals-count" data-count="approvals">Unknown</span>`
      : "";
    const title = n.count === "approvals"
      ? ` title="Held operations waiting on you: Unknown until the approval queue loads"`
      : "";
    return `<a href="#${n.id}" data-route="${n.id}"${title}>${icon}${label}${count}</a>`;
  };
  const nav = RAIL_PRIMARY.map(navItemHtml).join("\n        ") +
    `\n        <div class="nav-group-label">Configure</div>\n        ` +
    RAIL_CONFIGURE.map(navItemHtml).join("\n        ");
  const machineName = tenantName ? tenantName : "This machine";

  // Emit raw JSON inside `<script type="application/json">`. HTML parsers
  // treat script content as RAWTEXT so character references are NOT
  // decoded; HTML-escaping the JSON would produce `&quot;` and break the
  // client's `JSON.parse(cfgEl.textContent)`. JSON.stringify already
  // escapes `"` and `\`; the only remaining concern is a config value
  // containing `</script>`, prevented by unicode-escaping `<`.
  const config = JSON.stringify({
    authToken,
    hubApiBase,
    streamUrl,
    identityId,
    fortressId,
    tenantName,
    sanctuaryVersion,
  }).replace(/</g, "\\u003c");

  const clientBlock = embedClient
    ? `<script type="module">${getClientScript()}</script>`
    : `<!-- client script omitted by render option -->`;

  // THEME_BOOTSTRAP_SCRIPT runs in the head so the dark default (or an
  // explicit light choice) is on the root element before first paint; the
  // client module at the end of the body applies the same rule again.
  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>Sanctuary Dashboard v1.1</title>
  <script>${THEME_BOOTSTRAP_SCRIPT}</script>
  <style>${STYLES}</style>
</head>
<body>
  <div class="app route-full" id="app" data-route="posture">
    <header class="topbar">
      <div class="brand"><span class="mark" aria-hidden="true"></span><span class="brand-word">Sanctuary</span></div>
      <!--
        Scope switcher: this machine or the fleet. The old .machine block (the
        human alias plus the copyable id chip) and the agent switcher fold
        into this one control. The menu carries the full id with its copy
        control, the protected agents that scope the approvals queue, and the
        Machines screen link.
      -->
      <div class="scope-switcher" id="agent-switcher" data-switcher>
        <button type="button" class="scope" id="agent-switcher-trigger" data-action="agent-switcher-toggle" aria-haspopup="true" aria-expanded="false" title="Scope: ${escHtml(machineName)}, fortress ${escHtml(fortressId)}. Choose which protected agent you are steering, or switch machines.">
          ${ICON_MACHINE}<span class="machine-name">${escHtml(machineName)}</span><span class="id mono">${escHtml(fortressId)}</span><span class="scope-sep" aria-hidden="true"></span><span class="sw-agent" id="agent-switcher-label">All agents</span>${ICON_CARET}
        </button>
        <div class="agent-switcher-menu" id="agent-switcher-menu" role="menu" hidden>
          <div class="scope-menu-head">
            <span class="lead">This machine: ${escHtml(machineName)}</span>
            <span class="mono">${escHtml(fortressId)}</span>
            <button type="button" class="btn btn-sm" data-action="copy-fortress-id" data-fortress-id="${escHtml(fortressId)}" title="Copy machine id">Copy id</button>
          </div>
          <div id="agent-switcher-options"></div>
          <a class="scope-fleet" href="#machines" data-action="set-route" data-route="machines" title="Every machine saved in this browser, each with its health check">Fleet: machines saved in this browser</a>
        </div>
      </div>
      <div class="search-wrap" data-search>
        <label class="search">${ICON_SEARCH}<input id="global-search" type="search" placeholder="Search" autocomplete="off" spellcheck="false" data-action="global-search" aria-label="Search the agents, waiting approvals and recent evidence this page has loaded" title="Searches what this page has loaded: agents, waiting approvals and recent evidence rows" aria-controls="search-results" aria-expanded="false"><kbd>Ctrl K</kbd></label>
        <div class="search-results" id="search-results" role="region" aria-label="Search results" hidden></div>
      </div>
      <label class="sr-only" for="time-range">Time range</label>
      <select class="range" id="time-range" data-action="time-range" title="Time range applies to the Evidence list">
        <option value="all">All time</option>
        <option value="24h">24 hours</option>
        <option value="7d">7 days</option>
        <option value="30d">30 days</option>
      </select>
      <button type="button" class="btn btn-lockdown" id="btn-lockdown" data-action="lockdown" title="Revoke network access for every confined agent. Requires your approval before it takes effect.">Lock down</button>
      <div class="posture-seal-wrap" id="posture-seal-wrap" data-seal>
        <button type="button" class="posture-seal" id="posture-seal" data-action="posture-seal-toggle" aria-haspopup="true" aria-expanded="false" title="Current protection evidence">
          <span class="seal-glyph" aria-hidden="true"></span>
          <span class="seal-word" id="posture-seal-word">Checking</span>
          <span class="seal-freshness" id="posture-seal-freshness">loading evidence</span>
        </button>
        <div class="posture-seal-pop" id="posture-seal-pop" hidden></div>
      </div>
      <button type="button" class="iconbtn" id="btn-notifications" data-action="set-route" data-route="approvals" aria-label="Approvals: held operations waiting on you are Unknown until the approval queue loads" title="Held operations waiting on you: Unknown until the approval queue loads">${ICON_BELL}<span class="wait unknown" id="notify-count"><i aria-hidden="true"></i>Unknown</span></button>
      <span class="avatar" title="Operator: ${escHtml(identityId)}" aria-label="Operator ${escHtml(identityId)}">${escHtml(operatorInitials(identityId))}</span>
      <button type="button" class="iconbtn btn-icon" id="btn-theme-toggle" data-action="theme-toggle" aria-label="Toggle theme" title="Toggle theme">
        <span class="icon-moon">${THEME_ICON_MOON}</span>
        <span class="icon-sun">${THEME_ICON_SUN}</span>
      </button>
    </header>
    <aside class="sidebar">
      <nav id="sidebar-nav" aria-label="Primary">
        ${nav}
      </nav>
      <div class="nav-footer">
        <!--
          S3 nit: these chips moved from the top bar to the sidebar footer in
          S2, so the "topbar-pills" id no longer described where they live.
          Renamed to sidebar-pills; renderTopbar() looks the element up by this
          id (client.ts) and was updated in the same change.
        -->
        <div class="pills" id="sidebar-pills">
          <span class="pill" data-pill="version">v${escHtml(sanctuaryVersion)}</span>
          <span class="pill" data-pill="deployment">deployment: unavailable</span>
          <span class="pill" data-pill="mode">mode: unavailable</span>
        </div>
      </div>
    </aside>
    <main class="main" id="main" tabindex="-1"><div class="boot-placeholder"><h2>Checking how safe you are.</h2><p>Reading this machine's posture from your local Sanctuary. The posture routes stay behind your operator token, so nothing renders until that check completes.</p></div></main>
    <aside class="fortress" id="fortress"><p class="muted">Loading fortress column.</p></aside>
    <section class="feedback" id="feedback" aria-label="Feedback" tabindex="0">
      <div id="toast-host" aria-live="polite"></div>
      <!-- Must match renderFeedback in client.ts; it replaces only this host's children. -->
      <div id="decision-feedback-result"></div>
      <!-- Must match renderOperatorTokenEntry in client.ts; it writes only this host, and only after a read is refused. -->
      <div id="operator-token-entry"></div>
    </section>
  </div>
  <!-- Must match consumeOneTimeExport/clearExitRekey in client.ts; outside normal render and live regions. -->
  <section id="exit-rekey-view" hidden aria-label="One-time export key" style="position:fixed;inset:10%;z-index:1000;overflow:auto;background:var(--surface);padding:2rem;border:2px solid currentColor"></section>
  <!-- announceDecision in client.ts uses this permanent body-level live region across route redraws. -->
  <p id="decision-announcement" class="sr-only" role="status" aria-live="polite" aria-atomic="true"></p>
  <!-- Must match the operator-token-* ids in client.ts (openOperatorTokenDialog, submitOperatorToken). The field is a
       password input that client.ts empties on submit, cancel and close, so a pasted token never stays in the page. -->
  <dialog class="operator-token-dialog" id="operator-token-dialog" aria-labelledby="operator-token-dialog-title">
    <form id="operator-token-form" data-action="operator-token-submit" method="dialog" autocomplete="off">
      <h2 id="operator-token-dialog-title">Paste operator token</h2>
      <p>This console reads your fortress with its operator token. The token is kept only for this browser tab, and the page reloads once it is saved.</p>
      <label for="operator-token-input">Operator token</label>
      <input id="operator-token-input" name="operator-token" type="password" autocomplete="off" autocapitalize="off" spellcheck="false">
      <p id="operator-token-error" class="operator-token-error" role="alert" hidden></p>
      <div class="operator-token-actions">
        <button type="button" class="btn" data-action="operator-token-cancel">Cancel</button>
        <button type="submit" class="btn btn-primary">Use token</button>
      </div>
    </form>
  </dialog>
  <script id="dashboard-config" type="application/json">${config}</script>
  ${clientBlock}
</body>
</html>`;
}
