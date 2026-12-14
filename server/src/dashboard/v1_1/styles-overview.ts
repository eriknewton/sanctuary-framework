import { OVERVIEW_COMPACT_ROW_MIN_PX, OVERVIEW_FULL_ROW_MIN_PX, OVERVIEW_TILE_GAP_PX, OVERVIEW_TILE_MIN_PX } from "./styles-contracts.js";

/** Console CSS section, composed in source order by the HTML shell. */
export const styles = String.raw`.ambient-seal { display: flex; align-items: center; gap: 9px; padding-bottom: 11px; border-bottom: 1px solid var(--rule); }
.ambient-seal .as-glyph { width: 16px; height: 16px; position: relative; flex-shrink: 0; color: var(--sage); }
.ambient-seal.tone-attention .as-glyph { color: var(--ochre); }
/* Locked down wears the violet --locked status, never the fault red, the
   same as the top-bar seal and the locked pill. */
.ambient-seal.tone-locked .as-glyph { color: var(--locked); }
/* Unknown wears the unknown status hue at full weight, never the disabled
   --ink-4: "no answer arrived" is a state a person must read. The seal glyph
   is a ring plus a dot for every tone, so the word beside it, not the shape,
   tells unknown apart from the neutral gray. */
.ambient-seal.tone-unknown .as-glyph { color: var(--slate); }
.ambient-seal .as-glyph::before { content: ""; position: absolute; inset: 0; border: 1.5px solid currentColor; border-radius: 50%; }
.ambient-seal .as-glyph::after { content: ""; position: absolute; inset: 5px; background: currentColor; border-radius: 50%; opacity: 0.9; }
.ambient-seal .as-text { display: flex; flex-direction: column; line-height: 1.2; }
.ambient-seal .as-text strong { font-size: var(--text-md); }
.ambient-seal .as-text small { font-family: var(--mono); font-size: 10px; color: var(--ink-3); }
.ambient-line { font-size: var(--text-base); color: var(--ink-2); line-height: 1.5; }
.ambient-line .lead {
  display: block; margin-bottom: 3px;
  font-family: var(--mono); font-size: 10px; letter-spacing: 0.05em; text-transform: uppercase; color: var(--ink-3);
}
.ambient-stats { display: flex; border-top: 1px solid var(--rule); padding-top: 10px; }
.ambient-stat { flex: 1; display: flex; flex-direction: column; gap: 2px; }
.ambient-stat:not(:last-child) { border-right: 1px solid var(--rule); }
.ambient-stat .n { font-family: var(--serif); font-size: 19px; line-height: 1; }
.ambient-stat .l { font-family: var(--mono); font-size: 9px; letter-spacing: 0.04em; text-transform: uppercase; color: var(--ink-3); }
/* Slice 2b: the Evidence filter form. Each filter is a field with its label
   above the control in the label style, in a grid that wraps, so no label
   runs into its neighbour's control. 150px fits the widest raw option value
   ("sentinel_finding") beside its native caret at the --text-sm size. */
.toolbar { display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2); }
.filter-bar { display: grid; grid-template-columns: repeat(auto-fill, minmax(150px, 1fr)); gap: var(--space-2) var(--space-3); margin: 0 0 var(--space-3); }
.field { display: flex; flex-direction: column; gap: 4px; min-width: 0; }
.field-label { font-family: var(--mono); font-size: var(--text-xs); letter-spacing: 0.06em; text-transform: uppercase; color: var(--ink-2); }
/* 32px: the bar's control height (.range, .topbar .btn). The edge is
   --ink-3, the control boundary every input wears (see .btn). */
.input {
  height: 32px; width: 100%; min-width: 0; box-sizing: border-box; padding: 0 var(--space-2);
  border: 1px solid var(--ink-3); border-radius: var(--rad); background: var(--surface); color: var(--ink);
  font-family: var(--sans); font-size: var(--text-sm);
}
.input:hover { border-color: var(--ink-2); }
.input:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
/* A native select's arrow and a date field's calendar glyph are painted by
   the browser in the page's color scheme; in the dark theme they would be
   dark on a dark field, so the field asks for the dark scheme. */
[data-theme="dark"] .input { color-scheme: dark; }

/* Slice 5 Evidence: chain verification, field syntax, entries and sticky
   record pane. Green appears only when the server evidence read reports a
   verified chain; unknown keeps full weight. */
.evidence-page { display: flex; flex-direction: column; gap: 16px; }
.evidence-integrity {
  display: flex; align-items: center; flex-wrap: wrap; gap: 12px;
  padding: 12px; border: 1px solid var(--rule); border-radius: var(--rad-lg); background: var(--surface);
}
.evidence-integrity .ei-badge { flex: none; }
.evidence-integrity .ei-facts { display: flex; align-items: center; flex-wrap: wrap; gap: 10px 14px; min-width: 0; color: var(--ink-2); font-size: var(--text-sm); }
.evidence-integrity .ei-facts strong { color: var(--ink); }
.evidence-integrity .ei-facts > * { min-width: 0; overflow-wrap: anywhere; }
.evidence-integrity .ei-note { margin-left: auto; color: var(--ink-3); font-size: var(--text-xs); }
.evidence-query .filter-bar { grid-template-columns: minmax(260px, 2fr) repeat(auto-fill, minmax(126px, 1fr)); margin-bottom: 10px; }
.evidence-query-field { min-width: 260px; }
.evidence-chips { display: flex; flex-wrap: wrap; gap: 6px; }
.evidence-chip {
  display: inline-flex; align-items: center; min-height: 22px; padding: 2px 8px;
  border: 1px solid var(--rule-2); border-radius: 7px; background: var(--surface-2);
  color: var(--ink-2); font-size: var(--text-xs); font-family: var(--mono);
}
.evidence-layout { display: grid; grid-template-columns: minmax(0, 1fr) 400px; gap: 16px; align-items: start; }
.evidence-entries { min-width: 0; }
.evidence-table { min-width: 760px; }
/* A Result chip stays on one line: wrapped, its mark sat alone above the word. */
.evidence-table .state-chip { flex-wrap: nowrap; white-space: nowrap; }
.evidence-table .lay {
  font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-2);
  text-transform: uppercase; letter-spacing: 0.06em;
}
.evidence-table tr.sel td:first-child { box-shadow: inset 2px 0 0 var(--accent); }
/* Beside the 400px record pane the entries column is the viewport less about 696px (the 232px rail, the
   page padding, the pane and its gap), and the table needs about 480px, so below 1200px the Result column
   scrolled out of view (about 340px at 1024). There the pane moves under the table, as the Approvals
   drawer does at 1100px. */
@media (max-width: 1200px) {
  .evidence-layout { grid-template-columns: minmax(0, 1fr); }
  .evidence-detail { position: static; }
}
.evidence-detail { position: sticky; top: 12px; }
.evidence-detail .hd { padding-bottom: 10px; border-bottom: 1px solid var(--rule); }
.evidence-detail .hd .t { font-family: var(--mono); font-size: 14px; font-weight: 600; color: var(--ink); }
.evidence-detail .hd .m { margin-top: 3px; font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-3); }
.evidence-detail .sec { padding: 12px 0; border-bottom: 1px solid var(--rule); }
.evidence-detail .sec:last-child { border-bottom: 0; padding-bottom: 0; }
.evidence-detail .sec h3 { margin: 0 0 8px; font-size: var(--text-sm); }
.evidence-detail .kv { display: grid; grid-template-columns: 96px minmax(0, 1fr); gap: 6px 10px; margin: 0; }
.evidence-detail .kv dt { color: var(--ink-3); font-family: var(--mono); font-size: var(--text-xs); min-width: 0; overflow-wrap: anywhere; }
.evidence-detail .kv dd { margin: 0; min-width: 0; overflow-wrap: anywhere; }
.evidence-detail .chain { display: flex; flex-direction: column; gap: 6px; }
.evidence-detail .lnk { display: grid; grid-template-columns: 72px minmax(0, 1fr); gap: 8px; font-size: var(--text-sm); }
.evidence-detail .lnk .k { color: var(--ink-3); font-family: var(--mono); font-size: var(--text-xs); text-transform: uppercase; }
.evidence-detail .lnk .h { font-family: var(--mono); color: var(--ink-2); overflow-wrap: anywhere; }
.evidence-detail .ok { color: var(--sage); }
.evidence-detail .bad { color: var(--rust); }
.evidence-detail .json {
  margin: 0; max-height: 320px; overflow: auto; padding: 10px;
  border: 1px solid var(--rule); border-radius: var(--rad); background: var(--paper);
  color: var(--ink-2); font-family: var(--mono); font-size: var(--text-xs); white-space: pre-wrap;
  /* A served value can be one unbroken token (a hash or a long URL); it wraps inside the pane instead of
     hiding past its right edge behind a sideways scroll. */
  overflow-wrap: anywhere;
}
.evidence-export .toolbar .btn:disabled { color: var(--ink-4); border-style: dashed; cursor: not-allowed; background: var(--surface-2); }

/* Slice 2b: Machines. One row per saved machine: the probe state as a
   shaped chip with its word, the name over its address, and the console
   link. 132px fits the widest chip ("Not healthy" with its glyph). */
.machine-list { display: flex; flex-direction: column; }
.machine-row { display: grid; grid-template-columns: 132px minmax(0, 1fr) auto; gap: var(--space-3); align-items: center; padding: var(--space-3) 0; border-bottom: 1px solid var(--rule); }
.machine-row:last-child { border-bottom: 0; }
.machine-id { display: flex; flex-direction: column; gap: 2px; min-width: 0; }
.machine-id strong { font-weight: 600; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.machine-id small { font-size: var(--text-xs); color: var(--ink-3); overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.machine-here { font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-2); white-space: nowrap; }
.machine-row .btn { text-decoration: none; white-space: nowrap; }
/* The probe chip: state as shape, hue and word together. Online is the
   pass circle; Not healthy the fault square; Unknown the hollow dotted
   ring and Checking the hollow solid square in the slate unknown hue,
   never the pass hue. */
.state-chip {
  justify-self: start; display: inline-flex; align-items: center; gap: 6px; min-height: 22px; padding: 2px 8px;
  border-radius: 999px; border: 1px solid transparent; font-family: var(--mono); font-size: var(--text-xs); font-weight: 600; white-space: normal; flex-wrap: wrap;
}
.state-chip i { display: inline-block; width: 8px; height: 8px; box-sizing: border-box; flex: none; }
.state-chip.good { color: var(--sage); background: var(--sage-bg); border-color: var(--sage-line); }
.state-chip.good i { background: var(--sage); border-radius: 50%; }
.state-chip.bad { color: var(--rust); background: var(--rust-bg); border-color: var(--rust); }
.state-chip.bad i { background: var(--rust); }
.state-chip.warn { color: var(--ochre); background: var(--ochre-bg); border-color: var(--ochre-line); }
.state-chip.warn i { background: var(--ochre); clip-path: polygon(50% 0, 100% 100%, 0 100%); }
.state-chip.checking { color: var(--slate); background: var(--slate-bg); border-color: var(--slate); }
.state-chip.checking i { background: transparent; border: 1.5px solid var(--slate); border-radius: 0; }
.state-chip.unknown { color: var(--slate); background: var(--slate-bg); border: 1px dashed var(--slate-line); }
.state-chip.unknown i { background: transparent; border: 1.5px dotted var(--slate); border-radius: 50%; }
.state-chip.neutral { color: var(--color-status-neutral); background: var(--color-status-neutral-bg); border-color: var(--color-status-neutral-line); }
.state-chip.neutral i { width: 8px; height: 2px; background: var(--color-status-neutral); border-radius: 1px; }
.state-chip.locked { color: var(--locked); background: var(--locked-bg); border-color: var(--locked-line); }
.state-chip.locked i { background: var(--locked); border-radius: 2px; }

/* Overview and outbound-card chips keep the glyph with its word. */
.overview-page .overview-chip, .outbound-card .overview-chip { flex-wrap: wrap; border-radius: 6px; /* 6px stays below the tile's 8px corner. */ }
.overview-chip-head { display: inline-flex; align-items: center; gap: 6px; white-space: nowrap; }
.overview-chip-detail { display: block; flex-basis: 100%; white-space: normal; overflow-wrap: anywhere; }
.overview-page .overview-tier { white-space: nowrap; }
.outbound-card .outbound-reason { display: block; }
.outbound-card .outbound-counts { display: flex; flex-wrap: wrap; gap: 16px; }
.outbound-card .outbound-table { table-layout: fixed; }
.outbound-card .outbound-table td { overflow-wrap: anywhere; }

/* Slice 3 Overview: dense security-console composition. Every capped list
   prints "showing M of N" in its own panel so bounded rendering cannot hide
   queue depth, findings or rows. */
.overview-page {
  container: overview / inline-size;
  --overview-tile-min: ${OVERVIEW_TILE_MIN_PX}px;
  --overview-tile-gap: ${OVERVIEW_TILE_GAP_PX}px;
  --overview-decision-table-min: 640px; /* 640 = 6 decision columns at the compact operator-console floor. */
  --overview-agent-table-min: 820px; /* 820 = 9 agent columns including the sticky identity column. */
  display: flex; flex-direction: column; gap: 16px;
}
.overview-tiles { container-type: inline-size; display: grid; grid-template-columns: minmax(0, 1fr); gap: var(--overview-tile-gap); }
@container overview (min-width: ${OVERVIEW_COMPACT_ROW_MIN_PX}px) {
  .overview-tiles { grid-template-columns: repeat(3, minmax(0, 1fr)); }
}
@container overview (min-width: ${OVERVIEW_FULL_ROW_MIN_PX}px) {
  .overview-tiles { grid-template-columns: repeat(5, minmax(0, 1fr)); }
}
.overview-tile { display: flex; flex-direction: column; gap: 5px; min-width: 0; padding: 12px; border: 1px solid var(--rule); border-radius: 8px; background: var(--surface); color: inherit; text-decoration: none; }
.overview-tile .ot-label { font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-3); text-transform: uppercase; letter-spacing: 0.06em; text-decoration: none; }
.overview-tile .ot-label:hover { color: var(--indigo); text-decoration: underline; }
.overview-tile .ot-value { font-family: var(--serif); font-size: var(--text-xl); font-variant-numeric: tabular-nums; line-height: 1.1; }
.overview-tile .ot-evidence { margin-top: auto; font-family: var(--mono); font-size: 10px; color: var(--ink-3); }
.overview-tile .ot-evidence a { color: var(--indigo); text-decoration: none; }
.overview-tile .ot-evidence a:hover { text-decoration: underline; }
.overview-table-scroll { overflow-x: auto; }
.overview-table { width: 100%; border-collapse: collapse; min-width: 0; font-size: var(--text-sm); }
.overview-table-decisions { min-width: var(--overview-decision-table-min); }
.overview-table-agents { min-width: var(--overview-agent-table-min); }
.overview-table-agents th:first-child, .overview-table-agents td:first-child { position: sticky; left: 0; z-index: 1; background: var(--surface); }
.overview-table th { text-align: left; padding: 8px 10px; border-bottom: 1px solid var(--rule); color: var(--ink-3); font-family: var(--mono); font-size: var(--text-xs); text-transform: uppercase; letter-spacing: 0.06em; }
.overview-table td { padding: 10px; border-bottom: 1px solid var(--rule); vertical-align: middle; }
.overview-table tr:last-child td { border-bottom: 0; }
.overview-table .mono { font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-2); }
.overview-table .muted { color: var(--ink-3); }
.overview-table .actions { display: flex; gap: 6px; justify-content: flex-end; flex-wrap: wrap; }
.overview-list { display: flex; flex-direction: column; }
.overview-list .item { display: flex; gap: 10px; padding: 10px 0; border-bottom: 1px solid var(--rule); }
.overview-list .item:last-child { border-bottom: 0; }
.overview-list .item .body { flex: 1; min-width: 0; }
.overview-list .item .title { font-weight: 600; }
.overview-list .item .detail { color: var(--ink-3); font-size: var(--text-xs); margin-top: 2px; }
.overview-empty { padding: 16px; border: 1px dashed var(--rule-2); border-radius: 8px; background: var(--surface); }
.overview-empty h2, .overview-empty h3 { margin: 0 0 6px; }
.overview-empty p { margin: 0 0 10px; color: var(--ink-2); }

/* Agent entity layout: the 1100px stack point matches the ratified entity design.
 * Spacing uses the design's four-pixel grid; the two columns follow its 2:3 ratio. */
/* Four equal tracks use the Agents container width, including the narrow 1024px shell.
 * 4 inventory tiles and 8px gaps (two design spacing units) are independent of Overview. */
.agents-tiles { --agents-tile-count: 4; --agents-tile-gap: 8px; display: grid; grid-template-columns: repeat(var(--agents-tile-count), minmax(0, 1fr)); gap: var(--agents-tile-gap); }
.agents-tiles .overview-tile { overflow-wrap: anywhere; }
/* The shared agents table serves Overview and Agents, so its chip glyph and word stay together on both screens. */
.overview-table-agents .state-chip { display: inline-flex; flex-wrap: nowrap; white-space: nowrap; }
.agent-entity { display: grid; gap: 16px; min-width: 0; }
.agent-entity-header h1 { display: flex; gap: 8px; flex-wrap: wrap; align-items: center; overflow-wrap: anywhere; }
.agent-entity-header p { overflow-wrap: anywhere; }
.agent-entity-actions, .agent-tabs, .agent-filters, .agent-pagination { display: flex; flex-wrap: wrap; gap: 8px; align-items: center; }
.agent-entity-actions { margin-top: 16px; }
.agent-tabs { padding-bottom: 8px; border-bottom: 1px solid var(--rule); }
.agent-tabs [aria-pressed="true"] { color: var(--accent); background: var(--indigo-bg); box-shadow: inset 0 -2px var(--accent); }
.agent-filters { margin: 16px 0; }
.agent-filters label { display: grid; gap: 4px; color: var(--ink-2); }
.agent-pagination { margin: 12px 0; }
.agent-entity-grid { display: grid; grid-template-columns: minmax(0, 2fr) minmax(0, 3fr); gap: 16px; }
.agent-entity-grid > div { min-width: 0; display: flex; flex-direction: column; gap: 16px; }
.agent-entity .card { min-width: 0; margin: 0; overflow-wrap: anywhere; }
.agent-entity .inspect-pane { position: static; max-height: none; }
.agent-entity .kv dd { min-width: 0; overflow-wrap: anywhere; }
.agent-reach-lane { display: grid; grid-template-columns: minmax(0, 1fr) minmax(0, 2fr); gap: 12px; padding: 12px 0; border-top: 1px solid var(--rule); }
.agent-reach-lane h4 { margin: 0; }
.agent-event { display: grid; grid-template-columns: 64px auto minmax(0, 1fr); gap: 8px; align-items: start; padding: 12px 0; border-bottom: 1px solid var(--rule); }
.agent-event time, .agent-event small { color: var(--ink-3); font-family: var(--mono); font-size: var(--text-xs); }
.agent-event small { display: block; margin-top: 4px; }
.agent-event > .muted, .agent-event > .att { grid-column: 3; }
@media (max-width: 1100px) { .agent-entity-grid { grid-template-columns: minmax(0, 1fr); } }

/* Slice 6b uses the same table, chip and entity vocabulary as the Overview.
   1100px matches the design system breakpoint for stacking queue drawers. */
.mfp-screen { display: grid; gap: 16px; min-width: 0; }
.mfp-screen .page-head, .mfp-screen p { margin-top: 0; }
.mfp-screen h1, .policy-center h1 { font-family: var(--serif); }
.mfp-screen h2, .mfp-drawer h2, .policy-panel h2 { font-size: var(--text-lg); }
.mfp-screen h3, .mfp-drawer h3, .mfp-policy-groups h3 { font-size: var(--text-md); }
.mfp-table { font-size: var(--text-cell); }
.mfp-table th, .mfp-table td { padding: 8px 12px; }
.mfp-table td { overflow-wrap: anywhere; }
.mfp-table tr:hover { background: var(--accent-tint-faint); }
.mfp-table tr.selected { background: var(--indigo-bg); box-shadow: inset 2px 0 var(--accent); }
.mfp-table .link-btn { text-align: left; overflow-wrap: anywhere; }
/* A chip in a list cell keeps its mark beside its word: wrapped, the mark sat alone above the word in a narrow column. */
.mfp-table .state-chip { flex-wrap: nowrap; white-space: nowrap; }
.mfp-pager, .mfp-legend { display: flex; flex-wrap: wrap; align-items: center; gap: 12px; }
.mfp-pager { margin: 12px 0; color: var(--ink-2); font-size: var(--text-xs); font-family: var(--mono); }
.mfp-queue-grid, .mfp-policy-grid { display: grid; gap: 16px; min-width: 0; }
/* 420px gives the evidence drawer the same reading width as the approval drawer. */
.mfp-queue-grid.has-selection { grid-template-columns: minmax(0, 1fr) minmax(0, 420px); }
.mfp-policy-grid { grid-template-columns: minmax(0, 2fr) minmax(0, 3fr); }
.mfp-queue-grid > *, .mfp-policy-grid > * { min-width: 0; }
.mfp-drawer { align-self: start; position: sticky; top: 12px; background: var(--surface); border: 1px solid var(--rule); border-radius: 10px; padding: 16px; overflow-wrap: anywhere; }
.mfp-drawer pre { white-space: pre-wrap; overflow-wrap: anywhere; background: var(--paper); padding: 12px; font-size: var(--text-xs); }
.mfp-drawer dd { margin: 4px 0 12px; color: var(--ink-2); }
.mfp-drawer dt { color: var(--ink-3); }
.mfp-policy-groups section { padding: 12px 0; border-bottom: 1px solid var(--rule); }
.mfp-policy-groups li { margin-bottom: 8px; overflow-wrap: anywhere; }
.mfp-fold { margin: 16px 0; border: 1px solid var(--rule); border-radius: 10px; padding: 12px; min-width: 0; }
.mfp-fold summary { cursor: pointer; font-weight: 600; }
.mfp-severity { display: inline-flex; align-items: center; gap: 6px; font-family: var(--mono); font-size: var(--text-xs); white-space: nowrap; }
.mfp-severity b { display: inline-block; width: 4px; height: 16px; border-radius: 2px; }
.mfp-severity.critical { color: var(--sev-critical-text); }
.mfp-severity.critical b { background: var(--sev-critical); }
.mfp-severity.high { color: var(--sev-high-text); }
.mfp-severity.high b { background: var(--sev-high); }
.mfp-severity.medium { color: var(--sev-medium-text); }
.mfp-severity.medium b { background: var(--sev-medium); }
.mfp-severity.low { color: var(--sev-low-text); }
.mfp-severity.low b { background: var(--sev-low); }
.mfp-severity.info { color: var(--sev-info-text); }
.mfp-severity.info b { background: var(--sev-info); }
@media (max-width: 1100px) {
  .mfp-queue-grid.has-selection, .mfp-policy-grid { grid-template-columns: minmax(0, 1fr); }
  .mfp-drawer { position: static; }
}

.browser-machines h1 { font-size: var(--text-lg); margin: 0; }

/* Calm Overview & Blocked-connection Inspect drawer (1.9 polish) */
.compact-decision-card { padding: 12px 16px; }
.compact-decision-card .card-head-row { margin: 0; align-items: center; }
.compact-decision-card h3 { margin: 0; font-size: var(--text-md); }
.cell-sub { margin-top: 3px; font-size: var(--text-xs); line-height: 1.35; }
.blocked-count-pill {
  display: inline-flex; align-items: center; padding: 1px 8px; border-radius: 999px;
  border: 1px solid var(--rule-2); background: var(--surface-2);
  font-family: var(--mono); font-size: var(--text-xs); font-weight: 600; color: var(--ink-2);
}
.blocked-inspect-row td { padding: 0 10px 12px !important; border-top: 0; }
.blocked-inspect-box {
  display: flex; flex-direction: column; gap: 6px; padding: 12px 14px;
  border: 1px solid var(--rule-2); border-radius: 8px; background: var(--surface-2);
  font-size: var(--text-sm); line-height: 1.45;
}
.blocked-inspect-box code {
  font-family: var(--mono); font-size: var(--text-xs); padding: 1px 5px;
  border-radius: 4px; background: var(--paper); border: 1px solid var(--rule);
}
.blocked-repeats-fold { margin-top: 10px; border-top: 1px solid var(--rule); padding-top: 8px; }
.blocked-repeats-fold > summary {
  cursor: pointer; font-size: var(--text-xs); font-family: var(--mono); color: var(--ink-3);
  padding: 4px 0; user-select: none;
}
.blocked-repeats-fold > summary:hover { color: var(--ink); }
.outbound-card:has(> .outbound-fold) { padding: 10px 16px; }
.outbound-fold > summary {
  display: flex; flex-wrap: wrap; align-items: center; justify-content: space-between; gap: 8px;
  cursor: pointer; font-size: var(--text-sm); font-weight: 600; color: var(--ink-2); user-select: none;
}
.outbound-fold > summary .muted { font-weight: 400; font-size: var(--text-xs); font-family: var(--mono); }
.outbound-fold-body { margin-top: 12px; padding-top: 12px; border-top: 1px solid var(--rule); }
.pp-actions { margin: 10px 0 6px; }

`;
