import { MODAL_SCRIM } from "./styles-contracts.js";

/** Console CSS section, composed in source order by the HTML shell. */
export const styles = String.raw`.template-grid { display: grid; grid-template-columns: repeat(2, minmax(0, 1fr)); gap: var(--space-3); }
.template-card { background: var(--surface-2); border: 1px solid var(--rule); border-radius: var(--rad); padding: 14px; min-height: 132px; }
.template-card-head { display: flex; justify-content: space-between; align-items: center; gap: var(--space-2); margin-bottom: 12px; }
.severity { display: inline-flex; align-items: center; gap: 6px; border-radius: 999px; padding: 2px 9px; font-family: var(--mono); font-size: var(--text-xs); font-weight: 700; text-transform: uppercase; }
.severity b { width: 4px; height: 14px; border-radius: 2px; display: inline-block; }
.severity.low { color: var(--sage); background: var(--sage-bg); }
.severity.medium { color: var(--ochre); background: var(--ochre-bg); }
.severity.high, .severity.critical { color: var(--rust); background: var(--rust-bg); }
.severity.info { color: var(--slate); background: var(--slate-bg); }
.severity.low b { background: var(--sage); }
.severity.medium b { background: var(--ochre); }
.severity.high b, .severity.critical b { background: var(--rust); }
.severity.info b { background: var(--slate); }
.template-id { background: var(--paper-3); border-radius: var(--rad); padding: 2px 7px; color: var(--ink-3); }
.template-card h3 { font-size: var(--text-lg); margin: 0 0 6px; }
.template-card p { color: var(--ink-3); margin: 0; font-size: var(--text-md); }
.rules-scroll { overflow-x: auto; }
.rules-table { width: 100%; border-collapse: collapse; min-width: 760px; }
.rules-table th { text-align: left; color: var(--ink-3); font-family: var(--mono); font-size: var(--text-sm); letter-spacing: 0; padding: 8px 10px; border-bottom: 1px solid var(--rule); }
.rules-table td { padding: 12px 10px; border-bottom: 1px solid var(--rule); vertical-align: top; }
.link-btn, .template-cell { border: 0; background: transparent; color: var(--ink); padding: 0; cursor: pointer; font: inherit; text-align: left; }
.template-cell { font-family: var(--mono); max-width: 180px; overflow-wrap: anywhere; }
.template-picker { position: absolute; z-index: 20; margin-top: 8px; width: min(420px, calc(100vw - 80px)); background: var(--surface); border: 1px solid var(--rule-2); border-radius: var(--rad); box-shadow: var(--shadow); padding: 10px; }
.template-picker-options { display: grid; gap: 6px; max-height: 320px; overflow-y: auto; }
.template-option { display: grid; grid-template-columns: 18px 1fr; gap: var(--space-2); padding: var(--space-2); border: 1px solid var(--ink-3); border-radius: var(--rad); background: var(--surface-2); }
.template-option small { display: block; color: var(--ink-3); margin-top: 2px; }
.template-picker-actions { display: flex; justify-content: flex-end; gap: var(--space-2); margin-top: 10px; }
.allow-count { color: var(--sage); font-weight: 700; }
.block-count { color: var(--rust); }
.toggle-on { display: inline-block; width: 28px; height: 16px; border-radius: 999px; background: var(--sage); position: relative; }
.toggle-on::after { content: ""; position: absolute; right: 2px; top: 2px; width: 12px; height: 12px; border-radius: 50%; background: var(--surface); }
.error-text { color: var(--rust); margin: 8px 0 0; }
.intel-center { max-width: 980px; margin: 0 auto; }
.intel-center .eyebrow { margin: 0 0 6px; color: var(--ink-3); font-family: var(--mono); font-size: var(--text-sm); letter-spacing: 0; }
.intel-center h1 { font-family: var(--serif); font-size: var(--text-display); line-height: 1.08; font-weight: 400; margin: 0 0 10px; }
.intel-subtitle { max-width: 860px; color: var(--ink-2); font-size: 15px; margin: 0 0 24px; }
.intel-panel { background: var(--surface); border: 1px solid var(--rule); border-radius: var(--rad-lg); padding: 20px; margin: 18px 0; }
.intel-panel h2 { font-family: var(--serif); font-size: var(--text-xl); font-weight: 400; margin: 0 0 14px; }
.intel-row { display: grid; grid-template-columns: 200px 1fr auto; gap: var(--space-4); padding: 14px 0; border-bottom: 1px solid var(--rule); align-items: start; }
.intel-row:last-child { border-bottom: 0; }
.intel-row-name { font-weight: 600; }
.intel-row-name small { display: block; color: var(--ink-3); font-weight: 400; font-size: var(--text-sm); margin-top: 2px; font-family: var(--mono); }
.intel-row-body { display: flex; flex-direction: column; gap: 6px; min-width: 0; }
.intel-row-current { display: flex; gap: var(--space-2); align-items: center; flex-wrap: wrap; }
.intel-row-tradeoff { color: var(--ink-2); font-size: var(--text-base); line-height: 1.5; }
.intel-status-dot { display: inline-block; width: 10px; height: 10px; border-radius: 50%; }
.intel-status-dot.green { background: var(--sage); }
.intel-status-dot.yellow { background: var(--ochre); }
.intel-status-dot.red { background: var(--rust); }
.intel-hardware { display: grid; grid-template-columns: max-content 1fr; gap: 4px 16px; font-size: var(--text-base); }
.intel-hardware dt { color: var(--ink-3); font-family: var(--mono); }
.intel-hardware dd { margin: 0; }
.intel-modal-backdrop {
  position: fixed; inset: 0; background: ${MODAL_SCRIM}; z-index: 1100;
  display: flex; align-items: flex-start; justify-content: center;
  padding: 40px 16px; overflow-y: auto;
}
.intel-modal {
  background: var(--surface); border: 1px solid var(--rule-2); border-radius: var(--rad-lg);
  box-shadow: 0 8px 32px rgba(0,0,0,0.18); padding: 24px;
  width: 100%; max-width: 640px;
}
.intel-modal h2 { font-family: var(--serif); font-size: var(--text-xl); font-weight: 400; margin: 0 0 8px; }
.intel-modal-subtitle { color: var(--ink-3); margin: 0 0 18px; font-size: var(--text-base); }
.intel-option {
  border: 1px solid var(--ink-3); border-radius: var(--rad); padding: var(--space-3);
  margin-bottom: 10px; background: var(--surface-2); cursor: pointer;
  display: grid; grid-template-columns: 18px 1fr; gap: 10px; align-items: start;
}
.intel-option.selected { border-color: var(--ink); background: var(--surface); }
.intel-option-body strong { display: block; font-size: var(--text-md); margin-bottom: 4px; }
.intel-option-body small { display: block; color: var(--ink-3); font-size: var(--text-sm); line-height: 1.5; }
.intel-suboptions { margin-top: 10px; padding: 10px; background: var(--paper-3); border-radius: var(--rad); }
.intel-suboptions label { display: block; margin: 6px 0; font-size: var(--text-base); }
.intel-suboptions input[type="text"], .intel-suboptions input[type="password"] {
  width: 100%; padding: 6px 8px; border: 1px solid var(--ink-3); border-radius: var(--rad);
  font-family: var(--mono); font-size: var(--text-sm); box-sizing: border-box;
}
.intel-modal-actions { display: flex; justify-content: flex-end; gap: var(--space-2); margin-top: 18px; }
/*
 * Intelligence panel polish (Sprint Piece 2 PR 3). Card grid layout
 * replaces the legacy 3-col row visual. The legacy .intel-row and
 * .intel-status-dot rules above are retained for the e2e selector
 * contract (.intel-row[data-intel-surface="..."]) and as the responsive
 * fallback. Cards render as a flex column with a substrate inset,
 * status badge with shaped glyph, and a recent-failures toggle in the
 * card foot.
 */
.intel-wrap { max-width: 1000px; margin: 0 auto; }
.intel-grid {
  display: grid;
  grid-template-columns: repeat(2, minmax(0, 1fr));
  gap: 12px;
}
.intel-card {
  background: var(--surface);
  border: 1px solid var(--rule);
  border-radius: var(--rad-lg);
  padding: 16px;
  display: flex; flex-direction: column;
  gap: 12px;
}
.intel-card-head {
  display: flex; align-items: flex-start; justify-content: space-between;
  gap: 10px;
}
.intel-card-name {
  display: flex; flex-direction: column; gap: 2px;
  min-width: 0;
}
.intel-card-name strong {
  font-family: var(--serif); font-weight: 500;
  font-size: 15px; letter-spacing: 0.005em;
}
.intel-card-name small {
  color: var(--ink-3); font-size: 11px; font-family: var(--mono);
}
.intel-card-status {
  display: inline-flex; align-items: center; gap: 6px;
  font-family: var(--mono); font-size: 11px;
  padding: 3px 9px; border-radius: 999px;
  border: 1px solid var(--rule); background: var(--surface-2);
  flex-shrink: 0;
}
.intel-card-status.ok { color: var(--sage); border-color: var(--sage); background: var(--sage-bg); }
.intel-card-status.warn { color: var(--ochre); border-color: var(--ochre); background: var(--ochre-bg); }
.intel-card-status.fail { color: var(--rust); border-color: var(--rust); background: var(--rust-bg); }
.status-glyph {
  width: 10px; height: 10px;
  position: relative; flex-shrink: 0;
}
.status-glyph.ok::before {
  content: ""; position: absolute; inset: 0;
  border-radius: 50%; background: currentColor;
}
.status-glyph.warn::before {
  content: ""; position: absolute; inset: 0;
  background: currentColor;
  clip-path: polygon(50% 0%, 100% 100%, 0% 100%);
}
.status-glyph.fail::before {
  content: ""; position: absolute; inset: 1px;
  background: currentColor;
  clip-path: polygon(50% 0, 100% 50%, 50% 100%, 0 50%);
}
.intel-substrate {
  display: flex; flex-direction: column; gap: 4px;
  padding: 10px 12px;
  background: var(--paper-2);
  border: 1px solid var(--rule);
  border-radius: var(--rad);
}
.intel-substrate .sub-line {
  display: flex; justify-content: space-between; align-items: center;
  gap: 10px; font-size: 12px;
}
.intel-substrate .sub-line.primary {
  font-family: var(--mono); font-size: 13px; color: var(--ink);
}
.intel-substrate .sub-line.secondary { color: var(--ink-3); font-size: 11px; }
.intel-card-foot {
  display: flex; align-items: center; justify-content: space-between;
  gap: 8px; padding-top: 4px;
}
.intel-failures-toggle {
  display: inline-flex; align-items: center; gap: 6px;
  font-size: 12px; font-family: var(--mono);
  color: var(--ink-3);
  background: transparent; border: 0; padding: 0;
  cursor: pointer;
}
.intel-failures-toggle:hover { color: var(--ink); }
.intel-failures-toggle .caret {
  display: inline-block; width: 0; height: 0;
  border-left: 4px solid transparent;
  border-right: 4px solid transparent;
  border-top: 5px solid currentColor;
  transition: transform 160ms ease;
}
.intel-failures-toggle.open .caret { transform: rotate(180deg); }
.intel-failures {
  border-top: 1px solid var(--rule);
  padding-top: 12px;
  display: flex; flex-direction: column;
  gap: 8px;
}
.intel-failure-row {
  display: grid; grid-template-columns: 88px 1fr; gap: 12px;
  font-size: 12px; padding: 8px 10px;
  border-radius: var(--rad);
  background: var(--paper-2);
  border: 1px solid var(--rule);
}
.intel-failure-row .ts {
  font-family: var(--mono); font-size: 11px; color: var(--ink-3);
}
.intel-failure-row .err-class {
  font-family: var(--mono); font-size: 10px;
  letter-spacing: 0.04em; text-transform: uppercase;
  color: var(--rust); margin-bottom: 2px;
}
.btn-quiet {
  background: transparent; border: 1px solid var(--ink-3);
  padding: 2px 6px; font-size: 11px;
  border-radius: var(--rad); cursor: pointer;
  color: var(--ink-2); font-family: var(--sans);
}
.btn-quiet:hover { background: var(--surface-2); color: var(--ink); border-color: var(--ink-2); }
.banner-warn {
  background: var(--ochre-bg); color: var(--ochre); border: 1px solid var(--ochre);
  border-radius: var(--rad); padding: 8px 12px; margin: 8px 0; font-size: var(--text-base);
}
.banner-info {
  background: var(--indigo-bg); color: var(--indigo); border: 1px solid var(--indigo);
  border-radius: var(--rad); padding: 8px 12px; margin: 8px 0; font-size: var(--text-base);
}
/* Retained outcomes render inside F; its reserved shell track does not depend on
   their text. Status colors must match DECISION_HEADLINE in client.ts. */
.decision-result {
  display: grid; grid-template-columns: minmax(0, 1fr) 88px; /* Design 2B: one 44px-minimum Clear button plus label room. */
  align-items: start; gap: var(--space-2);
  background: var(--ochre-bg); color: var(--ink); border: 1px solid var(--ochre);
  border-left-width: 3px; /* 3 = the 1px card border plus 2px, the same accent width the banners use */
  border-radius: var(--rad); padding: 10px 12px; /* 12 = the banner-warn side padding; 10 = its 8px top padding plus 2px so the headline clears the thicker left accent */
  margin: 0 0 var(--space-3); font-size: var(--text-base);
  overflow-wrap: anywhere;
}
.decision-result strong { display: block; margin-bottom: 2px; /* 2 = half the 4px line gap between headline and text */ }
.decision-result p { margin: 0; color: var(--ink-2); line-height: 1.45; /* 1.45 = the page body line-height (the body rule above), restated so the paragraph keeps it if a parent rule overrides it */ }
.decision-result ul { margin: 6px 0 0; padding-left: 18px; /* 6 = half the 12px side padding; 18 = marker width at the base size */ color: var(--ink-2); }
.decision-result .btn { flex: none; }
.decision-result[data-decision-status="acknowledged"] { background: var(--sage-bg); border-color: var(--sage); }
.decision-result[data-decision-status="refused"] { background: var(--rust-bg); border-color: var(--rust); }
/* The drawer's one-line echo of the result for the selected request (client.ts renderDecisionInline). */
.decision-inline { margin: 8px 0 0; /* 8 = the toolbar's own gap, so the echo sits as one more toolbar line */ font-size: var(--text-sm); color: var(--ink-2); }
.decision-inline[data-decision-status="refused"] { color: var(--rust); }
.decision-inline[data-decision-status="not_sent"] { color: var(--ochre); } /* ochre, as the block: nothing was refused */
.btn.chip {
  border-radius: 999px; padding: 4px 12px; font-size: var(--text-sm);
  background: var(--surface-2); border-color: var(--ink-3);
}
.btn.chip:hover:not(:disabled) { background: var(--paper-3); border-color: var(--ink-2); }
/* Talk's card flexes inside its bounded workspace. The history keeps a zero
   minimum height and the composer does not shrink, so long threads scroll
   inside the card. The DDD and Talk ownership browser specs cover this path. */
.concierge-wrap { max-width: 880px; margin: 0 auto; }
/* Both Talk hosts take their height from the workspace, leaving F visible. */
.spine-hero { height: 100%; min-height: 0; display: flex; flex-direction: column; }
.spine-hero > :not(.concierge-card) { flex-shrink: 0; }
.page-head {
  display: flex; align-items: flex-end; justify-content: space-between;
  gap: var(--space-4);
  margin-bottom: 18px; padding-bottom: 14px;
  border-bottom: 1px solid var(--rule);
}
.page-head .eyebrow {
  font-family: var(--mono); font-size: var(--text-xs);
  letter-spacing: 0.08em; text-transform: uppercase;
  color: var(--ink-3);
  margin: 0 0 6px;
}
.page-head h1 {
  font-family: var(--serif); font-weight: 400;
  font-size: 28px; letter-spacing: -0.01em;
  margin: 0 0 4px;
}
.page-head .sub {
  color: var(--ink-3); margin: 0;
  font-size: var(--text-base); max-width: 60ch;
}
.concierge-card {
  display: flex; flex-direction: column;
  flex: 1; min-height: 0;
  padding: 18px 22px 14px;
  gap: 0;
}
.concierge-header {
  display: flex; align-items: center; justify-content: space-between;
  gap: var(--space-3); padding-bottom: 14px;
  border-bottom: 1px solid var(--rule);
  flex-wrap: wrap;
  flex-shrink: 0;
}
.concierge-persona { display: flex; align-items: center; gap: 10px; }
.concierge-persona .glyph-ring {
  width: 26px; height: 26px;
  border: 1.5px solid var(--ink-2);
  border-radius: 50%;
  position: relative;
  flex-shrink: 0;
}
.concierge-persona .glyph-ring::after {
  content: ""; position: absolute; inset: 5px;
  border-radius: 50%; background: var(--ink-2);
}
.concierge-persona-text { display: flex; flex-direction: column; }
.concierge-persona-text strong {
  font-family: var(--serif); font-weight: 500;
  font-size: 15px; letter-spacing: 0.005em;
}
.concierge-persona-text small {
  color: var(--ink-3); font-size: var(--text-xs);
  font-family: var(--mono);
}
.concierge-meta {
  display: flex; gap: 6px; align-items: center; flex-wrap: wrap;
}
.concierge-badge { white-space: nowrap; }
.concierge-history {
  flex: 1 1 auto;
  min-height: 0;
  overflow-y: auto;
  /* A wheel at either end of the history must not chain to the outer page:
     the Talk follow contract treats a no-motion wheel as "still reading here",
     and a page that moves under the reader breaks that (native Chromium, 10-16). */
  overscroll-behavior: contain;
  padding: 18px 4px 6px;
  display: flex; flex-direction: column; gap: 18px;
}
.concierge-msg {
  display: flex; flex-direction: column; gap: 5px;
  max-width: 78%;
}
.concierge-msg-author {
  font-size: 10px;
  font-family: var(--mono);
  letter-spacing: 0.04em;
  text-transform: uppercase;
  color: var(--ink-3);
}
.concierge-msg-body {
  padding: 11px 14px;
  border-radius: 12px;
  border: 1px solid var(--rule);
  background: var(--surface);
  font-size: var(--text-md);
  line-height: 1.55;
  white-space: pre-wrap;
  word-wrap: break-word;
}
.concierge-msg-concierge { align-self: flex-start; }
.concierge-msg-concierge .concierge-msg-body {
  background: var(--paper-2);
}
.concierge-msg-operator { align-self: flex-end; align-items: flex-end; }
.concierge-msg-operator .concierge-msg-body {
  background: var(--ink); color: var(--paper); border-color: var(--ink);
}
.concierge-msg-meta {
  display: flex; gap: 6px;
  font-size: 10px;
  color: var(--ink-3);
  font-family: var(--mono);
}
.concierge-empty {
  flex: 1 1 auto;
  display: flex; flex-direction: column; gap: 22px;
  justify-content: center;
  padding: 24px 12px;
}
.concierge-empty-headline { max-width: 52ch; }
.concierge-empty-headline h2 {
  font-family: var(--serif); font-weight: 400;
  font-size: var(--text-xl); margin: 0 0 6px;
  letter-spacing: -0.005em;
}
.concierge-empty-headline p {
  color: var(--ink-3); margin: 0;
  font-size: var(--text-md); line-height: 1.55;
}
.concierge-suggest-grid {
  display: grid;
  grid-template-columns: repeat(3, minmax(0, 1fr));
  gap: 10px;
}
.concierge-suggest {
  background: var(--surface);
  border: 1px solid var(--ink-3);
  border-radius: var(--rad);
  padding: 12px 14px;
  font-size: var(--text-base);
  cursor: pointer;
  display: flex; flex-direction: column;
  gap: 6px;
  text-align: left;
  font-family: var(--sans);
  color: var(--ink);
}
.concierge-suggest:hover:not(:disabled) {
  background: var(--surface-2);
  border-color: var(--ink-2);
}
.concierge-suggest:disabled {
  cursor: not-allowed; color: var(--ink-4); opacity: 0.7;
}
.concierge-suggest .label {
  font-family: var(--mono);
  font-size: 10px;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--ink-3);
}
.concierge-composer {
  display: flex; gap: 10px; align-items: center;
  padding: 12px 0 4px;
  border-top: 1px solid var(--rule);
  flex-shrink: 0;
}
.concierge-composer .input-wrap {
  flex: 1;
  display: flex; align-items: center; gap: var(--space-2);
  padding: 8px 12px;
  border: 1px solid var(--ink-3);
  border-radius: var(--rad);
  background: var(--surface);
}
.concierge-composer .input-wrap:focus-within {
  border-color: var(--ink-2);
}
.concierge-composer input {
  flex: 1; min-width: 0;
  padding: 4px 0;
  border: 0;
  background: transparent;
  color: var(--ink);
  font-family: var(--sans);
  font-size: var(--text-md);
  outline: none;
}
.concierge-composer input::placeholder { color: var(--ink-3); } /* --ink-4 never carries text a person reads; a placeholder is read */
.concierge-composer .composer-meta {
  font-family: var(--mono);
  font-size: 10px;
  color: var(--ink-3);
  letter-spacing: 0.04em;
}
.concierge-composer .btn-primary {
  padding: 8px 18px; font-size: var(--text-base); flex-shrink: 0;
}
.concierge-foot {
  margin: 12px 0 0; padding-top: 10px; border-top: 1px dashed var(--rule);
  font-size: var(--text-sm);
}
.concierge-foot a { color: var(--ink-2); }
.tier1-approval-card {
  background: var(--ochre-bg); border: 1px solid var(--ochre);
  border-radius: var(--rad); padding: 14px 16px; margin: 12px 0;
}
.tier1-approval-card h3 {
  margin: 0 0 8px; color: var(--ochre); font-size: var(--text-md);
}
.tier1-approval-card p { margin: 0 0 12px; font-size: var(--text-base); }
.tier1-approval-card .actions {
  display: flex; gap: var(--space-2); flex-wrap: wrap;
}
/* Sprint Piece 2 PR 4 (2026-05-04): Agents view + Inspect pane polish.
 * Translates Claude Design references at
 * server/docs/design-refs/sprint-piece-2/surface-agents.jsx and the
 * Surface 3 block of surfaces.css. The fortress-column .agent-row,
 * .agent-row-head, and .agent-row-actions rules above are kept verbatim
 * because Finding DD tests pin them; the new Agents-view list scopes
 * its grid layout under .agents-list (descendant selector) so the
 * fortress-column rules are unaffected. The inspect pane combines the
 * existing .card surface with .inspect-pane structure (sticky right
 * rail, internal scroll, sectioned body) for the agent-detail view.
 */
.agents-wrap { max-width: 1080px; margin: 0 auto; }
/* One track: the list is this grid's only child (the inspect pane renders
   on the agent's own page). The old second 420px track stood empty and
   narrowed the list until each agent's harness and model line was cut off
   at 1280px. */
.agents-layout {
  display: grid;
  grid-template-columns: minmax(0, 1fr);
  gap: 20px;
  align-items: start;
}`;
