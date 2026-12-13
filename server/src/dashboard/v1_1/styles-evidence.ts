
/** Console CSS section, composed in source order by the HTML shell. */
export const styles = String.raw`.att-custody .seal-stub::after {
  content: ""; position: absolute; inset: 4px;
  border: 1px dashed var(--ink-3);
  border-radius: 50%;
}
.att-custody .stub-tag {
  letter-spacing: 0.06em;
  text-transform: uppercase;
}

/* Tooltip surface for badges. */
.att-tooltip {
  background: var(--ink);
  color: var(--paper);
  font-family: var(--mono);
  font-size: 11px;
  padding: 8px 10px;
  border-radius: var(--rad);
  max-width: 280px;
  line-height: 1.5;
  display: inline-block;
}
[data-theme="dark"] .att-tooltip {
  background: var(--paper-3);
  color: var(--ink);
}

/* 220px (the rail track below) keeps every rail label whole at 1024px
   beside a four-digit waiting pill: measured, "Approvals" beside "140 of
   140" lost 3.1px of its label at 200px, and each further digit is one
   6.6px mono glyph (11px at its 0.6em advance), so "1400 of 1400" needs
   3.1 + 2 x 6.6 = 16.3px more, rounded up to the 4px step. The fortress
   column yields first.
   680px (the rules table below): the main column narrows here, and the
   table's 760px floor overran its 714px scroll box at 1024px, hiding the
   APPROVALS column behind a sideways scroll; 680px fits that box with 34px
   to spare, so the cells wrap instead. */
@media (max-width: 1100px) {
  .app, .app.route-full { grid-template-columns: 220px 1fr; grid-template-areas: "topbar topbar" "sidebar main"
    "feedback feedback"; }
  .fortress { display: none; }
  .template-grid { grid-template-columns: 1fr; }
  /* center h1s keep --text-display (26px); a 30px override here would grow them. */
  .intel-row { grid-template-columns: 1fr; }
  .intel-grid { grid-template-columns: 1fr; }
  .intel-failure-row { grid-template-columns: 1fr; }
  .agents-layout { grid-template-columns: 1fr; }
  .agents-list-head, .agents-list .agent-row { grid-template-columns: minmax(0, 1fr) 90px 90px; }
  .agents-list-head span:nth-child(4), .agents-list .agent-row > .agent-last { display: none; }
  .inspect-pane { position: static; max-height: none; }
  .rules-table { min-width: 680px; }
}
/* The top bar sheds its quiet parts before any control or any evidence age
   clips: the gaps tighten, then the key hint, the brand word and the Talk
   label go (each control keeps its accessible name), and the scope's id and
   agent narrow with an ellipsis whose full text stays in the title.
   The steps are measured, not derived. Stepping the viewport in 10px steps
   with four fixture states (the default; the boot-time Unknown seal and
   bell; a 9999-day Attention seal with 140 waiting; the same with a
   24-character machine name), the bar first clips or spills at 1290px with neither step, and
   at 1230px with only the first. 1360px and 1240px are those two widths
   plus a margin, so each step is in force before the bar needs it; with
   both in force nothing clips from 1000px up. Below 1000px the narrow
   step that follows takes over. */
@media (max-width: 1360px) {
  .topbar { gap: var(--space-2); padding: 0 var(--space-3); }
  .search kbd { display: none; }
  .scope .id { display: none; }
  .scope .sw-agent { max-width: 120px; }
}
@media (max-width: 1240px) {
  .brand .brand-word { display: none; }
  .topbar .btn.btn-talk .btn-label { display: none; }
  .topbar .btn.btn-talk { padding: 0 var(--space-2); }
  .scope .sw-agent { max-width: 96px; }
  /* The operator's initials are the quietest part of the bar (the operator
     id is in its title only, and nothing is done with it), so they go
     before the scope's machine name or agent label would ellipsize: in the
     widest fixture state (a 9999-day Attention seal, 140 waiting) the scope
     otherwise falls below its own text floors at 1024px. */
  .topbar .avatar { display: none; }
  /* Past that, a wider seal or bell can still leave the scope less room
     than its text floors; the agent label then drops its 44px floor and gives way as far as it must (the menu names
     the agent in full), so the machine name keeps its 6ch floor, a short
     name stays whole, and the caret stays inside the trigger. A floor of
     0 on the name instead lets flexbox shave a fraction of a pixel off it
     and draw an ellipsis on a five-letter name. */
  .scope .sw-agent { min-width: 0; }
  /* 104px: the 16px glyph, the 8px gap, 12px padding each side and the 1px
     borders (50px of chrome) plus the placeholder "Search" (about 50px at
     the body size), rounded up to a 4px step, so the placeholder never clips
     once the key hint is hidden. */
  .search-wrap { min-width: 104px; }
  /* 6px gap (--space-2 less one 2px step) buys room at 1024. The range is
     never capped: it keeps its content width, and its short option labels
     ("24 hours", not "Last 24 hours") fit whole at every width. */
  .topbar { gap: calc(var(--space-2) - 2px); }
}
/* Narrow layout (slice 2b). With the two steps above in force, the widest
   fixture state (a 9999-day Attention seal with 140 waiting) still clipped
   the scope trigger and its caret by up to 117px between 860px and 990px
   (the round-3 sweep, 10px steps). This step frees more than that: the
   brand mark goes (28px with its gap; the rail and the page title carry the
   product), the scope's machine glyph goes (24px; the machine name stays),
   the search folds to its 34px glyph (70px under its 104px floor) and opens
   over the bar when it takes focus, and the gaps and side padding tighten
   (26px). Every control keeps its accessible name and its title; the seal's
   evidence age and the waiting count are never shed.
   The open search is 164px = the 34px folded search + a 4px gap + the
   range at its 88px content width + a 4px gap + Talk at 34px with its label
   hidden, so it covers the range and Talk while you type and stops 4px short
   of Lock down, which stays visible and reachable. Measured at 860px and
   990px in the four round-3 states; a wider field would hide part of Lock
   down behind it. */
@media (max-width: 1000px) {
  .topbar { gap: 4px; padding: 0 var(--space-2); }
  .brand { display: none; }
  .scope > svg:first-child { display: none; }
  .search-wrap { flex: 0 0 34px; min-width: 34px; height: 34px; }
  .search { gap: 0; padding: 0 8px; }
  .search input { flex: 0 0 0; width: 0; }
  .search-wrap:focus-within .search { position: absolute; top: 0; left: 0; z-index: 55; width: 164px; gap: var(--space-2); padding: 0 var(--space-3); }
  .search-wrap:focus-within .search input { flex: 1 1 auto; width: auto; }
}
@media (max-width: 860px) {
  .app, .app.route-full { grid-template-columns: 56px 1fr; }
  .sidebar nav a .rail-label, .sidebar nav a .count, .nav-footer, .nav-group-label { display: none; }
  .sidebar nav a { justify-content: center; padding: 0 6px; }
  .scope .id, .scope .scope-sep { display: none; }
}

/* ===================================================================
 * Wave 1 redesign (2026-06-30): conversational-spine layout.
 *
 * Three new pieces of chrome and one re-styled rail:
 *  1. The Talk hero block + grouped sidebar (the spine reads as primary).
 *  2. The top-bar agent switcher (who am I steering) + posture seal
 *     (how protected am I, from the HONEST evidence-gated verdict).
 *  3. The right rail becomes a calm two-element column: a click-to-clear
 *     approvals queue + ambient posture. The heavy inbox filter panel
 *     moved OFF the rail to the Activity screen.
 * All colors come from the existing token palette; accents carry meaning
 * only (ochre = waiting on you, sage = protected, rust = locked).
 * =================================================================== */

/* The scope switcher's menu: this machine (with its full id and a copy
   control), the protected agents to scope the queue to, and the fleet. */
.scope-menu-head { display: flex; flex-wrap: wrap; align-items: center; gap: 6px var(--space-2); padding: 6px 8px 8px; border-bottom: 1px solid var(--rule); margin-bottom: 4px; }
.scope-menu-head .lead { font-family: var(--mono); font-size: var(--text-xs); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-2); width: 100%; }
.scope-menu-head .mono { font-size: var(--text-xs); color: var(--ink-3); overflow-wrap: anywhere; flex: 1; min-width: 0; }
.scope-fleet { display: block; margin-top: 4px; padding: 8px; border-top: 1px solid var(--rule); color: var(--accent); text-decoration: none; font-size: var(--text-sm); }
.scope-fleet:hover { text-decoration: underline; }
/* 320px wide, the search results' width too; 320px tall before it scrolls,
   about seven 36px agent rows (7px padding twice around the 22px glyph)
   under the menu head. */
.agent-switcher-menu {
  position: absolute; top: calc(100% + 6px); left: 0;
  width: 320px; max-height: 320px; overflow-y: auto;
  background: var(--surface); border: 1px solid var(--rule-2);
  border-radius: var(--rad-lg); box-shadow: var(--shadow);
  padding: 6px; z-index: 50;
}
.agent-switcher-menu[hidden] { display: none; }
.agent-switcher-opt {
  display: flex; align-items: center; gap: 9px;
  width: 100%; padding: 7px 8px; border: 0; border-radius: var(--rad);
  background: transparent; color: var(--ink); cursor: pointer;
  font-family: var(--sans); font-size: var(--text-base); text-align: left;
}
.agent-switcher-opt:hover { background: var(--surface-2); }
.agent-switcher-opt.selected { background: var(--accent-tint-strong); box-shadow: inset 2px 0 0 var(--accent); }
.agent-switcher-opt:focus-visible, .scope-menu-head .btn:focus-visible, .scope-fleet:focus-visible { outline: 2px solid var(--focus); outline-offset: -2px; }
.agent-switcher-opt .opt-glyph {
  width: 22px; height: 22px; border-radius: 6px; flex-shrink: 0;
  display: grid; place-items: center;
  background: var(--paper-3); border: 1px solid var(--rule);
  font-family: var(--mono); font-size: 10px; font-weight: 600; color: var(--ink-2);
}
.agent-switcher-opt .opt-name { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.agent-switcher-opt .opt-state { font-family: var(--mono); font-size: 9px; color: var(--ink-3); }

/* Posture seal (top bar) + popover. Honest verdict drives the color. */
.posture-seal-wrap { position: relative; flex: none; }
/* The seal per the TopBar preview: 34px, the 8px control radius, mono
   uppercase word with its evidence age beside it in --ink-2. Each tone wears
   its own status hue, -bg tint and -line border, and its own glyph shape, so
   the seal reads in monochrome: protected a ring and dot, attention a
   triangle, locked a square, unknown an empty dotted ring. The freshness
   text is never truncated: the age is the evidence, so the bar sheds other
   parts first (see the max-width media rules). */
.posture-seal {
  display: inline-flex; align-items: center; gap: var(--space-2); height: 34px;
  padding: 0 var(--space-3); border-radius: 8px; cursor: pointer;
  border: 1px solid var(--rule-2); background: var(--surface-2); color: var(--ink-2);
  font-family: var(--mono); font-size: var(--text-xs); font-weight: 500; white-space: nowrap; flex: none;
}
.posture-seal .seal-glyph { width: 12px; height: 12px; position: relative; flex-shrink: 0; }
.posture-seal .seal-glyph::before { content: ""; position: absolute; inset: 0; border: 1.5px solid currentColor; border-radius: 50%; }
.posture-seal .seal-glyph::after { content: ""; position: absolute; inset: 4px; background: currentColor; border-radius: 50%; opacity: 0.9; }
.posture-seal .seal-word { text-transform: uppercase; font-weight: 600; letter-spacing: 0.06em; flex-shrink: 0; }
/* 26ch caps the freshness: the longest text the client writes is
   "freshness window unknown" (24 characters; an age is one unit, so
   "last evidenced 9999d ago" is 24 too), plus 2ch of slack. Every text the
   client writes shows whole; only an unexpected longer string ellipsizes,
   with its full text in the element's title. */
.posture-seal .seal-freshness { color: var(--ink-2); letter-spacing: 0; flex: none; max-width: 26ch; overflow: hidden; text-overflow: ellipsis; }
.posture-seal.tone-protected { border-color: var(--sage-line); background: var(--sage-bg); color: var(--sage); }
.posture-seal.tone-attention { border-color: var(--ochre-line); background: var(--ochre-bg); color: var(--ochre); }
.posture-seal.tone-attention .seal-glyph::before { border: 0; border-radius: 0; background: currentColor; clip-path: polygon(50% 0, 100% 100%, 0 100%); }
.posture-seal.tone-attention .seal-glyph::after { display: none; }
/* Locked down is the violet --locked status, never the fault red. */
.posture-seal.tone-locked { border-color: var(--locked-line); background: var(--locked-bg); color: var(--locked); }
.posture-seal.tone-locked .seal-glyph::before { border-radius: 2px; }
.posture-seal.tone-locked .seal-glyph::after { border-radius: 1px; }
/* Unknown: full-weight slate, dashed border, an empty dotted ring. Never
   green, never dimmed. */
.posture-seal.tone-unknown { border: 1px dashed var(--slate-line); background: var(--slate-bg); color: var(--slate); }
.posture-seal.tone-unknown .seal-glyph::before { border-style: dotted; }
.posture-seal.tone-unknown .seal-glyph::after { display: none; }
.posture-seal-pop {
  position: absolute; top: calc(100% + 6px); right: 0;
  width: 320px; background: var(--surface);
  border: 1px solid var(--rule-2); border-radius: var(--rad-lg);
  box-shadow: var(--shadow); padding: 14px 16px; z-index: 50;
}
.posture-seal-pop[hidden] { display: none; }
.posture-seal-pop h4 { margin: 0 0 4px; font-family: var(--serif); font-weight: 500; font-size: var(--text-lg); }
.posture-seal-pop .pp-sub { margin: 0 0 10px; color: var(--ink-3); font-size: var(--text-sm); line-height: 1.5; }
.posture-seal-pop .pp-line, .enforcement-layers .pp-line {
  display: flex; align-items: center; gap: 8px; padding: 6px 0;
  border-bottom: 1px dashed var(--rule); font-size: var(--text-base);
}
.posture-seal-pop .pp-line:last-child, .enforcement-layers .pp-line:last-child { border-bottom: 0; }
.posture-seal-pop .pp-dot, .enforcement-layers .pp-dot { width: 7px; height: 7px; box-sizing: border-box; border-radius: 50%; background: var(--sage); flex-shrink: 0; }
/* Each layer-line state has its own shape, so the lines read in monochrome:
   the pass circle, the warn triangle, the neutral dash in --ink-3 for a
   line with nothing to show (not --ink-4, under 3:1), and the unknown ring
   below. The word in the value column names the state too. */
.posture-seal-pop .pp-dot.warn, .enforcement-layers .pp-dot.warn { background: var(--ochre); border-radius: 0; clip-path: polygon(50% 0, 100% 100%, 0 100%); }
.posture-seal-pop .pp-dot.off, .enforcement-layers .pp-dot.off { background: var(--ink-3); height: 2px; border-radius: 1px; }
/* Unknown: a hollow dotted slate ring, the unknown pill's mark, never the
   pass fill. */
.posture-seal-pop .pp-dot.unknown, .enforcement-layers .pp-dot.unknown { background: transparent; border: 1.5px dotted var(--slate); }
.posture-seal-pop .pp-k, .enforcement-layers .pp-k { color: var(--ink-2); }
.posture-seal-pop .pp-v, .enforcement-layers .pp-v { margin-left: auto; font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-3); }
.posture-seal-pop .pp-more {
  display: inline-block; margin-top: 10px; font-size: var(--text-sm);
  color: var(--indigo); text-decoration: none;
}
.posture-seal-pop .pp-more:hover { text-decoration: underline; }

/* Posture screen (one-surface fold): the full posture detail folded in. */
.pm-foot {
  margin-top: auto; padding-top: 6px; display: flex; align-items: baseline;
  justify-content: space-between; gap: 8px; flex-wrap: wrap;
}
.pm-fresh { font-family: var(--mono); font-size: 10px; color: var(--ink-3); white-space: nowrap; }
.pm-fresh.none { color: var(--slate); }
.pm-ev { font-size: 10.5px; color: var(--indigo); text-decoration: none; white-space: nowrap; }
.pm-ev:hover { text-decoration: underline; }
/* S3 empty states. First-run reads as a guided path (a checklist with the one
 * command per step), quiet reads as earned calm (a short line that says why it
 * is empty, not merely that it is). */
.posture-firstrun {
  border: 1px solid var(--rule); border-radius: 8px; background: var(--paper-2);
  padding: 16px 18px;
}
.posture-firstrun h4 { margin: 0 0 6px; font-size: var(--text-md); }
.posture-firstrun p { margin: 0 0 12px; color: var(--ink-3); font-size: var(--text-sm); max-width: 68ch; }
.firstrun-steps { margin: 0; padding-left: 20px; display: grid; gap: 10px; }
.firstrun-steps li { font-size: var(--text-sm); color: var(--ink-2); }
.firstrun-cmd {
  display: block; margin-top: 5px; font-family: var(--mono); font-size: 11.5px;
  background: var(--surface-2); border: 1px solid var(--rule); border-radius: 6px;
  padding: 5px 9px; color: var(--ink-2); width: fit-content;
}
.firstrun-foot { margin: 14px 0 0; font-size: var(--text-xs); color: var(--ink-3); }
.posture-quiet { display: flex; align-items: baseline; gap: 8px; font-size: var(--text-sm); color: var(--ink-2); }
.posture-quiet .quiet-mark { color: var(--sage); font-size: 11px; }
.posture-quiet .quiet-why { color: var(--ink-3); font-size: var(--text-xs); }
/* S3: the pre-hydration placeholder. The SPA renders its real content into
 * #main on first paint; until then this states what is happening and that the
 * data is gated, rather than a bare one-word loading line. */
.boot-placeholder { padding: 28px 4px; max-width: 60ch; }
.boot-placeholder h2 { margin: 0 0 6px; font-family: var(--serif); font-weight: 500; }
.boot-placeholder p { margin: 0; color: var(--ink-3); font-size: var(--text-sm); }
.card-head-row { display: flex; align-items: center; justify-content: space-between; gap: 12px; }
.card-head-row .btn { white-space: nowrap; }
.story-line { margin: 4px 0; }
.evidence { margin-top: 8px; font-size: var(--text-sm); }
.evidence a { color: var(--indigo); text-decoration: none; }
.evidence a:hover { text-decoration: underline; }

/* Spine: the promoted concierge hero. The center column gets the air;
 * the page-head display headline is the one display moment per screen. */
.concierge-wrap.spine-hero { max-width: 880px; }
.concierge-wrap.spine-hero .page-head { border-bottom: 0; padding-bottom: 6px; margin-bottom: 14px; }
.concierge-wrap.spine-hero .page-head h1 { font-size: var(--text-display); line-height: 1.08; }
.concierge-wrap.spine-hero .page-head .sub { font-size: var(--text-lg); max-width: 56ch; }
.concierge-wrap.spine-hero .concierge-card { box-shadow: 0 1px 2px rgba(0,0,0,0.04), 0 10px 30px rgba(0,0,0,0.06); }

/* Right rail wave-1 layout: queue + ambient posture, calm and tight. */
.rail-section { display: flex; flex-direction: column; gap: 10px; }
.rail-section-label {
  font-family: var(--mono); font-size: 10px; letter-spacing: 0.08em; text-transform: uppercase;
  color: var(--ink-3); display: flex; align-items: center; justify-content: space-between;
  margin: 2px 2px 2px;
}
.rail-section-label .count {
  font-family: var(--mono); background: var(--ochre-bg); color: var(--ochre);
  border: 1px solid var(--ochre); border-radius: 999px; padding: 0 7px; font-size: 10px; line-height: 16px;
}
.rail-section-label .count.zero { background: var(--paper-3); color: var(--ink-3); border-color: var(--rule); }
.approval-queue { display: flex; flex-direction: column; gap: 8px; }
.approval-tile {
  background: var(--surface); border: 1px solid var(--ochre); border-left: 3px solid var(--ochre);
  border-radius: var(--rad); padding: 11px 12px;
  display: flex; flex-direction: column; gap: 8px;
  transition: opacity 240ms ease, transform 240ms ease, max-height 260ms ease, margin 260ms ease, padding 260ms ease, border-width 260ms ease;
  max-height: 220px; overflow: hidden;
}
.approval-tile.leaving {
  opacity: 0; transform: translateX(12px);
  max-height: 0; margin-bottom: -8px; padding-top: 0; padding-bottom: 0; border-width: 0;
}
.approval-tile .at-what { font-size: var(--text-base); line-height: 1.45; color: var(--ink); }
.approval-tile .at-agent {
  font-family: var(--mono); font-size: 10px; color: var(--ink-3);
  display: inline-flex; align-items: center; gap: 6px;
}
.approval-tile .at-agent .ad { width: 6px; height: 6px; border-radius: 50%; background: var(--ochre); flex-shrink: 0; }
.approval-tile .at-actions { display: flex; gap: 6px; }
.approval-tile .at-actions .btn { flex: 1; justify-content: center; }
.approval-tile .btn.at-approve { background: var(--ink); color: var(--paper); border-color: var(--ink); }
.approval-tile .btn.at-approve:hover:not(:disabled) { background: var(--ink-2); }
.approval-tile .btn.at-deny:hover:not(:disabled) { color: var(--rust); border-color: var(--rust); background: var(--rust-bg); }
.queue-empty {
  display: flex; align-items: center; gap: 9px;
  padding: 13px 13px; border: 1px dashed var(--rule-2); border-radius: var(--rad);
  color: var(--ink-3); font-size: var(--text-base); background: var(--surface);
}
.queue-empty .qe-check {
  width: 15px; height: 15px; border-radius: 50%; border: 1.5px solid var(--sage);
  position: relative; flex-shrink: 0;
}
.queue-empty .qe-check::after {
  content: ""; position: absolute; left: 4px; top: 2px; width: 4px; height: 7px;
  border-right: 1.5px solid var(--sage); border-bottom: 1.5px solid var(--sage); transform: rotate(45deg);
}
.queue-empty .qe-warn {
  width: 15px; height: 15px; flex-shrink: 0;
  background: var(--ochre);
  clip-path: polygon(50% 0, 100% 100%, 0 100%);
}
.approval-filters {
  display: flex; flex-wrap: wrap; align-items: center; gap: var(--space-2);
}
/* The Approvals artboard's main column is fluid (canvas/Approvals.dc.html, .main). Under the shell's
   880px reading cap the queue beside the 420px drawer had about 440px, so its waiting and decision
   columns scrolled out of view at 1280 and 1440. */
.concierge-wrap.approvals-wide { max-width: none; }
.approval-layout {
  display: grid; grid-template-columns: minmax(0, 1fr) 420px;
  gap: var(--space-4); align-items: start;
}
.approval-table-wrap { overflow-x: auto; }
/* No minimum width, as on the artboard: the reason column wraps so every column stays in view;
   the wrapper still scrolls if a long unbroken value cannot wrap. */
.approval-table {
  width: 100%; border-collapse: collapse;
  font-size: var(--text-sm);
}
.approval-table td:first-child, .approval-table td:nth-child(5), .approval-table .btn { white-space: nowrap; }
/* Beside the drawer at 1440 the queue column is about 698px (1440 less the 742px named below). A served agent
   id, operation name or quoted identifier can be one long run with no break opportunity, so these cells may
   break anywhere and the decided time may wrap; the Decision column keeps its widest nowrap button as its
   minimum, so every column fits beside the drawer. */
.approval-table td:nth-child(2), .approval-table td:nth-child(3), .approval-table td:nth-child(4) { overflow-wrap: anywhere; }
.approval-table td.decided-at { white-space: normal; }
/* An identifier the gate quoted (client.ts heldSubjectHtml): visibly data, set apart from the console's own words. */
.held-subject {
  font-family: var(--mono); font-size: 0.92em; overflow-wrap: anywhere;
  padding: 0 4px; border: 1px solid var(--rule); border-radius: 4px; background: var(--surface-2);
}
/* Held labels inside buttons use the button's own contrasting paint in either theme. */
.btn .held-subject { color: inherit; background: transparent; border-color: currentColor; }
.approval-passage { margin: 0.75rem 0; padding: 0.75rem; border: 1px solid var(--rule); border-radius: 4px; overflow-wrap: anywhere; }
.approval-passage .held-subject { padding: 0; border: 0; background: transparent; white-space: pre-wrap; }
.approval-confirm-row { display: flex; flex-direction: column; align-items: flex-start; gap: 0.5rem; margin-top: 1rem; min-width: 0; }
.approval-confirm-row .btn { max-width: 100%; white-space: normal; flex-wrap: wrap; overflow-wrap: anywhere; }
.approval-confirm-row p { margin: 0; }
.approval-table th {
  text-align: left; color: var(--ink-3); font-family: var(--mono);
  font-size: 10px; letter-spacing: 0.08em; text-transform: uppercase;
  padding: 8px 10px; border-bottom: 1px solid var(--rule);
}
.approval-table td {
  padding: 10px; border-bottom: 1px solid var(--rule);
  vertical-align: top;
}
.approval-table tr.sel td {
  background: var(--indigo-bg);
}
/* The 2px selection marker is the design-system stroke-marker, drawn once per row. */
.approval-table tr.sel td:first-child { box-shadow: inset 2px 0 0 var(--indigo); }
.approval-table .sect td {
  background: var(--surface-2); color: var(--ink-2);
  font-family: var(--mono); font-size: 10px; letter-spacing: 0.08em;
  text-transform: uppercase; padding: 6px 10px;
}
.approval-drawer {
  position: sticky; top: 12px; padding: 0; overflow: hidden;
}
.approval-drawer-head, .approval-drawer-sec, .approval-decide {
  padding: 14px 16px; border-bottom: 1px solid var(--rule);
}
.approval-drawer-head h3 {
  margin: 8px 0 4px; font-family: var(--serif); font-weight: 500;
  font-size: var(--text-lg);
}
.approval-drawer .mono { font-family: var(--mono); }
.approval-drawer-sec h4 {
  margin: 0 0 8px; color: var(--ink-3); font-family: var(--mono);
  font-size: 10px; letter-spacing: 0.08em; text-transform: uppercase;
}
.approval-drawer-sec p { margin: 0; color: var(--ink); }
.approval-effects {
  display: grid; grid-template-columns: 1fr 1fr; gap: var(--space-2);
}
.approval-effects > div {
  border: 1px solid var(--rule); background: var(--surface-2);
  border-radius: var(--rad); padding: 10px;
}
.approval-effects strong { display: block; margin-bottom: 4px; }
.approval-effects p { color: var(--ink-2); font-size: var(--text-sm); }
/* Ten characters in "Allow once", plus the button insets, keep Cancel in the same hit area. */
.approval-tier1-step { min-inline-size: calc(10ch + 2 * var(--space-4)); }
.approval-tier-note {
  margin: 12px 16px 0; padding: 10px;
  border: 1px solid var(--ochre-line); border-radius: var(--rad);
  background: var(--ochre-bg); color: var(--ochre); font-size: var(--text-sm);
}
.approval-decide {
  display: flex; flex-direction: column; gap: var(--space-2);
  border-bottom: 0;
}
.approval-decide label {
  color: var(--ink-3); font-family: var(--mono); font-size: 10px;
  letter-spacing: 0.08em; text-transform: uppercase;
}
.approval-standing {
  display: flex; gap: var(--space-2); align-items: flex-start;
  color: var(--ink-2) !important; font-family: var(--sans) !important;
  font-size: var(--text-sm) !important; letter-spacing: 0 !important;
  text-transform: none !important;
}
.approval-standing input { margin-top: 3px; }
.approval-standing strong { color: var(--ochre); font-weight: 600; }
.approval-empty {
  padding: 18px; border: 1px dashed var(--rule-2); border-radius: var(--rad);
  color: var(--ink-2); background: var(--surface);
}
.approval-empty h3 { margin: 6px 0; }
.approval-empty p { margin: 0 0 12px; }
/* Beside the 420px drawer the queue column is the viewport less about 742px (the 232px rail, the page padding,
   the drawer and its gap: 538px at 1280), and the table's columns need about 654px, so below 1400px the drawer
   moves under the queue, as the Evidence record pane does below 1200px. A zero minimum keeps long cells inside
   the column. */
@media (max-width: 1400px) {
  .approval-layout { grid-template-columns: minmax(0, 1fr); }
  .approval-drawer { position: static; }
}
.ambient-posture {
  background: var(--surface); border: 1px solid var(--rule); border-radius: var(--rad);
  padding: 13px 14px; display: flex; flex-direction: column; gap: 11px;
}`;
