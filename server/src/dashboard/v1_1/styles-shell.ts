import { CONSOLE_FONT_FACE_CSS } from "../design-fonts.js";
import { PAPER_INK_ROOT_TOKENS_CSS } from "../design-tokens.js";
import { MODAL_SCRIM, OPERATOR_TOKEN_DIALOG_MEASURE_CH, OPERATOR_TOKEN_LABEL_WEIGHT, OPERATOR_TOKEN_NOTICE_BASIS_PX } from "./styles-contracts.js";

/** Console CSS section, composed in source order by the HTML shell. */
export const styles = String.raw`${CONSOLE_FONT_FACE_CSS}
${PAPER_INK_ROOT_TOKENS_CSS}
* { box-sizing: border-box; }
html, body { margin: 0; padding: 0; height: 100%; overflow: hidden; }
:root {
  /* F reserves six body lines, two space-2 padding edges and two 1px borders.
     Talk uses the same height so its panel ends above the feedback row. */
  --body-line-height: 1.45;
  --feedback-line: calc(var(--body-line-height) * var(--text-md));
  --feedback-height: calc(6 * var(--feedback-line) + 2 * var(--space-2) + 2px);
}
body {
  font-family: var(--sans);
  font-size: var(--text-md);
  background: var(--paper);
  color: var(--ink);
  line-height: var(--body-line-height);
}
/* Slice 2 shell (2026-10-13): a full-width top bar over a left rail and the
   main column, as on the ratified Overview canvas. 232px is the canvas rail
   width; 56px the canvas top-bar height; 360px the fortress column, which
   shows only beside Talk's full-page route (every other route is route-full). */
.app {
  height: 100dvh;
  min-width: 0; min-height: 0;
  display: grid;
  grid-template-columns: 232px 1fr 360px;
  grid-template-rows: 56px minmax(0, 1fr) var(--feedback-height);
  grid-template-areas:
    "topbar topbar topbar"
    "sidebar main fortress"
    "feedback feedback feedback";
}
.app.route-full {
  grid-template-columns: 232px 1fr;
  grid-template-areas:
    "topbar topbar"
    "sidebar main"
    "feedback feedback";
}
.sr-only { position: absolute; width: 1px; height: 1px; padding: 0; margin: -1px; overflow: hidden; clip: rect(0, 0, 0, 0); white-space: nowrap; border: 0; }
/* The rail (RailItem preview) scrolls independently inside the workspace.
   Chrome recedes: surface and rule only; color is spent on
   state (the waiting pill) and on the one accent (the active marker). */
.sidebar {
  grid-area: sidebar; background: var(--surface); border-right: 1px solid var(--rule);
  padding: var(--space-3) var(--space-2); display: flex; flex-direction: column;
  min-width: 0; min-height: 0; overflow-y: auto;
}
.sidebar nav { display: flex; flex-direction: column; gap: 2px; }
/* S2: version / deployment / mode / attestation sit in the rail footer,
   stacked and muted, so the top bar carries one state element (the seal). */
.nav-footer { margin-top: auto; padding: 12px 6px 2px; border-top: 1px solid var(--rule); }
.nav-footer .pills { display: flex; flex-direction: column; align-items: flex-start; gap: 5px; }
.nav-footer .pills .pill { font-size: 10px; padding: 1px 7px; }
/* 7px: the design's control radius (radius-control), one step between the
   6px --rad and the 8px top-bar control radius; no server token carries it. */
.sidebar nav a {
  display: flex; align-items: center; gap: var(--space-2);
  height: 34px; padding: 0 var(--space-2); border-radius: 7px;
  color: var(--ink-2); text-decoration: none; font-size: var(--text-base); font-weight: 500;
}
.sidebar nav a svg { flex: none; width: 16px; height: 16px; }
.sidebar nav a .rail-label { min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.sidebar nav a:hover { background: var(--surface-2); color: var(--ink); }
.sidebar nav a.active { background: var(--accent-tint-strong); color: var(--ink); box-shadow: inset 2px 0 0 var(--accent); }
.sidebar nav a:focus-visible { outline: 2px solid var(--focus); outline-offset: -2px; }
/* A rail count is an inventory size with its denominator; the rail is too
   narrow for the age, so the link's title and accessible name carry the
   whole sentence. The waiting pill (hot) is the only colored count: 18px is
   the design's chip height (22px) less one 4px space step. */
.sidebar nav a .count { margin-left: auto; flex: none; font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-3); }
.sidebar nav a .count.hot {
  color: var(--paper); background: var(--ochre); height: 18px; padding: 0 6px;
  border-radius: 999px; font-weight: 600; display: inline-flex; align-items: center; line-height: 1;
}
/* Unknown is its own full-weight gray with the dashed unknown border, never
   hidden and never read as zero. */
.sidebar nav a .count.unknown {
  color: var(--slate); background: var(--slate-bg); border: 1px dashed var(--slate-line);
  height: 18px; padding: 0 6px; border-radius: 999px; display: inline-flex; align-items: center; line-height: 1;
}
.nav-group-label {
  font-family: var(--mono); font-size: var(--text-xs); letter-spacing: 0.1em;
  text-transform: uppercase; color: var(--ink-2);
  padding: var(--space-3) var(--space-2) var(--space-1);
}
/* The top bar (TopBar preview). Sticky so the seal, the waiting count and
   Lock down stay in reach while the main column scrolls. */
.topbar {
  grid-area: topbar; position: sticky; top: 0; z-index: 40;
  display: flex; align-items: center; gap: var(--space-3); min-width: 0;
  padding: 0 var(--space-4); border-bottom: 1px solid var(--rule); background: var(--surface);
}
.brand {
  display: flex; align-items: center; gap: var(--space-2); flex: none; min-width: 24px;
  font-family: var(--display); font-weight: 700; font-size: 15px; letter-spacing: 0.01em;
  white-space: nowrap; overflow: hidden; color: var(--ink);
}
/* The one permitted gradient: the product mark, accent to --mark-teal. */
.brand .mark { width: 24px; height: 24px; flex: none; border-radius: var(--rad); background: linear-gradient(135deg, var(--accent), var(--mark-teal)); display: inline-block; }
/* Top-bar shrink order, by flex-shrink weight (the search 16, the scope 4,
   everything else 0): the search gives way to its floor first, then the
   scope's agent label and machine name. The seal never shrinks, so an
   evidence age is never cut to fit; its freshness text is capped instead
   (see .posture-seal .seal-freshness).
   Each weight is at least 1 on purpose: when the unfrozen items' shrink
   factors sum below 1, flexbox distributes only that fraction of the
   overflow, and the rest pushes the bar past the viewport. */
.scope-switcher { position: relative; flex: 0 4 auto; min-width: 0; display: flex; }
/* 8px: the design's top-bar control radius (radius-lg); the server block
   carries 6px (--rad) and 10px (--rad-lg) only, so it is written here.
   34px: the TopBar preview's control height (its icon button is the 34px
   square), shared by the scope, the search, the icon buttons and the seal.
   360px caps the trigger at the fortress column's width.
   overflow: hidden keeps every part of the trigger inside its own border:
   flex can shrink the trigger past its children's floors when a wide seal
   or bell leaves it no room, and without the clip its caret would draw over
   the search box beside it. */
.scope {
  display: flex; align-items: center; gap: var(--space-2); height: 34px; max-width: min(360px, 100%); min-width: 0; overflow: hidden;
  padding: 0 var(--space-2) 0 var(--space-3); border: 1px solid var(--ink-3); border-radius: 8px;
  background: var(--surface-2); color: var(--ink); font: inherit; font-weight: 600; cursor: pointer; white-space: nowrap;
}
.scope:hover { border-color: var(--ink-2); }
.scope svg { flex: none; width: 16px; height: 16px; color: var(--ink-3); }
.scope svg:last-child { width: 14px; height: 14px; }
/* A long machine name gives way with an ellipsis; the trigger's title and
   the menu head carry it in full. The 6ch floor keeps a short name (a host
   name like "mini2") whole, so only names longer than six characters ever
   ellipsize. */
.scope .machine-name { flex: 0 1 auto; min-width: 6ch; overflow: hidden; text-overflow: ellipsis; }
/* 132px = 20 glyphs of the 11px (--text-xs) Roboto Mono id at its 0.6em
   advance (6.6px each): enough of the id to tell two fortresses apart; the
   full id is in the menu head and the title. */
.scope .id { font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-3); font-weight: 400; min-width: 0; max-width: 132px; overflow: hidden; text-overflow: ellipsis; }
.scope .scope-sep { width: 1px; height: 16px; background: var(--rule-2); flex: none; }
/* 44px: room for two letters and the ellipsis, so the agent scope stays
   visible at every width above the 1240px step; below it the label is the
   scope's last give (see that step). */
/* The agent label and the machine name shrink with equal weight, so each
   gives way in proportion to its width: a long name yields more than the
   label, and a short name sits at its 6ch floor and never shrinks. (A 4:1
   weight let the label collapse to nothing beside a 24-character name.) */
.scope .sw-agent { font-weight: 500; color: var(--ink-2); min-width: 44px; max-width: 140px; overflow: hidden; text-overflow: ellipsis; flex-shrink: 1; }
/* The search is the bar's elastic slot: it gives way down to a floor that
   fits its placeholder beside the key hint, so the fixed controls never clip.
   200px basis and the 136px floor are the TopBar README's: 136px fits the
   placeholder "Search" in full beside the keyboard hint (measured there at
   1,200px with zero overflow). */
.search-wrap { position: relative; flex: 1 16 200px; min-width: 136px; }
.search {
  display: flex; align-items: center; gap: var(--space-2); height: 34px; padding: 0 var(--space-3);
  border: 1px solid var(--ink-3); border-radius: 8px; background: var(--paper); color: var(--ink-3);
}
.search svg { flex: none; width: 16px; height: 16px; }
.search input { flex: 1; min-width: 0; border: 0; background: transparent; color: var(--ink); font: inherit; outline: none; }
.search input::placeholder { color: var(--ink-3); }
.search input::-webkit-search-cancel-button { display: none; }
/* 4px: the design's small radius (radius-sm), --rad less one 2px step. */
.search kbd { flex: none; font-family: var(--mono); font-size: var(--text-xs); padding: 2px 6px; border: 1px solid var(--rule-2); border-radius: calc(var(--rad) - 2px); color: var(--ink-3); }
/* 320px: the results panel keeps this floor when the search shrinks toward
   its 136px floor; it is the scope menu's width (.agent-switcher-menu), so
   the two top-bar popovers read as one family. */
.search-results {
  /* 420px: about half of a 900px-tall viewport below the 56px bar
     ((900 - 56) / 2 = 422, down to a 4px step), so the page behind the
     panel stays in view and a longer list scrolls inside it. A layout
     choice of this slice, not a design token: the TopBar preview has no
     results panel. */
  position: absolute; top: calc(100% + 6px); left: 0; right: 0; min-width: 320px; max-height: 420px; overflow-y: auto;
  background: var(--surface); border: 1px solid var(--rule-2); border-radius: var(--rad-lg);
  padding: var(--space-2); z-index: 50;
}
.search-results[hidden] { display: none; }
.search-results .sr-scope { font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-3); padding: 2px 6px 6px; }
.search-results .sr-group { font-family: var(--mono); font-size: var(--text-xs); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-2); padding: var(--space-2) 6px 2px; }
.search-results a { display: flex; gap: var(--space-2); align-items: baseline; padding: 6px; border-radius: var(--rad); color: var(--ink); text-decoration: none; font-size: var(--text-cell); }
.search-results a:hover, .search-results a:focus-visible { background: var(--surface-2); }
.search-results a:focus-visible { outline: 2px solid var(--focus); outline-offset: -2px; }
.search-results a .sr-meta { margin-left: auto; flex: none; font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-3); }
.search-results .sr-empty { padding: 6px; color: var(--ink-3); font-size: var(--text-cell); }
/* 32px: the TopBar preview's .btn height, 2px under the 34px primary
   controls, shared by the range and the bar's text buttons. 7px: the
   design's radius-control (buttons, rail items, filter chips), written here
   because the server block carries 6px (--rad) and 10px (--rad-lg) only. */
.range {
  height: 32px; padding: 0 var(--space-2); border: 1px solid var(--ink-3); border-radius: 7px;
  background: transparent; color: var(--ink); font: inherit; font-weight: 600; font-size: var(--text-sm); cursor: pointer; flex: none;
}
.range:disabled { color: var(--ink-3); cursor: not-allowed; border-style: dashed; }
.range option { background: var(--surface); color: var(--ink); }
.topbar .btn { height: 32px; padding: 0 var(--space-3); border-radius: 7px; border-color: var(--ink-3); background: transparent; font-weight: 600; flex: none; white-space: nowrap; }
.topbar .btn svg { width: 16px; height: 16px; flex: none; }
.topbar .btn.btn-talk.active { background: var(--accent-tint-strong); box-shadow: inset 0 -2px 0 var(--accent); }
.iconbtn {
  width: 34px; height: 34px; display: inline-flex; align-items: center; justify-content: center; gap: var(--space-2);
  border: 1px solid var(--ink-3); border-radius: 8px; background: var(--surface-2); color: var(--ink-2);
  cursor: pointer; position: relative; flex: none; font: inherit;
}
.iconbtn:hover { color: var(--ink); border-color: var(--ink-2); }
.iconbtn svg { width: 16px; height: 16px; flex: none; }
.iconbtn.waiting { width: auto; padding: 0 var(--space-2); }
/* The waiting badge: the same 18px warn pill as the rail's, with a triangle
   glyph so the count reads as "waits on you" in monochrome too. */
.iconbtn .wait {
  height: 18px; padding: 0 6px; border-radius: 999px; background: var(--ochre); color: var(--paper);
  font-family: var(--mono); font-size: var(--text-xs); font-weight: 600; display: inline-flex; align-items: center; gap: 4px; line-height: 1; white-space: nowrap;
}
.iconbtn .wait[hidden] { display: none; }
.iconbtn .wait i { width: 8px; height: 8px; background: var(--paper); clip-path: polygon(50% 0, 100% 100%, 0 100%); display: inline-block; }
.iconbtn .wait.unknown { background: var(--slate-bg); color: var(--slate); border: 1px dashed var(--slate-line); font-weight: 500; }
.iconbtn .wait.unknown i { background: transparent; clip-path: none; border: 1.5px dotted var(--slate); border-radius: 50%; }
/* 30px: the TopBar preview's .avatar size. */
.avatar {
  width: 30px; height: 30px; border-radius: 50%; flex: none; background: var(--surface-2); border: 1px solid var(--rule-2);
  display: inline-flex; align-items: center; justify-content: center; font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-2);
}
/* Keyboard focus: 2px solid accent ring, 2px offset, on every control the
   top bar carries. */
.topbar :is(button, select, a):focus-visible, .search:focus-within, .talk-panel :is(button, a):focus-visible, .screen-tabs a:focus-visible { outline: 2px solid var(--focus); outline-offset: 2px; }
.search input:focus-visible { outline: none; }
/* Talk: the concierge mounted as a right-hand panel under the top bar, so it
   opens beside whatever screen is showing instead of replacing it. 460px:
   at the 1,024px minimum width the panel still leaves the 232px rail and
   332px of the screen beneath in view (1024 - 232 - 460), so Talk opens
   beside the screen rather than over it; capped at the viewport. */
.talk-panel {
  position: fixed; top: 56px; right: 0; bottom: var(--feedback-height); width: min(460px, 100vw); z-index: 45;
  background: var(--paper); border-left: 1px solid var(--rule); display: flex; flex-direction: column;
}
.talk-panel[hidden] { display: none; }
.talk-panel-head { display: flex; align-items: center; gap: var(--space-2); padding: var(--space-2) var(--space-3); border-bottom: 1px solid var(--rule); background: var(--surface); }
.talk-panel-head strong { font-family: var(--display); font-size: var(--text-md); }
.talk-panel-head a { margin-left: auto; font-size: var(--text-sm); color: var(--accent); }
.talk-panel-body { flex: 1; min-height: 0; overflow-y: auto; padding: var(--space-3) var(--space-4); }
.talk-panel-body .concierge-wrap { max-width: none; }
/* Folded destinations: a screen that hosts an older route as a tab or a
   section names it here, and every tab is a plain hash link so the older
   route ids keep rendering when navigated directly. */
.screen-tabs { margin: 0 0 var(--space-4); }
.screen-tabs .eyebrow { margin: 0 0 var(--space-2); font-family: var(--mono); font-size: var(--text-xs); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-3); }
.screen-tabs nav { display: flex; gap: var(--space-1); border-bottom: 1px solid var(--rule); flex-wrap: wrap; }
.screen-tabs nav a { padding: var(--space-2) var(--space-3); color: var(--ink-2); text-decoration: none; font-weight: 500; border-bottom: 2px solid transparent; margin-bottom: -1px; border-radius: var(--rad) var(--rad) 0 0; }
.screen-tabs nav a:hover { color: var(--ink); background: var(--surface-2); }
.screen-tabs nav a.active { color: var(--ink); border-bottom-color: var(--accent); }
.folded-section { margin-top: var(--space-5); padding-top: var(--space-4); border-top: 1px solid var(--rule); }
.folded-section > .folded-head { display: flex; align-items: flex-end; justify-content: space-between; gap: var(--space-3); margin-bottom: var(--space-3); }
.folded-section > .folded-head a { flex: none; font-size: var(--text-sm); color: var(--accent); }
.folded-section > .folded-head .eyebrow { margin: 0 0 var(--space-1); font-family: var(--mono); font-size: var(--text-xs); letter-spacing: 0.08em; text-transform: uppercase; color: var(--ink-3); }
.folded-section > .folded-head h2 { margin: 0; font-family: var(--display); font-weight: 600; font-size: var(--text-lg); color: var(--ink); }
/* The fold's head carries the hosted page's eyebrow and title, so the hosted
   page's own eyebrow and h1 are hidden inside a fold (its subtitle stays).
   The selectors name where each hosted renderer puts them: a page head, the
   policy-center block, or the bare h1 of an unavailable panel. */
.folded-section > .page-head .eyebrow, .folded-section > .page-head h1, .folded-section > .policy-center > .eyebrow, .folded-section > .policy-center > h1, .folded-section > h1 { display: none; }
.folded-section > .page-head { border-bottom: 0; padding-bottom: 0; margin-bottom: var(--space-3); }
/* An absent count inside a sentence: the word Unknown at full weight in the
   unknown hue, never a 0 the client did not observe. */
.unknown-value { color: var(--slate); font-weight: 600; }
.export-group .toolbar { display: flex; flex-wrap: wrap; gap: var(--space-2); }
.export-group .toolbar a.btn { text-decoration: none; }
.count-age { font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-3); font-weight: 400; }
.pill {
  display: inline-flex; align-items: center; gap: 4px;
  padding: 2px 8px; border-radius: 12px; font-size: var(--text-xs);
  font-family: var(--mono); border: 1px solid var(--rule);
  background: var(--surface-2); color: var(--ink-2);
}
/* Must match renderLivenessBadges in principal-policy/posture.ts: healthy and alarm tones remain distinct. */
.pill.tone-verified { background: var(--sage-bg); color: var(--sage); border-color: var(--sage); }
.pill.tone-degraded { background: var(--ochre-bg); color: var(--ochre); border-color: var(--ochre); }
.pill.tone-unverified { background: var(--rust-bg); color: var(--rust); border-color: var(--rust); }
/* Locked down or paused is its own status, the violet --locked hue, never
   the fault red: an operator lock is a decision, not a failure. */
.pill.tone-locked { background: var(--locked-bg); color: var(--locked); border-color: var(--locked-line); }
.pill.tone-info { background: var(--indigo-bg); color: var(--indigo); border-color: var(--indigo); }
/* Unknown: the slate unknown hue at full weight with the dashed unknown
   border, never the pass hue and never a dimmed gray. */
.pill.tone-unknown { background: var(--slate-bg); color: var(--slate); border: 1px dashed var(--slate-line); }
.btn {
  display: inline-flex; align-items: center; gap: 4px;
  padding: 4px 10px; border-radius: var(--rad);
  background: var(--surface); border: 1px solid var(--ink-3);
  font-family: var(--sans); font-size: var(--text-sm); color: var(--ink);
  cursor: pointer;
}
/* Control boundary (slice 2b): a control a person must find has an edge
   that clears the 3:1 non-text floor against every fill it sits on, in
   both themes. --ink-3 is the one neutral token that does (4.6:1 or more
   on every fill, computed from the token values in
   test/dashboard/v1_1/shell-contrast.test.ts); --rule and --rule-2 measure
   1.1 to 1.7:1 and stay on dividers and panel edges, which are not
   controls. Hover steps the edge up to --ink-2. */
.btn:hover:not(:disabled) { background: var(--surface-2); border-color: var(--ink-2); }
.btn:disabled { color: var(--ink-4); cursor: not-allowed; opacity: 0.7; }
.btn.btn-primary { background: var(--ink); color: var(--paper); border-color: var(--ink); }
.btn.btn-primary:hover:not(:disabled) { background: var(--ink-2); }
.btn.btn-danger { background: var(--rust-bg); color: var(--rust); border-color: var(--rust); }
.btn.btn-danger:hover:not(:disabled) { border-color: var(--rust); }
/* Lock down is the one danger-styled control: bad text and a bad-hue
   border, never a red fill (the TopBar preview's one destructive style).
   The edge is the full --rust, not --rust-line: --rust-line measures under
   2.1:1 on every fill, below the 3:1 floor a control edge must clear. */
.btn.btn-lockdown { background: transparent; color: var(--ink-2); border-color: var(--ink-3); }
/* Hover and focus keep text and line only, stepping up contrast without alarm red while idle. */
.btn.btn-lockdown:hover:not(:disabled), .btn.btn-lockdown:focus-visible { background: transparent; color: var(--ink); border-color: var(--ink-2); }
.btn.tier1-pending { background: var(--ochre-bg); color: var(--ochre); border-color: var(--ochre); }
.btn.tier1-partial { background: var(--ochre-bg); color: var(--ochre); border-color: var(--ochre); }
.btn.tier1-engaged { background: var(--rust-bg); color: var(--rust); border-color: var(--rust); }
/* Engaged, Lock down keeps the one destructive style and still paints no
   fill: an engaged lockdown is a decision on record, not an alarm. The
   button is disabled while engaged, so full opacity keeps its text at the
   bad hue instead of the faded disabled look. */
.btn.btn-lockdown.tier1-engaged { background: transparent; color: var(--rust); border-color: var(--rust); opacity: 1; }
.topbar-machine {
  display: inline-flex; align-items: center; gap: var(--space-2); height: 34px; min-width: 0;
  margin-right: auto; padding: 0 var(--space-3); border: 1px solid var(--rule-2); border-radius: 8px;
  background: var(--surface-2); color: var(--ink); font-weight: 600; white-space: nowrap; overflow: hidden;
}
.topbar-machine svg { flex: none; width: 16px; height: 16px; color: var(--ink-3); }
.topbar-machine .machine-name { min-width: 4ch; overflow: hidden; text-overflow: ellipsis; }
.topbar-machine .id {
  font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-3); font-weight: 400;
  background: transparent; border: 0; padding: 0; cursor: pointer; max-width: 140px; overflow: hidden; text-overflow: ellipsis;
}
.topbar-machine .id:hover { color: var(--ink); text-decoration: underline; }
.help-tip-toggle {
  display: inline-flex; align-items: center; justify-content: center;
  width: 18px; height: 18px; margin-left: 6px; padding: 0; border-radius: 999px;
  border: 1px solid var(--ink-3); background: var(--surface-2); color: var(--ink-2);
  font-family: var(--mono); font-size: 11px; font-weight: 600; line-height: 1; cursor: pointer; vertical-align: middle;
}
.help-tip-toggle:hover { color: var(--ink); border-color: var(--ink-2); background: var(--paper-3); }
.help-tip-box {
  display: block; margin-top: 6px; padding: 8px 10px; border-radius: var(--rad);
  border: 1px solid var(--rule-2); background: var(--surface-2); color: var(--ink-2);
  font-family: var(--sans); font-size: var(--text-xs); font-weight: 400; line-height: 1.45;
}
.memory-inspect-row td { background: var(--surface-2); padding: 10px 12px; }
.memory-inspect-box { display: grid; gap: 6px; font-size: var(--text-sm); }
.memory-passage-card { padding: 8px 10px; border: 1px solid var(--rule-2); border-radius: var(--rad); background: var(--paper); }
.memory-passage-text { margin: 6px 0 0; white-space: pre-wrap; word-break: break-word; font-family: var(--sans); color: var(--ink); }
.btn.btn-icon {
  padding: 4px 6px;
  display: inline-flex; align-items: center; justify-content: center;
  color: var(--ink-2);
}
.btn.btn-icon svg { width: 16px; height: 16px; }
.btn-icon .icon-sun { display: none; }
[data-theme="dark"] .btn-icon .icon-moon { display: none; }
[data-theme="dark"] .btn-icon .icon-sun { display: inline; }
.btn-icon .icon-moon, .btn-icon .icon-sun { line-height: 0; }
.main { grid-area: main; min-width: 0; min-height: 0; overflow-y: auto; padding: 16px 24px; }
/* Main receives page-key focus only as a scroll target; controls retain their own rings. */
.main:focus { outline: none; }
/* Every bare link in the main column reads the accent, visited and hover
   included. Why: dark is the default theme, and the user-agent link blue on
   the dark --paper is 2.04:1 (visited 1.74:1), under the 4.5:1 text floor;
   --accent is 5.16:1 on the light surface and 6.06:1 on the dark paper.
   Buttons styled as links (.btn) keep their own color, and :where() gives
   the rule zero specificity, so any link a component already colors (the
   Settings tabs, the fold's "Open on its own page") keeps its own rule; only
   the links that fell through to the user-agent blue change. */
:where(.main a:not(.btn), .main a:not(.btn):visited, .main a:not(.btn):hover) { color: var(--accent); }
.fortress { grid-area: fortress; min-width: 0; min-height: 0; overflow-y: auto; border-left: 1px solid var(--rule); background: var(--paper-2); padding: var(--space-3); display: flex; flex-direction: column; gap: 10px; }
.app.route-full .fortress { display: none; }
.card {
  background: var(--surface); border: 1px solid var(--rule);
  border-radius: var(--rad); padding: var(--space-3);
}
.card h3 { margin: 0 0 8px; font-size: var(--text-base); font-weight: 600; color: var(--ink); }
.muted { color: var(--ink-3); }
.mono { font-family: var(--mono); font-size: var(--text-sm); }
.row { display: flex; align-items: center; gap: var(--space-2); padding: 6px 0; border-bottom: 1px dashed var(--rule); }
.row:last-child { border-bottom: 0; }
.row .grow { flex: 1; min-width: 0; }
.inbox-group-head { font-size: var(--text-sm); color: var(--ink-3); text-transform: uppercase; letter-spacing: 0.05em; margin: 12px 0 4px; padding: 0; }
.agent-row { flex-direction: column; align-items: stretch; gap: 6px; }
.agent-row-head { display: flex; align-items: center; gap: var(--space-2); min-width: 0; }
.agent-row-head .grow { flex: 1; min-width: 0; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }
.agent-row-actions { display: flex; flex-wrap: wrap; gap: 4px; }
/* Click-to-inspect affordance: the head sub-row of a fortress-column
   agent row is a click target. cursor + hover signal clickability;
   focus ring keeps keyboard navigation legible for screen-reader users
   who tab to the role="button" head. */
.agent-row-head[data-action="agent-row-inspect-open"] { cursor: pointer; border-radius: var(--rad); padding: 4px 6px; margin: -4px -6px; }
.agent-row-head[data-action="agent-row-inspect-open"]:hover { background: var(--paper-3); }
.agent-row-head[data-action="agent-row-inspect-open"]:focus-visible { outline: 2px solid var(--ink-3); outline-offset: 1px; }
.kv { display: grid; grid-template-columns: max-content 1fr; gap: 4px 12px; font-size: var(--text-sm); }
.kv dt { color: var(--ink-3); }
.kv dd { margin: 0; color: var(--ink); }
/* Agent status glyphs (STATUS_MAP glyph names), one shape per state so a
   state reads in monochrome, after the design's glyph vocabulary: the pass
   circle (online), the warn triangle (idle: paused, restarting, being
   removed), the fault square (away: an error), the hollow solid locked square
   (offline: locked down, the violet --locked status, never the fault red),
   and the hollow dotted unknown ring (unknown, and any name not mapped).
   Every glyph paints a status hue at full weight, never the disabled
   --ink-4, which measures under 3:1 on every fill. */
.glyph { display: inline-block; width: 8px; height: 8px; box-sizing: border-box; border-radius: 50%; background: transparent; border: 1.5px dotted var(--slate); }
.glyph.online { background: var(--sage); border: 0; }
.glyph.idle { background: var(--ochre); border: 0; border-radius: 0; clip-path: polygon(50% 0, 100% 100%, 0 100%); }
.glyph.away { background: var(--rust); border: 0; border-radius: 0; }
.glyph.offline { background: transparent; border: 2px solid var(--locked); border-radius: 0; }
/* Feedback has one in-flow shell track. Only its interior scrolls or changes
   when a retained result is cleared or an ordinary toast expires. */
.feedback {
  grid-area: feedback; position: relative; min-width: 0; min-height: 0;
  overflow-y: scroll; overflow-x: hidden; overflow-anchor: none;
  padding: var(--space-2); border: 1px solid var(--rule);
  background: var(--paper); overflow-wrap: anywhere;
}
/* Match the shared keyboard ring, inset by its width so F cannot clip it. */
.feedback:focus-visible { outline: 2px solid var(--focus); outline-offset: -2px; }
/* An empty F is visually quiet: its edge and fill go transparent while the
   grid track (--feedback-height) and the 1px border widths stay, so its box
   and every control above it keep their exact place. Any child in one of its
   three hosts restores the visible row. The host ids must match toast-host
   (toast), decision-feedback-result (renderFeedback) and operator-token-entry
   (renderOperatorTokenEntry) in client.ts. A browser without :has() drops this
   rule and keeps the bordered row, which is the previous look. */
.feedback:not(:has(#toast-host > *, #decision-feedback-result > *, #operator-token-entry > *)) {
  border-color: transparent; background: transparent;
}
/* The notice basis and dialog measure are derived beside their constants above STYLES. */
.operator-token-entry { display: flex; align-items: center; gap: var(--space-2); flex-wrap: wrap; }
.operator-token-entry p { margin: 0; flex: 1 1 ${OPERATOR_TOKEN_NOTICE_BASIS_PX}px; }
.operator-token-dialog {
  width: min(${OPERATOR_TOKEN_DIALOG_MEASURE_CH}ch, calc(100vw - 2 * var(--space-4))); padding: var(--space-4);
  background: var(--surface); color: var(--ink); border: 1px solid var(--rule-2); border-radius: var(--rad-lg);
}
/* MODAL_SCRIM, shared with .intel-modal-backdrop. */
.operator-token-dialog::backdrop { background: ${MODAL_SCRIM}; }
.operator-token-dialog h2 { margin: 0 0 var(--space-2); font-size: var(--text-lg); }
.operator-token-dialog p { margin: 0 0 var(--space-2); color: var(--ink-2); }
.operator-token-dialog label { display: block; margin-bottom: var(--space-1); font-weight: ${OPERATOR_TOKEN_LABEL_WEIGHT}; }
/* --ink-3 is the control boundary every input wears (see .btn). */
.operator-token-dialog input { width: 100%; padding: var(--space-1) var(--space-2); border: 1px solid var(--ink-3); border-radius: var(--rad); font: inherit; color: var(--ink); background: var(--surface-2); }
.operator-token-error { color: var(--rust); margin-top: var(--space-2); }
.operator-token-actions { display: flex; justify-content: flex-end; gap: var(--space-2); margin-top: var(--space-3); }
.toast {
  background: var(--ink); color: var(--paper); padding: var(--space-2);
  border-radius: var(--rad); font-size: var(--text-sm);
}
.toast.error { background: var(--rust); color: var(--paper); }
.layer-card { background: var(--surface-2); border: 1px solid var(--rule); border-radius: var(--rad); padding: var(--space-2); }
.layer-card h4 { margin: 0 0 4px; font-size: var(--text-sm); font-weight: 600; }
.layer-card p { margin: 0; font-size: var(--text-xs); color: var(--ink-3); }
.chat-thread { display: flex; flex-direction: column; gap: var(--space-2); padding-bottom: 12px; }
.chat-msg { padding: 8px 10px; border-radius: var(--rad); border: 1px solid var(--rule); background: var(--surface); max-width: 78%; }
.chat-msg.system { background: var(--paper-3); color: var(--ink-3); font-size: var(--text-sm); max-width: 100%; }
.chat-msg.agent { align-self: flex-start; }
.chat-msg.operator { align-self: flex-end; background: var(--ink); color: var(--paper); }
.chat-msg .meta { font-size: 10px; color: var(--ink-3); margin-top: 4px; }
.composer { display: flex; gap: var(--space-2); padding: var(--space-2); border-top: 1px solid var(--rule); }
.composer input { flex: 1; padding: 6px 8px; border: 1px solid var(--ink-3); border-radius: var(--rad); font-family: var(--sans); }
.wizard-step { padding: 10px; border: 1px solid var(--rule); border-radius: var(--rad); margin-bottom: 8px; background: var(--surface); }
.wizard-step.active { border-color: var(--ink); }
.wizard-step.done { background: var(--sage-bg); border-color: var(--sage); }
.code-block { font-family: var(--mono); background: var(--paper-3); padding: var(--space-2); border-radius: var(--rad); font-size: var(--text-sm); overflow-x: auto; }
.policy-center { max-width: 980px; margin: 0 auto; }
.policy-center .eyebrow { margin: 0 0 6px; color: var(--ink-3); font-family: var(--mono); font-size: var(--text-sm); letter-spacing: 0; }
.policy-center h1 { font-family: var(--serif); font-size: var(--text-display); line-height: 1.08; font-weight: 400; margin: 0 0 10px; }
.policy-subtitle { max-width: 860px; color: var(--ink-2); font-size: 15px; margin: 0 0 24px; }
.policy-panel { background: var(--surface); border: 1px solid var(--rule); border-radius: var(--rad-lg); padding: 20px; margin: 18px 0; }
.policy-panel h2 { font-family: var(--serif); font-size: var(--text-xl); font-weight: 400; margin: 0 0 14px; }
.recommendation-list { display: grid; gap: var(--space-2); }
.recommendation-row { display: grid; grid-template-columns: minmax(0, 1fr) auto; gap: var(--space-3); align-items: center; border: 1px solid var(--rule); border-radius: var(--rad); padding: var(--space-3); background: var(--surface); }
.recommendation-row h3 { margin: 0 0 4px; font-size: var(--text-base); }
.recommendation-row p { margin: 0; color: var(--ink-3); font-size: var(--text-sm); }
.recommendation-actions { display: flex; flex-wrap: wrap; gap: var(--space-2); justify-content: flex-end; }
.recommendation-stats { display: flex; flex-wrap: wrap; gap: 6px; margin-top: 8px; }
.auto-trigger-rule-list { display: grid; gap: var(--space-3); }
.auto-trigger-rule-row { border: 1px solid var(--rule); border-radius: var(--rad); padding: var(--space-3); background: var(--surface); }
.auto-trigger-rule-head { display: flex; justify-content: space-between; gap: var(--space-3); align-items: start; }
.auto-trigger-rule-head h3 { margin: 0 0 4px; font-size: var(--text-base); overflow-wrap: anywhere; }
.auto-trigger-rule-head p { margin: 0; color: var(--ink-3); font-size: var(--text-sm); }
.rung-badge { border: 1px solid var(--rule-2); border-radius: 999px; padding: 3px 9px; font-family: var(--mono); font-size: var(--text-xs); white-space: nowrap; }
.auto-trigger-rule-grid { display: grid; grid-template-columns: minmax(140px, 220px) minmax(0, 1fr); gap: var(--space-3); margin-top: var(--space-3); align-items: center; }
.auto-trigger-trend { min-height: 28px; display: flex; flex-direction: column; align-items: flex-start; gap: 6px; }
.trend-bars { display: flex; align-items: flex-end; gap: 3px; min-height: 24px; }
/* Each outcome is a shape as well as a hue: a tall filled bar went ahead,
   a short filled bar was stopped, an outline is anything else. The outline
   is --ink-3 (4.6:1 or more on every fill), not --ink-4 (under 3:1). The
   legend names each shape with its count. */
.trend-bar { width: 7px; height: 24px; border-radius: 2px; display: inline-block; box-sizing: border-box; background: transparent; border: 1.5px solid var(--ink-3); }
.trend-bar.good { background: var(--sage); border: 0; }
.trend-bar.warn { background: var(--ochre); border: 0; height: 12px; }
.trend-bar.pending { background: transparent; border: 1.5px solid var(--ink-3); }
.trend-legend { display: flex; flex-wrap: wrap; gap: 2px 12px; font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-2); }
.trend-legend span { display: inline-flex; align-items: flex-end; gap: 5px; }
.trend-legend .trend-bar { width: 6px; height: 12px; }
.trend-legend .trend-bar.warn { height: 6px; }
.history-strip { display: flex; flex-wrap: wrap; gap: 5px; min-height: 28px; align-items: center; }
.history-chip { border: 1px solid var(--rule); border-radius: 999px; padding: 2px 7px; font-family: var(--mono); font-size: var(--text-xs); background: var(--paper-3); }
.history-chip.auto_proceeded, .history-chip.operator_approved { color: var(--sage); background: var(--sage-bg); }
.history-chip.operator_canceled, .history-chip.operator_revoked { color: var(--ochre); background: var(--ochre-bg); }
.auto-trigger-form { display: grid; grid-template-columns: repeat(5, minmax(100px, 1fr)) auto; gap: var(--space-2); margin-top: var(--space-3); align-items: end; }
.auto-trigger-form label { display: grid; gap: 4px; color: var(--ink-3); font-size: var(--text-xs); font-family: var(--mono); }
.auto-trigger-form input { width: 100%; box-sizing: border-box; border: 1px solid var(--ink-3); border-radius: var(--rad); padding: 6px 8px; font: inherit; color: var(--ink); background: var(--surface-2); }
@media (max-width: 760px) {
  .recommendation-row, .auto-trigger-rule-grid, .auto-trigger-form { grid-template-columns: 1fr; }
  .recommendation-actions { justify-content: flex-start; }
}`;
