
/** Console CSS section, composed in source order by the HTML shell. */
export const styles = String.raw`.agents-list {
  background: var(--surface);
  border: 1px solid var(--rule);
  border-radius: var(--rad-lg);
  overflow: hidden;
}
.agents-list-head {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 110px 120px 88px;
  gap: 12px;
  padding: 10px 16px;
  border-bottom: 1px solid var(--rule);
  background: var(--paper-2);
  font-family: var(--mono);
  font-size: 10px;
  letter-spacing: 0.06em;
  text-transform: uppercase;
  color: var(--ink-3);
}
.agents-list .agent-row {
  display: grid;
  grid-template-columns: minmax(0, 1fr) 110px 120px 88px;
  gap: 12px;
  padding: 14px 16px;
  border-bottom: 1px solid var(--rule);
  align-items: center;
  cursor: pointer;
  transition: background 120ms ease;
}
.agents-list .agent-row:last-child { border-bottom: 0; }
.agents-list .agent-row:hover { background: var(--paper-2); }
.agents-list .agent-row.selected {
  background: var(--paper-2);
  box-shadow: inset 3px 0 0 var(--ink);
}
.agent-identity { display: flex; align-items: center; gap: 10px; min-width: 0; }
.agent-glyph {
  width: 28px; height: 28px;
  border-radius: var(--rad);
  background: var(--paper-3);
  border: 1px solid var(--rule);
  display: grid; place-items: center;
  flex-shrink: 0;
  font-family: var(--mono);
  font-size: 11px;
  color: var(--ink-2);
  font-weight: 600;
}
.agent-name {
  display: flex; flex-direction: column; min-width: 0;
}
.agent-name strong {
  font-size: var(--text-base); font-weight: 500;
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
}
.agent-name small {
  font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-3);
  white-space: nowrap; overflow: hidden; text-overflow: ellipsis;
  display: block;
}
.agent-state {
  display: inline-flex; align-items: center; gap: 6px;
  font-size: var(--text-xs);
  font-family: var(--mono);
}
/* Agent state dots (agentStateClass in client.ts), one shape per state:
   the pass circle (live), the warn triangle (idle), the fault square (off:
   an error), the hollow solid locked square (locked) and the hollow dotted
   unknown ring (unknown and the default). The word sits beside every dot.
   No pulse: the design allows no motion on a state mark. */
.state-dot {
  display: inline-block; flex: none;
  width: 8px; height: 8px; box-sizing: border-box; border-radius: 50%;
  background: transparent; border: 1.5px dotted var(--slate);
}
.state-dot.live { background: var(--sage); border: 0; }
.state-dot.idle { background: var(--ochre); border: 0; border-radius: 0; clip-path: polygon(50% 0, 100% 100%, 0 100%); }
.state-dot.off { background: var(--rust); border: 0; border-radius: 0; }
.state-dot.locked { background: transparent; border: 2px solid var(--locked); border-radius: 0; }
.agent-last {
  font-family: var(--mono); font-size: var(--text-xs); color: var(--ink-3);
}
/* Inspect pane (combined with .card outer wrapper for the
 * renderAgentInspectPanel return-shape regex anchored in
 * dashboard-welcome.test.ts:152). The .inspect-pane modifier overrides
 * .card padding so internal sections control their own spacing.
 */
.inspect-pane {
  padding: 0;
  display: flex; flex-direction: column;
  position: sticky;
  top: 20px;
  max-height: calc(100vh - 100px);
  overflow: hidden;
}
.inspect-head {
  padding: 16px 18px;
  border-bottom: 1px solid var(--rule);
  display: flex; flex-direction: column; gap: 10px;
}
.inspect-head .row1 {
  display: flex; align-items: center; gap: 10px;
}
.inspect-head h3 {
  font-family: var(--serif); font-weight: 500;
  font-size: 17px; margin: 0;
}
.inspect-head .meta {
  display: flex; gap: 6px; flex-wrap: wrap;
}
.inspect-body {
  overflow-y: auto;
  padding: 4px 18px 18px;
}
.inspect-section {
  padding: 14px 0;
  border-bottom: 1px solid var(--rule);
}
.inspect-section:last-child { border-bottom: 0; }
.inspect-section h4 {
  font-family: var(--mono);
  font-size: 10px;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--ink-3);
  margin: 0 0 10px;
  display: flex; align-items: center; justify-content: space-between;
}
.inspect-section h4 .count {
  font-family: var(--mono);
  background: var(--paper-3);
  border-radius: 999px;
  padding: 1px 7px;
  color: var(--ink-2);
  font-size: 10px;
}
.approval-row {
  background: var(--ochre-bg);
  border: 1px solid var(--ochre);
  border-radius: var(--rad);
  padding: 10px 12px;
  margin-bottom: 8px;
  display: flex; flex-direction: column; gap: 8px;
}
.approval-row .what { font-size: var(--text-base); color: var(--ink); }
.approval-row .what .pill { margin-right: 6px; }
.approval-row .why {
  font-size: var(--text-sm); color: var(--ink-2);
  padding-left: 10px;
  border-left: 2px solid var(--ochre);
}
.approval-row .actions { display: flex; gap: 6px; justify-content: flex-end; }
.timeline {
  display: flex; flex-direction: column; gap: 0;
  position: relative;
  padding-left: 14px;
}
.timeline::before {
  content: "";
  position: absolute;
  left: 4px; top: 6px; bottom: 6px;
  width: 1px;
  background: var(--rule);
}
.timeline-item {
  position: relative;
  padding: 6px 0 10px;
  font-size: var(--text-sm);
}
/* A timeline row with no verdict wears the neutral dash in --ink-3; the
   pass circle, warn triangle and fault square are kept for rows that
   carry an observed outcome. 14px puts the 2px dash on the 8px marks'
   centre line (11px top plus half of 8px, less half of 2px). */
.timeline-item::before {
  content: "";
  position: absolute;
  left: -14px; top: 14px;
  width: 8px; height: 2px;
  border-radius: 1px;
  background: var(--ink-3);
}
.timeline-item.ok::before { top: 11px; height: 8px; border-radius: 50%; background: var(--sage); }
.timeline-item.warn::before { top: 11px; height: 8px; border-radius: 0; background: var(--ochre); clip-path: polygon(50% 0, 100% 100%, 0 100%); }
.timeline-item.fail::before { top: 11px; height: 8px; border-radius: 0; background: var(--rust); }
.timeline-item .ts {
  font-family: var(--mono); font-size: 10px;
  color: var(--ink-3);
  letter-spacing: 0.02em;
}
.timeline-item .what {
  margin-top: 2px; color: var(--ink); font-size: var(--text-base);
}
.timeline-item .att {
  margin-top: 4px;
  display: inline-flex;
}
.policy-line {
  display: flex; justify-content: space-between; align-items: center;
  padding: 5px 0; font-size: var(--text-base);
  border-bottom: 1px dashed var(--rule);
}
.policy-line:last-child { border-bottom: 0; }
.policy-line .k { color: var(--ink-3); }
.policy-line .v { font-family: var(--mono); font-size: var(--text-sm); color: var(--ink); }
/* Empty-state block for when no agents are wrapped. The
 * renderAgentsList empty-state branch begins with the literal
 * '<h1>Agents</h1>' (regex-pinned in agents-empty-state-canary.test.ts)
 * and the "No wrapped agents yet." copy is preserved verbatim.
 */
.agents-empty {
  background: var(--surface);
  border: 1px dashed var(--rule-2);
  border-radius: var(--rad-lg);
  padding: 56px 40px;
  text-align: center;
  max-width: 720px;
  margin: 32px auto;
}
.agents-empty .icon-frame {
  width: 64px; height: 64px;
  margin: 0 auto 18px;
  border: 1px solid var(--rule);
  border-radius: 50%;
  display: grid; place-items: center;
  position: relative;
}
.agents-empty .icon-frame::before,
.agents-empty .icon-frame::after {
  content: "";
  position: absolute;
  border: 1px solid var(--rule);
  border-radius: 50%;
}
.agents-empty .icon-frame::before { inset: -8px; opacity: 0.6; }
.agents-empty .icon-frame::after { inset: -16px; opacity: 0.3; }
.agents-empty .icon-frame .core {
  width: 22px; height: 22px;
  background: var(--ink);
  border-radius: 50%;
}
.agents-empty h2 {
  font-family: var(--serif);
  font-weight: 400;
  font-size: var(--text-xl);
  margin: 0 0 8px;
}
.agents-empty p {
  color: var(--ink-3);
  margin: 0 0 20px;
  font-size: var(--text-md);
  line-height: 1.55;
  max-width: 50ch;
  margin-left: auto; margin-right: auto;
}
.terminal-block {
  text-align: left;
  background: var(--paper-3);
  border: 1px solid var(--rule);
  border-radius: var(--rad);
  padding: 14px 16px;
  font-family: var(--mono);
  font-size: var(--text-base);
  margin: 0 auto 16px;
  max-width: 480px;
  display: flex; align-items: center; justify-content: space-between;
}
.terminal-block .cmd { color: var(--ink); }
.terminal-block .cmd .prompt { color: var(--ink-3); margin-right: 8px; user-select: none; }
.copy-btn {
  background: transparent; border: 0;
  color: var(--ink-3); cursor: pointer;
  font-family: var(--mono); font-size: var(--text-xs);
  padding: 2px 6px;
  border-radius: var(--rad);
}
.copy-btn:hover { color: var(--ink); background: var(--paper-2); }

/* Surface 5. Attestation badge gallery. */
.att-gallery {
  display: flex; flex-direction: column; gap: 24px;
  max-width: 1000px;
  margin: 0 auto;
}
.att-section {
  background: var(--surface);
  border: 1px solid var(--rule);
  border-radius: var(--rad-lg);
  padding: 22px 24px;
}
.att-section-head {
  display: flex; justify-content: space-between; align-items: baseline;
  gap: 12px;
  margin-bottom: 16px;
  padding-bottom: 12px;
  border-bottom: 1px solid var(--rule);
}
.att-section-head h2 {
  font-family: var(--serif);
  font-weight: 400;
  font-size: 19px;
  margin: 0 0 4px;
}
.att-section-head p {
  color: var(--ink-3);
  margin: 0;
  font-size: 13px;
  line-height: 1.5;
  max-width: 64ch;
}
.att-section-head .label {
  font-family: var(--mono);
  font-size: 10px;
  letter-spacing: 0.08em;
  text-transform: uppercase;
  color: var(--ink-3);
}
.att-row {
  display: grid;
  grid-template-columns: 240px 1fr;
  gap: 24px;
  padding: 14px 0;
  border-bottom: 1px dashed var(--rule);
  align-items: center;
}
.att-row:last-child { border-bottom: 0; }
.att-row .demo {
  display: flex; align-items: center; justify-content: flex-start;
  padding: 12px 16px;
  background: var(--paper-2);
  border: 1px solid var(--rule);
  border-radius: var(--rad);
  min-height: 56px;
}
.att-row .desc strong {
  font-size: 13px; display: block; margin-bottom: 3px;
}
.att-row .desc small {
  color: var(--ink-3); font-size: 12px;
  line-height: 1.5;
}

/* Global persistent badge. Lives in the topbar across every surface. */
.att-global {
  display: inline-flex; align-items: center;
  gap: 8px;
  padding: 4px 10px 4px 6px;
  border: 1px solid var(--rule);
  border-radius: 999px;
  background: var(--surface-2);
  font-family: var(--mono);
  font-size: 11px;
  color: var(--ink-2);
}
.att-global.verified { border-color: var(--sage); background: var(--sage-bg); color: var(--sage); }
.att-global.degraded { border-color: var(--ochre); background: var(--ochre-bg); color: var(--ochre); }
.att-global.unverified { border-color: var(--rust); background: var(--rust-bg); color: var(--rust); }
.att-global .seal {
  width: 18px; height: 18px;
  position: relative;
  flex-shrink: 0;
}
.att-global .seal-ring {
  position: absolute; inset: 0;
  border: 1.5px solid currentColor;
  border-radius: 50%;
}
.att-global .seal-ring.dashed { border-style: dashed; }
.att-global .seal-core {
  position: absolute; inset: 4px;
  background: currentColor;
  border-radius: 50%;
  opacity: 0.85;
}
.att-global.degraded .seal-core { background: transparent; border: 1px solid currentColor; }
.att-global.unverified .seal-core {
  background: transparent;
  border: 1px solid currentColor;
}
.att-global.unverified .seal-core::after {
  content: ""; position: absolute; inset: 0;
  background: currentColor; opacity: 0.4;
  clip-path: polygon(0 0, 100% 100%, 100% 90%, 10% 0);
}
.att-global .label {
  font-family: var(--mono);
  font-size: 11px;
  letter-spacing: 0.02em;
  text-transform: uppercase;
}
.att-global .hash {
  font-family: var(--mono);
  font-size: 10px;
  opacity: 0.7;
  border-left: 1px solid currentColor;
  padding-left: 8px;
  margin-left: 2px;
}

/* Per-agent badge. Square chip beside each agent. */
.att-agent {
  display: inline-flex; align-items: center;
  gap: 6px;
  padding: 3px 7px;
  border-radius: var(--rad);
  border: 1px solid var(--rule);
  background: var(--surface);
  font-family: var(--mono);
  font-size: 10px;
  color: var(--ink-2);
}
.att-agent .mark {
  width: 10px; height: 10px;
  border: 1.5px solid currentColor;
  border-radius: 2px;
  position: relative;
}
.att-agent.verified { color: var(--sage); border-color: var(--sage); background: var(--sage-bg); }
.att-agent.verified .mark { background: currentColor; }
.att-agent.degraded { color: var(--ochre); border-color: var(--ochre); background: var(--ochre-bg); }
.att-agent.unverified { color: var(--rust); border-color: var(--rust); background: var(--rust-bg); }
/* Unknown (renderAgentAttestationBadge's neutral): the slate unknown tone
   with the dashed border and a hollow dotted ring for its mark. */
.att-agent.neutral { color: var(--slate); border: 1px dashed var(--slate-line); background: var(--slate-bg); }
.att-agent.neutral .mark { border-style: dotted; border-radius: 50%; }
.att-agent.unverified .mark {
  background: repeating-linear-gradient(
    45deg, currentColor, currentColor 1px,
    transparent 1px, transparent 3px
  );
}

/* Per-action badge. Tiny inline tick on timeline rows. */
.att-action {
  display: inline-flex; align-items: center; gap: 4px;
  font-family: var(--mono);
  font-size: 10px;
  color: var(--ink-3);
  padding: 1px 6px;
  border-radius: 4px;
  background: var(--paper-3);
  border: 1px solid transparent;
}
/* Per-action ticks carry a shape per state as well as a hue: verified the
   pass circle, degraded the warn triangle, unverified the fault square,
   neutral (the signer was unreachable) the hollow dotted unknown ring in
   the slate unknown hue, never the disabled --ink-4. */
.att-action .tick {
  width: 7px; height: 7px; box-sizing: border-box;
  border-radius: 0;
  background: currentColor;
}
.att-action.verified { color: var(--sage); }
.att-action.verified .tick { border-radius: 50%; }
.att-action.degraded { color: var(--ochre); }
.att-action.degraded .tick { clip-path: polygon(50% 0, 100% 100%, 0 100%); }
.att-action.unverified { color: var(--rust); }
.att-action.neutral { color: var(--slate); }
.att-action.neutral .tick { background: transparent; border: 1.5px dotted var(--slate); border-radius: 50%; }

/* Custody-provenance badge stub (v1.x). Visibly stubbed with dashed border. */
.att-custody {
  display: inline-flex; align-items: center; gap: 8px;
  padding: 4px 10px 4px 6px;
  border-radius: var(--rad);
  border: 1px dashed var(--rule-2);
  background: var(--paper-3);
  color: var(--ink-3);
  font-family: var(--mono);
  font-size: 10px;
}
.att-custody .seal-stub {
  width: 16px; height: 16px;
  border: 1px dashed var(--ink-3);
  border-radius: 50%;
  position: relative;
  flex-shrink: 0;
}`;
