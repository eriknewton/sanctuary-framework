// fail-before-exempt: simplification: Wave 1A feature museum excision
/** Dashboard render caching and retained agent-inspection surfaces. */

import { describe, expect, it } from "vitest";
import { getClientScript } from "../../../src/dashboard/v1_1/index.js";

describe("dashboard route cache and retired copy", () => {

  it("keeps normal-route caching", () => {
    const script = getClientScript();
    expect(script).toContain("__renderCache");
    expect(script).toContain("__renderCache.route !== state.route || __renderCache.html !== nextHtml");
    expect(script).toContain("__renderCache.route = state.route");
    expect(script).toContain("main.innerHTML = nextHtml");
  });

  it("retires the v1.1.6 'Suggestion to concierge' stub copy", () => {
    const script = getClientScript();
    expect(script).not.toContain("Suggestion to concierge");
    expect(script).not.toContain("Direct commands land in v1.2");
    expect(script).not.toContain('id="chat-input"');
    expect(script).not.toContain('id="chat-composer"');
  });

  it("retires the v1.1.7 'What you can do today' landing card", () => {
    const script = getClientScript();
    // Hard-anchor on the v1.1.7 landing-card heading + the "ships in v1.2"
    // deferral copy. Both are gone in v1.2 because the concierge IS the
    // surface that v1.1.7 deferred.
    expect(script).not.toContain("<h1>What you can do today</h1>");
    expect(script).not.toContain("Direct chat with the concierge ships in v1.2.");
  });
});

describe("v1.2 dashboard click-to-inspect (WP-V1.2 reshape)", () => {
  it("agent-detail view embeds the inspect panel", () => {
    const script = getClientScript();
    expect(script).toContain("function renderAgentInspectPanel(agent)");
    // The agent-detail render calls into renderAgentInspectPanel and
    // keeps the panel in the entity Overview beside activity and approvals.
    expect(script.match(/function renderAgentDetail\(\)[\s\S]*?\n\}\n/)![0]).toContain("renderAgentInspectPanel(a)");
  });

  it("inspect CTA uses the click-to-inspect framing copy (read-only)", () => {
    const script = getClientScript();
    // The CTA opens a read-only inspect panel; no chat session, no
    // Tier 1 approval ask, the click is a plain navigate.
    expect(script).toContain('data-action="agent-inspect-open"');
    expect(script).toContain(">Open inspect panel<");
    // Hard-anchor against direct-agent chat framing.
    expect(script).not.toContain(">Open direct chat<");
    expect(script).not.toContain('data-action="direct-agent-start"');
  });

  it("inspect-open handler hits the new /agents/:id/inspect/open route", () => {
    const script = getClientScript();
    expect(script).toContain("async function onAgentInspectOpen(agentId)");
    expect(script).toContain('"/agents/" + encodeURIComponent(agentId) + "/inspect/open"');
    // Optimistic-render keyed on openingAgentId while the round-trip
    // is in flight.
    expect(script).toContain("openingAgentId");
  });

  it("direct-agent send + end handlers are removed", () => {
    const script = getClientScript();
    expect(script).not.toContain("async function onDirectAgentSend");
    expect(script).not.toContain("async function onDirectAgentEnd");
    expect(script).not.toContain('/chat/agents/');
  });

  it("inspect panel uses no em-dashes (public-facing copy hard gate)", () => {
    const script = getClientScript();
    const fnMatch = script.match(/function renderAgentInspectPanel\(agent\)\s*\{[\s\S]+?return\s*'<div class="card">'[\s\S]+?'<\/div>';\n\s*\}/);
    expect(fnMatch).toBeTruthy();
    if (fnMatch) {
      expect(fnMatch[0]).not.toMatch(/—/);
    }
  });
});
