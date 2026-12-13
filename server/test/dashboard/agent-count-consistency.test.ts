// fail-before-exempt: simplification: Wave 3 unified console refactor and TS diagnostic burn-down
import { getClientScript } from "../../src/dashboard/v1_1/client.js";
import { describe, expect, it } from "vitest";

describe("dashboard wrapped-agent count surfaces", () => {
  it("derives sidebar, Agents, and Health counts from state.agents", async () => {
    const client = getClientScript();

    // Inventory totals now distinguish an unread roster from an empty roster.
    expect(client).toContain("const total = loaded ? state.agents.length : null;");
    expect(client).toContain('const totalAgents = sourceLoaded(HUB + "/agents") ? state.agents.length : "Unknown";');
    expect(client).toContain(
      "'<section class=\"card\"><h3>Agents (' + (sourceLoaded(HUB + \"/agents\") ? state.agents.length : \"Unknown\")"
    );
  });
});
