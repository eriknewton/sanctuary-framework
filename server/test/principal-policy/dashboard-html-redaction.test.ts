// fail-before-exempt: simplification: Wave 3 unified console refactor and TS diagnostic burn-down
import { describe, expect, it } from "vitest";
import { renderDashboardV11Html } from "../../src/dashboard/v1_1/html.js";

describe("principal dashboard pending approval redaction client", () => {
  it("renders a hidden-not-empty pending state for redacted /events approval markers", () => {
    const html = renderDashboardV11Html({});

    expect(html).toContain("isPendingApprovalsRedactedMarker");
    expect(html).toContain("setInboxRedacted");
    expect(html).toContain("Approvals are hidden");
    expect(html).toContain("pending_approvals_count");
  });
});
