// fail-before-exempt: simplification: Wave 3 unified console refactor and TS diagnostic burn-down
/** SEC-038: the shipped HTTP shell never embeds its configured operator credential. */
import { afterEach, describe, expect, it } from "vitest";
import { startDashboardServer, type DashboardHandle } from "../../src/dashboard/server.js";
import { generateLoginHTML } from "../../src/principal-policy/dashboard-html.js";

let handle: DashboardHandle | undefined;
afterEach(async () => { await handle?.stop(); });

describe("SEC-038: dashboard HTML does not embed the configured auth token", () => {
  it.each(["test-secret-token-abc123def456", "some-other-token"])("keeps configured token %s out of the served shell", async token => {
    handle = await startDashboardServer({ port: 0, mode: "standalone", authToken: token,
      sources: { mode: "standalone", server_version: "test" } });
    const response = await fetch(handle.url, { headers: { Authorization: `Bearer ${token}` } });
    expect(response.status).toBe(200);
    const html = await response.text();
    expect(html).not.toContain(token);
    expect(html).toContain('sessionStorage.getItem("authToken")');
  });
  it("keeps login token entry client-side", () => {
    const html = generateLoginHTML({ serverVersion: "test" });
    expect(html).toContain("/auth/session");
    expect(html).not.toContain("test-secret-token-abc123def456");
  });
});
