/**
 * Playwright e2e for Finding ZZ (v1.2.0-rc.5): the dashboard SPA must
 * fetch /intelligence/status (and other GETs) with cache-busting so
 * WebKit/Safari does not serve a stale prior response after a substrate
 * flip. rc.4's existing e2e suite passes under both Chromium and
 * Playwright WebKit because Playwright's bundled WebKit build does not
 * reproduce real Safari's HTTP cache behavior on localhost. This test
 * verifies the fix shape directly: every GET the SPA issues to
 * /api/hub/* must carry both a `_t=<epoch>` query string AND a
 * `cache: "no-store"` request init (surfaced via the `Cache-Control`
 * request header). Either alone is insufficient. Safari has been
 * documented to ignore `no-store` on responses with ETags but no
 * Last-Modified, and a heuristic cache may reuse a URL that varies
 * only by query string when no Cache-Control is set. Belt + suspenders.
 *
 * The acceptance criterion is operator-visible: after a substrate flip,
 * subsequent /intelligence/status GETs reach the server (not the
 * cache), so the SPA's view tracks server state.
 */
import { test, expect } from "./fixtures/dashboard.js";

test.describe("Finding ZZ rc.5: GET requests carry cache-bust + no-store", () => {
  test("every /api/hub/* GET request includes _t query string + Cache-Control: no-cache header", async ({
    page,
    dashboard,
  }) => {
    const seenGets: { url: string; cacheControl: string | null }[] = [];

    page.on("request", (req) => {
      if (req.method() !== "GET") return;
      const u = req.url();
      if (u.indexOf("/api/hub/") < 0) return;
      seenGets.push({
        url: u,
        cacheControl: req.headers()["cache-control"] ?? null,
      });
    });

    await page.goto(dashboard.url);
    await page.locator("#app").waitFor();
    await page.locator('[data-pill="version"]').waitFor();

    // Wait long enough for the initial fetchAll cycle to issue its
    // /policies, /activity, /intelligence/status, and /chat/concierge
    // /history GETs.
    await page.waitForTimeout(500);

    expect(
      seenGets.length,
      "fetchAll must have issued at least one GET to /api/hub/*",
    ).toBeGreaterThan(0);

    for (const g of seenGets) {
      expect(
        g.url,
        `every GET must carry _t=<epoch>; saw: ${g.url}`,
      ).toMatch(/[?&]_t=\d+(&|$)/);
      expect(
        g.cacheControl,
        `every GET must send Cache-Control: no-cache; saw: ${g.cacheControl} for ${g.url}`,
      ).toBe("no-cache");
    }
  });
});
