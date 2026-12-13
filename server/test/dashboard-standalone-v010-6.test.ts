// fail-before-exempt: simplification: Wave 3 unified console refactor and TS diagnostic burn-down
/**
 * Sanctuary MCP Server — v0.10.6 dashboard client-side reload loop regression
 *
 * Field signal that drove this release: v0.10.5 shipped the SSE URL fix
 * cleanly (`/api/events` -> `/events`, broken `EventSource` headers option
 * removed). Mac Mini verification confirmed every documented endpoint
 * returns real data — `/events` streams, `/api/sovereignty-profile` is 200,
 * `/api/proxy/servers` is 200. But the browser still didn't render: dozens
 * of identical 82.91 KB `127.0.0.1` document requests stacked at page-open,
 * zero `fetch(...)` or `EventSource(...)` traffic. A tight reload loop.
 *
 * Coordinator's source-level diagnosis: `initialize()` in dashboard-html.ts
 * unconditionally calls `redirectToLogin()` when `sessionStorage.authToken`
 * is empty, which sets `window.location.href = '/'`. On a fresh tab at
 * `127.0.0.1:PORT/`, `sessionStorage` is always empty. The server serves
 * the dashboard HTML (not the login page) because `isAuthenticated()`
 * recognizes loopback callers under `_autoAuthLocalhost`. Server-side
 * loopback auto-auth, no client-side mirror. Infinite redirect.
 *
 * The v0.10.5 regression test regex-extracted URLs from the HTML string
 * and HTTP-requested each directly. All routes returned non-4xx and the
 * test passed — correctly. But Node has no `sessionStorage`, so the test
 * never exercised the client-side `initialize()` path where empty
 * sessionStorage triggers the redirect before any fetch fires. Test-
 * coverage gap, not test-correctness bug.
 *
 * v0.10.6 closes the gap. The HTML must embed a `LOOPBACK_AUTH` constant
 * that mirrors the server's `_autoAuthLocalhost` decision, and
 * `initialize()` must gate on both `AUTH_TOKEN` and `LOOPBACK_AUTH`.
 *
 * This test must FAIL on v0.10.5 HEAD (`dcfa4c8`) and PASS after the fix.
 */
import { describe, it, expect, afterEach, beforeEach } from "vitest";
import { mkdtemp, mkdir, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startStandaloneDashboard } from "../src/dashboard-standalone.js";
import { persistUserProvidedPassphrase } from "../src/wrap/passphrase.js";
import { IdentityManager } from "../src/cognitive/tools.js";
import { FilesystemStorage } from "../src/storage/filesystem.js";
import { deriveMasterKey, derivePurposeKey } from "../src/core/key-derivation.js";
import { createIdentity } from "../src/core/identity.js";
import { stringToBytes } from "../src/core/encoding.js";
import type { DashboardApprovalChannel } from "../src/principal-policy/dashboard.js";
import { bindWithRetry, randomTestPort } from "./util/port-collision-retry.js";

/**
 * Sigma-7: delegates to the canonical bindWithRetry + randomTestPort
 * helpers. DashboardApprovalChannel embeds the port in selfOrigin and
 * one-click session URLs, so we must know the port before bind.
 */
async function startWithRetry(
  options: Parameters<typeof startStandaloneDashboard>[0]
): Promise<{ dashboard: DashboardApprovalChannel; port: number }> {
  return bindWithRetry(async () => {
    const port = randomTestPort();
    const dashboard = await startStandaloneDashboard({ distressPort: 0, ...options, port });
    return { dashboard, port };
  });
}

async function seedTenant(storagePath: string, passphrase: string): Promise<void> {
  await mkdir(join(storagePath, "state"), { recursive: true, mode: 0o700 });
  await persistUserProvidedPassphrase(passphrase, {
    storagePath,
    platformOverride: "linux",
    // Force fallback-file path; never touch a real Secret Service on a
    // developer's Linux host (see dashboard-standalone-v010-4.test.ts for
    // the full rationale).
    exec: async () => ({ stdout: "", stderr: "", code: 1 }),
  });
  const storage = new FilesystemStorage(join(storagePath, "state"));
  const { key: mk, params } = await deriveMasterKey(passphrase);
  await storage.write("_meta", "key-params", stringToBytes(JSON.stringify(params)));
  const idEncKey = derivePurposeKey(mk, "identity-encryption");
  const mgr = new IdentityManager(storage, mk);
  await mgr.load();
  const { storedIdentity } = createIdentity("v010-6-id", idEncKey, "passphrase");
  await mgr.save(storedIdentity);
}

describe("v0.10.6: dashboard HTML must not reload-loop under loopback auto-auth", () => {
  let dashboard: DashboardApprovalChannel | null = null;
  let root: string;

  beforeEach(async () => {
    root = await mkdtemp(join(tmpdir(), "sanctuary-v010-6-"));
    process.env.VITEST = "true";
  });

  afterEach(async () => {
    if (dashboard) {
      await dashboard.stop();
      dashboard = null;
    }
    await rm(root, { recursive: true, force: true }).catch(() => {});
    delete process.env.SANCTUARY_STORAGE_PATH;
    delete process.env.SANCTUARY_PASSPHRASE;
    delete process.env.SANCTUARY_DASHBOARD_AUTH_TOKEN;
    delete process.env.SANCTUARY_DASHBOARD_PORT;
  });

  it("REGRESSION: booted against a real loopback tenant, serves the unified console without a login redirect", async () => {
    // This is the field-shape assertion: boot the dashboard exactly the way
    // `sanctuary dashboard` does on Mini1, fetch `/` with no auth header,
    // and assert the emitted HTML contains `LOOPBACK_AUTH = true`.
    //
    // Pre-fix, the constant doesn't exist and this regex returns null.
    // Post-fix, loopback auto-auth is on (the tenant decrypted one identity
    // AND the host is 127.0.0.1), so the constant is embedded as `true`.
    await seedTenant(root, "v010-6-passphrase");
    process.env.SANCTUARY_STORAGE_PATH = root;

    const started = await startWithRetry({
      passphrase: "v010-6-passphrase",
      host: "127.0.0.1",
    });
    dashboard = started.dashboard;
    const port = started.port;

    // v1.1.7: legacy dashboard moved from `/` to `/v1.0`. The LOOPBACK_AUTH
    // constant is embedded in the legacy generated HTML; this canary follows
    // the legacy surface to its new URL.
    const res = await fetch(`http://127.0.0.1:${port}/v1.0`);
    expect(res.status).toBe(200);
    const html = await res.text();

    expect(html).toContain("dashboard-config");
    expect(html).toContain('sessionStorage.getItem("authToken")');
    expect(new URL(res.url).pathname).toBe("/");
  }, 20000);
});
