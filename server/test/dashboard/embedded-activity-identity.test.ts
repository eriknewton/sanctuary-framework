// fail-before-exempt: This change explicitly restores test environment state already restored by createTempFortress cleanup; production behavior is unchanged.
import { expect, it, vi } from "vitest";
import { mkdir, symlink, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { createSanctuaryServer } from "../../src/index.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { DashboardApprovalChannel } from "../../src/principal-policy/dashboard.js";
import { generateDefaultPolicyYaml } from "../../src/principal-policy/loader.js";
import { APPROVAL_AGGREGATOR_AUDIT_OPS } from "../../src/principal-policy/approval-aggregator.js";
import { fortressOwnerLabel } from "../../src/paths.js";
import { createTempFortress, TEST_PASSPHRASE } from "../helpers/temp-fortress.js";
import { getFreePort } from "../helpers/free-port.js";
import type { AddressInfo } from "node:net";
import type { Server } from "node:http";

it("shows aggregator activity without a primary identity on a non-canonical storage path", async () => {
  const previous = new Map(["SANCTUARY_STORAGE_PATH", "SANCTUARY_DASHBOARD_PORT", "SANCTUARY_DASHBOARD_HOST", "SANCTUARY_DASHBOARD_AUTH_TOKEN"]
    .map(key => [key, process.env[key]]));
  const fortress = await createTempFortress("embedded-activity");
  let app: Awaited<ReturnType<typeof createSanctuaryServer>> | undefined;
  let channel: DashboardApprovalChannel | undefined;
  const start = DashboardApprovalChannel.prototype.start;
  vi.spyOn(DashboardApprovalChannel.prototype, "start").mockImplementation(async function (this: DashboardApprovalChannel) {
    channel = this;
    await start.call(this);
  });
  const aggregatorBinding = vi.spyOn(DashboardApprovalChannel.prototype, "setApprovalAggregator");
  const token = "embedded-activity-test";
  try {
    await mkdir(fortress.storagePath, { recursive: true });
    const alias = join(fortress.home, "alias");
    await symlink(fortress.storagePath, alias);
    process.env.SANCTUARY_STORAGE_PATH = alias;
    process.env.SANCTUARY_DASHBOARD_PORT = String(await getFreePort());
    process.env.SANCTUARY_DASHBOARD_HOST = "127.0.0.1";
    process.env.SANCTUARY_DASHBOARD_AUTH_TOKEN = token;
    await writeFile(join(alias, "principal-policy.yaml"), generateDefaultPolicyYaml().replace("type: stderr", "type: dashboard"));
    app = await createSanctuaryServer({ storage: new MemoryStorage(), passphrase: TEST_PASSPHRASE });
    expect(app.identityManager.getPrimaryIdentityId()).toBeNull();
    expect(`fortress:${app.config.storage_path}`).not.toBe(fortressOwnerLabel(app.config.storage_path));
    const aggregator = aggregatorBinding.mock.calls[0]![0]!;
    await aggregator.ingest({ phase: "requested", operation: "state_export", tier: 1,
      reason: "tier1_always_approve", context: { operation: "state_export", namespace: "fixture" },
      request_timestamp: new Date().toISOString(), correlation_id: "activity-fixture" });
    await app.auditLog.flush();
    const row = (await app.auditLog.query({})).entries.find(entry => entry.operation === APPROVAL_AGGREGATOR_AUDIT_OPS.AGGREGATED)!;
    expect(row).toBeDefined();
    const address = (channel as unknown as { httpServer: Server }).httpServer.address() as AddressInfo;
    const response = await fetch(`http://127.0.0.1:${address.port}/api/hub/activity`, { headers: { Authorization: `Bearer ${token}` } });
    expect(response.status).toBe(200); // The authenticated activity endpoint must serve the real aggregator row.
    expect(await response.text()).toContain(`${row.timestamp}|${row.operation}|${row.identity_id}`);
  } finally {
    try { await app?.cleanup(); } finally {
      try { await channel?.stop(); } finally {
        vi.restoreAllMocks();
        try { await fortress.cleanup(); } finally {
          for (const [key, value] of previous) {
            if (value === undefined) delete process.env[key]; else process.env[key] = value;
          }
        }
      }
    }
  }
});
