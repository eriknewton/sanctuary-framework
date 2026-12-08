/** Reproducible HTTP cost drill with a full persisted audit window and a moving chain. */
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import os, { tmpdir } from "node:os";
import { syncBuiltinESMExports } from "node:module";
import type { Server } from "node:net";
import { startStandaloneDashboard } from "../src/dashboard-standalone.js";
import { establishMaster } from "../src/core/master-custody.js";
import { FilesystemStorage } from "../src/storage/filesystem.js";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";
const SECOND = 1000;
const TOKEN = "overview-measurement-token";
import { AuditLog } from "../src/operational/audit-log.js";
import { prepopulateAudit } from "./measure-audit-append.js";

/** Run manually with npx tsx scripts/measure-overview-home.ts; no test runner imports this drill. */
async function main() {
  const root = await mkdtemp(join(tmpdir(), "ov-cost-"));
  // Config discovery must stay in the measurement fixture, never the operator's home.
  const originalHomedir = os.homedir;
  os.homedir = () => root; syncBuiltinESMExports();
  const fortress = join(root, "fortress");
  const statePath = join(fortress, "state");
  await mkdir(statePath, { recursive: true });
  const configPath = join(root, "measurement-config.json");
  await writeFile(configPath, JSON.stringify({ dashboard: { auto_open: false } }));
  const storage = new FilesystemStorage(statePath);
  let stop: (() => Promise<void>) | undefined;
  const custody = await establishMaster({ storage, passphrase: TOKEN,
    firstRun: { installMode: "headless", mintRecoveryKey: false }, storagePathHint: fortress });
  try {
  const key = custody.masterKey;
  const ENTRIES = 25_000; // Approximate the operator's 25,762-row installation.
  const READS = 10; // Requested consecutive HTTP samples.
  class FixtureLog extends AuditLog {
    constructor(backend: ConstructorParameters<typeof AuditLog>[0], _key: Uint8Array, config?: ConstructorParameters<typeof AuditLog>[2]) {
      super(backend, key, config);
    }
  }
  await prepopulateAudit(statePath, ENTRIES, FixtureLog);
  const dashboard = await startStandaloneDashboard({ storagePath: fortress, passphrase: TOKEN, configPath,
    authToken: TOKEN, host: "127.0.0.1", port: 0, distressPort: 0,
    discoveryOptions: { root, home: root, env: {} },
    processLifecycle: { registerCleanup(cleanup) { stop = cleanup; return () => {}; } },
  });
  const address = (dashboard as unknown as { httpServer: Server }).httpServer.address();
  if (!address || typeof address === "string") throw new Error("Missing HTTP address");
  const h = { base: `http://127.0.0.1:${address.port}`, audit: new AuditLog(storage, key) };
  // Complete the initial scan before sampling, so only the deliberate external append moves each measured chain.
  await (await fetch(h.base + "/api/posture/home", { headers: { Authorization: `Bearer ${TOKEN}` } })).text();
  const warmupDeadline = Date.now() + 30 * SECOND; // Six client read deadlines bound initial scan settlement.
  while ((await h.audit.queryEager({ operation_type: "posture_unwrapped_scan", limit: 1 })).total === 0) {
    if (Date.now() > warmupDeadline) throw new Error("Initial harness scan did not settle before measurement");
    await new Promise(resolve => setTimeout(resolve, SECOND));
  }
  const times: number[] = []; const blocks: number[] = []; const states: unknown[] = [];
  const loop = monitorEventLoopDelay({ resolution: 1 }); // One-millisecond sampling of event-loop stalls.
  loop.enable();
  try {
    for (let n = 0; n < READS; n++) {
      await h.audit.append("l2", "overview_cost_change", "fixture", { n }, "success");
      // Let the existing two-second eager byte sentinel become due; no verifier is replaced or budget raised.
      await new Promise(resolve => setTimeout(resolve, 2 * SECOND));
      loop.reset(); const start = performance.now();
      const response = await fetch(h.base + "/api/posture/home", { headers: { Authorization: `Bearer ${TOKEN}` } });
      const body = await response.json() as { panels?: { digest?: unknown }; audit_verification?: unknown }; times.push(performance.now() - start);
      await new Promise(resolve => setTimeout(resolve, 0));
      blocks.push(loop.max / 1e6); // Histogram nanoseconds to milliseconds.
      states.push({ status: response.status, digest: body.panels?.digest, verification: body.audit_verification });
    }
  } finally { loop.disable(); }
  const sorted = [...times].sort((a, b) => a - b);
  const measurement = { entries: ENTRIES, reads: READS, times_ms: times,
    median_ms: (sorted[READS / 2 - 1] + sorted[READS / 2]) / 2,
    worst_ms: sorted.at(-1), event_loop_max_ms: Math.max(...blocks), states };
  process.stdout.write("OVERVIEW_COST " + JSON.stringify(measurement) + "\n");
  if (process.env.SANCTUARY_OVERVIEW_MEASUREMENT_OUT) {
    await writeFile(process.env.SANCTUARY_OVERVIEW_MEASUREMENT_OUT, JSON.stringify(measurement, null, 2));
  }
  } finally {
    try { await stop?.(); } finally {
      await custody.masterWriteBarrier?.release(); custody.masterKey.fill(0);
      os.homedir = originalHomedir; syncBuiltinESMExports();
      await rm(root, { recursive: true, force: true });
    }
  }
}
await main();
