/** Reproducible HTTP cost drill with a full persisted audit window and a moving chain. */
import { mkdir, mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import os, { tmpdir } from "node:os";
import { syncBuiltinESMExports } from "node:module";
import type { Server } from "node:net";
import { startStandaloneDashboard } from "../src/dashboard-standalone.js";
import { establishMaster } from "../src/core/master-custody.js";
import { FilesystemStorage } from "../src/storage/filesystem.js";
import { setTimeout as wait } from "node:timers/promises";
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
  const INTERVAL = 30 * SECOND; // The requested spacing uses the real log clock.
  const WRITE_INTERVAL = 60 * SECOND / 15; // The operator's fifteen new records per minute.
  const paths = ["/api/posture/home", "/api/sovereignty"];
  const samples = new Map(paths.map(path => [path, { times: [] as number[], states: [] as unknown[] }]));
  const blocks: number[] = []; const starts: string[] = [];
  const loop = monitorEventLoopDelay({ resolution: 1 }); // One-millisecond sampling of event-loop stalls.
  const writerStop = new AbortController();
  let writes = 0;
  // A second AuditLog keeps the persisted chain moving during reads as well as between them.
  const writer = (async () => {
    while (!writerStop.signal.aborted) {
      await h.audit.append("l2", "overview_cost_change", "fixture", { n: writes++ }, "success");
      try { await wait(WRITE_INTERVAL, undefined, { signal: writerStop.signal }); }
      catch (error) { if (!writerStop.signal.aborted) throw error; }
    }
  })();
  // Observe a writer failure immediately and propagate it when the foreground drill joins the writer.
  void writer.catch(() => writerStop.abort());
  loop.enable();
  try {
    const firstReadAt = Date.now() + WRITE_INTERVAL;
    for (let n = 0; n < READS; n++) {
      await wait(Math.max(0, firstReadAt + n * INTERVAL - Date.now()));
      starts.push(new Date().toISOString()); loop.reset();
      await Promise.all(paths.map(async path => {
        const start = performance.now();
        const response = await fetch(h.base + path, { headers: { Authorization: `Bearer ${TOKEN}` } });
        const body = await response.json() as { panels?: unknown; audit_verification?: unknown; error?: unknown };
        const sample = samples.get(path)!; sample.times.push(performance.now() - start);
        sample.states.push({ status: response.status, panels: body.panels, verification: body.audit_verification, error: body.error });
      }));
      await wait(0); blocks.push(loop.max / 1e6); // Histogram nanoseconds to milliseconds.
      process.stdout.write("OVERVIEW_SAMPLE " + JSON.stringify({ n, start: starts[n], endpoints: Object.fromEntries(paths.map(path => [path, { ms: samples.get(path)!.times[n], state: samples.get(path)!.states[n] }])) }) + "\n");
    }
  } finally { loop.disable(); writerStop.abort(); await writer; }
  const measurement = { entries: ENTRIES, reads: READS, interval_ms: INTERVAL, starts, external_writes: writes,
    event_loop_max_ms: Math.max(...blocks), endpoints: Object.fromEntries(paths.map(path => {
      const sample = samples.get(path)!; const sorted = [...sample.times].sort((a, b) => a - b);
      return [path, { times_ms: sample.times, median_ms: (sorted[READS / 2 - 1] + sorted[READS / 2]) / 2,
        worst_ms: sorted.at(-1), states: sample.states }];
    })) };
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
