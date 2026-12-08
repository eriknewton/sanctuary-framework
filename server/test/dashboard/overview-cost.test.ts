/** Reproducible HTTP cost drill with a full persisted audit window and a moving chain. */
import { expect, it } from "vitest";
import { writeFile } from "node:fs/promises";
import { monitorEventLoopDelay, performance } from "node:perf_hooks";
import { boot, TOKEN, SECOND } from "../helpers/overview-standalone.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { prepopulateAudit } from "../../scripts/measure-audit-append.js";

it("measures ten moving-chain home reads with twenty-five thousand persisted audit entries", async () => {
  const ENTRIES = 25_000; // Approximate the operator's 25,762-row installation.
  const READS = 10; // Requested consecutive HTTP samples.
  const h = await boot(async (_storage, key, statePath) => {
    // Reuse the existing large-chain fixture generator; its strict cold verification checks every generated row.
    class FixtureLog extends AuditLog {
      constructor(storage: ConstructorParameters<typeof AuditLog>[0], _key: Uint8Array, config?: ConstructorParameters<typeof AuditLog>[2]) {
        super(storage, key, config);
      }
    }
    await prepopulateAudit(statePath, ENTRIES, FixtureLog);
  });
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
      expect(Number.isFinite(times.at(-1))).toBe(true);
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
}, 10 * 60 * SECOND); // Ten-minute fixture-generation ceiling, not a production budget.
