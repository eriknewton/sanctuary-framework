/** Measure the existing digest pass over 25,000 retained records, outside the test suite. */
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { performance } from "node:perf_hooks";
import { AuditLog } from "../src/operational/audit-log.js";
import { buildAuditDigest } from "../src/principal-policy/posture.js";
import { prepopulateAudit, MEASURE_MASTER_KEY } from "./measure-audit-append.js";
const COUNT = 25_000; // Requested retained-record workload.
const READS = 5; // Five warm passes expose ordinary sampling variation.
const root = await mkdtemp(join(tmpdir(), "blocked-digest-"));
try {
  const { storage } = await prepopulateAudit(root, COUNT);
  const audit = new AuditLog(storage, MEASURE_MASTER_KEY, { maxEntries: COUNT, maxInMemoryEntries: COUNT });
  await audit.queryEager({ limit: COUNT });
  const times = [];
  for (let i = 0; i < READS; i++) {
    const start = performance.now();
    const digest = await audit.runEagerReads(() => buildAuditDigest({ auditLog: audit, originMachine: "fixture", protectionClaimSubject: null }));
    times.push(performance.now() - start);
    if (digest.total_operations !== COUNT) throw new Error("Measurement did not read the full fixture");
  }
  console.log(JSON.stringify({ records: COUNT, basis: "ordinary audit operations; warm verified view", pass_ms: times }));
} finally { await rm(root, { recursive: true, force: true }); }
