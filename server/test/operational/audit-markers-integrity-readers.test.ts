// fail-before-exempt: simplification: Wave 1B feature museum excision
// fail-before-exempt: simplification: Wave 1A feature museum excision
/**
 * Paths that count stored audit rows read success markers too: exit receipts
 * export every stored row, and the posture digest's coverage, which locates
 * chain positions by count, still reads a log holding markers as complete.
 */
import { afterEach, describe, expect, it } from "vitest";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { join } from "node:path";
import { tmpdir } from "node:os";
import { MemoryStorage } from "../../src/storage/memory.js";
import { generateRandomKey } from "../../src/core/random.js";
import { StateStore } from "../../src/cognitive/state-store.js";
import { createL1Tools } from "../../src/cognitive/tools.js";
import {
  AuditLog,
  CALL_OUTCOME_SUCCESS_OPERATION,
  runInCallScope,
  settleCallOutcome,
  writeCallOutcomeMarkers,
} from "../../src/operational/audit-log.js";
import { DEFAULT_POLICY } from "../../src/principal-policy/loader.js";
import { defaultConfig } from "../../src/config.js";
import { buildAuditDigest } from "../../src/principal-policy/posture.js";

const temps: string[] = [];
afterEach(async () => {
  for (const dir of temps.splice(0)) await rm(dir, { recursive: true, force: true });
});

async function successfulCall(log: AuditLog, operation: string): Promise<void> {
  await runInCallScope(async (scope) => {
    await log.append("l2", operation, "agent:one");
    settleCallOutcome(scope, "succeeded");
    writeCallOutcomeMarkers(scope);
  });
  await log.flush();
}

describe("integrity readers count success markers", () => {

  it("the posture digest reads a complete window over a log holding markers", async () => {
    const now = Date.now();
    const auditLog = new AuditLog(new MemoryStorage(), generateRandomKey());
    await successfulCall(auditLog, "own_activity");
    await successfulCall(auditLog, "more_activity");
    const digest = await buildAuditDigest({ auditLog, originMachine: "fortress:test", protectionClaimSubject: null, now });
    expect(digest).toMatchObject({ window_complete: true, window_incomplete_reason: null });
  });
});
