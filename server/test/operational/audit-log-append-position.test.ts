import { describe, expect, it, vi } from "vitest";
import { AuditLog } from "../../src/operational/audit-log.js";
import { MemoryStorage } from "../../src/storage/memory.js";

const KEY = new Uint8Array(32).fill(7); // Made-up 32-byte key for this fixture only.
const row = (n: number) => ({ layer: "l2" as const, operation: "position", identity_id: "agent:a", result: "success" as const, details: { n } });

/** The position number each stored entry name carries, in storage order. */
async function storedSequences(storage: MemoryStorage): Promise<number[]> {
  return (await storage.list("_audit")).map(({ key }) => Number(/^entry-(\d{20})-/.exec(key)![1])); // Twenty digits must match persistChainedEntry in src/operational/audit-log.ts.
}

async function expectOneUnbrokenChain(storage: MemoryStorage, count: number): Promise<void> {
  expect(await storedSequences(storage)).toEqual(Array.from({ length: count }, (_, index) => index + 1));
  const reader = new AuditLog(storage, KEY);
  const read = await reader.query({ limit: count });
  expect(read.total).toBe(count);
  expect(read.integrity_findings).toEqual([]);
}

describe("the position of an appended entry", () => {
  it("comes from the discovery made under the write lock, not from a reload that finishes after it", async () => {
    const storage = new MemoryStorage();
    const log = new AuditLog(storage, KEY);
    await log.appendCritical(row(1));
    const shared = log as unknown as { nextSequence: number; lastEntryHash: string;
      freshenChainStateFromDisk: (...args: unknown[]) => Promise<unknown> };
    const older = { nextSequence: shared.nextSequence, lastEntryHash: shared.lastEntryHash };
    await log.appendCritical(row(2));
    const discover = shared.freshenChainStateFromDisk.bind(log);
    vi.spyOn(shared, "freshenChainStateFromDisk").mockImplementationOnce(async (...args) => {
      const position = await discover(...args);
      // What a reload whose snapshot predates the second entry publishes when it ends at this point.
      shared.nextSequence = older.nextSequence;
      shared.lastEntryHash = older.lastEntryHash;
      return position;
    });
    await log.appendCritical(row(3));
    await expectOneUnbrokenChain(storage, 3);
  });

  it("stays unique when many reads and writes run together", async () => {
    const storage = new MemoryStorage();
    const log = new AuditLog(storage, KEY);
    const SEED = 20; // More than one read window, so reads run ahead.
    const CALLS = 64; // The open-cursor cap, the largest burst of reads one agent can hold open.
    for (let n = 0; n < SEED; n++) await log.appendCritical(row(n));
    const WAVES = 2; // The second wave reads while its own writes are still being chained after the first.
    for (let wave = 0; wave < WAVES; wave++) {
      await Promise.all(Array.from({ length: CALLS }, async (_, n) => {
        await log.query({ limit: 10 });
        await log.appendCritical(row(SEED + wave * CALLS + n));
      }));
    }
    await expectOneUnbrokenChain(storage, SEED + WAVES * CALLS);
  });
});
