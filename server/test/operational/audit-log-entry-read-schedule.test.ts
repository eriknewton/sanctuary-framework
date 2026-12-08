/** Captured-read equivalence, bounded admission and fresh bytes on every pass. */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { mkdtemp, open, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { AuditLog, AUDIT_ENTRY_READ_CONCURRENCY, AUDIT_ENTRY_READ_WINDOW_BYTES, writeAuditStoreSplitBoundary, deriveAuditStoreSplitBoundaryMacKey } from "../../src/operational/audit-log.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import type { StorageBackend, StorageEntryMeta } from "../../src/storage/interface.js";
import { MEASURE_CONFIG, MEASURE_MASTER_KEY, measureEntry, prepopulateAudit } from "../../scripts/measure-audit-append.js";

// Must match AUDIT_ENTRY_READ_CONCURRENCY in operational/audit-log.ts. A literal, so raising the window fails a test.
const P = 16;
const N = P * 3; // Three windows exercise initial fill, refill and exhaustion.
const encode = (value: unknown) => new TextEncoder().encode(JSON.stringify(value));
const decode = (bytes: Uint8Array) => JSON.parse(new TextDecoder().decode(bytes));
type Outcome = { state: "read"; raw: Uint8Array | null } | { state: "faulted"; error: unknown };
function gate() { let release!: () => void; const wait = new Promise<void>(resolve => { release = resolve; }); return { wait, release }; }
async function turns() { for (let i = 0; i < N; i++) await new Promise<void>(resolve => setImmediate(resolve)); }
let root: string;
beforeEach(async () => { root = await mkdtemp(join(tmpdir(), "entry-reads-")); vi.stubEnv("HOME", root); });
afterEach(async () => { vi.restoreAllMocks(); vi.unstubAllEnvs(); await rm(root, { recursive: true, force: true }); });
function wrap(storage: StorageBackend, read: StorageBackend["read"]): StorageBackend {
  return new Proxy(storage, { get(target, key) { if (key === "read") return read; const value = Reflect.get(target, key); return typeof value === "function" ? value.bind(target) : value; } });
}
function reader(storage: StorageBackend) {
  return new AuditLog(storage, MEASURE_MASTER_KEY, { readOnly: true, checkpointSigner: async () => null });
}
// The oracle retains the starting commit's one-at-a-time capture schedule and the unchanged production verification fold.
// It deliberately does not call the candidate scheduler, so completion-order and read-failure mutations cannot affect both sides.
function sequential(log: AuditLog, storage: StorageBackend) {
  (log as any).readPersistedEntryBodies = async function* (metas: StorageEntryMeta[]) {
    for (const meta of metas) {
      let outcome: Outcome;
      try { outcome = { state: "read", raw: await storage.read("_audit", meta.key) }; }
      catch (error) { outcome = { state: "faulted", error }; }
      yield { meta, outcome };
    }
  };
}
async function pass(log: AuditLog, stream = false) {
  const checkpoints: unknown[] = [];
  const verify = (log as any).readCheckpointsWithCompleteness.bind(log);
  const spy = vi.spyOn(log as any, "readCheckpointsWithCompleteness").mockImplementation(async (...args: unknown[]) => {
    const result = await verify(...args); checkpoints.push(structuredClone(result)); return result;
  });
  const calls: unknown[] = [];
  await (log as any).loadPersistedEntries(stream ? { onEntry: (entry: unknown) => calls.push(entry) } : undefined);
  spy.mockRestore();
  const state = log as any;
  return { findings: state.integrityFindings, entries: state.entries, chains: state.chainEntries,
    sequence: state.nextSequence, hash: state.lastEntryHash, checkpoints, checkpointSequence: state.lastCheckpointSequence,
    hashes: state.hashesSinceCheckpoint, cache: [...state.verificationCache], stats: log.verificationCacheStats(), calls };
}
// Fixtures must remain valid when only the candidate scheduler is mutated.
class FixtureLog extends AuditLog {
  constructor(...args: ConstructorParameters<typeof AuditLog>) { super(...args); sequential(this, args[0]); }
}
async function fixture(count = N) {
  const path = join(root, `state-${count}`);
  const { storage } = await prepopulateAudit(path, count, FixtureLog);
  const metas = await storage.list("_audit");
  return { storage, path, metas };
}

const shapes = ["clean", "altered", "missing", "unreadable", "malformed", "legacy", "pruned", "split"] as const;
describe.each([false, true])("captured oracle streaming=%s", stream => {
  it.each(shapes)("matches sequential outcomes for generated %s stores, including warm reuse", async shape => {
    for (const size of [P + 1, N, N + 1]) {
      const { storage, path, metas } = await fixture(size);
      // Populate genuine checkpoint records in addition to the record-chain fixture.
      const writer = new FixtureLog(storage, MEASURE_MASTER_KEY, { ...MEASURE_CONFIG, checkpointInterval: P });
      await writer.appendCritical(measureEntry(size)); await writer.flush();
      const listed = await storage.list("_audit");
      if (shape === "split") {
        const tip = decode((await storage.read("_audit", metas[P - 1]!.key))!);
        await writeAuditStoreSplitBoundary(path, deriveAuditStoreSplitBoundaryMacKey(MEASURE_MASTER_KEY), {
          sealed_tip_sequence: tip.sequence, sealed_base_sequence: 1, sealed_tip_entry_hash: tip.entry_hash, daemon_namespace: "_audit-daemon",
        });
      }
      const outcomes = new Map<string, Outcome>();
      for (const meta of listed) outcomes.set(meta.key, { state: "read", raw: await storage.read("_audit", meta.key) });
      const key = listed[P - 1]!.key;
      const raw = (outcomes.get(key) as { raw: Uint8Array }).raw;
      if (shape === "altered") { const value = decode(raw); value.entry_hash = "0".repeat(64); outcomes.set(key, { state: "read", raw: encode(value) }); }
      if (shape === "missing") outcomes.set(key, { state: "read", raw: null });
      if (shape === "unreadable") outcomes.set(key, { state: "faulted", error: new Error("scripted EIO") });
      if (shape === "malformed") outcomes.set(key, { state: "read", raw: new TextEncoder().encode("{") });
      if (shape === "legacy") outcomes.set(key, { state: "read", raw: Buffer.from(decode(raw).encrypted_payload_bytes, "base64url") });
      if (shape === "pruned") for (const meta of listed.slice(0, P)) outcomes.delete(meta.key);
      const makeStore = (delayed: boolean) => {
        let active = 0, peak = 0;
        const starts: string[] = [], completions: string[] = [];
        // The head of each window is held until the record after it has finished, so the order differs from the start order on any machine.
        const heads = new Map<string, () => void>();
        const store = wrap(storage, async (ns, key) => {
          if (ns !== "_audit") return storage.read(ns, key);
          starts.push(key); active++; peak = Math.max(peak, active);
          try {
            const index = listed.findIndex(m => m.key === key), after = listed[index + 1]?.key;
            if (delayed && index % P === 0 && after !== undefined) { const held = gate(); heads.set(after, held.release); await held.wait; }
            else if (delayed) await new Promise(resolve => setImmediate(resolve));
            const outcome = outcomes.get(key);
            if (outcome?.state === "faulted") throw outcome.error;
            return outcome?.raw ?? null;
          } finally { active--; completions.push(key); heads.get(key)?.(); heads.delete(key); }
        });
        if (shape === "pruned") {
          const original = store.list.bind(store);
          store.list = async (ns, prefix) => (await original(ns, prefix)).filter(meta => ns !== "_audit" || outcomes.has(meta.key));
        }
        return { store, starts, completions, peak: () => peak };
      };
      const actualStore = makeStore(true), oracleStore = makeStore(false);
      const actual = reader(actualStore.store), oracle = reader(oracleStore.store); sequential(oracle, oracleStore.store);
      for (let repeat = 0; repeat < 2; repeat++) expect(await pass(actual, stream)).toEqual(await pass(oracle, stream));
      expect(actualStore.starts).toEqual(oracleStore.starts);
      expect(actualStore.peak()).toBeLessThanOrEqual(P);
      if (shape !== "split") expect(actualStore.completions).not.toEqual(actualStore.starts);
    }
  });
});

it("bounds in-flight plus waiting bodies behind a read that never finishes", async () => {
  const { storage, metas } = await fixture();
  const held = gate(), windowDone = gate(); let starts = 0, completed = 0;
  const log = reader(wrap(storage, async (ns, key) => {
    if (ns !== "_audit") return storage.read(ns, key);
    starts++; const raw = await storage.read(ns, key);
    if (key === metas[0]!.key) await held.wait;
    completed++; if (completed === P - 1) windowDone.release(); return raw;
  }));
  const pending = pass(log);
  try {
    await windowDone.wait;
    expect(starts, "admission must stop at one window behind a hung head").toBe(P);
    expect(completed).toBe(P - 1);
    await turns(); expect(starts).toBe(P);
  } finally { held.release(); await pending; }
  expect(starts).toBe(N);
});

it("pins the read window to the value this file tests", () => {
  expect(AUDIT_ENTRY_READ_CONCURRENCY).toBe(P);
});

it("shares reads ahead across parallel passes and never starves a pass", async () => {
  const { storage } = await fixture(); const passes = 8; // Eight parallel queries would be eight windows without a shared budget.
  let active = 0, peak = 0;
  const shared = wrap(storage, async (ns, key) => {
    if (ns !== "_audit") return storage.read(ns, key);
    active++; peak = Math.max(peak, active);
    try { await new Promise<void>(resolve => setImmediate(resolve)); return await storage.read(ns, key); } finally { active--; }
  });
  const results = await Promise.all(Array.from({ length: passes }, () => pass(reader(shared))));
  // One record due next for each pass, plus the one shared window.
  expect(peak, "parallel passes must share one window").toBeLessThanOrEqual(P + passes);
  for (const result of results) { expect(result.findings).toEqual([]); expect(result.sequence).toBe(N + 1); }
});

it("finishes a pass while another pass holds the whole shared budget, then restores it", async () => {
  const { storage } = await fixture(); const held = gate(); let stuckStarts = 0;
  const stuckStorage = wrap(storage, async (ns, key) => {
    if (ns === "_audit") { stuckStarts++; await held.wait; }
    return storage.read(ns, key);
  });
  // The first stuck pass takes a window less its due record; the second takes what is left of the shared budget.
  const stuck = [pass(reader(stuckStorage)), pass(reader(stuckStorage))];
  try {
    await vi.waitFor(() => expect(stuckStarts).toBe(P + stuck.length));
    let active = 0, peak = 0;
    const healthy = await pass(reader(wrap(storage, async (ns, key) => {
      if (ns !== "_audit") return storage.read(ns, key);
      active++; peak = Math.max(peak, active);
      try { return await storage.read(ns, key); } finally { active--; }
    })));
    expect(healthy.findings).toEqual([]); expect(healthy.sequence).toBe(N + 1);
    expect(peak, "a pass without budget reads one record at a time").toBe(1);
  } finally { held.release(); await Promise.all(stuck); }
  let active = 0, peak = 0;
  await pass(reader(wrap(storage, async (ns, key) => {
    if (ns !== "_audit") return storage.read(ns, key);
    active++; peak = Math.max(peak, active);
    try { await turns(); return await storage.read(ns, key); } finally { active--; }
  })));
  expect(peak, "settled reads must return their share").toBe(P);
});

it("stops reading ahead at the byte limit but still reads every record", async () => {
  const { storage, metas } = await fixture(); let active = 0, peak = 0;
  const huge = wrap(storage, async (ns, key) => {
    if (ns !== "_audit") return storage.read(ns, key);
    active++; peak = Math.max(peak, active);
    try { await turns(); return await storage.read(ns, key); } finally { active--; }
  });
  const list = storage.list.bind(storage);
  // The listed size alone decides admission, so no large file is needed. Half the limit plus one byte lets no second record in.
  vi.spyOn(storage, "list").mockImplementation(async (ns, prefix) => (await list(ns, prefix)).map(meta =>
    ns === "_audit" ? { ...meta, size_bytes: AUDIT_ENTRY_READ_WINDOW_BYTES / 2 + 1 } : meta));
  const result = await pass(reader(huge));
  expect(peak).toBe(1); expect(result.findings).toEqual([]); expect(result.sequence).toBe(metas.length + 1);
});

it("samples the head anchor then the listing before any body read", async () => {
  const { storage } = await fixture(); const log = reader(storage); const events: string[] = []; const admissionSamples: string[][] = [];
  const anchor = (log as any).loadHeadAnchor.bind(log);
  vi.spyOn(log as any, "loadHeadAnchor").mockImplementation(async (...args: unknown[]) => {
    events.push("anchor-start"); const value = await anchor(...args); await turns(); events.push("anchor-end"); return value;
  });
  const list = storage.list.bind(storage);
  vi.spyOn(storage, "list").mockImplementation(async (ns, prefix) => {
    const result = await list(ns, prefix); if (ns === "_audit") { await turns(); events.push("listing-end"); } return result;
  });
  const read = storage.read.bind(storage);
  vi.spyOn(storage, "read").mockImplementation(async (ns, key) => {
    if (ns === "_audit") { admissionSamples.push(events.slice(0, 3)); events.push(key); }
    return read(ns, key);
  });
  await pass(log);
  expect(admissionSamples, "body admission must follow both samples").toEqual(Array.from({ length: N }, () => ["anchor-start", "anchor-end", "listing-end"]));
  expect(events.filter(e => e.startsWith("entry-"))).toHaveLength(N);
});

it("stops admission when the consumer throws and handles late read rejections", async () => {
  const { storage, metas } = await fixture();
  const held = gate(); const starts: string[] = []; const unhandled: unknown[] = [];
  const listener = (error: unknown) => unhandled.push(error); process.on("unhandledRejection", listener);
  const log = reader(wrap(storage, async (ns, key) => {
    if (ns !== "_audit") return storage.read(ns, key);
    starts.push(key);
    if (key === metas[P]!.key) { await held.wait; throw new Error("late failure"); }
    return storage.read(ns, key);
  }));
  const rejection = new Error("consumer rejected record two"); let calls = 0;
  try {
    await expect((log as any).loadPersistedEntries({ onEntry() { if (++calls === 2) throw rejection; } })).rejects.toBe(rejection);
    const stopped = [...starts]; held.release(); await turns();
    expect(starts, "no new read after consumer rejection").toEqual(stopped);
    expect(starts).toHaveLength(P + 1); expect(calls).toBe(2); expect(unhandled).toEqual([]);
  } finally { held.release(); process.off("unhandledRejection", listener); }
});

// Observe mutations early and late inside the first window, and in two later windows.
it.each([
  ["delete", 1], ["delete", P - 1], ["delete", P + 1], ["delete", N - 1],
  ["alter", 1], ["alter", P - 1], ["alter", P + 1], ["alter", N - 1], ["append", 1],
] as const)("matches captured reads during mid-pass %s at position %i and rereads next pass", async (mutation, target) => {
  const { storage, metas } = await fixture();
  const captured = new Map<string, Uint8Array | null>(); const original = storage.read.bind(storage);
  const laterRead = gate(); let changed = false;
  const writer = new FixtureLog(storage, MEASURE_MASTER_KEY, MEASURE_CONFIG);
  const log = reader(wrap(storage, async (ns, key) => {
    if (ns !== "_audit") return original(ns, key);
    const raw = await original(ns, key); captured.set(key, raw);
    if (!changed && key === metas[target < P ? target : 1]!.key) laterRead.release();
    if (!changed && key === metas[0]!.key) {
      await laterRead.wait; changed = true;
      if (mutation === "delete") await storage.delete(ns, metas[target]!.key, false);
      if (mutation === "alter") { const value = decode((await original(ns, metas[target]!.key))!); value.entry_hash = "0".repeat(64); await storage.write(ns, metas[target]!.key, encode(value)); }
      if (mutation === "append") await writer.appendCritical(measureEntry(N));
    }
    return raw;
  }));
  // Capture anchor and metadata before the mutation, exactly as the candidate pass does.
  const anchor = (log as any).loadHeadAnchor.bind(log); let sampledAnchor: unknown;
  vi.spyOn(log as any, "loadHeadAnchor").mockImplementation(async (...args: unknown[]) => sampledAnchor = await anchor(...args));
  const first = await pass(log);
  const oracleStorage = wrap(storage, async (ns, key) => ns === "_audit" ? captured.get(key) ?? null : original(ns, key));
  const oracle = reader(oracleStorage); sequential(oracle, oracleStorage);
  vi.spyOn(oracle as any, "loadHeadAnchor").mockResolvedValue(sampledAnchor);
  vi.spyOn(storage, "list").mockImplementation(async (ns) => ns === "_audit" ? metas : []);
  expect(first).toEqual(await pass(oracle));
  vi.restoreAllMocks();
  if (target < P) expect(first.findings, "a deletion captured inside the window may pass once").toEqual([]);
  else expect(first.findings.length, "a later read observes the mutation immediately").toBeGreaterThan(0);
  const second = await pass(log);
  if (mutation === "append") expect(second.sequence).toBe(N + 2);
  else expect(second.findings.length, "changed bytes must never pass twice").toBeGreaterThan(0);
});

it.each(["missing", "rejected", "synchronous"])("reports a %s read at its own key, continues, and retains the mandatory retry", async failure => {
  const { storage, metas } = await fixture(); const starts: string[] = [];
  const log = reader(wrap(storage, (ns, key) => {
    if (ns !== "_audit") return storage.read(ns, key);
    starts.push(key);
    if (key !== metas[1]!.key) return storage.read(ns, key);
    if (failure === "synchronous") throw new Error("scripted EIO");
    if (failure === "rejected") return Promise.reject(new Error("scripted EIO"));
    return Promise.resolve(null);
  }));
  await (log as any).loadPersistedEntriesWithReadConsistency();
  expect(starts).toEqual([...metas, ...metas].map(meta => meta.key));
  expect((log as any).integrityFindings).toContainEqual({ kind: "entry_unreadable", key: metas[1]!.key, message: failure === "missing" ? `audit entry ${metas[1]!.key} disappeared during load` : `audit entry ${metas[1]!.key} could not be read: audit persistence write failed: scripted EIO` });
});

it("finds one changed byte at every record position with unchanged size and mtime", async () => {
  const { storage, path, metas } = await fixture();
  for (const meta of metas) {
    const log = reader(storage); await pass(log);
    const raw = (await storage.read("_audit", meta.key))!;
    // One descriptor for the whole record, so the size and times checked belong to the file that was changed.
    const file = await open(join(path, "_audit", `${meta.key}.enc`), "r+");
    try {
      const before = await file.stat();
      const changed = Buffer.from(raw); const offset = changed.indexOf('"entry_hash":"') + '"entry_hash":"'.length;
      changed[offset] = changed[offset] === 97 ? 98 : 97;
      // Only the changed byte is written: a one-byte write cannot be short, so the record is never left half changed.
      await file.write(changed, offset, 1, offset); await file.utimes(before.atime, before.mtime);
      const after = await file.stat();
      expect(after.size).toBe(before.size); expect(after.mtime.toISOString()).toBe(before.mtime.toISOString());
      const result = await pass(log);
      expect(result.findings, "byte changes must invalidate warm cached verification").toEqual(expect.arrayContaining([expect.objectContaining({ kind: "entry_hash_mismatch", key: meta.key })]));
      await file.write(raw, offset, 1, offset); await file.utimes(before.atime, before.mtime);
    } finally { await file.close(); }
  }
});

it("matches the sequential oracle after genuine retention prunes a prefix", async () => {
  const { storage } = await fixture();
  const writer = new FixtureLog(storage, MEASURE_MASTER_KEY, { ...MEASURE_CONFIG, maxEntries: P });
  await writer.appendCritical(measureEntry(N)); await writer.flush();
  expect((await storage.list("_audit")).length).toBeLessThanOrEqual(P);
  const actual = reader(storage), oracle = reader(storage); sequential(oracle, storage);
  const observed = await pass(actual);
  expect(observed).toEqual(await pass(oracle)); expect(observed.findings).toEqual([]);
});
