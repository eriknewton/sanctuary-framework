// fail-before-exempt: simplification: Wave 3 unified console refactor and TS diagnostic burn-down
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuditEntry, AuditIntegrityFinding } from "../../src/operational/audit-log.js";
import {
  classifyAuditEntryCategory, createLiveEventRelay,
  type AuditTailSnapshot, type LiveDashboardEvent, type LiveEventRelayOptions,
} from "../../src/dashboard/live-event-relay.js";

const NOW = "2026-12-12T00:00:00.000Z";
const finding: AuditIntegrityFinding = { kind: "sequence_gap_or_reorder", message: "test gap" };
function entry(sequence?: number, operation = "memory_save"): AuditEntry & { sequence?: number } {
  return { timestamp: NOW, layer: "l2", operation, identity_id: "test", result: "success", sequence };
}
function deferred<T>() {
  let resolve!: (value: T) => void;
  const promise = new Promise<T>((done) => { resolve = done; });
  return { promise, resolve };
}
function rig(overrides: Partial<LiveEventRelayOptions> = {}) {
  const events: LiveDashboardEvent[] = [];
  const read = vi.fn<LiveEventRelayOptions["readAuditTail"]>().mockResolvedValue({ entries: [] });
  const schedules: { tick: () => void; stop: ReturnType<typeof vi.fn<() => void>> }[] = [];
  const schedule = vi.fn((tick: () => void, _ms: number) => {
    const handle = { tick, stop: vi.fn<() => void>() };
    schedules.push(handle);
    return handle;
  });
  const relay = createLiveEventRelay({ readAuditTail: read, onEvent: e => events.push(e),
    scheduleInterval: schedule, nowIso: () => NOW, ...overrides });
  return { relay, read, events, schedules, schedule };
}
const auditSequences = (events: LiveDashboardEvent[]) =>
  events.flatMap(e => e.type === "audit-entry" ? [e.sequence] : []);
afterEach(() => { vi.restoreAllMocks(); vi.useRealTimers(); });

describe("live event relay", () => {
  it.each([
    ["MEMORY_save", "memory"], ["remember", "memory"], ["recall", "memory"],
    ["forget", "memory"], ["hermes", "memory"], ["egress", "egress"],
    ["castle_wall", "egress"], ["network", "egress"], ["allowlist", "egress"], ["flow", "egress"],
    ["custody", "custody"], ["unlock", "custody"], ["passphrase", "custody"],
    ["recovery", "custody"], ["rotation", "custody"], ["seal", "custody"],
    ["approve", "approval"], ["deny", "approval"], ["tier1", "approval"], ["decision", "approval"],
    ["memory_network_seal_deny", "memory"], ["network_seal_deny", "egress"], ["seal_deny", "custody"],
    ["unknown", "system"],
  ])("classifies %s as %s", (operation, category) => {
    expect(classifyAuditEntryCategory(entry(1, operation))).toBe(category);
  });

  it.each(["operational", "cognitive"])("uses the %s layer only after operation groups", layer => {
    // Named producer labels are runtime input beyond legacy AuditEntry's l1..l4 union.
    const named = { ...entry(1, "tool_call"), layer } as unknown as AuditEntry;
    expect(classifyAuditEntryCategory(named)).toBe("tool");
    expect(classifyAuditEntryCategory({ ...named, operation: "recall" })).toBe("memory");
  });

  it.each([{ entries: [] }, { entries: [entry(9), entry(3), entry(7)] }])("seeds the maximum without historical replay: %j", async ({ entries }) => {
    const r = rig(); r.read.mockResolvedValue({ entries });
    await r.relay.pollNow(); await r.relay.pollNow();
    expect(r.relay.highWaterSequence()).toBe(entries.length ? 9 : 0);
    expect(r.events).toEqual([{ type: "relay-state", state: "live" }]);
  });

  it("orders advances, ignores missing/nonfinite/old sequences, and never replays duplicates", async () => {
    const r = rig(); r.read.mockResolvedValueOnce({ entries: [entry(3)] });
    await r.relay.pollNow();
    const latest = entry(5, "castle_wall_block");
    r.read.mockResolvedValue({ entries: [latest, entry(), entry(NaN), entry(Infinity), entry(2), entry(4), entry(4)] });
    await r.relay.pollNow(); await r.relay.pollNow();
    expect(auditSequences(r.events)).toEqual([4, 5]);
    expect(r.events.at(-1)).toEqual({ type: "audit-entry", sequence: 5, category: "egress", entry: latest });
    r.read.mockResolvedValue({ entries: [entry(1)] }); await r.relay.pollNow();
    expect(r.relay.highWaterSequence()).toBe(1);
  });

  it("deduplicates locked states and seeds only on first unlock", async () => {
    const r = rig(); r.read.mockResolvedValue("locked");
    await r.relay.pollNow(); await r.relay.pollNow();
    expect(r.relay.highWaterSequence()).toBeNull();
    r.read.mockResolvedValue({ entries: [entry(8)] }); await r.relay.pollNow();
    expect(r.relay.highWaterSequence()).toBe(8);
    expect(r.events).toEqual([{ type: "relay-state", state: "locked" }, { type: "relay-state", state: "live" }]);
    r.read.mockResolvedValue("locked"); await r.relay.pollNow();
    r.read.mockResolvedValue({ entries: [entry(10), entry(8)] }); await r.relay.pollNow();
    expect(auditSequences(r.events)).toEqual([10]);
    expect(r.events.at(-1)).toEqual({ type: "relay-state", state: "live" });
  });

  it("seeds into integrity-alert, deduplicates it, and transitions both ways", async () => {
    const r = rig(); r.read.mockResolvedValue({ entries: [entry(1)], integrityFindings: [finding] });
    await r.relay.pollNow(); await r.relay.pollNow();
    expect(r.events).toEqual([{ type: "relay-state", state: "integrity-alert" }]);
    r.read.mockResolvedValue({ entries: [entry(2)] }); await r.relay.pollNow();
    r.read.mockResolvedValue({ entries: [entry(3)], integrityFindings: [finding] }); await r.relay.pollNow();
    expect(auditSequences(r.events)).toEqual([2, 3]);
    expect(r.events.filter(e => e.type === "relay-state")).toEqual([
      { type: "relay-state", state: "integrity-alert" }, { type: "relay-state", state: "live" },
      { type: "relay-state", state: "integrity-alert" },
    ]);
  });

  it.each(["audit", "wall"])("contains %s failures without leaking paths and recovers", async reader => {
    const wall = vi.fn<NonNullable<LiveEventRelayOptions["readWallStatus"]>>().mockResolvedValue(null);
    const r = rig({ readWallStatus: wall });
    const failing = reader === "audit" ? r.read : wall;
    failing.mockRejectedValue(new Error("private /operator/secret path"));
    await expect(r.relay.pollNow()).resolves.toBeUndefined(); await r.relay.pollNow();
    expect(r.events).toEqual([{ type: "relay-state", state: "degraded", reason: "poll_failed" }]);
    expect(r.relay.highWaterSequence()).toBe(reader === "audit" ? null : 0);
    r.read.mockResolvedValue({ entries: [entry(4)] }); wall.mockResolvedValue(null);
    await r.relay.pollNow(); expect(r.relay.highWaterSequence()).toBe(4);
    expect(r.events.at(-1)).toEqual({ type: "relay-state", state: "live" });
    failing.mockRejectedValue(new Error("another failure")); await r.relay.pollNow();
    r.read.mockResolvedValue({ entries: [entry(5)] }); wall.mockResolvedValue(null);
    await r.relay.pollNow(); expect(auditSequences(r.events)).toEqual(reader === "audit" ? [5] : [4, 5]);
  });

  it("compares recursive canonical wall JSON, retaining array order and ignoring null probes", async () => {
    const wall = vi.fn<NonNullable<LiveEventRelayOptions["readWallStatus"]>>().mockResolvedValue(null);
    const r = rig({ readWallStatus: wall }); await r.relay.pollNow();
    const status = { z: [{ b: 2, a: 1 }], a: { d: null, c: true } };
    wall.mockResolvedValue(status); await r.relay.pollNow();
    wall.mockResolvedValue({ a: { c: true, d: null }, z: [{ a: 1, b: 2 }] }); await r.relay.pollNow();
    wall.mockResolvedValue(null); await r.relay.pollNow();
    wall.mockResolvedValue(status); await r.relay.pollNow();
    expect(r.events.filter(e => e.type === "wall-status")).toEqual([{ type: "wall-status", status, changedAt: NOW }]);
    wall.mockResolvedValue({ z: [1, 2] }); await r.relay.pollNow();
    wall.mockResolvedValue({ z: [2, 1] }); await r.relay.pollNow();
    expect(r.events.filter(e => e.type === "wall-status")).toHaveLength(3);
  });

  it("polls only while subscribed and delivers entries written during a 500ms reconnect", async () => {
    vi.useFakeTimers(); const r = rig();
    r.relay.notifyLocalAppend(); expect(r.read).not.toHaveBeenCalled();
    const off = r.relay.addSubscriber(); const otherOff = r.relay.addSubscriber();
    await r.relay.pollNow();
    expect(r.schedule).toHaveBeenCalledExactlyOnceWith(expect.any(Function), 2_000);
    expect(r.relay.subscriberCount()).toBe(2);
    off(); off(); expect(r.schedules[0]!.stop).not.toHaveBeenCalled();
    otherOff(); expect(r.schedules[0]!.stop).toHaveBeenCalledOnce();
    expect(r.relay.subscriberCount()).toBe(0);
    r.schedules[0]!.tick(); r.relay.notifyLocalAppend(); await vi.advanceTimersByTimeAsync(500);
    expect(r.read).toHaveBeenCalledTimes(1);
    r.read.mockResolvedValue({ entries: [entry(1)] });
    const reconnectOff = r.relay.addSubscriber(); await r.relay.pollNow();
    expect(r.schedule).toHaveBeenCalledTimes(2); expect(auditSequences(r.events)).toEqual([1]);
    r.read.mockResolvedValue({ entries: [entry(2)] }); r.schedules[1]!.tick(); await r.relay.pollNow();
    expect(auditSequences(r.events)).toEqual([1, 2]); reconnectOff();
  });

  it("joins concurrent polls and coalesces repeated local appends into one follow-up", async () => {
    const first = deferred<AuditTailSnapshot>(); const second = deferred<AuditTailSnapshot>();
    const r = rig(); r.read.mockReturnValueOnce(first.promise).mockReturnValueOnce(second.promise);
    r.relay.addSubscriber(); const poll = r.relay.pollNow(); await Promise.resolve();
    for (let i = 0; i < 100; i++) { // A burst of 100 notifications must occupy one pending slot.
      r.schedules[0]!.tick(); r.relay.notifyLocalAppend(); expect(r.relay.pollNow()).toBe(poll);
    }
    expect(r.read).toHaveBeenCalledTimes(1);
    first.resolve({ entries: [] });
    await vi.waitFor(() => expect(r.read).toHaveBeenCalledTimes(2));
    second.resolve({ entries: [entry(1)] }); await poll;
    expect(r.read).toHaveBeenCalledTimes(2); expect(auditSequences(r.events)).toEqual([1]);
    r.read.mockResolvedValue({ entries: [entry(2)] }); r.relay.notifyLocalAppend(); await r.relay.pollNow();
    expect(auditSequences(r.events)).toEqual([1, 2]); r.relay.stop();
  });

  it("concurrent ticks alone never queue another read", async () => {
    const tail = deferred<AuditTailSnapshot>(); const r = rig(); r.read.mockReturnValue(tail.promise);
    r.relay.addSubscriber(); const poll = r.relay.pollNow(); await Promise.resolve();
    r.schedules[0]!.tick(); expect(r.relay.pollNow()).toBe(poll);
    tail.resolve({ entries: [] }); await poll; expect(r.read).toHaveBeenCalledTimes(1); r.relay.stop();
  });

  it("does not consume a disconnected in-flight tail and catches it on reconnect", async () => {
    const r = rig(); const off = r.relay.addSubscriber(); await r.relay.pollNow();
    const tail = deferred<AuditTailSnapshot>(); r.read.mockReturnValueOnce(tail.promise);
    const poll = r.relay.pollNow(); await Promise.resolve(); off();
    r.read.mockResolvedValue({ entries: [entry(1)] }); const reconnectOff = r.relay.addSubscriber();
    tail.resolve({ entries: [entry(1)] }); await poll;
    expect(auditSequences(r.events)).toEqual([1]); expect(r.read).toHaveBeenCalledTimes(3); reconnectOff();
  });

  it.each(["audit", "wall"])("shutdown discards late %s completion and all subsequent work", async reader => {
    const tail = deferred<AuditTailSnapshot>(); const wall = deferred<Record<string, unknown>>();
    const r = rig(reader === "wall" ? { readWallStatus: () => wall.promise } : {});
    if (reader === "audit") r.read.mockReturnValue(tail.promise);
    const off = r.relay.addSubscriber(); const poll = r.relay.pollNow();
    await Promise.resolve(); await Promise.resolve(); r.relay.notifyLocalAppend(); r.relay.stop(); off();
    tail.resolve({ entries: [entry(1)] }); wall.resolve({ armed: true }); await poll;
    r.schedules[0]!.tick(); r.relay.notifyLocalAppend(); r.relay.addSubscriber()(); await r.relay.pollNow();
    expect(r.relay.subscriberCount()).toBe(0); expect(r.events).toEqual([]);
    expect(r.relay.highWaterSequence()).toBe(reader === "audit" ? null : 0); expect(r.read).toHaveBeenCalledTimes(1);
    expect(r.schedules[0]!.stop).toHaveBeenCalledOnce();
  });

  it.each([[undefined, 64], [0, 1], [-1, 1], [300, 256], [2.9, 2], [NaN, 64], [Infinity, 256]])(
    "bounds batchLimit %s to %s", async (batchLimit, expected) => {
      const r = rig({ batchLimit, intervalMs: 25 }); r.relay.addSubscriber(); await r.relay.pollNow();
      expect(r.read).toHaveBeenCalledExactlyOnceWith(expected);
      expect(r.schedule).toHaveBeenCalledExactlyOnceWith(expect.any(Function), 2_000); r.relay.stop();
    },
  );

  it("uses an unreferenced native timer and the default ISO clock", async () => {
    vi.useFakeTimers(); vi.setSystemTime(new Date(NOW));
    const interval = vi.spyOn(globalThis, "setInterval"); const clear = vi.spyOn(globalThis, "clearInterval");
    const events: LiveDashboardEvent[] = [];
    const read = vi.fn<LiveEventRelayOptions["readAuditTail"]>().mockResolvedValue({ entries: [] });
    const relay = createLiveEventRelay({ readAuditTail: read, readWallStatus: async () => ({ armed: true }),
      onEvent: e => events.push(e) });
    const off = relay.addSubscriber(); await relay.pollNow();
    const timer = interval.mock.results[0]!.value as ReturnType<typeof setInterval>;
    expect(timer.hasRef()).toBe(false);
    expect(events.at(-1)).toEqual({ type: "wall-status", status: { armed: true }, changedAt: NOW });
    await vi.advanceTimersByTimeAsync(2_000); expect(read).toHaveBeenCalledTimes(2);
    off(); expect(clear).toHaveBeenCalledWith(timer);
    await vi.advanceTimersByTimeAsync(2_000); expect(read).toHaveBeenCalledTimes(2);
  });
  it("cancels the scheduled initial read when the last subscriber immediately leaves", async () => {
    const r = rig(); const off = r.relay.addSubscriber(); off();
    await Promise.resolve(); await Promise.resolve();
    expect(r.read).not.toHaveBeenCalled(); expect(r.events).toEqual([]);
  });

  it("contains synchronous reader throws and a throwing delivery sink", async () => {
    const r = rig(); r.read.mockImplementation(() => { throw new Error("private path"); });
    r.relay.addSubscriber(); await expect(r.relay.pollNow()).resolves.toBeUndefined();
    expect(r.events).toEqual([{ type: "relay-state", state: "degraded", reason: "poll_failed" }]);
    r.relay.stop();
    const broken = rig({ onEvent: () => { throw new Error("disconnected"); } });
    broken.relay.addSubscriber(); await expect(broken.relay.pollNow()).resolves.toBeUndefined(); broken.relay.stop();
  });

  it("stops delivering immediately when the event sink shuts down the relay", async () => {
    const events: LiveDashboardEvent[] = [];
    const r = rig({ onEvent: event => {
      events.push(event); if (event.type === "audit-entry") r.relay.stop();
    } });
    r.relay.addSubscriber(); await r.relay.pollNow();
    r.read.mockResolvedValue({ entries: [entry(1), entry(2)] }); await r.relay.pollNow();
    expect(auditSequences(events)).toEqual([1]); expect(r.relay.highWaterSequence()).toBe(1);
  });

  it.each([0, 1, 2, 3, 4, 5, 6, 7])("retains local wakes %s microtasks into poll completion", async delay => {
    const r = rig(); r.read.mockImplementationOnce(async () => {
      let notification = Promise.resolve();
      for (let i = 0; i < delay; i++) notification = notification.then(() => {});
      void notification.then(() => r.relay.notifyLocalAppend());
      return { entries: [] };
    }).mockResolvedValue({ entries: [entry(1)] });
    r.relay.addSubscriber();
    // Twenty turns cover the seven-turn notification delay and both readers' promise continuations.
    for (let i = 0; i < 20; i++) await Promise.resolve();
    expect(r.read).toHaveBeenCalledTimes(2); expect(auditSequences(r.events)).toEqual([1]); r.relay.stop();
  });

});

describe("bounded tail continuity", () => {
  it("reports loss before new entries only when the returned page is full", async () => {
    const r = rig({ batchLimit: 2 });
    r.read.mockResolvedValue({ entries: [entry(1)] }); await r.relay.pollNow();
    r.read.mockResolvedValue({ entries: [entry(3)] }); await r.relay.pollNow();
    expect(r.events.some(e => e.type === "tail-gap")).toBe(false);
    r.read.mockResolvedValue({ entries: [entry(7), entry(6)] }); await r.relay.pollNow();
    expect(r.events.slice(-3)).toEqual([
      { type: "tail-gap", fromSequence: 4, toSequence: 5 },
      { type: "audit-entry", sequence: 6, category: "memory", entry: entry(6) },
      { type: "audit-entry", sequence: 7, category: "memory", entry: entry(7) },
    ]);
  });
  it("reseeds a recreated smaller store and delivers its subsequent append", async () => {
    const r = rig();
    r.read.mockResolvedValue({ entries: [entry(10)] }); await r.relay.pollNow();
    r.read.mockResolvedValue({ entries: [entry(1)] }); await r.relay.pollNow();
    expect(r.relay.highWaterSequence()).toBe(1);
    expect(auditSequences(r.events)).toEqual([]);
    r.read.mockResolvedValue({ entries: [entry(1), entry(2)] }); await r.relay.pollNow();
    expect(auditSequences(r.events)).toEqual([2]);
  });
  it.each([[NaN, 2000], [Infinity, 2000], [-1, 2000], [0, 2000], [49, 2000], [50.9, 50]])(
    "clamps poll interval %s to %s", async (intervalMs, expected) => {
      const r = rig({ intervalMs }); const off = r.relay.addSubscriber(); await r.relay.pollNow();
      expect(r.schedule).toHaveBeenCalledExactlyOnceWith(expect.any(Function), expected);
      off(); r.relay.stop();
    },
  );
});
