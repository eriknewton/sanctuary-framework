import type { AuditEntry, AuditIntegrityFinding } from "../operational/audit-log.js";

/** Display grouping only; categories do not grant trust or authorization. */
export type LiveEventCategory = "memory" | "egress" | "custody" | "approval" | "tool" | "system";

/** Operation groups take precedence over the producer's layer label. */
export function classifyAuditEntryCategory(entry: Pick<AuditEntry, "layer" | "operation" | "details">): LiveEventCategory {
  if (/memory|remember|recall|forget|hermes/i.test(entry.operation)) return "memory";
  if (/egress|castle_wall|network|allowlist|flow/i.test(entry.operation)) return "egress";
  if (/custody|unlock|passphrase|recovery|rotation|seal/i.test(entry.operation)) return "custody";
  if (/approv|deny|tier1|decision/i.test(entry.operation)) return "approval";
  // Legacy AuditEntry types use l1..l4; named labels may arrive from a tail adapter.
  const layer: string = entry.layer;
  return layer === "operational" || layer === "cognitive" ? "tool" : "system";
}

/** Events consumed by the dashboard SSE routers; this module owns no HTTP transport. */
export type LiveDashboardEvent =
  | { type: "audit-entry"; sequence: number; category: LiveEventCategory; entry: AuditEntry }
  | { type: "tail-gap"; fromSequence: number; toSequence: number }
  | { type: "wall-status"; status: Record<string, unknown>; changedAt: string }
  | { type: "relay-state"; state: "live" | "locked" | "integrity-alert" | "degraded"; reason?: string };

/** Adapt durable entry sequences and integrity_findings to this shape; legacy queryEager rows lack sequences. */
export interface AuditTailSnapshot {
  entries: AuditEntry[];
  integrityFindings?: AuditIntegrityFinding[];
}

/** Inject local readers and a delivery sink; failures expose only a fixed reason code. */
export interface LiveEventRelayOptions {
  readAuditTail: (limit: number) => Promise<AuditTailSnapshot | "locked">;
  readWallStatus?: () => Promise<Record<string, unknown> | null>;
  onEvent: (event: LiveDashboardEvent) => void;
  intervalMs?: number;
  batchLimit?: number;
  nowIso?: () => string;
  scheduleInterval?: (fn: () => void, ms: number) => { stop(): void };
}

/** Subscriber-driven tailing; explicit polls also work without subscribers until shutdown. */
export interface LiveEventRelay {
  /** Start polling on the first subscriber; the returned unsubscribe is idempotent. */
  addSubscriber(): () => void;
  /** Join the current poll, including any coalesced local-append follow-up. */
  pollNow(): Promise<void>;
  /** Wake subscribers immediately, retaining at most one pending wake-up. */
  notifyLocalAppend(): void;
  subscriberCount(): number;
  highWaterSequence(): number | null;
  /** Terminal shutdown; late reads and old unsubscribe closures become inert. */
  stop(): void;
}

// Must match AUDIT_EAGER_SENTINEL_INTERVAL_MS in operational/audit-log.ts.
const DEFAULT_INTERVAL_MS = 2_000;
const DEFAULT_BATCH_LIMIT = 64; // One bounded dashboard tail page.
const MAX_BATCH_LIMIT = 256; // Four default pages is the maximum work requested per poll.

function sequenced(entry: AuditEntry): entry is AuditEntry & { sequence: number } {
  // A malformed sequence must never poison the monotonic cursor (notably NaN/Infinity).
  return "sequence" in entry && typeof entry.sequence === "number" && Number.isFinite(entry.sequence);
}

function canonicalKey(status: Record<string, unknown>): string {
  return JSON.stringify(status, (_key, value: unknown) => {
    if (value === null || typeof value !== "object" || Array.isArray(value)) return value;
    return Object.fromEntries(Object.entries(value).sort(([a], [b]) => a < b ? -1 : a > b ? 1 : 0));
  });
}

/** Seed once without replay, then deliver ordered tail advances across SSE reconnects. */
export function createLiveEventRelay(options: LiveEventRelayOptions): LiveEventRelay {
  const requestedLimit = options.batchLimit ?? DEFAULT_BATCH_LIMIT;
  const limit = Number.isNaN(requestedLimit) ? DEFAULT_BATCH_LIMIT
    : Math.max(1, Math.min(MAX_BATCH_LIMIT, Math.floor(requestedLimit)));
  const requestedInterval = options.intervalMs ?? DEFAULT_INTERVAL_MS;
  // Fifty milliseconds is the minimum poll spacing; invalid inputs must not create a busy timer.
  const intervalMs = !Number.isFinite(requestedInterval) || requestedInterval < 50
    ? DEFAULT_INTERVAL_MS : Math.floor(requestedInterval);
  const nowIso = options.nowIso ?? (() => new Date().toISOString());
  const schedule = options.scheduleInterval ?? ((fn, ms) => {
    const timer = setInterval(fn, ms);
    timer.unref?.();
    return { stop: () => clearInterval(timer) };
  });
  let subscribers = 0;
  let highWater: number | null = null;
  let state: Extract<LiveDashboardEvent, { type: "relay-state" }>["state"] | undefined;
  let wallKey: string | undefined;
  let timer: { stop(): void } | undefined;
  let inFlight: Promise<void> | undefined;
  let pending = false;
  let stopped = false;
  let generation = 0;

  function emit(event: LiveDashboardEvent): void {
    // A disconnected transport must not turn a timer callback into an unhandled rejection.
    try { options.onEvent(event); } catch { /* The HTTP owner handles its transport lifecycle. */ }
  }
  function transition(next: NonNullable<typeof state>): void {
    if (state === next) return;
    state = next;
    emit({ type: "relay-state", state: next, ...(next === "degraded" ? { reason: "poll_failed" } : {}) });
  }
  async function pollOnce(): Promise<void> {
    if (stopped) return;
    const started = generation;
    try {
      const snapshot = await options.readAuditTail(limit);
      if (stopped || started !== generation) return;
      if (snapshot !== "locked") {
        const entries = snapshot.entries.filter(sequenced).sort((a, b) => a.sequence - b.sequence);
        if (highWater === null) highWater = entries.at(-1)?.sequence ?? 0;
        else {
          const newest = entries.at(-1);
          if (newest && newest.sequence < highWater) {
            // A recreated store starts a new cursor epoch; seed without replaying its history.
            highWater = newest.sequence;
          }
          const oldest = entries[0];
          // Only a full bounded page proves tail loss; sparse partial pages do not.
          if (entries.length >= limit && oldest && oldest.sequence > highWater + 1) {
            emit({ type: "tail-gap", fromSequence: highWater + 1, toSequence: oldest.sequence - 1 });
          }
          for (const entry of entries) {
            if (stopped || started !== generation) return;
            if (entry.sequence <= highWater) continue;
            highWater = entry.sequence;
            emit({ type: "audit-entry", sequence: entry.sequence, category: classifyAuditEntryCategory(entry), entry });
          }
        }
      }
      if (stopped || started !== generation) return;
      const wall = await options.readWallStatus?.();
      if (stopped || started !== generation) return;
      const key = wall == null ? undefined : canonicalKey(wall);
      transition(snapshot === "locked" ? "locked" : snapshot.integrityFindings?.length ? "integrity-alert" : "live");
      if (stopped || started !== generation) return;
      if (wall != null && key !== wallKey) {
        const changedAt = nowIso();
        wallKey = key;
        emit({ type: "wall-status", status: wall, changedAt });
      }
    } catch {
      // Reader failures never disclose local paths or claim a healthy observation.
      if (!stopped && started === generation) transition("degraded");
    }
  }
  function pollNow(): Promise<void> {
    if (stopped) return Promise.resolve();
    if (inFlight) return inFlight;
    const requiresSubscriber = subscribers > 0;
    // Assign the flight before invoking injected readers, which may synchronously notify us.
    inFlight = Promise.resolve().then(async () => {
      try {
        do {
          pending = false;
          if (requiresSubscriber && subscribers === 0) break;
          await pollOnce();
        } while (pending && subscribers > 0 && !stopped);
      } finally {
        // Clear in the same continuation as the pending check so a late wake-up cannot be lost.
        inFlight = undefined;
      }
    });
    return inFlight;
  }
  function notifyLocalAppend(): void {
    if (subscribers === 0 || stopped) return;
    if (inFlight) pending = true;
    void pollNow();
  }
  function haltSchedule(): void {
    timer?.stop();
    timer = undefined;
    pending = false;
    // Disconnected reads cannot consume entries that must be delivered on reconnect.
    generation++;
  }
  return {
    pollNow,
    notifyLocalAppend,
    subscriberCount: () => subscribers,
    highWaterSequence: () => highWater,
    addSubscriber() {
      if (stopped) return () => { };
      if (++subscribers === 1) {
        timer = schedule(() => { if (subscribers > 0) void pollNow(); }, intervalMs);
        notifyLocalAppend();
      }
      let active = true;
      return () => {
        if (!active || stopped) return;
        active = false;
        if (--subscribers === 0) haltSchedule();
      };
    },
    stop() {
      stopped = true;
      subscribers = 0;
      haltSchedule();
    },
  };
}
