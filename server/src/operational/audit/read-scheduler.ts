/**
 * Sanctuary MCP Server — Operational Audit Log Bounded Read Concurrency & Window Scheduler
 */

import type { StorageBackend, StorageEntryMeta } from "../../storage/interface.js";
import type { AuditWriteLockAbortSignal } from "./types.js";

/** Maximum concurrent checkpoint body reads across AuditLog instances. */
// Must match P in audit-log-checkpoint-read-schedule.test.ts.
export const AUDIT_CHECKPOINT_READ_CONCURRENCY = 3;

/** Maximum record bodies in flight or awaiting consumption in one verification pass. */
// Must match P in test/operational/audit-log-entry-read-schedule.test.ts.
export const AUDIT_ENTRY_READ_CONCURRENCY = 16;

/** Listed bytes one pass may hold in its read window before it stops reading ahead. */
export const AUDIT_ENTRY_READ_WINDOW_BYTES = AUDIT_ENTRY_READ_CONCURRENCY * 64 * 1024;

// Reads ahead of the record being verified, across every AuditLog in the process.
// The module owns the count so parallel queries cannot multiply the window.
let auditEntryReadsAhead = 0;

export function getAuditEntryReadsAhead(): number {
  return auditEntryReadsAhead;
}

export function adjustAuditEntryReadsAhead(delta: number): void {
  auditEntryReadsAhead += delta;
}

export type AuditBodyReadOutcome =
  | { state: "read"; raw: Uint8Array | null }
  | { state: "faulted"; error: unknown };

export type AuditReadPermit = () => void;

interface AuditReadWaiter {
  state: "state_WAITING" | "state_GRANTED" | "state_ABORTED";
  grant: () => void;
}

export class AuditCheckpointReadPermits {
  private active = 0;
  private readonly waiters = new Set<AuditReadWaiter>();

  acquire(signal: AbortSignal): Promise<AuditReadPermit> {
    return new Promise((resolve, reject) => {
      const abort = () => {
        if (waiter.state !== "state_WAITING") return;
        waiter.state = "state_ABORTED";
        this.waiters.delete(waiter);
        signal.removeEventListener("abort", abort);
        reject(signal.reason);
      };
      const waiter: AuditReadWaiter = {
        state: "state_WAITING",
        grant: () => {
          if (waiter.state !== "state_WAITING") return;
          waiter.state = "state_GRANTED";
          signal.removeEventListener("abort", abort);
          this.active++;
          let released = false;
          resolve(() => {
            if (released) return;
            released = true;
            this.active--;
            const next = this.waiters.values().next().value;
            if (next) {
              this.waiters.delete(next);
              next.grant();
            }
          });
        },
      };
      signal.addEventListener("abort", abort, { once: true });
      if (signal.aborted) {
        abort();
        return;
      }
      if (this.active < AUDIT_CHECKPOINT_READ_CONCURRENCY && this.waiters.size === 0) {
        waiter.grant();
      } else {
        this.waiters.add(waiter);
      }
    });
  }
}

export const auditCheckpointReadPermits = new AuditCheckpointReadPermits();

export type OrderedAuditBodyRead =
  | { phase: "state_EXHAUSTED" }
  | { phase: "state_ABORTED" }
  | { phase: "state_DECIDING"; key: string; outcome: AuditBodyReadOutcome };

export class OrderedAuditBodyReads {
  private readonly slots: Array<Promise<AuditBodyReadOutcome> | undefined> =
    new Array(AUDIT_CHECKPOINT_READ_CONCURRENCY);
  private issued = 0;
  private consumed = 0;
  private readonly stopped = new AbortController();
  private readonly admission: AbortSignal;

  constructor(
    private readonly storage: StorageBackend,
    private readonly namespace: string,
    private readonly keys: readonly string[],
    private readonly signal?: AuditWriteLockAbortSignal,
  ) {
    this.admission = signal?.checkpointReadAbort
      ? AbortSignal.any([signal.checkpointReadAbort, this.stopped.signal])
      : this.stopped.signal;
  }

  private async capture(key: string): Promise<AuditBodyReadOutcome> {
    try {
      const release = await auditCheckpointReadPermits.acquire(this.admission);
      try {
        if (this.signal?.aborted || this.admission.aborted) throw this.admission.reason;
        return { state: "read", raw: await Promise.resolve(this.storage.read(this.namespace, key)) };
      } finally {
        release();
      }
    } catch (error) {
      return { state: "faulted", error };
    }
  }

  private fill(): void {
    while (this.issued < this.keys.length && this.issued - this.consumed < AUDIT_CHECKPOINT_READ_CONCURRENCY) {
      if (this.signal?.aborted || this.admission.aborted) return;
      this.slots[this.issued % AUDIT_CHECKPOINT_READ_CONCURRENCY] = this.capture(this.keys[this.issued]!);
      this.issued++;
    }
  }

  async next(): Promise<OrderedAuditBodyRead> {
    this.fill();
    if (this.signal?.aborted || this.admission.aborted) return { phase: "state_ABORTED" };
    if (this.consumed === this.keys.length) return { phase: "state_EXHAUSTED" };
    const slot = this.consumed % AUDIT_CHECKPOINT_READ_CONCURRENCY;
    const outcome = await this.slots[slot]!;
    this.slots[slot] = undefined;
    const key = this.keys[this.consumed++]!;
    if (this.signal?.aborted || this.admission.aborted) return { phase: "state_ABORTED" };
    return { phase: "state_DECIDING", key, outcome };
  }

  stop(): void {
    this.stopped.abort();
    void this.slots.fill(undefined);
  }
}

export type PersistedEntryHashCollection =
  | { status: "complete"; hashes: string[] }
  | { status: "incomplete"; reason: "gap" | "duplicate"; atSequence: number };

/**
 * Bounded-window prefetch generator for persisted audit entry bodies across all
 * AuditLog instances in the process (shares `auditEntryReadsAhead`).
 * Must match the schedule oracle in test/operational/audit-log-entry-read-schedule.test.ts.
 */
export async function* streamPersistedEntryBodies(
  storage: StorageBackend,
  namespace: string,
  metas: readonly StorageEntryMeta[],
): AsyncGenerator<{ meta: StorageEntryMeta; outcome: AuditBodyReadOutcome }> {
  const slots: Array<Promise<AuditBodyReadOutcome> | undefined> = new Array(AUDIT_ENTRY_READ_CONCURRENCY);
  let issued = 0;
  let consumed = 0;
  let windowBytes = 0;
  const capture = async (key: string, ahead: boolean): Promise<AuditBodyReadOutcome> => {
    if (ahead) auditEntryReadsAhead++;
    try {
      return { state: "read", raw: await storage.read(namespace, key) };
    } catch (error) {
      return { state: "faulted", error };
    } finally {
      if (ahead) auditEntryReadsAhead--;
    }
  };
  const mayReadAhead = (): boolean =>
    issued - consumed < AUDIT_ENTRY_READ_CONCURRENCY &&
    auditEntryReadsAhead < AUDIT_ENTRY_READ_CONCURRENCY &&
    windowBytes + metas[issued]!.size_bytes <= AUDIT_ENTRY_READ_WINDOW_BYTES;
  try {
    while (consumed < metas.length) {
      while (issued < metas.length && (issued === consumed || mayReadAhead())) {
        windowBytes += metas[issued]!.size_bytes;
        slots[issued % AUDIT_ENTRY_READ_CONCURRENCY] = capture(metas[issued]!.key, issued !== consumed);
        issued++;
      }
      const slot = consumed % AUDIT_ENTRY_READ_CONCURRENCY;
      const outcome = await slots[slot]!;
      slots[slot] = undefined;
      yield { meta: metas[consumed]!, outcome };
      windowBytes -= metas[consumed]!.size_bytes;
      consumed++;
    }
  } finally {
    slots.length = 0;
  }
}
