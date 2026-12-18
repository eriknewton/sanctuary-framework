/**
 * Sanctuary MCP Server — Operational Audit Log Error Hierarchy, Lock Helpers, and Config Resolvers
 */

import { readFileSync, type Stats } from "node:fs";
import { execFileSync } from "node:child_process";
import { uptime as osUptime } from "node:os";
import {
  AUDIT_WRITE_LOCK_IDLESS_STALE_MS,
  DEFAULT_AUDIT_EAGER_REVERIFY_INTERVAL_MS,
  DEFAULT_AUDIT_SELF_HELD_STALE_LOCK_MS,
  DEFAULT_AUDIT_WRITE_LOCK_HOLD_DEADLINE_MS,
  type AuditIntegrityFinding,
} from "./types.js";

export type AuditWriterRoleLiteral = "operator" | "root_daemon" | "boot_token";

export type AuditPersistenceFailureClassification =
  | "storage_full"
  | "disk_failure"
  | "permission_denied"
  | "partial_write"
  | "unknown"
  | "multiple";

export function failureMessage(failure: unknown): string {
  if (failure instanceof Error && failure.message.length > 0) {
    return `audit persistence write failed: ${failure.message}`;
  }
  return `audit persistence write failed: ${String(failure)}`;
}

export function classifyFailure(err: unknown): AuditPersistenceFailureClassification {
  if (err instanceof AuditPersistenceError) return err.classification;
  const code =
    err instanceof Error && "code" in err
      ? String((err as NodeJS.ErrnoException).code)
      : "";
  if (code === "ENOSPC" || code === "EDQUOT") return "storage_full";
  if (code === "EACCES" || code === "EPERM") return "permission_denied";
  if (code === "EIO" || code === "EROFS" || code === "ENODEV") {
    return "disk_failure";
  }
  return "unknown";
}

export class AuditPersistenceError extends Error {
  readonly classification: AuditPersistenceFailureClassification;
  override readonly cause?: unknown;

  constructor(
    message: string,
    classification: AuditPersistenceFailureClassification = "unknown",
    cause?: unknown,
  ) {
    super(message);
    this.name = "AuditPersistenceError";
    this.classification = classification;
    this.cause = cause;
  }
}

export function toAuditPersistenceError(err: unknown): AuditPersistenceError {
  if (err instanceof AuditPersistenceError) return err;
  return new AuditPersistenceError(failureMessage(err), classifyFailure(err), err);
}

/** Awaited appends refuse uncertain discovery before allocation; investigate the retained evidence before retrying. */
export class AuditChainStateUnknownError extends AuditPersistenceError {
  readonly code?: unknown;

  constructor(cause?: unknown) {
    super(
      "Audit chain state is unknown. Stop appending and investigate the retained audit evidence." +
        (cause === undefined ? "" : ` ${failureMessage(cause)}`),
      "unknown",
      cause,
    );
    this.name = "AuditChainStateUnknownError";
    if (cause !== null && typeof cause === "object" && "code" in cause) this.code = cause.code;
  }
}

/** A chain writer was refused before any namespace, anchor, checkpoint or lock mutation. */
export class AuditWriterAuthorityError extends AuditPersistenceError {
  constructor(
    role: AuditWriterRoleLiteral,
    uid: number | undefined,
    ownerUid: number | undefined,
    reason: string,
  ) {
    super(
      `audit writer role ${role}, authority uid ${uid}, required owner uid ${ownerUid}: ${reason}`,
      "permission_denied",
    );
    this.name = "AuditWriterAuthorityError";
  }
}

export type AuditStaleLockDecision =
  | { verdict: "absent" | "in_progress"; reason?: string }
  | {
      verdict: "stale";
      reason: string;
      proven: Stats;
      bytes: Buffer;
      heldForMs?: number;
      holderPid?: number;
    };

export class AuditLockContentionError extends Error {
  constructor(readonly lockPath: string, reason?: string) {
    super(
      (reason ? `${reason}. ` : "") +
        `audit write blocked: the audit write lock at '${lockPath}' was held for >5s. ` +
        `The lock file records the holder's pid and acquired_at; inspect it to see who ` +
        `holds it. If a Sanctuary process is genuinely running, wait for it to finish. ` +
        `If none is, the lock is a stale/torn leftover from a crashed writer: stop all ` +
        `Sanctuary processes for this fortress, then delete the lock file at that path ` +
        `and retry. (This lock is not held open by a file descriptor during the write, ` +
        `so lsof may show no holder even for a legitimately held lock; trust the ` +
        `recorded pid + a process check, not lsof.)`,
    );
    this.name = "AuditLockContentionError";
  }
}

/** Recovery could not establish or finish its guarded claim; operator repair is required. */
export class AuditLockRecoveryUnavailableError extends AuditLockContentionError {
  override readonly cause: unknown;
  constructor(lockPath: string, root: string, uid: number | undefined, cause: unknown) {
    super(
      lockPath,
      `audit lock recovery unavailable at guard root '${root}': ${failureMessage(cause)}; required owner uid ${uid} and mode 0700. The owner or root must repair that path, then perform manual lock recovery`,
    );
    this.name = "AuditLockRecoveryUnavailableError";
    this.cause = cause;
  }
}

export class AuditLockHoldDeadlineError extends Error {
  constructor(readonly lockPath: string, readonly deadlineMs: number) {
    super(
      `audit write lock at '${lockPath}' exceeded its ${deadlineMs}ms hold deadline; ` +
        `the in-flight append was abandoned and the lock was released so later audit ` +
        `writes can continue.`,
    );
    this.name = "AuditLockHoldDeadlineError";
  }
}

export const MARKER_FAILURE_COUNT_MAX = Number.MAX_SAFE_INTEGER;

export class AuditLogPersistenceError extends AuditPersistenceError {
  constructor(readonly failures: readonly unknown[], readonly markerFailureCount = 0) {
    const failedWrites = failures.length + Math.max(0, markerFailureCount - 1);
    const message =
      failedWrites === 1
        ? failureMessage(failures[0])
        : `${failedWrites} audit persistence writes failed` +
          (markerFailureCount > 0 ? `, ${markerFailureCount} of them success markers` : "");
    super(message, failedWrites === 1 ? classifyFailure(failures[0]) : "multiple");
    this.name = "AuditLogPersistenceError";
  }
}

export class AuditIntegrityError extends Error {
  constructor(readonly findings: readonly AuditIntegrityFinding[]) {
    super(
      findings.length === 1
        ? findings[0]!.message
        : `${findings.length} audit integrity findings detected`,
    );
    this.name = "AuditIntegrityError";
  }
}

/** Internal marker wrapping an error thrown by a VerifiedChainConsumer.onEntry during streaming reload. */
export class ConsumerRejectedEntryError extends Error {
  constructor(readonly cause: unknown) {
    super("audit-chain consumer rejected a decrypted entry");
    this.name = "ConsumerRejectedEntryError";
  }
}

export function resolveIdlessStaleLockMs(configured?: number): number {
  if (typeof configured === "number" && Number.isFinite(configured) && configured >= 0) {
    return configured;
  }
  const env = Number(process.env.AUDIT_WRITE_LOCK_IDLESS_STALE_MS);
  if (Number.isFinite(env) && env >= 0 && process.env.AUDIT_WRITE_LOCK_IDLESS_STALE_MS) {
    return env;
  }
  return AUDIT_WRITE_LOCK_IDLESS_STALE_MS;
}

export function resolveWriteLockHoldDeadlineMs(configured?: number): number {
  const resolved =
    configured === undefined ? DEFAULT_AUDIT_WRITE_LOCK_HOLD_DEADLINE_MS : configured;
  if (typeof resolved !== "number" || !Number.isFinite(resolved) || resolved <= 0) {
    throw new Error(
      `AuditLogConfig.writeLockHoldDeadlineMs must be a positive finite number (got ${String(
        configured,
      )})`,
    );
  }
  return resolved;
}

export function resolveSelfHeldStaleLockMs(
  configured: number | undefined,
  writeLockHoldDeadlineMs: number,
): number {
  const resolved =
    configured === undefined ? DEFAULT_AUDIT_SELF_HELD_STALE_LOCK_MS : configured;
  if (typeof resolved !== "number" || !Number.isFinite(resolved) || resolved <= 0) {
    throw new Error(
      `AuditLogConfig.selfHeldStaleLockMs must be a positive finite number (got ${String(
        configured,
      )})`,
    );
  }
  if (resolved <= writeLockHoldDeadlineMs) {
    throw new Error(
      `AuditLogConfig.selfHeldStaleLockMs must be strictly greater than writeLockHoldDeadlineMs ` +
        `(got ${resolved} <= ${writeLockHoldDeadlineMs})`,
    );
  }
  return resolved;
}

export function resolveEagerReverifyIntervalMs(configured?: number): number {
  if (typeof configured === "number" && Number.isFinite(configured) && configured >= 0) {
    return configured;
  }
  const env = Number(process.env.AUDIT_EAGER_REVERIFY_INTERVAL_MS);
  if (Number.isFinite(env) && env >= 0) {
    return env;
  }
  return DEFAULT_AUDIT_EAGER_REVERIFY_INTERVAL_MS;
}

/** Only ESRCH for a positive safe pid proves death; permission denial proves existence. */
export function probePidLiveness(pid: number): "alive" | "dead" | "unknown" {
  if (!Number.isSafeInteger(pid) || pid <= 0) return "unknown";
  try {
    process.kill(pid, 0);
    return "alive";
  } catch (error) {
    const code = (error as NodeJS.ErrnoException)?.code;
    return code === "ESRCH" ? "dead" : code === "EPERM" ? "alive" : "unknown";
  }
}

const AUDIT_BOOT_UUID_PATTERN = /^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const AUDIT_BOOT_TIME_PATTERN = /^\{ sec = \d+, usec = \d+ \}(?: [^\r\n]+)?$/;

export function auditBootIdentityKind(value: string | undefined): "uuid" | "boottime" | "unknown" {
  if (value !== undefined && AUDIT_BOOT_UUID_PATTERN.exec(value)?.[0] === value) return "uuid";
  if (value !== undefined && AUDIT_BOOT_TIME_PATTERN.exec(value)?.[0] === value) return "boottime";
  return "unknown";
}

/** Root-created daemon namespaces may already have been handed to createOwner. */
export function auditGuardExpectedDirOwnerUid(
  authorityUid: number,
  createOwner?: { uid: number },
): number {
  return authorityUid === 0 ? createOwner?.uid ?? 0 : authorityUid;
}

export function currentBootTimeMs(): number | undefined {
  try {
    return Date.now() - osUptime() * 1000;
  } catch {
    return undefined;
  }
}

export function currentUptimeMs(): number | undefined {
  try {
    return osUptime() * 1000;
  } catch {
    return undefined;
  }
}

export function currentProcessStartMs(): number | undefined {
  try {
    return Date.now() - process.uptime() * 1000;
  } catch {
    return undefined;
  }
}

let cachedBootId: string | null | undefined;

export function currentBootId(): string | undefined {
  if (cachedBootId !== undefined) return cachedBootId ?? undefined;
  cachedBootId = readBootIdUncached() ?? null;
  return cachedBootId ?? undefined;
}

function readBootIdUncached(): string | undefined {
  try {
    if (process.platform === "linux") {
      const id = readFileSync("/proc/sys/kernel/random/boot_id", "utf8").trim();
      return id.length > 0 ? id : undefined;
    }
    if (process.platform === "darwin") {
      const readSysctl = (name: string): string => {
        try {
          return execFileSync("sysctl", ["-n", name], {
            encoding: "utf8",
            stdio: ["ignore", "pipe", "ignore"],
            timeout: 2_000,
          }).trim();
        } catch {
          return "";
        }
      };
      const sessionUuid = readSysctl("kern.bootsessionuuid");
      if (sessionUuid.length > 0) return sessionUuid;
      const boottime = readSysctl("kern.boottime");
      return boottime.length > 0 ? boottime : undefined;
    }
    return undefined;
  } catch {
    return undefined;
  }
}
