/** Bounded non-secret status record joining the supervised process to its HTTP health answer. */
import * as fs from "node:fs";
import { dirname, join } from "node:path";
import { getProcessInstance } from "../dashboard/process-identity.js";
import { DASHBOARD_SERVICE_DIRECTORY } from "./dashboard-credential.js";
import { writeAtomic } from "./castle-wall-watch.js";

/** One record per installed fortress, replaced rather than appended. */
export interface DashboardServiceState {
  pid: number;
  instance: string;
  fortress: string;
  locked: boolean;
  reason?: DashboardServiceRefusalCode;
  credentialSource?: "configured" | "saved";
  // Must match savedDigestFingerprint in http/operator-credential.ts and credentialInForce in cli/dashboard-service.ts: owner-only evidence identifies the digest loaded by this process.
  savedCredentialFingerprint?: string;
  // Set before the listener closes: from then on another process may hold the port, so this record proves no listener.
  stopping?: true;
}
/** Closed set of operator-correctable startup refusals; other failures remain restartable. */
export const DASHBOARD_SERVICE_REFUSALS = {
  "credential-damaged": "The saved operator credential is damaged or unsafe. Run sanctuary dashboard rotate-token as its installing user.",
  "credential-missing": "The saved operator credential is missing. Run sanctuary dashboard rotate-token as its installing user.",
  "token-auto": "The configured token changes on each start. Set a fixed dashboard.auth_token in sanctuary.json or remove auto and reinstall.",
  "token-unusable": "The configured token has a space or a character that an HTTP header cannot carry. Set dashboard.auth_token in sanctuary.json to visible ASCII characters without spaces.",
  "policy-invalid": "The principal policy is malformed. Correct principal-policy.yaml, then run sanctuary dashboard install-service.",
  "config-invalid": "The dashboard configuration is malformed. Correct sanctuary.json, then run sanctuary dashboard install-service.",
  "fortress-uninitialized": "The fortress is not initialized. Restore or initialize it in an attended session, then run sanctuary dashboard install-service.",
  "unlock-credential-wrong": "The saved unlock credential does not open this fortress. Correct the saved credential, then run sanctuary dashboard install-service.",
  "tls-configured": "The dashboard service uses plain HTTP on loopback only. Remove dashboard.tls from sanctuary.json or use a hand-started dashboard for TLS.",
  "port-taken": "The dashboard port is occupied. Free the installed port, then run sanctuary dashboard install-service.",
} as const;
export type DashboardServiceRefusalCode = keyof typeof DASHBOARD_SERVICE_REFUSALS;

/** A classified refusal has fixed public text and may stop the supervised restart policy. */
export class DashboardServiceRefusal extends Error {
  constructor(readonly reason: DashboardServiceRefusalCode) {
    super(DASHBOARD_SERVICE_REFUSALS[reason]);
  }
}

function statusDirectorySafe(fortress: string, uid: number | undefined): boolean {
  try {
    const parent = fs.lstatSync(dirname(dashboardServiceStatePath(fortress)));
    // Must match readDashboardCredential in cli/dashboard-credential.ts: owner-only metadata cannot trust a writable or foreign parent.
    return parent.isDirectory() && parent.uid === uid && (parent.mode & 0o7777) === 0o700;
  } catch { return false; }
}

/** Record a refusal only in an existing, safely owned service folder; never create fortress state. */
export function publishDashboardServiceRefusal(fortress: string, reason: DashboardServiceRefusalCode): void {
  try {
    // A diagnostic must not follow a foreign or writable credential directory.
    if (!statusDirectorySafe(fortress, process.geteuid?.())) return;
    const credentialSource = readDashboardServiceState(fortress, process.geteuid!())?.credentialSource;
    writeAtomic(fs, dashboardServiceStatePath(fortress), JSON.stringify({ pid: process.pid, instance: getProcessInstance(), fortress, locked: true, reason, credentialSource }), 0o600);
  } catch { /* A diagnostic write never changes the refusal or creates a directory. */ }
}
/** Location of the single replace-in-place non-secret service status record. */
export function dashboardServiceStatePath(fortress: string): string { return join(fortress, DASHBOARD_SERVICE_DIRECTORY, "status.json"); }
/** Publish after binding and after unlock; stale records never establish health without launchctl and HTTP. */
export function publishDashboardServiceState(fortress: string, locked: boolean, credentialSource: "configured" | "saved" = "saved", savedCredentialFingerprint?: string): void {
  // Configured-token services need the same owner-only metadata custody as services using a saved digest.
  if (!statusDirectorySafe(fortress, process.geteuid?.())) throw new DashboardServiceRefusal("credential-damaged");
  writeAtomic(fs, dashboardServiceStatePath(fortress), JSON.stringify({ pid: process.pid, instance: getProcessInstance(), fortress, locked, credentialSource, savedCredentialFingerprint }), 0o600);
}
/** Withdraw this process's health proof before its port becomes free; never throws, because stopping must continue. */
export function markDashboardServiceStopping(fortress: string, io: typeof fs = fs): void {
  const path = dashboardServiceStatePath(fortress);
  // Another process's record is its own evidence and is never changed here, so ownership is read again before a removal.
  const own = (): DashboardServiceState | undefined => {
    const record = readDashboardServiceState(fortress, process.geteuid!());
    return record && !record.reason && !record.stopping && record.pid === process.pid && record.instance === getProcessInstance() ? record : undefined;
  };
  try {
    const record = own();
    if (!record) return;
    try { writeAtomic(io, path, JSON.stringify({ ...record, stopping: true }), 0o600); }
    // Removal needs no free space, so a full disk cannot leave a healthy-looking record behind a port that another process may take.
    catch { if (own()) io.unlinkSync(path); }
  } catch { /* Not reported: the bounded log writer can fail on the same disk, and stopping must continue. */ }
}
/** The server takes exactly one space-free bearer, so any other configured token would lock every client out. */
export function dashboardTokenUsable(token: string): boolean { return /^[\x21-\x7e]+$/.test(token); }
/** Read bounded status metadata only; the operator credential is never serialized here. */
export function readDashboardServiceState(fortress: string, uid: number): DashboardServiceState | undefined {
  let fd: number | undefined;
  try {
    if (!statusDirectorySafe(fortress, uid)) return undefined;
    fd = fs.openSync(dashboardServiceStatePath(fortress), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const st = fs.fstatSync(fd);
    const cap = 16 * 1024; // 16 KiB accommodates a maximum filesystem path plus fixed metadata.
    if (!st.isFile() || st.uid !== uid || (st.mode & 0o7777) !== 0o600 || st.size > cap) return undefined;
    const bytes = Buffer.alloc(cap + 1);
    const n = fs.readSync(fd, bytes, 0, bytes.length, null);
    if (n > cap) return undefined;
    const value = JSON.parse(bytes.subarray(0, n).toString("utf8")) as DashboardServiceState;
    if (!Number.isSafeInteger(value.pid) || value.pid <= 0 || typeof value.instance !== "string" || value.fortress !== fortress || typeof value.locked !== "boolean") return undefined;
    if (value.reason !== undefined && !Object.hasOwn(DASHBOARD_SERVICE_REFUSALS, value.reason)) return undefined;
    return value;
  } catch { return undefined; }
  finally {
    // The answer is complete once the bytes are read; a failed close of a read-only file must not hide it or interrupt a stopping service.
    if (fd !== undefined) try { fs.closeSync(fd); } catch { /* Nothing was written through this descriptor. */ }
  }
}

/** Two launchd diagnostic files are each capped at one MiB; oldest content is discarded on overflow. */
export const DASHBOARD_LOG_CAP_BYTES = 1024 * 1024; // One binary megabyte per output stream.
/** Bound regular-file stdout/stderr before service boot; pipes retain ordinary stream behavior. */
export function boundDashboardServiceLogs(): void {
  for (const stream of [process.stdout, process.stderr]) {
    const fd = stream.fd;
    if (!fs.fstatSync(fd).isFile()) continue;
    stream.write = ((chunk: string | Uint8Array, encoding?: BufferEncoding | ((error?: Error | null) => void), callback?: (error?: Error | null) => void): boolean => {
      const data = typeof chunk === "string" ? Buffer.from(chunk, typeof encoding === "string" ? encoding : "utf8") : Buffer.from(chunk);
      const bounded = data.subarray(Math.max(0, data.length - DASHBOARD_LOG_CAP_BYTES));
      // Each write evicts prior content before the size cap can be exceeded; launchd opens these descriptors for append.
      if (fs.fstatSync(fd).size + bounded.length > DASHBOARD_LOG_CAP_BYTES) fs.ftruncateSync(fd, 0);
      let offset = 0;
      while (offset < bounded.length) offset += fs.writeSync(fd, bounded, offset, bounded.length - offset);
      const done = typeof encoding === "function" ? encoding : callback;
      if (done) queueMicrotask(() => done());
      return true;
    }) as typeof stream.write;
  }
}
