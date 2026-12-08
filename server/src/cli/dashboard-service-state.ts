/** Bounded non-secret status record joining the supervised process to its HTTP health answer. */
import * as fs from "node:fs";
import { join } from "node:path";
import { getProcessInstance } from "../dashboard/process-identity.js";
import { DASHBOARD_SERVICE_DIRECTORY } from "./dashboard-credential.js";
import { writeAtomic } from "./castle-wall-watch.js";

/** One record per installed fortress, replaced rather than appended. */
export interface DashboardServiceState {
  pid: number;
  instance: string;
  fortress: string;
  locked: boolean;
}
/** Location of the single replace-in-place non-secret service status record. */
export function dashboardServiceStatePath(fortress: string): string { return join(fortress, DASHBOARD_SERVICE_DIRECTORY, "status.json"); }
/** Publish after binding and after unlock; stale records never establish health without launchctl and HTTP. */
export function publishDashboardServiceState(fortress: string, locked: boolean): void {
  writeAtomic(fs, dashboardServiceStatePath(fortress), JSON.stringify({ pid: process.pid, instance: getProcessInstance(), fortress, locked }), 0o600);
}
/** Read bounded status metadata only; the operator credential is never serialized here. */
export function readDashboardServiceState(fortress: string, uid: number): DashboardServiceState | undefined {
  let fd: number | undefined;
  try {
    fd = fs.openSync(dashboardServiceStatePath(fortress), fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
    const st = fs.fstatSync(fd);
    const cap = 16 * 1024; // 16 KiB accommodates a maximum filesystem path plus fixed metadata.
    if (!st.isFile() || st.uid !== uid || (st.mode & 0o7777) !== 0o600 || st.size > cap) return undefined;
    const bytes = Buffer.alloc(cap + 1);
    const n = fs.readSync(fd, bytes, 0, bytes.length, null);
    if (n > cap) return undefined;
    const value = JSON.parse(bytes.subarray(0, n).toString("utf8")) as DashboardServiceState;
    if (!Number.isSafeInteger(value.pid) || value.pid <= 0 || typeof value.instance !== "string" || value.fortress !== fortress || typeof value.locked !== "boolean") return undefined;
    return value;
  } catch { return undefined; }
  finally { if (fd !== undefined) fs.closeSync(fd); }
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
