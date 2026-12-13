/** Owner-only one-way dashboard credential storage, available while fortress state is locked. */
import * as fs from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import { OperatorCredential, OPERATOR_TOKEN_BYTES, OPERATOR_HASH_HEX_LENGTH } from "../http/operator-credential.js";
import { writeAtomic } from "./castle-wall-watch.js";

/** Dedicated parent outside encrypted state, readable only by its installing user. */
export const DASHBOARD_SERVICE_DIRECTORY = "dashboard-service";
/** The one persisted credential contains exactly a lowercase SHA-256 digest. */
export function dashboardCredentialPath(fortress: string): string {
  return join(fortress, DASHBOARD_SERVICE_DIRECTORY, "operator.sha256");
}

/** Distinguish invalid persisted custody from an operating-system read fault that may heal on retry. */
export class DashboardCredentialDamage extends Error {}

/** Absent and valid are values; every unsafe or unreadable configured file throws. */
export function readDashboardCredential(fortress: string, uid = process.geteuid?.() ?? process.getuid?.(), io = fs): OperatorCredential | undefined {
  const path = dashboardCredentialPath(fortress);
  try {
    const parent = io.lstatSync(dirname(path));
    // Must match statusDirectorySafe in cli/dashboard-service-state.ts: owner custody and exact modes prohibit following another principal's directory.
    if (!parent.isDirectory() || parent.uid !== uid || (parent.mode & 0o7777) !== 0o700) throw new DashboardCredentialDamage("Dashboard credential parent must be an owner-owned 0700 directory, not a symlink.");
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    throw error;
  }
  let fd: number;
  try { fd = io.openSync(path, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined;
    // A symlink is persistently unsafe; other operating-system failures remain retryable.
    if ((error as NodeJS.ErrnoException).code === "ELOOP") throw new DashboardCredentialDamage("Dashboard credential file must not be a symlink.");
    if (["EACCES", "EPERM"].includes((error as NodeJS.ErrnoException).code ?? "")) {
      let info: fs.Stats | undefined;
      try { info = io.lstatSync(path); } catch { /* Preserve the original read fault when ownership cannot be inspected. */ }
      // A proven foreign owner or unsafe mode is permanent damage even when it prevents opening the file.
      if (info && (info.uid !== uid || (info.mode & 0o7777) !== 0o600)) throw new DashboardCredentialDamage("Dashboard credential file must be owner-owned and mode 0600.");
    }
    throw error;
  }
  try {
    const st = io.fstatSync(fd);
    // Validate the opened inode, not a separately resolved path, before trusting its bytes.
    if (!st.isFile() || st.uid !== uid || (st.mode & 0o7777) !== 0o600 || st.size !== OPERATOR_HASH_HEX_LENGTH) throw new DashboardCredentialDamage("Dashboard credential file must be owner-owned, mode 0600, and exactly a SHA-256 digest long.");
    const bytes = Buffer.alloc(OPERATOR_HASH_HEX_LENGTH + 1); // One overflow byte detects growth during the read.
    const count = io.readSync(fd, bytes, 0, bytes.length, null);
    if (count !== OPERATOR_HASH_HEX_LENGTH) throw new DashboardCredentialDamage("Dashboard credential file has the wrong length.");
    try { return OperatorCredential.fromHash(bytes.subarray(0, count).toString("utf8")); }
    catch { throw new DashboardCredentialDamage("Dashboard credential file is not a SHA-256 digest."); }
  } finally { io.closeSync(fd); }
}

/** Mint only in the attended install/rotation command; service boot never calls this function. */
export function mintDashboardToken(): string { return randomBytes(OPERATOR_TOKEN_BYTES).toString("hex"); }

/** Atomically publish the hash, preserving the previous credential until rename succeeds. */
export function writeDashboardCredential(fortress: string, token: string, io = fs, onPublished?: () => void): void {
  // The token has 256 random bits, so a plain SHA-256 hash cannot feasibly be guessed back.
  const hash = createHash("sha256").update(token).digest("hex");
  writeAtomic(io, dashboardCredentialPath(fortress), hash, 0o600, onPublished);
}
