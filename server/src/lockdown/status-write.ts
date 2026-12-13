import { writeFileCustody } from "../storage/custody-fs.js";
import { lockdownStatusPath, type LockdownStatus } from "./status.js";

/** Publish the fortress marker through declared operator custody. */
export async function writeLockdownStatus(
  storagePath: string,
  status: LockdownStatus,
): Promise<void> {
  const path = lockdownStatusPath(storagePath);
  await writeFileCustody(path, JSON.stringify(status, null, 2) + "\n", {
    mode: 0o600, fortressBase: storagePath,
  });
}
