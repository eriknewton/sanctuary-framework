/** Non-root executor for fortress lock markers; root runtime markers use checked private directories. */
import { constants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import { join } from "node:path";
import { classifyCustodyLockScaffold, CrossProcessLockError } from "./lock-contract.js";

export async function ensureInertLockScaffold(
  directory: string,
  name: string,
  systemOwned = false,
  ownerUid = process.getuid!(),
): Promise<void> {
  const root = process.getuid?.() === 0 || process.geteuid?.() === 0;
  if (root && !systemOwned) throw new Error(`Lock scaffold at ${directory} requires the operator executor`);
  if (root) {
    const dirHandle = await open(directory, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW, 0o600);
    try {
      const held = await dirHandle.stat();
      if (!held.isDirectory() || held.uid !== 0 || (held.mode & 0o077) !== 0) {
        throw new Error(`Root runtime custody refused at ${directory}: observed uid ${held.uid}, mode ${(held.mode & 0o7777).toString(8)}; choose a private root-owned runtime directory before retrying`);
      }
    } finally { await dirHandle.close(); }
  }
  const path = join(directory, name);
  const handle = await open(path, constants.O_CREAT | constants.O_RDWR | constants.O_NOFOLLOW | (constants.O_NONBLOCK ?? 0), 0o600);
  try {
    const value = await handle.stat();
    const shape = classifyCustodyLockScaffold(value, ownerUid);
    if (shape === "unsafe") throw new CrossProcessLockError("unexpected custody marker shape: expected single-link empty owner-only file", "scaffold-integrity");
    if (shape === "legacy-0644") await handle.chmod(0o600);
    const current = await lstat(path);
    if (value.dev !== current.dev || value.ino !== current.ino) throw new CrossProcessLockError("custody marker changed", "scaffold-integrity");
  } finally { await handle.close(); }
}
