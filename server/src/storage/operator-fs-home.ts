import { constants } from "node:fs";
import { mkdir, open } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import type { OperatorIdentity } from "./operator-fs-parent.js";

/** Root creates only an account home entry in its checked root-owned base. */
export async function ensureAccountHomeEntry(home: string, owner: OperatorIdentity, basePath: string): Promise<void> {
  const base = await open(basePath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
  try {
    const held = await base.stat();
    // Only the fixed root-owned parent authorizes creation of the account home entry.
    if (!held.isDirectory() || held.uid !== 0 || (held.mode & 0o022) !== 0 || dirname(resolve(home)) !== resolve(basePath)) throw new Error(`Account home base custody refused at ${home}`);
    let created = false;
    try { await mkdir(home, { mode: 0o700 }); created = true; }
    catch (error) { if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error; }
    const directory = await open(home, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
    try {
      const current = await directory.stat();
      if (!current.isDirectory() || current.uid !== (created ? 0 : owner.uid)) throw new Error(`Account home custody refused at ${home}`);
      if (created) await directory.chown(owner.uid, owner.gid);
    } finally { await directory.close(); }
  } finally { await base.close(); }
}
