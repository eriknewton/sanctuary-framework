import { lstat, open, unlink } from "node:fs/promises";
import { constants } from "node:fs";
import { dirname } from "node:path";
import { prepareFortressDirectoryCustody, rejectLinkedWriteLeaf, writeFileCustodyWithDurability } from "./custody-fs.js";
import type { OperatorChange } from "./operator-fs-parent.js";

/** Internal executor shared by ordinary non-root calls and the operator child. */
// Must match OperatorChange in operator-fs-parent.ts.
export async function performOperatorChange(change: OperatorChange): Promise<unknown> {
  // Only the operator executor may resolve mutating paths here.
  if (process.geteuid?.() === 0) throw new Error(`Filesystem executor refused root identity at ${change.path}`);
  if (change.op === "write") {
    return writeFileCustodyWithDurability(change.path, change.data, { ...change.options, strictDurability: change.options.strictDurability === true });
  }
  await prepareFortressDirectoryCustody(change.base, change.op === "mkdir" ? change.path : dirname(change.path), change.op !== "unlink" && change.op !== "writeDirect", change.op === "mkdir" ? change.mode : undefined);
  if (change.op === "writeDirect") {
    let handle;
    try {
      handle = await open(change.path, constants.O_WRONLY | constants.O_CREAT | constants.O_TRUNC | constants.O_NOFOLLOW, change.mode);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "ELOOP") throw new Error(`${change.path} is a symlink; replace it with a regular file before retrying.`, { cause: error });
      throw error;
    }
    try {
      await handle.chmod(change.mode);
      await handle.writeFile(change.data);
    } finally { await handle.close(); }
    return undefined;
  }
  if (change.op === "mkdir") return undefined;
  if (change.op === "unlink") {
    try { await unlink(change.path); } catch (error) {
      if (!change.missingOk || (error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    return undefined;
  }
  await rejectLinkedWriteLeaf(change.path);
  const handle = await open(change.path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, change.mode);
  let completed = false;
  try {
    await handle.chmod(change.mode);
    await handle.writeFile(change.data);
    await handle.sync();
    const stats = await handle.stat();
    await handle.close();
    completed = true;
    return { ino: stats.ino, mtimeMs: stats.mtimeMs };
  } finally {
    if (!completed) {
      await handle.close().catch(() => {});
      await unlink(change.path).catch(() => {});
    }
  }
}

/** Refuse old root custody with a path and an actionable repair command. */
export async function refuseRootLeftover(path: string): Promise<void> {
  try {
    const stats = await lstat(path);
    if (stats.uid === 0) throw new Error(`Filesystem change refused at ${path}: observed root ownership, mode ${ (stats.mode & 0o7777).toString(8) }; run sanctuary castle-wall repair-custody before retrying.`);
    if (stats.isDirectory() && (stats.mode & 0o022) !== 0) throw Object.assign(new Error(`Filesystem change refused at ${path}: observed mode ${(stats.mode & 0o7777).toString(8)}; remove group and other write permissions before retrying.`), { code: "directory_mode_rejected" });
    if (stats.uid !== process.getuid?.()) throw Object.assign(new Error(`Filesystem change refused at ${path}: observed uid ${stats.uid}; restore operator ownership before retrying.`), { code: "directory_uid_rejected" });
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
}
