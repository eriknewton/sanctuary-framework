import { ensureInertLockScaffold } from "./custody-lock-scaffold.js";
import { tightenStoragePermissions } from "./permissions.js";
import { lstat, open, unlink, rm, rename, link } from "node:fs/promises";
import { constants } from "node:fs";
import { dirname } from "node:path";
import { assertOperatorEntryCustody, prepareFortressDirectoryCustody, rejectLinkedWriteLeaf, writeFileCustodyWithDurability } from "./custody-fs.js";
import type { OperatorChange } from "./operator-fs-parent.js";

/** Internal executor shared by ordinary non-root calls and the operator child. */
// Must match OperatorChange in operator-fs-parent.ts.
export async function performOperatorChange(change: OperatorChange): Promise<unknown> {
  // Only the operator executor may resolve mutating paths here.
  if (process.geteuid?.() === 0) throw new Error(`Filesystem executor refused root identity at ${change.path}`);
  if (change.op === "write") {
    return writeFileCustodyWithDurability(change.path, change.data, { ...change.options, strictDurability: change.options.strictDurability === true });
  }
  if (change.op === "rename" || change.op === "link") {
    await prepareFortressDirectoryCustody(change.base, dirname(change.path), false);
    await prepareFortressDirectoryCustody(change.destinationBase, dirname(change.destination), false);
    // Publication must not replace a legacy root-owned destination before custody repair.
    await refuseRootLeftover(change.destination);
    return change.op === "rename" ? rename(change.path, change.destination) : link(change.path, change.destination);
  }
  if (change.op === "scaffold") {
    return ensureInertLockScaffold(change.base, change.name);
  }
  if (change.op === "tighten") {
    return tightenStoragePermissions(change.path);
  }
  if (change.op === "remove") {
    await prepareFortressDirectoryCustody(change.base, dirname(change.path), false);
    return rm(change.path, { recursive: change.recursive, force: change.force });
  }
  if (change.op === "mode") {
    await prepareFortressDirectoryCustody(change.base, dirname(change.path), false);
    const handle = await open(change.path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    try {
      const metadata = await handle.stat();
      // Mode changes require an operator-owned directory or a single-name regular file.
      if (metadata.uid !== process.getuid?.() || (!metadata.isDirectory() && !(metadata.isFile() && metadata.nlink === 1))) throw new Error(`Mode change refused at ${change.path}: owner or file type does not match operator custody`);
      await handle.chmod(change.mode);
    } finally { await handle.close(); }
    return undefined;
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
export async function refuseRootLeftover(path: string, allowModeRepair = false): Promise<void> {
  try {
    const stats = await lstat(path);
    assertOperatorEntryCustody(path, stats, allowModeRepair);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
}
