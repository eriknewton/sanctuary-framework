/** Atomic discovery renewal; shutdown fencing and listener liveness belong to the daemon tick. */
import { lstat, realpath } from "node:fs/promises";
import { dirname, resolve } from "node:path";
import { writeFileCustody } from "../../storage/custody-fs.js";
import { filesystemOperator, operatorChange, type OperatorIdentity } from "../../storage/operator-fs.js";
import { CASTLE_WALL_MACOS_GLOBAL_PINNED_PUBKEY_DIR } from "./producer-signature.js";

/** Publish the startup payload at its actual path, refusing symlinks and late shutdown work. */
export async function publishActiveConfigHeartbeat(
  path: string,
  payload: object,
  fenced: () => boolean,
  createParent = false,
  operator?: OperatorIdentity,
): Promise<"rewritten" | "fenced"> {
  if (fenced()) return "fenced";
  if (path.split("/").includes("..")) throw new Error("active-config target must not contain dot-dot traversal");
  const resolvedPath = resolve(path);
  const parentDir = dirname(resolvedPath);
  const systemOwned =
    parentDir === CASTLE_WALL_MACOS_GLOBAL_PINNED_PUBKEY_DIR &&
    (await realpath(parentDir).catch(() => "")) === CASTLE_WALL_MACOS_GLOBAL_PINNED_PUBKEY_DIR;
  if (parentDir === CASTLE_WALL_MACOS_GLOBAL_PINNED_PUBKEY_DIR && !systemOwned) {
    throw new Error("active-config system directory is absent or linked");
  }
  if (createParent && !systemOwned) {
    await operatorChange({ op: "mkdir", path: parentDir, base: parentDir, mode: 0o755 }, operator ?? filesystemOperator(resolvedPath));
  }
  const current = await lstat(resolvedPath).catch((error: NodeJS.ErrnoException) => {
    if (error.code === "ENOENT") return undefined;
    throw error;
  });
  // lstat sees dangling symlinks too: missing referents are never permission to replace a link.
  if (current && !current.isFile()) throw new Error("active-config target is not a regular file");
  if (fenced()) return "fenced";
  // Custody stages with O_EXCL, applies mode before rename, and rechecks target identity before publication.
  await writeFileCustody(resolvedPath, `${JSON.stringify(payload)}\n`, {
    ...(systemOwned
      ? { systemOwned: true as const }
      : { owner: operator ?? filesystemOperator(resolvedPath), ownerBase: parentDir, fortressBase: parentDir }),
    mode: 0o644,
    createParent: false,
  });
  return "rewritten";
}

/** A missing file needs repair on the next heartbeat; symlink targets never count as missing. */
export async function activeConfigMissing(path: string): Promise<boolean> {
  try {
    const value = await lstat(path);
    if (!value.isFile()) throw new Error("active-config target is not a regular file");
    return false;
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") return true;
    throw error;
  }
}
