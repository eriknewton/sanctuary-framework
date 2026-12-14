/** Atomic discovery renewal; shutdown fencing and listener liveness belong to the daemon tick. */
import { lstat, realpath } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { writeFileCustody } from "../../storage/custody-fs.js";
import { filesystemOperator, operatorChange, type OperatorIdentity } from "../../storage/operator-fs.js";
import { CASTLE_WALL_MACOS_GLOBAL_PINNED_PUBKEY_DIR } from "./producer-signature.js";

/**
 * On macOS, `/tmp` is a root-owned OS symbolic link (`uid === 0`) to `/private/tmp`
 * (`uid === 0`, sticky `01777`). `writeFileCustody` opens `ownerBase` with
 * `O_NOFOLLOW | O_DIRECTORY`, which fails with `ENOTDIR` on Darwin when `ownerBase`
 * is `/tmp` itself (`CASTLE_WALL_ACTIVE_CONFIG_LEGACY_PATH`). Resolve `/tmp/<leaf>`
 * to `/private/tmp/<leaf>` strictly when `/tmp` is verified to be a root-owned
 * symbolic link whose realpath is `/private/tmp` (root-owned directory); any other
 * linked parent directory remains fail-closed.
 */
export async function canonicalizeDarwinSystemTmpConfigPath(path: string): Promise<string> {
  if (path.split("/").includes("..")) throw new Error("active-config target must not contain dot-dot traversal");
  const resolvedPath = resolve(path);
  if (dirname(resolvedPath) !== "/tmp") return resolvedPath;
  const tmpEntry = await lstat("/tmp").catch(() => undefined);
  if (!tmpEntry || !tmpEntry.isSymbolicLink() || tmpEntry.uid !== 0) return resolvedPath;
  const targetDir = await realpath("/tmp").catch(() => "");
  if (targetDir !== "/private/tmp") return resolvedPath;
  const privateTmp = await lstat("/private/tmp").catch(() => undefined);
  if (!privateTmp || !privateTmp.isDirectory() || privateTmp.uid !== 0) return resolvedPath;
  return join("/private/tmp", basename(resolvedPath));
}

/** Publish the startup payload at its actual path, refusing symlinks and late shutdown work. */
export async function publishActiveConfigHeartbeat(
  path: string,
  payload: object,
  fenced: () => boolean,
  createParent = false,
  operator?: OperatorIdentity,
): Promise<"rewritten" | "fenced"> {
  if (fenced()) return "fenced";
  const resolvedPath = await canonicalizeDarwinSystemTmpConfigPath(path);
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
