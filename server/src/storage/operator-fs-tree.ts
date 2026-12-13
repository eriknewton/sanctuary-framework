import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { open, readdir, readlink, lstat, unlink, rmdir } from "node:fs/promises";
import { join, dirname, basename } from "node:path";

const HASH_BUFFER_BYTES = 64 * 1024; // A bounded sixty-four KiB read buffer.
const PERMISSION_BITS = 0o7777; // All POSIX permission and special mode bits.

async function openTreeReadHandle(target: string) {
  return open(target, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
}

async function openTreeDirectoryHandle(target: string) {
  return open(target, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY, 0o600);
}

export interface TreeFingerprint { legacy: string; comparison: string; skippedPaths?: string[] }

/** Preserve the provenance digest while also comparing regular-file permission bits. */
export async function fingerprintTree(path: string, progress?: () => void): Promise<TreeFingerprint> {
  const skippedPaths: string[] = [];
  const legacy = createHash("sha256");
  const comparison = createHash("sha256");
  const visit = async (current: string, name: string): Promise<void> => {
    progress?.();
    const entry = await lstat(current);
    // Sockets and fifos carry no stored bytes and must never be opened during copying.
    if (entry.isSocket() || entry.isFIFO()) { skippedPaths.push(name); return; }
    if (entry.isSymbolicLink()) {
      const text = await readlink(current);
      legacy.update(`symlink\0${name}\0`).update(text).update("\0");
      comparison.update(JSON.stringify(["symlink", name, text]));
      return;
    }
    const handle = await openTreeReadHandle(current);
    try {
      const stats = await handle.stat();
      if (stats.isDirectory()) {
        legacy.update(`dir\0${name}\0`);
        comparison.update(JSON.stringify(["dir", name]));
        for (const entry of (await readdir(current)).sort()) await visit(join(current, entry), `${name}/${entry}`);
      } else {
        // A comparison reads only an opened regular file, with bounded memory for its bytes.
        if (!stats.isFile()) throw new Error(`Tree comparison refused at ${current}: expected a regular file, directory or link`);
        legacy.update(`file\0${name}\0`);
        comparison.update(JSON.stringify(["file", name, stats.mode & PERMISSION_BITS, stats.size]));
        const buffer = Buffer.alloc(HASH_BUFFER_BYTES);
        try {
          for (;;) {
            const { bytesRead } = await handle.read(buffer);
            if (bytesRead === 0) break;
            progress?.();
            legacy.update(buffer.subarray(0, bytesRead));
            comparison.update(buffer.subarray(0, bytesRead));
          }
        } finally { buffer.fill(0); }
        legacy.update("\0");
        comparison.update("\0");
      }
    } finally { await handle.close(); }
  };
  await visit(path, ".");
  return { legacy: legacy.digest("hex"), comparison: comparison.digest("hex"), ...(skippedPaths.length ? { skippedPaths } : {}) };
}

/** Data-vault exclusions must match isMacosTccDataVaultPath in wrap/auto-provision.ts. */
export function excludedDataVault(path: string): boolean {
  path = path.replace(/\\/g, "/");
  return path.endsWith("/Library/Caches/com.apple.containermanagerd") || path.includes("/Library/Caches/com.apple.containermanagerd/");
}

/** Read only: an existing account tree must already belong to its declared account. */
export async function inspectTreeOwner(path: string, uid: number, progress?: () => void, excludeDataVault = false): Promise<{ excludedPaths: string[] }> {
  const excludedPaths: string[] = [];
  const FOREIGN_ENTRY_LIMIT = 20; // Bound the operator diagnostic to twenty entries.
  const foreign: string[] = [];
  let foreignCount = 0;
  const visit = async (current: string): Promise<void> => {
    progress?.();
    if (excludeDataVault && excludedDataVault(current)) { excludedPaths.push(current); return; }
    const stats = await lstat(current);
    // Existing contents are never handed to another account as part of rehome.
    if (stats.uid !== uid) {
      foreignCount++;
      const multipleNames = !stats.isDirectory() && stats.nlink > 1;
      if (foreign.length < FOREIGN_ENTRY_LIMIT) foreign.push(`${current}: owner uid ${stats.uid}, more than one name: ${multipleNames ? "yes" : "no"}`);
    }
    if (stats.isDirectory()) {
      let names: string[];
      try { names = await readdir(current); }
      catch (error) {
        if (stats.uid !== uid && ["EACCES", "EPERM"].includes((error as NodeJS.ErrnoException).code ?? "")) return;
        throw error;
      }
      for (const name of names) await visit(join(current, name));
    }
  };
  await visit(path);
  if (foreignCount) {
    throw new Error(`Account home refused: ${foreignCount} entries have another owner; expected uid ${uid}.\n${foreign.join("\n")}\n${foreignCount - foreign.length} more entries. Stop the agent, then move or remove these entries yourself; do not change the owner of the whole folder.`);
  }
  return { excludedPaths };
}

/** Report completed removal work so a progressing tree keeps its helper request alive. */
export async function removeTreeWithProgress(path: string, force: boolean, progress?: () => void): Promise<void> {
  // Account tree removal may execute only under that account.
  if (process.geteuid?.() === 0) throw new Error(`Tree removal refused root identity at ${path}`);
  let entry;
  try { entry = await lstat(path); }
  catch (error) { if (force && (error as NodeJS.ErrnoException).code === "ENOENT") return; throw error; }
  // Removing a non-directory by name never opens its data or follows its link.
  if (!entry.isDirectory()) { await unlink(path); progress?.(); return; }
  const handle = await openTreeDirectoryHandle(path);
  try {
    const held = await handle.stat();
    // Removal may change permissions only through the same directory owned by this account.
    if (held.dev !== entry.dev || held.ino !== entry.ino || held.uid !== process.getuid?.()) throw new Error(`Tree removal custody changed at ${path}`);
    const OWNER_WRITE_SEARCH = 0o300;
    // An owned read-only directory needs write and search for removal of its entries.
    if ((held.mode & OWNER_WRITE_SEARCH) !== OWNER_WRITE_SEARCH) await handle.chmod((held.mode & PERMISSION_BITS) | OWNER_WRITE_SEARCH);
    for (const name of await readdir(path)) await removeTreeWithProgress(join(path, name), force, progress);
    await rmdir(path);
    progress?.();
  } finally { await handle.close(); }
}

/** The finder and every rename use this same original-name encoding. */
export function movedTreePath(original: string, suffix: string = randomUUID()): string {
  return join(dirname(original), `.sanctuary-moved-${basename(original)}-${suffix}`);
}

/** Read sibling names only; a later run never deletes or reuses a discovered leftover. */
export async function findMovedTrees(original: string): Promise<string[]> {
  const prefix = basename(movedTreePath(original, ""));
  try {
    return (await readdir(dirname(original))).filter(name => name.startsWith(prefix) && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(name.slice(prefix.length))).sort().map(name => join(dirname(original), name));
  } catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return []; throw error; }
}
