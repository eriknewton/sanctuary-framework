import { createHash } from "node:crypto";
import { constants } from "node:fs";
import { open, readdir, readlink, lstat } from "node:fs/promises";
import { join } from "node:path";

const HASH_BUFFER_BYTES = 64 * 1024; // A bounded sixty-four KiB read buffer.
const PERMISSION_BITS = 0o7777; // All POSIX permission and special mode bits.

export interface TreeFingerprint { legacy: string; comparison: string }

/** Preserve the provenance digest while also comparing regular-file permission bits. */
export async function fingerprintTree(path: string, progress?: () => void): Promise<TreeFingerprint> {
  const legacy = createHash("sha256");
  const comparison = createHash("sha256");
  const visit = async (current: string, name: string): Promise<void> => {
    progress?.();
    let handle;
    try { handle = await open(current, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ELOOP") throw error;
      const text = await readlink(current);
      legacy.update(`symlink\0${name}\0`).update(text).update("\0");
      comparison.update(JSON.stringify(["symlink", name, text]));
      return;
    }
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
  return { legacy: legacy.digest("hex"), comparison: comparison.digest("hex") };
}

/** Data-vault exclusions must match isMacosTccDataVaultPath in wrap/auto-provision.ts. */
export function excludedDataVault(path: string): boolean {
  path = path.replace(/\\/g, "/");
  return path.endsWith("/Library/Caches/com.apple.containermanagerd") || path.includes("/Library/Caches/com.apple.containermanagerd/");
}

/** Read only: an existing account tree must already belong to its declared account. */
export async function inspectTreeOwner(path: string, uid: number, progress?: () => void): Promise<{ excludedPaths: string[] }> {
  const excludedPaths: string[] = [];
  const visit = async (current: string): Promise<void> => {
    progress?.();
    if (excludedDataVault(current)) { excludedPaths.push(current); return; }
    const stats = await lstat(current);
    // Existing contents are never handed to another account as part of rehome.
    if (stats.uid !== uid) throw new Error(`Account home refused at ${current}: observed uid ${stats.uid}, expected uid ${uid}; restore the declared ownership before retrying`);
    if (stats.isDirectory()) for (const name of await readdir(current)) await visit(join(current, name));
  };
  await visit(path);
  return { excludedPaths };
}
