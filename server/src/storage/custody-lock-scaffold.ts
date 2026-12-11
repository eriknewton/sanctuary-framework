import { constants } from "node:fs";
import { open, lstat } from "node:fs/promises";
import { join } from "node:path";
import { CrossProcessLockError } from "./cross-process-lock-error.js";

/**
 * Shared shape contract for the persistent custody-lock scaffold. The file is
 * inert (the Unix socket is the ownership primitive), but it is also the
 * advisory-lock target used by the stale-socket reaper. Only the historical
 * 0644 mode may be repaired in place; every other mismatch is ambiguous and
 * must fail closed.
 */

export interface CustodyLockScaffoldStats {
  uid: number;
  mode: number;
  nlink: number;
  size: number;
  isFile(): boolean;
  isSymbolicLink(): boolean;
}

export type CustodyLockScaffoldShape = "secure" | "legacy-0644" | "unsafe";

export function classifyCustodyLockScaffold(
  stats: CustodyLockScaffoldStats,
  ownerUid: number,
): CustodyLockScaffoldShape {
  if (
    stats.isSymbolicLink() ||
    !stats.isFile() ||
    stats.nlink !== 1 ||
    stats.size !== 0 ||
    stats.uid !== ownerUid
  ) {
    return "unsafe";
  }
  const mode = stats.mode & 0o777;
  if (mode === 0o600) return "secure";
  if (mode === 0o644) return "legacy-0644";
  return "unsafe";
}

// Three attempts = the initial attempt plus two recovery attempts SHARED across
// all pathname and descriptor disappearance points, not one per window. A
// scaffold this function re-creates is younger than the sweep's age floor, so a
// routine sweep cannot remove it again; more disappearances than this budget
// mean abnormal churn, and the call fails closed with "io". Must match SCAFFOLD_ATTEMPTS in
// test/storage/custody-scaffold-enoent.test.ts.
const INERT_LOCK_SCAFFOLD_MAX_ATTEMPTS = 3;

/**
 * Keep the historical zero-byte lock path as an inert, durable scaffold. It is
 * never the ownership primitive, is never truncated, and is rejected if another
 * object has been substituted at the expected path.
 */
export async function ensureInertLockScaffold(
  lockDir: string,
  lockFileName: string,
  systemOwned = false,
): Promise<void> {
  const root = process.getuid?.() === 0 || process.geteuid?.() === 0;
  if (root && !systemOwned) throw new Error(`Lock scaffold at ${lockDir} requires the operator executor`);
  if (root) {
    const directory = await open(lockDir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW);
    try {
      const held = await directory.stat();
      // Root scaffolds stay inside their already-created private root runtime directory.
      if (!held.isDirectory() || held.uid !== 0 || (held.mode & 0o077) !== 0) throw new Error(`Root runtime custody refused at ${lockDir}: observed uid ${held.uid}, mode ${(held.mode & 0o7777).toString(8)}; choose a private root-owned runtime directory before retrying`);
    } finally { await directory.close(); }
  }
  const lockPath = join(lockDir, lockFileName);
  const uid = process.getuid?.();
  if (uid === undefined) {
    throw new CrossProcessLockError(
      `custody lock scaffold owner cannot be established (${lockPath})`,
      "capability",
    );
  }
  for (let attempt = 0; attempt < INERT_LOCK_SCAFFOLD_MAX_ATTEMPTS; attempt += 1) {
    let created = false;
    try {
      const handle = await open(lockPath, "wx", 0o600);
      try {
        await handle.sync();
      } finally {
        await handle.close();
      }
      created = true;
    } catch (error) {
      if (errorCode(error) !== "EEXIST") throw error;
    }

    let handle;
    try {
      handle = await open(
        lockPath,
        constants.O_RDWR | (constants.O_NOFOLLOW ?? 0),
      );
    } catch (error) {
      if (errorCode(error) === "ELOOP" || errorCode(error) === "EISDIR") {
        // A malformed scaffold is evidence of tampering, so refuse rather than degrade.
        throw new CrossProcessLockError(
          `custody lock scaffold must be a regular file, not a symlink or directory (${lockPath}). Check the custody lock directory owner and contents.`,
          "scaffold-integrity",
        );
      }
      if (errorCode(error) !== "ENOENT") throw error;
      // A concurrent sweep in another process may unlink an aged scaffold
      // between create and validate. Recreation is safe because the socket owns
      // the lock, a fresh scaffold is younger than the sweep's age floor, and
      // validation reruns in full.
      continue;
    }
    let repaired = false;
    try {
      const held = await handle.stat();
      // Zero links means the held inode disappeared, not an unsafe named shape;
      // retry full validation rather than treating unlink as degradable tampering.
      if (held.nlink === 0) continue;
      const shape = classifyCustodyLockScaffold(held, uid);
      if (shape === "unsafe") {
        // A malformed scaffold is evidence of tampering, so refuse rather than degrade.
        throw new CrossProcessLockError(
          `custody lock scaffold must be a uid-owned, single-link, zero-byte regular file with mode 0600; ` +
            `only an exact legacy 0644 scaffold can be repaired automatically (${lockPath}). Check the custody lock directory owner and contents.`,
          "scaffold-integrity",
        );
      }
      if (shape === "legacy-0644") {
        try {
          await handle.chmod(0o600);
        } catch (error) {
          // An unrepaired malformed scaffold is evidence of tampering, so refuse rather than degrade.
          throw new CrossProcessLockError(
            `custody lock scaffold mode repair failed (${lockPath}): ${errorMessage(error)}. Check the custody lock directory owner and contents.`,
            "scaffold-integrity",
          );
        }
        await handle.sync();
        repaired = true;
      }
      const secured = await handle.stat();
      // Zero links means disappearance even during repair; finally closes the
      // descriptor before the shared retry budget reruns full validation.
      if (secured.nlink === 0) continue;
      if (classifyCustodyLockScaffold(secured, uid) !== "secure") {
        // A malformed scaffold is evidence of tampering, so refuse rather than degrade.
        throw new CrossProcessLockError(
          `custody lock scaffold mode repair did not produce a secure inode (${lockPath}). Check the custody lock directory owner and contents.`,
          "scaffold-integrity",
        );
      }
      let named;
      try {
        named = await lstat(lockPath);
      } catch (error) {
        if (errorCode(error) !== "ENOENT") throw error;
        // The same sweep can remove the pathname after descriptor validation;
        // finally closes this descriptor before full creation and validation retry.
        continue;
      }
      if (named.dev !== secured.dev || named.ino !== secured.ino) {
        // Zero links proves the validated inode disappeared before replacement;
        // a still-linked inode is substitution and must retain its refusal.
        if ((await handle.stat()).nlink === 0) continue;
        // A substituted scaffold is evidence of tampering, so refuse rather than degrade.
        throw new CrossProcessLockError(
          `custody lock scaffold changed during validation (${lockPath}). Check the custody lock directory owner and contents.`,
          "scaffold-integrity",
        );
      }
    } finally {
      await handle.close();
    }
    if (created || repaired) {
      const directory = await open(lockDir, "r");
      try {
        await directory.sync();
      } finally {
        await directory.close();
      }
    }
    return;
  }
  // Disappearance is an I/O failure, never environmental capability loss that
  // a caller could elect to degrade into an inert or read-only lease.
  throw new CrossProcessLockError(
    `custody lock scaffold kept disappearing during validation (${lockPath})`,
    "io",
  );
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}
function errorCode(err: unknown): string | undefined {
  return err instanceof Error && "code" in err ? String((err as NodeJS.ErrnoException).code) : undefined;
}
