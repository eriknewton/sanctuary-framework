import { fingerprintTree, inspectTreeOwner, removeTreeWithProgress } from "./operator-fs-tree.js";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import { ensureInertLockScaffold } from "./custody-lock-scaffold.js";
import { tightenStoragePermissions } from "./permissions.js";
import { lstat, open, unlink, rm, rename, link, symlink, mkdir, stat, mkdtemp, rmdir, readdir } from "node:fs/promises";
import { constants } from "node:fs";
import { dirname, join, basename, resolve } from "node:path";
import { assertOperatorEntryCustody, prepareFortressDirectoryCustody, rejectLinkedWriteLeaf, writeFileCustodyWithDurability } from "./custody-fs.js";
import type { OperatorChange } from "./operator-fs-parent.js";

/** Internal executor shared by ordinary non-root calls and the operator child. */
// Must match OperatorChange in operator-fs-parent.ts.
export async function performOperatorChange(change: OperatorChange, progress?: () => void): Promise<unknown> {
  // Only the operator executor may resolve mutating paths here.
  if (process.geteuid?.() === 0) throw new Error(`Filesystem executor refused root identity at ${change.path}`);
  if (change.op === "probeRuntime") return;
  if (change.op === "prepareRuntime") {
    const directory = await mkdtemp("/tmp/sanctuary-fs-");
    let completed = false;
    try {
      const copy = async (source: string, name: string, mode: number): Promise<string> => {
        const input = await open(source, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
        try {
          if (!(await input.stat()).isFile()) throw new Error(`Runtime copy requires a regular file at ${source}`);
          const target = join(directory, name);
          const output = await open(target, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, mode);
          try {
            const buffer = Buffer.alloc(64 * 1024); // Sixty-four KiB bounds executable copy memory.
            try {
              for (;;) {
                const { bytesRead } = await input.read(buffer);
                if (!bytesRead) break;
                await output.writeFile(buffer.subarray(0, bytesRead));
                progress?.();
              }
            } finally { buffer.fill(0); }
            await output.chmod(mode);
            await output.sync();
          } finally { await output.close(); }
          return target;
        } finally { await input.close(); }
      };
      const makeRuntimeSubdir = async (name: string): Promise<void> => {
        const subPath = join(directory, name);
        await mkdir(subPath, { mode: 0o755 });
        const sub = await open(subPath, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY, 0o600);
        try { await sub.chmod(0o755); }
        finally { await sub.close(); }
      };
      // Each private parent keeps relative runtime lookups inside the operator copy.
      if (change.copyNode) await makeRuntimeSubdir("bin");
      if (change.copyWorker) await makeRuntimeSubdir("worker");
      const node = change.copyNode ? await copy(change.path, "bin/node", 0o555) : change.path;
      const worker = change.copyWorker ? await copy(change.worker, "worker/worker.mjs", 0o444) : change.worker;
      const folder = await open(directory, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY, 0o600);
      try { await folder.chmod(0o755); await folder.sync(); }
      finally { await folder.close(); }
      completed = true;
      return { directory, node, worker };
    } finally {
      if (!completed) {
        try { await removeTreeWithProgress(directory, true, progress); }
        // SAFETY: operator-facing runtime cleanup warning; carries only temporary path and error message, never secrets.
        catch (error) { console.warn(`Warning: runtime copy remains at ${directory}: ${(error as Error).message}`); }
      }
    }
  }
  if (change.op === "removeRuntime") {
    const path = resolve(change.path);
    if (!["/tmp", "/private/tmp"].includes(dirname(path)) || !basename(path).startsWith("sanctuary-fs-")) throw new Error(`Runtime cleanup path refused at ${path}`);
    const folder = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY, 0o600);
    try {
      // Runtime cleanup is limited to this operator's temporary directory.
      if ((await folder.stat()).uid !== process.getuid?.()) throw new Error(`Runtime cleanup owner refused at ${path}`);
      await removeTreeWithProgress(path, false, progress);
    } finally { await folder.close(); }
    return;
  }
  if (change.op === "empty") {
    try {
      await prepareFortressDirectoryCustody(change.base, change.path, false);
      for (const name of await readdir(change.path)) await removeTreeWithProgress(join(change.path, name), true, progress);
    } catch (error) { if (!change.missingOk || (error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
    return;
  }
  if (change.op === "ensureFile") {
    await prepareFortressDirectoryCustody(change.base, dirname(change.path), false);
    const handle = await open(change.path, constants.O_RDWR | constants.O_CREAT | constants.O_NOFOLLOW | constants.O_NONBLOCK, change.mode);
    try {
      const held = await handle.stat();
      // Log preparation may change only a single-name regular file already owned by this account.
      if (!held.isFile() || held.uid !== process.getuid?.() || held.nlink !== 1) throw new Error(`Log file custody refused at ${change.path}`);
      await handle.chmod(change.mode);
      await handle.sync();
    } finally { await handle.close(); }
    return;
  }
  if (change.op === "entryIdentity") {
    try { const { dev, ino } = await lstat(change.path); return { dev, ino }; }
    catch (error) { if ((error as NodeJS.ErrnoException).code === "ENOENT") return undefined; throw error; }
  }
  if (change.op === "fingerprint") return fingerprintTree(change.path, progress);
  if (change.op === "inspectOwner") return inspectTreeOwner(change.path, change.uid, progress, change.excludeDataVault === true);
  if (change.op === "stage") {
    await prepareFortressDirectoryCustody(change.base, dirname(change.path));
    return mkdtemp(change.path);
  }
  if (change.op === "publishTree") {
    await prepareFortressDirectoryCustody(change.destinationBase, dirname(change.destination), false);
    const staged = await lstat(change.path);
    let reservation;
    try {
      // Exclusive reservation preserves an entry created while the transfer was in progress.
      if (staged.isDirectory()) {
        await mkdir(change.destination, { mode: 0o700 });
        reservation = await open(change.destination, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY, 0o600);
      } else reservation = await open(change.destination, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, 0o600);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EEXIST") throw new Error(`Tree publication refused at ${change.destination}: destination exists`, { cause: error });
      throw error;
    }
    const reserved = await reservation.stat();
    let published = false;
    try {
      const current = await lstat(change.destination);
      // Publication may replace only the empty entry reserved by this account helper.
      if (current.dev !== reserved.dev || current.ino !== reserved.ino) throw new Error(`Tree publication refused at ${change.destination}: reservation changed`);
      await rename(change.path, change.destination);
      published = true;
    } finally {
      await reservation.close();
      if (!published) {
        const current = await lstat(change.destination).catch(() => undefined);
        if (current?.dev === reserved.dev && current.ino === reserved.ino) {
          if (reserved.isDirectory()) await rmdir(change.destination);
          else await unlink(change.destination);
        }
      }
    }
    return;
  }

  if (change.op === "fresh") {
    await prepareFortressDirectoryCustody(change.base, change.path, false);
    const created = await mkdir(change.path, { recursive: true, mode: change.mode });
    if (created === undefined) return undefined;
    const { dev, ino } = await stat(change.path);
    return { dev, ino };
  }
  if (change.op === "acl") {
    await prepareFortressDirectoryCustody(change.base, change.base, false);
    return promisify(execFile)(change.command, change.args, { timeout: change.timeoutMs, killSignal: "SIGKILL", maxBuffer: 64 * 1024 }); // 64 KiB bounds command diagnostics.
  }
  if (change.op === "append") {
    await prepareFortressDirectoryCustody(change.base, dirname(change.path), false);
    const handle = await open(change.path, constants.O_WRONLY | constants.O_APPEND | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
    try {
      const held = await handle.stat();
      // Appends may change only a single-name regular file owned by this operator.
      if (!held.isFile() || held.nlink !== 1 || held.uid !== process.getuid?.()) throw new Error(`Append custody refused at ${change.path}`);
      await handle.chmod(change.mode);
      await handle.writeFile(change.data);
      await handle.sync();
    } finally { await handle.close(); }
    return undefined;
  }
  if (change.op === "symlink") {
    await prepareFortressDirectoryCustody(change.base, dirname(change.path), false);
    return symlink(change.source, change.path);
  }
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
    return change.recursive ? removeTreeWithProgress(change.path, change.force, progress) : rm(change.path, { force: change.force });
  }
  if (change.op === "mode") {
    await prepareFortressDirectoryCustody(change.base, resolve(change.path) === resolve(change.base) ? change.path : dirname(change.path), false);
    const handle = await open(change.path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK, 0o600);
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
    await refuseRootLeftover(change.path, false, change.listenerProbeConfirmedStale === true);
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
export async function refuseRootLeftover(path: string, allowModeRepair = false, listenerProbeConfirmedStale = false, expectedUid?: number): Promise<void> {
  try {
    const stats = await lstat(path);
    // Only a socket with caller-supplied listener evidence may retain legacy root ownership.
    if (listenerProbeConfirmedStale && stats.uid === 0 && stats.isSocket()) return;
    assertOperatorEntryCustody(path, stats, allowModeRepair, expectedUid);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
  }
}
