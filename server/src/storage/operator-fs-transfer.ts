import { spawn, type ChildProcess, type SpawnOptions } from "node:child_process";
import { constants } from "node:fs";
import { open, type FileHandle } from "node:fs/promises";
import { basename, dirname, join, resolve, relative, sep } from "node:path";
import { Transform, type Readable } from "node:stream";
import { pipeline } from "node:stream/promises";
import { operatorChange, type OperatorIdentity } from "./operator-fs.js";
import { fingerprintTree, movedTreePath, type TreeFingerprint } from "./operator-fs-tree.js";

export const ROOT_REHOME_BACKUP_DIRECTORY = "/var/root/.sanctuary-rehome-backups";
export const TRANSFER_STALL_MS = 30 * 1_000; // Thirty seconds without an archive byte.
const ERROR_TAIL_BYTES = 4 * 1024; // Four KiB per process, never included in diagnostics.
const EXECUTABLE_BITS = 0o111;
const TAR_BY_PLATFORM: Partial<Record<NodeJS.Platform, string>> = { darwin: "/usr/bin/bsdtar", linux: "/usr/bin/tar" };
const TAR_ENV = { PATH: "/usr/bin:/bin", LANG: "C", LC_ALL: "C", COPYFILE_DISABLE: "1" };

/** Process and filesystem seams permit credential observation without invoking sudo. */
export interface TreeTransferDependencies {
  start?: (file: string, args: string[], options: SpawnOptions) => ChildProcess;
  change?: typeof operatorChange;
  stallMs?: number;
}

/** Root's read authority ends at its private backup folder. */
export async function openRootBackupParent(path: string): Promise<FileHandle[]> {
  const absolute = resolve(path);
  const suffix = relative(ROOT_REHOME_BACKUP_DIRECTORY, absolute);
  // No root reader may start outside the fixed root-only backup folder.
  if (!suffix || suffix === ".." || suffix.startsWith(`..${sep}`) || absolute === ROOT_REHOME_BACKUP_DIRECTORY) throw new Error(`Root backup read refused at ${path}: outside its own backup folder`);
  const handles: FileHandle[] = [];
  try {
    let cursor = ROOT_REHOME_BACKUP_DIRECTORY;
    for (const part of ["", ...relative(ROOT_REHOME_BACKUP_DIRECTORY, dirname(absolute)).split(sep).filter(Boolean)]) {
      cursor = join(cursor, part);
      const handle = await open(cursor, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
      handles.push(handle);
      const held = await handle.stat();
      // Every containing backup directory is private root custody before root reads it.
      if (!held.isDirectory() || held.uid !== 0 || (held.mode & 0o077) !== 0) throw new Error(`Root backup directory custody refused at ${cursor}`);
    }
    return handles;
  } catch (error) {
    await Promise.all(handles.map(handle => handle.close()));
    throw error;
  }
}

/** Root hashes only its own stored tree; accounts hash their trees in their helper. */
export async function transferFingerprint(path: string, base: string, owner: OperatorIdentity, dependencies: TreeTransferDependencies = {}): Promise<TreeFingerprint> {
  if (owner.uid !== 0) return await (dependencies.change ?? operatorChange)({ op: "fingerprint", path, base }, owner) as TreeFingerprint;
  const guards = await openRootBackupParent(path);
  try { return await fingerprintTree(path); }
  finally { await Promise.all(guards.map(handle => handle.close())); }
}

/** Refuse before staging when the platform tar is unavailable. */
export async function transferTarPath(): Promise<string> {
  const path = TAR_BY_PLATFORM[process.platform];
  if (!path) throw new Error("Tree transfer requires a supported system tar");
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const stats = await handle.stat();
    if (!stats.isFile() || (stats.mode & EXECUTABLE_BITS) === 0) throw new Error(`Tree transfer requires an executable system tar at ${path}`);
  } finally { await handle.close(); }
  return path;
}

export type TransferInput =
  | { path: string; owner: OperatorIdentity; skippedPaths?: string[] }
  | { stream: Readable; label: string };

/** One archive flow, with an optional root-owned archive sink, reaps every process before returning. */
export async function pipeTreeArchive(input: TransferInput, stage: string, destinationOwner: OperatorIdentity, dependencies: TreeTransferDependencies = {}, archive?: FileHandle): Promise<void> {
  const tar = await transferTarPath();
  // Extraction always belongs to the destination account, including restores from root backups.
  if (!Number.isSafeInteger(destinationOwner.uid) || !Number.isSafeInteger(destinationOwner.gid) || destinationOwner.uid <= 0 || destinationOwner.gid <= 0) throw new Error("Tree transfer requires a non-root destination account identity");
  let guards: FileHandle[] = [];
  if ("path" in input) {
    if (!Number.isSafeInteger(input.owner.uid) || !Number.isSafeInteger(input.owner.gid) || input.owner.uid < 0 || input.owner.gid < 0 || input.owner.uid > 0 && input.owner.gid === 0) throw new Error("Tree transfer requires a declared source identity");
    if (input.owner.uid === 0) guards = await openRootBackupParent(input.path);
  }
  const label = "path" in input ? input.path : input.label;
  const start = dependencies.start ?? spawn;
  const processes: ChildProcess[] = [];
  const exits: Promise<void>[] = [];
  let failure: Error | undefined;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let stream: Readable | undefined;
  const stop = (error: Error): void => {
    failure ??= error;
    for (const child of processes) if (child.exitCode === null && child.signalCode === null) child.kill("SIGKILL");
    stream?.destroy();
  };
  const progress = (): void => {
    clearTimeout(timer);
    timer = setTimeout(() => stop(new Error(`Tree transfer stalled at ${label}`)), dependencies.stallMs ?? TRANSFER_STALL_MS);
  };
  const launch = (args: string[], owner: OperatorIdentity): ChildProcess => {
    // Each tar has final credentials and its own process group; its pipe lifetime remains owned by the parent.
    const child = start(tar, args, { cwd: "/", detached: true, uid: owner.uid, gid: owner.gid, env: { ...TAR_ENV }, stdio: ["pipe", "pipe", "pipe"] });
    processes.push(child);
    let tail = Buffer.alloc(0);
    child.stderr?.on("data", (chunk: Buffer) => { tail = Buffer.concat([tail, chunk.subarray(-ERROR_TAIL_BYTES)]).subarray(-ERROR_TAIL_BYTES); });
    exits.push(new Promise<void>(resolveExit => {
      child.once("error", () => { stop(new Error(`Tree transfer process could not start at ${label}`)); });
      child.once("close", code => {
        if (code !== 0) stop(new Error(`Tree transfer process failed at ${label}`));
        tail.fill(0);
        resolveExit();
      });
    }));
    return child;
  };
  try {
    if ("path" in input) {
      const excluded = (input.skippedPaths ?? []).map(name => {
        const member = name === "." ? basename(input.path) : `${basename(input.path)}/${name.slice(2)}`;
        process.stderr.write(`Skipped socket or fifo at ${join(input.path, name)}; it carries no stored data.\n`);
        return `--exclude=${member.replace(/[\\*?[\]]/g, character => `\\${character}`)}`;
      });
      const reader = launch(["-cf", "-", ...excluded, "-C", dirname(input.path), "--", basename(input.path)], input.owner);
      stream = reader.stdout ?? undefined;
      reader.stdin?.end();
    } else stream = input.stream;
    // Neither platform permits absolute member names or follows unpacked links with these options.
    const extractor = launch(["-xpf", "-", "--ignore-zeros", "--no-same-owner", "-C", stage, "--"], destinationOwner);
    progress();
    if (!stream || !extractor.stdin) throw new Error("Tree transfer requires connected archive streams");
    extractor.stdout?.resume();
    const meter = new Transform({ transform(chunk: Buffer, _encoding, callback) {
      progress();
      if (archive) void archive.writeFile(chunk).then(() => callback(null, chunk), callback);
      else callback(null, chunk);
    } });
    await pipeline(stream, meter, extractor.stdin).catch(() => stop(new Error(`Tree transfer stream failed at ${label}`)));
    await Promise.all(exits);
    if (failure) throw failure;
  } catch (error) {
    stop(error instanceof Error ? error : new Error("Tree transfer failed"));
    await Promise.all(exits);
    throw failure;
  } finally {
    clearTimeout(timer);
    await Promise.all(guards.map(handle => handle.close()));
  }
}

/** Source-owner tar to destination-owner tar; root readers are restricted to stored backups. */
export async function transferTarPair(source: string, stage: string, sourceOwner: OperatorIdentity, destinationOwner: OperatorIdentity, dependencies: TreeTransferDependencies = {}): Promise<void> {
  return pipeTreeArchive({ path: source, owner: sourceOwner }, stage, destinationOwner, dependencies);
}

/** Publish a checked archive and clean staging on every completion path. */
export async function publishArchive(input: TransferInput, name: string, expected: TreeFingerprint, destination: string, destinationBase: string, destinationOwner: OperatorIdentity, dependencies: TreeTransferDependencies = {}, afterCopy?: () => Promise<void>): Promise<void> {
  await transferTarPath();
  const change = dependencies.change ?? operatorChange;
  const stage = await change({ op: "stage", path: join(dirname(destination), ".rehome-"), base: destinationBase }, destinationOwner) as string;
  try {
    await pipeTreeArchive(input, stage, destinationOwner, dependencies);
    const staged = join(stage, name);
    const copied = await transferFingerprint(staged, destinationBase, destinationOwner, dependencies);
    await afterCopy?.();
    // Names, kinds, link text, regular-file modes and bytes must match before publication.
    if (expected.comparison !== copied.comparison) throw new Error(`Tree transfer comparison refused at ${destination}`);
    await change({ op: "publishTree", path: staged, base: destinationBase, destination, destinationBase }, destinationOwner);
  } finally {
    await change({ op: "remove", path: stage, base: destinationBase, recursive: true, force: true }, destinationOwner);
  }
}

/** Source deletion follows successful extraction, both exits, comparison and destination publication. */
export async function transferTree(source: string, destination: string, sourceOwner: OperatorIdentity, destinationOwner: OperatorIdentity, sourceBase: string, destinationBase: string, removeSource: boolean, dependencies: TreeTransferDependencies = {}, recorded?: (leftover: string) => void): Promise<void> {
  await transferTarPath();
  if (removeSource && sourceOwner.uid === 0) throw new Error(`Root backup removal is not a tree transfer at ${source}`);
  const change = dependencies.change ?? operatorChange;
  if (sourceOwner.uid !== 0) await change({ op: "inspectOwner", path: source, base: sourceBase, uid: sourceOwner.uid }, sourceOwner);
  const identity = removeSource ? await change({ op: "entryIdentity", path: source, base: sourceBase }, sourceOwner) as { dev: number; ino: number } : undefined;
  const before = await transferFingerprint(source, sourceBase, sourceOwner, dependencies);
  await publishArchive({ path: source, owner: sourceOwner, skippedPaths: before.skippedPaths }, basename(source), before, destination, destinationBase, destinationOwner, dependencies, async () => {
    const after = await transferFingerprint(source, sourceBase, sourceOwner, dependencies);
    // A source changed during transfer cannot authorize a move of the earlier sample.
    if (before.comparison !== after.comparison) throw new Error(`Tree transfer comparison refused at ${source}`);
  });
  if (removeSource) {
    const leftover = movedTreePath(source);
    try {
      await change({ op: "rename", path: source, base: sourceBase, destination: leftover, destinationBase: sourceBase }, sourceOwner);
    } catch (error) {
      let current: { dev: number; ino: number } | undefined;
      let retired: { dev: number; ino: number } | undefined;
      let sourceChecked = false;
      let sameSource = false;
      let checkError: unknown;
      try {
        current = await change({ op: "entryIdentity", path: source, base: sourceBase }, sourceOwner) as typeof current;
        sourceChecked = true;
        retired = await change({ op: "entryIdentity", path: leftover, base: sourceBase }, sourceOwner) as typeof retired;
        if (current && !retired && current.dev === identity?.dev && current.ino === identity.ino) {
          sameSource = (await transferFingerprint(source, sourceBase, sourceOwner, dependencies)).comparison === before.comparison;
        }
      } catch (failure) { checkError = failure; }
      // Only a whole unchanged source and an absent leftover permit removal of the published copy.
      if (sameSource && !checkError) {
        try { await change({ op: "remove", path: destination, base: destinationBase, recursive: true, force: true }, destinationOwner); }
        catch (cleanupError) { throw new Error(`Rename failed: ${(error as Error).message}; complete source remains at ${source}; destination cleanup incomplete at ${destination}; cleanup failed: ${(cleanupError as Error).message}`, { cause: cleanupError }); }
        throw new Error(`Rename failed: ${(error as Error).message}; complete source remains at ${source}; destination removed at ${destination}`, { cause: error });
      }
      if (checkError || current || !retired) {
        if (sourceChecked && !current) recorded?.(leftover);
        throw new Error(`Rename result is unresolved: ${(error as Error).message}; complete destination remains at ${destination}; ${retired ? "leftover" : "possible leftover"} at ${leftover}${checkError ? `; check failed: ${(checkError as Error).message}` : ""}. Nothing was deleted.`, { cause: error });
      }
      // An absent source and present leftover confirm a rename whose reply was lost.

    }
    // Rollback evidence is committed while the original name is free and before removal starts.
    recorded?.(leftover);
    try { await change({ op: "remove", path: leftover, base: sourceBase, recursive: true, force: false }, sourceOwner); }
    catch (error) { throw new Error(`Move completed to ${destination}; cleanup failed; leftover at ${leftover}: ${(error as Error).message}`, { cause: error }); }
  }
}
