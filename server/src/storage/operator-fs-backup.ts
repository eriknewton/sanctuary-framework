import { createHash, randomUUID } from "node:crypto";
import { constants } from "node:fs";
import { open, mkdir, rm, rename, type FileHandle } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { operatorChange, isPrivilegedFilesystemParent, type OperatorIdentity } from "./operator-fs.js";
import { fingerprintTree, type TreeFingerprint } from "./operator-fs-tree.js";
import { openRootBackupParent, pipeTreeArchive, publishArchive, transferFingerprint, transferTarPath, transferTree, ROOT_REHOME_BACKUP_DIRECTORY, type TreeTransferDependencies } from "./operator-fs-transfer.js";

/** A completed backup is a system tar and a separately committed record. */
export const REHOME_ARCHIVE_SUFFIX = ".rehome.tar";
export const REHOME_RECORD_SUFFIX = ".rehome.json";
const FORMAT_VERSION = 1;
const MAX_RECORD_BYTES = 16 * 1024; // Sixteen KiB bounds stored metadata before parsing.
const HASH_BUFFER_BYTES = 64 * 1024; // Sixty-four KiB bounds archive digest memory.
const PRIVATE_FILE_MODE = 0o600;
const PRIVATE_DIRECTORY_MODE = 0o700;
const PERMISSION_BITS = 0o7777;
interface ArchiveRecord { version: number; name: string; fingerprint: TreeFingerprint; length: number; sha256: string }

/** Only these completed observations authorize removal of an older incomplete pair. */
export class IncompleteBackupError extends Error {}

/** Return the companion record name for a stored tar. */
export function backupRecordPath(path: string): string {
  return path.slice(0, -REHOME_ARCHIVE_SUFFIX.length) + REHOME_RECORD_SUFFIX;
}

/** Remove a stored pair together; released tree layouts have no companion record. */
export async function removeTreeBackup(path: string): Promise<void> {
  if (path.endsWith(REHOME_ARCHIVE_SUFFIX)) await rm(backupRecordPath(path), { force: true });
  await rm(path, { recursive: true, force: true });
}

async function archiveDigest(handle: FileHandle): Promise<{ length: number; sha256: string }> {
  const hash = createHash("sha256");
  const buffer = Buffer.alloc(HASH_BUFFER_BYTES);
  let length = 0;
  try {
    for (;;) {
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, length);
      if (!bytesRead) break;
      hash.update(buffer.subarray(0, bytesRead));
      length += bytesRead;
    }
    return { length, sha256: hash.digest("hex") };
  } finally { buffer.fill(0); }
}

async function checkPrivateFile(handle: FileHandle, path: string): Promise<void> {
  const held = await handle.stat();
  // Pair evidence belongs only to the private single-name file already opened.
  if (!held.isFile() || held.uid !== process.getuid?.() || held.nlink !== 1 || (held.mode & PERMISSION_BITS) !== PRIVATE_FILE_MODE) throw new Error(`Backup archive custody refused at ${path}`);
}

async function readRecord(handle: FileHandle, path: string): Promise<ArchiveRecord> {
  await checkPrivateFile(handle, path);
  let record: FileHandle;
  try { record = await open(backupRecordPath(path), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
  catch (error) {
    if ((error as NodeJS.ErrnoException).code === "ENOENT") throw new IncompleteBackupError(`Stored archive record is missing at ${backupRecordPath(path)}`, { cause: error });
    throw error;
  }
  let parsed: ArchiveRecord;
  try {
    await checkPrivateFile(record, backupRecordPath(path));
    if ((await record.stat()).size > MAX_RECORD_BYTES) throw new Error("Stored archive metadata size refused");
    try { parsed = JSON.parse(await record.readFile("utf8")) as ArchiveRecord; }
    catch { throw new Error("Stored archive metadata is invalid"); }
  } finally { await record.close(); }
  if (!parsed || parsed.version !== FORMAT_VERSION || typeof parsed.name !== "string" || parsed.name.includes("\0") || parsed.name !== basename(parsed.name) || ["", ".", ".."].includes(parsed.name) || !/^[a-f0-9]{64}$/.test(parsed.fingerprint?.legacy) || !/^[a-f0-9]{64}$/.test(parsed.fingerprint?.comparison) || !Number.isSafeInteger(parsed.length) || parsed.length <= 0 || !/^[a-f0-9]{64}$/.test(parsed.sha256)) throw new Error("Stored archive metadata refused");
  const actual = await archiveDigest(handle);
  // Neither reuse nor restore accepts metadata without checking the complete stored tar.
  if (actual.length !== parsed.length || actual.sha256 !== parsed.sha256) throw new IncompleteBackupError(`Stored archive bytes refused at ${path}`);
  return parsed;
}

/** Tests may use private temporary backup folders only while actually unprivileged. */
export function requireBackupPath(root: string, path = root): void {
  const base = resolve(root);
  const target = resolve(path);
  if ((isPrivilegedFilesystemParent() && base !== ROOT_REHOME_BACKUP_DIRECTORY) || (target !== base && !target.startsWith(`${base}/`))) throw new Error(`Root backup custody is not declared at ${path}; use ${ROOT_REHOME_BACKUP_DIRECTORY} for root backups`);
}

async function checkedBackupParents(root: string, path: string): Promise<FileHandle[]> {
  requireBackupPath(root, path);
  if (isPrivilegedFilesystemParent()) return openRootBackupParent(path);
  const handle = await open(root, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
  const held = await handle.stat();
  if (held.uid !== process.getuid?.() || (held.mode & 0o077) !== 0) {
    await handle.close();
    throw new Error(`Backup directory custody refused at ${root}`);
  }
  return [handle];
}

/** Validate the backup root before any root-owned listing, record read or record change. */
export async function prepareBackupDirectory(root: string): Promise<void> {
  requireBackupPath(root);
  await mkdir(root, { recursive: true, mode: PRIVATE_DIRECTORY_MODE });
  const guards = await checkedBackupParents(root, join(root, "entry"));
  await Promise.all(guards.map(handle => handle.close()));
}

/** Create one private archive, verifying its streamed tree with the source account's extractor. */
export async function createTreeBackup(source: string, path: string, root: string, owner: OperatorIdentity, base: string, dependencies: TreeTransferDependencies = {}): Promise<TreeFingerprint> {
  requireBackupPath(root, path);
  if (!path.endsWith(REHOME_ARCHIVE_SUFFIX)) throw new Error(`Backup archive name requires its format marker at ${path}`);
  await transferTarPath();
  const before = await transferFingerprint(source, base, owner, dependencies);
  await mkdir(root, { recursive: true, mode: PRIVATE_DIRECTORY_MODE });
  // Only the root-only backup hierarchy may be extended by the privileged archive writer.
  const rootGuards = await checkedBackupParents(root, join(root, "entry"));
  let guards: FileHandle[] = [];
  let archive: FileHandle | undefined;
  let stage: string | undefined;
  let complete = false;
  let cleanupError: Error | undefined;
  const change = dependencies.change ?? operatorChange;
  try {
    await mkdir(dirname(path), { recursive: true, mode: PRIVATE_DIRECTORY_MODE });
    guards = await checkedBackupParents(root, path);
    archive = await open(path, constants.O_RDWR | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, PRIVATE_FILE_MODE);
    await archive.chmod(PRIVATE_FILE_MODE);
    const held = await archive.stat();
    if (!held.isFile() || held.uid !== process.getuid?.() || held.nlink !== 1 || (held.mode & PERMISSION_BITS) !== PRIVATE_FILE_MODE) throw new Error(`Backup archive custody refused at ${path}`);
    stage = await change({ op: "stage", path: join(dirname(source), ".rehome-"), base }, owner) as string;
    await pipeTreeArchive({ path: source, owner, skippedPaths: before.skippedPaths }, stage, owner, dependencies, archive);
    const copied = await transferFingerprint(join(stage, basename(source)), base, owner, dependencies);
    const after = await transferFingerprint(source, base, owner, dependencies);
    // A backup is retained only when its exact streamed bytes reproduce the unchanged source tree.
    if (before.comparison !== copied.comparison || before.comparison !== after.comparison) throw new Error(`Tree backup comparison refused at ${source}`);
    await archive.sync();
    const folder = await open(dirname(path), constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_DIRECTORY);
    const temporaryRecord = `${backupRecordPath(path)}.${randomUUID()}.tmp`;
    try {
      await folder.sync();
      const record: ArchiveRecord = { version: FORMAT_VERSION, name: basename(source), fingerprint: before, ...await archiveDigest(archive) };
      const output = await open(temporaryRecord, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, PRIVATE_FILE_MODE);
      try { await output.writeFile(JSON.stringify(record)); await output.sync(); }
      finally { await output.close(); }
      // The durable record is the commit point, after comparison and tar durability.
      await rename(temporaryRecord, backupRecordPath(path));
      await folder.sync();
    } finally { await rm(temporaryRecord, { force: true }); await folder.close(); }
    complete = true;
  } finally {
    await archive?.close();
    try {
    if (!complete && archive) await removeTreeBackup(path);
    if (stage) {
      try { await change({ op: "remove", path: stage, base, recursive: true, force: true }, owner); }
      catch (error) {
        const state = complete ? `Backup remains at ${path}; list with sudo /usr/bin/tar -tf '${path.replace(/'/g, "'\\''")}'` : "Backup did not complete";
        cleanupError = new Error(`${state}; staging cleanup failed at ${stage}: ${(error as Error).message}`, { cause: error });
      }
    }
    } finally { await Promise.all([...guards, ...rootGuards].map(handle => handle.close())); }
  }
  if (cleanupError) throw cleanupError;
  return before;
}

/** Archive metadata and legacy trees share the unchanged provenance digest. */
export async function backupFingerprint(path: string, root: string): Promise<TreeFingerprint> {
  const guards = await checkedBackupParents(root, path);
  try {
    let handle;
    try { handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
    catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ELOOP") throw error;
      if (path.endsWith(REHOME_ARCHIVE_SUFFIX)) throw new Error(`Backup archive requires a regular file at ${path}`, { cause: error });
      return await fingerprintTree(path);
    }
    try {
      const held = await handle.stat();
      if (held.isFile()) {
        if (path.endsWith(REHOME_ARCHIVE_SUFFIX)) {
          return (await readRecord(handle, path)).fingerprint;
        }
      }
    } finally { await handle.close(); }
    if (path.endsWith(REHOME_ARCHIVE_SUFFIX)) throw new Error(`Backup archive requires a regular file at ${path}`);
    return await fingerprintTree(path);
  } finally { await Promise.all(guards.map(handle => handle.close())); }
}

/** Restore new archives or older stored trees through the destination account's extractor. */
export async function restoreTreeBackup(path: string, destination: string, root: string, owner: OperatorIdentity, base: string, dependencies: TreeTransferDependencies = {}): Promise<boolean> {
  const guards = await checkedBackupParents(root, path);
  let handle: FileHandle | undefined;
  try {
    try { handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK); }
    catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code === "ENOENT" && !path.endsWith(REHOME_ARCHIVE_SUFFIX)) return false;
      if (code !== "ELOOP") throw error;
    }
    if (handle) {
      const held = await handle.stat();
      if (held.isFile()) {
        if (path.endsWith(REHOME_ARCHIVE_SUFFIX)) {
          const record = await readRecord(handle, path);
          // The opened archive, never its pathname, supplies bytes after custody is verified.
          await publishArchive({ stream: handle.createReadStream({ start: 0, autoClose: false }), label: path }, record.name, record.fingerprint, destination, base, owner, dependencies);
          return true;
        }
      }
    }
    if (path.endsWith(REHOME_ARCHIVE_SUFFIX)) throw new Error(`Backup archive requires a regular file at ${path}`);
    const sourceOwner = { uid: process.getuid!(), gid: process.getgid!() };
    await transferTree(path, destination, sourceOwner, owner, root, base, false, dependencies);
    return true;
  } finally {
    await handle?.close();
    await Promise.all(guards.map(guard => guard.close()));
  }
}
