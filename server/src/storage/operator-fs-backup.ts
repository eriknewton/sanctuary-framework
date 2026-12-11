import { constants } from "node:fs";
import { open, mkdir, rm, type FileHandle } from "node:fs/promises";
import { basename, dirname, join, resolve } from "node:path";
import { operatorChange, isPrivilegedFilesystemParent, type OperatorIdentity } from "./operator-fs.js";
import { fingerprintTree, type TreeFingerprint } from "./operator-fs-tree.js";
import { openRootBackupParent, pipeTreeArchive, publishArchive, transferFingerprint, transferTarPath, transferTree, ROOT_REHOME_BACKUP_DIRECTORY, type TreeTransferDependencies } from "./operator-fs-transfer.js";

/** New backup names carry a format marker; older stored files are never classified by their contents. */
export const REHOME_ARCHIVE_SUFFIX = ".rehome-archive";
const ARCHIVE_MAGIC = Buffer.from("SANCTUARY-REHOME-ARCHIVE-1\n");
const HEADER_LENGTH_BYTES = 4; // An unsigned 32-bit big-endian length precedes the JSON header.
const MAX_HEADER_BYTES = 16 * 1024; // Sixteen KiB bounds stored metadata before parsing.
const PRIVATE_FILE_MODE = 0o600;
const PRIVATE_DIRECTORY_MODE = 0o700;
const PERMISSION_BITS = 0o7777;
interface ArchiveHeader { name: string; fingerprint: TreeFingerprint }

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

async function readHeader(handle: FileHandle): Promise<ArchiveHeader | undefined> {
  const prefix = Buffer.alloc(ARCHIVE_MAGIC.length + HEADER_LENGTH_BYTES);
  const { bytesRead } = await handle.read(prefix, 0, prefix.length, 0);
  if (!prefix.subarray(0, ARCHIVE_MAGIC.length).equals(ARCHIVE_MAGIC)) return undefined;
  if (bytesRead !== prefix.length) throw new Error("Stored archive header is incomplete");
  const size = prefix.readUInt32BE(ARCHIVE_MAGIC.length);
  if (size === 0 || size > MAX_HEADER_BYTES) throw new Error("Stored archive header size refused");
  const bytes = Buffer.alloc(size);
  if ((await handle.read(bytes, 0, size, prefix.length)).bytesRead !== size) throw new Error("Stored archive header is incomplete");
  let header: ArchiveHeader;
  // Invalid stored metadata must not place archive bytes in a parser diagnostic.
  try { header = JSON.parse(bytes.toString("utf8")) as ArchiveHeader; }
  catch { throw new Error("Stored archive metadata is invalid"); }
  if (!header || typeof header.name !== "string" || header.name.includes("\0") || header.name !== basename(header.name) || ["", ".", ".."].includes(header.name) || !/^[a-f0-9]{64}$/.test(header.fingerprint?.legacy) || !/^[a-f0-9]{64}$/.test(header.fingerprint?.comparison)) throw new Error("Stored archive metadata refused");
  return header;
}

function headerBytes(header: ArchiveHeader): Buffer {
  const bytes = Buffer.from(JSON.stringify(header));
  if (bytes.length > MAX_HEADER_BYTES) throw new Error("Archive header size refused");
  const size = Buffer.alloc(HEADER_LENGTH_BYTES);
  size.writeUInt32BE(bytes.length);
  return Buffer.concat([ARCHIVE_MAGIC, size, bytes]);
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
  const change = dependencies.change ?? operatorChange;
  try {
    await mkdir(dirname(path), { recursive: true, mode: PRIVATE_DIRECTORY_MODE });
    guards = await checkedBackupParents(root, path);
    archive = await open(path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | constants.O_NOFOLLOW, PRIVATE_FILE_MODE);
    await archive.chmod(PRIVATE_FILE_MODE);
    const held = await archive.stat();
    if (!held.isFile() || held.uid !== process.getuid?.() || held.nlink !== 1 || (held.mode & PERMISSION_BITS) !== PRIVATE_FILE_MODE) throw new Error(`Backup archive custody refused at ${path}`);
    await archive.writeFile(headerBytes({ name: basename(source), fingerprint: before }));
    stage = await change({ op: "stage", path: join(dirname(source), ".rehome-"), base }, owner) as string;
    await pipeTreeArchive({ path: source, owner }, stage, owner, dependencies, archive);
    const copied = await transferFingerprint(join(stage, basename(source)), base, owner, dependencies);
    const after = await transferFingerprint(source, base, owner, dependencies);
    // A backup is retained only when its exact streamed bytes reproduce the unchanged source tree.
    if (before.comparison !== copied.comparison || before.comparison !== after.comparison) throw new Error(`Tree backup comparison refused at ${source}`);
    await archive.sync();
    complete = true;
    return before;
  } finally {
    await archive?.close();
    if (!complete && archive) await rm(path, { force: true });
    if (stage) await change({ op: "remove", path: stage, base, recursive: true, force: true }, owner);
    await Promise.all([...guards, ...rootGuards].map(handle => handle.close()));
  }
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
          // Stored archive evidence requires private single-name custody on the opened descriptor.
          if (held.uid !== process.getuid?.() || held.nlink !== 1 || (held.mode & PERMISSION_BITS) !== PRIVATE_FILE_MODE) throw new Error(`Backup archive custody refused at ${path}`);
          const header = await readHeader(handle);
          // A named archive must validate its header rather than become an older-layout file.
          if (!header) throw new Error(`Stored archive header refused at ${path}`);
          return header.fingerprint;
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
      if (code === "ENOENT") return false;
      if (code !== "ELOOP") throw error;
    }
    if (handle) {
      const held = await handle.stat();
      if (held.isFile()) {
        if (path.endsWith(REHOME_ARCHIVE_SUFFIX)) {
          // Stored archive evidence requires private single-name custody on the opened descriptor.
          if (held.uid !== process.getuid?.() || held.nlink !== 1 || (held.mode & PERMISSION_BITS) !== PRIVATE_FILE_MODE) throw new Error(`Backup archive custody refused at ${path}`);
          const header = await readHeader(handle);
          if (!header) throw new Error(`Stored archive header refused at ${path}`);
          // The opened archive, never its pathname, supplies bytes after custody is verified.
          const offset = headerBytes(header).length;
          await publishArchive({ stream: handle.createReadStream({ start: offset, autoClose: false }), label: path }, header.name, header.fingerprint, destination, base, owner, dependencies);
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
