/** Private, local rendezvous directories for process-owned socket locks. */
import { execFile } from "node:child_process";
import { constants, lstatSync, statSync, type Stats } from "node:fs";
import { lstat, mkdir, open, realpath, stat, statfs } from "node:fs/promises";
import { basename, dirname, isAbsolute, join } from "node:path";
import { platform } from "node:os";
import { CrossProcessLockError } from "./lock-contract.js";
import { filesystemOperator, operatorChange, type OperatorIdentity } from "./operator-fs.js";
export { ensureInertLockScaffold } from "./custody-lock-scaffold.js";

export const KERNEL_SOCKET_PATH_MAX_BYTES = 100; // Portable sun_path budget, including Darwin's shorter sockaddr_un.
export const AUDIT_GUARD_GETCONF_TIMEOUT_MS = 1000; // One second for the OS directory query.
export interface CustodyLockRootContext { env: NodeJS.ProcessEnv; platform: NodeJS.Platform }
const LEAF = "sanctuary-custody-locks";
// Preserve the existing root bound: separator + 40 hexadecimal digest bytes + seven suffix bytes.
export function custodyLockRootFits(root: string): boolean { return Buffer.byteLength(root) + 1 + 40 + 7 <= KERNEL_SOCKET_PATH_MAX_BYTES; }
/** Same uid must select the same rendezvous independently of login-session environment. */
export function resolveCustodyLockRoot(uid: number, context: CustodyLockRootContext): string {
  const override = context.env.SANCTUARY_CUSTODY_LOCK_ROOT?.trim();
  let root = override || (context.platform === "linux" ? `/run/user/${uid}/${LEAF}` : `/tmp/${LEAF}-${uid}`);
  if (!override && context.platform === "darwin") {
    const temp = context.env.TMPDIR || context.env.TMP || context.env.TEMP || "/tmp";
    if (!isAbsolute(temp)) throw new CrossProcessLockError("custody temp dir must be an absolute path", "capability");
    const candidate = join(temp, `${LEAF}-${uid}`);
    if (custodyLockRootFits(candidate)) root = candidate;
  }
  if (!isAbsolute(root)) throw new CrossProcessLockError("custody runtime root must be an absolute path", "capability");
  if (!custodyLockRootFits(root)) throw new CrossProcessLockError("custody runtime root exceeds 100-byte socket-path limit", "capability");
  return root;
}
/** Audit rendezvous uses real uid, never an environment-selected authority. */
export function resolveAuditGuardRuntimeRoot(uid: number, host: NodeJS.Platform, temp?: string): string {
  if (!Number.isSafeInteger(uid) || uid < 0) throw new Error("audit guard requires a real Unix uid");
  const root = host === "linux" ? (uid === 0 ? "/run/sanctuary-audit-guard-0" : `/run/user/${uid}/sanctuary-audit-guard`)
    : host === "darwin" ? temp?.replace(/\/$/, "") : undefined;
  if (!root || !isAbsolute(root) || !custodyLockRootFits(root)) throw new Error("audit guard runtime root is invalid or unavailable");
  return root;
}
let darwinTemp: Promise<string> | undefined;
/** Cache successful OS queries; a failed query remains retryable. No lock helper is spawned. */
export function auditGuardDarwinUserTempDir(): Promise<string> {
  return darwinTemp ??= new Promise<string>((resolve, reject) => {
    execFile("/usr/bin/getconf", ["DARWIN_USER_TEMP_DIR"], { env: {}, timeout: AUDIT_GUARD_GETCONF_TIMEOUT_MS, encoding: "utf8" }, (error, stdout) => {
      if (error) reject(error); else resolve(stdout.replace(/\n$/, ""));
    });
  }).catch(error => { darwinTemp = undefined; throw error; });
}
export function code(error: unknown): string | undefined { return (error as NodeJS.ErrnoException | null)?.code; }
export function same(a: Pick<Stats, "dev" | "ino">, b: Pick<Stats, "dev" | "ino">): boolean { return a.dev === b.dev && a.ino === b.ino; }
export function kernelBackedCrossProcessLockPlatformSupported(host: NodeJS.Platform): boolean { return host === "linux" || host === "darwin"; }
// Linux magic.h: ext, btrfs, xfs, f2fs, tmpfs, ramfs, zfs, jfs, reiserfs, nilfs, bcachefs, overlay, erofs, squashfs, cramfs.
const LOCAL_LINUX = new Set([0xef53, 0x9123683e, 0x58465342, 0xf2f52010, 0x01021994, 0x858458f6, 0x2fc12fc1, 0x3153464a, 0x52654973, 0x3434, 0xca451a4e, 0x794c7630, 0xe0f5e1e2, 0x73717368, 0x28cd3d45]);
const darwinDevVerdicts = new Map<number, Promise<boolean>>();
// Darwin assigns VFS numbers dynamically (xnu/bsd/vfs/kpi_vfs.c); Linux magic numbers cannot classify those mounts.
async function darwinLocalFilesystem(path: string): Promise<boolean> {
  const { dev } = await stat(path);
  const cached = darwinDevVerdicts.get(dev);
  if (cached) return cached;
  const check = (async () => {
    const canonical = await realpath(path);
    // Native OS inventory only: no Node helper, lock holder, or reaper process. One second and one MiB bound the query.
    const output = await new Promise<string>((resolve, reject) => {
      execFile("/sbin/mount", [], { env: { LC_ALL: "C" }, timeout: 1000, maxBuffer: 1024 * 1024, encoding: "utf8" },
        (error, stdout) => { if (error) reject(error); else resolve(stdout); });
    });
    const mounts = output.split("\n").flatMap(line => {
      const match = line.match(/^.+ on (.+) \(([^)]+)\)$/u);
      if (!match) return [];
      const mount = match[1]!;
      return canonical === mount || canonical.startsWith(mount === "/" ? "/" : `${mount}/`) ? [{ mount, flags: match[2]!.split(", ") }] : [];
    }).sort((a, b) => b.mount.length - a.mount.length);
    const flags = mounts[0]?.flags;
    return !!flags && flags.includes("local") && ["apfs", "hfs", "devfs", "tmpfs"].includes(flags[0]!);
  })().catch(error => { darwinDevVerdicts.delete(dev); throw error; });
  if (darwinDevVerdicts.size < 64) darwinDevVerdicts.set(dev, check);
  return check;
}
export async function assertLocalFilesystem(path: string, host = platform()): Promise<void> {
  const type = Number((await statfs(path)).type) >>> 0;
  const local = host === "linux" ? LOCAL_LINUX.has(type) : host === "darwin" && await darwinLocalFilesystem(path);
  if (!local) throw new CrossProcessLockError(`custody lock requires a supported local filesystem (type ${type})`, "capability");
}
export function assertPrivateDirectory(value: Stats, uid: number | undefined): void {
  if (!value.isDirectory()) throw new CrossProcessLockError("custody directory was substituted", "scaffold-integrity");
  if (uid === undefined || value.uid !== uid || (value.mode & 0o077) !== 0) {
    throw new CrossProcessLockError("custody directory must be owned by the invoking uid and must be mode 0700; run as its owner and chmod 700", "capability");
  }
}
/** Snapshot the entire canonical ancestry so a later rename cannot silently change the lock domain. */
export async function directoryWitness(
  path: string,
  uid?: number,
  host = platform(),
  operator?: OperatorIdentity,
  runtimeOwnedByProcess = false,
): Promise<{ identity: string; assertHeld(): void }> {
  if (!kernelBackedCrossProcessLockPlatformSupported(host)) throw new CrossProcessLockError(`unsupported host platform ${host}`, "capability");
  let expectedUid: number | undefined;
  if (runtimeOwnedByProcess) {
    expectedUid = uid ?? process.getuid?.();
  } else {
    const resolvedOperator = operator ?? filesystemOperator(path);
    expectedUid = uid ?? resolvedOperator.uid;
    await operatorChange({ op: "mkdir", path, base: path, mode: 0o700 }, resolvedOperator);
  }
  const initial = runtimeOwnedByProcess ? await lstat(path) : await stat(path); // FilesystemStorage supplies descriptor-bound /proc paths on Linux.
  assertPrivateDirectory(initial, expectedUid);
  await assertLocalFilesystem(path, host);
  const canonical = await realpath(path);
  const chain: Array<[string, Stats]> = [];
  // Descriptor paths intentionally keep the acquired inode writable across rename; FilesystemStorage checks its public path.
  for (let current = canonical; !/^\/proc\/self\/fd\/\d+(?:\/|$)/u.test(path); current = dirname(current)) {
    chain.push([current, await lstat(current)]);
    if (current === dirname(current)) break;
  }
  const readHeld = () => (runtimeOwnedByProcess ? lstatSync(path) : statSync(path));
  return { identity: `${initial.dev}:${initial.ino}`, assertHeld() {
    try {
      const currentStats = readHeld();
      assertPrivateDirectory(currentStats, expectedUid);
      if (!same(initial, currentStats)) throw new Error("changed target");
      for (const [name, prior] of chain) if (!same(prior, lstatSync(name))) throw new Error("changed ancestry");
    } catch (cause) { throw new CrossProcessLockError("custody directory identity changed or was lost", "holder-lost", { cause }); }
  } };
}
const openVerifiedRuntimeParent = (dir: string) =>
  open(dir, constants.O_RDONLY | constants.O_DIRECTORY | constants.O_NOFOLLOW, 0o600);

/** Create only the leaf beneath verified ancestry; never fall back after selecting a rendezvous. */
export async function ensureKernelSocketRuntimeDirectory(context?: CustodyLockRootContext, hooks?: {
  __testAfterAncestryVerified?: () => void | Promise<void>;
}, runtimeRoot?: string, host = platform()): Promise<string> {
  const uid = process.getuid?.();
  if (uid === undefined) throw new CrossProcessLockError("Unix process owner identity unavailable", "capability");
  const root = runtimeRoot ?? resolveCustodyLockRoot(uid, context ?? { env: process.env, platform: platform() });
  if (!isAbsolute(root) || !custodyLockRootFits(root)) throw new CrossProcessLockError("invalid runtime root", "capability");
  const parent = await realpath(dirname(root)).catch(cause => { throw new CrossProcessLockError("custody runtime parent is absent or unavailable", "capability", { cause }); });
  const chain: Array<[string, Stats]> = [];
  for (let current = parent;; current = dirname(current)) {
    const s = await lstat(current);
    const sticky = (s.mode & 0o1000) !== 0;
    if (!s.isDirectory()) throw new CrossProcessLockError("custody runtime ancestor was substituted", "scaffold-integrity");
    if ((s.uid !== 0 && s.uid !== uid) || ((s.mode & 0o002) && !sticky) ||
      ((s.mode & 0o020) && !(sticky && (s.gid === 0 || s.gid === process.getgid?.())))) {
      throw new CrossProcessLockError("custody runtime ancestor is foreign-owned or world-writable/group-writable without a trusted sticky directory", "capability");
    }
    chain.push([current, s]);
    if (current === dirname(current)) break;
  }
  const held = await openVerifiedRuntimeParent(parent);
  try {
    if (!same(await held.stat(), chain[0]![1])) throw new CrossProcessLockError("runtime parent changed", "scaffold-integrity");
    await hooks?.__testAfterAncestryVerified?.();
    const assertAncestry = () => {
      for (const [name, prior] of chain) if (!same(prior, lstatSync(name))) throw new CrossProcessLockError("runtime parent changed", "scaffold-integrity");
    };
    assertAncestry();
    const leaf = platform() === "linux" ? `/proc/self/fd/${held.fd}/${basename(root)}` : join(parent, basename(root));
    await mkdir(leaf, { mode: 0o700 }).catch(error => { if (code(error) !== "EEXIST") throw error; });
    assertAncestry();
    const value = await lstat(leaf);
    if (!value.isDirectory()) throw new CrossProcessLockError("runtime path is not a non-symlink directory", "scaffold-integrity");
    assertPrivateDirectory(value, uid);
    if (!same(value, await lstat(root))) throw new CrossProcessLockError("runtime path rebound", "scaffold-integrity");
    await assertLocalFilesystem(root, host);
  } finally { await held.close(); }
  return root;
}
