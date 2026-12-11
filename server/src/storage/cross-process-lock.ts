/**
 * Cross-process advisory lock over a filesystem-backed storage namespace.
 *
 * Some security-critical state lives in ONE on-disk blob that more than one
 * process mutates out-of-band (for example the live federation daemon AND the
 * `rotate-root --compromised` CLI both rewrite the federation sync-state record).
 * An in-process write chain serializes writers WITHIN a process but does nothing
 * across processes, so a read-modify-write whose read and write straddle another
 * process's write can silently lose the other process's committed change (a
 * classic lost-update under genuine write OVERLAP, not just sequential completion).
 *
 * {@link withCrossProcessLock} serializes the WHOLE read-modify-write across
 * processes on filesystem backends. Ordinary callers use a PLAIN O_EXCL lock.
 * Custody mutation callers use a process-owned Unix-domain listener keyed by the
 * locked directory inode, so the mutator itself owns the kernel capability and
 * cannot outlive a helper that silently released it. It is NOT
 * reentrant within a single process; callers must already serialize their own
 * concurrent calls (the federation store does so with its in-process write chain)
 * so a process never blocks on a lock it itself holds.
 *
 * ── PLAIN O_EXCL LOCKS NEVER AUTO-STALE-BREAK (#871) ────────────────────────
 * An earlier version auto-broke a "provably stale" lock (dead holder PID / a lock
 * acquired before the current boot) by reading the lockfile and then `rm`-ing it.
 * That read-then-unlink is a check-then-act TOCTOU (CodeQL `js/file-system-race`):
 * two contenders can BOTH read the same stale lock, BOTH decide to break it, and
 * the second `rm` can delete a DIFFERENT, freshly-acquired LIVE lock a winner
 * created in between - after which two writers enter the critical section and
 * interleave (a double-acquire). There is no POSIX primitive to make the unlink
 * conditional on the inode still being the exact stale one, so the race cannot be
 * closed while keeping the auto-break. Per the #871 resolution
 * (`anti-rollback-durability-and-lock-simplify`), the convergent CORRECT fix for a
 * single-operator O_EXCL write path is to DELETE the auto-break and FAIL CLOSED: a
 * crashed holder wedging the path until a one-time manual `rm` is a fail-SAFE
 * tradeoff, strictly better than a fail-OPEN double-acquire on security-critical
 * state (revocation-list push, federation sync-state). Some callers deliberately
 * hold the lock for minutes; the thrown error therefore forbids removal while a
 * holder may be alive. Kernel-backed custody locks instead use a process-owned
 * Unix socket. A stale socket is revalidated and unlinked only by a short-lived
 * helper while it holds the inert scaffold's OS advisory reaper lock; the parent
 * never performs that unlink.
 *
 * Non-filesystem backends (single-process in-memory rigs and tests) have no
 * cross-process surface, so the lock degrades to running the operation directly.
 * Such rigs rely on the caller's monotonic merge for correctness, which is itself
 * sufficient when there is only one process.
 */

import { AsyncLocalStorage } from "node:async_hooks";
import { execFile, spawn, type ChildProcessWithoutNullStreams } from "node:child_process";
import { access, lstat, open, readdir, realpath, rm, stat, statfs } from "node:fs/promises";
import { mkdir } from "node:fs/promises";
import { chmodSync, constants, lstatSync, realpathSync, writeSync } from "node:fs";
import type { BigIntStats } from "node:fs";
import { createHash, randomBytes } from "node:crypto";
import {
  createConnection,
  createServer,
  type Server as NetServer,
} from "node:net";
import { platform } from "node:os";
import { basename, dirname, isAbsolute, join } from "node:path";

import type { StorageBackend } from "./interface.js";
import type {
  FilesystemStorageCapabilities,
  NamespaceLockStorageCapabilities,
} from "./interface.js";
import { classifyCustodyLockScaffold } from "./custody-lock-scaffold.js";

/** Default bounded wait before a contended acquire fails closed. */
export const CROSS_PROCESS_LOCK_TIMEOUT_MS = 5_000;
/** Poll interval while waiting on a held lock. */
export const CROSS_PROCESS_LOCK_RETRY_MS = 100;
/** Maximum wait for the process-owned Unix-domain listener to close. */
export const KERNEL_LOCK_RELEASE_TIMEOUT_MS = 2_000;
export const KERNEL_SOCKET_PATH_MAX_BYTES = 100;
// 40 = the shared scaffold digest width used in `<digest>.reaper` paths below.
const BARRIER_SCAFFOLD_DIGEST_HEX_CHARS = 40;
// 24 = the reader socket digest prefix width used in `<digest>.reader-*.sock`.
const BARRIER_READER_PREFIX_HEX_CHARS = 24;
// Descriptive leaf for the per-uid custody lock ROOT directory. Cross-file
// contract: must match the leaf the resolver composes in
// {@link resolveCustodyLockRoot} and the test corpus in
// test/storage/custody-lock-root-resolver.test.ts.
const CUSTODY_LOCK_ROOT_LEAF = "sanctuary-custody-locks";
// Longest entry composed under the lock root is a reaper scaffold:
// `${digest.slice(0, BARRIER_SCAFFOLD_DIGEST_HEX_CHARS)}.reaper`. The socket
// entry (`.sock`) is 2 bytes shorter, so bounding the reaper bounds every entry.
// 47 = 40-hex digest slice + ".reaper".length (7). Used only to reject a root
// whose composed entry paths would overflow KERNEL_SOCKET_PATH_MAX_BYTES; it is
// not a wire/at-rest value.
const CUSTODY_LOCK_MAX_ENTRY_BYTES =
  BARRIER_SCAFFOLD_DIGEST_HEX_CHARS + ".reaper".length;
const KERNEL_SOCKET_PROBE_TIMEOUT_MS = 500;
const STALE_REAPER_TIMEOUT_MS = 2_000;
// Three attempts = the initial attempt plus two recovery attempts SHARED across
// all pathname and descriptor disappearance points, not one per window. A
// scaffold this function re-creates is younger than the sweep's age floor, so a
// routine sweep cannot remove it again; more disappearances than this budget
// mean abnormal churn, and the call fails closed with "io". Must match SCAFFOLD_ATTEMPTS in
// test/storage/custody-scaffold-enoent.test.ts.
const INERT_LOCK_SCAFFOLD_MAX_ATTEMPTS = 3;
// Round-2 (unbounded lock-dir growth): the shared runtime dir accumulates one
// reader socket per live unlock plus a few fixed scaffolds. A real host has a
// handful; anything past this ceiling means crashed-reader leakage or a same-uid
// abuse of the 0700 dir, and scanning it unboundedly amplifies work. Above the
// ceiling the barrier fails CLOSED with a remediation instead of scanning it.
const MAX_BARRIER_READER_SOCKETS = 4_096;
// 128 = one helper spawn per 32 entries under the shared fail-closed ceiling.
const UNUSED_BARRIER_SCAFFOLD_SWEEP_LIMIT =
  MAX_BARRIER_READER_SOCKETS / 32;
// The unused-scaffold sweep may inspect ordinary runtime-dir entries plus one
// bounded cleanup batch; beyond that, the sweep fails closed without scanning
// candidates. Derived from the existing reader-socket ceiling plus the maximum
// two scaffold names per cleanup candidate.
const UNUSED_BARRIER_SCAFFOLD_READDIR_ENTRY_CAP =
  MAX_BARRIER_READER_SOCKETS + UNUSED_BARRIER_SCAFFOLD_SWEEP_LIMIT * 2;
// The whole sweep pass gets one helper deadline, not one deadline per candidate:
// STALE_REAPER_TIMEOUT_MS is already the maximum useful wait for one serialized
// authority attempt, so spending more in one acquire would only delay admission.
// The cap stops new spawns; a helper started just before it expires keeps its own
// STALE_REAPER_TIMEOUT_MS, so one acquire's worst case is about two helper deadlines.
const UNUSED_BARRIER_SCAFFOLD_SWEEP_PASS_TIMEOUT_MS = STALE_REAPER_TIMEOUT_MS;
// The sweep is amortized by identity; the interval is derived from the
// stale-reaper deadline so the in-process cache avoids repeated local scans
// while the ctime gate and helper oldEnough check provide the cross-process
// scaffold-freshness window.
const UNUSED_BARRIER_SCAFFOLD_SWEEP_INTERVAL_MS = STALE_REAPER_TIMEOUT_MS;
// A peer can create its scaffold pair before it binds the socket. A scaffold
// younger than the stale-reaper deadline is treated as possibly in-admission.
// Must match SCAFFOLD_MIN_AGE_MS in test/storage/custody-scaffold-enoent.test.ts.
const UNUSED_BARRIER_SCAFFOLD_MIN_AGE_MS = STALE_REAPER_TIMEOUT_MS;
// Reaping a stale socket spawns a serialized helper process, so bound how many
// we launch per drain pass; the rest are handled on the next pass within the
// same overall timeout. This caps the N-reaps-per-pass amplification.
const MAX_STALE_REAPS_PER_PASS = 64;
const SHARED_FILESYSTEM_MAGIC = new Set<bigint>([
  0x00006969n, // NFS
  0xff534d42n, // CIFS/SMB2
  0x0000517bn, // SMB (Darwin/Linux variants)
  0x65735546n, // FUSE: may be remote; locality cannot be proven
]);
// M3: Linux custody-lock locality is an ALLOWLIST (fail closed on an
// unrecognized filesystem), matching the Darwin allowlist above, so an unknown
// network/overlay filesystem can never silently fail OPEN. Values are the
// `statfs(2)` f_type magics from linux/magic.h for on-disk / same-host
// filesystems that support Unix-domain sockets and O_EXCL (both required by the
// kernel lock). An fs missing here is refused with its magic named, not
// silently trusted; add a magic (with a source cite) rather than widening to a
// denylist. Removable FAT/exFAT/NTFS are deliberately NOT here: they lack Unix
// ownership/perms the barrier's 0700 gate needs and cannot hold a socket file,
// so they take the read-only degrade path instead of a false "local" pass.
const LINUX_LOCAL_FILESYSTEM_MAGIC = new Set<bigint>([
  0x0000ef53n, // EXT2/EXT3/EXT4
  0x9123683en, // BTRFS
  0x58465342n, // XFS
  0xf2f52010n, // F2FS
  0x01021994n, // TMPFS
  0x858458f6n, // RAMFS
  0x2fc12fc1n, // ZFS
  0x3153464an, // JFS
  0x52654973n, // REISERFS
  0x00003434n, // NILFS
  0xca451a4en, // BCACHEFS
  0x794c7630n, // OVERLAYFS (container root; same-host union mount)
  0xe0f5e1e2n, // EROFS (read-only on-disk)
  0x73717368n, // SQUASHFS (read-only on-disk)
  0x28cd3d45n, // CRAMFS
]);
const DARWIN_LOCAL_FILESYSTEM_TYPES = new Set([
  "apfs",
  "hfs",
  "devfs",
  "tmpfs",
]);

/**
 * Whether the host platform has the crash-recoverable kernel lock primitive
 * required by custody mutation ceremonies. Keep readiness probes and the
 * actual acquire path on this single platform truth.
 */
export function kernelBackedCrossProcessLockPlatformSupported(
  host: NodeJS.Platform,
): boolean {
  return host === "darwin" || host === "linux";
}

export type CrossProcessLockErrorKind =
  | "capability"
  // A malformed or substituted scaffold is evidence of tampering, never environmental loss.
  | "scaffold-integrity"
  | "contention"
  | "holder-lost"
  | "operation_aborted"
  | "poisoned"
  | "io";

export class CrossProcessLockError extends Error {
  readonly kind: CrossProcessLockErrorKind;
  /** Local refusal classification; omitted from ordinary error serialization. */
  declare readonly diagnosticReason?: "probe-unknown" | "reaper-deadline";
  constructor(message: string, kind: CrossProcessLockErrorKind = "io", options?: ErrorOptions & {
    diagnosticReason?: CrossProcessLockError["diagnosticReason"];
  }) {
    super(message, options);
    this.name = "CrossProcessLockError";
    this.kind = kind;
    // Keep path-free diagnostic metadata out of existing enumerable error surfaces.
    if (options?.diagnosticReason !== undefined) {
      Object.defineProperty(this, "diagnosticReason", { value: options.diagnosticReason });
    }
  }
}

export type KernelLockCapability =
  | { readonly available: true; readonly command: string }
  | { readonly available: false; readonly reason: string };

/** Probe the process-owned kernel capability used by the acquire path. */
export async function probeKernelBackedCrossProcessLockCapability(
  host: NodeJS.Platform = platform(),
  _legacyCanExecute?: (command: string) => Promise<void>,
  targetLockDirectory?: string,
  runtimeRoot?: string,
): Promise<KernelLockCapability> {
  if (!kernelBackedCrossProcessLockPlatformSupported(host)) {
    return { available: false, reason: `unsupported host platform ${host}` };
  }
  if (typeof process.getuid !== "function") {
    return {
      available: false,
      reason: "the Node runtime does not expose a Unix process owner identity",
    };
  }
  assertKernelListenerCapacity();
  let bound = false;
  try {
    await access(kernelReaperCommand(host));
    const runtimeDir = await ensureKernelSocketRuntimeDirectory(undefined, undefined, runtimeRoot);
    await assertCachedLocalLockFilesystem(runtimeDir, host);
    if (targetLockDirectory !== undefined) {
      await assertLocalLockFilesystemAtExistingAncestor(targetLockDirectory, host);
      await assertExistingTargetLockShape(targetLockDirectory);
    }
    const probePath = join(
      runtimeDir,
      `.probe-${process.pid}-${randomBytes(6).toString("hex")}.sock`,
    );
    if (Buffer.byteLength(probePath) > KERNEL_SOCKET_PATH_MAX_BYTES) {
      throw new Error("custody lock capability probe path is too long");
    }
    const runtime = await lstat(runtimeDir, { bigint: true });
    const record = prepareKernelListener(probePath, { dev: String(runtime.dev), ino: String(runtime.ino) }, "", host);
    try {
      await listenOnSocket(record);
      bound = true;
      secureKernelListener(record);
      assertKernelListenerAdmission(record);
    } catch (error) {
      bound = record.state !== "closed" && record.state !== "never_bound";
      await rejectAfterKernelDisposal(record, error);
    }
    await releaseKernelLock(record);
    return { available: true, command: "process-owned-unix-domain-socket" };
  } catch (error) {
    if (bound || (error instanceof CrossProcessLockError && error.kind === "poisoned")) throw error;
    return { available: false, reason: errorMessage(error) };
  }
}

/** Legacy test-isolation seam; retained ownership protection is process lifetime state. */
export function resetKernelLockPoisonForTests(): void {
  // Protection cannot be reset while any retained listener still owes pathname cleanup.
}

export interface CrossProcessLockOptions {
  /** Explicit validated rendezvous; must match runtimeRoot in operational/audit-log.ts. */
  runtimeRoot?: string;
  /** Custody principal for the target directory; must match expectedDirOwnerUid in operational/audit-log.ts. */
  expectedDirOwnerUid?: number;
  /** False omits the target scaffold; runtime reaper scaffolds remain required. */
  scaffold?: boolean;
  /** Caller deadline in performance.now units; must match monotonicDeadlineMs in operational/audit-log.ts. */
  monotonicDeadlineMs?: number;
  /** Test clock in deadline units; must match __testMonotonicNow in operational/audit-log.ts. */
  __testMonotonicNow?: () => number;
  /** Bounded wait before failing closed (default {@link CROSS_PROCESS_LOCK_TIMEOUT_MS}). */
  timeoutMs?: number;
  /** Poll interval while a lock is held (default {@link CROSS_PROCESS_LOCK_RETRY_MS}). */
  retryMs?: number;
  /** Optional caller-owned cancellation for the bounded wait before acquisition. */
  abortSignal?: AbortSignal;
  /**
   * HIGH-B (Codex gate, 2026-08-22): merged into the lockfile's own JSON
   * alongside `pid`/`acquired_at`, purely for a human reading the file
   * during the manual-recovery path this module's header describes (there
   * is no auto-stale-break) - never read back or interpreted by this
   * module itself.
   */
  metadata?: Record<string, unknown>;
  /**
   * Observability seam: invoked each time an acquire OBSERVES the lock already
   * held (an `EEXIST` on the O_EXCL create) and is about to sleep and retry.
   * `attempt` counts observed contentions, starting at 1.
   *
   * This is a pure notification -- it never changes acquire behaviour, and a
   * throw from it is not caught, so implementations must not throw. It exists
   * so a caller can prove contention actually happened rather than infer it
   * from elapsed wall-clock: a mutual-exclusion test that only sleeps and
   * hopes the contender got as far as an acquire attempt passes VACUOUSLY on a
   * loaded machine where it did not. Diagnostic logging is the other intended
   * consumer.
   */
  onContended?: (attempt: number) => void;
  /**
   * Use a process-owned Unix-domain listener instead of O_EXCL existence.
   * The mutating process itself owns the listener; process death closes it and
   * leaves only a same-inode-validated stale socket that a later contender may
   * safely remove only after repeated refusal probes serialized by the inert
   * scaffold's OS advisory reaper lock.
   * This is used by bounded custody mutation ceremonies and memory-handle
   * registry claims, where a stale existence lock would prevent the next bounded
   * invocation from reaching its durable journal or record. Do not hold this
   * across steady-state server lifetime; each caller must release it when its
   * bounded mutation returns.
   */
  kernelBacked?: boolean;
  /**
   * TEST ONLY: observe a deliberately non-owning helper after the mutating
   * process has acquired the lock. Killing this helper proves that helper loss
   * cannot release the process-owned lock. Production callers leave it undefined.
   */
  __testAfterKernelHolderAcquired?: (pid: number) => void;
  /** TEST ONLY: observe Darwin cwd-capability worker PIDs. */
  __testAfterDirectoryCapabilityAcquired?: (
    storageRootPid: number,
    fortressRootPid: number,
    lockedNamespacePid?: number,
  ) => void;
  /** TEST ONLY: shorten the per-operation Darwin capability bound. */
  __testDirectoryCapabilityTimeoutMs?: number;
  /**
   * TEST ONLY: wrap one namespace-capability close so cleanup-failure
   * aggregation can be proven without monkey-patching Node FileHandles.
   */
  __testCloseNamespaceCapability?: (
    kind: "root-worker" | "parent-worker" | "namespace-worker" |
      "root-fd" | "parent-fd" | "namespace-fd",
    close: () => Promise<unknown>,
  ) => Promise<unknown>;
  /**
   * Legacy test seam retained for source compatibility. Process-owned locks do
   * not have a separate holder whose death can be observed.
   */
  __testOnKernelHolderLoss?: (error: CrossProcessLockError) => void;
  /** TEST ONLY: shorten the production release bound. */
  __testReleaseTimeoutMs?: number;
  /** TEST ONLY: observe the serialized stale-socket reaper process. */
  __testAfterStaleReaperStarted?: (pid: number) => void;
  /**
   * TEST ONLY: scheduling control after a serialized stale-socket cleanup
   * succeeded and before the acquisition loop binds again. It observes; it
   * cannot report or manufacture a cleanup.
   */
  __testAfterStaleSocketReaped?: (path: string) => void | Promise<void>;
  /**
   * TEST ONLY: observe the process-owned socket path after identity capture.
   * Must match the async hook shape in MasterWriteBarrierOptions in this file,
   * withCustodyWriteLock in core/master-custody.ts, and RotateMasterOptions in
   * core/master-rotation.ts.
   */
  __testAfterKernelSocketAcquired?: (path: string) => void | Promise<void>;
  /**
   * TEST ONLY: force a kernel socket-owner probe to report `unknown`. This seam
   * cannot manufacture the `stale` or `live` states that authorize progress.
   */
  __testForceKernelProbeUnknown?: () => boolean;
  /** TEST ONLY: exercise the unsupported-platform pre-mutation fence. */
  __testPlatform?: NodeJS.Platform;
}

/** A live critical-section lease. Kernel-backed callers may observe abort. */
export interface CrossProcessLockLease {
  readonly signal: AbortSignal;
  /**
   * Locked FilesystemStorage root. On Linux this is a directory-descriptor path;
   * on Darwin storage calls route through the sibling cwd-bound capability
   * worker, while this remains the operator-facing path. Direct mutations must
   * use the backend/capability, never trust this pathname on Darwin.
   */
  readonly stableStorageRoot?: string;
  /** Fortress path; descriptor-bound on Linux, paired with the cwd worker on Darwin. */
  readonly stableStorageParent?: string;
  /**
   * Operation-scoped, inode-bound fortress-root mutations for Darwin, where
   * `/dev/fd/<dirfd>/child` is not traversable. The implementation is a
   * bounded child whose cwd pins the acquired directory inode.
   */
  readonly stableFortressCapability?: {
    tightenPermissions(): Promise<void>;
    mkdir(relativePath: string, mode: number): Promise<void>;
    isFreshExceptLockScaffold(lockFileName: string): Promise<boolean>;
    writeRecoveryKey(
      recoveryKey: string,
      fortressId?: string,
    ): Promise<{ written: boolean }>;
    provisionPin(input: {
      masterKey: Uint8Array;
      globalPinnedPublicKeyPath?: string;
    }): Promise<{
      code: number;
      stdout: string;
      stderr: string;
      warnings: string[];
    }>;
  };
  /** Cross-platform, inode-bound files at the fortress root. */
  readonly stableFortressFiles?: {
    read(name: string): Promise<Uint8Array | null>;
    write(name: string, data: Uint8Array, mode?: number): Promise<void>;
    delete(name: string): Promise<boolean>;
    restoreFreshLockScaffold(lockFileName: string): Promise<void>;
    cleanupFreshInitRecoveryResidue(lockFileName: string): Promise<boolean>;
  };
  /** Fail closed if kernel ownership was lost before the next protected step. */
  assertHeld(): void;
}

function stableLease(): CrossProcessLockLease {
  const controller = new AbortController();
  return { signal: controller.signal, assertHeld: () => undefined };
}

/**
 * Long-lived shared side of the master-rotation barrier. A process that has
 * unlocked a filesystem fortress keeps this lease until its final write. The
 * process-owned socket makes crash release automatic; {@link assertHeld}
 * fences every subsequent raw storage mutation on the same backend instance.
 */
export interface MasterWriteBarrierLease {
  readonly signal: AbortSignal;
  readonly filesystemBacked: boolean;
  /** Kernel socket path held by this process for custody-handle reporting. */
  readonly socketPath?: string;
  /** Prove the admission/root identity still protects this unlock snapshot. */
  assertSessionHeld(): void;
  /** Prove the session is also authorized for a master-derived write. */
  assertHeld(): void;
  release(): Promise<void>;
}

export interface MasterWriteBarrierOptions {
  timeoutMs?: number;
  retryMs?: number;
  /** TEST ONLY: observe the shared reader socket after it is fully admitted. */
  __testAfterSharedSocketAcquired?: (path: string) => void;
  /**
   * TEST ONLY: observe a shared acquirer waiting behind an exclusive gate, so a
   * lock-order test can prove the wait happened instead of sleeping. It is
   * observation only: it runs before the timeout check, so it must settle
   * promptly and must not throw. When unset, the acquire loop does no extra
   * await.
   */
  __testAfterSharedBarrierContention?: () => void | Promise<void>;
  /**
   * TEST ONLY: observe the exclusive gate after it is live.
   * Must match the async hook shape in CrossProcessLockOptions in this file,
   * withCustodyWriteLock in core/master-custody.ts, and RotateMasterOptions in
   * core/master-rotation.ts.
   */
  __testAfterExclusiveSocketAcquired?: (path: string) => void | Promise<void>;
  /** TEST ONLY: pause after the exclusive gate drained every prior reader. */
  __testAfterExclusiveDrain?: () => void | Promise<void>;
  /** TEST ONLY: shorten the release bound. */
  __testReleaseTimeoutMs?: number;
  /** TEST ONLY: exercise platform refusal without mutating the real host. */
  __testPlatform?: NodeJS.Platform;
  /**
   * When the barrier's per-invoker coordinates cannot be resolved for an
   * ENVIRONMENTAL capability reason (a non-owner invoking uid — a root daemon
   * or `sudo` verb on an operator fortress; a non-local/unsupported filesystem;
   * looser-than-0700 perms), degrade instead of throwing so a path that opened
   * before this barrier existed is not bricked:
   *   - "read-only": return a lease whose reads proceed and whose first
   *     master-derived WRITE fails closed with the cause's remediation. Use for
   *     read/export verbs and ordinary boot.
   *   - "inert": return the pre-barrier lease (reads AND writes proceed
   *     unbarriered). Use ONLY for an already-proven unattended write path that
   *     failing closed would regress (the launchd Castle Wall root daemon boot,
   *     which writes its own root-owned audit chain — reboot-survival is N=5
   *     proven and must not regress).
   * Unset (default): rethrow the capability error (fail closed).
   */
  degradeOnEnvironmentalLoss?: "read-only" | "inert";
  /**
   * Exclusive side only ({@link withExclusiveMasterRotationBarrier}). When the
   * barrier has no kernel coordinates (a storage backend without filesystem
   * capabilities), the default runs the operation with a no-op held check.
   * `true` refuses with a `capability` error before the operation runs, for a
   * caller whose safety rests on proven exclusion of every live custody
   * holder. Unset (default): unchanged behavior for every existing caller.
   * The shared side ({@link acquireMasterWriteBarrier}) ignores this option
   * entirely; setting it there changes nothing.
   */
  requireKernelAdmission?: boolean;
  /** TEST ONLY: force the owner-identity check without a real uid change. */
  __testGetuid?: () => number | undefined;
}

interface MasterBarrierRegistry {
  readonly leases: Set<MasterWriteBarrierLease>;
}

const masterBarrierRegistry = new WeakMap<StorageBackend, MasterBarrierRegistry>();
const exclusiveMasterBarrierScope = new AsyncLocalStorage<{
  storage: StorageBackend;
  assertHeld(): void;
}>();

/**
 * Raw filesystem writes made after a master session was opened must retain
 * either that session's live shared lease or the rotation engine's exclusive
 * lease. Backends never used for a master session keep their historical raw
 * storage behavior.
 */
export function assertStorageMasterWriteBarrierHeld(storage: StorageBackend): void {
  const exclusive = exclusiveMasterBarrierScope.getStore();
  if (exclusive?.storage === storage) {
    exclusive.assertHeld();
    return;
  }
  const registry = masterBarrierRegistry.get(storage);
  if (registry === undefined) return;
  if (registry.leases.size === 0) {
    throw new CrossProcessLockError(
      "master write session was released; refusing a later raw fortress mutation",
      "holder-lost",
    );
  }
  for (const lease of registry.leases) lease.assertHeld();
}

function registerMasterWriteBarrier(
  storage: StorageBackend,
  lease: MasterWriteBarrierLease,
): void {
  const registry = masterBarrierRegistry.get(storage) ?? { leases: new Set() };
  registry.leases.add(lease);
  masterBarrierRegistry.set(storage, registry);
}

function unregisterMasterWriteBarrier(
  storage: StorageBackend,
  lease: MasterWriteBarrierLease,
): void {
  masterBarrierRegistry.get(storage)?.leases.delete(lease);
}

/**
 * Run `operation` while holding an exclusive cross-process lock for
 * (`namespace`, `lockFileName`). On filesystem backends the lock spans the whole
 * `operation` (typically a read-modify-write); on non-filesystem backends the
 * operation runs directly (single-process; no cross-process surface).
 *
 * THROWS {@link CrossProcessLockError} if the lock cannot be acquired within the
 * bounded timeout (another process is holding it, OR a crashed holder left a stale
 * lockfile). There is NO auto-stale-break (see the module header): a contended
 * acquire fails CLOSED with a manual-`rm` hint rather than risk the read-then-
 * unlink double-acquire race. The lockfile is ALWAYS removed in a `finally` once
 * held, even if `operation` throws, so a thrown operation never leaves a stale
 * lock for this process.
 */
export async function withCrossProcessLock<T>(
  storage: StorageBackend,
  namespace: string,
  lockFileName: string,
  operation: (lease: CrossProcessLockLease) => Promise<T>,
  options: CrossProcessLockOptions = {},
): Promise<T> {
  const explicit = asNamespaceLockCapabilities(storage);
  if (explicit) {
    return explicit.withNamespaceLock(namespace, lockFileName, operation, options);
  }
  const capabilities = asFilesystemCapabilities(storage);
  if (!capabilities) return operation(stableLease());
  const dir = capabilities.namespacePath(namespace);
  return withPathLock(dir, lockFileName, operation, options);
}

/** Custody-grade variant: an omitted lock capability is always a hard failure. */
export async function withRequiredCrossProcessLock<T>(
  storage: StorageBackend,
  namespace: string,
  lockFileName: string,
  operation: (lease: CrossProcessLockLease) => Promise<T>,
  options: CrossProcessLockOptions = {},
): Promise<T> {
  const explicit = asNamespaceLockCapabilities(storage);
  if (explicit) {
    return explicit.withNamespaceLock(namespace, lockFileName, operation, options);
  }
  throw new CrossProcessLockError(
    "storage backend does not expose the required namespace-lock capability; " +
      "use a backend or decorator that explicitly implements withNamespaceLock",
    "capability",
  );
}

// Shared by Exit owners and the private SDW admission mint; one lock domain.
// Must match the re-exports in exit-import-journal.ts and exit/bundle.ts.
export const EXIT_IMPORT_JOURNAL_NAMESPACE = "_exit_import_journal";
export const EXIT_ADMISSION_LOCK_FILE = "admission.lock";
/**
 * Bounded wait before an admission-lock contention fails closed. This
 * bounds how long a CONTENDER waits to acquire, not how long the holder
 * may run - the holder keeps the lock for its whole operation; a caller
 * that cannot acquire within this window fails closed rather than waiting
 * indefinitely on a live or crashed holder.
 */
export const EXIT_ADMISSION_LOCK_TIMEOUT_MS = 10_000; // ten seconds to acquire, never holder expiry

/**
 * HIGH-B (Codex gate, 2026-08-22): the SAME contention error a caller sees
 * from withCrossProcessLock/withPathLock, reworded to name the exit-import
 * writer guard's own remediation instead of a generic manual-`rm` hint -
 * for lock names where the holder set is exactly {import, rotate, resume,
 * recovery, memory_migration} and the fix is the same "run `sanctuary exit recover` (F1,
 * Exit V2 D1 operator finding, 2026-08-23), or inspect before removing"
 * text those callers already use elsewhere. Not a
 * different lock mechanism; a different message on the SAME
 * CrossProcessLockError shape, thrown from the SAME no-auto-break path.
 */
export class ExitAdmissionLockError extends Error {
  readonly reason = "storage_busy" as const;
  constructor(message: string) {
    super(message);
    this.name = "ExitAdmissionLockError";
  }
}

/**
 * Lower-level path-keyed variant of {@link withCrossProcessLock}: serialize
 * `operation` under an O_EXCL lockfile at `<lockDir>/<lockFileName>`, with the
 * SAME discipline as the storage-backed helper -- bounded wait, NO
 * auto-stale-break (fail CLOSED with a manual-`rm` hint on sustained
 * contention), and an always-`rm` `finally` release. Use this directly when
 * the critical section is keyed on a plain filesystem directory rather than a
 * StateStore namespace (for example the file-grant grant-tree root, whose
 * fortress-level ACE lifecycle must serialize a concurrent mint against a
 * concurrent revoke for the SAME agent uid). `lockDir` is created
 * `recursive`/`0700` before the acquire; a caller that needs to DEGRADE when
 * the directory cannot exist (unit rigs, unreal paths) should guard the call
 * and run `operation` directly on failure -- this helper itself always
 * attempts the lock.
 */
export async function withPathLock<T>(
  lockDir: string,
  lockFileName: string,
  operation: (lease: CrossProcessLockLease) => Promise<T>,
  options: CrossProcessLockOptions = {},
): Promise<T> {
  if (options.kernelBacked === true) {
    return withKernelPathLock(lockDir, lockFileName, operation, options);
  }
  const timeoutMs = options.timeoutMs ?? CROSS_PROCESS_LOCK_TIMEOUT_MS;
  const retryMs = options.retryMs ?? CROSS_PROCESS_LOCK_RETRY_MS;
  await mkdir(lockDir, { recursive: true, mode: 0o700 });
  const lockPath = join(lockDir, lockFileName);
  const started = Date.now();
  let contentions = 0;

  for (;;) {
    assertLockWaitNotAborted(options.abortSignal, lockPath);
    try {
      const handle = await open(lockPath, "wx", 0o600);
      if (options.abortSignal?.aborted === true) {
        // The lockfile has become visible, so an abort after O_EXCL acquire must
        // remove it before refusing or every later bridge writer would see a
        // stale holder created by this process.
        await closeAndRemoveAbortedPathLock(handle, lockPath);
        assertLockWaitNotAborted(options.abortSignal, lockPath);
      }
      // MEDIUM (Codex gate, 2026-08-22 / 2026-08-23): the O_EXCL create
      // SUCCEEDED at this point, so this process (uniquely) owns the lock
      // file - a failure writing/syncing its metadata, OR a failure in
      // handle.close() itself (even after a clean write/sync), is NOT a
      // contention signal (that is the outer catch's EEXIST branch) and
      // must not leave an empty or orphaned lock file wedging every
      // future acquire. Both stages are tried independently (never a bare
      // try/finally around close, which would let a close() throw
      // silently discard an earlier write/sync error) so the unlink runs
      // whichever stage failed, and BOTH errors are preserved in the
      // thrown message when both occur.
      //
      // COOPERATIVE-OWNER ASSUMPTION: the unlink below trusts that nothing
      // else has replaced this exact path between this process's own
      // O_EXCL create and this cleanup - true here because O_EXCL makes
      // this process the unique owner of the path until it unlinks (this
      // module has no auto-stale-break, so no contender can have taken
      // over in between); a lock primitive that DID stale-break would need
      // a liveness re-check here before unlinking.
      let writeSyncErr: unknown;
      try {
        await handle.writeFile(
          JSON.stringify({
            pid: process.pid,
            acquired_at: new Date().toISOString(),
            ...options.metadata,
          }),
        );
        await handle.sync();
      } catch (err) {
        writeSyncErr = err;
      }
      let closeErr: unknown;
      try {
        await handle.close();
      } catch (err) {
        closeErr = err;
      }
      if (writeSyncErr !== undefined || closeErr !== undefined) {
        let unlinkErr: unknown;
        try {
          await rm(lockPath, { force: true });
        } catch (err) {
          unlinkErr = err;
        }
        const causes = [
          writeSyncErr !== undefined
            ? `metadata write/sync: ${errorMessage(writeSyncErr)}`
            : null,
          closeErr !== undefined ? `handle close: ${errorMessage(closeErr)}` : null,
        ].filter((cause): cause is string => cause !== null);
        throw new CrossProcessLockError(
          `cross-process lock (${lockPath}) was created but could not be ` +
            `finalized (${causes.join("; ")}), so the lock file was ` +
            (unlinkErr === undefined
              ? `removed rather than left stuck.`
              : `ALSO left behind - a follow-up removal attempt failed too ` +
                `(${errorMessage(unlinkErr)}); remove it manually: rm '${lockPath}'.`),
        );
      }
      break;
    } catch (err) {
      // The finalize branch above (write/sync/close) already unlinked its
      // own orphan and threw a fully-formed CrossProcessLockError - pass
      // it straight through instead of re-wrapping it a second time.
      if (err instanceof CrossProcessLockError) throw err;
      const code =
        err instanceof Error && "code" in err
          ? String((err as NodeJS.ErrnoException).code)
          : "";
      if (code !== "EEXIST") {
        throw new CrossProcessLockError(
          `cross-process lock could not be acquired (${lockPath}): ${errorMessage(err)}`,
        );
      }
      // Held (by a live process OR a crashed holder). We do NOT auto-break: a
      // read-then-unlink stale-break is a TOCTOU double-acquire (see module
      // header). Wait out the bounded budget, then fail CLOSED with a recovery
      // hint. A genuinely-dead holder is cleared by a one-time operator `rm`.
      contentions += 1;
      options.onContended?.(contentions);
      assertLockWaitNotAborted(options.abortSignal, lockPath);
      if (Date.now() - started >= timeoutMs) {
        throw new CrossProcessLockError(
          `cross-process lock ${lockPath} held >${timeoutMs}ms; refusing to proceed ` +
            `concurrently. Never remove this lock while a holder may still be alive; ` +
            `some ceremonies hold it for minutes. If no other Sanctuary process is ` +
            `running, a prior holder ` +
            `crashed while holding it; clear it with: rm '${lockPath}'`,
          "contention",
        );
      }
      await sleepLockRetry(retryMs, options.abortSignal, lockPath);
    }
  }

  try {
    return await operation(stableLease());
  } finally {
    await rm(lockPath, { force: true });
  }
}

function assertLockWaitNotAborted(signal: AbortSignal | undefined, lockPath: string): void {
  if (signal?.aborted !== true) return;
  throw new CrossProcessLockError(
    `cross-process lock wait aborted before acquiring ${lockPath}`,
    "operation_aborted",
  );
}

async function closeAndRemoveAbortedPathLock(
  handle: Awaited<ReturnType<typeof open>>,
  lockPath: string,
): Promise<void> {
  let closeErr: unknown;
  try {
    await handle.close();
  } catch (err) {
    closeErr = err;
  }
  let unlinkErr: unknown;
  try {
    await rm(lockPath, { force: true });
  } catch (err) {
    unlinkErr = err;
  }
  if (closeErr !== undefined || unlinkErr !== undefined) {
    throw new CrossProcessLockError(
      `cross-process lock wait aborted after acquiring ${lockPath}, but cleanup failed ` +
        `(close: ${closeErr === undefined ? "ok" : errorMessage(closeErr)}; ` +
        `remove: ${unlinkErr === undefined ? "ok" : errorMessage(unlinkErr)})`,
      "operation_aborted",
    );
  }
}

/** A retry pause never outlasts the wait the caller allowed, however long its retry interval is. */
function retryWithinBudget(retryMs: number, remainingMs: number): number {
  // Timers drop the fraction and can wake up to a millisecond early. The last pause must end past the deadline,
  // or one more attempt starts in the gap and replaces the reason the caller is owed.
  return Math.max(0, Math.min(retryMs, Math.ceil(remainingMs) + 1));
}

async function sleepLockRetry(
  ms: number,
  signal: AbortSignal | undefined,
  lockPath: string,
): Promise<void> {
  if (signal === undefined) {
    await sleep(ms);
    return;
  }
  assertLockWaitNotAborted(signal, lockPath);
  let timer: NodeJS.Timeout | undefined;
  let abort: (() => void) | undefined;
  try {
    await new Promise<void>((resolve, reject) => {
      timer = setTimeout(resolve, ms);
      abort = () => reject(new CrossProcessLockError(
        `cross-process lock wait aborted before acquiring ${lockPath}`,
        "operation_aborted",
      ));
      signal.addEventListener("abort", abort, { once: true });
    });
  } finally {
    if (timer !== undefined) clearTimeout(timer);
    if (abort !== undefined) signal.removeEventListener("abort", abort);
  }
  assertLockWaitNotAborted(signal, lockPath);
}

interface KernelDirectoryIdentity {
  dev: string;
  ino: string;
}

interface AcquiredKernelLock {
  server: NetServer;
  socketPath: string;
  socketIdentity: Readonly<BigIntStats> | undefined;
  state: KernelListenerState;
  secured: boolean;
  runtimeIdentity: Readonly<KernelDirectoryIdentity>;
  ancestors: ReadonlyArray<{ path: string; dev: bigint; ino: bigint }>;
  reservation: symbol;
  registry: KernelListenerRegistry;
  refunded: boolean;
  disposal: Promise<void> | undefined;
  failure: CrossProcessLockError | undefined;
  reaperScaffoldPath: string;
  host: NodeJS.Platform;
  testHelper?: ChildProcessWithoutNullStreams;
  testHelperClosed: Promise<void>;
}

// Six families: serialized quota, lifetime reader, first-use claim, custody recovery,
// exclusive barrier and transient probe. Policy headroom 8 covers up to one transient
// probe per concurrently acquiring family; 2^ceil(log2(6 * 8)) = 64, with 16 spare.
// Must match the derivation assertion in test/storage/lock-teardown-ownership.test.ts.
/** Process lifetime listener budget; new kernel acquisitions refuse when occupied. */
export const MAX_RETAINED_KERNEL_LOCK_LISTENERS = 64;
const KERNEL_LISTENER_REGISTRY = Symbol.for("sanctuary.default-kernel-lock-retention.v1");
const KERNEL_LISTENER_REGISTRY_VERSION = 1; // Version one of the shared main-isolate schema.
const KERNEL_LISTENER_LIMIT_MESSAGE = "Kernel lock retention limit reached; restart this process after outstanding work settles.";
type KernelListenerState = "never_bound" | "bound_identity_unknown" | "bound_identity_validated" | "retained" | "closing" | "closed";
interface KernelListenerRegistry {
  version: typeof KERNEL_LISTENER_REGISTRY_VERSION;
  records: Map<symbol, AcquiredKernelLock>;
  guardInstalled: boolean;
  diagnosticAttempted: boolean;
}

function kernelListenerRegistry(): KernelListenerRegistry {
  const shared = globalThis as typeof globalThis & { [KERNEL_LISTENER_REGISTRY]?: unknown };
  if (!Object.prototype.hasOwnProperty.call(shared, KERNEL_LISTENER_REGISTRY)) {
    shared[KERNEL_LISTENER_REGISTRY] = {
      version: KERNEL_LISTENER_REGISTRY_VERSION, records: new Map(),
      guardInstalled: false, diagnosticAttempted: false,
    };
  }
  const value = shared[KERNEL_LISTENER_REGISTRY] as Partial<KernelListenerRegistry> | null;
  // A malformed shared registry cannot be replaced without abandoning another copy's protection.
  if (!value || value.version !== KERNEL_LISTENER_REGISTRY_VERSION || !(value.records instanceof Map) ||
      typeof value.guardInstalled !== "boolean" || typeof value.diagnosticAttempted !== "boolean") {
    throw new CrossProcessLockError("Kernel lock retention registry is invalid; restart this process.", "poisoned");
  }
  return value as KernelListenerRegistry;
}

function assertKernelListenerCapacity(): KernelListenerRegistry {
  const registry = kernelListenerRegistry();
  // Refuse admission instead of exiting so outstanding operations can finish their cleanup.
  if (registry.records.size >= MAX_RETAINED_KERNEL_LOCK_LISTENERS) {
    let cause: unknown;
    if (!registry.diagnosticAttempted) {
      registry.diagnosticAttempted = true;
      try { writeSync(2, `${KERNEL_LISTENER_LIMIT_MESSAGE}\n`); } catch (error) { cause = error; }
    }
    throw new CrossProcessLockError(KERNEL_LISTENER_LIMIT_MESSAGE, "poisoned", { cause });
  }
  return registry;
}

function refundKernelListener(record: AcquiredKernelLock): void {
  if (record.refunded) return;
  record.refunded = true;
  record.registry.records.delete(record.reservation);
}

function retainKernelListener(record: AcquiredKernelLock, error: CrossProcessLockError): CrossProcessLockError {
  if (record.failure) return record.failure;
  record.failure = error;
  record.state = "retained";
  // Retention never evicts or expires: every retained listener still owes unsafe pathname cleanup.
  if (!record.registry.guardInstalled) {
    // The guard must be synchronous before unref and permanent because any later drain can close retained listeners.
    process.once("beforeExit", code => process.exit(code));
    record.registry.guardInstalled = true;
  }
  record.server.unref();
  return error;
}

function captureKernelAncestors(runtimeDir: string): Array<{ path: string; dev: bigint; ino: bigint }> {
  const parent = realpathSync(dirname(runtimeDir));
  const result: Array<{ path: string; dev: bigint; ino: bigint }> = [];
  for (let path = parent; ; path = dirname(path)) {
    const stats = lstatSync(path, { bigint: true });
    assertSafeCustodyAncestor(path, stats, process.getuid!(), process.getgid?.() ?? -1);
    result.push({ path, dev: stats.dev, ino: stats.ino });
    if (dirname(path) === path) break;
  }
  return result;
}

function assertKernelListenerCoordinates(record: AcquiredKernelLock): void {
  try {
    for (const ancestor of record.ancestors) {
      const stats = lstatSync(ancestor.path, { bigint: true });
      assertSafeCustodyAncestor(ancestor.path, stats, process.getuid!(), process.getgid?.() ?? -1);
      if (stats.dev !== ancestor.dev || stats.ino !== ancestor.ino) throw new Error("runtime ancestor changed");
    }
    const current = lstatSync(dirname(record.socketPath), { bigint: true });
    if (!current.isDirectory() || current.isSymbolicLink() || Number(current.uid) !== process.getuid?.() ||
        (Number(current.mode) & 0o077) !== 0 ||
        String(current.dev) !== record.runtimeIdentity.dev || String(current.ino) !== record.runtimeIdentity.ino) {
      throw new Error("runtime directory changed");
    }
  } catch (cause) {
    throw new CrossProcessLockError("custody lock runtime ancestry changed during ownership validation", "scaffold-integrity", { cause });
  }
}

function prepareKernelListener(
  socketPath: string, runtimeIdentity: KernelDirectoryIdentity,
  reaperScaffoldPath: string, host: NodeJS.Platform,
): AcquiredKernelLock {
  const registry = assertKernelListenerCapacity();
  const ancestors = captureKernelAncestors(dirname(socketPath));
  const record: AcquiredKernelLock = {
    server: createServer(socket => socket.destroy()), socketPath, socketIdentity: undefined,
    state: "never_bound", secured: false, runtimeIdentity, ancestors,
    reservation: Symbol(), registry, refunded: false, disposal: undefined, failure: undefined,
    reaperScaffoldPath, host, testHelperClosed: Promise.resolve(),
  };
  // Synchronous reservation covers the pending bind as well as every live, closing or retained listener.
  registry.records.set(record.reservation, record);
  return record;
}

function kernelListenerOwnershipError(record: AcquiredKernelLock): CrossProcessLockError | undefined {
  let stats: BigIntStats;
  try { stats = lstatSync(record.socketPath, { bigint: true }); }
  catch (cause) {
    return errorCode(cause) === "ENOENT"
      ? new CrossProcessLockError(`custody lock socket changed before release (${record.socketPath})`, "holder-lost", { cause })
      : new CrossProcessLockError("custody lock socket ownership could not be inspected", "io", { cause });
  }
  if (!record.server.listening || !record.socketIdentity ||
      stats.dev !== record.socketIdentity.dev || stats.ino !== record.socketIdentity.ino) {
    return new CrossProcessLockError(`custody lock socket changed before release (${record.socketPath})`, "holder-lost");
  }
  try {
    if (record.secured) {
      assertOwnedSocket(record.socketPath, stats);
      // A secured listener keeps the owner read/write mode that authorized admission and cleanup.
      if ((Number(stats.mode) & 0o777) !== 0o600) throw new Error("secured socket mode changed");
    }
    // Before securing, the immutable bind-time mode and uid are the authority for safe cleanup.
    else if (!stats.isSocket() || stats.isSymbolicLink() || stats.uid !== record.socketIdentity.uid || stats.mode !== record.socketIdentity.mode) {
      throw new Error("unsecured socket shape changed");
    }
  } catch (cause) { return new CrossProcessLockError("custody lock socket shape changed", "io", { cause }); }
  return undefined;
}

function assertKernelListenerAdmission(record: AcquiredKernelLock): void {
  assertKernelListenerCoordinates(record);
  const error = kernelListenerOwnershipError(record);
  if (error) throw error;
}

function secureKernelListener(record: AcquiredKernelLock): void {
  // Fresh synchronous ownership prevents chmod from being applied using a stale bind observation.
  assertKernelListenerAdmission(record);
  chmodSync(record.socketPath, 0o600);
  record.secured = true;
  assertKernelListenerAdmission(record);
}

interface MasterBarrierCoordinates {
  readonly host: NodeJS.Platform;
  readonly lockIdentity: string;
  readonly lockDir: string;
  readonly lockDirectoryIdentity: KernelDirectoryIdentity;
  readonly runtimeDir: string;
  readonly runtimeIdentity: KernelDirectoryIdentity;
  readonly exclusiveSocketPath: string;
  readonly exclusiveReaperScaffoldPath: string;
  readonly readerSocketPrefix: string;
  readonly readerReaperScaffoldPath: string;
}

function assertAcquiredKernelLockHeld(acquired: AcquiredKernelLock): void {
  if (acquired.failure) throw acquired.failure;
  const error = kernelListenerOwnershipError(acquired);
  // Held checks protect loss in the same stack while preserving the existing per-write identity/shape cost.
  if (error) throw retainKernelListener(acquired, error);
}

async function resolveMasterBarrierCoordinates(
  storage: StorageBackend,
  namespace: string,
  barrierName: string,
  host: NodeJS.Platform,
  getuid: () => number | undefined = process.getuid?.bind(process) ??
    (() => undefined),
): Promise<MasterBarrierCoordinates | null> {
  const capabilities = asFilesystemCapabilities(storage);
  if (!capabilities) return null;
  if (!kernelBackedCrossProcessLockPlatformSupported(host)) {
    throw new CrossProcessLockError(
      `master-rotation barrier is unavailable: unsupported host platform ${host}`,
      "capability",
    );
  }
  assertKernelListenerCapacity();
  const lockDir = capabilities.namespacePath(namespace);
  await mkdir(lockDir, { recursive: true, mode: 0o700 });
  await assertLocalLockFilesystem(lockDir, host);
  const handle = await open(lockDir, "r");
  let directoryIdentity: KernelDirectoryIdentity;
  try {
    const stats = await handle.stat({ bigint: true });
    const uid = getuid();
    // The rotation barrier is a per-invoker uid-owned lock directory. A uid
    // mismatch (a root daemon or `sudo` verb against an operator-owned
    // fortress) or looser-than-0700 perms means we cannot provide the
    // write-coordination guarantee here. Each throws a remediation-bearing
    // `capability` error so `acquireMasterWriteBarrier` can degrade a READ
    // path (and only a read path) instead of surfacing an opaque failure.
    if (uid === undefined) {
      throw new CrossProcessLockError(
        `master-rotation barrier is unavailable: this runtime does not expose a ` +
          `Unix process owner identity (${lockDir})`,
        "capability",
      );
    }
    // The _meta owner rule must match assertAuditWriterAuthority in operational/audit-log.ts.
    if (Number(stats.uid) !== uid) {
      // Changing operator-path ownership requires the trusted operator account; this mismatch stays environmental.
      throw new CrossProcessLockError(
        `master-rotation barrier directory ${lockDir} is owned by uid ${Number(stats.uid)}, ` +
          `not the invoking uid ${uid}. This happens when a root daemon or a ` +
          `\`sudo\` verb opens an operator-owned fortress. Run the fortress verb as ` +
          `its owner, or (for the launchd Castle Wall daemon) let it degrade to a ` +
          `read-only lease; a master-derived WRITE stays refused.`,
        "capability",
      );
    }
    if ((Number(stats.mode) & 0o077) !== 0) {
      // Weakening operator-owned permissions requires the trusted operator account; weaker permissions stay environmental.
      throw new CrossProcessLockError(
        `master-rotation barrier directory ${lockDir} must be mode 0700 (group/other ` +
          `bits set). Tighten it with \`chmod 700\` on the fortress \`state/_meta\` path, ` +
          `then retry.`,
        "capability",
      );
    }
    directoryIdentity = { dev: String(stats.dev), ino: String(stats.ino) };
  } finally {
    await handle.close();
  }
  const runtimeDir = await ensureKernelSocketRuntimeDirectory();
  await assertLocalLockFilesystem(runtimeDir, host);
  const runtimeStats = await lstat(runtimeDir, { bigint: true });
  const runtimeIdentity = {
    dev: String(runtimeStats.dev),
    ino: String(runtimeStats.ino),
  };
  // Residual identity bound: a reused directory identity can make rotation wait
  // on another live process's readers until that process exits; it never lets a
  // rotation proceed before every visible reader is drained.
  const lockIdentity = `${directoryIdentity.dev}:${directoryIdentity.ino}:${barrierName}`;
  const digest = createHash("sha256").update(lockIdentity).digest("hex");
  const scaffoldDigest = digest.slice(0, BARRIER_SCAFFOLD_DIGEST_HEX_CHARS);
  const readerDigest = digest.slice(0, BARRIER_READER_PREFIX_HEX_CHARS);
  const exclusiveSocketPath = join(runtimeDir, `${scaffoldDigest}.sock`);
  const exclusiveReaperScaffoldName = `${scaffoldDigest}.reaper`;
  const readerReaperScaffoldName = `${scaffoldDigest}.reader-reaper`;
  await ensureInertLockScaffold(runtimeDir, exclusiveReaperScaffoldName);
  await ensureInertLockScaffold(runtimeDir, readerReaperScaffoldName);
  await sweepUnusedBarrierScaffolds(runtimeDir, scaffoldDigest, host).catch(() => {
    // A failed sweep of other identities must not block admission: this identity's scaffolds were validated above and are excluded from the sweep.
  });
  return {
    host,
    lockIdentity,
    lockDir,
    lockDirectoryIdentity: directoryIdentity,
    runtimeDir,
    runtimeIdentity,
    exclusiveSocketPath,
    exclusiveReaperScaffoldPath: join(runtimeDir, exclusiveReaperScaffoldName),
    readerSocketPrefix: `${readerDigest}.reader-`,
    readerReaperScaffoldPath: join(runtimeDir, readerReaperScaffoldName),
  };
}

function assertMasterBarrierCoordinatesHeld(
  coordinates: MasterBarrierCoordinates,
): void {
  let lockDirectory: BigIntStats;
  let runtimeDirectory: BigIntStats;
  try {
    lockDirectory = lstatSync(coordinates.lockDir, { bigint: true });
    runtimeDirectory = lstatSync(coordinates.runtimeDir, { bigint: true });
  } catch {
    throw new CrossProcessLockError(
      "master-rotation barrier directory identity was lost",
      "holder-lost",
    );
  }
  if (
    String(lockDirectory.dev) !== coordinates.lockDirectoryIdentity.dev
    || String(lockDirectory.ino) !== coordinates.lockDirectoryIdentity.ino
    || String(runtimeDirectory.dev) !== coordinates.runtimeIdentity.dev
    || String(runtimeDirectory.ino) !== coordinates.runtimeIdentity.ino
  ) {
    throw new CrossProcessLockError(
      "master-rotation barrier directory identity changed while held",
      "holder-lost",
    );
  }
}

/** Permanent form of state_UNKNOWN: thrown only once the caller's own wait budget is spent. */
function unknownRotatorRefusal(path: string): CrossProcessLockError {
  return new CrossProcessLockError(
    `master-rotation barrier liveness is indeterminate (${path})`,
    "io",
    { diagnosticReason: "probe-unknown" },
  );
}

async function observeExclusiveMasterBarrier(
  coordinates: MasterBarrierCoordinates,
): Promise<"state_ABSENT" | "state_HELD" | "state_UNSETTLED" | "state_UNKNOWN" | "state_SLOW"> {
  const initial = await lstat(coordinates.exclusiveSocketPath, { bigint: true })
    .catch((error) => {
      if (errorCode(error) === "ENOENT") return null;
      throw error;
    });
  if (initial === null) return "state_ABSENT";
  const observed = await settleOwnedSocketPermissions(
    coordinates.exclusiveSocketPath,
    initial,
  );
  if (observed === null) return "state_ABSENT";
  // A rotator between bind and chmod already holds the barrier; never admit a writer past it.
  if (observed === "state_UNSETTLED") return "state_UNSETTLED";
  const probe = await probeSocketOwner(coordinates.exclusiveSocketPath);
  if (probe === "live") return "state_HELD";
  // A rotator closing its socket during the probe can look like this. It is never authority to pass; the caller looks again.
  if (probe === "unknown") return "state_UNKNOWN";
  const outcome = await reapStaleSocketWithSerializedAuthority(
    coordinates.exclusiveSocketPath,
    { dev: String(observed.dev), ino: String(observed.ino) },
    coordinates.exclusiveReaperScaffoldPath,
    coordinates.host,
  );
  if (outcome === "state_SLOW") return "state_SLOW";
  return outcome === "reaped" ? "state_ABSENT" : "state_HELD";
}

function inertMasterWriteBarrierLease(): MasterWriteBarrierLease {
  const controller = new AbortController();
  let released = false;
  return {
    signal: controller.signal,
    filesystemBacked: false,
    assertSessionHeld: () => {
      if (released) {
        throw new CrossProcessLockError(
          "master write session was already released",
          "holder-lost",
        );
      }
    },
    assertHeld: () => {
      if (released) {
        throw new CrossProcessLockError(
          "master write session was already released",
          "holder-lost",
        );
      }
    },
    release: async () => {
      if (released) return;
      released = true;
      controller.abort();
    },
  };
}

function readOnlyUnsupportedMasterBarrierLease(
  storage: StorageBackend,
  host: NodeJS.Platform,
  writeRefusalMessage?: string,
): MasterWriteBarrierLease {
  const controller = new AbortController();
  let released = false;
  // Default message covers the platform-unsupported (Windows) case; the
  // environmental-degrade path (S5/S5b: non-owner uid, non-local fs, looser
  // perms) supplies a cause-specific remediation so the write refusal names
  // exactly why the barrier could not be taken.
  const refusal =
    writeRefusalMessage ??
    `master-derived filesystem mutation is unavailable on ${host}: ` +
      "no reviewed crash-recoverable rotation barrier exists on this platform";
  const lease: MasterWriteBarrierLease = {
    signal: controller.signal,
    filesystemBacked: true,
    assertSessionHeld: () => {
      if (released) {
        throw new CrossProcessLockError(
          "master read session was already released",
          "holder-lost",
        );
      }
    },
    // A read/export unlock only ever calls assertSessionHeld, so it proceeds;
    // the FIRST master-derived raw write reaches assertHeld and fails closed.
    // This is the invariant that keeps the degraded lease read-only: reads
    // open, writes refuse (AGENTS MUST-NEVER 5, never silently degrade).
    assertHeld: () => {
      lease.assertSessionHeld();
      throw new CrossProcessLockError(refusal, "capability");
    },
    release: async () => {
      if (released) return;
      released = true;
      controller.abort();
      unregisterMasterWriteBarrier(storage, lease);
    },
  };
  return lease;
}

/**
 * Acquire a process-owned shared reader before a filesystem master is
 * unlocked. The absent-gate -> bind-reader -> absent-gate handshake closes the
 * admission race with an exclusive rotator: once the exclusive gate binds,
 * every later reader backs out before receiving key material, while the
 * rotator drains every reader that was admitted earlier.
 */
export async function acquireMasterWriteBarrier(
  storage: StorageBackend,
  namespace: string,
  barrierName: string,
  options: MasterWriteBarrierOptions = {},
): Promise<MasterWriteBarrierLease> {
  const host = options.__testPlatform ?? platform();
  const filesystem = asFilesystemCapabilities(storage);
  if (filesystem && !kernelBackedCrossProcessLockPlatformSupported(host)) {
    // Preserve authenticated read/export on platforms without custody
    // mutation support (notably Windows), while making every subsequent raw
    // write on this backend fail closed. Rotation itself remains unavailable.
    const readOnly = readOnlyUnsupportedMasterBarrierLease(storage, host);
    registerMasterWriteBarrier(storage, readOnly);
    return readOnly;
  }
  let coordinates: MasterBarrierCoordinates | null;
  try {
    coordinates = await resolveMasterBarrierCoordinates(
      storage,
      namespace,
      barrierName,
      host,
      options.__testGetuid,
    );
  } catch (error) {
    // Environmental capability loss (non-owner uid / non-local fs / looser
    // perms): degrade per the caller's declared intent rather than bricking a
    // path that opened before the barrier existed (S5/S5b). Any other error
    // still throws. A malformed or substituted scaffold is evidence of tampering,
    // so scaffold-integrity must refuse the process rather than degrade.
    // Permission/owner changes need the operator account, trusted in Sanctuary's
    // separate-agent-account model; those environmental capability errors still degrade.
    if (
      error instanceof CrossProcessLockError &&
      error.kind === "capability" &&
      options.degradeOnEnvironmentalLoss !== undefined
    ) {
      if (options.degradeOnEnvironmentalLoss === "inert") {
        // Pre-barrier behavior: unregistered, so assertStorageMasterWriteBarrierHeld
        // finds no registry entry and permits raw writes exactly as before.
        return inertMasterWriteBarrierLease();
      }
      const readOnly = readOnlyUnsupportedMasterBarrierLease(
        storage,
        host,
        error.message,
      );
      registerMasterWriteBarrier(storage, readOnly);
      return readOnly;
    }
    throw error;
  }
  if (coordinates === null) return inertMasterWriteBarrierLease();
  const timeoutMs = options.timeoutMs ?? CROSS_PROCESS_LOCK_TIMEOUT_MS;
  const retryMs = options.retryMs ?? CROSS_PROCESS_LOCK_RETRY_MS;
  const afterContention = options.__testAfterSharedBarrierContention;
  const started = Date.now();
  for (;;) {
    const beforeBind = await observeExclusiveMasterBarrier(coordinates);
    if (beforeBind !== "state_ABSENT") {
      if (afterContention !== undefined) await afterContention();
      if (Date.now() - started >= timeoutMs) {
        if (beforeBind === "state_UNSETTLED") throw unsettledSocketRefusal(coordinates.exclusiveSocketPath);
        if (beforeBind === "state_UNKNOWN") throw unknownRotatorRefusal(coordinates.exclusiveSocketPath);
        if (beforeBind === "state_SLOW") throw slowReaperRefusal();
        throw new CrossProcessLockError(
          `master rotation barrier remained exclusive for ${timeoutMs}ms`,
          "contention",
        );
      }
      await sleep(retryWithinBudget(retryMs, timeoutMs - (Date.now() - started)));
      continue;
    }
    const readerSocketPath = join(
      coordinates.runtimeDir,
      `${coordinates.readerSocketPrefix}${randomBytes(12).toString("hex")}.sock`,
    );
    if (Buffer.byteLength(readerSocketPath) > KERNEL_SOCKET_PATH_MAX_BYTES) {
      throw new CrossProcessLockError(
        `master write barrier socket path exceeds ${KERNEL_SOCKET_PATH_MAX_BYTES} bytes`,
        "capability",
      );
    }
    const acquired = prepareKernelListener(readerSocketPath, coordinates.runtimeIdentity,
      coordinates.readerReaperScaffoldPath, host);
    const server = acquired.server;
    let admittedLease: MasterWriteBarrierLease | undefined;
    try {
      await listenOnSocket(acquired);
      secureKernelListener(acquired);
      const afterBind = await observeExclusiveMasterBarrier(coordinates);
      if (afterBind !== "state_ABSENT") {
        await releaseKernelLock(acquired, options.__testReleaseTimeoutMs);
        if (afterContention !== undefined) await afterContention();
        if (Date.now() - started >= timeoutMs) {
          if (afterBind === "state_UNSETTLED") throw unsettledSocketRefusal(coordinates.exclusiveSocketPath);
          if (afterBind === "state_UNKNOWN") throw unknownRotatorRefusal(coordinates.exclusiveSocketPath);
          if (afterBind === "state_SLOW") throw slowReaperRefusal();
          throw new CrossProcessLockError(
            `master rotation barrier remained exclusive for ${timeoutMs}ms`,
            "contention",
          );
        }
        await sleep(retryWithinBudget(retryMs, timeoutMs - (Date.now() - started)));
        continue;
      }
      assertKernelListenerAdmission(acquired);
      server.unref();
      const controller = new AbortController();
      let released = false;
      let closeFinished = false;
      let closePromise: Promise<void> | undefined;
      const held = acquired;
      const lease: MasterWriteBarrierLease = {
        signal: controller.signal,
        filesystemBacked: true,
        socketPath: held.socketPath,
        assertSessionHeld: () => {
          if (released) {
            throw new CrossProcessLockError(
              "master write barrier was released before the final write",
              "holder-lost",
            );
          }
          assertAcquiredKernelLockHeld(held);
          assertMasterBarrierCoordinatesHeld(coordinates);
        },
        assertHeld: () => {
          lease.assertSessionHeld();
        },
        release: async () => {
          if (!released) {
            // INVARIANT (shared reader release): claim release, abort waiters,
            // and unregister before closing the socket so any same-process
            // master-derived write after release fails closed even while the
            // kernel close is still draining.
            released = true;
            controller.abort();
            unregisterMasterWriteBarrier(storage, lease);
          }
          if (closeFinished) return;
          if (closePromise === undefined) {
            closePromise = releaseKernelLock(held, options.__testReleaseTimeoutMs)
              .then(() => {
                closeFinished = true;
              });
          }
          await closePromise;
        },
      };
      options.__testAfterSharedSocketAcquired?.(readerSocketPath);
      registerMasterWriteBarrier(storage, lease);
      admittedLease = lease;
      // Round-2 (unbounded lock-dir growth): rotations are rare, so crashed
      // readers would otherwise leave sockets in the shared runtime dir forever.
      // Amortize cleanup on the acquire path: a bounded, best-effort reap of dead
      // reader sockets, triggered only once accumulation is visible. Never fails
      // the acquisition and never touches our own just-admitted socket.
      await evictStaleBarrierReaders(coordinates, readerSocketPath).catch(
        () => undefined,
      );
      assertKernelListenerAdmission(acquired);
      assertMasterBarrierCoordinatesHeld(coordinates);
      return lease;
    } catch (error) {
      if (admittedLease) {
        try { await admittedLease.release(); }
        catch (disposalError) {
          // eslint-disable-next-line preserve-caught-error -- intentional: the admission failure is the cause; the disposal error is carried in errors[]
          if (disposalError !== error) throw new AggregateError([error, disposalError], "reader admission and disposal failed", { cause: error });
        }
        throw error;
      }
      await rejectAfterKernelDisposal(acquired, error);
    }
  }
}

async function sweepUnusedBarrierScaffolds(
  runtimeDir: string,
  activeScaffoldDigest: string,
  host: NodeJS.Platform,
  options: { helperScript?: string } = {},
): Promise<void> {
  const now = Date.now();
  const passStarted = now;
  const lastSweep = lastUnusedBarrierSweepByDigest.get(activeScaffoldDigest) ?? 0;
  if (now - lastSweep < UNUSED_BARRIER_SCAFFOLD_SWEEP_INTERVAL_MS) return;
  if (lastUnusedBarrierSweepByDigest.size > MAX_BARRIER_READER_SOCKETS) {
    // The throttle map is an in-process cache only; clearing it at the same
    // ceiling as the runtime dir preserves a hard memory bound without changing
    // any on-disk authority decision.
    lastUnusedBarrierSweepByDigest.clear();
  }
  let completed = false;
  try {
    const names = await readdir(runtimeDir);
    if (names.length > UNUSED_BARRIER_SCAFFOLD_READDIR_ENTRY_CAP) {
      completed = true;
      return;
    }
    const nameSet = new Set(names);
    const scaffoldDigests = new Set<string>();
    const exclusiveSocketDigests = new Set<string>();
    const readerSocketDigests = new Set<string>();
    for (const name of names) {
      if (BARRIER_REAPER_SCAFFOLD_PATTERN.test(name)) {
        scaffoldDigests.add(name.slice(0, BARRIER_SCAFFOLD_DIGEST_HEX_CHARS));
        continue;
      }
      if (name.endsWith(".sock")) {
        const readerMarker = ".reader-";
        const readerMarkerAt = name.indexOf(readerMarker);
        if (readerMarkerAt === BARRIER_READER_PREFIX_HEX_CHARS) {
          readerSocketDigests.add(name.slice(0, BARRIER_READER_PREFIX_HEX_CHARS));
        } else if (
          name.length === BARRIER_SCAFFOLD_DIGEST_HEX_CHARS + ".sock".length
        ) {
          exclusiveSocketDigests.add(name.slice(0, BARRIER_SCAFFOLD_DIGEST_HEX_CHARS));
        }
      }
    }

    let helperSpawns = 0;
    for (const digest of scaffoldDigests) {
      if (helperSpawns >= UNUSED_BARRIER_SCAFFOLD_SWEEP_LIMIT) break;
      if (
        Date.now() - passStarted >= UNUSED_BARRIER_SCAFFOLD_SWEEP_PASS_TIMEOUT_MS
      ) {
        break;
      }
      if (digest === activeScaffoldDigest) continue;
      const readerDigest = digest.slice(0, BARRIER_READER_PREFIX_HEX_CHARS);
      const hasLiveEntry =
        exclusiveSocketDigests.has(digest) || readerSocketDigests.has(readerDigest);
      if (hasLiveEntry) continue;
      const hasExclusiveScaffold = nameSet.has(`${digest}.reaper`);
      const hasReaderScaffold = nameSet.has(`${digest}.reader-reaper`);
      if (!hasExclusiveScaffold || !hasReaderScaffold) {
        // DEBT(CUSTODY-SCAFFOLD-ACCUMULATION): a released custody digest can
        // leave one uid-owned 0600 empty `.reaper` scaffold; without the
        // reader-reaper sibling this barrier-pair sweep has no reader authority
        // to lock, so cleanup is intentionally deferred.
        continue;
      }
      const exclusiveScaffoldPath = join(runtimeDir, `${digest}.reaper`);
      const readerScaffoldPath = join(runtimeDir, `${digest}.reader-reaper`);
      const exclusiveSnapshot = await readSweepScaffoldSnapshot(exclusiveScaffoldPath)
        .catch(() => null);
      const readerSnapshot = await readSweepScaffoldSnapshot(readerScaffoldPath)
        .catch(() => null);
      if (exclusiveSnapshot === null || readerSnapshot === null) continue;
      if (
        now - exclusiveSnapshot.ctimeMs < UNUSED_BARRIER_SCAFFOLD_MIN_AGE_MS
        || now - readerSnapshot.ctimeMs < UNUSED_BARRIER_SCAFFOLD_MIN_AGE_MS
      ) {
        continue;
      }
      // INVARIANT (bounded runtime dir): every cleanup candidate is a complete
      // barrier pair; the parent validates stable secure inodes immediately
      // before spawning, and the helper then locks both reaper authorities in a
      // fixed order before unlinking.
      helperSpawns += 1;
      await sweepOneUnusedBarrierScaffold(runtimeDir, digest, host, {
        exclusiveSnapshot,
        readerSnapshot,
        ...(options.helperScript !== undefined
          ? { helperScript: options.helperScript }
          : {}),
      }).catch(() => 0);
    }
    completed = true;
  } finally {
    if (completed) {
      lastUnusedBarrierSweepByDigest.set(activeScaffoldDigest, Date.now());
    } else {
      lastUnusedBarrierSweepByDigest.delete(activeScaffoldDigest);
    }
  }
}

async function sweepOneUnusedBarrierScaffold(
  runtimeDir: string,
  digest: string,
  host: NodeJS.Platform,
  options: {
    exclusiveSnapshot: SweepScaffoldSnapshot;
    readerSnapshot: SweepScaffoldSnapshot;
    afterPreSpawnCheck?: () => Promise<void>;
    helperScript?: string;
  },
): Promise<number> {
  const script = options.helperScript ?? String.raw`
const fs=require('node:fs'); const path=require('node:path');
const [runtimeDir,digest,readerPrefix,minAgeRaw]=process.argv.slice(1);
const minAgeMs=Number(minAgeRaw); const now=Date.now();
function hasSocket(){
  for (const name of fs.readdirSync(runtimeDir)) {
    if (name === digest + '.sock') return true;
    if (name.startsWith(readerPrefix + '.reader-') && name.endsWith('.sock')) return true;
  }
  return false;
}
function oldEnough(name){
  const stat=fs.lstatSync(path.join(runtimeDir,name));
  return now - stat.ctimeMs >= minAgeMs;
}
const names=[digest + '.reaper', digest + '.reader-reaper'];
if (hasSocket()) process.exit(73);
try { if (!oldEnough(names[0])) process.exit(73); } catch { process.exit(73); }
try { if (!oldEnough(names[1])) process.exit(73); } catch { process.exit(73); }
if (hasSocket()) process.exit(73);
let removed=0;
for (const name of names) {
  try { fs.unlinkSync(path.join(runtimeDir,name)); removed++; }
  catch (error) { if (!error || error.code !== 'ENOENT') process.exit(74); }
}
process.stdout.write(String(removed));
`;
  const exclusiveScaffoldPath = join(runtimeDir, `${digest}.reaper`);
  const readerScaffoldPath = join(runtimeDir, `${digest}.reader-reaper`);
  const currentExclusive = await readSweepScaffoldSnapshot(exclusiveScaffoldPath);
  const currentReader = await readSweepScaffoldSnapshot(readerScaffoldPath);
  if (
    currentExclusive === null
    || currentReader === null
    || !sameSweepScaffoldSnapshot(currentExclusive, options.exclusiveSnapshot)
    || !sameSweepScaffoldSnapshot(currentReader, options.readerSnapshot)
    || Date.now() - currentExclusive.ctimeMs < UNUSED_BARRIER_SCAFFOLD_MIN_AGE_MS
    || Date.now() - currentReader.ctimeMs < UNUSED_BARRIER_SCAFFOLD_MIN_AGE_MS
  ) {
    return 0;
  }
  await options.afterPreSpawnCheck?.();
  const command = kernelReaperCommand(host);
  const commandArgs = host === "darwin"
    ? [
        "-k",
        "-t",
        "0",
        exclusiveScaffoldPath,
        command,
        "-k",
        "-t",
        "0",
        readerScaffoldPath,
        process.execPath,
        "-e",
        script,
        runtimeDir,
        digest,
        digest.slice(0, BARRIER_READER_PREFIX_HEX_CHARS),
        String(UNUSED_BARRIER_SCAFFOLD_MIN_AGE_MS),
      ]
    : [
        "-n",
        exclusiveScaffoldPath,
        command,
        "-n",
        readerScaffoldPath,
        process.execPath,
        "-e",
        script,
        runtimeDir,
        digest,
        digest.slice(0, BARRIER_READER_PREFIX_HEX_CHARS),
        String(UNUSED_BARRIER_SCAFFOLD_MIN_AGE_MS),
      ];
  return await new Promise<number>((resolve, reject) => {
    const child = spawnReaperLockTool(command, commandArgs, "unused-scaffold-lock", {
      stdio: ["ignore", "pipe", "ignore"],
      detached: true,
    });
    const killSweepGroup = (): void => {
      const pid = child.pid;
      if (pid === undefined) return;
      try {
        process.kill(-pid, "SIGKILL");
      } catch {
        try {
          child.kill("SIGKILL");
        } catch {
          // Already exited.
        }
      }
    };
    let stdout = "";
    const timer = setTimeout(() => {
      killSweepGroup();
      reject(new CrossProcessLockError("unused-scaffold sweep exceeded its bounded deadline", "io"));
    }, STALE_REAPER_TIMEOUT_MS);
    timer.unref?.();
    child.stdout.on("data", (chunk) => {
      if (stdout.length < 16) stdout += String(chunk).slice(0, 16 - stdout.length);
    });
    child.once("error", (error) => {
      clearTimeout(timer);
      reject(new CrossProcessLockError(`unused-scaffold sweep failed to start: ${errorMessage(error)}`, "capability"));
    });
    child.once("exit", (code) => {
      clearTimeout(timer);
      if (code === 0) {
        resolve(Number(stdout.trim() || "0"));
        return;
      }
      if (code === 73) {
        resolve(0);
        return;
      }
      resolve(0);
    });
  });
}

function spawnReaperLockTool(
  command: string,
  commandArgs: string[],
  label: string,
  options: Parameters<typeof spawn>[2],
): ChildProcessWithoutNullStreams {
  return spawn("/bin/sh", [
    "-c",
    // INVARIANT (reaper scaffold creation): if lockf/flock opens a name after a
    // peer removed it, the shell clamps creation to 0600 so the next classifier
    // sees a valid inert scaffold rather than a process-umask artifact.
    "umask 077; exec \"$@\"",
    label,
    command,
    ...commandArgs,
  ], options) as ChildProcessWithoutNullStreams;
}

export async function __testSweepUnusedBarrierScaffolds(
  runtimeDir: string,
  activeScaffoldDigest: string,
  host: NodeJS.Platform,
  options: { helperScript?: string } = {},
): Promise<void> {
  await sweepUnusedBarrierScaffolds(runtimeDir, activeScaffoldDigest, host, options);
}

export async function __testSweepOneUnusedBarrierScaffoldAfterRemovingPair(
  runtimeDir: string,
  digest: string,
  host: NodeJS.Platform,
): Promise<number> {
  const exclusiveScaffoldPath = join(runtimeDir, `${digest}.reaper`);
  const readerScaffoldPath = join(runtimeDir, `${digest}.reader-reaper`);
  const exclusiveSnapshot = await readSweepScaffoldSnapshot(exclusiveScaffoldPath);
  const readerSnapshot = await readSweepScaffoldSnapshot(readerScaffoldPath);
  if (exclusiveSnapshot === null || readerSnapshot === null) {
    throw new CrossProcessLockError("test scaffold pair is not sweepable", "io");
  }
  return await sweepOneUnusedBarrierScaffold(runtimeDir, digest, host, {
    exclusiveSnapshot,
    readerSnapshot,
    afterPreSpawnCheck: async () => {
      await rm(exclusiveScaffoldPath, { force: true });
      await rm(readerScaffoldPath, { force: true });
    },
  });
}

async function waitForMasterBarrierReaders(
  coordinates: MasterBarrierCoordinates,
  timeoutMs: number,
  retryMs: number,
): Promise<void> {
  const started = Date.now();
  for (;;) {
    let liveReaders = 0;
    let reapsThisPass = 0;
    let deferredStale = false;
    let unsettledReaderPath: string | null = null;
    let unknownReaderPath: string | null = null;
    let unfinishedReap: Exclude<ReapOutcome, "reaped"> | null = null;
    const names = await readdir(coordinates.runtimeDir);
    const readerNames = names.filter(
      (name) =>
        name.startsWith(coordinates.readerSocketPrefix) && name.endsWith(".sock"),
    );
    if (readerNames.length > MAX_BARRIER_READER_SOCKETS) {
      // Pathological runtime dir (crashed-reader leakage or same-uid abuse):
      // refuse rather than scan/reap it unboundedly (round-2 per-pass bound).
      throw new CrossProcessLockError(
        `master write barrier runtime dir holds ${readerNames.length} reader sockets ` +
          `(> ${MAX_BARRIER_READER_SOCKETS}); refusing to scan an unbounded set. No ` +
          `Sanctuary process should leave this many; if none is running, clear stale ` +
          `sockets under ${coordinates.runtimeDir}.`,
        "capability",
      );
    }
    for (const name of readerNames) {
      const path = join(coordinates.runtimeDir, name);
      const initial = await lstat(path, { bigint: true }).catch((error) => {
        if (errorCode(error) === "ENOENT") return null;
        throw error;
      });
      if (initial === null) continue;
      const stats = await settleOwnedSocketPermissions(path, initial);
      if (stats === null) continue;
      if (stats === "state_UNSETTLED") {
        // A reader between bind and chmod may still be admitted, so this pass cannot conclude "drained".
        // End the pass here: settling every such socket in turn would let a full directory outlast the caller's bound.
        unsettledReaderPath = path;
        break;
      }
      const probe = await probeSocketOwner(path);
      if (probe === "live") {
        liveReaders += 1;
        continue;
      }
      if (probe === "unknown") {
        // A reader closing its socket during the probe can look like this. It may still be writing, so this pass cannot
        // conclude "drained"; end it and look again, since each such probe may cost its whole timeout.
        unknownReaderPath = path;
        break;
      }
      // Stale: reap it, but bound the number of serialized reaper spawns per
      // pass. Any remainder is left for the next pass (same overall timeout),
      // so a large stale backlog cannot amplify into an unbounded spawn burst.
      if (reapsThisPass >= MAX_STALE_REAPS_PER_PASS) {
        deferredStale = true;
        continue;
      }
      reapsThisPass += 1;
      const outcome = await reapStaleSocketWithSerializedAuthority(
        path,
        { dev: String(stats.dev), ino: String(stats.ino) },
        coordinates.readerReaperScaffoldPath,
        coordinates.host,
      );
      if (outcome === "reaped") continue;
      if (outcome === "state_SLOW") {
        // Each slow helper may cost its whole deadline, so one ends the pass, even when it removed the socket first.
        unfinishedReap = outcome;
        break;
      }
      // A reader's socket name is random and never bound twice, so a missing path proves that reader closed it itself.
      // Without this look, a caller with no waiting time would be refused over a writer that already left.
      const gone = await lstat(path).then(() => false, (error) => {
        if (errorCode(error) === "ENOENT") return true;
        throw error;
      });
      // Only ever set here, never cleared: another reader in this pass may still be writing.
      if (!gone) unfinishedReap = outcome;
    }
    // Only conclude "drained" when no live readers remain AND no stale sockets
    // were deferred past the per-pass cap (those must still be reaped). A reap
    // that did not finish proves nothing about its socket: the helper may have
    // found it live.
    if (liveReaders === 0 && !deferredStale && unsettledReaderPath === null && unknownReaderPath === null &&
        unfinishedReap === null) return;
    if (Date.now() - started >= timeoutMs) {
      if (unsettledReaderPath !== null) throw unsettledSocketRefusal(unsettledReaderPath);
      if (unknownReaderPath !== null) {
        throw new CrossProcessLockError(
          `master write barrier reader liveness is indeterminate (${unknownReaderPath})`,
          "io",
          { diagnosticReason: "probe-unknown" },
        );
      }
      if (unfinishedReap === "state_SLOW") throw slowReaperRefusal();
      throw new CrossProcessLockError(
        `master rotation waited ${timeoutMs}ms for ${liveReaders} active writer session(s) to close` +
          (deferredStale ? " (plus a stale-reader backlog still draining under the per-pass cap)" : "") +
          (unfinishedReap !== null ? " (plus a stale-reader cleanup that did not finish)" : ""),
        "contention",
      );
    }
    await sleep(retryWithinBudget(retryMs, timeoutMs - (Date.now() - started)));
  }
}

// Trigger the amortized eviction sweep only once more than this many reader
// sockets are present, so an idle single-reader host pays nothing.
const BARRIER_READER_EVICTION_THRESHOLD = 16;
// Bound the serialized reaper spawns per eviction sweep (defense-in-depth with
// the rotator's MAX_STALE_REAPS_PER_PASS); the rest wait for a later sweep.
const MAX_EVICTIONS_PER_SWEEP = 8;
const BARRIER_REAPER_SCAFFOLD_PATTERN = new RegExp(
  `^[0-9a-f]{${BARRIER_SCAFFOLD_DIGEST_HEX_CHARS}}\\.(?:reader-)?reaper$`,
);
const lastUnusedBarrierSweepByDigest = new Map<string, number>();
interface SweepScaffoldSnapshot {
  dev: string;
  ino: string;
  ctimeMs: number;
}

async function readSweepScaffoldSnapshot(
  path: string,
): Promise<SweepScaffoldSnapshot | null> {
  const stats = await lstat(path, { bigint: true }).catch((error) => {
    if (errorCode(error) === "ENOENT") return null;
    throw error;
  });
  if (stats === null) return null;
  if (!stats.isFile()) return null;
  if (Number(stats.mode & 0o777n) !== 0o600) return null;
  return {
    dev: String(stats.dev),
    ino: String(stats.ino),
    ctimeMs: Number(stats.ctimeMs),
  };
}

function sameSweepScaffoldSnapshot(
  left: SweepScaffoldSnapshot,
  right: SweepScaffoldSnapshot,
): boolean {
  return left.dev === right.dev && left.ino === right.ino;
}

/**
 * Best-effort, bounded reap of DEAD reader sockets left in the shared runtime
 * directory by crashed unlocks, run OUTSIDE a rotation (round-2). It reaps only
 * sockets that probe as not-live and are stale, using the same serialized
 * reaper authority as the rotator, so it is safe to run concurrently with one.
 * It never touches `selfSocketPath` (the caller's just-admitted live socket) and
 * every failure is swallowed by the caller — cleanup must never fail an unlock.
 */
async function evictStaleBarrierReaders(
  coordinates: MasterBarrierCoordinates,
  selfSocketPath: string,
): Promise<void> {
  const names = await readdir(coordinates.runtimeDir);
  const readerNames = names.filter(
    (name) =>
      name.startsWith(coordinates.readerSocketPrefix) && name.endsWith(".sock"),
  );
  if (readerNames.length <= BARRIER_READER_EVICTION_THRESHOLD) return;
  let evictions = 0;
  for (const name of readerNames) {
    if (evictions >= MAX_EVICTIONS_PER_SWEEP) return;
    const path = join(coordinates.runtimeDir, name);
    if (path === selfSocketPath) continue;
    const initial = await lstat(path, { bigint: true }).catch(() => null);
    if (initial === null) continue;
    const stats = await settleOwnedSocketPermissions(path, initial);
    if (stats === null) continue;
    // Not positively stale, so never reaped. End the sweep: waiting out each such
    // socket in turn would delay an admitted caller by the size of the directory.
    if (stats === "state_UNSETTLED") return;
    // Only a positively-stale (dead-owner) socket is reaped; a "live" or
    // "unknown" probe is left untouched so an active reader is never disturbed.
    const probe = await probeSocketOwner(path);
    if (probe !== "stale") continue;
    evictions += 1;
    const outcome = await reapStaleSocketWithSerializedAuthority(
      path,
      { dev: String(stats.dev), ino: String(stats.ino) },
      coordinates.readerReaperScaffoldPath,
      coordinates.host,
    ).catch(() => "failed" as const);
    // One slow or failed helper ends the sweep: an admitted caller never waits out several deadlines for optional cleanup.
    if (outcome === "state_SLOW" || outcome === "failed") return;
  }
}

/** Exclusive side of the master-session barrier, held through finalization. */
export async function withExclusiveMasterRotationBarrier<T>(
  storage: StorageBackend,
  namespace: string,
  barrierName: string,
  operation: () => Promise<T>,
  options: MasterWriteBarrierOptions = {},
): Promise<T> {
  const host = options.__testPlatform ?? platform();
  const coordinates = await resolveMasterBarrierCoordinates(
    storage,
    namespace,
    barrierName,
    host,
  );
  if (coordinates === null) {
    // Null coordinates prove no exclusion at all; a caller that relies on the exclusive side to
    // keep every bridge, rotation and import out must refuse here rather than run unbarriered.
    if (options.requireKernelAdmission === true) {
      throw new CrossProcessLockError(
        "exclusive master-rotation barrier has no kernel coordinates for this storage; refusing without admission",
        "capability",
      );
    }
    return exclusiveMasterBarrierScope.run(
      { storage, assertHeld: () => undefined },
      operation,
    );
  }
  const timeoutMs = options.timeoutMs ?? CROSS_PROCESS_LOCK_TIMEOUT_MS;
  const retryMs = options.retryMs ?? CROSS_PROCESS_LOCK_RETRY_MS;
  const acquired = await acquireKernelLock(coordinates.lockIdentity, timeoutMs, {
    kernelBacked: true,
    ...(options.__testPlatform !== undefined
      ? { __testPlatform: options.__testPlatform }
      : {}),
    ...(options.__testAfterExclusiveSocketAcquired !== undefined
      ? { __testAfterKernelSocketAcquired: options.__testAfterExclusiveSocketAcquired }
      : {}),
  });
  const controller = new AbortController();
  let result!: T;
  let operationError: unknown;
  let releaseError: unknown;
  try {
    await waitForMasterBarrierReaders(coordinates, timeoutMs, retryMs);
    assertAcquiredKernelLockHeld(acquired);
    assertMasterBarrierCoordinatesHeld(coordinates);
    await options.__testAfterExclusiveDrain?.();
    assertAcquiredKernelLockHeld(acquired);
    assertMasterBarrierCoordinatesHeld(coordinates);
    // Callback admission requires fresh ancestry and ownership after every awaited drain step.
    assertKernelListenerAdmission(acquired);
    result = await exclusiveMasterBarrierScope.run(
      {
        storage,
        assertHeld: () => {
          assertAcquiredKernelLockHeld(acquired);
          assertMasterBarrierCoordinatesHeld(coordinates);
        },
      },
      operation,
    );
    assertAcquiredKernelLockHeld(acquired);
    assertMasterBarrierCoordinatesHeld(coordinates);
  } catch (error) {
    operationError = error;
  } finally {
    controller.abort();
    try {
      await releaseKernelLock(acquired, options.__testReleaseTimeoutMs);
    } catch (error) {
      releaseError = error;
    }
  }
  if (operationError !== undefined && releaseError !== undefined) {
    throw new AggregateError(
      [...new Set([operationError, releaseError])],
      "master rotation failed and its exclusive barrier did not release cleanly",
      { cause: operationError },
    );
  }
  if (operationError !== undefined) throw operationError;
  if (releaseError !== undefined) throw releaseError;
  return result;
}

export async function __testListMasterBarrierReaderSockets(
  storage: StorageBackend,
  namespace: string,
  barrierName: string,
  options: Pick<MasterWriteBarrierOptions, "__testPlatform" | "__testGetuid"> = {},
): Promise<string[]> {
  const host = options.__testPlatform ?? platform();
  const coordinates = await resolveMasterBarrierCoordinates(
    storage,
    namespace,
    barrierName,
    host,
    options.__testGetuid,
  );
  if (coordinates === null) return [];
  const names = await readdir(coordinates.runtimeDir);
  return names
    .filter(
      (name) =>
        name.startsWith(coordinates.readerSocketPrefix) && name.endsWith(".sock"),
    )
    .map((name) => join(coordinates.runtimeDir, name));
}

/**
 * Kernel-backed custody lock owned by the mutator process itself. A Unix-domain
 * listener is the exclusive kernel capability: a live owner accepts and closes
 * probes, while process death makes a stale socket return ECONNREFUSED. Because
 * the writer and lock owner are one process, no writer can continue after lock
 * release. The persistent zero-byte lock file remains only an inert filesystem
 * scaffold used by freshness and destructive-reset checks.
 */
async function withKernelPathLock<T>(
  lockDir: string,
  lockFileName: string,
  operation: (lease: CrossProcessLockLease) => Promise<T>,
  options: CrossProcessLockOptions,
): Promise<T> {
  const host = options.__testPlatform ?? platform();
  // In particular, a direct call on Windows must fail before mkdir can create
  // a misleading partial custody layout.
  if (!kernelBackedCrossProcessLockPlatformSupported(host)) {
    throw new CrossProcessLockError(
      `kernel-backed cross-process locking is unavailable: unsupported host platform ${host}`,
      "capability",
    );
  }
  assertKernelListenerCapacity();
  const timeoutMs = options.timeoutMs ?? CROSS_PROCESS_LOCK_TIMEOUT_MS;
  // An expired arrival cannot start custody acquisition, even before capability probing.
  assertLockWaitNotAborted(options.abortSignal, lockDir);
  await mkdir(lockDir, { recursive: true, mode: 0o700 });
  await assertCachedLocalLockFilesystem(lockDir, host);
  const lockDirHandle = await open(lockDir, "r");
  let expectedIdentity: KernelDirectoryIdentity;
  try {
    const stats = await lockDirHandle.stat({ bigint: true });
    // Target custody may be handed back by root; runtime socket ownership remains the invoking uid.
    const uid = options.expectedDirOwnerUid ?? process.getuid?.();
    if (
      uid === undefined ||
      Number(stats.uid) !== uid ||
      (Number(stats.mode) & 0o077) !== 0
    ) {
      throw new CrossProcessLockError(
        options.expectedDirOwnerUid === undefined
          ? `custody lock directory must be owned by the invoking uid with mode 0700 (${lockDir})`
          : `custody lock directory must be owned by required uid ${uid} with mode 0700 (${lockDir})`,
        "capability",
      );
    }
    expectedIdentity = { dev: String(stats.dev), ino: String(stats.ino) };
  } finally {
    await lockDirHandle.close();
  }
  if (options.scaffold !== false) await ensureInertLockScaffold(lockDir, lockFileName);
  const lockIdentity = `${expectedIdentity.dev}:${expectedIdentity.ino}:${lockFileName}`;
  const acquired = await acquireKernelLock(
    lockIdentity,
    timeoutMs,
    options,
    options.abortSignal,
  );
  const controller = new AbortController();
  let released = false;
  const lease: CrossProcessLockLease = {
    signal: controller.signal,
    assertHeld: () => {
      // A released lease never reports itself held and must not retain a closing or closed listener.
      if (released) throw new CrossProcessLockError("custody lock lease was released", "holder-lost");
      assertAcquiredKernelLockHeld(acquired);
    },
  };
  let result!: T;
  let operationError: unknown;
  let releaseError: unknown;
  try {
    // Abort after bind still releases the acquired socket through this finally block.
    assertLockWaitNotAborted(options.abortSignal, acquired.socketPath);
    // The acquiring continuation cannot authorize a callback in a later continuation.
    assertKernelListenerAdmission(acquired);
    result = await operation(lease);
    lease.assertHeld();
  } catch (error) {
    operationError = error;
  } finally {
    released = true;
    controller.abort();
    try {
      await releaseKernelLock(acquired, options.__testReleaseTimeoutMs);
    } catch (error) {
      releaseError = error;
    }
  }
  if (operationError !== undefined && releaseError !== undefined) {
    // Aggregate members must match the own-scope quota lock-cause consumer in principal-policy/gate.ts.
    throw new AggregateError(
      [...new Set([operationError, releaseError])],
      "custody operation failed and the process-owned lock did not release cleanly",
      { cause: operationError },
    );
  }
  if (operationError !== undefined) throw operationError;
  if (releaseError !== undefined) throw releaseError;
  return result;
}

/**
 * Keep the historical zero-byte lock path as an inert, durable scaffold. It is
 * never the ownership primitive, is never truncated, and is rejected if another
 * object has been substituted at the expected path.
 */
async function ensureInertLockScaffold(
  lockDir: string,
  lockFileName: string,
): Promise<void> {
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

// state_UNAVAILABLE never changes; eligible calls start state_AVAILABLE.
// Only successful cleanup moves state_AVAILABLE -> state_PENDING;
// the loop head moves state_PENDING -> state_SPENT before listener preparation.
type PostReapBindState = "state_UNAVAILABLE" | "state_AVAILABLE" | "state_PENDING" | "state_SPENT";

async function acquireKernelLock(
  lockIdentity: string,
  timeoutMs: number,
  options: CrossProcessLockOptions,
  abortSignal?: AbortSignal,
): Promise<AcquiredKernelLock> {
  const monotonicNow = options.__testMonotonicNow ?? (() => performance.now());
  let deadline = options.monotonicDeadlineMs ?? Infinity;
  let unknownOwner = false;
  let unsettledSocketPath: string | null = null;
  let slowReaper = false;
  const assertBudget = () => {
    // A timed-out acquisition must never enter its callback; retain the last refusal's meaning across retry delays.
    if (monotonicNow() >= deadline) {
      if (unsettledSocketPath !== null) throw unsettledSocketRefusal(unsettledSocketPath);
      if (slowReaper) throw slowReaperRefusal();
      throw new CrossProcessLockError(
        unknownOwner
          ? `kernel custody lock owner liveness is indeterminate (${lockIdentity}); refusing to unlink`
          : `kernel custody lock ${lockIdentity} remained held for ${timeoutMs}ms (acquisition budget exhausted)`,
        unknownOwner ? "io" : "contention",
        unknownOwner ? { diagnosticReason: "probe-unknown" } : undefined,
      );
    }
  };
  assertBudget();
  assertLockWaitNotAborted(abortSignal, lockIdentity);
  const host = options.__testPlatform ?? platform();
  const capability = await probeKernelBackedCrossProcessLockCapability(host, undefined, undefined, options.runtimeRoot);
  if (!capability.available) {
    throw new CrossProcessLockError(
      `kernel-backed cross-process locking is unavailable: ${capability.reason}`,
      "capability",
    );
  }
  const runtimeDir = await ensureKernelSocketRuntimeDirectory(undefined, undefined, options.runtimeRoot);
  await assertCachedLocalLockFilesystem(runtimeDir);
  const runtimeIdentity = await lstat(runtimeDir, { bigint: true });
  const digest = createHash("sha256").update(lockIdentity).digest("hex");
  const socketPath = join(
    runtimeDir,
    `${digest.slice(0, BARRIER_SCAFFOLD_DIGEST_HEX_CHARS)}.sock`,
  );
  // The custody namespace may be reached through /proc/self/fd in the mutator,
  // but that descriptor is close-on-exec and has no meaning in the reaper child.
  // Keep reaper serialization in the stable uid-owned runtime directory instead,
  // keyed by the canonical lock-directory dev+ino digest used by the socket.
  const reaperScaffoldName =
    `${digest.slice(0, BARRIER_SCAFFOLD_DIGEST_HEX_CHARS)}.reaper`;
  await ensureInertLockScaffold(runtimeDir, reaperScaffoldName);
  const reaperScaffoldPath = join(runtimeDir, reaperScaffoldName);
  if (Buffer.byteLength(socketPath) > KERNEL_SOCKET_PATH_MAX_BYTES) {
    throw new CrossProcessLockError(
      `kernel custody lock socket path exceeds ${KERNEL_SOCKET_PATH_MAX_BYTES} bytes`,
      "capability",
    );
  }
  // The existing local timeout starts after capability setup; the caller's shared deadline covers setup too.
  deadline = Math.min(monotonicNow() + timeoutMs, options.monotonicDeadlineMs ?? Infinity);
  const zeroWaitEligible = timeoutMs === 0 && options.monotonicDeadlineMs === undefined;
  let postReapState: PostReapBindState = zeroWaitEligible ? "state_AVAILABLE" : "state_UNAVAILABLE";
  let contentions = 0;
  let firstAttempt = true;
  for (;;) {
    // Only an eligible call (zero local wait, no caller deadline) skips the budget, on its first attempt and on the one bind a successful cleanup grants; every other attempt checks the budget before any probe.
    const postReapAttempt = postReapState === "state_PENDING";
    const nonblockingAttempt = zeroWaitEligible && (firstAttempt || postReapAttempt);
    if (!nonblockingAttempt) assertBudget();
    // Spending at the loop head, before listener preparation, keeps the granted bind single-use even when this attempt throws.
    if (postReapAttempt) postReapState = "state_SPENT";
    firstAttempt = false;
    // Every attempt, nonblocking ones included, observes the abort signal before it binds.
    assertLockWaitNotAborted(abortSignal, socketPath);
    const acquired = prepareKernelListener(socketPath,
      { dev: String(runtimeIdentity.dev), ino: String(runtimeIdentity.ino) }, reaperScaffoldPath, host);
    try {
      await listenOnSocket(acquired);
      secureKernelListener(acquired);
      // This call now owns and has secured the path, so an earlier look at someone else's socket no longer explains a refusal.
      unsettledSocketPath = null;
      slowReaper = false;
      // The hook is test-only scheduling control; no hook means no await and no yield.
      const hook = options.__testAfterKernelSocketAcquired;
      if (hook !== undefined) await hook(socketPath);
      // A nonblocking attempt skips only its own local budget check (it has no caller deadline); listener admission below always runs.
      if (!nonblockingAttempt) assertBudget();
      assertKernelListenerAdmission(acquired);
      if (options.__testAfterKernelHolderAcquired) {
        const testHelper = acquired.testHelper = spawn(process.execPath, ["-e", "process.stdin.resume()"], {
          stdio: ["pipe", "pipe", "pipe"],
        });
        // Observe close before any failure so disposal also reaps helpers that fail to spawn.
        acquired.testHelperClosed = new Promise(resolve => {
          testHelper.once("close", () => resolve());
          testHelper.once("error", () => undefined);
        });
        if (testHelper.pid === undefined) {
          throw new Error("test observer helper has no pid");
        }
        options.__testAfterKernelHolderAcquired(testHelper.pid);
      }
      assertKernelListenerAdmission(acquired);
      return acquired;
    } catch (error) {
      // macOS reports EEXIST, not EADDRINUSE, when two processes create the same
      // socket path at the same moment. Both mean "someone else bound it": look and wait.
      const bindCode = errorCode(error);
      if ((bindCode !== "EADDRINUSE" && bindCode !== "EEXIST") || acquired.state !== "closed") {
        await rejectAfterKernelDisposal(acquired, error);
      }
      let observed = await lstat(socketPath, { bigint: true }).catch((cause) => {
        if (errorCode(cause) === "ENOENT") return null;
        throw cause;
      });
      // Only the latest look may name the refusal: a socket that is gone is ordinary contention, not a broad one.
      unsettledSocketPath = null;
      slowReaper = false;
      if (observed === null) continue;
      const settled = await settleOwnedSocketPermissions(socketPath, observed);
      if (settled === null) continue;
      if (settled === "state_UNSETTLED") {
        unsettledSocketPath = socketPath;
        // Another process bound this socket and has not secured it yet: that is a live contender, so wait within the caller's bound.
        unknownOwner = false;
        contentions += 1;
        options.onContended?.(contentions);
        if (monotonicNow() >= deadline) throw unsettledSocketRefusal(socketPath);
        await sleepLockRetry(retryWithinBudget(options.retryMs ?? CROSS_PROCESS_LOCK_RETRY_MS, deadline - monotonicNow()),
          abortSignal, socketPath);
        continue;
      }
      observed = settled;
      const probe = options.__testForceKernelProbeUnknown?.() === true
        ? "unknown"
        : await probeSocketOwner(socketPath);
      unknownOwner = probe === "unknown";
      if (probe === "stale") {
        // A spent allowance refuses here so one call can perform only one exclusive cleanup.
        if (postReapState === "state_SPENT") {
          contentions += 1;
          options.onContended?.(contentions);
          throw new CrossProcessLockError(
            `kernel custody lock ${socketPath} remained held for ${timeoutMs}ms`,
            "contention",
          );
        }
        const reaperOutcome = await reapStaleSocketWithSerializedAuthority(
          socketPath,
          { dev: String(observed.dev), ino: String(observed.ino) },
          reaperScaffoldPath,
          host,
          options.__testAfterStaleReaperStarted,
        );
        if (reaperOutcome === "reaped") {
          // One serialized cleanup grants a zero-wait call one more bind with the same admission checks.
          // Forward-only state prevents renewal; an explicit caller deadline is never extended.
          if (postReapState === "state_AVAILABLE") postReapState = "state_PENDING";
          const reapedHook = options.__testAfterStaleSocketReaped;
          if (reapedHook !== undefined) await reapedHook(socketPath);
          continue;
        }
        // Another contender may own the reaper lock or may already have replaced
        // the stale inode with its live socket. Retry the main acquire within the
        // caller's bound; never turn normal serialized progress into an I/O fault.
        // A helper stopped at its deadline proves nothing either way, and a busy machine alone can cause it.
        slowReaper = reaperOutcome === "state_SLOW";
        contentions += 1;
        options.onContended?.(contentions);
        if (monotonicNow() >= deadline) {
          if (slowReaper) throw slowReaperRefusal();
          throw new CrossProcessLockError(
            `kernel custody lock ${socketPath} remained held for ${timeoutMs}ms`,
            "contention",
          );
        }
        await sleepLockRetry(retryWithinBudget(options.retryMs ?? CROSS_PROCESS_LOCK_RETRY_MS, deadline - monotonicNow()),
          abortSignal, socketPath);
        continue;
      }
      if (probe === "unknown") {
        // Unknown is never authority to reap or enter the protected operation.
        // Re-observe within the caller's existing bound because process exit and
        // successor bind/release can transiently make one connect probe ambiguous.
        contentions += 1;
        options.onContended?.(contentions);
        if (monotonicNow() >= deadline) {
          throw new CrossProcessLockError(
            `kernel custody lock owner liveness is indeterminate (${socketPath}); refusing to unlink`,
            "io",
            { diagnosticReason: "probe-unknown" },
          );
        }
        await sleepLockRetry(retryWithinBudget(options.retryMs ?? CROSS_PROCESS_LOCK_RETRY_MS, deadline - monotonicNow()),
          abortSignal, socketPath);
        continue;
      }
      contentions += 1;
      options.onContended?.(contentions);
      if (monotonicNow() >= deadline) {
        throw new CrossProcessLockError(
          `kernel custody lock ${socketPath} remained held for ${timeoutMs}ms`,
          "contention",
        );
      }
      await sleepLockRetry(retryWithinBudget(options.retryMs ?? CROSS_PROCESS_LOCK_RETRY_MS, deadline - monotonicNow()),
        abortSignal, socketPath);
    }
  }
}

function kernelReaperCommand(host: NodeJS.Platform): string {
  if (host === "darwin") return "/usr/bin/lockf";
  if (host === "linux") return "/usr/bin/flock";
  throw new CrossProcessLockError(
    `no reviewed stale-socket reaper lock command for ${host}`,
    "capability",
  );
}

function boundedCommandOutput(
  command: string,
  args: string[],
  maxBytes: number,
): Promise<string> {
  return new Promise((resolve, reject) => {
    const child = spawn(command, args, {
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill("SIGKILL");
      reject(new Error(`filesystem inspection command timed out (${command})`));
    }, 2_000);
    child.stdout.on("data", (chunk) => {
      stdout += chunk.toString("utf8");
      if (stdout.length > maxBytes) child.kill("SIGKILL");
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk.toString("utf8");
      if (stderr.length > 512) child.kill("SIGKILL");
    });
    child.once("error", (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(error);
    });
    child.once("close", (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code !== 0 || stdout.length === 0 || stdout.length > maxBytes) {
        reject(new Error(
          `filesystem inspection command failed (${command})` +
            `${stderr.trim() ? `: ${stderr.trim()}` : ""}`,
        ));
        return;
      }
      resolve(stdout);
    });
  });
}

async function darwinFilesystemType(
  path: string,
): Promise<{ type: string; local: boolean }> {
  // Node's Darwin statfs binding exposes only the numeric `f_type`, whose
  // values are not the Linux magic numbers above and are not stable enough for
  // a cross-platform denylist. Resolve the actual mount, then consume Darwin's
  // f_fstypename-equivalent mount report and MNT_LOCAL flag instead.
  const df = await boundedCommandOutput("/bin/df", ["-P", path], 4_096);
  const line = df.trim().split(/\r?\n/).at(-1);
  const match = line?.match(/^\S+\s+\d+\s+\d+\s+\d+\s+\d+%\s+(.+)$/);
  if (!match) throw new Error(`could not resolve Darwin mount point for ${path}`);
  const mountPoint = match[1]!;
  const mounts = await boundedCommandOutput("/sbin/mount", [], 1_048_576);
  const marker = ` on ${mountPoint} (`;
  const mountLine = mounts.split(/\r?\n/).find((entry) => entry.includes(marker));
  if (!mountLine) throw new Error(`could not inspect Darwin mount for ${path}`);
  const options = mountLine.slice(mountLine.indexOf(marker) + marker.length)
    .replace(/\)$/, "")
    .split(",")
    .map((value) => value.trim().toLowerCase());
  return { type: options[0] ?? "unknown", local: options.includes("local") };
}

// At most 4,096 identities: 64 possible custody scopes times 64 lock directories per scope.
// This is an entry cap, not a claim about the JavaScript heap size.
// Must match the cap witness in test/storage/kernel-lock-admission.test.ts.
const MAX_LOCK_FILESYSTEM_VERDICTS = 64 * 64;
const lockFilesystemVerdicts = new Map<string, Promise<void>>();

async function assertCachedLocalLockFilesystem(path: string, host: NodeJS.Platform = platform()): Promise<void> {
  // Follow descriptor links: the locality probe inspects the target directory, never the procfs link.
  const identity = await stat(path, { bigint: true });
  const key = `${host}:${identity.dev}:${identity.ino}`;
  let verdict = lockFilesystemVerdicts.get(key);
  if (!verdict) {
    // Replacement normally changes dev/ino; remounts and device/inode recycling can outlive this process-lifetime verdict.
    // Refuse new identities at capacity rather than growing unbounded pending or successful verdict state.
    if (lockFilesystemVerdicts.size >= MAX_LOCK_FILESYSTEM_VERDICTS) {
      throw new CrossProcessLockError("custody filesystem verdict capacity reached", "capability");
    }
    verdict = assertLocalLockFilesystem(path, host).catch(error => {
      // A failed probe proves no stable locality verdict; evict before rethrow so later admissions can recover.
      lockFilesystemVerdicts.delete(key);
      throw error;
    });
    lockFilesystemVerdicts.set(key, verdict);
  }
  // Cache the pending check too, so concurrent admissions inspect each directory only once.
  await verdict;
}

async function assertLocalLockFilesystem(
  path: string,
  host: NodeJS.Platform = platform(),
): Promise<void> {
  if (host === "darwin") {
    const filesystem = await darwinFilesystemType(path);
    if (!filesystem.local || !DARWIN_LOCAL_FILESYSTEM_TYPES.has(filesystem.type)) {
      throw new CrossProcessLockError(
        `custody lock requires a reviewed local Darwin filesystem; ` +
          `f_fstypename '${filesystem.type}' (local=${filesystem.local}) is refused (${path})`,
        "capability",
      );
    }
    return;
  }
  const stats = await statfs(path, { bigint: true });
  if (LINUX_LOCAL_FILESYSTEM_MAGIC.has(stats.type)) return;
  // Fail closed on anything not positively identified as a same-host local fs.
  // A known shared magic gets the precise message; an unrecognized one is
  // refused too (M3: no silent fail-open on an unknown network/overlay fs).
  if (SHARED_FILESYSTEM_MAGIC.has(stats.type)) {
    throw new CrossProcessLockError(
      `custody lock requires a local same-host filesystem; shared/network filesystem type 0x${stats.type.toString(16)} is refused (${path})`,
      "capability",
    );
  }
  throw new CrossProcessLockError(
    `custody lock requires a reviewed same-host local filesystem; filesystem magic ` +
      `0x${stats.type.toString(16)} at ${path} is not on the recognized-local allowlist, so its ` +
      `locality cannot be proven and it is refused. If this is a legitimate local disk ` +
      `filesystem, report its magic so it can be added; custody reads still degrade to a ` +
      `read-only lease.`,
    "capability",
  );
}

async function assertLocalLockFilesystemAtExistingAncestor(
  path: string,
  host: NodeJS.Platform = platform(),
): Promise<void> {
  let cursor = path;
  for (;;) {
    try {
      await assertLocalLockFilesystem(cursor, host);
      return;
    } catch (error) {
      if (errorCode(error) !== "ENOENT") throw error;
      const parent = dirname(cursor);
      if (parent === cursor) throw error;
      cursor = parent;
    }
  }
}

async function assertExistingTargetLockShape(path: string): Promise<void> {
  let target;
  try {
    target = await lstat(path);
  } catch (error) {
    if (errorCode(error) === "ENOENT") return;
    throw error;
  }
  const uid = process.getuid?.();
  if (
    target.isSymbolicLink() ||
    !target.isDirectory() ||
    uid === undefined ||
    target.uid !== uid
  ) {
    throw new CrossProcessLockError(
      `target custody lock directory is not a uid-owned, non-symlink directory (${path})`,
      "capability",
    );
  }
}

/**
 * "reaped" alone proves the stale socket is gone. "retry" means another process
 * made progress or the socket is still there; "state_SLOW" means the helper was
 * stopped at its deadline. Neither is authority to proceed: the caller looks
 * again while its own wait budget lasts.
 */
type ReapOutcome = "reaped" | "retry" | "state_SLOW";

/** Permanent form of state_SLOW: thrown only once the caller's own wait budget is spent, or when the helper cannot be stopped. */
function slowReaperRefusal(): CrossProcessLockError {
  return new CrossProcessLockError("stale-socket reaper exceeded its bounded deadline", "io", { diagnosticReason: "reaper-deadline" });
}

/**
 * Serialize the complete stale-socket proof and unlink under an OS advisory
 * lock on the inert scaffold. The parent never unlinks: helper death releases
 * only reaper authority, while the process-owned listening socket remains the
 * critical-section lock. Reviewed contenders use this same gate, so two stale
 * observers cannot unlink a winner's later socket.
 */
async function reapStaleSocketWithSerializedAuthority(
  socketPath: string,
  expected: KernelDirectoryIdentity,
  scaffoldPath: string,
  host: NodeJS.Platform,
  afterStarted?: (pid: number) => void,
): Promise<ReapOutcome> {
  const script = String.raw`
const fs=require('node:fs'); const net=require('node:net');
const [path,dev,ino]=process.argv.slice(1); let refusals=0;
function same(){try{const s=fs.lstatSync(path,{bigint:true});return s.isSocket()&&String(s.dev)===dev&&String(s.ino)===ino;}catch{return false;}}
function finish(code){process.exitCode=code;}
function probe(){if(!same())return finish(73);const s=net.createConnection(path);let done=false;
 const end=(kind)=>{if(done)return;done=true;clearTimeout(timer);s.destroy();if(kind==='refused'){refusals++;if(refusals<3)return setTimeout(probe,50);if(!same())return finish(73);try{fs.unlinkSync(path);finish(0);}catch{finish(74);}}else finish(75);};
 const timer=setTimeout(()=>end('unknown'),500);s.once('connect',()=>end('live'));s.once('error',e=>end(e&&e.code==='ECONNREFUSED'?'refused':'unknown'));}
probe();`;
  const command = kernelReaperCommand(host);
  const commandArgs = host === "darwin"
    ? ["-k", "-t", "0", scaffoldPath, process.execPath, "-e", script, socketPath, expected.dev, expected.ino]
    : ["-n", scaffoldPath, process.execPath, "-e", script, socketPath, expected.dev, expected.ino];
  return await new Promise<ReapOutcome>((resolve, reject) => {
    // `detached: true` makes the reaper command its own process-group leader, so
    // the grandchild node reaper script (spawned by lockf/flock) shares that
    // group. On the bounded deadline we kill the whole GROUP, never just the
    // direct child: killing only lockf would ORPHAN the node script, which could
    // then `unlinkSync` the target socket AFTER we gave up and retried — a TOCTOU
    // double/wrong-reap against a possibly-recycled inode (round-2 reaper-orphan).
    const child = spawnReaperLockTool(command, commandArgs, "stale-socket-reaper-lock", {
      stdio: ["ignore", "pipe", "pipe"],
      detached: true,
    });
    if (child.pid !== undefined) afterStarted?.(child.pid);
    const killReaperGroup = (): void => {
      const pid = child.pid;
      if (pid === undefined) return;
      // Negative pid targets the process group. Fall back to the single child if
      // the group send fails (e.g. the leader already reaped).
      try {
        process.kill(-pid, "SIGKILL");
      } catch {
        try {
          child.kill("SIGKILL");
        } catch {
          // Already exited; nothing to kill.
        }
      }
    };
    let stderr = "";
    child.stderr.on("data", (chunk) => {
      if (stderr.length < 4096) stderr += String(chunk).slice(0, 4096 - stderr.length);
    });
    let timedOut = false;
    let stopTimer: ReturnType<typeof setTimeout> | undefined;
    const timer = setTimeout(() => {
      timedOut = true;
      killReaperGroup();
      // A helper that will not stop could still unlink a successor's socket, so this arm refuses instead of looking again.
      stopTimer = setTimeout(() => reject(slowReaperRefusal()), STALE_REAPER_TIMEOUT_MS);
    }, STALE_REAPER_TIMEOUT_MS);
    // "close" waits for every process holding the helper's pipes, so the script under flock/lockf has exited too.
    child.once("close", () => {
      if (!timedOut) return;
      clearTimeout(stopTimer);
      resolve("state_SLOW");
    });
    child.once("error", (error) => {
      clearTimeout(timer);
      reject(new CrossProcessLockError(`stale-socket reaper failed to start: ${errorMessage(error)}`, "capability"));
    });
    child.once("exit", (code, signal) => {
      // Past the deadline only "close" may settle: the direct child can exit before the script it started.
      if (timedOut) return;
      clearTimeout(timer);
      if (code === 0) resolve("reaped");
      else if (signal !== null) {
        // A dead reaper holds no advisory authority. It may have exited before
        // or after unlinking the exact stale inode, so re-enter the bounded
        // acquire loop and re-observe current state instead of converting an
        // inert helper death into a permanent I/O failure.
        resolve("retry");
      }
      else if (code === 73 || code === 75 || code === 1) resolve("retry");
      else reject(new CrossProcessLockError(
        `stale-socket reaper failed (code=${String(code)} signal=${String(signal)} stderr=${stderr.trim()})`,
        "io",
      ));
    });
  });
}

export async function __testReapStaleSocketWithSerializedAuthority(
  socketPath: string,
  expected: KernelDirectoryIdentity,
  scaffoldPath: string,
  host: NodeJS.Platform,
): Promise<ReapOutcome> {
  return await reapStaleSocketWithSerializedAuthority(
    socketPath,
    expected,
    scaffoldPath,
    host,
  );
}

/** Injected inputs for {@link resolveCustodyLockRoot}; production passes the real environment. */
export interface CustodyLockRootContext {
  env: NodeJS.ProcessEnv;
  platform: NodeJS.Platform;
}

/**
 * Mirror of `node:os` `tmpdir()`'s POSIX branch (`TMPDIR||TMP||TEMP||'/tmp'`,
 * one trailing separator stripped unless it is the filesystem root), computed
 * from the INJECTED environment so the resolver stays pure and unit-testable.
 * On macOS `$TMPDIR` is `DARWIN_USER_TEMP_DIR` (`/var/folders/.../T`), a
 * per-user mode-0700 directory that is NOT world-writable.
 */
function darwinUserTempDir(env: NodeJS.ProcessEnv): string {
  const raw = env.TMPDIR || env.TMP || env.TEMP || "/tmp";
  if (raw.length > 1 && raw.endsWith("/")) return raw.slice(0, -1);
  return raw;
}

/**
 * Per-user runtime base on Linux, DERIVED from the uid so every same-uid process
 * computes the identical string regardless of whether `$XDG_RUNTIME_DIR` is set
 * in its own environment. Reading `$XDG_RUNTIME_DIR` would split the rendezvous:
 * a login-session process has it set (`/run/user/<uid>`) while a
 * sudo/cron/systemd-system process of the same uid does not, so the two would
 * pick different roots and each believe it held the exclusive lock. systemd /
 * pam_systemd creates and owns `/run/user/<uid>` (0700 per-user tmpfs);
 * {@link ensureKernelSocketRuntimeDirectory} fails CLOSED if it is absent rather
 * than falling back to a world-writable base (a fallback would reintroduce the
 * split). Cross-file contract: this derivation is asserted verbatim in
 * test/storage/custody-lock-root-resolver.test.ts.
 */
function linuxUserRuntimeDir(uid: number): string {
  return `/run/user/${uid}`;
}

/** Resolve audit recovery rendezvous from real uid and platform, never environment or authority seams. */
export function resolveAuditGuardRuntimeRoot(realUid: number, host: NodeJS.Platform, darwinUserTempDir?: string): string {
  if (!Number.isSafeInteger(realUid) || realUid < 0) throw new Error("audit guard requires a real Unix uid");
  let root: string;
  if (host === "linux") root = realUid === 0 ? "/run/sanctuary-audit-guard-0" : `/run/user/${realUid}/sanctuary-audit-guard`;
  else if (host === "darwin" && darwinUserTempDir !== undefined) root = darwinUserTempDir.replace(/\/$/, "");
  else throw new Error(`audit guard runtime root unavailable for ${host}`);
  // Captured Darwin root is 48 bytes; + separator(1) + reaper entry(47) = 96, below the 100-byte limit.
  if (!isAbsolute(root) || !custodyLockRootFits(root)) throw new Error(`audit guard runtime root is invalid or too long: ${root}`);
  return root;
}

/** One second bounds the environment-free Darwin directory query. */
export const AUDIT_GUARD_GETCONF_TIMEOUT_MS = 1000;
let darwinAuditTemp: Promise<string> | undefined;
/** Cache this real uid's successful OS directory query; failures remain retryable without selecting a fallback. */
export function auditGuardDarwinUserTempDir(): Promise<string> {
  return darwinAuditTemp ??= new Promise<string>((resolve, reject) => {
    execFile("/usr/bin/getconf", ["DARWIN_USER_TEMP_DIR"], { env: {}, timeout: AUDIT_GUARD_GETCONF_TIMEOUT_MS, encoding: "utf8" }, (error, stdout) => {
      if (error) reject(error);
      else resolve(stdout.replace(/\n$/, ""));
    });
  }).catch(error => {
    // A transient OS probe failure must not disable every later recovery in this process.
    darwinAuditTemp = undefined;
    throw error;
  });
}

/**
 * A root is usable only if every entry we compose beneath it
 * (`${root}/${40-hex}${suffix}`, longest suffix `.reaper`) stays within the
 * kernel `sun_path` budget. This is a PURE length computation: `/run/user/<uid>`
 * and `DARWIN_USER_TEMP_DIR` are longer than `/tmp`, so a runtime-dir root can
 * overflow where `/tmp` would not. Must match the socket-path cap enforced at
 * bind time (search KERNEL_SOCKET_PATH_MAX_BYTES).
 */
export function custodyLockRootFits(root: string): boolean {
  return (
    Buffer.byteLength(root) + 1 + CUSTODY_LOCK_MAX_ENTRY_BYTES <=
    KERNEL_SOCKET_PATH_MAX_BYTES
  );
}

/**
 * Resolve the custody kernel-lock ROOT directory deterministically from
 * `(uid, env, platform)`.
 *
 * INVARIANT (load-bearing rendezvous): the kernel lock is a cross-process
 * rendezvous keyed on uid; every cooperating same-uid process MUST resolve the
 * SAME root, or two processes hold "exclusive" locks in different directories
 * (a silent custody-safety break). This function therefore reads ONLY the uid,
 * `platform`, and the two env vars that are uniform across a same-uid cohort by
 * construction (the operator/installer override and `$TMPDIR` on macOS) — never
 * time, randomness, any filesystem probe, and NEVER `$XDG_RUNTIME_DIR` (which is
 * set in a login session and unset under sudo/cron/systemd-system, so reading it
 * would split the same-uid cohort into two roots). Every branch REQUIRES an
 * ABSOLUTE path: a relative value resolves against each process's cwd, a hidden
 * per-process input that splits the rendezvous, so it is a HARD ERROR, never
 * used. A non-override candidate that would overflow the socket-path cap falls
 * through only where that is a pure, per-uid-identical length decision (macOS ->
 * the /tmp fallback); on Linux an overflow is a HARD ERROR rather than a /tmp
 * downgrade, because that downgrade would split from any peer that fit. A chosen
 * root is never silently swapped for another once selected.
 *
 * Precedence (first usable wins):
 *  1. `SANCTUARY_CUSTODY_LOCK_ROOT` override — the installer/systemd unit points
 *     the root daemon at its own runtime path (e.g. `/run/sanctuary/locks`).
 *     Must be absolute and fit, else HARD ERROR.
 *  2. Linux: `/run/user/<uid>/sanctuary-custody-locks`, DERIVED from the uid (not
 *     from `$XDG_RUNTIME_DIR`), so every same-uid process agrees regardless of
 *     its env. Existence + safety of `/run/user/<uid>` is enforced (fail closed,
 *     no /tmp fallback) by {@link ensureKernelSocketRuntimeDirectory}; this stays
 *     pure. An overflow here is a HARD ERROR, not a /tmp downgrade.
 *  3. macOS `os.tmpdir()` = `DARWIN_USER_TEMP_DIR` (per-user 0700) when absolute
 *     and it fits; the `/var/folders/.../T` base composes over the cap, so on a
 *     real Mac step 4 is used (a pure, per-uid-identical length decision, never a
 *     probe). A relative `$TMPDIR` is a HARD ERROR.
 *  4. Hardened `/tmp/sanctuary-custody-locks-<uid>` fallback — the macOS length
 *     fall-through and any other platform. Linux never reaches here (it fails
 *     closed above rather than split onto a world-writable base).
 *
 * Hardening (ancestor-chain safety, mkdir 0700, owner/mode verification,
 * local-filesystem assertion, O_NOFOLLOW, device/inode identity) is applied by
 * {@link ensureKernelSocketRuntimeDirectory} to WHATEVER root this returns; this
 * function only selects the path.
 */
export function resolveCustodyLockRoot(
  uid: number,
  context: CustodyLockRootContext,
): string {
  const { env, platform: host } = context;

  // 1. Explicit override. MUST be absolute (a relative value resolves against
  //    each process's cwd and would split the rendezvous) and MUST fit; either
  //    failure is refused loudly rather than silently swapping in a different
  //    root, which would break rendezvous with peers that honored the override.
  const override = env.SANCTUARY_CUSTODY_LOCK_ROOT?.trim();
  if (override !== undefined && override.length > 0) {
    if (!isAbsolute(override)) {
      throw new CrossProcessLockError(
        `SANCTUARY_CUSTODY_LOCK_ROOT '${override}' must be an absolute path; a ` +
          `relative value resolves against each process's cwd and would split the ` +
          `custody lock rendezvous`,
        "capability",
      );
    }
    if (!custodyLockRootFits(override)) {
      throw new CrossProcessLockError(
        `SANCTUARY_CUSTODY_LOCK_ROOT '${override}' composes a custody lock socket path ` +
          `over the ${KERNEL_SOCKET_PATH_MAX_BYTES}-byte limit`,
        "capability",
      );
    }
    return override;
  }

  // 2. Linux user-session runtime dir, DERIVED from the uid (never read from
  //    `$XDG_RUNTIME_DIR`, which is present in a login session and absent under
  //    sudo/cron/systemd-system, so reading it would split the same-uid cohort).
  //    Absolute by construction. An overflow is a HARD ERROR, not a /tmp
  //    downgrade — downgrading would reintroduce the split with a peer that fit.
  if (host === "linux") {
    const candidate = join(linuxUserRuntimeDir(uid), CUSTODY_LOCK_ROOT_LEAF);
    if (!custodyLockRootFits(candidate)) {
      throw new CrossProcessLockError(
        `custody lock runtime path '${candidate}' exceeds the ` +
          `${KERNEL_SOCKET_PATH_MAX_BYTES}-byte socket-path limit`,
        "capability",
      );
    }
    return candidate;
  }

  // 3. macOS per-user temp dir. MUST be absolute; overflow is a deterministic
  //    (length-only, never a probe) fall-through to the /tmp fallback below, so
  //    all same-uid processes agree. On a real Mac the /var/folders base always
  //    overflows, so the fallback is the production path.
  if (host === "darwin") {
    const dtemp = darwinUserTempDir(env);
    if (!isAbsolute(dtemp)) {
      throw new CrossProcessLockError(
        `custody lock temp dir '${dtemp}' (from $TMPDIR) must be an absolute path`,
        "capability",
      );
    }
    const candidate = join(dtemp, `${CUSTODY_LOCK_ROOT_LEAF}-${uid}`);
    if (custodyLockRootFits(candidate)) return candidate;
  }

  // 4. Hardened universal fallback (macOS length fall-through + any non-Linux,
  //    non-darwin platform). Fail closed if even this overflows.
  const fallback = join("/tmp", `${CUSTODY_LOCK_ROOT_LEAF}-${uid}`);
  if (!custodyLockRootFits(fallback)) {
    throw new CrossProcessLockError(
      `custody lock fallback path '${fallback}' exceeds the ` +
        `${KERNEL_SOCKET_PATH_MAX_BYTES}-byte socket-path limit`,
      "capability",
    );
  }
  return fallback;
}

/**
 * Verify every ancestor directory of the lock leaf, from its parent up to the
 * filesystem root, is safe to sit above a 0700 lock dir. Throws (fail closed) on
 * the first unsafe or absent ancestor; on success the caller creates ONLY the
 * leaf non-recursively under the now-verified parent.
 *
 * Why (BUG 3, parent-swap surface): `mkdir(recursive)` would create and trust
 * intermediate directories it neither owns nor checks, so an attacker-influenced
 * absolute root (an override or, historically, an XDG value under a
 * world-writable parent) could leave a world-writable ANCESTOR above the hardened
 * 0700 leaf, from which the leaf could be renamed or swapped. Leaf hardening
 * alone cannot see that. We instead refuse any unsafe ancestor and create only
 * the leaf beneath a verified-safe parent.
 *
 * The parent is canonicalized with `realpath` FIRST so the check follows OS
 * symlinks (on macOS `/tmp` -> `/private/tmp`, `/var` -> `/private/var`) and then
 * walks a symlink-free chain; canonicalization is per-machine state identical for
 * all same-uid processes at a given moment, so it does not affect the rendezvous
 * (the leaf path the caller binds is still the resolver's output). An absent
 * required ancestor (for example no `/run/user/<uid>` on Linux) is a HARD ERROR
 * here: we refuse to create it or downgrade to a world-writable base (fail
 * closed, no split), which is the documented Linux availability bound.
 *
 * Safe ancestor: a non-symlink directory that is NOT world-writable unless it
 * carries the sticky bit (the `/tmp`, `/private/tmp` mitigation), is NOT
 * group-writable unless its group is root or this uid's own group AND the sticky
 * bit is set (a plain group-writable parent lets any group member host the
 * component swap the fd binding below closes), and is owned by root or by this
 * uid (rejecting a foreign-owned ancestor, e.g. `/run/sanctuary` must be
 * root-owned, `/run/user/<uid>` uid-owned).
 *
 * Returns the realpath-canonical (symlink-free) parent and its verified inode
 * identity so {@link ensureKernelSocketRuntimeDirectory} can bind leaf creation
 * to the exact directory verified here, never re-resolving the original string.
 */
function assertSafeCustodyAncestor(
  dir: string,
  stats: { mode: number | bigint; uid: number | bigint; gid: number | bigint; isSymbolicLink(): boolean; isDirectory(): boolean },
  uid: number, gid: number,
): void {
    if (stats.isSymbolicLink() || !stats.isDirectory()) {
      // A changed canonical directory tree is tampering, so refuse rather than degrade.
      throw new CrossProcessLockError(
        `custody lock runtime ancestor '${dir}' is not a non-symlink directory. Check the custody lock directory owner and contents.`,
        "scaffold-integrity",
      );
    }
    const worldWritable = (Number(stats.mode) & 0o002) !== 0;
    const groupWritable = (Number(stats.mode) & 0o020) !== 0;
    const sticky = (Number(stats.mode) & 0o1000) !== 0;
    if (worldWritable && !sticky) {
      // Weakening operator-owned permissions requires the trusted operator account; writable parents stay environmental.
      throw new CrossProcessLockError(
        `custody lock runtime ancestor '${dir}' is world-writable without the ` +
          `sticky bit`,
        "capability",
      );
    }
    // A group-writable ancestor lets any member of its group create/rename
    // entries; without the sticky bit a non-owner member can host the swap the
    // fd binding closes, so refuse it unless the group is root or this uid's own
    // group AND the sticky bit prevents non-owner renames.
    const trustedGroup = Number(stats.gid) === 0 || (gid >= 0 && Number(stats.gid) === gid);
    if (groupWritable && !(trustedGroup && sticky)) {
      // Weakening operator-owned permissions requires the trusted operator account; writable parents stay environmental.
      throw new CrossProcessLockError(
        `custody lock runtime ancestor '${dir}' is group-writable without a ` +
          `trusted group and the sticky bit`,
        "capability",
      );
    }
    if (Number(stats.uid) !== 0 && Number(stats.uid) !== uid) {
      // Changing operator-path ownership requires the trusted operator account; foreign ownership stays environmental.
      throw new CrossProcessLockError(
        `custody lock runtime ancestor '${dir}' is owned by neither root nor ` +
          `uid ${uid}`,
        "capability",
      );
    }
}

async function assertSafeCustodyLockAncestry(
  leaf: string,
  uid: number,
  gid: number,
): Promise<{ canonicalParent: string; parentDev: number; parentIno: number }> {
  const parent = dirname(leaf);
  let canonicalParent: string;
  try {
    canonicalParent = await realpath(parent);
  } catch (error) {
    if (errorCode(error) === "ENOENT") {
      throw new CrossProcessLockError(
        `custody lock runtime parent '${parent}' is absent; refusing to create it ` +
          `or fall back to a world-writable base (fail closed)`,
        "capability",
      );
    }
    throw error;
  }

  // Collect the canonical chain from the parent up to the filesystem root, then
  // verify from the trusted root downward. dirname('/') === '/', the fixpoint
  // that terminates the walk (and bounds it to the path depth).
  const chain: string[] = [];
  for (let cur = canonicalParent; ; cur = dirname(cur)) {
    chain.push(cur);
    if (dirname(cur) === cur) break;
  }
  let parentStats: Awaited<ReturnType<typeof lstat>> | undefined;
  for (const dir of chain.reverse()) {
    const stats = await lstat(dir);
    assertSafeCustodyAncestor(dir, stats, uid, gid);
    if (dir === canonicalParent) parentStats = stats;
  }
  // The loop always visits canonicalParent (chain[0], the leaf's direct parent),
  // so parentStats is defined; the guard is a type narrow, not a reachable state.
  if (parentStats === undefined) {
    throw new CrossProcessLockError(
      `custody lock runtime parent '${canonicalParent}' was not verified`,
      "capability",
    );
  }
  return {
    canonicalParent,
    parentDev: Number(parentStats.dev),
    parentIno: Number(parentStats.ino),
  };
}

// Exported as a test seam: an injected `context` lets a unit test drive the
// ancestor + owner/mode hardening below onto a controllable (non-/tmp) branch and
// prove it is carried regardless of which precedence branch selected the root.
// Production callers pass no argument and use the real environment.
export async function ensureKernelSocketRuntimeDirectory(
  context?: CustodyLockRootContext,
  hooks?: {
    // Test-only seam: fired AFTER the ancestry is verified and the parent fd is
    // pinned, but BEFORE the leaf is created, so a test can drive a symlink /
    // inode swap into the check-then-use window and prove creation stays bound to
    // the verified inode. Production callers pass nothing.
    __testAfterAncestryVerified?: () => void | Promise<void>;
  },
  runtimeRoot?: string,
): Promise<string> {
  if (typeof process.getuid !== "function") {
    throw new Error("Unix process owner identity is unavailable");
  }
  const uid = process.getuid();
  const gid = typeof process.getgid === "function" ? process.getgid() : -1;
  // Deterministic root selection (uid + platform + uniform env only). Production
  // reads the real environment; tests inject a context to exercise precedence.
  // Explicit audit rendezvous bypasses environment selection on BOTH probe and acquire.
  const path = runtimeRoot ?? resolveCustodyLockRoot(
    uid,
    context ?? { env: process.env, platform: platform() },
  );
  if (!isAbsolute(path) || !custodyLockRootFits(path)) throw new CrossProcessLockError(`invalid runtime root ${path}`, "capability");
  // BUG 3: verify the FULL ancestor chain up to '/' is safe BEFORE creating the
  // leaf, so no world/group-writable or foreign ancestor sits above the 0700 lock
  // dir, and an absent required ancestor (e.g. no /run/user/<uid>) fails closed
  // here rather than being created by a recursive mkdir or downgraded to /tmp.
  // Returns the realpath-canonical (symlink-free) parent and its verified inode.
  const { canonicalParent, parentDev, parentIno } =
    await assertSafeCustodyLockAncestry(path, uid, gid);

  // BUG 3 (TOCTOU close): bind leaf creation to the VERIFIED parent inode instead
  // of re-resolving the original (possibly symlinked) resolver string. Two bindings
  // act together:
  //  (a) We open `canonicalParent` (the realpath of the parent, symlink-free and
  //      every ancestor just verified owned by root/this-uid and not
  //      world/group-writable-without-sticky) by descriptor with
  //      O_NOFOLLOW|O_DIRECTORY and pin its inode. Because canonicalParent already
  //      resolved every symlink, repointing a symlink COMPONENT of the original
  //      resolver string after the check cannot redirect the create at all.
  //  (b) On Linux we then create and inspect the leaf THROUGH that descriptor
  //      (`/proc/self/fd/<fd>/<leaf>`), so the mkdir is parent-fd-relative and a
  //      swap of a canonicalParent component in the window cannot redirect it
  //      (window fully closed). Darwin/other lack a traversable
  //      `/dev/fd/<dirfd>/child` and Node exposes no mkdirat/openat, so we create
  //      through the canonical path and bracket the mkdir with an inode-identity
  //      recheck of the pinned parent, failing closed and removing anything we
  //      created on a mismatch. Documented residual: on Darwin the mkdir syscall
  //      still resolves the canonical path by name, so a swap of a canonicalParent
  //      component (only possible for root or this uid, both trusted; a
  //      non-privileged attacker cannot own or rename a verified component) inside
  //      the sub-syscall window is DETECTED and cleaned up after the fact rather
  //      than prevented. Production roots are immune regardless: macOS /tmp is a
  //      root-owned sticky dir and Linux /run/user/<uid> is a 0700 uid-owned tmpfs
  //      only root can replace.
  const realHost = platform();
  const leafName = basename(path);
  if (leafName === "" || leafName === "." || leafName === "..") {
    throw new CrossProcessLockError(
      `custody lock runtime leaf name '${leafName}' is not a single path component`,
      "capability",
    );
  }
  // O_NOFOLLOW so a symlink AT canonicalParent (impossible post-realpath, but a
  // race could re-create one) is refused rather than followed; O_DIRECTORY so a
  // non-directory swap is refused at open.
  const noFollow =
    typeof constants.O_NOFOLLOW === "number" ? constants.O_NOFOLLOW : 0;
  const directoryOnly =
    typeof constants.O_DIRECTORY === "number" ? constants.O_DIRECTORY : 0;
  const parentHandle = await open(
    canonicalParent,
    constants.O_RDONLY | noFollow | directoryOnly,
  );
  try {
    // Re-verify the OPENED descriptor is the exact directory verified above: same
    // inode, still a directory. fstat reads the pinned inode, not the name, so a
    // later path rebind cannot fool it.
    const held = await parentHandle.stat();
    if (
      held.isSymbolicLink() ||
      !held.isDirectory() ||
      Number(held.dev) !== parentDev ||
      Number(held.ino) !== parentIno
    ) {
      // A substituted parent is tampering, so refuse rather than degrade.
      throw new CrossProcessLockError(
        `custody lock runtime parent changed between verification and binding ` +
          `(${canonicalParent}). Check the custody lock directory owner and contents.`,
        "scaffold-integrity",
      );
    }

    await hooks?.__testAfterAncestryVerified?.();

    // Linux: create + inspect the leaf THROUGH the pinned parent descriptor, so no
    // path re-resolution occurs (window fully closed). Darwin/other: the descriptor
    // is not traversable, so create through the canonical path with a bracketing
    // inode recheck (window reduced to a bounded, detected-and-cleaned residual).
    const throughFd = realHost === "linux";
    const descriptorParent = `/proc/self/fd/${parentHandle.fd}`;
    const leafAccessPath = throughFd
      ? join(descriptorParent, leafName)
      : join(canonicalParent, leafName);

    if (!throughFd) {
      // Detect a canonicalParent-inode swap that already completed before create.
      const before = await lstat(canonicalParent);
      if (
        before.isSymbolicLink() ||
        Number(before.dev) !== parentDev ||
        Number(before.ino) !== parentIno
      ) {
        // A rebound parent is tampering, so refuse rather than degrade.
        throw new CrossProcessLockError(
          `custody lock runtime parent path was rebound before leaf creation ` +
            `(${canonicalParent}). Check the custody lock directory owner and contents.`,
          "scaffold-integrity",
        );
      }
    }

    // Create ONLY the leaf, NON-recursively, bound to the verified parent. A
    // pre-existing leaf is fine; recursive creation through untrusted intermediates
    // is exactly the surface BUG 3 closes.
    let created = false;
    try {
      await mkdir(leafAccessPath, { mode: 0o700 });
      created = true;
    } catch (error) {
      if (errorCode(error) !== "EEXIST") throw error;
    }

    if (!throughFd) {
      // Darwin residual close: re-verify canonicalParent still resolves to the
      // pinned inode AFTER the create; on a mismatch a swap may have redirected the
      // mkdir into attacker space, so remove what we created and fail closed.
      const after = await lstat(canonicalParent);
      if (
        after.isSymbolicLink() ||
        Number(after.dev) !== parentDev ||
        Number(after.ino) !== parentIno
      ) {
        if (created) {
          await rm(leafAccessPath, { recursive: true, force: true }).catch(
            () => {},
          );
        }
        // A rebound parent is tampering, so refuse rather than degrade.
        throw new CrossProcessLockError(
          `custody lock runtime parent path was rebound during leaf creation ` +
            `(${canonicalParent}). Check the custody lock directory owner and contents.`,
          "scaffold-integrity",
        );
      }
    }

    // Leaf hardening carried onto WHATEVER root the resolver chose (not only /tmp),
    // inspected through the SAME binding (fd-relative on Linux, canonical path on
    // Darwin) so it is never re-resolved through the original string: refuse a
    // pre-existing leaf that is a symlink, a non-directory, foreign-owned, or
    // group/other-accessible. lstat does not follow the final component, so a
    // symlinked leaf is detected here on every branch.
    const stats = await lstat(leafAccessPath);
    if (stats.isSymbolicLink() || !stats.isDirectory()) {
      throw new Error(
        `custody lock runtime path is not a non-symlink directory (${path})`,
      );
    }
    if (stats.uid !== uid || (stats.mode & 0o077) !== 0) {
      throw new Error(
        `custody lock runtime directory must be owned by uid ${uid} with mode 0700 (${path})`,
      );
    }
  } finally {
    await parentHandle.close().catch(() => {});
  }
  return path;
}

function assertOwnedSocket(
  path: string,
  stats: {
    uid: number | bigint;
    mode: number | bigint;
    isSocket(): boolean;
    isSymbolicLink(): boolean;
  },
): void {
  const uid = process.getuid?.();
  if (!stats.isSocket() || stats.isSymbolicLink()) {
    throw new CrossProcessLockError(
      `custody lock runtime entry is not a socket (${path})`,
      "io",
    );
  }
  if (uid === undefined || Number(stats.uid) !== uid) {
    throw new CrossProcessLockError(
      `custody lock socket has a foreign owner (${path})`,
      "io",
    );
  }
  if ((Number(stats.mode) & 0o077) !== 0) throw unsettledSocketRefusal(path);
}

/** Permanent form of state_UNSETTLED: thrown only once the caller's own wait budget is spent. */
function unsettledSocketRefusal(path: string): CrossProcessLockError {
  return new CrossProcessLockError(
    `custody lock socket permissions are too broad (${path})`,
    "io",
  );
}

/**
 * Returns the secured socket, null when it disappeared, or state_UNSETTLED when
 * it still has its bind-time mode. The bind-to-chmod gap belongs to another
 * process's scheduler, so no constant here can bound it: the caller spends its
 * own budget. An unsettled socket is never probed, reaped or treated as absent.
 */
async function settleOwnedSocketPermissions(
  path: string,
  initial: BigIntStats,
): Promise<BigIntStats | null | "state_UNSETTLED"> {
  let current = initial;
  for (let attempt = 0; attempt < 4; attempt++) {
    if ((Number(current.mode) & 0o077) === 0) {
      assertOwnedSocket(path, current);
      return current;
    }
    // The listening process creates the socket inside a pre-verified 0700
    // uid-owned runtime directory and immediately chmods it to 0600. A
    // contender can observe the inode between bind and chmod; treat that mode
    // alone as transient, while still refusing a wrong type/owner immediately.
    if (!current.isSocket() || current.isSymbolicLink() ||
        Number(current.uid) !== process.getuid?.()) {
      assertOwnedSocket(path, current);
    }
    await sleep(10);
    const next = await lstat(path, { bigint: true }).catch((error) => {
      if (errorCode(error) === "ENOENT") return null;
      throw error;
    });
    if (next === null) return null;
    current = next;
  }
  if (current.isSocket() && Number(current.uid) === process.getuid?.() &&
      (Number(current.mode) & 0o077) !== 0) {
    return "state_UNSETTLED";
  }
  assertOwnedSocket(path, current);
  return current;
}

async function listenOnSocket(record: AcquiredKernelLock): Promise<void> {
  await new Promise<void>((resolve, reject) => {
    let captured = false;
    const capture = (): void => {
      if (captured) return;
      captured = true;
      record.state = "bound_identity_unknown";
      const stats = lstatSync(record.socketPath, { bigint: true });
      assertKernelListenerCoordinates(record);
      if (!stats.isSocket() || stats.isSymbolicLink() || Number(stats.uid) !== process.getuid?.()) {
        throw new CrossProcessLockError("custody lock bind identity is invalid", "io");
      }
      // Capture at successful bind, before chmod or an awaited continuation can observe a successor.
      record.socketIdentity = Object.freeze(stats);
      record.state = "bound_identity_validated";
    };
    const onError = (error: Error): void => {
      // Listen errors mean Node already disposed its handle; there is no remaining unlink obligation.
      record.state = "closed";
      refundKernelListener(record);
      reject(error);
    };
    record.server.once("error", onError);
    try {
      record.server.listen({ path: record.socketPath, exclusive: true }, () => {
        record.server.off("error", onError);
        try { capture(); resolve(); } catch (error) { reject(error); }
      });
    } catch (error) {
      record.server.off("error", onError);
      onError(error as Error);
      return;
    }
    if (record.server.listening) {
      try { capture(); } catch (error) { reject(error); }
    }
  });
}

async function probeSocketOwner(
  path: string,
): Promise<"live" | "stale" | "unknown"> {
  return await new Promise((resolve) => {
    let settled = false;
    const socket = createConnection(path);
    const finish = (value: "live" | "stale" | "unknown"): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      resolve(value);
    };
    const timer = setTimeout(() => finish("unknown"), KERNEL_SOCKET_PROBE_TIMEOUT_MS);
    socket.once("connect", () => finish("live"));
    socket.once("error", (error) => {
      const code = errorCode(error);
      finish(code === "ECONNREFUSED" || code === "ENOENT" ? "stale" : "unknown");
    });
  });
}

async function rejectAfterKernelDisposal(record: AcquiredKernelLock, error: unknown): Promise<never> {
  const primary = error instanceof CrossProcessLockError ? error
    : new CrossProcessLockError(`kernel custody lock acquisition failed: ${errorMessage(error)}`, "io", { cause: error });
  try { await releaseKernelLock(record); }
  catch (disposalError) {
    if (disposalError !== primary && disposalError !== error) {
      // eslint-disable-next-line preserve-caught-error -- intentional: the acquisition failure is the cause; the disposal error is carried in errors[]
      throw new AggregateError([primary, disposalError], "kernel lock acquisition and disposal failed", { cause: primary });
    }
  }
  throw primary;
}

function releaseKernelLock(
  acquired: AcquiredKernelLock,
  timeoutMs = KERNEL_LOCK_RELEASE_TIMEOUT_MS,
): Promise<void> {
  // A cached refusal or pending result survives close events and every repeated release.
  if (acquired.disposal) return acquired.disposal;
  if (acquired.failure) {
    return acquired.disposal = Promise.reject(acquired.failure).finally(() => reapKernelTestHelper(acquired));
  }
  if (acquired.state === "closed" || acquired.state === "never_bound") {
    acquired.state = "closed";
    refundKernelListener(acquired);
    return acquired.disposal = reapKernelTestHelper(acquired);
  }
  let resolve!: () => void;
  let reject!: (error: unknown) => void;
  acquired.disposal = new Promise<void>((yes, no) => { resolve = yes; reject = no; })
    .finally(() => reapKernelTestHelper(acquired));
  let settled = false;
  // eslint-disable-next-line prefer-const -- assigned once below, after the closures that read it are created
  let timer: ReturnType<typeof setTimeout> | undefined;
  const fail = (cause: unknown): void => {
    if (settled) return;
    settled = true;
    // Must match the release diagnostics recognised by isMasterSessionCleanupFailure in cli.ts.
    acquired.failure = cause instanceof CrossProcessLockError ? cause
      : new CrossProcessLockError("custody lock listener close failed", "io", { cause });
    if (timer && acquired.state === "closed") clearTimeout(timer);
    reject(acquired.failure);
  };
  try {
    if (acquired.state !== "bound_identity_validated") {
      // Must match the release diagnostics recognised by isMasterSessionCleanupFailure in cli.ts.
      throw new CrossProcessLockError("custody lock bind identity is unknown", "holder-lost");
    }
    // Close unlinks synchronously, so only fresh synchronous ancestry and ownership may authorize it.
    assertKernelListenerAdmission(acquired);
  } catch (cause) {
    // Must match the release diagnostics recognised by isMasterSessionCleanupFailure in cli.ts.
    const error = cause instanceof CrossProcessLockError ? cause
      : new CrossProcessLockError("custody lock ownership validation failed", "io", { cause });
    fail(retainKernelListener(acquired, error));
    return acquired.disposal;
  }
  acquired.state = "closing";
  const closed = (): void => {
    acquired.state = "closed";
    refundKernelListener(acquired);
    if (timer && settled) clearTimeout(timer);
  };
  acquired.server.once("close", closed);
  timer = setTimeout(() => {
    // Once close was called no further unlink is owed; timeout refunds once without retry or retention.
    acquired.state = "closed";
    refundKernelListener(acquired);
    // Must match the release diagnostics recognised by isMasterSessionCleanupFailure in cli.ts.
    fail(new CrossProcessLockError(`process-owned custody lock listener did not close within ${timeoutMs}ms`, "holder-lost"));
  }, timeoutMs);
  timer.unref?.();
  try {
    acquired.server.close(error => {
      if (settled) return;
      if (error) { fail(error); return; }
      void finishKernelClose(acquired).then(() => {
        if (!settled) { settled = true; if (timer && acquired.state === "closed") clearTimeout(timer); resolve(); }
      }, fail);
    });
  } catch (error) { fail(error); }
  return acquired.disposal;
}

async function reapKernelTestHelper(record: AcquiredKernelLock): Promise<void> {
  if (!record.testHelper) return;
  // Disposal completes only after the observer's pipes and process have closed, including failed spawns.
  record.testHelper.stdin.end();
  record.testHelper.kill("SIGTERM");
  await record.testHelperClosed;
}

async function finishKernelClose(acquired: AcquiredKernelLock): Promise<void> {
  // The fallback may inspect only the captured inode after a successful close callback.
  const after = await lstat(acquired.socketPath, { bigint: true }).catch(error => {
    if (errorCode(error) === "ENOENT") return null;
    throw error;
  });
  if (after !== null && acquired.socketIdentity &&
      after.dev === acquired.socketIdentity.dev && after.ino === acquired.socketIdentity.ino) {
    assertOwnedSocket(acquired.socketPath, after);
    let scaffoldPath = acquired.reaperScaffoldPath;
    if (!scaffoldPath) {
      // A transient probe uses the shared probe scaffold so fallback has serialized authority without per-probe growth.
      const name = ".probe.reaper";
      await ensureInertLockScaffold(dirname(acquired.socketPath), name);
      scaffoldPath = join(dirname(acquired.socketPath), name);
    }
    const outcome = await reapStaleSocketWithSerializedAuthority(acquired.socketPath,
      { dev: String(after.dev), ino: String(after.ino) }, scaffoldPath, acquired.host);
    // A release has no later look, so a helper stopped at its deadline is a failed release, never a quiet one.
    if (outcome === "state_SLOW") throw slowReaperRefusal();
  }
}

function asFilesystemCapabilities(
  storage: StorageBackend,
): FilesystemStorageCapabilities | undefined {
  const candidate = storage as Partial<FilesystemStorageCapabilities>;
  if (
    typeof candidate.namespacePath === "function" &&
    typeof candidate.writeDurable === "function"
  ) {
    return candidate as FilesystemStorageCapabilities;
  }
  return undefined;
}

function asNamespaceLockCapabilities(
  storage: StorageBackend,
): NamespaceLockStorageCapabilities | undefined {
  const candidate = storage as Partial<NamespaceLockStorageCapabilities>;
  return typeof candidate.withNamespaceLock === "function"
    ? candidate as NamespaceLockStorageCapabilities
    : undefined;
}

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
}

function errorCode(err: unknown): string | undefined {
  return err instanceof Error && "code" in err
    ? String((err as NodeJS.ErrnoException).code)
    : undefined;
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
