/** Bounded plain O_EXCL locks and process-owned Unix socket custody locks. */
import { lstat, mkdir, open, rm } from "node:fs/promises";
import { randomBytes } from "node:crypto";
import { dirname, join } from "node:path";
import type { StorageBackend, NamespaceLockStorageCapabilities } from "./interface.js";
import { CrossProcessLockError, type BaseCrossProcessLockOptions, type CrossProcessLockLease, type MasterWriteBarrierOptions, type MasterWriteBarrierLease, type KernelLockCapability } from "./lock-contract.js";
import { acquireSharedBarrier, acquireSocket, filesystem, finishWithRelease, registerReleaseKernelLock, retainListener, socketCoordinates, waitBudget, type KernelReleaseFn } from "./master-write-barrier.js";
import { code, assertLocalFilesystem, assertPrivateDirectory, ensureInertLockScaffold, ensureKernelSocketRuntimeDirectory, kernelBackedCrossProcessLockPlatformSupported } from "./lock-runtime.js";
import { filesystemOperator, isPrivilegedFilesystemParent, operatorChange } from "./operator-fs.js";

export { CrossProcessLockError } from "./lock-contract.js";
export type { CrossProcessLockErrorKind, KernelLockCapability, CrossProcessLockLease, MasterWriteBarrierLease, MasterWriteBarrierOptions } from "./lock-contract.js";
export interface CrossProcessLockOptions extends BaseCrossProcessLockOptions {
  /** Test-only monotonic clock; must match __testMonotonicNow in operational/audit-log.ts. */
  __testMonotonicNow?: () => number;
}
function releaseKernelLock(input: Parameters<KernelReleaseFn>[0]): Promise<void> {
  try {
    if (!input.identityReady) {
      throw new CrossProcessLockError("custody lock bind identity is unknown", "holder-lost");
    }
    input.held();
  } catch (cause) {
    retainListener(input.server);
    const error = cause instanceof CrossProcessLockError ? cause
      : new CrossProcessLockError("custody lock ownership validation failed", "io", { cause });
    return Promise.reject(error);
  }
  input.markReleased();
  return new Promise<void>((resolve, reject) => {
    const timer = setTimeout(
      () => {
        retainListener(input.server);
        reject(new CrossProcessLockError(`process-owned custody lock listener did not close within ${input.timeoutMs}ms`, "poisoned"));
      },
      input.timeoutMs,
    );
    input.server.close(error => {
      clearTimeout(timer);
      if (error) {
        reject(error instanceof CrossProcessLockError ? error : new CrossProcessLockError("custody lock listener close failed", "io", { cause: error }));
      } else {
        input.onClosed();
        resolve();
      }
    });
  });
}
registerReleaseKernelLock(releaseKernelLock);
export { CROSS_PROCESS_LOCK_TIMEOUT_MS, CROSS_PROCESS_LOCK_RETRY_MS, KERNEL_LOCK_RELEASE_TIMEOUT_MS, MAX_RETAINED_KERNEL_LOCK_LISTENERS, assertStorageMasterWriteBarrierHeld, withExclusiveMasterRotationBarrier, __testListMasterBarrierReaderSockets } from "./master-write-barrier.js";
export { KERNEL_SOCKET_PATH_MAX_BYTES, kernelBackedCrossProcessLockPlatformSupported, resolveAuditGuardRuntimeRoot, AUDIT_GUARD_GETCONF_TIMEOUT_MS, auditGuardDarwinUserTempDir, custodyLockRootFits, resolveCustodyLockRoot, ensureKernelSocketRuntimeDirectory } from "./lock-runtime.js";
export type { CustodyLockRootContext } from "./lock-runtime.js";

// Must match re-exports in exit-import-journal.ts and exit/bundle.ts; one admission domain.
export const EXIT_IMPORT_JOURNAL_NAMESPACE = "_exit_import_journal";
export const EXIT_ADMISSION_LOCK_FILE = "admission.lock";
export const EXIT_ADMISSION_LOCK_TIMEOUT_MS = 10_000; // Ten seconds for contenders, never holder expiry.
/** Exit's caller-facing contention error preserves the existing storage_busy reason. */
export class ExitAdmissionLockError extends Error {
  readonly reason = "storage_busy" as const;
  constructor(message: string) { super(message); this.name = "ExitAdmissionLockError"; }
}
/** Compatibility seam: a retained listener cannot be reset out of process-lifetime ownership. */
export function resetKernelLockPoisonForTests(): void {}
/** Exercise an actual listener; no platform command or reaper is required for exclusion. */
export async function probeKernelBackedCrossProcessLockCapability(host: NodeJS.Platform = process.platform, _legacyCanExecute?: (command: string) => Promise<void>, targetLockDirectory?: string, runtimeRoot?: string): Promise<KernelLockCapability> {
  if (!kernelBackedCrossProcessLockPlatformSupported(host)) return { available: false, reason: `unsupported host platform ${host}` };
  let bound = false;
  try {
    if (targetLockDirectory) {
      let ancestor = targetLockDirectory;
      for (;;) {
        try {
          const value = await lstat(ancestor);
          if (ancestor === targetLockDirectory) assertPrivateDirectory(value, filesystemOperator(targetLockDirectory).uid);
          await assertLocalFilesystem(ancestor, host); break;
        } catch (error) {
          if (code(error) !== "ENOENT" || dirname(ancestor) === ancestor) throw error;
          ancestor = dirname(ancestor);
        }
      }
    }
    const runtime = await ensureKernelSocketRuntimeDirectory(undefined, undefined, runtimeRoot);
    const lease = await acquireSocket(join(runtime, `${randomBytes(12).toString("hex")}.sock`));
    bound = true;
    await lease.release();
    return { available: true, command: "process-owned-unix-domain-socket" };
  } catch (error) {
    if (bound || (error instanceof CrossProcessLockError && error.kind === "poisoned")) throw error;
    return { available: false, reason: error instanceof Error ? error.message : String(error) };
  }
}
function inertLease(): CrossProcessLockLease { return { signal: new AbortController().signal, assertHeld() {} }; }
function namespaceCapability(storage: StorageBackend): NamespaceLockStorageCapabilities | undefined {
  const value = storage as StorageBackend & Partial<NamespaceLockStorageCapabilities>;
  return typeof value.withNamespaceLock === "function" ? value as NamespaceLockStorageCapabilities : undefined;
}
/** Use the backend's inode-bound namespace capability, falling back only for ordinary storage locks. */
export async function withCrossProcessLock<T>(storage: StorageBackend, namespace: string, name: string, operation: (lease: CrossProcessLockLease) => Promise<T>, options: CrossProcessLockOptions = {}): Promise<T> {
  const capability = namespaceCapability(storage);
  if (capability) return capability.withNamespaceLock(namespace, name, operation, options);
  const backend = filesystem(storage);
  return backend ? withPathLock(backend.namespacePath(namespace), name, operation, { ...options, operator: backend.filesystemOwner ?? options.operator }) : operation(inertLease());
}
/** Custody callers require explicit backend participation; absence always refuses before mutation. */
export async function withRequiredCrossProcessLock<T>(storage: StorageBackend, namespace: string, name: string, operation: (lease: CrossProcessLockLease) => Promise<T>, options: CrossProcessLockOptions = {}): Promise<T> {
  const capability = namespaceCapability(storage);
  if (!capability) throw new CrossProcessLockError("storage backend does not expose the required namespace-lock capability", "capability");
  return capability.withNamespaceLock(namespace, name, operation, options);
}
/** Plain locks never stale-break; kernel locks recover only after serialized ECONNREFUSED proof. */
export async function withPathLock<T>(directory: string, name: string, operation: (lease: CrossProcessLockLease) => Promise<T>, rawOptions: CrossProcessLockOptions = {}): Promise<T> {
  const options: CrossProcessLockOptions = rawOptions.__testMonotonicNow ? { ...rawOptions, monotonicNow: rawOptions.__testMonotonicNow } : rawOptions;
  const budget = waitBudget(options);
  budget.check();
  const operator = options.operator ?? filesystemOperator(directory);
  if (options.kernelBacked) {
    const coords = await socketCoordinates(directory, name, { ...options, operator });
    // The zero-byte target marker remains a freshness contract, never a lock or reaper scaffold.
    if (options.scaffold !== false) {
      if (isPrivilegedFilesystemParent()) await operatorChange({ op: "scaffold", path: join(directory, name), base: directory, name }, operator);
      else await ensureInertLockScaffold(directory, name, false, options.expectedDirOwnerUid ?? operator.uid);
    }
    budget.check();
    const socket = await acquireSocket(coords.socketPath, options);
    return finishWithRelease(async () => {
      const lease: CrossProcessLockLease = { signal: socket.signal, assertHeld() { socket.assertHeld(); coords.assertHeld(); } };
      budget.check(); lease.assertHeld();
      const result = await operation(lease);
      lease.assertHeld(); return result;
    }, socket.release);
  }
  if (isPrivilegedFilesystemParent()) {
    await operatorChange({ op: "mkdir", path: directory, base: directory, mode: 0o700 }, operator);
    const path = join(directory, name);
    let attempt = 0;
    for (;;) {
      budget.check();
      const acquired = await operatorChange({
        op: "exclusive", path, base: directory, mode: 0o600,
        data: JSON.stringify({ pid: process.pid, acquired_at: new Date().toISOString(), ...options.metadata }),
      }, operator).then(() => true, error => { if (code(error) === "EEXIST") return false; throw error; });
      if (acquired) break;
      options.onContended?.(++attempt);
      await budget.retry();
    }
    return finishWithRelease(() => { budget.check(); return operation(inertLease()); },
      async () => { await operatorChange({ op: "unlink", path, base: directory, missingOk: true }, operator); });
  }
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const path = join(directory, name);
  let attempt = 0;
  for (;;) {
    budget.check();
    const handle = await open(path, "wx", 0o600).catch(error => {
      if (code(error) === "EEXIST") return undefined;
      throw new CrossProcessLockError("cross-process lock could not be acquired", "io", { cause: error });
    });
    if (!handle) { options.onContended?.(++attempt); await budget.retry(); continue; }
    // Once O_EXCL succeeds, every error path owns cleanup, including metadata failure or cancellation.
    return finishWithRelease(async () => {
      await finishWithRelease(async () => {
        budget.check();
        await handle.writeFile(JSON.stringify({ pid: process.pid, acquired_at: new Date().toISOString(), ...options.metadata }));
        await handle.sync();
      }, () => handle.close());
      budget.check();
      return operation(inertLease());
    }, () => rm(path, { force: true }));
  }
}
/** Acquire before unlocking a master; release only after the session's last write. */
export async function acquireMasterWriteBarrier(storage: StorageBackend, namespace: string, name: string, options: MasterWriteBarrierOptions = {}): Promise<MasterWriteBarrierLease> {
  return acquireSharedBarrier(storage, namespace, name, options);
}
