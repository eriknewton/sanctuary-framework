/** Shared lock contracts; no storage imports, so interface.ts has no reverse edge. */
export type CrossProcessLockErrorKind =
  | "capability"
  | "scaffold-integrity"
  | "contention"
  | "holder-lost"
  | "operation_aborted"
  | "poisoned"
  | "io";
export class CrossProcessLockError extends Error {
  readonly kind: CrossProcessLockErrorKind;
  declare readonly diagnosticReason?: "probe-unknown" | "reaper-deadline";
  constructor(message: string, kind: CrossProcessLockErrorKind = "io", options?: ErrorOptions & {
    diagnosticReason?: CrossProcessLockError["diagnosticReason"];
  }) {
    super(message, options);
    this.name = "CrossProcessLockError";
    this.kind = kind;
    if (options?.diagnosticReason !== undefined) {
      Object.defineProperty(this, "diagnosticReason", { value: options.diagnosticReason });
    }
  }
}
export type KernelLockCapability =
  | { readonly available: true; readonly command: string }
  | { readonly available: false; readonly reason: string };

/** Options shared with NamespaceLockOptions in interface.ts; test hooks are excluded from that public capability. */
export interface CrossProcessLockOptions {
  /** Explicit validated rendezvous; must match runtimeRoot in operational/audit-log.ts. */
  runtimeRoot?: string;
  /** Custody principal; must match expectedDirOwnerUid in operational/audit-log.ts. */
  expectedDirOwnerUid?: number;
  scaffold?: boolean;
  /** Caller deadline in performance.now units; must match monotonicDeadlineMs in operational/audit-log.ts. */
  monotonicDeadlineMs?: number;
  __testMonotonicNow?: () => number;
  timeoutMs?: number;
  retryMs?: number;
  abortSignal?: AbortSignal;
  metadata?: Record<string, unknown>;
  onContended?: (attempt: number) => void;
  /** True uses a process-owned socket; false uses O_EXCL with no stale-break. */
  kernelBacked?: boolean;
  /** Legacy compatibility only: direct listeners have no helper PID to report. */
  __testAfterKernelHolderAcquired?: (pid: number) => void;
  __testAfterDirectoryCapabilityAcquired?: (
    storageRootPid: number,
    fortressRootPid: number,
    lockedNamespacePid?: number,
  ) => void;
  __testDirectoryCapabilityTimeoutMs?: number;
  __testCloseNamespaceCapability?: (
    kind: "root-worker" | "parent-worker" | "namespace-worker" |
      "root-fd" | "parent-fd" | "namespace-fd",
    close: () => Promise<unknown>,
  ) => Promise<unknown>;
  __testOnKernelHolderLoss?: (error: CrossProcessLockError) => void;
  __testReleaseTimeoutMs?: number;
  __testAfterStaleReaperStarted?: (pid: number) => void;
  __testAfterStaleSocketReaped?: (path: string) => void | Promise<void>;
  __testAfterKernelSocketAcquired?: (path: string) => void | Promise<void>;
  __testForceKernelProbeUnknown?: () => boolean;
  __testPlatform?: NodeJS.Platform;
}
/** A critical section must check this lease before every protected step; storage fills inode-bound capabilities. */
export interface CrossProcessLockLease {
  readonly signal: AbortSignal;
  readonly stableStorageRoot?: string;
  readonly stableStorageParent?: string;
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
  readonly stableFortressFiles?: {
    read(name: string): Promise<Uint8Array | null>;
    write(name: string, data: Uint8Array, mode?: number): Promise<void>;
    delete(name: string): Promise<boolean>;
    restoreFreshLockScaffold(lockFileName: string): Promise<void>;
    cleanupFreshInitRecoveryResidue(lockFileName: string): Promise<boolean>;
  };
  assertHeld(): void;
}

/** Keep the shared session alive through its last write; release makes later writes fail closed. */
export interface MasterWriteBarrierLease {
  readonly signal: AbortSignal;
  readonly filesystemBacked: boolean;
  readonly socketPath?: string;
  assertSessionHeld(): void;
  assertHeld(): void;
  release(): Promise<void>;
}
/** Shared/exclusive session admission, with explicit environmental-only read or legacy-daemon degradation. */
export interface MasterWriteBarrierOptions {
  timeoutMs?: number;
  retryMs?: number;
  __testAfterSharedSocketAcquired?: (path: string) => void;
  __testAfterSharedBarrierContention?: () => void | Promise<void>;
  __testAfterExclusiveSocketAcquired?: (path: string) => void | Promise<void>;
  __testAfterExclusiveDrain?: () => void | Promise<void>;
  __testReleaseTimeoutMs?: number;
  __testPlatform?: NodeJS.Platform;
  /** Only capability failures can degrade; structural tampering must still refuse. */
  degradeOnEnvironmentalLoss?: "read-only" | "inert";
  requireKernelAdmission?: boolean;
  __testGetuid?: () => number | undefined;
}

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
