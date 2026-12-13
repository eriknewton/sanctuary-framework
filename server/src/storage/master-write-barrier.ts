/** Process-owned Unix sockets and the shared/exclusive master-session barrier. */
import { AsyncLocalStorage } from "node:async_hooks";
import { createHash, randomBytes } from "node:crypto";
import { chmodSync, lstatSync, unlinkSync, type Stats } from "node:fs";
import { lstat, open, opendir, unlink } from "node:fs/promises";
import { createConnection, createServer, type Server } from "node:net";
import { basename, dirname, join } from "node:path";
import { setTimeout as pause } from "node:timers/promises";
import type { StorageBackend, FilesystemStorageCapabilities } from "./interface.js";
import { CrossProcessLockError, type BaseCrossProcessLockOptions, type MasterWriteBarrierOptions, type MasterWriteBarrierLease } from "./lock-contract.js";
import { code, same, directoryWitness, ensureKernelSocketRuntimeDirectory, KERNEL_SOCKET_PATH_MAX_BYTES, kernelBackedCrossProcessLockPlatformSupported } from "./lock-runtime.js";
import { filesystemOperator, isPrivilegedFilesystemParent } from "./operator-fs.js";

export const CROSS_PROCESS_LOCK_TIMEOUT_MS = 5_000; // Five seconds to acquire, never a holder expiry.
export const CROSS_PROCESS_LOCK_RETRY_MS = 100; // Ten contention polls per second.
export const KERNEL_LOCK_RELEASE_TIMEOUT_MS = 2_000; // Bound close without abandoning ownership.
export const MAX_RETAINED_KERNEL_LOCK_LISTENERS = 64; // Process-wide budget including pending and failed disposal.
const PROBE_MS = 500; // Half-second maximum for a liveness probe.
const MAX_READERS = MAX_RETAINED_KERNEL_LOCK_LISTENERS; // Per barrier cross-process reader quota.
const MAX_RUNTIME_DIR_SCAN_ENTRIES = 16_384; // Shared runtime directory scan bound across multiple fortresses and legacy markers.
const registryKey = Symbol.for("sanctuary.simple-kernel-lock-listeners.v1");
const guardKey = Symbol.for("sanctuary.simple-kernel-lock-before-exit-guard.v1");
const shared = globalThis as typeof globalThis & { [registryKey]?: Set<Server>; [guardKey]?: boolean };
const listeners = shared[registryKey] ??= new Set<Server>();
export function retainListener(server: Server): void {
  if (!shared[guardKey]) {
    // Synchronous before unref: exit on drain before libuv's normal handle teardown unlinks a successor's socket.
    process.once("beforeExit", code => process.exit(code));
    shared[guardKey] = true;
  }
  server.unref();
}
export interface SocketLease { socketPath: string; signal: AbortSignal; assertHeld(): void; unref(): void; release(): Promise<void> }
export function filesystem(storage: StorageBackend): (StorageBackend & FilesystemStorageCapabilities) | undefined {
  const value = storage as StorageBackend & Partial<FilesystemStorageCapabilities>;
  return typeof value.namespacePath === "function" ? value as StorageBackend & FilesystemStorageCapabilities : undefined;
}
export type KernelReleaseFn = (input: {
  server: Server;
  identityReady: boolean;
  held: () => void;
  markReleased: () => void;
  onClosed: () => void;
  timeoutMs: number;
}) => Promise<void>;
let customReleaseKernelLock: KernelReleaseFn | undefined;
export function registerReleaseKernelLock(fn: KernelReleaseFn): void { customReleaseKernelLock = fn; }
export function waitBudget(options: BaseCrossProcessLockOptions) {
  const useMonotonic = options.monotonicNow !== undefined || options.monotonicDeadlineMs !== undefined;
  const now = options.monotonicNow ?? (useMonotonic ? () => performance.now() : () => Date.now());
  const local = options.timeoutMs ?? CROSS_PROCESS_LOCK_TIMEOUT_MS;
  const deadline = Math.min(now() + local, options.monotonicDeadlineMs ?? Infinity);
  const zeroWait = local === 0 && options.monotonicDeadlineMs === undefined;
  return {
    check(waited = false) {
      if (options.abortSignal?.aborted) throw new CrossProcessLockError("lock wait aborted", "operation_aborted");
      if ((waited || !zeroWait) && now() >= deadline) throw new CrossProcessLockError(`Cross-process lock remained held >${local}ms past acquisition deadline; refusing to proceed concurrently`, "contention");
    },
    async retry() {
      this.check(true);
      try { await pause(Math.max(0, Math.min(options.retryMs ?? CROSS_PROCESS_LOCK_RETRY_MS, Math.ceil(deadline - now()))), undefined, { signal: options.abortSignal }); }
      catch (cause) { throw new CrossProcessLockError("lock wait aborted", "operation_aborted", { cause }); }
      this.check(true);
    },
  };
}
async function snapshot(path: string): Promise<Stats | undefined> {
  try { return await lstat(path); } catch (error) { if (code(error) === "ENOENT") return undefined; throw error; }
}
function assertSocket(s: Stats): void {
  // Only a same-uid socket can be liveness-probed for removal; arbitrary files and links never authorize cleanup.
  if (!s.isSocket() || s.uid !== process.getuid?.()) throw new CrossProcessLockError("unexpected custody socket shape or owner", "scaffold-integrity");
}
function probe(path: string): Promise<"live" | "dead" | "unknown"> {
  return new Promise(resolve => {
    const socket = createConnection(path);
    const timer = setTimeout(() => finish("unknown"), PROBE_MS);
    function finish(value: "live" | "dead" | "unknown") { clearTimeout(timer); socket.destroy(); resolve(value); }
    socket.once("connect", () => finish("live"));
    socket.once("error", error => finish(code(error) === "ECONNREFUSED" ? "dead" : "unknown"));
  });
}
async function cleanupGuard(path: string): Promise<(() => Promise<void>) | undefined> {
  const guardPath = `${path}.reap.lock`;
  const guard = await open(guardPath, "wx", 0o600).catch(error => { if (code(error) === "EEXIST") return undefined; throw error; });
  return guard && (() => finishWithRelease(() => guard.close(), async () => { unlinkSync(guardPath); }));
}
/** Continuing paths: absent -> retry bind; live/unknown -> wait; twice-refused same inode under guard -> unlink. */
async function clearDeadSocket(path: string, options: BaseCrossProcessLockOptions = {}): Promise<boolean> {
  const before = await snapshot(path);
  if (!before) return true;
  assertSocket(before);
  if (options.__testForceKernelProbeUnknown?.() || await probe(path) !== "dead") return false;
  const releaseGuard = await cleanupGuard(path);
  if (!releaseGuard) return false; // A crashed cleanup guard needs explicit operator recovery; never stale-break O_EXCL.
  try {
    const current = await snapshot(path);
    if (!current) return true;
    if (!same(before, current)) return false;
    assertSocket(current);
    if (await probe(path) !== "dead") return false;
    const last = await snapshot(path);
    // The serialized second probe and inode check prevent a delayed reaper from deleting a successor.
    if (!last || !same(current, last)) return false;
    await unlink(path);
    return true;
  } finally { await releaseGuard(); }
}
/** Bind directly in the private runtime directory; no advisory-lock subprocess owns this lease. */
export async function acquireSocket(socketPath: string, options: BaseCrossProcessLockOptions = {}): Promise<SocketLease> {
  if (Buffer.byteLength(socketPath) > KERNEL_SOCKET_PATH_MAX_BYTES) throw new CrossProcessLockError("socket path exceeds 100-byte limit", "capability");
  const budget = waitBudget(options);
  budget.check();
  let contentions = 0;
  for (;;) {
    budget.check();
    if (listeners.size >= MAX_RETAINED_KERNEL_LOCK_LISTENERS) throw new CrossProcessLockError("Kernel lock retention limit reached; restart after outstanding work settles", "poisoned");
    const parent = lstatSync(dirname(socketPath));
    const server = createServer(socket => { socket.on("error", () => {}); socket.destroy(); });
    listeners.add(server); // Reserve before awaiting bind, including concurrent admission waves.
    const controller = new AbortController();
    let identity: Stats | undefined;
    let closing: Promise<void> | undefined;
    let holderLostError: CrossProcessLockError | undefined;
    let released = false;
    const held = () => {
      if (holderLostError) throw holderLostError;
      try {
        if (released || controller.signal.aborted || !server.listening || !identity) throw new Error("listener no longer held");
        const current = lstatSync(socketPath);
        if (!same(parent, lstatSync(dirname(socketPath))) || !same(identity, current)) throw new Error("socket identity changed");
        assertSocket(current);
        if ((current.mode & 0o777) !== 0o600) throw new Error("socket permissions changed");
      } catch (cause) {
        controller.abort();
        holderLostError = new CrossProcessLockError("kernel lock socket identity was lost", "holder-lost", { cause });
        throw holderLostError;
      }
    };
    const release = (): Promise<void> => {
      if (closing) return closing;
      const timeoutMs = options.__testReleaseTimeoutMs ?? KERNEL_LOCK_RELEASE_TIMEOUT_MS;
      if (customReleaseKernelLock) {
        closing = customReleaseKernelLock({
          server,
          identityReady: identity !== undefined,
          held,
          markReleased: () => { released = true; controller.abort(); },
          onClosed: () => { listeners.delete(server); },
          timeoutMs,
        });
        return closing;
      }
      try { held(); }
      catch (error) { retainListener(server); return Promise.reject(error); }
      released = true; controller.abort();
      closing = new Promise<void>((resolve, reject) => {
        const timer = setTimeout(() => {
          retainListener(server);
          reject(new CrossProcessLockError(`process-owned custody lock listener did not close within ${timeoutMs}ms`, "poisoned"));
        }, timeoutMs);
        server.close(error => {
          clearTimeout(timer);
          if (error) reject(error instanceof CrossProcessLockError ? error : new CrossProcessLockError("custody lock listener close failed", "io", { cause: error }));
          else { listeners.delete(server); resolve(); }
        });
      });
      return closing;
    };
    let releaseGuard: (() => Promise<void>) | undefined;
    try { releaseGuard = await cleanupGuard(socketPath); }
    catch (error) { listeners.delete(server); throw error; }
    if (!releaseGuard) {
      listeners.delete(server); await options.onContended?.(++contentions); await budget.retry(); continue;
    }
    try {
      // Bind shares cleanup's guard: ECONNREFUSED during a peer's bind-before-listen window cannot authorize unlink.
      try { await new Promise<void>((resolve, reject) => { server.once("error", reject); server.listen({ path: socketPath, readableAll: false, writableAll: false }, resolve); }); }
      finally { await releaseGuard(); }
    } catch (error) {
      if (server.listening) { retainListener(server); throw new CrossProcessLockError("bound listener cleanup guard failed", "poisoned", { cause: error }); }
      listeners.delete(server); // Failed bind never owned the pathname; calling close here could unlink a peer.
      if (code(error) !== "EADDRINUSE") throw new CrossProcessLockError("kernel listener bind failed", "io", { cause: error });
      await options.onContended?.(++contentions);
      budget.check();
      if (await clearDeadSocket(socketPath, options)) {
        await options.__testAfterStaleSocketReaped?.(socketPath);
        // Zero-wait allows exactly one recovery attempt, never an unbounded series of stale owners.
        if (options.timeoutMs === 0 && contentions > 1) budget.check(true);
        continue;
      }
      await budget.retry();
      continue;
    }
    server.on("error", () => controller.abort());
    try {
      identity = lstatSync(socketPath);
      assertSocket(identity);
      chmodSync(socketPath, 0o600);
      held();
      if (options.__testAfterKernelHolderAcquired && options.__testAfterKernelHolderAcquired.length === 0) {
        options.__testAfterKernelHolderAcquired(process.pid);
      }
      if (options.__testAfterKernelSocketAcquired) await options.__testAfterKernelSocketAcquired(socketPath);
      budget.check(); held();
      return { socketPath, signal: controller.signal, assertHeld: held, unref: () => { server.unref(); }, release };
    } catch (error) { return finishWithRelease(async () => { throw error; }, release); }
  }
}
/** Keep both failures observable; cleanup never discards the protected operation's error. */
export async function finishWithRelease<T>(operation: () => Promise<T>, release: () => Promise<void>): Promise<T> {
  let failed = false, failure: unknown, result!: T;
  try { result = await operation(); } catch (error) { failed = true; failure = error; }
  try { await release(); } catch (error) {
    // eslint-disable-next-line preserve-caught-error -- the operation remains the cause; disposal is retained in errors[].
    if (failed) throw new AggregateError(Object.is(failure, error) ? [failure] : [failure, error], "operation and lock release failed", { cause: failure });
    throw error;
  }
  if (failed) throw failure;
  return result;
}
export async function socketCoordinates(directory: string, name: string, options: BaseCrossProcessLockOptions = {}) {
  const host = options.__testPlatform ?? process.platform;
  const target = await directoryWitness(directory, options.expectedDirOwnerUid, host, options.operator);
  const runtime = await ensureKernelSocketRuntimeDirectory(undefined, undefined, options.runtimeRoot, host);
  const root = await directoryWitness(runtime, process.getuid?.(), host, undefined, true);
  // Preserve the existing 40-hex gate and 24-hex reader prefix so every barrier consumer recognizes these sockets.
  const digest = createHash("sha256").update(`${target.identity}:${name}`).digest("hex");
  return { socketPath: join(runtime, `${digest.slice(0, 40)}.sock`), readers: join(runtime, `${digest.slice(0, 24)}.reader-`),
    assertHeld() { target.assertHeld(); root.assertHeld(); } };
}
const sessions = new WeakMap<StorageBackend, Set<MasterWriteBarrierLease>>();
const exclusive = new AsyncLocalStorage<{ storage: StorageBackend; assertHeld(): void }>();
/** Every raw mutation after unlock requires a live shared session or the current exclusive rotation. */
export function assertStorageMasterWriteBarrierHeld(storage: StorageBackend): void {
  const scope = exclusive.getStore();
  if (scope?.storage === storage) return scope.assertHeld();
  const leases = sessions.get(storage);
  if (!leases) return;
  if (!leases.size) throw new CrossProcessLockError("master write session was released; refusing a later raw fortress mutation", "holder-lost");
  for (const lease of leases) lease.assertHeld();
}
function session(storage: StorageBackend, socket?: SocketLease, refusal?: Error, witness?: () => void): MasterWriteBarrierLease {
  let released = false;
  const controller = new AbortController();
  const lease: MasterWriteBarrierLease = {
    signal: socket?.signal ?? controller.signal, filesystemBacked: !!socket || !!refusal, socketPath: socket?.socketPath,
    assertSessionHeld() {
      if (released) throw new CrossProcessLockError("master write session was released; refusing a later raw fortress mutation", "holder-lost");
      socket?.assertHeld(); witness?.();
    },
    assertHeld() { lease.assertSessionHeld(); if (refusal) throw refusal; },
    async release() {
      if (released) return;
      released = true; controller.abort(); sessions.get(storage)?.delete(lease);
      await socket?.release();
    },
  };
  if (lease.filesystemBacked) { const registry = sessions.get(storage) ?? new Set(); registry.add(lease); sessions.set(storage, registry); }
  return lease;
}
async function readerPaths(path: string): Promise<string[]> {
  const result: string[] = [];
  const directory = await opendir(dirname(path));
  let scanned = 0;
  for await (const entry of directory) {
    if (++scanned > MAX_RUNTIME_DIR_SCAN_ENTRIES) throw new CrossProcessLockError("custody runtime entry quota exceeded; inspect stale entries", "capability");
    if (!entry.name.startsWith(basename(path)) || !entry.name.endsWith(".sock")) continue;
    if (result.length >= MAX_READERS) throw new CrossProcessLockError("master reader quota exceeded", "capability");
    result.push(join(dirname(path), entry.name));
  }
  return result;
}
async function liveReaders(path: string, check: () => void): Promise<number> {
  let live = 0;
  for (const reader of await readerPaths(path)) { check(); if (!await clearDeadSocket(reader)) live++; }
  return live;
}
async function barrierCoordinates(storage: StorageBackend, namespace: string, name: string, options: MasterWriteBarrierOptions) {
  const backend = filesystem(storage);
  if (!backend) return undefined;
  const directory = backend.namespacePath(namespace);
  const operator = backend.filesystemOwner ?? (isPrivilegedFilesystemParent() ? filesystemOperator(directory) : undefined);
  const uid = options.__testGetuid ? options.__testGetuid() : (operator?.uid ?? process.getuid?.());
  if (uid === undefined) throw new CrossProcessLockError("Unix process owner identity unavailable", "capability");
  return socketCoordinates(directory, name, { __testPlatform: options.__testPlatform, expectedDirOwnerUid: uid, operator });
}
/** Admission takes the same gate as rotation; exclusive holders drain a closed set of earlier readers. */
export async function acquireSharedBarrier(storage: StorageBackend, namespace: string, name: string, options: MasterWriteBarrierOptions = {}): Promise<MasterWriteBarrierLease> {
  let coords: Awaited<ReturnType<typeof barrierCoordinates>>;
  try { coords = await barrierCoordinates(storage, namespace, name, options); }
  catch (error) {
    const unsupported = !kernelBackedCrossProcessLockPlatformSupported(options.__testPlatform ?? process.platform);
    if (!(error instanceof CrossProcessLockError) || error.kind !== "capability" || (!unsupported && !options.degradeOnEnvironmentalLoss)) throw error;
    return session(storage, undefined, options.degradeOnEnvironmentalLoss === "inert" && !unsupported ? undefined : error);
  }
  if (!coords) return session(storage);
  const budget = waitBudget(options);
  const gate = await acquireSocket(coords.socketPath, { ...options, onContended: options.__testAfterSharedBarrierContention });
  let reader: SocketLease | undefined;
  try {
    if (await liveReaders(coords.readers, () => budget.check()) >= MAX_READERS) throw new CrossProcessLockError("master reader quota reached", "capability");
    // 24 digest + 8 prefix + 10 random hex + 5 suffix = 47 bytes, preserving the root path budget.
    reader = await acquireSocket(`${coords.readers}${randomBytes(5).toString("hex")}.sock`, options);
    reader.unref();
    options.__testAfterSharedSocketAcquired?.(reader.socketPath);
    budget.check(); coords.assertHeld(); reader.assertHeld();
    await gate.release();
    return session(storage, reader, undefined, coords.assertHeld);
  } catch (error) {
    return finishWithRelease(async () => { throw error; }, () => finishWithRelease(async () => { if (reader) await reader.release(); }, gate.release));
  }
}
/** Exclusive rotations retain the gate until the operation and every awaited write settle. */
export async function withExclusiveMasterRotationBarrier<T>(storage: StorageBackend, namespace: string, name: string, operation: () => Promise<T>, options: MasterWriteBarrierOptions = {}): Promise<T> {
  const coords = await barrierCoordinates(storage, namespace, name, options);
  if (!coords) {
    if (options.requireKernelAdmission) throw new CrossProcessLockError("exclusive barrier has no kernel coordinates", "capability");
    return exclusive.run({ storage, assertHeld() {} }, operation);
  }
  const budget = waitBudget(options);
  const gate = await acquireSocket(coords.socketPath, { ...options, __testAfterKernelSocketAcquired: options.__testAfterExclusiveSocketAcquired });
  return finishWithRelease(async () => {
    while (await liveReaders(coords.readers, () => budget.check())) await budget.retry();
    await options.__testAfterExclusiveDrain?.();
    const assertHeld = () => { gate.assertHeld(); coords.assertHeld(); };
    budget.check(); assertHeld();
    const result = await exclusive.run({ storage, assertHeld }, operation);
    assertHeld(); return result;
  }, gate.release);
}
/** Test observation only: list this barrier's reader sockets without claiming liveness. */
export async function __testListMasterBarrierReaderSockets(storage: StorageBackend, namespace: string, name: string, options: Pick<MasterWriteBarrierOptions, "__testPlatform" | "__testGetuid"> = {}): Promise<string[]> {
  const coords = await barrierCoordinates(storage, namespace, name, options);
  return coords ? readerPaths(coords.readers) : [];
}
