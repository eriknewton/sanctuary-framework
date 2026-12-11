/**
 * Sanctuary MCP Server — Storage Backend Interface
 *
 * Abstract interface for persistent storage. All state flows through this
 * interface, making the storage backend pluggable (filesystem, IPFS, S3, etc.).
 *
 * The storage backend deals in raw bytes — encryption/decryption happens
 * in the StateStore layer above.
 *
 * Every method declared on `StorageBackend`, `FilesystemStorageCapabilities`,
 * `StrictDurabilityStorageCapabilities`, and `NamespaceLockStorageCapabilities`
 * must be classified as mutating-or-delegated in `read-only-guard.ts` (must
 * match `READ_ONLY_STORAGE_MUTATING_METHODS` /
 * `READ_ONLY_STORAGE_DELEGATED_METHODS` there); full-set parity is enforced by
 * `test/structure/read-only-storage-guard-parity.test.ts`. A method added here
 * without a classification there is exactly the drift that lets a "read-only"
 * caller mutate through a method nobody refused.
 */

// Policy ceilings: at most 1,024 namespaces per discovery and a shared scan
// budget of 64 directory entries per allowed namespace (including internal
// names and empty directories). Exceeding either refuses, never truncates.
export const MAX_DISCOVERED_NAMESPACES = 1_024;
export const MAX_NAMESPACE_DISCOVERY_ENTRIES = MAX_DISCOVERED_NAMESPACES * 64;

/** Fixed operator guidance shared by export, checkpoint and rotation callers. */
export const NAMESPACE_DISCOVERY_LIMIT_REMEDIATION =
  `Namespace discovery limit exceeded: maximum ${MAX_DISCOVERED_NAMESPACES} namespaces or ${MAX_NAMESPACE_DISCOVERY_ENTRIES} scanned directory entries, including internal state. ` +
  "Remedy: have the operator back up the fortress and prune unneeded state or stale directories below both bounds, preserving required internal state, then retry.";

/** Recognize only fixed public guidance, including errors relayed by a storage worker. */
export function isNamespaceDiscoveryLimitError(error: unknown): boolean {
  // Must match the errors in filesystem.ts, memory.ts and cognitive/state-store.ts;
  // exact matching permits safe guidance without exposing arbitrary storage errors.
  return error instanceof Error && error.message === NAMESPACE_DISCOVERY_LIMIT_REMEDIATION;
}

/** Metadata about a stored entry */
export interface StorageEntryMeta {
  key: string;
  namespace: string;
  size_bytes: number;
  modified_at: string;
}

/** Abstract storage backend interface */
export interface StorageBackend {
  /**
   * Write raw bytes to storage.
   * @param namespace - Logical grouping
   * @param key - Entry key within namespace
   * @param data - Raw bytes to store
   */
  write(namespace: string, key: string, data: Uint8Array): Promise<void>;

  /**
   * Read raw bytes from storage.
   * @returns The stored bytes, or null if not found
   */
  read(namespace: string, key: string): Promise<Uint8Array | null>;

  /**
   * Delete an entry from storage.
   * @param secureOverwrite - If true, overwrite with random bytes before deletion
   */
  delete(
    namespace: string,
    key: string,
    secureOverwrite?: boolean
  ): Promise<boolean>;

  /**
   * List all entries in a namespace.
   */
  list(namespace: string, prefix?: string): Promise<StorageEntryMeta[]>;

  /**
   * Check if an entry exists.
   */
  exists(namespace: string, key: string): Promise<boolean>;

  /**
   * Get the total size of all stored data.
   */
  totalSize(): Promise<number>;

  /**
   * Bytes in namespaces for which isReservedNamespace in cognitive/state-store.ts is false.
   * Reserved root names are skipped before stat or directory reads; undecodable names
   * retain totalSize's handling. Optional: agent consumers refuse when absent.
   * Must match totalSizeOfNonReservedNamespaces in filesystem.ts, memory.ts,
   * directory-capability-worker.ts and READ_ONLY_STORAGE_DELEGATED_METHODS in read-only-guard.ts.
   * The namespace policy must match storage/agent-discovery.ts.
   */
  totalSizeOfNonReservedNamespaces?(): Promise<number>;

  /**
   * Same complete-or-throw bounds as listNamespaces, with the local-store predicate
   * applied before charging, stat or opendir. Optional: agent export refuses when absent.
   * Must match listNamespacesForAgentDiscovery in filesystem.ts, memory.ts,
   * directory-capability-worker.ts and READ_ONLY_STORAGE_DELEGATED_METHODS in read-only-guard.ts.
   * The skip predicate must match isAgentDiscoverySkippedNamespace in agent-discovery.ts.
   */
  listNamespacesForAgentDiscovery?(): Promise<string[]>;

  /**
   * OPTIONAL atomic create. Returns true only when this call created the
   * entry; false means an entry already existed and nothing changed.
   * Security-sensitive callers must fail closed when the capability is
   * absent instead of degrading to read-then-write.
   */
  writeIfAbsent?(
    namespace: string,
    key: string,
    data: Uint8Array,
  ): Promise<boolean>;

  /**
   * OPTIONAL compare-and-replace. Replaces the entry only when its current
   * bytes exactly equal `expected`; false means absent or changed and nothing
   * was written. Implementations must serialize the compare and replacement
   * across processes -- a read followed by an atomic rename is not enough.
   */
  replaceIfEquals?(
    namespace: string,
    key: string,
    expected: Uint8Array,
    data: Uint8Array,
  ): Promise<boolean>;

  /**
   * Enumerate every namespace that currently holds at least one entry.
   * OPTIONAL capability: master-key rotation requires it (the rotation
   * walker must be able to prove it visited the WHOLE fortress and fails
   * closed on backends that cannot enumerate). Implemented by the
   * filesystem and in-memory backends.
   * Must match resolveExportStateNamespaces in exit/bundle.ts: full-fortress
   * exit export consumes this exact enumeration rather than walking storage
   * with a second namespace definition.
   * Continuing paths: empty-present roots and missing roots return []; any
   * enumeration error other than an absent root (unreadable root, per-entry
   * failure, mid-walk I/O error) and either bound constant
   * (MAX_DISCOVERED_NAMESPACES, MAX_NAMESPACE_DISCOVERY_ENTRIES) are refusals
   * rather than partial results.
   * These bounds must match the enforcement in filesystem.ts and memory.ts.
   */
  listNamespaces?(): Promise<string[]>;

  /**
   * OPTIONAL names-only enumeration: every decoded key matching prefix, complete
   * or throws, never truncated or substituted. An absent namespace directory
   * (ENOENT) returns [] as list does. Ascending UTF-16 code-unit order; callers
   * needing another order sort themselves. Must match the consumer comparator
   * in operational/audit-log.ts readLatestPersistedChainState, listKeys implementations
   * and READ_ONLY_STORAGE_DELEGATED_METHODS in read-only-guard.ts.
   */
  listKeys?(namespace: string, prefix?: string): Promise<string[]>;

  /**
   * OPTIONAL bounded read: the stored bytes, or null if not found, as read
   * returns them, except that an entry longer than maxBytes is refused with
   * StorageReadBoundError having read at most maxBytes + 1 of its bytes, so a
   * caller can cap what one stored entry costs it before allocation or decode.
   * Must match readBounded in filesystem.ts, memory.ts and
   * directory-capability-worker.ts, READ_ONLY_STORAGE_DELEGATED_METHODS in
   * read-only-guard.ts, and its consumer SdwDocumentCorpusStore.getChunkBounded
   * in sdw/document-corpus-store.ts, which refuses when it is absent.
   */
  readBounded?(namespace: string, key: string, maxBytes: number): Promise<Uint8Array | null>;

  /**
   * OPTIONAL bounded names-only enumeration: every decoded key in the namespace,
   * complete, in ascending UTF-16 code-unit order, or StorageEnumerationBoundError
   * once maxKeys + 1 directory entries have been seen. Non-key entries (temporary
   * files, subdirectories) count toward that scan bound. An absent namespace
   * returns []. A maxKeys that is not a non-negative safe integer throws.
   * An enumeration holds at most bound plus one names, then throws.
   * Must match listKeysBounded in filesystem.ts, memory.ts and
   * directory-capability-worker.ts, READ_ONLY_STORAGE_DELEGATED_METHODS in
   * read-only-guard.ts and STORAGE_READ_ONLY in
   * test/structure/read-tool-mutation-reachability.ts.
   */
  listKeysBounded?(namespace: string, maxKeys: number): Promise<string[]>;
}

/** A bounded read refused an entry longer than its maximum; see StorageBackend.readBounded. */
export class StorageReadBoundError extends Error {
  constructor() {
    super("Stored entry exceeds the read size bound");
    this.name = "StorageReadBoundError";
  }
}

/** A bounded enumeration saw more entries than its bound; see StorageBackend.listKeysBounded. */
export class StorageEnumerationBoundError extends Error {
  constructor() {
    super("Stored entries exceed the enumeration bound");
    this.name = "StorageEnumerationBoundError";
  }
}

/** Refuse an enumeration bound that is not a non-negative safe integer; shared by every listKeysBounded implementer. */
// Must match the listKeysBounded op in directory-capability-worker.ts, which passes its request argument here uncoerced.
export function assertEnumerationBound(maxKeys: unknown): asserts maxKeys is number {
  if (!(typeof maxKeys === "number" && Number.isSafeInteger(maxKeys) && maxKeys >= 0)) {
    throw new RangeError("Enumeration bound must be a non-negative safe integer");
  }
}

/** Optional filesystem capabilities used by code that must coordinate across processes. */
export interface FilesystemStorageCapabilities {
  /** Declared creation principal, never derived from a target file. */
  readonly filesystemOwner?: { uid: number; gid: number };
  /**
   * Return the absolute on-disk directory for a storage namespace, creating
   * callers' own files there only when they are intentionally outside the
   * normal encrypted key/value contract. SDW namespaces are not exposed through
   * this capability.
   */
  namespacePath(namespace: string): string;

  /** Write bytes and fsync the file before resolving. */
  writeDurable(namespace: string, key: string, data: Uint8Array): Promise<void>;
}

/**
 * Explicit serialization capability for security-critical namespace writes.
 * Decorators MUST forward this capability deliberately; custody callers refuse
 * backends that omit it instead of silently running unlocked.
 */
/**
 * Lock options a storage caller may pass. No `__test*` key is part of this public type;
 * filesystem lock test hooks arrive only through withFilesystemLockTestHooks in filesystem.ts,
 * which must match the import-graph pin in filesystem-internal-importers.test.ts.
 */
export type NamespaceLockOptions = {
  [K in keyof import("./cross-process-lock.js").CrossProcessLockOptions as K extends `__test${string}` ? never : K]:
    import("./cross-process-lock.js").CrossProcessLockOptions[K];
};

export interface NamespaceLockStorageCapabilities {
  // These two `import("./cross-process-lock.js")` references are the ONLY edge
  // from interface.ts to cross-process-lock.ts, and cross-process-lock.ts imports
  // StorageBackend/NamespaceLockStorageCapabilities back from here: a cycle. It is
  // a TYPE-ONLY cycle (both edges erase at compile time), so it carries none of
  // the import-time init-order hazard the import-cycle guard exists to catch, and
  // is recorded as intentional in test/fixtures/import-cycle-baseline.txt. Kept
  // here rather than broken by extracting the lock types, because the concrete
  // options type depends on the runtime `CrossProcessLockError` class that lives
  // (and is thrown/instanceof-checked by 18 consumers) in cross-process-lock.ts.
  withNamespaceLock<T>(
    namespace: string,
    lockFileName: string,
    operation: (lease: import("./cross-process-lock.js").CrossProcessLockLease) => Promise<T>,
    options?: NamespaceLockOptions,
  ): Promise<T>;
}

/**
 * Explicit file and descriptor-verified directory barriers inside a strict namespace lock at the Node API boundary.
 * On Darwin, FileHandle.sync uses libuv's F_FULLFSYNC, then F_BARRIERFSYNC, then fsync fallback chain,
 * discarding earlier errors; strict means whatever that chain achieved and is not proven.
 * This bound must match audit-log-architecture.md and reorg-surface-manifest.md before recorder use.
 */
export interface StrictDurabilityStorageCapabilities {
  // Strict mutations require the lock below because only its held descriptors establish root and parent durability.
  // Must match the strict methods in filesystem.ts and the refusal list in read-only-guard.ts.
  /** Verify and sync held namespace, root and root parent descriptors on every acquisition; the root parent must exist. */
  withStrictNamespaceLock<T>(
    namespace: string,
    lockFileName: string,
    operation: (lease: import("./cross-process-lock.js").CrossProcessLockLease) => Promise<T>,
    options?: NamespaceLockOptions,
  ): Promise<T>;
  /** Resolve only after file, directory and close barriers; rejection can follow visible publication. */
  writeStrict(namespace: string, key: string, data: Uint8Array): Promise<void>;
  /** Publish exclusively with strict barriers; false leaves the existing destination unchanged. */
  writeIfAbsentStrict(namespace: string, key: string, data: Uint8Array): Promise<boolean>;
  /** Serialize comparison and strict replacement across processes. */
  replaceIfEqualsStrict(namespace: string, key: string, expected: Uint8Array, data: Uint8Array): Promise<boolean>;
}
