import type { StorageBackend } from "../storage/interface.js";
import type { AuditLog } from "../operational/audit-log.js";
import {
  EXIT_IMPORT_NAMESPACE,
  MAX_EXIT_IMPORT_JOURNAL_LOCATIONS,
  hasOversizedSnapshotsArray,
  isWellFormedExitImportJournalRecord,
  type SerializedStorageSnapshot,
} from "../storage/exit-import-journal-record.js";
import {
  EXIT_IMPORT_JOURNAL_NAMESPACE,
  EXIT_IMPORT_JOURNAL_POSTIMAGE_NAMESPACE,
  hasInterruptedExitImport,
  withExitAdmissionLock,
} from "../storage/exit-import-journal.js";
import { SignerPruneError, initialSignerPruneOutcome } from "../storage/signer-prune-outcome.js";
import { bytesToString, fromBase64urlStrict, stringToBytes, toBase64url } from "../core/encoding.js";
import { hashToString } from "../core/hashing.js";
export const MEMORY_PROVENANCE_SIGNER_PRUNE_COMPLETION_KEY =
  "memory-provenance-signer-prune-v1";

/**
 * Specialized Exit-journal runner for the bounded memory-provenance signer
 * sweep. The fixed completion key is disposable: recovery uses its
 * `activated_at` field to distinguish rollback from commit, and a normal
 * success removes it after the journal and post-images are gone.
 *
 * The caller already holds the shared Exit admission lock. Keeping lock
 * acquisition outside this helper preserves the required lock order:
 * Exit admission -> SDW corpus mutation -> SDW filesystem batch lock.
 */
export async function runJournaledMemoryProvenanceSignerPrune<T>(options: {
  readonly storage: StorageBackend;
  readonly identityId: string;
  readonly locations: readonly StagedLocation[];
  readonly operation: (context: JournaledExitAdmissionContext) => Promise<T>;
}): Promise<T> {
  const outcome = initialSignerPruneOutcome();
  try {
    const importId = MEMORY_PROVENANCE_SIGNER_PRUNE_COMPLETION_KEY;
    if (options.locations.length > MAX_EXIT_IMPORT_JOURNAL_LOCATIONS) {
      throw new Error("Memory-provenance signer prune journal exceeds its location bound");
    }
    if (await hasInterruptedExitImport(options.storage)) {
      throw new Error("An interrupted Exit import must be recovered before signer pruning");
    }

    // A crash after activation but before normal cleanup may leave this fixed,
    // disposable witness behind. Under the shared admission lock it is safe to
    // clear before publishing the next journal, keeping `_exit_imports` bounded.
    // An unverified marker deletion must retain recovery status.
    outcome.phase = "uncertain";
    await options.storage.delete(EXIT_IMPORT_NAMESPACE, importId, false);
    if (await options.storage.read(EXIT_IMPORT_NAMESPACE, importId) !== null) {
      throw new Error("Could not clear stale signer-prune completion marker");
    }
    outcome.phase = "not-started";

    const completionLocation = { namespace: EXIT_IMPORT_NAMESPACE, key: importId };
    const snapshots = await snapshotStorageLocations(options.storage, [
      ...options.locations,
      completionLocation,
    ]);
    try {
      await writeImportJournal(options.storage, importId, options.identityId, snapshots);
    } catch (error) {
      // Publication can persist before rejecting; only observed absence proves no start.
      outcome.phase = "uncertain";
      if (await options.storage.read(EXIT_IMPORT_JOURNAL_NAMESPACE, importId) === null) {
        outcome.phase = "not-started";
      }
      throw error;
    }
    // Must match SignerPruneOutcome in storage/signer-prune-outcome.ts and
    // captured phase in sdw/memory-provenance-signer-prune.ts.
    // Once the operation can mutate, no-commit requires verified pre-images.
    outcome.phase = "uncertain";
    let activationBytes: Uint8Array | undefined;
    try {
      const result = await options.operation({
        importId,
        recordPostImage: (namespace, key, bytes) =>
          recordPostImage(options.storage, importId, namespace, key, bytes),
      });
      for (const snapshot of snapshots) {
        if (!locationNeedsPostImageDivergenceCheck(snapshot.namespace)) continue;
        const current = await options.storage.read(snapshot.namespace, snapshot.key);
        const postImage = await readPostImageHash(options.storage, importId, snapshot);
        if (classifyRestoreSafety(current, snapshot.data, postImage) === "diverged") {
          throw new Error("Memory-provenance signer prune post-image verification diverged");
        }
      }
      const completionBytes = stringToBytes(JSON.stringify({
        import_id: importId,
        identity_id: options.identityId,
        activated_at: new Date().toISOString(),
        kind: "memory_provenance_signer_prune_v1",
      }));
      activationBytes = completionBytes;
      await options.storage.write(EXIT_IMPORT_NAMESPACE, importId, completionBytes);
      // A durable activation is irreversible even when subsequent cleanup fails.
      outcome.phase = "committed";
      outcome.cleanup = "pending";
      await deleteImportJournal(options.storage, importId);
      await options.storage.delete(EXIT_IMPORT_NAMESPACE, importId, false);
      if (await options.storage.read(EXIT_IMPORT_NAMESPACE, importId) !== null) {
        throw new Error("Memory-provenance signer prune completion marker cleanup failed");
      }
      outcome.cleanup = "finished";
      return result;
    } catch (error) {
      // Continuing paths: activated -> cleanup only; unactivated -> exact rollback.
      // Refusal paths: failed/divergent restoration -> uncertain; never ordinary denial.
      if (outcome.phase === "committed") throw error;
      if (activationBytes !== undefined) {
        // A write can persist and then reject. Never undo an observed activation;
        // an unreadable or conflicting marker leaves the phase uncertain.
        const marker = await options.storage.read(EXIT_IMPORT_NAMESPACE, importId);
        if (marker !== null) {
          if (Buffer.from(marker).equals(Buffer.from(activationBytes))) {
            outcome.phase = "committed";
            outcome.cleanup = "pending";
          }
          throw error;
        }
      }
      const rollback = await restoreStorageSnapshots(options.storage, importId, snapshots);
      if (rollback.failed.length > 0 || rollback.diverged.length > 0) {
        throw new Error("Memory-provenance signer prune rollback could not be verified", { cause: error });
      }
      // A resolved write is insufficient: every restored byte must match its pre-image.
      for (const snapshot of snapshots) {
        const restored = await options.storage.read(snapshot.namespace, snapshot.key);
        if (restored === null ? snapshot.data !== null :
            snapshot.data === null || !Buffer.from(restored).equals(Buffer.from(snapshot.data))) {
          throw new Error("Memory-provenance signer prune rollback verification failed", { cause: error });
        }
      }
      // Restored bytes alone do not finish recovery while a journal remains.
      await deleteImportJournal(options.storage, importId);
      outcome.phase = "rolled-back";
      throw error;
    }
  } catch (error) {
    throw new SignerPruneError(outcome, error);
  }
}


interface StagedLocation { namespace: string; key: string; }
interface StorageSnapshot extends StagedLocation { data: Uint8Array | null; }
interface JournaledExitAdmissionContext {
  readonly importId: string;
  recordPostImage(namespace: string, key: string, bytes: Uint8Array | null): Promise<void>;
}
function locationDedupeKey(loc: StagedLocation): string { return `${loc.namespace.length}:${loc.namespace}${loc.key}`; }
async function snapshotStorageLocations(storage: StorageBackend, locations: StagedLocation[]): Promise<StorageSnapshot[]> {
  const unique = new Map(locations.map(loc => [locationDedupeKey(loc), loc]));
  const snapshots: StorageSnapshot[] = [];
  for (const loc of unique.values()) snapshots.push({ ...loc, data: await storage.read(loc.namespace, loc.key) });
  return snapshots;
}
function postImageRecordKey(importId: string, loc: StagedLocation): string {
  // Hash the location so operator-controlled names cannot exceed filesystem component limits.
  return `${importId}:${hashToString(stringToBytes(locationDedupeKey(loc)))}`;
}
async function recordPostImage(storage: StorageBackend, importId: string, namespace: string, key: string, bytes: Uint8Array | null): Promise<void> {
  await storage.write(EXIT_IMPORT_JOURNAL_POSTIMAGE_NAMESPACE, postImageRecordKey(importId, { namespace, key }),
    stringToBytes(JSON.stringify(bytes === null ? { deleted: true } : { hash: hashToString(bytes) })));
}
const DELETED_POST_IMAGE = "__sanctuary_deleted_post_image__" as const;
async function readPostImageHash(storage: StorageBackend, importId: string, loc: StagedLocation): Promise<string | null> {
  const raw = await storage.read(EXIT_IMPORT_JOURNAL_POSTIMAGE_NAMESPACE, postImageRecordKey(importId, loc));
  if (!raw) return null;
  try {
    const parsed = JSON.parse(bytesToString(raw)) as Record<string, unknown>;
    if (parsed.deleted === true) return DELETED_POST_IMAGE;
    return typeof parsed.hash === "string" ? parsed.hash : null;
  } catch { return null; }
}
function locationNeedsPostImageDivergenceCheck(namespace: string): boolean { return namespace !== EXIT_IMPORT_NAMESPACE; }
function classifyRestoreSafety(current: Uint8Array | null, before: Uint8Array | null, post: string | null): "safe-noop" | "safe-restore" | "diverged" {
  const hash = (bytes: Uint8Array | null) => bytes === null ? null : hashToString(bytes);
  if (hash(current) === hash(before)) return "safe-noop";
  if (post === DELETED_POST_IMAGE && current === null) return "safe-restore";
  if (post !== null && hash(current) === post) return "safe-restore";
  return "diverged";
}
async function restoreStorageSnapshots(storage: StorageBackend, importId: string, snapshots: StorageSnapshot[]) {
  const failed: StagedLocation[] = [], diverged: StagedLocation[] = [];
  for (const snapshot of snapshots) {
    try {
      if (locationNeedsPostImageDivergenceCheck(snapshot.namespace)) {
        // Only this operation's recorded post-image authorizes overwriting changed bytes.
        const safety = classifyRestoreSafety(await storage.read(snapshot.namespace, snapshot.key), snapshot.data,
          await readPostImageHash(storage, importId, snapshot));
        if (safety === "safe-noop") continue;
        if (safety === "diverged") { diverged.push(snapshot); failed.push(snapshot); continue; }
      }
      if (snapshot.data !== null) await storage.write(snapshot.namespace, snapshot.key, snapshot.data);
      else await storage.delete(snapshot.namespace, snapshot.key);
    } catch { failed.push(snapshot); }
  }
  return { failed, diverged };
}
async function writeImportJournal(storage: StorageBackend, importId: string, identityId: string, snapshots: StorageSnapshot[]): Promise<void> {
  // Preserve the journal schema consumed by storage's shared admission fence.
  await storage.write(EXIT_IMPORT_JOURNAL_NAMESPACE, importId, stringToBytes(JSON.stringify({
    import_id: importId, identity_id: identityId, started_at: new Date().toISOString(),
    snapshots: snapshots.map(s => ({ namespace: s.namespace, key: s.key, data: s.data !== null ? toBase64url(s.data) : null })),
  })));
}
async function deleteImportJournal(storage: StorageBackend, importId: string): Promise<void> {
  // Post-images first, journal last; unlink avoids corrupting recovery evidence during cleanup.
  for (const entry of await storage.list(EXIT_IMPORT_JOURNAL_POSTIMAGE_NAMESPACE, `${importId}:`)) {
    await storage.delete(EXIT_IMPORT_JOURNAL_POSTIMAGE_NAMESPACE, entry.key, false);
  }
  await storage.delete(EXIT_IMPORT_JOURNAL_NAMESPACE, importId, false);
}

/**
 * Recover any interrupted signer-prune / import rollback journal under the shared
 * admission lock, failing closed if any entry is malformed or diverged from its post-image.
 */
export async function recoverInterruptedExitImportsOrThrow(
  storage: StorageBackend,
  auditLog: Pick<AuditLog, "append" | "flush">,
): Promise<{ recovered: number }> {
  const result = await withExitAdmissionLock(storage, "recovery", async () => {
    const entries = await storage.list(EXIT_IMPORT_JOURNAL_NAMESPACE);
    if (entries.length > 1) {
      return { recovered: 0, failed: entries.map(entry => entry.key), diverged: [] };
    }
    let recovered = 0;
    const failed: string[] = [];
    const diverged: string[] = [];
    for (const entry of entries) {
      const raw = await storage.read(EXIT_IMPORT_JOURNAL_NAMESPACE, entry.key);
      if (!raw) { failed.push(entry.key); continue; }
      let parsed: unknown;
      try { parsed = JSON.parse(bytesToString(raw)); } catch { failed.push(entry.key); continue; }
      if (hasOversizedSnapshotsArray(parsed) || !isWellFormedExitImportJournalRecord(parsed)) {
        failed.push(entry.key);
        continue;
      }
      // If activation already persisted, never revert committed bytes; clear the leftover journal.
      const markerRaw = await storage.read(EXIT_IMPORT_NAMESPACE, parsed.import_id);
      let alreadyActivated = false;
      if (markerRaw) {
        try {
          const marker = JSON.parse(bytesToString(markerRaw)) as Record<string, unknown>;
          alreadyActivated = marker !== null && typeof marker === "object" && typeof marker.activated_at === "string";
        } catch { /* Treat unreadable completion marker as not activated. */ }
      }
      if (alreadyActivated) {
        await deleteImportJournal(storage, entry.key);
        if (parsed.import_id === MEMORY_PROVENANCE_SIGNER_PRUNE_COMPLETION_KEY) {
          await storage.delete(EXIT_IMPORT_NAMESPACE, parsed.import_id, false);
        }
        recovered++;
        void auditLog.append("l1", "exit_bundle_stale_journal_cleared", parsed.identity_id, {
          import_id: parsed.import_id, started_at: parsed.started_at, reason: "already activated; stale journal cleared",
        });
        continue;
      }
      const snapshots: StorageSnapshot[] = parsed.snapshots.map((s: SerializedStorageSnapshot) => ({
        namespace: s.namespace, key: s.key, data: s.data !== null ? fromBase64urlStrict(s.data) : null,
      }));
      const cleanup = await restoreStorageSnapshots(storage, parsed.import_id, snapshots);
      let verifyFailed = cleanup.failed.length > 0;
      if (!verifyFailed) {
        for (const snapshot of snapshots) {
          const restored = await storage.read(snapshot.namespace, snapshot.key);
          if (restored === null ? snapshot.data !== null :
              snapshot.data === null || !Buffer.from(restored).equals(Buffer.from(snapshot.data))) {
            verifyFailed = true;
            break;
          }
        }
      }
      if (verifyFailed) {
        failed.push(entry.key);
        if (cleanup.diverged.length > 0) {
          diverged.push(entry.key);
          void auditLog.append("l1", "exit_bundle_recovery_diverged", parsed.identity_id, {
            import_id: parsed.import_id, diverged_locations: cleanup.diverged.length,
          }, "failure");
        }
        continue;
      }
      await deleteImportJournal(storage, entry.key);
      recovered++;
      void auditLog.append("l1", "exit_bundle_interrupted_import_recovered", parsed.identity_id, {
        import_id: parsed.import_id, started_at: parsed.started_at,
      });
    }
    if (recovered > 0 || failed.length > 0) await auditLog.flush();
    return { recovered, failed, diverged };
  });
  if (result.failed.length > 0) {
    throw new Error(
      `${result.failed.length} interrupted rollback journal entr${result.failed.length === 1 ? "y" : "ies"} ` +
      `could not be safely rolled back (${result.failed.join(", ")}). Inspect <fortress state path>/${EXIT_IMPORT_JOURNAL_NAMESPACE} before removing.`,
    );
  }
  return { recovered: result.recovered };
}
