import type { AuditCheckpointRecord } from "../audit/chain.js";
import type { AuditCheckpointKeyCandidate } from "./audit/types.js";
import { sha256Hex } from "../audit/chain.js";
import { toBase64url } from "../core/encoding.js";
import type { StorageBackend, StorageEntryMeta } from "../storage/interface.js";

export type CheckpointBodyOutcome =
  | { readonly state: "read"; readonly raw: Uint8Array | null }
  | { readonly state: "faulted"; readonly error: unknown };

interface CheckpointCacheTag {
  readonly metaKey: string;
  readonly kind: string;
  readonly byteHash: string;
}

const recordCacheTags = new WeakMap<AuditCheckpointRecord, CheckpointCacheTag>();

function tagCheckpoint(record: AuditCheckpointRecord, tag: CheckpointCacheTag): AuditCheckpointRecord {
  recordCacheTags.set(record, tag);
  return record;
}

/**
 * Read checkpoint records in bounded sliding concurrency while yielding in the
 * exact `metas` listing order so findings and completeness match sequential reads.
 */
export async function* readCheckpointBodies(
  storage: StorageBackend,
  namespace: string,
  metas: readonly StorageEntryMeta[],
  concurrency: number,
): AsyncGenerator<{ meta: StorageEntryMeta; outcome: CheckpointBodyOutcome }> {
  const windowSize = Math.max(1, concurrency);
  const queue: Array<{ meta: StorageEntryMeta; pending: Promise<CheckpointBodyOutcome> }> = [];
  let nextIndex = 0;

  const launch = (meta: StorageEntryMeta): Promise<CheckpointBodyOutcome> =>
    storage
      .read(namespace, meta.key)
      .then((raw): CheckpointBodyOutcome => ({ state: "read", raw }))
      .catch((error: unknown): CheckpointBodyOutcome => ({ state: "faulted", error }));

  while (nextIndex < metas.length && queue.length < windowSize) {
    const meta = metas[nextIndex++]!;
    queue.push({ meta, pending: launch(meta) });
  }

  while (queue.length > 0) {
    const head = queue.shift()!;
    const outcome = await head.pending;
    if (nextIndex < metas.length) {
      const meta = metas[nextIndex++]!;
      queue.push({ meta, pending: launch(meta) });
    }
    yield { meta: head.meta, outcome };
  }
}

function encodeCandidatePart(value: string | Uint8Array): string {
  return typeof value === "string" ? `s:${value}` : `b:${toBase64url(value)}`;
}

export function computeCheckpointTrustBasisKey(
  resolvedPublicKeys: ReadonlyArray<AuditCheckpointKeyCandidate>,
  usedEmbeddedSelfCheck: boolean,
): string {
  const parts = resolvedPublicKeys.map((k) => {
    if (typeof k === "string" || k instanceof Uint8Array) {
      return encodeCandidatePart(k);
    }
    const edPart = encodeCandidatePart(k.publicKey);
    const pqPart = k.pqPublicKey !== undefined ? encodeCandidatePart(k.pqPublicKey) : "classical";
    return `g:${edPart}|${pqPart}`;
  });
  return sha256Hex(`${usedEmbeddedSelfCheck ? "embedded" : "resolved"}\n${parts.join("\n")}`);
}

interface CachedCheckpointEntry {
  readonly record: AuditCheckpointRecord;
  readonly verifiedBases: Set<string>;
}

/**
 * Bounded byte-hash cache for parsed, bound-identity-checked checkpoint records
 * and their positive Ed25519 signature verifications. Negative or malformed
 * records are never cached so every integrity finding re-fires on every pass.
 */
export class CheckpointVerificationCache {
  private entries = new Map<string, CachedCheckpointEntry>();

  constructor(private readonly cap: number) {}

  clear(): void {
    this.entries.clear();
  }

  private cacheKey(metaKey: string, kind: string, byteHash: string): string {
    return `${metaKey}\0${kind}\0${byteHash}`;
  }

  getParsed(metaKey: string, kind: string, byteHash: string): AuditCheckpointRecord | undefined {
    const hit = this.entries.get(this.cacheKey(metaKey, kind, byteHash));
    if (!hit) return undefined;
    const cloned = structuredClone(hit.record);
    return tagCheckpoint(cloned, { metaKey, kind, byteHash });
  }

  putParsed(metaKey: string, kind: string, byteHash: string, record: AuditCheckpointRecord): AuditCheckpointRecord {
    const key = this.cacheKey(metaKey, kind, byteHash);
    let slot = this.entries.get(key);
    if (!slot) {
      if (this.entries.size >= this.cap) {
        const oldest = this.entries.keys().next().value;
        if (oldest !== undefined) this.entries.delete(oldest);
      }
      slot = { record: structuredClone(record), verifiedBases: new Set() };
      this.entries.set(key, slot);
    }
    return tagCheckpoint(record, { metaKey, kind, byteHash });
  }

  isSignatureVerified(record: AuditCheckpointRecord, basisKey: string): boolean {
    const tag = recordCacheTags.get(record);
    if (!tag) return false;
    return this.entries.get(this.cacheKey(tag.metaKey, tag.kind, tag.byteHash))?.verifiedBases.has(basisKey) === true;
  }

  markSignatureVerified(record: AuditCheckpointRecord, basisKey: string): void {
    const tag = recordCacheTags.get(record);
    if (!tag) return;
    this.entries.get(this.cacheKey(tag.metaKey, tag.kind, tag.byteHash))?.verifiedBases.add(basisKey);
  }
}
