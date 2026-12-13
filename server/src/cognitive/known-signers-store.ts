/** Encrypted, bounded DID/key mappings; callers serialize mutations with the shared admission lock. */
import type { StorageBackend } from "../storage/interface.js";
import { encrypt, decrypt, type EncryptedPayload } from "../core/encryption.js";
import { derivePurposeKey } from "../core/key-derivation.js";
import {
  bytesToString,
  stringToBytes,
  toBase64url,
  fromBase64url,
  fromBase64urlStrict,
} from "../core/encoding.js";
import { hashToString } from "../core/hashing.js";

import { MAX_MEMORY_PROVENANCE_CANDIDATES } from "../sdw/memory-provenance-limits.js";
import { legacyPublicKeyToDid, publicKeyToDid } from "../core/identity.js";
export const KNOWN_SIGNERS_NAMESPACE = "_known_signers";
// Retain the historical 20,000-record cap for existing unprefixed stores.
export const MAX_KNOWN_SIGNERS = 20_000;
export const MEMORY_PROVENANCE_SIGNER_PREFIX = "memprov." as const;
export const MAX_MEMORY_PROVENANCE_SIGNERS = MAX_MEMORY_PROVENANCE_CANDIDATES;
export type KnownSignerPartition = "reputation" | "memory_provenance";
function partitionPrefix(partition: KnownSignerPartition): string {
  return partition === "memory_provenance" ? MEMORY_PROVENANCE_SIGNER_PREFIX : "";
}
function partitionLimit(partition: KnownSignerPartition): number {
  return partition === "memory_provenance" ? MAX_MEMORY_PROVENANCE_SIGNERS : MAX_KNOWN_SIGNERS;
}
async function listPartitionEntries(storage: StorageBackend, partition: KnownSignerPartition) {
  const entries = await storage.list(KNOWN_SIGNERS_NAMESPACE, partitionPrefix(partition));
  return partition === "memory_provenance"
    ? entries
    : entries.filter((entry) => !entry.key.startsWith(MEMORY_PROVENANCE_SIGNER_PREFIX));
}
export class KnownSignersQuotaError extends Error {
  readonly currentCount: number;
  readonly netNewCount: number;
  readonly limit: number;
  constructor(currentCount: number, netNewCount: number, limit: number) {
    super(
      `_known_signers is at ${currentCount} record(s); persisting ${netNewCount} ` +
        `net-new signer(s) would exceed the ${limit}-record store-wide cap. ` +
        "Refusing the whole batch; nothing was written."
    );
    this.name = "KnownSignersQuotaError";
    this.currentCount = currentCount;
    this.netNewCount = netNewCount;
    this.limit = limit;
  }
}
export interface StoredKnownSigner {
  did: string;
  public_key: string;
  first_seen_import_id: string;
}
export function knownSignerStorageKey(did: string, partition: KnownSignerPartition = "reputation"): string {
  return partitionPrefix(partition) + hashToString(stringToBytes(did));
}
export class KnownSignersStore {
  private readonly storage: StorageBackend;
  private readonly encryptionKey: Uint8Array;
  private readonly maxKnownSigners: number;
  private readonly partition: KnownSignerPartition;
  constructor(
    storage: StorageBackend,
    masterKey: Uint8Array,
    testOverrides?: { maxKnownSigners?: number; partition?: KnownSignerPartition }
  ) {
    this.storage = storage;
    this.encryptionKey = derivePurposeKey(masterKey, "l4-known-signers");
    this.partition = testOverrides?.partition ?? "reputation";
    this.maxKnownSigners = testOverrides?.maxKnownSigners ?? partitionLimit(this.partition);
  }
  private async computeNetNew(
    entries: Array<{ did: string; publicKey: Uint8Array }>
  ): Promise<Map<string, { did: string; publicKey: Uint8Array }>> {
    const netNew = new Map<string, { did: string; publicKey: Uint8Array }>();
    for (const { did, publicKey } of entries) {
      const key = knownSignerStorageKey(did, this.partition);
      if (netNew.has(key)) continue;
      const existing = await this.storage.read(KNOWN_SIGNERS_NAMESPACE, key);
      if (existing !== null) continue;
      netNew.set(key, { did, publicKey });
    }
    return netNew;
  }
  async wouldExceedCapacity(
    entries: Array<{ did: string; publicKey: Uint8Array }>
  ): Promise<{
    exceeds: boolean;
    currentCount: number | undefined;
    netNewCount: number;
    limit: number;
  }> {
    const netNew = await this.computeNetNew(entries);
    if (netNew.size === 0) {
      return {
        exceeds: false,
        currentCount: undefined,
        netNewCount: 0,
        limit: this.maxKnownSigners,
      };
    }
    const currentCount = (await listPartitionEntries(this.storage, this.partition)).length;
    return {
      exceeds: currentCount + netNew.size > this.maxKnownSigners,
      currentCount,
      netNewCount: netNew.size,
      limit: this.maxKnownSigners,
    };
  }
  async persistIfAbsent(
    entries: Array<{ did: string; publicKey: Uint8Array }>,
    importId: string,
    recordPostImage?: (
      namespace: string,
      key: string,
      bytes: Uint8Array
    ) => Promise<void>
  ): Promise<void> {
    const netNew = await this.computeNetNew(entries);
    if (netNew.size === 0) return;
    const currentCount = (await listPartitionEntries(this.storage, this.partition)).length;
    // Refuse the whole batch before any write when the partition would exceed its cap.
    if (currentCount + netNew.size > this.maxKnownSigners) {
      throw new KnownSignersQuotaError(
        currentCount,
        netNew.size,
        this.maxKnownSigners
      );
    }
    for (const [key, { did, publicKey }] of netNew) {
      const stored: StoredKnownSigner = {
        did,
        public_key: toBase64url(publicKey),
        first_seen_import_id: importId,
      };
      const encrypted = encrypt(
        stringToBytes(JSON.stringify(stored)),
        this.encryptionKey
      );
      const onDiskBytes = stringToBytes(JSON.stringify(encrypted));
      await this.storage.write(KNOWN_SIGNERS_NAMESPACE, key, onDiskBytes);
      if (recordPostImage) {
        try {
          await recordPostImage(KNOWN_SIGNERS_NAMESPACE, key, onDiskBytes);
        } catch { /* A failed post-image hook cannot undo a persisted signer. */
        }
      }
    }
  }
  async lookup(did: string): Promise<StoredKnownSigner | null> {
    const raw = await this.storage.read(
      KNOWN_SIGNERS_NAMESPACE,
      knownSignerStorageKey(did, this.partition)
    );
    if (!raw) return null;
    try {
      const encrypted = JSON.parse(bytesToString(raw)) as EncryptedPayload;
      const decrypted = decrypt(encrypted, this.encryptionKey);
      const parsed = JSON.parse(bytesToString(decrypted)) as Record<
        string,
        unknown
      >;
      if (
        typeof parsed.did !== "string" ||
        typeof parsed.public_key !== "string" ||
        typeof parsed.first_seen_import_id !== "string"
      ) {
        return null;
      }
      return {
        did: parsed.did,
        public_key: parsed.public_key,
        first_seen_import_id: parsed.first_seen_import_id,
      };
    } catch {
      return null;
    }
  }
  async resolveMany(
    dids: Iterable<string>
  ): Promise<Array<{ did: string; publicKey: Uint8Array; first_seen_import_id: string }>> {
    const resolved: Array<{
      did: string;
      publicKey: Uint8Array;
      first_seen_import_id: string;
    }> = [];
    for (const did of dids) {
      const stored = await this.lookup(did);
      if (!stored) continue;
      try {
        resolved.push({
          did: stored.did,
          publicKey: fromBase64url(stored.public_key),
          first_seen_import_id: stored.first_seen_import_id,
        });
      } catch {
        // Malformed stored keys never become trusted signer material.
      }
    }
    return resolved;
  }
  async loadAll(): Promise<readonly { did: string; publicKey: Uint8Array; first_seen_import_id: string }[]> {
    const entries = await listPartitionEntries(this.storage, this.partition);
    if (entries.length > this.maxKnownSigners) {
      throw new KnownSignersQuotaError(entries.length, 0, this.maxKnownSigners);
    }
    const resolved: Array<{ did: string; publicKey: Uint8Array; first_seen_import_id: string }> = [];
    const seen = new Map<string, string>();
    for (const entry of entries) {
      const raw = await this.lookupByStorageKey(entry.key);
      if (raw === null) throw new Error("Persisted known-signer entry is invalid");
      if (entry.key !== knownSignerStorageKey(raw.did, this.partition)) {
        throw new Error("Persisted known-signer storage key does not match its DID");
      }
      const publicKey = fromBase64urlStrict(raw.public_key);
      // A persisted DID must describe this Ed25519 public key (32 bytes), not another principal.
      if (publicKey.byteLength !== 32 ||
          (raw.did !== publicKeyToDid(publicKey) && raw.did !== legacyPublicKeyToDid(publicKey))) {
        throw new Error("Persisted known-signer DID/key binding is invalid");
      }
      const prior = seen.get(raw.did);
      if (prior !== undefined && prior !== raw.public_key) {
        throw new Error("Persisted known-signer DID has conflicting keys");
      }
      seen.set(raw.did, raw.public_key);
      resolved.push({ did: raw.did, publicKey, first_seen_import_id: raw.first_seen_import_id });
    }
    return resolved;
  }
  private async lookupByStorageKey(key: string): Promise<StoredKnownSigner | null> {
    const raw = await this.storage.read(KNOWN_SIGNERS_NAMESPACE, key);
    if (!raw) return null;
    try {
      const decrypted = decrypt(JSON.parse(bytesToString(raw)) as EncryptedPayload, this.encryptionKey);
      const parsed = JSON.parse(bytesToString(decrypted)) as Record<string, unknown>;
      return typeof parsed.did === "string" && typeof parsed.public_key === "string" &&
        typeof parsed.first_seen_import_id === "string"
        ? { did: parsed.did, public_key: parsed.public_key, first_seen_import_id: parsed.first_seen_import_id }
        : null;
    } catch { return null; }
  }
}
