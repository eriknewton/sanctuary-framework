/**
 * Master-key rotation helpers for `_identities` records (classical Ed25519 and
 * hybrid Ed25519 + ML-DSA-87) and state writer resolution.
 *
 * Re-encrypts both the outer `_identities/<kid>` record AND the inner wrapped
 * `encrypted_private_key` + `encrypted_pq_private_key` (when hybrid),
 * zeroizing all decrypted secret buffers in `finally`.
 */

import type { StorageBackend } from "../storage/interface.js";
import type { CrossProcessLockLease } from "../storage/cross-process-lock.js";
import { bytesToString, fromBase64url, stringToBytes } from "./encoding.js";
import { decrypt, encrypt, type EncryptedPayload } from "./encryption.js";
import { derivePurposeKey } from "./key-derivation.js";
import type { StoredIdentity } from "./identity.js";
import { isHybridStoredIdentityCandidate } from "./identity-hybrid.js";
import { ML_DSA_87_SECRET_KEY_BYTES } from "./crypto-suite-registry.js";
import { assertValidStoredIdentityData } from "../cognitive/identity-validation.js";
import {
  resolveAuthenticatedIdentityWriterPublicKeys,
  type RotationWriterMaterial,
} from "../cognitive/state-store.js";

/** Preflight refused: rotation would not be able to convert this fortress
 * completely. NOTHING has been mutated. */
export class RotationPreflightError extends Error {
  constructor(message: string) {
    super(
      `Sanctuary: refusing to rotate the master key.\n${message}\n` +
        "Nothing was changed; the fortress remains fully under its current master."
    );
    this.name = "RotationPreflightError";
  }
}

export interface IdentityRotationContext {
  storage: StorageBackend;
  oldMaster: Uint8Array;
  newMaster: Uint8Array;
  failpoint: (point: string) => void;
  writerCache: Map<string, RotationWriterMaterial | null>;
  lease: CrossProcessLockLease;
}

export function parseEncryptedPayload(raw: Uint8Array): EncryptedPayload | null {
  try {
    const parsed = JSON.parse(bytesToString(raw)) as EncryptedPayload;
    if (
      parsed &&
      typeof parsed === "object" &&
      parsed.v === 1 &&
      parsed.alg === "aes-256-gcm" &&
      typeof parsed.iv === "string" &&
      typeof parsed.ct === "string"
    ) {
      return parsed;
    }
  } catch {
    // not an EncryptedPayload
  }
  return null;
}

export function encryptToJson(value: unknown, key: Uint8Array): string {
  return JSON.stringify(encrypt(stringToBytes(JSON.stringify(value)), key));
}

async function fenced<T>(
  ctx: IdentityRotationContext,
  mutation: () => Promise<T>
): Promise<T> {
  ctx.lease.assertHeld();
  const result = await mutation();
  ctx.lease.assertHeld();
  return result;
}

/** Resolve a state writer's signing material from `_identities`, under
 * whichever master currently encrypts the record (resume-safe). */
export async function resolveWriter(
  ctx: IdentityRotationContext,
  kid: string
): Promise<RotationWriterMaterial | null> {
  if (ctx.writerCache.has(kid)) return ctx.writerCache.get(kid) ?? null;
  let material: RotationWriterMaterial | null = null;
  const raw = await ctx.storage.read("_identities", kid);
  if (raw) {
    const payload = parseEncryptedPayload(raw);
    if (payload) {
      for (const master of [ctx.newMaster, ctx.oldMaster]) {
        const idKey = derivePurposeKey(master, "identity-encryption");
        let plain: Uint8Array | null = null;
        try {
          plain = decrypt(payload, idKey);
          const identity = JSON.parse(bytesToString(plain)) as StoredIdentity;
          assertValidStoredIdentityData(identity);
          material = {
            encryptedPrivateKey: identity.encrypted_private_key,
            identityEncryptionKey: idKey,
            publicKey: fromBase64url(identity.public_key),
            verificationPublicKeys:
              resolveAuthenticatedIdentityWriterPublicKeys(identity),
          };
          break;
        } catch {
          idKey.fill(0);
        } finally {
          plain?.fill(0);
        }
      }
    }
  }
  ctx.writerCache.set(kid, material);
  return material;
}

/** `_identities`: re-encrypt the outer record AND all inner private keys. */
export async function convertIdentities(
  ctx: IdentityRotationContext,
  verifyOnly: boolean
): Promise<number> {
  const oldKey = derivePurposeKey(ctx.oldMaster, "identity-encryption");
  const newKey = derivePurposeKey(ctx.newMaster, "identity-encryption");
  let converted = 0;
  try {
    const keys = (await ctx.storage.list("_identities")).map((m) => m.key);
    for (const key of keys) {
      const raw = await ctx.storage.read("_identities", key);
      if (!raw) continue;
      const payload = parseEncryptedPayload(raw);
      if (!payload) {
        throw new RotationPreflightError(
          `_identities/${key} is not an encrypted payload`
        );
      }
      let underNew = false;
      let identity: StoredIdentity;
      const outerPlain = (() => {
        try { const p = decrypt(payload, newKey); underNew = true; return p; } catch {
          try { return decrypt(payload, oldKey); } catch {
            throw new RotationPreflightError(
              `_identities/${key} does not decrypt under either master`
            );
          }
        }
      })();
      try {
        identity = JSON.parse(bytesToString(outerPlain)) as StoredIdentity;
        if (isHybridStoredIdentityCandidate(identity) && !identity.encrypted_pq_private_key) {
          throw new RotationPreflightError(`_identities/${key} is a hybrid identity missing encrypted_pq_private_key`);
        }
        assertValidStoredIdentityData(identity);
      } catch (err) {
        if (err instanceof RotationPreflightError) throw err;
        throw new RotationPreflightError(
          `_identities/${key} does not parse as a StoredIdentity`
        );
      } finally {
        outerPlain.fill(0);
      }

      const activeKey = underNew ? newKey : oldKey;
      let innerSeed: Uint8Array | null = null;
      let innerPqKey: Uint8Array | null = null;
      try {
        try {
          innerSeed = decrypt(identity.encrypted_private_key, activeKey);
          if (identity.encrypted_pq_private_key !== undefined) innerPqKey = decrypt(identity.encrypted_pq_private_key, activeKey);
        } catch {
          throw new RotationPreflightError(`_identities/${key} inner private key failed decryption`);
        }
        if (innerPqKey !== null && innerPqKey.length !== ML_DSA_87_SECRET_KEY_BYTES) {
          throw new RotationPreflightError(`_identities/${key} ML-DSA-87 secret key has wrong byte length`);
        }
        if (underNew || verifyOnly) {
          continue;
        }
        const rotated: StoredIdentity = {
          ...identity,
          encrypted_private_key: encrypt(innerSeed, newKey),
          ...(innerPqKey !== null
            ? { encrypted_pq_private_key: encrypt(innerPqKey, newKey) }
            : {}),
        };
        await fenced(ctx, () =>
          ctx.storage.write(
            "_identities",
            key,
            stringToBytes(encryptToJson(rotated, newKey))
          )
        );
        converted++;
        ctx.failpoint(`converted:_identities/${key}`);
      } finally {
        innerSeed?.fill(0);
        innerPqKey?.fill(0);
      }
    }
  } finally {
    oldKey.fill(0);
    newKey.fill(0); // resolveWriter derives its own copy; safe to zero.
  }
  return converted;
}
