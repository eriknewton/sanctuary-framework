/**
 * Sanctuary MCP Server -- Hybrid Ed25519 + ML-DSA-87 Identity Management
 *
 * CNSA 2.0 / FIPS 204 Category 5 hybrid fortress identities (`ed25519+ml-dsa-87`).
 * Both the 32-byte Ed25519 seed and the 4896-byte ML-DSA-87 secret key are
 * encrypted at rest under `derivePurposeKey(masterKey, "identity-encryption")`
 * and zeroized immediately after use.
 */

import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  fromBase64urlStrict,
  stringToBytes,
  toBase64url,
} from "./encoding.js";
import { decrypt, encrypt, type EncryptedPayload } from "./encryption.js";
import {
  HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID,
  ML_DSA_87_COMPONENT_ALG,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SECRET_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
} from "./crypto-suite-registry.js";
import {
  assertEd25519PublicKey,
  generateIdentityId,
  generateKeypair,
  publicKeyToDid,
  sign,
  type PublicIdentity,
  type RotationEvent,
  type StoredIdentity,
} from "./identity.js";
import { derivePurposeKey } from "./key-derivation.js";
import { canonicalize } from "./crypto-suite-internals.js";

export const HYBRID_IDENTITY_KEY_TYPE = "ed25519+ml-dsa-87" as const;
export const HYBRID_ROTATION_EVENT_DOMAIN =
  "sanctuary.identity-rotation-hybrid.v1";

export function isHybridStoredIdentityCandidate(id: Partial<StoredIdentity> | Record<string, unknown>): boolean {
  return id.key_type === HYBRID_IDENTITY_KEY_TYPE || id.signature_suite === HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID || id.pq_algorithm !== undefined || id.pq_public_key !== undefined || id.encrypted_pq_private_key !== undefined;
}

export function assertMlDsa87PublicKey(publicKey: Uint8Array): void {
  if (publicKey.length !== ML_DSA_87_PUBLIC_KEY_BYTES) {
    throw new RangeError(
      `ML-DSA-87 public key must be ${ML_DSA_87_PUBLIC_KEY_BYTES} bytes`
    );
  }
}

export function decodeCanonicalMlDsa87PublicKey(encoded: string): Uint8Array {
  const bytes = fromBase64urlStrict(encoded);
  assertMlDsa87PublicKey(bytes);
  return bytes;
}

/**
 * Generate a deterministic 32-hex identity ID binding BOTH the initial Ed25519
 * public key and the initial ML-DSA-87 public key (`SHA-256(ed_pub || pq_pub)[0..16]`).
 * Binding both keys prevents a quantum Ed25519-only forger from stripping
 * `old_pq_public_key` at hop 0 and pretending a born-hybrid identity started classical.
 */
export function generateHybridIdentityId(
  ed25519PublicKey: Uint8Array,
  pqPublicKey: Uint8Array
): string {
  assertEd25519PublicKey(ed25519PublicKey);
  assertMlDsa87PublicKey(pqPublicKey);
  const combined = new Uint8Array(
    ed25519PublicKey.length + pqPublicKey.length
  );
  combined.set(ed25519PublicKey, 0);
  combined.set(pqPublicKey, ed25519PublicKey.length);
  return generateIdentityId(combined);
}

/**
 * Generate a fresh ML-DSA-87 keypair (2592B publicKey, 4896B secretKey).
 */
export function generateMlDsa87Keypair(): {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
} {
  return ml_dsa87.keygen();
}

/**
 * Create a new hybrid Ed25519 + ML-DSA-87 identity.
 *
 * Accepts a 32-byte `masterKey` and derives the `"identity-encryption"` purpose
 * key (`derivePurposeKey(masterKey, "identity-encryption")`), or if the caller
 * explicitly passes `{ keyIsDerivedIdentityEncryptionKey: true }`, uses the
 * already-derived purpose key directly. Zeroizes all raw secret material in `finally`.
 */
export function createHybridIdentity(
  label: string,
  masterKey: Uint8Array,
  keyProtection: "passphrase" | "hardware-key" | "recovery-key" = "passphrase",
  options?: { readonly keyIsDerivedIdentityEncryptionKey?: boolean }
): { publicIdentity: PublicIdentity; storedIdentity: StoredIdentity } {
  let encryptionKey: Uint8Array | undefined;
  let edKeypair: { publicKey: Uint8Array; privateKey: Uint8Array } | undefined;
  let pqKeypair: { publicKey: Uint8Array; secretKey: Uint8Array } | undefined;
  try {
    encryptionKey = options?.keyIsDerivedIdentityEncryptionKey ? masterKey : derivePurposeKey(masterKey, "identity-encryption");
    edKeypair = generateKeypair();
    pqKeypair = generateMlDsa87Keypair();
    const { publicKey, privateKey } = edKeypair;
    const { publicKey: pqPublicKey, secretKey: pqSecretKey } = pqKeypair;
    const identityId = generateHybridIdentityId(publicKey, pqPublicKey);
    const did = publicKeyToDid(publicKey);
    const now = new Date().toISOString();

    const encryptedPrivateKey = encrypt(privateKey, encryptionKey);
    const encryptedPqPrivateKey = encrypt(pqSecretKey, encryptionKey);

    const publicIdentity: PublicIdentity = {
      identity_id: identityId,
      label,
      public_key: toBase64url(publicKey),
      did,
      created_at: now,
      key_type: HYBRID_IDENTITY_KEY_TYPE,
      key_protection: keyProtection,
      signature_suite: HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID,
      pq_algorithm: ML_DSA_87_COMPONENT_ALG,
      pq_public_key: toBase64url(pqPublicKey),
    };

    const storedIdentity: StoredIdentity = {
      ...publicIdentity,
      encrypted_private_key: encryptedPrivateKey,
      encrypted_pq_private_key: encryptedPqPrivateKey,
      rotation_history: [],
    };

    return { publicIdentity, storedIdentity };
  } finally {
    edKeypair?.privateKey.fill(0);
    pqKeypair?.secretKey.fill(0);
    if (!options?.keyIsDerivedIdentityEncryptionKey) {
      encryptionKey?.fill(0);
    }
  }
}

/**
 * Sign `payload` with an encrypted ML-DSA-87 secret key (4896 bytes),
 * zeroizing the decrypted secret key in `finally`. Passes no options object to
 * `ml_dsa87.sign`.
 */
export function signMlDsa87(
  payload: Uint8Array,
  encryptedPqPrivateKey: EncryptedPayload,
  identityEncryptionKey: Uint8Array
): Uint8Array {
  const secretKey = decrypt(encryptedPqPrivateKey, identityEncryptionKey);
  try {
    if (secretKey.length !== ML_DSA_87_SECRET_KEY_BYTES) {
      throw new RangeError(
        `Decrypted ML-DSA-87 secret key has length ${secretKey.length}; expected ${ML_DSA_87_SECRET_KEY_BYTES}`
      );
    }
    return ml_dsa87.sign(payload, secretKey);
  } finally {
    secretKey.fill(0);
  }
}

/**
 * Verify an ML-DSA-87 signature fail-closed, returning `false` on any invalid
 * length or thrown primitive error. Passes no options object to `ml_dsa87.verify`.
 */
export function verifyMlDsa87(
  payload: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array
): boolean {
  if (
    !(payload instanceof Uint8Array) ||
    !(signature instanceof Uint8Array) ||
    !(publicKey instanceof Uint8Array) ||
    signature.length !== ML_DSA_87_SIGNATURE_BYTES ||
    publicKey.length !== ML_DSA_87_PUBLIC_KEY_BYTES
  ) {
    return false;
  }
  try {
    return ml_dsa87.verify(signature, payload, publicKey);
  } catch {
    return false;
  }
}

/**
 * Canonical domain-separated signing preimage for hybrid rotation hops
 * (classical -> hybrid upgrade hops and hybrid -> hybrid hops).
 */
export function hybridRotationEventSigningBytes(params: {
  readonly old_public_key: string;
  readonly new_public_key: string;
  readonly old_pq_public_key?: string;
  readonly new_pq_public_key: string;
  readonly identity_id: string;
  readonly reason: string;
  readonly rotated_at: string;
}): Uint8Array {
  const body = canonicalize({
    domain: HYBRID_ROTATION_EVENT_DOMAIN,
    identity_id: params.identity_id,
    new_pq_public_key: params.new_pq_public_key,
    new_public_key: params.new_public_key,
    ...(params.old_pq_public_key !== undefined
      ? { old_pq_public_key: params.old_pq_public_key }
      : {}),
    old_public_key: params.old_public_key,
    reason: params.reason,
    rotated_at: params.rotated_at,
  });
  return stringToBytes(`${HYBRID_ROTATION_EVENT_DOMAIN}\n${body}`);
}

/**
 * Rotate a classical (`classical -> hybrid` upgrade) or hybrid (`hybrid -> hybrid`)
 * identity into a fresh hybrid `ed25519+ml-dsa-87` key generation.
 *
 * When retiring a hybrid generation, signs the canonical preimage with BOTH the
 * retiring Ed25519 key (`signature`) and retiring ML-DSA-87 key (`pq_signature`).
 */
export function rotateHybridKeys(
  storedIdentity: StoredIdentity,
  identityEncryptionKey: Uint8Array,
  reason: string
): { updatedIdentity: StoredIdentity; rotationEvent: RotationEvent } {
  const isCurrentlyHybrid =
    storedIdentity.key_type === HYBRID_IDENTITY_KEY_TYPE ||
    storedIdentity.signature_suite === HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID ||
    storedIdentity.pq_algorithm !== undefined ||
    storedIdentity.pq_public_key !== undefined ||
    storedIdentity.encrypted_pq_private_key !== undefined;

  if (isCurrentlyHybrid) {
    if (
      storedIdentity.key_type !== HYBRID_IDENTITY_KEY_TYPE ||
      storedIdentity.signature_suite !== HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID ||
      storedIdentity.pq_algorithm !== ML_DSA_87_COMPONENT_ALG ||
      !storedIdentity.pq_public_key ||
      !storedIdentity.encrypted_pq_private_key
    ) {
      throw new Error(
        "Hybrid identity is missing required pq_public_key or encrypted_pq_private_key; refusing rotation."
      );
    }
    decodeCanonicalMlDsa87PublicKey(storedIdentity.pq_public_key);
  }

  let newEd: { publicKey: Uint8Array; privateKey: Uint8Array } | undefined;
  let newPq: { publicKey: Uint8Array; secretKey: Uint8Array } | undefined;
  try {
    newEd = generateKeypair();
    newPq = generateMlDsa87Keypair();
    const { publicKey: newPublicKey, privateKey: newPrivateKey } = newEd;
    const { publicKey: newPqPublicKey, secretKey: newPqSecretKey } = newPq;
    const newDid = publicKeyToDid(newPublicKey);
    const now = new Date().toISOString();
    const newPubB64 = toBase64url(newPublicKey);
    const newPqPubB64 = toBase64url(newPqPublicKey);
    const oldPqPubB64 = isCurrentlyHybrid
      ? storedIdentity.pq_public_key
      : undefined;

    const preimage = hybridRotationEventSigningBytes({
      old_public_key: storedIdentity.public_key,
      new_public_key: newPubB64,
      ...(oldPqPubB64 !== undefined ? { old_pq_public_key: oldPqPubB64 } : {}),
      new_pq_public_key: newPqPubB64,
      identity_id: storedIdentity.identity_id,
      reason,
      rotated_at: now,
    });

    const edSig = sign(
      preimage,
      storedIdentity.encrypted_private_key,
      identityEncryptionKey
    );
    const pqSig = isCurrentlyHybrid
      ? signMlDsa87(
          preimage,
          storedIdentity.encrypted_pq_private_key!,
          identityEncryptionKey
        )
      : undefined;

    const rotationEvent: RotationEvent = {
      old_public_key: storedIdentity.public_key,
      new_public_key: newPubB64,
      ...(oldPqPubB64 !== undefined ? { old_pq_public_key: oldPqPubB64 } : {}),
      new_pq_public_key: newPqPubB64,
      identity_id: storedIdentity.identity_id,
      reason,
      rotated_at: now,
      signature: toBase64url(edSig),
      ...(pqSig !== undefined ? { pq_signature: toBase64url(pqSig) } : {}),
    };

    const encryptedNewPrivateKey = encrypt(newPrivateKey, identityEncryptionKey);
    const encryptedNewPqPrivateKey = encrypt(
      newPqSecretKey,
      identityEncryptionKey
    );

    const updatedIdentity: StoredIdentity = {
      ...storedIdentity,
      key_type: HYBRID_IDENTITY_KEY_TYPE,
      signature_suite: HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID,
      pq_algorithm: ML_DSA_87_COMPONENT_ALG,
      public_key: newPubB64,
      pq_public_key: newPqPubB64,
      did: newDid,
      encrypted_private_key: encryptedNewPrivateKey,
      encrypted_pq_private_key: encryptedNewPqPrivateKey,
      rotation_history: [
        ...storedIdentity.rotation_history,
        {
          old_public_key: storedIdentity.public_key,
          new_public_key: newPubB64,
          ...(oldPqPubB64 !== undefined
            ? { old_pq_public_key: oldPqPubB64 }
            : {}),
          new_pq_public_key: newPqPubB64,
          rotation_event: toBase64url(
            stringToBytes(JSON.stringify(rotationEvent))
          ),
          rotated_at: now,
        },
      ],
    };

    return { updatedIdentity, rotationEvent };
  } finally {
    newEd?.privateKey.fill(0);
    newPq?.secretKey.fill(0);
  }
}
