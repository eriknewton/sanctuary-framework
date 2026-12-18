/**
 * Sanctuary MCP Server - Ed25519 Identity Management
 *
 * Sovereign identity based on Ed25519 keypairs.
 * Private keys are always encrypted at rest - never stored in plaintext.
 *
 * Security invariants:
 * - Private keys never appear in any MCP tool response
 * - Private keys are encrypted with identity-specific keys derived from the master key
 * - Key rotation records a signed rotation event under the old key
 */

import { ed25519 } from "@noble/curves/ed25519";
import { createPublicKey, verify as nativeVerify, type KeyObject } from "node:crypto";
import { toBase64url, fromBase64url } from "./encoding.js";
import { encrypt, decrypt, type EncryptedPayload } from "./encryption.js";
import { hash } from "./hashing.js";
import { randomBytes } from "./random.js";

const BASE58BTC_ALPHABET =
  "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
/** `0xed 0x01` = the multicodec varint for `ed25519-pub`, per the multicodec table. */
const ED25519_MULTICODEC_PREFIX = new Uint8Array([0xed, 0x01]);
/**
 * 32 = RFC 8032 §5.1.2, the compressed encoding of an Edwards point.
 *
 * Must match `ED25519_PUBLIC_KEY_BYTES` in `core/crypto-suite-registry.ts`.
 * This module deliberately declares its own copy rather than importing it:
 * `crypto-suite-registry.ts` imports `sign`/`verify` from THIS file, so an
 * import back would close a dependency cycle. `test/structure/`
 * `key-length-constants.test.ts` asserts the two declarations stay equal.
 */
const ED25519_PUBLIC_KEY_LENGTH = 32;
/** 64 = the RFC 8032 signature encoding: compressed point R then scalar S. */
const ED25519_SIGNATURE_LENGTH = ED25519_PUBLIC_KEY_LENGTH * 2;
// RFC 8410 SubjectPublicKeyInfo prefix: Ed25519 OID followed by a 32-byte BIT STRING.
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
// Eight KiB of raw key bytes permits 256 cached keys; FIFO eviction only costs a recheck.
// Must match cacheCapacity in test/core/identity-native-verify.test.ts.
const VERIFIED_KEY_CACHE_LIMIT = (8 * 1024) / ED25519_PUBLIC_KEY_LENGTH;
// BoundedMap has asynchronous audited admission, unsuitable for this synchronous primitive.
const verifiedKeys = new Map<string, KeyObject>();

export type IdentityKeyType = "ed25519" | "ed25519+ml-dsa-87";

/** Public identity information (safe to share) */
export interface PublicIdentity {
  identity_id: string;
  label: string;
  public_key: string; // base64url
  did: string; // did:key format
  created_at: string;
  key_type: IdentityKeyType;
  key_protection: "passphrase" | "hardware-key" | "recovery-key";
  signature_suite?: "ed25519-v1" | "ed25519+ml-dsa-87-v1";
  pq_algorithm?: "ml-dsa-87-v1";
  pq_public_key?: string;
}

/** Stored identity (private key is encrypted) */
export interface StoredIdentity extends PublicIdentity {
  encrypted_private_key: EncryptedPayload;
  encrypted_pq_private_key?: EncryptedPayload;
  /** Previous public keys (for rotation chain verification) */
  rotation_history: Array<{
    old_public_key: string;
    new_public_key: string;
    old_pq_public_key?: string;
    new_pq_public_key?: string;
    rotation_event: string; // base64url signed event
    rotated_at: string;
  }>;
}

/** Signed rotation event */
export interface RotationEvent {
  old_public_key: string;
  new_public_key: string;
  old_pq_public_key?: string;
  new_pq_public_key?: string;
  identity_id: string;
  reason: string;
  rotated_at: string;
  /** Signature over the event by the OLD key (proves the holder authorized rotation) */
  signature: string;
  /** ML-DSA-87 signature by the retiring PQ key (required when retiring a hybrid generation) */
  pq_signature?: string;
}

/**
 * Generate a new Ed25519 keypair.
 * Returns both the public identity info and the raw private key (for immediate encryption).
 */
export function generateKeypair(): {
  publicKey: Uint8Array;
  privateKey: Uint8Array;
} {
  const privateKey = randomBytes(32);
  const publicKey = ed25519.getPublicKey(privateKey);
  return { publicKey, privateKey };
}

/**
 * Create a DID from an Ed25519 public key.
 * Uses the did:key method with the Ed25519 multicodec prefix (0xed01).
 */
export function publicKeyToDid(publicKey: Uint8Array): string {
  assertEd25519PublicKey(publicKey);
  const multicodec = new Uint8Array([
    ...ED25519_MULTICODEC_PREFIX,
    ...publicKey,
  ]);
  return `did:key:z${base58btcEncode(multicodec)}`;
}

/**
 * Previous Sanctuary DID encoding for persisted identity migration.
 * This helper preserves the old invalid shape: "z" multibase prefix with
 * base64url payload bytes. New callers must use publicKeyToDid instead.
 */
export function legacyPublicKeyToDid(publicKey: Uint8Array): string {
  assertEd25519PublicKey(publicKey);
  const multicodec = new Uint8Array([
    ...ED25519_MULTICODEC_PREFIX,
    ...publicKey,
  ]);
  return `did:key:z${toBase64url(multicodec)}`;
}

export function assertEd25519PublicKey(publicKey: Uint8Array): void {
  if (publicKey.length !== ED25519_PUBLIC_KEY_LENGTH) {
    throw new RangeError(
      `Ed25519 public key must be ${ED25519_PUBLIC_KEY_LENGTH} bytes`
    );
  }
}

/**
 * Every did:key STRING encoding a given base64url public key could be stored
 * under, canonical (publicKeyToDid) and legacy (legacyPublicKeyToDid). A
 * caller that must build a DID-STRING allowlist of "identities this fortress
 * holds" (rather than compare raw bytes directly, e.g. because the consuming
 * function's contract is DID-string-shaped) needs BOTH forms — a set built
 * from only `identity.did` covers whichever ONE form that identity happens
 * to be persisted under, silently missing the other (the #1194-class
 * defect). Prefer isLocallyHeldPublicKey when the candidate is available as
 * raw bytes; this exists for the DID-string-shaped case.
 */
export function localDidEncodings(publicKeyBase64url: string): string[] {
  try {
    const bytes = fromBase64url(publicKeyBase64url);
    return [publicKeyToDid(bytes), legacyPublicKeyToDid(bytes)];
  } catch {
    return [];
  }
}

/**
 * Hard-fail sibling of `localDidEncodings` for the one case its catch-
 * returns-[] contract is unsafe for: enumerating a HELD identity's own key
 * material to build a local-identity trust set (bridge/tools.ts,
 * reputation/tools.ts pass `identity.public_key` for the currently-signing,
 * locally-held identity). A decode failure here means this fortress's OWN
 * stored public_key is corrupt or undecodable — "cannot determine locality"
 * must never resolve to "not local -> grant trust" (register §Z RECHECK
 * MUST-FIX-1 defense-in-depth: a garbage stored public_key would otherwise
 * silently drop the identity from the local set, letting its self-vouch
 * read as a genuine remote counterparty). Ingest validation
 * (identity_import, IdentityManager.load — cognitive/tools.ts) rejects an
 * undecodable public_key before an identity is ever held, so this throw is
 * expected to be unreachable in production; it exists as the backstop for
 * state that predates or bypasses that validation. `localDidEncodings`
 * keeps its soft catch-[] contract for a genuinely untrusted CANDIDATE key,
 * where a decode failure just means "this candidate can never match,"
 * which is safe to skip.
 */
export function requireLocalDidEncodings(publicKeyBase64url: string): string[] {
  const bytes = fromBase64url(publicKeyBase64url);
  return [publicKeyToDid(bytes), legacyPublicKeyToDid(bytes)];
}

/**
 * Byte-exact equality for two public keys. Public keys are not secret, so
 * this does not need to be constant-time; it exists so every "is this the
 * same signing key" decision compares raw key material instead of a
 * canonicalized string form. `legacyPublicKeyToDid` above exists precisely
 * because the SAME key can be persisted under two different `did:key`
 * strings (canonical base58btc vs. the retired base64url form) — a DID-
 * STRING comparison silently fails to recognize a legacy-encoded identity
 * as the same key (the #1194-class defect). Comparing decoded bytes cannot
 * be fooled by encoding drift.
 */
export function publicKeyBytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * THE shared "does this fortress hold this signing key" predicate (register
 * §Z RECHECK / class-level self-vouch guard). Every local-identity trust
 * check that decides whether a counterparty's signing key belongs to an
 * identity THIS fortress holds — the handshake producer chokepoint
 * (`recordHandshakeResult` in handshake/tools.ts), the federation
 * register-time defense-in-depth check (federation/tools.ts), and the
 * reputation tier cap (`resolveTierByDid` in reputation/tiers.ts) — MUST
 * route through this function rather than comparing DID strings, because
 * `identities[].did` can be stored in either DID encoding (see
 * `publicKeyBytesEqual`) and only the raw key bytes are encoding-invariant.
 * `candidatePublicKey` undefined (an undecodable signer key) is never
 * "locally held" — every caller uses the result ONLY to REFUSE trust, so a
 * decode failure just skips the refusal; the signer's key is already
 * validated elsewhere (SHR/signature verification) before this runs.
 *
 * `identities` is different: it enumerates THIS fortress's OWN held
 * identities, not untrusted candidate material. A held identity's
 * public_key that fails to decode is an integrity error, not "not local" —
 * skipping it would silently drop that identity from the local set, so a
 * self-vouch signed with the key it actually controls would be misjudged as
 * a genuine remote counterparty (register §Z RECHECK MUST-FIX-1). Ingest
 * validation (identity_import / IdentityManager.load, cognitive/tools.ts)
 * rejects an undecodable public_key before an identity is ever held, so
 * this throw is expected to be unreachable in production; it exists as the
 * defense-in-depth backstop for state that predates or bypasses that
 * validation.
 */
export function isLocallyHeldPublicKey(
  candidatePublicKey: Uint8Array | undefined,
  identities: readonly { public_key: string }[]
): boolean {
  if (!candidatePublicKey) return false;
  for (const identity of identities) {
    // `fromBase64url` is deliberately LENIENT (see its doc comment) — it
    // silently skips out-of-alphabet characters rather than throwing, so a
    // genuinely garbage stored key can decode "successfully" to the wrong
    // BYTE LENGTH without ever raising. `assertEd25519PublicKey` is the
    // explicit length gate that turns that into the hard failure this
    // function's contract requires for a held identity's own key material;
    // relying on `publicKeyBytesEqual`'s length check alone would silently
    // return "no match" for a short/garbage key instead of throwing.
    const identityKeyBytes = fromBase64url(identity.public_key);
    assertEd25519PublicKey(identityKeyBytes);
    if (publicKeyBytesEqual(candidatePublicKey, identityKeyBytes)) {
      return true;
    }
  }
  return false;
}

function base58btcEncode(bytes: Uint8Array): string {
  if (bytes.length === 0) return "";

  let leadingZeroes = 0;
  while (leadingZeroes < bytes.length && bytes[leadingZeroes] === 0) {
    leadingZeroes++;
  }
  if (leadingZeroes === bytes.length) {
    return "1".repeat(leadingZeroes);
  }

  const digits = [0];
  for (let i = leadingZeroes; i < bytes.length; i++) {
    let carry = bytes[i]!;
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j]! << 8;
      digits[j] = carry % 58;
      carry = Math.floor(carry / 58);
    }
    while (carry > 0) {
      digits.push(carry % 58);
      carry = Math.floor(carry / 58);
    }
  }

  let encoded = "1".repeat(leadingZeroes);
  for (let i = digits.length - 1; i >= 0; i--) {
    encoded += BASE58BTC_ALPHABET[digits[i]!]!;
  }
  return encoded;
}

/**
 * Generate a unique identity ID.
 * Derived from the public key hash for deterministic mapping.
 */
export function generateIdentityId(publicKey: Uint8Array): string {
  const keyHash = hash(publicKey);
  // First 16 bytes of SHA-256(pubkey) as hex - short, unique, deterministic
  return Array.from(keyHash.slice(0, 16))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Create a new identity with encrypted private key storage.
 *
 * @param label - Human-readable label
 * @param encryptionKey - Key to encrypt the private key with (from master key derivation)
 * @param keyProtection - How the master key is protected
 * @returns Public identity info and the stored identity (for persistence)
 */
export function createIdentity(
  label: string,
  encryptionKey: Uint8Array,
  keyProtection: "passphrase" | "hardware-key" | "recovery-key"
): { publicIdentity: PublicIdentity; storedIdentity: StoredIdentity } {
  const { publicKey, privateKey } = generateKeypair();
  try {
    const identityId = generateIdentityId(publicKey);
    const did = publicKeyToDid(publicKey);
    const now = new Date().toISOString();

    // Encrypt the private key for storage
    const encryptedPrivateKey = encrypt(privateKey, encryptionKey);


    const publicIdentity: PublicIdentity = {
      identity_id: identityId,
      label,
      public_key: toBase64url(publicKey),
      did,
      created_at: now,
      key_type: "ed25519",
      key_protection: keyProtection,
    };

    const storedIdentity: StoredIdentity = {
      ...publicIdentity,
      encrypted_private_key: encryptedPrivateKey,
      rotation_history: [],
    };

    return { publicIdentity, storedIdentity };
  } finally {
    privateKey.fill(0);
  }
}

/**
 * Sign data with an identity's private key.
 *
 * @param payload - Data to sign (bytes)
 * @param encryptedPrivateKey - The encrypted private key from storage
 * @param encryptionKey - Key to decrypt the private key
 * @returns Ed25519 signature
 */
export function sign(
  payload: Uint8Array,
  encryptedPrivateKey: EncryptedPayload,
  encryptionKey: Uint8Array
): Uint8Array {
  // Decrypt the private key
  const privateKey = decrypt(encryptedPrivateKey, encryptionKey);

  try {
    return ed25519.sign(payload, privateKey);
  } finally {
    // Zero out the private key from memory
    privateKey.fill(0);
  }
}

/**
 * Verify an Ed25519 signature.
 *
 * @param payload - Original data that was signed
 * @param signature - The signature to verify
 * @param publicKey - The signer's public key
 * @returns true if signature is valid
 */
export function verify(
  payload: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array
): boolean {
  try {
    // Node reads strings and other views differently from the original path, so only real byte arrays may be accepted here.
    if (payload instanceof Uint8Array && signature instanceof Uint8Array && publicKey instanceof Uint8Array &&
        signature.length === ED25519_SIGNATURE_LENGTH && publicKey.length === ED25519_PUBLIC_KEY_LENGTH) {
      // Native code reads R twice; one private copy makes both reads and the identity check see the same bytes.
      const signatureBytes = Buffer.from(signature);
      // Copy before checking and indexing so a caller's mutable array never owns a cache entry.
      const keyBytes = Buffer.from(publicKey);
      const cacheKey = keyBytes.toString("hex");
      let key = verifiedKeys.get(cacheKey);
      // Only canonical nonidentity prime-order keys may reach the native accept path.
      if (!key && isStrictEd25519PointEncoding(keyBytes)) {
        key = createPublicKey({ key: Buffer.concat([ED25519_SPKI_PREFIX, keyBytes]), format: "der", type: "spki" });
        // Evict the oldest insertion before admitting a new key, keeping input-driven state bounded.
        if (verifiedKeys.size >= VERIFIED_KEY_CACHE_LIMIT) verifiedKeys.delete(verifiedKeys.keys().next().value!);
        verifiedKeys.set(cacheKey, key);
      }
      const r = signatureBytes.subarray(0, ED25519_PUBLIC_KEY_LENGTH);
      // OpenSSL computes [S]B - [k]A, canonically encodes it and compares its bytes with R,
      // refusing S >= L. With strict A this point is prime-order, so equal R is canonical
      // and torsion-free; excluding the identity leaves exactly the old strict gate's R.
      // On that subgroup the old cofactored equation is equivalent. Native rejection or
      // failure still runs the unchanged verifier below, preserving every old verdict.
      const identityR = r[0] === 1 && r.subarray(1).every(byte => byte === 0);
      if (key && !identityR && nativeVerify(null, payload, key, signatureBytes)) return true;
    }
  } catch {
    // Native support is only an optimization; every non-accept must reach the original decision.
  }
  return verifyStrictFallback(payload, signature, publicKey);
}

/** The original strict decision, which decides everything the native path did not accept. Callers use verify; tests compare the two. */
export function verifyStrictFallback(
  payload: Uint8Array,
  signature: Uint8Array,
  publicKey: Uint8Array
): boolean {
  try {
    // Strict profile. RFC 8032 section 5.1.7 permits cofactored and
    // cofactorless verification alike, and requires a prime-order check on
    // neither A nor R, so two conformant verifiers can disagree about the
    // same bytes. @noble's equation below is always the COFACTORED one;
    // this gate is what turns the combined result COFACTORLESS STRICT
    // (ed25519-dalek's `verify_strict`, what the Rust daemon runs), the
    // funnel's INTENDED shared profile with the daemon. RFC 8032 5.1.3
    // already rejects unreduced y; this gate adds the eight small-order
    // points (the identity-key forgery is one) and torsion-bearing points,
    // neither required by bare RFC 8032.
    if (
      !isStrictEd25519PointEncoding(publicKey) ||
      signature.length !== ED25519_SIGNATURE_LENGTH ||
      !isStrictEd25519PointEncoding(
        signature.subarray(0, ED25519_PUBLIC_KEY_LENGTH)
      )
    ) {
      return false;
    }
    // Malformed bytes must return `false`, not throw. `zip215: false` selects
    // canonical decoding for A and R (RFC 8032 `y < p`); it
    // does NOT select a cofactorless equation, and it does not gate the scalar check
    // either: `S < L` runs unconditionally either way. @noble always evaluates the
    // cofactored `[8](R + [k]A - [S]B) = 0`. The gate above puts A and R in the
    // prime-order subgroup, so multiplying by 8 is invertible there and the
    // cofactored check @noble runs is equivalent to the cofactorless one dalek's
    // `verify_strict` runs (ed25519-dalek 2.1.1). No
    // cross-implementation fixture in this PR pins that the two agree byte-for-byte
    // on one signature.
    return ed25519.verify(signature, payload, publicKey, { zip215: false });
  } catch {
    return false;
  }
}

/**
 * Castle Wall's strict authority-point profile. Shared by the `verify` funnel
 * above and by `castle-wall/allowlist/parse.ts`, not by every Ed25519 check in
 * the server: several sites call `ed25519.verify` directly (for example
 * `substrate/manifest.ts`, `intelligence/model-catalog-v3.ts`, and multiple
 * exit and transparency sites) and are unaffected by this profile.
 *
 * Three rejections, in the order the checks run. A wrong length is not a point
 * at all. `isSmallOrder() || !isTorsionFree()` rejects any point outside the
 * prime-order subgroup, which is what makes a verified signature attributable
 * to one key. The re-encode comparison rejects a non-canonical encoding of an
 * otherwise-valid point: decoding is many-to-one, so two byte strings can name
 * the same point, and any consumer that keys a pin, an id, or a cache on the
 * BYTES would then split on what is really one authority.
 *
 * Exported because `castle-wall/allowlist/parse.ts` derives the signing-key id
 * from these same bytes and must apply the identical profile; a private copy
 * there is how the two drifted before.
 */
export function isStrictEd25519PointEncoding(bytes: Uint8Array): boolean {
  if (bytes.length !== ED25519_PUBLIC_KEY_LENGTH) return false;
  try {
    const point = ed25519.Point.fromBytes(bytes, false);
    if (point.isSmallOrder() || !point.isTorsionFree()) return false;
    const canonical = point.toBytes();
    return canonical.every((byte, index) => byte === bytes[index]);
  } catch {
    return false;
  }
}

/**
 * Rotate an identity's keys.
 * Generates a new keypair, signs a rotation event with the old key,
 * and returns the updated stored identity.
 *
 * @param storedIdentity - Current stored identity
 * @param encryptionKey - Key to decrypt/re-encrypt private keys
 * @param reason - Reason for rotation (audit trail)
 * @returns Updated stored identity with new keys and rotation history
 */
export function rotateKeys(
  storedIdentity: StoredIdentity,
  encryptionKey: Uint8Array,
  reason: string
): { updatedIdentity: StoredIdentity; rotationEvent: RotationEvent } {
  if (
    storedIdentity.key_type !== "ed25519" ||
    (storedIdentity.signature_suite !== undefined &&
      storedIdentity.signature_suite !== "ed25519-v1") ||
    storedIdentity.pq_algorithm !== undefined ||
    storedIdentity.pq_public_key !== undefined ||
    storedIdentity.encrypted_pq_private_key !== undefined
  ) {
    throw new Error(
      "Refusing hybrid -> classical downgrade rotation; use rotateHybridKeys for hybrid identities."
    );
  }
  const { publicKey: newPublicKey, privateKey: newPrivateKey } =
    generateKeypair();
  try {
    const newIdentityDid = publicKeyToDid(newPublicKey);
    const now = new Date().toISOString();

    // Create rotation event
    // CONTRACT PIN (server/src/core/rotation-chain.ts `rotationEventSigningBytes`):
    // this object literal's field order is the signature preimage and must match
    // the verifier exactly because `JSON.stringify` is order-sensitive.
    const eventData = JSON.stringify({
      old_public_key: storedIdentity.public_key,
      new_public_key: toBase64url(newPublicKey),
      identity_id: storedIdentity.identity_id,
      reason,
      rotated_at: now,
    });

    // Sign the rotation event with the OLD key (proves authorization)
    const eventBytes = new TextEncoder().encode(eventData);
    const signature = sign(
      eventBytes,
      storedIdentity.encrypted_private_key,
      encryptionKey
    );

    const rotationEvent: RotationEvent = {
      old_public_key: storedIdentity.public_key,
      new_public_key: toBase64url(newPublicKey),
      identity_id: storedIdentity.identity_id,
      reason,
      rotated_at: now,
      signature: toBase64url(signature),
    };

    // Encrypt the new private key
    const encryptedNewPrivateKey = encrypt(newPrivateKey, encryptionKey);

    const updatedIdentity: StoredIdentity = {
      ...storedIdentity,
      public_key: toBase64url(newPublicKey),
      did: newIdentityDid,
      encrypted_private_key: encryptedNewPrivateKey,
      rotation_history: [
        ...storedIdentity.rotation_history,
        {
          old_public_key: storedIdentity.public_key,
          new_public_key: toBase64url(newPublicKey),
          rotation_event: toBase64url(
            new TextEncoder().encode(JSON.stringify(rotationEvent))
          ),
          rotated_at: now,
        },
      ],
    };

    return { updatedIdentity, rotationEvent };
  } finally {
    newPrivateKey.fill(0);
  }
}
