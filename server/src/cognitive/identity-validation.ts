/**
 * Structural validation and import normalization for classical (`ed25519`) and
 * hybrid (`ed25519+ml-dsa-87`) `StoredIdentity` records.
 */

import { bytesToString, fromBase64url } from "../core/encoding.js";
import type { EncryptedPayload } from "../core/encryption.js";
import {
  ED25519_SIGNATURE_SUITE_ID,
  HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID,
  ML_DSA_87_COMPONENT_ALG,
} from "../core/crypto-suite-registry.js";
import { assertEd25519PublicKey, type StoredIdentity } from "../core/identity.js";
import { decodeCanonicalMlDsa87PublicKey, HYBRID_IDENTITY_KEY_TYPE } from "../core/identity-hybrid.js";
import { verifyRotationChain } from "../core/rotation-chain.js";
import { describeUntrusted } from "../errors/index.js";

function assertPlainRecord(value: unknown, name: string): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new Error(`${name} must be an object.`);
  }
  return value as Record<string, unknown>;
}

function assertKnownKeys(value: Record<string, unknown>, allowed: readonly string[], name: string): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(value)) {
    if (!allowedSet.has(key)) throw new Error(`${name} contains unsupported field: ${key}`);
  }
}

function requireNonEmptyString(value: Record<string, unknown>, key: string, name: string): string {
  const field = value[key];
  if (typeof field !== "string" || field.trim() === "") {
    throw new Error(`${name}.${key} must be a non-empty string.`);
  }
  return field;
}

function requireOneOf<T extends string>(
  value: Record<string, unknown>,
  key: string,
  allowed: readonly T[],
  name: string
): T {
  const field = requireNonEmptyString(value, key, name);
  if (!(allowed as readonly string[]).includes(field)) {
    throw new Error(`${name}.${key} must be one of: ${allowed.join(", ")}.`);
  }
  return field as T;
}

export function requireEd25519PublicKeyBase64url(value: Record<string, unknown>, key: string, name: string): string {
  const field = requireNonEmptyString(value, key, name);
  try {
    assertEd25519PublicKey(fromBase64url(field));
  } catch {
    throw new Error(`${name}.${key} must be a valid base64url-encoded Ed25519 public key.`);
  }
  return field;
}

function requireMlDsa87PublicKeyBase64url(value: Record<string, unknown>, key: string, name: string): string {
  const field = requireNonEmptyString(value, key, name);
  try {
    decodeCanonicalMlDsa87PublicKey(field);
  } catch {
    throw new Error(`${name}.${key} must be a canonical base64url-encoded 2592-byte ML-DSA-87 public key.`);
  }
  return field;
}

function requireEncryptedPayload(value: Record<string, unknown>, key: string, name: string): EncryptedPayload {
  const payload = assertPlainRecord(value[key], `${name}.${key}`);
  assertKnownKeys(payload, ["v", "alg", "iv", "ct", "ts"], `${name}.${key}`);
  if (payload.v !== 1) throw new Error(`${name}.${key}.v must be 1.`);
  if (payload.alg !== "aes-256-gcm") throw new Error(`${name}.${key}.alg must be aes-256-gcm.`);
  return {
    v: 1,
    alg: "aes-256-gcm",
    iv: requireNonEmptyString(payload, "iv", `${name}.${key}`),
    ct: requireNonEmptyString(payload, "ct", `${name}.${key}`),
    ts: requireNonEmptyString(payload, "ts", `${name}.${key}`),
  };
}

function requireRotationHistory(value: Record<string, unknown>, name: string) {
  const history = value.rotation_history;
  if (!Array.isArray(history)) throw new Error(`${name}.rotation_history must be an array.`);
  return history.map((item, index) => {
    const label = `${name}.rotation_history[${index}]`;
    const record = assertPlainRecord(item, label);
    assertKnownKeys(
      record,
      ["old_public_key", "new_public_key", "old_pq_public_key", "new_pq_public_key", "rotation_event", "rotated_at"],
      label
    );
    return {
      old_public_key: requireNonEmptyString(record, "old_public_key", label),
      new_public_key: requireNonEmptyString(record, "new_public_key", label),
      ...(record.old_pq_public_key !== undefined ? { old_pq_public_key: requireMlDsa87PublicKeyBase64url(record, "old_pq_public_key", label) } : {}),
      ...(record.new_pq_public_key !== undefined ? { new_pq_public_key: requireMlDsa87PublicKeyBase64url(record, "new_pq_public_key", label) } : {}),
      rotation_event: requireNonEmptyString(record, "rotation_event", label),
      rotated_at: requireNonEmptyString(record, "rotated_at", label),
    };
  });
}

function assertVerifiedChain(identity: StoredIdentity, label: string): void {
  const res = verifyRotationChain({ identityId: identity.identity_id, currentPublicKey: identity.public_key, ...(typeof identity.pq_public_key === "string" ? { currentPqPublicKey: identity.pq_public_key } : {}), currentKeyType: identity.key_type, rotationHistory: identity.rotation_history });
  if (res.status !== "verified") throw new Error(`${label} rotation_history failed (${res.reason}): ${res.detail}`);
}

function historyTouchesHybrid(history: unknown): boolean {
  return Array.isArray(history) && history.some((item) => {
    const rec = item && typeof item === "object" && !Array.isArray(item) ? (item as Record<string, unknown>) : null;
    if (!rec) return false;
    if (rec.old_pq_public_key !== undefined || rec.new_pq_public_key !== undefined) return true;
    try { const e = typeof rec.rotation_event === "string" ? (JSON.parse(bytesToString(fromBase64url(rec.rotation_event))) as Record<string, unknown>) : null; return Boolean(e && (e.old_pq_public_key !== undefined || e.new_pq_public_key !== undefined || e.pq_signature !== undefined)); } catch { return false; }
  });
}

export function assertValidStoredIdentityData(identity: StoredIdentity): void {
  const raw = identity as unknown as Record<string, unknown>;
  let decoded: Uint8Array;
  try {
    decoded = fromBase64url(identity.public_key);
  } catch {
    throw new Error(`identity ${describeUntrusted(identity.identity_id)} has a non-base64url public_key; refusing to admit it into the identity set.`);
  }
  try {
    assertEd25519PublicKey(decoded);
  } catch {
    throw new Error(`identity ${describeUntrusted(identity.identity_id)} has a public_key that does not decode to a well-formed Ed25519 key; refusing to admit it into the identity set.`);
  }
  requireEncryptedPayload(raw, "encrypted_private_key", "StoredIdentity");

  const hasHybridIndicator =
    identity.key_type === HYBRID_IDENTITY_KEY_TYPE ||
    identity.signature_suite === HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID ||
    raw.pq_algorithm !== undefined ||
    raw.pq_public_key !== undefined ||
    raw.encrypted_pq_private_key !== undefined;

  if (hasHybridIndicator) {
    if (
      identity.key_type !== HYBRID_IDENTITY_KEY_TYPE ||
      identity.signature_suite !== HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID ||
      identity.pq_algorithm !== ML_DSA_87_COMPONENT_ALG ||
      typeof identity.pq_public_key !== "string" ||
      raw.encrypted_pq_private_key === undefined
    ) {
      throw new Error(`identity ${describeUntrusted(identity.identity_id)} has incomplete or downgraded hybrid ML-DSA-87 fields; refusing to admit it into the identity set.`);
    }
    try {
      decodeCanonicalMlDsa87PublicKey(identity.pq_public_key);
      requireEncryptedPayload(raw, "encrypted_pq_private_key", "StoredIdentity");
    } catch {
      throw new Error(`identity ${describeUntrusted(identity.identity_id)} has invalid hybrid ML-DSA-87 key material; refusing to admit it into the identity set.`);
    }
  } else if (
    identity.key_type !== "ed25519" ||
    (identity.signature_suite !== undefined && identity.signature_suite !== ED25519_SIGNATURE_SUITE_ID)
  ) {
    throw new Error(`identity ${describeUntrusted(identity.identity_id)} has an unsupported key_type or signature_suite; refusing to admit it into the identity set.`);
  }
  if (raw.rotation_history !== undefined && !Array.isArray(raw.rotation_history)) {
    throw new Error(`identity ${describeUntrusted(identity.identity_id)} has a non-array rotation_history.`);
  }
  if (hasHybridIndicator || historyTouchesHybrid(raw.rotation_history)) {
    requireRotationHistory(raw, "StoredIdentity");
    assertVerifiedChain(identity, `identity ${describeUntrusted(identity.identity_id)}`);
  }
}

export function normalizeImportedIdentity(payload: unknown): StoredIdentity {
  const name = "identity_import.identity";
  const record = assertPlainRecord(payload, name);
  assertKnownKeys(
    record,
    [
      "identity_id", "label", "public_key", "did", "created_at", "key_type", "key_protection",
      "signature_suite", "pq_algorithm", "pq_public_key", "encrypted_private_key", "encrypted_pq_private_key", "rotation_history",
    ],
    name
  );
  const keyType = requireOneOf(record, "key_type", ["ed25519", HYBRID_IDENTITY_KEY_TYPE] as const, name);
  const hasAnyPqField =
    record.pq_algorithm !== undefined ||
    record.pq_public_key !== undefined ||
    record.encrypted_pq_private_key !== undefined ||
    record.signature_suite === HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID;
  if (keyType === "ed25519" && hasAnyPqField) {
    throw new Error(`${name} with key_type ed25519 must not carry hybrid post-quantum fields.`);
  }
  const base = {
    identity_id: requireNonEmptyString(record, "identity_id", name),
    label: requireNonEmptyString(record, "label", name),
    public_key: requireEd25519PublicKeyBase64url(record, "public_key", name),
    did: requireNonEmptyString(record, "did", name),
    created_at: requireNonEmptyString(record, "created_at", name),
    key_type: keyType,
    key_protection: requireOneOf(record, "key_protection", ["passphrase", "hardware-key", "recovery-key"] as const, name),
    encrypted_private_key: requireEncryptedPayload(record, "encrypted_private_key", name),
    rotation_history: requireRotationHistory(record, name),
  };
  const normalized: StoredIdentity =
    keyType === HYBRID_IDENTITY_KEY_TYPE
      ? {
          ...base,
          signature_suite: requireOneOf(record, "signature_suite", [HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID] as const, name),
          pq_algorithm: requireOneOf(record, "pq_algorithm", [ML_DSA_87_COMPONENT_ALG] as const, name),
          pq_public_key: requireMlDsa87PublicKeyBase64url(record, "pq_public_key", name),
          encrypted_pq_private_key: requireEncryptedPayload(record, "encrypted_pq_private_key", name),
        }
      : {
          ...base,
          ...(record.signature_suite !== undefined
            ? { signature_suite: requireOneOf(record, "signature_suite", [ED25519_SIGNATURE_SUITE_ID] as const, name) }
            : {}),
        };
  assertValidStoredIdentityData(normalized);
  assertVerifiedChain(normalized, name);
  return normalized;
}
