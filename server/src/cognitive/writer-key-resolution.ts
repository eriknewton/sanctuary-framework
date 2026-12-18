/**
 * Authenticated writer public-key resolution from `StoredIdentity` records
 * and their verified rotation chains (classical and hybrid Ed25519 + ML-DSA-87).
 */

import { fromBase64url, toBase64url } from "../core/encoding.js";
import { ED25519_SIGNATURE_SUITE_ID, HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID, ML_DSA_87_COMPONENT_ALG } from "../core/crypto-suite-registry.js";
import type { StoredIdentity } from "../core/identity.js";
import { HYBRID_IDENTITY_KEY_TYPE } from "../core/identity-hybrid.js";
import { verifyRotationChain } from "../core/rotation-chain.js";

export type WriterPublicKeyTrustBasis = "authenticated" | "unauthenticated";

export interface ResolvedWriterPublicKey {
  publicKey: Uint8Array;
  publicKeyBase64url: string;
  pqPublicKey?: Uint8Array;
  pqPublicKeyBase64url?: string;
  trustBasis: WriterPublicKeyTrustBasis;
  /** true only for retired keys whose authenticated rotation reason declares compromise. */
  compromised: boolean;
  source:
    | "identity-current"
    | "identity-rotation-chain"
    | "plaintext-registry";
}

export type StateImportPublicKeyResolver = (
  kid: string
) => readonly Uint8Array[] | null | undefined;

export function appendResolvedWriterKey(
  keys: ResolvedWriterPublicKey[],
  seen: Set<string>,
  publicKeyBase64url: string,
  source: ResolvedWriterPublicKey["source"],
  trustBasis: WriterPublicKeyTrustBasis,
  compromised = false,
  pqPublicKey?: Uint8Array,
  pqPublicKeyBase64url?: string
): boolean {
  if ((pqPublicKey !== undefined) !== (pqPublicKeyBase64url !== undefined)) return false;
  if (pqPublicKey !== undefined && toBase64url(pqPublicKey) !== pqPublicKeyBase64url) return false;
  if (seen.has(publicKeyBase64url)) {
    const prev = keys.find((k) => k.publicKeyBase64url === publicKeyBase64url);
    return prev !== undefined && (prev.pqPublicKeyBase64url ?? null) === (pqPublicKeyBase64url ?? null);
  }
  try {
    const publicKey = fromBase64url(publicKeyBase64url);
    keys.push({
      publicKey,
      publicKeyBase64url,
      ...(pqPublicKey !== undefined && pqPublicKeyBase64url !== undefined
        ? { pqPublicKey, pqPublicKeyBase64url }
        : {}),
      trustBasis,
      source,
      compromised,
    });
    seen.add(publicKeyBase64url);
    return true;
  } catch {
    return false;
  }
}

export function resolveAuthenticatedIdentityWriterPublicKeys(
  identity: StoredIdentity
): ResolvedWriterPublicKey[] {
  // Reject partial/downgraded hybrid shapes fail-closed.
  const hasAnyPqField =
    identity.key_type === HYBRID_IDENTITY_KEY_TYPE ||
    identity.signature_suite === HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID ||
    identity.pq_public_key !== undefined ||
    identity.encrypted_pq_private_key !== undefined ||
    identity.pq_algorithm !== undefined;
  if (hasAnyPqField) {
    if (identity.key_type !== HYBRID_IDENTITY_KEY_TYPE || identity.signature_suite !== HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID || identity.pq_algorithm !== ML_DSA_87_COMPONENT_ALG || typeof identity.pq_public_key !== "string" || !identity.encrypted_pq_private_key) {
      return [];
    }
  } else if (identity.key_type !== "ed25519" || (identity.signature_suite !== undefined && identity.signature_suite !== ED25519_SIGNATURE_SUITE_ID)) {
    return [];
  }

  const keys: ResolvedWriterPublicKey[] = [];
  const seen = new Set<string>();
  const result = verifyRotationChain({
    identityId: identity.identity_id,
    currentPublicKey: identity.public_key,
    ...(identity.pq_public_key !== undefined
      ? { currentPqPublicKey: identity.pq_public_key }
      : {}),
    currentKeyType: identity.key_type,
    rotationHistory: identity.rotation_history,
  });
  if (result.status !== "verified") return [];

  for (const retired of [...result.chain.retired].reverse()) {
    if (
      !appendResolvedWriterKey(
        keys,
        seen,
        retired.public_key_base64url,
        "identity-rotation-chain",
        "authenticated",
        retired.compromised,
        retired.pq_public_key,
        retired.pq_public_key_base64url
      )
    ) {
      return [];
    }
  }
  return appendResolvedWriterKey(
    keys,
    seen,
    identity.public_key,
    "identity-current",
    "authenticated",
    false,
    result.chain.current_pq_public_key,
    identity.pq_public_key
  ) && (!hasAnyPqField || keys.some((k) => k.publicKeyBase64url === identity.public_key && k.pqPublicKey !== undefined && k.pqPublicKeyBase64url === identity.pq_public_key))
    ? keys
    : [];
}

export function createStateImportWriterKeyResolver(getIdentity: (kid: string) => StoredIdentity | null | undefined): StateImportPublicKeyResolver {
  return (kid: string): readonly Uint8Array[] | null => {
    const identity = getIdentity(kid);
    if (!identity) return null;
    // INVARIANT: import and restore consume external bytes, so keys retired by
    // a compromised-reason rotation are not admissible here; state_read keeps
    // resolving them for locally retained entries until that separate policy changes.
    const keys = resolveAuthenticatedIdentityWriterPublicKeys(identity);
    const importableKeys = keys.filter((key) => !key.compromised);
    return importableKeys.length > 0
      ? importableKeys.map((key) => key.publicKey)
      : null;
  };
}
