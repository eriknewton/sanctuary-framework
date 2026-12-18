/**
 * Shared verifier for identity public-key rotation chains.
 *
 * A verified chain proves that each retired public key authorized the next key
 * for the same stable identity id. Supports classical->classical,
 * classical->hybrid (`ed25519+ml-dsa-87` upgrade), and hybrid->hybrid chains,
 * while strictly refusing hybrid->classical downgrade hops and any hybrid hop
 * missing a valid retiring ML-DSA-87 `pq_signature`.
 */

import {
  bytesToString,
  fromBase64url,
  fromBase64urlStrict,
  stringToBytes,
  toBase64url,
} from "./encoding.js";
import {
  assertEd25519PublicKey,
  generateIdentityId,
  verify,
  type IdentityKeyType,
  type RotationEvent,
  type StoredIdentity,
} from "./identity.js";
import {
  decodeCanonicalMlDsa87PublicKey,
  generateHybridIdentityId,
  HYBRID_IDENTITY_KEY_TYPE,
  hybridRotationEventSigningBytes,
  verifyMlDsa87,
} from "./identity-hybrid.js";

// 64 = one monthly rotation for more than five years, enough operational headroom
// while bounding attacker-controlled chain verification work.
export const MAX_ROTATION_CHAIN_HOPS = 64;
const FORTRESS_IDENTITY_ID_RE = /^[0-9a-f]{32}$/;

export type RotationChainInvalidReason =
  | "rotation_history_not_array"
  | "rotation_history_over_cap"
  | "rotation_hop_malformed"
  | "rotation_chain_broken_contiguity"
  | "rotation_chain_non_terminating"
  | "rotation_chain_repeated_key"
  | "rotation_key_length_invalid"
  | "rotation_event_malformed"
  | "rotation_event_mismatch"
  | "rotation_signature_invalid"
  | "rotation_downgrade_refused"
  | "terminal_pq_key_mismatch";

export interface VerifiedRotationChain {
  identity_id: string;
  current_public_key: Uint8Array;
  current_pq_public_key?: Uint8Array;
  /** Retired keys, newest first. Empty for a never-rotated identity. */
  retired: Array<{
    public_key: Uint8Array;
    public_key_base64url: string;
    pq_public_key?: Uint8Array;
    pq_public_key_base64url?: string;
    retired_at: string;
    reason: string;
    /** true when this key was retired by a rotation whose reason declares compromise. */
    compromised: boolean;
  }>;
  hop_count: number;
}

export type RotationChainResult =
  | { status: "verified"; chain: VerifiedRotationChain }
  | { status: "invalid"; reason: RotationChainInvalidReason; detail: string };

type RotationHistoryEntry = StoredIdentity["rotation_history"][number];

function invalid(reason: RotationChainInvalidReason, detail: string): RotationChainResult {
  return { status: "invalid", reason, detail };
}

function decodePublicKey(
  encoded: string,
  detail: string
): { ok: true; bytes: Uint8Array } | { ok: false; result: RotationChainResult } {
  try {
    const bytes = fromBase64url(encoded);
    assertEd25519PublicKey(bytes);
    return { ok: true, bytes };
  } catch {
    return { ok: false, result: invalid("rotation_key_length_invalid", detail) };
  }
}

function decodePqPublicKey(
  encoded: string,
  detail: string
): { ok: true; bytes: Uint8Array } | { ok: false; result: RotationChainResult } {
  try {
    return { ok: true, bytes: decodeCanonicalMlDsa87PublicKey(encoded) };
  } catch {
    return { ok: false, result: invalid("rotation_key_length_invalid", detail) };
  }
}

function parseRotationEvent(
  encoded: string,
  hopIndex: number
): { ok: true; event: RotationEvent } | { ok: false; result: RotationChainResult } {
  try {
    const parsed = JSON.parse(bytesToString(fromBase64url(encoded))) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return { ok: false, result: invalid("rotation_event_malformed", `hop ${hopIndex}: rotation_event is not an object`) };
    }
    const record = parsed as Record<string, unknown>;
    if (
      typeof record.old_public_key !== "string" ||
      typeof record.new_public_key !== "string" ||
      typeof record.identity_id !== "string" ||
      typeof record.reason !== "string" ||
      typeof record.rotated_at !== "string" ||
      typeof record.signature !== "string"
    ) {
      return { ok: false, result: invalid("rotation_event_malformed", `hop ${hopIndex}: rotation_event is missing signed string fields`) };
    }
    for (const optKey of ["old_pq_public_key", "new_pq_public_key", "pq_signature"] as const) {
      if (record[optKey] !== undefined && (typeof record[optKey] !== "string" || record[optKey].length === 0)) {
        return { ok: false, result: invalid("rotation_event_malformed", `hop ${hopIndex}: rotation_event.${optKey} must be a non-empty string`) };
      }
    }
    return {
      ok: true,
      event: {
        old_public_key: record.old_public_key,
        new_public_key: record.new_public_key,
        ...(typeof record.old_pq_public_key === "string" ? { old_pq_public_key: record.old_pq_public_key } : {}),
        ...(typeof record.new_pq_public_key === "string" ? { new_pq_public_key: record.new_pq_public_key } : {}),
        identity_id: record.identity_id,
        reason: record.reason,
        rotated_at: record.rotated_at,
        signature: record.signature,
        ...(typeof record.pq_signature === "string" ? { pq_signature: record.pq_signature } : {}),
      },
    };
  } catch {
    return { ok: false, result: invalid("rotation_event_malformed", `hop ${hopIndex}: rotation_event is not valid base64url JSON`) };
  }
}

export function rotationEventSigningBytes(event: RotationEvent): Uint8Array {
  if (event.old_pq_public_key !== undefined || event.new_pq_public_key !== undefined) {
    if (event.new_pq_public_key === undefined) {
      throw new Error("hybrid rotation event requires new_pq_public_key");
    }
    return hybridRotationEventSigningBytes({
      old_public_key: event.old_public_key,
      new_public_key: event.new_public_key,
      ...(event.old_pq_public_key !== undefined ? { old_pq_public_key: event.old_pq_public_key } : {}),
      new_pq_public_key: event.new_pq_public_key,
      identity_id: event.identity_id,
      reason: event.reason,
      rotated_at: event.rotated_at,
    });
  }
  // CONTRACT PIN (server/src/core/identity.ts `rotateKeys`): field order must
  // match the `eventData` object literal in `core/identity.ts` `rotateKeys`;
  // `JSON.stringify` is order-sensitive and this is a signature preimage.
  return stringToBytes(
    JSON.stringify({
      old_public_key: event.old_public_key,
      new_public_key: event.new_public_key,
      identity_id: event.identity_id,
      reason: event.reason,
      rotated_at: event.rotated_at,
    })
  );
}

export function verifyRotationChain(args: {
  identityId: string;
  currentPublicKey: string | Uint8Array;
  currentPqPublicKey?: string | Uint8Array;
  currentKeyType?: IdentityKeyType;
  rotationHistory: unknown;
}): RotationChainResult {
  try {
    if (!Array.isArray(args.rotationHistory)) {
      return invalid("rotation_history_not_array", `identity ${args.identityId}: rotation_history is not an array`);
    }
    if (args.rotationHistory.length > MAX_ROTATION_CHAIN_HOPS) {
      return invalid(
        "rotation_history_over_cap",
        `identity ${args.identityId}: rotation_history has ${args.rotationHistory.length} hops, cap is ${MAX_ROTATION_CHAIN_HOPS}`
      );
    }

    const currentPublicKey =
      typeof args.currentPublicKey === "string"
        ? decodePublicKey(args.currentPublicKey, `identity ${args.identityId}: current public key is not a 32-byte Ed25519 key`)
        : (() => {
            try {
              assertEd25519PublicKey(args.currentPublicKey);
              return { ok: true as const, bytes: args.currentPublicKey };
            } catch {
              return {
                ok: false as const,
                result: invalid("rotation_key_length_invalid", `identity ${args.identityId}: current public key is not a 32-byte Ed25519 key`),
              };
            }
          })();
    if (!currentPublicKey.ok) return currentPublicKey.result;

    let currentPqKeyBytes: Uint8Array | undefined;
    let currentPqKeyBase64url: string | undefined;
    if (args.currentPqPublicKey !== undefined) {
      if (typeof args.currentPqPublicKey === "string") {
        const pqDecoded = decodePqPublicKey(
          args.currentPqPublicKey,
          `identity ${args.identityId}: current pq_public_key is not a canonical 2592-byte ML-DSA-87 key`
        );
        if (!pqDecoded.ok) return pqDecoded.result;
        currentPqKeyBytes = pqDecoded.bytes;
        currentPqKeyBase64url = args.currentPqPublicKey;
      } else {
        try {
          const encoded = toBase64url(args.currentPqPublicKey);
          decodeCanonicalMlDsa87PublicKey(encoded);
          currentPqKeyBytes = args.currentPqPublicKey;
          currentPqKeyBase64url = encoded;
        } catch {
          return invalid("rotation_key_length_invalid", `identity ${args.identityId}: current pq_public_key is not a 2592-byte ML-DSA-87 key`);
        }
      }
    }
    if (args.currentKeyType === HYBRID_IDENTITY_KEY_TYPE && currentPqKeyBytes === undefined) {
      return invalid("rotation_key_length_invalid", `identity ${args.identityId}: hybrid identity is missing currentPqPublicKey`);
    }
    if (args.currentKeyType === "ed25519" && currentPqKeyBytes !== undefined) {
      return invalid("rotation_event_mismatch", `identity ${args.identityId}: classical identity must not carry currentPqPublicKey`);
    }

    const currentPublicKeyBase64url = typeof args.currentPublicKey === "string" ? args.currentPublicKey : toBase64url(currentPublicKey.bytes);
    if (args.rotationHistory.length === 0) {
      if (currentPqKeyBytes !== undefined || args.currentKeyType === HYBRID_IDENTITY_KEY_TYPE) {
        if (!currentPqKeyBytes) return invalid("terminal_pq_key_mismatch", `identity ${args.identityId}: missing currentPqPublicKey`);
        if (!FORTRESS_IDENTITY_ID_RE.test(args.identityId) || generateHybridIdentityId(currentPublicKey.bytes, currentPqKeyBytes) !== args.identityId) {
          return invalid("rotation_event_mismatch", `identity ${args.identityId}: hybrid birth commitment mismatch`);
        }
      }
      return {
        status: "verified",
        chain: {
          identity_id: args.identityId,
          current_public_key: currentPublicKey.bytes,
          ...(currentPqKeyBytes !== undefined ? { current_pq_public_key: currentPqKeyBytes } : {}),
          retired: [],
          hop_count: 0,
        },
      };
    }

    const seenPublicKeys = new Set<string>([currentPublicKeyBase64url]);
    const seenPqPublicKeys = new Set<string>(currentPqKeyBase64url !== undefined ? [currentPqKeyBase64url] : []);
    const retiredOldestFirst: VerifiedRotationChain["retired"] = [];
    let expectedOldPublicKey: string | null = null;
    let expectedOldPqPublicKey: string | null | "initial" = "initial";
    let lastNewPublicKey: string | null = null;
    let lastNewPqPublicKey: string | null = null;
    let chainTouchesHybrid = currentPqKeyBytes !== undefined || args.currentKeyType === HYBRID_IDENTITY_KEY_TYPE;
    let hop0OldEdBytes: Uint8Array | null = null;
    let hop0OldPqBytes: Uint8Array | null = null;

    for (let i = 0; i < args.rotationHistory.length; i++) {
      const item = args.rotationHistory[i] as Partial<RotationHistoryEntry>;
      if (
        !item ||
        typeof item !== "object" ||
        typeof item.old_public_key !== "string" ||
        typeof item.new_public_key !== "string" ||
        typeof item.rotation_event !== "string" ||
        typeof item.rotated_at !== "string" ||
        (item.old_pq_public_key !== undefined && typeof item.old_pq_public_key !== "string") ||
        (item.new_pq_public_key !== undefined && typeof item.new_pq_public_key !== "string")
      ) {
        return invalid("rotation_hop_malformed", `identity ${args.identityId} hop ${i}: rotation history entry is malformed`);
      }

      if (expectedOldPublicKey !== null && item.old_public_key !== expectedOldPublicKey) {
        return invalid("rotation_chain_broken_contiguity", `identity ${args.identityId} hop ${i}: old_public_key does not match previous new_public_key`);
      }

      for (const [field, key] of [["old_public_key", item.old_public_key], ["new_public_key", item.new_public_key]] as const) {
        const decoded = decodePublicKey(key, `identity ${args.identityId} hop ${i}: ${field} is not a 32-byte Ed25519 key`);
        if (!decoded.ok) return decoded.result;
      }

      if (seenPublicKeys.has(item.old_public_key)) {
        return invalid("rotation_chain_repeated_key", `identity ${args.identityId} hop ${i}: repeated old_public_key`);
      }
      seenPublicKeys.add(item.old_public_key);
      if (seenPublicKeys.has(item.new_public_key) && i < args.rotationHistory.length - 1) {
        return invalid("rotation_chain_repeated_key", `identity ${args.identityId} hop ${i}: repeated new_public_key`);
      }

      const parsed = parseRotationEvent(item.rotation_event, i);
      if (!parsed.ok) return parsed.result;
      const event = parsed.event;
      if (
        event.identity_id !== args.identityId ||
        event.old_public_key !== item.old_public_key ||
        event.new_public_key !== item.new_public_key ||
        event.old_pq_public_key !== item.old_pq_public_key ||
        event.new_pq_public_key !== item.new_pq_public_key ||
        event.rotated_at !== item.rotated_at
      ) {
        return invalid("rotation_event_mismatch", `identity ${args.identityId} hop ${i}: rotation_event fields do not match the history entry`);
      }

      if (event.old_pq_public_key !== undefined || event.new_pq_public_key !== undefined || event.pq_signature !== undefined) {
        chainTouchesHybrid = true;
      }
      if (expectedOldPqPublicKey !== "initial" && (event.old_pq_public_key ?? null) !== expectedOldPqPublicKey) {
        return invalid("rotation_chain_broken_contiguity", `identity ${args.identityId} hop ${i}: old_pq_public_key does not match previous PQ generation`);
      }
      if (event.old_pq_public_key !== undefined && event.new_pq_public_key === undefined) {
        return invalid("rotation_downgrade_refused", `identity ${args.identityId} hop ${i}: hybrid -> classical downgrade rotation is forbidden`);
      }

      let oldPqKeyBytes: Uint8Array | undefined;
      if (event.old_pq_public_key !== undefined) {
        const decodedOldPq = decodePqPublicKey(
          event.old_pq_public_key,
          `identity ${args.identityId} hop ${i}: old_pq_public_key is not a canonical 2592-byte ML-DSA-87 key`
        );
        if (!decodedOldPq.ok) return decodedOldPq.result;
        oldPqKeyBytes = decodedOldPq.bytes;
        if (seenPqPublicKeys.has(event.old_pq_public_key)) {
          return invalid("rotation_chain_repeated_key", `identity ${args.identityId} hop ${i}: repeated old_pq_public_key`);
        }
        seenPqPublicKeys.add(event.old_pq_public_key);
      } else if (event.pq_signature !== undefined) {
        return invalid("rotation_event_malformed", `identity ${args.identityId} hop ${i}: pq_signature present without old_pq_public_key`);
      }

      if (event.new_pq_public_key !== undefined) {
        const decodedNewPq = decodePqPublicKey(
          event.new_pq_public_key,
          `identity ${args.identityId} hop ${i}: new_pq_public_key is not a canonical 2592-byte ML-DSA-87 key`
        );
        if (!decodedNewPq.ok) return decodedNewPq.result;
        if (seenPqPublicKeys.has(event.new_pq_public_key) && i < args.rotationHistory.length - 1) {
          return invalid("rotation_chain_repeated_key", `identity ${args.identityId} hop ${i}: repeated new_pq_public_key`);
        }
      }

      let oldPublicKey: Uint8Array;
      let signature: Uint8Array;
      try {
        oldPublicKey = fromBase64url(event.old_public_key);
        signature = fromBase64url(event.signature);
      } catch {
        return invalid("rotation_signature_invalid", `identity ${args.identityId} hop ${i}: signature or old_public_key is not base64url`);
      }

      const preimage = rotationEventSigningBytes(event);
      // INVARIANT: each hop must be signed by the key being retired, or an
      // attacker can write a syntactically contiguous chain for keys they never held.
      if (!verify(preimage, signature, oldPublicKey)) {
        return invalid("rotation_signature_invalid", `identity ${args.identityId} hop ${i}: rotation_event signature did not verify`);
      }

      // INVARIANT: retiring a hybrid generation REQUIRES a valid ML-DSA-87 pq_signature.
      if (oldPqKeyBytes !== undefined) {
        if (event.pq_signature === undefined) {
          return invalid("rotation_signature_invalid", `identity ${args.identityId} hop ${i}: hybrid rotation hop lacks required pq_signature`);
        }
        let pqSigBytes: Uint8Array;
        try {
          pqSigBytes = fromBase64urlStrict(event.pq_signature);
        } catch {
          return invalid("rotation_signature_invalid", `identity ${args.identityId} hop ${i}: pq_signature is not canonical base64url`);
        }
        if (!verifyMlDsa87(preimage, pqSigBytes, oldPqKeyBytes)) {
          return invalid("rotation_signature_invalid", `identity ${args.identityId} hop ${i}: rotation_event pq_signature did not verify`);
        }
      }

      if (i === 0) {
        hop0OldEdBytes = oldPublicKey;
        hop0OldPqBytes = oldPqKeyBytes ?? null;
      }

      retiredOldestFirst.push({
        public_key: oldPublicKey,
        public_key_base64url: event.old_public_key,
        ...(oldPqKeyBytes !== undefined && event.old_pq_public_key !== undefined
          ? { pq_public_key: oldPqKeyBytes, pq_public_key_base64url: event.old_pq_public_key }
          : {}),
        retired_at: event.rotated_at,
        reason: event.reason,
        compromised: /\bcompromis(?:e|ed|ing)\b/i.test(event.reason),
      });
      expectedOldPublicKey = event.new_public_key;
      expectedOldPqPublicKey = event.new_pq_public_key ?? null;
      lastNewPublicKey = event.new_public_key;
      lastNewPqPublicKey = event.new_pq_public_key ?? null;
    }

    if (chainTouchesHybrid) {
      if (!FORTRESS_IDENTITY_ID_RE.test(args.identityId) || hop0OldEdBytes === null) {
        return invalid("rotation_event_mismatch", `identity ${args.identityId} hop 0: hybrid chain requires 32-hex identity_id`);
      }
      const expectedBirthId =
        hop0OldPqBytes !== null
          ? generateHybridIdentityId(hop0OldEdBytes, hop0OldPqBytes)
          : generateIdentityId(hop0OldEdBytes);
      if (expectedBirthId !== args.identityId) {
        return invalid("rotation_event_mismatch", `identity ${args.identityId} hop 0: initial key generation does not match identity_id birth commitment`);
      }
    }

    // INVARIANT: a chain that does not terminate at the current key would let a
    // bundle author introduce keys the current identity never authorized.
    if (lastNewPublicKey !== currentPublicKeyBase64url) {
      return invalid("rotation_chain_non_terminating", `identity ${args.identityId}: final new_public_key does not match current public key`);
    }
    if (lastNewPqPublicKey !== null) {
      if (args.currentKeyType === "ed25519" || !currentPqKeyBase64url || !currentPqKeyBytes || lastNewPqPublicKey !== currentPqKeyBase64url) {
        return invalid("terminal_pq_key_mismatch", `identity ${args.identityId}: final new_pq_public_key does not match current pq_public_key`);
      }
    } else if (currentPqKeyBase64url !== undefined || args.currentKeyType === HYBRID_IDENTITY_KEY_TYPE) {
      return invalid("terminal_pq_key_mismatch", `identity ${args.identityId}: classical rotation history cannot terminate at a hybrid identity`);
    }

    return {
      status: "verified",
      chain: {
        identity_id: args.identityId,
        current_public_key: currentPublicKey.bytes,
        ...(currentPqKeyBytes !== undefined ? { current_pq_public_key: currentPqKeyBytes } : {}),
        retired: retiredOldestFirst.reverse(),
        hop_count: args.rotationHistory.length,
      },
    };
  } catch (error) {
    return invalid(
      "rotation_event_malformed",
      `identity ${args.identityId}: rotation chain verifier caught ${error instanceof Error ? error.name : "unknown error"}`
    );
  }
}
