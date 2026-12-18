/**
 * Hybrid Ed25519 + ML-DSA-87 checkpoint verification and chain-embedded
 * `signed_checkpoint_high_water` anti-replay verification (`IC-05` closure).
 *
 * Enforces strict anti-downgrade verification: when a resolved key generation
 * carries an ML-DSA-87 public key (`pqPublicKey`), verification against that
 * generation requires `signature_algorithm === "Ed25519+ML-DSA-87"` and BOTH
 * valid Ed25519 `signature` and valid ML-DSA-87 `pq_signature`. Stripping
 * `pq_signature` and rewriting `signature_algorithm` to `"Ed25519"` fails closed.
 */

import {
  checkpointSigningBytes,
  verifyCheckpointSignature,
  type AuditCheckpointRecord,
} from "../../audit/chain.js";
import { fromBase64urlStrict } from "../../core/encoding.js";
import { HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID } from "../../core/crypto-suite-registry.js";
import { verifyMlDsa87 } from "../../core/identity-hybrid.js";
import {
  checkpointPayload,
  type AuditCheckpointKeyCandidate,
  type AuditCheckpointKeyResolution,
  type AuditIntegrityFinding,
  type PersistedAuditEnvelopeV2,
  type ResolvedCheckpointPublicKeyGeneration,
} from "./types.js";

export function normalizeResolvedCheckpointKeys(
  resolution: AuditCheckpointKeyResolution
): AuditCheckpointKeyCandidate[] {
  if (resolution === undefined) return [];
  const items: readonly (AuditCheckpointKeyCandidate | undefined)[] = Array.isArray(resolution)
    ? resolution
    : [resolution as AuditCheckpointKeyCandidate];
  return items.filter(
    (item): item is AuditCheckpointKeyCandidate => item !== undefined
  );
}

function toKeyGeneration(
  candidate: AuditCheckpointKeyCandidate
): ResolvedCheckpointPublicKeyGeneration {
  if (typeof candidate === "string" || candidate instanceof Uint8Array) {
    return { publicKey: candidate };
  }
  return candidate;
}

function verifyMlDsa87CheckpointSignature(
  checkpoint: AuditCheckpointRecord,
  pqSignature: string,
  pqPublicKey: string | Uint8Array
): boolean {
  try {
    const keyBytes =
      typeof pqPublicKey === "string"
        ? fromBase64urlStrict(pqPublicKey)
        : pqPublicKey;
    const sigBytes = fromBase64urlStrict(pqSignature);
    return verifyMlDsa87(
      checkpointSigningBytes(checkpointPayload(checkpoint)),
      sigBytes,
      keyBytes
    );
  } catch {
    return false;
  }
}

export function isHybridCheckpointRecord(
  checkpoint: AuditCheckpointRecord
): boolean {
  return (
    checkpoint.signature_algorithm === "Ed25519+ML-DSA-87" ||
    checkpoint.signature_suite === HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID ||
    checkpoint.pq_signature !== undefined ||
    checkpoint.pq_public_key !== undefined
  );
}

export function verifyCheckpointAgainstCandidate(
  checkpoint: AuditCheckpointRecord,
  candidate: AuditCheckpointKeyCandidate
): boolean {
  if (!checkpoint.signature) return false;
  const gen = toKeyGeneration(candidate);
  const payload = checkpointPayload(checkpoint);

  if (gen.pqPublicKey !== undefined) {
    // Strict anti-downgrade: a hybrid key generation requires a hybrid-tagged
    // checkpoint carrying signature_suite in the signed preimage and BOTH valid signatures.
    if (checkpoint.signature_algorithm !== "Ed25519+ML-DSA-87") return false;
    if (checkpoint.signature_suite !== HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID) {
      return false;
    }
    if (!checkpoint.pq_signature) return false;
    if (!verifyCheckpointSignature(payload, checkpoint.signature, gen.publicKey)) {
      return false;
    }
    return verifyMlDsa87CheckpointSignature(
      checkpoint,
      checkpoint.pq_signature,
      gen.pqPublicKey
    );
  }

  // Classical key generation: must match a classical Ed25519 checkpoint.
  if (checkpoint.signature_algorithm !== "Ed25519") return false;
  if (
    checkpoint.signature_suite !== undefined &&
    checkpoint.signature_suite !== "ed25519-v1"
  ) {
    return false;
  }
  if (checkpoint.pq_signature !== undefined) return false;
  return verifyCheckpointSignature(payload, checkpoint.signature, gen.publicKey);
}

export function verifyCheckpointAgainstCandidates(
  checkpoint: AuditCheckpointRecord,
  candidates: readonly AuditCheckpointKeyCandidate[]
): boolean {
  return candidates.some((candidate) =>
    verifyCheckpointAgainstCandidate(checkpoint, candidate)
  );
}

export function resolveEmbeddedCheckpointKeyCandidate(
  checkpoint: AuditCheckpointRecord,
  trustEmbedded: boolean
):
  | { readonly status: "ok"; readonly candidate: AuditCheckpointKeyCandidate }
  | { readonly status: "embedded_untrusted" }
  | { readonly status: "no_key" }
  | { readonly status: "mismatch" } {
  const hybrid = isHybridCheckpointRecord(checkpoint);
  if (
    hybrid &&
    (checkpoint.signature_algorithm !== "Ed25519+ML-DSA-87" ||
      checkpoint.signature_suite !== HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID ||
      !checkpoint.signature ||
      !checkpoint.pq_signature)
  ) {
    return { status: "mismatch" };
  }
  if (!trustEmbedded) {
    return checkpoint.public_key || checkpoint.pq_public_key
      ? { status: "embedded_untrusted" }
      : { status: "no_key" };
  }
  if (hybrid) {
    if (!checkpoint.public_key && !checkpoint.pq_public_key) {
      return { status: "no_key" };
    }
    if (!checkpoint.public_key || !checkpoint.pq_public_key) {
      return { status: "mismatch" };
    }
    return {
      status: "ok",
      candidate: {
        publicKey: checkpoint.public_key,
        pqPublicKey: checkpoint.pq_public_key,
      },
    };
  }
  if (!checkpoint.public_key) return { status: "no_key" };
  return { status: "ok", candidate: checkpoint.public_key };
}

export interface ChainHighWaterEvaluation {
  readonly chainHighWater: number;
  readonly nonMonotonic: boolean;
}

export function evaluateChainCheckpointHighWater(
  entries: readonly PersistedAuditEnvelopeV2[],
  findings: AuditIntegrityFinding[]
): ChainHighWaterEvaluation {
  let prevHighWater = 0;
  let chainHighWater = 0;
  let nonMonotonic = false;

  for (const entry of entries) {
    const hw = entry.signed_checkpoint_high_water ?? 0;
    if (hw < prevHighWater) {
      nonMonotonic = true;
      findings.push({
        kind: "checkpoint_signing_downgrade",
        variant: "high-water-regression",
        sequence: entry.sequence,
        expected: prevHighWater,
        actual: entry.signed_checkpoint_high_water ?? "absent",
        message:
          `audit entry at sequence ${entry.sequence} carries signed_checkpoint_high_water ` +
          `${entry.signed_checkpoint_high_water ?? "absent"}, regressing below prior ` +
          `high-water ${prevHighWater}`,
      });
    } else {
      prevHighWater = hw;
      if (hw > chainHighWater) chainHighWater = hw;
    }
  }

  return { chainHighWater, nonMonotonic };
}

export function evaluateHighWaterCoverage(params: {
  readonly chainHighWater: number;
  readonly highestVerified: number;
  readonly headHighestSigned: number | null;
  readonly sealedTipSequence: number;
  readonly findings: AuditIntegrityFinding[];
}): boolean {
  const {
    chainHighWater,
    highestVerified,
    headHighestSigned,
    sealedTipSequence,
    findings,
  } = params;
  if (chainHighWater <= 0 || chainHighWater <= sealedTipSequence) {
    return false;
  }

  let veto = false;
  if (highestVerified < chainHighWater) {
    veto = true;
    findings.push({
      kind: "checkpoint_signing_downgrade",
      variant: "high-water-tail-deleted",
      sequence: chainHighWater,
      expected: chainHighWater,
      actual: highestVerified,
      message:
        `audit entries commit signed_checkpoint_high_water ${chainHighWater} inside the ` +
        `hash chain, but the highest surviving verified checkpoint is ${highestVerified}; ` +
        "a committed signed checkpoint was deleted or stripped (signing-head replay closed)",
    });
    if (headHighestSigned !== null && headHighestSigned < chainHighWater) {
      findings.push({
        kind: "checkpoint_signing_downgrade",
        variant: "signing-head-replay",
        sequence: chainHighWater,
        expected: chainHighWater,
        actual: headHighestSigned,
        message:
          `the signing head claims highest_signed_checkpoint_sequence ${headHighestSigned}, ` +
          `below the chain-committed signed_checkpoint_high_water ${chainHighWater}; ` +
          "an older signing head was replayed over a deleted tail checkpoint",
      });
    }
  }
  return veto;
}
