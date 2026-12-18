/**
 * Standalone cryptographic helpers for `sanctuary audit-chain verify`.
 *
 * Imports ONLY `@noble/curves`, `@noble/post-quantum`, and `@noble/hashes`
 * (zero Sanctuary server runtime dependencies), supporting classical Ed25519
 * and CNSA 2.0 / FIPS 204 hybrid `Ed25519+ML-DSA-87` checkpoint verification.
 */

import { ed25519 } from "@noble/curves/ed25519";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { sha256 } from "@noble/hashes/sha256";

const ED25519_PUBLIC_KEY_LENGTH = 32;
const ED25519_SIGNATURE_LENGTH = 64;
const ML_DSA_87_PUBLIC_KEY_LENGTH = 2592;
const ML_DSA_87_SIGNATURE_LENGTH = 4627;

function fromBase64url(s: string): Uint8Array {
  const normalized = s.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const pad = (4 - (normalized.length % 4)) % 4;
  const padded = normalized + "=".repeat(pad);
  const std = padded.replace(/-/g, "+").replace(/_/g, "/");
  const bin = atob(std);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function toBase64url(bytes: Uint8Array): string {
  const base64 = Buffer.from(bytes).toString("base64");
  return base64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function fromBase64urlStrict(s: string): Uint8Array {
  if (!/^[A-Za-z0-9\-_]*$/.test(s) || s.length % 4 === 1) {
    throw new TypeError("non-canonical base64url");
  }
  const decoded = fromBase64url(s);
  if (toBase64url(decoded) !== s) {
    throw new TypeError("non-canonical base64url");
  }
  return decoded;
}

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function sha256Hex(input: string): string {
  const bytes = new TextEncoder().encode(input);
  return toHex(sha256(bytes));
}

export function verifyEd25519(
  message: Uint8Array,
  signatureB64: string,
  publicKeyB64: string
): boolean {
  try {
    const sig = fromBase64urlStrict(signatureB64);
    const pub = fromBase64urlStrict(publicKeyB64);
    if (sig.length !== ED25519_SIGNATURE_LENGTH || pub.length !== ED25519_PUBLIC_KEY_LENGTH) {
      return false;
    }
    return ed25519.verify(sig, message, pub);
  } catch {
    return false;
  }
}

export function verifyMlDsa87(
  message: Uint8Array,
  signatureB64: string,
  publicKeyB64: string
): boolean {
  try {
    const sig = fromBase64urlStrict(signatureB64);
    const pub = fromBase64urlStrict(publicKeyB64);
    if (sig.length !== ML_DSA_87_SIGNATURE_LENGTH || pub.length !== ML_DSA_87_PUBLIC_KEY_LENGTH) {
      return false;
    }
    return ml_dsa87.verify(sig, message, pub);
  } catch {
    return false;
  }
}

export interface VerifiableCheckpointShape {
  checkpoint_sequence: number;
  signature: string | null;
  signature_algorithm?: string | null;
  signature_suite?: string;
  pq_signature?: string;
  public_key?: string;
  pq_public_key?: string;
}

export type CheckpointSignatureCheckOutcome =
  | { readonly status: "verified" }
  | { readonly status: "missing_key"; readonly message: string }
  | { readonly status: "invalid"; readonly message: string };

export function isHybridExportedCheckpoint(cp: VerifiableCheckpointShape): boolean {
  return (
    cp.signature_algorithm === "Ed25519+ML-DSA-87" ||
    cp.signature_suite === "ed25519+ml-dsa-87-v1" ||
    cp.pq_signature !== undefined ||
    cp.pq_public_key !== undefined
  );
}

export function verifyExportedCheckpointSignature(
  cp: VerifiableCheckpointShape,
  sigBytes: Uint8Array,
  opts: {
    readonly publicKey?: string;
    readonly pqPublicKey?: string;
    readonly trustEmbedded?: boolean;
  }
): CheckpointSignatureCheckOutcome {
  const seq = cp.checkpoint_sequence;
  const hybridRecord = isHybridExportedCheckpoint(cp);

  if (opts.pqPublicKey && !opts.publicKey) {
    return {
      status: "missing_key",
      message:
        `Checkpoint at seq ${seq} could not be verified: --pq-public-key requires ` +
        "--public-key so both classical Ed25519 and post-quantum ML-DSA-87 halves are checked",
    };
  }

  if (opts.publicKey && opts.pqPublicKey) {
    // Pinned hybrid policy: EVERY signed checkpoint must be hybrid Ed25519+ML-DSA-87.
    if (cp.signature_algorithm !== "Ed25519+ML-DSA-87") {
      return {
        status: "invalid",
        message:
          `Checkpoint at seq ${seq} has signature_algorithm ${String(cp.signature_algorithm ?? "Ed25519")}, ` +
          "expected Ed25519+ML-DSA-87 under pinned hybrid keys (downgrade rejected)",
      };
    }
    if (cp.signature_suite !== undefined && cp.signature_suite !== "ed25519+ml-dsa-87-v1") {
      return {
        status: "invalid",
        message: `Checkpoint at seq ${seq} carries unexpected signature_suite ${cp.signature_suite}`,
      };
    }
    if (!cp.signature || !cp.pq_signature) {
      return {
        status: "invalid",
        message: `Checkpoint at seq ${seq} is missing required hybrid signature or pq_signature`,
      };
    }
    const edOk = verifyEd25519(sigBytes, cp.signature, opts.publicKey);
    const pqOk = verifyMlDsa87(sigBytes, cp.pq_signature, opts.pqPublicKey);
    if (!edOk || !pqOk) {
      return {
        status: "invalid",
        message: `Checkpoint hybrid signature invalid at seq ${seq}`,
      };
    }
    return { status: "verified" };
  }

  if (opts.publicKey && !opts.pqPublicKey) {
    if (hybridRecord) {
      return {
        status: "missing_key",
        message:
          `Checkpoint at seq ${seq} is hybrid Ed25519+ML-DSA-87; pass --pq-public-key ` +
          "alongside --public-key so the post-quantum ML-DSA-87 signature is not skipped",
      };
    }
    if (!cp.signature) {
      return {
        status: "invalid",
        message: `Checkpoint at seq ${seq} is marked signed but has no signature`,
      };
    }
    if (cp.signature_algorithm !== undefined && cp.signature_algorithm !== "Ed25519") {
      return {
        status: "invalid",
        message: `Checkpoint at seq ${seq} carries unsupported signature_algorithm ${String(cp.signature_algorithm)}`,
      };
    }
    return verifyEd25519(sigBytes, cp.signature, opts.publicKey)
      ? { status: "verified" }
      : { status: "invalid", message: `Checkpoint signature invalid at seq ${seq}` };
  }

  if (!opts.trustEmbedded) {
    return {
      status: "missing_key",
      message:
        `Checkpoint at seq ${seq} was not verified against a trusted public key; ` +
        "pass --public-key (and --pq-public-key for hybrid checkpoints) with an out-of-band signer key, " +
        "or explicitly use --trust-embedded for an internal-consistency check only",
    };
  }

  if (hybridRecord) {
    if (!cp.public_key || !cp.pq_public_key) {
      return {
        status: "missing_key",
        message: `Checkpoint at seq ${seq} is hybrid Ed25519+ML-DSA-87 but lacks embedded public_key or pq_public_key`,
      };
    }
    if (
      cp.signature_algorithm !== "Ed25519+ML-DSA-87" ||
      (cp.signature_suite !== undefined && cp.signature_suite !== "ed25519+ml-dsa-87-v1") ||
      !cp.signature ||
      !cp.pq_signature
    ) {
      return {
        status: "invalid",
        message: `Checkpoint at seq ${seq} has incomplete or mismatched hybrid signature metadata`,
      };
    }
    const edOk = verifyEd25519(sigBytes, cp.signature, cp.public_key);
    const pqOk = verifyMlDsa87(sigBytes, cp.pq_signature, cp.pq_public_key);
    return edOk && pqOk
      ? { status: "verified" }
      : { status: "invalid", message: `Checkpoint hybrid signature invalid at seq ${seq}` };
  }

  if (!cp.public_key) {
    return {
      status: "missing_key",
      message:
        `Checkpoint at seq ${seq} was not verified against a trusted public key; ` +
        "pass --public-key with an out-of-band signer key, or explicitly use --trust-embedded for an internal-consistency check only",
    };
  }
  if (!cp.signature) {
    return {
      status: "invalid",
      message: `Checkpoint at seq ${seq} is marked signed but has no signature`,
    };
  }
  return verifyEd25519(sigBytes, cp.signature, cp.public_key)
    ? { status: "verified" }
    : { status: "invalid", message: `Checkpoint signature invalid at seq ${seq}` };
}
