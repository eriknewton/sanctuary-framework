/**
 * Internal helpers, canonical JSON serializer, and suite key/signer builders
 * for `core/crypto-suite-registry.ts`.
 *
 * Kept strictly upstream of `crypto-suite-registry.ts` (zero imports back) so
 * the module graph remains acyclic.
 */

import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { toBase64url } from "./encoding.js";
import { sign as identitySign, verify as identityVerify } from "./identity.js";
import type { EncryptedPayload } from "./encryption.js";

const ED25519_PUBLIC_KEY_BYTES = 32;
const ED25519_SIGNATURE_BYTES = 64;
const ED25519_SIG_B64URL_MAX = 86;
const ML_DSA_65_PUB_BYTES = 1952;
const ML_DSA_87_PUB_BYTES = 2592;
const ML_DSA_87_SIG_BYTES = 4627;
const ML_DSA_87_SIG_B64URL_MAX = 6170;

export type CanonicalJsonValue =
  | null
  | boolean
  | number
  | string
  | readonly CanonicalJsonValue[]
  | { readonly [key: string]: CanonicalJsonValue | undefined };

/** One signature component inside a versioned signature bundle. */
export interface SignatureBundleComponent {
  readonly alg: string;
  readonly key_ref: string;
  readonly sig: string;
}

/** Generic bundle shape parameterized by the sole-declared bundle version literal. */
export interface GenericSignatureBundle<V extends string = string> {
  readonly bundle_version: V;
  readonly signature_suite: string;
  readonly components: readonly SignatureBundleComponent[];
}

/** Ed25519 signing capability used by the ed25519-v1 and hybrid suites. */
export interface Ed25519SuiteSigner {
  readonly key_ref: string;
  sign(bytes: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** ML-DSA-65 signing capability used by the ed25519+ml-dsa-v1 hybrid suite. */
export interface MlDsa65SuiteSigner {
  readonly key_ref: string;
  sign(bytes: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** ML-DSA-87 signing capability used by the ed25519+ml-dsa-87-v1 hybrid suite. */
export interface MlDsa87SuiteSigner {
  readonly key_ref: string;
  sign(bytes: Uint8Array): Uint8Array | Promise<Uint8Array>;
}

/** Signing capabilities keyed by algorithm family for suite dispatch. */
export interface SuiteSigner {
  readonly ed25519?: Ed25519SuiteSigner;
  readonly ml_dsa_65?: MlDsa65SuiteSigner;
  readonly ml_dsa_87?: MlDsa87SuiteSigner;
}

/** Ed25519 public key used by the ed25519-v1 and hybrid suites. */
export interface Ed25519SuitePublicKey {
  readonly key_ref: string;
  readonly public_key: Uint8Array;
}

/** ML-DSA-65 public key used by the ed25519+ml-dsa-v1 hybrid suite. */
export interface MlDsa65SuitePublicKey {
  readonly key_ref: string;
  readonly public_key: Uint8Array;
}

/** ML-DSA-87 public key used by the ed25519+ml-dsa-87-v1 hybrid suite. */
export interface MlDsa87SuitePublicKey {
  readonly key_ref: string;
  readonly public_key: Uint8Array;
}

/** Public keys keyed by algorithm family for suite dispatch. */
export interface SuitePublicKeys {
  readonly ed25519?: Ed25519SuitePublicKey;
  readonly ml_dsa_65?: MlDsa65SuitePublicKey;
  readonly ml_dsa_87?: MlDsa87SuitePublicKey;
}

/** Public registry metadata for one configured signature suite. */
export interface SignatureSuiteMetadata {
  readonly id: string;
  readonly components: readonly string[];
  readonly maxSignatureBytes: number;
  readonly maxPublicKeyBytes: number;
}

export interface RegisteredSignatureSuiteShape<V extends string>
  extends SignatureSuiteMetadata {
  sign(bytes: Uint8Array, signer: SuiteSigner): Promise<GenericSignatureBundle<V>>;
  verify(
    bytes: Uint8Array,
    bundle: GenericSignatureBundle<V>,
    keys: SuitePublicKeys
  ): Promise<boolean>;
}

export class CryptoSuiteRegistryError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CryptoSuiteRegistryError";
  }
}

export function assertNonEmpty(field: string, value: string): void {
  if (typeof value !== "string" || value.length === 0) {
    throw new CryptoSuiteRegistryError(`${field} must be a non-empty string`);
  }
}

/** Create a suite signer backed by the existing encrypted identity signer. */
export function createEd25519IdentitySuiteSigner(params: {
  readonly key_ref: string;
  readonly encryptedPrivateKey: EncryptedPayload;
  readonly encryptionKey: Uint8Array;
}): SuiteSigner {
  assertNonEmpty("key_ref", params.key_ref);
  return {
    ed25519: {
      key_ref: params.key_ref,
      sign: (bytes) =>
        identitySign(bytes, params.encryptedPrivateKey, params.encryptionKey),
    },
  };
}

/** Create ed25519-v1 public keys for suite verification. */
export function createEd25519SuitePublicKeys(params: {
  readonly key_ref: string;
  readonly publicKey: Uint8Array;
}): SuitePublicKeys {
  assertNonEmpty("key_ref", params.key_ref);
  if (params.publicKey.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new CryptoSuiteRegistryError(
      "ed25519-v1 public key must be 32 bytes"
    );
  }
  return {
    ed25519: {
      key_ref: params.key_ref,
      public_key: params.publicKey,
    },
  };
}

/** Create ed25519+ml-dsa-v1 public keys for suite verification. */
export function createHybridSuitePublicKeys(params: {
  readonly ed25519KeyRef: string;
  readonly ed25519PublicKey: Uint8Array;
  readonly mlDsa65KeyRef: string;
  readonly mlDsa65PublicKey: Uint8Array;
}): SuitePublicKeys {
  assertNonEmpty("ed25519KeyRef", params.ed25519KeyRef);
  assertNonEmpty("mlDsa65KeyRef", params.mlDsa65KeyRef);
  if (params.ed25519PublicKey.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new CryptoSuiteRegistryError(
      "ed25519+ml-dsa-v1 Ed25519 public key must be 32 bytes"
    );
  }
  if (params.mlDsa65PublicKey.length !== ML_DSA_65_PUB_BYTES) {
    throw new CryptoSuiteRegistryError(
      "ed25519+ml-dsa-v1 ML-DSA-65 public key must be 1952 bytes"
    );
  }
  return {
    ed25519: {
      key_ref: params.ed25519KeyRef,
      public_key: params.ed25519PublicKey,
    },
    ml_dsa_65: {
      key_ref: params.mlDsa65KeyRef,
      public_key: params.mlDsa65PublicKey,
    },
  };
}

/** Create ed25519+ml-dsa-87-v1 public keys for suite verification. */
export function createHybridMlDsa87SuitePublicKeys(params: {
  readonly ed25519KeyRef: string;
  readonly ed25519PublicKey: Uint8Array;
  readonly mlDsa87KeyRef: string;
  readonly mlDsa87PublicKey: Uint8Array;
}): SuitePublicKeys {
  assertNonEmpty("ed25519KeyRef", params.ed25519KeyRef);
  assertNonEmpty("mlDsa87KeyRef", params.mlDsa87KeyRef);
  if (params.ed25519PublicKey.length !== ED25519_PUBLIC_KEY_BYTES) {
    throw new CryptoSuiteRegistryError(
      "ed25519+ml-dsa-87-v1 Ed25519 public key must be 32 bytes"
    );
  }
  if (params.mlDsa87PublicKey.length !== ML_DSA_87_PUB_BYTES) {
    throw new CryptoSuiteRegistryError(
      "ed25519+ml-dsa-87-v1 ML-DSA-87 public key must be 2592 bytes"
    );
  }
  return {
    ed25519: {
      key_ref: params.ed25519KeyRef,
      public_key: params.ed25519PublicKey,
    },
    ml_dsa_87: {
      key_ref: params.mlDsa87KeyRef,
      public_key: params.mlDsa87PublicKey,
    },
  };
}

export function createHybridEd25519MlDsa87Suite<V extends string>(deps: {
  readonly bundleVersion: V;
  readonly suiteId: string;
  readonly ed25519Alg: string;
  readonly mlDsa87Alg: string;
  readonly matchesPolicy: (
    bundle: GenericSignatureBundle<V>,
    suite: RegisteredSignatureSuiteShape<V>
  ) => boolean;
  readonly decodeB64: (value: string, maxChars: number) => Uint8Array | null;
}): RegisteredSignatureSuiteShape<V> {
  return {
    id: deps.suiteId,
    components: [deps.ed25519Alg, deps.mlDsa87Alg],
    maxSignatureBytes: ED25519_SIGNATURE_BYTES + ML_DSA_87_SIG_BYTES,
    maxPublicKeyBytes: ED25519_PUBLIC_KEY_BYTES + ML_DSA_87_PUB_BYTES,
    async sign(bytes, signer) {
      const ed25519Signer = signer.ed25519;
      const mlDsa87Signer = signer.ml_dsa_87;
      if (!ed25519Signer || !mlDsa87Signer) {
        throw new CryptoSuiteRegistryError(
          "ed25519+ml-dsa-87-v1 requires Ed25519 and ML-DSA-87 signers"
        );
      }
      assertNonEmpty("key_ref", ed25519Signer.key_ref);
      assertNonEmpty("key_ref", mlDsa87Signer.key_ref);
      const [ed25519Sig, mlDsa87Sig] = await Promise.all([
        ed25519Signer.sign(bytes),
        mlDsa87Signer.sign(bytes),
      ]);
      if (ed25519Sig.length !== ED25519_SIGNATURE_BYTES) {
        throw new CryptoSuiteRegistryError(
          "hybrid Ed25519 signer returned a non-64-byte signature"
        );
      }
      if (mlDsa87Sig.length !== ML_DSA_87_SIG_BYTES) {
        throw new CryptoSuiteRegistryError(
          "hybrid ML-DSA-87 signer returned a non-4627-byte signature"
        );
      }
      return {
        bundle_version: deps.bundleVersion,
        signature_suite: deps.suiteId,
        components: [
          {
            alg: deps.ed25519Alg,
            key_ref: ed25519Signer.key_ref,
            sig: toBase64url(ed25519Sig),
          },
          {
            alg: deps.mlDsa87Alg,
            key_ref: mlDsa87Signer.key_ref,
            sig: toBase64url(mlDsa87Sig),
          },
        ],
      };
    },
    async verify(bytes, bundle, keys) {
      if (!deps.matchesPolicy(bundle, this)) return false;
      const ed25519Key = keys.ed25519;
      const mlDsa87Key = keys.ml_dsa_87;
      if (!ed25519Key || !mlDsa87Key) return false;
      if (ed25519Key.public_key.length !== ED25519_PUBLIC_KEY_BYTES) return false;
      if (mlDsa87Key.public_key.length !== ML_DSA_87_PUB_BYTES) return false;
      const ed25519Component = bundle.components[0]!;
      const mlDsa87Component = bundle.components[1]!;
      if (ed25519Component.key_ref !== ed25519Key.key_ref) return false;
      if (mlDsa87Component.key_ref !== mlDsa87Key.key_ref) return false;
      const ed25519Sig = deps.decodeB64(
        ed25519Component.sig,
        ED25519_SIG_B64URL_MAX
      );
      const mlDsa87Sig = deps.decodeB64(
        mlDsa87Component.sig,
        ML_DSA_87_SIG_B64URL_MAX
      );
      if (!ed25519Sig || ed25519Sig.length !== ED25519_SIGNATURE_BYTES) return false;
      if (!mlDsa87Sig || mlDsa87Sig.length !== ML_DSA_87_SIG_BYTES) {
        return false;
      }
      if (!identityVerify(bytes, ed25519Sig, ed25519Key.public_key)) return false;
      try {
        return ml_dsa87.verify(mlDsa87Sig, bytes, mlDsa87Key.public_key);
      } catch {
        return false;
      }
    },
  };
}

export function canonicalize(value: CanonicalJsonValue | undefined): string {
  if (value === undefined) {
    throw new CryptoSuiteRegistryError(
      "canonicalize(): top-level undefined is not serializable"
    );
  }
  return encodeCanonical(value);
}

function encodeCanonical(value: CanonicalJsonValue): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new CryptoSuiteRegistryError(
        `canonicalize(): non-finite number (${String(value)}) is not serializable`
      );
    }
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (isCanonicalJsonArray(value)) {
    return (
      "[" +
      value
        .map((entry) => {
          if (entry === undefined) {
            throw new CryptoSuiteRegistryError(
              "canonicalize(): undefined array values are not serializable"
            );
          }
          return encodeCanonical(entry);
        })
        .join(",") +
      "]"
    );
  }
  return encodeCanonicalObject(value);
}

function isCanonicalJsonArray(
  value: CanonicalJsonValue
): value is readonly CanonicalJsonValue[] {
  return Array.isArray(value);
}

function encodeCanonicalObject(value: {
  readonly [key: string]: CanonicalJsonValue | undefined;
}): string {
  return (
    "{" +
    Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${encodeCanonical(value[key]!)}`)
      .join(",") +
    "}"
  );
}
