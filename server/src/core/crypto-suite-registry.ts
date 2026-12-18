/**
 * Signature-suite registry for new versioned signing surfaces.
 *
 * Supports classical Ed25519 (`ed25519-v1`), hybrid Ed25519 + ML-DSA-65
 * (`ed25519+ml-dsa-v1`), and CNSA 2.0 / FIPS 204 hybrid Ed25519 + ML-DSA-87
 * (`ed25519+ml-dsa-87-v1`). Hybrid verification is fail-closed: both
 * components must be present, ordered, and valid.
 */

import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { fromBase64url, stringToBytes, toBase64url } from "./encoding.js";
import { sign as identitySign, verify as identityVerify } from "./identity.js";
import {
  assertNonEmpty,
  canonicalize,
  createEd25519IdentitySuiteSigner,
  createEd25519SuitePublicKeys,
  createHybridEd25519MlDsa87Suite,
  createHybridMlDsa87SuitePublicKeys,
  createHybridSuitePublicKeys,
  CryptoSuiteRegistryError,
  type CanonicalJsonValue,
  type Ed25519SuitePublicKey,
  type Ed25519SuiteSigner,
  type MlDsa65SuitePublicKey,
  type MlDsa65SuiteSigner,
  type MlDsa87SuitePublicKey,
  type MlDsa87SuiteSigner,
  type RegisteredSignatureSuiteShape,
  type SignatureBundleComponent,
  type SignatureSuiteMetadata,
  type SuitePublicKeys,
  type SuiteSigner,
} from "./crypto-suite-internals.js";

/**
 * SOLE declaration of the signature-bundle wire version in `server/src`.
 * `SignatureBundle.bundle_version` below is typed `typeof` this constant, and
 * the second parser of the shape (`parseSignatureBundle` in
 * `v1/federation-revocation.ts`) imports it rather than re-typing the literal.
 * `test/structure/cross-file-contract-pins.test.ts` walks EVERY .ts file under
 * `server/src` over RAW source and fails on any occurrence of this string
 * written as a QUOTED literal outside this declaration.
 */
export const SIGNATURE_BUNDLE_VERSION = "sanctuary.signature-bundle.v1";
export const SIGNED_SURFACE_DOMAIN = "sanctuary.signed-surface.v1";
export const ED25519_SIGNATURE_SUITE_ID = "ed25519-v1";
export const ML_DSA_65_COMPONENT_ALG = "ml-dsa-65-v1";
export const HYBRID_SIGNATURE_SUITE_ID = "ed25519+ml-dsa-v1";
export const ML_DSA_87_COMPONENT_ALG = "ml-dsa-87-v1";
export const HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID = "ed25519+ml-dsa-87-v1";

/**
 * Domain-separation label for the Exit V2 known_signers table (Exit V2 drill
 * F2, server/src/exit/verifier.ts `knownSignersSigningBytes`). Included as a
 * field INSIDE the canonicalized signed structure. Bump the version suffix
 * (never reuse `.v1`) if the signed shape ever changes.
 */
export const EXIT_KNOWN_SIGNERS_DOMAIN = "sanctuary.exit-known-signers.v1";

// -- Wire byte lengths -----------------------------------------------------
// Fixed properties of each algorithm. Keep direct integer literals here:
// `test/structure/key-length-constants.test.ts` reconciles them.

/** RFC 8032 section 5.1.2: Ed25519 compressed Edwards point public key size. */
export const ED25519_PUBLIC_KEY_BYTES = 32;
/** RFC 8032 section 5.1.5: Ed25519 32-byte private seed size. */
export const ED25519_PRIVATE_KEY_BYTES = 32;
/** 64 = legacy on-disk private-key layout `seed || public_key`. */
export const ED25519_LEGACY_SEED_AND_PUBKEY_BYTES =
  ED25519_PRIVATE_KEY_BYTES + ED25519_PUBLIC_KEY_BYTES;
/** RFC 8032 section 5.1.6: Ed25519 signature `R || S`, 32 bytes each. */
export const ED25519_SIGNATURE_BYTES = 64;
/** FIPS 204 ML-DSA-65 public key size. */
export const ML_DSA_65_PUBLIC_KEY_BYTES = 1952;
/** FIPS 204 ML-DSA-65 private (secret) key size. */
export const ML_DSA_65_SECRET_KEY_BYTES = 4032;
/** FIPS 204 ML-DSA-65 signature size. */
export const ML_DSA_65_SIGNATURE_BYTES = 3309;
/** FIPS 204 ML-DSA-87 public key size (CNSA 2.0 Category 5). */
export const ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
/** FIPS 204 ML-DSA-87 private (secret) key size. */
export const ML_DSA_87_SECRET_KEY_BYTES = 4896;
/** FIPS 204 ML-DSA-87 signature size. */
export const ML_DSA_87_SIGNATURE_BYTES = 4627;
/** 86 = unpadded base64url length of `ED25519_SIGNATURE_BYTES` (64). */
export const ED25519_SIGNATURE_B64URL_MAX_CHARS = 86;
/** 4412 = unpadded base64url length of `ML_DSA_65_SIGNATURE_BYTES` (3309). */
export const ML_DSA_65_SIGNATURE_B64URL_MAX_CHARS = 4412;
/** 6170 = unpadded base64url length of `ML_DSA_87_SIGNATURE_BYTES` (4627 = 1542 * 3 + 1 -> 6168 + 2). */
export const ML_DSA_87_SIGNATURE_B64URL_MAX_CHARS = 6170;

export type SignatureSuiteId =
  | typeof ED25519_SIGNATURE_SUITE_ID
  | typeof HYBRID_SIGNATURE_SUITE_ID
  | typeof HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID;

export {
  createEd25519IdentitySuiteSigner,
  createEd25519SuitePublicKeys,
  createHybridMlDsa87SuitePublicKeys,
  createHybridSuitePublicKeys,
  CryptoSuiteRegistryError,
  type CanonicalJsonValue,
  type Ed25519SuitePublicKey,
  type Ed25519SuiteSigner,
  type MlDsa65SuitePublicKey,
  type MlDsa65SuiteSigner,
  type MlDsa87SuitePublicKey,
  type MlDsa87SuiteSigner,
  type SignatureBundleComponent,
  type SignatureSuiteMetadata,
  type SuitePublicKeys,
  type SuiteSigner,
};

/**
 * Versioned, suite-tagged signature container for new signing surfaces.
 */
export interface SignatureBundle {
  readonly bundle_version: typeof SIGNATURE_BUNDLE_VERSION;
  readonly signature_suite: string;
  readonly components: readonly SignatureBundleComponent[];
}

/** Descriptor required to sign or verify a new versioned surface. */
export interface SignedSurfaceDescriptor {
  readonly surface_id: string;
  readonly surface_version: string;
  readonly signature_suite: string;
  readonly payload: CanonicalJsonValue;
}

type RegisteredSignatureSuite = RegisteredSignatureSuiteShape<
  typeof SIGNATURE_BUNDLE_VERSION
>;

// Keep direct reference to identitySign in this module so the import from
// ./identity.js remains a live runtime binding.
void identitySign;

/**
 * Registry for named signature suites.
 */
export class CryptoSuiteRegistry {
  private readonly suites = new Map<string, RegisteredSignatureSuite>();

  constructor() {
    this.addSuite(createEd25519Suite());
    this.addSuite(createHybridEd25519MlDsa65Suite());
    this.addSuite(
      createHybridEd25519MlDsa87Suite({
        bundleVersion: SIGNATURE_BUNDLE_VERSION,
        suiteId: HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID,
        ed25519Alg: ED25519_SIGNATURE_SUITE_ID,
        mlDsa87Alg: ML_DSA_87_COMPONENT_ALG,
        matchesPolicy: bundleMatchesSuitePolicy,
        decodeB64: decodeCanonicalBase64url,
      })
    );
  }

  /** Return configured suite metadata without exposing raw suite signers. */
  listSuites(): readonly SignatureSuiteMetadata[] {
    return Array.from(this.suites.values(), (suite) => ({
      id: suite.id,
      components: suite.components,
      maxSignatureBytes: suite.maxSignatureBytes,
      maxPublicKeyBytes: suite.maxPublicKeyBytes,
    }));
  }

  /** True when the registry has an exact suite-id match. */
  hasSuite(id: string): boolean {
    return this.suites.has(id);
  }

  /** Sign a new versioned surface with the descriptor-bound canonical preimage. */
  async signSurface(
    descriptor: SignedSurfaceDescriptor,
    signer: SuiteSigner
  ): Promise<SignatureBundle> {
    const suite = this.getSuiteOrThrow(descriptor.signature_suite);
    const bytes = signedSurfaceBytes(descriptor);
    return suite.sign(bytes, signer);
  }

  /** Verify a new versioned surface with the descriptor-bound canonical preimage. */
  async verifySurface(
    descriptor: SignedSurfaceDescriptor,
    bundle: SignatureBundle,
    keys: SuitePublicKeys
  ): Promise<boolean> {
    try {
      // The descriptor names the suite the caller asked to verify. Check it
      // before registry dispatch, then check the second copy inside
      // `bundleMatchesSuitePolicy`, so unsigned bundle metadata cannot steer
      // verification onto a different algorithm.
      if (bundle.signature_suite !== descriptor.signature_suite) return false;
      const suite = this.suites.get(descriptor.signature_suite);
      if (!suite) return false;
      const bytes = signedSurfaceBytes(descriptor);
      return suite.verify(bytes, bundle, keys);
    } catch {
      return false;
    }
  }

  private addSuite(suite: RegisteredSignatureSuite): void {
    if (this.suites.has(suite.id)) {
      throw new CryptoSuiteRegistryError(
        `duplicate signature_suite '${suite.id}'`
      );
    }
    this.suites.set(suite.id, suite);
  }

  private getSuiteOrThrow(id: string): RegisteredSignatureSuite {
    const suite = this.suites.get(id);
    if (!suite) {
      throw new CryptoSuiteRegistryError(`unknown signature_suite '${id}'`);
    }
    return suite;
  }
}

/** Shared default registry seeded with the currently supported signature suites. */
export const cryptoSuiteRegistry = new CryptoSuiteRegistry();

/** Build the canonical bytes signed by a new versioned surface. */
export function signedSurfaceBytes(
  descriptor: SignedSurfaceDescriptor
): Uint8Array {
  return stringToBytes(canonicalSignedSurface(descriptor));
}

/** Return the canonical JSON string for the descriptor-bound signed preimage. */
export function canonicalSignedSurface(
  descriptor: SignedSurfaceDescriptor
): string {
  assertNonEmpty("surface_id", descriptor.surface_id);
  assertNonEmpty("surface_version", descriptor.surface_version);
  assertNonEmpty("signature_suite", descriptor.signature_suite);
  return canonicalize({
    domain: SIGNED_SURFACE_DOMAIN,
    surface_id: descriptor.surface_id,
    surface_version: descriptor.surface_version,
    signature_suite: descriptor.signature_suite,
    payload: descriptor.payload,
  });
}

function createEd25519Suite(): RegisteredSignatureSuite {
  return {
    id: ED25519_SIGNATURE_SUITE_ID,
    components: [ED25519_SIGNATURE_SUITE_ID],
    maxSignatureBytes: ED25519_SIGNATURE_BYTES,
    maxPublicKeyBytes: ED25519_PUBLIC_KEY_BYTES,
    async sign(bytes, signer) {
      const ed25519Signer = signer.ed25519;
      if (!ed25519Signer) {
        throw new CryptoSuiteRegistryError("ed25519-v1 signer is required");
      }
      assertNonEmpty("key_ref", ed25519Signer.key_ref);
      const sig = await ed25519Signer.sign(bytes);
      if (sig.length !== ED25519_SIGNATURE_BYTES) {
        throw new CryptoSuiteRegistryError(
          "ed25519-v1 signer returned a non-64-byte signature"
        );
      }
      return {
        bundle_version: SIGNATURE_BUNDLE_VERSION,
        signature_suite: ED25519_SIGNATURE_SUITE_ID,
        components: [
          {
            alg: ED25519_SIGNATURE_SUITE_ID,
            key_ref: ed25519Signer.key_ref,
            sig: toBase64url(sig),
          },
        ],
      };
    },
    async verify(bytes, bundle, keys) {
      // The full suite policy must pass before reading components[0]; otherwise
      // an empty, extra, relabeled, or reordered component list could be
      // interpreted as the one Ed25519 signature this suite expects.
      if (!bundleMatchesSuitePolicy(bundle, this)) return false;
      const ed25519Key = keys.ed25519;
      if (!ed25519Key) return false;
      if (ed25519Key.public_key.length !== ED25519_PUBLIC_KEY_BYTES) return false;
      const component = bundle.components[0]!;
      if (component.key_ref !== ed25519Key.key_ref) return false;
      const sig = decodeCanonicalBase64url(
        component.sig,
        ED25519_SIGNATURE_B64URL_MAX_CHARS
      );
      if (!sig || sig.length !== ED25519_SIGNATURE_BYTES) return false;
      return identityVerify(bytes, sig, ed25519Key.public_key);
    },
  };
}

function createHybridEd25519MlDsa65Suite(): RegisteredSignatureSuite {
  return {
    id: HYBRID_SIGNATURE_SUITE_ID,
    components: [ED25519_SIGNATURE_SUITE_ID, ML_DSA_65_COMPONENT_ALG],
    maxSignatureBytes: ED25519_SIGNATURE_BYTES + ML_DSA_65_SIGNATURE_BYTES,
    maxPublicKeyBytes: ED25519_PUBLIC_KEY_BYTES + ML_DSA_65_PUBLIC_KEY_BYTES,
    async sign(bytes, signer) {
      const ed25519Signer = signer.ed25519;
      const mlDsa65Signer = signer.ml_dsa_65;
      if (!ed25519Signer || !mlDsa65Signer) {
        throw new CryptoSuiteRegistryError(
          "ed25519+ml-dsa-v1 requires Ed25519 and ML-DSA-65 signers"
        );
      }
      assertNonEmpty("key_ref", ed25519Signer.key_ref);
      assertNonEmpty("key_ref", mlDsa65Signer.key_ref);
      const [ed25519Sig, mlDsa65Sig] = await Promise.all([
        ed25519Signer.sign(bytes),
        mlDsa65Signer.sign(bytes),
      ]);
      if (ed25519Sig.length !== ED25519_SIGNATURE_BYTES) {
        throw new CryptoSuiteRegistryError(
          "hybrid Ed25519 signer returned a non-64-byte signature"
        );
      }
      if (mlDsa65Sig.length !== ML_DSA_65_SIGNATURE_BYTES) {
        throw new CryptoSuiteRegistryError(
          "hybrid ML-DSA-65 signer returned a non-3309-byte signature"
        );
      }
      return {
        bundle_version: SIGNATURE_BUNDLE_VERSION,
        signature_suite: HYBRID_SIGNATURE_SUITE_ID,
        components: [
          {
            alg: ED25519_SIGNATURE_SUITE_ID,
            key_ref: ed25519Signer.key_ref,
            sig: toBase64url(ed25519Sig),
          },
          {
            alg: ML_DSA_65_COMPONENT_ALG,
            key_ref: mlDsa65Signer.key_ref,
            sig: toBase64url(mlDsa65Sig),
          },
        ],
      };
    },
    async verify(bytes, bundle, keys) {
      // The hybrid suite is an AND over two ordered components, so the policy
      // gate must run before either half is trusted as the Ed25519 or ML-DSA-65
      // half of this bundle.
      if (!bundleMatchesSuitePolicy(bundle, this)) return false;
      const ed25519Key = keys.ed25519;
      const mlDsa65Key = keys.ml_dsa_65;
      if (!ed25519Key || !mlDsa65Key) return false;
      if (ed25519Key.public_key.length !== ED25519_PUBLIC_KEY_BYTES) return false;
      if (mlDsa65Key.public_key.length !== ML_DSA_65_PUBLIC_KEY_BYTES) return false;
      const ed25519Component = bundle.components[0]!;
      const mlDsa65Component = bundle.components[1]!;
      if (ed25519Component.key_ref !== ed25519Key.key_ref) return false;
      if (mlDsa65Component.key_ref !== mlDsa65Key.key_ref) return false;
      const ed25519Sig = decodeCanonicalBase64url(
        ed25519Component.sig,
        ED25519_SIGNATURE_B64URL_MAX_CHARS
      );
      const mlDsa65Sig = decodeCanonicalBase64url(
        mlDsa65Component.sig,
        ML_DSA_65_SIGNATURE_B64URL_MAX_CHARS
      );
      if (!ed25519Sig || ed25519Sig.length !== ED25519_SIGNATURE_BYTES) return false;
      if (!mlDsa65Sig || mlDsa65Sig.length !== ML_DSA_65_SIGNATURE_BYTES) {
        return false;
      }
      const ed25519Ok = identityVerify(bytes, ed25519Sig, ed25519Key.public_key);
      if (!ed25519Ok) return false;
      return ml_dsa65.verify(mlDsa65Sig, bytes, mlDsa65Key.public_key);
    },
  };
}

function bundleMatchesSuitePolicy(
  bundle: SignatureBundle,
  suite: RegisteredSignatureSuite
): boolean {
  if (bundle.bundle_version !== SIGNATURE_BUNDLE_VERSION) return false;
  if (bundle.signature_suite !== suite.id) return false;
  if (bundle.components.length !== suite.components.length) return false;

  const seen = new Set<string>();
  for (let i = 0; i < suite.components.length; i++) {
    const expectedAlg = suite.components[i]!;
    const component = bundle.components[i];
    if (!component) return false;
    // Ordered `alg` equality is the suite policy: stripping, duplicating,
    // swapping, or relabeling a component must fail before signature bytes are
    // handed to a primitive verifier.
    if (component.alg !== expectedAlg) return false;
    if (seen.has(component.alg)) return false;
    seen.add(component.alg);
    if (!component.key_ref || !component.sig) return false;
  }
  return true;
}

function decodeCanonicalBase64url(
  value: string,
  maxEncodedChars: number
): Uint8Array | null {
  if (typeof value !== "string") return null;
  if (value.length > maxEncodedChars) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(value)) return null;
  const decoded = fromBase64url(value);
  // `fromBase64url` is intentionally lenient for older callers. Signature
  // bundles are not: one byte string must have one canonical wire spelling.
  // Canonical round-trip closes that gap before the byte-length check below.
  if (toBase64url(decoded) !== value) return null;
  return decoded;
}
