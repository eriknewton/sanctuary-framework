/**
 * CNSA 2.0 / FIPS 204 Hybrid `Ed25519 + ML-DSA-87` (`ed25519+ml-dsa-87-v1`)
 * suite, identity lifecycle, quantum-forgery-resistant rotation chain,
 * master-key rotation re-wrapping, and CLI coverage.
 */

import "../helpers/private-tmpdir.js";
import { Writable } from "node:stream";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import {
  createHybridMlDsa87SuitePublicKeys,
  cryptoSuiteRegistry,
  ED25519_PUBLIC_KEY_BYTES,
  ED25519_SIGNATURE_BYTES,
  ED25519_SIGNATURE_SUITE_ID,
  HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID,
  ML_DSA_87_COMPONENT_ALG,
  ML_DSA_87_PUBLIC_KEY_BYTES,
  ML_DSA_87_SECRET_KEY_BYTES,
  ML_DSA_87_SIGNATURE_BYTES,
  type SignatureBundle,
  type SignedSurfaceDescriptor,
  type SuiteSigner,
} from "../../src/core/crypto-suite-registry.js";
import {
  createIdentity,
  generateKeypair,
  rotateKeys,
  sign as identitySign,
  type StoredIdentity,
} from "../../src/core/identity.js";
import {
  createHybridIdentity,
  HYBRID_IDENTITY_KEY_TYPE,
  hybridRotationEventSigningBytes,
  rotateHybridKeys,
  signMlDsa87,
  verifyMlDsa87,
} from "../../src/core/identity-hybrid.js";
import { verifyRotationChain } from "../../src/core/rotation-chain.js";
import {
  bytesToString,
  fromBase64url,
  fromBase64urlStrict,
  stringToBytes,
  toBase64url,
} from "../../src/core/encoding.js";
import { decrypt, encrypt, type EncryptedPayload } from "../../src/core/encryption.js";
import { derivePurposeKey } from "../../src/core/key-derivation.js";
import { generateRandomKey } from "../../src/core/random.js";
import { rotateMaster } from "../../src/core/master-rotation.js";
import { convertIdentities, RotationPreflightError } from "../../src/core/master-rotation-identities.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { establishMaster } from "../../src/core/master-custody.js";
import { createL1Tools, IdentityManager } from "../../src/cognitive/tools.js";
import { assertValidStoredIdentityData, normalizeImportedIdentity } from "../../src/cognitive/identity-validation.js";
import { createCustodySessionTracker } from "../helpers/custody-sessions.js";
import {
  resolveAuthenticatedIdentityWriterPublicKeys,
  StateStore,
} from "../../src/cognitive/state-store.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import { runInit } from "../../src/wrap/init.js";
import { runIdentityCommand } from "../../src/cli/identity.js";

class StringWritable extends Writable {
  chunks: string[] = [];
  override _write(
    chunk: Buffer | string,
    _enc: BufferEncoding,
    cb: (err?: Error) => void
  ): void {
    this.chunks.push(typeof chunk === "string" ? chunk : chunk.toString("utf8"));
    cb();
  }
  get text(): string {
    return this.chunks.join("");
  }
}

function flipBitInBase64url(b64: string, byteIndex = 10): string {
  const bytes = Uint8Array.from(fromBase64urlStrict(b64));
  bytes[byteIndex % bytes.length]! ^= 0x01;
  return toBase64url(bytes);
}

function extractRecoveryKey(content: string): string {
  for (const raw of content.split(/\r?\n/)) {
    const trimmed = raw.trim();
    if (/^[A-Za-z0-9_-]{43}$/.test(trimmed)) return trimmed;
  }
  throw new Error("Could not extract 43-char base64url recovery key");
}

describe("CryptoSuiteRegistry ed25519+ml-dsa-87-v1", () => {
  const descriptor: SignedSurfaceDescriptor = {
    surface_id: "sanctuary.test.hybrid-87",
    surface_version: "1",
    signature_suite: HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID,
    payload: { action: "attest", seq: 42 },
  };

  function makeHybridSuiteFixture() {
    const master = generateRandomKey();
    const encKey = derivePurposeKey(master, "identity-encryption");
    const { storedIdentity } = createHybridIdentity(
      "suite-87-signer",
      encKey,
      "recovery-key",
      { keyIsDerivedIdentityEncryptionKey: true }
    );
    const edKeyRef = `${storedIdentity.identity_id}#ed25519`;
    const pqKeyRef = `${storedIdentity.identity_id}#ml-dsa-87`;
    const signer: SuiteSigner = {
      ed25519: {
        key_ref: edKeyRef,
        sign: (bytes) =>
          identitySign(bytes, storedIdentity.encrypted_private_key, encKey),
      },
      ml_dsa_87: {
        key_ref: pqKeyRef,
        sign: (bytes) =>
          signMlDsa87(bytes, storedIdentity.encrypted_pq_private_key!, encKey),
      },
    };
    const keys = createHybridMlDsa87SuitePublicKeys({
      ed25519KeyRef: edKeyRef,
      ed25519PublicKey: fromBase64urlStrict(storedIdentity.public_key),
      mlDsa87KeyRef: pqKeyRef,
      mlDsa87PublicKey: fromBase64urlStrict(storedIdentity.pq_public_key!),
    });
    return { signer, keys, edKeyRef, pqKeyRef };
  }

  it("registers ed25519+ml-dsa-87-v1 with exact FIPS 204 Category 5 sizes and verifies valid bundles", async () => {
    expect(ML_DSA_87_PUBLIC_KEY_BYTES).toBe(2592);
    expect(ML_DSA_87_SECRET_KEY_BYTES).toBe(4896);
    expect(ML_DSA_87_SIGNATURE_BYTES).toBe(4627);
    expect(cryptoSuiteRegistry.hasSuite(HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID)).toBe(true);

    const meta = cryptoSuiteRegistry
      .listSuites()
      .find((s) => s.id === HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID);
    expect(meta).toEqual({
      id: HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID,
      components: [ED25519_SIGNATURE_SUITE_ID, ML_DSA_87_COMPONENT_ALG],
      maxSignatureBytes: ED25519_SIGNATURE_BYTES + ML_DSA_87_SIGNATURE_BYTES,
      maxPublicKeyBytes: ED25519_PUBLIC_KEY_BYTES + ML_DSA_87_PUBLIC_KEY_BYTES,
    });

    const { signer, keys } = makeHybridSuiteFixture();
    const bundle = await cryptoSuiteRegistry.signSurface(descriptor, signer);
    expect(bundle.components).toHaveLength(2);
    expect(bundle.components[0]!.alg).toBe(ED25519_SIGNATURE_SUITE_ID);
    expect(bundle.components[1]!.alg).toBe(ML_DSA_87_COMPONENT_ALG);
    expect(await cryptoSuiteRegistry.verifySurface(descriptor, bundle, keys)).toBe(true);
  });

  it("fails closed on component strip, swap, 1-bit Ed25519 flip, 1-bit ML-DSA-87 flip, and key_ref mismatch", async () => {
    const { signer, keys } = makeHybridSuiteFixture();
    const bundle = await cryptoSuiteRegistry.signSurface(descriptor, signer);

    // 1. Strip ML-DSA-87 component
    const strippedPq: SignatureBundle = {
      ...bundle,
      components: [bundle.components[0]!],
    };
    expect(await cryptoSuiteRegistry.verifySurface(descriptor, strippedPq, keys)).toBe(false);

    // 2. Strip Ed25519 component
    const strippedEd: SignatureBundle = {
      ...bundle,
      components: [bundle.components[1]!],
    };
    expect(await cryptoSuiteRegistry.verifySurface(descriptor, strippedEd, keys)).toBe(false);

    // 3. Swap component order
    const swapped: SignatureBundle = {
      ...bundle,
      components: [bundle.components[1]!, bundle.components[0]!],
    };
    expect(await cryptoSuiteRegistry.verifySurface(descriptor, swapped, keys)).toBe(false);

    // 4. 1-bit flip in Ed25519 signature (ML-DSA-87 valid)
    const flippedEd: SignatureBundle = {
      ...bundle,
      components: [
        { ...bundle.components[0]!, sig: flipBitInBase64url(bundle.components[0]!.sig, 4) },
        bundle.components[1]!,
      ],
    };
    expect(await cryptoSuiteRegistry.verifySurface(descriptor, flippedEd, keys)).toBe(false);

    // 5. 1-bit flip in ML-DSA-87 signature (Ed25519 valid)
    const flippedPq: SignatureBundle = {
      ...bundle,
      components: [
        bundle.components[0]!,
        { ...bundle.components[1]!, sig: flipBitInBase64url(bundle.components[1]!.sig, 200) },
      ],
    };
    expect(await cryptoSuiteRegistry.verifySurface(descriptor, flippedPq, keys)).toBe(false);

    // 6. key_ref mismatch on either half
    const wrongEdRef: SignatureBundle = {
      ...bundle,
      components: [{ ...bundle.components[0]!, key_ref: "wrong#ed" }, bundle.components[1]!],
    };
    expect(await cryptoSuiteRegistry.verifySurface(descriptor, wrongEdRef, keys)).toBe(false);

    const wrongPqRef: SignatureBundle = {
      ...bundle,
      components: [bundle.components[0]!, { ...bundle.components[1]!, key_ref: "wrong#pq" }],
    };
    expect(await cryptoSuiteRegistry.verifySurface(descriptor, wrongPqRef, keys)).toBe(false);

    // 7. Non-canonical base64url trailing padding rejected
    const paddedPq: SignatureBundle = {
      ...bundle,
      components: [
        bundle.components[0]!,
        { ...bundle.components[1]!, sig: `${bundle.components[1]!.sig}=` },
      ],
    };
    expect(await cryptoSuiteRegistry.verifySurface(descriptor, paddedPq, keys)).toBe(false);
  });
});

describe("Hybrid StoredIdentity validation, rotation, and master-key re-wrapping", () => {
  it("creates, persists, loads, and imports hybrid identities while rejecting partial/downgraded shapes", async () => {
    const storage = new MemoryStorage();
    const masterKey = generateRandomKey();
    const { publicIdentity, storedIdentity } = createHybridIdentity(
      "hybrid-operator",
      masterKey,
      "recovery-key"
    );

    expect(publicIdentity.key_type).toBe(HYBRID_IDENTITY_KEY_TYPE);
    expect(publicIdentity.signature_suite).toBe(HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID);
    expect(publicIdentity.pq_algorithm).toBe(ML_DSA_87_COMPONENT_ALG);
    expect(fromBase64urlStrict(publicIdentity.pq_public_key!)).toHaveLength(
      ML_DSA_87_PUBLIC_KEY_BYTES
    );
    expect(storedIdentity.encrypted_pq_private_key).toBeDefined();

    // Classical createIdentity remains ed25519 by default
    const encKey = derivePurposeKey(masterKey, "identity-encryption");
    const classical = createIdentity("classical-default", encKey, "recovery-key");
    expect(classical.publicIdentity.key_type).toBe("ed25519");
    expect(classical.publicIdentity.pq_public_key).toBeUndefined();

    // Save + reload via IdentityManager
    const mgr = new IdentityManager(storage, masterKey);
    await mgr.save(storedIdentity);
    const reloaded = new IdentityManager(storage, masterKey);
    const evidence = await reloaded.load();
    expect(evidence.loaded).toBe(1);
    expect(evidence.failed).toBe(0);
    expect(reloaded.getDefault()?.pq_public_key).toBe(storedIdentity.pq_public_key);

    // Partial / downgraded hybrid shapes are rejected at save(), load(), and identity_import
    const missingPqPub = { ...storedIdentity };
    delete (missingPqPub as Partial<StoredIdentity>).pq_public_key;
    await expect(mgr.save(missingPqPub)).rejects.toThrow(/incomplete or downgraded hybrid/i);

    const missingPqPriv = { ...storedIdentity };
    delete (missingPqPriv as Partial<StoredIdentity>).encrypted_pq_private_key;
    await expect(mgr.save(missingPqPriv)).rejects.toThrow(/incomplete or downgraded hybrid/i);

    const downgradedType: StoredIdentity = {
      ...storedIdentity,
      key_type: "ed25519",
    };
    const stateStore = new StateStore(storage, masterKey);
    const l1Bundle = createL1Tools(stateStore, storage, masterKey, "recovery-key");
    const importTool = l1Bundle.tools.find((t) => t.name === "identity_import")!;
    await expect(importTool.handler({ identity: downgradedType })).rejects.toThrow(
      /must not carry hybrid post-quantum fields/i
    );
    await expect(importTool.handler({ identity: missingPqPriv })).rejects.toThrow();

    // Valid hybrid import succeeds on a fresh store
    const storage2 = new MemoryStorage();
    const l1Bundle2 = createL1Tools(
      new StateStore(storage2, masterKey),
      storage2,
      masterKey,
      "recovery-key"
    );
    const importTool2 = l1Bundle2.tools.find((t) => t.name === "identity_import")!;
    const importedRes = await importTool2.handler({ identity: storedIdentity });
    expect("isError" in importedRes ? importedRes.isError : undefined).toBeFalsy();
    expect(
      l1Bundle2.identityManager.get(storedIdentity.identity_id)?.key_type
    ).toBe(HYBRID_IDENTITY_KEY_TYPE);
  });

  it("verifies classical->hybrid upgrade and hybrid->hybrid rotation while rejecting quantum Ed25519-only rotation forgeries and downgrades", () => {
    const masterKey = generateRandomKey();
    const encKey = derivePurposeKey(masterKey, "identity-encryption");

    // 1. Classical -> hybrid upgrade, then hybrid -> hybrid rotation
    const { storedIdentity: c0 } = createIdentity("upgradable", encKey, "recovery-key");
    const { updatedIdentity: h1 } = rotateHybridKeys(c0, encKey, "upgrade to CNSA 2.0");
    expect(h1.key_type).toBe(HYBRID_IDENTITY_KEY_TYPE);
    const { updatedIdentity: h2 } = rotateHybridKeys(h1, encKey, "routine hybrid rotation");

    // Refuses hybrid -> classical downgrade via rotateKeys
    expect(() => rotateKeys(h2, encKey, "downgrade attempt")).toThrow(/downgrade/i);

    const verifiedUpgrade = verifyRotationChain({
      identityId: h2.identity_id,
      currentPublicKey: h2.public_key,
      currentPqPublicKey: h2.pq_public_key,
      currentKeyType: h2.key_type,
      rotationHistory: h2.rotation_history,
    });
    expect(verifiedUpgrade.status).toBe("verified");
    if (verifiedUpgrade.status === "verified") {
      expect(verifiedUpgrade.chain.hop_count).toBe(2);
      // Newest retired (h1) has pq_public_key; oldest retired (c0) was classical
      expect(verifiedUpgrade.chain.retired[0]!.pq_public_key_base64url).toBe(h1.pq_public_key);
      expect(verifiedUpgrade.chain.retired[1]!.pq_public_key_base64url).toBeUndefined();
    }

    // 2. Quantum Ed25519-only forgery on a hybrid->hybrid hop (pq_signature omitted)
    const strippedPqSigHistory = h2.rotation_history.map((hop, idx) => {
      if (idx !== 1) return hop;
      const evt = JSON.parse(bytesToString(fromBase64url(hop.rotation_event))) as Record<
        string,
        unknown
      >;
      delete evt.pq_signature;
      return {
        ...hop,
        rotation_event: toBase64url(stringToBytes(JSON.stringify(evt))),
      };
    });
    const forgedNoPqSig = verifyRotationChain({
      identityId: h2.identity_id,
      currentPublicKey: h2.public_key,
      currentPqPublicKey: h2.pq_public_key,
      currentKeyType: h2.key_type,
      rotationHistory: strippedPqSigHistory,
    });
    expect(forgedNoPqSig).toMatchObject({
      status: "invalid",
      reason: "rotation_signature_invalid",
    });

    // 3. Quantum Ed25519-only forgery stripping old_pq_public_key on hop 1 after hop 0 upgraded
    const forgedContiguityStrip = h2.rotation_history.map((hop, idx) => {
      if (idx !== 1) return hop;
      const attackerEd = generateKeypair();
      const attackerPq = ml_dsa87.keygen();
      const preimage = hybridRotationEventSigningBytes({
        old_public_key: h1.public_key,
        new_public_key: toBase64url(attackerEd.publicKey),
        new_pq_public_key: toBase64url(attackerPq.publicKey),
        identity_id: h2.identity_id,
        reason: "quantum strip hop 1",
        rotated_at: hop.rotated_at,
      });
      const edSig = identitySign(preimage, h1.encrypted_private_key, encKey);
      const forgedEvent = {
        old_public_key: h1.public_key,
        new_public_key: toBase64url(attackerEd.publicKey),
        new_pq_public_key: toBase64url(attackerPq.publicKey),
        identity_id: h2.identity_id,
        reason: "quantum strip hop 1",
        rotated_at: hop.rotated_at,
        signature: toBase64url(edSig),
      };
      return {
        old_public_key: forgedEvent.old_public_key,
        new_public_key: forgedEvent.new_public_key,
        new_pq_public_key: forgedEvent.new_pq_public_key,
        rotation_event: toBase64url(stringToBytes(JSON.stringify(forgedEvent))),
        rotated_at: forgedEvent.rotated_at,
      };
    });
    const contiguityRes = verifyRotationChain({
      identityId: h2.identity_id,
      currentPublicKey: forgedContiguityStrip[1]!.new_public_key,
      currentPqPublicKey: forgedContiguityStrip[1]!.new_pq_public_key,
      currentKeyType: HYBRID_IDENTITY_KEY_TYPE,
      rotationHistory: forgedContiguityStrip,
    });
    expect(contiguityRes).toMatchObject({
      status: "invalid",
      reason: "rotation_chain_broken_contiguity",
    });

    // 4. Born-hybrid identity: quantum attacker strips old_pq_public_key at hop 0
    // to pretend the identity started classical
    const { storedIdentity: bornHybrid0 } = createHybridIdentity(
      "born-hybrid",
      encKey,
      "recovery-key",
      { keyIsDerivedIdentityEncryptionKey: true }
    );
    const attackerEd = generateKeypair();
    const attackerPq = ml_dsa87.keygen();
    const now = new Date().toISOString();
    const fakeUpgradePreimage = hybridRotationEventSigningBytes({
      old_public_key: bornHybrid0.public_key,
      new_public_key: toBase64url(attackerEd.publicKey),
      new_pq_public_key: toBase64url(attackerPq.publicKey),
      identity_id: bornHybrid0.identity_id,
      reason: "quantum hop 0 strip",
      rotated_at: now,
    });
    const fakeUpgradeEdSig = identitySign(
      fakeUpgradePreimage,
      bornHybrid0.encrypted_private_key,
      encKey
    );
    const fakeHop0Event = {
      old_public_key: bornHybrid0.public_key,
      new_public_key: toBase64url(attackerEd.publicKey),
      new_pq_public_key: toBase64url(attackerPq.publicKey),
      identity_id: bornHybrid0.identity_id,
      reason: "quantum hop 0 strip",
      rotated_at: now,
      signature: toBase64url(fakeUpgradeEdSig),
    };
    const fakeBornHybridIdentity: StoredIdentity = {
      ...bornHybrid0,
      public_key: fakeHop0Event.new_public_key,
      pq_public_key: fakeHop0Event.new_pq_public_key,
      rotation_history: [
        {
          old_public_key: fakeHop0Event.old_public_key,
          new_public_key: fakeHop0Event.new_public_key,
          new_pq_public_key: fakeHop0Event.new_pq_public_key,
          rotation_event: toBase64url(stringToBytes(JSON.stringify(fakeHop0Event))),
          rotated_at: now,
        },
      ],
    };
    expect(resolveAuthenticatedIdentityWriterPublicKeys(fakeBornHybridIdentity)).toEqual([]);
  });

  it("re-encrypts encrypted_pq_private_key during master-key rotation", async () => {
    const custodySessions = createCustodySessionTracker();
    const storage = new MemoryStorage();
    const passphrase = "pqc-master-rotation-passphrase-v1";
    try {
      const established = custodySessions.track(
        await establishMaster({
          storage,
          passphrase,
          firstRun: { installMode: "interactive", mintRecoveryKey: true },
        })
      );
      const oldMaster = Uint8Array.from(established.masterKey);

      const idKey = derivePurposeKey(
        established.masterKey,
        "identity-encryption"
      );
      const { storedIdentity } = createHybridIdentity(
        "rotate-master-pq",
        established.masterKey,
        "passphrase"
      );
      await storage.write(
        "_identities",
        storedIdentity.identity_id,
        stringToBytes(
          JSON.stringify(
            encrypt(stringToBytes(JSON.stringify(storedIdentity)), idKey)
          )
        )
      );
      const mgr = new IdentityManager(storage, established.masterKey);
      await mgr.load();
      await mgr.rotate(storedIdentity.identity_id, "pre-master-rotation hop");
      await custodySessions.release();

      await rotateMaster({
        storage,
        fortressId: "pqc-hybrid-fortress-id",
        passphrase,
        approve: async () => true,
        captureRecoveryKey: async (rk, verify) => verify(rk),
      });

      const postSession = custodySessions.track(
        await establishMaster({ storage, passphrase })
      );
      const newMaster = postSession.masterKey;

      const oldEncKey = derivePurposeKey(oldMaster, "identity-encryption");
      const newEncKey = derivePurposeKey(newMaster, "identity-encryption");
      const rawAfter = (await storage.read("_identities", storedIdentity.identity_id))!;
      const outerPayload = JSON.parse(bytesToString(rawAfter)) as EncryptedPayload;

      // Outer record and inner PQ secret key no longer decrypt under oldMaster
      expect(() => decrypt(outerPayload, oldEncKey)).toThrow();
      const decryptedIdentity = JSON.parse(
        bytesToString(decrypt(outerPayload, newEncKey))
      ) as StoredIdentity;
      expect(() =>
        decrypt(decryptedIdentity.encrypted_pq_private_key!, oldEncKey)
      ).toThrow();

      // Inner PQ secret key decrypts and signs validly under newMaster
      const msg = stringToBytes("post-master-rotation-mldsa87-test");
      const pqSig = signMlDsa87(
        msg,
        decryptedIdentity.encrypted_pq_private_key!,
        newEncKey
      );
      expect(
        verifyMlDsa87(
          msg,
          pqSig,
          fromBase64urlStrict(decryptedIdentity.pq_public_key!)
        )
      ).toBe(true);

      const hSt = new MemoryStorage(), dId = decryptedIdentity;
      await hSt.write("_identities", storedIdentity.identity_id, stringToBytes(JSON.stringify(encrypt(stringToBytes(JSON.stringify({ ...dId, encrypted_pq_private_key: storedIdentity.encrypted_pq_private_key })), newEncKey))));
      await expect(convertIdentities({ storage: hSt, oldMaster, newMaster, failpoint: () => {}, writerCache: new Map(), lease: { assertHeld: () => {}, release: async () => {} } as never }, true)).rejects.toThrow(/inner private key/i);
      const { encrypted_pq_private_key: _p, ...noPq } = createHybridIdentity("np", newMaster, "recovery-key").storedIdentity;
      expect(() => assertValidStoredIdentityData(noPq as StoredIdentity)).toThrow(/incomplete/i);
      expect(() => normalizeImportedIdentity(noPq)).toThrow(/encrypted_pq_private_key/i);
      for (const wk of [oldEncKey, newEncKey]) {
        const pSt = new MemoryStorage();
        await pSt.write("_identities", noPq.identity_id, stringToBytes(JSON.stringify(encrypt(stringToBytes(JSON.stringify(noPq)), wk))));
        await expect(convertIdentities({ storage: pSt, oldMaster, newMaster, failpoint: () => {}, writerCache: new Map(), lease: { assertHeld: () => {}, release: async () => {} } as never }, true)).rejects.toThrow(RotationPreflightError);
      }
      expect(() => rotateKeys({ ...createIdentity("so", newEncKey, "recovery-key").storedIdentity, signature_suite: HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID }, newEncKey, "r")).toThrow(/downgrade/i);
      const mSt = new MemoryStorage(), mAud = new AuditLog(mSt, newMaster), l1 = createL1Tools(new StateStore(mSt, newMaster), mSt, newMaster, "recovery-key", mAud);
      await l1.identityManager.save(dId);
      await l1.tools.find((t) => t.name === "identity_rotate")!.handler({ identity_id: dId.identity_id, reason: "r" });
      const post = l1.identityManager.get(dId.identity_id)!;
      expect(post.pq_public_key).not.toBe(dId.pq_public_key);
      expect((await mAud.query({ operation_type: "identity_rotate" })).total).toBe(1);
      expect(verifyRotationChain({ identityId: post.identity_id, currentPublicKey: post.public_key, rotationHistory: post.rotation_history })).toMatchObject({ status: "invalid", reason: "terminal_pq_key_mismatch" });
      expect(verifyRotationChain({ identityId: post.identity_id, currentPublicKey: new Uint8Array(32).fill(7), currentPqPublicKey: post.pq_public_key, currentKeyType: post.key_type, rotationHistory: post.rotation_history })).toMatchObject({ status: "invalid", reason: "rotation_chain_non_terminating" });
      const { pq_public_key: _1, encrypted_pq_private_key: _2, pq_algorithm: _3, signature_suite: _4, ...downgraded } = dId;
      await expect(new IdentityManager(new MemoryStorage(), newMaster).save({ ...downgraded, key_type: "ed25519" })).rejects.toThrow(/incomplete or downgraded|rotation_history/i);
      const uId = storedIdentity.identity_id.toUpperCase(), ts = "2026-12-18T00:00:00Z";
      const hop = { old_public_key: dId.public_key, new_public_key: post.public_key, new_pq_public_key: post.pq_public_key! };
      const ev = { ...hop, identity_id: uId, reason: "u", rotated_at: ts, signature: toBase64url(identitySign(hybridRotationEventSigningBytes({ ...hop, identity_id: uId, reason: "u", rotated_at: ts }), dId.encrypted_private_key, newEncKey)) };
      expect(verifyRotationChain({ identityId: uId, currentPublicKey: post.public_key, currentPqPublicKey: post.pq_public_key, currentKeyType: HYBRID_IDENTITY_KEY_TYPE, rotationHistory: [{ ...hop, rotation_event: toBase64url(stringToBytes(JSON.stringify(ev))), rotated_at: ts }] })).toMatchObject({ status: "invalid", reason: "rotation_event_mismatch" });
    } finally {
      await custodySessions.release();
    }
  });
});

describe("sanctuary identity CLI --suite / --pq support", () => {
  let tmp: string;

  beforeEach(async () => {
    tmp = await mkdtemp(join(tmpdir(), "sanctuary-pqc-cli-id-"));
  });

  afterEach(async () => {
    delete process.env.SANCTUARY_STORAGE_PATH;
    delete process.env.SANCTUARY_RECOVERY_KEY;
    await rm(tmp, { recursive: true, force: true });
  });

  it("rejects unknown --suite values and --pq conflicts fail-closed before touching storage", async () => {
    const out = new StringWritable();
    const err = new StringWritable();
    const code = await runIdentityCommand({
      argv: ["create", "--suite", "rsa-2048", "--fortress", join(tmp, "untouched")],
      out,
      err,
      env: { SANCTUARY_PASSPHRASE: "unused-passphrase" },
    });
    expect(code).toBe(2);
    expect(err.text).toContain("unsupported --suite");

    const err2 = new StringWritable();
    const code2 = await runIdentityCommand({
      argv: ["create", "--pq", "--suite", "ed25519-v1"],
      out,
      err: err2,
      env: { SANCTUARY_PASSPHRASE: "unused-passphrase" },
    });
    expect(code2).toBe(2);
    expect(err2.text).toContain("--pq cannot be combined");
  });

  it("creates a hybrid identity with --suite ed25519+ml-dsa-87-v1 and displays pq_public_key in show", async () => {
    const fortressPath = join(tmp, "hybrid-fortress");
    const initRes = await runInit({
      fortress: fortressPath,
      noConfirm: true,
      noPin: true,
      noIdentity: true,
    });
    const recoveryKey = extractRecoveryKey(
      await readFile(initRes.recoveryKeyDisclosurePath, "utf8")
    );

    const createOut = new StringWritable();
    const createErr = new StringWritable();
    const createCode = await runIdentityCommand({
      argv: [
        "create",
        "--suite",
        HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID,
        "--fortress",
        fortressPath,
        "--json",
      ],
      out: createOut,
      err: createErr,
      env: { SANCTUARY_RECOVERY_KEY: recoveryKey },
    });
    expect(createCode, createErr.text).toBe(0);
    const created = JSON.parse(createOut.text) as {
      identity_id: string;
      key_type: string;
      signature_suite: string;
      pq_public_key: string;
      is_primary: boolean;
    };
    expect(created.key_type).toBe(HYBRID_IDENTITY_KEY_TYPE);
    expect(created.signature_suite).toBe(HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID);
    expect(fromBase64urlStrict(created.pq_public_key)).toHaveLength(
      ML_DSA_87_PUBLIC_KEY_BYTES
    );
    expect(created.is_primary).toBe(true);

    delete process.env.SANCTUARY_STORAGE_PATH;
    const showJsonOut = new StringWritable();
    const showJsonCode = await runIdentityCommand({
      argv: ["show", "--fortress", fortressPath, "--json"],
      out: showJsonOut,
      err: new StringWritable(),
      env: { SANCTUARY_RECOVERY_KEY: recoveryKey },
    });
    expect(showJsonCode).toBe(0);
    const shown = JSON.parse(showJsonOut.text) as {
      signature_suite: string;
      pq_public_key: string;
    };
    expect(shown.signature_suite).toBe(HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID);
    expect(shown.pq_public_key).toBe(created.pq_public_key);

    delete process.env.SANCTUARY_STORAGE_PATH;
    const showTextOut = new StringWritable();
    const showTextCode = await runIdentityCommand({
      argv: ["show", "--fortress", fortressPath],
      out: showTextOut,
      err: new StringWritable(),
      env: { SANCTUARY_RECOVERY_KEY: recoveryKey },
    });
    expect(showTextCode).toBe(0);
    expect(showTextOut.text).toContain(`signature_suite:  ${HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID}`);
    expect(showTextOut.text).toContain(`pq_public_key:    ${created.pq_public_key}`);

    // Verify real FilesystemStorage persisted record
    const fsStorage = new FilesystemStorage(join(fortressPath, "state"));
    const listed = await fsStorage.list("_identities");
    expect(listed).toHaveLength(1);
  });
});
