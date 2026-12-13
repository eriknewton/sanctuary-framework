/**
 * Local custody-unlock and operator-identity signing helpers.
 * Unlock uses the headless CLI custody path. Signing decrypts the private
 * key transiently; the returned session must be released by the caller.
 */

import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { FilesystemStorage } from "../storage/filesystem.js";
import { IdentityManager } from "../cognitive/tools.js";
import { type CliMasterKeySession, transferCliMasterKeySession, resolveCliMasterKey } from "../core/master-custody.js";
import { derivePurposeKey } from "../core/key-derivation.js";
import { sign } from "../core/identity.js";
import type { EncryptedPayload } from "../core/encryption.js";
import { loadConfig } from "../config.js";
import type { StorageBackend } from "../storage/interface.js";
import { ED25519_PUBLIC_KEY_BYTES } from "../core/crypto-suite-registry.js";

/**
 * Open the fortress and pin the DEFAULT operator identity as a VERIFIER: the
 * keychain-safe unlock, the identity load, and the fingerprint-pinned public
 * key. Returns everything an ISSUER caller needs to also build a signer
 * without re-doing the unlock (see {@link openIssuer}). Fail-closed: throws
 * when custody cannot be unlocked or no default operator identity exists. The
 * caller retains custody through final persistence, then scrubs `masterKey`
 * and awaits `masterWriteBarrier` release.
 */
export async function openVerifier(opts: {
  passphrase?: string;
  recoveryKey?: string;
  fortressPath?: string;
  /** Noun phrase describing the calling operation, used ONLY in the
   * no-default-identity error message (e.g. "license issuance"). Defaults to
   * the generic "this operation" (see the A4 fix note above). */
  operationLabel?: string;
}): Promise<{
  issuerId: string;
  issuerPublicKey: Uint8Array;
  masterKey: Uint8Array;
  masterWriteBarrier: CliMasterKeySession["masterWriteBarrier"];
  storage: StorageBackend;
  /** Encrypted issuer private key (for the signer); never key material in the clear. */
  encryptedPrivateKey: EncryptedPayload;
  /** The purpose-derived key that decrypts the issuer key transiently in sign(). */
  identityEncryptionKey: Uint8Array;
}> {
  if (!opts.passphrase && !opts.recoveryKey) {
    throw new Error(
      "an unlocked operator identity is required: set SANCTUARY_PASSPHRASE, " +
      "--passphrase, or SANCTUARY_RECOVERY_KEY (this verb never prompts the " +
      "macOS keychain in a headless session)",
    );
  }
  if (opts.fortressPath) {
    process.env.SANCTUARY_STORAGE_PATH = opts.fortressPath;
  }
  const config = await loadConfig();
  await mkdir(config.storage_path, { recursive: true, mode: 0o700 });
  const stateStoragePath = join(config.storage_path, "state");
  const storage = new FilesystemStorage(stateStoragePath);

  const session = await resolveCliMasterKey(storage, {
    ...(opts.passphrase !== undefined ? { passphrase: opts.passphrase } : {}),
    ...(opts.recoveryKey !== undefined ? { recoveryKey: opts.recoveryKey } : {}),
    storagePathHint: config.storage_path,
  });
  const masterKey = session.masterKey;
  // The caller retains this session through its final operation and pending writes, then awaits release on every exit.
  return await transferCliMasterKeySession(session, async () => {

    const operationLabel = opts.operationLabel ?? "this operation";
    const identityManager = new IdentityManager(storage, masterKey);
    const loadResult = await identityManager.load();
    if (loadResult.loaded === 0) {
      throw new Error(
        loadResult.total > 0
          ? "operator identity files found but none could be decrypted (wrong passphrase?)"
          : `no operator identity in this fortress: ${operationLabel} requires a ` +
          "default operator identity (run `sanctuary identity create`, or " +
          "re-run `sanctuary init` without --no-identity)",
      );
    }
    const identity = identityManager.getDefault();
    if (!identity?.encrypted_private_key || !identity.public_key) {
      throw new Error("no default operator identity is set in this fortress");
    }

    const identityEncryptionKey = derivePurposeKey(masterKey, "identity-encryption");
    const issuerPublicKey = decodePublicKey(identity.public_key);
    if (issuerPublicKey === null) {
      throw new Error("default operator identity public key is malformed");
    }

    return {
      masterWriteBarrier: session.masterWriteBarrier,
      issuerId: identity.identity_id,
      issuerPublicKey,
      masterKey,
      storage,
      encryptedPrivateKey: identity.encrypted_private_key,
      identityEncryptionKey,
    };

  });
}

/**
 * Open the fortress and bind a signer to the default operator identity.
 * Shares the unlock and key validation performed by {@link openVerifier}.
 * Fail-closed as `openVerifier`; the caller retains custody through final
 * persistence, then scrubs `masterKey` and awaits `masterWriteBarrier` release.
 */
export async function openIssuer(opts: {
  passphrase?: string;
  recoveryKey?: string;
  fortressPath?: string;
  /** See {@link openVerifier}'s `operationLabel` (the A4 fix). */
  operationLabel?: string;
}): Promise<{
  sign: (message: Uint8Array) => Uint8Array;
  issuerId: string;
  issuerPublicKey: Uint8Array;
  masterKey: Uint8Array;
  masterWriteBarrier: CliMasterKeySession["masterWriteBarrier"];
  storage: StorageBackend;
}> {
  const v = await openVerifier(opts);
  const signer: (message: Uint8Array) => Uint8Array = (message: Uint8Array): Uint8Array =>
    // core/identity.sign decrypts the private key transiently and zeroes it in
    // a finally (NEVER #6). We return the raw 64-byte signature; the caller
    // base64url-encodes it. No key material is exposed here.
    sign(message, v.encryptedPrivateKey, v.identityEncryptionKey);
  return {
    sign: signer,
    issuerId: v.issuerId,
    issuerPublicKey: v.issuerPublicKey,
    masterKey: v.masterKey,
    masterWriteBarrier: v.masterWriteBarrier,
    storage: v.storage,
  };
}

function decodePublicKey(b64: string): Uint8Array | null {
  try {
    const key = Buffer.from(
      b64.replace(/-/g, "+").replace(/_/g, "/"),
      "base64",
    );
    return key.length === ED25519_PUBLIC_KEY_BYTES ? new Uint8Array(key) : null;
  } catch {
    return null;
  }
}
