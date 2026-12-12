// fail-before-exempt: refactor: Wave 4A burn down frozen TypeScript test diagnostics
/**
 * Master-custody envelope tests (sovereign-custody build, 2026-06-12).
 *
 * The incident class under regression here: a fortress whose printed
 * recovery key was a PARALLEL master that unlocked nothing live (two
 * disjoint master-establishment paths, F1/F2 of the adversarial review).
 * The envelope stores ONE master per fortress, only as wraps; every test
 * here closes one leg of that incident.
 */
import { afterEach, describe, it, expect } from "vitest";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { MemoryStorage } from "../../src/storage/memory.js";
import {
  establishMaster,
  unwrapMaster,
  wrapMasterWithPassphrase,
  wrapMasterWithRecoveryKey,
  wrapMasterWithKeychainKey,
  writeCustodyEnvelope,
  writeCustodyEnvelopeBytes,
  readCustodyEnvelope,
  mintRecoveryWrap,
  verifyRecoveryWrapByReentry,
  verifyEnvelopeMac,
  enforceCustodyFloor,
  unlockExistingMasterReadOnly, liveCustodyPairAuthenticates,
  countVerifiedWraps,
  checkCastlePinCustody,
  CustodyUnlockError,
  CustodyCredentialMissingError,
  CustodyMigrationRefusedError,
  CustodyEnvelopeIntegrityError,
  CustodySnapshotChangedError,
  OrphanedFortressStateError,
  CustodyFloorError,
  CUSTODY_ENVELOPE_KEY, CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY,
  CUSTODY_SENTINEL_KEY, CUSTODY_ENVELOPE_COMMIT_JOURNAL_QUARANTINE_PREFIX,
  CUSTODY_ENVELOPE_COMMIT_JOURNAL_QUARANTINE_RETAINED_PER_SLOT, type CustodyEnvelope,
} from "../../src/core/master-custody.js";
import {
  deriveMasterKey,
  derivePurposeKey,
} from "../../src/core/key-derivation.js";
import { generateRandomKey } from "../../src/core/random.js";
import { hashToString } from "../../src/core/hashing.js";
import { encrypt, decrypt } from "../../src/core/encryption.js";
import {
  toBase64url, fromBase64url,
  stringToBytes,
  bytesToString,
} from "../../src/core/encoding.js";
import { createCustodySessionTracker } from "../helpers/custody-sessions.js";
const custodySessions = createCustodySessionTracker();
afterEach(() => custodySessions.release());

describe("read-only custody sentinel", () => {
  async function seeded(): Promise<MemoryStorage> {
    const storage = new MemoryStorage();
    const result = custodySessions.track(await establishMaster({
      storage,
      passphrase: "sentinel-read-only-passphrase",
      firstRun: { installMode: "headless", mintRecoveryKey: false },
    }));
    result.masterKey.fill(0);
    return storage;
  }

  it("refuses read-only unlock when the custody sentinel was deleted", async () => {
    const storage = await seeded();
    await storage.delete("_meta", CUSTODY_SENTINEL_KEY);
    await expect(unlockExistingMasterReadOnly(storage, {
      passphrase: "sentinel-read-only-passphrase",
    })).rejects.toBeInstanceOf(CustodyEnvelopeIntegrityError);
  });

  it("refuses read-only unlock when the custody sentinel was tampered", async () => {
    const storage = await seeded();
    await storage.write(
      "_meta",
      CUSTODY_SENTINEL_KEY,
      stringToBytes('{"v":1,"alg":"aes-256-gcm","iv":"bad","ct":"bad"}'),
    );
    await expect(unlockExistingMasterReadOnly(storage, {
      passphrase: "sentinel-read-only-passphrase",
    })).rejects.toBeInstanceOf(CustodyEnvelopeIntegrityError);
  });
});

function b64(bytes: Uint8Array): string {
  return toBase64url(bytes);
}

describe("custody wraps", () => {
  it("passphrase wrap round-trips the master and fails closed on a wrong passphrase", async () => {
    const master = generateRandomKey();
    const wrap = await wrapMasterWithPassphrase(master, "correct horse");
    const envelope: CustodyEnvelope = {
      v: 1,
      install_mode: "interactive",
      wraps: [wrap],
      created_at: new Date().toISOString(),
      mac: "", // unwrap tests bypass establishMaster; MAC checked there
    };

    const unwrapped = await unwrapMaster(envelope, { passphrase: "correct horse" });
    expect(b64(unwrapped)).toBe(b64(master));

    await expect(
      unwrapMaster(envelope, { passphrase: "wrong horse" })
    ).rejects.toThrow(CustodyUnlockError);
  });

  it("recovery-key wrap round-trips and is NOT the master itself", async () => {
    const master = generateRandomKey();
    const recoveryKey = generateRandomKey();
    const wrap = wrapMasterWithRecoveryKey(master, recoveryKey);
    const envelope: CustodyEnvelope = {
      v: 1,
      install_mode: "interactive",
      wraps: [wrap],
      created_at: new Date().toISOString(),
      mac: "", // unwrap tests bypass establishMaster; MAC checked there
    };

    const unwrapped = await unwrapMaster(envelope, { recoveryKey });
    expect(b64(unwrapped)).toBe(b64(master));
    // The recovery key is a wrap of the master, never a parallel master.
    expect(b64(recoveryKey)).not.toBe(b64(master));

    await expect(
      unwrapMaster(envelope, { recoveryKey: generateRandomKey() })
    ).rejects.toThrow(CustodyUnlockError);
  });

  it("keychain wrap round-trips", async () => {
    const master = generateRandomKey();
    const custodyKey = generateRandomKey();
    const wrap = wrapMasterWithKeychainKey(master, custodyKey);
    const envelope: CustodyEnvelope = {
      v: 1,
      install_mode: "interactive",
      wraps: [wrap],
      created_at: new Date().toISOString(),
      mac: "", // unwrap tests bypass establishMaster; MAC checked there
    };
    const unwrapped = await unwrapMaster(envelope, { keychainKey: custodyKey });
    expect(b64(unwrapped)).toBe(b64(master));
  });

  it("error messages never contain key material", async () => {
    const master = generateRandomKey();
    const recoveryKey = generateRandomKey();
    const wrap = wrapMasterWithRecoveryKey(master, recoveryKey);
    const envelope: CustodyEnvelope = {
      v: 1,
      install_mode: "interactive",
      wraps: [wrap],
      created_at: new Date().toISOString(),
      mac: "", // unwrap tests bypass establishMaster; MAC checked there
    };
    const wrongKey = generateRandomKey();
    try {
      await unwrapMaster(envelope, { recoveryKey: wrongKey });
      expect.unreachable();
    } catch (err) {
      const msg = (err as Error).message;
      expect(msg).not.toContain(b64(master));
      expect(msg).not.toContain(b64(recoveryKey));
      expect(msg).not.toContain(b64(wrongKey));
    }
  });
});

describe("establishMaster — first run", () => {
  it("passphrase first run mints a recovery key that unlocks the SAME master (incident regression)", async () => {
    const storage = new MemoryStorage();
    const first = custodySessions.track(await establishMaster({
      storage,
      passphrase: "fortress-passphrase",
      firstRun: { installMode: "stdio-server", mintRecoveryKey: true },
    }));
    expect(first.origin).toBe("first-run");
    expect(first.mintedRecoveryKey).toBeDefined();

    // The printed recovery key reconstructs the one true master — exactly
    // what failed in the 2026-06-12 drill.
    const viaRecovery = custodySessions.track(await establishMaster({
      storage,
      recoveryKey: first.mintedRecoveryKey!,
    }));
    expect(b64(viaRecovery.masterKey)).toBe(b64(first.masterKey));

    // And the passphrase unlocks the same master too.
    const viaPassphrase = custodySessions.track(await establishMaster({
      storage,
      passphrase: "fortress-passphrase",
    }));
    expect(b64(viaPassphrase.masterKey)).toBe(b64(first.masterKey));
    expect(viaPassphrase.origin).toBe("envelope");
  });

  it("the master is never stored bare and key-params is not written for new fortresses", async () => {
    const storage = new MemoryStorage();
    const result = custodySessions.track(await establishMaster({
      storage,
      passphrase: "fortress-passphrase",
      firstRun: { installMode: "headless", mintRecoveryKey: false },
    }));
    const envelopeRaw = await storage.read("_meta", CUSTODY_ENVELOPE_KEY);
    expect(envelopeRaw).not.toBeNull();
    expect(bytesToString(envelopeRaw!)).not.toContain(b64(result.masterKey));
    expect(await storage.read("_meta", "key-params")).toBeNull();
    expect(await storage.read("_meta", "recovery-key-hash")).toBeNull();
  });

  it("scrubs decoded recovery and unwrapped master bytes when the post-unlock snapshot read throws", async () => {
    const storage = new MemoryStorage();
    const first = custodySessions.track(await establishMaster({
      storage,
      passphrase: "snapshot-failure-passphrase",
      firstRun: { installMode: "headless", mintRecoveryKey: true },
    }));
    const recoveryKey = first.mintedRecoveryKey!;
    first.masterKey.fill(0);

    const originalRead = storage.read.bind(storage);
    let envelopeReads = 0;
    storage.read = async (namespace, key) => {
      if (namespace === "_meta" && key === CUSTODY_ENVELOPE_KEY) {
        envelopeReads++;
        if (envelopeReads === 2) {
          throw new Error("injected post-unlock snapshot read failure");
        }
      }
      return originalRead(namespace, key);
    };
    const observed = new Map<string, Uint8Array[]>();

    await expect(establishMaster({
      storage,
      recoveryKey,
      __testObserveSecretBuffer: (label, buffer) => {
        const buffers = observed.get(label) ?? [];
        buffers.push(buffer);
        observed.set(label, buffers);
      },
    })).rejects.toThrow("injected post-unlock snapshot read failure");

    expect([...observed.keys()]).toEqual(expect.arrayContaining([
      "recovery-key",
      "master",
    ]));
    for (const buffers of observed.values()) {
      for (const buffer of buffers) {
        expect([...buffer].every((byte) => byte === 0)).toBe(true);
      }
    }
  });

  it("scrubs generated master and recovery bytes when first-run envelope persistence throws", async () => {
    const storage = new MemoryStorage();
    const originalWrite = storage.write.bind(storage);
    storage.write = async (namespace, key, value) => {
      if (namespace === "_meta" && key === CUSTODY_ENVELOPE_KEY) {
        throw new Error("injected first-run envelope write failure");
      }
      return originalWrite(namespace, key, value);
    };
    const observed = new Map<string, Uint8Array[]>();

    await expect(establishMaster({
      storage,
      passphrase: "first-run-write-failure-passphrase",
      firstRun: { installMode: "headless", mintRecoveryKey: true },
      __testObserveSecretBuffer: (label, buffer) => {
        const buffers = observed.get(label) ?? [];
        buffers.push(buffer);
        observed.set(label, buffers);
      },
    })).rejects.toThrow("injected first-run envelope write failure");

    expect([...observed.keys()]).toEqual(expect.arrayContaining([
      "master",
      "recovery-key",
    ]));
    for (const buffers of observed.values()) {
      for (const buffer of buffers) {
        expect([...buffer].every((byte) => byte === 0)).toBe(true);
      }
    }
  });

  it("refuses a first run over orphaned existing data (codex H1: no split-state)", async () => {
    const storage = new MemoryStorage();
    // A fortress with data but no envelope and no legacy markers — e.g.
    // someone deleted _meta/custody-envelope.
    await storage.write(
      "_identities",
      "orphan",
      stringToBytes(JSON.stringify({ some: "ciphertext" }))
    );
    await expect(
      establishMaster({
        storage,
        passphrase: "any",
        firstRun: { installMode: "stdio-server", mintRecoveryKey: true },
      })
    ).rejects.toThrow(OrphanedFortressStateError);
    // Nothing was created over the orphaned state.
    expect(await storage.read("_meta", CUSTODY_ENVELOPE_KEY)).toBeNull();
  });

  it("refuses a first run when nothing enrollable exists (no silent custody)", async () => {
    const storage = new MemoryStorage();
    await expect(
      establishMaster({
        storage,
        firstRun: { installMode: "headless", mintRecoveryKey: false },
      })
    ).rejects.toThrow(/refusing to invent a custody secret/i);
  });

  it("refuses first runs entirely when the caller did not opt in", async () => {
    const storage = new MemoryStorage();
    await expect(
      establishMaster({ storage, passphrase: "anything" })
    ).rejects.toThrow(CustodyCredentialMissingError);
  });
});

describe("establishMaster — legacy migration", () => {
  async function seedLegacyPassphraseFortress(
    storage: MemoryStorage,
    passphrase: string
  ): Promise<Uint8Array> {
    const { key: master, params } = await deriveMasterKey(passphrase);
    await storage.write(
      "_meta",
      "key-params",
      stringToBytes(JSON.stringify(params))
    );
    // One encrypted identity = the migration evidence.
    const idKey = derivePurposeKey(master, "identity-encryption");
    const payload = encrypt(stringToBytes('{"identity_id":"seed"}'), idKey);
    await storage.write(
      "_identities",
      "seed",
      stringToBytes(JSON.stringify(payload))
    );
    return master;
  }

  it("migrates a legacy passphrase fortress in place: same master, zero data loss, idempotent", async () => {
    const storage = new MemoryStorage();
    const legacyMaster = await seedLegacyPassphraseFortress(storage, "legacy-pass");

    const migrated = custodySessions.track(await establishMaster({ storage, passphrase: "legacy-pass" }));
    expect(migrated.origin).toBe("migrated-passphrase");
    // Same master — no data was re-encrypted, nothing is lost.
    expect(b64(migrated.masterKey)).toBe(b64(legacyMaster));

    // The seeded identity still decrypts under the migrated master.
    const idKey = derivePurposeKey(migrated.masterKey, "identity-encryption");
    const raw = await storage.read("_identities", "seed");
    const decrypted = decrypt(JSON.parse(bytesToString(raw!)), idKey);
    expect(bytesToString(decrypted)).toContain("seed");

    // Legacy markers are KEPT (no un-unlockable window) and the envelope
    // now short-circuits: second unlock comes from the envelope.
    expect(await storage.read("_meta", "key-params")).not.toBeNull();
    const second = custodySessions.track(await establishMaster({ storage, passphrase: "legacy-pass" }));
    expect(second.origin).toBe("envelope");
    expect(b64(second.masterKey)).toBe(b64(legacyMaster));
    if (!second.envelope) throw new Error("Expected custody envelope after migration");
    expect(second.envelope.install_mode).toBe("legacy-migrated");
  });

  it("REFUSES migration when the supplied passphrase contradicts existing data (never locks in a wrong master)", async () => {
    const storage = new MemoryStorage();
    await seedLegacyPassphraseFortress(storage, "right-pass");

    await expect(
      establishMaster({ storage, passphrase: "wrong-pass" })
    ).rejects.toThrow(CustodyMigrationRefusedError);

    // The fortress stays pure-legacy: no envelope captured a wrong master,
    // so the right passphrase still works.
    expect(await readCustodyEnvelope(storage)).toBeNull();
    const recovered = custodySessions.track(await establishMaster({ storage, passphrase: "right-pass" }));
    expect(recovered.origin).toBe("migrated-passphrase");
  });

  it("DEFERS migration when data exists that the evidence probe cannot verify (codex H3)", async () => {
    const storage = new MemoryStorage();
    // Legacy fortress: key-params + data in a namespace the probe cannot
    // evidence-check (no identities/reputation/audit/sentinel).
    const { params } = await deriveMasterKey("any-pass");
    await storage.write(
      "_meta",
      "key-params",
      stringToBytes(JSON.stringify(params))
    );
    await storage.write(
      "user-data",
      "entry",
      stringToBytes(JSON.stringify({ opaque: "blob" }))
    );

    // Even a wrong passphrase must NOT get captured into an envelope here.
    const result = custodySessions.track(await establishMaster({ storage, passphrase: "any-pass" }));
    expect(result.origin).toBe("legacy-deferred");
    expect(result.envelope).toBeNull();
    expect(await storage.read("_meta", CUSTODY_ENVELOPE_KEY)).toBeNull();
  });

  it("migrates a legacy passphrase fortress with ONLY markers (empty, nothing to lose)", async () => {
    const storage = new MemoryStorage();
    const { params } = await deriveMasterKey("fresh-pass");
    await storage.write(
      "_meta",
      "key-params",
      stringToBytes(JSON.stringify(params))
    );
    const result = custodySessions.track(await establishMaster({ storage, passphrase: "fresh-pass" }));
    expect(result.origin).toBe("migrated-passphrase");
    expect(result.envelope).not.toBeNull();
  });

  it("migrates a legacy recovery-key fortress (key IS the master) after hash verification", async () => {
    const storage = new MemoryStorage();
    const legacyMaster = generateRandomKey();
    await storage.write(
      "_meta",
      "recovery-key-hash",
      stringToBytes(hashToString(legacyMaster))
    );

    const migrated = custodySessions.track(await establishMaster({
      storage,
      recoveryKey: b64(legacyMaster),
    }));
    expect(migrated.origin).toBe("migrated-recovery-key");
    expect(b64(migrated.masterKey)).toBe(b64(legacyMaster));

    const second = custodySessions.track(await establishMaster({
      storage,
      recoveryKey: b64(legacyMaster),
    }));
    expect(second.origin).toBe("envelope");
  });

  it("rejects a wrong legacy recovery key (hash mismatch, constant-time)", async () => {
    const storage = new MemoryStorage();
    await storage.write(
      "_meta",
      "recovery-key-hash",
      stringToBytes(hashToString(generateRandomKey()))
    );
    await expect(
      establishMaster({ storage, recoveryKey: b64(generateRandomKey()) })
    ).rejects.toThrow(/does not match|incorrect/i);
  });

  it("fails closed when a passphrase is supplied against a recovery-key-custody fortress", async () => {
    const storage = new MemoryStorage();
    await storage.write(
      "_meta",
      "recovery-key-hash",
      stringToBytes(hashToString(generateRandomKey()))
    );
    await expect(
      establishMaster({
        storage,
        passphrase: "any",
        firstRun: { installMode: "headless", mintRecoveryKey: false },
      })
    ).rejects.toThrow(/recovery-key custody/i);
    // Crucially: no new master was derived over the existing data.
    expect(await readCustodyEnvelope(storage)).toBeNull();
  });

  it("dual-path fortress (both legacy markers): the passphrase branch wins when data lives under it", async () => {
    const storage = new MemoryStorage();
    const passphraseMaster = await seedLegacyPassphraseFortress(storage, "live-pass");
    // The stale init-time marker from the OTHER path (the incident shape).
    const orphanMaster = generateRandomKey();
    await storage.write(
      "_meta",
      "recovery-key-hash",
      stringToBytes(hashToString(orphanMaster))
    );

    const migrated = custodySessions.track(await establishMaster({ storage, passphrase: "live-pass" }));
    expect(b64(migrated.masterKey)).toBe(b64(passphraseMaster));

    // The orphaned init-time recovery key cannot capture the fortress: its
    // hash verifies but the data evidence contradicts it. Model the
    // PRE-migration dual fortress (copy legacy markers + data only — no
    // envelope, no sentinel).
    const fresh = new MemoryStorage();
    for (const key of ["key-params", "recovery-key-hash"]) {
      const v = await storage.read("_meta", key);
      if (v) await fresh.write("_meta", key, v);
    }
    for (const entry of await storage.list("_identities")) {
      const v = await storage.read("_identities", entry.key);
      if (v) await fresh.write("_identities", entry.key, v);
    }
    await expect(
      establishMaster({ storage: fresh, recoveryKey: b64(orphanMaster) })
    ).rejects.toThrow(CustodyMigrationRefusedError);
  });
});

describe("two-factor custody floor", () => {
  /**
   * Build a MAC'd envelope with `verifiedTypes` distinct verified factor
   * types (recovery-key first, then keychain) plus one unverified recovery
   * wrap, under a caller-visible master.
   */
  async function envelopeWith(
    storage: MemoryStorage,
    installMode: CustodyEnvelope["install_mode"],
    verifiedTypes: number,
    master: Uint8Array = generateRandomKey()
  ): Promise<Uint8Array> {
    const wraps = [
      wrapMasterWithRecoveryKey(master, generateRandomKey(), {
        verified: verifiedTypes >= 1,
      }),
      wrapMasterWithKeychainKey(master, generateRandomKey(), {
        verified: verifiedTypes >= 2,
      }),
    ];
    await writeCustodyEnvelope(
      storage,
      {
        v: 1,
        install_mode: installMode,
        wraps,
        created_at: new Date().toISOString(),
      },
      master
    );
    return master;
  }

  it("passes for pre-envelope legacy fortresses (compat)", async () => {
    const storage = new MemoryStorage();
    await expect(
      enforceCustodyFloor(storage, "test", generateRandomKey())
    ).resolves.toBeUndefined();
  });

  it("REFUSES an interactive install below 2 verified factor types", async () => {
    const storage = new MemoryStorage();
    const master = await envelopeWith(storage, "interactive", 1);
    await expect(
      enforceCustodyFloor(storage, "identity_create", master)
    ).rejects.toThrow(CustodyFloorError);
  });

  it("passes an interactive install at 2 verified factor types", async () => {
    const storage = new MemoryStorage();
    const master = await envelopeWith(storage, "interactive", 2);
    await expect(
      enforceCustodyFloor(storage, "test", master)
    ).resolves.toBeUndefined();
  });

  it("unverified wraps do not count toward the floor", async () => {
    const storage = new MemoryStorage();
    const master = await envelopeWith(storage, "interactive", 0);
    await expect(enforceCustodyFloor(storage, "test", master)).rejects.toThrow(
      CustodyFloorError
    );
  });

  it("duplicated wraps of ONE factor type do not satisfy the floor (codex M1)", async () => {
    const storage = new MemoryStorage();
    const master = generateRandomKey();
    await writeCustodyEnvelope(
      storage,
      {
        v: 1,
        install_mode: "interactive",
        wraps: [
          wrapMasterWithRecoveryKey(master, generateRandomKey(), { verified: true }),
          wrapMasterWithRecoveryKey(master, generateRandomKey(), { verified: true }),
        ],
        created_at: new Date().toISOString(),
      },
      master
    );
    await expect(enforceCustodyFloor(storage, "test", master)).rejects.toThrow(
      CustodyFloorError
    );
  });

  it("passes audited degraded install modes (headless / stdio-server / legacy-migrated)", async () => {
    for (const mode of ["headless", "stdio-server", "legacy-migrated"] as const) {
      const storage = new MemoryStorage();
      const master = await envelopeWith(storage, mode, 0);
      await expect(
        enforceCustodyFloor(storage, "test", master)
      ).resolves.toBeUndefined();
    }
  });

  it("a TAMPERED install_mode is detected and fails closed (codex H2)", async () => {
    const storage = new MemoryStorage();
    const master = await envelopeWith(storage, "interactive", 0);

    // Attacker with bare write access flips install_mode to a degraded
    // (floor-exempt) mode without knowing the master.
    const raw = await storage.read("_meta", CUSTODY_ENVELOPE_KEY);
    const tampered = JSON.parse(bytesToString(raw!));
    tampered.install_mode = "headless";
    await storage.write(
      "_meta",
      CUSTODY_ENVELOPE_KEY,
      stringToBytes(JSON.stringify(tampered))
    );

    await expect(enforceCustodyFloor(storage, "test", master)).rejects.toThrow(
      CustodyEnvelopeIntegrityError
    );
  });

  it("a TAMPERED verified flag is detected and fails closed (codex H2)", async () => {
    const storage = new MemoryStorage();
    const master = await envelopeWith(storage, "interactive", 0);

    const raw = await storage.read("_meta", CUSTODY_ENVELOPE_KEY);
    const tampered = JSON.parse(bytesToString(raw!));
    for (const w of tampered.wraps) w.verified = true;
    await storage.write(
      "_meta",
      CUSTODY_ENVELOPE_KEY,
      stringToBytes(JSON.stringify(tampered))
    );

    await expect(enforceCustodyFloor(storage, "test", master)).rejects.toThrow(
      CustodyEnvelopeIntegrityError
    );
  });

  it("establishMaster refuses a tampered envelope at unlock (codex H2)", async () => {
    const storage = new MemoryStorage();
    const first = custodySessions.track(await establishMaster({
      storage,
      passphrase: "pass",
      firstRun: { installMode: "headless", mintRecoveryKey: false },
    }));
    const raw = await storage.read("_meta", CUSTODY_ENVELOPE_KEY);
    const tampered = JSON.parse(bytesToString(raw!));
    tampered.install_mode = "interactive";
    await storage.write(
      "_meta",
      CUSTODY_ENVELOPE_KEY,
      stringToBytes(JSON.stringify(tampered))
    );
    await expect(
      establishMaster({ storage, passphrase: "pass" })
    ).rejects.toThrow(CustodyEnvelopeIntegrityError);
    expect(first.masterKey.length).toBe(32);
  });

  it("IdentityManager.saveNew enforces the floor in the core (F6: not bypassable by SDK paths)", async () => {
    const storage = new MemoryStorage();
    const master = await envelopeWith(storage, "interactive", 1);

    const { IdentityManager } = await import("../../src/cognitive/tools.js");
    const { createIdentity } = await import("../../src/core/identity.js");
    const mgr = new IdentityManager(storage, master);
    const { storedIdentity } = createIdentity(
      "blocked",
      derivePurposeKey(master, "identity-encryption"),
      "passphrase"
    );
    await expect(mgr.saveNew(storedIdentity)).rejects.toThrow(CustodyFloorError);
  });

  it("DIRECT IdentityManager.save() of a NEW identity also hits the floor (codex round-2: sanctuary_bootstrap path)", async () => {
    const storage = new MemoryStorage();
    const master = await envelopeWith(storage, "interactive", 1);

    const { IdentityManager } = await import("../../src/cognitive/tools.js");
    const { createIdentity } = await import("../../src/core/identity.js");
    const mgr = new IdentityManager(storage, master);
    const { storedIdentity } = createIdentity(
      "blocked-direct",
      derivePurposeKey(master, "identity-encryption"),
      "passphrase"
    );
    await expect(mgr.save(storedIdentity)).rejects.toThrow(CustodyFloorError);
  });

  it("UPDATING an already-loaded identity is not creation and stays un-gated", async () => {
    const storage = new MemoryStorage();
    const master = await envelopeWith(storage, "headless", 1);

    const { IdentityManager } = await import("../../src/cognitive/tools.js");
    const { createIdentity } = await import("../../src/core/identity.js");
    const mgr = new IdentityManager(storage, master);
    const { storedIdentity } = createIdentity(
      "rotatable",
      derivePurposeKey(master, "identity-encryption"),
      "passphrase"
    );
    await mgr.save(storedIdentity); // headless mode: creation allowed, audited

    // Demote the fortress to a state where CREATION would be refused…
    const raw = await storage.read("_meta", CUSTODY_ENVELOPE_KEY);
    const envelope = JSON.parse(bytesToString(raw!));
    envelope.install_mode = "interactive";
    const { writeCustodyEnvelope: rewrite } = await import(
      "../../src/core/master-custody.js"
    );
    await rewrite(storage, envelope, master);

    // …an UPDATE of the existing identity still goes through.
    await expect(mgr.save(storedIdentity)).resolves.toBeUndefined();
  });

  it("floor fails closed when the envelope is missing but the sentinel remains (codex round-2 H2)", async () => {
    const storage = new MemoryStorage();
    const master = await envelopeWith(storage, "interactive", 0);
    await storage.delete("_meta", CUSTODY_ENVELOPE_KEY, false);
    await expect(enforceCustodyFloor(storage, "test", master)).rejects.toThrow(
      CustodyEnvelopeIntegrityError
    );
  });

  it("establishMaster refuses the legacy-downgrade path when the sentinel remains (codex round-2)", async () => {
    const storage = new MemoryStorage();
    // Migrated fortress: legacy markers + envelope + sentinel.
    const { params } = await deriveMasterKey("legacy-pass");
    await storage.write(
      "_meta",
      "key-params",
      stringToBytes(JSON.stringify(params))
    );
    const migrated = custodySessions.track(await establishMaster({ storage, passphrase: "legacy-pass" }));
    expect(migrated.origin).toBe("migrated-passphrase");

    // Attacker deletes the envelope; legacy markers remain. Re-migration
    // must NOT mint fresh one-wrap custody — the sentinel says no.
    await storage.delete("_meta", CUSTODY_ENVELOPE_KEY, false);
    await expect(
      establishMaster({ storage, passphrase: "legacy-pass" })
    ).rejects.toThrow(CustodyEnvelopeIntegrityError);
  });

  it("ReputationStore.importBundle enforces the floor in the core", async () => {
    const storage = new MemoryStorage();
    const master = await envelopeWith(storage, "interactive", 1);

    const { ReputationStore } = await import(
      "../../src/reputation/reputation-store.js"
    );
    const store = new ReputationStore(storage, master);
    await expect(
      store.importBundle(
        { version: "1.0", exported_at: "", subject_did: "did:x", attestations: [] } as never,
        false,
        new Map()
      )
    ).rejects.toThrow(CustodyFloorError);
  });
});

describe("recovery wrap lifecycle", () => {
  it("mintRecoveryWrap adds a wrap of the live master; re-entry verification proves end-to-end unlock", async () => {
    const storage = new MemoryStorage();
    const established = custodySessions.track(await establishMaster({
      storage,
      passphrase: "pass",
      firstRun: { installMode: "interactive", mintRecoveryKey: false },
    }));

    if (!established.envelope) throw new Error("Expected established custody envelope");
    const minted = await mintRecoveryWrap(
      storage,
      established.envelope,
      established.masterKey
    );
    expect(
      minted.envelope.wraps.find((w) => w.type === "recovery-key")?.verified
    ).toBe(false);

    // Wrong re-entry fails and does NOT mark verified.
    await expect(
      verifyRecoveryWrapByReentry(storage, minted.envelope, b64(generateRandomKey()))
    ).rejects.toThrow(CustodyUnlockError);

    // Correct re-entry unwraps the master and marks the wrap verified.
    const verified = await verifyRecoveryWrapByReentry(
      storage,
      minted.envelope,
      minted.recoveryKey
    );
    expect(
      verified.wraps.find((w) => w.type === "recovery-key")?.verified
    ).toBe(true);
    expect(countVerifiedWraps(verified)).toBe(2);

    // The minted key unlocks the same master.
    const viaRecovery = custodySessions.track(await establishMaster({
      storage,
      recoveryKey: minted.recoveryKey,
    }));
    expect(b64(viaRecovery.masterKey)).toBe(b64(established.masterKey));
  });

  it("re-entry marks ONLY the wrap the entered key decrypts (codex M1)", async () => {
    const storage = new MemoryStorage();
    const established = custodySessions.track(await establishMaster({
      storage,
      passphrase: "pass",
      firstRun: { installMode: "interactive", mintRecoveryKey: false },
    }));
    expect(established.envelope).not.toBeNull();
    const firstMint = await mintRecoveryWrap(
      storage,
      established.envelope!,
      established.masterKey
    );
    const secondMint = await mintRecoveryWrap(
      storage,
      firstMint.envelope,
      established.masterKey
    );

    const verified = await verifyRecoveryWrapByReentry(
      storage,
      secondMint.envelope,
      secondMint.recoveryKey
    );
    const recoveryWraps = verified.wraps.filter((w) => w.type === "recovery-key");
    expect(recoveryWraps).toHaveLength(2);
    expect(recoveryWraps.filter((w) => w.verified)).toHaveLength(1);
    // And the envelope MAC still verifies under the master after the update.
    verifyEnvelopeMac(verified, established.masterKey);
  });
});

describe("envelope persistence safety", () => {
  it("a malformed envelope fails closed (never regenerates custody state)", async () => {
    const storage = new MemoryStorage();
    await storage.write("_meta", CUSTODY_ENVELOPE_KEY, stringToBytes("{not json"));
    await expect(readCustodyEnvelope(storage)).rejects.toThrow(/unreadable/i);
    await expect(
      establishMaster({
        storage,
        passphrase: "x",
        firstRun: { installMode: "headless", mintRecoveryKey: false },
      })
    ).rejects.toThrow(/unreadable/i);
  });

  it("an unsupported envelope version fails closed", async () => {
    const storage = new MemoryStorage();
    await storage.write(
      "_meta",
      CUSTODY_ENVELOPE_KEY,
      stringToBytes(JSON.stringify({ v: 99, wraps: [] }))
    );
    await expect(readCustodyEnvelope(storage)).rejects.toThrow(/unsupported/i);
  });
});

describe("checkCastlePinCustody", () => {
  it("reports ok / mismatch / absent", async () => {
    const dir = await mkdtemp(join(tmpdir(), "sanctuary-pin-custody-"));
    try {
      const master = generateRandomKey();
      expect(await checkCastlePinCustody(dir, master)).toBe("absent");

      const seed = generateRandomKey();
      await writeFile(
        join(dir, "castle-pinned-privkey.enc"),
        JSON.stringify(encrypt(seed, master)),
        { mode: 0o600 }
      );
      expect(await checkCastlePinCustody(dir, master)).toBe("ok");
      expect(await checkCastlePinCustody(dir, generateRandomKey())).toBe(
        "mismatch"
      );
    } finally {
      await rm(dir, { recursive: true, force: true });
    }
  });
});

describe("custody-pair commit schedule", () => {
  const SNAPSHOT_CHANGED_MESSAGE =
    "Sanctuary: custody state changed while it was being unlocked. Retry after the concurrent custody operation completes.";
  // Must match the unexported CUSTODY_SENTINEL_PLAINTEXT in master-custody.ts:
  // the test mints a structurally valid sentinel under a different master so the
  // refusal proves the writer's-master authentication check, not JSON parsing.
  const TEST_CUSTODY_SENTINEL_PLAINTEXT = "sanctuary-custody-sentinel-v1";
  // 2 = the conventional JSON pretty-print width used only to produce a byte
  // string whose parsed envelope content is identical while its bytes differ.
  const JSON_PRETTY_PRINT_SPACES = 2;
  const REPLAY_SENTINEL_WRITE_COUNT = 1;
  // The retry hook targets the accepted publish: one replay sentinel write,
  // then one publish sentinel write after the continue decision.
  const ACCEPTED_PUBLISH_SENTINEL_WRITE_COUNT = REPLAY_SENTINEL_WRITE_COUNT + 1;

  async function leavePendingCustodyPair(args: {
    storage: MemoryStorage;
    passphrase: string;
    failTarget: typeof CUSTODY_ENVELOPE_KEY | typeof CUSTODY_SENTINEL_KEY;
    envelope?: CustodyEnvelope;
  }): Promise<void> {
    const opened = custodySessions.track(await establishMaster({
      storage: args.storage,
      passphrase: args.passphrase,
    }));
    const envelope = args.envelope ?? await readCustodyEnvelope(args.storage);
    expect(envelope).not.toBeNull();
    const originalWrite = args.storage.write.bind(args.storage);
    let armed = true;
    args.storage.write = async (namespace, key, value) => {
      if (armed && namespace === "_meta" && key === args.failTarget) {
        armed = false;
        throw new Error(`injected custody pair target refusal: ${key}`);
      }
      return originalWrite(namespace, key, value);
    };
    await expect(
      writeCustodyEnvelope(args.storage, envelope!, opened.masterKey),
    ).rejects.toThrow(/injected custody pair target refusal/);
    args.storage.write = originalWrite;
    opened.masterKey.fill(0);
    expect(await args.storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))
      .not.toBeNull();
  }

  async function quarantineKeys(storage: MemoryStorage): Promise<string[]> {
    return (await storage.list("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_QUARANTINE_PREFIX))
      .map((entry) => entry.key);
  }

  async function seedConsistentPair(passphrase: string): Promise<MemoryStorage> {
    const storage = new MemoryStorage();
    const opened = custodySessions.track(await establishMaster({
      storage,
      passphrase,
      firstRun: { installMode: "headless", mintRecoveryKey: false },
    }));
    opened.masterKey.fill(0);
    return storage;
  }

  async function readCommitJournal(storage: MemoryStorage): Promise<Record<string, unknown>> {
    const raw = await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY);
    expect(raw).not.toBeNull();
    return JSON.parse(bytesToString(raw!)) as Record<string, unknown>;
  }

  async function writeCommitJournal(
    storage: MemoryStorage,
    journal: Record<string, unknown>,
  ): Promise<void> {
    await storage.write(
      "_meta",
      CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY,
      stringToBytes(JSON.stringify(journal)),
    );
  }

  async function replaceJournalEnvelopeBytes(
    storage: MemoryStorage,
    envelopeBytes: Uint8Array,
  ): Promise<void> {
    const journal = await readCommitJournal(storage);
    journal.envelope_bytes = toBase64url(envelopeBytes);
    journal.envelope_sha256 = hashToString(envelopeBytes);
    await writeCommitJournal(storage, journal);
  }

  async function journalEnvelopeBytes(storage: MemoryStorage): Promise<Uint8Array> {
    const journal = await readCommitJournal(storage);
    expect(typeof journal.envelope_bytes).toBe("string");
    return fromBase64url(journal.envelope_bytes as string);
  }

  async function journalSentinelBytes(storage: MemoryStorage): Promise<Uint8Array> {
    const journal = await readCommitJournal(storage);
    expect(typeof journal.sentinel_bytes).toBe("string");
    return fromBase64url(journal.sentinel_bytes as string);
  }

  async function replaceJournalSentinelBytes(
    storage: MemoryStorage,
    sentinelBytes: Uint8Array,
  ): Promise<void> {
    const journal = await readCommitJournal(storage);
    journal.sentinel_bytes = toBase64url(sentinelBytes);
    journal.sentinel_sha256 = hashToString(sentinelBytes);
    await writeCommitJournal(storage, journal);
  }

  async function expectSnapshotChanged(
    action: Promise<unknown>,
  ): Promise<void> {
    try {
      await action;
      expect.unreachable();
    } catch (error) {
      expect(error).toBeInstanceOf(CustodySnapshotChangedError);
      expect((error as Error).message).toBe(SNAPSHOT_CHANGED_MESSAGE);
    }
  }

  function sentinelBytesForMaster(master: Uint8Array): Uint8Array {
    const sentinelKey = derivePurposeKey(master, "custody-sentinel");
    const sentinel = encrypt(
      stringToBytes(TEST_CUSTODY_SENTINEL_PLAINTEXT),
      sentinelKey,
      stringToBytes(TEST_CUSTODY_SENTINEL_PLAINTEXT),
    );
    sentinelKey.fill(0);
    return stringToBytes(JSON.stringify(sentinel));
  }

  it("defect.custody-envelope-two-write-crash-refuses-hands-free-boot: completes an interrupted custody pair before read-only unlock", async () => {
    const storage = new MemoryStorage();
    const originalWrite = storage.write.bind(storage);
    let refusedSentinelWrite = false;
    storage.write = async (namespace, key, value) => {
      if (
        namespace === "_meta" &&
        key === CUSTODY_SENTINEL_KEY &&
        !refusedSentinelWrite
      ) {
        refusedSentinelWrite = true;
        throw new Error("injected custody pair interruption");
      }
      return originalWrite(namespace, key, value);
    };

    await expect(establishMaster({
      storage,
      passphrase: "interrupted-custody-pair-passphrase",
      firstRun: { installMode: "headless", mintRecoveryKey: false },
    })).rejects.toThrow("injected custody pair interruption");
    expect(await storage.read("_meta", CUSTODY_ENVELOPE_KEY)).not.toBeNull();
    expect(await storage.read("_meta", CUSTODY_SENTINEL_KEY)).toBeNull();

    const reopened = custodySessions.track(await establishMaster({
      storage,
      passphrase: "interrupted-custody-pair-passphrase",
    }));
    reopened.masterKey.fill(0);

    const readOnly = await unlockExistingMasterReadOnly(storage, {
      passphrase: "interrupted-custody-pair-passphrase",
    });
    expect(readOnly).toBeInstanceOf(Uint8Array);
    readOnly.fill(0);
  });

  it.each([
    {
      name: "before the prepared record is durable",
      failWriteKey: CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY,
      failDeleteKey: null,
      retryNeedsFirstRun: true,
    },
    {
      name: "after the prepared record is durable",
      failWriteKey: CUSTODY_ENVELOPE_KEY,
      failDeleteKey: null,
      retryNeedsFirstRun: false,
    },
    {
      name: "after the envelope target is durable",
      failWriteKey: CUSTODY_SENTINEL_KEY,
      failDeleteKey: null,
      retryNeedsFirstRun: false,
    },
    {
      name: "after both custody targets are durable",
      failWriteKey: null,
      failDeleteKey: CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY,
      retryNeedsFirstRun: false,
    },
  ])(
    "settles custody-pair write schedule: $name",
    async ({ failWriteKey, failDeleteKey, retryNeedsFirstRun }) => {
      const storage = new MemoryStorage();
      const originalWrite = storage.write.bind(storage);
      const originalDelete = storage.delete.bind(storage);
      let armed = true;
      storage.write = async (namespace, key, value) => {
        if (armed && namespace === "_meta" && key === failWriteKey) {
          armed = false;
          throw new Error(`injected custody write schedule: ${key}`);
        }
        return originalWrite(namespace, key, value);
      };
      storage.delete = async (namespace, key, secureOverwrite) => {
        if (armed && namespace === "_meta" && key === failDeleteKey) {
          armed = false;
          throw new Error(`injected custody cleanup schedule: ${key}`);
        }
        return originalDelete(namespace, key, secureOverwrite);
      };

      await expect(establishMaster({
        storage,
        passphrase: "custody-pair-schedule-passphrase",
        firstRun: { installMode: "headless", mintRecoveryKey: false },
      })).rejects.toThrow(/injected custody .* schedule/);

      const reopened = custodySessions.track(await establishMaster({
        storage,
        passphrase: "custody-pair-schedule-passphrase",
        ...(retryNeedsFirstRun
          ? { firstRun: { installMode: "headless" as const, mintRecoveryKey: false } }
          : {}),
      }));
      reopened.masterKey.fill(0);

      expect(await storage.read("_meta", CUSTODY_ENVELOPE_KEY)).not.toBeNull();
      expect(await storage.read("_meta", CUSTODY_SENTINEL_KEY)).not.toBeNull();
      expect(await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))
        .toBeNull();
      const readOnly = await unlockExistingMasterReadOnly(storage, {
        passphrase: "custody-pair-schedule-passphrase",
      });
      expect(readOnly).toBeInstanceOf(Uint8Array);
      readOnly.fill(0);
    },
  );

  it("quarantines a damaged cleanup record after both custody targets are durable", async () => {
    const storage = new MemoryStorage();
    const originalDelete = storage.delete.bind(storage);
    let armed = true;
    storage.delete = async (namespace, key, secureOverwrite) => {
      if (armed && namespace === "_meta" && key === CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY) {
        armed = false;
        await originalDelete(namespace, key, secureOverwrite);
        await storage.write(
          "_meta",
          CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY,
          stringToBytes("{"),
        );
        throw new Error("injected custody cleanup schedule");
      }
      return originalDelete(namespace, key, secureOverwrite);
    };

    await expect(establishMaster({
      storage,
      passphrase: "custody-clear-schedule-passphrase",
      firstRun: { installMode: "headless", mintRecoveryKey: false },
    })).rejects.toThrow("injected custody cleanup schedule");

    const reopened = custodySessions.track(await establishMaster({
      storage,
      passphrase: "custody-clear-schedule-passphrase",
    }));
    reopened.masterKey.fill(0);

    expect(await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))
      .toBeNull();
    const quarantined = await quarantineKeys(storage);
    expect(quarantined).toHaveLength(1);
    const escapedPrefix = CUSTODY_ENVELOPE_COMMIT_JOURNAL_QUARANTINE_PREFIX
      .replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    expect(quarantined[0]).toMatch(new RegExp(`^${escapedPrefix}\\d+$`));
  });

  it("refuses a custody-pair journal that appears during read-only unlock", async () => {
    const storage = new MemoryStorage();
    const originalWrite = storage.write.bind(storage);
    let refusedSentinelWrite = false;
    storage.write = async (namespace, key, value) => {
      if (
        namespace === "_meta" &&
        key === CUSTODY_SENTINEL_KEY &&
        !refusedSentinelWrite
      ) {
        refusedSentinelWrite = true;
        throw new Error("injected custody read schedule");
      }
      return originalWrite(namespace, key, value);
    };

    await expect(establishMaster({
      storage,
      passphrase: "custody-read-schedule-passphrase",
      firstRun: { installMode: "headless", mintRecoveryKey: false },
    })).rejects.toThrow("injected custody read schedule");
    storage.write = originalWrite;

    const originalRead = storage.read.bind(storage);
    let hidPreparedRecord = false;
    storage.read = async (namespace, key) => {
      if (
        namespace === "_meta" &&
        key === CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY &&
        !hidPreparedRecord
      ) {
        hidPreparedRecord = true;
        return null;
      }
      return originalRead(namespace, key);
    };

    await expect(unlockExistingMasterReadOnly(storage, {
      passphrase: "custody-read-schedule-passphrase",
    })).rejects.toThrow(/pending custody pair/i);
    expect(await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))
      .not.toBeNull();
  });

  it("read-only unlock reports a pending custody pair without taking the write path", async () => {
    const { ReadOnlyStorageGuard } = await import(
      "../../src/storage/read-only-guard.js"
    );
    const storage = new MemoryStorage();
    custodySessions.track(await establishMaster({
      storage,
      passphrase: "custody-read-only-pending-passphrase",
      firstRun: { installMode: "headless", mintRecoveryKey: false },
    }));
    await leavePendingCustodyPair({
      storage,
      passphrase: "custody-read-only-pending-passphrase",
      failTarget: CUSTODY_SENTINEL_KEY,
    });

    await expect(
      unlockExistingMasterReadOnly(new ReadOnlyStorageGuard(storage), {
        passphrase: "custody-read-only-pending-passphrase",
      }),
    ).rejects.toThrow(/pending custody pair/i);
    expect(await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))
      .not.toBeNull();
  });

  it.each([
    {
      name: "unreadable",
      mutate: () => stringToBytes("{"),
    },
    {
      name: "checksum-mismatch",
      mutate: (raw: Uint8Array) => {
        const journal = JSON.parse(bytesToString(raw)) as Record<string, unknown>;
        journal.sentinel_sha256 = "sha256-mismatch";
        return stringToBytes(JSON.stringify(journal));
      },
    },
  ])("quarantines a $name custody-pair journal beside an authentic pair", async ({ mutate }) => {
    const storage = await seedConsistentPair("custody-corrupt-journal-passphrase");
    await leavePendingCustodyPair({
      storage,
      passphrase: "custody-corrupt-journal-passphrase",
      failTarget: CUSTODY_SENTINEL_KEY,
    });
    const raw = (await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))!;
    await storage.write(
      "_meta",
      CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY,
      mutate(raw),
    );

    const opened = custodySessions.track(await establishMaster({
      storage,
      passphrase: "custody-corrupt-journal-passphrase",
    }));
    opened.masterKey.fill(0);
    expect(await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))
      .toBeNull();
    expect(await quarantineKeys(storage)).toHaveLength(1);
  });

  it("bounds custody-pair quarantine retention per slot", async () => {
    const storage = await seedConsistentPair("custody-quarantine-retention-passphrase");
    for (
      let i = 0;
      i < CUSTODY_ENVELOPE_COMMIT_JOURNAL_QUARANTINE_RETAINED_PER_SLOT + 2;
      i++
    ) {
      await leavePendingCustodyPair({
        storage,
        passphrase: "custody-quarantine-retention-passphrase",
        failTarget: CUSTODY_SENTINEL_KEY,
      });
      await storage.write("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY, stringToBytes("{"));
      const opened = custodySessions.track(await establishMaster({
        storage,
        passphrase: "custody-quarantine-retention-passphrase",
      }));
      opened.masterKey.fill(0);
    }

    expect(await quarantineKeys(storage)).toHaveLength(
      CUSTODY_ENVELOPE_COMMIT_JOURNAL_QUARANTINE_RETAINED_PER_SLOT,
    );
  });

  it("refuses an unreadable custody-pair journal beside a custody pair that does not authenticate", async () => {
    const storage = new MemoryStorage();
    custodySessions.track(await establishMaster({
      storage,
      passphrase: "custody-mixed-journal-passphrase",
      firstRun: { installMode: "headless", mintRecoveryKey: false },
    }));
    await storage.write(
      "_meta",
      CUSTODY_SENTINEL_KEY,
      stringToBytes('{"v":1,"alg":"aes-256-gcm","iv":"bad","ct":"bad"}'),
    );
    await storage.write("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY, stringToBytes("{"));

    await expect(establishMaster({
      storage,
      passphrase: "custody-mixed-journal-passphrase",
    })).rejects.toThrow(/restore _meta\/custody-envelope and _meta\/custody-sentinel from a trusted backup|manual repair/i);
    expect(bytesToString((await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))!))
      .toBe("{");
    expect(await quarantineKeys(storage)).toHaveLength(0);
  });

  it("keeps a custody-pair journal whose key binding does not match its slot when the pair does not authenticate", async () => {
    const storage = await seedConsistentPair("custody-mismatched-journal-passphrase");
    await leavePendingCustodyPair({
      storage,
      passphrase: "custody-mismatched-journal-passphrase",
      failTarget: CUSTODY_SENTINEL_KEY,
    });
    const journal = JSON.parse(bytesToString(
      (await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))!,
    )) as Record<string, unknown>;
    journal.envelope_key = "custody-envelope-other";
    await storage.write(
      "_meta",
      CUSTODY_SENTINEL_KEY,
      stringToBytes('{"v":1,"alg":"aes-256-gcm","iv":"bad","ct":"bad"}'),
    );
    await storage.write(
      "_meta",
      CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY,
      stringToBytes(JSON.stringify(journal)),
    );

    await expect(establishMaster({
      storage,
      passphrase: "custody-mismatched-journal-passphrase",
    })).rejects.toThrow(/custody pair journal/i);
    const preserved = JSON.parse(bytesToString(
      (await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))!,
    )) as Record<string, unknown>;
    expect(preserved.envelope_key).toBe("custody-envelope-other");
  });

  it.each([
    {
      name: "envelope writer",
      write: async (
        storage: MemoryStorage,
        staleEnvelope: CustodyEnvelope,
        staleBytes: Uint8Array,
        master: Uint8Array,
      ) => {
        void staleBytes;
        await writeCustodyEnvelope(storage, staleEnvelope, master);
      },
    },
    {
      name: "byte writer",
      write: async (
        storage: MemoryStorage,
        _staleEnvelope: CustodyEnvelope,
        staleBytes: Uint8Array,
        master: Uint8Array,
      ) => {
        await writeCustodyEnvelopeBytes(storage, staleBytes, master);
      },
    },
  ])("raises a stale snapshot error when recovery advances the pair before the $name continues", async ({ write }) => {
    const storage = await seedConsistentPair("custody-stale-base-passphrase");
    const opened = custodySessions.track(await establishMaster({
      storage,
      passphrase: "custody-stale-base-passphrase",
    }));
    const staleEnvelope = await readCustodyEnvelope(storage);
    expect(staleEnvelope).not.toBeNull();
    const staleBytes = (await storage.read("_meta", CUSTODY_ENVELOPE_KEY))!;
    await leavePendingCustodyPair({
      storage,
      passphrase: "custody-stale-base-passphrase",
      failTarget: CUSTODY_ENVELOPE_KEY,
      envelope: {
        ...staleEnvelope!,
        created_at: "2030-01-01T00:00:00.000Z",
      },
    });

    await expect(
      write(storage, staleEnvelope!, staleBytes, opened.masterKey),
    ).rejects.toBeInstanceOf(CustodySnapshotChangedError);
    const current = await readCustodyEnvelope(storage);
    expect(current?.created_at).toBe("2030-01-01T00:00:00.000Z");
    opened.masterKey.fill(0);
  });

  it("refuses a recovered pair whose requested envelope matches but sentinel authenticates under another master", async () => {
    const storage = await seedConsistentPair("custody-mixed-sentinel-passphrase");
    const opened = custodySessions.track(await establishMaster({
      storage,
      passphrase: "custody-mixed-sentinel-passphrase",
    }));
    const requestedEnvelope = await readCustodyEnvelope(storage);
    expect(requestedEnvelope).not.toBeNull();
    await leavePendingCustodyPair({
      storage,
      passphrase: "custody-mixed-sentinel-passphrase",
      failTarget: CUSTODY_SENTINEL_KEY,
      envelope: requestedEnvelope!,
    });
    const otherMaster = generateRandomKey();
    await replaceJournalSentinelBytes(storage, sentinelBytesForMaster(otherMaster));
    otherMaster.fill(0);

    await expectSnapshotChanged(
      writeCustodyEnvelope(storage, requestedEnvelope!, opened.masterKey),
    );
    opened.masterKey.fill(0);
  });

  it("refuses a recovered pair whose envelope bytes came from a concurrent writer", async () => {
    const storage = await seedConsistentPair("custody-concurrent-writer-passphrase");
    const opened = custodySessions.track(await establishMaster({
      storage,
      passphrase: "custody-concurrent-writer-passphrase",
    }));
    const requestedEnvelope = await readCustodyEnvelope(storage);
    expect(requestedEnvelope).not.toBeNull();
    await leavePendingCustodyPair({
      storage,
      passphrase: "custody-concurrent-writer-passphrase",
      failTarget: CUSTODY_ENVELOPE_KEY,
      envelope: {
        ...requestedEnvelope!,
        created_at: "2031-01-01T00:00:00.000Z",
      },
    });

    await expectSnapshotChanged(
      writeCustodyEnvelope(storage, requestedEnvelope!, opened.masterKey),
    );
    opened.masterKey.fill(0);
  });

  it("refuses a recovered envelope with identical parsed content but different bytes", async () => {
    const storage = await seedConsistentPair("custody-exact-envelope-bytes-passphrase");
    const opened = custodySessions.track(await establishMaster({
      storage,
      passphrase: "custody-exact-envelope-bytes-passphrase",
    }));
    const requestedEnvelope = await readCustodyEnvelope(storage);
    expect(requestedEnvelope).not.toBeNull();
    const requestedBytes = (await storage.read("_meta", CUSTODY_ENVELOPE_KEY))!;
    await leavePendingCustodyPair({
      storage,
      passphrase: "custody-exact-envelope-bytes-passphrase",
      failTarget: CUSTODY_SENTINEL_KEY,
      envelope: requestedEnvelope!,
    });
    const sameContentDifferentBytes = stringToBytes(
      JSON.stringify(requestedEnvelope, null, JSON_PRETTY_PRINT_SPACES),
    );
    expect(bytesToString(sameContentDifferentBytes)).not.toBe(bytesToString(requestedBytes));
    expect(JSON.parse(bytesToString(sameContentDifferentBytes))).toEqual(requestedEnvelope);
    await replaceJournalEnvelopeBytes(storage, sameContentDifferentBytes);

    await expectSnapshotChanged(
      writeCustodyEnvelope(storage, requestedEnvelope!, opened.masterKey),
    );
    opened.masterKey.fill(0);
  });

  it("refuses a stale prepared live pair from an earlier master", async () => {
    const storage = await seedConsistentPair("custody-earlier-master-passphrase");
    await leavePendingCustodyPair({
      storage,
      passphrase: "custody-earlier-master-passphrase",
      failTarget: CUSTODY_SENTINEL_KEY,
    });
    const stalePreparedPair = (await storage.read(
      "_meta",
      CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY,
    ))!;
    await storage.delete("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY, true);

    const nextMaster = generateRandomKey();
    await writeCustodyEnvelope(
      storage,
      {
        v: 1,
        install_mode: "headless",
        wraps: [await wrapMasterWithPassphrase(nextMaster, "custody-next-master-passphrase")],
        created_at: "2032-01-01T00:00:00.000Z",
      },
      nextMaster,
    );
    const currentEnvelope = await readCustodyEnvelope(storage);
    expect(currentEnvelope).not.toBeNull();
    await storage.write(
      "_meta",
      CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY,
      stalePreparedPair,
    );

    await expectSnapshotChanged(
      writeCustodyEnvelope(storage, currentEnvelope!, nextMaster),
    );
    nextMaster.fill(0);
  });

  it.each([
    "sentinel authenticates under another master",
    "envelope bytes came from a concurrent writer",
    "same parsed envelope content has different bytes",
  ])("raw restore refuses when the recovered %s", async (scenario) => {
    const storage = await seedConsistentPair(`custody-restore-${scenario}`);
    const opened = custodySessions.track(await establishMaster({
      storage,
      passphrase: `custody-restore-${scenario}`,
    }));
    const requestedEnvelope = await readCustodyEnvelope(storage);
    expect(requestedEnvelope).not.toBeNull();
    const requestedBytes = (await storage.read("_meta", CUSTODY_ENVELOPE_KEY))!;

    if (scenario === "sentinel authenticates under another master") {
      await leavePendingCustodyPair({
        storage,
        passphrase: `custody-restore-${scenario}`,
        failTarget: CUSTODY_SENTINEL_KEY,
        envelope: requestedEnvelope!,
      });
      const otherMaster = generateRandomKey();
      await replaceJournalSentinelBytes(storage, sentinelBytesForMaster(otherMaster));
      otherMaster.fill(0);
    } else if (scenario === "envelope bytes came from a concurrent writer") {
      await leavePendingCustodyPair({
        storage,
        passphrase: `custody-restore-${scenario}`,
        failTarget: CUSTODY_ENVELOPE_KEY,
        envelope: {
          ...requestedEnvelope!,
          created_at: "2034-01-01T00:00:00.000Z",
        },
      });
    } else {
      await leavePendingCustodyPair({
        storage,
        passphrase: `custody-restore-${scenario}`,
        failTarget: CUSTODY_SENTINEL_KEY,
        envelope: requestedEnvelope!,
      });
      const sameContentDifferentBytes = stringToBytes(
        JSON.stringify(requestedEnvelope, null, JSON_PRETTY_PRINT_SPACES),
      );
      expect(bytesToString(sameContentDifferentBytes))
        .not.toBe(bytesToString(requestedBytes));
      expect(JSON.parse(bytesToString(sameContentDifferentBytes)))
        .toEqual(requestedEnvelope);
      await replaceJournalEnvelopeBytes(storage, sameContentDifferentBytes);
    }
    const recoveredEnvelopeBytes = await journalEnvelopeBytes(storage);
    const recoveredSentinelBytes = await journalSentinelBytes(storage);

    await expectSnapshotChanged(
      writeCustodyEnvelopeBytes(storage, requestedBytes, opened.masterKey),
    );
    const liveEnvelopeBytes = await storage.read("_meta", CUSTODY_ENVELOPE_KEY);
    expect(liveEnvelopeBytes).not.toBeNull();
    expect(bytesToString(liveEnvelopeBytes!)).toBe(bytesToString(recoveredEnvelopeBytes));
    const liveSentinelBytes = await storage.read("_meta", CUSTODY_SENTINEL_KEY);
    expect(liveSentinelBytes).not.toBeNull();
    expect(bytesToString(liveSentinelBytes!)).toBe(bytesToString(recoveredSentinelBytes));
    opened.masterKey.fill(0);
  });

  it("raw restore refuses a stale prepared live pair from an earlier master", async () => {
    const storage = await seedConsistentPair("custody-restore-earlier-master-passphrase");
    await leavePendingCustodyPair({
      storage,
      passphrase: "custody-restore-earlier-master-passphrase",
      failTarget: CUSTODY_SENTINEL_KEY,
    });
    const stalePreparedPair = (await storage.read(
      "_meta",
      CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY,
    ))!;
    await storage.delete("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY, true);

    const nextMaster = generateRandomKey();
    await writeCustodyEnvelope(
      storage,
      {
        v: 1,
        install_mode: "headless",
        wraps: [await wrapMasterWithPassphrase(nextMaster, "custody-restore-next-master")],
        created_at: "2035-01-01T00:00:00.000Z",
      },
      nextMaster,
    );
    const currentBytes = (await storage.read("_meta", CUSTODY_ENVELOPE_KEY))!;
    await storage.write(
      "_meta",
      CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY,
      stalePreparedPair,
    );
    const recoveredEnvelopeBytes = await journalEnvelopeBytes(storage);
    const recoveredSentinelBytes = await journalSentinelBytes(storage);

    await expectSnapshotChanged(
      writeCustodyEnvelopeBytes(storage, currentBytes, nextMaster),
    );
    const liveEnvelopeBytes = await storage.read("_meta", CUSTODY_ENVELOPE_KEY);
    expect(liveEnvelopeBytes).not.toBeNull();
    expect(bytesToString(liveEnvelopeBytes!)).toBe(bytesToString(recoveredEnvelopeBytes));
    const liveSentinelBytes = await storage.read("_meta", CUSTODY_SENTINEL_KEY);
    expect(liveSentinelBytes).not.toBeNull();
    expect(bytesToString(liveSentinelBytes!)).toBe(bytesToString(recoveredSentinelBytes));
    nextMaster.fill(0);
  });

  it("accepts an interrupted restore when the replayed pair matches the requested bytes", async () => {
    const storage = await seedConsistentPair("custody-restore-retry-passphrase");
    const opened = custodySessions.track(await establishMaster({
      storage,
      passphrase: "custody-restore-retry-passphrase",
    }));
    const priorBytes = (await storage.read("_meta", CUSTODY_ENVELOPE_KEY))!;
    const priorEnvelope = await readCustodyEnvelope(storage);
    expect(priorEnvelope).not.toBeNull();
    await writeCustodyEnvelope(
      storage,
      {
        ...priorEnvelope!,
        created_at: "2033-01-01T00:00:00.000Z",
      },
      opened.masterKey,
    );

    const originalWrite = storage.write.bind(storage);
    let interrupted = false;
    storage.write = async (namespace, key, value) => {
      if (!interrupted && namespace === "_meta" && key === CUSTODY_SENTINEL_KEY) {
        interrupted = true;
        throw new Error("injected restore interruption");
      }
      return originalWrite(namespace, key, value);
    };
    await expect(
      writeCustodyEnvelopeBytes(storage, priorBytes, opened.masterKey),
    ).rejects.toThrow("injected restore interruption");
    storage.write = originalWrite;
    expect(await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))
      .not.toBeNull();

    const restored = await writeCustodyEnvelopeBytes(
      storage,
      priorBytes,
      opened.masterKey,
    );
    expect(restored.created_at).toBe(priorEnvelope!.created_at);
    expect(await liveCustodyPairAuthenticates(storage, opened.masterKey)).toBe(true);
    expect(await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))
      .toBeNull();
    opened.masterKey.fill(0);
  });

  it("raw restore converges when the retry publish is interrupted after the accepted replay", async () => {
    const storage = await seedConsistentPair("custody-restore-resume-passphrase");
    const opened = custodySessions.track(await establishMaster({
      storage,
      passphrase: "custody-restore-resume-passphrase",
    }));
    const priorBytes = (await storage.read("_meta", CUSTODY_ENVELOPE_KEY))!;
    const priorEnvelope = await readCustodyEnvelope(storage);
    expect(priorEnvelope).not.toBeNull();
    await writeCustodyEnvelope(
      storage,
      {
        ...priorEnvelope!,
        created_at: "2036-01-01T00:00:00.000Z",
      },
      opened.masterKey,
    );

    const originalWrite = storage.write.bind(storage);
    let firstInterrupted = false;
    storage.write = async (namespace, key, value) => {
      if (!firstInterrupted && namespace === "_meta" && key === CUSTODY_SENTINEL_KEY) {
        firstInterrupted = true;
        throw new Error("injected first restore interruption");
      }
      return originalWrite(namespace, key, value);
    };
    await expect(
      writeCustodyEnvelopeBytes(storage, priorBytes, opened.masterKey),
    ).rejects.toThrow("injected first restore interruption");

    let retrySentinelWrites = 0;
    let retryPublishJournalWritten = false;
    storage.write = async (namespace, key, value) => {
      if (namespace === "_meta" && key === CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY) {
        retryPublishJournalWritten = true;
      }
      if (namespace === "_meta" && key === CUSTODY_SENTINEL_KEY) {
        retrySentinelWrites += 1;
        if (retrySentinelWrites === ACCEPTED_PUBLISH_SENTINEL_WRITE_COUNT) {
          expect(retryPublishJournalWritten).toBe(true);
          throw new Error("injected restore retry interruption");
        }
      }
      return originalWrite(namespace, key, value);
    };
    await expect(
      writeCustodyEnvelopeBytes(storage, priorBytes, opened.masterKey),
    ).rejects.toThrow("injected restore retry interruption");
    storage.write = originalWrite;
    expect(retrySentinelWrites).toBe(ACCEPTED_PUBLISH_SENTINEL_WRITE_COUNT);
    expect(retryPublishJournalWritten).toBe(true);
    expect(await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))
      .not.toBeNull();
    const liveEnvelopeBytesAfterInterruption = await storage.read("_meta", CUSTODY_ENVELOPE_KEY);
    expect(liveEnvelopeBytesAfterInterruption).not.toBeNull();
    expect(bytesToString(liveEnvelopeBytesAfterInterruption!)).toBe(bytesToString(priorBytes));
    expect(await liveCustodyPairAuthenticates(storage, opened.masterKey)).toBe(true);
    await expect(
      unlockExistingMasterReadOnly(storage, {
        passphrase: "custody-restore-resume-passphrase",
      }),
    ).rejects.toThrow(/pending custody pair journal/);

    const restored = await writeCustodyEnvelopeBytes(
      storage,
      priorBytes,
      opened.masterKey,
    );
    expect(restored.created_at).toBe(priorEnvelope!.created_at);
    expect(await liveCustodyPairAuthenticates(storage, opened.masterKey)).toBe(true);
    expect(await storage.read("_meta", CUSTODY_ENVELOPE_COMMIT_JOURNAL_KEY))
      .toBeNull();
    opened.masterKey.fill(0);
  });
});
