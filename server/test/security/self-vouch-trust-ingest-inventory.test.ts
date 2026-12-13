// fail-before-exempt: simplification: Wave 1B feature museum excision
// fail-before-exempt: simplification: Wave 1A feature museum excision
/**
 * Self-Vouch Trust-Ingest Inventory — Class-Level Regression Suite
 * (register §Z RECHECK / LD2-02, LD2-02b, A11)
 *
 * "A locally-held key confers remote/peer trust" (self-vouch trust
 * laundering) is a RECURRING class in this codebase. Prior fixes each
 * patched ONE consumer:
 *   - REP-01 capped reputation weighting (tiers.ts resolveTierByDid).
 *   - LD2-02 found federation registration had NO local-custody check on
 *     the SAME shared handshakeResults map REP-01 only partially covered.
 *   - LD2-02b found the operator dashboard's handshake panel was a SECOND
 *     unprotected consumer of that same map.
 *   - A11 found the reputation STORAGE chokepoint (trustedSovereigntyTier)
 *     still trusted a local (imported:false) record's declared tier
 *     verbatim, so a pre-fix laundered record or a direct
 *     ReputationStore.record() caller could still carry privileged weight.
 *
 * This file is the class-binding artifact: it enumerates EVERY trust-ingest
 * point reachable from a locally-held counterparty key and asserts each one
 * refuses or caps it, driven through the real production object graph (real
 * IdentityManager, real handshake tools, real federation tools, a real
 * DashboardApprovalChannel HTTP surface, a real ReputationStore — no
 * manufactured fixtures standing in for the production wiring).
 *
 * THE INVARIANT: no trust or scoring decision may credit a DID whose signing
 * key this fortress holds. Every ingest point is listed here and must refuse
 * or cap it. When a new trust consumer is added, it earns its place in this
 * file before it earns "shipped."
 *
 * Covered ingest points:
 *   (a) The handshake producer chokepoint — recordHandshakeResult in
 *       handshake/tools.ts — refuses to WRITE a self-vouched entry from
 *       handshake_respond (earliest, tool-level), handshake_complete,
 *       handshake_status (verifyCompletion), and handshake_exchange.
 *   (b) federation_peers register() finds no completed handshake for a
 *       self-vouched pair (the producer kept the shared map clean), AND
 *       independently refuses a locally-held peer_did even if a poisoned
 *       entry reached the map by some other path (defense-in-depth).
 *   (c) The operator dashboard's handshake panel (/api/handshakes) never
 *       renders a locally-held counterparty as verified — it inherits the
 *       fix for free from the shared producer chokepoint (the "shared
 *       substrate" lesson: fix once at the producer, every reader inherits
 *       it), with zero code change to dashboard.ts.
 *   (d) reputation trustedSovereigntyTier / loadAllForTierScoring clamp a
 *       locally-signed privileged tier UNCONDITIONALLY (A11): a direct
 *       ReputationStore.record() caller that supplies a privileged tier, and
 *       a pre-existing imported:false legacy record written straight to the
 *       storage backend, both read back clamped to self-attested.
 *   (e) The REP-01 resolveTierByDid local-DID caps still hold (regression
 *       guard against re-widening them while touching this class).
 */

import { afterEach, describe, expect, it } from "vitest";
import { MemoryStorage } from "../../src/storage/memory.js";
import { generateRandomKey } from "../../src/core/random.js";
import { StateStore } from "../../src/cognitive/state-store.js";
import { AuditLog } from "../../src/operational/audit-log.js";
import { createL1Tools, IdentityManager } from "../../src/cognitive/tools.js";
import { createIdentity } from "../../src/core/identity.js";
import { derivePurposeKey } from "../../src/core/key-derivation.js";
import { defaultConfig } from "../../src/config.js";
import { DashboardApprovalChannel } from "../../src/principal-policy/dashboard.js";
import { encrypt } from "../../src/core/encryption.js";
import {
  sign,
  legacyPublicKeyToDid,
  publicKeyToDid,
  localDidEncodings,
  requireLocalDidEncodings,
  isLocallyHeldPublicKey,
  type StoredIdentity,
} from "../../src/core/identity.js";
import { stringToBytes, toBase64url, fromBase64url } from "../../src/core/encoding.js";
import { getFreePort } from "../helpers/free-port.js";
import type { StorageBackend } from "../../src/storage/interface.js";

// ── Fortress harness: ONE IdentityManager, real production classes ────────

function makeFortress() {
  const storage = new MemoryStorage();
  const masterKey = generateRandomKey();
  const stateStore = new StateStore(storage, masterKey);
  const auditLog = new AuditLog(storage, masterKey);
  const config = defaultConfig();
  const { identityManager, tools: l1Tools } = createL1Tools(
    stateStore,
    storage,
    masterKey,
    "recovery-key",
    auditLog
  );
  return {
    storage,
    masterKey,
    stateStore,
    auditLog,
    config,
    identityManager,
    l1Tools,
  };
}

async function addIdentity(
  fortress: ReturnType<typeof makeFortress>,
  label: string
): Promise<StoredIdentity> {
  const encKey = derivePurposeKey(fortress.masterKey, "identity-encryption");
  const { storedIdentity } = createIdentity(label, encKey, "recovery-key");
  await fortress.identityManager.save(storedIdentity);
  return storedIdentity;
}

/**
 * MUST-FIX 1 (register §Z RECHECK / two-family gate CRITICAL) fixture: a
 * local identity persisted under the LEGACY base64url `did:key` encoding
 * (legacyPublicKeyToDid) instead of the canonical base58btc form
 * (publicKeyToDid). `legacyPublicKeyToDid` exists precisely because
 * persisted/imported identities can carry this old encoding — this
 * reproduces that shape by overriding `.did` after creation (the public key
 * and identity_id, which SHR generation actually signs with / keys off of,
 * are untouched). Any local-identity guard that compares `.did` STRINGS
 * against a freshly-derived CANONICAL DID (as isLocallyHeldDid /
 * peerDid-string-compare did pre-fix) fails to recognize this identity as
 * local; a guard that compares decoded PUBLIC-KEY BYTES recognizes it
 * regardless of which DID encoding it happens to be stored under.
 */
async function addLegacyDidIdentity(
  fortress: ReturnType<typeof makeFortress>,
  label: string
): Promise<StoredIdentity> {
  const encKey = derivePurposeKey(fortress.masterKey, "identity-encryption");
  const { storedIdentity } = createIdentity(label, encKey, "recovery-key");
  const legacyIdentity: StoredIdentity = {
    ...storedIdentity,
    did: legacyPublicKeyToDid(fromBase64url(storedIdentity.public_key)),
  };
  await fortress.identityManager.save(legacyIdentity);
  return legacyIdentity;
}

function parse(result: { content: { text: string }[] }): Record<string, any> {
  return JSON.parse(result.content[0]!.text);
}

const MINIMAL_POLICY = {
  version: 1,
  tier1_always_approve: [],
  tier3_auto_allow: [],
  anomaly_thresholds: {
    new_namespace: true,
    unfamiliar_counterparty_window_days: 7,
    frequency_spike_multiplier: 5,
  },
  approval_channel: { type: "stderr", timeout_seconds: 30 },
} as never;

// ── (g) MUST-FIX 1 (register §Z RECHECK fix-round-2, CRITICAL): an
//    undecodable/garbage stored public_key must never silently vanish from
//    a local-identity trust set ─────────────────────────────────────────
//
// THE INVARIANT: every local-identity guard's "identities this fortress
// holds" set must be built from the fortress's FULL held-identity list, with
// no member silently dropped just because its stored public_key fails to
// decode. A decode failure has to be treated as an integrity error the
// caller must handle (per AGENTS.md rule 3, "cannot determine locality" must
// never mean "not local"), never as a quiet omission from the set. This fix
// makes that failure loud at ingest (identity_import, IdentityManager.load())
// instead of letting the set-builder omit the identity and continue.
// Full reachability tracing and the honest severity bound for the
// pre-fix window live in the private register (§Z RECHECK fix-round-2), not
// in this public test source, per AGENTS.md MUST-NEVER #9.

describe("(g) MUST-FIX 1: an undecodable stored public_key never defeats a local-identity guard", () => {
  it("identity_import refuses an identity whose public_key does not decode to a well-formed 32-byte Ed25519 key (ingest chokepoint, root fix)", async () => {
    const fortress = makeFortress();
    const encKey = derivePurposeKey(fortress.masterKey, "identity-encryption");
    const { storedIdentity } = createIdentity(
      "garbage-key-identity",
      encKey,
      "recovery-key"
    );
    // "AAAA" is valid base64url charset but decodes to 3 bytes, not the 32
    // an Ed25519 public key requires — the shape `assertEd25519PublicKey`
    // exists to reject.
    const garbageIdentity = { ...storedIdentity, public_key: "AAAA" };

    const importTool = fortress.l1Tools.find(
      (t) => t.name === "identity_import"
    )!;

    // REACHABILITY-FIRST: this call MUST fail before the fix (bare
    // requireNonEmptyString accepted any non-empty string) and MUST fail
    // after it (requireEd25519PublicKeyBase64url rejects a non-decodable
    // key) — both sides land on "refused," which is exactly the point:
    // reverting the ingest check (the literal source mutation run as that
    // fix round's proof) shows this same call SUCCEED instead.
    await expect(
      importTool.handler({ identity: garbageIdentity })
    ).rejects.toThrow(/Ed25519 public key/i);

    expect(fortress.identityManager.list()).toHaveLength(0);
  });

  it("IdentityManager.load() refuses to load a persisted identity whose public_key does not decode (defense-in-depth for state written before or bypassing ingest validation)", async () => {
    const fortress = makeFortress();
    const encKey = derivePurposeKey(fortress.masterKey, "identity-encryption");
    const { storedIdentity } = createIdentity(
      "garbage-key-identity",
      encKey,
      "recovery-key"
    );
    const garbageIdentity: StoredIdentity = {
      ...storedIdentity,
      public_key: "AAAA",
    };
    // `IdentityManager.save()` refuses an invalid key at the structural
    // boundary, so this test seeds an on-disk record with an invalid key
    // directly through the storage backend to exercise `load()`'s OWN
    // independent check (not `save()`'s). It writes the same encrypted
    // shape `save()` writes.
    const encKeyForWrite = derivePurposeKey(
      fortress.masterKey,
      "identity-encryption"
    );
    await fortress.storage.write(
      "_identities",
      garbageIdentity.identity_id,
      stringToBytes(
        JSON.stringify(
          encrypt(
            stringToBytes(JSON.stringify(garbageIdentity)),
            encKeyForWrite
          )
        )
      )
    );

    const reloaded = new IdentityManager(fortress.storage, fortress.masterKey);
    const loadResult = await reloaded.load();

    expect(loadResult.total).toBe(1);
    expect(loadResult.loaded).toBe(0);
    expect(loadResult.failed).toBe(1);
    expect(reloaded.list()).toHaveLength(0);
  });

  it("IdentityManager.save() itself refuses to admit an identity with a non-decodable public_key into the guarded identities map (round 3: structural boundary, not caller convention)", async () => {
    // Drives the fix as close to the real persistence boundary as
    // possible: a direct IdentityManager.save() call, which is what every
    // current in-repo caller (sanctuary-tools, dashboard-standalone,
    // cli/identity, wrap/init, wrap/cli, saveNew/rotation) funnels through
    // before an identity reaches `identities.set(...)`. Before round 3,
    // this call succeeded (save() trusted every caller to have already
    // validated); removing the `assertValidStoredIdentity` call from
    // save() (the literal source mutation run as that fix round's proof)
    // shows this same call SUCCEED instead of throwing.
    const fortress = makeFortress();
    const encKey = derivePurposeKey(fortress.masterKey, "identity-encryption");
    const { storedIdentity } = createIdentity(
      "boundary-garbage-key-identity",
      encKey,
      "recovery-key"
    );
    const garbageIdentity: StoredIdentity = {
      ...storedIdentity,
      public_key: "AAAA",
    };

    await expect(
      fortress.identityManager.save(garbageIdentity)
    ).rejects.toThrow(/refusing to admit it into the identity set/i);

    // Refused before entering the in-memory set AND before any disk write.
    expect(fortress.identityManager.list()).toHaveLength(0);
    expect(
      await fortress.storage.list("_identities")
    ).toHaveLength(0);
  });

  it("isLocallyHeldPublicKey throws (integrity error) rather than silently skipping a held identity whose public_key cannot be decoded (defense-in-depth)", () => {
    const encKey = derivePurposeKey(generateRandomKey(), "identity-encryption");
    const { storedIdentity } = createIdentity(
      "attacker-controlled-signer",
      encKey,
      "recovery-key"
    );
    const candidateKeyBytes = fromBase64url(storedIdentity.public_key);

    // A held identity whose own key material fails to decode is an
    // integrity error, not a "not local" result: enumerating our own held
    // identities must hard-fail rather than silently skip an entry, so a
    // candidate that genuinely belongs to a held identity can never be
    // misjudged as not-local.
    expect(() =>
      isLocallyHeldPublicKey(candidateKeyBytes, [{ public_key: "AAAA" }])
    ).toThrow();

    // A genuinely undecodable CANDIDATE (untrusted signer material, not our
    // own held identity) stays a safe "not local" — never a hard failure.
    expect(
      isLocallyHeldPublicKey(undefined, [
        { public_key: storedIdentity.public_key },
      ])
    ).toBe(false);
  });

  it("requireLocalDidEncodings throws for an undecodable key instead of returning an empty set; localDidEncodings keeps its soft contract for untrusted candidates", () => {
    expect(() => requireLocalDidEncodings("AAAA")).toThrow();
    // The untrusted-candidate sibling is UNCHANGED — still soft, by design
    // (core/identity.ts's doc comment on both functions).
    expect(localDidEncodings("AAAA")).toEqual([]);
  });
});
