/**
 * IC-05 End-to-End Production Hybrid (`Ed25519 + ML-DSA-87`) Checkpoint &
 * `signed_checkpoint_high_water` Anti-Replay Tamper Drill Suite.
 *
 * Drives a bare production `new AuditLog(storage, masterKey)` (ZERO injected
 * test signer or resolver) over a real `FilesystemStorage` fortress holding a
 * primary hybrid `ed25519+ml-dsa-87` identity in `_identities`, then exercises
 * `sanctuary audit-chain export` and `sanctuary audit-chain verify` across the
 * clean chain and all 5 tamper classes (including PQ-strip downgrade and
 * signing-head replay + tail checkpoint deletion).
 */

import "../helpers/private-tmpdir.js";
import { Writable } from "node:stream";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import {
  AUDIT_SIGNING_HEAD_KEY,
  type AuditCheckpointRecord,
} from "../../src/audit/chain.js";
import {
  AuditIntegrityError,
  AuditLog,
  AUDIT_CHECKPOINT_NAMESPACE,
  AUDIT_NAMESPACE,
} from "../../src/operational/audit-log.js";
import { FilesystemStorage } from "../../src/storage/filesystem.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { IdentityManager } from "../../src/cognitive/tools.js";
import { createHybridIdentity } from "../../src/core/identity-hybrid.js";
import { ED25519_SIGNATURE_BYTES, HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID, ML_DSA_87_SIGNATURE_BYTES } from "../../src/core/crypto-suite-registry.js";
import { computeAuditEntryHash } from "../../src/audit/chain.js";
import type { PersistedAuditEnvelopeV2 } from "../../src/operational/audit-log.js";
import { rotateKeys } from "../../src/core/identity.js";
import { derivePurposeKey } from "../../src/core/key-derivation.js";
import { generateRandomKey } from "../../src/core/random.js";
import {
  bytesToString,
  fromBase64urlStrict,
  stringToBytes,
  toBase64url,
} from "../../src/core/encoding.js";
import {
  exportAuditChain,
  type CheckpointExportRecord,
  type EntryExportRecord,
} from "../../src/cli/audit-chain-export.js";
import {
  AUDIT_CHAIN_VERIFY_EXIT_OK,
  AUDIT_CHAIN_VERIFY_EXIT_STRICT_FINDINGS,
  auditChainVerifyExitCode,
  parseJsonl,
  parseVerifyArgs,
  verifyAuditChainContent,
  verifyAuditChainRecords,
} from "../../src/cli/audit-chain-verify.js";

const PRODUCTION_INTERVAL = 100;

async function collectExportJsonl(storage: FilesystemStorage | MemoryStorage): Promise<string> {
  const chunks: string[] = [];
  const out = new Writable({
    write(chunk: Buffer | string, _enc: BufferEncoding, cb: () => void) {
      chunks.push(typeof chunk === "string" ? chunk : chunk.toString("utf8"));
      cb();
    },
  });
  const summary = await exportAuditChain(storage, out);
  expect(summary.entriesSkipped).toBe(0);
  expect(summary.checkpointsSkipped).toBe(0);
  return chunks.join("");
}

function flipBase64urlBit(b64: string, byteOffset = 8): string {
  const raw = Uint8Array.from(fromBase64urlStrict(b64));
  raw[byteOffset % raw.length]! ^= 0x01;
  return toBase64url(raw);
}

async function appendCriticalBatch(
  log: AuditLog,
  count: number,
  identityId: string,
  startIdx = 0
): Promise<void> {
  for (let i = 0; i < count; i++) {
    await log.appendCritical({
      layer: "l2",
      operation: "state_write",
      identity_id: identityId,
      result: "success",
      details: { step: startIdx + i },
    });
  }
  await log.flush();
}

describe("IC-05: Production hybrid Ed25519+ML-DSA-87 checkpoints & signed_checkpoint_high_water tamper drill", () => {
  let tmpDir: string;

  beforeEach(async () => {
    tmpDir = await mkdtemp(join(tmpdir(), "sanctuary-ic05-pqc-drill-"));
  });

  afterEach(async () => {
    await rm(tmpDir, { recursive: true, force: true });
  });

  async function buildProductionHybridFortressChain() {
    const stateDir = join(tmpDir, "fortress", "state");
    const storage = new FilesystemStorage(stateDir);
    const masterKey = generateRandomKey();

    const identityManager = new IdentityManager(storage, masterKey);
    const { storedIdentity } = createHybridIdentity(
      "fortress-primary-pqc",
      masterKey,
      "recovery-key"
    );
    await identityManager.save(storedIdentity);

    // Bare production constructor: NO config, NO injected signer/resolver!
    const writer = new AuditLog(storage, masterKey);

    // Append 1..100 -> commits signed hybrid checkpoint 100
    await appendCriticalBatch(
      writer,
      PRODUCTION_INTERVAL,
      storedIdentity.identity_id,
      1
    );
    const headAtCp1 = (await storage.read(
      AUDIT_CHECKPOINT_NAMESPACE,
      AUDIT_SIGNING_HEAD_KEY
    ))!;
    expect(headAtCp1).not.toBeNull();

    // Append 101..200 -> entries 101..200 carry signed_checkpoint_high_water = 100,
    // then commits signed hybrid checkpoint 200
    await appendCriticalBatch(
      writer,
      PRODUCTION_INTERVAL,
      storedIdentity.identity_id,
      101
    );

    // Append 201 without flush() (flush() triggers a durable-flush-due checkpoint) ->
    // entry 201 is durably persisted on disk carrying signed_checkpoint_high_water = 200
    // while the checkpoint set remains [100, 200].
    await writer.appendCritical({
      layer: "l2",
      operation: "state_write",
      identity_id: storedIdentity.identity_id,
      result: "success",
      details: { step: 201 },
    });

    return {
      storage,
      masterKey,
      storedIdentity,
      headAtCp1: Uint8Array.from(headAtCp1),
    };
  }

  it("1. Clean multi-checkpoint hybrid chain verifies PASS locally and offline", async () => {
    const { storage, masterKey, storedIdentity } =
      await buildProductionHybridFortressChain();

    // Fresh bare production reader verifies all 201 entries and both hybrid checkpoints
    const reader = new AuditLog(storage, masterKey);
    const queryResult = await reader.query({ limit: 250 });
    expect(queryResult.integrity_findings).toEqual([]);
    expect(queryResult.total).toBe(201);

    const jsonl = await collectExportJsonl(storage);
    const records = parseJsonl(jsonl);
    const entries = records.filter((r): r is EntryExportRecord => r.type === "entry");
    const checkpoints = records.filter(
      (r): r is CheckpointExportRecord => r.type === "checkpoint"
    );
    expect(entries).toHaveLength(201);
    expect(checkpoints).toHaveLength(2);

    // Verify high-water progression on exported entries
    expect(entries[0]!.signed_checkpoint_high_water).toBeUndefined();
    expect(entries[99]!.signed_checkpoint_high_water).toBeUndefined();
    expect(entries[100]!.signed_checkpoint_high_water).toBe(100);
    expect(entries[199]!.signed_checkpoint_high_water).toBe(100);
    expect(entries[200]!.signed_checkpoint_high_water).toBe(200);

    // Verify hybrid metadata on exported checkpoints
    for (const cp of checkpoints) {
      expect(cp.unsigned).toBe(false);
      expect(cp.signature_algorithm).toBe("Ed25519+ML-DSA-87");
      expect(cp.signature_suite).toBe(HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID);
      expect(cp.public_key).toBe(storedIdentity.public_key);
      expect(cp.pq_public_key).toBe(storedIdentity.pq_public_key);
      expect(cp.signature).toBeTruthy();
      expect(cp.pq_signature).toBeTruthy();
    }

    // Offline CLI verifier with pinned --public-key AND --pq-public-key -> PASS (exit 0)
    const parsedArgs = parseVerifyArgs([
      "--input",
      "chain.jsonl",
      "--public-key",
      storedIdentity.public_key,
      "--pq-public-key",
      storedIdentity.pq_public_key!,
    ]);
    expect(parsedArgs.pqPublicKey).toBe(storedIdentity.pq_public_key);

    const report = verifyAuditChainContent(jsonl, {
      publicKey: parsedArgs.publicKey,
      pqPublicKey: parsedArgs.pqPublicKey,
    });
    expect(report.verdict).toBe("PASS");
    expect(report.entries_verified).toBe(201);
    expect(report.checkpoints_verified).toBe(2);
    expect(report.signatures_verified).toBe(2);
    expect(report.findings).toEqual([]);
    expect(auditChainVerifyExitCode(report, true)).toBe(AUDIT_CHAIN_VERIFY_EXIT_OK);

    // Offline CLI verifier with --trust-embedded also verifies BOTH halves
    const embeddedReport = verifyAuditChainContent(jsonl, { trustEmbedded: true });
    expect(embeddedReport.verdict).toBe("PASS");
    expect(embeddedReport.signatures_verified).toBe(2);
  });

  it("2. Entry ciphertext tamper fails closed locally and offline", async () => {
    const { storage, masterKey, storedIdentity } =
      await buildProductionHybridFortressChain();

    const entryMetas = (await storage.list(AUDIT_NAMESPACE)).sort((a, b) =>
      a.key.localeCompare(b.key)
    );
    const targetKey = entryMetas[50]!.key;
    const targetObj = JSON.parse(
      bytesToString((await storage.read(AUDIT_NAMESPACE, targetKey))!)
    ) as { encrypted_payload_bytes: string };
    targetObj.encrypted_payload_bytes = flipBase64urlBit(
      targetObj.encrypted_payload_bytes,
      4
    );
    await storage.write(
      AUDIT_NAMESPACE,
      targetKey,
      stringToBytes(JSON.stringify(targetObj))
    );

    await expect(new AuditLog(storage, masterKey).query({})).rejects.toBeInstanceOf(
      AuditIntegrityError
    );

    const jsonl = await collectExportJsonl(storage);
    const report = verifyAuditChainContent(jsonl, {
      publicKey: storedIdentity.public_key,
      pqPublicKey: storedIdentity.pq_public_key,
    });
    expect(report.verdict).toBe("FAIL");
    expect(report.findings.some((f) => f.kind === "entry_hash_mismatch")).toBe(true);
    expect(auditChainVerifyExitCode(report, true)).toBe(
      AUDIT_CHAIN_VERIFY_EXIT_STRICT_FINDINGS
    );
  });

  it("3. Ed25519 signature half mutated (ML-DSA-87 intact) fails closed locally and offline", async () => {
    const { storage, masterKey, storedIdentity } =
      await buildProductionHybridFortressChain();

    const cpKey = `audit-checkpoint-${String(100).padStart(20, "0")}`;
    const cp = JSON.parse(
      bytesToString((await storage.read(AUDIT_CHECKPOINT_NAMESPACE, cpKey))!)
    ) as AuditCheckpointRecord;
    cp.signature = flipBase64urlBit(cp.signature!, 12);
    await storage.write(
      AUDIT_CHECKPOINT_NAMESPACE,
      cpKey,
      stringToBytes(JSON.stringify(cp))
    );

    await expect(new AuditLog(storage, masterKey).query({})).rejects.toBeInstanceOf(
      AuditIntegrityError
    );
    const lenient = new AuditLog(storage, masterKey, { integrityMode: "lenient" });
    const res = await lenient.query({});
    expect(
      res.integrity_findings.some(
        (f) => f.kind === "checkpoint_signature_mismatch" && f.sequence === 100
      )
    ).toBe(true);

    const jsonl = await collectExportJsonl(storage);
    const report = verifyAuditChainContent(jsonl, {
      publicKey: storedIdentity.public_key,
      pqPublicKey: storedIdentity.pq_public_key,
    });
    expect(report.verdict).toBe("FAIL");
    expect(
      report.findings.some(
        (f) => f.kind === "checkpoint_signature_invalid" && f.seq === 100
      )
    ).toBe(true);
  });

  it("4. ML-DSA-87 signature half mutated (Ed25519 intact) fails closed locally and offline", async () => {
    const { storage, masterKey, storedIdentity } =
      await buildProductionHybridFortressChain();

    const cpKey = `audit-checkpoint-${String(200).padStart(20, "0")}`;
    const cp = JSON.parse(
      bytesToString((await storage.read(AUDIT_CHECKPOINT_NAMESPACE, cpKey))!)
    ) as AuditCheckpointRecord;
    cp.pq_signature = flipBase64urlBit(cp.pq_signature!, 500);
    await storage.write(
      AUDIT_CHECKPOINT_NAMESPACE,
      cpKey,
      stringToBytes(JSON.stringify(cp))
    );

    await expect(new AuditLog(storage, masterKey).query({})).rejects.toBeInstanceOf(
      AuditIntegrityError
    );
    const lenient = new AuditLog(storage, masterKey, { integrityMode: "lenient" });
    const res = await lenient.query({});
    expect(
      res.integrity_findings.some(
        (f) => f.kind === "checkpoint_signature_mismatch" && f.sequence === 200
      )
    ).toBe(true);

    const jsonl = await collectExportJsonl(storage);
    const report = verifyAuditChainContent(jsonl, {
      publicKey: storedIdentity.public_key,
      pqPublicKey: storedIdentity.pq_public_key,
    });
    expect(report.verdict).toBe("FAIL");
    expect(
      report.findings.some(
        (f) => f.kind === "checkpoint_signature_invalid" && f.seq === 200
      )
    ).toBe(true);

    // Also fails under --trust-embedded
    const embeddedReport = verifyAuditChainContent(jsonl, { trustEmbedded: true });
    expect(embeddedReport.verdict).toBe("FAIL");
    expect(
      embeddedReport.findings.some(
        (f) => f.kind === "checkpoint_signature_invalid" && f.seq === 200
      )
    ).toBe(true);
  });

  it("5. PQ-strip downgrade (signature_algorithm -> Ed25519, pq_signature removed) fails closed in AuditLog AND audit-chain verify", async () => {
    const { storage, masterKey, storedIdentity } =
      await buildProductionHybridFortressChain();

    const cpKey = `audit-checkpoint-${String(200).padStart(20, "0")}`;
    const cp = JSON.parse(
      bytesToString((await storage.read(AUDIT_CHECKPOINT_NAMESPACE, cpKey))!)
    ) as AuditCheckpointRecord;
    cp.signature_algorithm = "Ed25519";
    delete cp.signature_suite;
    delete cp.pq_signature;
    delete cp.pq_public_key;
    await storage.write(
      AUDIT_CHECKPOINT_NAMESPACE,
      cpKey,
      stringToBytes(JSON.stringify(cp))
    );

    // Local AuditLog resolves hybrid identity from _identities and refuses downgrade
    await expect(new AuditLog(storage, masterKey).query({})).rejects.toBeInstanceOf(
      AuditIntegrityError
    );
    const lenient = new AuditLog(storage, masterKey, { integrityMode: "lenient" });
    const res = await lenient.query({});
    expect(
      res.integrity_findings.some(
        (f) => f.kind === "checkpoint_signature_mismatch" && f.sequence === 200
      )
    ).toBe(true);

    // Offline audit-chain verify with pinned hybrid keys refuses downgrade
    const jsonl = await collectExportJsonl(storage);
    const report = verifyAuditChainContent(jsonl, {
      publicKey: storedIdentity.public_key,
      pqPublicKey: storedIdentity.pq_public_key,
    });
    expect(report.verdict).toBe("FAIL");
    expect(
      report.findings.some(
        (f) => f.kind === "checkpoint_signature_invalid" && f.seq === 200
      )
    ).toBe(true);
  });

  it("6. Signing-head replay + tail checkpoint deletion fails closed locally via signed_checkpoint_high_water AND offline in audit-chain verify", async () => {
    const { storage, masterKey, storedIdentity, headAtCp1 } =
      await buildProductionHybridFortressChain();

    // Attack: delete tail checkpoint 200 AND replay authentic earlier __signing_head from checkpoint 100!
    const cp2Key = `audit-checkpoint-${String(200).padStart(20, "0")}`;
    await storage.delete(AUDIT_CHECKPOINT_NAMESPACE, cp2Key);
    await storage.write(AUDIT_CHECKPOINT_NAMESPACE, AUDIT_SIGNING_HEAD_KEY, headAtCp1);

    // Entry 201 carries signed_checkpoint_high_water = 200 inside its hash-chained
    // and __head_anchor-MAC'd envelope, catching the signing-head replay locally!
    await expect(new AuditLog(storage, masterKey).query({})).rejects.toBeInstanceOf(
      AuditIntegrityError
    );
    const lenient = new AuditLog(storage, masterKey, { integrityMode: "lenient" });
    const res = await lenient.query({});
    const downgrades = res.integrity_findings.filter(
      (f) => f.kind === "checkpoint_signing_downgrade"
    );
    expect(downgrades.some((f) => f.variant === "high-water-tail-deleted")).toBe(true);
    expect(downgrades.some((f) => f.variant === "signing-head-replay")).toBe(true);

    // And offline audit-chain verify catches the deleted tail checkpoint without any control records!
    const jsonl = await collectExportJsonl(storage);
    const report = verifyAuditChainContent(jsonl, {
      publicKey: storedIdentity.public_key,
      pqPublicKey: storedIdentity.pq_public_key,
    });
    expect(report.verdict).toBe("FAIL");
    expect(
      report.findings.some(
        (f) =>
          f.kind === "checkpoint_high_water_mismatch" &&
          f.expected === 200 &&
          f.actual === 100
      )
    ).toBe(true);
  });

  it("enforces offline key-flag completeness (--public-key alone on hybrid fails closed; --pq-public-key alone fails closed) and hybrid rotation continuity", async () => {
    const { storage, masterKey, storedIdentity } =
      await buildProductionHybridFortressChain();

    const jsonl = await collectExportJsonl(storage);

    // --public-key alone on a hybrid checkpoint -> checkpoint_signature_missing_key
    const edOnlyReport = verifyAuditChainContent(jsonl, {
      publicKey: storedIdentity.public_key,
    });
    expect(edOnlyReport.verdict).toBe("FAIL");
    expect(
      edOnlyReport.findings.some(
        (f) => f.kind === "checkpoint_signature_missing_key"
      )
    ).toBe(true);

    // --pq-public-key alone without --public-key -> checkpoint_signature_missing_key
    const pqOnlyReport = verifyAuditChainContent(jsonl, {
      pqPublicKey: storedIdentity.pq_public_key,
    });
    expect(pqOnlyReport.verdict).toBe("FAIL");
    expect(
      pqOnlyReport.findings.some(
        (f) => f.kind === "checkpoint_signature_missing_key"
      )
    ).toBe(true);

    // Non-monotonic signed_checkpoint_high_water regression fails closed offline
    const parsedRecords = parseJsonl(jsonl);
    const regressedRecords = parsedRecords.map((r) =>
      r.type === "entry" && r.seq === 150
        ? { ...r, signed_checkpoint_high_water: 50 }
        : r
    );
    const regressedReport = verifyAuditChainRecords(regressedRecords, {
      publicKey: storedIdentity.public_key,
      pqPublicKey: storedIdentity.pq_public_key,
    });
    expect(regressedReport.verdict).toBe("FAIL");
    expect(
      regressedReport.findings.some(
        (f) => f.kind === "checkpoint_high_water_mismatch" && f.seq === 150
      )
    ).toBe(true);

    // Hybrid key rotation continuity: rotate primary hybrid identity, append another
    // 100 critical entries -> checkpoint 301 signs with new hybrid key, and BOTH
    // pre-rotation (100, 200) and post-rotation (301) hybrid checkpoints verify cleanly!
    const mgr = new IdentityManager(storage, masterKey);
    await mgr.load();
    const rotated = await mgr.rotate(
      storedIdentity.identity_id,
      "post-checkpoint-200 scheduled hybrid rotation"
    );
    expect(rotated).not.toBeNull();
    const sLog = new AuditLog(storage, masterKey);
    await sLog.query({ limit: 1 });

    const writer2 = new AuditLog(storage, masterKey);
    await appendCriticalBatch(
      writer2,
      PRODUCTION_INTERVAL,
      storedIdentity.identity_id,
      202
    );
    await sLog.appendCritical({ layer: "l2", operation: "state_write", identity_id: storedIdentity.identity_id, result: "success" });

    const readerAfterRotate = new AuditLog(storage, masterKey);
    const afterRotateQuery = await readerAfterRotate.query({ limit: 350 });
    expect(afterRotateQuery.integrity_findings).toEqual([]);
    expect(afterRotateQuery.total).toBe(302);

    expect(edOnlyReport.signatures_verified).toBe(0);
    expect(edOnlyReport.findings.map((f) => f.kind)).toEqual(["checkpoint_signature_missing_key", "checkpoint_signature_missing_key", "checkpoint_high_water_mismatch"]);
    const pub = storedIdentity.public_key, pqPub = storedIdentity.pq_public_key;
    for (const c of parsedRecords.filter((r): r is CheckpointExportRecord => r.type === "checkpoint")) {
      expect([c.signature!.length, fromBase64urlStrict(c.signature!).length, c.pq_signature!.length, fromBase64urlStrict(c.pq_signature!).length]).toEqual([86, ED25519_SIGNATURE_BYTES, 6170, ML_DSA_87_SIGNATURE_BYTES]);
    }
    for (const keepSuite of [undefined, HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID] as const) {
      const sJ = parsedRecords.map((r) => (r.type === "checkpoint" && r.checkpoint_sequence === 200 ? JSON.stringify({ ...r, signature_algorithm: "Ed25519", signature_suite: keepSuite, pq_signature: undefined, pq_public_key: undefined }) : JSON.stringify(r))).join("\n");
      for (const o of [{ publicKey: pub, pqPublicKey: pqPub }, { publicKey: pub }, { trustEmbedded: true }]) {
        expect(verifyAuditChainContent(sJ, o).findings.some((f) => f.kind === "checkpoint_signature_invalid" && f.seq === 200)).toBe(true);
      }
    }
    expect(verifyAuditChainRecords(parsedRecords.map((r) => (r.type === "checkpoint" && r.checkpoint_sequence === 200 ? { ...r, signature: flipBase64urlBit(r.signature!, 2) } : r)), { publicKey: pub, pqPublicKey: pqPub }).findings.some((f) => f.kind === "checkpoint_high_water_mismatch")).toBe(true);
    expect(() => rotateKeys(rotated!.updatedIdentity, derivePurposeKey(masterKey, "identity-encryption"), "d")).toThrow(/downgrade/i);
    const rRecs = parseJsonl(await collectExportJsonl(storage));
    expect(rRecs.find((r): r is EntryExportRecord => r.type === "entry" && r.seq === 302)!.signed_checkpoint_high_water).toBe(301);
    const cp3 = rRecs.find((r): r is CheckpointExportRecord => r.type === "checkpoint" && r.checkpoint_sequence === 301)!;
    expect([cp3.signature_suite, cp3.public_key, cp3.pq_public_key, fromBase64urlStrict(cp3.signature!).length, fromBase64urlStrict(cp3.pq_signature!).length]).toEqual([HYBRID_ML_DSA_87_SIGNATURE_SUITE_ID, rotated!.updatedIdentity.public_key, rotated!.updatedIdentity.pq_public_key, ED25519_SIGNATURE_BYTES, ML_DSA_87_SIGNATURE_BYTES]);
    const pLog = new AuditLog(storage, masterKey); await pLog.query({ limit: 1 });
    const tK = (await storage.list(AUDIT_NAMESPACE)).map((m) => m.key).sort().at(-1)!, oT = (await storage.read(AUDIT_NAMESPACE, tK))!;
    await storage.write(AUDIT_NAMESPACE, tK, stringToBytes(JSON.stringify({ ...(JSON.parse(bytesToString(oT)) as PersistedAuditEnvelopeV2), signed_checkpoint_high_water: 999999 })));
    await expect(pLog.appendCritical({ layer: "l2", operation: "state_write", identity_id: storedIdentity.identity_id, result: "success" })).rejects.toThrow();
    await storage.write(AUDIT_NAMESPACE, tK, oT);
    const h200 = (await storage.read(AUDIT_CHECKPOINT_NAMESPACE, AUDIT_SIGNING_HEAD_KEY))!;
    await storage.delete(AUDIT_CHECKPOINT_NAMESPACE, `audit-checkpoint-${String(301).padStart(20, "0")}`);
    await storage.delete(AUDIT_CHECKPOINT_NAMESPACE, AUDIT_SIGNING_HEAD_KEY);
    await new AuditLog(storage, masterKey, { integrityMode: "lenient" }).query({});
    expect((JSON.parse(bytesToString((await storage.read(AUDIT_CHECKPOINT_NAMESPACE, AUDIT_SIGNING_HEAD_KEY))!)) as { data: unknown }).data).toMatchObject({ highest_signed_checkpoint_sequence: 0, hard_downgrade_ever_latched: true });
    const { entry_hash: _eh, ...low } = { ...(JSON.parse(bytesToString(oT)) as PersistedAuditEnvelopeV2), signed_checkpoint_high_water: 200 };
    await storage.write(AUDIT_NAMESPACE, tK, stringToBytes(JSON.stringify({ ...low, entry_hash: _eh })));
    expect(verifyAuditChainContent(await collectExportJsonl(storage), { publicKey: pub }).findings.some((f) => f.kind === "entry_hash_mismatch" && f.seq === 302)).toBe(true);
    await storage.write(AUDIT_NAMESPACE, tK, stringToBytes(JSON.stringify({ ...low, entry_hash: computeAuditEntryHash(low) })));
    await storage.write(AUDIT_CHECKPOINT_NAMESPACE, AUDIT_SIGNING_HEAD_KEY, h200);
    expect((await new AuditLog(storage, masterKey, { integrityMode: "lenient" }).query({})).integrity_findings.some((f) => f.kind === "tail_anchor_invalid")).toBe(true);
    const twS = new MemoryStorage(), twM = generateRandomKey(), twId = createHybridIdentity("tw", twM, "recovery-key").storedIdentity;
    await new IdentityManager(twS, twM).save(twId);
    const wA = new AuditLog(twS, twM, { checkpointInterval: 2 }), wB = new AuditLog(twS, twM, { checkpointInterval: 2 });
    await appendCriticalBatch(wA, 2, twId.identity_id, 1);
    await wB.query({ limit: 1 });
    const rw = twS.write.bind(twS); let fault = false;
    twS.write = (async (ns: string, k: string, v: Uint8Array) => { if (!fault && ns === AUDIT_CHECKPOINT_NAMESPACE && k === AUDIT_SIGNING_HEAD_KEY) { fault = true; throw new Error("fault"); } return rw(ns, k, v); }) as typeof twS.write;
    await appendCriticalBatch(wA, 2, twId.identity_id, 3);
    expect(fault).toBe(true);
    twS.write = rw;
    await wA.appendCritical({ layer: "l2", operation: "state_write", identity_id: twId.identity_id, result: "success" });
    expect((JSON.parse(bytesToString((await twS.read(AUDIT_CHECKPOINT_NAMESPACE, AUDIT_SIGNING_HEAD_KEY))!)) as { data: { highest_signed_checkpoint_sequence: number } }).data.highest_signed_checkpoint_sequence).toBe(2);
    await wB.appendCritical({ layer: "l2", operation: "state_write", identity_id: twId.identity_id, result: "success" });
    expect((await new AuditLog(twS, twM).query({ limit: 10 })).integrity_findings).toEqual([]);
    const twJ = await collectExportJsonl(twS), twR = parseJsonl(twJ);
    expect([5, 6].map((s) => twR.find((r): r is EntryExportRecord => r.type === "entry" && r.seq === s)!.signed_checkpoint_high_water)).toEqual([4, 4]);
    expect(verifyAuditChainContent(twJ, { publicKey: twId.public_key, pqPublicKey: twId.pq_public_key }).verdict).toBe("PASS");
  });
});
