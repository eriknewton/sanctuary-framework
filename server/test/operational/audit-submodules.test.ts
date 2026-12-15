import { describe, expect, it } from "vitest";
import { MemoryStorage } from "../../src/storage/memory.js";
import { generateRandomKey } from "../../src/core/random.js";
import {
  BoundedVerificationEntries,
  compareAuditKeys,
  constantTimeEqual,
  isHardIntegrityFinding,
  isPersistedAuditEnvelopeV2,
  parseCheckpointKeySequence,
  parseEntryKeySequence,
} from "../../src/operational/audit/types.js";
import {
  AuditLogPersistenceError,
  AuditPersistenceError,
  auditBootIdentityKind,
  auditGuardExpectedDirOwnerUid,
  classifyFailure,
  resolveSelfHeldStaleLockMs,
  resolveWriteLockHoldDeadlineMs,
} from "../../src/operational/audit/errors-and-config.js";
import {
  OrderedAuditBodyReads,
  streamPersistedEntryBodies,
} from "../../src/operational/audit/read-scheduler.js";
import {
  buildAuditStoreSplitBoundaryEnvelope,
  checkSealedPrefixCompleteness,
  deriveAuditEpochKeys,
  deriveAuditStoreSplitBoundaryMacKey,
  readAuditEpochKeys,
  readAuditStoreSplitEstablishedMarker,
  readCustodyEpochCount,
  validateAuditStoreSplitBoundaryBytes,
  writeAuditEpochRecord,
  writeAuditStoreSplitEstablishedMarker,
} from "../../src/operational/audit/epoch-and-split-records.js";
import {
  CALL_OUTCOME_SUCCESS_OPERATION,
  agentVisibleEntries,
  filterAndPageAuditEntries,
} from "../../src/operational/audit/query-and-anchors.js";
import {
  computeRetentionSignature,
  computeRotationDeleteCount,
  normalizeAuditEntry,
  parseSigningHeadData,
  trimInMemoryRetentionWindow,
} from "../../src/operational/audit/retention-helpers.js";

describe("operational/audit extracted submodules", () => {
  it("validates key sequence parsers, envelope guards, constant-time MAC equality, and bounded cache eviction", () => {
    expect(parseEntryKeySequence("entry-00000000000000000042-1700000000000-0")).toBe(42);
    expect(parseEntryKeySequence("legacy-key")).toBeNull();
    expect(parseCheckpointKeySequence("audit-checkpoint-00000000000000000100")).toBe(100);
    expect(parseCheckpointKeySequence("audit-checkpoint-bad")).toBeNull();
    expect(compareAuditKeys("entry-00000000000000000001-a", "entry-00000000000000000002-a")).toBeLessThan(0);

    const a = new Uint8Array([1, 2, 3, 4]);
    const b = new Uint8Array([1, 2, 3, 4]);
    const c = new Uint8Array([1, 2, 3, 5]);
    expect(constantTimeEqual(a, b)).toBe(true);
    expect(constantTimeEqual(a, c)).toBe(false);

    expect(isHardIntegrityFinding({ kind: "entry_malformed", message: "bad" })).toBe(true);
    expect(isHardIntegrityFinding({ kind: "checkpoint_signing_head_recovered", severity: "warn", message: "warn" })).toBe(false);

    expect(
      isPersistedAuditEnvelopeV2({
        schema_version: 2,
        sequence: 1,
        prev_hash: "0".repeat(64),
        entry_hash: "a".repeat(64),
        timestamp: "2026-12-14T00:00:00.000Z",
        encrypted_payload_bytes: "payload",
      }),
    ).toBe(true);

    const bounded = new BoundedVerificationEntries<number>(2);
    bounded.retain("k1", 1).retain("k2", 2).retain("k3", 3);
    expect(bounded.size).toBe(2);
    expect(bounded.evicted).toBe(1);
    expect([...bounded.entries.keys()]).toEqual(["k2", "k3"]);
  });

  it("classifies persistence failures, enforces lock deadline bounds, and classifies boot identity formats", () => {
    const enospc = Object.assign(new Error("full"), { code: "ENOSPC" });
    expect(classifyFailure(enospc)).toBe("storage_full");
    const multi = new AuditLogPersistenceError([new AuditPersistenceError("m1", "disk_failure"), enospc], 2);
    expect(multi.classification).toBe("multiple");
    expect(multi.message).toContain("3 audit persistence writes failed, 2 of them success markers");

    expect(resolveWriteLockHoldDeadlineMs(15_000)).toBe(15_000);
    expect(() => resolveWriteLockHoldDeadlineMs(0)).toThrow(/positive finite/);
    expect(() => resolveSelfHeldStaleLockMs(15_000, 15_000)).toThrow(/strictly greater/);
    expect(resolveSelfHeldStaleLockMs(30_000, 15_000)).toBe(30_000);

    expect(auditBootIdentityKind("123e4567-e89b-12d3-a456-426614174000")).toBe("uuid");
    expect(auditBootIdentityKind("{ sec = 1700000000, usec = 0 } Thu Nov 14")).toBe("boottime");
    expect(auditBootIdentityKind("not-a-boot-id")).toBe("unknown");
    expect(auditGuardExpectedDirOwnerUid(0, { uid: 502 })).toBe(502);
    expect(auditGuardExpectedDirOwnerUid(501, { uid: 502 })).toBe(501);
  });

  it("streams entry and checkpoint reads in deterministic key order under bounded concurrency", async () => {
    const storage = new MemoryStorage();
    await storage.write("_audit", "k1", new Uint8Array([10]));
    await storage.write("_audit", "k2", new Uint8Array([20]));
    await storage.write("_audit", "k3", new Uint8Array([30]));

    const ordered = new OrderedAuditBodyReads(storage, "_audit", ["k1", "k2", "k3"]);
    const seen: string[] = [];
    while (true) {
      const step = await ordered.next();
      if (step.phase !== "state_DECIDING") break;
      expect(step.outcome.state).toBe("read");
      seen.push(step.key);
    }
    ordered.stop();
    expect(seen).toEqual(["k1", "k2", "k3"]);

    const streamed: number[] = [];
    for await (const item of streamPersistedEntryBodies(storage, "_audit", [
      { key: "k1", namespace: "_audit", size_bytes: 1, modified_at: "2026-12-14T00:00:00.000Z" },
      { key: "k2", namespace: "_audit", size_bytes: 1, modified_at: "2026-12-14T00:00:00.000Z" },
      { key: "k3", namespace: "_audit", size_bytes: 1, modified_at: "2026-12-14T00:00:00.000Z" },
    ])) {
      if (item.outcome.state === "read" && item.outcome.raw) streamed.push(item.outcome.raw[0]!);
    }
    expect(streamed).toEqual([10, 20, 30]);
  });

  it("round-trips authenticated custody-epoch records, split boundaries, and sealed-prefix completeness checks", async () => {
    const storage = new MemoryStorage();
    const master = generateRandomKey();
    const epochKeys = deriveAuditEpochKeys(master);
    expect(await readCustodyEpochCount(storage, epochKeys)).toEqual({ status: "absent" });

    const priorKey = generateRandomKey();
    await writeAuditEpochRecord(storage, epochKeys, [
      { rotation_id: "rot-1", rotated_at: "2026-12-14T00:00:00.000Z", key: priorKey },
    ]);
    expect(await readCustodyEpochCount(storage, epochKeys)).toEqual({ status: "present", count: 1 });
    const unwrapped = await readAuditEpochKeys(storage, epochKeys);
    expect(unwrapped).toHaveLength(1);
    expect(Buffer.from(unwrapped[0]!)).toEqual(Buffer.from(priorKey));

    const splitMacKey = deriveAuditStoreSplitBoundaryMacKey(master);
    expect(await readAuditStoreSplitEstablishedMarker(storage, splitMacKey)).toBe("absent");
    await writeAuditStoreSplitEstablishedMarker(storage, splitMacKey);
    expect(await readAuditStoreSplitEstablishedMarker(storage, splitMacKey)).toBe("present");

    const rawBoundary = Buffer.from(
      buildAuditStoreSplitBoundaryEnvelope(splitMacKey, {
        sealed_tip_sequence: 2,
        sealed_base_sequence: 1,
        sealed_tip_entry_hash: "b".repeat(64),
        daemon_namespace: "_audit-daemon",
        sealed_at: "2026-12-14T00:00:00.000Z",
      }),
      "utf8",
    );
    const verifiedBoundary = validateAuditStoreSplitBoundaryBytes(rawBoundary, splitMacKey);
    expect(verifiedBoundary.status).toBe("valid");

    const findings: Array<{ kind: string }> = [];
    checkSealedPrefixCompleteness(
      [{ key: "entry-00000000000000000002-1-0" }],
      2,
      1,
      findings as never,
    );
    expect(findings).toHaveLength(1);
    expect(findings[0]!.kind).toBe("sealed_prefix_incomplete");
  });

  it("filters agent-visible call scopes, trims retention windows, and strictly parses signing-head payloads", () => {
    const e1 = normalizeAuditEntry(
      { timestamp: "2026-12-14T00:00:01.000Z", layer: "l2", operation: "state_write", identity_id: "id-1", result: "success" },
      "0011223344556677",
    );
    const e2 = normalizeAuditEntry(
      { timestamp: "2026-12-14T00:00:02.000Z", layer: "l2", operation: "state_write", identity_id: "id-1", result: "success" },
      "8899aabbccddeeff",
    );
    const marker1 = normalizeAuditEntry(
      {
        timestamp: "2026-12-14T00:00:03.000Z",
        layer: "l2",
        operation: CALL_OUTCOME_SUCCESS_OPERATION,
        identity_id: "system",
        result: "success",
        details: { call_ref: "0011223344556677", outcome: "success" },
      },
      undefined,
    );
    const retained = [e1, e2, marker1];
    expect(agentVisibleEntries(retained)).toEqual([e1, marker1]);

    const paged = filterAndPageAuditEntries(
      retained,
      [
        { sequence: 1, entry_hash: "1".repeat(64) },
        { sequence: 2, entry_hash: "2".repeat(64) },
        { sequence: 3, entry_hash: "3".repeat(64) },
      ],
      [],
      { agent_visible: true, with_sequences: true },
    );
    expect(paged.entries).toEqual([e1]);
    expect(paged.total).toBe(1);
    expect(paged.sequences).toEqual([{ sequence: 1 }]);

    const entries = [e1, e2, marker1];
    const chain = [
      { sequence: 1, entry_hash: "1".repeat(64) },
      { sequence: 2, entry_hash: "2".repeat(64) },
      { sequence: 3, entry_hash: "3".repeat(64) },
    ];
    const hashes = ["h1", "h2", "h3"];
    trimInMemoryRetentionWindow(2, entries, chain, [], hashes);
    expect(entries).toHaveLength(2);
    expect(chain.map((c) => c.sequence)).toEqual([2, 3]);
    expect(hashes).toEqual(["h2", "h3"]);

    expect(
      computeRotationDeleteCount(
        [{ size_bytes: 60 }, { size_bytes: 60 }, { size_bytes: 60 }],
        2,
        1000,
        1,
      ),
    ).toBe(2);
    expect(computeRetentionSignature(["k1", "k2", "k3"])).toBe("3:k1:k3");

    expect(
      parseSigningHeadData(
        {
          incident_count: 1,
          first_incident_sequence: 10,
          last_incident_sequence: 10,
          recent: [{ sequence: 10, reason_class: "signing_failed" }],
          highest_signed_checkpoint_sequence: 20,
          lowest_signed_checkpoint_sequence: 10,
          latched: [],
          latched_evicted_count: 0,
          hard_downgrade_ever_latched: false,
        },
        ["identity_unreadable", "identity_undecryptable", "signing_failed"],
      )?.highest_signed_checkpoint_sequence,
    ).toBe(20);
    expect(parseSigningHeadData({ bad: true }, ["signing_failed"])).toBeNull();
  });
});
