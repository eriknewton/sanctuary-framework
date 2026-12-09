/** Served destination rows share the digest's existing verdict evidence gate. */
import { describe, expect, it, vi } from "vitest";
import { ed25519 } from "@noble/curves/ed25519";
import { AuditLog } from "../../src/operational/audit-log.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { generateRandomKey } from "../../src/core/random.js";
import { buildAuditDigest } from "../../src/principal-policy/posture.js";
import { producerSigningBytes } from "../../src/castle-wall/runtime/producer-signature.js";
import * as C from "../../src/castle-wall/constants.js";
import { FLOW_COALESCE_SUMMARY_OPERATION } from "../../src/castle-wall/runtime/macos-flow-coalescing.js";
import { capStalePanel } from "../../src/principal-policy/panel-producer.js";

const NOW = Date.parse("2026-10-14T12:00:00Z");
const DAY = 24 * 60 * 60 * 1000;
const SUBJECT = "fortress:test/uid-503";
const key = ed25519.utils.randomPrivateKey();
const publicKey = Buffer.from(ed25519.getPublicKey(key)).toString("base64url");
const log = () => new AuditLog(new MemoryStorage(), generateRandomKey());
async function append(audit: AuditLog, seq: number, options: {
  host?: string | null; ip?: string; port?: number; operation?: string;
  signedOperation?: string; captured?: number; forged?: boolean; provenance?: boolean;
  storedHost?: string; timestamp?: string;
} = {}) {
  const operation = options.operation ?? "egress_blocked";
  const captured = options.captured ?? NOW - 1000;
  const canonical = JSON.stringify({ timestamp: new Date(captured).toISOString(), layer: "l1",
    operation: options.signedOperation ?? operation, identity_id: SUBJECT, result: "blocked",
    details: { dest_host: options.host === undefined ? "blocked.example" : options.host, dest_ip: options.ip, dest_port: options.port } });
  const signature = ed25519.sign(producerSigningBytes(canonical, captured, seq), options.forged ? ed25519.utils.randomPrivateKey() : key);
  await audit.appendCritical({ layer: "l1", operation, identity_id: SUBJECT, result: "success",
    timestamp: options.timestamp ?? new Date(NOW - 1000).toISOString(), details: {
      seq, dest_host: options.storedHost ?? "stored.example",
      ...(options.provenance === false ? {} : { [C.CASTLE_WALL_AUDIT_PROVENANCE_KEY]: C.CASTLE_WALL_AUDIT_PROVENANCE_VALUE }),
      [C.CASTLE_WALL_PRODUCER_SIG_DETAIL_KEY]: Buffer.from(signature).toString("base64url"),
      [C.CASTLE_WALL_PRODUCER_KID_DETAIL_KEY]: C.CASTLE_WALL_PRODUCER_SIG_KEY_ID_V1,
      [C.CASTLE_WALL_PRODUCER_SIGNED_CANONICAL_DETAIL_KEY]: canonical,
      [C.CASTLE_WALL_PRODUCER_CAPTURED_AT_MS_DETAIL_KEY]: captured,
      [C.CASTLE_WALL_EVIDENCE_BASIS_DETAIL_KEY]: C.CASTLE_WALL_EVIDENCE_BASIS_PRODUCER_SIGNED,
      [C.CASTLE_WALL_PRODUCER_SUBJECT_BINDING_DETAIL_KEY]: C.CASTLE_WALL_PRODUCER_SUBJECT_BINDING_SIGNED_IDENTITY_ID,
    } });
}
const digest = (auditLog: AuditLog) => buildAuditDigest({ auditLog, originMachine: "fortress:test", protectionClaimSubject: SUBJECT, now: NOW, pinnedProducerKeyB64url: publicKey });

// Must match the count gate table in principal-policy/posture.ts and blockedActivityReason in dashboard/v1_1/client.ts.
describe("blocked activity gate table", () => {
  for (const reason of ["complete", "retention", "sealed_region", "sealed_suffix", "moving_head", "coverage_unknown",
    "findings", "missing_key", "failed_read", "read_limit", "sealed_and_cut", "retained_read_cut", "retained_read_failed"] as const) {
    it(`tables old and new counts for ${reason}`, async () => {
      const audit = log(); await append(audit, 1);
      const query = audit.query.bind(audit);
      const verdict = await audit.getAuditChainVerdict();
      if (reason === "retention") {
        vi.spyOn(audit, "getChainHead").mockResolvedValue({ sequence: 2, entry_hash: "fixture" });
        vi.spyOn(audit, "authenticatedRotationFloor").mockResolvedValue({ status: "valid", base_sequence: 2, base_prev_hash: "fixture" });
      }
      if (["sealed_region", "sealed_suffix", "sealed_and_cut"].includes(reason)) vi.spyOn(audit, "getAuditChainVerdict").mockResolvedValue({ ...verdict,
        status: reason === "sealed_suffix" ? "verified_suffix_only" : "verified",
        sealed_region: reason === "sealed_suffix" ? { status: "unreadable", note: "fixture" } : { status: "verified", entries_verified: 1, sealed_tip_sequence: 1 },
      });
      if (reason === "moving_head") {
        const head = await audit.getChainHead();
        vi.spyOn(audit, "getChainHead").mockResolvedValueOnce(head).mockResolvedValue({ ...head, sequence: head.sequence + 1 });
      }
      if (reason === "coverage_unknown") vi.spyOn(audit, "authenticatedRotationFloor").mockResolvedValue({ status: "invalid" });
      if (reason === "findings") vi.spyOn(audit, "getAuditChainVerdict").mockResolvedValue({ ...verdict, status: "findings" });
      if (reason === "failed_read") vi.spyOn(audit, "query").mockRejectedValue(new Error("fixture read failed"));
      if (["read_limit", "sealed_and_cut", "retained_read_cut", "retained_read_failed"].includes(reason)) {
        vi.spyOn(audit, "query").mockImplementation(async options => {
          if (reason === "retained_read_failed" && !options.since) throw new Error("fixture retained read failed");
          const r = await query(options);
          return (reason === "retained_read_cut" ? !options.since : reason !== "retained_read_failed") ? { ...r, total: r.total + 1 } : r;
        });
      }
      const d = await buildAuditDigest({ auditLog: audit, originMachine: "fortress:test", protectionClaimSubject: SUBJECT,
        now: NOW, pinnedProducerKeyB64url: publicKey, producerKeyExpectedButUnavailable: reason === "missing_key" });
      const shown = ["complete", "retention", "sealed_region", "sealed_suffix", "moving_head"].includes(reason);
      expect(d.blocked_activity?.today).toBe(shown ? 1 : null);
      expect(d.blocked_activity?.hour).toBe(shown ? 1 : null);
      expect(d.window_complete && d.chain_verified).toBe(reason === "complete");
      expect(d.blocked_activity?.unavailable_reason).toBe(shown ? null
        : ["read_limit", "sealed_and_cut", "retained_read_cut"].includes(reason) ? "window larger than one read"
        : reason === "coverage_unknown" ? "window coverage not established" : "chain not verified");
      if (shown) {
        expect(d.blocked_activity?.counted_since).toBe(new Date(NOW - 1000).toISOString());
        expect(d.blocked_activity?.as_of).toBe(new Date(NOW).toISOString());
      }
    });
  }
});

it("withholds both new counts and previews when the real panel producer caps a stale observation", async () => {
  const audit = log(); await append(audit, 1);
  const observed = await digest(audit);
  const capped = capStalePanel("digest", observed);
  expect(capped.blocked_activity).toMatchObject({ today: null, hour: null, hour_rows: [], hour_left_out: null,
    repeats_today: null, repeats_hour: null, repeat_rows: [], repeats_left_out: null, unavailable_reason: "audit check not current" });
  expect(observed.blocked_activity?.today).toBe(1);
});

it("bounds repeat previews and separately reports legacy rows, duplicates and invalid counts", async () => {
  const audit = log(); await append(audit, 1);
  const summaries = 12; // Two more than the ten-row repeat preview.
  const provenance = { [C.CASTLE_WALL_AUDIT_PROVENANCE_KEY]: C.CASTLE_WALL_AUDIT_PROVENANCE_VALUE };
  const report = (seq: number) => ({ ...provenance, decision: "drop", coalesced_count: 2,
    consumer_instance_id: "fixture", summary_seq: seq, destination: { host: `repeat-${seq}`, port: 443 },
    first_captured_at: new Date(NOW - DAY).toISOString(), last_captured_at: new Date(NOW - 500).toISOString() });
  const write = (details: Record<string, unknown>) => audit.appendCritical({ layer: "l1", operation: FLOW_COALESCE_SUMMARY_OPERATION,
    identity_id: SUBJECT, result: "success", timestamp: new Date(NOW - 1000).toISOString(), details });
  for (let seq = 1; seq <= summaries; seq++) await write(report(seq));
  await write(report(1)); // A retried summary has the same consumer instance and summary sequence.
  await write({ ...report(99), [C.CASTLE_WALL_AUDIT_PROVENANCE_KEY]: undefined });
  await write({ ...report(99), last_captured_at: undefined });
  for (const count of [-1, 0, 1.5, Number.MAX_SAFE_INTEGER + 1]) await write({ ...report(99), coalesced_count: count });
  await write({ ...report(99), decision: "allow" });
  await write({ ...report(99), last_captured_at: new Date(NOW + 1000).toISOString() });
  const a = (await digest(audit)).blocked_activity!;
  expect(a).toMatchObject({ today: 1, hour: 1, repeats_today: summaries * 2, repeats_hour: summaries * 2, older_repeat_reports: 2, repeats_left_out: 2 });
  expect(a.repeat_rows.map(r => r.destination)).toEqual(Array.from({ length: 10 }, (_, i) => `repeat-${summaries - i}:443`));
  expect(a.hour_rows).toEqual([{ destination: "blocked.example", captured_at: new Date(NOW - 1000).toISOString() }]);
  await write({ ...report(100), coalesced_count: Number.MAX_SAFE_INTEGER }); // Individually valid, but the aggregate would be inexact.
  expect((await digest(audit)).blocked_activity).toMatchObject({ today: 1, hour: 1, repeats_today: null, repeats_hour: null });
});

it("names a repeat by its address, because the wall groups different names on one address", async () => {
  const audit = log(); await append(audit, 1);
  await audit.appendCritical({ layer: "l1", operation: FLOW_COALESCE_SUMMARY_OPERATION, identity_id: SUBJECT, result: "success",
    timestamp: new Date(NOW - 1000).toISOString(), details: { [C.CASTLE_WALL_AUDIT_PROVENANCE_KEY]: C.CASTLE_WALL_AUDIT_PROVENANCE_VALUE,
      decision: "drop", coalesced_count: 6, consumer_instance_id: "fixture", summary_seq: 1,
      destination: { ip: "192.0.2.7", port: 443, protocol: "tcp", host: "first.example" },
      first_captured_at: new Date(NOW - 900).toISOString(), last_captured_at: new Date(NOW - 500).toISOString() } });
  expect((await digest(audit)).blocked_activity!.repeat_rows).toEqual([
    { destination: "192.0.2.7:443 (first name seen: first.example)", count: 6, last_at: new Date(NOW - 500).toISOString() }]);
});

it("takes the wall's own time for an unsigned block, not the time it was written", async () => {
  vi.stubEnv("TZ", "UTC");
  try {
    const now = Date.parse("2026-10-14T00:10:00Z"); const audit = log();
    for (const [host, recorded_at] of [["yesterday", "2026-10-13T19:00:00Z"], ["recent", "2026-10-13T23:50:00Z"], ["today", "2026-10-14T00:05:00Z"], ["future", "2026-10-14T00:11:00Z"]] as const) {
      await audit.appendCritical({ layer: "l1", operation: "egress_blocked", identity_id: SUBJECT, result: "failure", timestamp: "2026-10-14T00:09:00Z",
        details: { [C.CASTLE_WALL_AUDIT_PROVENANCE_KEY]: C.CASTLE_WALL_AUDIT_PROVENANCE_VALUE, recorded_at, destination: { host, port: 443 } } });
    }
    const d = await buildAuditDigest({ auditLog: audit, originMachine: "test", protectionClaimSubject: null, now });
    expect(d.blocked_activity).toMatchObject({ basis: "channel", today: 1, hour: 2 });
    expect(d.blocked_activity!.hour_rows).toEqual([
      { destination: "today:443", captured_at: "2026-10-14T00:05:00.000Z" }, { destination: "recent:443", captured_at: "2026-10-13T23:50:00.000Z" }]);
    expect(d.kernel_blocks).toBe(4); // The old count keeps its write time.
  } finally { vi.unstubAllEnvs(); }
});

it("states a late start of the last hour on its own just after midnight", async () => {
  vi.stubEnv("TZ", "UTC");
  try {
    const now = Date.parse("2026-10-14T00:10:00Z"); const audit = log();
    await audit.appendCritical({ layer: "l1", operation: "fixture", identity_id: SUBJECT, result: "success", timestamp: "2026-10-13T23:50:00.000Z" });
    const d = await buildAuditDigest({ auditLog: audit, originMachine: "test", protectionClaimSubject: null, now });
    expect(d.blocked_activity).toMatchObject({ today: 0, counted_since: null, hour: 0, hour_counted_since: "2026-10-13T23:50:00.000Z" });
  } finally { vi.unstubAllEnvs(); }
});

it("keeps the existing rolling-window duplicate verdict on a 25-hour day", async () => {
  vi.stubEnv("TZ", "America/New_York");
  try {
    const now = Date.parse("2026-11-02T04:45:00Z");
    const audit = log();
    // The first stored copy is in today's extra hour; the second is inside the old rolling window.
    const captured = now - 1000;
    await append(audit, 1, { captured, timestamp: "2026-11-01T04:30:00Z" });
    await append(audit, 1, { captured, timestamp: new Date(captured).toISOString() });
    const d = await buildAuditDigest({ auditLog: audit, originMachine: "fortress:test", protectionClaimSubject: SUBJECT,
      now, pinnedProducerKeyB64url: publicKey });
    expect(d.kernel_blocks).toBe(1);
    expect(d.total_operations).toBe(1);
    expect(d.blocked_activity).toMatchObject({ today: 1, hour: 1 });
  } finally { vi.unstubAllEnvs(); }
});

describe("Overview served digest", () => {
  it("conserves counted blocks in destination rows below the cap", async () => {
    const audit = log();
    await append(audit, 1); await append(audit, 2); await append(audit, 3, { host: null });
    const d = await digest(audit);
    expect(d.blocked_destinations).toEqual([
      { destination: "blocked.example", blocks: 2, last_blocked_at: new Date(NOW - 1000).toISOString() },
      { destination: null, blocks: 1, last_blocked_at: new Date(NOW - 1000).toISOString() },
    ]);
    expect(d.blocked_destinations.reduce((n, row) => n + row.blocks, 0)).toBe(d.kernel_blocks);
    expect(d.blocked_destination_count).toBe(2);
  });
  it("serves the ten largest rows and accounts for the dropped blocks", async () => {
    const audit = log(); let seq = 0;
    // Twelve destinations with frequencies 1..12 exercise the ten-row cap.
    for (let i = 1; i <= 12; i++) for (let j = 0; j < i; j++) await append(audit, ++seq, { host: `host-${i}` });
    const d = await digest(audit);
    expect(d.blocked_destinations).toHaveLength(10);
    expect(d.blocked_destination_count).toBe(12);
    expect(d.blocked_destinations.map(row => row.blocks)).toEqual([12, 11, 10, 9, 8, 7, 6, 5, 4, 3]);
    expect(d.blocked_destinations.reduce((n, row) => n + row.blocks, 0) + 1 + 2).toBe(d.kernel_blocks);
  });
  for (const [name, options, seq] of [
    ["allow", { operation: "egress_allowed", signedOperation: "egress_approved" }, 2],
    ["operator decision", { operation: "operator_decision", signedOperation: "egress_pending" }, 2],
    ["forged signature", { forged: true }, 2],
    ["duplicate", {}, 1],
    ["old capture", { captured: NOW - DAY - 1 }, 2],
    ["signed allow on block", { signedOperation: "egress_approved" }, 2],
    ["no provenance", { provenance: false }, 2],
  ] as const) it(`excludes ${name} from blocked destinations`, async () => {
    const audit = log(); await append(audit, 1);
    const before = await digest(audit);
    await append(audit, seq, options);
    const after = await digest(audit);
    expect(after.blocked_destinations).toEqual([{ destination: "blocked.example", blocks: 1, last_blocked_at: new Date(NOW - 1000).toISOString() }]);
    expect(after.blocked_destinations).toEqual(before.blocked_destinations);
    expect(after.kernel_blocks).toBe(before.kernel_blocks);
    expect(after.blocked_destination_count).toBe(before.blocked_destination_count);
  });
  it("takes the verified signed destination and capture time", async () => {
    const audit = log(); await append(audit, 1, { host: "signed.example", storedHost: "unsigned.example", captured: NOW - 2000 });
    expect((await digest(audit)).blocked_destinations).toEqual([{ destination: "signed.example", blocks: 1, last_blocked_at: new Date(NOW - 2000).toISOString() }]);
  });
  it("bounds labels, sanitizes controls, brackets IPs and validates ports", async () => {
    const audit = log();
    await append(audit, 1, { host: "a".repeat(300), port: 65535 });
    await append(audit, 2, { host: "a\nb", port: -1 });
    await append(audit, 3, { host: null, ip: "::1", port: 0 });
    const labels = (await digest(audit)).blocked_destinations.map(row => row.destination);
    expect(labels).toContain("a".repeat(253) + ":65535");
    expect(labels).toContain("a b"); expect(labels).toContain("[::1]:0");
  });
  it("uses channel details and sorts by frequency, last time and destination", async () => {
    const audit = log();
    for (const [host, timestamp] of [["z", NOW - 1000], ["b", NOW - 2000], ["a", NOW - 2000], [null, NOW - 2000]] as const) {
      await audit.appendCritical({ layer: "l1", operation: "egress_blocked", identity_id: SUBJECT, result: "failure", timestamp: new Date(timestamp).toISOString(), details: {
        [C.CASTLE_WALL_AUDIT_PROVENANCE_KEY]: C.CASTLE_WALL_AUDIT_PROVENANCE_VALUE, destination: { host, port: 443 },
      } });
    }
    const d = await buildAuditDigest({ auditLog: audit, originMachine: "test", protectionClaimSubject: null, now: NOW });
    expect(d.blocked_activity).toMatchObject({ today: 4, hour: 4, basis: "channel" });
    expect(d.blocked_destinations.map(row => row.destination)).toEqual(["z:443", "a:443", "b:443", null]);
  });
  for (const cause of ["unavailable key", "read failure"] as const) it(`serves fail-honest fields for ${cause}`, async () => {
    const audit = log();
    if (cause === "read failure") vi.spyOn(audit, "query").mockRejectedValue(new Error("unreadable"));
    const d = await buildAuditDigest({ auditLog: audit, originMachine: "test", protectionClaimSubject: null, now: NOW, producerKeyExpectedButUnavailable: cause === "unavailable key" });
    expect(d).toMatchObject({ window_complete: false, kernel_allow_overrides: 0, blocked_destinations: [], blocked_destination_count: 0 });
  });
  it("marks a truncated query incomplete", async () => {
    const audit = log(); const result = await audit.query({});
    vi.spyOn(audit, "query").mockResolvedValue({ ...result, total: result.entries.length + 1 });
    expect((await digest(audit)).window_complete).toBe(false);
  });
  for (const inWindow of [true, false]) it(`counts superseding verdicts in-window=${inWindow}`, async () => {
    const audit = log();
    await append(audit, 1, { operation: "egress_verdict_superseded", forged: true, timestamp: new Date(inWindow ? NOW - 1000 : NOW - DAY - 1).toISOString() });
    expect((await digest(audit)).kernel_allow_overrides).toBe(inWindow ? 1 : 0);
  });
});


it("bounds adversarial destination work to the query cap and serves only ten rows", async () => {
  const audit = log(); await append(audit, 1);
  const result = await audit.query({});
  const count = 50_000; // Production digest query ceiling.
  const entries = Array.from({ length: count }, (_, i) => ({ ...result.entries[0]!, details: {
    [C.CASTLE_WALL_AUDIT_PROVENANCE_KEY]: C.CASTLE_WALL_AUDIT_PROVENANCE_VALUE, dest_host: `host-${i}`,
  } }));
  const query = vi.spyOn(audit, "query").mockResolvedValue({ ...result, entries, total: count });
  vi.spyOn(audit, "getChainHead").mockResolvedValue({ sequence: count, entry_hash: "fixture" });
  const d = await buildAuditDigest({ auditLog: audit, originMachine: "test", protectionClaimSubject: null, now: NOW });
  expect(d.blocked_destinations).toHaveLength(10);
  expect(d.blocked_destination_count).toBe(count);
  expect(d.kernel_blocks).toBe(count);
  expect(d.blocked_activity?.hour_rows).toHaveLength(50); // Five screens of ten rows, retained during the scan.
  expect(d.blocked_activity?.hour_left_out).toBe(count - 50);
  expect(query).toHaveBeenCalledWith({ since: new Date(NOW - DAY).toISOString(), limit: count });
});

// Coverage consumes the public audit reads, including every sealed verdict arm.
describe("round 2 window coverage", () => {
  for (const sealed_region of [
    { status: "verified", entries_verified: 1, sealed_tip_sequence: 1 },
    { status: "unreadable", note: "privilege" },
    { status: "incomplete", expected_tip: 2, highest_present: 1 },
    { status: "hash_mismatch", sequence: 1, expected: "a", actual: "b" },
  ] as const) it(`withholds coverage for sealed ${sealed_region.status}`, async () => {
    const audit = log(); await append(audit, 1);
    const verdict = await audit.getAuditChainVerdict();
    vi.spyOn(audit, "getAuditChainVerdict").mockResolvedValue({ ...verdict, sealed_region });
    expect(await digest(audit)).toMatchObject({ window_complete: false, window_incomplete_reason: "sealed_region" });
    const result = await audit.query({});
    vi.spyOn(audit, "query").mockResolvedValue({ ...result, total: result.total + 1 });
    // The lane's sealed-region bound holds even when the query is also truncated.
    expect(await digest(audit)).toMatchObject({ window_complete: false, window_incomplete_reason: "sealed_region" });
  });
  for (const status of ["not_present", "empty"] as const) it(`covers an unpruned log with sealed ${status}`, async () => {
    const audit = log(); await append(audit, 1);
    const verdict = await audit.getAuditChainVerdict();
    vi.spyOn(audit, "getAuditChainVerdict").mockResolvedValue({ ...verdict, sealed_region: { status } });
    expect(await digest(audit)).toMatchObject({ window_complete: true, window_incomplete_reason: null });
  });
  // Entry timestamps are caller-supplied and need not rise with sequence, so a floor entry's time never settles a pruned log.
  for (const [name, age] of [["before", DAY + 1], ["at", DAY], ["after", DAY - 1]] as const) it(`reads a pruned log as retention with its floor entry ${name} window start`, async () => {
    const audit = new AuditLog(new MemoryStorage(), generateRandomKey(), { maxEntries: 2 });
    for (let i = 0; i < 3; i++) await append(audit, i + 1, { timestamp: new Date(NOW - age).toISOString() });
    expect((await audit.authenticatedRotationFloor()).status).toBe("valid");
    expect(await digest(audit)).toMatchObject({ window_complete: false, window_incomplete_reason: "retention" });
  });
  it("covers a log whose authenticated floor is its first entry", async () => {
    const audit = log(); await append(audit, 1);
    vi.spyOn(audit, "authenticatedRotationFloor").mockResolvedValue({ status: "valid", base_sequence: 1, base_prev_hash: "unknown" });
    expect(await digest(audit)).toMatchObject({ window_complete: true, window_incomplete_reason: null });
  });
  it("withholds coverage for an invalid rotation anchor", async () => {
    const audit = log(); await append(audit, 1);
    vi.spyOn(audit, "authenticatedRotationFloor").mockResolvedValue({ status: "invalid" });
    expect(await digest(audit)).toMatchObject({ window_complete: false, window_incomplete_reason: "coverage_unknown" });
  });
  it("withholds coverage when the authenticated floor disagrees with the retained sequence", async () => {
    const audit = log(); await append(audit, 1);
    vi.spyOn(audit, "authenticatedRotationFloor").mockResolvedValue({ status: "valid", base_sequence: 2, base_prev_hash: "unknown" });
    expect(await digest(audit)).toMatchObject({ window_complete: false, window_incomplete_reason: "coverage_unknown" });
  });
  it("does not infer an unpruned chain from an absent anchor alone", async () => {
    const audit = new AuditLog(new MemoryStorage(), generateRandomKey(), { maxEntries: 2 });
    for (let i = 0; i < 3; i++) await append(audit, i + 1);
    vi.spyOn(audit, "authenticatedRotationFloor").mockResolvedValue({ status: "absent" });
    expect(await digest(audit)).toMatchObject({ window_complete: false, window_incomplete_reason: "coverage_unknown" });
  });
  it("keeps an empty log's retention coverage unknown without a first sequence", async () => {
    expect(await digest(log())).toMatchObject({ window_complete: false, window_incomplete_reason: "coverage_unknown" });
  });
  it("names a query cut by its read limit", async () => {
    const audit = log(); const result = await audit.query({});
    vi.spyOn(audit, "query").mockResolvedValue({ ...result, total: 1 });
    expect(await digest(audit)).toMatchObject({ window_complete: false, window_incomplete_reason: "read_limit" });
  });
});

describe("round 2 destination labels", () => {
  for (const [name, chars] of [
    ["C1", "\u0080\u0085\u009f"],
    ["bidirectional", "\u061c\u200e\u200f\u202a\u202b\u202c\u202d\u202e\u2066\u2067\u2068\u2069"],
    ["zero width", "\u200b\u200c\u200d\u2060\ufeff"],
  ] as const) it(`replaces ${name} characters`, async () => {
    const audit = log(); await append(audit, 1, { host: `a${chars}b` });
    expect((await digest(audit)).blocked_destinations[0]?.destination).toBe(`a${" ".repeat(chars.length)}b`);
  });
  for (const ip of ["::1", undefined]) it(`falls back from an empty host to ${ip ?? "the null bucket"}`, async () => {
    const audit = log(); await append(audit, 1, { host: " \n\u200b ", ip, port: 443 });
    expect((await digest(audit)).blocked_destinations[0]?.destination).toBe(ip ? "[::1]:443" : null);
  });
});

describe("round 2 coverage read bounds", () => {
  // The posture surface builds the digest inside runEagerReads (buildDigest in posture-routes.ts); this mirrors it.
  const eagerDigest = (audit: AuditLog) => audit.runEagerReads(() => digest(audit));
  // Fails before the head re-check in routineWindowCoverage (round 2 fail-before evidence).
  it("withholds coverage for an append between the chain head and eager view reads", async () => {
    let clock: { mockRestore(): void } | undefined;
    let head: { mockRestore(): void } | undefined;
    try {
      // Freeze the backstop clock so a timed reload cannot discard the prefix during this schedule.
      clock = vi.spyOn(Date, "now").mockReturnValue(NOW);
      const firstSequence = 1; // Audit chains start at sequence one.
      const retainedCount = 2; // Configured entry cap; a due prune targets one fewer entry.
      const appendedCount = retainedCount + firstSequence; // One extra append crosses the cap and rotates the prefix.
      const audit = new AuditLog(new MemoryStorage(), generateRandomKey(), { maxEntries: retainedCount });
      const readHead = audit.getChainHead.bind(audit);
      for (let seq = firstSequence; seq <= appendedCount; seq++) await append(audit, seq);
      // The minimum one-entry margin leaves only the last append as the authenticated base.
      expect(await audit.authenticatedRotationFloor()).toMatchObject({ status: "valid", base_sequence: appendedCount });
      const spy = vi.spyOn(audit, "getChainHead").mockImplementationOnce(async () => {
        const snapshot = await readHead();
        await append(audit, appendedCount + 1);
        return snapshot;
      });
      head = spy;
      const result = await eagerDigest(audit);
      // The coverage check reads the head once before and once after the view.
      expect(spy).toHaveBeenCalledTimes(2);
      expect((await readHead()).sequence).toBe(appendedCount + 1);
      // Must match routineWindowCoverage in posture.ts: a head that moved during the view read cannot vouch for coverage.
      expect(result).toMatchObject({ window_complete: false, window_incomplete_reason: "coverage_unknown" });
    } finally {
      head?.mockRestore();
      clock?.mockRestore();
    }
  });
  // Fails before the head re-check in routineWindowCoverage (round 2 fail-before evidence).
  it("withholds coverage when a reloaded view races an append", async () => {
    const reverifyMs = 60 * 1000; // This log's backstop interval; the clock steps past it once to force a disk reload.
    let clock: { mockRestore(): void } | undefined;
    let head: { mockRestore(): void } | undefined;
    try {
      let now = NOW;
      clock = vi.spyOn(Date, "now").mockImplementation(() => now);
      const firstSequence = 1; // Audit chains start at sequence one.
      const retainedCount = 2; // Configured entry cap; the reloaded suffix starts above the first sequence.
      const appendedCount = retainedCount + firstSequence; // One extra append crosses the cap and rotates the prefix.
      const audit = new AuditLog(new MemoryStorage(), generateRandomKey(), { maxEntries: retainedCount, eagerReverifyIntervalMs: reverifyMs });
      const readHead = audit.getChainHead.bind(audit);
      for (let seq = firstSequence; seq <= appendedCount; seq++) await append(audit, seq);
      now += reverifyMs; // The next eager read reloads the view from disk.
      // The minimum one-entry margin leaves one disk row after this cap crossing.
      expect((await audit.runEagerReads(() => audit.query({}))).entries).toHaveLength(retainedCount - 1);
      head = vi.spyOn(audit, "getChainHead").mockImplementationOnce(async () => {
        const snapshot = await readHead();
        await append(audit, appendedCount + 1);
        return snapshot;
      });
      const result = await eagerDigest(audit);
      // Must match routineWindowCoverage in posture.ts: a head that moved during the view read cannot vouch for coverage.
      expect(result).toMatchObject({ window_complete: false, window_incomplete_reason: "coverage_unknown" });
    } finally {
      head?.mockRestore();
      clock?.mockRestore();
    }
  });
  // fail-before-exempt: existing behavior; plant retention whenever the authenticated base sequence exceeds one.
  it("covers a pruned prefix still held in the eager view but reports retention outside it", async () => {
    let clock: { mockRestore(): void } | undefined;
    try {
      // Freeze the backstop clock so a timed reload cannot discard the prefix before the eager read.
      clock = vi.spyOn(Date, "now").mockReturnValue(NOW);
      const firstSequence = 1; // Audit chains start at sequence one.
      const retainedCount = 2; // Configured entry cap; a due prune targets one fewer entry.
      const appendedCount = retainedCount + firstSequence; // One extra append crosses the cap and rotates the prefix.
      const audit = new AuditLog(new MemoryStorage(), generateRandomKey(), { maxEntries: retainedCount });
      for (let seq = firstSequence; seq <= appendedCount; seq++) await append(audit, seq);
      // The minimum one-entry margin leaves only the last append as the authenticated base.
      expect(await audit.authenticatedRotationFloor()).toMatchObject({ status: "valid", base_sequence: appendedCount });
      await audit.runEagerReads(async () => {
        const retained = await audit.query({});
        const head = await audit.getChainHead();
        expect(retained.entries).toHaveLength(appendedCount);
        expect(head.sequence - retained.total + firstSequence).toBe(firstSequence);
        // Must match routineWindowCoverage in posture.ts: the same full view supplies both counts and coverage.
        expect(await digest(audit)).toMatchObject({ window_complete: true, window_incomplete_reason: null, kernel_blocks: appendedCount });
      });
      // A disk read keeps the cap minus its one-entry margin and cannot claim complete coverage.
      expect(await digest(audit)).toMatchObject({ window_complete: false, window_incomplete_reason: "retention", kernel_blocks: retainedCount - 1 });
    } finally {
      clock?.mockRestore();
    }
  });
  it("settles coverage from the eager view without re-reading the chain from disk", async () => {
    const audit = log(); await append(audit, 1);
    const stream = vi.spyOn(audit, "streamVerifiedChain"); const view = vi.spyOn(audit, "verifiedChainView");
    const query = vi.spyOn(audit, "query");
    expect(await eagerDigest(audit)).toMatchObject({ window_complete: true, window_incomplete_reason: null });
    expect(stream).not.toHaveBeenCalled(); expect(view).not.toHaveBeenCalled();
    // Must match the retained-view read budget in routineWindowCoverage (posture.ts): the digest cap or the retention cap.
    expect(query).toHaveBeenCalledWith({ limit: Math.max(50_000, audit.getRetentionConfig().maxEntries), include_outcome_markers: true });
  });
  it("withholds coverage when the chain head and the retained view disagree", async () => {
    const audit = log(); await append(audit, 1);
    // One retained entry under a head at sequence 2 means the oldest retained entry is not the chain's first.
    vi.spyOn(audit, "getChainHead").mockResolvedValue({ sequence: 2, entry_hash: "unknown" });
    expect(await eagerDigest(audit)).toMatchObject({ window_complete: false, window_incomplete_reason: "coverage_unknown" });
  });
  it("withholds coverage when the retained view is larger than one read", async () => {
    // Retention keeps entry 3, so the full retained view locates the floor entry and reads retention.
    const audit = new AuditLog(new MemoryStorage(), generateRandomKey(), { maxEntries: 2 });
    for (const [seq, at] of [[1, NOW - DAY - 3], [2, NOW - DAY - 2], [3, NOW - 1000]] as const) await append(audit, seq, { timestamp: new Date(at).toISOString() });
    expect(await digest(audit)).toMatchObject({ window_complete: false, window_incomplete_reason: "retention" });
    const real = audit.query.bind(audit);
    // A cut drops the oldest entries, so the floor entry's position is lost; only the retained-view read (no since) is cut.
    vi.spyOn(audit, "query").mockImplementation(async (options) => {
      const result = await real(options);
      return options.since ? result : { ...result, entries: result.entries.slice(1) };
    });
    expect(await digest(audit)).toMatchObject({ window_complete: false, window_incomplete_reason: "coverage_unknown" });
  });
  it("withholds coverage if the chain head cannot be read", async () => {
    const audit = log(); await append(audit, 1);
    vi.spyOn(audit, "getChainHead").mockRejectedValue(new Error("unreadable"));
    expect(await eagerDigest(audit)).toMatchObject({ window_complete: false, window_incomplete_reason: "coverage_unknown" });
  });
});
