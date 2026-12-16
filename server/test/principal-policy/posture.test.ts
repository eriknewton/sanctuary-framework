import { describe, expect, it } from "vitest";
import { AuditLog } from "../../src/operational/audit-log.js";
import { MemoryStorage } from "../../src/storage/memory.js";
import { generateRandomKey } from "../../src/core/random.js";
import type { LocalAgentRecord } from "../../src/contracts/v1.1/local-agent-records.js";
import {
  buildCastleWallPosture,
  buildAuditDigest,
  buildUnwrappedRoster,
  buildAgentReach,
  buildPostureAgentRows,
  buildCustodyExitPanel,
  buildRecognitionPanel,
  CASTLE_WALL_ENFORCEMENT_OPERATIONS,
  CASTLE_WALL_LIVENESS_OPERATIONS,
  CASTLE_WALL_NOT_ENFORCING_OPERATIONS,
  CASTLE_WALL_STAND_DOWN_OPERATIONS,
  type DetectedHarness,
  type ReachRule,
} from "../../src/principal-policy/posture.js";
import {
  CASTLE_WALL_ARM_LEASE_REVOKED_OPERATION,
  CASTLE_WALL_HEARTBEAT_OPERATION,
} from "../../src/castle-wall/constants.js";
import { ENFORCEMENT_EVIDENCE_EVENT_TYPES } from "../../src/castle-wall/runtime/audit-consumer.js";
import { protectionSubjectFromMacOSAuditToken } from "../../src/castle-wall/subject-binding.js";
// Visible text of the page's own rendered markup, read by a character scan rather than a tag-stripping regex.
function textOutsideTags(html: string): string {
  let out = "", inTag = false;
  for (const ch of html) { if (ch === "<") inTag = true; else if (ch === ">" && inTag) inTag = false; else if (!inTag) out += ch; }
  return out;
}

const FORTRESS = "fortress:test";

function auditTokenForRuid(uid: number): string {
  const vals = [
    0xffffffff,
    uid,
    uid,
    uid,
    uid,
    0x00000269,
    0x000186ae,
    0x00000566,
  ];
  return vals
    .map((value) => {
      const bytes = new Uint8Array(4);
      new DataView(bytes.buffer).setUint32(0, value >>> 0, true);
      return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
    })
    .join("");
}

function subjectFromProducerToken(token: string): string {
  const subject = protectionSubjectFromMacOSAuditToken(FORTRESS, token);
  if (subject === null) throw new Error("test subject could not be derived");
  return subject;
}

const CLAIM_TOKEN = auditTokenForRuid(503);
const CLAIM_SUBJECT = subjectFromProducerToken(CLAIM_TOKEN);
const UNDETERMINED_AVAILABILITY = {
  status: "undetermined",
  reason: "availability_not_queried",
  observed_at: null,
  freshness_window_ms: 30_000,
  active_connection_count: 0,
} as const;

function newAuditLog(): { log: AuditLog; storage: MemoryStorage } {
  const storage = new MemoryStorage();
  const log = new AuditLog(storage, generateRandomKey());
  return { log, storage };
}

// Append a Castle-Wall-originated audit entry: carries the provenance marker
// the audit consumer stamps, so the posture logic treats it as real
// enforcement evidence.
async function appendCW(
  log: AuditLog,
  operation: string,
  timestamp: string,
  result: "success" | "failure" = "success",
  identityId = CLAIM_SUBJECT,
): Promise<void> {
  await log.appendCritical({
    layer: "l1",
    operation,
    identity_id: identityId,
    result,
    details: {
      agent_id: CLAIM_TOKEN,
      cw_source: "castle_wall_audit_consumer",
    },
    timestamp,
  });
}

// Append an L1 entry with the SAME operation name but NO Castle Wall
// provenance — must never arm the wall.
async function appendForgedL1(
  log: AuditLog,
  operation: string,
  timestamp: string,
): Promise<void> {
  await log.appendCritical({
    layer: "l1",
    operation,
    identity_id: CLAIM_SUBJECT,
    result: "success",
    details: { cw_source: "not-castle-wall" },
    timestamp,
  });
}

function agent(id: string, harness: string): LocalAgentRecord {
  return {
    version: "1.1",
    agent_id: id,
    identity_id: FORTRESS,
    harness: harness as LocalAgentRecord["harness"],
    model_provider: { vendor: "anthropic", model_id: "claude", runs_locally: false },
    policy_id: "p1",
    status: "active",
    budget_summary: { last_refreshed_at: new Date().toISOString() },
    last_activity_at: new Date().toISOString(),
    wrapped_at: new Date().toISOString(),
    capabilities: {
      can_pause: true,
      can_resume: true,
      can_restart: true,
      can_unwrap: true,
      can_lockdown: true,
      can_chat: false,
      can_change_template: false,
    },
  };
}

describe("G4 — Castle Wall posture (enforcement-evidenced)", () => {
  it("renders UNKNOWN, never armed, when there is no enforcement evidence", async () => {
    const { log } = newAuditLog();
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now: Date.now(),
    });
    expect(posture.arm_state).toBe("unknown");
    expect(posture.evidence_basis).toBe("no_evidence");
    expect(posture.last_enforcement_evidence_at).toBeNull();
  });

  it("renders ARMED only with FRESH extension verdict evidence", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    // A real allow verdict 1 minute ago.
    await appendCW(log, "egress_allowed", new Date(now - 60_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("armed");
    expect(posture.evidence_basis).toBe("fresh_enforcement_evidence");
    expect(posture.verdict_counts.allowed).toBe(1);
  });

  it("injected v3 undetermined availability overrides fresh Linux-shaped verdict evidence", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, "egress_allowed", new Date(now - 60_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
      enforcementAvailability: UNDETERMINED_AVAILABILITY,
    });
    expect(posture.arm_state).toBe("unknown");
    expect(posture.arm_state).not.toBe("armed");
    expect(posture.evidence_basis).toBe("no_evidence");
    expect(posture.enforcement_availability?.status).toBe("undetermined");
  });

  it("does NOT render armed when the only evidence is stale (older than the freshness window)", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    // A verdict from 30 minutes ago, outside the 10-minute window.
    await appendCW(log, "egress_blocked", new Date(now - 30 * 60_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("unknown");
    expect(posture.evidence_basis).toBe("stale_evidence");
    // The verdict still counts in the 24h digest window.
    expect(posture.verdict_counts.blocked).toBe(1);
  });

  it("does NOT arm on future-dated evidence (a far-future timestamp is not 'fresh')", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    // Evidence stamped 2 hours into the future.
    await appendCW(log, "egress_allowed", new Date(now + 2 * 60 * 60_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("unknown");
  });

  it("does NOT arm on a non-Castle-Wall L1 entry that reuses an enforcement operation name", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    // A forged/foreign L1 `egress_blocked` with no Castle Wall provenance.
    await appendForgedL1(log, "egress_blocked", new Date(now - 30_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("unknown");
    expect(posture.evidence_basis).toBe("no_evidence");
    // It also does not inflate the verdict counts.
    expect(posture.verdict_counts.blocked).toBe(0);
  });

  it("does NOT treat lifecycle events (filter_started) as enforcement — daemon belief is not enforcement", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, "filter_started", new Date(now - 30_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("unknown");
  });

  it("does NOT arm on a fresh policy_loaded alone, no key (manifest-accepted is not flow-adjudicated)", async () => {
    // The honesty fix: a wall that loaded a policy but has adjudicated zero
    // flows must render amber/unknown, never green. Before the arm-set
    // narrowing this case armed on the channel basis (the closed SLICE R seam).
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, "policy_loaded", new Date(now - 30_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
      // No pinnedProducerKeyB64url: the NO-KEY / macOS-floor / channel basis.
    });
    expect(posture.arm_state).toBe("unknown");
    expect(posture.evidence_basis).not.toBe("fresh_enforcement_evidence");
    expect(posture.producer_authenticity).toBe("not_applicable");
  });

  it("does NOT arm on a fresh policy_loaded alone, key present (regression guard for the key path)", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, "policy_loaded", new Date(now - 30_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
      // A pinned key is configured: policy_loaded was already not arm-eligible
      // here via Slice R (it re-verifies as channel basis); assert it stays so
      // now that it is also dropped at the arm-set gate.
      pinnedProducerKeyB64url: "anyKeyTriggersTheKeyPresentPath",
    });
    expect(posture.arm_state).toBe("unknown");
    expect(posture.evidence_basis).not.toBe("fresh_enforcement_evidence");
  });

  it("a fresh egress_allowed still arms even when a policy_loaded is also present (real evidence wins)", async () => {
    // Removing policy_loaded from the arm set must IGNORE it, not poison a wall
    // that also has genuine fresh adjudication evidence.
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, "policy_loaded", new Date(now - 45_000).toISOString());
    await appendCW(log, "egress_allowed", new Date(now - 30_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("armed");
    expect(posture.evidence_basis).toBe("fresh_enforcement_evidence");
    // policy_loaded never inflates verdict counts; only the real allow does.
    expect(posture.verdict_counts.allowed).toBe(1);
  });

  it("a STALE egress with a FRESH policy_loaded does NOT arm (the discriminating over-claim case)", async () => {
    // The sharpest never-overclaim case: a wall that stopped adjudicating (its
    // only real verdict is stale) but re-loaded a manifest recently. Under the
    // old arm set the fresh policy_loaded carried fresh_enforcement_evidence and
    // the banner showed armed; now it correctly reads unknown/stale_evidence.
    const { log } = newAuditLog();
    const now = Date.now();
    // A real allow 30 minutes ago: stale (outside the 10-minute window).
    await appendCW(log, "egress_allowed", new Date(now - 30 * 60_000).toISOString());
    // A manifest reload 1 minute ago: fresh, but manifest-load is not adjudication.
    await appendCW(log, "policy_loaded", new Date(now - 60_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("unknown");
    expect(posture.evidence_basis).toBe("stale_evidence");
    // The stale allow still counts in the 24h digest window.
    expect(posture.verdict_counts.allowed).toBe(1);
  });

  it("write-side enforcement-evidence set stays in lockstep with the read-side arm set (no third-copy drift)", () => {
    // audit-consumer's ENFORCEMENT_EVIDENCE_EVENT_TYPES gates which events REQUIRE
    // a producer signature on WRITE; posture's CASTLE_WALL_ENFORCEMENT_OPERATIONS
    // gates which ops ARM the banner on READ. They are the same concept and MUST
    // agree, else write-side signing and read-side arming could desync (a third
    // copy the alias drift-guard in feature-health.test.ts does not cover). The
    // two modules are deliberately not import-coupled across the read/write
    // boundary (one is typed over the event-type enum), so a contents test is the
    // lockstep mechanism.
    expect([...ENFORCEMENT_EVIDENCE_EVENT_TYPES].sort()).toEqual(
      [...CASTLE_WALL_ENFORCEMENT_OPERATIONS].sort(),
    );
  });

  it("Slice 2: the liveness set is STRICTLY DISJOINT from the enforcement set (a heartbeat is never adjudication)", () => {
    // A heartbeat proves the daemon is ALIVE, not that it adjudicated a flow, so
    // it must NEVER share an op with the enforcement set (which would let a beat
    // earn the green/armed light). It is also disjoint from the fault set.
    expect([...CASTLE_WALL_LIVENESS_OPERATIONS]).toEqual([
      CASTLE_WALL_HEARTBEAT_OPERATION,
    ]);
    for (const op of CASTLE_WALL_LIVENESS_OPERATIONS) {
      expect(CASTLE_WALL_ENFORCEMENT_OPERATIONS.has(op)).toBe(false);
      expect(CASTLE_WALL_NOT_ENFORCING_OPERATIONS.has(op)).toBe(false);
    }
  });

  it("B2: the stand-down set includes the CLI disarm record and stays disjoint", () => {
    expect([...CASTLE_WALL_STAND_DOWN_OPERATIONS].sort()).toEqual(
      ["arm_lease_revoked", "filter_stopped", "wall_disarmed"].sort(),
    );
    for (const op of CASTLE_WALL_STAND_DOWN_OPERATIONS) {
      expect(CASTLE_WALL_ENFORCEMENT_OPERATIONS.has(op)).toBe(false);
      expect(CASTLE_WALL_LIVENESS_OPERATIONS.has(op)).toBe(false);
      expect(CASTLE_WALL_NOT_ENFORCING_OPERATIONS.has(op)).toBe(false);
    }
  });

  it("renders DEGRADED on fresh not-enforcing evidence (e.g. provider_unbound)", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, "provider_unbound", new Date(now - 30_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("degraded");
    expect(posture.evidence_basis).toBe("not_enforcing_evidence");
  });

  it("prefers fresh enforcement over fresh not-enforcing when both present", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, "provider_unbound", new Date(now - 120_000).toISOString());
    await appendCW(log, "egress_blocked", new Date(now - 30_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("armed");
  });

  it("B2: fresher not-enforcing evidence demotes older fresh enforcement", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, "egress_blocked", new Date(now - 120_000).toISOString());
    await appendCW(log, "provider_unbound", new Date(now - 30_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("degraded");
    expect(posture.evidence_basis).toBe("not_enforcing_evidence");
  });

  it("B2: fresher wall_disarmed demotes older fresh enforcement", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, CASTLE_WALL_HEARTBEAT_OPERATION, new Date(now - 5 * 60_000).toISOString());
    await appendCW(log, "egress_allowed", new Date(now - 4 * 60_000).toISOString());
    await appendCW(log, "wall_disarmed", new Date(now - 60_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("unknown");
    expect(posture.evidence_basis).toBe("intentionally_stopped");
  });

  it("B2: fresher arm lease revoke demotes older fresh enforcement", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, CASTLE_WALL_HEARTBEAT_OPERATION, new Date(now - 5 * 60_000).toISOString());
    await appendCW(log, "egress_allowed", new Date(now - 4 * 60_000).toISOString());
    await appendCW(
      log,
      CASTLE_WALL_ARM_LEASE_REVOKED_OPERATION,
      new Date(now - 60_000).toISOString(),
    );
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("unknown");
    expect(posture.evidence_basis).toBe("intentionally_stopped");
  });

  it("B2: a previously-seen heartbeat producer with no fresh heartbeat cannot leave older adjudication green", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, CASTLE_WALL_HEARTBEAT_OPERATION, new Date(now - 20 * 60_000).toISOString());
    await appendCW(log, "egress_allowed", new Date(now - 9 * 60_000).toISOString());
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("unknown");
    expect(posture.evidence_basis).toBe("daemon_liveness_unconfirmed");
  });

  it("never renders armed when the audit read is tainted, even with fresh enforcement evidence", async () => {
    const now = Date.now();
    // Stub audit log that returns a FRESH enforcement event but ALSO surfaces
    // an integrity finding (a tainted/tampered chain). Green must be refused.
    const taintedLog = {
      query: async () => ({
        entries: [
          {
            timestamp: new Date(now - 30_000).toISOString(),
            layer: "l1" as const,
            operation: "egress_allowed",
            identity_id: CLAIM_SUBJECT,
            result: "success" as const,
          },
        ],
        total: 1,
        integrity_findings: [
          { kind: "entry_hash_mismatch" as const, message: "tampered" },
        ],
      }),
    };
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      auditLog: taintedLog as any,
      originMachine: FORTRESS,
      platform: "linux",
      now,
    });
    expect(posture.arm_state).toBe("unknown");
    expect(posture.audit_integrity_ok).toBe(false);
  });

  it("carries origin_machine for /v1-compatible shapes", async () => {
    const { log } = newAuditLog();
    const posture = await buildCastleWallPosture({
      protectionClaimSubject: CLAIM_SUBJECT,
      auditLog: log,
      originMachine: "fortress:abc",
      platform: "linux",
      now: Date.now(),
    });
    expect(posture.origin_machine).toBe("fortress:abc");
    expect(posture.platform).toBe("linux");
  });
});

describe("G2 — today's audit story digest", () => {
  it("counts operations, kernel blocks/allows, and verifies the chain", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, "egress_allowed", new Date(now - 1000).toISOString());
    await appendCW(log, "egress_allowed", new Date(now - 2000).toISOString());
    await appendCW(log, "egress_blocked", new Date(now - 3000).toISOString(), "failure");
    const digest = await buildAuditDigest({
      auditLog: log,
      originMachine: FORTRESS,
      protectionClaimSubject: FORTRESS,
      now,
    });
    expect(digest.total_operations).toBe(3);
    expect(digest.kernel_allows).toBe(2);
    expect(digest.kernel_blocks).toBe(1);
    expect(digest.failures).toBe(1);
    expect(digest.chain_verified).toBe(true);
    expect(digest.by_agent[0]?.identity_id).toBe(CLAIM_SUBJECT);
    expect(digest.by_agent[0]?.operations).toBe(3);
  });

  it("splits approvals granted/denied from cross_harness_approval_resolved", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await log.appendCritical({
      layer: "l2",
      operation: "cross_harness_approval_resolved",
      identity_id: FORTRESS,
      result: "success",
      details: { decision: "approved" },
      timestamp: new Date(now - 1000).toISOString(),
    });
    await log.appendCritical({
      layer: "l2",
      operation: "cross_harness_approval_resolved",
      identity_id: FORTRESS,
      result: "failure",
      details: { decision: "denied" },
      timestamp: new Date(now - 2000).toISOString(),
    });
    const digest = await buildAuditDigest({
      auditLog: log,
      originMachine: FORTRESS,
      protectionClaimSubject: FORTRESS,
      now,
    });
    expect(digest.approvals_granted).toBe(1);
    expect(digest.approvals_denied).toBe(1);
  });

  it("excludes entries older than the 24h window", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, "egress_allowed", new Date(now - 25 * 60 * 60_000).toISOString());
    const digest = await buildAuditDigest({
      auditLog: log,
      originMachine: FORTRESS,
      protectionClaimSubject: FORTRESS,
      now,
    });
    expect(digest.total_operations).toBe(0);
  });

  it("excludes future-dated entries (window upper edge is now)", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCW(log, "egress_allowed", new Date(now + 60 * 60_000).toISOString());
    const digest = await buildAuditDigest({
      auditLog: log,
      originMachine: FORTRESS,
      protectionClaimSubject: FORTRESS,
      now,
    });
    expect(digest.total_operations).toBe(0);
    expect(digest.kernel_allows).toBe(0);
  });

  it("does NOT count kernel blocks/allows from non-Castle-Wall producers", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    // Forged L1 egress events with no provenance marker.
    await appendForgedL1(log, "egress_blocked", new Date(now - 1000).toISOString());
    await appendForgedL1(log, "egress_allowed", new Date(now - 2000).toISOString());
    const digest = await buildAuditDigest({
      auditLog: log,
      originMachine: FORTRESS,
      protectionClaimSubject: FORTRESS,
      now,
    });
    // They still count as operations, but NOT as kernel verdicts.
    expect(digest.total_operations).toBe(2);
    expect(digest.kernel_blocks).toBe(0);
    expect(digest.kernel_allows).toBe(0);
  });
});

describe("G1 — detected-but-unwrapped roster", () => {
  const detected: DetectedHarness[] = [
    { platform: "cursor", harness: "cursor", config_path: "/home/u/.cursor/mcp.json" },
    { platform: "claude-code", harness: "claude_code", config_path: "/home/u/.claude.json" },
  ];

  it("flags installed harnesses with no wrapped record", () => {
    const roster = buildUnwrappedRoster({
      originMachine: FORTRESS,
      wrappedAgents: [agent("a1", "claude_code")],
      detectedHarnesses: detected,
    });
    // claude_code is wrapped; only cursor surfaces as unwrapped.
    expect(roster.unwrapped).toHaveLength(1);
    expect(roster.unwrapped[0]?.harness).toBe("cursor");
    expect(roster.unwrapped[0]?.protected).toBe(false);
    expect(roster.detection_method).toBe("config_file_presence");
  });

  it("dedupes multiple config paths for the same harness kind", () => {
    const roster = buildUnwrappedRoster({
      originMachine: FORTRESS,
      wrappedAgents: [],
      detectedHarnesses: [
        { platform: "cursor", harness: "cursor", config_path: "/a" },
        { platform: "cursor", harness: "cursor", config_path: "/b" },
      ],
    });
    expect(roster.unwrapped).toHaveLength(1);
  });

  it("returns an empty roster when all detected harnesses are wrapped", () => {
    const roster = buildUnwrappedRoster({
      originMachine: FORTRESS,
      wrappedAgents: [agent("a1", "cursor"), agent("a2", "claude_code")],
      detectedHarnesses: detected,
    });
    expect(roster.unwrapped).toHaveLength(0);
  });
});

describe("G5 — per-agent effective reach", () => {
  const rules: ReachRule[] = [
    {
      rule_id: "curated-anthropic-api",
      host: ["api.anthropic.com"],
      disposition: "allow",
      enforcing_layer: "castle_wall",
    },
    {
      rule_id: "scoped-github",
      host: "github.com",
      disposition: "allow",
      enforcing_layer: "castle_wall",
      agent_ids: ["agent-x"],
    },
  ];

  it("merges reach rules and annotates the enforcing layer", () => {
    const reach = buildAgentReach({
      originMachine: FORTRESS,
      agentId: "agent-x",
      harness: "claude_code",
      rules,
    });
    const dests = reach.destinations.map((d) => d.destination).sort();
    expect(dests).toContain("api.anthropic.com");
    expect(dests).toContain("github.com");
    expect(reach.destinations.every((d) => d.enforcing_layer === "castle_wall")).toBe(true);
    expect(reach.has_wall_policy).toBe(true);
    expect(reach.default_deny).toBe(true);
  });

  it("excludes rules scoped to a different agent", () => {
    const reach = buildAgentReach({
      originMachine: FORTRESS,
      agentId: "agent-y",
      harness: "cursor",
      rules,
    });
    const dests = reach.destinations.map((d) => d.destination);
    // The unscoped anthropic rule applies; the github rule (scoped to agent-x)
    // does not.
    expect(dests).toContain("api.anthropic.com");
    expect(dests).not.toContain("github.com");
  });

  it("surfaces no-wall-policy as a gap (default_deny false, has_wall_policy false)", () => {
    const reach = buildAgentReach({
      originMachine: FORTRESS,
      agentId: "agent-z",
      harness: "cursor",
      rules: [],
    });
    expect(reach.has_wall_policy).toBe(false);
    expect(reach.default_deny).toBe(false);
    expect(reach.destinations).toHaveLength(0);
  });

  it("does NOT report a wall policy when the only wall rule is scoped to a different agent", () => {
    const reach = buildAgentReach({
      originMachine: FORTRESS,
      agentId: "agent-y",
      harness: "cursor",
      rules: [
        {
          rule_id: "scoped-to-x",
          host: "github.com",
          disposition: "allow",
          enforcing_layer: "castle_wall",
          agent_ids: ["agent-x"],
        },
      ],
    });
    // The rule applies only to agent-x; agent-y has no applicable wall policy.
    expect(reach.has_wall_policy).toBe(false);
    expect(reach.default_deny).toBe(false);
    expect(reach.destinations).toHaveLength(0);
  });

  it("a wildcard allow defeats default-deny", () => {
    const reach = buildAgentReach({
      originMachine: FORTRESS,
      agentId: "agent-z",
      harness: "cursor",
      rules: [
        {
          rule_id: "open",
          host: "*",
          disposition: "allow",
          enforcing_layer: "castle_wall",
        },
      ],
    });
    expect(reach.has_wall_policy).toBe(true);
    expect(reach.default_deny).toBe(false);
  });
});

// ── Posture agent rows (honest #634 policy-vs-enforcement split) ──────
//
// The Home agent grid must never render solid green "protected" for an agent
// that is only policy_protected. These tests pin the never-fake-green invariant
// at the pure-function boundary: enforcement_active is honestly "unknown" per
// agent and is NEVER inherited from the machine-level wall arm-state.

function agentWithStatus(
  id: string,
  harness: string,
  status: LocalAgentRecord["status"],
): LocalAgentRecord {
  const record = agent(id, harness);
  record.status = status;
  return record;
}

describe("buildPostureAgentRows — honest protected-semantics split (#634)", () => {
  it("never yields a green/active enforcement state for a policy-protected agent", () => {
    const rows = buildPostureAgentRows({
      originMachine: FORTRESS,
      records: [agentWithStatus("a1", "claude_code", "active")],
    });
    expect(rows).toHaveLength(1);
    // policy intent is honored ...
    expect(rows[0].policy_protected).toBe(true);
    // ... but enforcement is NOT confirmed per-agent: the value the green pill
    // requires ("active") is never emitted. This is the fake-green fix.
    expect(rows[0].enforcement_active).toBe("unknown");
    expect(rows[0].enforcement_active).not.toBe("active");
  });

  it("mirrors v1/agents.ts policy_protected: unwrapping is not policy-protected", () => {
    const rows = buildPostureAgentRows({
      originMachine: FORTRESS,
      records: [
        agentWithStatus("alive", "claude_code", "active"),
        agentWithStatus("tearing-down", "cursor", "unwrapping"),
        agentWithStatus("errored", "cline", "error"),
      ],
    });
    const byId = Object.fromEntries(rows.map((r) => [r.agent_id, r]));
    // active + errored: the operator's protection request stands (policy intent).
    expect(byId["alive"].policy_protected).toBe(true);
    expect(byId["errored"].policy_protected).toBe(true);
    // unwrapping: protection is being torn down, so it is NOT policy-protected.
    expect(byId["tearing-down"].policy_protected).toBe(false);
    // none of them claim confirmed enforcement.
    for (const r of rows) expect(r.enforcement_active).toBe("unknown");
  });

  it("derives banner counts that split protection-requested from enforcement-confirmed", () => {
    const rows = buildPostureAgentRows({
      originMachine: FORTRESS,
      records: [
        agentWithStatus("a1", "claude_code", "active"),
        agentWithStatus("a2", "cursor", "paused"),
        agentWithStatus("a3", "cline", "unwrapping"),
      ],
    });
    // The route layer derives the two banner numbers exactly this way.
    const protectionRequested = rows.filter((r) => r.policy_protected).length;
    const enforcementConfirmed = rows.filter(
      (r) => r.enforcement_active === "active",
    ).length;
    // active + paused are policy-protected; unwrapping is not.
    expect(protectionRequested).toBe(2);
    // No agent has confirmed live enforcement today, so the confirmed count is
    // 0 and the banner cannot overstate enforcement.
    expect(enforcementConfirmed).toBe(0);
    // The two numbers genuinely differ — the split is not cosmetic.
    expect(enforcementConfirmed).toBeLessThan(protectionRequested);
  });

  it("is pure: no machine arm-state can bleed into a per-agent enforcement claim", () => {
    // buildPostureAgentRows takes ONLY the roster; there is no wall-posture
    // parameter, so an `armed` machine cannot make any agent read green. Even an
    // all-active roster yields zero confirmed-enforcement rows regardless of any
    // machine-level signal the caller might hold.
    const rows = buildPostureAgentRows({
      originMachine: FORTRESS,
      records: [
        agentWithStatus("a1", "claude_code", "active"),
        agentWithStatus("a2", "cursor", "active"),
      ],
    });
    expect(rows.every((r) => r.enforcement_active === "unknown")).toBe(true);
    expect(rows.some((r) => r.enforcement_active === "active")).toBe(false);
    // Pure over inputs: identical input yields identical output.
    const again = buildPostureAgentRows({
      originMachine: FORTRESS,
      records: [
        agentWithStatus("a1", "claude_code", "active"),
        agentWithStatus("a2", "cursor", "active"),
      ],
    });
    expect(again).toEqual(rows);
    // origin_machine is propagated onto every row.
    expect(rows.every((r) => r.origin_machine === FORTRESS)).toBe(true);
  });
});

describe("Slice 3 — Custody & Exit panel (evidence-based, honest)", () => {
  // Custody-class audit entries are written at l2 by the boot / anti-rollback /
  // rotation paths (core/index.ts, core/anti-rollback.ts). Mirror that here.
  async function appendCustody(
    log: AuditLog,
    operation: string,
    timestamp: string,
    details: Record<string, unknown> = {},
    result: "success" | "failure" = "success",
  ): Promise<void> {
    await log.appendCritical({
      layer: "l2",
      operation,
      identity_id: FORTRESS,
      result,
      details,
      timestamp,
    });
  }

  it("custody is UNCONFIRMED (amber), never green, with no negative evidence", async () => {
    const { log } = newAuditLog();
    const panel = await buildCustodyExitPanel({
      auditLog: log,
      originMachine: FORTRESS,
      now: Date.now(),
    });
    expect(panel.custody_state).toBe("unconfirmed");
    expect(panel.custody_basis).toBe("no_negative_evidence_unconfirmed");
    expect(panel.rollback_freeze_suspected).toBe(false);
    expect(panel.pin_custody_mismatch).toBe(false);
    // There is no green custody state by construction.
    expect(panel.custody_state).not.toBe("damaged" satisfies typeof panel.custody_state);
  });

  it("custody is DAMAGED on a fresh suspected-rollback freeze", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCustody(
      log,
      "custody_rollback_suspected",
      new Date(now - 60_000).toISOString(),
      {},
      "failure",
    );
    const panel = await buildCustodyExitPanel({
      auditLog: log,
      originMachine: FORTRESS,
      now,
    });
    expect(panel.custody_state).toBe("damaged");
    expect(panel.custody_basis).toBe("rollback_freeze_active");
    expect(panel.rollback_freeze_suspected).toBe(true);
    expect(panel.last_damage_evidence_at).not.toBeNull();
  });

  it("custody is DAMAGED on a fresh Castle Wall pin-custody mismatch", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCustody(
      log,
      "castle_pin_custody_mismatch",
      new Date(now - 60_000).toISOString(),
      {},
      "failure",
    );
    const panel = await buildCustodyExitPanel({
      auditLog: log,
      originMachine: FORTRESS,
      now,
    });
    expect(panel.custody_state).toBe("damaged");
    expect(panel.custody_basis).toBe("fresh_custody_damage_evidence");
    expect(panel.pin_custody_mismatch).toBe(true);
  });

  it("a STALE pin mismatch (outside the freshness window) does not force DAMAGED, but never reads green", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    // 30 minutes ago — older than the 10-minute freshness window.
    await appendCustody(
      log,
      "castle_pin_custody_mismatch",
      new Date(now - 30 * 60_000).toISOString(),
      {},
      "failure",
    );
    const panel = await buildCustodyExitPanel({
      auditLog: log,
      originMachine: FORTRESS,
      now,
    });
    // Not a fresh damage signal, so not forced to damaged — but the honest
    // default is still amber unconfirmed, never a fabricated green.
    expect(panel.pin_custody_mismatch).toBe(false);
    expect(panel.custody_state).toBe("unconfirmed");
    // The stale event is still recorded as last-seen damage evidence.
    expect(panel.last_damage_evidence_at).not.toBeNull();
  });

  it("surfaces custody-establishment provenance WITHOUT promoting custody to green", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    await appendCustody(
      log,
      "custody_envelope_created",
      new Date(now - 5 * 60_000).toISOString(),
      { install_mode: "interactive", verified_wraps: 2 },
    );
    const panel = await buildCustodyExitPanel({
      auditLog: log,
      originMachine: FORTRESS,
      now,
    });
    expect(panel.establishment).not.toBeNull();
    expect(panel.establishment?.operation).toBe("custody_envelope_created");
    expect(panel.establishment?.install_mode).toBe("interactive");
    expect(panel.establishment?.verified_wraps).toBe(2);
    // Provenance is NOT a health claim: custody stays unconfirmed (never green).
    expect(panel.custody_state).toBe("unconfirmed");
  });

  it("a tainted audit read fails closed to UNCONFIRMED with integrity flagged (never 'no damage therefore fine')", async () => {
    const now = Date.now();
    const taintedLog = {
      query: async () => ({
        entries: [],
        total: 0,
        integrity_findings: [{ kind: "tamper" } as unknown],
      }),
    };
    const panel = await buildCustodyExitPanel({
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      auditLog: taintedLog as any,
      originMachine: FORTRESS,
      now,
    });
    expect(panel.custody_state).toBe("unconfirmed");
    expect(panel.custody_basis).toBe("integrity_tainted");
    expect(panel.audit_integrity_ok).toBe(false);
  });

  it("a query that throws fails closed to UNCONFIRMED, integrity flagged", async () => {
    const now = Date.now();
    const throwingLog = {
      query: async () => {
        throw new Error("audit read failed");
      },
    };
    const panel = await buildCustodyExitPanel({
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      auditLog: throwingLog as any,
      originMachine: FORTRESS,
      now,
    });
    expect(panel.custody_state).toBe("unconfirmed");
    expect(panel.custody_basis).toBe("integrity_tainted");
    expect(panel.audit_integrity_ok).toBe(false);
  });

  it("exit posture is the honest CLI export capability, NOT a clean-exit guarantee", async () => {
    const { log } = newAuditLog();
    const panel = await buildCustodyExitPanel({
      auditLog: log,
      originMachine: FORTRESS,
      now: Date.now(),
    });
    expect(panel.exit_state).toBe("export_available");
    expect(panel.exit_command).toBe("sanctuary exit");
    // The full clean-exit claim is NOT yet earned (delta review): never claimed.
    expect(panel.clean_exit_guaranteed).toBe(false);
  });

  it("keeps the exit_state wire token unchanged while display copy names the evidence bundle", async () => {
    const { log } = newAuditLog();
    const panel = await buildCustodyExitPanel({
      auditLog: log,
      originMachine: FORTRESS,
      now: Date.now(),
    });

    expect(panel.exit_state).toBe("export_available");
    expect(JSON.stringify(panel)).not.toContain("evidence_bundle");
  });

  it("a future-dated damage event (beyond skew) does not keep custody DAMAGED", async () => {
    const { log } = newAuditLog();
    const now = Date.now();
    // 10 minutes in the future — beyond the 60s skew. Must be rejected for
    // arming the damage signal (mirrors the wall's future-skew rejection).
    await appendCustody(
      log,
      "custody_rollback_suspected",
      new Date(now + 10 * 60_000).toISOString(),
      {},
      "failure",
    );
    const panel = await buildCustodyExitPanel({
      auditLog: log,
      originMachine: FORTRESS,
      now,
    });
    expect(panel.rollback_freeze_suspected).toBe(false);
    expect(panel.custody_state).toBe("unconfirmed");
  });
});

// ── P5 Recognition shaper: local-evidence-only + impartiality ────────────────
describe("buildRecognitionPanel — local-evidence-only", () => {
  async function appendBridge(
    log: AuditLog,
    op: "bridge_commit" | "bridge_verify" | "bridge_attest",
    details: Record<string, unknown>,
  ): Promise<void> {
    if (op === "bridge_verify") {
      await log.append("l3", op, FORTRESS, details);
    } else {
      await log.appendCritical({
        layer: op === "bridge_attest" ? "l4" : "l3",
        operation: op,
        identity_id: FORTRESS,
        result: "success",
        details,
      });
    }
  }

  it("derives receipt counts from the audit log with NO Concordia process; verify split honored", async () => {
    const { log } = newAuditLog();
    await appendBridge(log, "bridge_commit", { bridge_commitment_id: "bc-1" });
    await appendBridge(log, "bridge_verify", { bridge_commitment_id: "bc-1", valid: true });
    await appendBridge(log, "bridge_verify", { bridge_commitment_id: "bc-2", valid: false });
    await appendBridge(log, "bridge_attest", { bridge_commitment_id: "bc-1" });

    const panel = await buildRecognitionPanel({ auditLog: log, originMachine: FORTRESS });
    // committed falls back to the bridge_commit event count when no storage list
    // is injected — an honest lower bound, never fabricated.
    expect(panel.receipts.committed).toBe(1);
    expect(panel.receipts.verified_true).toBe(1);
    expect(panel.receipts.verified_false).toBe(1);
    expect(panel.receipts.attested).toBe(1);
    expect(panel.receipts.verification_basis).toBe("local_bridge_crypto");
    expect(panel.composition_enabled).toBe(true);
  });

  it("skips reconcile-tagged re-emissions in the receipt tally (LD6 fix-round-2 F4 / R2-3): retried commits/attests stay per-record", async () => {
    const { log } = newAuditLog();
    // One real commit, retried twice: the in-lock guard-hit re-audits are
    // TAGGED `reconcile: true` (see the `reconcile` field docs in
    // bridge/tools.ts / reputation-store.ts). This drives the REAL
    // buildRecognitionPanel over tagged fixtures -- the failing check for
    // posture.ts's `details.reconcile !== true` guards, which the ld6
    // durable oracle (its own local filter) cannot provide.
    await appendBridge(log, "bridge_commit", { bridge_commitment_id: "bc-1" });
    await appendBridge(log, "bridge_commit", { bridge_commitment_id: "bc-1", reconcile: true });
    await appendBridge(log, "bridge_commit", { bridge_commitment_id: "bc-1", reconcile: true });
    // One real attest, retried once.
    await appendBridge(log, "bridge_attest", { bridge_commitment_id: "bc-1", attestation_id: "att-1" });
    await appendBridge(log, "bridge_attest", { bridge_commitment_id: "bc-1", attestation_id: "att-1", reconcile: true });

    // No injected committedReceiptCount: `committed` falls back to the
    // audit-event tally, which is exactly the filter under test.
    const panel = await buildRecognitionPanel({ auditLog: log, originMachine: FORTRESS });
    expect(panel.receipts.committed).toBe(1);
    expect(panel.receipts.attested).toBe(1);
  });

  it("prefers the injected storage-list committed count over the audit-event lower bound", async () => {
    const { log } = newAuditLog();
    await appendBridge(log, "bridge_commit", { bridge_commitment_id: "bc-1" });
    const panel = await buildRecognitionPanel({
      auditLog: log,
      originMachine: FORTRESS,
      committedReceiptCount: 5,
    });
    expect(panel.receipts.committed).toBe(5);
  });

  it("NEVER renders a score; reputation evidence is counts-only and amber from absence", async () => {
    const { log } = newAuditLog();
    const panel = await buildRecognitionPanel({ auditLog: log, originMachine: FORTRESS });
    expect(panel.reputation_evidence).toBeNull();
    expect(panel.reputation_state).toBe("amber");
    // No `score` field anywhere on the shape.
    expect(JSON.stringify(panel)).not.toContain('"score"');
    // The portable-identity export is an amber capability, named by tool.
    expect(panel.export_state).toBe("export_available");
    expect(panel.export_tool).toBe("sanctuary_export_identity_bundle");
  });

  it("present reputation evidence (>=1 attestation) earns green; zero stays amber", async () => {
    const { log } = newAuditLog();
    const present = await buildRecognitionPanel({
      auditLog: log,
      originMachine: FORTRESS,
      reputationEvidence: {
        attestation_count: 3,
        tier_distribution: {} as never,
        most_recent_attestation_at: new Date().toISOString(),
        dispute_count: 0,
        verascore_linked: true,
      },
    });
    expect(present.reputation_state).toBe("present");
    // verascore_linked is a LOCAL boolean, not a number/score.
    expect(present.reputation_evidence?.verascore_linked).toBe(true);

    const empty = await buildRecognitionPanel({
      auditLog: log,
      originMachine: FORTRESS,
      reputationEvidence: {
        attestation_count: 0,
        tier_distribution: {} as never,
        most_recent_attestation_at: null,
        dispute_count: 0,
        verascore_linked: false,
      },
    });
    expect(empty.reputation_state).toBe("amber");
  });

  it("fails closed on a tainted audit read: zeroed counts, integrity flagged, never green", async () => {
    const brokenLog = {
      query: async () => {
        throw new Error("tainted audit read");
      },
    } as unknown as AuditLog;
    const panel = await buildRecognitionPanel({
      auditLog: brokenLog,
      originMachine: FORTRESS,
    });
    expect(panel.audit_integrity_ok).toBe(false);
    expect(panel.receipts.committed).toBe(0);
    expect(panel.receipts.verified_true).toBe(0);
    expect(panel.reputation_state).toBe("amber");
  });

  it("fails closed on a readable-but-TAMPERED chain (query RESOLVES with integrity findings): receipts zeroed, never tallied from tampered entries", async () => {
    // Mirrors posture.test.ts ~line 800 (custody) and the Castle-Wall tainted
    // test: the read SUCCEEDS but returns integrity findings, so the entries are
    // present-but-untrustworthy. Sibling shapers refuse to render off them
    // (arm_state "unknown" / custody_basis "integrity_tainted"); this shaper must
    // likewise zero the counts rather than tallying receipts from a tampered
    // chain. Without the fix it would happily count the two bridge entries.
    const taintedLog = {
      query: async () => ({
        entries: [
          {
            layer: "l3",
            operation: "bridge_commit",
            identity_id: FORTRESS,
            details: { bridge_commitment_id: "bc-1" },
          },
          {
            layer: "l3",
            operation: "bridge_verify",
            identity_id: FORTRESS,
            details: { bridge_commitment_id: "bc-1", valid: true },
          },
        ],
        total: 2,
        integrity_findings: [{ kind: "entry_hash_mismatch" } as unknown],
      }),
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } as any;
    const panel = await buildRecognitionPanel({
      auditLog: taintedLog,
      originMachine: FORTRESS,
      // Even a wired storage-list committed count must be discarded on a tainted
      // read: a tampered chain makes the whole evidence picture untrustworthy.
      committedReceiptCount: 7,
      reputationEvidence: {
        attestation_count: 3,
        tier_distribution: {} as never,
        most_recent_attestation_at: new Date().toISOString(),
        dispute_count: 0,
        verascore_linked: true,
      },
    });
    expect(panel.audit_integrity_ok).toBe(false);
    expect(panel.receipts.committed).toBe(0);
    expect(panel.receipts.verified_true).toBe(0);
    expect(panel.receipts.verified_false).toBe(0);
    expect(panel.receipts.attested).toBe(0);
    // The reputation row fails closed to amber on a tainted read, never green.
    expect(panel.reputation_evidence).toBeNull();
    expect(panel.reputation_state).toBe("amber");
  });

  it("honestly flags a CAPPED audit read so receipt counts are disclosed as a lower bound, not silently undercounted", async () => {
    // When a BRIDGE op's own population exceeds the cap, that op's read was
    // truncated and its counts UNDERCOUNT. The shaper must surface this
    // (receipts_capped=true) rather than presenting an undercount as a complete
    // tally (#651 LOW). The shaper queries each bridge op separately, so the mock
    // is argument-aware: `total` is the PER-OP bridge population, not all-ops.
    const cappedLog = {
      query: async ({ operation_type }: { operation_type?: string }) => ({
        entries:
          operation_type === "bridge_commit"
            ? [
                {
                  layer: "l3",
                  operation: "bridge_commit",
                  identity_id: FORTRESS,
                  details: { bridge_commitment_id: "bc-1" },
                },
              ]
            : [],
        // bridge_commit alone has 80k events in-window => truncated by the cap.
        total: operation_type === "bridge_commit" ? 80_000 : 0,
        integrity_findings: [],
      }),
      getAuditChainVerdict: async () => ({
        status: "verified",
        routine_finding_count: 0,
        sealed_region: { status: "not_present" },
      }),
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } as any;
    const capped = await buildRecognitionPanel({
      auditLog: cappedLog,
      originMachine: FORTRESS,
    });
    expect(capped.receipts.receipts_capped).toBe(true);
    expect(capped.receipts.audit_query_cap).toBe(50_000);

    // A within-cap read is NOT flagged capped.
    const { log } = newAuditLog();
    await appendBridge(log, "bridge_commit", { bridge_commitment_id: "bc-1" });
    const complete = await buildRecognitionPanel({
      auditLog: log,
      originMachine: FORTRESS,
    });
    expect(complete.receipts.receipts_capped).toBe(false);
  });

  it("does NOT flag capped on a busy fortress whose huge audit total is NON-bridge traffic (#651 MEDIUM)", async () => {
    // The regression the per-op query fixes: a mature fortress holds far more
    // than the cap of NON-bridge audit entries (state reads/writes, castle-wall
    // enforcement, ...), yet only a handful of bridge events, all inside the
    // most-recent slice. The cap flag MUST stay false — the bridge tally is
    // complete. The earlier all-ops read fired a false "incomplete tally"
    // warning here because it compared the all-operations total against the
    // returned bridge entries.
    const busyLog = {
      query: async ({ operation_type }: { operation_type?: string }) => {
        // Every bridge op returns its full (tiny) population in the slice; no
        // bridge op exceeds the cap, so nothing was truncated.
        const bridgeEntries =
          operation_type === "bridge_attest"
            ? [
                {
                  layer: "l4",
                  operation: "bridge_attest",
                  identity_id: FORTRESS,
                  details: { bridge_commitment_id: "bc-1" },
                },
              ]
            : [];
        return {
          entries: bridgeEntries,
          // total == returned bridge entries for that op => NOT truncated, even
          // though the fortress as a whole has > 50k non-bridge entries.
          total: bridgeEntries.length,
          integrity_findings: [],
        };
      },
      getAuditChainVerdict: async () => ({
        status: "verified",
        routine_finding_count: 0,
        sealed_region: { status: "not_present" },
      }),
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
    } as any;
    const panel = await buildRecognitionPanel({
      auditLog: busyLog,
      originMachine: FORTRESS,
    });
    expect(panel.receipts.receipts_capped).toBe(false);
    expect(panel.receipts.attested).toBe(1);
  });
});

describe("liveness badges", () => {
  it("renders real canary faults as Canary: Down while hiding unconfigured optional agent census pills", async () => {
    const projection = {
      wall: { state: "wall_DOWN", alarm: true, reasons: ["observer_stale"], cause: null },
      agent: { state: "agent_UNMONITORED", alarm: true, reasons: ["agent_not_configured"], cause: null },
      coverage: { state: "coverage_UNAVAILABLE", alarm: true, reasons: ["observer_stale"], cause: null },
      exit_code: 1,
    } as const;
    const { buildLivenessBadges, renderLivenessBadges } = await import("../../src/principal-policy/posture.js");
    const badges = buildLivenessBadges(projection as any);
    expect(badges.map(b => [b.label, b.text, b.tone, b.optionalHidden])).toEqual([
      ["Canary", "Down", "alarm", false],
      ["Agent", "Not monitored", "neutral", true],
      ["Coverage", "Unavailable", "neutral", true],
    ]);
    const html = renderLivenessBadges(projection as any);
    expect(html).toContain('data-state="wall_DOWN"');
    expect(html).toContain('title="observer_stale"');
    const visible = textOutsideTags(html);
    expect(visible).toBe("Canary: Down");
    expect(visible).not.toMatch(/wall_DOWN|observer_stale|agent_UNMONITORED|coverage_UNAVAILABLE|\u2014/);
  });
  it("renders purely uncommissioned or platform-unsupported canary states in neutral tone, while keeping real or mixed faults in alarm tone", async () => {
    const { renderLivenessBadges } = await import("../../src/principal-policy/posture.js");
    const unprovisioned = renderLivenessBadges({
      wall: { state: "wall_DOWN", alarm: true, reasons: ["commissioning_unproven", "canary_unprovisioned", "observer_missing"], cause: null },
      agent: { state: "agent_UNMONITORED", alarm: true, reasons: ["commissioning_unproven", "agent_unmonitored"], cause: null },
      coverage: { state: "coverage_UNAVAILABLE", alarm: true, reasons: ["canary_unprovisioned", "commissioning_unproven", "agent_unmonitored"], cause: null },
      exit_code: 1,
    } as any);
    expect(unprovisioned).toContain('class="pill neutral tone-unknown"');
    expect(textOutsideTags(unprovisioned)).toBe("Canary: Not provisioned");

    const liveUncommissionedMac = renderLivenessBadges({
      wall: { state: "wall_DOWN", alarm: true, reasons: ["observation_invalid", "canary_unprovisioned", "canary_failed", "commissioning_unproven"], cause: null },
      agent: { state: "agent_UNMONITORED", alarm: true, reasons: ["commissioning_unproven", "agent_unmonitored"], cause: null },
      coverage: { state: "coverage_UNAVAILABLE", alarm: true, reasons: ["canary_unprovisioned", "commissioning_unproven"], cause: null },
      exit_code: 1,
    } as any);
    expect(liveUncommissionedMac).toContain('class="pill neutral tone-unknown"');
    expect(textOutsideTags(liveUncommissionedMac)).toBe("Canary: Not provisioned");

    const linux = renderLivenessBadges({
      wall: { state: "wall_DOWN", alarm: true, reasons: ["unsupported_adapter"], cause: null },
      agent: { state: "agent_UNMONITORED", alarm: true, reasons: ["unsupported_adapter"], cause: null },
      coverage: { state: "coverage_UNAVAILABLE", alarm: true, reasons: ["unsupported_adapter"], cause: null },
      exit_code: 1,
    } as any);
    expect(linux).toContain('class="pill neutral tone-unknown"');
    expect(textOutsideTags(linux)).toBe("Canary: macOS only");

    for (const faultReasons of [
      ["observer_stale", "enforcement_not_live", "canary_unprovisioned"],
      ["canary_unprovisioned"],
      ["commissioning_unproven", "canary_failed"],
      ["commissioning_unproven", "observation_invalid"],
      ["daemon_missing", "canary_unprovisioned", "commissioning_unproven"],
    ]) {
      const faulted = renderLivenessBadges({
        wall: { state: "wall_DOWN", alarm: true, reasons: faultReasons, cause: null },
        agent: { state: "agent_UNMONITORED", alarm: true, reasons: ["agent_unmonitored"], cause: null },
        coverage: { state: "coverage_UNAVAILABLE", alarm: true, reasons: faultReasons, cause: null },
        exit_code: 1,
      } as any);
      expect(faulted).toContain('class="pill amber tone-unverified"');
      expect(textOutsideTags(faulted)).toBe("Canary: Down");
    }

    // Coverage reasons carrying canary_failed or observation_invalid without both uncommissioned flags still alarm.
    const coverageFault = renderLivenessBadges({
      wall: { state: "wall_DOWN", alarm: true, reasons: ["commissioning_unproven", "canary_unprovisioned"], cause: null },
      agent: { state: "agent_UNMONITORED", alarm: true, reasons: ["agent_unmonitored"], cause: null },
      coverage: { state: "coverage_UNAVAILABLE", alarm: true, reasons: ["canary_failed"], cause: null },
      exit_code: 1,
    } as any);
    expect(coverageFault).toContain('class="pill amber tone-unverified"');
    expect(textOutsideTags(coverageFault)).toBe("Canary: Down");
  });
  it("uses the alarm tone unless a known healthy state earns green (or unconfigured optional state is neutral)", async () => {
    const { LIVENESS_STATES } = await import("../../src/castle-wall/liveness/constants.js");
    const { buildLivenessBadges, renderLivenessBadges } = await import("../../src/principal-policy/posture.js");
    for (const component of ["wall", "agent", "coverage"] as const) {
      for (const state of [...LIVENESS_STATES[component], component + "_FUTURE", component + "_OK_FUTURE", "toString", component === "wall" ? "agent_OK_PASSIVE" : "wall_OK_IDLE"]) {
        for (const alarm of [false, true]) {
          const value: any = { wall: { state: "wall_OK_IDLE", alarm: false, reasons: [] },
            agent: { state: "agent_OK_PASSIVE", alarm: false, reasons: [] },
            coverage: { state: "coverage_COMPLETE", alarm: false, reasons: [] } };
          value[component] = { state, alarm, reasons: [] };
          const known = (LIVENESS_STATES[component] as readonly string[]).includes(state);
          const healthy = known && !alarm && (state.includes("_OK_") || state === "coverage_COMPLETE");
          const badge = buildLivenessBadges(value).find(b => b.component === component)!;
          if (!known) expect(badge.text).toBe("Down");
          const html = renderLivenessBadges(value);
          if (badge.optionalHidden) {
            expect(html).not.toContain('" data-liveness-component="' + component + '"');
          } else {
            const expectedPill = badge.tone === "healthy" ? "green tone-verified" : badge.tone === "neutral" ? "neutral tone-unknown" : "amber tone-unverified";
            expect(badge.tone === "healthy").toBe(healthy);
            expect(html).toContain('<span class="pill ' + expectedPill +
              '" data-liveness-component="' + component + '" data-state="' + state + '"');
          }
        }
      }
    }
  });
});
