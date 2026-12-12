/**
 * Sovereignty Posture Dashboard — Phase 1 gap endpoints.
 *
 * This module computes the four "gap" data shapes the Sovereignty Posture
 * Dashboard design (Review/Sanctuary/Sovereignty_Posture_Dashboard_Design_
 * 2026-06-12.md, adopt-as-amended 2026-06-12) confirmed were missing from the
 * server's HTTP surface:
 *
 *   G1 — detected-but-unwrapped agent roster (installed harnesses, by config
 *        file presence, that are NOT in the wrapped registry).
 *   G2 — "today's audit story" digest (counts by class/result/agent over a
 *        time window).
 *   G4 — Castle Wall arm state, ENFORCEMENT-EVIDENCED (never the daemon's
 *        self-reported belief or PID-liveness).
 *   G5 — per-agent effective reach (allowed destinations annotated by the
 *        layer that enforces each line).
 *
 * Design discipline baked in here (binding amendments from the design review):
 *
 *  - "Never fake green" (H3): the wall arm-state is derived from FRESH
 *    extension-originated verdict evidence in the audit log, not from a
 *    daemon's StatusResponse. Our own 06-10 / 06-11 drills proved the daemon's
 *    belief and the extension's actual enforcement diverge (a loaded daemon
 *    sitting behind an extension that silently rejected its manifest, a rebuilt
 *    extension that never deployed). When there is no recent enforcement
 *    evidence the arm-state renders `unknown`, never `armed`.
 *
 *  - `/v1`-compatible shapes (H2): every payload carries an `origin_machine`
 *    attribution field so the same shapes merge into the multi-machine console
 *    later without a schema break. Phase 1 is single-machine, so the value is
 *    always the local node id.
 *
 *  - Read-only and additive. Nothing here mutates state, performs a write, or
 *    bypasses an existing gate. Detection is config-file presence only (per
 *    review finding M1), never live process inspection.
 *
 * These functions are pure over their injected dependencies so they unit-test
 * without a live HTTP server or a running daemon.
 */

import { FLOW_COALESCE_SUMMARY_OPERATION, FLOW_COALESCE_MAX_RECORD_BYTES } from "../castle-wall/runtime/macos-flow-coalescing.js";
import type { LivenessVerdicts, WallState, AgentState, CoverageState } from "../castle-wall/liveness/constants.js";
import { parseIsoInstantWithOffset } from "../core/index.js";
import {
  auditChainVerdictClaimsClean,
  auditChainVerdictUntampered,
  auditChainVerdictSealedUnverifiedAtPrivilege,
  type AuditLog,
  type AuditChainVerdict,
  type AuditChainVerdictStatus,
} from "../operational/audit-log.js";
// The vault-level wall claim + its ONE derivation chokepoint. This module
// RENDERS the state; it never writes it (nothing writes `walled`).
import {
  deriveCastleWallProvision,
  type CastleWallProvisionState,
  type TrustAnchorVerdictObservation,
} from "../castle-wall/provision-state.js";
import type { LocalAgentRecord } from "../contracts/v1.1/local-agent-records.js";
import type { AgentPlatform } from "../wrap/config-reader.js";
import type { SovereigntyTier } from "../reputation/tiers.js";
import {
  CASTLE_WALL_AUDIT_PROVENANCE_KEY,
  CASTLE_WALL_AUDIT_PROVENANCE_VALUE,
  CASTLE_WALL_HEARTBEAT_OPERATION,
  CASTLE_WALL_ARM_LEASE_REVOKED_OPERATION,
  CASTLE_WALL_PRODUCER_SIGNED_CANONICAL_DETAIL_KEY,
} from "../castle-wall/constants.js";
import {
  reverifyEntryProducerSignature,
  enforcementEntryCounts,
  livenessEntryCounts,
  producerSignedDedupKey,
  subjectEvidenceForReverifiedEntry,
  signedCanonicalSubjectIssue,
  type VerifyProducerSignatureFn,
} from "./producer-reverify.js";
import {
  exclusiveEgressCapsAggregateGreen,
  type ExclusiveEgressStatus,
} from "../egress-gate/posture.js";
import {
  castleWallEvidenceMatchesProtectionSubject,
  fortressIdFromProtectionSubject,
} from "../castle-wall/subject-binding.js";
import {
  DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS,
  snapshotIsGreen,
  validateEnforcementAvailabilitySnapshot,
  type ResolvedEnforcementAvailability,
} from "../castle-wall/runtime/enforcement-availability.js";

// Re-export the S5-P exclusive-egress posture surface for posture consumers
// (routes, dashboard, CLI) so they import the wall-posture module they already
// depend on; the canonical definitions live in `egress-gate/posture.ts`.
export {
  exclusiveEgressCapsAggregateGreen,
  failedExclusiveEgressStatus,
  type ExclusiveEgressStatus,
  type ExclusiveEgressPosture,
  type ExclusiveEgressMode,
} from "../egress-gate/posture.js";

import type { CastleWallEventType } from "../castle-wall/audit/events.js";
import { parseCastleWallSignedCanonicalBody } from "../castle-wall/audit-attribution.js";
import { isMonitoringOriginDrop } from "../castle-wall/liveness/monitoring-origin.js";
import { destinationHostOf, destinationIpOf, destinationPortOf, CONTROL_CHARS } from "../castle-wall/export/map.js";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

/**
 * Castle Wall audit operations that constitute ENFORCEMENT EVIDENCE, i.e.
 * events that could only have been emitted by the enforcing extension/daemon
 * acting on a real flow or operator decision. These are written to the
 * encrypted audit log with `layer: "l1"` and `operation === <CastleWallEventType>`
 * by `castle-wall/runtime/audit-consumer.ts`.
 *
 * `egress_allowed` / `egress_blocked` / `operator_decision` prove the filter
 * adjudicated live traffic. We deliberately EXCLUDE pure lifecycle/diagnostic
 * events (`filter_started`, `filter_stopped`, `filter_crashed`,
 * `provider_unbound`, `no_wall_engaged`, ...) from the "armed" determination: a
 * started filter is not a filtering filter, which is exactly the divergence H3
 * forbids us from papering over.
 *
 * `policy_loaded` is also EXCLUDED, on EVERY basis (no-key/channel and
 * key-present/producer-signed). It attests only "a manifest was accepted once,"
 * not "the wall is live-adjudicating now," so by itself it must never render the
 * banner green. A wall that loaded a policy but has adjudicated zero flows in
 * the freshness window renders `unknown` (amber), never `armed`. This is the
 * never-overclaim invariant applied to the no-key floor: previously a
 * `policy_loaded`-only wall armed on the channel basis (the now-closed
 * "SLICE R BOUNDARY" seam), which contradicted the sibling reader
 * `feature-health.ts:CASTLE_WALL_LIVE_ADJUDICATION_OPERATIONS`. Both readers now
 * consume THIS single frozen set as their one definition of live adjudication
 * (feature-health imports it as an alias), so no second, more-permissive color
 * model can drift back in. The write-side gate
 * (`castle-wall/runtime/audit-consumer.ts:ENFORCEMENT_EVIDENCE_EVENT_TYPES`,
 * i.e. which events REQUIRE a producer signature) is the same concept typed over
 * the event-type enum; it is kept in lockstep by a drift-guard test rather than
 * a shared object, since the two modules are deliberately not import-coupled
 * across the read/write boundary. (`policy_loaded` remains a recorded lifecycle
 * event in the audit vocabulary; only its eligibility to ARM the posture reader
 * is removed.) Slice M closes per-event authenticity on macOS; this slice closes
 * the no-key arm-set honesty residual.
 */
export const CASTLE_WALL_ENFORCEMENT_OPERATIONS: ReadonlySet<string> =
  Object.freeze(
    new Set<string>([
      "egress_allowed",
      "egress_blocked",
      "operator_decision",
    ]),
  );

/**
 * Castle Wall audit operations that prove the daemon is ALIVE but do NOT prove
 * it adjudicated a real flow (observability Slice 2). The periodic
 * `castle_wall_heartbeat` is the only member: it is written on an audit-cadence
 * interval by a running daemon as a DIRECT audit append, stamped with the
 * `cw_source` provenance marker. Unlike enforcement evidence it is NOT routed
 * through the signing audit consumer, so a genuine beat is CHANNEL-basis (marker
 * only, no producer signature) on every host — the reader gates it with
 * `livenessEntryCounts`, not the stricter enforcement gate, so the silent-death
 * alarm stays functional on a key-bearing (Linux) host (see `feature-health.ts`).
 *
 * This set is kept STRICTLY SEPARATE from `CASTLE_WALL_ENFORCEMENT_OPERATIONS`:
 * a heartbeat proves liveness, NOT live adjudication, so it may NEVER earn the
 * green `armed`/`active` light on its own. Its only job is to let a reader tell
 * an alive-but-idle wall from one that silently died in a quiet window — it
 * moves the ABSENCE-of-enforcement-evidence case from `unknown` toward an honest
 * dead-vs-idle distinction, and never moves the PRESENCE case to green. No
 * operation string appears in both this set and the enforcement set (asserted by
 * a disjointness test), so a heartbeat can never be mistaken for adjudication.
 */
export const CASTLE_WALL_LIVENESS_OPERATIONS: ReadonlySet<string> =
  Object.freeze(new Set<string>([CASTLE_WALL_HEARTBEAT_OPERATION]));

/**
 * Castle Wall audit operations that record an INTENTIONAL stand-down — the
 * operator deliberately stopped the wall (`filter_stopped`), revoked its arm
 * lease (`arm_lease_revoked`), or the CLI recorded a completed
 * `castle-wall disable` (`wall_disarmed`). These stop the liveness heartbeat on
 * purpose, so the resulting heartbeat-then-silent pattern is NOT a silent death.
 *
 * This set exists to fix a false-RED defect (observability Slice 2): without it
 * a deliberately-stopped wall reads `dead_no_heartbeat`/red for ~24h, because
 * "no fresh heartbeat after the producer was once running" looks identical to a
 * killed daemon. The silent-death reader (`feature-health.ts`) consults this set
 * BEFORE firing the alarm: a recent stand-down signal relabels the reading to an
 * honest non-fault `intentionally_stopped` (`unknown`, never green, never red).
 *
 * TRUST BASIS (load-bearing honesty note): a stand-down entry is a DIRECT
 * channel-basis audit append carrying the `cw_source` marker, the SAME trust
 * basis as the heartbeat — NOT producer-signature gated. The reader therefore
 * gates it with `livenessEntryCounts` (the heartbeat's gate), so a forged
 * `producer_signed`-CLAIMING stand-down with a bad signature is dropped, but a
 * forged channel-basis stand-down is accepted on the same forgeable basis the
 * heartbeat already lives with. This is sound because a forged stand-down can
 * only relabel a RED alarm into a non-green `unknown` (off-on-purpose), exactly
 * as a forged channel-basis heartbeat already can — it can NEVER manufacture
 * green. No weaker trust basis than the alarm it suppresses is introduced.
 *
 * Kept DISJOINT from the enforcement, liveness, and not-enforcing sets: a
 * stand-down is neither adjudication, nor a liveness claim, nor a fault (it is
 * the deliberate ABSENCE of enforcement, not a malfunction). Asserted by a
 * disjointness test.
 */
export const CASTLE_WALL_STAND_DOWN_OPERATIONS: ReadonlySet<string> =
  Object.freeze(
    new Set<string>([
      "filter_stopped",
      CASTLE_WALL_ARM_LEASE_REVOKED_OPERATION,
      "wall_disarmed",
    ]),
  );

/**
 * Castle Wall audit operations that prove the wall is present but NOT
 * enforcing — they downgrade the arm state to a non-green "degraded" reading
 * rather than leaving it merely unknown.
 */
export const CASTLE_WALL_NOT_ENFORCING_OPERATIONS: ReadonlySet<string> =
  Object.freeze(
    new Set<string>([
      "filter_crashed",
      "provider_unbound",
      "no_wall_engaged",
      "external_firewall_clobber",
      "policy_validation_failed",
    ]),
  );

/** Default freshness window for "recent" enforcement evidence (10 minutes). */
export const DEFAULT_ENFORCEMENT_FRESHNESS_MS = 10 * 60 * 1000;

/** Default window for the "today's story" digest (24 hours). */
export const DEFAULT_DIGEST_WINDOW_MS = 24 * 60 * 60 * 1000;

/**
 * Clock-skew tolerance for "fresh" evidence. Evidence timestamped further than
 * this into the future is treated as INVALID (not fresh): a future-dated event
 * must not keep the wall green past the real freshness window. A small slack
 * accommodates legitimate clock drift between the extension and the dashboard.
 */
export { ENFORCEMENT_FUTURE_SKEW_MS } from "../castle-wall/runtime/enforcement-time.js";
import { ENFORCEMENT_FUTURE_SKEW_MS } from "../castle-wall/runtime/enforcement-time.js";

/**
 * Arm-state verdicts. `armed` is the ONLY green value and is earned solely by
 * fresh enforcement evidence. `degraded` means the wall is present but recent
 * evidence shows it is not enforcing. `unknown` means we cannot prove
 * enforcement either way — it renders amber, never green.
 *
 * `coarse_only` (Unified Protect Slice 5 S5-P, design §6): the coarse wall IS
 * enforcing (fresh evidence would otherwise read `armed`), but a
 * fine-grained-provisioned agent's exclusive-egress stack (gate + pf +
 * generation match) is NOT live. A DISTINCT non-green state: aggregate green
 * is `castle_wall_armed AND exclusive_egress_live`, so this surfaces the
 * degrade-loud "coarse-only" mode on EVERY consumer of `arm_state` at once
 * (every surface earns green ONLY from `armed`; the new value is non-green by
 * construction on all of them). The specifics live in the
 * {@link CastleWallPosture.exclusive_egress} block.
 */
export type CastleWallArmState =
  | "armed"
  | "coarse_only"
  | "degraded"
  | "unknown"
  | "not_installed";

export interface CastleWallVerdictCounts {
  allowed: number;
  blocked: number;
  operator_decisions: number;
}

/** G4 response shape. `/v1`-compatible via `origin_machine`. */
export interface CastleWallPosture {
  /** Subject evidence from this wall's existing verification pass, before machine-level caps. */
  agent_evidence?: {
    subject: string | null;
    captured_at: string | null;
    signed: boolean;
    unsigned_seen: boolean;
    not_enforcing_at: string | null;
  };
  origin_machine: string;
  /** ENFORCEMENT-EVIDENCED arm state. Never sourced from daemon belief. */
  arm_state: CastleWallArmState;
  /** Platform the enforcement layer runs on. */
  platform: "macos" | "linux" | "other";
  /**
   * Why the arm-state reads as it does, in stable enum form. The UI renders
   * human copy from this; the field never leaks rule internals.
   */
  evidence_basis:
    | "fresh_enforcement_evidence"
    | "stale_evidence"
    | "no_evidence"
    | "not_enforcing_evidence"
    | "intentionally_stopped"
    | "daemon_liveness_unconfirmed"
    | "not_installed"
    | "subject_unbound_evidence"
    | "legacy_macos_audit_token"
    | "pre_canonical_linux_agent_name"
    | "subject_unresolvable"
    // Slice P: a producer key is expected but the reader could not load it, so
    // the wall is reported `degraded` rather than green on a weaker basis.
    | "producer_key_unavailable";
  /** ISO8601 of the most recent enforcement-evidence event, if any. */
  last_enforcement_evidence_at: string | null;
  /** Freshness window (ms) used to judge "recent". */
  freshness_window_ms: number;
  /** Verdict counts over the digest window. */
  verdict_counts: CastleWallVerdictCounts;
  /** True when the audit read backing this was untampered (no active tamper).
   * OPERATIONAL gate: stays true over an armed box's `verified_suffix_only`
   * (operator uid cannot read the root-owned sealed history) so a correctly-armed
   * fortress is not falsely flagged; the full-verify distinction is carried by
   * {@link sealed_region_unverified_at_privilege}. */
  audit_integrity_ok: boolean;
  /** F2 round-4 HIGH-1: AMBER caveat. True when the arm-backing audit read was
   * untampered but the sealed history could not be re-verified at this privilege
   * (`verified_suffix_only`). The arm gate treats this as non-red, but the UI
   * must render it amber ("sealed history not re-verifiable at this privilege"),
   * never as fully-verified green. False when fully verified, tainted, or when
   * there is no sealed region. */
  sealed_region_unverified_at_privilege: boolean;
  /**
   * The CRYPTOGRAPHIC basis the green light rests on — surfaced honestly so the
   * UI never over-claims (never-overclaim ethos). This is independent of the
   * `arm_state` color: a wall can be `armed` on either basis.
   *
   *  - `producer_signed` — the fresh enforcement evidence backing `armed` had
   *    its daemon producer signature RE-verified at read time against the
   *    pinned key. The in-process forgery hole is closed for this read.
   *  - `channel_authenticated` — `armed` rests on the legacy channel basis
   *    (mutually-pinned IPC + tamper-evident chain) because no pinned producer
   *    key was available to this reader (macOS today, or Linux pre-provision).
   *    NOT per-producer authenticated — honestly labeled as such.
   *  - `not_applicable` — the wall is not `armed`, so no authenticity basis is
   *    asserted (unknown/degraded/not_installed).
   */
  producer_authenticity:
    | "producer_signed"
    | "channel_authenticated"
    | "not_applicable";
  /** macOS v3 extension-origin availability verdict, when queried. */
  enforcement_availability?: ResolvedEnforcementAvailability;
  /**
   * The exclusive-egress posture object (Unified Protect Slice 5 S5-P, design
   * §6): the first-class, queryable per-agent status (mode, generation match,
   * pf-liveness reasons, gate process) plus the wall-level summary. Present
   * whenever an exclusive-egress posture source was supplied to the builder;
   * absent when no producer is wired (no fine-grained agent provisioned).
   * When this block caps green, `arm_state` reads the DISTINCT non-green
   * `coarse_only` — never `armed`.
   */
  exclusive_egress?: ExclusiveEgressStatus;
  /**
   * ADDITIVE (2026-09-09): this VAULT's own Castle Wall provisioning state,
   * present only when the fortress carries the claim `wrap/init.ts` persists.
   * `arm_state` is untouched: it stays the closed enum
   * {@link CastleWallArmState} and this value never feeds it.
   *
   * What each value means to a reader:
   *  - `not_yet_walled` — the vault declared at creation that the wall had not
   *    been turned on for it, and this surface has NOT positively proven both
   *    halves of the pair that would clear it (helper-authoritative trust
   *    anchor CONSISTENT AND this fortress armed).
   *  - `walled` — both halves were positively observed here.
   *
   * STATED BOUND: a surface that cannot make the helper-authoritative anchor
   * comparison reports `not_yet_walled` even for a vault whose `arm_state` is
   * `armed`. That is deliberate under-claiming (AGENTS.md rule 1); it is never
   * the other way round. Absent field = the fortress carries no claim (it
   * predates this state), which is not a claim of protection either.
   */
  castle_wall_provision?: CastleWallProvisionState;
}

export interface BuildCastleWallPostureInput {
  auditLog: AuditLog;
  originMachine: string;
  platform?: NodeJS.Platform;
  now?: number;
  freshnessWindowMs?: number;
  digestWindowMs?: number;
  /**
   * The reader's pinned producer public key (base64url-no-pad), loaded from the
   * SAME source the audit consumer uses (`<policy_dir>/audit-producer.pub` via
   * `loadPinnedProducerKeyB64url`). When non-null, fresh enforcement evidence
   * must RE-verify its persisted producer signature against this key to count
   * toward `armed`; a `producer_signed`-claiming entry that fails re-verify
   * (forged) renders non-green. When null (macOS today / pre-provision), the
   * reader falls back to the channel-authenticated basis and labels the green
   * honestly — never as per-producer-authenticated. The impure caller MUST pass
   * the same key the consumer wrote with; never read with a weaker basis.
   */
  pinnedProducerKeyB64url?: string | null;
  /**
   * Slice P fail-honest signal: a producer key is EXPECTED for this fortress
   * (the daemon published one) but the reader could NOT load it (present but
   * unreadable / malformed). In that state the reader cannot re-verify producer
   * signatures, yet the key-bearing consumer IS enforcing on the signed basis —
   * so falling back to the channel basis here would let the reader render green
   * on a weaker basis than the consumer wrote with. When true, the posture is
   * forced to a non-armed `degraded` state (never armed, never green) regardless
   * of evidence. Set only when `pinnedProducerKeyB64url` is null.
   */
  producerKeyExpectedButUnavailable?: boolean;
  /** Injectable verify fn for tests; defaults to the real Ed25519 verifier. */
  verifyProducerSignature?: VerifyProducerSignatureFn;
  /**
   * Exclusive-egress posture (Slice 5 S5-P). When provided, the block is
   * attached verbatim to the returned posture AND the aggregate-green cap is
   * applied: a would-be `armed` reads the DISTINCT non-green `coarse_only`
   * whenever a fine-grained-provisioned agent's exclusive-egress stack is not
   * live ({@link exclusiveEgressCapsAggregateGreen}). Absent/null = no
   * producer wired = no fine-grained agent exists = unchanged behavior.
   * PROVIDER FAILURE CONTRACT: an impure caller whose provider THROWS must
   * pass `failedExclusiveEgressStatus(...)` (which caps green), never null —
   * a failed posture read must not render the stronger claim.
   */
  exclusiveEgress?: ExclusiveEgressStatus | null;
  /**
   * Canonical confined-agent subject (`fortress/uid-N`) for a protection claim.
   * When present, green-earning Castle Wall enforcement evidence must be stamped
   * with the same subject. An unresolvable claim subject is explicit
   * `subject_unresolvable`; mismatched/missing subjects are
   * `subject_unbound_evidence`; legacy macOS 64-hex audit token identities are
   * `legacy_macos_audit_token`; old Linux daemon agent-name identities are
   * `pre_canonical_linux_agent_name`. None is green.
   */
  protectionClaimSubject: string | null;
  /**
   * v3 level-triggered availability verdict. On macOS this is the only green
   * authority; absence is treated as undetermined/non-green. When supplied on a
   * non-macOS host (tests / injected surfaces), it is still authoritative for
   * this verdict. Linux production keeps the existing signed audit-drain path by
   * not supplying this object.
   */
  enforcementAvailability?: ResolvedEnforcementAvailability | null;
  /**
   * True when THIS fortress carries the persisted `not_yet_walled` claim
   * (`readPersistedCastleWallProvision` in castle-wall/provision-state.ts
   * returned `not-yet-walled`). Impure callers read it; this builder is pure.
   * When false or absent, the additive `castle_wall_provision` field is omitted
   * entirely rather than guessed.
   */
  vaultProvisionClaimed?: boolean;
  /**
   * The helper-authoritative trust-anchor verdict as THIS caller observed it.
   * `unknown` is the honest default and never stands in for `consistent`; see
   * the stated bound on {@link CastleWallPosture.castle_wall_provision}.
   */
  trustAnchor?: TrustAnchorVerdictObservation;
}

/**
 * Apply the Slice-5 S5-P exclusive-egress block to a computed wall posture:
 * attach the block verbatim (queryability) and cap a would-be green to the
 * DISTINCT non-green `coarse_only` when a fine-grained-provisioned agent's
 * exclusive-egress stack is not live. The ONE place the cap is applied, so
 * every arm_state consumer (CLI, dashboard, v1.1 console, hero shield,
 * fortress-view, /v1/status, posture APIs) repaints together. Non-armed
 * states are left as computed (already non-green; the block still attaches).
 */
function applyExclusiveEgress(
  posture: CastleWallPosture,
  exclusiveEgress: ExclusiveEgressStatus | null | undefined,
): CastleWallPosture {
  if (exclusiveEgress === null || exclusiveEgress === undefined) {
    return posture;
  }
  const capped =
    posture.arm_state === "armed" &&
    exclusiveEgressCapsAggregateGreen(exclusiveEgress);
  return {
    ...posture,
    ...(capped ? { arm_state: "coarse_only" as const } : {}),
    exclusive_egress: exclusiveEgress,
  };
}

/**
 * Attach the vault's own wall claim, AFTER the exclusive-egress cap so the
 * `armed` half of the derivation reads the FINAL arm-state (a capped
 * `coarse_only` is not armed and must not clear the claim).
 *
 * The derivation itself lives in ONE place
 * (`castle-wall/provision-state.ts deriveCastleWallProvision`); this function
 * only decides whether there is a claim to render at all.
 */
function attachVaultProvision(
  posture: CastleWallPosture,
  input: Pick<
    BuildCastleWallPostureInput,
    "vaultProvisionClaimed" | "trustAnchor"
  >,
): CastleWallPosture {
  if (input.vaultProvisionClaimed !== true) return posture;
  return {
    ...posture,
    castle_wall_provision: deriveCastleWallProvision({
      trustAnchor: input.trustAnchor ?? "unknown",
      armed: posture.arm_state === "armed",
    }),
  };
}

/**
 * G4 — Castle Wall arm state, enforcement-evidenced.
 *
 * The arm-state determination is intentionally conservative:
 *
 *   armed     ← at least one enforcement-evidence operation
 *               (egress_allowed/blocked, operator_decision; NOT policy_loaded,
 *               which proves only manifest-acceptance, not live adjudication)
 *               appears within the freshness window.
 *   degraded  ← no fresh enforcement evidence, but a fresh "not enforcing"
 *               event (filter_crashed, provider_unbound, no_wall_engaged,
 *               external_firewall_clobber, policy_validation_failed) appears.
 *   unknown   ← neither (the honest default; renders amber, never green).
 *
 * `not_installed` is reserved for the obvious platform case and is not
 * inferred from absence-of-evidence (absence is `unknown`, by design).
 */
export async function buildCastleWallPosture(
  input: BuildCastleWallPostureInput,
): Promise<CastleWallPosture> {
  const now = input.now ?? Date.now();
  const freshnessWindowMs =
    input.freshnessWindowMs ?? DEFAULT_ENFORCEMENT_FRESHNESS_MS;
  const digestWindowMs = input.digestWindowMs ?? DEFAULT_DIGEST_WINDOW_MS;
  const platform = mapPlatform(input.platform ?? process.platform);
  const pinnedProducerKey = input.pinnedProducerKeyB64url ?? null;
  const availabilityApplies =
    platform === "macos" || input.enforcementAvailability !== undefined;
  const macOSEnforcementAvailability =
    availabilityApplies
      ? input.enforcementAvailability ?? {
          status: "undetermined" as const,
          reason: "availability_not_queried",
          observed_at: null,
          freshness_window_ms: DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS,
          active_connection_count: 0,
        }
      : null;

  // Slice P fail-honest: a producer key is expected (the daemon published one)
  // but the reader could not load it. The consumer is enforcing on the signed
  // basis, so the reader must NOT fall back to the channel basis and render
  // green — it surfaces `degraded` (not-armed) until the key is readable again.
  if (input.producerKeyExpectedButUnavailable === true) {
    return attachVaultProvision(applyExclusiveEgress(
      {
        origin_machine: input.originMachine,
        arm_state: "degraded",
        platform,
        evidence_basis: "producer_key_unavailable",
        last_enforcement_evidence_at: null,
        freshness_window_ms: freshnessWindowMs,
        verdict_counts: { allowed: 0, blocked: 0, operator_decisions: 0 },
        audit_integrity_ok: true,
        sealed_region_unverified_at_privilege: false,
        producer_authenticity: "not_applicable",
        ...(macOSEnforcementAvailability !== null
          ? { enforcement_availability: macOSEnforcementAvailability }
          : {}),
      },
      input.exclusiveEgress,
    ), input);
  }

  // Read the l1 (Castle Wall) slice over the digest window. The freshness
  // judgment is then made over the same entries by timestamp so a single read
  // serves both the arm-state and the verdict counts.
  const digestSince = new Date(now - digestWindowMs).toISOString();
  let entries;
  let integrityOk: boolean;
  // F2 round-4 HIGH-1: amber caveat companion to `integrityOk` (see interface).
  // No initializer: the try assigns it on every completing path and the catch
  // returns, so an initial value would be a dead assignment (lint-enforced).
  let sealedUnverifiedAtPrivilege: boolean;
  try {
    const result = await input.auditLog.query({
      since: digestSince,
      layer: "l1",
      limit: 10_000,
    });
    entries = result.entries;
    // BLOCKER-1 (round 3): route the arm-state integrity gate through the shared
    // audit-chain verdict so it also reflects sealed-region tamper (which the
    // routine query skips). Use the UNTAMPERED collapse: block arm only on
    // active tamper (findings), NOT on `verified_suffix_only` (an armed box's
    // operator uid cannot read the root-owned sealed history — that must not
    // flip every armed box's arm-state to unknown). The suffix-only case is
    // surfaced separately as an amber caveat (never as fully-verified green).
    const armVerdict = await input.auditLog.getAuditChainVerdict();
    integrityOk = auditChainVerdictUntampered(armVerdict);
    sealedUnverifiedAtPrivilege =
      auditChainVerdictSealedUnverifiedAtPrivilege(armVerdict);
  } catch {
    // A failed/ tainted read must NOT be reported as armed. Fail closed to
    // unknown with integrity flagged.
    return attachVaultProvision(applyExclusiveEgress(
      {
        origin_machine: input.originMachine,
        arm_state: "unknown",
        platform,
        evidence_basis: "no_evidence",
        last_enforcement_evidence_at: null,
        freshness_window_ms: freshnessWindowMs,
        verdict_counts: { allowed: 0, blocked: 0, operator_decisions: 0 },
        audit_integrity_ok: false,
        sealed_region_unverified_at_privilege: false,
        producer_authenticity: "not_applicable",
        ...(macOSEnforcementAvailability !== null
          ? { enforcement_availability: macOSEnforcementAvailability }
          : {}),
      },
      input.exclusiveEgress,
    ), input);
  }

  const freshnessFloor = now - freshnessWindowMs;
  const verdictCounts: CastleWallVerdictCounts = {
    allowed: 0,
    blocked: 0,
    operator_decisions: 0,
  };
  let latestEnforcementMs: number | null = null;
  let unsignedSeen = false;
  let signedNotEnforcingMs: number | null = null;
  let latestNotEnforcingMs: number | null = null;
  let latestHeartbeatMs: number | null = null;
  let latestFreshHeartbeatMs: number | null = null;
  let latestStandDownMs: number | null = null;
  let latestSubjectRejectedEnforcementMs: number | null = null;
  let latestLegacyMacOSAuditTokenEnforcementMs: number | null = null;
  let latestPreCanonicalLinuxAgentNameEnforcementMs: number | null = null;
  let latestSubjectUnresolvableEnforcementMs: number | null = null;
  // Track the authenticity basis of the MOST RECENT arm-eligible enforcement
  // entry, so the posture honestly reports whether the green light rests on a
  // re-verified producer signature or merely the channel basis.
  let latestEnforcementWasProducerSigned = false;
  // Dedup of re-verified producer-signed tuples so a copied genuine entry counts
  // at most once toward verdict_counts (codex round-4 HIGH: duplicate replay).
  const seenSignedKeys = new Set<string>();

  for (const entry of entries) {
    const op = entry.operation;
    const ts = Date.parse(entry.timestamp);

    // PROVENANCE GATE (H3 teeth): an audit entry only counts as Castle Wall
    // enforcement evidence if it carries the audit consumer's provenance
    // marker. A different L1 producer that happens to reuse an operation name
    // like `egress_blocked` (no marker) can NEVER arm the wall — the marker is
    // stamped AFTER the event's own details are spread, so a forged
    // `event.details.cw_source` from the wire cannot survive into the entry.
    //
    // KNOWN BOUNDARY (disclosed, not closed in Phase 1): the marker is a plain
    // detail value, and `AuditLog.appendCritical` does not authenticate its
    // in-process caller. A *different in-process module* that is already
    // running inside the server could write an L1 entry with this marker and
    // arm the wall. That threat requires already-compromised server code and
    // applies equally to every audit operation (the audit log trusts its
    // in-process writers by construction). Making evidence provenance
    // cryptographically non-forgeable at the audit boundary is a cross-cutting
    // hardening tracked beyond this Phase-1 surface.
    const isCastleWall =
      isRecord(entry.details) &&
      entry.details[CASTLE_WALL_AUDIT_PROVENANCE_KEY] ===
        CASTLE_WALL_AUDIT_PROVENANCE_VALUE;

    if (!isCastleWall) continue;

    // SIGNATURE GATE (Slice R — the real close): the marker above is a cheap
    // pre-filter; it is forgeable by any in-process writer. The authority is the
    // producer signature, RE-verified here against the pinned key.
    //
    // When a pinned key IS configured (`keyPresent`), the audit CONSUMER never
    // persists genuine enforcement evidence on the channel basis — it rejects
    // unsigned enforcement evidence. So a key-bearing reader counts an
    // arm-eligible Castle Wall entry ONLY if it re-verifies as
    // `producer_signed_verified`; a `channel_authenticated`/absent-basis entry
    // (including a forged marker-only entry) does NOT count, fail closed (codex
    // HIGH #1/#2). (`policy_loaded` is excluded from arm-eligibility upstream on
    // EVERY basis, so it never reaches this count regardless of the key state.)
    // When NO key is configured, the channel basis counts (the honest legacy /
    // macOS floor).
    const keyPresent = pinnedProducerKey !== null;
    const subjectFortressId =
      fortressIdFromProtectionSubject(input.protectionClaimSubject) ??
      input.originMachine;
    const reResult = reverifyEntryProducerSignature(
      entry.details,
      pinnedProducerKey,
      input.verifyProducerSignature,
      subjectFortressId,
    );
    const isArmEligible = CASTLE_WALL_ENFORCEMENT_OPERATIONS.has(op);
    const isNotEnforcing = CASTLE_WALL_NOT_ENFORCING_OPERATIONS.has(op);
    const isLiveness = CASTLE_WALL_LIVENESS_OPERATIONS.has(op);
    const isStandDown = CASTLE_WALL_STAND_DOWN_OPERATIONS.has(op);
    // Only arm-eligible enforcement ops are gated by the signature. Not-enforcing
    // (fault) ops are NOT signed and must NEVER be dropped by the gate — they
    // fail toward RED/degraded (a dropped fault would leave a green-while-faulted
    // wall). They keep the channel/marker basis.
    if (isArmEligible && !enforcementEntryCounts(reResult.basis, keyPresent)) {
      // A signature refusal describes only this account's recent row, never unrelated audit traffic.
      const rejectedSubject = castleWallEvidenceMatchesProtectionSubject(input.protectionClaimSubject,
        subjectEvidenceForReverifiedEntry(entry, reResult));
      if (rejectedSubject.matches && ts > now - DEFAULT_ENFORCEMENT_FRESHNESS_MS && ts <= now + ENFORCEMENT_FUTURE_SKEW_MS) unsignedSeen = true;
      continue;
    }

    const armTs =
      reResult.signedCapturedAtMs !== null ? reResult.signedCapturedAtMs : ts;
    const tsValidForArm =
      !Number.isNaN(armTs) && armTs <= now + ENFORCEMENT_FUTURE_SKEW_MS;

    if (isArmEligible) {
      const subjectMatch = castleWallEvidenceMatchesProtectionSubject(
        input.protectionClaimSubject,
        subjectEvidenceForReverifiedEntry(entry, reResult),
      );
      if (!subjectMatch.matches) {
        const subjectIssue =
          reResult.basis === "producer_signed_verified" && isRecord(entry.details)
            ? signedCanonicalSubjectIssue(entry.details, subjectFortressId)
            : null;
        if (
          tsValidForArm &&
          subjectMatch.reason === "subject_unresolvable" &&
          (latestSubjectUnresolvableEnforcementMs === null ||
            armTs > latestSubjectUnresolvableEnforcementMs)
        ) {
          latestSubjectUnresolvableEnforcementMs = armTs;
        } else if (
          tsValidForArm &&
          subjectMatch.reason === "legacy_macos_audit_token" &&
          (latestLegacyMacOSAuditTokenEnforcementMs === null ||
            armTs > latestLegacyMacOSAuditTokenEnforcementMs)
        ) {
          latestLegacyMacOSAuditTokenEnforcementMs = armTs;
        } else if (
          tsValidForArm &&
          subjectIssue === "pre_canonical_linux_agent_name" &&
          (latestPreCanonicalLinuxAgentNameEnforcementMs === null ||
            armTs > latestPreCanonicalLinuxAgentNameEnforcementMs)
        ) {
          latestPreCanonicalLinuxAgentNameEnforcementMs = armTs;
        } else if (
          tsValidForArm &&
          subjectMatch.reason !== "subject_unresolvable" &&
          (latestSubjectRejectedEnforcementMs === null ||
            armTs > latestSubjectRejectedEnforcementMs)
        ) {
          latestSubjectRejectedEnforcementMs = armTs;
        }
        continue;
      }
    }

    // Display verdict counts over the digest window. For a re-verified
    // producer-signed entry the count is bound to the SIGNATURE (same rule as
    // the digest kernel counts — codex re-review): count by the SIGNED operation
    // (so a signed "allow" tuple stapled onto a "block" entry cannot mis-count)
    // and only when the signed capture time falls within the digest window (so a
    // replayed old tuple in a fresh entry does not inflate the count). For
    // channel-basis entries there is no signed op/time, so the entry op + the
    // arm-eligibility already established is used (the honest no-key floor).
    let countOp = op;
    let countThisEntry = true;
    if (reResult.basis === "producer_signed_verified") {
      const mapped = signedOperationFor(entry.details ?? {});
      const signedMs = reResult.signedCapturedAtMs;
      const inWindow =
        signedMs !== null && signedMs > now - digestWindowMs && signedMs <= now;
      // Dedup: a copied genuine signed tuple (same seq + signature) counts once.
      const dedupKey = producerSignedDedupKey(entry.details ?? {});
      const isDuplicate = dedupKey !== null && seenSignedKeys.has(dedupKey);
      if (dedupKey !== null) seenSignedKeys.add(dedupKey);
      if (mapped === null || !inWindow || isDuplicate) countThisEntry = false;
      else countOp = mapped;
    }
    // A canary drop is the wall's own heartbeat, so it leaves the blocked count while staying arm and freshness evidence below; drops only.
    // Must match isMonitoringOriginDestination in server/src/castle-wall/liveness/monitoring-origin.ts.
    const canaryDrop = countOp === "egress_blocked" && isMonitoringOriginDrop("egress_blocked",
      reResult.basis === "producer_signed_verified" ? parseCastleWallSignedCanonicalBody(entry.details ?? {})?.details : entry.details);
    if (countThisEntry) {
      if (countOp === "egress_allowed") verdictCounts.allowed += 1;
      else if (countOp === "egress_blocked" && !canaryDrop) verdictCounts.blocked += 1;
      else if (countOp === "operator_decision") verdictCounts.operator_decisions += 1;
    }

    // Freshness uses the SIGNATURE-BOUND capture time for a verified producer
    // signature (so a same-seq replay carrying an old signed timestamp cannot be
    // made fresh by forging the top-level audit timestamp — codex HIGH #3). For
    // channel-basis / fault entries there is no signed time, so the top-level
    // timestamp is used (the honest no-key floor). Future-dated evidence beyond a
    // small skew is rejected for arming either way.
    if (isArmEligible && tsValidForArm) {
      if (latestEnforcementMs === null || armTs > latestEnforcementMs) {
        latestEnforcementMs = armTs;
        latestEnforcementWasProducerSigned =
          reResult.basis === "producer_signed_verified";
      }
    }
    const signedDetails = reResult.basis === "producer_signed_verified"
      ? parseCastleWallSignedCanonicalBody(entry.details ?? {})?.details : undefined;
    const signedCarriage = isRecord(signedDetails) ? signedDetails.enforcement : undefined;
    const negativeCarriage = signedCarriage !== undefined && validateEnforcementAvailabilitySnapshot(signedCarriage) === null &&
      !snapshotIsGreen(signedCarriage as import("../castle-wall/ipc/messages.js").EnforcementAvailabilitySnapshot);
    // Negative agent evidence requires the same verified subject and signed time as positive evidence.
    if ((isNotEnforcing || negativeCarriage) && tsValidForArm && reResult.basis === "producer_signed_verified" &&
        castleWallEvidenceMatchesProtectionSubject(input.protectionClaimSubject, subjectEvidenceForReverifiedEntry(entry, reResult)).matches) {
      signedNotEnforcingMs = Math.max(signedNotEnforcingMs ?? armTs, armTs);
    }
    if (isNotEnforcing && tsValidForArm) {
      if (latestNotEnforcingMs === null || armTs > latestNotEnforcingMs) {
        latestNotEnforcingMs = armTs;
      }
    }
    if ((isLiveness || isStandDown) && tsValidForArm) {
      if (!livenessEntryCounts(reResult.basis)) continue;
      if (
        reResult.basis === "producer_signed_verified" &&
        !signedOperationMatchesEntry(entry.details ?? {}, op)
      ) {
        continue;
      }
      if (isLiveness) {
        if (latestHeartbeatMs === null || armTs > latestHeartbeatMs) {
          latestHeartbeatMs = armTs;
        }
        if (armTs >= freshnessFloor) {
          latestFreshHeartbeatMs =
            latestFreshHeartbeatMs === null
              ? armTs
              : Math.max(latestFreshHeartbeatMs, armTs);
        }
      }
      if (isStandDown) {
        if (latestStandDownMs === null || armTs > latestStandDownMs) {
          latestStandDownMs = armTs;
        }
      }
    }
  }

  const hasFreshEnforcement =
    latestEnforcementMs !== null && latestEnforcementMs >= freshnessFloor;
  const hasFreshNotEnforcing =
    latestNotEnforcingMs !== null && latestNotEnforcingMs >= freshnessFloor;
  const hasFreshSubjectRejectedEnforcement =
    latestSubjectRejectedEnforcementMs !== null &&
    latestSubjectRejectedEnforcementMs >= freshnessFloor;
  const hasFreshLegacyMacOSAuditTokenEnforcement =
    latestLegacyMacOSAuditTokenEnforcementMs !== null &&
    latestLegacyMacOSAuditTokenEnforcementMs >= freshnessFloor;
  const hasFreshPreCanonicalLinuxAgentNameEnforcement =
    latestPreCanonicalLinuxAgentNameEnforcementMs !== null &&
    latestPreCanonicalLinuxAgentNameEnforcementMs >= freshnessFloor;
  const hasFreshSubjectUnresolvableEnforcement =
    latestSubjectUnresolvableEnforcementMs !== null &&
    latestSubjectUnresolvableEnforcementMs >= freshnessFloor;
  const hasFreshHeartbeat = latestFreshHeartbeatMs !== null;
  const heartbeatProducerWasRunning = latestHeartbeatMs !== null;
  const hasNewerStandDown =
    latestEnforcementMs !== null &&
    latestStandDownMs !== null &&
    latestStandDownMs >= latestEnforcementMs;

  let armState: CastleWallArmState;
  let basis: CastleWallPosture["evidence_basis"];
  if (macOSEnforcementAvailability !== null) {
    if (macOSEnforcementAvailability.status === "live") {
      armState = "armed";
      basis = "fresh_enforcement_evidence";
    } else if (macOSEnforcementAvailability.status === "non_green") {
      armState = "degraded";
      basis = "not_enforcing_evidence";
    } else {
      armState = "unknown";
      basis =
        macOSEnforcementAvailability.reason === "stale_report"
          ? "stale_evidence"
          : "no_evidence";
    }
  } else if (!integrityOk) {
    // A tainted audit read (integrity findings present) can NEVER render
    // green: the evidence we would judge "armed" from is itself untrustworthy.
    // Fail closed to unknown regardless of what verdict entries appear to say.
    // This is the "never fake green" invariant applied to the read path, not
    // just the daemon-belief path.
    armState = "unknown";
    basis = "no_evidence";
  } else if (
    latestNotEnforcingMs !== null &&
    latestNotEnforcingMs >= freshnessFloor &&
    (latestEnforcementMs === null || latestNotEnforcingMs >= latestEnforcementMs)
  ) {
    armState = "degraded";
    basis = "not_enforcing_evidence";
  } else if (hasFreshEnforcement && hasNewerStandDown) {
    armState = "unknown";
    basis = "intentionally_stopped";
  } else if (
    hasFreshEnforcement &&
    heartbeatProducerWasRunning &&
    !hasFreshHeartbeat
  ) {
    armState = "unknown";
    basis = "daemon_liveness_unconfirmed";
  } else if (hasFreshEnforcement) {
    armState = "armed";
    basis = "fresh_enforcement_evidence";
  } else if (hasFreshNotEnforcing) {
    armState = "degraded";
    basis = "not_enforcing_evidence";
  } else if (hasFreshSubjectUnresolvableEnforcement) {
    armState = "unknown";
    basis = "subject_unresolvable";
  } else if (hasFreshLegacyMacOSAuditTokenEnforcement) {
    armState = "unknown";
    basis = "legacy_macos_audit_token";
  } else if (hasFreshPreCanonicalLinuxAgentNameEnforcement) {
    armState = "unknown";
    basis = "pre_canonical_linux_agent_name";
  } else if (hasFreshSubjectRejectedEnforcement) {
    armState = "unknown";
    basis = "subject_unbound_evidence";
  } else if (latestEnforcementMs !== null) {
    // Evidence exists but is older than the freshness window. Stale evidence
    // is NOT armed (the wall may have been disarmed since).
    armState = "unknown";
    basis = "stale_evidence";
  } else {
    armState = "unknown";
    basis = "no_evidence";
  }

  // Honest authenticity basis: only assert `producer_signed` when the wall is
  // actually `armed` AND the freshest arm-eligible evidence was a re-verified
  // producer signature. Anything else armed rests on the channel basis (the
  // honest macOS / no-key floor). Non-armed states assert no basis.
  let producerAuthenticity: CastleWallPosture["producer_authenticity"];
  if (armState !== "armed") {
    producerAuthenticity = "not_applicable";
  } else if (macOSEnforcementAvailability !== null) {
    producerAuthenticity = "producer_signed";
  } else if (latestEnforcementWasProducerSigned) {
    producerAuthenticity = "producer_signed";
  } else {
    producerAuthenticity = "channel_authenticated";
  }

  // S5-P aggregate-green cap (design §6): `armed` survives ONLY when no
  // fine-grained-provisioned agent is missing exclusive-egress liveness. The
  // cap composes AFTER the evidence pipeline so the wall's own evidence
  // semantics (freshness, signature re-verify, integrity) are untouched —
  // `coarse_only` means exactly "the coarse wall earned green AND the
  // exclusive stack did not". `producer_authenticity` keeps describing the
  // wall-evidence basis it was computed from (the pill only renders it when
  // `armed`, so a capped posture surfaces the coarse-only story instead).
  return attachVaultProvision(applyExclusiveEgress(
    {
      origin_machine: input.originMachine,
      arm_state: armState,
      agent_evidence: {
        subject: input.protectionClaimSubject,
        captured_at: latestEnforcementMs === null ? null : new Date(latestEnforcementMs).toISOString(),
        signed: latestEnforcementWasProducerSigned,
        unsigned_seen: unsignedSeen,
        not_enforcing_at: signedNotEnforcingMs === null ? null : new Date(signedNotEnforcingMs).toISOString(),
      },
      platform,
      evidence_basis: basis,
      last_enforcement_evidence_at:
        latestEnforcementMs !== null
          ? new Date(latestEnforcementMs).toISOString()
          : null,
      freshness_window_ms: freshnessWindowMs,
      verdict_counts: verdictCounts,
      audit_integrity_ok: integrityOk,
      sealed_region_unverified_at_privilege: sealedUnverifiedAtPrivilege,
      producer_authenticity: producerAuthenticity,
      ...(macOSEnforcementAvailability !== null
        ? { enforcement_availability: macOSEnforcementAvailability }
        : {}),
    },
    input.exclusiveEgress,
  ), input);
}

/**
 * Map a Node `process.platform` token to the Castle Wall posture's coarse
 * `platform` field (`"macos" | "linux" | "other"`). The posture surfaces this so
 * the operator can see which enforcement story applies (the macOS sysext path vs
 * the Linux path vs an unsupported host) without leaking the exact OS build.
 *
 * Exported (consumed by the dashboard's `buildStatusCastleWall`, which derives
 * the same posture shape for the auth-gated `/v1/status` document) so the two
 * code paths classify the platform identically and can never diverge — the
 * mapping lives in exactly one place. `darwin → macos`, `linux → linux`, and
 * every other token collapses to `other` (the honest "no first-class
 * enforcement story" bucket).
 */
export function mapPlatform(platform: NodeJS.Platform): "macos" | "linux" | "other" {
  if (platform === "darwin") return "macos";
  if (platform === "linux") return "linux";
  return "other";
}

/**
 * Map from the daemon's signed WAL `operation` vocabulary to the read-side
 * `operation` the digest counts. Mirrors `WAL_OPERATION_TO_EVENT_TYPE` in the
 * audit consumer. Used to bind a re-verified signed body's operation to the
 * entry it is filed under, so a signed "allow" tuple cannot be stapled onto a
 * "block" entry to mis-count kernel verdicts.
 */
const SIGNED_WAL_OP_TO_ENTRY_OP: Readonly<Record<string, string>> = Object.freeze({
  egress_approved: "egress_allowed",
  egress_blocked: "egress_blocked",
  egress_pending: "operator_decision",
});

/**
 * The read-side entry operation the persisted SIGNED canonical body attests to
 * (mapped from WAL vocabulary), or null on any parse failure / unknown op (fail
 * closed). The signed operation is authoritative for a re-verified entry, so
 * counting by it — rather than the forgeable top-level `entry.operation` —
 * defeats the staple-onto-wrong-slot attack. Only meaningful when the entry
 * re-verified as `producer_signed_verified`.
 */
function signedOperationFor(details: Record<string, unknown>): string | null {
  const canonical = details[CASTLE_WALL_PRODUCER_SIGNED_CANONICAL_DETAIL_KEY];
  if (typeof canonical !== "string") return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(canonical);
  } catch {
    return null;
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return null;
  }
  const signedOp = (parsed as Record<string, unknown>).operation;
  if (typeof signedOp !== "string") return null;
  return SIGNED_WAL_OP_TO_ENTRY_OP[signedOp] ?? null;
}

/**
 * True iff the persisted signed canonical body's `operation` maps to the audit
 * entry's `operation`. Fail closed on parse failure / mismatch.
 */
function signedOperationMatchesEntry(
  details: Record<string, unknown>,
  entryOperation: string,
): boolean {
  return signedOperationFor(details) === entryOperation;
}

// ── G2: today's audit story digest ──────────────────────────────────

/** Operator activity counts from this verified read, independent of protection state.
 * Must match blockedActivityReason/renderBlockedActivity in dashboard/v1_1/client.ts. */
export interface BlockedActivity {
  today_start: string;
  time_zone: string;
  as_of: string;
  /** Oldest record of the read when it is later than the start of today; null when the read reaches back that far. */
  counted_since: string | null;
  /** The same for the start of the last hour, which can lie before midnight. */
  hour_counted_since: string | null;
  basis: "producer_signed" | "channel";
  unavailable_reason: string | null;
  today: number | null;
  hour: number | null;
  hour_rows: Array<{ destination: string | null; captured_at: string }>;
  hour_left_out: number | null;
  repeats_today: number | null;
  repeats_hour: number | null;
  repeat_rows: Array<{ destination: string | null; count: number; last_at: string }>;
  repeats_left_out: number | null;
  /** Legacy drop summaries lacking provenance or capture bounds, omitted from both totals. */
  older_repeat_reports: number;
}

export interface AuditDigest {
  /** Absent on older servers; absence never means zero. */
  blocked_activity?: BlockedActivity;
  origin_machine: string;
  window_start: string;
  window_end: string;
  /** True only for an uncut query with no nonempty sealed region whose verified view
   * still holds the chain from its first entry, so retention removed nothing. */
  window_complete: boolean;
  /** Why coverage was not established; null only when window_complete is true.
   * Must match windowCoverageReason in dashboard/v1_1/client.ts. */
  window_incomplete_reason: "read_limit" | "sealed_region" | "retention" | "coverage_unknown" | null;
  /** Later in-window verdict records that prevent an unqualified Allowed count. */
  kernel_allow_overrides: number;
  /** Counted blocks grouped by destination, capped after sorting by frequency. */
  blocked_destinations: Array<{ destination: string | null; blocks: number; last_blocked_at: string | null }>;
  /** Distinct destinations before the served-row cap, including the null bucket. */
  blocked_destination_count: number;
  total_operations: number;
  /** Operations whose recorded result was a failure (denials, blocks, errors). */
  failures: number;
  /** Castle Wall kernel-level egress blocks within the window. */
  kernel_blocks: number;
  /** Castle Wall kernel-level egress allows within the window. */
  kernel_allows: number;
  /** Approvals the operator granted within the window. */
  approvals_granted: number;
  /** Approvals the operator denied within the window. */
  approvals_denied: number;
  /** Per-agent operation counts (top contributors first). */
  by_agent: Array<{ identity_id: string; operations: number }>;
  /** Audit chain verification status for the banner (G3-cheap variant). True
   * ONLY for a fully-verified chain (routine clean AND sealed region verified).
   * F2 BLOCKER-1: folds the sealed-region crypto verdict, so this is never true
   * over an in-place-corrupted sealed entry that the routine query skips. */
  chain_verified: boolean;
  /** F2 BLOCKER-1: the richer audit-chain verdict so the UI can distinguish a
   * fully-verified chain from `verified_suffix_only` (sealed region unreadable at
   * this privilege) and `findings` (tamper/failure). */
  chain_verdict: AuditChainVerdictStatus;
  /** Number of integrity findings surfaced by the read (0 when verified). */
  integrity_finding_count: number;
}

export interface BuildAuditDigestInput {
  auditLog: AuditLog;
  originMachine: string;
  protectionClaimSubject: string | null;
  now?: number;
  windowMs?: number;
  /**
   * The reader's pinned producer public key (see `BuildCastleWallPostureInput`).
   * When non-null, a Castle Wall `egress_blocked`/`egress_allowed` entry only
   * counts toward `kernel_blocks`/`kernel_allows` if its producer signature
   * RE-verifies against this key; a forged `producer_signed`-claiming entry is
   * excluded. When null, kernel counts rest on the channel basis (legacy).
   */
  pinnedProducerKeyB64url?: string | null;
  /**
   * Slice P fail-honest signal: a producer key is EXPECTED (the daemon published
   * one) but the reader could NOT load it. The kernel counts would otherwise
   * rest on the channel basis (a weaker basis than the key-bearing consumer's),
   * so when true the digest reports an unverified chain with zero kernel counts —
   * the same honest shape as a tainted read. Set only when
   * `pinnedProducerKeyB64url` is null.
   */
  producerKeyExpectedButUnavailable?: boolean;
  /** Injectable verify fn for tests; defaults to the real Ed25519 verifier. */
  verifyProducerSignature?: VerifyProducerSignatureFn;
}

/**
 * G2 — "today's audit story". Server-side aggregation over the audit log.
 *
 * Counts are derived from the SAME query that surfaces integrity findings, so
 * the digest's `chain_verified` flag is honest: a tampered or unreadable chain
 * sets `chain_verified: false` rather than silently reporting clean counts.
 *
 * Approval grant/deny counts are inferred from the cross-harness approval
 * aggregator's `cross_harness_approval_resolved` audit operation, split by its
 * `details.decision` field (`approved` / `denied`); kernel block/allow counts
 * from the Castle Wall verdict operations.
 */
// Bound per-request query, aggregation memory and work for caller-influenced audit history.
const DIGEST_QUERY_ENTRY_LIMIT = 50_000;
// Must match OUTBOUND_DESTINATION_LIMIT in dashboard/v1_1/client.ts.
const BLOCKED_DESTINATION_SERVED_LIMIT = 10; // Ten rows fit the Enforcement detail card.
// Fifty = five screens of ten rows; insertion evicts the oldest during the scan.
// Must match BLOCKED_HOUR_LIMIT in dashboard/v1_1/client.ts.
const BLOCKED_HOUR_LIMIT = 5 * BLOCKED_DESTINATION_SERVED_LIMIT;
// A repeat preview occupies one ten-row screen and evicts its oldest summary.
// Must match BLOCKED_REPEAT_LIMIT in dashboard/v1_1/client.ts.
const BLOCKED_REPEAT_LIMIT = BLOCKED_DESTINATION_SERVED_LIMIT;
const BLOCKED_HOUR_MS = 60 * 60 * 1000; // Sixty minutes, each with sixty seconds.

/** Keep only the newest bounded preview; sequence breaks equal capture times. */
function retainNewest<T extends { at: number; sequence: number }>(rows: T[], row: T, limit: number): void {
  rows.push(row);
  rows.sort((a, b) => b.at - a.at || b.sequence - a.sequence);
  if (rows.length > limit) rows.pop();
}
const DESTINATION_HOST_MAX_CHARS = 253; // DNS name maximum.
const DESTINATION_LABEL_MAX_CHARS = DESTINATION_HOST_MAX_CHARS + 1 + 5; // Host, colon, 5 port digits = 259.
const DESTINATION_PORT_MAX = 65535; // Maximum unsigned 16-bit port.
// C1 extends the shared C0/DEL replacement through the Latin-1 control range.
const DESTINATION_C1_CONTROLS = /[\u0080-\u009f]/g;
// Unicode direction marks, embeddings/overrides and isolates can reorder visible host text.
const DESTINATION_BIDI_CONTROLS = /[\u061c\u200e\u200f\u202a-\u202e\u2066-\u2069]/g;
// Zero-width spaces/joiners, word joiner and BOM can hide destination differences.
const DESTINATION_ZERO_WIDTH = /[\u200b-\u200d\u2060\ufeff]/g;
const ALLOW_OVERRIDE_OPERATION = "egress_verdict_superseded" satisfies CastleWallEventType;

function blockedDestinationLabel(details: Record<string, unknown> | undefined): string | null {
  const host = destinationHostOf(details);
  const ip = destinationIpOf(details);
  const clean = (value: string | null) => (value ?? "").replace(CONTROL_CHARS, " ")
    .replace(DESTINATION_C1_CONTROLS, " ").replace(DESTINATION_BIDI_CONTROLS, " ")
    .replace(DESTINATION_ZERO_WIDTH, " ").trim();
  const cleanHost = clean(host);
  const address = cleanHost || clean(ip);
  // Invisible-only hosts must not hide a recorded IP or create a blank destination bucket.
  if (!address) return null;
  // Brackets count toward the same address budget, including malformed untrusted IP text.
  const label = !cleanHost && address.includes(":")
    ? "[" + address.slice(0, DESTINATION_HOST_MAX_CHARS - 2) + "]"
    : address.slice(0, DESTINATION_HOST_MAX_CHARS);
  const port = destinationPortOf(details);
  return (label + (port !== null && port >= 0 && port <= DESTINATION_PORT_MAX ? ":" + port : "")).slice(0, DESTINATION_LABEL_MAX_CHARS);
}

/**
 * The wall groups repeats by address and port, so a host name in a summary is only the first one it saw there.
 * The address leads the label: a later name on the same address must never be reported under the first one's name.
 * Must match FlowCoalescer.classify in castle-wall/runtime/macos-flow-coalescing.ts.
 */
function repeatDestinationLabel(details: Record<string, unknown>): string | null {
  const ip = destinationIpOf(details);
  const name = blockedDestinationLabel({ dest_host: destinationHostOf(details) });
  const address = ip === null ? null : blockedDestinationLabel({ dest_ip: ip, dest_port: destinationPortOf(details) });
  return address === null ? blockedDestinationLabel(details) : address + (name === null ? "" : " (first name seen: " + name + ")");
}

/**
 * Settle retention from the eager in-memory view and three cheap public reads (the rotation floor, and the chain head
 * before and after the view); never re-reads the chain from disk.
 */
async function routineWindowCoverage(
  auditLog: AuditLog, windowStart: string, readRetained: (limit: number) => ReturnType<AuditLog["query"]>,
  observation: { oldest: string | null; moved: boolean; cut: boolean; failed: boolean },
): Promise<AuditDigest["window_incomplete_reason"]> {
  try {
    const floor = await auditLog.authenticatedRotationFloor();
    if (floor.status === "invalid") return "coverage_unknown";
    // An unparseable window cannot support a coverage claim; parsing is a fail-closed gate, not a retention time bound.
    if (parseIsoInstantWithOffset(windowStart) === undefined) return "coverage_unknown";
    const head = await auditLog.getChainHead();
    // The posture surface runs the digest inside runEagerReads, so this read serves references into the verified
    // in-memory view; a full on-disk re-read per board paint or stream push is the load this surface must not pay. The
    // read budget is raised to the retention cap so a log retained in full is read in full.
    const retained = await readRetained(Math.max(DIGEST_QUERY_ENTRY_LIMIT, auditLog.getRetentionConfig().maxEntries));
    // The view's oldest sequence is derived from the first head and the count, so a head that moved while the view was
    // read cannot support a complete window, and coverage is unknown. Must match "withholds coverage for an append
    // between the chain head and eager view reads" and
    // "withholds coverage when a reloaded view races an append" in test/principal-policy/overview-digest.test.ts.
    observation.oldest = retained.entries[0]?.timestamp ?? null;
    observation.cut = retained.entries.length !== retained.total;
    // Findings in either of the two existing reads must withhold the new count, including a changed retained view.
    // audit-chokepoint-exempt: retained findings only deny counts; buildAuditDigest still requires getAuditChainVerdict before serving them.
    observation.failed = retained.integrity_findings.length > 0;
    if ((await auditLog.getChainHead()).sequence !== head.sequence) {
      observation.moved = true;
      return "coverage_unknown";
    }
    // The floor entry is found by position, so every entry in the view must be in hand; an empty log has none to prove from.
    if (retained.entries.length === 0 || retained.entries.length !== retained.total) return "coverage_unknown";
    // A verified chain is contiguous, so the view's oldest sequence follows from the head and the count. The view may
    // still hold a prefix that retention pruned on disk, until its next reload; a view that holds less than the disk
    // (a trimmed in-memory window) leaves the floor entry outside it and reads as unknown.
    const viewOldestSequence = head.sequence - retained.total + 1;
    const firstSequence = 1; // Audit chains number their first entry at one.
    if (floor.status === "absent") return viewOldestSequence === firstSequence ? null : "coverage_unknown";
    const floorEntry = retained.entries[floor.base_sequence - viewOldestSequence];
    if (!floorEntry) return "coverage_unknown";
    // Entry timestamps are caller-supplied and need not rise with sequence, so no retained entry's time bounds what
    // retention removed before it. Coverage holds only while the view still reaches the chain's first entry; otherwise
    // the reason is retention until the audit module serves an authenticated time bound for the pruned prefix.
    // Must match "covers a pruned prefix still held in the eager view but reports retention outside it" in
    // test/principal-policy/overview-digest.test.ts: the full view supplies the counts.
    return viewOldestSequence === firstSequence ? null : "retention";
  } catch {
    observation.failed = true;
    return "coverage_unknown";
  }
}

const APPROVAL_RESOLVED_OPERATION = "cross_harness_approval_resolved";
export async function buildAuditDigest(
  input: BuildAuditDigestInput,
): Promise<AuditDigest> {
  const now = input.now ?? Date.now();
  const windowMs = input.windowMs ?? DEFAULT_DIGEST_WINDOW_MS;
  const windowStart = new Date(now - windowMs).toISOString();
  // Calendar midnight follows the dashboard machine's DST transitions, including 23-hour and 25-hour days.
  const midnight = new Date(now);
  midnight.setHours(0, 0, 0, 0);
  const todayStartMs = midnight.getTime();
  const queryStartMs = Math.min(now - windowMs, todayStartMs);
  const activity: BlockedActivity = {
    today_start: midnight.toISOString(), time_zone: Intl.DateTimeFormat().resolvedOptions().timeZone,
    as_of: new Date(now).toISOString(), counted_since: null, hour_counted_since: null,
    basis: input.pinnedProducerKeyB64url ? "producer_signed" : "channel",
    unavailable_reason: "chain not verified", today: null, hour: null, hour_rows: [], hour_left_out: null,
    repeats_today: null, repeats_hour: null, repeat_rows: [], repeats_left_out: null, older_repeat_reports: 0,
  };
  // window_end is this build's instant and the verdict is read in this build;
  // must match AUDIT_CHAIN_VERIFIED_MAX_AGE_MS in dashboard/v1_1/client.ts.
  // AuditLog's DEFAULT_AUDIT_EAGER_REVERIFY_INTERVAL_MS is the eager re-verify backstop.
  const windowEnd = new Date(now).toISOString();
  const pinnedProducerKey = input.pinnedProducerKeyB64url ?? null;
  const subjectFortressId =
    fortressIdFromProtectionSubject(input.protectionClaimSubject) ??
    input.originMachine;

  // Slice P fail-honest: a producer key is expected but the reader could not
  // load it. Report an unverified chain with zero kernel counts rather than let
  // channel-basis (possibly forged) entries inflate kernel verdict counts.
  if (input.producerKeyExpectedButUnavailable === true) {
    return {
      blocked_activity: activity,
      origin_machine: input.originMachine,
      window_start: windowStart,
      window_end: windowEnd,
      // Must match the positive gate in renderOutboundConnections in dashboard/v1_1/client.ts.
      window_complete: false,
      window_incomplete_reason: "coverage_unknown",
      kernel_allow_overrides: 0,
      blocked_destinations: [],
      blocked_destination_count: 0,
      total_operations: 0,
      failures: 0,
      kernel_blocks: 0,
      kernel_allows: 0,
      approvals_granted: 0,
      approvals_denied: 0,
      by_agent: [],
      chain_verified: false,
      chain_verdict: "findings",
      integrity_finding_count: 0,
    };
  }

  let windowIncompleteReason: AuditDigest["window_incomplete_reason"];
  let readCut: boolean;
  const observation = { oldest: null as string | null, moved: false, cut: false, failed: false };
  let entries;
  let integrityFindings;
  // BLOCKER-1 (round 3): fold the sealed-region verdict into the digest's
  // `chain_verified` / `chain_verdict`, so "the audit log verified clean: no
  // tampering" is NEVER claimed over an in-place-corrupted sealed entry (the
  // routine query skips sealed content). Computed after the query below. No
  // initializer: the try assigns it and the catch returns, so an initial null
  // would be a dead assignment (lint-enforced).
  let chainVerdict: AuditChainVerdict | null;
  try {
    const result = await input.auditLog.query({
      since: new Date(queryStartMs).toISOString(),
      limit: DIGEST_QUERY_ENTRY_LIMIT,
    });
    entries = result.entries;
    // On the last hour of a 25-hour day the wider query can be cut where the old window alone would not be; the old
    // numbers are then withheld too, because a cut read never proves which rows are missing.
    readCut = result.entries.length !== result.total;
    integrityFindings = result.integrity_findings;
    chainVerdict = await input.auditLog.getAuditChainVerdict();
    // Coverage needs an uncut query, no sealed entries per getAuditChainVerdict,
    // and authenticatedRotationFloor's entry located in the eager view by getChainHead and the retained count.
    // Sealed-region time bounds remain an audit-module follow-up; no nonempty status qualifies.
    // Reuse the existing retained-view read even for a sealed suffix: the new counts need its oldest record.
    // No third query or additional verification is performed.
    const routineCoverage = readCut ? "read_limit"
      : await routineWindowCoverage(input.auditLog, windowStart,
        (limit) => input.auditLog.query({ limit, include_outcome_markers: true }), observation);
    // Preserve the old coverage reason's sealed-region precedence, including when both reads are cut.
    windowIncompleteReason = chainVerdict.sealed_region.status !== "not_present" && chainVerdict.sealed_region.status !== "empty" ? "sealed_region"
      : readCut ? "read_limit" : routineCoverage;
  } catch {
    // A tainted/unreadable read is reported as an unverified chain with zero
    // counts — never as a clean day.
    return {
      blocked_activity: activity,
      origin_machine: input.originMachine,
      window_start: windowStart,
      window_end: windowEnd,
      // Must match the positive gate in renderOutboundConnections in dashboard/v1_1/client.ts.
      window_complete: false,
      window_incomplete_reason: "coverage_unknown",
      kernel_allow_overrides: 0,
      blocked_destinations: [],
      blocked_destination_count: 0,
      total_operations: 0,
      failures: 0,
      kernel_blocks: 0,
      kernel_allows: 0,
      approvals_granted: 0,
      approvals_denied: 0,
      by_agent: [],
      chain_verified: false,
      chain_verdict: "findings",
      integrity_finding_count: 1,
    };
  }

  let todayBlocks = 0, hourBlocks = 0, repeatsToday = 0, repeatsHour = 0, hourSummaries = 0;
  let olderRepeatReports = 0;
  const oldestReadMs = observation.oldest === null ? NaN : parseIsoInstantWithOffset(observation.oldest) ?? NaN;
  const recent: Array<{ destination: string | null; captured_at: string; at: number; sequence: number }> = [];
  const repeats: Array<{ destination: string | null; count: number; last_at: string; at: number; sequence: number }> = [];
  // Both duplicate sets retain at most one key per query row and are discarded after this pass.
  const seenSummaries = new Set<string>();
  let totalOperations = 0;
  let failures = 0;
  let kernelBlocks = 0;
  let kernelAllows = 0;
  let kernelAllowOverrides = 0;
  // At most DIGEST_QUERY_ENTRY_LIMIT buckets per request, discarded after the read.
  const destinations = new Map<string | null, AuditDigest["blocked_destinations"][number]>();
  let approvalsGranted = 0;
  let approvalsDenied = 0;
  const perAgent = new Map<string, number>();
  const windowEndMs = now;
  // Dedup of re-verified producer-signed tuples so a copied genuine entry counts
  // at most once toward kernel_blocks/allows (codex round-4 HIGH).
  const seenSignedKeys = new Map<string, { oldWindow: boolean }>();

  for (const entry of entries) {
    // Bound the window's UPPER edge: the query only filters `since`, so a
    // future-dated entry would otherwise be counted in a digest whose
    // window_end is `now`. Skip anything past the window end (a parseable
    // timestamp later than now). Unparseable timestamps are kept (the chain's
    // own integrity machinery owns malformed-entry detection).
    const ts = Date.parse(entry.timestamp);
    if (!Number.isNaN(ts) && ts > windowEndMs) continue;
    const oldRowWindow = !Number.isFinite(ts) || ts >= now - windowMs;

    if (oldRowWindow) totalOperations += 1;
    if (oldRowWindow && entry.result === "failure") failures += 1;

    // Kernel block/allow counts require Castle Wall provenance AND a re-verified
    // producer signature (same gate as the G4 arm-state). The provenance marker
    // is a cheap pre-filter; the producer signature is the authority. A forged
    // in-process entry (marker + claimed `producer_signed` but no valid sig)
    // fails re-verify and is NOT counted — closing the kernel-block inflation
    // hole. With no pinned key the count rests on the honest channel basis.
    const hasCastleWallProvenance =
      isRecord(entry.details) &&
      entry.details[CASTLE_WALL_AUDIT_PROVENANCE_KEY] ===
        CASTLE_WALL_AUDIT_PROVENANCE_VALUE;
    // Summaries describe admitted repeat observations, not individually signed blocks.
    // Must match FlowCoalescedSummary in castle-wall/runtime/macos-flow-coalescing.ts.
    // Must match flushCoalescedFlowSummaries in castle-wall/runtime/macos-flow-events.ts.
    if (entry.operation === FLOW_COALESCE_SUMMARY_OPERATION && entry.details?.decision === "drop" &&
        !isMonitoringOriginDrop("egress_blocked", entry.details)) {
      const d = entry.details;
      const first = typeof d.first_captured_at === "string" ? parseIsoInstantWithOffset(d.first_captured_at) : undefined;
      const last = typeof d.last_captured_at === "string" ? parseIsoInstantWithOffset(d.last_captured_at) : undefined;
      // Older reports cannot supply repeat counts; disclose each encountered row without borrowing its receipt time.
      if (!hasCastleWallProvenance || first === undefined || last === undefined) olderRepeatReports++;
      else {
        const count = d.coalesced_count;
        const sequence = d.summary_seq;
        const instance = d.consumer_instance_id;
        // Only exact positive counts with a stable summary identity and coherent capture bounds can contribute.
        if (typeof count === "number" && Number.isSafeInteger(count) && count > 0 &&
            typeof sequence === "number" && Number.isSafeInteger(sequence) && sequence > 0 &&
            // The producer's whole-record bound also caps retained duplicate-key bytes from a claimed wall report.
            typeof instance === "string" && instance.length > 0 && instance.length <= FLOW_COALESCE_MAX_RECORD_BYTES &&
            Buffer.byteLength(instance, "utf8") <= FLOW_COALESCE_MAX_RECORD_BYTES && first <= last && last <= now) {
          const key = JSON.stringify([instance, sequence]);
          if (!seenSummaries.has(key)) {
            seenSummaries.add(key);
            // A period crossing midnight or the hour boundary belongs to its last capture time.
            if (last >= todayStartMs) repeatsToday += count;
            if (last >= now - BLOCKED_HOUR_MS) {
              repeatsHour += count; hourSummaries++;
              retainNewest(repeats, { destination: repeatDestinationLabel(d), count,
                last_at: new Date(last).toISOString(), at: last, sequence }, BLOCKED_REPEAT_LIMIT);
            }
          }
        }
      }
    }
    // Provenance alone can only suppress Allowed, never increase an enforcement claim.
    if (hasCastleWallProvenance && entry.operation === ALLOW_OVERRIDE_OPERATION &&
        Number.isFinite(ts) && ts > now - windowMs && ts <= windowEndMs) kernelAllowOverrides += 1;
    const isCastleWallEnforcementEvidence =
      hasCastleWallProvenance &&
      CASTLE_WALL_ENFORCEMENT_OPERATIONS.has(entry.operation);
    const isCastleWallKernelVerdict =
      isCastleWallEnforcementEvidence &&
      (entry.operation === "egress_blocked" ||
        entry.operation === "egress_allowed");
    let kernelCounts = !isCastleWallKernelVerdict;
    let oldKernelCounts = kernelCounts && oldRowWindow;
    let signedAttribution =
      null as ReturnType<typeof reverifyEntryProducerSignature> | null;
    let signedOperationBoundForAttribution = false;
    if (isCastleWallEnforcementEvidence) {
      const re = reverifyEntryProducerSignature(
        entry.details,
        pinnedProducerKey,
        input.verifyProducerSignature,
        subjectFortressId,
      );
      signedAttribution = re;
      if (re.basis === "producer_signed_verified") {
        signedOperationBoundForAttribution = signedOperationMatchesEntry(
          entry.details ?? {},
          entry.operation,
        );
      }
      if (isCastleWallKernelVerdict) {
        kernelCounts = enforcementEntryCounts(
          re.basis,
          pinnedProducerKey !== null,
        );
        oldKernelCounts = kernelCounts && oldRowWindow;
      }
      // For a re-verified producer-signed entry, bind the count to the SIGNATURE
      // rather than the forgeable top-level fields (codex re-review HIGH): (a)
      // the signed capture time must fall within the digest window, so a same-seq
      // replay of an OLD signed tuple into a fresh-timestamped entry does not
      // inflate today's kernel counts; (b) the signed canonical `operation` must
      // map to the entry's operation, so a signed "allow" tuple cannot be stapled
      // onto a "block" entry to mis-count. Channel-basis (no-key) entries have no
      // signed time/op, so they keep the top-level-timestamp window bound applied
      // above (the honest no-key floor).
      if (isCastleWallKernelVerdict && re.basis === "producer_signed_verified") {
        const signedMs = re.signedCapturedAtMs;
        const inWindow =
          signedMs !== null && signedMs >= queryStartMs && signedMs <= windowEndMs;
        const dedupKey = producerSignedDedupKey(entry.details ?? {});
        const seen = dedupKey === null ? undefined : seenSignedKeys.get(dedupKey);
        if (dedupKey !== null) seenSignedKeys.set(dedupKey, { oldWindow: !!seen?.oldWindow || oldRowWindow });
        // One duplicate observation serves both windows; an extra previous-day row cannot change the old window's count.
        const eligible = kernelCounts && signedOperationBoundForAttribution;
        oldKernelCounts = eligible && oldRowWindow && signedMs !== null && signedMs > now - windowMs &&
          signedMs <= windowEndMs && !seen?.oldWindow;
        kernelCounts = eligible && inWindow && seen === undefined;
      }
    }
    // A canary drop is the wall's own heartbeat: it stays enforcement evidence above but leaves kernel_blocks and the
    // blocked-destination rows; drops only, so kernel_allows still counts an allow to the canary tuple.
    // Must match isMonitoringOriginDestination in server/src/castle-wall/liveness/monitoring-origin.ts.
    const digestSigned = signedAttribution?.basis === "producer_signed_verified";
    const digestCanaryDrop = entry.operation === "egress_blocked" &&
      isMonitoringOriginDrop("egress_blocked", digestSigned ? parseCastleWallSignedCanonicalBody(entry.details ?? {})?.details : entry.details);
    if (isCastleWallKernelVerdict && (kernelCounts || oldKernelCounts) && entry.operation === "egress_blocked" && !digestCanaryDrop) {
      // Every counted block enters exactly one row and only counted blocks enter;
      // the sum before the cap equals kernel_blocks under the same evidence gate.
      // A producer-verified destination describes this signed flow, never stored top-level metadata.
      const signed = digestSigned;
      const bodyDetails = signed ? parseCastleWallSignedCanonicalBody(entry.details ?? {})?.details : entry.details;
      const destination = blockedDestinationLabel(isRecord(bodyDetails) ? bodyDetails : undefined);
      const capturedAt = signed ? signedAttribution?.signedCapturedAtMs ?? null : ts;
      const last = capturedAt !== null && Number.isFinite(capturedAt) ? new Date(capturedAt).toISOString() : null;
      // The wall's own time of an unsigned block decides its day and hour, as it does for grouped repeats; the write time
      // stands in only for rows that carry none. The old fields keep the write time.
      const reported = signed || typeof entry.details?.recorded_at !== "string" ? undefined : parseIsoInstantWithOffset(entry.details.recorded_at);
      const blockedAt = reported ?? capturedAt;
      // The common provenance/signature/operation/duplicate/probe gate above is evaluated only once.
      if (kernelCounts && blockedAt !== null && Number.isFinite(blockedAt) && blockedAt <= now) {
        if (blockedAt >= todayStartMs) todayBlocks++;
        if (blockedAt >= now - BLOCKED_HOUR_MS) {
          hourBlocks++;
          const sequence = typeof entry.details?.seq === "number" && Number.isSafeInteger(entry.details.seq) ? entry.details.seq : 0;
          retainNewest(recent, { destination, captured_at: new Date(blockedAt).toISOString(), at: blockedAt, sequence }, BLOCKED_HOUR_LIMIT);
        }
      }
      // The widened read must not extend the existing rolling-window fields.
      if (oldKernelCounts) {
        kernelBlocks++;
        const row = destinations.get(destination) ?? { destination, blocks: 0, last_blocked_at: null };
        row.blocks += 1;
        if (last !== null && (row.last_blocked_at === null || last > row.last_blocked_at)) row.last_blocked_at = last;
        destinations.set(destination, row);
      }
    } else if (isCastleWallKernelVerdict && oldKernelCounts && entry.operation === "egress_allowed")
      kernelAllows += 1;
    else if (oldRowWindow && entry.operation === APPROVAL_RESOLVED_OPERATION) {
      // Split by the recorded decision; fall back to the entry result
      // (success = approved, failure = denied) when the detail is absent.
      const decision =
        typeof entry.details?.decision === "string"
          ? entry.details.decision
          : entry.result === "success"
            ? "approved"
            : "denied";
      if (decision === "approved") approvalsGranted += 1;
      else if (decision === "denied") approvalsDenied += 1;
    }

    let attributionIdentityId: string | null = entry.identity_id;
    if (signedAttribution !== null && pinnedProducerKey !== null) {
      // Attribution must be derived from signature-verified material for EVERY
      // enforcement event type, not an enumerated subset: the previous fix
      // covered two of three and looked complete. `operator_decision` gets here
      // through the same enforcement set, with signed `egress_pending` bound to
      // the persisted row by `signedOperationMatchesEntry`.
      if (
        signedAttribution.basis === "producer_signed_verified" &&
        signedOperationBoundForAttribution
      ) {
        const signedSubjectEvidence = subjectEvidenceForReverifiedEntry(
          entry,
          signedAttribution,
        );
        attributionIdentityId =
          typeof signedSubjectEvidence.identity_id === "string" &&
          signedSubjectEvidence.identity_id.length > 0
            ? signedSubjectEvidence.identity_id
            : null;
      } else {
        attributionIdentityId = null;
      }
    }
    if (oldRowWindow && attributionIdentityId !== null) {
      perAgent.set(
        attributionIdentityId,
        (perAgent.get(attributionIdentityId) ?? 0) + 1,
      );
    }
  }

  /* Count gate table (must match blockedActivityReason in dashboard/v1_1/client.ts and the full-set test):
   * Reason                         Old numbers                New numbers
   * verified, complete, current     shown                      shown
   * retention                      withheld                   shown, kept-since qualification
   * sealed_region (clean suffix)   withheld                   shown, kept-since qualification
   * moving head                    coverage_unknown withheld  shown, as-of qualification
   * other coverage_unknown         withheld                   withheld, window coverage not established
   * findings / missing key / read  withheld                   withheld, chain not verified
   * read_limit (even with sealed)  withheld                   withheld, window larger than one read
   * stale/missing panel            withheld                   withheld, audit check not current
   * missing counts                 withheld                   withheld, count not served
   * missing old coverage flag/start withheld                   shown if the new window is stated
   * missing new today/as-of time    old gate unchanged         withheld, window not stated
   * missing shared read-end time   withheld                   withheld, audit check not current
   * allowed overrides              Allowed withheld only      no effect on blocked activity
   * Legacy repeat reports          omitted from old counts    omitted from totals, counted as older reports
   * Repeat total overflow          no effect                  repeats withheld only; signed counts unchanged
   */
  const clean = integrityFindings.length === 0 && chainVerdict !== null &&
    (chainVerdict.status === "verified" || chainVerdict.status === "verified_suffix_only");
  activity.unavailable_reason = !clean || observation.failed ? "chain not verified" : readCut || observation.cut ? "window larger than one read"
    : !Number.isFinite(oldestReadMs) || (windowIncompleteReason === "coverage_unknown" && !observation.moved) ? "window coverage not established" : null;
  if (Number.isFinite(oldestReadMs) && oldestReadMs > todayStartMs) activity.counted_since = new Date(oldestReadMs).toISOString();
  if (Number.isFinite(oldestReadMs) && oldestReadMs > now - BLOCKED_HOUR_MS) activity.hour_counted_since = new Date(oldestReadMs).toISOString();
  activity.older_repeat_reports = olderRepeatReports;
  if (activity.unavailable_reason === null) {
    activity.today = todayBlocks; activity.hour = hourBlocks;
    activity.hour_rows = recent.map(({ destination, captured_at }) => ({ destination, captured_at }));
    activity.hour_left_out = hourBlocks - recent.length;
    // Overflow cannot silently turn wall-reported repeats into an approximate integer.
    if (Number.isSafeInteger(repeatsToday) && Number.isSafeInteger(repeatsHour)) {
      activity.repeats_today = repeatsToday; activity.repeats_hour = repeatsHour;
      activity.repeat_rows = repeats.map(({ destination, count, last_at }) => ({ destination, count, last_at }));
      activity.repeats_left_out = hourSummaries - repeats.length;
    }
  }

  const byAgent = Array.from(perAgent.entries())
    .map(([identity_id, operations]) => ({ identity_id, operations }))
    .sort((a, b) => b.operations - a.operations);

  return {
    blocked_activity: activity,
    origin_machine: input.originMachine,
    window_start: windowStart,
    window_end: windowEnd,
    window_complete: windowIncompleteReason === null,
    window_incomplete_reason: windowIncompleteReason,
    kernel_allow_overrides: kernelAllowOverrides,
    blocked_destination_count: destinations.size,
    blocked_destinations: [...destinations.values()].sort((a, b) => {
      if (a.blocks !== b.blocks) return b.blocks - a.blocks;
      if (a.last_blocked_at !== b.last_blocked_at) {
        if (a.last_blocked_at === null) return 1;
        if (b.last_blocked_at === null) return -1;
        return a.last_blocked_at > b.last_blocked_at ? -1 : 1;
      }
      if (a.destination === b.destination) return 0;
      if (a.destination === null) return 1;
      if (b.destination === null) return -1;
      return a.destination < b.destination ? -1 : 1;
    }).slice(0, BLOCKED_DESTINATION_SERVED_LIMIT),
    total_operations: totalOperations,
    failures,
    kernel_blocks: kernelBlocks,
    kernel_allows: kernelAllows,
    approvals_granted: approvalsGranted,
    approvals_denied: approvalsDenied,
    by_agent: byAgent,
    // BLOCKER-1 (round 3): `chain_verified` is the shared clean-claim collapse
    // (fully `verified` only). `chain_verdict` carries the richer status so the
    // UI can render `verified_suffix_only` as a neutral "sealed region not
    // re-verified at this privilege" rather than a scary red, and `findings` as
    // a real failure.
    chain_verified: chainVerdict !== null && auditChainVerdictClaimsClean(chainVerdict),
    chain_verdict: chainVerdict?.status ?? "findings",
    integrity_finding_count: integrityFindings.length,
  };
}

// ── Posture agent rows (honest policy-vs-enforcement split, #634) ─────

/** Per-agent verdict, distinct from machine availability and configured reach rules. */
export type AgentEnforcementActive = "active" | "inactive" | "unknown";

/**
 * Closed reason vocabulary; agentVerdict below decides applicability and precedence.
 * Must match AGENT_ENFORCEMENT_WORDS in dashboard/v1_1/client.ts, which gives each reason its operator sentence.
 */
export const AGENT_ENFORCEMENT_REASONS = [
  "observation_not_current", "not_supported_on_platform", "agent_not_bound", "other_account", "shared_account", "owner_mismatch",
  "agent_state", "wall_not_enforcing", "egress_not_confirmed",
  "live_report_future", "live_report_stale", "live_report_missing", "audit_not_verified", "evidence_not_signed",
  "no_recent_evidence", "vault_not_confirmed", "confirmed",
] as const;
export type AgentEnforcementReason = typeof AGENT_ENFORCEMENT_REASONS[number];

/** Home row: policy intent is independent of the subject-bound, expiring verdict. */
export interface PostureAgentRow {
  origin_machine: string;
  agent_id: string;
  harness: string;
  status: string;
  policy_protected: boolean;
  enforcement_active: AgentEnforcementActive;
  enforcement_reason: AgentEnforcementReason;
  last_enforcement_evidence_at?: string;
  freshness_window_ms?: number;
  valid_until?: string;
}
export interface BuildPostureAgentRowsInput {
  originMachine: string;
  records: LocalAgentRecord[];
  /** Must match listEnforcementRoster in hub/hub-service.ts: all owners contribute only to account counts. */
  enforcementRoster?: LocalAgentRecord[];
  producerKeyUnavailable?: boolean;
  /** Trusted fortress operator, never taken from the candidate record. */
  ownerIdentityId?: string;
  claimSubject?: string | null;
  wall?: CastleWallPosture;
  now?: number;
  observationCurrent?: boolean;
  availabilityObservedAt?: string | null;
  availabilityElapsedMs?: number | null;
}

function agentVerdict(input: BuildPostureAgentRowsInput, record: LocalAgentRecord, subjectCount: number):
  Pick<PostureAgentRow, "enforcement_active" | "enforcement_reason" | "last_enforcement_evidence_at" | "freshness_window_ms" | "valid_until"> {
  const unknown = (enforcement_reason: AgentEnforcementReason) => ({ enforcement_active: "unknown" as const, enforcement_reason });
  const wall = input.wall;
  const now = input.now ?? Date.now();
  // Continuing/refusal table (first applicable refusal wins; the vocabulary above is not a global precedence claim):
  // macOS / other -> continue / not_supported_on_platform
  // bound + equal + unique + owner / each failure -> continue / agent_not_bound, other_account, shared_account, owner_mismatch
  // protectable / suspended -> continue / agent_state
  // fresh signed negative / none -> inactive wall_not_enforcing / continue
  // egress null or confirmed / capped -> continue / egress_not_confirmed
  // complete roster + current observation / absent or stale -> continue / observation_not_current (before content checks)
  // signed live report / future, stale, absent -> continue / live_report_future, live_report_stale, live_report_missing
  // clean audit / findings -> continue / audit_not_verified
  // signed subject evidence / no-key or unsigned -> continue / evidence_not_signed
  // recent evidence + armed final wall + cleared vault / failure -> active confirmed / no_recent_evidence, vault_not_confirmed or observation_not_current
  // Continuing cross-product: status active/restarting/unknown; egress absent/no-fine-grained/all-exclusive;
  // vault claim absent/walled. All 3 x 3 x 2 combinations require every other continuing arm.
  // The sole active combination is every continuing arm above; machine state alone is insufficient.
  // Must match buildAgentRoster in posture-routes.ts: filtered or stale observations cannot prove account uniqueness.
  if (!input.observationCurrent || !input.ownerIdentityId || !input.enforcementRoster) return unknown("observation_not_current");
  // Platforms without the signed live-report path cannot inherit an audit-only green.
  if (wall?.platform !== "macos") return unknown("not_supported_on_platform");
  // Missing enrollment or claim identity cannot identify a protected account.
  if (!record.protection_subject || !input.claimSubject) return unknown("agent_not_bound");
  // A different account has no claim on this subject's enforcement evidence.
  if (record.protection_subject !== input.claimSubject) return unknown("other_account");
  // Shared accounts cannot distinguish which enrolled agent generated the evidence.
  if (subjectCount !== 1) return unknown("shared_account");
  // Only the fortress operator's own enrollment can authorize the subject join.
  if (!input.ownerIdentityId || record.identity_id !== input.ownerIdentityId) return unknown("owner_mismatch");
  // Suspended or failed lifecycle states cannot advertise current protection.
  // Must match AGENT_PROTECTABLE_STATES in dashboard/v1_1/client.ts.
  if (!["active", "restarting", "unknown"].includes(record.status)) return unknown("agent_state");
  const availability = wall.enforcement_availability;
  const liveAt = parseIsoInstantWithOffset(availability?.signed_captured_at ?? "") ?? NaN;
  const liveWindow = Math.min(availability?.freshness_window_ms ?? 0, DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS);
  const signedLiveEnd = liveAt + liveWindow;
  // Cached reports retain their signed times; elapsed panel age prevents reuse across clock corrections extending them.
  const remainingAtRead = Math.min(DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS,
    signedLiveEnd - (parseIsoInstantWithOffset(input.availabilityObservedAt ?? new Date(now).toISOString()) ?? NaN));
  const liveEnd = Math.min(signedLiveEnd, now + Math.max(0, remainingAtRead - (input.availabilityElapsedMs ?? 0)));
  // A zero signed window cannot mint a new lifetime when a clock reversal puts capture time in the future.
  const liveFresh = liveWindow > 0 && Number.isFinite(liveAt) && liveAt <= now + ENFORCEMENT_FUTURE_SKEW_MS && now < liveEnd;
  const evidence = wall.agent_evidence;
  const at = parseIsoInstantWithOffset(evidence?.captured_at ?? "") ?? NaN;
  const negativeAt = parseIsoInstantWithOffset(evidence?.not_enforcing_at ?? "") ?? NaN;
  const negativeFresh = wall.audit_integrity_ok && evidence?.subject === input.claimSubject &&
    Number.isFinite(negativeAt) && negativeAt <= now + ENFORCEMENT_FUTURE_SKEW_MS &&
    // ENFORCEMENT_FUTURE_SKEW_MS bounds rewind ambiguity so a later positive can confirm recovery.
    (!Number.isFinite(at) || at - negativeAt <= ENFORCEMENT_FUTURE_SKEW_MS) &&
    now < negativeAt + DEFAULT_ENFORCEMENT_FRESHNESS_MS;
  // Only the uniquely enrolled subject may inherit a verified negative report.
  if (input.observationCurrent && ((availability?.status === "non_green" && liveFresh) || negativeFresh)) {
    return { enforcement_active: "inactive", enforcement_reason: "wall_not_enforcing" };
  }
  // A failed fine-grained egress observation caps even an otherwise armed coarse wall.
  if (wall.exclusive_egress && exclusiveEgressCapsAggregateGreen(wall.exclusive_egress)) return unknown("egress_not_confirmed");
  // An excessive future capture names a clock refusal even when the daemon omits an unusable report.
  if (availability?.reason === "future_report" || (Number.isFinite(liveAt) && (liveAt > now + ENFORCEMENT_FUTURE_SKEW_MS || liveAt >= now + DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS))) return unknown("live_report_future");
  // An explicit signed-age refusal must survive the absence of a usable report.
  if (availability?.reason === "stale_report") return unknown("live_report_stale");
  // Older daemons only expose delivery time, which cannot prove signed freshness.
  if (!availability?.signed_captured_at) return unknown("live_report_missing");
  // Neither old nor excessive future capture times can earn a live verdict.
  if (!liveFresh) return unknown("live_report_stale");
  // Only a verified live assertion supplies positive machine availability.
  if (availability.status !== "live") return unknown("live_report_missing");
  // Integrity findings invalidate the subject evidence even when availability remains live.
  if (!wall.audit_integrity_ok) return unknown("audit_not_verified");
  const recentSubjectEvidence = evidence?.subject === input.claimSubject && Number.isFinite(at) &&
    at <= now + ENFORCEMENT_FUTURE_SKEW_MS && now < at + DEFAULT_ENFORCEMENT_FRESHNESS_MS;
  // Channel-authenticated and rejected rows explain signature absence only for this account inside its evidence window.
  if (input.producerKeyUnavailable || (!evidence?.signed && (evidence?.unsigned_seen || recentSubjectEvidence))) return unknown("evidence_not_signed");
  // The existing verification pass must supply recent signed evidence for this exact subject.
  if (!evidence?.signed || !recentSubjectEvidence) return unknown("no_recent_evidence");
  // Unexplained final wall restrictions still cannot authorize protection.
  if (wall.arm_state !== "armed") return unknown("observation_not_current");
  // A current vault note remains a refusal even when all other evidence supports enforcement.
  if (wall.castle_wall_provision === "not_yet_walled") return unknown("vault_not_confirmed");
  // Signed evidence names the account the agent runs under, and that account belongs to one enrolled agent.
  // This join, unlike inheriting machine state, requires the pinned verifier's exact subject from the existing pass.
  // ISO timestamps serialize whole milliseconds, so the window and deadline must share that same boundary.
  const end = Math.floor(Math.min(liveEnd, at + DEFAULT_ENFORCEMENT_FRESHNESS_MS));
  // Must match agentCurrent in posture-html-shared.ts: valid_until is an exclusive signed deadline.
  // A reader that ages the evidence against this window compares inclusively; one millisecond prevents green at the exclusive end.
  const window = end - at - 1;
  if (window <= 0 || end <= now) return unknown("observation_not_current");
  return { enforcement_active: "active", enforcement_reason: "confirmed", last_enforcement_evidence_at: evidence.captured_at!,
    freshness_window_ms: window, valid_until: new Date(end).toISOString() };
}

/** Derive rows once from the same complete roster and capped wall snapshot. */
export function buildPostureAgentRows(input: BuildPostureAgentRowsInput): PostureAgentRow[] {
  // Request-local counts are bounded by the roster and discarded with the response, with one linear pass.
  const counts = new Map<string, number>();
  for (const record of input.enforcementRoster ?? []) if (record.protection_subject) counts.set(record.protection_subject, (counts.get(record.protection_subject) ?? 0) + 1);
  return input.records.map(record => ({
    origin_machine: input.originMachine, agent_id: record.agent_id, harness: record.harness, status: record.status,
    // Must match toAgentSummary in v1/agents.ts: intent persists until unwrap.
    policy_protected: record.status !== "unwrapping",
    ...agentVerdict(input, record, counts.get(record.protection_subject ?? "") ?? 0),
  }));
}

// ── Custody & Exit panel (Slice 3 — the Custody + Exit principles) ────

/**
 * Audit operations that constitute negative CUSTODY evidence — they prove the
 * fortress's key-custody chain is damaged or under suspected attack, so the
 * custody tile must render RED/amber, never green. These are written to the
 * encrypted audit log at boot / by the anti-rollback + master-rotation paths:
 *
 *  - `castle_pin_custody_mismatch` (core/index.ts): the Castle Wall pinned
 *    private key does NOT decrypt under the established master — the dual-path
 *    damage signature from the 2026-06-12 incident.
 *  - `custody_rollback_suspected` (core/anti-rollback.ts): a suspected custody
 *    rollback has FROZEN trust-bearing writes (on-disk epoch older than a
 *    surviving witness). The fortress is in the freeze state until an audited
 *    `restore-attest`.
 *
 * A FRESH instance of either inside the freshness window forces the custody
 * tile out of green. Anything else (no negative evidence) is NOT proof of
 * health — custody establishment is a boot-time fact the dashboard cannot
 * re-derive without the transient master — so the tile renders amber
 * "unconfirmed", never a fabricated green (#617 honesty contract).
 */
export const CUSTODY_DAMAGE_OPERATIONS: ReadonlySet<string> = Object.freeze(
  new Set<string>(["castle_pin_custody_mismatch", "custody_rollback_suspected"]),
);

/**
 * Audit operations that prove a custody establishment / continuity event
 * happened — they are POSITIVE provenance the dashboard can honestly surface
 * (install mode, verified-factor count) but they are NOT a freshness or
 * health proof on their own. They let the panel show "custody established"
 * provenance without claiming the chain is currently healthy.
 */
export const CUSTODY_ESTABLISHMENT_OPERATIONS: ReadonlySet<string> =
  Object.freeze(
    new Set<string>([
      "custody_envelope_created",
      "custody_legacy_migrated",
      "custody_master_rotated",
      "custody_restore_attested",
    ]),
  );

/**
 * The custody-posture verdict. `unconfirmed` is the honest default and renders
 * amber — the dashboard cannot prove custody HEALTH from in-process state (the
 * master that would re-derive the envelope MAC / two-factor floor / pin custody
 * is transient and not held at request time), so it never renders green.
 * `damaged` (RED) is the ONLY non-amber state and is earned solely by fresh
 * negative evidence (pin-custody mismatch or a suspected rollback freeze).
 */
export type CustodyState = "damaged" | "unconfirmed";

/**
 * Exit / portability posture. Honestly labeled per the 2026-06-18 delta review:
 * the exit machinery exists as a Tier-1-gated CLI command (`sanctuary exit`),
 * but the FULL clean-exit guarantee is NOT yet earned (Slice 1 of exit shipped
 * memory-class minting + consent only). So the panel reports `export_available`
 * — a true capability statement — and never claims `clean_exit_guaranteed`.
 */
export type ExitState = "export_available";

export interface CustodyExitPanel {
  origin_machine: string;
  /** Custody chain posture (never green; amber unconfirmed or red damaged). */
  custody_state: CustodyState;
  /** Stable basis enum the UI renders human copy from; never leaks internals. */
  custody_basis:
    | "fresh_custody_damage_evidence"
    | "rollback_freeze_active"
    | "integrity_tainted"
    | "no_negative_evidence_unconfirmed";
  /** True when a suspected-rollback freeze is fresh in the window. */
  rollback_freeze_suspected: boolean;
  /** True when a fresh Castle Wall pin-custody mismatch was observed. */
  pin_custody_mismatch: boolean;
  /**
   * Custody establishment provenance, when a fresh-enough establishment event
   * is on the audit chain. Null when none is in the window — the dashboard does
   * NOT claim "established" from absence. Provenance only; never a health claim.
   */
  establishment: {
    operation: string;
    install_mode: string | null;
    verified_wraps: number | null;
    observed_at: string;
  } | null;
  /** ISO8601 of the most recent custody-damage event, if any. */
  last_damage_evidence_at: string | null;
  /** Freshness window (ms) used to judge "recent" custody evidence. */
  freshness_window_ms: number;
  /** True when an integrity finding tainted the audit read backing this. */
  audit_integrity_ok: boolean;
  /**
   * Exit / portability posture. Always `export_available` today (the CLI export
   * exists, Tier-1 gated); the panel surfaces the honest disclaimer that the
   * full clean-exit guarantee is not yet earned.
   */
  exit_state: ExitState;
  /** The operator-facing command that performs the gated export. */
  exit_command: string;
  /**
   * HONEST: true when the full clean-exit claim is earned. Always false today —
   * exit Slice 1 shipped memory-class minting + consent, not the full guarantee.
   */
  clean_exit_guaranteed: boolean;
}

export interface BuildCustodyExitPanelInput {
  auditLog: AuditLog;
  originMachine: string;
  /**
   * Read only the rows an agent reader may see. Agent-callable tools set it;
   * must match the sanctuary_active_protections call in
   * agent-native/cooperative-surface.ts. Operator surfaces leave it unset and
   * keep every row.
   */
  agentVisible?: boolean;
  now?: number;
  /** Window over which custody evidence is read (defaults to the digest window). */
  windowMs?: number;
  /**
   * Freshness window for custody-damage evidence (defaults to the enforcement
   * freshness window). A pin mismatch / rollback freeze older than this is not
   * treated as a fresh "damaged" signal (the operator may have already
   * remediated), but it is never silently upgraded to green either.
   */
  freshnessWindowMs?: number;
}

/**
 * Build the Custody & Exit panel — the Slice-3 surface for the Custody and Exit
 * principles of sovereignty.
 *
 * HONESTY CONTRACT (the #617 lesson, identical to the wall + feature-health
 * shapers): the custody tile is GREEN never. The facts that would PROVE custody
 * health — the two-factor floor being met, the envelope MAC verifying, the
 * anti-rollback epoch matching its witnesses, the pinned key being non-
 * extractable — are all derived inside `establishMaster` at boot, under the
 * TRANSIENT master that the dashboard does not hold at request time. So this
 * read-only shaper does NOT re-derive them and does NOT fabricate a green from
 * their absence. What it CAN honestly surface, from the audit chain it already
 * reads:
 *
 *  - DAMAGE (red): a fresh `castle_pin_custody_mismatch` or
 *    `custody_rollback_suspected` proves the custody chain is broken / frozen.
 *  - PROVENANCE (neutral): a custody establishment event carries the honest
 *    install mode + verified-factor count, shown as provenance, NOT as health.
 *  - everything else: amber `unconfirmed` — the honest default.
 *
 * A tainted/unreadable audit read fails closed to `unconfirmed` with integrity
 * flagged (never "no damage, therefore healthy").
 *
 * Exit posture is a true capability statement: the Tier-1-gated `sanctuary exit`
 * export exists, so `export_available` is honest; `clean_exit_guaranteed` is
 * `false` because the full clean-exit claim is not yet earned (delta review).
 */
export async function buildCustodyExitPanel(
  input: BuildCustodyExitPanelInput,
): Promise<CustodyExitPanel> {
  const now = input.now ?? Date.now();
  const windowMs = input.windowMs ?? DEFAULT_DIGEST_WINDOW_MS;
  const freshnessWindowMs =
    input.freshnessWindowMs ?? DEFAULT_ENFORCEMENT_FRESHNESS_MS;
  const since = new Date(now - windowMs).toISOString();

  // The honest exit half is constant today; compute once.
  const exitFields = {
    exit_state: "export_available" as const,
    exit_command: "sanctuary exit",
    clean_exit_guaranteed: false,
  };

  let entries;
  let integrityOk: boolean;
  try {
    const result = await input.auditLog.query({
      since,
      // An agent caller's panel is built only from rows it may see, so a refused call moves no custody signal.
      agent_visible: input.agentVisible === true,
      // The panel reads the digest window, under the digest's per-request bound.
      limit: DIGEST_QUERY_ENTRY_LIMIT,
    });
    entries = result.entries;
    // BLOCKER-1 (round 3): fold the sealed-region verdict (untampered collapse:
    // fail closed only on active tamper, not on an armed box's unreadable sealed
    // history).
    integrityOk = auditChainVerdictUntampered(
      await input.auditLog.getAuditChainVerdict(),
    );
  } catch {
    // A failed/tainted read must NOT read as "no damage, therefore fine".
    // Fail closed to unconfirmed with integrity flagged.
    return {
      origin_machine: input.originMachine,
      custody_state: "unconfirmed",
      custody_basis: "integrity_tainted",
      rollback_freeze_suspected: false,
      pin_custody_mismatch: false,
      establishment: null,
      last_damage_evidence_at: null,
      freshness_window_ms: freshnessWindowMs,
      audit_integrity_ok: false,
      ...exitFields,
    };
  }

  const freshnessFloor = now - freshnessWindowMs;
  let latestDamageMs: number | null = null;
  let rollbackSuspected = false;
  let pinMismatch = false;
  let latestEstablishmentMs: number | null = null;
  let establishment: CustodyExitPanel["establishment"] = null;

  for (const entry of entries) {
    const ts = Date.parse(entry.timestamp);
    // Reject future-dated evidence beyond the small skew, exactly like the wall:
    // a future timestamp must not keep a damage signal "fresh" forever, nor
    // promote a stale establishment event.
    const tsValid =
      !Number.isNaN(ts) && ts <= now + ENFORCEMENT_FUTURE_SKEW_MS;
    if (!tsValid) continue;

    if (CUSTODY_DAMAGE_OPERATIONS.has(entry.operation)) {
      if (latestDamageMs === null || ts > latestDamageMs) latestDamageMs = ts;
      if (ts >= freshnessFloor) {
        if (entry.operation === "custody_rollback_suspected") {
          rollbackSuspected = true;
        } else if (entry.operation === "castle_pin_custody_mismatch") {
          pinMismatch = true;
        }
      }
      continue;
    }

    if (CUSTODY_ESTABLISHMENT_OPERATIONS.has(entry.operation)) {
      if (latestEstablishmentMs === null || ts > latestEstablishmentMs) {
        latestEstablishmentMs = ts;
        const details = isRecord(entry.details) ? entry.details : {};
        const installMode =
          typeof details.install_mode === "string" ? details.install_mode : null;
        const verifiedWraps =
          typeof details.verified_wraps === "number"
            ? details.verified_wraps
            : null;
        establishment = {
          operation: entry.operation,
          install_mode: installMode,
          verified_wraps: verifiedWraps,
          observed_at: new Date(ts).toISOString(),
        };
      }
    }
  }

  let custodyState: CustodyState;
  let custodyBasis: CustodyExitPanel["custody_basis"];
  if (!integrityOk) {
    // A tainted audit read can NEVER read as clean custody.
    custodyState = "unconfirmed";
    custodyBasis = "integrity_tainted";
  } else if (rollbackSuspected) {
    custodyState = "damaged";
    custodyBasis = "rollback_freeze_active";
  } else if (pinMismatch) {
    custodyState = "damaged";
    custodyBasis = "fresh_custody_damage_evidence";
  } else {
    // No fresh negative evidence is NOT proof of health: custody health is a
    // boot-time fact under the transient master. Honest amber, never green.
    custodyState = "unconfirmed";
    custodyBasis = "no_negative_evidence_unconfirmed";
  }

  return {
    origin_machine: input.originMachine,
    custody_state: custodyState,
    custody_basis: custodyBasis,
    rollback_freeze_suspected: rollbackSuspected,
    pin_custody_mismatch: pinMismatch,
    establishment,
    last_damage_evidence_at:
      latestDamageMs !== null ? new Date(latestDamageMs).toISOString() : null,
    freshness_window_ms: freshnessWindowMs,
    audit_integrity_ok: integrityOk,
    ...exitFields,
  };
}

// ── P5: Recognition + portability panel ──────────────────────────────

/**
 * Local reputation evidence shape, copied minimally from `ReputationEvidence`
 * (`shr/generator.ts`) so the shaper does not import the SHR generator. This is
 * the EVIDENCE the local attestation store already aggregates; it is NOT a
 * score, and it is NOT a Verascore value. `verascore_linked` is a LOCAL boolean
 * meaning "the operator successfully ran `reputation_publish` at least once" —
 * it carries no externally-fetched reputation and no number.
 */
export interface RecognitionReputationEvidence {
  attestation_count: number;
  tier_distribution: Record<SovereigntyTier, number>;
  most_recent_attestation_at: string | null;
  dispute_count: number;
  /** LOCAL boolean: a publish was performed. NOT a fetched score. */
  verascore_linked: boolean;
}

/**
 * Counterparty-receipt counts derived from the Concordia bridge. These prove how
 * many negotiations were committed / locally re-verified / attested THROUGH the
 * bridge — protocol-agnostic counts that derive with NO Concordia process
 * running. `verified_true` counts only `bridge_verify` audit events whose
 * recorded `valid === true`; verification is LOCAL bridge cryptography
 * (signature + commitment recomputation + terms-hash match), never a claim made
 * "by Concordia" or "by Verascore".
 */
export interface RecognitionReceiptCounts {
  /** Bridge commitments persisted in `_bridge` storage (committed receipts). */
  committed: number;
  /** `bridge_verify` events whose recorded outcome was `valid === true`. */
  verified_true: number;
  /** `bridge_verify` events whose recorded outcome was `valid === false`. */
  verified_false: number;
  /** `bridge_attest` events (committed → reputation attestation linked). */
  attested: number;
  /**
   * HONESTY: counterparty verification is LOCAL bridge cryptography, never a
   * third-party attestation. The UI keys its label off this constant so the
   * "verified locally" wording can never silently drift to "by Concordia /
   * Verascore". Frozen literal — asserted by an impartiality test.
   */
  verification_basis: "local_bridge_crypto";
  /**
   * HONESTY (#651 LOW): the bridge-receipt counts are derived from at most
   * `audit_query_cap` of the MOST RECENT in-window audit entries. On a busy
   * fortress with more bridge events than the cap, older events fall outside the
   * read and the counts UNDERCOUNT. This flag is `true` exactly when the audit
   * read was truncated (its post-filter `total` exceeded the entries returned),
   * so the UI can disclose "counts capped" rather than silently presenting an
   * undercount as a complete tally. `false` means the read covered every
   * in-window entry, so the counts are complete for the window.
   */
  receipts_capped: boolean;
  /** The audit-read cap applied to derive these counts (entries). */
  audit_query_cap: number;
}

/** Tile colour state for the Recognition panel. Green is earned by evidence. */
export type RecognitionTileState = "present" | "amber";

/** Portable-identity export capability — the Slice-3 amber treatment, reused. */
export type RecognitionExportState = "export_available";

export interface RecognitionPanel {
  origin_machine: string;
  /**
   * The composition render gate, echoed onto the payload for symmetry with the
   * `/composition` endpoint and so a client that fetched this directly can still
   * see the gate. ALWAYS `true` on a served panel — the route only builds the
   * panel when composition is enabled (the panel is ABSENT, not greyed, when
   * off). Never implies a Concordia/Verascore dependency.
   */
  composition_enabled: true;
  /** Counterparty-receipt counts from the local bridge audit/storage evidence. */
  receipts: RecognitionReceiptCounts;
  /**
   * Local reputation EVIDENCE (counts only), or `null` when no reputation store
   * is wired / readable. NEVER a score, NEVER a fetched Verascore value. Null
   * renders amber ("no reputation evidence yet"), never green-from-absence.
   */
  reputation_evidence: RecognitionReputationEvidence | null;
  /** Tile state for the local-reputation row. Amber unless evidence is present. */
  reputation_state: RecognitionTileState;
  /**
   * Portable-identity export capability (reuses Slice 3's amber capability
   * treatment): the Tier-1-gated `sanctuary_export_identity_bundle` exists, so
   * `export_available` is honest; it is rendered amber, never green, because the
   * capability is not the same as a completed, verified portable handover.
   */
  export_state: RecognitionExportState;
  /** The operator-facing tool that performs the gated portable-identity export. */
  export_tool: string;
  /** True when an integrity finding tainted the audit read backing the counts. */
  audit_integrity_ok: boolean;
}

export interface BuildRecognitionPanelInput {
  auditLog: AuditLog;
  originMachine: string;
  now?: number;
  /** Window over which bridge receipt evidence is read (defaults to ALL time). */
  windowMs?: number;
  /**
   * Count of persisted bridge commitments (`storage.list("_bridge")`). Injected
   * by the route layer so the shaper stays pure (it never touches raw storage or
   * the master key). When absent, the committed count falls back to the count of
   * `bridge_commit` audit events — an honest lower bound, never fabricated.
   */
  committedReceiptCount?: number;
  /**
   * Pre-gathered LOCAL reputation evidence (counts only). Injected by the route
   * layer, which already holds the identity + master key needed to read the
   * local attestation store. `null`/absent renders the reputation row amber
   * ("no evidence yet"), never green. This is NOT a Verascore score and there is
   * NO score-fetch path: the panel records counts, not a vendor number.
   */
  reputationEvidence?: RecognitionReputationEvidence | null;
}

/**
 * Audit operations that constitute Concordia-bridge receipt evidence, in a
 * deterministic order. We query each operation type SEPARATELY (the audit
 * `query` filters on a single `operation_type`) so the per-op `total` is the
 * true bridge-event population for that op, never the all-operations total. The
 * cap flag below is then derived from bridge-event truncation alone.
 */
const BRIDGE_RECEIPT_OPERATIONS = Object.freeze([
  "bridge_commit",
  "bridge_verify",
  "bridge_attest",
] as const);

/** Set form of the bridge ops, for the O(1) defensive guard in the tally loop. */
const BRIDGE_RECEIPT_OPERATION_SET: ReadonlySet<string> = new Set(
  BRIDGE_RECEIPT_OPERATIONS,
);

/**
 * Cap on the audit-read backing the bridge-receipt counts. The audit `query`
 * returns the most-recent `limit` in-window entries plus a `total` of the
 * post-filter population, so a fortress with more than this many in-window
 * BRIDGE events truncates and the counts undercount. Because we query each
 * bridge `operation_type` on its own (see `BRIDGE_RECEIPT_OPERATIONS`), `total`
 * is the per-op bridge population — NOT the all-operations audit total — so the
 * cap flag fires only on genuine bridge-event truncation, never on a fortress
 * that is merely busy with non-bridge audit traffic (#651 MEDIUM). We surface
 * that truncation honestly via `receipts.receipts_capped` rather than silently
 * undercounting (#651 LOW). Sized to match the sibling posture shapers.
 */
const RECOGNITION_RECEIPT_QUERY_CAP = 50_000;

/**
 * Build the Recognition + portability panel (P5) — the LAST sovereignty
 * principle on the posture dashboard, and the single most impartiality-loaded
 * surface in it.
 *
 * IMPARTIALITY CONTRACT (each clause is encoded as a test):
 *
 *  1. NO SCORE. The panel never fetches or renders a Verascore (or any vendor)
 *     reputation score. There is no score-fetch path in the codebase and this
 *     shaper creates none: it surfaces LOCAL attestation COUNTS only, and the
 *     `verascore_linked` boolean (a local "did publish" flag, not a number).
 *  2. LOCAL VERIFICATION. Counterparty verification is LOCAL bridge cryptography
 *     (`receipts.verification_basis === "local_bridge_crypto"`); the panel never
 *     labels it "by Concordia" or "by Verascore".
 *  3. NEVER FAKE GREEN (#617). Every row is evidence-based. The reputation row is
 *     amber unless real attestation evidence is present; a tainted/unreadable
 *     audit read fails closed (counts zeroed, integrity flagged), never green.
 *
 * The render gate (composition-enabled) lives in the route layer: this shaper is
 * only called when composition is on, so the panel is ABSENT (not greyed) when
 * off, and its mere presence never implies a Concordia/Verascore dependency.
 */
export async function buildRecognitionPanel(
  input: BuildRecognitionPanelInput,
): Promise<RecognitionPanel> {
  const now = input.now ?? Date.now();
  const since =
    input.windowMs !== undefined
      ? new Date(now - input.windowMs).toISOString()
      : undefined;

  const exportFields = {
    export_state: "export_available" as const,
    export_tool: "sanctuary_export_identity_bundle",
  };

  let entries;
  let integrityOk: boolean;
  let receiptsCapped: boolean;
  try {
    // Query each bridge operation type SEPARATELY so each `total` is the true
    // per-op bridge-event population — NOT the all-operations audit total. The
    // earlier all-ops read made `receipts_capped` fire on any fortress holding
    // more than the cap of NON-bridge entries (state reads, wall enforcement,
    // etc.), emitting a false "incomplete tally" warning even when every bridge
    // event sat comfortably inside the most-recent slice (#651 MEDIUM).
    const results = await Promise.all(
      BRIDGE_RECEIPT_OPERATIONS.map((operation_type) =>
        input.auditLog.query({
          ...(since !== undefined ? { since } : {}),
          operation_type,
          limit: RECOGNITION_RECEIPT_QUERY_CAP,
        }),
      ),
    );
    entries = results.flatMap((r) => r.entries);
    // BLOCKER-1 (round 3): the audit-chain verdict is chain-level state (one
    // call covers the whole chain, including the sealed-region crypto verdict
    // the per-query findings skip). Untampered collapse: fail closed only on
    // active tamper.
    integrityOk = auditChainVerdictUntampered(
      await input.auditLog.getAuditChainVerdict(),
    );
    // Honest cap disclosure (#651 LOW + MEDIUM): for each bridge op, `total` is
    // that op's full in-window population and the returned `entries` are at most
    // the most-recent `cap` of it. When any op's `total` exceeds its returned
    // entries, older events of that op were dropped and the counts below
    // UNDERCOUNT — surface that rather than presenting an undercount as complete.
    receiptsCapped = results.some((r) => r.total > r.entries.length);
  } catch {
    // A failed/tainted read must NOT read as "no receipts, therefore healthy".
    // Fail closed: zeroed counts + integrity flagged + reputation amber.
    return {
      origin_machine: input.originMachine,
      composition_enabled: true,
      receipts: {
        committed: 0,
        verified_true: 0,
        verified_false: 0,
        attested: 0,
        verification_basis: "local_bridge_crypto",
        receipts_capped: false,
        audit_query_cap: RECOGNITION_RECEIPT_QUERY_CAP,
      },
      reputation_evidence: null,
      reputation_state: "amber",
      audit_integrity_ok: false,
      ...exportFields,
    };
  }

  // Fail closed on a readable-but-TAMPERED chain (#651 LOW). A successful read
  // that returned integrity findings means the entries we would tally come from
  // a chain whose integrity is in question — so the counts cannot be trusted.
  // Mirror the siblings (buildCastleWallPosture -> arm_state "unknown";
  // buildCustodyExitPanel -> custody_basis "integrity_tainted"): zero the
  // receipt counts, flag integrity, and hold the reputation row amber. The
  // "never fake green" invariant applies to the readable-but-tainted path, not
  // only the thrown-read path above.
  if (!integrityOk) {
    return {
      origin_machine: input.originMachine,
      composition_enabled: true,
      receipts: {
        committed: 0,
        verified_true: 0,
        verified_false: 0,
        attested: 0,
        verification_basis: "local_bridge_crypto",
        receipts_capped: false,
        audit_query_cap: RECOGNITION_RECEIPT_QUERY_CAP,
      },
      reputation_evidence: null,
      reputation_state: "amber",
      audit_integrity_ok: false,
      ...exportFields,
    };
  }

  let commitEvents = 0;
  let verifiedTrue = 0;
  let verifiedFalse = 0;
  let attested = 0;
  for (const entry of entries) {
    // Entries are already pre-filtered to bridge ops by the per-op queries; this
    // guard is defense-in-depth so a malformed audit row can never be tallied.
    if (!BRIDGE_RECEIPT_OPERATION_SET.has(entry.operation)) continue;
    const details = isRecord(entry.details) ? entry.details : {};
    // Reconcile-tagged re-emissions (`details.reconcile === true`) are the
    // in-lock guard-hit re-audits bridge_commit/bridge_attest append on an
    // identical-args retry (LD6 gate fix-round-2 F4 -- see the `reconcile`
    // field docs in bridge/tools.ts and reputation-store.ts). Skipping them
    // keeps this tally per-RECORD, so an agent looping identical Tier-3
    // retries cannot inflate it. Filter must match the dashboard vc_count
    // filter (`details.reconcile !== true`, dashboard/aggregator.ts
    // buildDisclosure). The counts below stay an honest LOWER
    // bound, and skipping tags only strengthens that direction: a
    // crash-window orphan whose audit was healed by a retry has ONLY a
    // tagged entry, so it is undercounted here -- never double-counted.
    if (entry.operation === "bridge_commit") {
      if (details.reconcile !== true) commitEvents += 1;
    } else if (entry.operation === "bridge_verify") {
      if (details.valid === true) verifiedTrue += 1;
      else verifiedFalse += 1;
    } else if (entry.operation === "bridge_attest") {
      if (details.reconcile !== true) attested += 1;
    }
  }

  // Prefer the injected storage-list count for "committed"; fall back to the
  // audit-event count (an honest lower bound) when the route could not list
  // `_bridge`. Never fabricate a count from absence.
  const committed =
    input.committedReceiptCount !== undefined
      ? input.committedReceiptCount
      : commitEvents;

  // Reputation row: amber unless real attestation evidence is present. A tainted
  // read already returned above; here a present evidence block with at least one
  // attestation earns "present" (green), zero attestations stays amber, and a
  // missing evidence block (no store wired) is amber — never green-from-absence.
  const ev =
    input.reputationEvidence !== undefined ? input.reputationEvidence : null;
  const reputationState: RecognitionTileState =
    ev !== null && ev.attestation_count > 0 ? "present" : "amber";

  return {
    origin_machine: input.originMachine,
    composition_enabled: true,
    receipts: {
      committed,
      verified_true: verifiedTrue,
      verified_false: verifiedFalse,
      attested,
      verification_basis: "local_bridge_crypto",
      receipts_capped: receiptsCapped,
      audit_query_cap: RECOGNITION_RECEIPT_QUERY_CAP,
    },
    reputation_evidence: ev,
    reputation_state: reputationState,
    audit_integrity_ok: integrityOk,
    ...exportFields,
  };
}

// ── G1: detected-but-unwrapped agent roster ──────────────────────────

/**
 * Map from an `AgentPlatform` (config-detector vocabulary) to the
 * `LocalAgentRecord.harness` vocabulary (registry vocabulary). They are
 * adjacent enums that do not share string values, so the cross-reference that
 * decides "installed but unwrapped" needs this bridge.
 */
const PLATFORM_TO_HARNESS: Record<AgentPlatform, string> = {
  openclaw: "openclaw",
  "claude-code": "claude_code",
  cursor: "cursor",
  hermes: "hermes",
  mastra: "mastra",
  cline: "cline",
  generic: "generic_mcp",
};

export interface DetectedHarness {
  /** Config-detector platform label. */
  platform: AgentPlatform;
  /** Registry-vocabulary harness kind. */
  harness: string;
  /** Config file path that proved the harness is installed. */
  config_path: string;
}

export interface UnwrappedAgentEntry {
  origin_machine: string;
  harness: string;
  platform: AgentPlatform;
  config_path: string;
  /** Always false here; the entry only exists because it is unwrapped. */
  protected: false;
  detection_method: "config_file_presence";
}

export interface UnwrappedRoster {
  origin_machine: string;
  /** Harnesses detected on the machine that have no wrapped registry record. */
  unwrapped: UnwrappedAgentEntry[];
  /** Detection method, surfaced so the UI can label honesty of the scan. */
  detection_method: "config_file_presence";
}

export interface BuildUnwrappedRosterInput {
  originMachine: string;
  /** Wrapped agents from the hub registry. */
  wrappedAgents: LocalAgentRecord[];
  /**
   * Installed harnesses detected by config-file presence. Injected so this
   * function stays pure and the scan (which touches the filesystem and is
   * itself audit-logged at the route layer) is testable in isolation.
   */
  detectedHarnesses: DetectedHarness[];
}

/**
 * G1 — detected-but-unwrapped roster.
 *
 * An installed harness is "unwrapped" when no wrapped registry record shares
 * its harness kind. This is intentionally coarse (harness-kind granularity,
 * not per-config-path): the registry tracks wraps by harness, and the demo
 * card's job is the honesty signal "you have Cursor installed and it is not
 * protected," not a per-instance inventory.
 */
export function buildUnwrappedRoster(
  input: BuildUnwrappedRosterInput,
): UnwrappedRoster {
  const wrappedHarnesses = new Set<string>(
    input.wrappedAgents.map((a) => a.harness),
  );
  const seen = new Set<string>();
  const unwrapped: UnwrappedAgentEntry[] = [];

  for (const detected of input.detectedHarnesses) {
    if (wrappedHarnesses.has(detected.harness)) continue;
    // De-dupe by harness kind so multiple config paths for one harness surface
    // as a single amber card.
    if (seen.has(detected.harness)) continue;
    seen.add(detected.harness);
    unwrapped.push({
      origin_machine: input.originMachine,
      harness: detected.harness,
      platform: detected.platform,
      config_path: detected.config_path,
      protected: false,
      detection_method: "config_file_presence",
    });
  }

  return {
    origin_machine: input.originMachine,
    unwrapped,
    detection_method: "config_file_presence",
  };
}

export { PLATFORM_TO_HARNESS };

// ── G5: per-agent effective reach ────────────────────────────────────

/**
 * The layer that physically/cooperatively enforces a reach line. The
 * distinction is the single most CISO-load-bearing fact in the product:
 * `castle_wall` lines are blocked by the operating system; `policy` lines are
 * cooperative (the agent agreed not to, enforced at the MCP boundary).
 */
export type ReachEnforcingLayer = "castle_wall" | "policy";

export interface ReachDestination {
  /** Destination predicate in plain form (host, host_pattern, ip, or cidr). */
  destination: string;
  /** Disposition: allow / prompt / deny. */
  disposition: "allow" | "prompt" | "deny";
  /** Which layer enforces this line. */
  enforcing_layer: ReachEnforcingLayer;
  /** Stable rule id for drill-down to the rule / audit reference. */
  rule_id: string;
}

export interface AgentEffectiveReach {
  origin_machine: string;
  agent_id: string;
  harness: string;
  /** Allowed/prompt/deny destinations, annotated by enforcing layer. */
  destinations: ReachDestination[];
  /**
   * True when the wall enforces default-deny for this agent (an empty or
   * allow-only ruleset). When false, the agent's egress is unrestricted by the
   * wall — surfaced in red by the UI (honesty about gaps).
   */
  default_deny: boolean;
  /** Whether a Castle Wall ruleset was found at all for this agent/fortress. */
  has_wall_policy: boolean;
  /**
   * Whether every displayed rule is confirmed enforcing. A recent decision for
   * this agent's account does not prove the whole ruleset, so buildReach in
   * posture-routes.ts keeps this false. Render configured rules as unconfirmed.
   */
  enforcement_confirmed: boolean;
}

/**
 * A reach rule as sourced from the Castle Wall allowlist (the only structured
 * destination predicate set the dashboard can read without the daemon). Kept
 * minimal and injected so this function is pure.
 */
export interface ReachRule {
  rule_id: string;
  /** Destination axes; at least one is present. */
  host?: string | string[];
  host_pattern?: string;
  ip?: string | string[];
  cidr?: string | string[];
  disposition: "allow" | "prompt" | "deny";
  /** When set, the rule is scoped to these agent ids; empty/absent = all. */
  agent_ids?: string[];
  enforcing_layer: ReachEnforcingLayer;
}

export interface BuildAgentReachInput {
  originMachine: string;
  agentId: string;
  harness: string;
  /** All reach rules visible for the fortress. */
  rules: ReachRule[];
  /**
   * Whether every displayed rule has been confirmed at the enforcing layer.
   * A subject-bound recent decision does not establish this claim; buildReach
   * in posture-routes.ts deliberately supplies false. Absent is false.
   */
  enforcementConfirmed?: boolean;
}

/**
 * G5 — per-agent effective reach.
 *
 * Merges the visible reach rules into a per-destination list scoped to the
 * agent, annotating each with the layer that enforces it. A rule applies to
 * the agent when its `agent_ids` scope is empty/absent (all agents) or
 * explicitly names the agent.
 *
 * `default_deny` is true unless an explicit `deny`-free, allow-everything rule
 * is present — conservatively, any rule with a wildcard host that allows is
 * treated as defeating default-deny. With no wall ruleset at all,
 * `has_wall_policy` is false and `default_deny` is false (the wall is not
 * restricting this agent), so the UI surfaces the gap honestly in red.
 *
 * `enforcement_confirmed` is threaded through unchanged from the caller (#641):
 * the shaper does NOT infer enforcement from the rules: having a rule on disk
 * is configuration, not proof the OS is enforcing it. The caller supplies the
 * confirmed signal (the same one the agent pill uses); the renderer renders
 * OS-enforcement coloring + the default-deny claim ONLY when it is true.
 */
export function buildAgentReach(
  input: BuildAgentReachInput,
): AgentEffectiveReach {
  const applicable = input.rules.filter((r) => {
    if (!r.agent_ids || r.agent_ids.length === 0) return true;
    return r.agent_ids.includes(input.agentId);
  });

  // Whether a Castle Wall rule applies TO THIS AGENT — computed over the
  // agent-scoped `applicable` set, not all rules. A wall rule scoped to a
  // different agent must NOT make this agent report a wall policy (that would
  // be a false-green reach posture).
  const hasWallPolicy = applicable.some(
    (r) => r.enforcing_layer === "castle_wall",
  );

  const destinations: ReachDestination[] = [];
  let unrestrictedAllow = false;
  for (const rule of applicable) {
    const predicates = describeDestinations(rule);
    for (const predicate of predicates) {
      destinations.push({
        destination: predicate.destination,
        disposition: rule.disposition,
        enforcing_layer: rule.enforcing_layer,
        rule_id: rule.rule_id,
      });
      if (rule.disposition === "allow" && predicate.wildcard) {
        unrestrictedAllow = true;
      }
    }
  }

  // Stable sort: castle_wall (physically blocked) lines first, then policy,
  // then by destination string so the CISO reads the kernel-enforced reach at
  // the top.
  destinations.sort((a, b) => {
    if (a.enforcing_layer !== b.enforcing_layer) {
      return a.enforcing_layer === "castle_wall" ? -1 : 1;
    }
    return a.destination.localeCompare(b.destination);
  });

  // default_deny holds when there IS a wall policy AND no allow-everything
  // wildcard defeats it. No wall policy ⇒ the wall is not restricting this
  // agent ⇒ default_deny false (surfaced as a gap).
  const defaultDeny = hasWallPolicy && !unrestrictedAllow;

  return {
    origin_machine: input.originMachine,
    agent_id: input.agentId,
    harness: input.harness,
    destinations,
    default_deny: defaultDeny,
    has_wall_policy: hasWallPolicy,
    // #641: never-fake-green default. Enforcement is "confirmed" only when the
    // caller proves it from the same per-agent signal the agent pill uses;
    // absent ⇒ false ⇒ the reach view renders rules as configured, not enforced.
    enforcement_confirmed: input.enforcementConfirmed === true,
  };
}

interface DestinationPredicate {
  destination: string;
  wildcard: boolean;
}

function describeDestinations(rule: ReachRule): DestinationPredicate[] {
  const out: DestinationPredicate[] = [];
  const pushHosts = (value: string | string[] | undefined) => {
    if (value === undefined) return;
    const arr = Array.isArray(value) ? value : [value];
    for (const host of arr) {
      out.push({ destination: host, wildcard: host === "*" || host === "0.0.0.0/0" });
    }
  };
  pushHosts(rule.host);
  pushHosts(rule.ip);
  pushHosts(rule.cidr);
  if (rule.host_pattern !== undefined) {
    out.push({
      destination: rule.host_pattern,
      wildcard: rule.host_pattern === "*" || rule.host_pattern === "*.*",
    });
  }
  if (out.length === 0) {
    // A rule with no destination axis (port-only) reaches "any host on port".
    out.push({ destination: "(any destination)", wildcard: true });
  }
  return out;
}

// Must match LIVENESS_STATES in castle-wall/liveness/constants.ts; every known state has operator wording.
const LIVENESS_BADGE_WORDS: Record<WallState | AgentState | CoverageState, string> = {
  wall_OK_TTL_COUNTDOWN: "Healthy, lease counting down", wall_OK_AGED_HISTORY: "Healthy, past faults expired",
  wall_OK_ACTIVE: "Healthy, active", wall_OK_IDLE: "Healthy, idle",
  wall_RECOVERING: "Recovering", wall_DEGRADED: "Degraded", wall_TTL_WARNING: "Lease expires soon",
  wall_DOWN: "Down", wall_INITIALIZING: "Starting", wall_SAFE_MODE: "Safe mode",
  wall_REBOOT_NO_LOGIN: "Rebooted, login required", wall_LOGGED_OUT: "Logged out",
  agent_OK_OPTIONAL_REPLY: "Healthy, reply received", agent_OK_PASSIVE: "Healthy, passive",
  agent_RECOVERING: "Recovering", agent_DEGRADED_STALE_MCP: "Stale child process",
  agent_INITIALIZING: "Starting", agent_DOWN: "Down", agent_UNMONITORED: "Not monitored",
  coverage_COMPLETE: "Complete", coverage_WALL_ONLY: "Wall only",
  coverage_LEGACY_PARTIAL: "Partial legacy coverage", coverage_UNAVAILABLE: "Unavailable",
};
/** Must match LIVENESS_BADGE_FN_SOURCE below; known verdicts retain their wording and unknown states read Down. */
export function buildLivenessBadges(projection: LivenessVerdicts) {
  const labels = { wall: "Wall", agent: "Agent", coverage: "Coverage" };
  return (["wall", "agent", "coverage"] as const).map(component => {
    const verdict = projection[component];
    const known = Object.hasOwn(LIVENESS_BADGE_WORDS, verdict.state) && verdict.state.startsWith(component + "_");
    // Only known healthy states earn the healthy tone, regardless of an untrusted alarm flag.
    const healthy = known && (verdict.state.includes("_OK_") || verdict.state === "coverage_COMPLETE");
    return { component, label: labels[component], state: verdict.state, alarm: verdict.alarm || !healthy,
      text: known ? LIVENESS_BADGE_WORDS[verdict.state] : "Down", detail: verdict.reasons.join(", ") };
  });
}

// Tone classes must match .pill.tone-verified/.pill.tone-unverified in dashboard/v1_1/html.ts.
export function renderLivenessBadges(projection: LivenessVerdicts): string {
  const escape = (value: string) => value.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  return buildLivenessBadges(projection).map(badge =>
    '<span class="pill ' + (badge.alarm ? 'amber tone-unverified' : 'green tone-verified') + '" data-liveness-component="' + badge.component +
    '" data-state="' + escape(badge.state) + '" title="' + escape(badge.detail) + '"><strong>' +
    badge.label + ':</strong> ' + escape(badge.text) + '</span>').join(' ');
}

/** Must match buildLivenessBadges/renderLivenessBadges above and the interpolation sites in posture-home-html.ts, posture-agent-html.ts and dashboard/v1_1/client.ts. */
export const LIVENESS_BADGE_FN_SOURCE = String.raw`
var livenessBadgeWords = ${JSON.stringify(LIVENESS_BADGE_WORDS)};
function buildLivenessBadges(projection) {
  var labels = { wall: "Wall", agent: "Agent", coverage: "Coverage" };
  return ["wall", "agent", "coverage"].map(function(component) {
    var verdict = projection[component];
    var known = Object.hasOwn(livenessBadgeWords, verdict.state) && verdict.state.startsWith(component + "_");
    // Must match buildLivenessBadges above: only known healthy states earn the healthy tone.
    var healthy = known && (verdict.state.includes("_OK_") || verdict.state === "coverage_COMPLETE");
    return { component: component, label: labels[component], state: verdict.state, alarm: verdict.alarm || !healthy,
      text: known ? livenessBadgeWords[verdict.state] : "Down", detail: verdict.reasons.join(", ") };
  });
}
function renderLivenessBadges(projection) {
  function escape(value) { return value.replace(/&/g, "&amp;").replace(/</g, "&lt;")
    .replace(/>/g, "&gt;").replace(/"/g, "&quot;"); }
  return buildLivenessBadges(projection).map(function(badge) {
    return '<span class="pill ' + (badge.alarm ? 'amber tone-unverified' : 'green tone-verified') + '" data-liveness-component="' + badge.component +
      '" data-state="' + escape(badge.state) + '" title="' + escape(badge.detail) + '"><strong>' +
      badge.label + ':</strong> ' + escape(badge.text) + '</span>';
  }).join(' ');
}
`;
