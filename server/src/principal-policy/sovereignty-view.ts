import type { CastleWallPosture } from "./posture.js";

/** Retained dashboard shape, with live evidence from the shared posture reader. */
export function buildSovereigntyView(wall: CastleWallPosture, configLoaded: boolean) {
  // The score retains four historical slots; retired capabilities earn no points.
  const WALL_FULL_POINTS = 25;
  const WALL_PARTIAL_POINTS = 10;
  const WALL_UNVERIFIED_POINTS = 5;
  const DISCLOSURE_CONFIGURED_POINTS = 10;
  const score = (wall.arm_state === "armed" ? WALL_FULL_POINTS
    : wall.arm_state === "degraded" ? WALL_PARTIAL_POINTS : WALL_UNVERIFIED_POINTS)
    + DISCLOSURE_CONFIGURED_POINTS;
  const federation = {
    operator_cloud_nodes: 0,
    provider_in_trust_boundary: false,
    tee_attested: false,
  };
  return {
    score,
    overall_level: wall.arm_state === "armed" ? "minimal" : "unverified",
    layers: {
      // Only the shared reader's fresh enforcement verdict can activate the live pill.
      l1: { status: wall.arm_state === "armed" ? "active" : "configured",
        capability_status: "active", detail: "AES-256-GCM", key_custody: "local" },
      l2: { status: "inactive", detail: "unavailable", attestation: false },
      l3: { status: "configured", capability_status: "active",
        detail: "selective disclosure", selective_disclosure: true },
      l4: { status: "inactive", detail: "unavailable", reputation_portable: false },
    },
    // Must match CastleWallPosture in posture.ts: these are evidence, not build capabilities.
    live_enforcement: {
      castle_wall_arm_state: wall.arm_state,
      evidence_basis: wall.evidence_basis,
      last_enforcement_evidence_at: wall.last_enforcement_evidence_at,
      freshness_window_ms: wall.freshness_window_ms,
      audit_integrity_ok: wall.audit_integrity_ok,
      ...(wall.enforcement_availability?.status === "live"
        ? {
            enforcement_availability: wall.enforcement_availability,
            ...(wall.agent_evidence?.signed === true ? { agent_evidence_signed: true } : {}),
            ...(wall.castle_wall_provision !== undefined ? { castle_wall_provision: wall.castle_wall_provision } : {}),
          }
        : {}),
    },
    degradations: [],
    capabilities: { shr_supported: false, reputation_portable: false },
    federation: { ...federation,
      trust_boundary: { version: "operator-cloud-trust-boundary-v1", ...federation } },
    config_loaded: configLoaded,
  };
}
