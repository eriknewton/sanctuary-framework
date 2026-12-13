

/**
 * The trust state the console renders per machine. This is the operator-facing
 * vocabulary; it maps 1:1 to a federation verdict and never to a response shape.
 *
 *  - `admitted`   - the federation layer evaluated the node and it is NOT in the
 *                   grow-only revoked set. Green.
 *  - `revoked`    - the node is in the operator-signed revoked set. Red.
 *  - `untrusted`  - the node's revocation state could not be evaluated
 *                   (fail-closed). Red. NEVER amber, never silently admitted.
 */
export type FleetNodeTrustState = "admitted" | "revoked" | "untrusted";

/**
 * A reach/health indicator derived ONLY from observed sync activity already on
 * the `/v1/nodes` view. This is liveness telemetry, NOT a trust signal: a
 * `revoked` node can still have a recent `last_sync`, and a freshly `admitted`
 * node may show `never` until it first syncs. The console keeps the two axes
 * separate so reach can never launder a node into looking trusted.
 *
 *  - `recent`  - a sync was received from this node inside the freshness window.
 *  - `stale`   - a sync was seen, but not inside the freshness window.
 *  - `never`   - no sync has ever been received from this node.
 */
export type FleetNodeReach = "recent" | "stale" | "never";

/**
 * Per-node signed operator-policy drift. Unknown is deliberately separate from
 * in-sync and must never render green: when the operator version or node marker
 * is missing, the console cannot prove the node applied the current bundle.
 */
export type FleetPolicyDriftState = "in_sync" | "drifted" | "unknown";

/** Policy version marker as the console presents it. No raw policy contents. */
export interface FleetPolicyMarker {
  version: number | null;
  hash: string | null;
  hash_algorithm: string | null;
  applied_at: string | null;
  source_event_id: string | null;
}

/** Per-node signed policy state plus the computed drift verdict. */
export interface FleetNodePolicyStatus extends FleetPolicyMarker {
  drift_state: FleetPolicyDriftState;
}

/** One machine as the console presents it. Read-only; no key material. */
export interface FleetRosterNode {
  node_id: string;
  /** Operator-set display label, or null. */
  label: string | null;
  /** Federation trust verdict for this node (fail-closed). */
  trust_state: FleetNodeTrustState;
  /**
   * True only when the revocation projection successfully EVALUATED this node.
   * When false, `trust_state` is `untrusted` because the verdict was unprovable,
   * not because the node is known-bad. Surfaced so the operator can tell a
   * proven-revoked machine from an unevaluable one.
   */
  trust_evaluable: boolean;
  /** Reach/liveness indicator from observed sync activity (never a trust input). */
  reach: FleetNodeReach;
  /** Node trust-boundary mode (local / operator_cloud / sovereign_tee / unknown). */
  node_mode: "local" | "operator_cloud" | "sovereign_tee" | "unknown";
  /** Whether the provider sits inside this node's trust boundary (honest disclosure). */
  provider_in_trust_boundary: boolean;
  /** Last time a sync was received from this node, or null if never. */
  last_sync_received_at: string | null;
  /** Signed operator-policy marker and drift verdict. No raw policy contents. */
  policy: FleetNodePolicyStatus;
  first_seen: string;
  last_seen: string;
}

/**
 * Fleet-wide sync-health rollup (Marquee A1).
 *
 * This is a LIVENESS rollup over the per-node `reach` axis the presenter already
 * computes; it is NOT a trust signal and never an input to any trust verdict. It
 * answers the operator's "is my whole fleet currently in touch?" question at a
 * glance, derived ONLY from data already on the per-node view, so it cannot
 * launder a revoked node into looking healthy: a `revoked` node with a `recent`
 * reach still counts as `reachable` here AND stays `revoked` in the trust summary.
 * The two axes stay separate by construction.
 *
 * `oldest_last_sync` is the earliest `last_sync_received_at` across nodes that
 * have ever synced (null when no node has ever synced), so the operator can see
 * the staleness frontier without scanning every row.
 */
export interface FleetSyncHealth {
  /** Nodes whose last sync was inside the freshness window. */
  reachable: number;
  /** Nodes that have synced before but not inside the freshness window. */
  stale: number;
  /** Nodes that have never been heard from. */
  never: number;
  /**
   * The earliest `last_sync_received_at` across nodes that have EVER synced, or
   * null when no node has ever synced. The staleness frontier of the fleet.
   */
  oldest_last_sync: string | null;
  /** The freshness window (ms) the `reachable`/`stale` split was computed with. */
  freshness_window_ms: number;
}

/**
 * Signed-policy-distribution status (Marquee A2).
 *
 * This is custody-state distribution, not portable audit evidence. The console
 * shows the operator-signed policy hash/version currently known to this node and
 * each node's applied marker. It never carries raw policy contents, policy
 * secrets, or private keys. Unknown is never counted as in-sync.
 */
export interface FleetPolicyDistribution {
  /** True when the federation presenter can evaluate signed-policy state. */
  available: boolean;
  /** Current operator-signed policy marker known to this node, or null. */
  operator_policy: FleetPolicyMarker | null;
  /** Per-node rollup. Unknown is not in-sync and must not render green. */
  summary: {
    in_sync: number;
    drifted: number;
    unknown: number;
  };
}

/** The full fleet roster the console renders. */
export interface FleetRoster {
  /**
   * False when federation is not provisioned on this fortress: there is no fleet
   * to present, and the console shows an honest "no fleet configured" state
   * rather than a fabricated roster.
   */
  available: boolean;
  /** Whether the operator has the fleet turned ON (enable switch + provisioned). */
  enabled: boolean;
  /** This fortress's own federation id, or null when unprovisioned. */
  fortress_id: string | null;
  /** This fortress's own node id, or null when unprovisioned. */
  node_id: string | null;
  /**
   * The fleet-wide operator-signed EVICTION serial: the highest monotonic serial
   * the revocation projection has advanced to. Fleet context, not a per-node
   * value, and DISTINCT from the issuer-side root-rotation serial (which lives in
   * the trust-root record and is NOT surfaced here). 0 when nothing has been
   * evicted yet.
   */
  eviction_serial: number;
  /** One entry per admitted-or-revoked machine the federation layer knows. */
  nodes: FleetRosterNode[];
  /** Roll-up counts for the at-a-glance fleet badge. */
  summary: {
    total: number;
    admitted: number;
    revoked: number;
    /** Nodes whose trust could not be evaluated (fail-closed to untrusted). */
    untrusted: number;
  };
  /**
   * Fleet-wide sync-health rollup (A1). Liveness only, never a trust input; see
   * `FleetSyncHealth`. Present whenever the roster is `available`.
   */
  sync_health: FleetSyncHealth;
  /**
   * Signed-policy-distribution status (A2). Custody-state distribution only;
   * no raw policy contents and no audit-evidence parity claim.
   */
  policy_distribution: FleetPolicyDistribution;
}

/**
 * The honest ABSENT roster: what a fortress with no fleet to present shows.
 *
 * This is the single source of truth for "there is no fleet here." Two paths
 * MUST render it byte-identically so the panel never has to distinguish them:
 *
 *   1. `buildFleetRoster` when the fortress IS federation-capable but is not
 *      provisioned (`getContext()` is null): there is a seam, but no root, so
 *      there is no fleet.
 *   2. The wrap ("Protect") dashboard's fleet-roster panel when this process has
 *      NO federation read-seam wired at all (the common single-machine case):
 *      there is nothing to present, so it presents the same honest absence.
 *
 * In both cases the operator has no fleet, so the honest answer is identical.
 * This is the hard guarantee against a fabricated roster and against a
 * greyed-green "all admitted" posture shell over a fortress with no federation:
 * `available: false` + `enabled: false` + empty `nodes` + all-zero summaries is
 * the ONLY absent shape. It is never green, carries no fabricated node, and
 * carries no key material (there are no nodes to carry any).
 */
export function absentFleetRoster(
  freshnessWindowMs: number = FLEET_REACH_FRESHNESS_WINDOW_MS,
): FleetRoster {
  return {
    available: false,
    enabled: false,
    fortress_id: null,
    node_id: null,
    eviction_serial: 0,
    nodes: [],
    summary: { total: 0, admitted: 0, revoked: 0, untrusted: 0 },
    // Honest zeros for an absent fleet: no nodes => no reach, and the
    // distribution rail is unbuilt regardless of provisioning.
    sync_health: {
      reachable: 0,
      stale: 0,
      never: 0,
      oldest_last_sync: null,
      freshness_window_ms: freshnessWindowMs,
    },
    policy_distribution: buildPolicyDistribution([], null, false),
  };
}



/**
 * Default freshness window for the reach indicator: a sync received inside this
 * window reads `recent`, older reads `stale`. This is a display heuristic for
 * liveness only; it never affects trust.
 */
export const FLEET_REACH_FRESHNESS_WINDOW_MS = 10 * 60 * 1000;


function buildPolicyDistribution(
  nodes: FleetRosterNode[],
  operatorPolicy: FleetPolicyMarker | null,
  available: boolean,
): FleetPolicyDistribution {
  return {
    available,
    operator_policy: operatorPolicy,
    summary: {
      in_sync: nodes.filter((n) => n.policy.drift_state === "in_sync").length,
      drifted: nodes.filter((n) => n.policy.drift_state === "drifted").length,
      unknown: nodes.filter((n) => n.policy.drift_state === "unknown").length,
    },
  };
}
