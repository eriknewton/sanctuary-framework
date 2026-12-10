import { observeTrustAnchor, TRUST_ANCHOR_QUERY_TIMEOUT_MS, type TrustAnchorQueryOptions } from "../cli/castle-wall-trust-anchor.js";
import type { TrustAnchorVerdictObservation } from "../castle-wall/provision-state.js";

// Three query deadlines (30 seconds) allow one failed refresh without retaining a machine observation indefinitely.
export const TRUST_ANCHOR_MAX_AGE_MS = 3 * TRUST_ANCHOR_QUERY_TIMEOUT_MS;
// Begin one deadline before hard expiry so a timely replacement can arrive while the old evidence is still fresh.
export const TRUST_ANCHOR_REFRESH_AGE_MS = TRUST_ANCHOR_MAX_AGE_MS - TRUST_ANCHOR_QUERY_TIMEOUT_MS;
/** Synchronous remembered observation, consumed only by the vault-wall derivation. */
export type TrustAnchorResolver = () => TrustAnchorVerdictObservation;

/** One remembered result and one pending operation bound memory and helper work independently of panel traffic. */
export function createTrustAnchorObserver(options: TrustAnchorQueryOptions & { now?: () => number } = {}): TrustAnchorResolver {
  const platform = options.platform ?? process.platform;
  // Must match signerClientDiscovery in cli/castle-wall-trust-anchor.ts so harness-selected paths cannot supply dashboard evidence.
  const queryOptions: TrustAnchorQueryOptions = { ...options, platform, env: { ...(options.env ?? process.env) }, signerClientDiscovery: "boot-runtime" };
  const now = options.now ?? (() => performance.now());
  let remembered: { verdict: TrustAnchorVerdictObservation; at: number } | undefined;
  // Kept apart from remembered because an unknown completion never restamps it, so remembered age alone cannot throttle a persistent failure.
  let lastStartedAt: number | undefined;
  let inFlight = false;
  return () => {
    // Other platforms cannot observe this macOS machine-wide anchor and must never invoke its helper.
    if (platform !== "darwin") return "unknown";
    const readAt = now();
    const age = remembered ? readAt - remembered.at : Infinity;
    // Pins can change between reads, so only a fresh remembered comparison may clear a vault note.
    const verdict = remembered && age >= 0 && age < TRUST_ANCHOR_MAX_AGE_MS ? remembered.verdict : "unknown";
    if (remembered && age >= 0 && age < TRUST_ANCHOR_REFRESH_AGE_MS) return verdict;
    const sinceStart = lastStartedAt === undefined ? Infinity : readAt - lastStartedAt;
    // At most one query starts per query deadline, so a persistently failing helper costs one query per ten seconds however often panels read;
    // a clock that moved backward admits once and restamps, rather than stalling refresh until it catches up.
    const admissible = sinceStart < 0 || sinceStart >= TRUST_ANCHOR_QUERY_TIMEOUT_MS;
    // Keep admission until actual settlement, including after timeout, so a stuck operation cannot spawn overlapping queries.
    if (!inFlight && admissible) {
      inFlight = true;
      lastStartedAt = readAt;
      const startedAt = readAt; // Query latency consumes freshness because the pin is read before the helper replies.
      let expired = false;
      const timer = setTimeout(() => {
        expired = true;
        // A timeout supplies no replacement evidence; the existing result expires at its original hard limit.
      }, TRUST_ANCHOR_QUERY_TIMEOUT_MS);
      timer.unref?.();
      const finish = (verdict: TrustAnchorVerdictObservation) => {
        // A late or unknown completion cannot replace remembered evidence; its original timestamp still enforces hard expiry.
        if (!expired && (verdict !== "unknown" || !remembered)) remembered = { verdict, at: startedAt };
        clearTimeout(timer);
        inFlight = false;
      };
      void observeTrustAnchor(queryOptions).then(finish, () => finish("unknown"));
    }
    return verdict;
  };
}

// The module singleton captures the dashboard startup environment and is shared by every channel in this process.
// Incidental dashboard tests must not query a real Mac helper; wired tests inject a fixture observer instead.
// Must match fixtureChildEnv in test/helpers/dashboard-security-shim.ts: only "1" selects the inert observer.
// unknown cannot yield walled in castle-wall/provision-state.ts deriveCastleWallProvision (return condition);
// principal-policy/posture.ts agentVerdict (vault_not_confirmed arm) refuses a present vault note before reporting an active protected agent row.
const processObserver: TrustAnchorResolver = process.env.VITEST || process.env.SANCTUARY_DASHBOARD_TEST_OBSERVER === "1" ? () => "unknown" : createTrustAnchorObserver();
/** Composition roots inject this same resolver; leaf callers without one retain unknown. */
export function dashboardTrustAnchorObserver(): TrustAnchorResolver {
  return processObserver;
}
