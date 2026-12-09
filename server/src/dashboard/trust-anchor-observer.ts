import { observeTrustAnchor, TRUST_ANCHOR_QUERY_TIMEOUT_MS, type TrustAnchorQueryOptions } from "../cli/castle-wall-trust-anchor.js";
import type { TrustAnchorVerdictObservation } from "../castle-wall/provision-state.js";

// Three query deadlines (30 seconds) allow one failed refresh without retaining a machine observation indefinitely.
export const TRUST_ANCHOR_MAX_AGE_MS = 3 * TRUST_ANCHOR_QUERY_TIMEOUT_MS;
/** Synchronous remembered observation, consumed only by the vault-wall derivation. */
export type TrustAnchorResolver = () => TrustAnchorVerdictObservation;

/** One remembered result and one pending operation bound memory and helper work independently of panel traffic. */
export function createTrustAnchorObserver(options: TrustAnchorQueryOptions & { now?: () => number } = {}): TrustAnchorResolver {
  const platform = options.platform ?? process.platform;
  const queryOptions = { ...options, platform, env: { ...(options.env ?? process.env) } };
  const now = options.now ?? Date.now;
  let remembered: { verdict: TrustAnchorVerdictObservation; at: number } | undefined;
  let inFlight = false;
  return () => {
    // Other platforms cannot observe this macOS machine-wide anchor and must never invoke its helper.
    if (platform !== "darwin") return "unknown";
    // Pins can change between reads, so only a fresh remembered comparison may clear a vault note.
    if (remembered && now() >= remembered.at && now() - remembered.at < TRUST_ANCHOR_MAX_AGE_MS) return remembered.verdict;
    // Keep admission until actual settlement, including after timeout, so a stuck operation cannot spawn overlapping queries.
    if (!inFlight) {
      inFlight = true;
      let expired = false;
      const timer = setTimeout(() => {
        expired = true;
        remembered = { verdict: "unknown", at: now() };
      }, TRUST_ANCHOR_QUERY_TIMEOUT_MS);
      timer.unref?.();
      const finish = (verdict: TrustAnchorVerdictObservation) => {
        // A late completion cannot resurrect evidence from a timed-out query.
        if (!expired) remembered = { verdict, at: now() };
        clearTimeout(timer);
        inFlight = false;
      };
      void observeTrustAnchor(queryOptions).then(finish, () => finish("unknown"));
    }
    return "unknown";
  };
}

// The module singleton captures the dashboard startup environment and is shared by every channel in this process.
// Incidental dashboard tests must not query a real Mac helper; wired tests inject a fixture observer instead.
const processObserver: TrustAnchorResolver = process.env.VITEST ? () => "unknown" : createTrustAnchorObserver();
/** Composition roots inject this same resolver; leaf callers without one retain unknown. */
export function dashboardTrustAnchorObserver(): TrustAnchorResolver {
  return processObserver;
}
