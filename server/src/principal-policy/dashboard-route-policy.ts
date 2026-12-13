import { isHermesMemoryPostureReadRoute } from "../hermes-memory-bridge/dashboard-activity-contract.js";
export { isHermesMemoryPostureReadRoute } from "../hermes-memory-bridge/dashboard-activity-contract.js";
import {
  POSTURE_AGENT_PATH_PREFIX,
  POSTURE_EVIDENCE_PATH,
  POSTURE_HOME_PATH,
  POSTURE_STREAM_PATH
} from "./posture-routes.js";

/**
 * Federation P1 DoS hardening: return the /64 prefix key for an IPv6 address, or
 * null when the input is not an IPv6 literal (IPv4 / "unknown" / already a mapped
 * IPv4 normalized upstream). A /64 is the smallest IPv6 block a host is normally
 * delegated, so an attacker rotating source addresses within their /64 must share
 * one rate-limit bucket. We take the first four hextets after expanding any single
 * `::` zero-run. Keyed as `"<h0>:<h1>:<h2>:<h3>::/64"` so it can never collide
 * with a verbatim address key. Conservative: any parse ambiguity returns null so
 * the caller falls back to the exact-address key (fail safe; never wider than the
 * input intended).
 */
export function ipv6Slash64Prefix(addr: string): string | null {
  // Reject anything without a colon (IPv4 / "unknown") and zone ids / ports.
  if (!addr.includes(":")) return null;
  if (addr.includes("%") || addr.includes("/")) return null;
  // An IPv4-mapped form (::ffff:1.2.3.4) is an IPv4 address; do not /64 it.
  if (addr.includes(".")) return null;
  const doubleColonCount = (addr.match(/::/g) ?? []).length;
  if (doubleColonCount > 1) return null; // malformed: more than one "::"
  let hextets: string[];
  if (doubleColonCount === 1) {
    const [head, tail] = addr.split("::");
    const headParts = head ? head.split(":") : [];
    const tailParts = tail ? tail.split(":") : [];
    const missing = 8 - headParts.length - tailParts.length;
    if (missing < 0) return null;
    hextets = [...headParts, ...Array<string>(missing).fill("0"), ...tailParts];
  } else {
    hextets = addr.split(":");
  }
  if (hextets.length !== 8) return null;
  // Each hextet must be 1-4 hex digits.
  for (const h of hextets) {
    if (!/^[0-9a-fA-F]{1,4}$/.test(h)) return null;
  }
  const prefix = hextets.slice(0, 4).map((h) => h.toLowerCase()).join(":");
  return `${prefix}::/64`;
}

/**
 * Classify a request as an HTML/SSE "view" route that must remain unthrottled.
 * Operator page loads, refreshes, and the single long-lived SSE stream are
 * exempt from the general rate limit so the dashboard never 429s the user out
 * of their own UI. API endpoints still hit the rate limiter so loops or scrapes
 * are throttled.
 */
export function isDashboardViewRoute(method: string, path: string): boolean {
  if (method !== "GET") return false;
  return (
    path === "/" ||
    path === "/dashboard" ||
    path === "/v1.0" ||
    path === "/classic" ||
    path === "/fortress" ||
    path === "/fleet" ||
    path === "/events" ||
    path === "/api/stream" ||
    path === POSTURE_HOME_PATH ||
    // The posture SSE live-refresh stream is a single long-lived connection per
    // operator tab, exactly like the v1.0 `/events` stream. It must be exempt
    // from the per-IP general rate limit so a normal reconnect (after a laptop
    // sleep, say) does not 429 the operator out of their own live board. The
    // stream handler enforces its OWN bound: a concurrency cap on open streams.
    path === POSTURE_STREAM_PATH ||
    // The per-agent drill-down HTML page is a dashboard view route too (an
    // operator page load), so it is exempt from the general rate limit the
    // same way `/posture` and `/fortress` are. Its data fetches still hit the
    // throttled JSON endpoints.
    path.startsWith(POSTURE_AGENT_PATH_PREFIX) ||
    // The Evidence View HTML shell is a dashboard view route: an operator page
    // load that loads the filterable audit table. Its data fetch (`GET
    // /api/posture/evidence`) still hits the throttled JSON endpoints.
    path === POSTURE_EVIDENCE_PATH
  );
}

/**
 * THE FOLDED READ ROUTES — the reads the dashboard fold (PR #1071) moved off
 * the retired wrap surface onto this always-on one. They are auth-gated like
 * every other read here, EXCEPT that they never accept loopback auto-auth:
 * only an operator-derived credential (the bearer, or a session/cookie minted
 * FROM the bearer) admits them.
 *
 * Why the extra strictness (drill finding, 2026-08-02, leg 2, 3/3 reps): on a
 * `sanctuary protect`-started dashboard the operator token IS minted and
 * loopback auto-auth IS enabled, and a TOKENLESS loopback
 * `GET /api/fleet/roster` returned 200. Ratified decision 2 says the retired
 * wrap surface's tokenless fail-open reads do NOT carry over — and a
 * co-resident local process (including a confined agent uid) reading the fleet
 * roster or the template registry with no bearer is precisely that fail-open,
 * re-created on the surface that is now always on. In the MCP threat model the
 * wrapped agent shares the loopback interface with the operator, so loopback
 * position is not a proxy for operator identity (the same reasoning the
 * decision/mutation routes already apply via `requireToken`).
 *
 * Scope is deliberately narrow: loopback auto-auth stays intact everywhere
 * else. It is a considered pre-fold ergonomics affordance for the local
 * browser client (the operator already proved custody with the passphrase at
 * the terminal), and this finding does not support retiring it repo-wide.
 *
 * `requireToken` is NOT used here because a session token and the
 * `sanctuary_session` cookie are both minted only by presenting the operator
 * bearer to `POST /auth/session`, so they ARE operator-derived; keeping them
 * valid is what lets the browser console keep reading these routes. What is
 * removed is admission by network position alone.
 *
 * This predicate names ONLY the folded set; {@link isOperatorOnlyReadRoute} is
 * the chokepoint the request gate actually consults, and it adds the reads that
 * predate the fold on this surface but need the same treatment.
 */
export function isFoldedOperatorReadRoute(
  method: string,
  path: string,
): boolean {
  if (method !== "GET" && method !== "HEAD") return false;
  return (
    path === "/api/fleet/roster" ||
    path === "/api/templates" ||
    /^\/api\/templates\/[^/]+$/.test(path)
  );
}

/**
 * THE FLEET-POSTURE READS — the licensing/capacity reads that predate the fold
 * on this surface and carry the same exposure the folded reads did:
 *
 *   GET /api/fleet/status          tier, node cap, downgrade-banner state
 *   GET /api/fleet/capacity        enrollment headroom (active/remaining)
 *   GET /api/fleet/downgrade-log   the operator-visible transition log
 *
 * They were never part of what #1071 moved, so #1075 left them alone; they were
 * nonetheless admitting a TOKENLESS loopback caller through the v0.10.2
 * auto-auth branch, which in the MCP threat model means a co-resident process
 * (including a confined agent uid) could read the fortress's licensing tier,
 * node counts, cap headroom, and downgrade history with no credential at all.
 * Same fail-open, same reasoning, same fix.
 */
export function isFleetPostureReadRoute(method: string, path: string): boolean {
  if (method !== "GET" && method !== "HEAD") return false;
  return (
    path === "/api/fleet/status" ||
    path === "/api/fleet/capacity" ||
    path === "/api/fleet/downgrade-log"
  );
}

/**
 * THE CHOKEPOINT: every read on this surface that admits an operator-derived
 * credential ONLY — the bearer, or a session/cookie minted FROM the bearer —
 * and never admission by loopback network position.
 *
 * One predicate, consulted once at the shared request gate, so closing the next
 * route of this class is a one-line addition here rather than a per-handler
 * edit that a later route can silently skip.
 *
 * `requireToken` is deliberately NOT used for this class: a session token and
 * the `sanctuary_session` cookie are both minted only by presenting the
 * operator bearer to `POST /auth/session`, so they ARE operator-derived, and
 * keeping them valid is what lets the browser console keep reading these
 * routes. What is removed is admission by network position alone.
 *
 * Scope stays deliberately narrow: loopback auto-auth is intact on every read
 * NOT named here. It is a considered affordance for the local browser client
 * (the operator already proved custody with the passphrase at the terminal),
 * and these findings do not support retiring it repo-wide.
 *
 * NOT THE WHOLE CLASS: do not read this predicate as the full inventory of
 * operator-only reads. `GET /api/approval-inbox*` belongs to the same class and
 * carries the same rule, but it is gated in {@link dispatchApprovalInbox}
 * instead, because `handleRequest` routes that prefix to its own router BEFORE
 * `handleLegacyRequest` runs, so a path added here would never be evaluated for
 * it. Adding one would be dead code that reads like coverage. The local task
 * surface (`/local`, `/api/local/*`) is routed the same way and carries the same
 * rule in {@link dispatchLocal}.
 */
export function isOperatorOnlyReadRoute(method: string, path: string): boolean {
  return (
    isHermesMemoryPostureReadRoute(method, path) ||
    isFoldedOperatorReadRoute(method, path) ||
    isFleetPostureReadRoute(method, path) ||
    isApprovalQueueReadRoute(method, path)
  );
}

/**
 * THE APPROVAL QUEUE READ — `GET /api/pending`, every operation waiting on the
 * operator's decision, with its tier and reason.
 *
 * The most sensitive read of this class and the last to close, because it is
 * the one with a client that BREAKS if the route is gated alone. The
 * posture-home landing page fetched it through loopback auto-auth and swallowed
 * failure into an empty array, so gating the route by itself would have
 * silently emptied the operator's approval inbox: no approvals shown, no error
 * shown, and no prompt for a credential until they tried to act on an item they
 * could no longer see. That is a WORSE outcome than the exposure, which is why
 * this route was deliberately left open by #1075 and by the fleet-posture
 * change, and why it lands here paired with the client fix in
 * `posture-home-html.ts` (the page now carries its credential and renders an
 * explicit locked state instead of a calm, false "nothing needs you").
 *
 * The mobile PWA (`dashboard/mobile.ts`) already sends the operator token from
 * `sessionStorage` on this read, and the `?session=` link `sanctuary protect`
 * opens carries a session through `credentialedPath`, so both keep working.
 */
export function isApprovalQueueReadRoute(method: string, path: string): boolean {
  if (method !== "GET" && method !== "HEAD") return false;
  return path === "/api/pending";
}
