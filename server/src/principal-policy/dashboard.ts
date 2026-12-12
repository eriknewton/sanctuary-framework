import { dashboardTrustAnchorObserver, type TrustAnchorResolver } from "../dashboard/trust-anchor-observer.js";
import { DecisionAudit, DecisionNotAppliedError } from "./decision-audit.js";
import { createPosturePanelStore, POSTURE_PRELUDE_BUDGET_MS } from "./panel-producer.js";
/**
 * Sanctuary MCP Server - Principal Dashboard
 *
 * HTTP-based approval channel that serves a real-time web dashboard
 * for human principals to approve/deny agent operations.
 *
 * Architecture:
 * - Node.js built-in `http`/`https` modules (no Express or external deps)
 * - SSE (Server-Sent Events) for real-time push to browser
 * - Pending approval requests block the MCP tool call via Promise
 * - Human clicks approve/deny in browser → POST /api/approve/:id → Promise resolves
 * - Timeout fallback: auto-deny (or auto-approve) if no response
 *
 * Security invariants:
 * - Binds to 127.0.0.1 by default (localhost only)
 * - Optional bearer token authentication for non-localhost deployments
 * - Optional TLS (HTTPS) via cert/key paths
 * - All decisions are audit-logged
 * - Agent cannot access the dashboard (it runs outside MCP stdin/stdout)
 */

import { parseIsoInstantWithOffset } from "../core/time.js";
import { createServer as createHttpServer, type IncomingMessage, type ServerResponse } from "node:http";
import { createServer as createHttpsServer } from "node:https";
import { readFile } from "node:fs/promises";
import { randomBytes, randomUUID } from "node:crypto";
import { exec } from "node:child_process";
import { platform } from "node:os";
import {
  loadFortressProducerKey,
  type ProducerKeyLoad,
  type ProducerKeyLoadOptions,
} from "../castle-wall/runtime/producer-signature.js";
import { resolveCastleWallSocketPath } from "../castle-wall/runtime/socket-path.js";
// The vault-level wall claim written by wrap/init.ts; this surface reads it.
import { readPersistedCastleWallProvision } from "../castle-wall/provision-state.js";
import {
  DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS,
  queryMacOSEnforcementAvailability,
  type ResolvedEnforcementAvailability,
} from "../castle-wall/runtime/enforcement-availability.js";
import { SANCTUARY_VERSION as PKG_VERSION } from "../config.js";
import type { SanctuaryConfig } from "../config.js";
import type { ApprovalChannel } from "./approval-channel.js";
import type { ApprovalRequest, ApprovalResponse, PrincipalPolicy } from "./types.js";
import type { BaselineTracker } from "./baseline.js";
import type {
  AuditLog,
} from "../operational/audit-log.js";
import type { IdentityManager } from "../cognitive/tools.js";
import type { ProtectionRuntimeSources } from "../agent-native/protection-observations.js";
import type { StorageBackend } from "../storage/interface.js";
import { generateDashboardHTML, generateLoginHTML, generateFleetSwitcherHTML } from "./dashboard-html.js";
import { generateFortressViewHTML } from "../wrap/fortress-view.js";
import type { SovereigntyProfileStore, SovereigntyProfileUpdate, UpstreamServer } from "../sovereignty-profile.js";
import { generateSystemPrompt } from "../system-prompt-generator.js";
import type { ClientManager } from "../proxy/client-manager.js";
import { dispatchV11Request } from "../dashboard/v1_1/dispatch.js";
import {
  fortressIdFromStoragePath,
  type V11Bindings,
} from "../dashboard/v1_1/wiring.js";
import { getProcessInstance, getProcessSince } from "../dashboard/process-identity.js";
import { isRemoteDashboardBinding } from "../dashboard/remote-binding.js";
import {
  createDashboardReadFlightMap,
  respondWithBoundedDashboardRead,
  type DashboardReadFlightMap,
} from "../dashboard/read-response.js";
// Dashboard-fold PR-3 (ratified decision 7): the mobile companion PWA moves
// onto the ONE surviving surface. The shell/manifest/service-worker are
// tokenless static assets with client-side auth; see dashboard/mobile.ts for
// the full security posture.
import {
  renderMobileCompanionHTML,
  MOBILE_COMPANION_WEBMANIFEST,
  MOBILE_COMPANION_SERVICE_WORKER_JS,
  MOBILE_COMPANION_CSP,
  MOBILE_COMPANION_ROUTE_PREFIX,
} from "../dashboard/mobile.js";
import {
  composeAggregatorSources,
  getProtectionSnapshot,
  redactPendingApprovalsForPositionOnly,
  redactPendingApprovalsFromSnapshotPayload,
  type AggregatorSources,
  type PendingApproval,
} from "../dashboard/aggregator.js";
import {
  isHubApprovalPendingItem,
  pendingApprovalsRedactedMarker,
} from "../dashboard/pending-redaction.js";
import { OperatorCredential, type OperatorCredentialInput } from "../http/operator-credential.js";
import { logCaughtError } from "../http/error-envelope.js";
import {
  attachPostListenHttpServerErrorLogger,
  cleanupFailedHttpServer,
  closeHttpServer,
  DEFAULT_HTTP_SHUTDOWN_GRACE_MS,
} from "../http/server-lifecycle.js";
import {
  buildHome,
  buildLockedAuditPostureUnavailableBody,
  handlePostureRoute,
  POSTURE_API_PREFIX,
  POSTURE_HOME_PATH,
  POSTURE_AGENT_PATH_PREFIX,
  POSTURE_EVIDENCE_PATH,
  POSTURE_STREAM_PATH,
  withPostureProducerKeys,
  observeInjectedProducerKey,
  type ProducerKeyObservation,
  reconcilePostureHomeJoiner,
  type PostureRouteDeps,
} from "./posture-routes.js";
import { renderPostureHomeHTML } from "./posture-home-html.js";
import { buildSovereigntyView } from "./sovereignty-view.js";
import { absentFleetRoster, type FleetRoster } from "./fleet-roster.js";
import {
  failedExclusiveEgressStatus,
  type ExclusiveEgressStatus,
} from "./posture.js";
import { resolveProtectionSubjectFromFortressPath } from "../castle-wall/subject-binding.js";
import {
  createPostureStreamRegistry,
  type PostureStreamRegistry,
} from "./posture-stream.js";
import { buildFeatureHealthPanel } from "./feature-health.js";
import { FeatureFaultRaiser } from "./feature-fault-raise.js";

import {
  classifyHoldReason,
  type CharterApprovalRecord,
} from "../hub/charter-approval-bridge.js";
import type { ApprovalAggregator } from "./approval-aggregator.js";
import {
  APPROVAL_INBOX_API_PREFIX,
  handleApprovalInboxRoute,
} from "./approval-aggregator-routes.js";
import type { DistressInbox } from "../distress/inbox.js";
import {
  DISTRESS_API_PREFIX,
  handleDistressRoute,
} from "../distress/inbox-route.js";
import type { UnifiedInboxBridge } from "./unified-inbox-bridge.js";
import {
  handleUnifiedInboxRoute,
  UNIFIED_INBOX_API_PREFIX,
  UNIFIED_INBOX_RETENTION_API_PREFIX,
} from "./unified-inbox-routes.js";
import {
  isStandaloneOptionalPanelPath,
  writeDashboardModeNotServed,
} from "../dashboard/standalone-mode-signal.js";
import type { UnifiedInboxPrefsStore } from "./unified-inbox-prefs-store.js";
import {
  UnifiedInboxRetentionPolicy,
  type UnifiedInboxRetentionPolicyStore,
} from "./unified-inbox-retention-policy.js";
import { surfaceSourceFor } from "../castle-wall/liveness/surface-reader.js";
import { productionHostClock, livenessFortressId } from "../cli/castle-wall-liveness-status.js";

export interface DashboardConfig {
  /** Platform seam for local-socket integration tests; production uses platform(). */
  enforcement_platform?: () => NodeJS.Platform;
  port: number;
  host: string;
  timeout_seconds: number;
  /** SEC-002: auto_deny is always true. Field retained for interface compat but ignored. */
  auto_deny?: boolean;
  /** Bearer token for API authentication. If omitted, auth is disabled. */
  auth_token?: OperatorCredentialInput;
  /** Suppress credential hints for a supervised start. */
  service_mode?: boolean;
  /** TLS configuration for HTTPS. If omitted, plain HTTP is used. */
  tls?: {
    cert_path: string;
    key_path: string;
  };
  /** Auto-open the dashboard in the default browser on startup. Default: true for localhost. */
  auto_open?: boolean;
  /**
   * C1: Allow plaintext HTTP on non-loopback interfaces. Default: false.
   * When false (default), non-loopback binding requires TLS. Set to true
   * ONLY for tailnet or other encrypted-transport environments where the
   * network layer already provides encryption.
   */
  allow_plaintext_remote?: boolean;
  /** Optional producer-key loader overrides. Tests pin platform/path here. */
  producer_key_load_options?: ProducerKeyLoadOptions;
  /** Shutdown grace before active connections are force-closed. Default: 5000ms. */
  shutdown_grace_ms?: number;
}

// 256 recent outcomes cover a busy operator retry window without retaining request-volume history.
export const APPROVAL_CLOSED_LIMIT = 256;
// Ten minutes allows delayed dashboard retries; older decisions must not remain indefinitely.
export const APPROVAL_CLOSED_TTL_MS = 10 * 60 * 1000;

interface PendingRequest {
  /** Must match CharterApprovalRecord.expires_at in hub/charter-approval-bridge.ts. */
  expires_at: string;
  id: string;
  request: ApprovalRequest;
  resolve: (response: ApprovalResponse) => void;
  timer: ReturnType<typeof setTimeout>;
  created_at: string;
}

/**
 * One live hold in the shape the hub's Charter approval bridge consumes.
 *
 * The ONE place the projection's field selection is written, so the bridge's
 * list read and its by-id read cannot drift into describing the same hold
 * differently. Header plus a STRUCTURED hold reason: never `context` and never
 * the free-text `reason`, because a hold's context is raw tool arguments, the
 * reason can quote an agent-chosen identifier, and an inbox card carries no
 * free-text member to put either in (see
 * `server/src/hub/charter-approval-bridge.ts`). `classifyHoldReason` reads both
 * here only to re-render the gate's own template and keep its code plus, at
 * most, one identifier as delimited data.
 */
function charterApprovalRecord(pending: PendingRequest): CharterApprovalRecord {
  // Only the gate-stamped typed field is carried, never a `context` key: the
  // context is built by whichever caller raised the hold, while
  // `requesting_agent_id` has one writer (ApprovalGate.requestingAgentId).
  const requestingAgentId = pending.request.requesting_agent_id;
  return {
    id: pending.id,
    // Must match CharterApprovalRecord.approval_audit_id in hub/charter-approval-bridge.ts.
    ...(pending.request.approval_audit_id ? { approval_audit_id: pending.request.approval_audit_id } : {}),
    operation: pending.request.operation,
    tier: pending.request.tier,
    created_at: pending.created_at,
    // Must match CharterApprovalRecord and HubApprovalPendingItem.expires_at in hub/charter-approval-bridge.ts and contracts/v1.1/hub-events.ts.
    expires_at: pending.expires_at,
    // Must match ApprovalRequest.operator_preview in principal-policy/types.ts and CharterApprovalRecord in hub/charter-approval-bridge.ts.
    ...(pending.request.operator_preview ? { operator_preview: pending.request.operator_preview } : {}),
    ...(typeof requestingAgentId === "string" && requestingAgentId.length > 0
      ? { requesting_agent_id: requestingAgentId }
      : {}),
    hold_reason: classifyHoldReason({
      operation: pending.request.operation,
      reason: pending.request.reason,
      context: pending.request.context,
    }),
  };
}

/**
 * Slice 2 (park-not-exit): the credential an operator presents to the
 * in-process unlock endpoint to lift a parked dashboard out of "locked" and
 * into "serving". Exactly one of `passphrase` / `recoveryKey` is supplied; the
 * unlock handler forwards it to `establishMaster` unchanged. NEVER persisted,
 * NEVER logged, NEVER echoed back.
 */
export type UnlockCredential =
  | { passphrase: string }
  | { recoveryKey: string };

type SSEClient = ServerResponse;
type DashboardStreamEventName =
  | "snapshot"
  | "activity"
  | "approval"
  | "inbox"
  | "agent_status";
type DashboardStreamEvent = {
  event: DashboardStreamEventName;
  data: unknown;
};
type DashboardAuthAdmission =
  | "auth_disabled"
  | "operator_credential"
  | "loopback_position";

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object"
    ? value as Record<string, unknown>
    : null;
}

function dashboardApprovalFromPendingRequest(data: unknown): PendingApproval | null {
  const record = asRecord(data);
  if (!record) return null;
  const requestId = record.request_id;
  const operation = record.operation;
  const reason = record.reason;
  const timestamp = record.timestamp;
  const tier = record.tier;
  if (
    typeof requestId !== "string" ||
    typeof operation !== "string" ||
    typeof reason !== "string" ||
    typeof timestamp !== "string" ||
    (tier !== 1 && tier !== 2)
  ) {
    return null;
  }
  return {
    id: requestId,
    operation,
    tier,
    reason,
    created_at: timestamp,
  };
}

function dashboardActivityFromAuditEntry(data: unknown): Record<string, unknown> | null {
  const record = asRecord(data);
  if (!record) return null;
  const timestamp = record.timestamp;
  const operation = record.operation;
  const identityId = record.identity_id;
  if (
    typeof timestamp !== "string" ||
    typeof operation !== "string" ||
    typeof identityId !== "string"
  ) {
    return null;
  }
  return {
    version: "1.1",
    entry_id: `audit:${timestamp}:${identityId}:${operation}`,
    emitted_at: timestamp,
    identity_id: identityId,
    category: "other",
    display_template_id: "activity.other",
    display_template_args: [{ kind: "identity_id", value: identityId }],
  };
}

// 16 random bytes provide a 128-bit process identity; minted once per module load, never per connection or channel restart.
// server_boot_id must match observeServerBoot in dashboard/v1_1/client.ts.
const DASHBOARD_PROCESS_BOOT_ID = randomBytes(16).toString("hex");

function dashboardStreamEventForLegacyEvent(
  event: string,
  data: unknown,
): DashboardStreamEvent | null {
  switch (event) {
    case "snapshot":
    case "activity":
    case "approval":
    case "inbox":
    case "agent_status":
      return { event, data };
    case "request-resolved": {
      const id = (data as { request_id?: unknown })?.request_id;
      // Closed attribution must match confirmApprovalClose in dashboard/v1_1/client.ts; a human close is not evidence of a timeout denial.
      const close = data as { decision?: unknown; decided_by?: unknown };
      return typeof id === "string" ? { event: "approval", data: { id, resolved: true,
        ...(close.decision === "approve" || close.decision === "deny" ? { decision: close.decision } : {}),
        ...(close.decided_by === "human" || close.decided_by === "timeout" ? { decided_by: close.decided_by } : {}),
      } } : null;
    }
    case "pending-request": {
      const approval = dashboardApprovalFromPendingRequest(data);
      return approval ? { event: "approval", data: approval } : null;
    }
    case "audit-entry": {
      const activity = dashboardActivityFromAuditEntry(data);
      return activity ? { event: "activity", data: activity } : null;
    }
    default:
      return null;
  }
}

/**
 * F1 E1: thrown when the guardian-requirement disable-gate refuses a
 * decrease (disable/lower) or a break-glass state transition. Carries a
 * machine-readable `code` and a human `detail`; NEVER leaks which
 * signature/nonce/roster field specifically failed beyond what the caller
 * itself supplied (fail-closed, generic-enough deny per AGENTS.md 7's spirit
 * for this operator-facing - not agent-facing - surface).
 */
export class GuardianDisableGateRefusedError extends Error {
  readonly code: string;
  constructor(code: string, detail: string) {
    super(detail);
    this.name = "GuardianDisableGateRefusedError";
    this.code = code;
  }
}

// ── Dashboard Approval Channel ──────────────────────────────────────────

// ── Session Store ────────────────────────────────────────────────────
// Short-lived sessions replace the long-lived auth token in URLs (SEC-012).

interface DashboardSession {
  id: string;
  created_at: number;
  expires_at: number;
}

const SESSION_TTL_REMOTE_MS = 5 * 60 * 1000;  // 5 minutes for remote/TLS
const SESSION_TTL_LOCAL_MS = 24 * 60 * 60 * 1000; // 24 hours for localhost
const MAX_SESSIONS = 1000;

// ── Rate Limiting ───────────────────────────────────────────────────
// Sliding-window rate limiting per remote address.
// Decision endpoints (approve/deny) have a tighter limit than general API.

const RATE_LIMIT_WINDOW_MS = 60_000; // 1-minute window
const RATE_LIMIT_GENERAL = 120;       // max general API requests per window
const RATE_LIMIT_DECISIONS = 20;      // max approve/deny decisions per window
// Federation P1: dedicated bucket for the pre-session, node-cert-authenticated
// `/v1/federation/sync/peer` route. Each request triggers one cryptographic
// envelope verification, so the budget is tighter than the general bucket and
// (unlike the dashboard buckets) does NOT exempt loopback: a remote peer can
// arrive via a loopback-presenting transport (a tunnel), so a loopback exemption
// would let such a peer flood the verify path unthrottled, and the exemption is
// itself a probing asymmetry. See checkRateLimit's `exemptLoopback` flag.
const RATE_LIMIT_FEDERATION_PEER = 60; // max peer-sync attempts per window per /64
const MAX_RATE_LIMIT_ENTRIES = 10_000;

type RateLimitClass = "general" | "decisions" | "federation_peer";

interface RateLimitEntry {
  general: number[];        // timestamps of general requests
  decisions: number[];      // timestamps of decision requests
  federation_peer: number[]; // timestamps of federation peer-sync requests
}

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
function isFleetPostureReadRoute(method: string, path: string): boolean {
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
function isApprovalQueueReadRoute(method: string, path: string): boolean {
  if (method !== "GET" && method !== "HEAD") return false;
  return path === "/api/pending";
}

export class DashboardApprovalChannel implements ApprovalChannel {
  private config: Omit<DashboardConfig, "auth_token">;
  /**
   * Shared active-stream registry for the posture SSE live-refresh endpoint
   * (`/api/posture/stream`). One per server instance so the concurrency cap is
   * enforced across every open stream. Created eagerly (cheap) so the live
   * stream is available as soon as the dashboard serves the posture surface.
   */
  private postureStreamRegistry: PostureStreamRegistry =
    createPostureStreamRegistry();
  private readonly panelStore = createPosturePanelStore();
  private readonly readFlightMap: DashboardReadFlightMap =
    createDashboardReadFlightMap();
  private pending: Map<string, PendingRequest> = new Map();
  private closedHolds = new Map<string, import("../hub/charter-approval-bridge.js").ClosedCharterApproval>();

  /** Must match CharterApprovalBridge.closed in hub/charter-approval-bridge.ts; lookup never reopens a hold. */
  closedApproval(id: string): import("../hub/charter-approval-bridge.js").ClosedCharterApproval | null {
    this.pruneClosedApprovals();
    return this.closedHolds.get(id) ?? null;
  }

  private pruneClosedApprovals(): void {
    // This scans every entry; rememberClosedApproval, the only writer, caps the map at APPROVAL_CLOSED_LIMIT (at most that many plus one during insertion).
    const cutoff = Date.now() - APPROVAL_CLOSED_TTL_MS;
    for (const [id, closed] of this.closedHolds) {
      if ((parseIsoInstantWithOffset(closed.decided_at) ?? 0) <= cutoff) this.closedHolds.delete(id);
    }
  }

  private rememberClosedApproval(id: string, decision: "approve" | "deny", decided_by: "timeout" | "human" | "shutdown", decided_at: string): void {
    this.pruneClosedApprovals();
    // expired_after_seconds is the configured approval budget, not measured elapsed time when a delayed callback runs.
    this.closedHolds.set(id, { decision, decided_by, decided_at, expired_after_seconds: this.config.timeout_seconds });
    // Oldest insertion is evicted; caller-driven closes can never grow this map past the fixed cap.
    while (this.closedHolds.size > APPROVAL_CLOSED_LIMIT) this.closedHolds.delete(this.closedHolds.keys().next().value!);
  }
  private sseClients: Map<SSEClient, DashboardAuthAdmission> = new Map();
  private dashboardStreamClients: Map<SSEClient, DashboardAuthAdmission> = new Map();
  private httpServer:
    | ReturnType<typeof createHttpServer>
    | ReturnType<typeof createHttpsServer>
    | null = null;
  private startPromise: Promise<void> | null = null;
  private stopPromise: Promise<void> | null = null;
  private policy: PrincipalPolicy | null = null;
  private baseline: BaselineTracker | null = null;
  private auditLog: AuditLog | null = null;
  private identityManager: IdentityManager | null = null;
  private stateStore: ProtectionRuntimeSources["stateStore"];
  private responseScreen: ProtectionRuntimeSources["responseScreen"];
  private currentSessionBinding: ProtectionRuntimeSources["currentSessionBinding"];
  // Must match ProtectionRuntimeProvider in protection-observations.ts: resolve current objects on every use.
  private protectionRuntime = (): ProtectionRuntimeSources => ({
    identityManager: this.identityManager,
    stateStore: this.stateStore,
    responseScreen: this.responseScreen,
    currentSessionBinding: this.currentSessionBinding,
  });
  /**
   * Storage backend, injected for the Recognition panel (P5) so the dashboard
   * can list persisted Concordia-bridge commitments (`storage.list("_bridge")`)
   * and read the local attestation store for reputation EVIDENCE (counts, not a
   * score). Optional: when absent (standalone / un-wired), the Recognition panel
   * falls back to audit-event counts and a `null` (amber) reputation row. Never
   * used to fetch any external reputation score - there is no such path.
   */
  private storage: StorageBackend | null = null;
  private _sanctuaryConfig: SanctuaryConfig | null = null;
  private profileStore: SovereigntyProfileStore | null = null;
  private clientManager: ClientManager | null = null;
  /**
   * Cached read-side producer-key load result (Slice R + Slice P). `undefined` =
   * not yet loaded; otherwise a three-state {@link ProducerKeyLoad}:
   *   - `present`    → the loaded base64url key (cached permanently; the pinned
   *                    anchor is stable for a fortress).
   *   - `absent`     → no key file (channel basis, the honest macOS / pre-provision
   *                    default). NOT cached permanently: a later request re-checks
   *                    so a post-provision write is picked up (codex MEDIUM #4).
   *   - `unreadable` → a key is EXPECTED but could not be loaded; the reader fails
   *                    HONESTLY (degraded, never green) rather than dropping to the
   *                    channel basis. Also re-checked next request.
   * Loaded from the SAME canonical path the daemon publishes and the consumer
   * pins (`<storage_path>/policy/egress/audit-producer.pub`, via
   * `loadFortressProducerKey`), so the reader never uses a weaker basis than the
   * consumer wrote with (Slice P single-source contract).
   */
  private _producerKeyLoad: ProducerKeyLoad | undefined = undefined;
  private _postureKeyLoad: Promise<void> | undefined;
  // Timed-out request waiters are removed; the single key-load pair owns settlement.
  private readonly postureKeyLoadWaiters = new Set<(failed: boolean) => void>();
  private _producerKeyObservation: ProducerKeyObservation = "unknown";
  private dashboardHTML: string;
  private fortressHTML: string | null = null;
  private loginHTML: string;
  private credential: OperatorCredential | undefined;
  private useTLS: boolean;
  /** Session TTL: longer for localhost, shorter for remote */
  private sessionTTLMs: number;
  /** SEC-012: Short-lived session store. Sessions replace URL query tokens. */
  private sessions: Map<string, DashboardSession> = new Map();
  private sessionCleanupTimer: ReturnType<typeof setInterval> | null = null;
  /** Rate limiting: per-IP request tracking */
  private rateLimits: Map<string, RateLimitEntry> = new Map();
  /** Whether the dashboard is running in standalone mode (no MCP server) */
  private _standaloneMode = false;
  /**
   * v0.10.2: when set, requests from loopback addresses (127.0.0.1 / ::1)
   * are treated as authenticated without requiring a Bearer token or
   * dashboard session cookie. Only the `startStandaloneDashboard` boot
   * path enables this, and ONLY after the supplied passphrase successfully
   * decrypts at least one stored identity - proving the caller already
   * holds the primary secret that protects every piece of Sanctuary state.
   *
   * Rationale: the dashboard auth token is a dashboard-access credential
   * layered on top of the master-key unlock. Once the operator has already
   * presented the passphrase on the command line (terminal-side auth), a
   * second login prompt in the auto-opened browser just trains users to
   * paste secrets into web forms - the exact habit Sanctuary exists to
   * discourage. Remote (non-loopback) callers still require the bearer
   * token, so this is a localhost-only ergonomics unlock, not a network
   * policy change.
   *
   * SCOPE LIMIT (loopback-no-autoauth-for-approvals): this unlock covers
   * read-only and local-dashboard convenience routes ONLY. It does NOT
   * cover the human-approval ACTION or operator-state mutation. Every
   * state-changing decision/mutation route always requires the operator
   * bearer token regardless of origin, even on loopback with auto-auth
   * enabled. The covered routes include:
   *   - POST `/api/approve/:id`, POST `/api/deny/:id` (legacy dashboard)
   *   - POST `/api/unlock`, `/api/sovereignty-profile`, `/api/proxy/servers`
   *   - POST `/api/hub/inbox/:id/{approve,deny}` (v1.1 hub inbox)
   *   - POST `/api/approval-inbox/:id/{approve,deny}` (cross-harness)
   *   - POST `/api/inbox/unified/:id/resolve` (unified inbox)
   * In the MCP threat model the wrapped agent is co-resident with the
   * operator and shares the loopback interface, so loopback origin is not
   * a proxy for operator identity; without this carve-out a co-resident
   * agent holding any loopback-HTTP primitive could self-approve its own
   * Tier-1 operation and defeat the human approval gate. The router-level
   * routes opt in via `authMiddleware(..., {requireToken:true})`; the
   * legacy dashboard routes pass `requireToken` to {@link checkAuth}.
   */
  private _autoAuthLocalhost = false;
  /**
   * v1.1 routes (dashboard HTML at /v1.1, hub API at /api/hub/*) are
   * mounted additively when set. `/` is the posture shell; `/dashboard`
   * and `/v1.1` remain v1.1 SPA compatibility aliases.
   */
  private v11Bindings: V11Bindings | null = null;
  /** S5-P exclusive-egress posture provider (S5-6's arming-wiring producer; null while detached). */
  private _exclusiveEgressPostureProvider:
    | (() => Promise<ExclusiveEgressStatus | null> | ExclusiveEgressStatus | null)
    | null = null;

  // ── Dashboard-fold PR-1: injected dependency overrides ────────────────
  // The wrap ("Protect") boot path resolves several read-only dependencies
  // from the at-rest fortress records because it runs no live federation
  // daemon (a disk-backed fleet-roster provider, the fortress producer-key
  // load, and the wrap enforcement-availability resolver). When `protect`
  // reuses/starts THIS server instead of spawning its own (PR-4), those
  // resolvers arrive through `setDependencies`. Absent (every current
  // production boot path), behavior is byte-identical to the pre-fold tree:
  // this server resolves each dependency exactly as before.
  /** Injected read-only fleet-roster provider; overrides the live federation-daemon roster when set. */
  private injectedFleetRoster:
    | (() => FleetRoster | Promise<FleetRoster>)
    | null = null;
  /** Injected pinned-producer-key resolver; overrides the config-path producer-key load when set. */
  private injectedResolvePinnedProducerKey: (() => string | null) | null = null;
  /** Injected fail-honest flag paired with the injected producer-key resolver. */
  private injectedProducerKeyExpectedButUnavailable = false;
  /** Injected enforcement-availability resolver; overrides the castle.sock query when set. */
  private injectedResolveEnforcementAvailability:
    | (() =>
        | Promise<ResolvedEnforcementAvailability>
        | ResolvedEnforcementAvailability)
    | null = null;

  /**
   * Slice 2 (park-not-exit): true when this dashboard booted WITHOUT a master
   * key under the supervised LaunchAgent path (`--allow-park`). A parked
   * dashboard binds the listener, answers `/api/health` (`ok:true`), reports
   * `/api/readiness` `ready:"locked"` (the identity manager is absent), serves
   * the unlock door, and serves NO protected state (no master-key-derived deps
   * are constructed). It is flipped to false by a successful in-process unlock.
   * Internal only: the wire contract for readiness stays exactly Slice 1b's
   * `ready:"locked"` whether parked or merely deps-detached.
   */
  private _parked = false;

  /**
   * Slice 2 (park-not-exit): the in-process unlock handler. Set by the
   * standalone boot path (`setUnlockHandler`) when park is enabled. Given an
   * operator-supplied credential, it re-runs the SAME `establishMaster` the
   * boot path runs and wires the unlocked deps through `setDependencies` etc.
   * Returns `true` on a successful unlock (readiness flips to `serving`),
   * `false` on a credential that fails to unlock the fortress (the process
   * stays parked, fail-closed). It NEVER reveals which rule/tier failed
   * (invariant 7) and NEVER weakens establishMaster.
   *
   * CUSTODY: the unlock endpoint that calls this requires the operator bearer
   * token EVEN ON LOOPBACK (the strictest option, like the approval-decision
   * routes) so a co-resident agent sharing the loopback interface cannot
   * self-unlock the fortress. See `handleUnlockRequest`.
   */
  private unlockHandler: ((credential: UnlockCredential) => Promise<boolean>) | null = null;

  /**
   * v1.3 WP-V1.3-10 Cross-Harness Approval Inbox aggregator. Mounted
   * additively at `/api/approval-inbox/*` when set. Legacy approval
   * routes at `/api/approvals/:id/(allow|deny)` continue to serve. The
   * aggregator is a passive subscriber to the gate; the routes here are
   * the operator-facing query / decision surface.
   */
  private approvalAggregator: ApprovalAggregator | null = null;

  /**
   * HABEAS PORT distress inbox. Mounted additively at `/api/distress/*`
   * when set; read-only against the operator-readable distress inbox the
   * local listener (127.0.0.1:8741) populates. No write/delete surface.
   */
  private distressInbox: DistressInbox | null = null;
  private unifiedInboxBridge: UnifiedInboxBridge | null = null;
  private unifiedInboxRetentionPolicy: UnifiedInboxRetentionPolicy | null = null;
  private unifiedInboxRetentionPolicyStore: UnifiedInboxRetentionPolicyStore | null = null;
  private unifiedInboxPrefsStore: UnifiedInboxPrefsStore | null = null;
  private unifiedInboxFortressId: string | null = null;
  private unifiedInboxIdentityId: string | null = null;
  /**
   * Feature-health fault-raise driver (observability Slice: OS-notification raise
   * path). Built lazily when the unified-inbox bridge is wired, it recomputes the
   * feature-health panel from the SAME integrity-judged audit read the posture
   * surface uses and raises the 3 ratified fault classes to the inbox bridge,
   * deduped + rate-limited. Display-only: it feeds NOTHING back into enforcement.
   * Ticked on the unified-inbox scheduler's cadence via `evaluateFeatureFaults`.
   */
  private featureFaultRaiser: FeatureFaultRaiser | null = null;

  private readonly resolveTrustAnchor: TrustAnchorResolver;

  constructor(config: DashboardConfig) {
    this.resolveTrustAnchor = dashboardTrustAnchorObserver();
    const { auth_token, ...publicConfig } = config;
    this.config = publicConfig;
    this.credential = OperatorCredential.from(auth_token);
    this.useTLS = !!(config.tls?.cert_path && config.tls?.key_path);
    // Localhost gets 24h sessions; remote/TLS gets 5min
    const isLocalhost = config.host === "127.0.0.1" || config.host === "localhost" || config.host === "::1";
    this.sessionTTLMs = isLocalhost ? SESSION_TTL_LOCAL_MS : SESSION_TTL_REMOTE_MS;
    this.dashboardHTML = generateDashboardHTML({
      timeoutSeconds: config.timeout_seconds,
      serverVersion: PKG_VERSION,
      // Construction-time default; real value is set by setAutoAuthLocalhost()
      // below (which regenerates this HTML). Default false preserves the
      // pre-v0.10.6 remote-deployment behavior when auto-auth is not enabled.
      loopbackAutoAuth: this._autoAuthLocalhost,
    });
    this.loginHTML = generateLoginHTML({ serverVersion: PKG_VERSION });
    // SEC-012: Periodic cleanup of expired sessions (every 60s)
    this.sessionCleanupTimer = setInterval(() => this.cleanupSessions(), 60_000);
  }

  /**
   * Inject dependencies after construction.
   * Called from index.ts after all components are initialized.
   */
  setDependencies(deps: {
    policy: PrincipalPolicy;
    baseline: BaselineTracker;
    auditLog: AuditLog;
    identityManager?: IdentityManager;
    stateStore?: ProtectionRuntimeSources["stateStore"];
    responseScreen?: ProtectionRuntimeSources["responseScreen"];
    currentSessionBinding?: ProtectionRuntimeSources["currentSessionBinding"];
    sanctuaryConfig?: SanctuaryConfig;
    profileStore?: SovereigntyProfileStore;
    clientManager?: ClientManager;
    /** Storage backend for the Recognition panel (bridge list + reputation read). */
    storage?: StorageBackend;
    /**
     * Dashboard-fold PR-1: read-only fleet-roster provider injected by a
     * boot path that runs no live federation daemon (the wrap "Protect"
     * reuse path reads the at-rest fortress records per request). When set
     * it overrides the live federation-daemon roster for the posture fleet
     * panel. Strictly read-only; carries no key material.
     */
    fleetRoster?: () => FleetRoster | Promise<FleetRoster>;
    /**
     * Dashboard-fold PR-1: pinned-producer-key resolver injected by the wrap
     * boot path (resolved over the wrap fortress storage path via
     * `loadFortressProducerKey`). Overrides this server's own config-path
     * producer-key load. Pair with `producerKeyExpectedButUnavailable` for
     * the fail-honest unreadable case; never inject a weaker basis than the
     * consumer wrote with.
     */
    resolvePinnedProducerKey?: () => string | null;
    /** Fail-honest flag paired with `resolvePinnedProducerKey` (key expected but unreadable ⇒ amber, never green). */
    producerKeyExpectedButUnavailable?: boolean;
    /**
     * Dashboard-fold PR-1: enforcement-availability resolver injected by the
     * wrap boot path (`resolveWrapEnforcementAvailability` over the wrap
     * fortress storage path). Overrides the castle.sock query this server
     * performs itself.
     */
    resolveEnforcementAvailability?: () =>
      | Promise<ResolvedEnforcementAvailability>
      | ResolvedEnforcementAvailability;
  }): void {
    this.policy = deps.policy;
    this.baseline = deps.baseline;
    this.auditLog = deps.auditLog;
    if (deps.identityManager) this.identityManager = deps.identityManager;
    if (deps.stateStore) this.stateStore = deps.stateStore;
    if (deps.responseScreen) this.responseScreen = deps.responseScreen;
    if (deps.currentSessionBinding) this.currentSessionBinding = deps.currentSessionBinding;
    if (deps.storage) this.storage = deps.storage;
    if (deps.sanctuaryConfig) this._sanctuaryConfig = deps.sanctuaryConfig;
    if (deps.profileStore) this.profileStore = deps.profileStore;
    if (deps.clientManager) this.clientManager = deps.clientManager;
    if (deps.fleetRoster) this.injectedFleetRoster = deps.fleetRoster;
    if (deps.resolvePinnedProducerKey) {
      this.injectedResolvePinnedProducerKey = deps.resolvePinnedProducerKey;
      this.injectedProducerKeyExpectedButUnavailable =
        deps.producerKeyExpectedButUnavailable === true;
    }
    if (deps.resolveEnforcementAvailability) {
      this.injectedResolveEnforcementAvailability =
        deps.resolveEnforcementAvailability;
    }
  }

  /**
   * Mark this dashboard as running in standalone mode.
   * Exposed via /api/status so the frontend can show an appropriate banner.
   */
  setStandaloneMode(standalone: boolean): void {
    this._standaloneMode = standalone;
  }

  /**
   * Slice 2 (park-not-exit): mark whether this dashboard is parked (booted
   * without a master key under the supervised LaunchAgent). Internal flag;
   * does not change the readiness wire contract (`ready` is still derived from
   * the presence of the identity manager). Cleared by a successful unlock.
   */
  setParked(parked: boolean): void {
    this._parked = parked;
  }

  /** Slice 2: is this dashboard currently parked (locked, awaiting unlock)? */
  isParked(): boolean {
    return this._parked;
  }

  /**
   * Slice 2 (park-not-exit): register the in-process unlock handler. The
   * standalone boot path supplies a closure that re-runs `establishMaster`
   * with an operator-supplied credential and wires the unlocked deps. Once
   * set, `POST /api/unlock` is live. The endpoint REQUIRES the operator bearer
   * token even on loopback (custody carve-out); see `handleUnlockRequest`.
   *
   * Pass `null` to detach (tests / after a successful unlock if desired).
   */
  setUnlockHandler(
    handler: ((credential: UnlockCredential) => Promise<boolean>) | null,
  ): void {
    this.unlockHandler = handler;
  }

  /**
   * v1.1.1 hotfix: bind the v1.1 dashboard + hub API to this dashboard
   * instance. After binding, requests to `/v1.1` serve the v1.1 HTML and
   * requests under `/api/hub/*` route through the hub API. Legacy routes
   * at `/` and `/api/*` keep their pre-v1.1 behavior (additive mount).
   *
   * Pass `null` to detach the bindings (used by tests and during shutdown).
   */
  setV11Bindings(bindings: V11Bindings | null): void {
    const previous = this.v11Bindings;
    this.v11Bindings = bindings;
    // Detach the OUTGOING hub before attaching the incoming one. The bridge
    // hands a hub a live handle onto this channel's approval queue, including
    // the power to resolve a hold, so a hub that is no longer this channel's
    // v1.1 binding must not keep it: an unbind or a rebind is the operator
    // taking that surface away, and a caller who retained the old hub object
    // would otherwise still list and decide live holds through it. Skipped
    // when the same hub is being re-bound, where the reinstall below is the
    // whole operation.
    if (previous && previous.hubService !== bindings?.hubService) {
      previous.hubService.setCharterApprovalBridge(null);
    }
    // The v1.1 approvals surfaces read `GET /api/hub/inbox` and nothing else,
    // so the hub has to be told about the Charter queue this channel owns or
    // the Overview tile and the "Waiting on you" rail report an empty queue
    // while a tool call is blocked here. Binding at THIS site rather than in
    // each composition root is deliberate: every boot path that lights up the
    // v1.1 surface goes through `setV11Bindings`, so there is no second place
    // for a root to forget. Read-through, never copied: see
    // `hub/charter-approval-bridge.ts`.
    bindings?.hubService.setCharterApprovalBridge({
      list: (limit) => this.listCharterApprovals(limit),
      get: (approvalId) => this.getCharterApproval(approvalId),
      closed: (approvalId) => this.closedApproval(approvalId),
      resolve: (approvalId, decision, recording) =>
        this.resolveApprovalDecision(approvalId, decision, recording),
    });
  }

  /**
   * At most `limit` live Charter holds, as records. Shares its field selection
   * with `charterApprovalRecord` below, and through it with the
   * `pendingApprovals` block of `aggregatorSources` (same file) that
   * `GET /api/pending` serves, so the two approval readers cannot disagree
   * about what a hold is.
   *
   * The walk STOPS at `limit` rather than materializing the queue and slicing
   * it: `this.pending` is a Map whose size is agent-driven and bounded only in
   * TIME (every hold carries an approval timer and auto-denies on expiry;
   * admission has no count cap, register row
   * `defect.approval-queue-admission-has-no-count-cap`), and the caller is a
   * page render that will discard anything past its own page. A caller with no
   * page to render passes `Number.POSITIVE_INFINITY` and gets every live hold.
   */
  private listCharterApprovals(limit: number): CharterApprovalRecord[] {
    const out: CharterApprovalRecord[] = [];
    if (limit <= 0) return out;
    for (const pending of this.pending.values()) {
      out.push(charterApprovalRecord(pending));
      if (out.length >= limit) break;
    }
    return out;
  }

  /**
   * One live Charter hold by id. A Map key lookup, so an operator's approve or
   * deny click costs the same whether one hold is live or thousands are.
   */
  private getCharterApproval(approvalId: string): CharterApprovalRecord | null {
    const pending = this.pending.get(approvalId);
    return pending ? charterApprovalRecord(pending) : null;
  }

  /**
   * v1.3 WP-V1.3-10 Upsilon-1: bind the cross-harness approval inbox
   * aggregator. Once set, requests to `/api/approval-inbox/*` route
   * through `handleApprovalInboxRoute`. Pass `null` to detach (used by
   * tests + during shutdown).
   */
  setApprovalAggregator(aggregator: ApprovalAggregator | null): void {
    this.approvalAggregator = aggregator;
  }

  /**
   * HABEAS PORT: bind the distress inbox. Once set, requests to
   * `/api/distress/*` route through `handleDistressRoute` (read-only).
   * Pass `null` to detach.
   */
  setDistressInbox(inbox: DistressInbox | null): void {
    this.distressInbox = inbox;
  }

  setUnifiedInbox(opts: {
    bridge: UnifiedInboxBridge | null;
    retentionPolicy?: UnifiedInboxRetentionPolicy | null;
    retentionPolicyStore?: UnifiedInboxRetentionPolicyStore | null;
    prefsStore?: UnifiedInboxPrefsStore | null;
    fortressId?: string | null;
    identityId?: string | null;
  }): void {
    this.unifiedInboxBridge = opts.bridge;
    this.unifiedInboxRetentionPolicy =
      opts.retentionPolicy ?? new UnifiedInboxRetentionPolicy();
    this.unifiedInboxRetentionPolicyStore =
      opts.retentionPolicyStore ?? null;
    this.unifiedInboxPrefsStore = opts.prefsStore ?? null;
    this.unifiedInboxFortressId = opts.fortressId ?? null;
    this.unifiedInboxIdentityId = opts.identityId ?? null;
    // Wire the feature-health fault-raise driver onto the now-available inbox
    // bridge (the notification sink). Built once; it holds the prior panel so the
    // ON->OFF `feature_silently_off` transition can be computed across cycles.
    this.featureFaultRaiser = opts.bridge
      ? new FeatureFaultRaiser({
          bridge: opts.bridge,
          buildPanel: () => this.buildFeatureHealthPanelForRaise(),
        })
      : null;
  }

  /**
   * Recompute the feature-health panel for the fault-raise driver, from the SAME
   * integrity-judged eager audit read and the SAME producer-key load the posture
   * `/api/posture/feature-health` route uses, so the raise can never diverge from
   * the dashboard on what is green / fault. Includes the per-plugin rows so the
   * `plugin_failure_surge` class can read its host-minted error-rate fault. Pure
   * read: builds a presentation object, drives no mutation, exposes no key.
   */
  private async buildFeatureHealthPanelForRaise(): Promise<
    Awaited<ReturnType<typeof buildFeatureHealthPanel>>
  > {
    if (this.auditLog === null) {
      throw new Error("feature-health raise: audit log unavailable");
    }
    await this.ensureProducerKeyLoaded();
    const load = this._producerKeyLoad;
    const originMachine =
      this.v11Bindings?.fortressId ??
      this.identityManager?.getPrimaryIdentityId() ??
      "local";
    const auditLog = this.auditLog;
    // S5-P (codex MED fix): thread the SAME fail-closed exclusive-egress
    // snapshot every other feature-health consumer uses, so the fault-raise
    // panel's `castle_wall_egress` row agrees with the rendered dashboard row
    // (both compute `coarse_only` when the exclusive stack is down). This keeps
    // the raise path's transition memory consistent with what the operator
    // sees; `coarse_only` is not in the silent-off set, so it never spuriously
    // raises an OS notification (coarse-only stays loud on the surface, not a
    // notification - the ratified tight fault-class set is unchanged).
    const exclusiveEgress = await this.resolveExclusiveEgressPosture();
    const protectionClaimSubject = await this.resolveProtectionClaimSubject();
    const enforcementAvailability = await this.resolveEnforcementAvailability();
    return auditLog.runEagerReads(() =>
      buildFeatureHealthPanel({
        auditLog,
        originMachine,
        includePluginRows: true,
        platform: process.platform,
        enforcementAvailability,
        pinnedProducerKeyB64url:
          load?.status === "present" ? load.keyB64url : null,
        ...(load?.status === "unreadable"
          ? { producerKeyExpectedButUnavailable: true }
          : {}),
        ...(exclusiveEgress !== null ? { exclusiveEgress } : {}),
        protectionClaimSubject,
      }),
    );
  }

  /**
   * One feature-health fault-raise evaluation cycle, ticked on the unified-inbox
   * scheduler's cadence (`index.ts` passes this as the scheduler `onTick`). A
   * no-op when the raiser is not wired (no inbox bridge / locked log). Never
   * throws into the scheduler: the driver swallows a panel-build failure.
   */
  async evaluateFeatureFaults(): Promise<void> {
    if (!this.featureFaultRaiser) return;
    await this.featureFaultRaiser.evaluate();
  }

  /**
   * v1.3 WP-V1.3-10 dispatch entry point. Called from `handleRequest`
   * before the legacy approval route table. Returns true when served.
   *
   * SECURITY (2026-08-02, the third and last read of the class #1075 opened):
   * the GET surface here refuses loopback network position, exactly like
   * `GET /api/pending` (#1077) and the routes named by
   * {@link isOperatorOnlyReadRoute}. It could NOT be closed by adding a path to
   * that predicate, because this prefix is dispatched HERE, before
   * `handleLegacyRequest` runs, so `checkAuth` and its chokepoint never see it.
   * The router's own `authMiddleware` gated it instead, and that middleware's
   * loopback shortcut admits every GET.
   *
   * What a tokenless co-resident uid could read: every operation waiting on the
   * operator across ALL wrapped harnesses with its tier, reason, source harness
   * and source agent id; the resolved history of every past decision; and the
   * per-entry detail including the decrypted audited payload. That is a
   * superset of the `/api/pending` exposure, on the same threat model (the
   * wrapped agent shares loopback with the operator, so position is not
   * identity).
   *
   * The gate is applied HERE rather than inside the router (the
   * `dispatchDistress` precedent, set for the same mismatch) because
   * `authMiddleware` reads neither `?session=` nor the `sanctuary_session`
   * cookie, so tightening it there would 401 the operator's own browser.
   * `checkAuth` honors both, so every operator-DERIVED credential still passes
   * and only admission by network position is removed.
   *
   * Non-GET is deliberately untouched: `handleApprovalInboxRoute` already
   * requires the operator bearer on every mutation (`requireToken`), which is
   * strictly stronger than this read gate, and re-gating it here would only
   * duplicate that check.
   */
  private async dispatchApprovalInbox(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<boolean> {
    if (!this.approvalAggregator) return false;
    const method = (req.method ?? "GET").toUpperCase();
    if (method === "GET" || method === "HEAD") {
      const url = new URL(
        req.url ?? "/",
        `http://${req.headers.host || "localhost"}`,
      );
      if (
        !this.checkAuth(req, url, res, {
          allowSession: true,
          denyLoopbackAutoAuth: true,
        })
      ) {
        // checkAuth wrote the 401 itself. Return true so the caller does not
        // fall through to handleLegacyRequest and answer a second time.
        return true;
      }
    }
    return handleApprovalInboxRoute(
      {
        authConfig: {
          loopbackAutoAuth: this._autoAuthLocalhost,
          ...(this.credential !== undefined ? { authToken: this.credential } : {}),
        },
        aggregator: this.approvalAggregator,
        operatorId: this.identityManager?.getPrimaryIdentityId() ?? undefined,
      },
      req,
      res,
    );
  }

  /**
   * HABEAS PORT dispatch entry point. Routes `/api/distress/*` requests
   * through the distress inbox router when an inbox has been bound.
   * Returns true when served.
   */
  private async dispatchDistress(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<boolean> {
    if (!this.distressInbox) return false;
    // SECURITY (codex round-1 HIGH): authenticate through the dashboard's own
    // checkAuth - the SAME gate the `/api/audit-log` route uses, which already
    // serves every distress envelope. This honors bearer token AND the login
    // session cookie (the route-helper's authMiddleware checks neither cookie),
    // so the operator's browser works and a tokenless non-browser caller is
    // 401'd. checkAuth writes the 401 itself when it fails.
    const url = new URL(req.url ?? "/", `http://${req.headers.host || "localhost"}`);
    if (!this.checkAuth(req, url, res, { allowSession: true })) return true;
    return handleDistressRoute({ inbox: this.distressInbox }, req, res);
  }

  private async dispatchUnifiedInbox(
    req: IncomingMessage,
    res: ServerResponse,
  ): Promise<boolean> {
    if (!this.unifiedInboxBridge) return false;
    return handleUnifiedInboxRoute(
      {
        authConfig: {
          loopbackAutoAuth: this._autoAuthLocalhost,
          ...(this.credential !== undefined ? { authToken: this.credential } : {}),
        },
        bridge: this.unifiedInboxBridge,
        ...(this.unifiedInboxRetentionPolicy
          ? { retentionPolicy: this.unifiedInboxRetentionPolicy }
          : {}),
        ...(this.unifiedInboxRetentionPolicyStore
          ? { retentionPolicyStore: this.unifiedInboxRetentionPolicyStore }
          : {}),
        ...(this.unifiedInboxPrefsStore
          ? { prefsStore: this.unifiedInboxPrefsStore }
          : {}),
        readFlightMap: this.readFlightMap,
        ...(this.auditLog
          ? { auditLog: this.auditLog }
          : {}),
        ...(this.unifiedInboxIdentityId
          ? { identityId: this.unifiedInboxIdentityId }
          : {}),
        ...(this.unifiedInboxFortressId
          ? { fortressId: this.unifiedInboxFortressId }
          : {}),
      },
      req,
      res,
    );
  }

  /**
   * v1.1 dispatch entry point. Called from `handleRequest` before the
   * legacy route table. Returns true when the request was served by v1.1
   * routes; false to fall through to legacy routing.
   *
   * Auth gating: the v1.1 dashboard HTML is served unconditionally (the
   * client script handles its own auth dance). Hub API routes run through
   * the same auth contract as legacy `/api/*` routes via the AuthConfig
   * passed to `handleHubRoute`.
   */
  private async dispatchV11(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    method: string,
  ): Promise<boolean> {
    if (!this.v11Bindings) return false;
    return dispatchV11Request(
      {
        bindings: this.v11Bindings,
        ...(this.credential !== undefined ? { authToken: this.credential } : {}),
        loopbackAutoAuth: this._autoAuthLocalhost,
      },
      req,
      res,
      url,
      method,
    );
  }

  /**
   * Sovereignty Posture Dashboard (Phase 1) dispatch entry point. Serves the
   * posture-home HTML at `/posture` and the four gap endpoints under
   * `/api/posture/*` (G1 unwrapped roster, G2 today's-story digest, G4
   * enforcement-evidenced Castle Wall arm state, G5 per-agent effective reach).
   *
   * Auth: the JSON routes and the HTML page run through `checkAuth` - the SAME
   * gate `/api/audit-log` uses - before this dispatcher is reached (the caller
   * checks it). Returns true when served, false to fall through to legacy.
   *
   * Dependencies are resolved lazily per request so post-unlock wiring (the
   * hub binding, the operator identity) is always observed. The origin-machine
   * attribution is the fortress id so the `/v1`-compatible payloads merge into
   * a multi-machine console later without a schema break.
   */
  private async dispatchPosture(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    method: string,
  ): Promise<boolean> {
    const originMachine =
      this.v11Bindings?.fortressId ??
      this.identityManager?.getPrimaryIdentityId() ??
      "local";
    const auditLog = this.auditLog ?? null;
    const buildDeps = async (): Promise<PostureRouteDeps> => {
      // Recognition precursor: resolve the composition render-gate flag via the
      // canonical resolver (default-off). The fortress config carries no composition
      // input today, so this resolves to the honest `false` default; when an input
      // is added later the same resolver picks it up without a shape change. This is
      // CONFIG, not evidence - the composition endpoint exposes only this boolean.
      const compositionEnabled =
        false;
      // Start ensureProducerKeyLoaded before withPostureProducerKeys on every request; cache reuse cannot suppress a repair check.
      // The load keeps admission until it settles; request timeouts retain no extra reactions on these loads.
      const startKeyLoad = () => {
        if (!this._postureKeyLoad) {
          this._postureKeyLoad = Promise.allSettled([
            () => this.ensureProducerKeyLoaded(),
          ].map(load => Promise.resolve().then(load))).then(loads => {
            if (loads.some(load => load.status === "rejected")) throw new Error("producer_key_load_failed");
          });
          const settle = (failed: boolean) => {
            this._postureKeyLoad = undefined;
            for (const finish of this.postureKeyLoadWaiters) finish(failed);
            this.postureKeyLoadWaiters.clear();
          };
          void this._postureKeyLoad.then(() => settle(false), () => settle(true));
        }
        return this._postureKeyLoad;
      };
      const keyLoad = startKeyLoad();
      const started = performance.now();
      const loadState = await new Promise<"settled" | "failed" | "timed_out">(resolve => {
        const finish = (failed: boolean) => {
          clearTimeout(timer);
          resolve(failed ? "failed" : "settled");
        };
        // POSTURE_PRELUDE_BUDGET_MS (aliased by POSTURE_PRODUCER_KEYS_BUDGET_MS in panel-producer.ts) bounds the current reload before capturing observations.
        // A reload completing after this budget reports unknown for this request, never the previous absence.
        const timer = setTimeout(() => {
          this.postureKeyLoadWaiters.delete(finish);
          resolve("timed_out");
        }, POSTURE_PRELUDE_BUDGET_MS);
        this.postureKeyLoadWaiters.add(finish);
      });
      const loadTimedOut = loadState === "timed_out" || performance.now() - started >= POSTURE_PRELUDE_BUDGET_MS;
      return {
        refreshStreamDeps: buildDeps,
        protectionRuntime: this.protectionRuntime,
        ...(loadTimedOut || loadState === "failed" ? { producerKeysStatus: {
          state: "unavailable" as const, completed_at: null, age_ms: null, budget_ms: POSTURE_PRELUDE_BUDGET_MS,
          reason: loadTimedOut ? "budget_exceeded" as const : "producer_failed" as const,
        } } : {}),
        auditLog,
        originMachine,
        readFlightMap: this.readFlightMap,
        panelStore: this.panelStore,
        livenessSource: this.livenessSource(),
        prepareProducerKeys: async () => {
          // This frame already observed the bounded current load; do not start another reload while shaping it.
          await keyLoad;
          return {
            brokerProducerKeyObservation: "absent",
            resolveBrokerPinnedProducerKey: () => null,
            resolvePinnedProducerKey: this.injectedResolvePinnedProducerKey ??
              (() => this._producerKeyLoad?.status === "present" ? this._producerKeyLoad.keyB64url : null),
            producerKeyObservation: this.injectedResolvePinnedProducerKey
              ? observeInjectedProducerKey(this.injectedResolvePinnedProducerKey, this.injectedProducerKeyExpectedButUnavailable) : this._producerKeyObservation,
          };
        },
        platform: (this.config.enforcement_platform ?? platform)(),
        ownerIdentityId: this.v11Bindings?.identityId,
        compositionEnabled,
        // Recognition panel (P5) impure sources, resolved lazily per request so
        // post-unlock wiring is observed. Both are LOCAL reads only: a count of
        // persisted bridge commitments, and the local attestation-store evidence
        // (COUNTS, never a score). They are only consulted when the route builds
        // the panel (composition-enabled); the panel is absent otherwise.
        countBridgeCommitments: () => this.countBridgeCommitments(),
        listAgents: () => this.v11Bindings?.hubService.listAgents() ?? [],
        listEnforcementRoster: () => this.v11Bindings?.hubService.listEnforcementRoster() ?? [],
        // Fleet federation is retired; absent is the default unless a local provider is injected.
        fleetRoster:
          this.injectedFleetRoster ?? (() => absentFleetRoster()),
        resolvePinnedProducerKey:
          this.injectedResolvePinnedProducerKey ??
          (() => (this._producerKeyLoad?.status === "present" ? this._producerKeyLoad.keyB64url : null)),
        // The retired broker has no producer; absence is known, not a failed key load.
        brokerProducerKeyObservation: "absent",
        resolveBrokerPinnedProducerKey: () => null,
        producerKeyObservation: loadTimedOut || loadState === "failed" ? "unknown" : this.injectedResolvePinnedProducerKey
          ? observeInjectedProducerKey(this.injectedResolvePinnedProducerKey, this.injectedProducerKeyExpectedButUnavailable)
          : this._producerKeyObservation,
        resolveProtectionClaimSubject: () =>
          this.resolveProtectionClaimSubject(true),
        resolveEnforcementAvailability:
          this.injectedResolveEnforcementAvailability ??
          (() => this.resolveEnforcementAvailability()),
        resolveVaultProvisionClaimed: () => this.resolveVaultProvisionClaimed(),
        resolveTrustAnchor: this.resolveTrustAnchor,
        // Wire the shared registry so the SSE live-refresh stream is available and
        // its concurrency cap is enforced server-wide. The stream reuses `buildHome`
        // (no new data, no new green paths) on a cadence plus a heartbeat.
        streamRegistry: this.postureStreamRegistry,
        // S5-P: the exclusive-egress posture provider (fail-closed resolve lives
        // in the route layer; this passes the raw provider through so post-wiring
        // is observed lazily per request). Null until S5-6 attaches a producer.
        ...(this._exclusiveEgressPostureProvider
          ? { exclusiveEgressPosture: this._exclusiveEgressPostureProvider }
          : {}),
      };
    };
    const sovereigntyView = url.pathname === "/api/sovereignty";
    if (method === "GET" && (sovereigntyView || url.pathname === `${POSTURE_API_PREFIX}/home`)) {
      if (auditLog === null) {
        res.writeHead(503, {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
        });
        res.end(JSON.stringify(buildLockedAuditPostureUnavailableBody(originMachine)));
        return true;
      }
      if (sovereigntyView) {
        return respondWithBoundedDashboardRead({
          route: "sovereignty", req, res, operation: "get_sovereignty",
          readFlights: this.readFlightMap,
          produce: async () => {
            const home = await buildHome(await buildDeps());
            return { status: 200, body: buildSovereigntyView(home.castle_wall, this._sanctuaryConfig !== null) };
          },
        });
      }
      return respondWithBoundedDashboardRead({
        route: "posture_home",
        req,
        res,
        operation: "get_posture_home",
        readFlights: this.readFlightMap,
        originMachine,
        reconciliation: { arrivalSequence: auditLog.currentInMemorySequence(), reconcile: reconcilePostureHomeJoiner },
        produce: async () => {
          // Observe the budgeted ensureProducerKeyLoaded pair before withPostureProducerKeys in buildHome.
          const deps = await buildDeps();
          const home = await buildHome(deps);
          return {
            status: 200,
            body: home,
          };
        },
      });
    }
    if (method === "GET" && url.pathname === POSTURE_STREAM_PATH) {
      // Stream admission and disconnect cleanup precede the bounded key wait, including the first frame.
      return handlePostureRoute({ auditLog, originMachine, readFlightMap: this.readFlightMap, panelStore: this.panelStore,
        listAgents: () => this.v11Bindings?.hubService.listAgents() ?? [],
        streamRegistry: this.postureStreamRegistry, refreshStreamDeps: buildDeps,
        livenessSource: this.livenessSource(),
      }, req, res, url, method);
    }
    return handlePostureRoute(await withPostureProducerKeys(await buildDeps()), req, res, url, method);
  }

  /**
   * One-surface default-flip: the v1.1 concierge is the single default page at
   * `/`; the posture board is preserved at the `/posture` alias and is folded
   * INTO the concierge (the seal expands to full posture detail; a Posture entry
   * lives in the Verify group). Nothing is lost: every byte of posture evidence
   * is reachable from the one default surface.
   *
   * Operator directive (2026-06-30): "New design should be the default, but the
   * posture data should be incorporated into the new design somewhere. ONE
   * SURFACE." Before this change `/` served the SEPARATE `renderPostureHomeHTML`
   * shell while the concierge lived only at `/dashboard` and `/v1.1`, so there
   * were two surfaces and the new design was not the default. The fix flips `/`
   * to the concierge by NO LONGER owning `/` here; the bare-root request now
   * falls through to the v1.1 dispatch ladder (which already serves the
   * concierge at `/`). The posture board stays one click away at `/posture`.
   *
   * Auth contract (Delta Review A3 remediation), preserved for `/posture`: the
   * posture shell is a STATIC page that carries no posture data - it negotiates
   * its own auth client-side (loopback auto-auth or a pasted bearer) and fetches
   * `/api/posture/*` for every byte of evidence, and those JSON routes stay
   * behind `checkAuth`. So the `/posture` shell is served WITHOUT a server-side
   * auth gate, before the auth gate, exactly as before. The `/posture` HTML
   * branch was removed from {@link handlePostureRoute} accordingly (it would now
   * be unreachable); the data routes it owns are unchanged.
   *
   * Scope: this now matches ONLY the `/posture` alias (plus the v1.1 SPA aliases
   * `/dashboard`, `/v1.1`, which it falls through for). `/`, `/v1.0`,
   * `/fortress`, `/posture/agent/:id`, and every `/api/*` route (including the
   * approval channel and the posture JSON API) are untouched and keep their
   * existing handlers and auth gates.
   *
   * Surface scope: this standalone `DashboardApprovalChannel` owns live approval
   * decisions. The SEPARATE co-located `wrap` server (`dashboard/api.ts`, the
   * `sanctuary wrap` / "Protect" HTTP server) performs the SAME default-flip: `/`
   * serves the concierge, `/posture` serves the posture shell, `/api/posture/*`
   * stays behind read auth, and `/dashboard` + `/v1.1` remain v1.1 aliases.
   *
   * Returns true when it served the posture board shell; false to fall through
   * to the existing v1.1 / legacy dispatch ladder (which serves the concierge at
   * `/`).
   */
  private dispatchRootPosture(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    method: string,
  ): boolean {
    // The SPA view routes whose static shell fetches its data client-side from
    // checkAuth-gated JSON routes: the posture shell (`/posture`) and the v1.1
    // dashboard SPA aliases (`/dashboard`, `/v1.1`). NOTE (default-flip): `/` is
    // NO LONGER a posture-shell path - it falls through to the v1.1 concierge.
    const isRoot = url.pathname === "/";
    // default-flip: when v1.1 bindings are wired (the production standalone
    // dashboard ALWAYS wires them), `/` serves the v1.1 concierge - so `/`
    // falls through to the v1.1 dispatch ladder and is treated here ONLY for the
    // remote-login affordance below. When v1.1 bindings are ABSENT (a degenerate
    // bare DashboardApprovalChannel, e.g. an isolated unit-test rig), there is
    // no concierge to fall through to, so `/` keeps serving the posture board
    // shell as the honest fallback rather than 404ing.
    const isRootServedAsShell = isRoot && !this.v11Bindings;
    const isPostureShellPath =
      url.pathname === POSTURE_HOME_PATH || isRootServedAsShell;
    const isV11SpaAlias =
      url.pathname === "/dashboard" ||
      url.pathname === "/v1.1" ||
      url.pathname === "/v1.1/";
    if (method !== "GET" || (!isPostureShellPath && !isV11SpaAlias && !isRoot)) {
      return false;
    }

    // C1 remote login affordance: these shells are STATIC pages that fetch
    // `/api/posture/*` (and the v1.1 hub API) client-side for every byte of
    // data, and those JSON routes stay behind checkAuth.
    //
    // On a LOOPBACK bind the static shell is served tokenless BY DESIGN (the
    // `/` == `/posture` one-surface contract): a local operator either has
    // loopback auto-auth after a terminal unlock, or pastes a token into the
    // shell's own client-side flow, so `/` must keep serving the shell. That
    // local contract is left exactly as-is.
    //
    // On a REMOTE (non-loopback) bind there is NO loopback auto-auth, so an
    // unauthenticated browser's every data fetch 401s and the shell renders
    // empty with NO way to enter a token (the drill defect). So ONLY for a
    // remote binding, when an auth token is required AND this caller is not yet
    // authenticated, serve the login page (the SAME page `/v1.0` already serves
    // for its unauthenticated branch) so the operator gets a token box. This is
    // purely a presentation affordance: it adds NO new auth path and weakens
    // nothing - the data routes still require a valid token; this only OFFERS
    // the login box instead of a blank shell. An already-authenticated remote
    // caller (`isAuthenticated` true: bearer/session/cookie) falls through to
    // the shell.
    if (
      this.isRemoteBinding() &&
      this.credential &&
      !this.isAuthenticated(req, url)
    ) {
      this.serveLoginPage(res);
      return true;
    }

    // Authenticated (or no-auth) case: only the posture shell is owned here.
    // The v1.1 SPA aliases keep their existing v1.1 HTML handler - fall through
    // to dispatchV11 unchanged so authenticated `/dashboard` + `/v1.1` behavior
    // does not change.
    if (!isPostureShellPath) {
      return false;
    }
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-cache",
    });
    res.end(renderPostureHomeHTML());
    return true;
  }

  /**
   * Recognition panel (P5): count persisted Concordia-bridge commitments by
   * listing the reserved `_bridge` namespace. This is the "committed receipts"
   * count - a LOCAL storage read with NO Concordia process running and NO
   * external fetch. Returns `undefined` when no storage backend is wired so the
   * shaper takes its documented audit-event lower-bound fallback (returning `0`
   * would assert a fact - "zero bridge commitments" - that an un-wired store
   * cannot establish, suppressing the fallback). A list failure likewise
   * propagates so the route layer's try/catch degrades to the audit-event count
   * rather than fabricating a number.
   */
  private async countBridgeCommitments(): Promise<number | undefined> {
    if (!this.storage) return undefined;
    const entries = await this.storage.list("_bridge");
    return entries.length;
  }

  /**
   * Load + cache the read-side producer-key state for signature re-verification
   * (Slice R + Slice P). The key file is published by the daemon at
   * `<storage_path>/policy/egress/audit-producer.pub` and resolved through the
   * SAME single-source loader (`loadFortressProducerKey`) the consumer uses, so
   * the reader can never diverge onto a different path or basis.
   *
   * Caching rule:
   *   - `present`    → cached permanently (the pinned anchor is stable).
   *   - `absent`     → transient: leave `undefined` so a post-provision request
   *                    re-attempts the load (codex MEDIUM #4). Channel basis for
   *                    THIS request; the named observation remains `absent`.
   *   - `unreadable` → transient (re-checked next request) AND surfaced to the
   *                    readers as `producerKeyExpectedButUnavailable` so this
   *                    request fails honestly (degraded, never channel-green).
   * Never throws into the request path; never defaults the wall green.
   */
  private async ensureProducerKeyLoaded(): Promise<void> {
    // Already loaded a real key → stable, never re-read.
    if (this._producerKeyLoad?.status === "present") return;
    const storagePath = this._sanctuaryConfig?.storage_path;
    if (typeof storagePath !== "string" || storagePath.length === 0) {
      // No configured path proves nothing about a pinned key; only ENOENT can establish absence.
      this._producerKeyLoad = undefined;
      this._producerKeyObservation = "unknown";
      return;
    }
    let load: ProducerKeyLoad;
    try {
      load = await loadFortressProducerKey(
        storagePath,
        this.config.producer_key_load_options,
      );
    } catch {
      // Defensive: loadFortressProducerKey already converts I/O failures into a
      // status, but never let an unexpected throw reach the request path.
      load = { status: "unreadable", reason: "producer_key_load_threw" };
    }
    // Only `present` is a permanent cache (the `status === "present"` guard
    // above short-circuits future loads). `unreadable` is stored so THIS request
    // fails honestly, and `absent` is stored as undefined - both are re-evaluated
    // on the next request. The named observation retains absence separately from the key cache, so a post-provision write (or a fixed permission) is
    // always picked up.
    this._producerKeyLoad = load.status === "absent" ? undefined : load;
    this._producerKeyObservation = load.status;
  }

  /**
   * Does THIS fortress carry a wall claim that must NOT be rendered as
   * protection — either the current `not_yet_walled` claim, or a record that
   * exists and could not be read?
   *
   * ONE resolver, shared by the posture routes and the snapshot aggregator, so
   * the hero shield and the posture board can never disagree about the same
   * vault (AGENTS rule 5). Never throws: the reader collapses every read
   * failure to `absent`/`unreadable`.
   *
   * `unreadable` (a record exists at the claim's path and did not parse —
   * emptied, truncated, or holding a token this version does not recognize) is
   * grouped WITH `not-yet-walled`, never with `absent`: a marker that exists
   * but cannot be read is evidence of tampering or corruption, and collapsing
   * it into "no claim" is the exact fail-open Codex lens A round 2 found on
   * 2026-09-10 (an emptied marker read as green, identical otherwise-healthy
   * evidence that an intact `not_yet_walled` marker correctly capped). Only a
   * genuine ENOENT (`absent`: no marker was ever written, e.g. a fortress that
   * predates this claim entirely) keeps the legacy pass-through, so that
   * fortress's own arm_state still governs its color
   * (test/castle-wall/legacy-fortress-no-claim.test.ts).
   */
  private async resolveVaultProvisionClaimed(): Promise<boolean> {
    const storagePath = this._sanctuaryConfig?.storage_path;
    if (typeof storagePath !== "string" || storagePath.length === 0) return false;
    const claim = await readPersistedCastleWallProvision(storagePath);
    return claim.state !== "absent";
  }

  private async resolveEnforcementAvailability() {
    if ((this.config.enforcement_platform ?? platform)() !== "darwin") {
      return {
        status: "undetermined" as const,
        reason: "not_macos",
        observed_at: null,
        freshness_window_ms: DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS,
        active_connection_count: 0,
      };
    }
    const storagePath = this._sanctuaryConfig?.storage_path;
    if (typeof storagePath !== "string" || storagePath.length === 0) {
      return {
        status: "undetermined" as const,
        reason: "storage_path_unavailable",
        observed_at: null,
        freshness_window_ms: DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS,
        active_connection_count: 0,
      };
    }
    const socketPath = resolveCastleWallSocketPath({
      platform: "darwin",
      fortressPath: storagePath,
    }).path;
    try {
      return await queryMacOSEnforcementAvailability(socketPath);
    } catch (error) {
      return {
        status: "undetermined" as const,
        reason: `availability_query_failed:${
          error instanceof Error ? error.message : String(error)
        }`,
        observed_at: null,
        freshness_window_ms: DEFAULT_ENFORCEMENT_AVAILABILITY_FRESHNESS_MS,
        active_connection_count: 0,
      };
    }
  }

  private livenessSource() {
    const path = this._sanctuaryConfig?.storage_path ?? "";
    return surfaceSourceFor(this._sanctuaryConfig ?? this, path, livenessFortressId(path), productionHostClock);
  }

  /**
   * Unified Protect Slice 5 S5-P: bind (or detach with `null`) the
   * exclusive-egress posture provider. The provider is produced by the
   * root-supervised provisioning/boot flow (S5-6: the arming-wiring posture
   * producer, bound by dashboard-standalone on darwin) and resolves the
   * per-agent exclusive-egress posture objects + wall-level summary. While
   * detached (today: no fine-grained agent is provisioned anywhere), every
   * posture surface behaves exactly as before. Once attached, the wall
   * posture, the feature-health panel, the hero shield, /v1/status, and the
   * CLI all apply the ONE aggregate-green capping rule through the canonical
   * builders. Detaching reverts to the unwired behavior.
   */
  setExclusiveEgressPostureProvider(
    provider:
      | (() => Promise<ExclusiveEgressStatus | null> | ExclusiveEgressStatus | null)
      | null,
  ): void {
    this._exclusiveEgressPostureProvider = provider;
  }

  /**
   * Resolve the S5-P exclusive-egress posture provider FAIL-CLOSED: absent
   * provider -> null (no fine-grained agent; no cap); a provider that THROWS
   * -> `failedExclusiveEgressStatus` (caps green). Shared by every dashboard
   * consumer (posture routes deps, /v1/status, the hero-shield aggregator) so
   * all surfaces resolve identically and none can silently green through a
   * failed posture read.
   */
  private async resolveExclusiveEgressPosture(): Promise<ExclusiveEgressStatus | null> {
    const provider = this._exclusiveEgressPostureProvider;
    if (!provider) return null;
    try {
      return await provider();
    } catch (err) {
      return failedExclusiveEgressStatus(
        err instanceof Error ? err.message : String(err),
      );
    }
  }

  private async resolveProtectionClaimSubject(requireCurrentRead = false): Promise<string | null> {
    const storagePath = this._sanctuaryConfig?.storage_path;
    if (storagePath === undefined || storagePath.length === 0) return null;
    const fortressId =
      this.v11Bindings?.fortressId ?? fortressIdFromStoragePath(storagePath);
    const observation = await resolveProtectionSubjectFromFortressPath(storagePath, fortressId);
    // The posture panel must distinguish a failed read from a successfully observed absent binding.
    if (requireCurrentRead && ["unreadable", "malformed_json", "invalid_descriptor"].includes(observation.status)) {
      throw new Error("Protection subject observation unavailable");
    }
    return observation.subject;
  }

  /**
   * v0.10.2: enable (or disable) the loopback auto-auth fast path. See
   * {@link _autoAuthLocalhost} for the rationale and threat model. Callers
   * should gate this on both (a) the dashboard host being a loopback
   * interface and (b) the master-key unlock having succeeded against
   * on-disk state.
   */
  setAutoAuthLocalhost(enabled: boolean): void {
    this._autoAuthLocalhost = enabled;
    // v0.10.6: the dashboard HTML embeds a LOOPBACK_AUTH constant that mirrors
    // this flag so the client-side init gate knows not to redirect-loop when
    // sessionStorage is empty. Regenerate the HTML here because construction
    // happens before the caller decides whether to enable auto-auth.
    this.dashboardHTML = generateDashboardHTML({
      timeoutSeconds: this.config.timeout_seconds,
      serverVersion: PKG_VERSION,
      loopbackAutoAuth: this._autoAuthLocalhost,
    });
  }

  /**
   * v0.10.2: is this request from a loopback interface? We treat the
   * standard IPv4/IPv6 loopback addresses plus the IPv4-mapped IPv6 form
   * as loopback so LAN clients never accidentally hit the unauthenticated
   * fast path even on hosts where the HTTP server binds 0.0.0.0.
   */
  private isLoopbackRequest(req: IncomingMessage): boolean {
    const addr = this.getRemoteAddr(req);
    return addr === "127.0.0.1" || addr === "::1" || addr === "localhost";
  }

  /**
   * C1: is this dashboard binding to a non-loopback interface?
   */
  private isRemoteBinding(): boolean {
    // Must match isRemoteDashboardBinding in ../dashboard/remote-binding.ts;
    // the single-tenant and multi-tenant bind guards share that helper.
    return isRemoteDashboardBinding(this.config.host);
  }

  /**
   * Slice 2 (single-owner): set true when `start()` was asked to treat
   * EADDRINUSE as a benign "another owner holds the port" outcome and the
   * bind failed with EADDRINUSE. The supervised boot path checks this and
   * exits 0 (only KeepAlive SuccessfulExit=false suppresses a restart;
   * unconditional KeepAlive=true restarts even a successful exit). Never set on the interactive path,
   * which keeps the loud operator message and a real reject/throw.
   */
  private _addrInUse = false;

  /** Slice 2: did the last `start()` lose the single-owner race (EADDRINUSE)? */
  addrInUse(): boolean {
    return this._addrInUse;
  }

  /**
   * Start the HTTP(S) server for the dashboard.
   *
   * @param opts.exitCleanOnAddrInUse Slice 2 single-owner guard. When true
   *   (the supervised LaunchAgent path), an EADDRINUSE bind failure RESOLVES
   *   cleanly and sets {@link addrInUse} instead of rejecting, so the caller
   *   can exit 0; only KeepAlive SuccessfulExit=false suppresses restarts. When
   *   false/omitted (interactive `sanctuary dashboard`), EADDRINUSE still
   *   prints the loud operator banner and rejects.
   * @param opts.silentAddrInUse F5 (2026-09-24): when true, suppresses the
   *   "standing down (single-owner)" stderr line this same EADDRINUSE branch
   *   would otherwise print alongside `exitCleanOnAddrInUse`. Only a caller
   *   that does NOT actually stand down (it keeps running with a different
   *   approval channel, rather than exiting) should pass this, so it prints
   *   its own accurate message instead. Ignored when `exitCleanOnAddrInUse`
   *   is false/omitted. Never passed by the supervised LaunchAgent path
   *   (dashboard-standalone.ts): that path's message is unchanged.
   */
  async start(opts?: {
    exitCleanOnAddrInUse?: boolean;
    silentAddrInUse?: boolean;
  }): Promise<void> {
    if (this.startPromise) return this.startPromise;
    if (this.httpServer) return;
    // Prime the shared observation without waiting so the first panel can use a completed startup query.
    this.resolveTrustAnchor();
    this._addrInUse = false;
    this.startPromise = this.startHttpServer(opts);
    try {
      await this.startPromise;
    } finally {
      this.startPromise = null;
    }
  }

  private async startHttpServer(opts?: {
    exitCleanOnAddrInUse?: boolean;
    silentAddrInUse?: boolean;
  }): Promise<void> {
    // C1: enforce TLS for non-loopback bindings. Plaintext approve/deny
    // over the wire is a credential-theft vector. The operator can opt
    // out via allow_plaintext_remote for tailnet/VPN environments where
    // the network layer already encrypts.
    if (this.isRemoteBinding() && !this.useTLS && !this.config.allow_plaintext_remote) {
      throw new Error(
        `Sanctuary Dashboard: refusing to start on non-loopback interface ` +
        `${this.config.host} without TLS.\n\n` +
        `  Approve/deny decisions over plaintext HTTP expose the auth token\n` +
        `  and operator decisions to network observers.\n\n` +
        `  Options:\n` +
        `    1. Configure TLS: set dashboard.tls.cert_path + dashboard.tls.key_path\n` +
        `       (for Tailscale: tailscale cert <hostname>)\n` +
        `    2. Set dashboard.allow_plaintext_remote: true if the network\n` +
        `       layer already encrypts (e.g. Tailscale, WireGuard)\n` +
        `    3. Bind to 127.0.0.1 (localhost only)\n`
      );
    }

    // C1: enforce auth token for non-loopback bindings. Without a token,
    // anyone who can reach the interface can approve/deny agent operations.
    if (this.isRemoteBinding() && !this.credential) {
      this.credential = OperatorCredential.from(randomBytes(32).toString("hex"));
      process.stderr.write(
        `\n  C1: Non-loopback binding requires authentication.\n` +
        `  Auto-generated auth token (use this to connect from remote machines).\n\n`
      );
    }

    const handler = (req: IncomingMessage, res: ServerResponse) => this.handleRequest(req, res);

    let server;
    if (this.useTLS && this.config.tls) {
      const tlsOpts = {
        cert: await readFile(this.config.tls.cert_path),
        key: await readFile(this.config.tls.key_path),
      };
      server = createHttpsServer(tlsOpts, handler);
    } else {
      server = createHttpServer(handler);
    }
    this.httpServer = server;

    return new Promise((resolve, reject) => {

      const protocol = this.useTLS ? "https" : "http";
      const baseUrl = `${protocol}://${this.config.host}:${this.config.port}`;
      const onStartupError = (err: NodeJS.ErrnoException) => {
        void cleanupFailedHttpServer(server).finally(() => {
          if (this.httpServer === server) this.httpServer = null;
          if (err.code === "EADDRINUSE") {
            const port = this.config.port;
            // Slice 2 single-owner: on the supervised path, another owner already
            // holds the port (the LaunchAgent process, or a prior in-app spawn).
            // This is NOT a crash; resolve cleanly so the boot path can exit 0
            // and KeepAlive SuccessfulExit=false suppresses restart (unconditional
            // KeepAlive=true still restarts). At most one listener survives; EADDRINUSE
            // loses, quietly.
            if (opts?.exitCleanOnAddrInUse) {
              this._addrInUse = true;
              if (!opts?.silentAddrInUse) {
                process.stderr.write(
                  `\n  Sanctuary Dashboard: port ${port} already owned by another ` +
                    `instance; standing down (single-owner).\n\n`,
                );
              }
              resolve();
              return;
            }
            process.stderr.write(
              `\n  ╔══════════════════════════════════════════════════════════════╗\n` +
              `  ║  Port ${port} is already in use.                              ║\n` +
              `  ║                                                              ║\n` +
              `  ║  Another Sanctuary Dashboard may still be running.           ║\n` +
              `  ║  To fix: lsof -ti:${port} | xargs kill                        ║\n` +
              `  ║  Then restart the dashboard.                                 ║\n` +
              `  ╚══════════════════════════════════════════════════════════════╝\n\n`
            );
          }
          reject(err);
        });
      };
      server.once("error", onStartupError);

      server.listen(this.config.port, this.config.host, () => {
        server.off("error", onStartupError);
        attachPostListenHttpServerErrorLogger(
          server,
          "Sanctuary Principal Dashboard HTTP server",
        );
        // Generate a pre-authenticated one-click URL
        const sessionUrl = this.credential ? this.createSessionUrl() : baseUrl;

        // Print dashboard URL
        // Must match DASHBOARD_URL_LINE and DASHBOARD_TOKEN_HINT_CHARS in server/test/demo/seed-fortress.test.ts:
        // the URL line, then one hint line showing the token's first and last four characters.
        process.stderr.write(
          `\n  Sanctuary Principal Dashboard: ${baseUrl}\n`
        );
        const hint = this.config.service_mode ? undefined : this.credential?.hint();
        if (hint !== undefined) {
          process.stderr.write(
            `  Auth token: ${hint}\n`
          );
        }
        process.stderr.write(`\n`);

        // Auto-open in default browser (default: true for localhost)
        // Skip in test environments to avoid spawning browsers during CI/test runs
        const isTest = !!(process.env.VITEST || process.env.NODE_ENV === "test" || process.env.CI);
        const isLocalhost = this.config.host === "127.0.0.1" || this.config.host === "localhost" || this.config.host === "::1";
        const shouldAutoOpen = !isTest && (this.config.auto_open ?? isLocalhost);
        if (shouldAutoOpen) {
          this.openInBrowser(sessionUrl);
        }

        resolve();
      });
    });
  }

  /** Stop the HTTP server and settle the channel's recurring work. */
  async stop(): Promise<void> {
    if (this.stopPromise) return this.stopPromise;
    const closed = this.stopHttpServer();
    const quiesced = Promise.resolve();
    this.stopPromise = (async () => {
      try { await closed; } finally {
        await quiesced;
      }
    })();
    try {
      await this.stopPromise;
    } finally {
      this.stopPromise = null;
    }
  }

  private async stopHttpServer(): Promise<void> {
    // Shutdown denies pending requests and closes streams without a resolution frame; only human/timeout closes emit one.
    for (const [, pending] of this.pending) {
      clearTimeout(pending.timer);
      const decided_at = new Date().toISOString();
      this.rememberClosedApproval(pending.id, "deny", "shutdown", decided_at);
      pending.resolve({
        decision: "deny",
        decided_at,
        decided_by: "auto",
      });
    }
    this.pending.clear();

    // Close SSE connections
    for (const client of this.sseClients.keys()) {
      client.end();
    }
    this.sseClients.clear();
    for (const client of this.dashboardStreamClients.keys()) {
      client.end();
    }
    this.dashboardStreamClients.clear();

    // SEC-012: Clean up session state
    this.sessions.clear();
    if (this.sessionCleanupTimer) {
      clearInterval(this.sessionCleanupTimer);
      this.sessionCleanupTimer = null;
    }

    // Clean up rate limit tracking
    this.rateLimits.clear();

    // Close HTTP server
    if (this.httpServer) {
      const server = this.httpServer;
      this.httpServer = null;
      await closeHttpServer(server, {
        label: "Sanctuary Principal Dashboard HTTP server",
        graceMs:
          this.config.shutdown_grace_ms ?? DEFAULT_HTTP_SHUTDOWN_GRACE_MS,
      });
    }
  }

  /**
   * Request approval from the human via the dashboard.
   * Blocks until the human approves/denies or timeout occurs.
   */
  async requestApproval(request: ApprovalRequest): Promise<ApprovalResponse> {
    const id = randomBytes(8).toString("hex");

    // Also write to stderr as a fallback notification
    process.stderr.write(
      `[Sanctuary] Approval required: ${request.operation} (Tier ${request.tier}) - open dashboard to respond\n`
    );

    return new Promise<ApprovalResponse>((resolve) => {
      // Stamp before scheduling so timer delivery cannot precede the published deadline.
      const createdMs = Date.now();
      const created_at = new Date(createdMs).toISOString();
      const timer = setTimeout(() => this.expireApproval(id), this.config.timeout_seconds * 1000);
      // Store the pending request
      const pending: PendingRequest = {
        id,
        request,
        resolve,
        timer,
        created_at,
        expires_at: new Date(createdMs + this.config.timeout_seconds * 1000).toISOString(),
      };
      this.pending.set(id, pending);

      // Broadcast to all connected dashboards
      this.broadcastSSE("pending-request", {
        request_id: id,
        operation: request.operation,
        tier: request.tier,
        reason: request.reason,
        context: request.context,
        timestamp: request.timestamp,
      });
    });
  }

  // Weak ownership follows pending request lifetime; completed holds do not retain request content.
  private readonly auditedRequests = new WeakSet<ApprovalRequest>();
  private readonly decisionAudit = new DecisionAudit();

  private async recordOwnedApproval(id: string, decision: "approve" | "deny", by: ApprovalResponse["decided_by"],
    recording?: (value: "recorded" | "pending" | "failed", attempt: string) => void,
  ): Promise<boolean> {
    const pending = this.pending.get(id);
    if (!pending) return false;
    const auditId = pending.request.approval_audit_id!;
    const response: ApprovalResponse = { decision, decided_by: by, decided_at: new Date().toISOString() };
    // Must match decision details in principal-policy/gate.ts and enqueueAuditedTier1 in hub/hub-service.ts.
    const write = (attempt: string) => this.auditLog!.appendCritical({ layer: "l2", operation: `gate_${decision}:${pending.request.operation}`,
      identity_id: "system", result: decision === "approve" ? "success" : "failure",
      details: { tier: pending.request.tier, decided_by: by, approval_audit_id: auditId,
        // Must match observationFromEntry in sentinel/sentinels/suspicious-tool-call-detector.ts: an operator's form is not a tool call.
        decision_source: "hub", decision_attempt_id: attempt } });
    const effect = async () => {
      // A timeout or another surface may have settled the hold while consent was recording.
      if (this.pending.get(id) !== pending) return false;
      clearTimeout(pending.timer);
      this.pending.delete(id);
      this.rememberClosedApproval(id, decision, by === "timeout" ? "timeout" : "human", response.decided_at);
      this.broadcastSSE("request-resolved", { request_id: id, decision, decided_by: by });
      pending.resolve(response);
      return true;
    };
    // Recording may outlast the hold, and its timer callback may be late: consent ends at the published deadline either way.
    const withinHold = () => Date.now() < (parseIsoInstantWithOffset(pending.expires_at) ?? 0);
    const service = this.v11Bindings?.hubService;
    const action = decision === "deny" ? "deny" : "other";
    try {
      if (service) return (await service.runOwnedDecision(auditId, action, write, effect, recording, withinHold)).value;
      if (decision === "deny") this.decisionAudit.refuse(auditId);
      const attempt = randomUUID();
      return (await this.decisionAudit.run(action, () => write(attempt), effect, { id: auditId, recording: value => recording?.(value, attempt), current: withinHold,
        notApplied: () => this.auditLog!.append("l2", "approval_not_applied", "system", { approval_audit_id: auditId, decision_attempt_id: attempt }),
      })).value;
    } catch (error) {
      // An approval that came too late also ends the hold: its caller gets the timeout refusal now, not when the timer arrives.
      if (decision === "approve" && this.pending.get(id) === pending && !withinHold()) this.expireApproval(id);
      throw error;
    }
  }

  // ── Authentication ──────────────────────────────────────────────────

  private denyAuth(res: ServerResponse): false {
    res.writeHead(401, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ error: "unauthorized" }));
    return false;
  }

  /** True only when the request's Authorization header carries the configured operator bearer. */
  private hasOperatorBearer(req: IncomingMessage): boolean {
    const authHeader = req.headers.authorization;
    const parts = authHeader?.split(" ");
    return (
      !!this.credential &&
      parts?.length === 2 &&
      parts[0] === "Bearer" &&
      this.credential.matches(parts[1]!)
    );
  }

  /**
   * Classify dashboard authentication without writing a response.
   *
   * The split matters for snapshot routes: ambient liveness stays open to
   * loopback position, while operator-only approval rows require the bearer or a
   * session/cookie minted from it.
   */
  private resolveAuthAdmission(
    req: IncomingMessage,
    url: URL,
    opts?: {
      requireToken?: boolean;
      allowSession?: boolean;
      denyLoopbackAutoAuth?: boolean;
    },
  ): DashboardAuthAdmission | null {
    const hasValidBearer = this.hasOperatorBearer(req);

    if (opts?.requireToken) {
      return hasValidBearer ? "operator_credential" : null;
    }

    if (!this.credential) return "auth_disabled"; // Auth disabled for non-strict routes.

    // Check operator-derived credentials before loopback position so a valid
    // bearer/session on localhost keeps the full operator document.
    if (hasValidBearer) {
      return "operator_credential";
    }

    // SEC-012: Check ?session= query parameter for short-lived session tokens.
    // This replaces the old ?token= query parameter that exposed the long-lived
    // token, but only safe read/SSE routes opt into this branch.
    if (opts?.allowSession) {
      const sessionId = url.searchParams.get("session");
      if (sessionId && this.validateSession(sessionId)) {
        return "operator_credential";
      }

      // Check sanctuary_session cookie (set by login page flow)
      const cookieSession = this.parseCookie(req, "sanctuary_session");
      if (cookieSession && this.validateSession(cookieSession)) {
        return "operator_credential";
      }
    }

    // v0.10.2: loopback auto-auth - see _autoAuthLocalhost comment. Strict
    // routes return above before this shortcut, so loopback can never release
    // a Tier-1 decision or mutate operator state by network position alone.
    // The OPERATOR-ONLY read routes opt out via `denyLoopbackAutoAuth`
    // (decision 2: the retired wrap surface's tokenless fail-open reads do NOT
    // carry over), and fall through to the operator-derived credential checks
    // below.
    if (
      !opts?.denyLoopbackAutoAuth &&
      this._autoAuthLocalhost &&
      this.isLoopbackRequest(req)
    ) {
      return "loopback_position";
    }

    // SEC-012: Long-lived token in ?token= query parameter is explicitly REJECTED.
    // This was the vulnerability - tokens in URLs leak to logs, history, and Referer headers.

    // For GET / requests from browsers, serve login page instead of JSON 401
    // (checked in handleRequest before checkAuth is called for this path)
    return null;
  }

  /**
   * Verify dashboard authentication.
   *
   * SEC-012: The long-lived auth token is ONLY accepted via the Authorization
   * header - never in URL query strings. For SSE and page loads that cannot
   * set headers, a short-lived session token (obtained via POST /auth/session)
   * is accepted via ?session= query parameter only when the caller explicitly
   * opts into session auth.
   *
   * `requireToken` is the Tier-1/state-mutation chokepoint: it fails closed
   * when no token is configured and accepts only a valid operator bearer. It
   * never accepts loopback auto-auth, ?session=, or sanctuary_session cookies.
   *
   * `denyLoopbackAutoAuth` is the weaker sibling used by the OPERATOR-ONLY
   * read routes (see {@link isOperatorOnlyReadRoute}): every operator-derived
   * credential still passes (bearer, ?session=, cookie), but loopback network
   * position alone does not.
   *
   * Returns true if auth passes, false if blocked (response already sent).
   */
  private checkAuth(
    req: IncomingMessage,
    url: URL,
    res: ServerResponse,
    opts?: {
      requireToken?: boolean;
      allowSession?: boolean;
      denyLoopbackAutoAuth?: boolean;
    },
  ): boolean {
    return this.resolveAuthAdmission(req, url, opts) !== null || this.denyAuth(res);
  }

  /**
   * Check if a request is authenticated WITHOUT sending a response.
   * Used to decide between login page vs dashboard for GET /.
   */
  private isAuthenticated(req: IncomingMessage, url: URL): boolean {
    if (!this.credential) return true;

    // v0.10.2: loopback auto-auth mirrors checkAuth so GET / serves the
    // dashboard HTML instead of the login page for localhost callers.
    if (this._autoAuthLocalhost && this.isLoopbackRequest(req)) {
      return true;
    }

    const authHeader = req.headers.authorization;
    if (authHeader) {
      const parts = authHeader.split(" ");
      if (
        parts.length === 2 &&
        parts[0] === "Bearer" &&
        this.credential.matches(parts[1]!)
      ) {
        return true;
      }
    }

    const sessionId = url.searchParams.get("session");
    if (sessionId && this.validateSession(sessionId)) return true;

    const cookieSession = this.parseCookie(req, "sanctuary_session");
    if (cookieSession && this.validateSession(cookieSession)) return true;

    return false;
  }

  /**
   * Parse a specific cookie value from the request.
   */
  private parseCookie(req: IncomingMessage, name: string): string | null {
    const header = req.headers.cookie;
    if (!header) return null;
    for (const part of header.split(";")) {
      const [key, ...rest] = part.split("=");
      if (key?.trim() === name) {
        return rest.join("=").trim();
      }
    }
    return null;
  }

  // ── Session Management (SEC-012) ──────────────────────────────────

  /**
   * Create a short-lived session by exchanging the long-lived auth token
   * (provided in the Authorization header) for a session ID.
   */
  private createSession(): string {
    // Enforce max sessions to prevent memory exhaustion
    if (this.sessions.size >= MAX_SESSIONS) {
      this.cleanupSessions();
      // If still at limit after cleanup, evict the oldest session
      if (this.sessions.size >= MAX_SESSIONS) {
        const oldest = [...this.sessions.entries()].sort(
          (a, b) => a[1].created_at - b[1].created_at
        )[0];
        if (oldest) this.sessions.delete(oldest[0]);
      }
    }

    const id = randomBytes(32).toString("hex");
    const now = Date.now();
    this.sessions.set(id, {
      id,
      created_at: now,
      expires_at: now + this.sessionTTLMs,
    });
    return id;
  }

  /**
   * Validate a session ID - must exist and not be expired.
   */
  private validateSession(sessionId: string): boolean {
    const session = this.sessions.get(sessionId);
    if (!session) return false;
    if (Date.now() > session.expires_at) {
      this.sessions.delete(sessionId);
      return false;
    }
    return true;
  }

  /**
   * Remove all expired sessions.
   */
  private cleanupSessions(): void {
    const now = Date.now();
    for (const [id, session] of this.sessions) {
      if (now > session.expires_at) {
        this.sessions.delete(id);
      }
    }
  }

  // ── Rate Limiting ─────────────────────────────────────────────────

  /**
   * Get the remote address from a request, normalizing IPv6-mapped IPv4.
   */
  private getRemoteAddr(req: IncomingMessage): string {
    const addr = req.socket.remoteAddress ?? "unknown";
    // Normalize ::ffff:127.0.0.1 → 127.0.0.1
    return addr.startsWith("::ffff:") ? addr.slice(7) : addr;
  }

  /**
   * Federation P1 DoS hardening: derive the rate-limit MAP KEY for an address.
   * For the federation peer class we aggregate IPv6 addresses to their /64
   * prefix, so an attacker who rotates source addresses within a single /64
   * (the smallest routable IPv6 allocation, trivially obtained) shares ONE
   * bucket instead of getting a fresh budget per address. IPv4 and non-IPv6
   * literals are keyed verbatim (no /64 concept). The dashboard/browser classes
   * keep per-exact-address keying (a NAT'd office should not share a browser
   * bucket).
   */
  private rateLimitKey(addr: string, aggregateIpv6: boolean): string {
    if (!aggregateIpv6) return addr;
    return ipv6Slash64Prefix(addr) ?? addr;
  }

  /**
   * v1.3.0 (XXXXX): loopback addresses are exempt from rate limiting.
   * The operator's local browser, autonomous tooling, and drill-via-curl
   * flows should never be locked out of their own dashboard.
   */
  private isLoopbackAddr(addr: string): boolean {
    return addr === "127.0.0.1" || addr === "::1";
  }

  /**
   * Per-class rate-limit policy. The dashboard/browser classes exempt loopback
   * (operator-local requests must never 429) and key per exact address. The
   * federation peer class does NEITHER: it must throttle loopback (a tunneled
   * remote peer can present as loopback) and aggregates IPv6 to /64 (DoS
   * hardening). Centralized so the policy difference is in one place.
   */
  private rateLimitPolicy(type: RateLimitClass): {
    limit: number;
    exemptLoopback: boolean;
    aggregateIpv6: boolean;
  } {
    switch (type) {
      case "decisions":
        return { limit: RATE_LIMIT_DECISIONS, exemptLoopback: true, aggregateIpv6: false };
      case "federation_peer":
        return {
          limit: RATE_LIMIT_FEDERATION_PEER,
          exemptLoopback: false,
          aggregateIpv6: true,
        };
      case "general":
      default:
        return { limit: RATE_LIMIT_GENERAL, exemptLoopback: true, aggregateIpv6: false };
    }
  }

  /**
   * Check rate limit for a request. Returns true if allowed, false if rate-limited.
   * When rate-limited, sends a 429 response.
   *
   * v1.3.0 (XXXXX): the dashboard/browser classes ("general"/"decisions") exempt
   * loopback (operator-local requests: browser polling, autonomous tooling,
   * drill-via-curl) must never 429. Federation P1: the "federation_peer" class
   * does NOT exempt loopback and aggregates IPv6 to /64 (see rateLimitPolicy).
   *
   * NO-ORACLE (Federation P1 §2/§3): the 429 fires identically for every caller
   * regardless of federation membership/enabled-state. It runs BEFORE any
   * federation-state check, so it leaks only "you are being throttled". The body
   * carries NO federation-state detail and the Retry-After is derived purely from
   * the FIXED window bucket (oldest timestamp + window), never from any internal
   * federation state, so it is not a timing oracle.
   */
  private checkRateLimit(
    req: IncomingMessage,
    res: ServerResponse,
    type: RateLimitClass
  ): boolean {
    const { limit, exemptLoopback, aggregateIpv6 } = this.rateLimitPolicy(type);
    const addr = this.getRemoteAddr(req);

    // Loopback exemption is per-class: dashboard/browser classes keep it; the
    // federation peer class drops it (a tunneled remote peer can present as
    // loopback, and the exemption is itself a probing asymmetry).
    if (exemptLoopback && this.isLoopbackAddr(addr)) return true;

    const key = this.rateLimitKey(addr, aggregateIpv6);
    const now = Date.now();
    const windowStart = now - RATE_LIMIT_WINDOW_MS;

    // Get or create entry for this key
    let entry = this.rateLimits.get(key);
    if (!entry) {
      // Cap the tracking map to prevent memory exhaustion
      if (this.rateLimits.size >= MAX_RATE_LIMIT_ENTRIES) {
        this.pruneRateLimits(now);
      }
      entry = { general: [], decisions: [], federation_peer: [] };
      this.rateLimits.set(key, entry);
    }

    // Prune old timestamps from the window
    entry.general = entry.general.filter(t => t > windowStart);
    entry.decisions = entry.decisions.filter(t => t > windowStart);
    entry.federation_peer = entry.federation_peer.filter(t => t > windowStart);

    const timestamps = entry[type];

    if (timestamps.length >= limit) {
      const retryAfter = Math.ceil((timestamps[0]! + RATE_LIMIT_WINDOW_MS - now) / 1000);
      res.writeHead(429, {
        "Content-Type": "application/json",
        "Retry-After": String(Math.max(1, retryAfter)),
      });
      res.end(JSON.stringify({
        error: "Rate limit exceeded",
        retry_after_seconds: Math.max(1, retryAfter),
      }));
      return false;
    }

    timestamps.push(now);
    return true;
  }

  /**
   * Remove stale entries from the rate limit map.
   */
  private pruneRateLimits(now: number): void {
    const windowStart = now - RATE_LIMIT_WINDOW_MS;
    for (const [addr, entry] of this.rateLimits) {
      const hasRecent =
        entry.general.some(t => t > windowStart) ||
        entry.decisions.some(t => t > windowStart) ||
        entry.federation_peer.some(t => t > windowStart);
      if (!hasRecent) {
        this.rateLimits.delete(addr);
      }
    }
  }

  // ── HTTP Request Handler ────────────────────────────────────────────

  private handleRequest(req: IncomingMessage, res: ServerResponse): void {
    const url = new URL(req.url ?? "/", `http://${req.headers.host ?? "localhost"}`);
    const method = req.method ?? "GET";

    // CORS headers - restrict to same-origin; the dashboard is served by this server.
    // CORS: reflect ONLY the exact same-origin (the dashboard serves its own
    // UI). Cross-origin reflection for the remote fleet-switcher health probe
    // is scoped to the UNAUTHENTICATED /api/health handler ONLY, which sets its
    // own Access-Control-Allow-Origin (and never Access-Control-Allow-Credentials).
    // SECURITY: no authenticated/protected route must ever carry cross-origin
    // reflection. The earlier remote-bind same-port reflection lived in this
    // prelude and therefore leaked onto every downstream route (protected reads,
    // mutating POSTs, approval decisions) on a remote bind; it has been removed.
    // Without Access-Control-Allow-Credentials this was not a credentialed-read
    // takeover, but route-wide reflection is exactly the latent hole that turns
    // into one the day a credentials header is added. Health-only is the contract.
    const origin = req.headers.origin;
    const protocol = this.useTLS ? "https" : "http";
    const selfOrigin = `${protocol}://${this.config.host}:${this.config.port}`;
    if (origin === selfOrigin) {
      res.setHeader("Access-Control-Allow-Origin", origin);
    }
    // When no origin header (same-origin requests), no CORS header needed
    res.setHeader("Access-Control-Allow-Methods", "GET, POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "Content-Type, Authorization");

    if (method === "OPTIONS") {
      res.writeHead(204);
      res.end();
      return;
    }

    this.continueHandleRequest(req, res, url, method, origin, selfOrigin);
  }

  /**
   * v1.3 WP-V1.3-5 Pi-1: post-honeypot-trap request continuation. The
   * front-of-dispatch trap-trigger hook may short-circuit a request;
   * when it does not, this method runs the original dispatch ladder.
   * Pulled out as a helper so the trap-hook + non-trap paths share
   * one code path through every downstream dispatcher.
   */
  private continueHandleRequest(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    method: string,
    _origin: string | undefined,
    _selfOrigin: string,
  ): void {
    // A presented service credential must verify before ambient loopback reads; tokenless reads retain the interactive contract.
    if (this.config.service_mode && req.headers.authorization !== undefined && url.pathname.startsWith("/api/") && url.pathname !== "/api/health" && !this.hasOperatorBearer(req)) {
      this.denyAuth(res);
      return;
    }

    // One-surface root-flip: the posture board is the default page at `/` AND
    // its `/posture` alias. Intercepted here, BEFORE the v1.1 SPA dispatch and
    // the legacy route table, so `/posture` serves the one unauthenticated
    // static posture shell under the same auth contract (its data fetches stay
    // behind checkAuth). NOTE (default-flip 2026-06-30): `/` is NO LONGER served
    // here - it falls through to the v1.1 concierge below (the single default
    // surface). `dispatchRootPosture` still owns `/` ONLY for the remote-login
    // affordance (a remote unauthenticated browser gets a token box). Matches
    // `/posture` for the shell; `/dashboard`, `/v1.0`, `/v1.1`, `/fortress`,
    // `/posture/agent/:id`, and every `/api/*` route fall through untouched.
    if (this.dispatchRootPosture(req, res, url, method)) return;

    // v1.3 WP-V1.3-10 Upsilon-1: cross-harness approval inbox routes at
    // `/api/approval-inbox/*`. Mounted additively in front of the v1.1
    // hub + legacy v1.0 surfaces; legacy `/api/approvals/:id/...` paths
    // stay live for the v1.0 dashboard.
    if (
      this.approvalAggregator &&
      url.pathname.startsWith(APPROVAL_INBOX_API_PREFIX)
    ) {
      this.dispatchApprovalInbox(req, res)
        .then((handled) => {
          if (handled) return;
          this.handleLegacyRequest(req, res, url, method);
        })
        .catch(() => {
          if (!res.headersSent) {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Internal server error" }));
          }
        });
      return;
    }

    if (
      this.unifiedInboxBridge &&
      (url.pathname.startsWith(UNIFIED_INBOX_API_PREFIX) ||
        url.pathname.startsWith(UNIFIED_INBOX_RETENTION_API_PREFIX))
    ) {
      this.dispatchUnifiedInbox(req, res)
        .then((handled) => {
          if (handled) return;
          this.handleLegacyRequest(req, res, url, method);
        })
        .catch(() => {
          if (!res.headersSent) {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Internal server error" }));
          }
        });
      return;
    }

    // HABEAS PORT: distress inbox surface at `/api/distress/*`. Read-only
    // against the operator-readable inbox the local listener populates.
    if (
      this.distressInbox &&
      url.pathname.startsWith(DISTRESS_API_PREFIX)
    ) {
      this.dispatchDistress(req, res)
        .then((handled) => {
          if (handled) return;
          this.handleLegacyRequest(req, res, url, method);
        })
        .catch(() => {
          if (!res.headersSent) {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Internal server error" }));
          }
        });
      return;
    }

    // v1.1.1 hotfix: try v1.1 dispatch first. dispatchV11 returns true when
    // the request matched a v1.1 route (dashboard HTML at /v1.1, hub API
    // at /api/hub/*). When false, fall through to the legacy route table below
    // so v1.0 surfaces stay live; `/` was already handled by the posture shell.
    if (this.v11Bindings) {
      this.dispatchV11(req, res, url, method)
        .then((handled) => {
          if (handled) return;
          this.handleLegacyRequest(req, res, url, method);
        })
        .catch(() => {
          if (!res.headersSent) {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Internal server error" }));
          }
        });
      return;
    }

    this.handleLegacyRequest(req, res, url, method);
  }

  private handleLegacyRequest(
    req: IncomingMessage,
    res: ServerResponse,
    url: URL,
    method: string,
  ): void {
    // v1.3.0 (XXXXX): /api/health is exempt from auth AND rate limiting.
    // Health checks must always respond so the multi-aggregator health probe
    // pattern (multi-server.ts) and external monitoring work reliably.
    //
    // SECURITY (Delta Review A3 remediation): this probe is UNAUTHENTICATED and
    // unthrottled, so it stays a cheap O(1) liveness answer and MUST NOT carry
    // the evidence-based Castle Wall posture. A prior revision attached the full
    // arm-state object (origin/operator id, verdict counts, enforcement
    // timestamps) here and ran an unbounded audit-log scan + per-entry Ed25519
    // re-verify on every call - that both leaked the detailed posture to any
    // anonymous caller and gave an unauthenticated DoS amplifier. The honest
    // arm-state lives ONLY behind auth: `/api/posture/castle-wall` (checkAuth;
    // the native app reaches it via loopback auto-auth) and the `/v1/status`
    // document (the v1 SESSION_TOKEN ceremony). The native badge sources its
    // arm-state from `/api/posture/castle-wall`, never from this probe. The
    // `{ ok, mode }` shape is the only contract the CLI health probe + external
    // monitors key on.
    if (method === "GET" && url.pathname === "/api/health") {
      // C1 cross-host fleet probe: the `/fleet` switcher is served by ONE host
      // and health-probes the others with `fetch(<remote>/api/health)`. The
      // browser's same-origin policy blocks the response body unless the remote
      // sends `Access-Control-Allow-Origin`, so without this header a reachable
      // remote shows offline (red dot) in the switcher.
      //
      // SCOPE (security): this permissive ACAO is added ONLY to this endpoint,
      // which is the UNAUTHENTICATED, O(1) liveness probe - it returns only
      // `{ ok, mode, instance, since }` (no secrets, no posture, no auth state),
      // so a cross-origin reader learns nothing it could not learn by connecting
      // directly. We reflect the request Origin (falling back to `*`) but NEVER
      // set `Access-Control-Allow-Credentials` here, so no cookie/bearer is ever
      // sent or honored cross-origin (the reflected-origin + credentials combo
      // is the CORS account-takeover pattern, and it is deliberately avoided).
      // No authenticated/protected route carries cross-origin reflection; they
      // keep the same-origin/same-port contract set in handleRequest().
      const healthHeaders: Record<string, string> = {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "Access-Control-Allow-Origin": req.headers.origin ?? "*",
      };
      res.writeHead(200, healthHeaders);
      // brief D3: `{ ok, mode }` plus the opaque per-process `instance` +
      // `since` restart-detection signal. NO `ready`/`supervisor` here -
      // those would be a co-resident-agent oracle on this unauthenticated
      // probe (brief HIGH-1) and live ONLY on the auth-gated /api/readiness.
      res.end(
        JSON.stringify({
          ok: true,
          mode: "principal-policy",
          instance: getProcessInstance(),
          since: getProcessSince(),
        }),
      );
      return;
    }

    // ── Mobile companion (PWA) — dashboard-fold PR-3 (ratified decision 7) ──
    // Served TOKENLESS before the auth gate, exactly like the concierge SPA
    // and like the wrap surface served it before the fold: the shell carries
    // NO operator data and runs its own client-side auth (the operator token
    // rides only as a bearer header to the EXISTING gated /api routes —
    // /api/pending and the decision routes, both live on this surface since
    // fold PR-2). The service worker is scope-limited to /m/ and never caches
    // /api traffic; headers match the retired wrap route byte-for-byte
    // (strict same-origin CSP, nosniff, no-referrer). See dashboard/mobile.ts
    // for the full security posture. Static views: no rate limit, matching
    // the other HTML view routes.
    if (
      method === "GET" &&
      (url.pathname === MOBILE_COMPANION_ROUTE_PREFIX ||
        url.pathname === `${MOBILE_COMPANION_ROUTE_PREFIX}/`)
    ) {
      res.writeHead(200, {
        "Content-Type": "text/html; charset=utf-8",
        "Cache-Control": "no-store",
        "Content-Security-Policy": MOBILE_COMPANION_CSP,
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
      });
      res.end(renderMobileCompanionHTML());
      return;
    }
    if (
      method === "GET" &&
      url.pathname === `${MOBILE_COMPANION_ROUTE_PREFIX}/manifest.webmanifest`
    ) {
      res.writeHead(200, {
        "Content-Type": "application/manifest+json; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
      });
      res.end(MOBILE_COMPANION_WEBMANIFEST);
      return;
    }
    if (
      method === "GET" &&
      url.pathname === `${MOBILE_COMPANION_ROUTE_PREFIX}/sw.js`
    ) {
      res.writeHead(200, {
        "Content-Type": "text/javascript; charset=utf-8",
        "Cache-Control": "no-store",
        "X-Content-Type-Options": "nosniff",
        "Service-Worker-Allowed": "/m/",
      });
      res.end(MOBILE_COMPANION_SERVICE_WORKER_JS);
      return;
    }

    // /api/readiness (AUTH-GATED, brief D3): the readiness/supervisor signal
    // lives behind the SAME auth as the other authenticated read routes
    // (checkAuth: bearer token, session, or loopback auto-auth). It reports
    // readiness, never posture - "serving" means unlocked + read surface
    // live, NOT "your agents are protected" (that stays on the evidence-gated
    // /api/posture/castle-wall).
    //
    // `supervisor` reports the REAL bridge state, not a mask. This dashboard
    // CAN run Protect: protect routes through `this.supervisorBridge`
    // (launchProtect), and when that bridge is null Protect fails closed with
    // 503 (see buildV1Bindings). So an absent bridge is not "not applicable"
    // here - it GUARANTEES a 503 - and the honest signal is "unwired", never
    // "n/a". The bridge is wired post-unlock via setSupervisorBridge(); until
    // then "unwired" tells the host app Protect will 503. (setSupervisorBridge
    // is not called in production yet, so today this honestly reports
    // "unwired".)
    if (method === "GET" && url.pathname === "/api/readiness") {
      if (!this.checkRateLimit(req, res, "general")) return;
      if (!this.checkAuth(req, url, res, { allowSession: true })) return;
      res.writeHead(200, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
      });
      res.end(
        JSON.stringify({
          ready: this.identityManager ? "serving" : "locked",
          supervisor: "unwired",
        }),
      );
      return;
    }

    // Slice 2 (park-not-exit): in-process unlock door. POST /api/unlock takes
    // an operator credential, re-runs establishMaster, and (on success) wires
    // the unlocked deps so readiness flips locked -> serving with NO restart.
    //
    // CUSTODY CARVE-OUT (the new attack surface): this is the strictest auth
    // option. It REQUIRES the operator bearer token EVEN ON LOOPBACK
    // (`requireToken: true`), exactly like the Tier-1 approval-decision routes.
    // A co-resident agent sharing the loopback interface holds no proxy for
    // operator identity, so loopback auto-auth is explicitly suppressed here:
    // the agent cannot self-unlock the fortress by POSTing a guessed/known
    // credential from localhost. It is registered in the `decisions` rate-limit
    // class, but note that `checkRateLimit` short-circuits `return true` for
    // loopback callers (operator-local tooling must never 429), so loopback
    // unlock attempts are NOT actually rate-limited; the rate limit only bites
    // remote callers. Credential brute-force on loopback is instead bounded by
    // the deliberately-slow Argon2id KDF inside establishMaster (each attempt
    // pays the full key-derivation cost), and the operator bearer token is
    // STILL required even on loopback (the custody carve-out above). It returns
    // GENERIC errors (no oracle about which rule/tier failed; invariant 7) and
    // serves NO protected state until a CORRECT unlock. It NEVER auto-generates
    // a weaker credential and NEVER weakens establishMaster (the handler calls
    // the same establishMaster the boot path calls).
    if (method === "POST" && url.pathname === "/api/unlock") {
      if (!this.checkRateLimit(req, res, "decisions")) return;
      if (!this.checkAuth(req, url, res, { requireToken: true })) return;
      this.handleUnlockRequest(req, res);
      return;
    }

    // SEC-012: Session exchange does its own auth (header-only) - let it through before checkAuth
    if (method === "POST" && url.pathname === "/auth/session") {
      if (!this.checkRateLimit(req, res, "general")) return;
      try {
        this.handleSessionExchange(req, res);
      } catch {
        res.writeHead(500, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Internal server error" }));
      }
      return;
    }

    // For GET /v1.0: serve login page if not authenticated (instead of JSON 401).
    // Root now serves the posture shell; /dashboard and /v1.1 remain v1.1 SPA
    // aliases. The legacy four-panel dashboard moved to /v1.0; the login page
    // mirrors that move so unauthenticated requests at /v1.0 still hit the
    // legacy login flow.
    if (method === "GET" && url.pathname === "/v1.0" && this.credential) {
      if (!this.isAuthenticated(req, url)) {
        // Login page is a view - no rate limit (auth brute force is gated on /auth/session).
        this.serveLoginPage(res);
        return;
      }
    }

    // Authenticate all other non-OPTIONS requests.
    //
    // SECURITY (default-deny on mutation): ANY non-GET method requires the
    // operator bearer token even on loopback. A co-resident agent sharing
    // loopback must not be able to release Tier-1 approvals or mutate operator
    // configuration with a short-lived session, cookie, or mere network
    // position.
    //
    // The GET branch carries ONE extra restriction: the OPERATOR-ONLY read
    // routes (see {@link isOperatorOnlyReadRoute}) refuse loopback auto-auth,
    // so a co-resident process cannot read the fleet roster, the template
    // registry, or the fleet licensing/capacity posture by network position
    // alone. Every operator-derived credential (bearer, ?session=, cookie)
    // still passes, and auto-auth is untouched on every other route.
    const requiresOperatorBearer =
      method !== "GET" &&
      method !== "HEAD";
    const authOptions = requiresOperatorBearer
      ? { requireToken: true }
      : {
          allowSession: true,
          denyLoopbackAutoAuth: isOperatorOnlyReadRoute(
            method,
            url.pathname,
          ),
        };
    const authAdmission = this.resolveAuthAdmission(req, url, authOptions);
    if (authAdmission === null) {
      this.denyAuth(res);
      return;
    }

    // Sovereignty Posture Dashboard: the authenticated posture surface, namely
    // the per-agent drill-down HTML at `/posture/agent/:id` and the JSON gap
    // endpoints at `/api/posture/*`. Dispatched AFTER checkAuth (same gate as
    // `/api/audit-log`) and before the legacy route table. The dispatch is
    // async; when it serves the request it returns true, otherwise we fall
    // through to the legacy table below.
    //
    // NOTE (root-flip): the `/posture` HOME HTML is NOT served here. `GET /`
    // and `GET /posture` are intercepted earlier by `dispatchRootPosture`
    // (BEFORE checkAuth) and serve the one unauthenticated static shell, and
    // `handlePostureRoute` no longer carries a `/posture` HTML branch. So
    // `POSTURE_HOME_PATH` is intentionally absent from the condition below.
    if (
      url.pathname.startsWith(POSTURE_AGENT_PATH_PREFIX) ||
      // Phase 2: the Evidence View HTML shell is served by the posture router
      // AFTER checkAuth (same gate), so it gets the same auth model as the
      // per-agent drill-down and the JSON endpoints.
      url.pathname === POSTURE_EVIDENCE_PATH ||
      url.pathname === "/api/sovereignty" ||
      url.pathname === POSTURE_API_PREFIX ||
      url.pathname.startsWith(`${POSTURE_API_PREFIX}/`)
    ) {
      // JSON posture routes get the general rate limit; the HTML view is
      // exempt (it is a dashboard view route, like `/` and `/fortress`).
      if (!isDashboardViewRoute(method, url.pathname)) {
        if (!this.checkRateLimit(req, res, "general")) return;
      }
      this.dispatchPosture(req, res, url, method)
        .then((handled) => {
          if (handled) return;
          if (!res.headersSent) {
            res.writeHead(404, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Not found" }));
          }
        })
        .catch(() => {
          if (!res.headersSent) {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Internal server error" }));
          }
        });
      return;
    }

    // Rate limiting: apply general limit to authenticated API requests only.
    // HTML view routes (`/`, `/dashboard`, `/fortress`) and the long-lived SSE
    // streams (`/events`, `/api/stream`) are exempt - operator page loads and browser
    // refreshes must never 429. Decision endpoints (approve/deny) and the
    // session-exchange endpoint keep their own stricter limits below.
    if (!isDashboardViewRoute(method, url.pathname)) {
      if (!this.checkRateLimit(req, res, "general")) return;
    }

    // Standalone dashboards do not construct the unified-inbox, auto-trigger,
    // honeypot management, or Sentinel dispatch runtimes here. These exact v1.1 panel reads must
    // get a positive mode signal, not a bare 404, so the client can say the
    // panel is unavailable in standalone mode without offering a futile Retry.
    // SECURITY: this mode signal is intentionally AFTER the shared auth
    // admission and general rate limiter above; otherwise an anonymous caller
    // could distinguish standalone from hosted mode before proving operator
    // access. Path set must match STANDALONE_OPTIONAL_PANEL_PATHS in
    // server/src/dashboard/standalone-mode-signal.ts.
    if (
      this._standaloneMode &&
      method === "GET" &&
      isStandaloneOptionalPanelPath(url.pathname)
    ) {
      writeDashboardModeNotServed(res, "standalone");
      return;
    }

    try {
      if (method === "GET" && url.pathname === "/fleet") {
        this.serveFleetSwitcher(res);
      } else if (method === "GET" && url.pathname === "/fortress") {
        this.serveFortressView(res);
      } else if (method === "GET" && url.pathname === "/v1.0") {
        // v1.1.7: legacy v1.0 dashboard preserved at /v1.0. Root serves the
        // posture shell; /dashboard and /v1.1 remain v1.1 SPA aliases.
        if (this.fortressHTML) {
          this.serveFortressView(res);
        } else {
          this.serveDashboard(res);
        }
      } else if (method === "GET" && url.pathname === "/api/stream") {
        this.handleDashboardStream(req, res, authAdmission);
      } else if (method === "GET" && url.pathname === "/events") {
        this.handleSSE(req, res, authAdmission);
      } else if (method === "GET" && url.pathname === "/api/status") {
        void this.handleStatus(res).catch(error => {
          logCaughtError(error, { route: "/api/status", operation: "get_status" });
          if (!res.headersSent) {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({ error: "Internal server error" }));
          }
        });
      } else if (method === "GET" && url.pathname === "/api/snapshot") {
        // v1.3.3 fix (F-1.3.2-N-002): the standalone dashboard served its
        // HTTP surface through this legacy route table, which never
        // registered /api/snapshot; the route only existed in the
        // co-located server (dashboard/api.ts). Direct curl hits and any
        // client following the documented snapshot endpoint got a 404 in
        // standalone mode. Serve the same ProtectionSnapshot shape here,
        // built from the dependencies this channel already holds.
        this.handleSnapshot(res, authAdmission);
      } else if (method === "GET" && url.pathname === "/api/pending") {
        // The operator's approval queue. Requires an operator-derived
        // credential (bearer, or a session/cookie minted from it); loopback
        // position alone is refused, because a co-resident agent uid holds it
        // too. See isApprovalQueueReadRoute for why this one needed a paired
        // client change before it could be gated.
        // Must match request in cli/dashboard-service.ts: this operator-only bearer read creates no browser session.
        this.handlePendingList(res);
      } else if (
        method === "POST" &&
        /^\/api\/approvals\/[^/]+\/(allow|deny)$/.test(url.pathname)
      ) {
        // Dashboard-fold PR-2 (ratified decision 4): the wrap dashboard's
        // approval wire shape, aliased onto A's decision handler so existing
        // clients (mobile PWA `/m`, wrap-surface tooling) keep working.
        // `allow` maps to `approve`; the id segment is percent-decoded exactly
        // as the wrap surface decoded it. Auth: the shared default-deny
        // non-GET gate above already required the operator bearer token
        // (never session/loopback), matching /api/approve/:id; decisions get
        // the same tighter rate limit. Approvals are LIVE here (decision 3):
        // this resolves the real pending map, not a read-only stub.
        if (!this.checkRateLimit(req, res, "decisions")) return;
        const aliasMatch =
          /^\/api\/approvals\/([^/]+)\/(allow|deny)$/.exec(url.pathname)!;
        const id = decodeURIComponent(aliasMatch[1]!);
        this.handleDecision(
          id,
          aliasMatch[2] === "allow" ? "approve" : "deny",
          res,
        );
      } else if (method === "GET" && url.pathname === "/api/audit-log") {
        this.handleAuditLog(url, res);
      } else if (method === "GET" && url.pathname === "/api/fleet/roster") {
        void this.handleFleetRosterRead(res);
      } else if (method === "GET" && url.pathname === "/api/identity") {
        this.handleIdentity(res);
      } else if (method === "GET" && url.pathname === "/api/sovereignty-profile") {
        this.handleSovereigntyProfileGet(res);
      } else if (method === "POST" && url.pathname === "/api/sovereignty-profile") {
        this.handleSovereigntyProfileUpdate(req, res);
      } else if (method === "GET" && url.pathname === "/api/proxy/servers") {
        this.handleProxyServers(res);
      } else if (method === "POST" && url.pathname === "/api/proxy/servers") {
        this.handleProxyServersUpdate(req, res);
      } else if (method === "POST" && url.pathname.startsWith("/api/approve/")) {
        // Decision endpoints get an additional tighter rate limit
        if (!this.checkRateLimit(req, res, "decisions")) return;
        const id = url.pathname.slice("/api/approve/".length);
        this.handleDecision(id, "approve", res);
      } else if (method === "POST" && url.pathname.startsWith("/api/deny/")) {
        // Decision endpoints get an additional tighter rate limit
        if (!this.checkRateLimit(req, res, "decisions")) return;
        const id = url.pathname.slice("/api/deny/".length);
        this.handleDecision(id, "deny", res);
      } else {
        res.writeHead(404, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Not found" }));
      }
    } catch {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Internal server error" }));
    }
  }

  // ── Route Handlers ──────────────────────────────────────────────────

  /**
   * SEC-012: Exchange a long-lived auth token (in Authorization header)
   * for a short-lived session ID. The session ID can be used in URL
   * query parameters without exposing the long-lived credential.
   *
   * This endpoint performs its OWN auth check (header-only) because it
   * must reject query-parameter tokens and is called before the
   * normal checkAuth flow.
   */
  private handleSessionExchange(req: IncomingMessage, res: ServerResponse): void {
    if (!this.credential) {
      // Auth disabled - sessions not needed
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ session_id: "no-auth" }));
      return;
    }

    // Only accept the long-lived token via Authorization header - NEVER from URL.
    //
    // SECURITY (invariant 7, no auth oracle): a MISSING Authorization header and
    // a PRESENT-but-WRONG bearer return a BYTE-IDENTICAL generic 401. The prior
    // split ("Authorization header required" vs "Invalid bearer token") was an
    // oracle that told an unauthenticated caller whether it had supplied a
    // header at all - a distinction a co-resident agent could probe. Both
    // failure modes now collapse to the same generic body, matching the generic
    // posture elsewhere in this file (checkAuth -> "unauthorized"; unlock ->
    // "unlock failed"). The response is sent constant-shape regardless of which
    // sub-check failed.
    const authHeader = req.headers.authorization;
    const parts = authHeader?.split(" ");
    const hasValidBearer =
      parts?.length === 2 &&
      parts[0] === "Bearer" &&
      this.credential.matches(parts[1]!);
    if (!hasValidBearer) {
      res.writeHead(401, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "authentication required" }));
      return;
    }

    const sessionId = this.createSession();
    const ttlSeconds = Math.floor(this.sessionTTLMs / 1000);
    // SameSite=Lax (not Strict): the Fleet Switcher is served by ONE host but
    // its "Open Console" links navigate the SAME TAB to a DIFFERENT host's
    // dashboard root. Under SameSite=Strict the browser withholds the session
    // cookie on that cross-site top-level navigation, so a remote console the
    // operator already authenticated re-prompts for the token on every visit
    // even while the session is still valid (the C1 re-auth defect). Lax sends
    // the cookie on top-level GET navigations (the Open Console click, a typed
    // URL, a reload) so a still-valid session is reused without re-prompting.
    //
    // This does NOT weaken auth: Lax still withholds the cookie on cross-site
    // SUBREQUESTS and cross-site POSTs, so the approval-decision routes
    // (POST /api/approve/:id, /api/deny/:id) remain CSRF-safe — a cross-origin
    // page cannot drive a state-changing decision off this cookie. A request
    // with no valid token AND no valid session still gets the login page / 401
    // (isAuthenticated / checkAuth are unchanged); only a genuinely-valid,
    // unexpired session is reused. The TTL is unchanged — we reuse the existing
    // session, we do not lengthen it.
    res.writeHead(200, {
      "Content-Type": "application/json",
      "Set-Cookie": `sanctuary_session=${sessionId}; Path=/; SameSite=Lax; Max-Age=${ttlSeconds}`,
    });
    res.end(JSON.stringify({
      session_id: sessionId,
      expires_in_seconds: ttlSeconds,
    }));
  }

  /**
   * Slice 2 (park-not-exit): handle the authenticated in-process unlock POST.
   * Auth + rate limit are enforced by the caller (operator token required even
   * on loopback). This method validates the body, forwards the credential to
   * the registered unlock handler (which re-runs establishMaster + wires the
   * unlocked deps), and returns a GENERIC result.
   *
   * Fail-closed posture:
   *   - No unlock handler registered (park not enabled): 404 generic.
   *   - Already unlocked: 409 generic (idempotent guard; the read surface is
   *     already serving, nothing to do).
   *   - Malformed / oversized body: 400 generic.
   *   - Wrong credential: 401 generic "unlock failed". NO oracle about which
   *     rule/tier failed (invariant 7); the process STAYS parked.
   *   - Success: 200 `{ unlocked: true }`; readiness has already flipped to
   *     "serving" inside the handler.
   */
  private handleUnlockRequest(req: IncomingMessage, res: ServerResponse): void {
    if (!this.unlockHandler) {
      // Park not enabled on this dashboard: no unlock door exists. Generic 404
      // so the absence of the door is not itself a state oracle.
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Not found" }));
      return;
    }
    if (!this._parked) {
      // Already unlocked (or never parked): nothing to do. Generic 409.
      res.writeHead(409, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Already unlocked" }));
      return;
    }

    let body = "";
    let destroyed = false;
    req.on("data", (chunk: Buffer) => {
      body += chunk.toString();
      // Size limit: 8KB is ample for a passphrase / recovery key.
      if (body.length > 8192) {
        destroyed = true;
        res.writeHead(413, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Request body too large" }));
        req.destroy();
      }
    });
    req.on("end", async () => {
      if (destroyed) return;
      let credential: UnlockCredential;
      try {
        const parsed = JSON.parse(body) as Record<string, unknown>;
        const passphrase = parsed.passphrase;
        const recoveryKey = parsed.recovery_key ?? parsed.recoveryKey;
        if (typeof passphrase === "string" && passphrase.length > 0) {
          credential = { passphrase };
        } else if (typeof recoveryKey === "string" && recoveryKey.length > 0) {
          credential = { recoveryKey };
        } else {
          res.writeHead(400, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "Provide a passphrase or recovery_key",
            }),
          );
          return;
        }
      } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid JSON body" }));
        return;
      }

      // Re-check the handler/park state inside the async tail: a concurrent
      // unlock could have flipped us out of parked while the body streamed.
      if (!this.unlockHandler || !this._parked) {
        res.writeHead(409, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Already unlocked" }));
        return;
      }

      let unlocked: boolean;
      try {
        unlocked = await this.unlockHandler(credential);
      } catch {
        // A handler-internal failure (wrong-key throw, wiring error) must not
        // leak detail; the handler owns any shutdown it requires. Generic failure.
        unlocked = false;
      }

      if (unlocked) {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
        });
        res.end(JSON.stringify({ unlocked: true }));
        return;
      }
      // Generic, no oracle: the process stays parked, fail-closed.
      res.writeHead(401, {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
      });
      // Must match unlockService in cli/dashboard-service.ts: generic refusal reveals no custody detail.
      res.end(JSON.stringify({ error: "Unlock failed" }));
    });
  }

  private serveLoginPage(res: ServerResponse): void {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-cache, no-store",
    });
    res.end(this.loginHTML);
  }

  private serveDashboard(res: ServerResponse): void {
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-cache",
    });
    res.end(this.dashboardHTML);
  }

  private serveFortressView(res: ServerResponse): void {
    if (!this.fortressHTML) {
      // Fallback to standard dashboard
      this.serveDashboard(res);
      return;
    }
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-cache",
    });
    res.end(this.fortressHTML);
  }

  /**
   * Enable Fortress View (proxy mode) with the given upstream server count.
   * Once enabled, the root path `/` serves the Fortress View instead of the
   * standard dashboard. The standard dashboard remains available at `/dashboard`.
   */
  enableFortressView(upstreamServerCount: number): void {
    this.fortressHTML = generateFortressViewHTML({
      serverVersion: PKG_VERSION,
      upstreamServerCount,
    });
  }

  /**
   * Broadcast a proxy call event to connected dashboards (Fortress View feed).
   */
  broadcastProxyCall(data: {
    tool: string;
    server: string;
    decision: string;
    reason?: string;
    tier?: number;
    timestamp: string;
  }): void {
    this.broadcastSSE("proxy-call", data);
  }

  private handleSSE(
    req: IncomingMessage,
    res: ServerResponse,
    authAdmission: DashboardAuthAdmission,
  ): void {
    res.writeHead(200, {
      "Content-Type": "text/event-stream",
      "Cache-Control": "no-cache",
      "Connection": "keep-alive",
    });

    // Send initial state
    const initData: Record<string, unknown> = {};

    if (this.baseline) {
      initData.baseline = this.baseline.getProfile();
    }
    if (this.policy) {
      initData.policy = {
        tier1_always_approve: this.policy.tier1_always_approve,
        tier2_anomaly: this.policy.tier2_anomaly,
        tier3_always_allow: this.policy.tier3_always_allow,
        approval_channel: {
          type: this.policy.approval_channel.type,
          timeout_seconds: this.policy.approval_channel.timeout_seconds,
          auto_deny: true, // SEC-002: hardcoded, not configurable
        },
        approval_redirect: {
          enabled: this.policy.approval_redirect?.enabled === true,
          mode: this.policy.approval_redirect?.mode === "notify" ? "notify" : "replace",
        },
      };
    }

    // Send any current pending requests
    const pendingList = Array.from(this.pending.values()).map((p) => ({
      request_id: p.id,
      operation: p.request.operation,
      tier: p.request.tier,
      reason: p.request.reason,
      context: p.request.context,
      timestamp: p.request.timestamp,
    }));
    if (
      authAdmission === "loopback_position" &&
      pendingList.length > 0
    ) {
      initData.pending = [];
      Object.assign(initData, pendingApprovalsRedactedMarker(pendingList.length));
    } else if (pendingList.length > 0) {
      initData.pending = pendingList;
    }

    res.write(`event: init\ndata: ${JSON.stringify(initData)}\n\n`);

    this.sseClients.set(res, authAdmission);

    req.on("close", () => {
      this.sseClients.delete(res);
    });
  }

  private handleDashboardStream(
    req: IncomingMessage,
    res: ServerResponse,
    authAdmission: DashboardAuthAdmission,
  ): void {
    this.buildAggregatorSources()
      .then((sources) => getProtectionSnapshot(sources))
      .then((snapshot) => {
        if (res.destroyed) return;
        res.writeHead(200, {
          "Content-Type": "text/event-stream",
          "Cache-Control": "no-cache, no-transform",
          "Connection": "keep-alive",
          "X-Accel-Buffering": "no",
        });
        const visibleSnapshot = authAdmission === "loopback_position"
          ? redactPendingApprovalsForPositionOnly(snapshot)
          : snapshot;
        res.write(`event: snapshot\ndata: ${JSON.stringify({ ...visibleSnapshot, server_boot_id: DASHBOARD_PROCESS_BOOT_ID })}\n\n`);

        this.dashboardStreamClients.set(res, authAdmission);
        const cleanup = (): void => {
          this.dashboardStreamClients.delete(res);
        };
        req.on("close", cleanup);
        res.on("error", cleanup);
      })
      .catch((err) => {
        logCaughtError(
          err,
          { route: "/api/stream", operation: "dashboard_stream_snapshot" },
          { status: 500 },
        );
        if (!res.headersSent) {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "stream_failed" }));
        } else {
          res.end();
        }
      });
  }

  /**
   * Build the AggregatorSources bundle for getProtectionSnapshot from the
   * dependencies injected via setDependencies(). Mirrors what the
   * co-located server (dashboard/server.ts) receives at construction, so
   * /api/snapshot returns the same document shape in both modes.
   */
  private async buildAggregatorSources(): Promise<AggregatorSources> {
    // Slice R + P: resolve the pinned producer key the SAME way dispatchPosture
    // does, so the dashboard hero shield arms the wall on the identical
    // cryptographic basis as /v1 G4. `present` → re-verify producer signatures
    // (a forged marker-only entry cannot arm green); `absent` → channel basis
    // (honest macOS / pre-provision); `unreadable` → fail honestly via
    // `producerKeyExpectedButUnavailable` (the shield goes amber, never green on
    // a weaker basis than the consumer wrote with).
    // Dashboard-fold PR-1: an injected producer-key resolver (setDependencies,
    // wrap-reuse path) overrides the config-path load; otherwise resolve the
    // key exactly as before. The injected pair preserves the fail-honest
    // contract: `producerKeyExpectedButUnavailable` forces amber, never green
    // on a weaker basis.
    let resolvePinnedProducerKey: () => string | null;
    let producerKeyExpectedButUnavailable: boolean;
    if (this.injectedResolvePinnedProducerKey) {
      resolvePinnedProducerKey = this.injectedResolvePinnedProducerKey;
      producerKeyExpectedButUnavailable =
        this.injectedProducerKeyExpectedButUnavailable;
    } else {
      await this.ensureProducerKeyLoaded();
      const load = this._producerKeyLoad;
      resolvePinnedProducerKey = () =>
        load?.status === "present" ? load.keyB64url : null;
      producerKeyExpectedButUnavailable = load?.status === "unreadable";
    }
    // Dashboard-fold PR-1: assembled by the ONE shared builder so this path
    // and the wrap-auto `startDashboard` path share identical include-or-omit
    // semantics. S5-P is unchanged: the hero shield gets the SAME fail-closed
    // exclusive-egress resolver every other surface uses, so the shield's wall
    // arm-state (via the ONE canonical shaper) caps green identically.
    return composeAggregatorSources({
      mode: this._standaloneMode ? "standalone" : "co-located",
      serverVersion: PKG_VERSION,
      platform: process.platform,
      identityManager: this.identityManager,
      protectionRuntime: this.protectionRuntime,
      auditLog: this.auditLog,
      baseline: this.baseline,
      policy: this.policy,
      clientManager: this.clientManager,
      resolvePinnedProducerKey,
      producerKeyExpectedButUnavailable,
      resolveExclusiveEgressPosture: () => this.resolveExclusiveEgressPosture(),
      resolveProtectionClaimSubject: () => this.resolveProtectionClaimSubject(),
      resolveEnforcementAvailability:
        this.injectedResolveEnforcementAvailability ??
        (() => this.resolveEnforcementAvailability()),
      resolveVaultProvisionClaimed: () => this.resolveVaultProvisionClaimed(),
      resolveTrustAnchor: this.resolveTrustAnchor,
      pendingApprovals: Array.from(this.pending.values()).map((p) => ({
        id: p.id,
        operation: p.request.operation,
        tier: p.request.tier,
        reason: p.request.reason,
        created_at: p.created_at,
      })),
    });
  }

  /**
   * GET /api/snapshot: unified ProtectionSnapshot JSON (v1.3.3 fix,
   * F-1.3.2-N-002). Auth + rate limiting are enforced by
   * handleLegacyRequest before this is reached, matching every other
   * legacy /api/* route.
   */
  private handleSnapshot(
    res: ServerResponse,
    authAdmission: DashboardAuthAdmission,
  ): void {
    const redactPendingApprovals = authAdmission === "loopback_position";
    this.buildAggregatorSources()
      .then((sources) => getProtectionSnapshot(sources))
      .then((snapshot) => {
        const visibleSnapshot = redactPendingApprovals
          ? redactPendingApprovalsForPositionOnly(snapshot)
          : snapshot;
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Cache-Control": "no-store",
        });
        res.end(JSON.stringify(visibleSnapshot));
      })
      .catch((err) => {
        logCaughtError(
          err,
          { route: "/api/snapshot", operation: "get_snapshot" },
          { status: 500 },
        );
        if (!res.headersSent) {
          res.writeHead(500, { "Content-Type": "application/json" });
          res.end(
            JSON.stringify({
              error: "snapshot_failed",
            })
          );
        }
      });
  }

  private async handleStatus(res: ServerResponse): Promise<void> {
    const status: Record<string, unknown> = {
      castle_wall_liveness: await this.livenessSource().readProjection(),
      pending_count: this.pending.size,
      connected_clients: this.clientCount,
      standalone_mode: this._standaloneMode,
      decision_capable: !this._standaloneMode,
    };

    if (this.baseline) {
      status.baseline = this.baseline.getProfile();
    }
    if (this.policy) {
      status.policy = {
        version: this.policy.version,
        tier1_always_approve: this.policy.tier1_always_approve,
        tier2_anomaly: this.policy.tier2_anomaly,
        tier3_always_allow: this.policy.tier3_always_allow,
        approval_channel: {
          type: this.policy.approval_channel.type,
          timeout_seconds: this.policy.approval_channel.timeout_seconds,
          auto_deny: true, // SEC-002: hardcoded, not configurable
        },
        approval_redirect: {
          enabled: this.policy.approval_redirect?.enabled === true,
          mode: this.policy.approval_redirect?.mode === "notify" ? "notify" : "replace",
        },
      };
    }

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(status));
  }

  private handlePendingList(res: ServerResponse): void {
    const list = Array.from(this.pending.values()).map((p) => ({
      id: p.id,
      operation: p.request.operation,
      tier: p.request.tier,
      reason: p.request.reason,
      context: p.request.context,
      timestamp: p.request.timestamp,
      created_at: p.created_at,
    }));

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify(list));
  }

  // ── Dashboard-fold PR-2: folded wrap-surface routes ─────────────────

  /** Write a JSON response with the wrap surface's no-store cache posture. */
  private writeFoldedJSON(
    res: ServerResponse,
    status: number,
    payload: unknown,
  ): void {
    res.writeHead(status, {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
    });
    res.end(JSON.stringify(payload));
  }

  private async handleFleetRosterRead(res: ServerResponse): Promise<void> {
    try {
      const roster = this.injectedFleetRoster ? await this.injectedFleetRoster() : absentFleetRoster();
      this.writeFoldedJSON(res, 200, roster);
    } catch {
      this.writeFoldedJSON(res, 500, { error: "fleet_roster_failed" });
    }
  }

  private handleAuditLog(url: URL, res: ServerResponse): void {
    const limit = parseInt(url.searchParams.get("limit") ?? "50", 10);

    // Must match onEvidenceJsonExport in server/src/dashboard/v1_1/client.ts, which reads both shapes this
    // route serves: the AuditLog.query result object, or an empty array when there is no log or the query fails.
    // AuditLog.query is async, but for the dashboard we return what we can
    if (this.auditLog) {
      this.auditLog.query({ limit }).then((entries) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(entries));
      }).catch(() => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify([]));
      });
    } else {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify([]));
    }
  }

  /** Deny a hold at its server-owned deadline even if the timer callback is delayed. */
  private expireApproval(id: string): void {
    const owned = this.pending.get(id);
    if (owned && this.auditedRequests.has(owned.request)) {
      void this.recordOwnedApproval(id, "deny", "timeout").catch(() => {});
      return;
    }
    // This and resolveApprovalDecision are synchronous; deleting pending before resolve prevents their close paths from interleaving.
    const pending = this.pending.get(id);
    if (!pending) return;
    clearTimeout(pending.timer);
    this.pending.delete(id);
    const response: ApprovalResponse = { decision: "deny", decided_by: "timeout", decided_at: new Date().toISOString() };
    this.rememberClosedApproval(id, "deny", "timeout", response.decided_at);
    process.stderr.write(`[Sanctuary] Approval for ${pending.request.operation} expired after ${this.config.timeout_seconds}s and was denied\n`);
    this.broadcastSSE("request-resolved", { request_id: id, decision: "deny", decided_by: "timeout" });
    pending.resolve(response);
  }

  /**
   * Apply an operator decision to one live Charter hold, with no HTTP shape
   * attached. This is the ONE place a decision is applied, so every operator
   * surface (the legacy `/api/approve/:id` route, the `/m` companion, and the
   * v1.1 rail through the hub bridge) unblocks the waiting tool call the same
   * way and cannot drift into a surface that clears a card without releasing
   * the caller.
   *
   * Returns false when the hold is no longer live: already decided through
   * another surface, or auto-denied on timeout. Callers report that as a
   * not-found or conflict; it is never treated as success.
   *
   * Callers MUST have already established that the requester holds the
   * operator bearer token. This method performs no authorization of its own.
   */
  private resolveApprovalDecision(
    id: string,
    decision: "approve" | "deny",
    recording?: (value: "recorded" | "pending" | "failed", attempt: string) => void,
  ): boolean | Promise<boolean> {
    const pending = this.pending.get(id);
    if (!pending) return false;
    // Continuing paths: only a live pre-deadline hold may approve or deny as human; delayed timers never extend consent.
    if (Date.now() >= (parseIsoInstantWithOffset(pending.expires_at) ?? 0)) { this.expireApproval(id); return false; }

    if (this.auditedRequests.has(pending.request)) return this.recordOwnedApproval(id, decision, "human", recording);

    // Clear timeout
    clearTimeout(pending.timer);

    // Remove from pending
    this.pending.delete(id);

    // Create response
    const response: ApprovalResponse = {
      decision,
      decided_at: new Date().toISOString(),
      decided_by: "human",
    };

    this.rememberClosedApproval(id, decision, "human", response.decided_at);
    // Broadcast resolution to all dashboards
    this.broadcastSSE("request-resolved", {
      request_id: id,
      decision,
      decided_by: "human",
    });

    // Resolve the waiting promise (unblocks the tool call)
    pending.resolve(response);
    return true;
  }

  private handleDecision(id: string, decision: "approve" | "deny", res: ServerResponse): void {
    // The synchronous dispatcher transfers response ownership and consumes transport failures without leaking request data.
    void this.sendDecision(id, decision, res).catch(() => { if (!res.destroyed) res.destroy(); });
  }

  private async sendDecision(id: string, decision: "approve" | "deny", res: ServerResponse): Promise<void> {
    try {
    if (!await this.resolveApprovalDecision(id, decision)) {
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Request not found or already resolved" }));
      return;
    }

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ success: true, decision }));
    } catch (error) {
      // Only a grant that never reached its effect may say that nothing was changed; a duplicate names the earlier one.
      this.writeFoldedJSON(res, 409, { error: error instanceof DecisionNotAppliedError ? error.message
        : "The decision could not be completed. Reload to see its current state." });
    }
  }

  private handleIdentity(res: ServerResponse): void {
    if (!this.identityManager) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ identities: [], count: 0 }));
      return;
    }

    const identities = this.identityManager.listWithRotationCount();

    const primary = this.identityManager.getDefault();

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({
      identities,
      count: identities.length,
      primary_id: primary?.identity_id ?? null,
    }));
  }

  // ── Sovereignty Profile API ─────────────────────────────────────────

  private handleSovereigntyProfileGet(res: ServerResponse): void {
    if (!this.profileStore) {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Sovereignty Profile not available" }));
      return;
    }

    try {
      const profile = this.profileStore.get();
      const prompt = generateSystemPrompt(profile);
      const federationPosture = { operator_cloud_nodes: 0, provider_in_trust_boundary: false, tee_attested: false };
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({
        profile,
        system_prompt: prompt,
        deployment_posture: {
          operator_cloud_nodes: federationPosture.operator_cloud_nodes,
          provider_in_trust_boundary: federationPosture.provider_in_trust_boundary,
          tee_attested: federationPosture.tee_attested,
          trust_boundary: federationPosture,
        },
      }));
    } catch {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Failed to read sovereignty profile" }));
    }
  }

  private handleSovereigntyProfileUpdate(req: IncomingMessage, res: ServerResponse): void {
    if (!this.profileStore) {
      res.writeHead(400, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Sovereignty Profile not available" }));
      return;
    }

    let body = "";
    let destroyed = false;
    req.on("data", (chunk: Buffer) => {
      body += chunk.toString();
      // Size limit: 16KB for profile updates
      if (body.length > 16384) {
        destroyed = true;
        res.writeHead(413, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Request body too large" }));
        req.destroy();
      }
    });
    req.on("end", async () => {
      if (destroyed) return;
      try {
        const updates: SovereigntyProfileUpdate = JSON.parse(body);
        const updated = await this.profileStore!.update(updates);
        const prompt = generateSystemPrompt(updated);
        const federationPosture = { operator_cloud_nodes: 0, provider_in_trust_boundary: false, tee_attested: false };
        const deploymentPosture = {
          operator_cloud_nodes: federationPosture.operator_cloud_nodes,
          provider_in_trust_boundary: federationPosture.provider_in_trust_boundary,
          tee_attested: federationPosture.tee_attested,
          trust_boundary: federationPosture,
        };

        // Audit log the dashboard-initiated change
        if (this.auditLog) {
          try {
            await this.auditLog.appendCritical({
              layer: "l2",
              operation: "sovereignty_profile_update_dashboard",
              identity_id: "dashboard",
              result: "success",
              details: {
                changes: updates,
                features_enabled: Object.entries(updated.features)
                  .filter(([, v]) => v.enabled)
                  .map(([k]) => k),
              },
            });
          } catch {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({
              error: "Audit persistence failed",
              profile_updated: true,
              audit_failed: true,
              profile: updated,
              system_prompt: prompt,
              deployment_posture: deploymentPosture,
            }));
            return;
          }
        }

        // Broadcast to SSE clients
        this.broadcastSSE("sovereignty-profile-update", {
          profile: updated,
          system_prompt: prompt,
          deployment_posture: deploymentPosture,
        });

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({
          profile: updated,
          system_prompt: prompt,
          deployment_posture: deploymentPosture,
        }));
      } catch {
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid JSON body" }));
      }
    });
  }

  // ── Proxy Server Handlers ───────────────────────────────────────────

  /**
   * GET /api/proxy/servers - list upstream proxy servers and their status.
   */
  private handleProxyServers(res: ServerResponse): void {
    const profile = this.profileStore?.get();
    const upstreamServers = profile?.upstream_servers ?? [];
    const clientStatus = this.clientManager?.getStatus() ?? [];

    // Merge config with live status
    const servers = upstreamServers.map(server => {
      const status = clientStatus.find(s => s.name === server.name);
      return {
        name: server.name,
        transport_type: server.transport.type,
        enabled: server.enabled,
        default_tier: server.default_tier,
        state: status?.state ?? "disconnected",
        tool_count: status?.tool_count ?? 0,
        error: status?.error,
        tool_overrides: server.tool_overrides ?? {},
      };
    });

    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ servers }));
  }

  /**
   * POST /api/proxy/servers - update upstream server configuration.
   * This is a dashboard action (human-initiated), so it's allowed with audit logging
   * rather than requiring Tier 1 approval.
   */
  private handleProxyServersUpdate(req: IncomingMessage, res: ServerResponse): void {
    if (!this.profileStore) {
      res.writeHead(500, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: "Profile store not available" }));
      return;
    }

    let body = "";
    let destroyed = false;
    req.on("data", (chunk: Buffer) => {
      body += chunk.toString();
      if (body.length > 16384) {
        destroyed = true;
        res.writeHead(413, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Request body too large" }));
        req.destroy();
      }
    });
    req.on("end", async () => {
      if (destroyed) return;
      try {
        const { upstream_servers } = JSON.parse(body) as { upstream_servers: UpstreamServer[] };

        // Update profile with new server config
        const updated = await this.profileStore!.update({ upstream_servers });

        // Audit log the dashboard-initiated change
        if (this.auditLog) {
          try {
            await this.auditLog.appendCritical({
              layer: "l2",
              operation: "proxy_servers_update_dashboard",
              identity_id: "dashboard",
              result: "success",
              details: {
                server_count: upstream_servers.length,
                servers: upstream_servers.map(s => ({
                  name: s.name,
                  type: s.transport.type,
                  enabled: s.enabled,
                  tier: s.default_tier,
                })),
              },
            });
          } catch {
            res.writeHead(500, { "Content-Type": "application/json" });
            res.end(JSON.stringify({
              error: "Audit persistence failed",
              profile_updated: true,
              audit_failed: true,
              servers: updated.upstream_servers ?? [],
            }));
            return;
          }
        }

        // Reconfigure client manager if available
        if (this.clientManager && updated.upstream_servers) {
          this.clientManager.configure(updated.upstream_servers).catch(() => {
            // Connection errors handled by client manager
          });
        }

        // Broadcast to SSE clients
        this.broadcastSSE("proxy-servers-update", {
          servers: updated.upstream_servers ?? [],
          timestamp: new Date().toISOString(),
        });

        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ upstream_servers: updated.upstream_servers ?? [] }));
      } catch (err) {
        // The surrounding try covers JSON.parse(body), profileStore.update(),
        // and broadcastSSE, so `err` can be a raw library/internal error
        // (SyntaxError carrying request fragments, a profile-store failure
        // carrying filesystem detail). Return a fixed safe message and keep
        // the real, redacted detail server-side for operators.
        logCaughtError(
          err,
          { route: "/api/proxy/servers", operation: "update_proxy_servers" },
          { status: 400 },
        );
        res.writeHead(400, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ error: "Invalid request" }));
      }
    });
  }

  // ── Fleet Switcher (C1) ─────────────────────────────────────────────

  /**
   * C1: Serve the fleet switcher page. Client-side localStorage manages
   * the saved list of machine endpoints; no server-side state.
   */
  private serveFleetSwitcher(res: ServerResponse): void {
    const protocol = this.useTLS ? "https" : "http";
    res.writeHead(200, {
      "Content-Type": "text/html; charset=utf-8",
      "Cache-Control": "no-store",
    });
    res.end(generateFleetSwitcherHTML({
      serverVersion: PKG_VERSION,
      protocol,
      currentHost: this.config.host,
      currentPort: this.config.port,
    }));
  }

  // ── SSE Broadcasting ────────────────────────────────────────────────

  broadcastSSE(event: string, data: unknown): void {
    for (const [client, authAdmission] of this.sseClients) {
      const visibleData = this.redactLegacySSEDataForAdmission(
        event,
        data,
        authAdmission,
      );
      const message = `event: ${event}\ndata: ${JSON.stringify(visibleData)}\n\n`;
      try {
        client.write(message);
      } catch {
        this.sseClients.delete(client);
      }
    }

    const dashboardEvent = dashboardStreamEventForLegacyEvent(event, data);
    if (!dashboardEvent) return;
    for (const [client, authAdmission] of this.dashboardStreamClients) {
      const eventData = this.redactDashboardStreamDataForAdmission(
        dashboardEvent,
        authAdmission,
      );
      const dashboardMessage =
        `event: ${dashboardEvent.event}\ndata: ${JSON.stringify(eventData)}\n\n`;
      try {
        client.write(dashboardMessage);
      } catch {
        this.dashboardStreamClients.delete(client);
      }
    }
  }

  private pendingApprovalRedactionCount(): number {
    return Math.max(this.pending.size, 1);
  }

  private redactLegacySSEDataForAdmission(
    event: string,
    data: unknown,
    authAdmission: DashboardAuthAdmission,
  ): unknown {
    if (authAdmission !== "loopback_position") return data;
    // The legacy /events loop carries the hub events too, so a position-only reader of /events must see exactly what
    // the /api/stream loop shows it; one arm serves both loops.
    if (event === "inbox" || event === "agent_status") {
      return this.redactDashboardStreamDataForAdmission({ event, data }, authAdmission);
    }
    if (event === "pending-request" || event === "request-resolved") {
      return pendingApprovalsRedactedMarker(this.pendingApprovalRedactionCount());
    }
    if (event === "snapshot") {
      return redactPendingApprovalsFromSnapshotPayload(data);
    }
    return data;
  }

  private redactDashboardStreamDataForAdmission(
    dashboardEvent: DashboardStreamEvent,
    authAdmission: DashboardAuthAdmission,
  ): unknown {
    if (authAdmission !== "loopback_position") return dashboardEvent.data;
    switch (dashboardEvent.event) {
      case "snapshot":
        return redactPendingApprovalsFromSnapshotPayload(dashboardEvent.data);
      case "approval":
        return pendingApprovalsRedactedMarker(
          this.pendingApprovalRedactionCount(),
        );
      case "inbox":
        // Position-only admission sees approval traffic as a count marker. The marker is an invalidation the client
        // follows with a filtered refetch at once; a resolution frame must not announce a pending approval.
        return isHubApprovalPendingItem(dashboardEvent.data)
          ? pendingApprovalsRedactedMarker(
              (dashboardEvent.data as { resolved?: unknown }).resolved === true ? 0 : 1,
            )
          : dashboardEvent.data;
      default:
        return dashboardEvent.data;
    }
  }

  /**
   * Broadcast an audit entry to connected dashboards.
   * Called externally when audit events happen.
   */
  broadcastAuditEntry(entry: {
    timestamp: string;
    layer: string;
    operation: string;
    identity_id: string;
  }): void {
    this.broadcastSSE("audit-entry", entry);
  }

  /**
   * Broadcast a baseline update to connected dashboards.
   * Called externally after baseline changes.
   */
  broadcastBaselineUpdate(): void {
    if (this.baseline) {
      this.broadcastSSE("baseline-update", this.baseline.getProfile());
    }
  }

  /**
   * Broadcast a tool call event to connected dashboards.
   * Called from the gate or router when a tool is invoked.
   */
  broadcastToolCall(data: {
    tool: string;
    tier: number;
    allowed: boolean;
    timestamp: string;
  }): void {
    this.broadcastSSE("tool-call", data);
  }

  /**
   * Broadcast a context gate decision to connected dashboards.
   */
  broadcastContextGateDecision(data: {
    tool: string;
    fields_filtered: number;
    fields_total: number;
    action: string;
    timestamp: string;
  }): void {
    this.broadcastSSE("context-gate-decision", data);
  }

  /**
   * Broadcast current protection status to connected dashboards.
   */
  broadcastProtectionStatus(data: Record<string, unknown>): void {
    this.broadcastSSE("protection-status", data);
  }

  /**
   * Open a URL in the system's default browser.
   * Cross-platform: macOS (open), Linux (xdg-open), Windows (start).
   * Fails silently - dashboard still works via terminal URL.
   */
  private openInBrowser(url: string): void {
    const os = platform();
    let cmd: string;
    if (os === "darwin") {
      cmd = `open "${url}"`;
    } else if (os === "win32") {
      cmd = `start "" "${url}"`;
    } else {
      cmd = `xdg-open "${url}"`;
    }
    exec(cmd, (err) => {
      if (err) {
        process.stderr.write(
          `  (Could not auto-open browser. Open the URL above manually.)\n\n`
        );
      }
    });
  }

  /**
   * Create a pre-authenticated URL for the dashboard.
   * Used by the sanctuary_dashboard_open tool and at startup.
   */
  createSessionUrl(): string {
    const sessionId = this.createSession();
    const protocol = this.useTLS ? "https" : "http";
    return `${protocol}://${this.config.host}:${this.config.port}/?session=${sessionId}`;
  }

  /**
   * Get the base URL for the dashboard.
   */
  getBaseUrl(): string {
    const protocol = this.useTLS ? "https" : "http";
    return `${protocol}://${this.config.host}:${this.config.port}`;
  }

  /** Get the number of pending requests */
  get pendingCount(): number {
    return this.pending.size;
  }

  /** Get the number of connected SSE clients */
  get clientCount(): number {
    return this.sseClients.size + this.dashboardStreamClients.size;
  }
}
