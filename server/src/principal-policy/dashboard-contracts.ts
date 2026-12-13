import type { HermesMemoryDashboardOptions } from "../hermes-memory-bridge/dashboard-activity-reader.js";
import { randomBytes } from "node:crypto";
import { type ServerResponse } from "node:http";
import {
  type ProducerKeyLoadOptions
} from "../castle-wall/runtime/producer-signature.js";
import { type OperatorCredentialInput } from "../http/operator-credential.js";
import type { ApprovalRequest, ApprovalResponse } from "./types.js";

export interface DashboardConfig {
  /** Dedicated memory sources; tests inject credentials without accessing operator stores. */
  hermes_memory_options?: HermesMemoryDashboardOptions;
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

export interface PendingRequest {
  /** Must match CharterApprovalRecord.expires_at in hub/charter-approval-bridge.ts. */
  expires_at: string;
  id: string;
  request: ApprovalRequest;
  resolve: (response: ApprovalResponse) => void;
  timer: ReturnType<typeof setTimeout>;
  created_at: string;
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

export type SSEClient = ServerResponse;

export type DashboardStreamEventName =
  | "snapshot"
  | "activity"
  | "approval"
  | "inbox"
  | "agent_status";

export type DashboardStreamEvent = {
  event: DashboardStreamEventName;
  data: unknown;
};

export type DashboardAuthAdmission =
  | "auth_disabled"
  | "operator_credential"
  | "loopback_position";

// 16 random bytes provide a 128-bit process identity; minted once per module load, never per connection or channel restart.
// server_boot_id must match observeServerBoot in dashboard/v1_1/client.ts.
export const DASHBOARD_PROCESS_BOOT_ID = randomBytes(16).toString("hex");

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

export interface DashboardSession {
  id: string;
  created_at: number;
  expires_at: number;
}

export const SESSION_TTL_REMOTE_MS = 5 * 60 * 1000;

// 5 minutes for remote/TLS
export const SESSION_TTL_LOCAL_MS = 24 * 60 * 60 * 1000;

// 24 hours for localhost
export const MAX_SESSIONS = 1000;

// ── Rate Limiting ───────────────────────────────────────────────────
// Sliding-window rate limiting per remote address.
// Decision endpoints (approve/deny) have a tighter limit than general API.

export const RATE_LIMIT_WINDOW_MS = 60_000;

// 1-minute window
export const RATE_LIMIT_GENERAL = 120;

// max general API requests per window
export const RATE_LIMIT_DECISIONS = 20;

// max approve/deny decisions per window
// Federation P1: dedicated bucket for the pre-session, node-cert-authenticated
// `/v1/federation/sync/peer` route. Each request triggers one cryptographic
// envelope verification, so the budget is tighter than the general bucket and
// (unlike the dashboard buckets) does NOT exempt loopback: a remote peer can
// arrive via a loopback-presenting transport (a tunnel), so a loopback exemption
// would let such a peer flood the verify path unthrottled, and the exemption is
// itself a probing asymmetry. See checkRateLimit's `exemptLoopback` flag.
export const RATE_LIMIT_FEDERATION_PEER = 60;

// max peer-sync attempts per window per /64
export const MAX_RATE_LIMIT_ENTRIES = 10_000;

export type RateLimitClass = "general" | "decisions" | "federation_peer";

export interface RateLimitEntry {
  general: number[];        // timestamps of general requests
  decisions: number[];      // timestamps of decision requests
  federation_peer: number[]; // timestamps of federation peer-sync requests
}
