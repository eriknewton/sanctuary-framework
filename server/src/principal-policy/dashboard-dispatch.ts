import { type IncomingMessage, type ServerResponse } from "node:http";
import {
  DISTRESS_API_PREFIX
} from "../distress/inbox-route.js";
import {
  APPROVAL_INBOX_API_PREFIX
} from "./approval-aggregator-routes.js";
import {
  UNIFIED_INBOX_API_PREFIX,
  UNIFIED_INBOX_RETENTION_API_PREFIX
} from "./unified-inbox-routes.js";

import type { DashboardContext } from "./dashboard-context.js";

/** Channel-owned routing handler; admission and lifetime remain with the channel. */
export function handleRequest(this: DashboardContext, req: IncomingMessage, res: ServerResponse): void {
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

/** Channel-owned routing handler; admission and lifetime remain with the channel. */
export function continueHandleRequest(this: DashboardContext, req: IncomingMessage, res: ServerResponse, url: URL, method: string, _origin: string | undefined, _selfOrigin: string): void {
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
